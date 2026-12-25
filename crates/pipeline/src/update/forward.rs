//! The branch of opcode 5, and the forward of a signed update by a secondary to its primaries (RFC
//! 2136 section 6, RFC 8945 section 5.5).
//!
//! An update of a secondary forwards only where it is signed and a rule of `[[update.forward]]`
//! lets it through. Two cases:
//!
//! - A key that this server holds, whose record passed every check. The update goes without that
//!   record, signed by `primary_key`, and the reply must check against that request. The answer
//!   is written here with the code of the primary, and the one exit signs it with the key of the
//!   client.
//! - A key that this server does not hold. The update goes as it came, with a new ID, and the reply
//!   goes back as it came with the ID of the client, which checks it.
//!
//! The gates run in this order: the apex of a secondary that is on, `query_from`, the transport,
//! the rule, no name that reads the header, and the version of the OPT record. A sender that a gate
//! stops gets the answer of today: the path of the applier for an unsigned or a held update, and
//! BADKEY for a foreign one. Then the admission, in order: the walk client of the revision, then one
//! step under the lock of the book, in which a resend of a client whose update is in flight gets no
//! answer, a copy is turned away, and the update takes a permit of the cap of
//! [`book::MAX_FORWARDS`] and its place in the book. Then the charge of the table of strangers, and
//! a place of the socket budget. No answer within the deadline of the query is SERVFAIL.
//!
//! A secondary at a name that this server served signed before forwards no update, because it gives
//! no answer that says so. The two checks below hold that rule too.
//!
//! A secondary whose primaries are encrypted, over TLS or QUIC alone, forwards no update: a forward
//! over plain DNS would send in clear text what the zone keeps encrypted. Its updates take the
//! path of a zone with no forward, until a forward over TLS or QUIC comes. Two checks hold it. The
//! gates read the mark of the primaries ([`forward_primaries`]), so a fresh update of such a zone
//! never goes. A forward in flight when a revision makes its zone encrypted reads the settings that
//! the pipeline serves before each primary and before each poll of each send and each write
//! ([`still_plain`]), so it sends nothing more once the pipeline takes that revision. What stays:
//! that gate fails when the pipeline takes the revision, inside its commit, a little later than
//! the cell of the channel turn in the applier, which moves before the commit. And one send or one
//! write that passed its gate before the switch can still go, as for the tries of a copy.

use std::net::SocketAddr;
use std::sync::Arc;

use dns_proto::tsig as wire_tsig;
use dns_proto::{Class, Edns, Header, Opcode, Rcode, Update, UpdateReply, header_free};
use metrics::counter;
use resolver::{Delivery, ForwardFailed, ForwardRequest, ForwardWay, Forwarded};
use tadoru_core::Transport;
use tadoru_core::address::is_global;
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::Instant;
use zone::{Origin, Requester};

use super::book::{Admitting, Booked, Entry, Forwards, NotAdmitted, Step};
use super::{Logged, Pending, UpdateAnswer, UpdateResult, Verdict};
use crate::policy::Policy;
use crate::{DnsService, QueryContext, Response, Streamed, stop, stranger, telemetry, tsig};

/// The outcomes of `dns_update_forwards_total`.
pub(crate) const ANSWERED: &str = "answered";
pub(crate) const UNKNOWN: &str = "unknown";
pub(crate) const UNSENT: &str = "unsent";
pub(crate) const FULL: &str = "full";
pub(crate) const DUPLICATE: &str = "duplicate";
pub(crate) const LOOPED: &str = "looped";

/// One count of `dns_update_forwards_total`.
pub(crate) fn count_outcome(outcome: &'static str) {
    counter!(telemetry::UPDATE_FORWARDS, "outcome" => outcome).increment(1);
}

/// What the gates make of an update.
#[derive(Clone)]
pub(crate) enum Gate {
    /// No forward: the path of today, the applier's.
    Today,
    /// A foreign update that does not forward: its BADKEY.
    Refused,
    /// A held update that a rule lets through and that cannot go: SERVFAIL, signed.
    Failed,
    /// The forward.
    Go(Box<Plan>),
}

/// A forward that passed every gate.
#[derive(Clone)]
pub(crate) struct Plan {
    read: Update<'static>,
    primaries: Vec<SocketAddr>,
    request: ForwardRequest,
    way: ForwardWay,
    entry: Entry,
    held: bool,
}

/// The row, the permits and the place in the book of one forward in flight. Where the future of
/// the query drops, the guard writes the row with SERVFAIL and counts the update, by whether it may
/// have reached a primary, since it can still apply there.
struct Flight {
    pending: Option<Pending>,
    delivery: Arc<Delivery>,
    /// Whether the update is foreign, so its end counts its TSIG outcome.
    foreign: bool,
    _permit: OwnedSemaphorePermit,
    _booked: Booked,
}

impl Flight {
    /// The row of the arrival, for the query path to write with its answer, and the count of the
    /// TSIG outcome of a foreign update. The guard then writes nothing.
    fn finish(&mut self) -> Logged {
        if self.pending.is_some() {
            self.count_tsig();
        }
        Logged::Asked(self.pending.take().and_then(Pending::into_row))
    }

    /// The TSIG outcome of a foreign update, by whether it may have reached a primary: `forwarded`,
    /// or the `badkey` of an update that went nowhere.
    fn count_tsig(&self) {
        if self.foreign {
            tsig::count(match self.delivery.maybe_sent() {
                true => tsig::FORWARDED,
                false => tsig::BADKEY,
            });
        }
    }
}

impl Drop for Flight {
    fn drop(&mut self) {
        if let Some(pending) = self.pending.take() {
            let sent = self.delivery.maybe_sent();
            self.count_tsig();
            pending.record(failed(sent));
            count_outcome(if sent { UNKNOWN } else { UNSENT });
        }
    }
}

/// SERVFAIL, counted `forwarded` where the update may have reached a primary, and `failed` where
/// it did not.
fn failed(sent: bool) -> UpdateAnswer {
    UpdateAnswer {
        rcode: Rcode::SERVFAIL,
        result: if sent {
            UpdateResult::Forwarded
        } else {
            UpdateResult::Failed
        },
        extended: None,
    }
}

impl DnsService {
    /// The branch of opcode 5: the forward of a signed update of a secondary where a rule lets it
    /// through, and else the path of the applier. `wire` is the update as it came, and `query` the
    /// view of the TSIG step.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn updated(
        &self,
        wire: &[u8],
        query: &[u8],
        verdict: &tsig::Verdict,
        ctx: &QueryContext,
        policy: &Policy,
        (clock, deadline): (&stop::Clock, Instant),
        out: &mut Vec<u8>,
    ) -> Streamed {
        #[cfg(test)]
        hooks::wait(&hooks::AFTER_STEP).await;
        let forwards = &self.inner.forwards;
        #[cfg(test)]
        forwards.holds.hold(hooks::Point::AfterStep, wire);
        // A held update met the gates at its TSIG step, and keeps what they made of it. Every
        // other update meets them here.
        let gate = match verdict {
            tsig::Verdict::Signed {
                decided: Some(decided),
                ..
            } => decided.gate(),
            // A held update whose record did not read at the step, which a check that passed never
            // gives.
            tsig::Verdict::Signed {
                signed,
                keys,
                decided: None,
            } => {
                let signer = Signer::Held {
                    name: signed.key().name(),
                    entry: None,
                };
                gates(forwards, (wire, query), signer, keys, ctx, policy)
            }
            tsig::Verdict::Foreign(foreign) => {
                let signer = Signer::Foreign {
                    claimed: &foreign.claimed,
                };
                gates(forwards, (wire, query), signer, &foreign.keys, ctx, policy)
            }
            tsig::Verdict::Unsigned | tsig::Verdict::Refused(_) => Gate::Today,
        };
        match gate {
            Gate::Today => {
                self.applied(query, ctx, policy, (clock, deadline), out)
                    .await
            }
            Gate::Refused => self.foreign_refused(wire, verdict, ctx, policy, false, out),
            Gate::Failed => {
                count_outcome(UNSENT);
                self.held_failed(query, ctx, policy, false, out)
            }
            // Boxed, so the future of every other query keeps its size.
            Gate::Go(plan) => {
                Box::pin(self.forwarded(*plan, (wire, query), verdict, ctx, policy, deadline, out))
                    .await
            }
        }
    }

    /// The path of the applier: the read, the verdict and the ask, then the answer.
    async fn applied(
        &self,
        query: &[u8],
        ctx: &QueryContext,
        policy: &Policy,
        (clock, deadline): (&stop::Clock, Instant),
        out: &mut Vec<u8>,
    ) -> Streamed {
        let (read, mut verdict, asking) = self.update_judged(query, ctx, policy, clock);
        // Whether the command applier counts the update, which it does where the deadline
        // passed while it held the request (`update::Pending`).
        let mut counted_later = false;
        // The row of an update that entered the ask is the row of its arrival.
        let mut logged = Logged::NotAsked;
        if let Some(asking) = asking {
            let asked = asking.ask(ctx.transport(), deadline).await;
            verdict = Verdict::Applied(asked.answer);
            counted_later = asked.counted_later;
            logged = Logged::Asked(asked.row);
        }
        let done = (verdict, counted_later, logged, false);
        self.update_written(query, &read, done, ctx, policy, out)
    }

    /// The BADKEY of a foreign update that does not forward, as the TSIG step wrote it before the
    /// forward: the same octets, size rule, table of strangers, row and counts. `charged` says
    /// whether the table of strangers charged it already, which it then does not charge again.
    fn foreign_refused(
        &self,
        wire: &[u8],
        verdict: &tsig::Verdict,
        ctx: &QueryContext,
        policy: &Policy,
        charged: bool,
        out: &mut Vec<u8>,
    ) -> Streamed {
        let tsig::Verdict::Foreign(foreign) = verdict else {
            return Streamed::Once(Response::Drop);
        };
        self.inner
            .tsig
            .lines
            .note(&foreign.refusal, &foreign.keys, ctx);
        // The writer of a refusal charges a client outside the recursion list. A charged update
        // reads as inside it, so it pays once.
        let uncharged = policy.settings.resolves_for(ctx) || charged;
        Streamed::Once(self.tsig_refused(wire, &foreign.refusal, ctx, policy, uncharged, out))
    }

    /// The SERVFAIL of a held update that goes nowhere, signed by the one exit. `charged` says
    /// whether the table of strangers charged it already.
    fn held_failed(
        &self,
        query: &[u8],
        ctx: &QueryContext,
        policy: &Policy,
        charged: bool,
        out: &mut Vec<u8>,
    ) -> Streamed {
        self.inner
            .meters
            .now()
            .count_query(ctx.transport(), Opcode::UPDATE);
        let read = Update::parse(query).ok();
        let done = (
            Verdict::Applied(UpdateAnswer::failed()),
            false,
            Logged::NotAsked,
            charged,
        );
        self.update_written(query, &read, done, ctx, policy, out)
    }

    /// The answer of an update that passed the gates and stops in the admission: SERVFAIL held,
    /// BADKEY foreign.
    #[allow(clippy::too_many_arguments)]
    fn turned_away(
        &self,
        outcome: &'static str,
        plan: &Plan,
        (wire, query): (&[u8], &[u8]),
        verdict: &tsig::Verdict,
        ctx: &QueryContext,
        policy: &Policy,
        charged: bool,
        out: &mut Vec<u8>,
    ) -> Streamed {
        count_outcome(outcome);
        match plan.held {
            true => self.held_failed(query, ctx, policy, charged, out),
            false => self.foreign_refused(wire, verdict, ctx, policy, charged, out),
        }
    }

    /// The admission of a forward, the forward, and its answer.
    #[allow(clippy::too_many_arguments)]
    async fn forwarded(
        &self,
        plan: Plan,
        (wire, query): (&[u8], &[u8]),
        verdict: &tsig::Verdict,
        ctx: &QueryContext,
        policy: &Policy,
        deadline: Instant,
        out: &mut Vec<u8>,
    ) -> Streamed {
        #[cfg(test)]
        hooks::wait(&hooks::AFTER_GATES).await;
        let forwards = &self.inner.forwards;
        let client = ctx.client_ip();
        let id = Header::parse(wire).map_or(0, |header| header.id);
        let parts = (wire, query);
        let admitting: Option<&Admitting> = match verdict {
            tsig::Verdict::Signed {
                decided: Some(decided),
                ..
            } => decided.admitting(),
            _ => None,
        };
        let Some(walk) = policy.settings.stub_base() else {
            return self.turned_away(UNSENT, &plan, parts, verdict, ctx, policy, false, out);
        };
        let (permit, booked) = match forwards.admit(plan.entry.clone(), admitting) {
            Ok(admitted) => admitted,
            // A resend gets no answer. A foreign one went nowhere, so its TSIG outcome is the
            // BADKEY that it did not get.
            Err(NotAdmitted::Resend) => {
                count_outcome(DUPLICATE);
                if !plan.held {
                    tsig::count(tsig::BADKEY);
                }
                return Streamed::Once(Response::Drop);
            }
            Err(NotAdmitted::Copy) => {
                return self.turned_away(LOOPED, &plan, parts, verdict, ctx, policy, false, out);
            }
            Err(NotAdmitted::Full) => {
                return self.turned_away(FULL, &plan, parts, verdict, ctx, policy, false, out);
            }
        };
        if ctx.transport().is_datagram()
            && !policy.settings.resolves_for(ctx)
            && let Err(over) =
                self.charge_stranger(client, &policy.settings.rates, std::time::Instant::now())
        {
            stranger::note_dropped(&over);
            count_outcome(UNSENT);
            if !plan.held {
                tsig::count(tsig::BADKEY);
            }
            out.clear();
            return Streamed::Once(Response::Drop);
        }
        let upstream = walk.client();
        let Ok(reservation) = upstream.reserve_socket() else {
            return self.turned_away(UNSENT, &plan, parts, verdict, ctx, policy, true, out);
        };
        self.inner
            .meters
            .now()
            .count_query(ctx.transport(), Opcode::UPDATE);
        let delivery = Arc::new(Delivery::new());
        let pending = Pending::forwarded(
            self.inner.queries.clone(),
            &plan.read,
            ctx,
            &policy.settings,
        );
        let mut flight = Flight {
            pending: Some(pending),
            delivery: Arc::clone(&delivery),
            foreign: !plan.held,
            _permit: permit,
            _booked: booked,
        };
        let local = |address: SocketAddr, way: ForwardWay| forwards.is_listener(address, way);
        let Plan {
            read,
            primaries,
            request,
            way,
            ..
        } = plan;
        // The gate of the channel of the zone, against the settings in force at each send.
        let (serving, apex) = (Arc::clone(&self.inner.policy), read.zone().name.clone());
        let plain = move || still_plain(&serving, &apex);
        #[cfg(test)]
        {
            hooks::wait(&hooks::BEFORE_FORWARD).await;
            hooks::wait(&hooks::BEFORE_FORWARD).await;
        }
        let done = tokio::time::timeout_at(
            deadline,
            upstream.forward_update(
                reservation,
                &primaries,
                request,
                way,
                deadline,
                &delivery,
                (&local, &plain),
            ),
        )
        .await;
        let logged = flight.finish();
        let zone = read.zone().name.to_string();
        let (rcode, outcome, result) = match done {
            Ok(Ok(Forwarded::Held {
                rcode,
                truncated: false,
                ..
            })) => {
                // A code past four bits needs the OPT record of the client.
                let rcode = match rcode.value() > 15 && read.edns().is_none() {
                    true => Rcode::SERVFAIL,
                    false => rcode,
                };
                (rcode, ANSWERED, UpdateResult::Forwarded)
            }
            Ok(Ok(Forwarded::Foreign { reply, .. })) if relayable(&reply, query, &read, ctx) => {
                count_outcome(ANSWERED);
                return self.relayed(reply, id, logged, ctx, out);
            }
            Ok(Ok(Forwarded::Foreign { .. })) => {
                note(&zone, "the reply does not fit the datagram of the client");
                (Rcode::SERVFAIL, UNKNOWN, UpdateResult::Forwarded)
            }
            Ok(Ok(Forwarded::Held {
                truncated: true, ..
            })) => {
                note(&zone, "the reply of the primary set TC");
                (Rcode::SERVFAIL, UNKNOWN, UpdateResult::Forwarded)
            }
            Ok(Err(ForwardFailed::Unsent(reason))) => {
                note(&zone, reason);
                (Rcode::SERVFAIL, UNSENT, UpdateResult::Failed)
            }
            Ok(Err(ForwardFailed::Unknown { reason, .. })) => {
                note(&zone, reason);
                (Rcode::SERVFAIL, UNKNOWN, UpdateResult::Forwarded)
            }
            Err(_) => {
                note(&zone, "no reply by the deadline");
                match delivery.maybe_sent() {
                    true => (Rcode::SERVFAIL, UNKNOWN, UpdateResult::Forwarded),
                    false => (Rcode::SERVFAIL, UNSENT, UpdateResult::Failed),
                }
            }
        };
        count_outcome(outcome);
        let answer = UpdateAnswer {
            rcode,
            result,
            extended: None,
        };
        let done = (Verdict::Applied(answer), false, logged, true);
        self.update_written(query, &Some(read), done, ctx, policy, out)
    }

    /// The reply of a primary to a foreign update, with the ID of the client, its row and its
    /// counts.
    fn relayed(
        &self,
        mut reply: Vec<u8>,
        id: u16,
        logged: Logged,
        ctx: &QueryContext,
        out: &mut Vec<u8>,
    ) -> Streamed {
        if let Some(octets) = reply.get_mut(..2) {
            octets.copy_from_slice(&id.to_be_bytes());
        }
        out.clear();
        out.extend_from_slice(&reply);
        if let (Some(log), Logged::Asked(Some(row))) = (&self.inner.queries, logged) {
            log.record(super::with_answer_of(row, ctx, out));
        }
        counter!(telemetry::UPDATES, "result" => UpdateResult::Forwarded.label()).increment(1);
        // The full code, with the upper bits of the OPT record, as the reply reads on its copy.
        let free = header_free(out);
        let rcode = Header::parse(out)
            .ok()
            .and_then(|header| UpdateReply::parse_counted(&free, &header).ok())
            .map_or(Rcode::SERVFAIL, |reply| reply.rcode());
        let meters = self.inner.meters.now();
        meters.count_response(ctx.transport(), rcode);
        meters.record_duration(ctx.transport(), ctx.received_at().elapsed());
        Streamed::Once(Response::Answered)
    }
}

/// The debug line of a forward that gave no answer of a primary.
fn note(zone: &str, reason: &str) {
    tracing::debug!(
        target: "pipeline",
        zone,
        reason,
        "forwarded an update, and no primary gave an answer"
    );
}

/// Whether the foreign reply `reply` goes to the client of `query` as it is: over a stream always,
/// and over UDP where it is no longer than the update and the UDP budget of the client and the
/// listener.
fn relayable(reply: &[u8], query: &[u8], read: &Update<'_>, ctx: &QueryContext) -> bool {
    if !ctx.transport().is_datagram() {
        return true;
    }
    let budget = read
        .edns()
        .map_or(usize::from(Edns::MIN_PAYLOAD_SIZE), |edns| {
            usize::from(edns.effective_payload_size(ctx.max_udp_payload()))
        });
    reply.len() <= query.len().min(budget)
}

/// What the gates made of a held update at its TSIG step, kept through its check, so the path of
/// the update takes it as it is.
pub(crate) enum Decided {
    /// The forward: the place of the update in the book of admissions, and its plan.
    Go {
        admitting: Admitting,
        plan: Box<Plan>,
    },
    /// No forward: the answer of today, or SERVFAIL.
    Stop(Gate),
}

impl Decided {
    /// What `gate` made of an update whose record passed every check in `step`. A forward enters
    /// the book of admissions in that step, and no other decision does.
    pub(crate) fn new(step: &mut Step<'_>, gate: Gate) -> Self {
        match gate {
            Gate::Go(plan) => Self::Go {
                admitting: step.publish(plan.entry.clone()),
                plan,
            },
            other => Self::Stop(other),
        }
    }

    /// The decision, for the path of the update.
    fn gate(&self) -> Gate {
        match self {
            Self::Go { plan, .. } => Gate::Go(plan.clone()),
            Self::Stop(gate) => gate.clone(),
        }
    }

    /// The place of a forward in the book of admissions.
    fn admitting(&self) -> Option<&Admitting> {
        match self {
            Self::Go { admitting, .. } => Some(admitting),
            Self::Stop(_) => None,
        }
    }
}

/// What the gates make of `wire`, an update signed by a key that `keys` holds, from the client
/// `entry`, as a held update, or `None` where its record names no key of `keys`. The TSIG step
/// asks it before its check, outside the lock of the book, and keeps it where the record then
/// passes: the signer is the key that the record names, and the update goes without that record.
pub(crate) fn gate_of_held(
    forwards: &Forwards,
    wire: &[u8],
    keys: &tadoru_core::TsigKeys,
    (ctx, policy): (&QueryContext, &Policy),
    entry: Entry,
) -> Option<Gate> {
    let found = wire_tsig::find(wire).ok()??;
    let name = found.record().name().clone().into_owned();
    keys.get(&name)?;
    let view = wire_tsig::without(&found);
    let signer = Signer::Held {
        name: &name,
        entry: Some(entry),
    };
    Some(gates(forwards, (wire, &view), signer, keys, ctx, policy))
}

/// The signer of an update, for the gates: a key that this server holds, by its name, with the
/// client of the update where the step knows it, or a key that it does not hold, by the name that
/// the record claims.
enum Signer<'a> {
    Held {
        name: &'a dns_proto::Name<'static>,
        entry: Option<Entry>,
    },
    Foreign {
        claimed: &'a dns_proto::Name<'static>,
    },
}

/// The gates of 3.3, in order.
/// `wire` is the update as it came, and `query` the update without the record of a held key.
fn gates(
    forwards: &Forwards,
    (wire, query): (&[u8], &[u8]),
    signer: Signer<'_>,
    keys: &tadoru_core::TsigKeys,
    ctx: &QueryContext,
    policy: &Policy,
) -> Gate {
    let held = matches!(signer, Signer::Held { .. });
    let no = || match held {
        true => Gate::Today,
        false => Gate::Refused,
    };
    // 1. The apex of a secondary that is on.
    let Ok(read) = Update::parse(query) else {
        return no();
    };
    let section = read.zone();
    let zones = &policy.settings.zones;
    if section.qclass != Class::IN {
        return no();
    }
    let Some(zone) = zones.covering_in(&section.name, Origin::Operator) else {
        return no();
    };
    let Some(notifiers) = forward_primaries(zones, zone) else {
        return no();
    };
    if zone.apex() != &section.name {
        return no();
    }
    // 2. `query_from`.
    let client = ctx.client_ip().to_canonical();
    if !super::in_query_from(zone, &policy.settings.zone_query_from, client) {
        return no();
    }
    // 3. The transport. Over UDP at a global listener, any source inside a range of `from` can be
    // forged, and so can a client that a relay claims.
    let transport = ctx.transport();
    if transport.is_http() {
        return no();
    }
    if !held
        && transport == Transport::Udp
        && (is_global(ctx.arrived_on().ip()) || ctx.relayed_datagram())
    {
        return no();
    }
    // 4. The rule.
    let Some(rules) = zone.overrides().update_forward() else {
        return no();
    };
    let allowed = match &signer {
        Signer::Held { name, .. } => {
            let requester = Requester::new(client).with_key((*name).clone());
            rules.forwards_held(&requester)
        }
        Signer::Foreign { claimed } => {
            rules.forwards_foreign(client, claimed) && foreign_mac_fits(wire)
        }
    };
    if !allowed {
        return no();
    }
    // 5. No name reads the header, on the update as it came and on the view.
    if !header_free_reads(wire, &read) || !header_free_reads(query, &read) {
        return match held {
            true => Gate::Failed,
            false => Gate::Refused,
        };
    }
    // 6. The version of the OPT record.
    if read
        .edns()
        .is_some_and(|edns| edns.version > Edns::SUPPORTED_VERSION)
    {
        return no();
    }
    let request = match &signer {
        Signer::Held { .. } => {
            let Some(name) = notifiers.key() else {
                return Gate::Today;
            };
            let Some(key) = keys.get(name) else {
                return Gate::Failed;
            };
            ForwardRequest::Held {
                update: query.to_vec(),
                key: Arc::clone(key),
            }
        }
        Signer::Foreign { claimed } => ForwardRequest::Foreign {
            update: wire.to_vec(),
            claimed: (*claimed).clone(),
        },
    };
    // The client of the update, by its endpoint, its signer and its ID, and the identity of the
    // update, which the TSIG step gives for a held update.
    let entry = match signer {
        Signer::Held {
            entry: Some(entry), ..
        } => entry,
        Signer::Held { name, entry: None } => forwards.entry(query, ctx, name),
        Signer::Foreign { .. } => match forwards.entry_of_signed(wire, ctx) {
            Some(entry) => entry,
            None => return no(),
        },
    };
    let way = match transport {
        Transport::Udp => ForwardWay::Udp,
        _ => ForwardWay::Tcp,
    };
    Gate::Go(Box::new(Plan {
        entry,
        read: read.into_owned(),
        primaries: notifiers.primaries().to_vec(),
        request,
        way,
        held,
    }))
}

/// The primaries of a secondary that a forward of its updates goes to, with the key that signs a
/// held update, or `None` where the zone forwards no update to them: also where they are encrypted,
/// as no update goes to them over plain DNS. A secondary at a name that `zones` withholds forwards
/// none either: this server signed the name before, so no answer of it says that a change was made.
/// A secondary that is stopped for any other reason forwards. Every gate of the forward reads the
/// primaries here alone.
fn forward_primaries<'z>(zones: &zone::Zones, zone: &'z zone::Zone) -> Option<&'z zone::Notifiers> {
    zone.overrides()
        .notifiers()
        .filter(|notifiers| !notifiers.encrypted() && !zones.withholds(zone.apex()))
}

/// Whether the settings that the pipeline serves now still forward the updates of the secondary at
/// `apex` over plain DNS: the zone of an operator at the apex, with primaries that are not
/// encrypted, at a name that is not withheld. The gate of each send of a forward in flight.
fn still_plain(policy: &arc_swap::ArcSwap<Policy>, apex: &dns_proto::Name<'_>) -> bool {
    let policy = policy.load();
    let zones = &policy.settings.zones;
    zones
        .covering_in(apex, Origin::Operator)
        .filter(|zone| zone.apex() == apex)
        .and_then(|zone| forward_primaries(zones, zone))
        .is_some()
}

/// Whether the MAC of the foreign update `wire` is a MAC that a primary may take: 10 octets at
/// least, and within the bounds of its algorithm where this build knows it.
fn foreign_mac_fits(wire: &[u8]) -> bool {
    match wire_tsig::find(wire) {
        Ok(Some(found)) => {
            let record = found.record();
            resolver::signed_mac_fits(record.algorithm(), record.mac().len())
        }
        _ => false,
    }
}

/// Whether `message` reads on its copy of [`header_free`] with the counts of its real header, its
/// TSIG record too, with the zone of `read` octet for octet.
fn header_free_reads(message: &[u8], read: &Update<'_>) -> bool {
    let Ok(header) = Header::parse(message) else {
        return false;
    };
    let free = header_free(message);
    let Ok(copy) = Update::parse_counted(&free, &header) else {
        return false;
    };
    copy.zone().name.eq_exact(&read.zone().name)
        && UpdateReply::parse_counted(&free, &header).is_ok()
        && wire_tsig::find_counted(&free, &header).is_ok()
}

/// The holds of a test: a barrier after the TSIG step and one after the gates, each of the thread
/// of the test, where it set one, and the holds in the TSIG step of one service.
#[cfg(test)]
pub(crate) mod hooks {
    use std::cell::RefCell;
    use std::sync::Arc;

    use tokio::sync::Barrier;

    thread_local! {
        pub(crate) static AFTER_STEP: RefCell<Option<Arc<Barrier>>> = const { RefCell::new(None) };
        pub(crate) static AFTER_GATES: RefCell<Option<Arc<Barrier>>> = const { RefCell::new(None) };
        /// Met twice right before the forward goes to the client: the test hears that the forward
        /// arrived, makes its change, and lets it go.
        pub(crate) static BEFORE_FORWARD: RefCell<Option<Arc<Barrier>>> = const { RefCell::new(None) };
    }

    pub(super) async fn wait(at: &'static std::thread::LocalKey<RefCell<Option<Arc<Barrier>>>>) {
        let barrier = at.with(|held| held.borrow().clone());
        if let Some(barrier) = barrier {
            barrier.wait().await;
        }
    }

    /// A point of a signed update where a test can hold it: before its check, in the step of its
    /// check and its place in the book of admissions under the lock of the book, or at the start
    /// of the path of an update.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Point {
        BeforeJudge,
        InStep,
        AfterStep,
    }

    /// The longest wait of a hold for its test, so a test that fails never leaves a task waiting.
    const WAIT: std::time::Duration = std::time::Duration::from_secs(10);

    /// One hold: the first update with the ID `id` at `at` tells the test at `arrived`, then waits
    /// for `release` to send or to drop.
    struct Hold {
        id: u16,
        at: Point,
        arrived: std::sync::mpsc::SyncSender<()>,
        release: std::sync::mpsc::Receiver<()>,
    }

    /// The holds of the TSIG step that the tests of one service set, so two tests never share one.
    /// For a test on a runtime of many threads, since the step does not yield.
    #[derive(Default)]
    pub(crate) struct Holds(std::sync::Mutex<Vec<Hold>>);

    impl std::fmt::Debug for Holds {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("Holds")
        }
    }

    /// The side of the test of a hold: it meets the hold with [`Held::arrived`], and its drop
    /// releases the hold.
    pub(crate) struct Held {
        arrived: std::sync::mpsc::Receiver<()>,
        _release: std::sync::mpsc::SyncSender<()>,
    }

    impl Held {
        /// Whether the held update came to its point within [`WAIT`].
        pub(crate) fn arrived(&self) -> bool {
            self.arrived.recv_timeout(WAIT).is_ok()
        }
    }

    impl Holds {
        /// Hold the first update with the ID `id` at `at`.
        pub(crate) fn set(&self, at: Point, id: u16) -> Held {
            let (arrived, arrival) = std::sync::mpsc::sync_channel(1);
            let (release, released) = std::sync::mpsc::sync_channel(1);
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(Hold {
                    id,
                    at,
                    arrived,
                    release: released,
                });
            Held {
                arrived: arrival,
                _release: release,
            }
        }

        /// The hold at `at` of `query`, where a test set one for its ID: it tells the test, then
        /// waits for its release, [`WAIT`] at most.
        pub(crate) fn hold(&self, at: Point, query: &[u8]) {
            let Some(&[high, low]) = query.get(..2) else {
                return;
            };
            let id = u16::from_be_bytes([high, low]);
            let held = {
                let mut holds = self
                    .0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                holds
                    .iter()
                    .position(|hold| hold.id == id && hold.at == at)
                    .map(|place| holds.swap_remove(place))
            };
            if let Some(hold) = held {
                let _ = hold.arrived.send(());
                let _ = hold.release.recv_timeout(WAIT);
            }
        }
    }
}
