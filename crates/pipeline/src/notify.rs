//! The branch of opcode 4: a NOTIFY from a primary of a secondary zone (RFC 1996 sections 3.7 to
//! 4.7), read, judged and answered before the parse of a question.
//!
//! A service with no [`DnsService::with_notifies`] keeps the answer of every other opcode it does
//! not serve, NOTIMP. With it, a NOTIFY meets these checks, in this order, and the first that fails
//! decides:
//!
//! 1. The profile. A response, and a request whose header has AA clear, a code, or TC, RD, RA or Z
//!    set, gets no answer on any transport. So does a request whose OPT record carries the upper
//!    bits of a code. AD and CD are read as 0.
//! 2. The transport. DNS over TLS, HTTPS and QUIC get REFUSED, with Extended DNS Error 18 where the
//!    request carries an OPT record: a primary sends a NOTIFY over plain DNS. A datagram behind a
//!    PROXY header gets no answer, because anybody who forges the address of the load balancer
//!    chooses the client that the header names.
//! 3. The body. A message that does not read, or whose question is not one SOA of class IN, gets
//!    no answer over UDP and FORMERR over TCP.
//! 4. The zone and the sender. The name must be the apex of a secondary zone of the operator that
//!    is on, and the sender one of its primaries, by address and from any port, or an address
//!    inside the `notify_from` in force. Else no answer over UDP and REFUSED over TCP, whatever the
//!    verdict of the TSIG step. No zone, a primary, a stub and a zone of this build meet the same
//!    answer, so a stranger learns nothing.
//! 5. The signature, by the verdict of the TSIG step, which ran before this path. A NOTIFY that
//!    the step refused gets no answer over UDP where its refusal is unsigned (FORMERR, BADKEY,
//!    BADSIG): a forger can send one from any address inside the primaries or `notify_from`. A
//!    signed refusal (BADTIME, BADTRUNC) goes out over UDP, and every refusal over TCP. Over UDP a
//!    client outside the recursion list meets the table of strangers first. A NOTIFY that the step
//!    passed reads without its record and goes on. A refusal comes before BADVERS. A zone that
//!    names a TSIG key for its primaries then takes only a NOTIFY that the key signed: any other
//!    gets no answer over UDP and REFUSED over TCP, signed where another key signed it.
//! 6. The commit: the slot of the zone takes the NOTIFY, and the wake goes to the refresh. Where
//!    either cannot, the NOTIFY gets no answer, so the primary sends it again.
//! 7. The answer: NOERROR with QR and AA, the question copied, and an OPT record where the request
//!    had one, or BADVERS for a version of EDNS that this server does not speak. Over UDP an answer
//!    is never longer than its request, and one that does not fit is dropped, after the commit.
//!
//! The hint of a NOTIFY, the serial of the SOA in its answer section, never changes a record or a
//! timer. It only decides whether the zone needs a check: a NOTIFY with no hint, or with a serial
//! other than the one that the zone holds, sets the check. The check still goes to the primaries.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use dns_proto::notify::{NotifyError, Received};
use dns_proto::{
    Class, ExtendedError, Flags, Header, InfoCode, Message, MessageKind, Name, Opcode, Question,
    Rcode, RecordType, Serial,
};
use metrics::counter;
use tadoru_core::Revision;
use tokio::sync::watch;
use zone::{NotifySender, Zone, ZoneId, Zones};

use crate::policy::Policy;
use crate::{DnsService, QueryContext, Response, telemetry, tsig};

/// The NOTIFY mode of the fuzz target `pipeline`.
#[cfg(any(test, fuzzing))]
pub(crate) mod fuzzing;
#[cfg(test)]
mod tests;

/// The most slots that wait at once: two for each zone that a set holds. A slot is made only for a
/// secondary zone that a policy held, and a NOTIFY of a newer revision folds the slot of the older
/// revision of its zone into its own. The second slot of a zone is room for a reload that a take
/// has not met yet.
pub const MAX_SLOTS: usize = 2 * zone::MAX_ZONES;

/// How long the line `a primary notified a zone` stays at `debug` for a zone after it went out at
/// `info`.
const LOUD_EVERY: Duration = Duration::from_secs(60);

/// The slots of NOTIFY of the secondary zones and the wake of their refresh, as the query path
/// holds them. [`DnsService::with_notifies`] gives a clone to the service, and [`NotifyWake`] is
/// the other end.
#[derive(Clone)]
pub struct Notifies {
    shared: Arc<Mutex<Slots>>,
    wake: watch::Sender<u64>,
    /// When the line of each zone last went out at `info`.
    loud: Arc<Mutex<HashMap<ZoneId, Instant>>>,
    /// A test runs this between the first look at the wake and its send, under the lock.
    #[cfg(test)]
    between: Arc<Mutex<Option<Between>>>,
}

/// What a test runs inside a commit.
#[cfg(test)]
type Between = Box<dyn FnOnce() + Send>;

impl std::fmt::Debug for Notifies {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notifies").finish_non_exhaustive()
    }
}

/// The end of the refresh: the wake, and the take of every slot.
///
/// One `watch` of a counter carries the wake. It holds one value and no queue, so however many
/// NOTIFY arrive while the refresh is busy, the refresh sees one change, and no channel grows
/// without a bound. The refresh awaits [`NotifyWake::woken`], which marks the value seen, and then
/// calls [`NotifyWake::take`]. A NOTIFY that commits after the take sends a new value, so `woken`
/// fires again, and no slot waits without a wake. A NOTIFY that commits between the wake and the
/// take is in that take, and its own wake then leads to an empty take, which starts nothing.
///
/// What the refresh does with a [`Notified`]: it drops one whose apex is not the apex of the zone
/// that it follows, or whose revision is older than the generation of the zone that it follows:
/// the revision since which the zone has been a secondary at its apex. A slot of an older revision
/// within the same generation is kept, because a revision that changes nothing of the zone keeps
/// its generation. It asks [`Notified::sender`] first only where that address is still one of the
/// primaries of the zone, and else the primaries in their order.
pub struct NotifyWake {
    shared: Arc<Mutex<Slots>>,
    woken: watch::Receiver<u64>,
}

impl std::fmt::Debug for NotifyWake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotifyWake").finish_non_exhaustive()
    }
}

/// Every [`Notifies`] is gone, so no wake comes again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("every sender of the wake of NOTIFY is gone")]
pub struct WakeGone;

#[derive(Default)]
struct Slots {
    /// By the zone and the revision of the policy that committed the slot. At most [`MAX_SLOTS`].
    by_zone: HashMap<(ZoneId, Revision), Slot>,
    /// The count of every wake sent, the value of the watch.
    wakes: u64,
}

struct Slot {
    apex: Name<'static>,
    check: bool,
    sender: Option<SocketAddr>,
}

/// What the next check of one zone needs, as [`NotifyWake::take`] gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notified {
    zone: ZoneId,
    apex: Name<'static>,
    revision: Revision,
    check: bool,
    sender: Option<SocketAddr>,
}

impl Notified {
    /// The zone that the NOTIFY named, by its id.
    pub fn zone(&self) -> &ZoneId {
        &self.zone
    }

    /// The apex of the zone in the policy that committed the slot.
    pub fn apex(&self) -> &Name<'static> {
        &self.apex
    }

    /// The revision of the policy that committed the slot.
    pub fn revision(&self) -> Revision {
        self.revision
    }

    /// Whether the zone needs a check: a NOTIFY came with no hint, or with a serial other than the
    /// one that the zone held.
    pub fn check(&self) -> bool {
        self.check
    }

    /// The first primary whose NOTIFY set the check, to ask first. `None` where only a sender
    /// inside `notify_from` set it.
    pub fn sender(&self) -> Option<SocketAddr> {
        self.sender
    }
}

impl Notifies {
    /// The two ends, with no slot and no wake.
    pub fn new() -> (Self, NotifyWake) {
        let shared = Arc::new(Mutex::new(Slots::default()));
        let (wake, woken) = watch::channel(0);
        let notifies = Self {
            shared: Arc::clone(&shared),
            wake,
            loud: Arc::default(),
            #[cfg(test)]
            between: Arc::default(),
        };
        (notifies, NotifyWake { shared, woken })
    }

    /// Commit a NOTIFY of `zone`, a secondary of the policy of `revision` within `zones`, from
    /// `sender` with the hint `hint`: merge it into the slot of the zone, and send the wake.
    fn commit(
        &self,
        zones: &Zones,
        zone: &Zone,
        revision: Revision,
        hint: Option<Serial>,
        sender: NotifySender,
    ) -> Committed {
        let mut slots = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        // No refresh receives, so nothing merges. This keeps the map as it is once the refresh is
        // gone.
        if self.wake.is_closed() {
            return Committed::NoRefresh;
        }
        // An unloaded zone holds no serial, so any hint is new. A stopped copy holds the serial of
        // its copy, and an equal hint sets nothing there either.
        let held = zone.held_soa().map(|soa| soa.serial);
        let needs = hint.is_none() || hint != held;
        let key = (zone.id().clone(), revision);
        let folded = fold(&mut slots.by_zone, zone, revision);
        let primary = match sender {
            NotifySender::Primary(primary) => Some(primary),
            NotifySender::Inside | NotifySender::Stranger => None,
        };
        let mut first = false;
        if needs || folded.is_some() || slots.by_zone.contains_key(&key) {
            if !slots.by_zone.contains_key(&key)
                && slots.by_zone.len() >= MAX_SLOTS
                && !room(&mut slots.by_zone, zones, revision)
            {
                return Committed::Full;
            }
            let slot = slots.by_zone.entry(key).or_insert_with(|| Slot {
                apex: zone.apex().clone(),
                check: false,
                sender: None,
            });
            if let Some((check, sender)) = folded {
                slot.check |= check;
                slot.sender = slot.sender.or(sender);
            }
            first = needs && !slot.check;
            slot.check |= needs;
            if needs && slot.sender.is_none() {
                slot.sender = primary;
            }
        }
        #[cfg(test)]
        if let Some(between) = self
            .between
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            between();
        }
        slots.wakes = slots.wakes.wrapping_add(1);
        let wakes = slots.wakes;
        match self.wake.send(wakes) {
            Ok(()) => Committed::Done { first },
            Err(_) => Committed::NoRefresh,
        }
    }

    /// Whether the line of `zone` goes out at `info` now: once a minute for each zone at most. The
    /// map holds at most [`MAX_SLOTS`] zones, and past them the line stays at `debug`.
    fn loud(&self, zone: &ZoneId, now: Instant) -> bool {
        let mut loud = self.loud.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(last) = loud.get(zone)
            && now.saturating_duration_since(*last) < LOUD_EVERY
        {
            return false;
        }
        if !loud.contains_key(zone) && loud.len() >= MAX_SLOTS {
            loud.retain(|_, last| now.saturating_duration_since(*last) < LOUD_EVERY);
            if loud.len() >= MAX_SLOTS {
                return false;
            }
        }
        loud.insert(zone.clone(), now);
        true
    }

    /// Run `between` once, at the next commit, between the first look at the wake and its send.
    #[cfg(test)]
    pub(crate) fn run_between(&self, between: impl FnOnce() + Send + 'static) {
        *self.between.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(between));
    }
}

/// Take out of `slots` each slot of the zone of `zone` from a revision older than `revision`. Give
/// back what those at the apex of `zone` held: whether one set the check, and its sender where a
/// primary of `zone` is at its host, as that primary: a NOTIFY names the host, whatever its port.
/// A slot of another apex is of another life of the id, and goes.
fn fold(
    slots: &mut HashMap<(ZoneId, Revision), Slot>,
    zone: &Zone,
    revision: Revision,
) -> Option<(bool, Option<SocketAddr>)> {
    let older: Vec<(ZoneId, Revision)> = slots
        .keys()
        .filter(|(id, at)| id == zone.id() && *at < revision)
        .cloned()
        .collect();
    let mut folded = None;
    for key in older {
        let Some(slot) = slots.remove(&key) else {
            continue;
        };
        if !same_apex(&slot.apex, zone.apex()) {
            continue;
        }
        let sender = slot.sender.and_then(|sender| {
            match zone.overrides().notifiers()?.sender(sender, &[]) {
                NotifySender::Primary(primary) => Some(primary),
                NotifySender::Inside | NotifySender::Stranger => None,
            }
        });
        let (check, kept) = folded.get_or_insert((false, None));
        *check |= slot.check;
        *kept = kept.or(sender);
    }
    folded
}

/// Make room in a full `slots` for a NOTIFY of the policy of `revision` within `zones`: take out
/// every slot of an older revision whose zone that set does not hold as a secondary at the same
/// apex. A NOTIFY of an older policy so never takes out a newer slot. `false` where no room came.
fn room(slots: &mut HashMap<(ZoneId, Revision), Slot>, zones: &Zones, revision: Revision) -> bool {
    slots.retain(|(id, at), slot| {
        *at >= revision
            || zones.at_apex(&slot.apex).is_some_and(|zone| {
                zone.id() == id && zone.enabled() && zone.overrides().notifiers().is_some()
            })
    });
    slots.len() < MAX_SLOTS
}

fn same_apex(one: &Name<'_>, other: &Name<'_>) -> bool {
    one.wire().eq_ignore_ascii_case(other.wire())
}

/// What a commit did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Committed {
    /// The slot took the NOTIFY and the wake went. `first` where it set a check that was clear.
    Done { first: bool },
    /// No refresh receives the wake.
    NoRefresh,
    /// The slots are full.
    Full,
}

impl NotifyWake {
    /// Wait for the next wake. `Err` once every [`Notifies`] is gone.
    pub async fn woken(&mut self) -> Result<(), WakeGone> {
        self.woken.changed().await.map_err(|_| WakeGone)
    }

    /// Every slot, taken whole under the lock, which leaves none. In the order of the zone and the
    /// revision.
    pub fn take(&self) -> Vec<Notified> {
        let taken = std::mem::take(
            &mut self
                .shared
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .by_zone,
        );
        let mut taken: Vec<Notified> = taken
            .into_iter()
            .map(|((zone, revision), slot)| Notified {
                zone,
                apex: slot.apex,
                revision,
                check: slot.check,
                sender: slot.sender,
            })
            .collect();
        taken.sort_by(|one, other| (&one.zone, one.revision).cmp(&(&other.zone, other.revision)));
        taken
    }

    /// How many slots wait now.
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_zone
            .len()
    }

    /// Whether a wake waits that [`NotifyWake::woken`] has not seen: 0 or 1.
    #[cfg(any(test, fuzzing, all(debug_assertions, feature = "test-support")))]
    pub fn pending(&self) -> usize {
        usize::from(self.woken.has_changed().unwrap_or(false))
    }
}

impl DnsService {
    /// This service with the slots and the wake of NOTIFY of `notifies`, so a NOTIFY to a
    /// secondary zone is answered. Without it, a NOTIFY gets NOTIMP.
    #[must_use]
    pub fn with_notifies(mut self, notifies: Notifies) -> Self {
        Arc::make_mut(&mut self.inner).notifies = Some(notifies);
        self
    }

    /// The branch of opcode 4, in the order of the module documentation.
    pub(crate) fn notified(
        &self,
        query: &[u8],
        verdict: &tsig::Verdict,
        ctx: &QueryContext,
        policy: &Policy,
        notifies: &Notifies,
        out: &mut Vec<u8>,
    ) -> Response {
        out.clear();
        let transport = ctx.transport();
        let meters = self.inner.meters.now();
        // 1. The profile, from the header and then from the code of the OPT record.
        let read = match outside_profile(query) {
            true => Err(NotifyError::Profile),
            false => Received::read(query),
        };
        if let Err(NotifyError::NotARequest | NotifyError::Profile) = read {
            meters.count_malformed(transport);
            received(RESULT_MALFORMED);
            return Response::Drop;
        }
        let read = match read {
            Ok(read) => {
                meters.count_query(transport, Opcode::NOTIFY);
                Ok(read)
            }
            Err(error) => {
                meters.count_malformed(transport);
                Err(error)
            }
        };
        // 2. The transport.
        if transport.is_encrypted() {
            refused_line(read.as_ref().ok(), ctx, "an encrypted transport");
            counter!(telemetry::REFUSED, "reason" => telemetry::REFUSED_NOTIFY).increment(1);
            received(RESULT_REFUSED);
            return self.notify_answered(
                query,
                read.as_ref().ok(),
                Rcode::REFUSED,
                ctx,
                policy,
                out,
            );
        }
        if ctx.relayed_datagram() {
            refused_line(read.as_ref().ok(), ctx, "a datagram behind a PROXY header");
            counter!(telemetry::REFUSED, "reason" => telemetry::REFUSED_PROXY_DATAGRAM)
                .increment(1);
            received(RESULT_REFUSED);
            return Response::Drop;
        }
        // 3. The body and the question.
        let Ok(read) = read else {
            received(RESULT_MALFORMED);
            return match transport.is_datagram() {
                true => Response::Drop,
                false => self.notify_answered(query, None, Rcode::FORMERR, ctx, policy, out),
            };
        };
        // 4. The zone and the sender.
        let zones = &policy.settings.zones;
        let found = zones.at_apex(read.apex()).filter(|zone| zone.enabled());
        // A client that a proxy names has no scope id, so it is never a link-local primary.
        let from = match ctx.client_address() {
            Some(claimed) => SocketAddr::new(claimed, 0),
            None => ctx.client().socket(),
        };
        let judged = found.and_then(|zone| {
            let notifiers = zone.overrides().notifiers()?;
            match notifiers.sender(from, &policy.settings.zone_notify_from) {
                NotifySender::Stranger => None,
                sender => Some((zone, sender)),
            }
        });
        let Some((zone, sender)) = judged else {
            refused_line(
                Some(&read),
                ctx,
                "no secondary there takes NOTIFY from this sender",
            );
            counter!(telemetry::REFUSED, "reason" => telemetry::REFUSED_NOTIFY).increment(1);
            received(RESULT_REFUSED);
            return match transport.is_datagram() {
                true => Response::Drop,
                false => self.notify_answered(query, Some(&read), Rcode::REFUSED, ctx, policy, out),
            };
        };
        // 5. The signature, by the verdict of the TSIG step.
        if let tsig::Verdict::Refused(refusal) = verdict {
            refused_line(Some(&read), ctx, "a TSIG error");
            received(RESULT_REFUSED);
            if transport.is_datagram() && !refusal.is_signed() {
                return Response::Drop;
            }
            let recursion = policy.settings.resolves_for(ctx);
            return self.tsig_refused(query, refusal, ctx, policy, recursion, out);
        }
        // A record that the step read as no record at all, because the records of the message do
        // not walk, which the read of the body refuses first in practice.
        if read.signed() {
            refused_line(Some(&read), ctx, "a TSIG error");
            received(RESULT_REFUSED);
            return self.notify_answered(query, Some(&read), Rcode::FORMERR, ctx, policy, out);
        }
        // A zone that names a key for its primaries takes a NOTIFY only where that key signed it:
        // an unsigned request, and one of another key that passed, are refused as a stranger is.
        // A key that the set does not hold signs nothing that passes, so the zone takes none.
        if let Some(key) = zone.overrides().notifiers().and_then(zone::Notifiers::key)
            && ctx.signed_by() != Some(key)
        {
            refused_line(
                Some(&read),
                ctx,
                "not signed by the key of the zone's primaries",
            );
            counter!(telemetry::REFUSED, "reason" => telemetry::REFUSED_NOTIFY).increment(1);
            received(RESULT_REFUSED);
            return match transport.is_datagram() {
                true => Response::Drop,
                false => self.notify_answered(query, Some(&read), Rcode::REFUSED, ctx, policy, out),
            };
        }
        // 6. The commit.
        let first = match notifies.commit(zones, zone, policy.revision, read.serial(), sender) {
            Committed::Done { first } => first,
            Committed::NoRefresh => {
                refused_line(Some(&read), ctx, "no refresh");
                received(RESULT_REFUSED);
                return Response::Drop;
            }
            Committed::Full => {
                refused_line(Some(&read), ctx, "no room for the NOTIFY");
                received(RESULT_REFUSED);
                return Response::Drop;
            }
        };
        received(RESULT_ACCEPTED);
        notified_line(notifies, zone, &read, ctx, first);
        // 7. The answer.
        self.notify_answered(query, Some(&read), Rcode::NOERROR, ctx, policy, out)
    }

    /// Write the answer of `rcode` to the NOTIFY `query`, its row and its counts. No answer where
    /// it does not fit in the budget of a datagram.
    fn notify_answered(
        &self,
        query: &[u8],
        read: Option<&Received>,
        rcode: Rcode,
        ctx: &QueryContext,
        policy: &Policy,
        out: &mut Vec<u8>,
    ) -> Response {
        // A signed answer over UDP to a sender outside the recursion list meets the table of
        // strangers, as every answer that carries something does.
        if ctx.signed().is_some()
            && ctx.transport().is_datagram()
            && !policy.settings.resolves_for(ctx)
            && let Err(over) =
                self.charge_stranger(ctx.client_ip(), &policy.settings.rates, Instant::now())
        {
            crate::stranger::note_dropped(&over);
            out.clear();
            return Response::Drop;
        }
        let Some(sent) = write(query, read, rcode, ctx, out) else {
            out.clear();
            return Response::Drop;
        };
        if let Some(log) = &self.inner.queries {
            let name = read.map(|read| read.apex().borrowed());
            let authoritative = Header::parse(out).is_ok_and(|header| header.flags.authoritative());
            log.record(crate::update::written_row(
                log,
                name,
                (query_log::Kind::Query, Some(RecordType::SOA)),
                authoritative,
                out,
                ctx,
                &policy.settings,
            ));
        }
        let meters = self.inner.meters.now();
        meters.count_response(ctx.transport(), sent);
        meters.record_duration(ctx.transport(), ctx.received_at().elapsed());
        Response::Answered
    }
}

/// Whether `query` is a NOTIFY: a message whose header reads and carries opcode 4, a request or a
/// response.
pub(crate) fn is_notify(query: &[u8]) -> bool {
    Header::parse(query).is_ok_and(|header| header.flags.opcode() == Opcode::NOTIFY)
}

/// QR, AA, TC, RD, RA, Z and the low bits of the code, in the second word of a header.
const QR: u16 = 0x8000;
const AA: u16 = 0x0400;
const STRAY: u16 = 0x0200 | 0x0100 | 0x0080 | 0x0040;
const CODE: u16 = 0x000f;

/// Whether the header of `query` is outside the profile of a NOTIFY request: a response, AA clear,
/// a code, or TC, RD, RA or Z set. AD and CD are read as 0.
fn outside_profile(query: &[u8]) -> bool {
    let Some(&[high, low]) = query.get(2..4) else {
        return true;
    };
    let word = u16::from_be_bytes([high, low]);
    word & QR != 0 || word & AA == 0 || word & (STRAY | CODE) != 0
}

/// The answer of `rcode` to `query`, written into `out`, and the code that it carries. `None`
/// where it does not fit in the budget.
///
/// Where the request read, the answer holds its question and an OPT record where it had one, with
/// code 18 for a REFUSED over a connection. A version of EDNS that this server does not speak is
/// BADVERS whatever `rcode` says. NOERROR sets AA. Where it did not read, the answer is a header
/// alone. Over UDP the budget is the size of the request, so the answer is never longer.
fn write(
    query: &[u8],
    read: Option<&Received>,
    rcode: Rcode,
    ctx: &QueryContext,
    out: &mut Vec<u8>,
) -> Option<Rcode> {
    out.clear();
    let Some(read) = read else {
        out.extend_from_slice(&header_only(query, rcode));
        return Some(rcode);
    };
    let question = Question {
        name: read.apex().clone(),
        qtype: RecordType::SOA,
        qclass: Class::IN,
    };
    let mut asked = Message::query(read.id(), Opcode::NOTIFY, question);
    asked.edns = read.edns().cloned();
    let mut response = Message::response_to(&asked, ctx.max_udp_payload());
    response.flags = Flags::query(Opcode::NOTIFY).with_kind(MessageKind::Response);
    if response.rcode() != Rcode::BADVERS {
        response.set_rcode(rcode);
        response.flags = response.flags.with_authoritative(rcode == Rcode::NOERROR);
        if rcode == Rcode::REFUSED && !ctx.transport().is_datagram() {
            let error = ExtendedError::new(InfoCode::PROHIBITED);
            response.edns = response
                .edns
                .take()
                .map(|edns| edns.with_extended_errors(&[error]));
        }
    }
    // A signed request keeps the room of its TSIG record out of the payload size and of the
    // limit of a stream, never out of the length of the request: the signed answer of a NOTIFY
    // goes only to a request that passed its MAC.
    let budget = match ctx.transport().is_datagram() {
        true => usize::from(asked.effective_payload_size(ctx.max_udp_payload()))
            .saturating_sub(ctx.room())
            .min(query.len()),
        false => dns_proto::MAX_MESSAGE_LEN - ctx.room(),
    };
    crate::reply::write_answer(&response, &asked, ctx, out, budget).ok()?;
    Some(response.rcode())
}

/// A header alone: the ID of `query`, QR and opcode 4, the low four bits of `rcode`, and every
/// count zero. Twelve octets, never more than the request, whose header holds twelve.
fn header_only(query: &[u8], rcode: Rcode) -> [u8; 12] {
    let mut header = [0u8; 12];
    if let [high, low, ..] = query {
        header[0] = *high;
        header[1] = *low;
    }
    header[2] = 0x80 | (4 << 3);
    header[3] = u8::try_from(rcode.value() & 0x0f).unwrap_or_default();
    header
}

const RESULT_ACCEPTED: &str = "accepted";
const RESULT_REFUSED: &str = "refused";
pub(crate) const RESULT_MALFORMED: &str = "malformed";

/// One count of `dns_notify_received_total` with `result`.
pub(crate) fn received(result: &'static str) {
    counter!(telemetry::NOTIFY_RECEIVED, "result" => result).increment(1);
}

/// The line of a NOTIFY that was refused, at `debug`, because a forged datagram can come at any
/// rate.
fn refused_line(read: Option<&Received>, ctx: &QueryContext, reason: &str) {
    tracing::debug!(
        name = read.map(|read| read.apex().to_string()),
        sender = %ctx.client_ip(),
        transport = ctx.transport().label(),
        reason,
        "refused a NOTIFY"
    );
}

/// The line of a NOTIFY that the slot took: at `info` where it set a check that was clear, once a
/// minute for a zone at most, and at `debug` else.
fn notified_line(
    notifies: &Notifies,
    zone: &Zone,
    read: &Received,
    ctx: &QueryContext,
    first: bool,
) {
    let serial = read.serial().map(Serial::value);
    match first && notifies.loud(zone.id(), Instant::now()) {
        true => tracing::info!(
            zone = %zone.id(),
            apex = %zone.apex(),
            sender = %ctx.client_ip(),
            serial,
            "a primary notified a zone"
        ),
        false => tracing::debug!(
            zone = %zone.id(),
            apex = %zone.apex(),
            sender = %ctx.client_ip(),
            serial,
            "a primary notified a zone"
        ),
    }
}
