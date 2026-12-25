//! The named steps of `DnsService::answer` and of `DnsService::decide`.
//!
//! The methods come first, in the order `answer` calls them, and then the free steps and their
//! types. Each step is synchronous: the timed resolution stays in `answer`, and the ask and the
//! forward of an update in `update::forward`. A tracing event here names the target `pipeline`, the target it had in `lib.rs`.

use std::sync::Arc;
use std::time::Instant;

use dns_proto::{
    Class, Edns, ExtendedError, InfoCode, Message, MessageKind, Name, Opcode, Question, Rcode,
    RecordType,
};
use metrics::counter;
use query_log::Source;

use crate::answer::{Answer, Note};
use crate::context::QueryContext;
use crate::policy::{Blocked, Policy, without_blocked_additionals};
use crate::reply::{Asked, codes_received, one_set_of_any, truncated_reply, write_answer, written};
use crate::route::Route;
use crate::stranger::note_truncated;
use crate::{
    Asker, DnsService, Outcome, Response, Settings, Streamed, Subnet, dnssec_ok, edns_refusal,
    inbound_subnet, relayed, row, telemetry, transfer, update, with_held,
};

impl DnsService {
    /// The first half of the branch of opcode 5, before the ask: the read of the update, its count,
    /// its verdict, and what the ask of the command applier takes where the verdict lets it in. The
    /// ask itself stays in `answer`.
    pub(crate) fn update_judged<'q, 's, 'p>(
        &'s self,
        query: &'q [u8],
        ctx: &QueryContext,
        policy: &'p Policy,
        clock: &crate::stop::Clock,
    ) -> (
        Option<dns_proto::Update<'q>>,
        update::Verdict,
        Option<UpdateAsk<'s, 'p>>,
    ) {
        let zones = &policy.settings.zones;
        let query_from = policy.settings.zone_query_from.as_slice();
        let mut asking = None;
        let (read, verdict) = match dns_proto::Update::parse(query) {
            Ok(read) => {
                self.inner
                    .meters
                    .now()
                    .count_query(ctx.transport(), Opcode::UPDATE);
                let sender = relayed::sender_of(ctx);
                let verdict = relayed::judged(zones, query_from, &read, (ctx, &sender), clock);
                // An OPT record of a version this server does not speak is BADVERS, which
                // `update::write` answers. It never reaches the command applier. Review found
                // it queued.
                let unspoken = read
                    .edns()
                    .is_some_and(|edns| edns.version > Edns::SUPPORTED_VERSION);
                let held = zones.covering_in(&read.zone().name, zone::Origin::Operator);
                let verdict = match (&self.inner.updates, held, unspoken) {
                    (Some(updates), Some(zone), false) => updates.picked(zone.id(), verdict),
                    _ => verdict,
                };
                if let (update::Verdict::Allowed, Some(updates), false) =
                    (verdict, &self.inner.updates, unspoken)
                    && let Some(zone) = held
                {
                    let request = read.clone().into_owned();
                    // The row and the count for the case where this future drops while it
                    // waits, and the update still applies (`update::Pending`).
                    let pending = update::Pending::new(
                        self.inner.queries.clone(),
                        &read,
                        ctx,
                        &policy.settings,
                    );
                    asking = Some(UpdateAsk {
                        updates,
                        zone,
                        request,
                        sender,
                        pending,
                    });
                }
                (Some(read), verdict)
            }
            Err(error) => {
                self.inner.meters.now().count_malformed(ctx.transport());
                (None, relayed::unread(zones, query_from, query, &error, ctx))
            }
        };
        (read, verdict, asking)
    }

    /// The second half of the branch of opcode 5, after the ask: the answer, its row, the count of
    /// the update by its result, and the counts of the answer. `charged` says whether the table of
    /// strangers charged the update already, as the forward of an update does before it sends. An
    /// update whose result is not known gets its row and its count, and no answer.
    pub(crate) fn update_written(
        &self,
        query: &[u8],
        read: &Option<dns_proto::Update<'_>>,
        (verdict, counted_later, logged, charged): (update::Verdict, bool, update::Logged, bool),
        ctx: &QueryContext,
        policy: &Policy,
        out: &mut Vec<u8>,
    ) -> Streamed {
        let rcode = update::write(
            query,
            read.as_ref(),
            verdict,
            ctx,
            out,
            &self.inner.meters.now(),
        );
        // A row for each update, an update that did not read included, as the query log
        // keeps one for each question. An update that entered the ask writes the row of its
        // arrival. Its stamp holds the counts of the offs of `store_clients` and of `store_names`
        // at the arrival, and the switches of the log count each off since: a row built now would
        // hide an off and an on of the wait.
        if let Some(log) = &self.inner.queries {
            let row = match logged {
                update::Logged::NotAsked => {
                    Some(update::row(log, read.as_ref(), out, ctx, &policy.settings))
                }
                update::Logged::Asked(row) => row.map(|row| update::with_answer_of(row, ctx, out)),
            };
            if let Some(row) = row {
                log.record(row);
            }
        }
        // Every update, one that did not read included, by what the server did with it.
        if !counted_later {
            counter!(
                telemetry::UPDATES,
                "result" => update::result_of(verdict, rcode).label(),
            )
            .increment(1);
        }
        // The choice came with the answer, so nothing asks here whether the zone is still in doubt.
        if verdict.is_silent() {
            tracing::debug!(
                "an update got no answer, because the result of a change of its zone is not known"
            );
            out.clear();
            return Streamed::Once(Response::Drop);
        }
        // A signed answer over UDP to a sender outside the recursion list meets the table of
        // strangers, as every signed answer does. Past it the answer goes no more, and the update
        // stays as the applier left it.
        if ctx.room() > 0
            && !charged
            && ctx.transport().is_datagram()
            && !policy.settings.resolves_for(ctx)
            && let Err(over) =
                self.charge_stranger(ctx.client_ip(), &policy.settings.rates, Instant::now())
        {
            crate::stranger::note_dropped(&over);
            out.clear();
            return Streamed::Once(Response::Drop);
        }
        {
            let meters = self.inner.meters.now();
            meters.count_response(ctx.transport(), rcode);
            meters.record_duration(ctx.transport(), ctx.received_at().elapsed());
        }
        Streamed::Once(Response::Answered)
    }

    /// The decode of a query that is no update, and its count. `None` where the packet does not
    /// read or is a response, which count as malformed and get no reply.
    pub(crate) fn parsed<'q>(&self, query: &'q [u8], ctx: &QueryContext) -> Option<Message<'q>> {
        // Decode. A packet we cannot read gets no reply at all.
        let Ok(request) = Message::parse(query) else {
            self.inner.meters.now().count_malformed(ctx.transport());
            return None;
        };

        // A response is not a question. Answering one starts a loop between two
        // servers, so drop it.
        if request.flags.kind() == MessageKind::Response {
            self.inner.meters.now().count_malformed(ctx.transport());
            return None;
        }

        self.inner
            .meters
            .now()
            .count_query(ctx.transport(), request.flags.opcode());
        Some(request)
    }

    /// What the timed resolution of a question gives the client: SERVFAIL where the query's own
    /// deadline cut it short, held off the client's prefix, then the answer the cache holds for a
    /// client with CD set, then the second blocking test.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn resolved<'a>(
        &self,
        timed: Result<Answer<'a>, tokio::time::error::Elapsed>,
        request: &Message<'a>,
        ctx: &QueryContext,
        policy: &Policy,
        asker: Asker<'_>,
        held: &blocklist::Sources,
        applied: query_log::PolicyState,
        recursion: bool,
    ) -> Answer<'a> {
        let answer = match timed {
            Ok(answer) => answer,
            // The query's own deadline cut the resolution short, before it could hold its
            // failure. A walk that outlasted the query is costly, so it is held here.
            // Found by review. A policy whose zones hold a copy with a deadline cell holds
            // nothing here: the flight that the query waited on can still read the cell, and it
            // marks its own work, which this hold cannot read.
            Err(_) => {
                if !policy.settings.rates.bypasses(ctx.client_ip())
                    && !crate::stop::rests_on_copies(policy)
                {
                    self.inner.suppressed.hold(
                        ctx.client_ip(),
                        &request.questions[0],
                        policy.cache_generation,
                        Instant::now(),
                    );
                }
                Answer::code(Rcode::SERVFAIL)
            }
        };
        // The second blocking test, on the names inside the answer rather than the name
        // in the question. It runs here, in the arm that resolved an answer, so it only
        // ever reads an answer the first test let through, and only where the policy ran
        // at all: a bypassed client and a group that tests nothing are past both tests.
        // `recursion` is the other half of the condition. A client this server does
        // not resolve for is answered from a local zone without the question going
        // through the lists, and the row still reads `applied` because no rule was
        // skipped for them. Reading the value alone ran this test for such a client,
        // and with the switch off as well. Found by review.
        // The answer the cache holds for a client with CD set, in place of the SERVFAIL
        // everybody else reads. Before the test below, so the names inside it are tested
        // as the names of any other answer are.
        let answer = with_held(answer, Asked::of(request));
        match applied {
            query_log::PolicyState::Applied if recursion => {
                let option = request.edns.is_some();
                let question = &request.questions[0];
                let answer = without_blocked_additionals(answer, asker.group, policy, held);
                self.cloaked(question, answer, asker.group, policy, held, option)
            }
            _ => answer,
        }
    }

    /// The charge of a stranger's answer over UDP to its bar and to the budget of the server. Past
    /// either: the line and the count of the limit, and the empty answer with TC set and the code
    /// and AA of the answer it replaces (`replaced`). `None` where both hold.
    pub(crate) fn slip(
        &self,
        query: &[u8],
        request: &Message<'_>,
        replaced: (Rcode, bool),
        ctx: &QueryContext,
        policy: &Policy,
        out: &mut Vec<u8>,
    ) -> Option<Response> {
        match self.charge_stranger(ctx.client_ip(), &policy.settings.rates, Instant::now()) {
            Ok(()) => None,
            Err(refusal) => {
                note_truncated(refusal);
                Some(truncated_reply(query, request, replaced, ctx, out))
            }
        }
    }

    /// The DNSSEC state of an answer, with its count and, where the answer failed, its counter and
    /// its line. `None` for an answer this server wrote itself.
    pub(crate) fn judged_state(
        &self,
        answer: &Answer<'_>,
        request: &Message<'_>,
        policy: &Policy,
    ) -> Option<tadoru_core::Validation> {
        // One line and one count per answer judged, before the writer takes what this client may
        // not read.
        // The state of an answer somebody else gave. `Unchecked` where no route validated it,
        // which is a server with the switch off. An answer this server wrote itself was judged by
        // nobody, so it has no state at all.
        let validation = match answer.source {
            Source::Local | Source::Blocked => None,
            _ => Some(
                answer
                    .verdict
                    .as_ref()
                    .map_or(tadoru_core::Validation::Unchecked, |verdict| {
                        verdict.validation
                    }),
            ),
        };
        if let Some(state) = validation {
            self.inner.meters.now().count_validation(state);
            if let tadoru_core::Validation::Bogus(fault) = state {
                counter!(telemetry::DNSSEC_BOGUS, "fault" => fault.word()).increment(1);
                match policy.settings.privacy.store_names {
                    true => tracing::debug!(
                        target: "pipeline",
                        question = %request.questions[0].name,
                        fault = fault.word(),
                        "an answer failed DNSSEC validation"
                    ),
                    false => tracing::debug!(
                        target: "pipeline",
                        fault = fault.word(),
                        "an answer failed DNSSEC validation"
                    ),
                }
            }
        }
        validation
    }

    /// The write of the response within `budget`, with the counters of what went out. A response
    /// that does not write is replaced by the failure this server builds.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finalized<'a>(
        &self,
        response: &mut Message<'a>,
        request: &Message<'a>,
        ctx: &QueryContext,
        policy: &Policy,
        out: &mut Vec<u8>,
        budget: usize,
        soa_line: Option<Box<transfer::SoaLine>>,
        extended: &[ExtendedError<'_>],
    ) -> Finalized {
        // Finalize. A message we cannot serialize is a bug on our side, so the
        // client gets SERVFAIL rather than silence.
        let mut replaced = false;
        // The codes the client received, for the counter and for the row. The failure path
        // below leaves it empty, because the failure carries no code.
        let mut sent = Vec::new();
        // A signed answer that cannot hold its question and its OPT record within the budget goes
        // as the TC answer with no OPT record at once: the writer keeps both or fails.
        if ctx.signed().is_some() && !fits_with_opt(request, budget) {
            return self.signed_truncated(response, request, ctx, out, budget, false);
        }
        let outcome = match write_answer(response, request, ctx, out, budget) {
            Ok(written) if written.truncated && ctx.signed().is_some() => {
                // The question alone, with TC set and NOERROR (RFC 8945 section 5.3), so a client
                // asks again over TCP and finds every record there.
                return self.signed_truncated(response, request, ctx, out, budget, true);
            }
            Ok(written) => {
                if written.truncated {
                    counter!(telemetry::TRUNCATED).increment(1);
                }
                // An SOA that did not fit the client went as TC with no record.
                if let Some(line) = soa_line.filter(|_| !written.truncated) {
                    line.log();
                }
                sent = codes_received(extended, response.edns.is_some(), written.extended_errors);
                let meters = self.inner.meters.now();
                for code in &sent {
                    meters.count_extended(*code);
                }
                // From the answer rather than from what the client received, so a query with no OPT
                // record counts too.
                if extended
                    .iter()
                    .any(|error| error.code() == InfoCode::NEGATIVE_TRUST_ANCHOR)
                {
                    counter!(telemetry::NTA_ANSWERS).increment(1);
                }
                Response::Answered
            }
            Err(error) => {
                tracing::warn!(target: "pipeline", %error, "could not serialize a response");
                // The records are what failed to write, so the failure reply
                // replaces the whole message rather than only its code. It is
                // assigned back to `response` so the counter below records the
                // code the client received.
                *response = self.failure(request, ctx, policy);
                replaced = true;
                out.clear();
                match write_answer(response, request, ctx, out, budget) {
                    Ok(_) => Response::Answered,
                    Err(_) => {
                        out.clear();
                        Response::Drop
                    }
                }
            }
        };
        Finalized {
            outcome,
            replaced,
            sent,
        }
    }

    /// The TC answer of a signed request in `out`: the question alone, TC set, NOERROR, and the
    /// OPT record of this server with no option where `with_opt`, as `response` from here on. It
    /// has no OPT record where the question and the record together pass the budget: the TSIG
    /// record must fit, and the question must stay. Without the OPT record it always fits, since
    /// the budget keeps room for the longest TSIG record under the payload of 512 octets.
    fn signed_truncated<'a>(
        &self,
        response: &mut Message<'a>,
        request: &Message<'a>,
        ctx: &QueryContext,
        out: &mut Vec<u8>,
        budget: usize,
        with_opt: bool,
    ) -> Finalized {
        let mut truncated = Message::response_to(request, ctx.max_udp_payload());
        truncated.set_rcode(Rcode::NOERROR);
        truncated.flags = truncated.flags.with_truncated(true);
        if !with_opt {
            truncated.edns = None;
        }
        *response = truncated;
        out.clear();
        let outcome = match write_answer(response, request, ctx, out, budget) {
            Ok(_) => {
                counter!(telemetry::TRUNCATED).increment(1);
                Response::Answered
            }
            Err(error) => {
                tracing::warn!(target: "pipeline", %error, "could not write the TC answer of a signed request");
                out.clear();
                Response::Drop
            }
        };
        Finalized {
            outcome,
            replaced: false,
            sent: Vec::new(),
        }
    }

    /// The counts of a written query: the response where it was answered, its wait, and its row.
    /// What the transport does with the buffer.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn account(
        &self,
        request: &Message<'_>,
        response: &Message<'_>,
        ctx: &QueryContext,
        policy: &Policy,
        asker: Asker<'_>,
        applied: query_log::PolicyState,
        finalized: Finalized,
        taken: Taken,
    ) -> Response {
        let Finalized {
            outcome,
            replaced,
            sent,
        } = finalized;
        let Taken {
            source,
            upstream,
            path,
            blocked,
            validation,
        } = taken;
        if outcome == Response::Answered {
            self.inner
                .meters
                .now()
                .count_response(ctx.transport(), response.rcode());
        }

        // Measured from the moment the transport received the datagram, so the
        // number covers everything the client waited for, not only our own work.
        let waited = ctx.received_at().elapsed();
        self.inner
            .meters
            .now()
            .record_duration(ctx.transport(), waited);

        // The row, after the answer is written and before this returns. Every
        // answered query becomes a row or a count, and a query this server would not
        // answer at all does not: there is no client waiting to account for.
        if outcome == Response::Answered
            && let Some(log) = &self.inner.queries
        {
            // A failure this server built in place of the real answer is a local
            // answer, whatever the answer it replaced came from. Recording the
            // original source there said a cache hit produced a SERVFAIL. Found by
            // review.
            let outcome = match replaced {
                // `source` and `blocked` describe the answer, and the answer was replaced. But
                // `policy` describes the client, from before there was an answer to replace, so
                // it survives the swap unlike the other two. Found by review.
                true => Outcome {
                    source: Source::Local,
                    upstream: None,
                    // The failure is this server's, and no resolution answered it.
                    path: None,
                    blocked: None,
                    policy: applied,
                    // The answer was replaced by a failure this server wrote, which nobody judged.
                    validation: None,
                    // The failure carries no code.
                    extended_errors: Vec::new(),
                },
                false => Outcome {
                    source,
                    upstream,
                    path,
                    blocked,
                    policy: applied,
                    validation,
                    extended_errors: sent,
                },
            };
            row::record_question(
                log,
                request,
                response,
                ctx,
                &policy.settings,
                asker,
                (outcome, waited),
            );
        }

        outcome
    }

    /// The policy state of the row of a name under `resolver.arpa`: what the blocking test of the
    /// TargetName met, as for any other question.
    pub(crate) fn designation_standing(
        &self,
        ctx: &QueryContext,
        policy: &Policy,
        asker: Asker<'_>,
    ) -> query_log::PolicyState {
        // The row says what the blocking test of the TargetName met, as for any other
        // question: the setting and the switch, the bypass subnets and the group come before
        // the lists.
        if self.blocking_off(&policy.settings.blocking) {
            query_log::PolicyState::Disabled
        } else if policy
            .settings
            .blocking
            .bypass
            .iter()
            .any(|net| net.contains(ctx.client_ip()))
        {
            query_log::PolicyState::Bypassed
        } else if !asker.group.blocking {
            query_log::PolicyState::GroupOff
        } else {
            query_log::PolicyState::Applied
        }
    }
}

/// The answer to a message that this server refuses before it reads the name: an OPT record it
/// cannot read, a count of questions other than one, an opcode other than QUERY, a class other than
/// IN, or a transfer, which `answer` takes another way. `None` for a question about a name.
pub(crate) fn message_refusal<'a>(request: &Message<'_>) -> Option<Answer<'a>> {
    if let Some(refusal) = edns_refusal(request) {
        return Some(refusal);
    }

    // Exactly one question. Every major server refuses anything else,
    // because the response format cannot express two answers cleanly.
    if request.questions.len() != 1 {
        return Some(Answer::code(Rcode::FORMERR));
    }
    if request.flags.opcode() != Opcode::QUERY {
        return Some(Answer::code(Rcode::NOTIMP));
    }

    let question = &request.questions[0];

    // The one place query detail is logged, and it sits at trace level. At a
    // hundred thousand queries a second, a line per query is a denial of
    // service this server performs on itself. The span opened by the
    // transport carries the client and the transport onto this event.
    tracing::trace!(target: "pipeline", name = %question.name, qtype = %question.qtype, "routing");

    if question.qclass != Class::IN {
        return Some(Answer::code(Rcode::NOTIMP));
    }

    // A transfer never reaches here: `answer` sends every AXFR and IXFR question that passed
    // the checks above to `DnsService::decide_transfer`, ahead of the recursion list, the
    // blocking test and the zones, because a transfer is not a question about a name.
    // The refusal stays, so a path that skips that branch
    // fails closed.
    if matches!(question.qtype, RecordType::AXFR | RecordType::IXFR) {
        return Some(Answer::code(Rcode::REFUSED));
    }
    None
}

/// The decision of a question from a client this server does not resolve for: REFUSED where its
/// route asks elsewhere, and else the route of a zone, which `answer` takes.
/// Whether the header, the first question and an OPT record of this server with no option, where
/// the request had one, fit within `budget`: the least that the writer of an answer keeps.
fn fits_with_opt(request: &Message<'_>, budget: usize) -> bool {
    let question = request
        .questions
        .first()
        .map_or(0, |asked| asked.name.wire_len() + 4);
    let opt = if request.edns.is_some() { 11 } else { 0 };
    dns_proto::Header::LEN + question + opt <= budget
}

pub(crate) fn stranger_decision<'a, 'p>(
    question: &Question<'_>,
    request: &Message<'_>,
    (ctx, clock): (&QueryContext, &crate::stop::Clock),
    policy: &'p Policy,
) -> (
    Option<Answer<'a>>,
    query_log::PolicyState,
    Option<Route<'p>>,
) {
    let route = policy.route(question, dnssec_ok(request), clock);
    if route.asks_elsewhere() {
        counter!(
            telemetry::REFUSED,
            "reason" => telemetry::REFUSED_RECURSION,
        )
        .increment(1);
        // Code 18 names the reason: this server recurses, and not for this client. The fix
        // is `allow_recursion`, on the operator's side.
        //
        // Over UDP the refusal goes without it. A bare refusal to a stranger is not
        // counted, and the source of a datagram can be forged, so a refusal larger than its
        // query makes this server an amplifier (RFC 5358). A connection proved the address,
        // so the code costs nothing there. Found by review.
        let refused = Answer::code(Rcode::REFUSED);
        let refused = match ctx.transport().is_datagram() {
            true => refused,
            false => refused.with_extended(InfoCode::PROHIBITED),
        };
        return (Some(refused), query_log::PolicyState::Applied, None);
    }
    // `Applied` because no rule of the blocking policy was skipped for this client:
    // the policy does not apply to them at all, which `docs/server/query-log.md` says this
    // value covers. What must not happen is the answer-side test running for them, and
    // the caller holds that rather than this value: it runs the test only where this
    // server resolves for the client, which is where the lists read the question.
    // Found by review, twice over: the first fix returned `Disabled` here, which
    // contradicted the manual and still ran the test while blocking was on.
    (None, query_log::PolicyState::Applied, Some(route))
}

/// The ask of the command applier that an update makes, where its verdict lets it in, with the
/// sender that the verdict read.
pub(crate) struct UpdateAsk<'s, 'p> {
    pub(crate) updates: &'s update::Updates,
    pub(crate) zone: &'p zone::Zone,
    pub(crate) request: dns_proto::Update<'static>,
    pub(crate) sender: zone::Sender,
    pub(crate) pending: update::Pending,
}

impl<'s> UpdateAsk<'s, '_> {
    /// The ask of the update to the command applier, as `transport` brought it, which waits for its
    /// answer until `deadline` ([`update::Updates::ask`]). It is that future itself, not a future
    /// that holds it, so the future of a query keeps its size.
    pub(crate) fn ask(
        self,
        transport: tadoru_core::Transport,
        deadline: tokio::time::Instant,
    ) -> impl std::future::Future<Output = update::Asked> + 's {
        let zone = self.zone.id().clone();
        let (update, sender, pending) = (self.request, self.sender, Some(self.pending));
        self.updates
            .ask(zone, update, sender, transport, deadline, pending)
    }
}

/// Who asked: the client subnet option of the query and what it means to this server, and the
/// client and its group, read once for the whole query from `settings`.
pub(crate) fn asker_of<'p>(
    request: &Message<'_>,
    ctx: &QueryContext,
    settings: &'p Settings,
) -> (Subnet, Asker<'p>) {
    // Who asked, once for the whole query. Both the policy below and the row further down
    // need it, and it used to be resolved inside the row: a group decides what a query is
    // answered, so the lookup belongs ahead of the decision rather than inside the log.
    // The id never leaves this query, because a later revision
    // numbers the table again.
    //
    // A client subnet option from a trusted sender names the client behind that sender, so it
    // picks the client here, before the group.
    //
    // The client a trusted proxy named is the sender of the option as well, because the proxy
    // forwards that client's request.
    let subnet = inbound_subnet(request, ctx.client_ip(), &settings.subnets);
    let mut delegated = tadoru_core::Delegated::default();
    if let Some(address) = ctx.client_address() {
        delegated = delegated.with_client_address(address);
    }
    // The option cleared every bit past its source when it was read, so its network is
    // always one `IpNet` takes.
    if let Subnet::Honoured(option) = subnet
        && let Some(net) = dns_proto::IpNet::new(option.address(), option.source())
    {
        delegated = delegated.with_client_subnet(net);
    }
    let identity = tadoru_core::Identity::from_observed(ctx.observed()).with_delegated(delegated);
    let client = settings.clients.of_identity(&identity);
    // And the policy that client runs under, read from the same snapshot.
    let asker = Asker {
        client,
        group: settings.group_of(client),
    };
    (subnet, asker)
}

/// What the row of an answered query needs from its answer, taken before the answer is taken apart.
pub(crate) struct Taken {
    pub(crate) source: Source,
    pub(crate) upstream: Option<tadoru_core::Destination>,
    pub(crate) path: Option<Arc<resolver::Path>>,
    pub(crate) blocked: Option<Blocked>,
    pub(crate) validation: Option<tadoru_core::Validation>,
}

/// The response that carries an answer, with what the write and the row still read of the answer.
pub(crate) struct Composed<'a> {
    pub(crate) response: Message<'a>,
    pub(crate) extended: Vec<ExtendedError<'static>>,
    pub(crate) soa_line: Option<Box<transfer::SoaLine>>,
    /// The zone of the answer whose parts held two versions of one set.
    pub(crate) two_versions: Option<Box<Name<'static>>>,
}

/// What the write of a response made: what the transport does with the buffer, whether a failure
/// this server built replaced the response, and the codes the client received.
pub(crate) struct Finalized {
    pub(crate) outcome: Response,
    replaced: bool,
    sent: Vec<u16>,
}

/// The response to `request` that carries `answer`: what the state of the answer lets this client
/// read, the ANY trim over plain UDP, the options and the flags. With the extended codes and the
/// SOA line of the answer, which the write reads.
pub(crate) fn response_of<'a>(
    answer: Answer<'a>,
    request: &Message<'a>,
    ctx: &QueryContext,
    (policy, clock): (&Policy, &crate::stop::Clock),
    subnet: Subnet,
    recursion: bool,
    transferring: bool,
) -> Composed<'a> {
    // What the answer's state lets this client read, by its own DO, CD and AD bits.
    let (mut answer, authentic) = written(
        answer,
        request.questions.first(),
        Asked::of(request),
        policy,
        clock,
    );
    // ANY over plain UDP keeps one set of the name, from every source, and the transports that
    // prove the address keep every set. After `written`, so the trim reads what this client may
    // read, and the AD bit, judged on the whole, still holds for a part of it.
    if ctx.transport().is_datagram()
        && let Some(question) = request.questions.first()
    {
        one_set_of_any(&mut answer, question, dnssec_ok(request));
    }
    let soa_line = answer.soa_line.take();

    let mut response = Message::response_to(request, ctx.max_udp_payload());
    // The option mirrors the query: none in, none out, and one in, one out, with FAMILY,
    // SOURCE and ADDRESS copied and SCOPE set to what this server used, which is nothing,
    // so the answer covers every client (RFC 7871 section 7.2.2).
    if let Some(option) = subnet.option() {
        // An honoured option is answered with the SCOPE this server used. An ignored one is
        // answered with 0, because this server used no part of it.
        let scope = match subnet {
            Subnet::Honoured(_) => answer.scope,
            _ => 0,
        };
        response.edns = response
            .edns
            .take()
            .map(|edns| edns.with_client_subnet(Some(&option.with_scope(scope))));
    }
    // EDNS EXPIRE (RFC 7314 section 3), where the query asked for it: the seconds of the zone of
    // an answer with AA set that carries them, and of no other answer. After the client subnet
    // option and before the codes, which keep their place at the end.
    if answer.authoritative
        && let Some(expire) = crate::expire::option(answer.expire)
        && crate::expire::asked(request)
    {
        response.edns = response
            .edns
            .take()
            .map(|edns| edns.with_expire(Some(expire)));
    }
    // The Extended DNS Errors go after the client subnet option. A query with no OPT record
    // gets none, because the option lives in the OPT record (RFC 8914 section 2). An empty
    // list leaves the record as it is, so an answer with no code rebuilds nothing.
    if !answer.extended.is_empty() {
        response.edns = response
            .edns
            .take()
            .map(|edns| edns.with_extended_errors(&answer.extended));
    }
    response.set_rcode(answer.rcode);
    response.answers = answer.records;
    response.authorities = answer.authorities;
    response.additionals = answer.additionals;
    response.set_required_additionals(answer.required);
    response.flags = response
        .flags
        .with_authoritative(answer.authoritative)
        .with_truncated(answer.truncated)
        .with_authentic_data(authentic)
        // We offer recursion when a forwarder is configured and this client is one we
        // resolve for. Saying so is what tells a client it can ask us for names we do not
        // own, so a client outside the list reads a clear bit rather than an offer this
        // server refuses a moment later.
        // An answer to a transfer is never recursive, so RA is 0 there whoever asks
        // (RFC 5936 section 2.2.1).
        .with_recursion_available(policy.offers_recursion() && recursion && !transferring);
    Composed {
        response,
        extended: answer.extended,
        soa_line,
        two_versions: answer.note.and_then(|note| match *note {
            Note::TwoVersions(zone) => Some(Box::new(zone)),
            Note::Chain(_) => None,
        }),
    }
}
