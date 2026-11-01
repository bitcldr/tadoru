//! The decision on a zone transfer, and the transfer that a stream transport writes
//! (`docs/12-zone-replication/02-axfr.md`, ADR-190, ADR-193 and ADR-303).
//!
//! A transfer is not a question about a name. So [`DnsService::decide_transfer`] runs in the place
//! of the checks of `decide` that it shares, ahead of the recursion list, the blocking test and the
//! zone lookup. It reads the policy that admits the query once. A [`Transfer`] holds the
//! `Arc<Zone>` that answered at that moment and nothing of the policy, so a revision during the
//! stream neither cuts it nor changes what it sends.

use std::sync::Arc;
use std::time::Duration;

use dns_proto::transfer::{Oversized, Pack};
use dns_proto::{Edns, ExtendedError, InfoCode, Message, Opcode, Question, RecordType};
use metrics::{counter, histogram};
use state::telemetry::Source;

use crate::{
    Answer, Asker, ConnectionGate, DnsService, Entry, Outcome, Policy, QueryContext, Rcode,
    Transport, row_for, telemetry, update,
};

mod limits;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[cfg(test)]
pub(crate) use limits::TransferLimits;
pub(crate) use limits::{Held, Limit, Transfers};

/// How long one transfer may stream, from its admission (ADR-190 point 8).
const TRANSFER_TIME: Duration = Duration::from_secs(600);

/// Whether `request` asks for a zone transfer that the decision of this module judges: one
/// question of class IN, of type AXFR or IXFR, in a standard query. Any other shape goes to
/// `decide`, which answers it as before: FORMERR for a count of questions that is not one, NOTIMP
/// for another opcode or class.
pub(crate) fn asks_transfer(request: &Message<'_>) -> bool {
    request.flags.opcode() == Opcode::QUERY
        && matches!(request.questions.as_slice(), [question]
            if question.qclass == dns_proto::Class::IN
                && matches!(question.qtype, RecordType::AXFR | RecordType::IXFR))
}

/// What the decision gives a transfer query.
pub(crate) enum Decision<'a> {
    /// One message, written as any answer is: a refusal, a FORMERR, a SERVFAIL. Boxed, because an
    /// answer is several times the size of a transfer.
    Answer(Box<Answer<'a>>),
    /// The messages of a transfer, which the stream transport writes.
    Transfer(Transfer),
}

impl<'a> Decision<'a> {
    fn answer(answer: Answer<'a>) -> Self {
        Self::Answer(Box::new(answer))
    }
}

/// What a transfer sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferKind {
    /// An AXFR query (RFC 5936).
    Axfr,
    /// An IXFR query answered with the whole zone in the form of AXFR (RFC 1995 section 4).
    IxfrWhole,
}

impl TransferKind {
    /// The label of the metrics and the log lines.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Axfr => "axfr",
            Self::IxfrWhole => "ixfr",
        }
    }
}

/// One zone transfer that the decision admitted (ADR-193 point 2). It owns what the stream needs:
/// the version of the zone that answered at the decision, the ID, the question and the RD bit of
/// the query, the DO bit of its OPT record, the deadline and the gate of its connection.
#[derive(Debug)]
pub struct Transfer {
    zone: Arc<zone::Zone>,
    id: u16,
    /// The question as the query wrote it, which the first message copies.
    question: Question<'static>,
    recursion_desired: bool,
    /// The DO bit of the OPT record of the query, or `None` where it carried none.
    dnssec_ok: Option<bool>,
    /// The payload size of this server, which the OPT record of the first message gives.
    payload_size: u16,
    kind: TransferKind,
    deadline: tokio::time::Instant,
    gate: Option<Arc<ConnectionGate>>,
    /// The places of the transfer and the version it holds, which go back when it drops.
    held: Held,
}

impl Transfer {
    fn new(
        zone: Arc<zone::Zone>,
        request: &Message<'_>,
        ctx: &QueryContext,
        kind: TransferKind,
        held: Held,
    ) -> Self {
        Self {
            zone,
            id: request.id,
            question: request.questions[0].clone().into_owned(),
            recursion_desired: request.flags.recursion_desired(),
            dnssec_ok: request.edns.as_ref().map(|edns| edns.dnssec_ok),
            payload_size: ctx.max_udp_payload,
            kind,
            deadline: tokio::time::Instant::now() + TRANSFER_TIME,
            gate: ctx.gate.clone(),
            held,
        }
    }

    /// Each message of the transfer, whole and without the two-octet length of TCP, the first
    /// included: `Pack` over [`zone::Zone::transfer_order`] of the version that the decision took.
    /// An `Oversized` record is the last item.
    pub fn messages(&self) -> impl Iterator<Item = Result<Vec<u8>, Oversized>> + '_ {
        let edns = self.dnssec_ok.map(|dnssec_ok| {
            let mut edns = Edns::new(self.payload_size);
            edns.dnssec_ok = dnssec_ok;
            edns
        });
        Pack::new(
            self.id,
            self.question.clone(),
            self.recursion_desired,
            edns.as_ref(),
            self.payload_size,
            self.zone.transfer_order(),
        )
    }

    /// The ID of the query, which every message carries.
    pub fn id(&self) -> u16 {
        self.id
    }

    pub fn kind(&self) -> TransferKind {
        self.kind
    }

    /// The end of the time of the transfer, 10 minutes after its admission.
    pub fn deadline(&self) -> tokio::time::Instant {
        self.deadline
    }

    /// The gate of the connection, which a transfer reads before each message (ADR-193 point 5).
    pub fn gate(&self) -> Option<&Arc<ConnectionGate>> {
        self.gate.as_ref()
    }

    /// The client the transfer is for: the address that `query_from` judged.
    pub fn client(&self) -> std::net::IpAddr {
        self.held.client()
    }

    /// The version of the zone that the transfer sends.
    pub fn zone(&self) -> &Arc<zone::Zone> {
        &self.zone
    }
}

impl Policy {
    /// Whether `requester` can transfer `zone`: a rule of the zone allows it, and its address is
    /// inside the `query_from` of the zone (ADR-190 point 3). The rules of the zone's `zone.toml`
    /// replace those of `[zones]` whole, and rules of its own with no rule close the zone.
    pub(crate) fn may_transfer(&self, zone: &zone::Zone, requester: &zone::Requester) -> bool {
        let rules = zone
            .overrides()
            .transfer()
            .unwrap_or(&self.settings.zone_transfer);
        rules.allows(requester)
            && update::in_query_from(zone, &self.settings.zone_query_from, requester.address())
    }
}

impl DnsService {
    /// The decision on a transfer query, in the order of `02-axfr.md`: the transport, the shape of
    /// the query, then the zone and the client. A client learns that a zone exists only where the
    /// zone allows it, by the rule of the update path.
    pub(crate) fn decide_transfer<'a>(
        &self,
        request: &Message<'a>,
        ctx: &QueryContext,
        policy: &Policy,
        entry: Entry,
    ) -> Decision<'a> {
        if let Some(refusal) = crate::edns_refusal(request) {
            return Decision::answer(refusal);
        }
        let question = &request.questions[0];
        let name = &question.name;
        let refused = |reason: &'static str, text: Option<&'static str>| {
            Decision::answer(refuse(ctx, name, reason, text))
        };
        // 1. Plain TCP through the stream entry alone. Over UDP the refusal carries no code, so it
        // is no larger than the query of a source that can be forged.
        if entry != Entry::Stream || ctx.transport != Transport::Tcp {
            return refused("transport", None);
        }
        // Every transfer query on plain TCP is a start of its client, a FORMERR and a refusal
        // included. The limit of the starts is enforced after the descendants, so a code decided
        // before it wins, and a stranger never meets it (AP-001).
        let now = std::time::Instant::now();
        self.transfers.start(ctx.client_ip(), now);
        // 2. The shape. Neither query holds a record in its answer section, nor an additional
        // record but its OPT record, which the parse lifts out of the section. So a TSIG record is
        // FORMERR until `05-tsig.md` reads one. The authority section of an AXFR query is empty,
        // and that of an IXFR query holds the SOA of the client's version alone (RFC 1995 section
        // 3), whose serial is C.
        let client_serial = match question.qtype {
            RecordType::IXFR => client_serial(request),
            _ => request.authorities.is_empty().then_some(0),
        };
        let Some(client_serial) =
            client_serial.filter(|_| request.answers.is_empty() && request.additionals.is_empty())
        else {
            return Decision::answer(Answer::code(Rcode::FORMERR));
        };
        // 3. The zone and the client, by the rule of the update path: a client learns that a zone
        // exists only where the zone allows it. The address is the one that `query_from` judges.
        let requester = zone::Requester::new(ctx.client_ip());
        let settings = &policy.settings;
        let zones = &settings.zones;
        // A zone turned off answers no name, and a stub holds no record of its zone, so each
        // reads as a name outside every zone. The stubs come before `covering_in`, because a stub
        // sits at a cut of a primary, which `covering_in` finds. A stub at the name counts on or
        // off; one that covers it counts where it is on.
        let stubbed = settings.stubs.iter().any(|stub| stub.apex() == name)
            || settings.stubs.covering(name).is_some();
        if zones.turned_off_at(name).is_some() || stubbed {
            return refused("outside", None);
        }
        let Some(zone) = zones.at_apex(name) else {
            // A name below the apex of a zone: NOTAUTH to a client that the zone allows, and the
            // refusal of a name outside every zone to any other.
            return match zones
                .covering_in(name, zone::Origin::Operator)
                .filter(|zone| policy.may_transfer(zone, &requester))
            {
                Some(_) => {
                    counter!(telemetry::REFUSED, "reason" => telemetry::REFUSED_TRANSFER)
                        .increment(1);
                    tracing::debug!(%name, client = %requester.address(), reason = "below",
                        "refused a zone transfer");
                    Decision::answer(
                        Answer::code(Rcode::NOTAUTH).with_extended(InfoCode::NOT_AUTHORITATIVE),
                    )
                }
                None => refused("outside", None),
            };
        };
        if !policy.may_transfer(zone, &requester) {
            return refused("stranger", None);
        }
        // 4. The state, for a client that the zone allows. A stopped zone answers SERVFAIL for
        // every name, a transfer included, for each reason that the witness stops one. A zone
        // with an ANAME stays refused (ADR-068): a secondary cannot read the ANAME, and the set
        // flattened from it changes with no new serial.
        if zone.stopped().is_some() {
            return Decision::answer(Answer::code(Rcode::SERVFAIL));
        }
        if !zone.anames().is_empty() {
            return refused("aname", Some(ANAME));
        }
        // 5. The descendants (ADR-303): a transfer holds every record of the zone below the apex
        // of a hosted zone, which the query path answers from that zone under its `query_from`.
        if zones.descendants(zone).any(|below| {
            !update::in_query_from(below, &settings.zone_query_from, requester.address())
        }) {
            return refused("descendant", Some(DESCENDANT));
        }
        // 6. The limits. The starts first, which an IXFR that is current spends too, and then the
        // places, the octets and the versions of a transfer, which such an IXFR takes none of.
        let busy = |limit: Limit| {
            tracing::debug!(zone = %zone.id(), client = %requester.address(), limit = limit.label(),
                "refused a zone transfer at a limit");
            Decision::answer(Answer::code(Rcode::SERVFAIL))
        };
        if let Err(limit) = self.transfers.starts_within(requester.address(), now) {
            return busy(limit);
        }
        // IXFR in this feature (decided on 2026-10-28). Where the serial C of the client equals
        // the serial Z of the zone, or is ahead of it, the answer is one message with the SOA of
        // the zone, which takes no place of a transfer. Every other case, a distance of exactly
        // 2^31 included, gets the whole zone in the form of AXFR, so a client never keeps a copy
        // that is not the one this server serves (RFC 1995 sections 2 and 4, RFC 1982).
        let kind = match question.qtype {
            RecordType::IXFR => {
                let serial = zone.soa().serial;
                if client_serial == serial || dns_proto::is_ahead(client_serial, serial) {
                    return Decision::answer(current(zone));
                }
                TransferKind::IxfrWhole
            }
            _ => TransferKind::Axfr,
        };
        match self.transfers.admit(requester.address(), zone, now) {
            Ok(held) => {
                Decision::Transfer(Transfer::new(Arc::clone(zone), request, ctx, kind, held))
            }
            Err(limit) => busy(limit),
        }
    }

    /// Note the start of an admitted transfer as any answer is noted: its row of the query log,
    /// with the code of its first message and no count of its records, which only the stream
    /// knows, and the counters of an answer. Answers the transfer.
    pub(crate) fn admitted(
        &self,
        transfer: Transfer,
        request: &Message<'_>,
        ctx: &QueryContext,
        policy: &Policy,
        asker: Asker<'_>,
    ) -> Transfer {
        let transport = ctx.transport.label();
        let mut response = Message::response_to(request, ctx.max_udp_payload);
        response.flags = response.flags.with_authoritative(true);
        counter!(
            telemetry::RESPONSES,
            "transport" => transport,
            "rcode" => response.rcode().to_string(),
        )
        .increment(1);
        let waited = ctx.received_at.elapsed();
        histogram!(telemetry::QUERY_DURATION, "transport" => transport)
            .record(waited.as_secs_f64());
        if let Some(log) = &self.queries {
            log.record(row_for(
                request,
                &response,
                ctx,
                &policy.settings,
                asker,
                Outcome {
                    source: Source::Local,
                    upstream: None,
                    blocked: None,
                    policy: state::telemetry::Policy::Applied,
                    validation: None,
                    extended_errors: Vec::new(),
                },
                waited,
            ));
        }
        transfer
    }
}

/// The serial of the client in the authority section of an IXFR query: exactly one SOA record,
/// of class IN, at the name of the question, or `None`, which is FORMERR.
fn client_serial(request: &Message<'_>) -> Option<u32> {
    match request.authorities.as_slice() {
        [record]
            if record.class == dns_proto::Class::IN && record.name == request.questions[0].name =>
        {
            match &record.rdata {
                dns_proto::RData::Soa(soa) => Some(soa.serial),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The answer to an IXFR whose client holds the serial of the zone, or a newer one: one message
/// with the SOA record of the zone as the zone holds it, NOERROR and AA set (RFC 1995 section 2).
fn current<'a>(zone: &zone::Zone) -> Answer<'a> {
    Answer {
        records: zone.transfer_order().next().into_iter().cloned().collect(),
        authoritative: true,
        ..Answer::code(Rcode::NOERROR)
    }
}

/// The text of the refusal of a zone that holds an ANAME.
pub(crate) const ANAME: &str = "the zone holds an ANAME, which no transfer carries";

/// The text of the refusal of a zone below which a hosted zone refuses the client.
pub(crate) const DESCENDANT: &str = "a zone below this zone does not answer this client";

/// [`prohibited`], counted under `dns_refused_total{reason="transfer"}` and noted at debug level:
/// a stranger can send one per packet, and the counter carries the volume.
fn refuse<'a>(
    ctx: &QueryContext,
    name: &dns_proto::Name<'_>,
    reason: &'static str,
    text: Option<&'static str>,
) -> Answer<'a> {
    counter!(telemetry::REFUSED, "reason" => telemetry::REFUSED_TRANSFER).increment(1);
    tracing::debug!(%name, client = %ctx.client_ip(), reason, "refused a zone transfer");
    prohibited(ctx.transport, text)
}

/// The refusal of a transfer: REFUSED with Extended DNS Error 18 over a connection, and with no
/// code over UDP. `text` says why, where the client may learn it.
fn prohibited<'a>(transport: Transport, text: Option<&'static str>) -> Answer<'a> {
    let mut refused = Answer::code(Rcode::REFUSED);
    if !transport.is_datagram() {
        let error = ExtendedError::new(InfoCode::PROHIBITED);
        refused.extended.push(match text {
            Some(text) => error.with_text(text),
            None => error,
        });
    }
    refused
}
