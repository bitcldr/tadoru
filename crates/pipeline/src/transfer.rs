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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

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
}

impl Transfer {
    fn new(
        zone: Arc<zone::Zone>,
        request: &Message<'_>,
        ctx: &QueryContext,
        kind: TransferKind,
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
        // 1. Plain TCP through the stream entry alone. Over UDP the refusal carries no code, so it
        // is no larger than the query of a source that can be forged.
        if entry != Entry::Stream || ctx.transport != Transport::Tcp {
            return Decision::answer(prohibited(ctx.transport, None));
        }
        // An IXFR is answered by the task after this one, and refused until then.
        if question.qtype == RecordType::IXFR {
            return Decision::answer(prohibited(ctx.transport, None));
        }
        // 2. The shape. An AXFR query holds no record in its answer or authority section, and no
        // additional record but its OPT record, which the parse lifts out of the section. So a
        // TSIG record is FORMERR until `05-tsig.md` reads one.
        if !request.answers.is_empty()
            || !request.authorities.is_empty()
            || !request.additionals.is_empty()
        {
            return Decision::answer(Answer::code(Rcode::FORMERR));
        }
        // 3. The zone and the client. The address is the one that `query_from` judges.
        let requester = zone::Requester::new(ctx.client_ip());
        let zones = &policy.settings.zones;
        let Some(zone) = zones.at_apex(&question.name) else {
            // A name below the apex of a zone: NOTAUTH to a client that the zone allows, and the
            // refusal of a name outside every zone to any other.
            return Decision::answer(
                match zones
                    .covering_in(&question.name, zone::Origin::Operator)
                    .filter(|zone| policy.may_transfer(zone, &requester))
                {
                    Some(_) => {
                        Answer::code(Rcode::NOTAUTH).with_extended(InfoCode::NOT_AUTHORITATIVE)
                    }
                    None => prohibited(ctx.transport, None),
                },
            );
        };
        if !policy.may_transfer(zone, &requester) {
            return Decision::answer(prohibited(ctx.transport, None));
        }
        Decision::Transfer(Transfer::new(
            Arc::clone(zone),
            request,
            ctx,
            TransferKind::Axfr,
        ))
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
