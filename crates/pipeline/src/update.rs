//! The branch of opcode 5: an RFC 2136 update, read and judged before it reaches the zone
//! (`09-authoritative-zones/05-dynamic-updates.md`).
//!
//! `DnsService::handle` sends an update here before `Message::parse`, which refuses an A record
//! with no data, the record that every deletion of class ANY carries. This module reads the update,
//! finds the zone of its zone section, and checks the policy and the transport. The channel to the
//! command applier is a later task, so an update that passes every check is answered NOTIMP.

use std::net::IpAddr;

use dns_proto::{
    Class, ExtendedError, Flags, Header, InfoCode, Message, MessageKind, Opcode, ProtoError,
    Question, Rcode, RecordType, Update,
};
use tadoru_core::Transport;
use zone::{Origin, Zones};

/// What the server does with an update, before the channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// The format is wrong (RFC 2136 section 3.1).
    FormErr,
    /// The answer of a name outside every zone, which tells the sender nothing.
    Refused,
    /// The zone section names no zone this server holds, to a sender that a rule of the covering
    /// zone names (RFC 2136 section 3.1.1).
    NotAuth,
    /// The zone is held and names the sender in a rule, and the policy or the transport refuses
    /// the update. Code 18 names the reason over a connection.
    Prohibited,
    /// The policy lets the update in.
    Allowed,
}

impl Verdict {
    /// The code of the response.
    pub(crate) fn rcode(self) -> Rcode {
        match self {
            Self::FormErr => Rcode::FORMERR,
            Self::Refused | Self::Prohibited => Rcode::REFUSED,
            Self::NotAuth => Rcode::NOTAUTH,
            // The channel to the command applier is the next task of the feature.
            Self::Allowed => Rcode::NOTIMP,
        }
    }
}

/// The verdict on the zone section alone (RFC 2136 section 3.1.1), or `Ok` where it names a zone
/// this server holds, with whether a rule of that zone names the sender. A sender learns that a zone exists only where a rule of the covering zone
/// names it: NOTAUTH below the apex, and code 18 at it. Every other sender gets the REFUSED of a
/// name outside every zone. Review found code 18 going to every sender at a held apex.
fn zone_verdict(zones: &Zones, section: &Question<'_>, sender: IpAddr) -> Result<bool, Verdict> {
    if section.qclass != Class::IN {
        return Err(Verdict::Refused);
    }
    let Some(zone) = zones.covering_in(&section.name, Origin::Operator) else {
        return Err(Verdict::Refused);
    };
    let named = zone.policy().is_some_and(|policy| {
        let sender = sender.to_canonical();
        policy.rules().iter().any(|rule| rule.covers_sender(sender))
    });
    match (zone.apex() == &section.name, named) {
        (true, named) => Ok(named),
        (false, true) => Err(Verdict::NotAuth),
        (false, false) => Err(Verdict::Refused),
    }
}

/// The verdict on an update that did not read. The count and the type of the zone section come
/// first, as FORMERR, and a class of ANY or NONE names no zone. Where the zone section reads and a
/// later record does not, the zone decides first, as RFC 2136 section 3.1.1 orders it: a stranger
/// gets the REFUSED of a name outside every zone, and FORMERR goes to a sender of a held zone
/// alone. Review found the format of a record answered ahead of the zone.
pub(crate) fn unread(zones: &Zones, query: &[u8], error: &ProtoError, sender: IpAddr) -> Verdict {
    match error {
        ProtoError::UpdateZoneClass { .. } => return Verdict::Refused,
        ProtoError::UpdateZoneCount { .. } | ProtoError::UpdateZoneType { .. } => {
            return Verdict::FormErr;
        }
        _ => {}
    }
    let Ok((section, _)) = Question::parse(query, Header::LEN) else {
        return Verdict::FormErr;
    };
    if section.qtype != RecordType::SOA {
        return Verdict::FormErr;
    }
    match zone_verdict(zones, &section, sender) {
        Ok(true) => Verdict::FormErr,
        Ok(false) => Verdict::Refused,
        Err(verdict) => verdict,
    }
}

/// The verdict on an update from `sender` over `transport`, by the zones of the operator.
///
/// The zone section decides first ([`zone_verdict`]). At a held zone, a sender that a rule names
/// is held to the policy. An update over DNS over HTTPS is refused, because the address of its
/// sender can come from a header of a proxy, which is a claim rather than a handshake (ADR-071).
pub(crate) fn judge(
    zones: &Zones,
    update: &Update<'_>,
    sender: IpAddr,
    transport: Transport,
) -> Verdict {
    match zone_verdict(zones, update.zone(), sender) {
        Err(verdict) => verdict,
        Ok(false) => Verdict::Refused,
        Ok(true) => {
            let zone = zones.covering_in(&update.zone().name, Origin::Operator);
            match transport != Transport::Https
                && zone.is_some_and(|zone| zone.allows(update, sender, transport == Transport::Udp))
            {
                true => Verdict::Allowed,
                false => Verdict::Prohibited,
            }
        }
    }
}

/// Whether `query` is an update: a request whose header reads and carries opcode 5. A response
/// is no request, and the query path drops it.
pub(crate) fn is_update(query: &[u8]) -> bool {
    Header::parse(query)
        .is_ok_and(|header| !header.is_response() && header.flags.opcode() == Opcode::UPDATE)
}

/// The flags of every answer to an update: QR and opcode 5. The other bits of an update are the
/// Z field, which a server ignores and sends as zero (RFC 2136 section 2.2). Review found the RD
/// and CD bits of the update copied.
fn flags() -> Flags {
    Flags::query(Opcode::UPDATE).with_kind(MessageKind::Response)
}

/// Write the response to an update, and return its code.
///
/// The response holds the header and the zone section, with the code and nothing else. RFC 2136
/// section 3.8 also lets a server copy every section back, which this server never does, so an
/// answer never grows with the update. An update that did not read gets the header alone. A
/// response carries an OPT record where the update did, with code 18 for a refusal by the policy
/// over a connection. Over UDP the code goes without it, as the refusal of recursion does, because
/// the source of a datagram can be forged. For the same reason an answer over UDP is never longer
/// than the update: a zone section whose name points into the header reads longer than it was
/// written, and then the answer goes without the zone section, with its OPT record where it has
/// one. Review found an update of 18 bytes answered with 27. The answer goes through the writer of
/// every other answer, so it keeps the budget and the padding.
pub(crate) fn write(
    query: &[u8],
    update: Option<&Update<'_>>,
    verdict: Verdict,
    ctx: &crate::QueryContext,
    out: &mut Vec<u8>,
) -> Rcode {
    out.clear();
    let Some(update) = update else {
        out.extend_from_slice(&header_only(query, verdict.rcode()));
        return verdict.rcode();
    };
    // The update as a query, for the budget and the padding, which read the zone section and the
    // OPT record alone.
    let mut asked = Message::query(update.id(), Opcode::UPDATE, update.zone().clone());
    asked.edns = update.edns().cloned();
    let mut response = Message::response_to(&asked, ctx.max_udp_payload);
    response.flags = flags();
    // An OPT record of a version this server does not speak is BADVERS, which `response_to` set
    // (RFC 6891 section 6.1.3), and the verdict says nothing then. Review found code 18 beside it.
    if response.rcode() != Rcode::BADVERS {
        response.set_rcode(verdict.rcode());
        if verdict == Verdict::Prohibited && !ctx.transport.is_datagram() {
            response.edns = response
                .edns
                .take()
                .map(|edns| edns.with_extended_errors(&[ExtendedError::new(InfoCode::PROHIBITED)]));
        }
    }
    let budget = match ctx.transport.is_datagram() {
        true => usize::from(asked.effective_payload_size(ctx.max_udp_payload)).min(query.len()),
        false => dns_proto::MAX_MESSAGE_LEN,
    };
    if crate::write_answer(&response, &asked, ctx.transport, out, budget).is_err() {
        // Without the zone section, and with the OPT record, which holds the upper bits of
        // BADVERS. The update held both, so the two fit where it fit. Review found BADVERS sent
        // as NOERROR by a header alone.
        response.questions.clear();
        if crate::write_answer(&response, &asked, ctx.transport, out, budget).is_err() {
            // Not reached: the header and the OPT record of the response fit where the update
            // fit. The header alone carries the code of the verdict, because it cannot carry
            // BADVERS.
            out.clear();
            out.extend_from_slice(&header_only(query, verdict.rcode()));
            return verdict.rcode();
        }
    }
    response.rcode()
}

/// A response with nothing in it but a header: the identifier of `query`, the flags of
/// [`flags`], the low four bits of `rcode`, and every count zero. Twelve bytes, never more than
/// the update, whose header holds twelve.
fn header_only(query: &[u8], rcode: Rcode) -> [u8; 12] {
    let mut header = [0u8; 12];
    if let [high, low, ..] = query {
        header[0] = *high;
        header[1] = *low;
    }
    // QR, and opcode 5 in the four bits below it: the flags of [`flags`], whose wire value
    // `dns-proto` keeps to itself.
    header[2] = 0x80 | (5 << 3);
    // The mask leaves four bits, which a byte holds. `try_from` is for the lint of a cast.
    header[3] = u8::try_from(rcode.value() & 0x0f).unwrap_or_default();
    header
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;
    use std::time::Instant;

    use dns_proto::{Edns, Name, RData, Record, RecordType, Ttl};
    use zone::{NamePattern, UpdatePolicy, UpdateRule, UpdateTypes, Zone, ZoneId};

    use super::*;
    use crate::{DnsService, QueryContext, Relays, Response};

    /// `example.test`, whose policy lets `192.0.2.1` change the A records below its apex over UDP,
    /// and `quiet.test`, which has no policy.
    fn zones() -> Arc<Zones> {
        let zone = |apex: &str| {
            let text = format!(
                "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ( 1 3600 600 604800 300 )\n\
                 @ IN NS ns.{apex}.\nns IN A 192.168.1.1\n"
            );
            let id = ZoneId::new(&apex.replace('.', "-")).unwrap();
            Zone::read(id, Name::from_text(apex).unwrap(), &text).unwrap()
        };
        let rule = UpdateRule::new(
            vec![dns_proto::IpNet::parse("192.0.2.1").unwrap()],
            vec![NamePattern::parse("*.example.test").unwrap()],
            UpdateTypes::Only(vec![RecordType::A]),
            true,
        )
        .unwrap();
        let held = zone("example.test").with_policy(UpdatePolicy::new(vec![rule]));
        Arc::new(Zones::new(vec![held, zone("quiet.test")], zone::Served::Upstream).unwrap())
    }

    /// An update of `zone`, with the type of its zone section and these records in its update
    /// section, and an OPT record where `edns` says so.
    fn update(zone: &str, qtype: RecordType, records: &[Record<'_>], edns: bool) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0x28, 0x00, 0x00, 0x01, 0x00, 0x00];
        out.extend_from_slice(&u16::try_from(records.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&u16::from(edns).to_be_bytes());
        Name::from_text(zone).unwrap().write(&mut out);
        out.extend_from_slice(&qtype.value().to_be_bytes());
        out.extend_from_slice(&[0x00, 0x01]);
        for record in records {
            record.write(&mut out).unwrap();
        }
        if edns {
            out.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        }
        out
    }

    fn add(owner: &str, rdata: RData<'static>) -> Record<'static> {
        let ttl = Ttl::new(300).unwrap();
        Record::new(Name::from_text(owner).unwrap(), Class::IN, ttl, rdata)
    }

    fn address() -> RData<'static> {
        RData::A("192.0.2.77".parse().unwrap())
    }

    fn context(client: &str, transport: Transport) -> QueryContext {
        QueryContext {
            client: format!("{client}:53535").parse().unwrap(),
            arrived_on: "192.0.2.53:53".parse().unwrap(),
            transport,
            max_udp_payload: Edns::DEFAULT_PAYLOAD_SIZE,
            received_at: Instant::now(),
            client_address: None,
            relays: Relays::PLAIN,
            gate: None,
        }
    }

    /// The bytes of the response to `query` under `ctx`.
    async fn bytes(query: &[u8], ctx: QueryContext) -> Vec<u8> {
        let service = DnsService::new().with_zones(zones());
        let mut out = Vec::new();
        let response = service.handle(query, ctx, &mut out).await;
        assert_eq!(response, Response::Answered);
        out
    }

    /// The response to `query` under `ctx`, read back, with the codes of its Extended DNS Errors.
    async fn ask_with(query: &[u8], ctx: QueryContext) -> (Message<'static>, Vec<u16>) {
        let out = bytes(query, ctx).await;
        let message = Message::parse(&out).unwrap().into_owned();
        let codes = message.edns.as_ref().map_or_else(Vec::new, |edns| {
            edns.extended_errors()
                .map(|error| error.unwrap().code().value())
                .collect()
        });
        (message, codes)
    }

    /// The response to `query` from `client` over `transport`.
    async fn ask(query: &[u8], client: &str, transport: Transport) -> (Message<'static>, Vec<u16>) {
        ask_with(query, context(client, transport)).await
    }

    /// An update with one prerequisite that breaks its format: a lifetime that is not zero.
    fn broken(zone: &str) -> Vec<u8> {
        let mut query = update(zone, RecordType::SOA, &[], false);
        query[7] = 1;
        Name::from_text(&format!("x.{zone}"))
            .unwrap()
            .write(&mut query);
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0, 0, 0, 1, 0, 4, 192, 0, 2, 1]);
        query
    }

    /// An update that the policy covers passes every check, and this build answers it NOTIMP
    /// until the channel lands. The response is the header and the zone section, with QR and
    /// opcode 5 and no other flag, though the update set the reserved bits of RD and CD.
    #[tokio::test]
    async fn an_update_inside_the_policy_passes_the_branch() {
        let mut query = update(
            "example.test",
            RecordType::SOA,
            &[add("laptop.example.test", address())],
            false,
        );
        query[2] |= 0x01;
        query[3] |= 0x10;
        for transport in [Transport::Udp, Transport::Tcp] {
            let out = bytes(&query, context("192.0.2.1", transport)).await;
            assert_eq!(&out[2..4], &[0xa8, 0x04], "{transport:?}");
            let message = Message::parse(&out).unwrap();
            assert_eq!(message.rcode(), Rcode::NOTIMP, "{transport:?}");
            assert_eq!(message.id, 0x1234);
            assert_eq!(message.questions.len(), 1);
            assert_eq!(
                message.questions[0].name,
                Name::from_text("example.test").unwrap()
            );
            assert!(message.answers.is_empty() && message.authorities.is_empty());
            assert!(
                message.edns.is_none(),
                "no OPT record where the update had none"
            );
        }
    }

    /// The sender is the client that a trusted proxy named, where one did.
    #[tokio::test]
    async fn the_sender_is_the_client_of_the_query() {
        let query = update(
            "example.test",
            RecordType::SOA,
            &[add("laptop.example.test", address())],
            true,
        );
        let mut ctx = context("198.51.100.7", Transport::Tcp);
        ctx.client_address = Some("192.0.2.1".parse().unwrap());
        let (message, _) = ask_with(&query, ctx).await;
        assert_eq!(message.rcode(), Rcode::NOTIMP);
        assert!(
            message.edns.is_some(),
            "an OPT record where the update had one"
        );
    }

    /// A deletion of class ANY carries no data, which `Message::parse` refuses. The branch reads
    /// it before that parse, so it is answered.
    #[tokio::test]
    async fn a_deletion_of_class_any_is_answered() {
        let mut query = update("example.test", RecordType::SOA, &[], false);
        query[9] = 1;
        Name::from_text("laptop.example.test")
            .unwrap()
            .write(&mut query);
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0xff, 0, 0, 0, 0, 0, 0]);
        let (message, _) = ask(&query, "192.0.2.1", Transport::Udp).await;
        assert_eq!(message.rcode(), Rcode::NOTIMP);
    }

    /// An update from a sender that a rule names, outside the policy, is REFUSED with code 18
    /// over a connection, and without it over UDP. An update over DNS over HTTPS is refused the
    /// same way.
    #[tokio::test]
    async fn a_refusal_by_the_policy_names_itself_over_a_connection() {
        let text = add(
            "laptop.example.test",
            RData::Txt(dns_proto::TxtData::new(b"\x01x").unwrap()),
        );
        let outside = update("example.test", RecordType::SOA, &[text], true);
        let (message, codes) = ask(&outside, "192.0.2.1", Transport::Tcp).await;
        assert_eq!((message.rcode(), codes), (Rcode::REFUSED, vec![18]));
        let (message, codes) = ask(&outside, "192.0.2.1", Transport::Udp).await;
        assert_eq!((message.rcode(), codes), (Rcode::REFUSED, vec![]));
        assert!(message.edns.is_some(), "the OPT record without the code");

        let inside = update(
            "example.test",
            RecordType::SOA,
            &[add("laptop.example.test", address())],
            true,
        );
        let (message, codes) = ask(&inside, "192.0.2.1", Transport::Https).await;
        assert_eq!(
            (message.rcode(), codes),
            (Rcode::REFUSED, vec![18]),
            "DNS over HTTPS"
        );
    }

    /// A sender that no rule of the zone names learns nothing: a held apex, a zone without a
    /// policy, a name below a held apex and a name of no zone all get REFUSED without a code.
    /// NOTAUTH goes to a sender that a rule of the covering zone names.
    #[tokio::test]
    async fn a_stranger_learns_no_zone() {
        let inside = update(
            "example.test",
            RecordType::SOA,
            &[add("laptop.example.test", address())],
            true,
        );
        let below = update("sub.example.test", RecordType::SOA, &[], true);
        let quiet = update("quiet.test", RecordType::SOA, &[], true);
        let elsewhere = update("other.test", RecordType::SOA, &[], true);
        for query in [&inside, &below, &quiet, &elsewhere] {
            let (message, codes) = ask(query, "198.51.100.7", Transport::Tcp).await;
            assert_eq!((message.rcode(), codes), (Rcode::REFUSED, vec![]));
            let (message, codes) = ask(query, "192.0.2.1", Transport::Tcp).await;
            let expected = match query {
                query if query == &inside => (Rcode::NOTIMP, vec![]),
                query if query == &below => (Rcode::NOTAUTH, vec![]),
                _ => (Rcode::REFUSED, vec![]),
            };
            assert_eq!((message.rcode(), codes), expected);
        }
    }

    /// The zone decides before the format of a later record: a stranger gets the REFUSED of a
    /// name outside every zone, a sender named below a held apex NOTAUTH, and a sender named at
    /// it FORMERR (RFC 2136 section 3.1.1).
    #[tokio::test]
    async fn the_zone_decides_before_the_records() {
        let cases = [
            ("example.test", "192.0.2.1", Rcode::FORMERR),
            ("example.test", "198.51.100.7", Rcode::REFUSED),
            ("sub.example.test", "192.0.2.1", Rcode::NOTAUTH),
            ("other.test", "192.0.2.1", Rcode::REFUSED),
        ];
        for (zone, client, rcode) in cases {
            let out = bytes(&broken(zone), context(client, Transport::Udp)).await;
            assert_eq!(out.len(), 12, "the header alone, {zone} from {client}");
            assert_eq!(
                &out[..4],
                &[0x12, 0x34, 0xa8, u8::try_from(rcode.value()).unwrap()]
            );
        }
    }

    /// An OPT record of version 1 gets BADVERS, before the policy has a say, and without code 18.
    #[tokio::test]
    async fn an_unknown_edns_version_is_badvers() {
        let text = add(
            "laptop.example.test",
            RData::Txt(dns_proto::TxtData::new(b"\x01x").unwrap()),
        );
        let mut query = update("example.test", RecordType::SOA, &[text], true);
        let version = query.len() - 5;
        query[version] = 1;
        for transport in [Transport::Udp, Transport::Tcp] {
            let (message, codes) = ask(&query, "192.0.2.1", transport).await;
            assert_eq!((message.rcode(), codes), (Rcode::BADVERS, vec![]));
        }
    }

    /// A zone section of another type is FORMERR, and one of class ANY or NONE names no zone and
    /// is REFUSED. Both answer with the header alone and the identifier of the update. A zone
    /// section of class CH reads and names no zone of this server.
    #[tokio::test]
    async fn a_zone_section_that_does_not_read_gets_the_header_alone() {
        let typed = update("example.test", RecordType::A, &[], false);
        let out = bytes(&typed, context("192.0.2.1", Transport::Udp)).await;
        assert_eq!(out, [0x12, 0x34, 0xa8, 0x01, 0, 0, 0, 0, 0, 0, 0, 0]);

        for (class, rcode) in [
            ([0x00, 0xff], 0x05),
            ([0x00, 0xfe], 0x05),
            ([0x00, 0x03], 0x05),
        ] {
            let mut query = update("example.test", RecordType::SOA, &[], false);
            let at = query.len() - 2;
            query[at..].copy_from_slice(&class);
            let out = bytes(&query, context("192.0.2.1", Transport::Udp)).await;
            assert_eq!(&out[..4], &[0x12, 0x34, 0xa8, rcode], "{class:?}");
        }
    }

    /// A zone name that points into the header reads longer than it was written. Over UDP the
    /// answer is never longer than the update, so it goes without the zone section, and keeps the
    /// OPT record that carries BADVERS. Review found an update of 18 bytes answered with 27, and
    /// then BADVERS sent as NOERROR.
    #[tokio::test]
    async fn an_answer_over_udp_never_outgrows_the_update() {
        let mut query = vec![
            0x09, 0x41, 0x28, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00,
            0x00, 0x06, 0x00, 0x01,
        ];
        assert!(
            Update::parse(&query).is_ok(),
            "a name that points into the header"
        );
        let out = bytes(&query, context("192.0.2.1", Transport::Udp)).await;
        assert!(
            out.len() <= query.len(),
            "{} bytes to {}",
            out.len(),
            query.len()
        );
        assert_eq!(&out[..4], &[0x09, 0x41, 0xa8, 0x05]);

        query[11] = 1;
        query.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x01, 0, 0, 0, 0]);
        let out = bytes(&query, context("192.0.2.1", Transport::Udp)).await;
        assert!(
            out.len() <= query.len(),
            "{} bytes to {}",
            out.len(),
            query.len()
        );
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::BADVERS);
        assert!(message.questions.is_empty());
    }

    /// A response with opcode 5 is no request, and the query path drops it.
    #[tokio::test]
    async fn a_response_with_opcode_five_is_dropped() {
        let mut query = update("example.test", RecordType::SOA, &[], false);
        query[2] |= 0x80;
        assert!(!is_update(&query));
        let service = DnsService::new().with_zones(zones());
        let mut out = Vec::new();
        let ctx = context("192.0.2.1", Transport::Udp);
        assert_eq!(service.handle(&query, ctx, &mut out).await, Response::Drop);
    }
}
