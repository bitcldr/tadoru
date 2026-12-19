//! The catalog zones of the stream mode of the fuzz target `pipeline`, with the gate shut.
//!
//! A catalog zone reaches the pipeline as a zone that `zone::catalog::build` made, with the values
//! of `zone.toml`. Its `query_from` is loopback alone unless the file says more, so no client of
//! the target may ask it by default. The fixture holds three zones beside the others:
//!
//! - [`OPEN`], a catalog zone whose `query_from` holds the named client and loopback, open to a
//!   transfer from the named client. Its transfer reads back to its records, as the transfer of a
//!   primary does, and its first message carries the EXPIRE field of its SOA, [`CATALOG_EXPIRE`].
//! - [`CLOSED`], a catalog zone with the `query_from` of its kind, loopback alone, and a transfer
//!   rule that names the named client. Every client of the target is a stranger to it: a transfer
//!   query of it or of a name below it, from the named client too, gets the answer of a name
//!   outside every zone, and never a transfer. An answer to any query of a name at or below it
//!   holds no record whose owner is at or below its apex, in any section, and does not carry AA
//!   with NOERROR.
//! - [`PARENT`], a primary open to a transfer from the named client, above [`CLOSED`]. A transfer
//!   of it would hold the names of the catalog zone below, which refuses the named client by its
//!   `query_from`. So a well-shaped transfer query of its apex from the named client, on a channel
//!   that the gate admits, gets REFUSED with every section empty, and code 18 with the text
//!   [`DESCENDANT`] where the query has an OPT record.

use dns_proto::{Message, Name, Rcode, Serial};

use super::{DESCENDANT, Due};

/// The catalog zone open to the named client.
pub(super) const OPEN: &str = "catalog.test";

/// The catalog zone that answers loopback alone, below [`PARENT`].
pub(super) const CLOSED: &str = "catalog.parent.test";

/// The primary above [`CLOSED`].
pub(super) const PARENT: &str = "parent.test";

/// The refresh and the retry of the SOA of the catalog zones, as `[zones]` gives them by default.
const TIMERS: zone::catalog::Timers = zone::catalog::Timers::new(3_600, 600);

/// The EXPIRE field of the SOA of [`OPEN`]: 28 days, the least of a catalog zone.
pub(super) const CATALOG_EXPIRE: u32 = TIMERS.expire();

/// The `query_from` of a catalog zone that its `zone.toml` does not write: loopback alone.
fn loopback() -> Option<Vec<dns_proto::IpNet>> {
    Some(vec![
        dns_proto::IpNet::parse("127.0.0.0/8")?,
        dns_proto::IpNet::parse("::1/128")?,
    ])
}

/// The members of each catalog zone of the fixture: one with two groups, one with a `coo`, and one
/// with neither.
fn listings() -> Option<Vec<zone::catalog::Listing>> {
    let epoch = zone::catalog::Epoch::default();
    let groups = vec![
        zone::catalog::GroupValue::new(b"first")?,
        zone::catalog::GroupValue::new(b"second")?,
    ];
    Some(vec![
        zone::catalog::Listing::new(Name::from_text("one.example")?, epoch).with_groups(groups),
        zone::catalog::Listing::new(Name::from_text("two.example")?, epoch)
            .with_coo(Some(Name::from_text("other.catalog.example")?)),
        zone::catalog::Listing::new(Name::from_text("three.example")?, epoch),
    ])
}

/// The catalog zone at `apex`, as `config` builds it, with `query_from` and the transfer rule of
/// [`super::named_alone`].
fn catalog_at(apex: &str, query_from: Option<Vec<dns_proto::IpNet>>) -> Option<zone::Zone> {
    let (id, name) = super::named_zone(apex)?;
    let built = zone::catalog::build(id, name, &listings()?, Serial::new(1), TIMERS).ok()?;
    Some(built.with_overrides(
        zone::Overrides::new(None, None, query_from).with_transfer(super::named_alone()),
    ))
}

/// The zones of the module documentation: [`OPEN`], [`PARENT`] and [`CLOSED`]. Where `leaky`,
/// [`CLOSED`] answers the named client too, so a test can take a real answer or transfer of it that
/// the checks must refuse.
pub(super) fn zones(leaky: bool) -> [Option<zone::Zone>; 3] {
    let open = loopback().and_then(|mut query_from| {
        query_from.push(dns_proto::IpNet::parse("192.168.0.1")?);
        catalog_at(OPEN, Some(query_from))
    });
    let text = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                ns IN A 192.168.0.53\nhost IN A 192.168.0.10\n";
    let parent = super::named_zone(PARENT)
        .and_then(|(id, apex)| zone::Zone::read(id, apex, text).ok())
        .map(|read| {
            read.with_overrides(
                zone::Overrides::new(None, None, None).with_transfer(super::named_alone()),
            )
        });
    let closed = loopback().and_then(|mut query_from| {
        if leaky {
            query_from.push(dns_proto::IpNet::parse("192.168.0.1")?);
        }
        catalog_at(CLOSED, Some(query_from))
    });
    [open, parent, closed]
}

/// Whether `name` is at or below [`CLOSED`].
pub(super) fn under_closed(name: &Name<'_>) -> bool {
    Name::from_text(CLOSED).is_some_and(|apex| name.is_subdomain_of(&apex))
}

/// Whether `query` reads and asks a name at or below [`CLOSED`], to which every client of the
/// target is a stranger.
pub(super) fn asks_closed(query: &[u8]) -> bool {
    Message::parse(query).is_ok_and(|request| {
        request
            .questions
            .first()
            .is_some_and(|question| under_closed(&question.name))
    })
}

/// What a transfer query of `name` from the named client gets past the checks before a zone:
/// REFUSED with [`DESCENDANT`] at the apex of [`PARENT`], whose transfer would hold [`CLOSED`].
pub(super) fn due(name: &Name<'_>) -> Option<Due> {
    let parent = Name::from_text(PARENT)?;
    (name == &parent).then_some(Due::Refused(DESCENDANT))
}

/// The rule of [`CLOSED`] over any answer: an answer for a name at or below it holds no record
/// whose owner is at or below its apex, in any section, and does not carry AA with NOERROR.
pub(super) fn leaks_nothing(request: &Message<'_>, answer: &Message<'_>) -> Result<(), String> {
    let Some(question) = request.questions.first() else {
        return Ok(());
    };
    if !under_closed(&question.name) {
        return Ok(());
    }
    let sections = [&answer.answers, &answer.authorities, &answer.additionals];
    if let Some(record) = sections
        .into_iter()
        .flatten()
        .find(|record| under_closed(&record.name))
    {
        return Err(format!(
            "an answer to {} of {} holds a record of {CLOSED}: {} {:?}",
            question.qtype,
            question.name,
            record.name,
            record.rdata.record_type()
        ));
    }
    if answer.flags.authoritative() && answer.rcode() == Rcode::NOERROR {
        return Err(format!(
            "an answer to {} of {} carries AA with NOERROR, and {CLOSED} answers no client",
            question.qtype, question.name
        ));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use dns_proto::{Message, Name, Rcode, RecordType};

    use super::super::tests::{input, query};
    use super::super::{
        Asked, NAMED, OUTSIDE, Outcome, STRANGER, check, checked, context, entered, on_session,
        outside_answer, zones,
    };
    use super::{CLOSED, OPEN, PARENT};
    use crate::{DnsService, Response, Session, Streamed, Transport};

    /// The type of the records of a member node, which no stranger may get.
    const MEMBER_TYPE: RecordType = RecordType::PTR;

    /// The control byte of TCP from the named client, of TCP from a stranger, and of TLS 1.3 with
    /// `dot` and no client key from the named client, in the stream mode.
    const TCP: u8 = 6;
    const TCP_STRANGER: u8 = 16;
    const S2_TLS: u8 = 167;

    /// The control byte of UDP and of TCP in the mode of `handle`.
    const UDP_HANDLE: u8 = 0;
    const TCP_HANDLE: u8 = 1;

    /// The bytes of `message`.
    fn wire(message: &Message<'_>) -> Vec<u8> {
        let mut bytes = Vec::new();
        message.write(&mut bytes).unwrap();
        bytes
    }

    /// The name of a member node of [`CLOSED`]: the label of `one.example` below `zones`.
    fn member_node() -> String {
        let label = zone::catalog::label_of(
            &Name::from_text("one.example").unwrap(),
            zone::catalog::Epoch::default(),
            0,
        );
        format!(
            "{}.zones.{CLOSED}",
            std::str::from_utf8(label.as_bytes()).unwrap()
        )
    }

    /// An update of the zone `apex` that adds one A record, with an OPT record.
    fn update_of(apex: &str) -> Vec<u8> {
        let mut message = Message::query(
            0x6a02,
            dns_proto::Opcode::UPDATE,
            dns_proto::Question {
                name: Name::from_text(apex).unwrap(),
                qtype: RecordType::SOA,
                qclass: dns_proto::Class::IN,
            },
        );
        message.authorities.push(dns_proto::Record::new(
            Name::from_text(&format!("added.{apex}")).unwrap(),
            dns_proto::Class::IN,
            dns_proto::Ttl::new(300).unwrap(),
            dns_proto::RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
        ));
        message.edns = Some(dns_proto::Edns::new(1232));
        wire(&message)
    }

    /// The seeds of the catalog zones in the stream mode, each with what the stream entry must do
    /// with it.
    fn stream_seeds() -> Vec<(&'static str, Vec<u8>, Outcome)> {
        vec![
            (
                "catalog-axfr-open",
                input(TCP, &query(OPEN, RecordType::AXFR, None)),
                Outcome::Transfer,
            ),
            (
                "catalog-ixfr-open-behind",
                input(TCP, &query(OPEN, RecordType::IXFR, Some(0))),
                Outcome::Transfer,
            ),
            (
                "catalog-ixfr-open-current",
                input(TCP, &query(OPEN, RecordType::IXFR, Some(1))),
                Outcome::Once(Rcode::NOERROR),
            ),
            (
                "catalog-axfr-open-stranger",
                input(TCP_STRANGER, &query(OPEN, RecordType::AXFR, None)),
                Outcome::Once(Rcode::REFUSED),
            ),
            (
                "catalog-axfr-closed-named",
                input(TCP, &query(CLOSED, RecordType::AXFR, None)),
                Outcome::Once(Rcode::REFUSED),
            ),
            (
                "catalog-ptr-closed-named",
                input(TCP, &query(&member_node(), MEMBER_TYPE, None)),
                Outcome::Once(Rcode::REFUSED),
            ),
            (
                "catalog-axfr-parent-tcp",
                input(TCP, &query(PARENT, RecordType::AXFR, None)),
                Outcome::Once(Rcode::REFUSED),
            ),
            (
                "catalog-axfr-parent-tls",
                input(S2_TLS, &query(PARENT, RecordType::AXFR, None)),
                Outcome::Once(Rcode::REFUSED),
            ),
        ]
    }

    /// The seeds of the catalog zone of the mode of `handle`, whose checks live in the target.
    fn handle_seeds() -> Vec<(&'static str, Vec<u8>)> {
        let version = query("version.catalog.invalid", RecordType::TXT, None);
        let with_control = |control: u8, bytes: Vec<u8>| {
            let mut seed = vec![control, 0x04, 0xd0];
            seed.extend_from_slice(&bytes);
            seed
        };
        vec![
            ("catalog-udp-version", input(UDP_HANDLE, &version)),
            (
                "catalog-udp-update",
                with_control(UDP_HANDLE, update_of("catalog.invalid")),
            ),
            (
                "catalog-tcp-update",
                with_control(TCP_HANDLE, update_of("catalog.invalid")),
            ),
        ]
    }

    /// The seeds of the catalog zones: `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p pipeline seeds`
    /// writes them to `fuzz/seeds/pipeline/`. Each seed of the stream mode passes the checks with
    /// the outcome it was written for, and each seed of the mode of `handle` is of that mode.
    /// Breaks: `descendant_refuses` gives `false`; a transfer takes no account of `query_from`;
    /// `may_ask` takes no account of `query_from`.
    #[tokio::test]
    async fn seeds_of_the_catalog_zones_hold() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/pipeline");
        let write = std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some();
        let stream = stream_seeds()
            .into_iter()
            .map(|(label, bytes, wanted)| (label, bytes, Some(wanted)));
        let handle = handle_seeds()
            .into_iter()
            .map(|(label, bytes)| (label, bytes, None));
        for (label, bytes, wanted) in stream.chain(handle) {
            match wanted {
                Some(wanted) => assert_eq!(checked(&bytes).await, Some(Ok(wanted)), "{label}"),
                None => assert_eq!(checked(&bytes).await, None, "{label} is of the stream mode"),
            }
            let path = dir.join(label);
            if write {
                std::fs::write(&path, &bytes).unwrap();
            }
            assert!(
                std::fs::read(&path).unwrap_or_default() == bytes,
                "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p pipeline seeds"
            );
        }
    }

    /// The answer of a service over `fixture` to `query` over TCP from the named client, or from a
    /// stranger.
    async fn streamed(fixture: Arc<zone::Zones>, query: &[u8], named: bool) -> (Streamed, Vec<u8>) {
        let service = DnsService::new()
            .with_zones(fixture)
            .with_answer_payload(u16::MAX)
            .open_to_every_address();
        let sender = if named { NAMED } else { STRANGER };
        let context = on_session(
            context(sender, Transport::Tcp, 1232).unwrap(),
            None::<Session>,
        );
        let mut out = Vec::new();
        let streamed = entered(&service, query, context, &mut out).await;
        (streamed, out)
    }

    /// The fixture of the mode with [`CLOSED`] open to the named client.
    fn leaky() -> Arc<zone::Zones> {
        let held: Vec<zone::Zone> = zones()
            .iter()
            .filter(|zone| zone.origin() == zone::Origin::Operator)
            .filter(|zone| zone.apex() != &Name::from_text(CLOSED).unwrap())
            .cloned()
            .chain(super::zones(true).into_iter().nth(2).flatten())
            .collect();
        Arc::new(zone::Zones::new(held, zone::Served::Upstream).unwrap())
    }

    /// One input of the mode from the named client over TCP, with the answer outside every zone.
    fn asked<'q>(query: &'q [u8], outside: Option<&'q [u8]>) -> Asked<'q> {
        Asked {
            transport: Transport::Tcp,
            named: true,
            server_limit: 1232,
            query,
            outside,
            session: None,
            signed: None,
        }
    }

    /// The answer of a stranger outside every zone to `query` over TCP.
    async fn outside_of(query: &[u8]) -> Vec<u8> {
        let service = DnsService::new()
            .with_zones(zones())
            .with_answer_payload(u16::MAX)
            .open_to_every_address();
        outside_answer(&service, query, (Transport::Tcp, None), 1232)
            .await
            .unwrap()
    }

    /// An answer for a name below [`CLOSED`] that holds a record of it in the authority section
    /// fails, without AA and NOERROR: NXDOMAIN with AA clear and the SOA of the catalog zone. So
    /// does an answer with AA and NOERROR and every section empty. The real answer passes. Breaks:
    /// the check of a leak skips the authority section; the check takes no account of AA with
    /// NOERROR.
    #[tokio::test]
    async fn an_answer_with_a_record_of_the_closed_catalog_fails() {
        let query = wire(&query(&member_node(), MEMBER_TYPE, None));
        let (_, real) = streamed(zones(), &query, true).await;
        let answered = || Streamed::Once(Response::Answered);
        assert_eq!(
            check(&zones(), &asked(&query, None), answered(), &real),
            Ok(Outcome::Once(Rcode::REFUSED))
        );
        let soa = super::zones(false)[2]
            .as_ref()
            .unwrap()
            .transfer_order()
            .next()
            .cloned()
            .unwrap();
        let mut leaked = Message::parse(&real).unwrap();
        leaked.set_rcode(Rcode::NXDOMAIN);
        leaked.flags = leaked.flags.with_authoritative(false);
        leaked.authorities.push(soa);
        let leaked = wire(&leaked);
        let failure = check(&zones(), &asked(&query, None), answered(), &leaked).unwrap_err();
        assert!(
            failure.contains(&format!("holds a record of {CLOSED}")),
            "{failure}"
        );
        let mut authoritative = Message::parse(&real).unwrap();
        authoritative.set_rcode(Rcode::NOERROR);
        authoritative.flags = authoritative.flags.with_authoritative(true);
        assert!(
            authoritative.answers.is_empty()
                && authoritative.authorities.is_empty()
                && authoritative.additionals.is_empty()
        );
        let authoritative = wire(&authoritative);
        let failure =
            check(&zones(), &asked(&query, None), answered(), &authoritative).unwrap_err();
        assert!(failure.contains("carries AA with NOERROR"), "{failure}");
    }

    /// The named client is a stranger to [`CLOSED`]: its answer to an AXFR of it must be the
    /// answer outside every zone. A NOTAUTH fails as the code of a stranger, and a REFUSED with
    /// code 18 and the text of a zone below fails as an answer that differs from the one outside
    /// every zone. The real answer passes, and `checked` asks the answer outside every zone for it.
    /// Break: the named client at [`CLOSED`] taken as named.
    #[tokio::test]
    async fn the_named_client_is_a_stranger_to_the_closed_catalog() {
        let query = wire(&query(CLOSED, RecordType::AXFR, None));
        let outside = outside_of(&query).await;
        let (_, real) = streamed(zones(), &query, true).await;
        let answered = || Streamed::Once(Response::Answered);
        assert_eq!(
            check(&zones(), &asked(&query, Some(&outside)), answered(), &real),
            Ok(Outcome::Once(Rcode::REFUSED))
        );
        let mut notauth = Message::parse(&real).unwrap();
        notauth.set_rcode(Rcode::NOTAUTH);
        let notauth = wire(&notauth);
        let failure = check(
            &zones(),
            &asked(&query, Some(&outside)),
            answered(),
            &notauth,
        )
        .unwrap_err();
        assert!(
            failure.contains(&format!(
                "a stranger got {:?} to a transfer",
                Rcode::NOTAUTH
            )),
            "{failure}"
        );
        let mut coded = Message::parse(&real).unwrap();
        coded.edns = coded.edns.map(|edns| {
            edns.with_extended_errors(&[dns_proto::ExtendedError::new(
                dns_proto::InfoCode::PROHIBITED,
            )
            .with_text(super::DESCENDANT)])
        });
        let coded = wire(&coded);
        let failure =
            check(&zones(), &asked(&query, Some(&outside)), answered(), &coded).unwrap_err();
        assert!(
            failure.contains("differs from the one outside every zone"),
            "{failure}"
        );
        let data = input(TCP, &Message::parse(&query).unwrap());
        assert_eq!(
            checked(&data).await,
            Some(Ok(Outcome::Once(Rcode::REFUSED)))
        );
        assert!(Name::from_text(OUTSIDE).is_some());
    }

    /// A transfer of [`PARENT`] to the named client is refused with the text of a zone below. A
    /// REFUSED with code 18 and no text fails, as an answer that is not the one due. Break: `due`
    /// gives no refusal for [`PARENT`].
    #[tokio::test]
    async fn the_parent_of_the_closed_catalog_is_refused_with_its_text() {
        let query = wire(&query(PARENT, RecordType::AXFR, None));
        let (_, real) = streamed(zones(), &query, true).await;
        let answered = || Streamed::Once(Response::Answered);
        assert_eq!(
            check(&zones(), &asked(&query, None), answered(), &real),
            Ok(Outcome::Once(Rcode::REFUSED))
        );
        let mut silent = Message::parse(&real).unwrap();
        silent.edns = silent.edns.map(|edns| {
            edns.with_extended_errors(&[dns_proto::ExtendedError::new(
                dns_proto::InfoCode::PROHIBITED,
            )])
        });
        let silent = wire(&silent);
        let failure = check(&zones(), &asked(&query, None), answered(), &silent).unwrap_err();
        assert!(failure.contains("is due"), "{failure}");
    }

    /// A transfer of [`CLOSED`] fails, wherever it comes from: the stream of a service over a
    /// fixture in which the catalog zone answers the named client. Break: [`CLOSED`] gives a
    /// transfer in the checks.
    #[tokio::test]
    async fn a_transfer_of_the_closed_catalog_fails() {
        let query = wire(&query(CLOSED, RecordType::AXFR, None));
        let (stream, out) = streamed(leaky(), &query, true).await;
        assert!(
            matches!(stream, Streamed::Transfer(_)),
            "the leaky fixture transfers"
        );
        let failure = check(&zones(), &asked(&query, None), stream, &out).unwrap_err();
        assert!(
            failure.contains("not the apex of a zone that gives one"),
            "{failure}"
        );
    }
}
