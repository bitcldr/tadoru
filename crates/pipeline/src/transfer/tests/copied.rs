//! A secondary of this server serves a transfer out of its copy: AXFR, an IXFR of the differences
//! of an incremental load, and the SOA of a current client. The first message of each carries
//! EDNS EXPIRE where the query asked for it, the deadline of the copy, and no later message
//! does. A secondary that holds no copy, and one whose copy expired, answer SERVFAIL.

use std::time::{Duration, SystemTime};

use dns_proto::Expire;
use dns_proto::transfer::Difference;
use zone::copy::{Copy, CopyDeadline};
use zone::{Fresh, Notifiers, Overrides, Owners, Publish, Published};

use super::*;

/// The client of every test, which the rules of [`gated`] allow.
const CLIENT: &str = "192.0.2.1";

/// The seconds that the deadline of each copy holds at the start of each test.
const LEFT: u64 = 1_000;

/// The apex of every copy of these tests.
const APEX: &str = "example.test.";

/// Enough records of 200 octets that a whole transfer of the zone takes several messages.
const PADDING: usize = 1_500;

fn apex() -> Name<'static> {
    Name::from_text(APEX).expect("a name")
}

fn id() -> zone::ZoneId {
    zone::ZoneId::new("example-test").expect("an id")
}

/// The zone at `serial` that the primary sends: its SOA, its NS and `ns`, `h03` at `last`, and
/// [`PADDING`] text records.
fn sent(serial: u32, last: u8) -> zone::Zone {
    let mut text = format!(
        "$TTL 300\n@ IN SOA ns.example.test. admin.example.test. ( {serial} 3600 600 604800 300 )\n\
         @ IN NS ns.example.test.\nns IN A 192.0.2.53\nh03 IN A 192.0.2.{last}\n"
    );
    let filler = "x".repeat(200);
    for at in 0..PADDING {
        text.push_str(&format!("t{at:04} IN TXT \"{filler}\"\n"));
    }
    zone::Zone::read(id(), apex(), &text).expect("a zone this test wrote")
}

/// The overrides of a secondary of `192.0.2.53`.
fn of_a_secondary() -> Overrides {
    let primaries = vec![SocketAddr::new(
        "192.0.2.53".parse().expect("an address"),
        53,
    )];
    Overrides::default().with_notifiers(Notifiers::new(primaries, None))
}

/// The copy that a whole transfer of `zone` gives, with the values of the secondary.
fn whole(zone: &zone::Zone) -> Copy {
    let mut records: Vec<_> = zone.transfer_order().cloned().collect();
    // The closing SOA is the opening one again.
    records.pop();
    let served = zone::Zone::unloaded(id(), apex()).with_overrides(of_a_secondary());
    Copy::whole(id(), apex(), records)
        .expect("a copy")
        .with_values_of(&served)
}

/// The set that serves `copy`, published fresh for `fresh`.
fn fresh(copy: &Copy, fresh: Fresh) -> zone::Zones {
    let empty = zone::Zones::new(Vec::new(), zone::Served::Upstream).expect("no zone");
    let after = zone::Zones::new(vec![copy.zone().clone()], zone::Served::Upstream).expect("a set");
    after
        .with_published(
            &empty,
            &[Published {
                id: &id(),
                how: Publish::Fresh(fresh),
            }],
        )
        .expect("a publish")
        .zones
}

/// The set after the incremental load of the copy at 3 onto `before`, which serves `copy` at 2:
/// the copy after the differences of the transfer, published as `config` publishes a copy, at the
/// owners of its differences, with the values of the secondary. The copy at 3 answers by a cell of
/// its own.
fn loaded(before: &zone::Zones, copy: &Copy, deadline: &CopyDeadline) -> (zone::Zones, Copy) {
    let difference: Difference = copy
        .zone()
        .difference(&sent(3, 203), Owners::All, usize::MAX)
        .expect("a difference");
    let owners: Vec<Name<'static>> = difference
        .records()
        .map(|record| record.name.clone())
        .collect();
    let served = zone::Zone::unloaded(id(), apex()).with_overrides(of_a_secondary());
    let next = copy
        .apply([&difference])
        .expect("an apply")
        .with_values_of(&served)
        .with_deadline(deadline);
    let after = before
        .with_zone(Arc::clone(next.shared_zone()))
        .expect("the same zone");
    let how = Publish::Journal { owners: &owners };
    let published = after
        .with_published(before, &[Published { id: &id(), how }])
        .expect("a publish")
        .zones;
    (published, next)
}

/// A service of `set` under the gate `Incremental`, whose rules allow [`CLIENT`].
fn gated(set: zone::Zones) -> DnsService {
    let service = DnsService::new()
        .with_transfer_limits(roomy())
        .with_zones(Arc::new(set))
        .open_to_every_address();
    let settings = crate::Settings {
        zone_transfer: rules(&[&[CLIENT]]),
        ixfr: crate::Ixfr::Incremental,
        ..service.settings()
    };
    service.built_with(settings)
}

/// `message` with an OPT record that asks for EDNS EXPIRE.
fn asking(mut message: Message<'static>) -> Message<'static> {
    message.edns = Some(Edns::new(1232).with_expire(Some(Expire::Asked)));
    message
}

fn ixfr_from(serial: u32) -> Message<'static> {
    let mut message = query(APEX, RecordType::IXFR, true);
    message.authorities.push(soa_at(APEX, Class::IN, serial));
    message
}

/// The EDNS EXPIRE of each message of `transfer`, in order.
fn expires(transfer: &Transfer) -> Vec<Option<Expire>> {
    transfer
        .messages()
        .map(|message| {
            let message = message.expect("no record too large");
            Message::parse(&message)
                .expect("a message that reads")
                .edns
                .as_ref()
                .and_then(Edns::expire)
        })
        .collect()
}

/// Whether `expire` holds what is left of [`LEFT`], a few seconds for a slow run taken off.
fn left_of_the_cell(expire: Option<Expire>) -> bool {
    matches!(expire, Some(Expire::Seconds(seconds))
        if u64::from(seconds) <= LEFT && u64::from(seconds) + 30 >= LEFT)
}

/// The copy at 2, answering by a cell `LEFT` seconds away, and the cell.
fn at_two() -> (Copy, CopyDeadline) {
    let cell = CopyDeadline::new(SystemTime::now() + Duration::from_secs(LEFT));
    (whole(&sent(2, 103)).with_deadline(&cell), cell)
}

/// A secondary serves AXFR out of its copy: the stream reads back whole, to the records of the
/// copy, over several messages. Asked for EDNS EXPIRE, its first message carries the seconds left
/// of the deadline of the copy, and no later message carries the option. The control: the same
/// query with no ask carries none in any message. Break: an option on each message gives the later
/// ones one.
#[tokio::test]
async fn a_secondary_serves_axfr_out_of_its_copy_with_expire_on_the_first_message() {
    let (copy, _) = at_two();
    let service = gated(fresh(&copy, Fresh::Start));
    let asked = transfer(
        ask(
            &service,
            &asking(query(APEX, RecordType::AXFR, true)),
            context(CLIENT, Transport::Tcp),
        )
        .await,
    );
    reads_whole(&asked);
    let each = expires(&asked);
    assert!(each.len() > 2, "several messages: {}", each.len());
    assert!(left_of_the_cell(each[0]), "{:?}", each[0]);
    assert!(each[1..].iter().all(Option::is_none), "{each:?}");
    let plain = transfer(ask(&service, &axfr(), context(CLIENT, Transport::Tcp)).await);
    assert!(expires(&plain).iter().all(Option::is_none));
}

/// After an incremental load, a secondary serves an IXFR of the differences of that load out of
/// its copy: a client at the serial before gets the run, which applies to its copy and gives the
/// copy that serves, and the first message carries the deadline of the new copy. A client at the
/// serial of the copy gets its SOA, with the option, over TCP and over UDP. Break: a transfer
/// decision that refuses a copy refuses both.
#[tokio::test]
async fn a_secondary_serves_ixfr_after_an_incremental_load() {
    let (copy, _) = at_two();
    let before = fresh(&copy, Fresh::Start);
    let cell = CopyDeadline::new(SystemTime::now() + Duration::from_secs(LEFT));
    let (after, next) = loaded(&before, &copy, &cell);
    let service = gated(after);
    let run = transfer(
        ask(
            &service,
            &asking(ixfr_from(2)),
            context(CLIENT, Transport::Tcp),
        )
        .await,
    );
    assert_eq!(run.kind(), super::super::TransferKind::IxfrIncremental);
    let mode = Mode::Ixfr {
        serial: Serial::new(2),
        datagram: false,
    };
    let Transferred::Incremental { differences, .. } = read_back(&run, mode) else {
        panic!("not an incremental answer");
    };
    let applied = copy.apply(differences.iter()).expect("an apply");
    assert_eq!(
        sorted(applied.received()),
        sorted(next.received()),
        "the run gives the copy that serves"
    );
    let each = expires(&run);
    assert!(left_of_the_cell(each[0]), "{each:?}");
    assert!(each[1..].iter().all(Option::is_none), "{each:?}");
    let current = ask(
        &service,
        &asking(ixfr_from(3)),
        context(CLIENT, Transport::Tcp),
    )
    .await;
    let (message, _) = single(&current);
    assert_eq!(message.answers.len(), 1, "the SOA alone");
    assert!(left_of_the_cell(
        message.edns.as_ref().and_then(Edns::expire)
    ));
    for serial in [3, 2] {
        let message = datagram(&service, &asking(ixfr_from(serial))).await;
        assert_eq!(message.rcode(), Rcode::NOERROR, "{serial}");
        assert_eq!(message.answers.len(), 1, "the SOA alone, {serial}");
        assert!(message.flags.authoritative());
        assert!(left_of_the_cell(
            message.edns.as_ref().and_then(Edns::expire)
        ));
    }
}

/// The answer of `service` to `message` from [`CLIENT`] over UDP.
async fn datagram(service: &DnsService, message: &Message<'_>) -> Message<'static> {
    let mut out = Vec::new();
    let response = service
        .handle(&wire(message), context(CLIENT, Transport::Udp), &mut out)
        .await;
    assert_eq!(response, Response::Answered);
    Message::parse(&out).expect("an answer").into_owned()
}

/// Inside the whole-zone time of its apex, an IXFR over UDP gets TC with AA set and no record,
/// which sends the client to TCP. Asked, that answer carries the deadline of the copy too. The
/// control: with no ask it carries none. Break: no option on the answer of `over_tcp`.
#[tokio::test]
async fn the_tc_answer_of_the_whole_zone_time_carries_expire() {
    let (copy, _) = at_two();
    let service = gated(fresh(&copy, Fresh::WholeZoneTime));
    let message = datagram(&service, &asking(ixfr_from(1))).await;
    assert!(message.flags.truncated() && message.flags.authoritative());
    assert!(message.answers.is_empty());
    assert!(left_of_the_cell(
        message.edns.as_ref().and_then(Edns::expire)
    ));
    let plain = datagram(&service, &ixfr_from(1)).await;
    assert!(plain.flags.truncated());
    assert_eq!(plain.edns.as_ref().and_then(Edns::expire), None);
}

/// A secondary that holds no copy and one whose copy expired answer every transfer SERVFAIL, with
/// no record and no EXPIRE: AXFR and IXFR over TCP, and IXFR over UDP. A copy past its cell with no
/// stop published answers the same. The control: the copy that serves gives the zone. Breaks: a
/// stopped copy served as it is gives the expired one the zone; the read of `zone.stopped()` alone
/// in the decision of a transfer streams the copy past its cell.
#[tokio::test]
async fn an_unloaded_and_an_expired_secondary_answer_a_transfer_servfail() {
    let unloaded = zone::Zone::unloaded(id(), apex()).with_overrides(of_a_secondary());
    let (copy, _) = at_two();
    let expired = fresh(&copy, Fresh::Start).with_stopped(&[(id(), Arc::from("expired"))]);
    let passed = CopyDeadline::new(SystemTime::now() - Duration::from_secs(60));
    let past = fresh(&whole(&sent(2, 103)).with_deadline(&passed), Fresh::Start);
    let sets = [
        (
            "unloaded",
            zone::Zones::new(vec![unloaded], zone::Served::Upstream).expect("a set"),
        ),
        ("expired", expired),
        ("past its cell", past),
    ];
    for (name, set) in sets {
        let service = gated(set);
        for asked in [query(APEX, RecordType::AXFR, true), ixfr_from(1)] {
            let answer = ask(&service, &asking(asked), context(CLIENT, Transport::Tcp)).await;
            let (message, _) = single(&answer);
            assert_eq!(message.rcode(), Rcode::SERVFAIL, "{name}");
            assert!(message.answers.is_empty(), "{name}");
            assert_eq!(message.edns.as_ref().and_then(Edns::expire), None, "{name}");
        }
        let message = datagram(&service, &asking(ixfr_from(1))).await;
        assert_eq!(message.rcode(), Rcode::SERVFAIL, "{name} over UDP");
        assert_eq!(message.edns.as_ref().and_then(Edns::expire), None, "{name}");
    }
    let service = gated(fresh(&copy, Fresh::Start));
    reads_whole(&transfer(
        ask(&service, &axfr(), context(CLIENT, Transport::Tcp)).await,
    ));
}

/// The message that ends a transfer early carries no EDNS EXPIRE, though the query asked and the
/// first message carries it: its OPT record holds no option. Break: the terminator built with the
/// option of the first message.
#[tokio::test]
async fn the_terminator_of_a_transfer_carries_no_expire() {
    let (copy, _) = at_two();
    let service = gated(fresh(&copy, Fresh::Start));
    let asked = transfer(
        ask(
            &service,
            &asking(query(APEX, RecordType::AXFR, true)),
            context(CLIENT, Transport::Tcp),
        )
        .await,
    );
    assert!(left_of_the_cell(expires(&asked)[0]));
    let ended = Message::parse(&asked.terminator(Rcode::SERVFAIL))
        .expect("a terminator that reads")
        .into_owned();
    assert_eq!(ended.rcode(), Rcode::SERVFAIL);
    assert!(ended.edns.is_some(), "an OPT record, as the query had one");
    assert_eq!(ended.edns.as_ref().and_then(Edns::expire), None);
}
