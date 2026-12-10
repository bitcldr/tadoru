//! A copy past its deadline on the query path: it answers as the zone stopped `expired`, before the
//! refresh task publishes the stop, and with no lock of the applier.
//!
//! [`stopped_as`] gives each test of a stop two forms. `Published` is the stop as `config`
//! publishes it. `Expired` is what a held lock of the applier leaves published past a deadline: the
//! copy still serves, with no stop, and its cell has passed. A test runs both forms with the same
//! asserts.

use std::time::{Duration, SystemTime};

use dns_proto::{Expire, Opcode};
use zone::copy::{Copy, CopyDeadline};
use zone::{ZoneId, Zones};

use super::*;
use crate::chase::chain_failure;
use crate::stop::Clock;

/// The two forms of a stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    /// The stop that `config` publishes.
    Published,
    /// A copy with no stop, whose deadline cell passed.
    Expired,
}

impl Stop {
    pub(crate) const BOTH: [Self; 2] = [Self::Published, Self::Expired];
}

/// `set` with each zone of `stops` stopped as `how` says. `Published` is `Zones::with_stopped`, as
/// `config` publishes it. `Expired` is what a held lock of the applier leaves published past a
/// deadline: each zone rebuilt as the copy of a secondary from its own records (`Copy::whole`), with
/// the values of the zone (`with_values_of`) and a deadline cell 60 seconds in the past, still
/// serving, with no stop. Gives the cells, in the order of `stops`, so a test can move them.
pub(crate) fn stopped_as(
    set: &Zones,
    stops: &[(ZoneId, Arc<str>)],
    how: Stop,
) -> (Zones, Vec<CopyDeadline>) {
    if how == Stop::Published {
        return (set.with_stopped(stops), Vec::new());
    }
    let passed = SystemTime::now() - Duration::from_secs(60);
    let (copies, cells) = stops
        .iter()
        .map(|(id, _)| {
            let zone = set
                .iter()
                .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
                .expect("a zone of the set");
            let mut records: Vec<_> = zone.transfer_order().cloned().collect();
            // The closing SOA is the opening one again.
            records.pop();
            let cell = CopyDeadline::new(passed);
            let copy = Copy::whole(id.clone(), zone.apex().clone(), records)
                .expect("the records of a zone make a copy")
                .with_values_of(zone)
                .with_deadline(&cell)
                .into_zone();
            (copy, cell)
        })
        .unzip();
    let set = set
        .with_zones(copies)
        .expect("the copies take their places");
    (set, cells)
}

/// The stop of `apex` that a test names, with the reason that `config` gives a copy past its
/// deadline.
pub(crate) fn expired(apex: &str) -> (ZoneId, Arc<str>) {
    (
        ZoneId::new(&id_of(apex)).unwrap(),
        Arc::from(crate::stop::EXPIRED),
    )
}

/// `set` with each zone of `apexes` a secondary: a zone that names a primary that may notify it,
/// which is how the publish of a stop and the identity of a snapshot know a secondary.
pub(crate) fn secondaries(set: &Zones, apexes: &[&str]) -> Arc<Zones> {
    let primary = std::net::SocketAddr::from(([192, 0, 2, 53], 53));
    let made = apexes
        .iter()
        .map(|apex| {
            let id = ZoneId::new(&id_of(apex)).unwrap();
            let zone = set
                .iter()
                .find(|zone| zone.origin() == zone::Origin::Operator && *zone.id() == id)
                .expect("a zone of the set");
            let notifiers = zone::Notifiers::new(vec![primary], None).expect("a primary");
            let overrides = zone.overrides().clone().with_notifiers(Some(notifiers));
            zone.clone().with_overrides(overrides)
        })
        .collect();
    Arc::new(
        set.with_zones(made)
            .expect("the secondaries take their places"),
    )
}

/// `set`, a set before any stop, with the copy of `apex` loaded again by a check: a copy of its
/// own records, with its values, and a cell [`LEFT`] seconds ahead, so it serves.
pub(crate) fn recovered(set: &Zones, apex: &str) -> (Arc<Zones>, CopyDeadline) {
    let (set, cells) = stopped_as(set, &[expired(apex)], Stop::Expired);
    let cell = cells.into_iter().next().expect("the cell of the copy");
    cell.set(SystemTime::now() + Duration::from_secs(LEFT));
    (Arc::new(set), cell)
}

fn id_of(apex: &str) -> String {
    apex.trim_end_matches('.').replace('.', "-")
}

/// The seconds that a cell holds ahead of the clock in the tests of a copy before its deadline.
const LEFT: u64 = 1_000;

/// `copy.test`, with an address, an alias into `second.test` and a cut at `lab.copy.test`,
/// `second.test` and `home.test`, a primary with an alias into `copy.test`.
fn zones() -> Arc<Zones> {
    let text = |apex: &str, tail: &str| {
        format!(
            "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ( 7 3600 600 604800 300 )\n\
             @ IN NS ns.{apex}.\nns IN A 192.0.2.7\n{tail}"
        )
    };
    let copy = text(
        "copy.test",
        "www IN A 192.0.2.80\nalias IN CNAME www.second.test.\ninzone IN CNAME www.copy.test.\n\
         lab IN NS ns.lab.copy.test.\nns.lab IN A 192.0.2.54\n",
    );
    let second = text("second.test", "www IN A 192.0.2.81\n");
    let home = text(
        "home.test",
        "www IN A 192.0.2.90\ninto IN CNAME www.copy.test.\n",
    );
    zones_from(&[
        ("copy-test", "copy.test.", &copy),
        ("second-test", "second.test.", &second),
        ("home-test", "home.test.", &home),
    ])
}

/// [`zones`] with `copy.test` stopped as `how` says, a service of it, and the cell of the copy for
/// the expired form.
fn copy_stopped(how: Stop) -> (DnsService, Option<CopyDeadline>) {
    let (set, cells) = stopped_as(&zones(), &[expired("copy.test")], how);
    let service = serving(Arc::new(set), Vec::new());
    (service, cells.into_iter().next())
}

/// A query for `name` of `qtype`, with RD clear, and an OPT record that asks for EDNS EXPIRE.
fn asking(name: &str, qtype: RecordType) -> Vec<u8> {
    let mut message = Message::query(
        0x5150,
        Opcode::QUERY,
        Question {
            name: Name::from_text(name).unwrap(),
            qtype,
            qclass: Class::IN,
        },
    );
    message.flags = message.flags.with_recursion_desired(false);
    message.edns = Some(Edns::new(1232).with_expire(Some(Expire::Asked)));
    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    out
}

/// The bytes that `service` answers to `query` over `transport`.
async fn bytes_of(service: &DnsService, query: &[u8], transport: Transport) -> Vec<u8> {
    let mut out = Vec::new();
    let outcome = service.handle(query, context(transport), &mut out).await;
    assert_eq!(outcome, Response::Answered, "it answered nothing");
    out
}

/// The answer of `service` to `query` over `transport`, read back.
async fn answered(service: &DnsService, query: &[u8], transport: Transport) -> Message<'static> {
    Message::parse(&bytes_of(service, query, transport).await)
        .unwrap()
        .into_owned()
}

/// The EDNS EXPIRE of `message`, where its OPT record carries one.
fn expire_in(message: &Message<'_>) -> Option<Expire> {
    message.edns.as_ref().and_then(Edns::expire)
}

/// Whether `message` carries what is left of a cell set [`LEFT`] seconds ahead, a few seconds for a
/// slow run taken off.
fn left_of_the_cell(message: &Message<'_>) -> bool {
    matches!(expire_in(message), Some(Expire::Seconds(seconds))
        if u64::from(seconds) <= LEFT && u64::from(seconds) + 30 >= LEFT)
}

/// The queries of the tests of one zone: the SOA, an address, a type the name does not hold, a
/// name that is not there and a name below the cut, with the code that each gets while the copy
/// serves.
const QUERIES: [(&str, RecordType, Rcode); 5] = [
    ("copy.test.", RecordType::SOA, Rcode::NOERROR),
    ("www.copy.test.", RecordType::A, Rcode::NOERROR),
    ("www.copy.test.", RecordType::MX, Rcode::NOERROR),
    ("none.copy.test.", RecordType::A, Rcode::NXDOMAIN),
    ("www.lab.copy.test.", RecordType::A, Rcode::NOERROR),
];

/// A copy past its deadline, with no stop published, answers each query exactly as the same zone
/// with its stop published, over UDP and over TCP: the same bytes, SERVFAIL, AA clear and no
/// EXPIRE. So does an alias of a primary into it. Break: the read of `zone.stopped()` alone in the
/// answer of a zone gives the A of the copy NOERROR with its address.
#[tokio::test]
async fn a_copy_past_its_deadline_answers_as_its_stop() {
    let (published, _) = copy_stopped(Stop::Published);
    let (expired, cell) = copy_stopped(Stop::Expired);
    assert!(cell.is_some(), "the expired form has a cell");
    let into = ("into.home.test.", RecordType::A, Rcode::NOERROR);
    for (name, qtype, _) in QUERIES.into_iter().chain([into]) {
        for transport in [Transport::Udp, Transport::Tcp] {
            let query = asking(name, qtype);
            let stopped = bytes_of(&published, &query, transport).await;
            let past = bytes_of(&expired, &query, transport).await;
            assert_eq!(past, stopped, "{name} {qtype:?} {transport:?}");
            let message = Message::parse(&past).unwrap();
            assert_eq!(message.rcode(), Rcode::SERVFAIL, "{name} {qtype:?}");
            if name == into.0 {
                // The alias that led into the zone stays in the answer.
                assert_eq!(message.answers.len(), 1, "the alias");
                continue;
            }
            assert!(message.answers.is_empty(), "{name} {qtype:?}");
            assert!(!message.flags.authoritative(), "{name} {qtype:?}");
            assert_eq!(expire_in(&message), None, "{name} {qtype:?}");
        }
    }
}

/// The control of the test above: the same copy with its cell [`LEFT`] seconds ahead answers each
/// query with AA set and what is left of the cell in EXPIRE. Break: a `served` that reads each
/// cell as passed answers SERVFAIL.
#[tokio::test]
async fn a_copy_before_its_deadline_answers() {
    let (service, cell) = copy_stopped(Stop::Expired);
    cell.unwrap()
        .set(SystemTime::now() + Duration::from_secs(LEFT));
    for (name, qtype, rcode) in QUERIES {
        for transport in [Transport::Udp, Transport::Tcp] {
            let message = answered(&service, &asking(name, qtype), transport).await;
            assert_eq!(message.rcode(), rcode, "{name} {qtype:?} {transport:?}");
            if name.starts_with("www.lab.") {
                // A referral: AA clear and no EXPIRE, as for any zone.
                assert!(!message.authorities.is_empty(), "the servers of the cut");
                assert_eq!(expire_in(&message), None);
                continue;
            }
            assert!(message.flags.authoritative(), "{name} {qtype:?}");
            assert!(left_of_the_cell(&message), "{name} {qtype:?}: {message:?}");
        }
    }
}

/// A check that moves the cell later serves the copy again at once, with no publish, and one that
/// brings it earlier stops it at once. Break: a `served` that keeps the first value of each cell
/// that it read answers the second query SERVFAIL.
#[tokio::test]
async fn a_check_that_moves_the_deadline_later_serves_again() {
    let (service, cell) = copy_stopped(Stop::Expired);
    let cell = cell.unwrap();
    let query = asking("www.copy.test.", RecordType::A);
    let past = answered(&service, &query, Transport::Udp).await;
    assert_eq!(past.rcode(), Rcode::SERVFAIL, "past the cell");
    cell.set(SystemTime::now() + Duration::from_secs(LEFT));
    let again = answered(&service, &query, Transport::Udp).await;
    assert_eq!(again.rcode(), Rcode::NOERROR, "after the check");
    assert!(again.flags.authoritative());
    assert_eq!(again.answers.len(), 1);
    assert!(left_of_the_cell(&again), "{again:?}");
    cell.set(SystemTime::now() - Duration::from_secs(60));
    let earlier = answered(&service, &query, Transport::Udp).await;
    assert_eq!(
        earlier.rcode(),
        Rcode::SERVFAIL,
        "a check that brings it earlier"
    );
}

/// A load of a new copy, with a new cell ahead, answers from the new copy: its address and what is
/// left of its cell. Break: a `served` that keeps the cell of the first zone of each id that it saw
/// answers SERVFAIL.
#[tokio::test]
async fn a_load_that_moves_the_deadline_later_serves_its_copy() {
    let (set, _) = stopped_as(&zones(), &[expired("copy.test")], Stop::Expired);
    let set = Arc::new(set);
    let service = serving(Arc::clone(&set), Vec::new());
    let query = asking("www.copy.test.", RecordType::A);
    let past = answered(&service, &query, Transport::Udp).await;
    assert_eq!(past.rcode(), Rcode::SERVFAIL, "past the cell");

    let text = "$TTL 300\n@ IN SOA ns.copy.test. admin.copy.test. ( 8 3600 600 604800 300 )\n\
                @ IN NS ns.copy.test.\nns IN A 192.0.2.7\nwww IN A 192.0.2.88\n";
    let apex = Name::from_text("copy.test.").unwrap();
    let id = ZoneId::new("copy-test").unwrap();
    let sent = zone::Zone::read(id.clone(), apex.clone(), text).unwrap();
    let mut records: Vec<_> = sent.transfer_order().cloned().collect();
    records.pop();
    let cell = CopyDeadline::new(SystemTime::now() + Duration::from_secs(LEFT));
    let copy = Copy::whole(id, apex, records)
        .unwrap()
        .with_deadline(&cell)
        .into_zone();
    service.reload_zones(Arc::new(set.with_zones(vec![copy]).unwrap()), None);
    let loaded = answered(&service, &query, Transport::Udp).await;
    assert_eq!(loaded.rcode(), Rcode::NOERROR, "the new copy serves");
    assert!(
        matches!(loaded.answers[..], [ref record]
            if record.rdata == RData::A("192.0.2.88".parse().unwrap())),
        "{loaded:?}"
    );
    assert!(left_of_the_cell(&loaded), "{loaded:?}");
}

/// A cell that moves between two loads cannot give an answer that is half of each: the stop and
/// EXPIRE come from one load. Case a: the cell is ahead and moves into the past just after the
/// load, and the answer is the data with what was left, never EXPIRE 0. Case b: the cell has passed
/// and moves ahead just after the load, and the answer is SERVFAIL with no EXPIRE. Break: a second
/// load of the cell for EXPIRE, after the hook, gives case a the data with EXPIRE 0.
#[tokio::test]
async fn one_load_of_the_cell_decides_the_stop_and_expire() {
    let query = asking("www.copy.test.", RecordType::A);

    let (service, cell) = copy_stopped(Stop::Expired);
    let cell = cell.unwrap();
    cell.set(SystemTime::now() + Duration::from_secs(LEFT));
    let moved = cell.clone();
    let hook = crate::stop::tests::after_load(move || {
        moved.set(SystemTime::now() - Duration::from_secs(60));
    });
    let ahead = answered(&service, &query, Transport::Udp).await;
    drop(hook);
    assert_eq!(ahead.rcode(), Rcode::NOERROR, "case a");
    assert_eq!(ahead.answers.len(), 1, "case a");
    assert!(left_of_the_cell(&ahead), "case a: {:?}", expire_in(&ahead));
    assert!(
        cell.expired(SystemTime::now()),
        "the hook ran and moved the cell"
    );

    let (service, cell) = copy_stopped(Stop::Expired);
    let moved = cell.clone().unwrap();
    let hook = crate::stop::tests::after_load(move || {
        moved.set(SystemTime::now() + Duration::from_secs(LEFT));
    });
    let past = answered(&service, &query, Transport::Udp).await;
    drop(hook);
    assert_eq!(past.rcode(), Rcode::SERVFAIL, "case b");
    assert!(past.answers.is_empty(), "case b");
    assert_eq!(expire_in(&past), None, "case b");
    assert!(
        !cell.unwrap().expired(SystemTime::now()),
        "the hook ran and moved the cell"
    );
}

/// One query reads the wall clock once, however many copies its chain crosses: an alias of
/// `copy.test` into `second.test`, both copies with a cell ahead, reads it once. A query of a
/// primary alone reads it not at all. The count is of every read of the wall on this thread, so a
/// second clock in the query counts too. Breaks: a new clock at each read of the answer of a zone
/// gives the chain a count of 2; the clock of the query for the first zone and a new clock for the
/// second give 2 too.
#[tokio::test]
async fn one_query_reads_the_clock_once() {
    let stops = [expired("copy.test"), expired("second.test")];
    let (set, cells) = stopped_as(&zones(), &stops, Stop::Expired);
    for cell in &cells {
        cell.set(SystemTime::now() + Duration::from_secs(LEFT));
    }
    let service = serving(Arc::new(set), Vec::new());
    for (name, reads_of_the_wall, records) in [("alias.copy.test.", 1, 2), ("www.home.test.", 0, 1)]
    {
        let before = crate::stop::tests::wall_reads();
        let clock = Clock::new();
        let mut out = Vec::new();
        let query = asking(name, RecordType::A);
        let outcome = service
            .handle_at(&query, context(Transport::Udp), &mut out, &clock)
            .await;
        assert_eq!(outcome, Response::Answered);
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::NOERROR, "{name}");
        assert_eq!(message.answers.len(), records, "{name}");
        assert_eq!(
            crate::stop::tests::wall_reads() - before,
            reads_of_the_wall,
            "{name}"
        );
    }
}

/// An alias inside one copy loads the cell of the copy once for the whole chain, so a check that
/// moves the cell between two hops cannot give half of each. The hook moves the cell 60 seconds
/// into the past after the first load, and the alias still answers NOERROR with the alias and its
/// target, AA set. Break: a load of the cell at each hop gives SERVFAIL with the alias of the copy
/// and AA set, which no published stop gives.
#[tokio::test]
async fn one_load_of_the_cell_serves_an_alias_inside_the_copy() {
    let (service, cell) = copy_stopped(Stop::Expired);
    let cell = cell.unwrap();
    cell.set(SystemTime::now() + Duration::from_secs(LEFT));
    let moved = cell.clone();
    let hook = crate::stop::tests::after_load(move || {
        moved.set(SystemTime::now() - Duration::from_secs(60));
    });
    let message = answered(
        &service,
        &asking("inzone.copy.test.", RecordType::A),
        Transport::Udp,
    )
    .await;
    drop(hook);
    assert!(
        cell.expired(SystemTime::now()),
        "the hook ran and moved the cell"
    );
    assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
    assert!(message.flags.authoritative());
    assert_eq!(
        message.answers.len(),
        2,
        "the alias and its target: {message:?}"
    );
}

/// The rule of the hold of a failed chase: a chase that read the cell of a copy holds nothing,
/// whether its answer or the clock of the query says so. Three cases: a touched answer on a clock
/// that is not touched, an answer that is not touched on a touched clock, and neither, which
/// holds, and `held_chase` gives the hold back. Breaks: read the clock alone, and the first case
/// writes a hold; read the answer alone, and the second case writes one.
#[tokio::test]
async fn a_chase_that_read_a_cell_holds_nothing() {
    let service = serving(zones(), vec![fake_upstream([192, 0, 2, 1]).await]);
    let policy = service.inner.policy.load_full();
    let forwarder = Arc::clone(policy.forwarder.as_ref().expect("the ordinary route"));
    let touched = Clock::new();
    touched.touch();
    for (at, answer, clock, held) in [
        ("one.example.", true, Clock::new(), false),
        ("two.example.", false, touched, false),
        ("three.example.", false, Clock::new(), true),
    ] {
        let question = Question {
            name: Name::from_text(at).unwrap(),
            qtype: RecordType::A,
            qclass: Class::IN,
        };
        let failed = Answer {
            touched: answer,
            ..chain_failure()
        };
        let seen = service.inner.flushes.seen();
        service.hold_failed_chase(
            &forwarder,
            &question,
            &policy,
            (&failed, &clock),
            seen,
            None,
        );
        assert_eq!(
            service
                .held_chase(&forwarder, &question, &policy, None)
                .is_some(),
            held,
            "{at}"
        );
    }
}

/// A publish of the settings that changes the stop state of a secondary moves the cache generation,
/// where nothing else that answers depend on changed. The identity of the answers lists the
/// secondaries with a published stop, and these changes keep that list:
///
/// - a serving secondary comes, and goes again
/// - a secondary with no copy, stopped `unloaded`, gets a copy that is stopped too
///
/// A publish of the same zones again keeps the generation. Break: drop the check of the stops in
/// the rule of the generation of a build, and the first three keep it.
#[test]
fn a_publish_that_moves_the_stop_of_a_secondary_moves_the_generation() {
    let without = zones_from(&[(
        "home-test",
        "home.test.",
        "$TTL 300\n@ IN SOA ns.home.test. admin.home.test. ( 1 3600 600 604800 300 )\n\
         @ IN NS ns.home.test.\nns IN A 192.0.2.9\n",
    )]);
    let all = secondaries(&zones(), &["copy.test"]);
    let (serving, _cell) = recovered(&all, "copy.test");
    let unloaded = {
        let copy = all
            .iter()
            .find(|zone| zone.apex() == &Name::from_text("copy.test").unwrap())
            .expect("the secondary");
        let empty = zone::Zone::unloaded(copy.id().clone(), copy.apex().clone())
            .with_overrides(copy.overrides().clone());
        Arc::new(
            all.with_zones(vec![empty])
                .expect("the zone takes its place"),
        )
    };
    let stopped = Arc::new(all.with_stopped(&[expired("copy.test")]));
    let built = |zones: &Arc<Zones>| Settings {
        zones: Arc::clone(zones),
        ..settings()
    };
    for (case, before, after, moves) in [
        ("a serving secondary comes", &without, &serving, true),
        ("a serving secondary goes", &serving, &without, true),
        (
            "an unloaded copy is loaded, stopped",
            &unloaded,
            &stopped,
            true,
        ),
        ("the same zones again", &stopped, &stopped, false),
    ] {
        let service = DnsService::new().built_with(built(before));
        let generation = service.cache_generation();
        service.reload(Revision::new(2), built(after));
        assert_eq!(service.cache_generation() != generation, moves, "{case}");
    }
}

/// The reads of a route past a cut of a copy.
pub(super) mod routes;

/// The flights of a question whose work read a cell.
mod flights;

/// The flights of an alias past a cut of a copy.
mod cut;

/// What a published stop shaped, after the stop lifts: a primary under a stop of the witness, and
/// a learned stub before its first refresh.
mod lifted;

/// A chain across routes whose middle half read a cell.
pub(super) mod chains;

/// The designation of a name that a copy holds.
mod designated;
