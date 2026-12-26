//! A copy that needs the word of its parent: what the DS set that the parent proves says of a
//! signed copy, what a parent that proves nothing does to a try, the check that cannot extend a
//! copy that no parent proved in this run, and the parent that changes before the lock of a load.
//! The parent `test` is a zone of this server, which decides with no question to any server.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use dns_proto::{Class, Message, Name, Nsec, RData, Record, RecordType, Ttl, TypeBitmap};
use pipeline::DnsService;
use resolver::testing::Signed;
use tadoru_core::Revision;
use zone::copy::{CopyOutcome, VerificationOutcome};
use zone::zonemd::HashAlgorithm;

use super::primary::{Content, Digest, Ixfr, Primary, Served, name, records, soa, zonemd};
use super::tsig::ask_now;
use super::{Hooks, NOW, Running, meta, started_with, until_stopped, zone_id};

pub(super) const TIMERS: (u32, u32, u32) = (300, 60, 7200);
const GOOD: Digest = Digest::Good(HashAlgorithm::Sha384);

/// What a signed copy holds, and what is wrong with it.
#[derive(Clone, Copy)]
pub(super) struct Shape {
    pub(super) zonemd: Digest,
    /// The bitmap of the apex names ZONEMD.
    pub(super) named: bool,
    /// The signature over the ZONEMD record is of another digest.
    pub(super) forged: bool,
    /// When the signatures end, in seconds from the time of the tests.
    pub(super) ends: i64,
    /// When the signature over the address of `www` ends, where it is not with the others.
    pub(super) www_ends: Option<i64>,
    /// The serial whose address `www` has, where it is not the serial of the zone.
    pub(super) www: Option<u32>,
    /// The refresh, the retry and the expire of the SOA.
    pub(super) timers: (u32, u32, u32),
}

pub(super) const WHOLE: Shape = Shape {
    zonemd: GOOD,
    named: true,
    forged: false,
    ends: 30 * 86_400,
    www_ends: None,
    www: None,
    timers: TIMERS,
};

/// The records of the zone of `signer` at `serial` after its SOA, each set signed, with one chain
/// of NSEC over its three names.
pub(super) fn signed(signer: &Signed, serial: u32, shape: Shape) -> Vec<Record<'static>> {
    let time = |at: i64| u32::try_from(NOW + at).unwrap();
    let www_owner = name(&format!("www.{}", signer.apex));
    let sign = |record: Record<'static>| {
        let of_www = record.record_type() == RecordType::A && record.name == www_owner;
        let ends = shape.www_ends.filter(|_| of_www).unwrap_or(shape.ends);
        signer.sign_within(vec![record], (time(-7_200), time(ends)))
    };
    let apex = &signer.apex;
    let of = |owner: &Name<'static>, rdata| {
        Record::new(owner.clone(), Class::IN, Ttl::new(300).unwrap(), rdata)
    };
    let mut plain = records(apex, shape.www.unwrap_or(serial));
    let (ns, www) = (plain[1].name.clone(), plain[2].name.clone());
    plain.push(soa(apex, serial, shape.timers));
    plain.push(of(apex, RData::Dnskey(signer.dnskey.clone())));
    let mut types = vec![
        RecordType::NS,
        RecordType::SOA,
        RecordType::RRSIG,
        RecordType::NSEC,
        RecordType::DNSKEY,
    ];
    types.extend(shape.named.then_some(RecordType::ZONEMD));
    let address = [RecordType::A, RecordType::RRSIG, RecordType::NSEC];
    for (owner, next, types) in [
        (apex, &ns, &types[..]),
        (&ns, &www, &address),
        (&www, apex, &address),
    ] {
        let nsec = Nsec {
            next_domain_name: next.clone(),
            type_bit_maps: TypeBitmap::from_types(types),
        };
        plain.push(of(owner, RData::Nsec(nsec)));
    }
    let mut zone: Vec<_> = plain.into_iter().flat_map(sign).collect();
    if let Some(record) = zonemd(apex, serial, &zone, shape.zonemd) {
        let over = match shape.forged {
            true => zonemd(apex, serial, &zone, Digest::Wrong).unwrap(),
            false => record.clone(),
        };
        zone.push(record);
        zone.extend(sign(over).split_off(1));
    }
    zone.retain(|record| record.record_type() != RecordType::SOA);
    zone
}

/// What a primary serves for the zone of `signer`: the whole zone at `serial`.
pub(super) fn serves(signer: &Signed, serial: u32, shape: Shape) -> Served {
    let content = Content {
        records: signed(signer, serial, shape),
        per_message: 8,
        ixfr: None,
    };
    Served {
        timers: shape.timers,
        content: Some(Arc::new(content)),
        ..Served::at(serial)
    }
}

/// The records that are in `these` and not in `those`.
pub(super) fn less(these: &[Record<'static>], those: &[Record<'static>]) -> Vec<Record<'static>> {
    let not_there = |record: &&Record<'static>| !those.contains(record);
    these.iter().filter(not_there).cloned().collect()
}

/// A service that holds `test` as primary, with a cut for each name of `cuts` and the DS record of
/// its key, and with a clock that it trusts or not.
pub(super) fn holding(cuts: &[(&str, Option<&Signed>)], trusted: bool) -> DnsService {
    let service = DnsService::new();
    hold(&service, 1, cuts, trusted);
    service
}

/// Give `service` another such zone `test`, as a revision does.
pub(super) fn hold(
    service: &DnsService,
    revision: u64,
    cuts: &[(&str, Option<&Signed>)],
    trusted: bool,
) {
    let settings = pipeline::Settings {
        zones: held_test(cuts),
        dnssec: Some(validating(&Signed::new("."), trusted)),
        ..pipeline::Settings::default()
    };
    service.reload(Revision::new(revision), settings);
}

/// The zone `test`, held as primary, with a cut for each name of `cuts`.
fn held_test(cuts: &[(&str, Option<&Signed>)]) -> Arc<zone::Zones> {
    let mut text = String::from("$TTL 300\n@ IN SOA ns admin 7 3600 600 604800 300\n@ IN NS ns\n");
    text.push_str("ns IN A 192.0.2.7\n");
    for (cut, signer) in cuts {
        text.push_str(&format!("{cut}. IN NS ns.elsewhere.example.\n"));
        if let Some(signer) = signer {
            text.push_str(&format!("{cut}. IN DS {}\n", signer.ds().rdata));
        }
    }
    let parent = zone::Zone::read(zone_id("test"), name("test"), &text).unwrap();
    Arc::new(zone::Zones::new(vec![parent], zone::Served::Upstream).unwrap())
}

/// A validator that trusts the key of `root`, with a clock that is confirmed where `trusted`.
pub(super) fn validating(root: &Signed, trusted: bool) -> Arc<resolver::Validator> {
    let clock = tadoru_core::ClockGate::new(
        std::time::UNIX_EPOCH,
        Instant::now(),
        Duration::from_secs(3_600),
    );
    if trusted {
        clock.witness();
    }
    Arc::new(resolver::Validator {
        anchors: Arc::new(resolver::Anchors::new(root.anchor())),
        chain: Arc::new(resolver::Chain::default()),
        clock: Arc::new(clock),
        grace_names: Vec::new(),
        negative: Arc::default(),
        support: resolver::Support::default(),
        failure_ttl: Duration::from_secs(60),
        aggressive: false,
    })
}

/// A server on loopback for the root, `test` and the DS record of `child` in it, each signed, and
/// the settings that ask it. The DS record has the lifetime that the cell holds, in seconds.
async fn parent_elsewhere(child: &Signed) -> (pipeline::Settings, Arc<AtomicU32>) {
    let [root, test] = [".", "test"].map(Signed::around_now);
    let ds = Record {
        name: child.apex.clone(),
        ..child.ds()
    };
    let dnssec = Some(validating(&root, true));
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let lifetime = Arc::new(AtomicU32::new(300));
    let lasts = Arc::clone(&lifetime);
    tokio::spawn(async move {
        let mut buffer = vec![0; 4_096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            let query = Message::parse(&buffer[..len]).unwrap();
            let question = &query.questions[0];
            let answers = match (question.qtype, question.name.label_count()) {
                (RecordType::DNSKEY, 0) => root.key_set(),
                (RecordType::DNSKEY, 1) => test.key_set(),
                (RecordType::DS, 1) => root.sign(vec![test.ds()]),
                (RecordType::DS, 2) => {
                    let ttl = Ttl::new(lasts.load(Ordering::SeqCst)).unwrap();
                    test.sign(vec![Record { ttl, ..ds.clone() }])
                }
                _ => Vec::new(),
            };
            let mut reply = Message::response_to(&query, 4_096).into_owned();
            reply.answers = answers;
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            socket.send_to(&out, from).await.unwrap();
        }
    });
    let settings = pipeline::Settings {
        forwarding: pipeline::Forwarding::to(vec![resolver::Upstream::udp([address])]),
        dnssec,
        ..pipeline::Settings::default()
    };
    (settings, lifetime)
}

/// The names that the tests of a try use with `require` and no parent of their own: `test` holds a
/// cut with no DS record for each.
pub(super) fn unsigned_parents() -> DnsService {
    holding(&["copy.test", "need.test"].map(|cut| (cut, None)), true)
}

/// The hooks of a start whose tries ask `parents`.
pub(super) fn asking(parents: DnsService) -> impl FnOnce(&Hooks, &std::path::Path) {
    move |hooks, _| {
        *hooks.parents.lock().unwrap() = Some(parents);
    }
}

impl Running {
    /// What the last verification of `apex` decided: its outcome, its reason, and whether DNSSEC
    /// proved the apex.
    pub(super) fn decided(&self, apex: &str) -> (&'static str, Option<&'static str>, bool) {
        let verification = self.tried(apex).verification.expect("a verification");
        let outcome: VerificationOutcome = verification.outcome;
        (outcome.as_str(), outcome.reason(), verification.dnssec)
    }

    /// Whether the zone `apex` that serves says that nothing verified it, and that DNSSEC proved its
    /// digest.
    fn stamped(&self, apex: &str) -> (bool, bool) {
        let snapshot = self.live.snapshot();
        let zone = snapshot
            .zones
            .iter()
            .find(|zone| *zone.id() == zone_id(apex));
        let stamp = zone.and_then(|zone| zone.copy_stamp()).unwrap();
        (stamp.unverified(), stamp.authenticated())
    }
}

/// What `test` says of a zone.
enum Parent {
    Ds,
    /// The DS record of another key.
    OtherDs,
    Unsigned,
    /// No cut, so nothing is known.
    Nothing,
}

type Row = (
    &'static str,
    &'static str,
    Parent,
    Option<Shape>,
    (&'static str, Option<&'static str>, bool),
);

/// Each word of the parent with each copy, under `verify` and `require`: what loads, with its
/// report, and the reason of each refusal. A row with no shape is a copy with no signature. Breaks:
/// the DNSSEC result left out, so a forged ZONEMD loads by its digest; an unsigned copy that asks
/// under `verify`; one that does not ask under `require`; and a copy with a proven absence whose
/// records count as facts.
#[tokio::test(start_paused = true)]
async fn each_word_of_the_parent_judges_each_copy() {
    let refused = |reason, dnssec| ("refused", Some(reason), dnssec);
    let shape = |zonemd, named| {
        Some(Shape {
            zonemd,
            named,
            ..WHOLE
        })
    };
    let whole = Some(WHOLE);
    let forged = Some(Shape {
        forged: true,
        ..WHOLE
    });
    let old = Some(Shape {
        ends: -600,
        ..WHOLE
    });
    let (wrong, private) = (shape(Digest::Wrong, true), shape(Digest::Private, true));
    let (none, lost) = (shape(Digest::None, false), shape(Digest::None, true));
    let rows: Vec<Row> = vec![
        ("a", "verify", Parent::Ds, whole, ("verified", None, true)),
        ("b", "require", Parent::Ds, whole, ("verified", None, true)),
        (
            "c",
            "verify",
            Parent::Ds,
            forged,
            refused("signature", false),
        ),
        ("d", "verify", Parent::Ds, wrong, refused("digest", true)),
        ("e", "verify", Parent::Ds, old, refused("signature", false)),
        (
            "f",
            "verify",
            Parent::Ds,
            private,
            ("unsupported", None, true),
        ),
        (
            "g",
            "require",
            Parent::Ds,
            private,
            refused("unsupported", true),
        ),
        ("h", "verify", Parent::Ds, none, ("absent", None, true)),
        ("i", "require", Parent::Ds, none, refused("absent", true)),
        ("j", "verify", Parent::Ds, lost, refused("missing", false)),
        (
            "k",
            "verify",
            Parent::OtherDs,
            whole,
            refused("keys", false),
        ),
        ("l", "require", Parent::Ds, None, refused("keys", false)),
        (
            "m",
            "verify",
            Parent::Nothing,
            None,
            ("verified", None, false),
        ),
        (
            "n",
            "require",
            Parent::Unsigned,
            None,
            ("verified", None, false),
        ),
        (
            "o",
            "verify",
            Parent::Unsigned,
            whole,
            ("verified", None, false),
        ),
        (
            "p",
            "verify",
            Parent::Unsigned,
            wrong,
            refused("digest", false),
        ),
        (
            "q",
            "require",
            Parent::Unsigned,
            none,
            refused("absent", false),
        ),
        (
            "r",
            "verify",
            Parent::Nothing,
            whole,
            refused("parent-unknown", false),
        ),
        (
            "s",
            "require",
            Parent::Nothing,
            None,
            refused("parent-unknown", false),
        ),
    ];
    let other = Signed::new("other.test");
    let zones: Vec<(String, Signed)> = rows
        .iter()
        .map(|(label, ..)| format!("{label}.test"))
        .map(|apex| (apex.clone(), Signed::new(&apex)))
        .collect();
    let (mut cuts, mut served) = (Vec::new(), Vec::new());
    for ((apex, signer), (_, _, parent, shape, _)) in zones.iter().zip(&rows) {
        match parent {
            Parent::Ds => cuts.push((apex.as_str(), Some(signer))),
            Parent::OtherDs => cuts.push((apex.as_str(), Some(&other))),
            Parent::Unsigned => cuts.push((apex.as_str(), None)),
            Parent::Nothing => {}
        }
        let bare = Served {
            timers: TIMERS,
            zonemd: GOOD,
            ..Served::at(10)
        };
        let serving = shape.map_or(bare, |shape| serves(signer, 10, shape));
        served.push((apex.as_str(), serving));
    }
    let primary = Primary::new(&served).await;
    let metas: Vec<(&str, String)> = zones
        .iter()
        .zip(&rows)
        .map(|((apex, _), (_, policy, ..))| {
            let more = format!("zonemd = \"{policy}\"\n");
            (apex.as_str(), meta(apex, &[primary.address], &more))
        })
        .collect();
    let running = started_with(&metas, asking(holding(&cuts, true)));
    running
        .until("a try of each zone", Duration::from_secs(50), |running| {
            running.ended() >= rows.len()
        })
        .await;
    for (label, _, _, _, expected) in &rows {
        let apex = format!("{label}.test");
        let (outcome, _, detail, _) = running.last(&apex);
        assert_eq!(running.decided(&apex), *expected, "{apex}: {detail}");
        let loads = expected.1.is_none();
        assert_eq!(outcome == CopyOutcome::Loaded, loads, "{apex}: {detail}");
        assert_eq!(running.served(&apex).0.is_some(), loads, "{apex}");
        if loads {
            let proved = expected.0 == "verified" && expected.2;
            assert_eq!(running.stamped(&apex), (false, proved), "{apex}");
        }
        if let Some(reason) = expected.1 {
            assert!(detail.contains(&format!("zonemd: {reason}, ")), "{detail}");
        }
    }
}

/// A parent that proves nothing ends the try: no AXFR after the IXFR, and no question to the next
/// primary, whose copy needs the same word. A clock that is not confirmed ends none: the try goes on
/// as after a wrong digest, and the copy of the next primary loads where its signatures hold. A
/// refusal moves no deadline, and the copy that serves stays. Breaks: an unknown parent that goes
/// on, and a clock that ends the try.
#[tokio::test(start_paused = true)]
async fn an_unknown_parent_ends_the_try_and_a_clock_does_not() {
    let signer = Signed::new("copy.test");
    let first = Primary::new(&[("copy.test", serves(&signer, 10, WHOLE))]).await;
    let second = Primary::new(&[("copy.test", serves(&signer, 10, WHOLE))]).await;
    let parents = holding(&[("copy.test", Some(&signer))], true);
    let primaries = [first.address, second.address];
    let running = started_with(
        &[("copy.test", meta("copy.test", &primaries, ""))],
        asking(parents.clone()),
    );
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.decided("copy.test"), ("verified", None, true));

    let ends = Shape { ends: 60, ..WHOLE };
    let after = signed(&signer, 11, ends);
    let content = Content {
        ixfr: Some((
            10,
            less(&signed(&signer, 10, WHOLE), &after),
            less(&after, &signed(&signer, 10, WHOLE)),
        )),
        records: after,
        per_message: 100,
    };
    let content = Arc::new(content);
    for primary in [&first, &second] {
        let content = Arc::clone(&content);
        primary.set("copy.test", |served| {
            (served.serial, served.content) = (11, Some(content));
        });
    }
    let (axfr, ixfr) = (RecordType::AXFR, RecordType::IXFR);
    let deadline = running.deadline("copy.test");
    let good = [("copy.test", Some(&signer))];
    // The last row is the control: the clock is right, so an expired signature is a fault of the
    // copy.
    for (revision, trusted, cuts, reason) in [
        (2, true, &[][..], "parent-unknown"),
        (3, false, &good, "clock"),
        (4, true, &good, "signature"),
    ] {
        hold(&parents, revision, cuts, trusted);
        let before = [&first, &second].map(|primary| primary.transfers().len());
        let count = running.ended() + 1;
        running.tries_end(count, Duration::from_secs(400)).await;
        assert_eq!(running.last("copy.test").0, CopyOutcome::Failed);
        assert_eq!(
            running.decided("copy.test"),
            ("refused", Some(reason), false)
        );
        let whole = [ixfr, axfr];
        let asked: [&[RecordType]; 2] = match reason {
            "parent-unknown" => [&whole[..1], &[]],
            _ => [&whole; 2],
        };
        assert_eq!(first.transfers()[before[0]..], *asked[0], "{reason}");
        assert_eq!(second.transfers()[before[1]..], *asked[1], "{reason}");
        assert_eq!(running.served("copy.test"), (Some(10), None));
        assert_eq!(running.deadline("copy.test"), deadline, "{reason}");
    }

    second.set("copy.test", |served| {
        *served = serves(&signer, 11, WHOLE);
    });
    hold(&parents, 5, &good, false);
    let count = running.ended() + 1;
    running.tries_end(count, Duration::from_secs(400)).await;
    assert_eq!(running.decided("copy.test"), ("verified", None, true));
    assert_eq!(running.served("copy.test"), (Some(11), None));
}

/// The differences of a signed zone apply to the copy, and the parent judges what they give. Break:
/// the word of the parent for a whole transfer alone.
#[tokio::test(start_paused = true)]
async fn an_ixfr_of_a_signed_zone_meets_the_parent() {
    let signer = Signed::new("copy.test");
    let primary = Primary::new(&[("copy.test", serves(&signer, 10, WHOLE))]).await;
    let parents = holding(&[("copy.test", Some(&signer))], true);
    let running = started_with(
        &[("copy.test", meta("copy.test", &[primary.address], ""))],
        asking(parents),
    );
    running.tries_end(1, Duration::from_secs(60)).await;
    let (before, after) = (signed(&signer, 10, WHOLE), signed(&signer, 11, WHOLE));
    primary.set("copy.test", |served| {
        served.serial = 11;
        served.content = Some(Arc::new(Content {
            ixfr: Some((10, less(&before, &after), less(&after, &before))),
            records: after,
            per_message: 100,
        }));
    });
    running.tries_end(2, Duration::from_secs(400)).await;
    assert_eq!(running.served("copy.test"), (Some(11), None));
    assert_eq!(running.decided("copy.test"), ("verified", None, true));
    let (axfr, ixfr) = (RecordType::AXFR, RecordType::IXFR);
    assert_eq!(primary.transfers(), vec![axfr, ixfr]);
}

/// A check of an equal serial extends a copy that its parent proved in this run, and asks for AXFR
/// where the copy ran out or where a start read it. While the parent is unknown, no check brings an
/// expired copy back. Breaks: a check that extends an expired copy, or one of a start.
#[tokio::test(start_paused = true)]
async fn a_check_extends_only_a_copy_that_its_parent_proved() {
    let bare = Served {
        timers: TIMERS,
        zonemd: GOOD,
        ..Served::at(10)
    };
    let primary = Primary::new(&[("copy.test", bare)]).await;
    let parents = holding(&[("copy.test", None)], true);
    let require = meta("copy.test", &[primary.address], "zonemd = \"require\"\n");
    let running = started_with(&[("copy.test", require)], asking(parents.clone()));
    running.tries_end(1, Duration::from_secs(60)).await;
    let deadline = running.deadline("copy.test");
    running.tries_end(2, Duration::from_secs(400)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Current);
    assert!(running.deadline("copy.test") > deadline);
    assert_eq!(primary.transfers().len(), 1);

    primary.set("copy.test", |served| served.silent = true);
    let expired = Some(String::from(config::STOP_EXPIRED));
    running
        .until("the expiry", Duration::from_secs(8_000), |running| {
            running.served("copy.test").1 == expired
        })
        .await;
    hold(&parents, 2, &[], true);
    primary.set("copy.test", |served| served.silent = false);
    running
        .until("a transfer", Duration::from_secs(4_000), |_| {
            primary.transfers().len() == 2
        })
        .await;
    let count = running.ended() + 1;
    running.tries_end(count, Duration::from_secs(4_000)).await;
    let unknown = ("refused", Some("parent-unknown"), false);
    assert_eq!(running.decided("copy.test"), unknown);
    assert_eq!(running.served("copy.test").1, expired);
    // A long expire, because the start below reads the real clock.
    primary.set("copy.test", |served| {
        (served.serial, served.timers) = (11, (300, 60, 1_000_000_000));
    });
    hold(&parents, 3, &[("copy.test", None)], true);
    running
        .until("a load", Duration::from_secs(4_000), |running| {
            running.served("copy.test") == (Some(11), None)
        })
        .await;

    // The start serves the copy to its deadline, and its first check asks for the whole zone.
    let before = primary.transfers().len();
    let running = running.restarted_with(asking(parents)).await;
    assert_eq!(running.served("copy.test"), (Some(11), None));
    running.tries_end(1, Duration::from_secs(400)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Current);
    assert_eq!(primary.transfers()[before..], [RecordType::AXFR]);
    running.tries_end(2, Duration::from_secs(400)).await;
    assert_eq!(primary.transfers().len(), before + 1);
}

/// A signed catalog zone is refused, whatever its parent says, because a catalog zone answers
/// nobody. Break: a try that takes a signed copy for each role.
#[tokio::test(start_paused = true)]
async fn a_signed_catalog_zone_is_refused() {
    let signer = Signed::new("copy.test");
    let primary = Primary::new(&[("copy.test", serves(&signer, 10, WHOLE))]).await;
    let catalog = format!(
        "name = \"copy.test\"\nkind = \"secondary_catalog\"\nprimaries = [\"{}\"]\n\
         member_names = [\"partner.example\"]\n",
        primary.address
    );
    let parents = holding(&[("copy.test", Some(&signer))], true);
    let running = started_with(&[("copy.test", catalog)], asking(parents));
    running.tries_end(1, Duration::from_secs(60)).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert!(detail.contains("the copy is refused"), "{detail}");
    assert_eq!(running.served("copy.test").0, None);
}

/// A copy that runs out while its check waits for the applier moves no deadline by that check: the
/// try asks for AXFR. It holds for a check of the serial, and for an IXFR that answers the SOA
/// alone. Break: a check that the lock judges by what the try saw before it.
#[tokio::test(start_paused = true)]
// The test holds the lock of the hook across its waits on purpose: the check waits on it on its
// blocking thread, not on this one.
#[allow(clippy::await_holding_lock)]
async fn a_copy_that_runs_out_before_the_lock_is_not_extended() {
    for alone in [false, true] {
        let bare = Served {
            timers: TIMERS,
            zonemd: GOOD,
            ixfr: Ixfr::Alone(10),
            ..Served::at(10)
        };
        let primary = Primary::new(&[("copy.test", bare)]).await;
        let require = meta("copy.test", &[primary.address], "zonemd = \"require\"\n");
        let parents = holding(&[("copy.test", None)], true);
        let running = started_with(&[("copy.test", require)], asking(parents));
        running.tries_end(1, Duration::from_secs(60)).await;
        primary.set("copy.test", |served| {
            served.answers = alone.then_some(11);
        });
        let checks = running.shared.hooks.checks.load(Ordering::SeqCst);
        let held = running.shared.hooks.before_check.lock().unwrap();
        tokio::time::advance(Duration::from_secs(61)).await;
        let _ = ask_now(&running, "copy.test", false).await;
        until_stopped("the check before the lock", || {
            running.shared.hooks.checks.load(Ordering::SeqCst) > checks
        })
        .await;
        let past = running.shared.wall.now() - Duration::from_secs(5);
        let snapshot = running.live.snapshot();
        let zone = snapshot
            .zones
            .iter()
            .find(|zone| *zone.id() == zone_id("copy.test"));
        zone.and_then(|zone| zone.copy_deadline())
            .unwrap()
            .set(past);
        drop(held);
        running.tries_end(2, Duration::from_secs(400)).await;
        let transfers = primary.transfers();
        let ixfr = alone.then_some(RecordType::IXFR);
        let expected: Vec<_> = [Some(RecordType::AXFR), ixfr, Some(RecordType::AXFR)]
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(transfers, expected, "{alone}");
        assert!(running.deadline("copy.test") > past);
        assert_eq!(running.served("copy.test"), (Some(10), None));
    }
}

/// A signed copy that loaded under `off` says so in the zone that serves. A revision to `verify`
/// asks for AXFR at the same serial: a DS set of another key refuses it, and the zone still says
/// so. The right DS set proves it, the word goes, though the same copy serves, and the next check
/// extends it. Breaks: the word read from the setting, or kept with the copy that stays.
#[tokio::test(start_paused = true)]
async fn a_proof_at_the_same_serial_ends_the_unchecked_state() {
    let (signer, other) = (Signed::new("copy.test"), Signed::new("copy.test"));
    let primary = Primary::new(&[("copy.test", serves(&signer, 10, WHOLE))]).await;
    let off = meta("copy.test", &[primary.address], "zonemd = \"off\"\n");
    let parents = holding(&[("copy.test", Some(&other))], true);
    let running = started_with(&[("copy.test", off)], asking(parents.clone()));
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    assert_eq!(running.stamped("copy.test"), (true, false));

    running.revise(
        "parent-1",
        config::Payload::ReplaceFile {
            path: super::meta_path("copy.test"),
            content: meta("copy.test", &[primary.address], "zonemd = \"verify\"\n"),
        },
    );
    running.tries_end(2, Duration::from_secs(30)).await;
    let refused = ("refused", Some("keys"), false);
    assert_eq!(running.decided("copy.test"), refused);
    assert_eq!(running.served("copy.test"), (Some(10), None));
    assert_eq!(running.stamped("copy.test"), (true, false));

    hold(&parents, 2, &[("copy.test", Some(&signer))], true);
    running.tries_end(3, Duration::from_secs(400)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Current);
    assert_eq!(running.decided("copy.test"), ("verified", None, true));
    assert_eq!(running.stamped("copy.test"), (false, true));
    let transfers = primary.transfers();
    assert_eq!(transfers, vec![RecordType::AXFR; 3]);
    running.tries_end(4, Duration::from_secs(400)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Current);
    assert_eq!(primary.transfers(), transfers);
}

/// A parent that changes between its word and the lock of the load refuses the copy, and the next
/// try asks the parent of now. Break: a load that does not ask whether the word stands.
#[tokio::test(start_paused = true)]
// As above: the load waits on the lock on its blocking thread.
#[allow(clippy::await_holding_lock)]
async fn a_parent_that_changes_before_the_lock_refuses_the_load() {
    let (signer, other) = (Signed::new("copy.test"), Signed::new("copy.test"));
    let primary = Primary::new(&[("copy.test", serves(&signer, 10, WHOLE))]).await;
    let parents = holding(&[("copy.test", Some(&signer))], true);
    let service = parents.clone();
    let running = started_with(
        &[("copy.test", meta("copy.test", &[primary.address], ""))],
        asking(parents),
    );
    let held = running.shared.hooks.before_load.lock().unwrap();
    until_stopped("the load before the lock", || {
        running.shared.hooks.loads.load(Ordering::SeqCst) == 1
    })
    .await;
    hold(&service, 2, &[("copy.test", Some(&other))], true);
    drop(held);
    running.tries_end(1, Duration::from_secs(60)).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert!(detail.contains("no longer stands"), "{detail}");
    assert_eq!(running.served("copy.test").0, None);
    running.tries_end(2, Duration::from_secs(200)).await;
    let refused = ("refused", Some("keys"), false);
    assert_eq!(running.decided("copy.test"), refused);
}

/// What a parent elsewhere proved ends before the lock of the load, by its time or because this
/// server holds the parent now: the load is refused, and the copy that serves, what its stamp says,
/// its last check and its deadline stay. The test runs on the real clock, because the proof ends by it. Break: a
/// load that does not ask whether the word stands.
#[tokio::test]
// As above: the load waits on the lock on its blocking thread.
#[allow(clippy::await_holding_lock)]
async fn a_word_from_elsewhere_that_ended_refuses_the_load() {
    for ran_out in [true, false] {
        let signer = Signed::new("copy.test");
        let primary = Primary::new(&[("copy.test", serves(&signer, 10, WHOLE))]).await;
        let (settings, lifetime) = parent_elsewhere(&signer).await;
        let service = DnsService::new();
        service.reload(Revision::new(1), settings.clone());
        let running = started_with(
            &[("copy.test", meta("copy.test", &[primary.address], ""))],
            asking(service.clone()),
        );
        running.tries_end(1, Duration::from_secs(20)).await;
        assert_eq!(running.decided("copy.test"), ("verified", None, true));
        let standing = || {
            let (served, stamp) = (running.served("copy.test"), running.stamped("copy.test"));
            let held = running.manager.zones().held_copy(&zone_id("copy.test"));
            let checked = held.unwrap().stamp().checked();
            (served, stamp, checked, running.deadline("copy.test"))
        };
        let before = standing();
        assert_eq!((before.0.0, before.1), (Some(10), (false, true)));

        // The lifetime of the second proof, which only the first case outlasts.
        lifetime.store(if ran_out { 1 } else { 300 }, Ordering::SeqCst);
        primary.set("copy.test", |served| *served = serves(&signer, 11, WHOLE));
        let loads = running.shared.hooks.loads.load(Ordering::SeqCst);
        let held = running.shared.hooks.before_load.lock().unwrap();
        // Past the time in which an ask starts no second try.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::time::resume();
        let started = ask_now(&running, "copy.test", false).await;
        let is_try = matches!(started, zone::RefreshAsked::Started { .. });
        assert!(is_try, "{started:?}");
        let waits = running.until(
            "the load before the lock",
            Duration::from_secs(20),
            |running| running.shared.hooks.loads.load(Ordering::SeqCst) > loads,
        );
        waits.await;
        match ran_out {
            true => tokio::time::sleep(Duration::from_secs(2)).await,
            false => {
                let zones = held_test(&[("copy.test", Some(&signer))]);
                service.reload(Revision::new(2), pipeline::Settings { zones, ..settings });
            }
        }
        drop(held);
        running.tries_end(2, Duration::from_secs(20)).await;
        let (outcome, _, detail, _) = running.last("copy.test");
        assert_eq!(outcome, CopyOutcome::Failed);
        assert!(detail.contains("no longer stands"), "{detail}");
        assert_eq!(standing(), before, "{ran_out}");
    }
}
