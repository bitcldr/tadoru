use std::sync::Arc;

use axum::http::{Method, StatusCode};
use dns_proto::{Algorithm, Class, Dnskey, DnskeyFlags, Name, RData, Record, Serial, Ttl};
use serde_json::Value;
use tadoru_core::rights::{Level, Section};
use tadoru_core::{Clock, Role, SigningTask};
use zone_store::zone_clock::HoldEnd;

use super::*;
use crate::ApiState;
use crate::guard::zone_tests::{limited_with, send};
use crate::zone_clock_resume::tests::clock_with_no_witness;
use crate::zones::tests::four_zones_state;

const NOW: i64 = 1_790_000_000;
const HOUR: i64 = 3_600;
const DAY: i64 = 24 * HOUR;
/// The served serial of each signed zone.
const SERVED: u32 = 2_026_122_601;

const FAULTS: [RenewalFault; 10] = [
    RenewalFault::Clock,
    RenewalFault::NoKey,
    RenewalFault::KeyUnreadable,
    RenewalFault::KeyChanged,
    RenewalFault::NoRoom,
    RenewalFault::Disk,
    RenewalFault::NotSettled,
    RenewalFault::Busy,
    RenewalFault::FileLost,
    RenewalFault::Other,
];

fn at(seconds: i64) -> UnixSeconds {
    UnixSeconds::new(seconds)
}

/// The same zone with a `[signing]` table and no signed version.
fn asked(zone: zone::Zone) -> zone::Zone {
    let policy = zone::SigningPolicy::new(
        zone::PolicyAlgorithm::EcdsaP256Sha256,
        zone::signed_file::Denial::Nsec,
        30,
        false,
    );
    let overrides = zone.overrides().clone().with_signing(Some(policy));
    zone.with_overrides(overrides)
}

/// The same zone, signed, at the served serial `serial`.
fn signed(zone: zone::Zone, serial: u32) -> zone::Zone {
    let zone = asked(zone);
    let apex = zone.apex().clone();
    let record = |ttl, rdata| Record::new(apex.clone(), Class::IN, Ttl::new(ttl).unwrap(), rdata);
    let mut soa = zone.soa().clone();
    soa.serial = Serial::new(serial);
    let key = Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ECDSAP256SHA256,
        vec![1; 64],
    );
    let mut overlay = vec![record(3_600, RData::Dnskey(key))];
    overlay.extend(zone::fixtures::signed_chain(&zone, 1, 2));
    zone.with_signed(record(300, RData::Soa(soa)), overlay)
        .unwrap()
}

fn plain(id: &str, apex: &str) -> zone::Zone {
    let text = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n";
    let id = zone::ZoneId::new(id).unwrap();
    zone::Zone::read(id, Name::from_text(apex).unwrap(), text).unwrap()
}

fn set(zones: Vec<zone::Zone>) -> zone::Zones {
    zone::Zones::new(zones, zone::Served::Upstream).unwrap()
}

/// What the task knew of a version at [`SERVED`] with 10 days left and nothing wrong.
fn healthy() -> ZoneSigningReport {
    ZoneSigningReport {
        apex: String::from("a.test."),
        serial: Some(SERVED),
        first_end: Some(at(NOW + 10 * DAY)),
        newest_inception: Some(at(NOW - 20 * DAY)),
        due_at: Some(at(NOW + DAY)),
        ..ZoneSigningReport::default()
    }
}

/// A zone that is late for 2 hours, whose last try ended with `fault`.
fn late(fault: Option<RenewalFault>) -> ZoneSigningReport {
    ZoneSigningReport {
        due_at: Some(at(NOW - 2 * HOUR)),
        overdue_since: Some(at(NOW - 2 * HOUR)),
        last_try: fault,
        ..healthy()
    }
}

fn report(task: SigningTask, zones: &[(&str, ZoneSigningReport)]) -> SigningReport {
    let zones = zones
        .iter()
        .map(|(id, zone)| ((*id).to_owned(), zone.clone()));
    SigningReport {
        task,
        is_blind: false,
        zones: zones.collect(),
    }
}

/// The states of the entries of `zones` under `report`, each with its zone.
fn listed(zones: Vec<zone::Zone>, report: &SigningReport) -> Vec<(String, ZoneHealthState)> {
    let entries = zones_of(&set(zones), report, None, at(NOW), true);
    entries
        .into_iter()
        .map(|entry| (entry.zone, entry.state))
        .collect()
}

/// The states of one signed zone of which the running task knew `entry`.
fn states(entry: ZoneSigningReport) -> Vec<ZoneHealthState> {
    let zones = vec![signed(plain("a", "a.test"), SERVED)];
    let listed = listed(zones, &report(SigningTask::Running, &[("a", entry)]));
    listed.into_iter().map(|(_, state)| state).collect()
}

/// Each state comes from its own fact, and the two notes stand beside a state. Breaks: two states change
/// places; a note is dropped, or it hides the state.
#[test]
fn each_fact_gives_its_state() {
    assert_eq!(states(healthy()), []);
    let ended = ZoneSigningReport {
        first_end: Some(at(NOW)),
        ..healthy()
    };
    assert_eq!(states(ended), [ZoneHealthState::ZoneSignaturesEnded]);
    let future = ZoneSigningReport {
        newest_inception: Some(at(NOW + 1)),
        ..healthy()
    };
    assert_eq!(states(future), [ZoneHealthState::SignaturesFromTheFuture]);
    let notes = ZoneSigningReport {
        long_expire: Some((604_800, 561_600)),
        rollover: Some((120, 100)),
        ..late(None)
    };
    assert_eq!(
        states(notes),
        [
            ZoneHealthState::RenewalFailing,
            ZoneHealthState::ExpireTooLong,
            ZoneHealthState::NoRoomForRollover,
        ]
    );
}

/// A stopped zone keeps the serial of its last version, and the task knows no version of it. After the
/// task failed it still has its stop alone, held or not. Break: the filter of the stop is gone.
#[test]
fn a_stopped_zone_has_no_entry_after_the_task_failed() {
    let stopped = signed(plain("a", "a.test"), SERVED).with_stopped(Arc::from("signing-held: why"));
    assert_eq!(stopped.served_soa().serial, Serial::new(SERVED));
    let known = ZoneSigningReport::default();
    for zones in [&[][..], &[("a", known)][..]] {
        let failed = report(SigningTask::Failed, zones);
        assert_eq!(listed(vec![stopped.clone()], &failed), []);
        let blind = SigningReport {
            is_blind: true,
            ..report(SigningTask::Running, zones)
        };
        assert_eq!(listed(vec![stopped.clone()], &blind), []);
    }
}

/// A zone that waits for its first signature waits for ever once the task failed, and has its stop alone
/// while the task runs. Break: such a zone is passed over as a stopped one.
#[test]
fn a_waiting_zone_says_that_the_task_failed() {
    let waits = || vec![asked(plain("a", "a.test"))];
    let known = ZoneSigningReport {
        apex: String::from("a.test."),
        due_at: Some(at(NOW)),
        ..ZoneSigningReport::default()
    };
    let of = |task| report(task, &[("a", known.clone())]);
    assert_eq!(listed(waits(), &of(SigningTask::Running)), []);
    assert_eq!(
        listed(waits(), &of(SigningTask::Failed)),
        [(String::from("a"), ZoneHealthState::NotRenewed)]
    );
}

/// The task ended, and then a save signed the zone. What the task knew was of the old version, so the
/// new one is not judged by it, nor by its notes. Break: the serial is not compared.
#[test]
fn an_entry_of_another_version_does_not_judge_the_zone() {
    let old = ZoneSigningReport {
        serial: Some(SERVED - 1),
        first_end: Some(at(NOW - 1)),
        long_expire: Some((604_800, 561_600)),
        rollover: Some((120, 100)),
        ..healthy()
    };
    let zones = || vec![signed(plain("a", "a.test"), SERVED)];
    let not_renewed = [(String::from("a"), ZoneHealthState::NotRenewed)];
    let of = |task| report(task, &[("a", old.clone())]);
    assert_eq!(listed(zones(), &of(SigningTask::Failed)), not_renewed);
    assert_eq!(listed(zones(), &of(SigningTask::Running)), []);
    // Each look panics from the start, so the task knows nothing.
    let blind = SigningReport {
        is_blind: true,
        ..report(SigningTask::Running, &[])
    };
    assert_eq!(listed(zones(), &blind), not_renewed);
    assert_eq!(listed(zones(), &SigningReport::default()), []);
}

/// The zone that the task knew is gone, and another one has its id and by chance its serial. Neither
/// route takes the entry of the old one for it. Break: one of the two compares no apex.
#[test]
fn an_entry_of_another_apex_does_not_judge_the_zone() {
    let ended = ZoneSigningReport {
        first_end: Some(at(NOW - 1)),
        ..healthy()
    };
    let known = report(SigningTask::Running, &[("a", ended)]);
    let id = zone::ZoneId::new("a").unwrap();
    for (apex, is_known) in [("a.test", true), ("b.test", false)] {
        let zone = signed(plain("a", apex), SERVED);
        let shown = crate::zone_signing::tests::signed_at(apex, SERVED);
        assert_eq!(listed(vec![zone], &known).len(), usize::from(is_known));
        let answer = crate::zone_signing::ZoneSigning::of(&id, &shown).with_renewal(&known);
        assert_eq!(answer.signatures_end.is_some(), is_known, "{apex}");
        assert_eq!(answer.renewal.is_some(), is_known, "{apex}");
    }
}

/// A signed zone that is turned off is in the configuration, and its name answers SERVFAIL, so the
/// name is here. The name of a zone that is on is not. Break: the name of a zone that is off is left
/// out.
#[test]
fn the_name_of_a_zone_that_is_off_is_held_back() {
    let zones = set(vec![
        signed(plain("off", "off.test"), SERVED).with_enabled(false),
        signed(plain("a", "a.test"), SERVED),
    ]);
    let why = || Arc::from("signing-off: a word");
    let name = |apex| Name::from_text(apex).unwrap();
    let zones = zones.with_withheld(&[(name("off.test"), why()), (name("a.test"), why())]);
    let names: Vec<String> = withheld_of(&zones)
        .into_iter()
        .map(|held| held.name)
        .collect();
    assert_eq!(names, ["off.test."]);
}

/// A zone that is off, one with no `[signing]` table and an entry with no zone give nothing. Break: any
/// of the filters is gone.
#[test]
fn only_a_zone_to_sign_is_named() {
    let failed = report(SigningTask::Failed, &[("gone", late(None))]);
    let zones = vec![
        plain("plain", "plain.test"),
        signed(plain("off", "off.test"), SERVED).with_enabled(false),
        signed(plain("a", "a.test"), SERVED),
    ];
    assert_eq!(
        listed(zones, &failed),
        [(String::from("a"), ZoneHealthState::NotRenewed)]
    );
}

/// The state of the API with `static-zone` signed and `dynamic-zone` signed too, with `known` of each
/// in the report, and with a name held back that has no zone.
fn served(known: ZoneSigningReport) -> (tempfile::TempDir, ApiState) {
    let (dir, mut state, _manager) = four_zones_state(Role::Operator);
    let mut zones = zone::Zones::clone(&state.live.snapshot().zones);
    for id in ["static-zone", "dynamic-zone"] {
        let held = zones.iter().find(|zone| zone.id().as_str() == id).unwrap();
        let zone = signed(zone::Zone::clone(held), SERVED);
        zones = zones.with_zone(zone).unwrap();
    }
    let gone = Name::from_text("gone.test").unwrap();
    let why = Arc::from("signing-lost: secrets/dnssec/gone/keys.toml");
    let zones = zones.with_withheld(&[(gone, why)]);
    state.live.publish_zones(Arc::new(zones), |_| {});
    let known_at = |apex: &str| ZoneSigningReport {
        apex: apex.to_owned(),
        ..known.clone()
    };
    let report = report(
        SigningTask::Running,
        &[
            ("static-zone", known_at("static.test.")),
            ("dynamic-zone", known_at("dynamic.test.")),
        ],
    );
    state.signing = Some(crate::Published::new(Arc::new(
        arc_swap::ArcSwap::from_pointee(report),
    )));
    (dir, state)
}

/// `entry` with its times around the clock of the host, which the route judges by.
fn from_now(entry: ZoneSigningReport) -> ZoneSigningReport {
    let moved = UnixSeconds::of(std::time::SystemTime::now()).value() - NOW;
    let shift = |time: Option<UnixSeconds>| time.map(|time| at(time.value() + moved));
    ZoneSigningReport {
        first_end: shift(entry.first_end),
        newest_inception: shift(entry.newest_inception),
        due_at: shift(entry.due_at),
        overdue_since: shift(entry.overdue_since),
        ..entry
    }
}

/// The health on the socket with no credential.
async fn open_health(state: ApiState) -> Value {
    let router = crate::testing::router(state, crate::Door::Socket);
    let request = axum::http::Request::builder()
        .uri("/api/health")
        .body(axum::body::Body::empty())
        .unwrap();
    let (status, _, body) = crate::zones::tests::call(&router, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    serde_json::from_str(&body).unwrap()
}

fn entries_of<'a>(health: &'a Value, id: &str) -> Vec<&'a Value> {
    let zones = health["zones"].as_array().unwrap();
    zones.iter().filter(|zone| zone["zone"] == id).collect()
}

/// With no credential, each fault has words of its own, with no path, no time and no serial. The name
/// that is held back has the code of its reason, without the path. Breaks: two faults share words; the
/// reason of the withheld name goes out as it is.
#[tokio::test]
async fn an_open_answer_names_no_path_and_no_time() {
    let mut seen = std::collections::BTreeSet::new();
    for fault in FAULTS.into_iter().map(Some).chain([None]) {
        let (_dir, state) = served(from_now(late(fault)));
        let health = open_health(state).await;
        let entries = entries_of(&health, "static-zone");
        let [entry] = entries[..] else {
            panic!("{entries:?}");
        };
        assert_eq!(entry["state"], "renewal_failing");
        let reason = entry["reason"].as_str().unwrap();
        assert!(
            !reason.contains(|octet: char| octet.is_ascii_digit()),
            "{reason}"
        );
        assert!(!reason.contains(['/', '\\']), "{reason}");
        assert!(seen.insert(reason.to_owned()), "{reason}");
        assert_eq!(
            health["withheld_names"],
            serde_json::json!([{"name": "gone.test.", "reason": "signing_lost"}])
        );
        assert!(!health.to_string().contains("secrets/"), "{health}");
    }
}

/// An account with one zone reads the entries of that zone, with no count over all zones, no name that
/// is held back and no clock. One that views every zone reads all four. Breaks: each of the filters.
#[tokio::test]
async fn an_account_of_one_zone_reads_that_zone_alone() {
    let known = ZoneSigningReport {
        rollover: Some((123_456, 99_999)),
        ..from_now(late(None))
    };
    let (_dir, mut state) = served(known);
    let (clock_dir, clock) = clock_with_no_witness(NOW as u64);
    state.zone_clock = Some(clock);
    let apex = Name::from_text("static.test").unwrap();
    let rights = state::Grants::new([(Section::Node, Level::View)], [(apex, Level::View)]);
    let (one, _) = limited_with(&state, &rights.unwrap());
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let (status, _, body) = send(&router, &one, (&Method::GET, "/api/health"), &[], "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let part: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(entries_of(&part, "static-zone").len(), 2, "{part}");
    assert_eq!(entries_of(&part, "dynamic-zone").len(), 0, "{part}");
    assert!(
        !body.contains("123456") && !body.contains("99999"),
        "{body}"
    );
    assert_eq!(part.get("withheld_names"), None, "{part}");
    assert_eq!(part.get("signing_clock"), None, "{part}");
    assert!(!body.contains("gone.test"), "{body}");

    let whole = open_health(state).await;
    assert_eq!(entries_of(&whole, "dynamic-zone").len(), 2, "{whole}");
    let room = entries_of(&whole, "static-zone")[1]["reason"]
        .as_str()
        .unwrap();
    assert!(room.contains("123456") && room.contains("99999"), "{room}");
    assert_eq!(whole["signing_clock"]["state"], "no-time-witness");
    drop(clock_dir);
}

/// A change that did not settle holds every zone, so the reason of a journal can name a hidden one. The
/// reasons of the signing name none, and an account of one zone reads them as they are. Break: they
/// get the words of the change too.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_hold_of_every_zone_takes_no_reason_of_the_signing() {
    let (_dir, state) = served(from_now(late(Some(RenewalFault::NoKey))));
    config::hold_every_zone_for_tests(&state.config);
    assert!(state.config.zones().held_whole());
    let apex = Name::from_text("static.test").unwrap();
    let rights = state::Grants::new([(Section::Node, Level::View)], [(apex, Level::View)]);
    let (one, _) = limited_with(&state, &rights.unwrap());
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let (_, _, body) = send(&router, &one, (&Method::GET, "/api/health"), &[], "").await;
    let part: Value = serde_json::from_str(&body).unwrap();
    let entries = entries_of(&part, "static-zone");
    let renewal = (entries.iter())
        .find(|entry| entry["state"] == "renewal_failing")
        .unwrap();
    let words = words_of(SigningTrouble::RenewalFailing, Some(RenewalFault::NoKey)).1;
    assert_eq!(renewal["reason"], words, "{part}");
    assert_eq!(entries_of(&part, "dynamic-zone").len(), 0, "{part}");
}

/// The clock is named until a resume, and with no resume after it. Break: the gate alone decides.
#[test]
fn a_resume_ends_the_word_of_the_clock() {
    let zones = set(vec![signed(plain("a", "a.test"), SERVED)]);
    let (_dir, clock) = clock_with_no_witness(NOW as u64);
    let shown = clock_of(*clock.snapshot(), &zones).unwrap();
    assert_eq!(shown.state, SigningClockState::NoTimeWitness);
    assert!(shown.way_out.contains("`tadoru zone clock resume`"));
    clock.resume().unwrap();
    assert!(clock.snapshot().no_time_witness());
    assert_eq!(clock_of(*clock.snapshot(), &zones), None);
}

/// A hold that ends by a resume, with a time client, is not this state, and a server with no zone to
/// sign has none. Breaks: the hold alone decides; the zones are not asked.
#[test]
fn the_clock_is_named_for_a_zone_to_sign_alone() {
    let gate = |gate, held| ClockSnapshot {
        gate: Some(gate),
        held,
        ..ClockSnapshot::default()
    };
    let assumed = gate(Clock::Assumed, None);
    let signs = set(vec![signed(plain("a", "a.test"), SERVED)]);
    assert!(clock_of(assumed, &signs).is_some());
    let held = gate(Clock::Synchronized, Some(HoldEnd::Resume));
    assert_eq!(clock_of(held, &signs), None);
    for zones in [
        set(vec![plain("a", "a.test")]),
        set(vec![
            signed(plain("a", "a.test"), SERVED).with_enabled(false),
        ]),
    ] {
        assert_eq!(clock_of(assumed, &zones), None);
    }
}

/// A state with no report says nothing of a renewal.
#[tokio::test]
async fn no_report_gives_no_entry() {
    let (_dir, mut state) = served(from_now(late(None)));
    state.signing = None;
    let health = open_health(state).await;
    assert_eq!(entries_of(&health, "static-zone").len(), 0, "{health}");
}

/// What the task that asks the name servers published of each zone of `zones`, with its apex.
fn looks(task: SigningTask, zones: &[(&str, &str, Option<RolloverWait>)]) -> SigningLooks {
    let look = |apex: &str, rollover| tadoru_core::ZoneLook {
        apex: apex.to_owned(),
        key_file: [7; 32],
        at: at(NOW),
        whole: true,
        unconfirmed: Vec::new(),
        cut: false,
        rollover,
        parent: tadoru_core::ParentShowed::Unknown,
        sources: tadoru_core::LookSources::default(),
        asked_parent: tadoru_core::AskedParent::Public,
        step: None,
    };
    let zones = zones
        .iter()
        .map(|(id, apex, why)| ((*id).to_owned(), look(apex, *why)));
    SigningLooks {
        task,
        zones: zones.collect(),
        writing: false,
    }
}

const WAITS: [RolloverWait; 4] = [
    RolloverWait::NoRsaKey,
    RolloverWait::FirstDs,
    RolloverWait::Failing,
    RolloverWait::Long,
];

/// A zone whose ZSK does not change has one entry, beside what its signatures need. It has none where
/// nobody looks any more, for an earlier zone with this id, for a zone that is frozen, stopped or off,
/// and none where a resolver refuses the answers, which the words call valid.
/// Breaks: each of these is left out of the rule.
#[test]
fn a_rollover_that_waits_is_named_for_the_zone_that_waits() {
    use ZoneHealthState::{RenewalFailing, RolloverWaits, ZoneSignaturesEnded};
    let frozen = zone::journal::Frozen {
        sequence: 1,
        serial: Serial::new(SERVED),
        since: 1,
    };
    let zone = || signed(plain("a", "a.test"), SERVED);
    let ended = ZoneSigningReport {
        first_end: Some(at(NOW - 1)),
        ..healthy()
    };
    let (running, why) = (SigningTask::Running, Some(RolloverWait::Failing));
    for (case, zone, entry, looks, expected) in [
        (
            "waits",
            zone(),
            healthy(),
            looks(running, &[("a", "a.test.", why)]),
            vec![RolloverWaits],
        ),
        (
            "rolls",
            zone(),
            healthy(),
            looks(running, &[("a", "a.test.", None)]),
            vec![],
        ),
        (
            "late",
            zone(),
            late(None),
            looks(running, &[("a", "a.test.", why)]),
            vec![RenewalFailing, RolloverWaits],
        ),
        (
            "ended",
            zone(),
            ended,
            looks(running, &[("a", "a.test.", why)]),
            vec![ZoneSignaturesEnded],
        ),
        (
            "stopped task",
            zone(),
            healthy(),
            looks(SigningTask::Stopped, &[("a", "a.test.", why)]),
            vec![],
        ),
        (
            "failed task",
            zone(),
            healthy(),
            looks(SigningTask::Failed, &[("a", "a.test.", why)]),
            vec![],
        ),
        (
            "other apex",
            zone(),
            healthy(),
            looks(running, &[("a", "b.test.", why)]),
            vec![],
        ),
        (
            "other zone",
            zone(),
            healthy(),
            looks(running, &[("b", "a.test.", why)]),
            vec![],
        ),
        (
            "frozen",
            zone().with_frozen(Some(frozen)),
            healthy(),
            looks(running, &[("a", "a.test.", why)]),
            vec![],
        ),
        (
            "off",
            zone().with_enabled(false),
            healthy(),
            looks(running, &[("a", "a.test.", why)]),
            vec![],
        ),
    ] {
        let report = report(running, &[("a", entry)]);
        let zones = set(vec![zone]);
        let entries = zones_of(&zones, &report, Some(&looks), at(NOW), true);
        let states: Vec<_> = entries.iter().map(|entry| entry.state).collect();
        assert_eq!(states, expected, "{case}");
    }
}

/// With no credential, each reason of a rollover has words of its own, with no path, no time, no server
/// and no serial, and they say that the answers stay valid. An account of one zone reads them for that
/// zone alone. Breaks: two reasons share words. The filter of the zones is not asked.
#[tokio::test]
async fn the_words_of_a_rollover_name_nothing_and_no_other_zone() {
    let mut seen = std::collections::BTreeSet::new();
    let apex = Name::from_text("static.test").unwrap();
    for why in WAITS {
        let (_dir, mut state) = served(from_now(healthy()));
        let both = [
            ("static-zone", "static.test.", Some(why)),
            ("dynamic-zone", "dynamic.test.", Some(why)),
        ];
        let looks = looks(SigningTask::Running, &both);
        state.signing_looks = Some(Arc::new(config::LooksReport::new(looks)));
        let rights = state::Grants::new(
            [(Section::Node, Level::View)],
            [(apex.clone(), Level::View)],
        );
        let (one, _) = limited_with(&state, &rights.unwrap());
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        let (_, _, body) = send(&router, &one, (&Method::GET, "/api/health"), &[], "").await;
        let part: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(entries_of(&part, "static-zone").len(), 1, "{part}");
        assert_eq!(entries_of(&part, "dynamic-zone").len(), 0, "{part}");

        let health = open_health(state).await;
        assert_eq!(entries_of(&health, "dynamic-zone").len(), 1, "{health}");
        let entries = entries_of(&health, "static-zone");
        let [entry] = entries[..] else {
            panic!("{entries:?}");
        };
        assert_eq!(entry["state"], "rollover_waits");
        assert_eq!(entry, entries_of(&part, "static-zone")[0]);
        let reason = entry["reason"].as_str().unwrap();
        assert!(reason.contains("valid"), "{reason}");
        let names = |octet: char| octet.is_ascii_digit() || "/\\@`".contains(octet);
        assert!(!reason.contains(names), "{reason}");
        assert!(seen.insert(reason.to_owned()), "{reason}");
    }
}

/// What the last look saw of the step of a KSK, whose goal a person chose `days` days ago.
fn step_of(days: Option<i64>) -> StepLook {
    StepLook {
        seen: String::from("a step"),
        is_of_parent: true,
        chosen_at: days.map(|days| at(NOW - days * DAY)),
        failing: false,
        waits: Vec::new(),
        missing: Vec::new(),
        more_missing: 0,
        lacks_parent_servers: false,
        lacks_servers_by_parent: false,
        parent_can_be_stated: false,
        can_be_stated: Vec::new(),
        edits: None,
    }
}

/// A wait of a step, which is over where `is_over`.
fn open_wait(is_over: bool) -> tadoru_core::StepWait {
    tadoru_core::StepWait {
        kind: tadoru_core::StepWaitKind::Ds,
        proved: std::time::Duration::from_secs(1),
        needed: std::time::Duration::from_secs(2),
        is_running: !is_over,
        is_over,
    }
}

fn edits(parent_seen: bool) -> tadoru_core::ParentEdits {
    tadoru_core::ParentEdits {
        parent_seen,
        parent_judged: true,
        edits: Vec::new(),
        only_after: None,
        look_at_types: false,
    }
}

/// The look of a running task at each zone of `ids`, by its id and its apex, with `step`. Its last tries of a step gave `why`.
fn looks_with(ids: &[(&str, &str)], step: &StepLook, why: Option<RolloverWait>) -> SigningLooks {
    let zones: Vec<_> = ids.iter().map(|&(id, apex)| (id, apex, why)).collect();
    let mut looks = looks(SigningTask::Running, &zones);
    for look in looks.zones.values_mut() {
        look.step = Some(step.clone());
    }
    looks
}

/// The change of a key that the parent names has an entry at once where nobody chose, or where its step fails, and
/// else after two weeks from the choice. The code says the first cause of the list. The words about a ZSK never stand
/// for it, and the ones of a ZSK stay. A frozen zone has no entry.
/// With each wait over nobody has to act, so there is no entry then.
/// Breaks: the limit is not asked. The waits are not asked. A failed step has the state of a ZSK. The missing servers come before an edit. An
/// edit of a parent that nobody saw counts. The freeze is not asked.
#[test]
fn a_key_change_that_needs_a_person_is_named() {
    use tadoru_core::{StepDoubt, StepMissing};
    let missing = |doubt| StepMissing {
        doubt,
        server: None,
    };
    let (of_zone, of_parent) = (missing(StepDoubt::Silent), missing(StepDoubt::ParentSilent));
    let of = |zone: zone::Zone, step: &StepLook, why| {
        let report = report(SigningTask::Running, &[("a", healthy())]);
        let looks = looks_with(&[("a", "a.test.")], step, why);
        let entries = zones_of(&set(vec![zone]), &report, Some(&looks), at(NOW), true);
        let entries = entries.into_iter();
        entries
            .map(|entry| (entry.state, entry.key_change))
            .collect::<Vec<_>>()
    };
    let zone = || signed(plain("a", "a.test"), SERVED);
    let long = |missing: Vec<StepMissing>, edits| StepLook {
        missing,
        edits,
        ..step_of(Some(15))
    };
    let exact = StepLook {
        chosen_at: Some(at(NOW - 14 * DAY)),
        ..step_of(None)
    };
    let past = |is_over| StepLook {
        chosen_at: Some(at(NOW - 14 * DAY - 1)),
        waits: vec![open_wait(true), open_wait(is_over)],
        ..step_of(None)
    };
    let failing = StepLook {
        failing: true,
        ..step_of(None)
    };
    let fresh = StepLook {
        missing: vec![of_zone],
        edits: Some(edits(true)),
        ..step_of(Some(13))
    };
    for (case, step, why) in [
        ("13 days", fresh, None),
        ("14 days", exact, None),
        ("the future", step_of(Some(-1)), None),
        ("a second more", past(false), Some(KeyChangeCode::Waits)),
        ("each wait is over", past(true), None),
        ("no goal", step_of(None), Some(KeyChangeCode::Goal)),
        ("failing", failing, Some(KeyChangeCode::Failing)),
        (
            "an edit",
            long(vec![of_zone, of_parent], Some(edits(true))),
            Some(KeyChangeCode::ParentEdit),
        ),
        (
            "nobody saw the parent",
            long(vec![of_parent], Some(edits(false))),
            Some(KeyChangeCode::ParentServer),
        ),
        (
            "both",
            long(vec![of_parent, of_zone], None),
            Some(KeyChangeCode::ZoneServer),
        ),
    ] {
        let expected: Vec<_> = why
            .map(|why| (ZoneHealthState::KeyChangeWaits, Some(why)))
            .into_iter()
            .collect();
        for of_step in [None, Some(RolloverWait::Failing)] {
            assert_eq!(of(zone(), &step, of_step), expected, "{case}");
        }
    }
    let frozen = zone::journal::Frozen {
        sequence: 1,
        serial: Serial::new(SERVED),
        since: 1,
    };
    let frozen = zone().with_frozen(Some(frozen));
    assert_eq!(of(frozen, &step_of(None), None), []);
    let zsk = StepLook {
        is_of_parent: false,
        ..step_of(None)
    };
    let waits = (ZoneHealthState::RolloverWaits, None);
    assert_eq!(of(zone(), &zsk, Some(RolloverWait::Failing)), [waits]);
    assert_eq!(of(zone(), &zsk, None), []);
}

/// With no credential, each cause has words of its own that name no server, no time and no serial, and an account of
/// one zone reads them for that zone alone.
/// Breaks: two causes share words. The filter of the zones is not asked. The code is left out.
#[tokio::test]
async fn the_words_of_a_key_change_name_nothing_and_no_other_zone() {
    use tadoru_core::{StepDoubt, StepMissing, StepServer};
    let missing = |doubt| {
        let server = Some(StepServer::OfZone(tadoru_core::ZoneServer {
            server: "192.0.2.77:53".parse().unwrap(),
            origin: tadoru_core::ServerOrigin::NotifyTarget,
            from_settings: false,
        }));
        vec![StepMissing { doubt, server }]
    };
    let cases = [
        (
            "failing",
            StepLook {
                failing: true,
                ..step_of(Some(1))
            },
        ),
        ("goal", step_of(None)),
        (
            "parent_edit",
            StepLook {
                edits: Some(edits(true)),
                ..step_of(Some(15))
            },
        ),
        (
            "zone_server",
            StepLook {
                missing: missing(StepDoubt::Silent),
                ..step_of(Some(15))
            },
        ),
        (
            "parent_server",
            StepLook {
                missing: missing(StepDoubt::ParentSilent),
                ..step_of(Some(15))
            },
        ),
        (
            "waits",
            StepLook {
                waits: vec![open_wait(false)],
                ..step_of(Some(15))
            },
        ),
    ];
    let mut seen = std::collections::BTreeSet::new();
    let apex = Name::from_text("static.test").unwrap();
    for (code, step) in cases {
        let (_dir, mut state) = served(from_now(healthy()));
        let both = [
            ("static-zone", "static.test."),
            ("dynamic-zone", "dynamic.test."),
        ];
        // The route reads the clock of the host.
        let mut step = step;
        let ago = step.chosen_at.map(|chosen| NOW - chosen.value());
        step.chosen_at = ago.map(|ago| at(crate::routes::now_seconds() - ago));
        let looks = looks_with(&both, &step, None);
        state.signing_looks = Some(Arc::new(config::LooksReport::new(looks)));
        let rights = state::Grants::new(
            [(Section::Node, Level::View)],
            [(apex.clone(), Level::View)],
        );
        let (one, _) = limited_with(&state, &rights.unwrap());
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        let (_, _, body) = send(&router, &one, (&Method::GET, "/api/health"), &[], "").await;
        let part: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(entries_of(&part, "dynamic-zone").len(), 0, "{part}");
        let health = open_health(state).await;
        assert_eq!(entries_of(&health, "dynamic-zone").len(), 1, "{health}");
        let entries = entries_of(&health, "static-zone");
        let [entry] = entries[..] else {
            panic!("{entries:?}");
        };
        assert_eq!(entry["state"], "key_change_waits");
        assert_eq!(entry["key_change"], code);
        assert_eq!(entry, entries_of(&part, "static-zone")[0]);
        let reason = entry["reason"].as_str().unwrap();
        assert!(reason.contains("valid"), "{reason}");
        let names = |octet: char| octet.is_ascii_digit() || "/\\@`".contains(octet);
        assert!(!reason.contains(names), "{reason}");
        assert!(seen.insert(reason.to_owned()), "{reason}");
    }
}
