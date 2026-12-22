//! The NS record of the apex with no expiry time through the write path: a hand edit, a turn on of
//! the key, a rollback, an update of RFC 2136, a start over a bad journal and over bad files, and a
//! cut. A revision that breaks the rule is made inside `zone::testing::without_apex_ns_expiry`, as
//! a build from before the rule took it, and every check of the test runs outside it.

use super::aging_chains::files;
#[cfg(debug_assertions)]
use super::aging_chains::frames_of;
// The writer of a journal by hand and the hook of the rule are hooks of a build with debug
// assertions alone.
#[cfg(debug_assertions)]
use super::aging_chains::rewrite;
use super::*;
use dns_proto::RecordType;
use settings::error::Rule;
#[cfg(debug_assertions)]
use zone::journal::Noted;

/// The time of each mark of these tests, 2027-01-15T08:00:00Z, after each `now` of a check here.
const LATER: u64 = 1_800_000_000;

/// The records of `example.test` with two NS records at its apex: `ns`, whose comment opens with
/// the mark `;expires=`, and `ns2`, which has none.
const TWO_NS: &str = "$TTL 300\n\
     @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
     @   IN NS  ns.example.test. ;expires=2027-01-15T08:00:00Z\n\
     @   IN NS  ns2.example.test.\n\
     ns  IN A   192.0.2.1\n\
     ns2 IN A   192.0.2.2\n";

/// [`TWO_NS`] with the mark on `ns2` too, so no NS of the apex is left without one.
fn both_marked() -> String {
    TWO_NS.replace(
        "@   IN NS  ns2.example.test.\n",
        "@   IN NS  ns2.example.test. ;expires=2027-01-15T08:00:00Z\n",
    )
}

/// The `zone.toml` of `example.test` with `record_expiry` set to `on`, and the update rules of
/// [`ZONE_META`] where `updates` says so.
fn meta(on: bool, updates: bool) -> String {
    let meta = match updates {
        true => ZONE_META.to_owned(),
        false => String::from("name = \"example.test\"\nkind = \"primary\"\n"),
    };
    meta.replacen(
        "kind = \"primary\"\n",
        &format!("kind = \"primary\"\nrecord_expiry = {on}\n"),
        1,
    )
}

/// The batch that makes `example.test` with `meta` and `records`.
fn made(meta: &str, records: &str) -> Payload {
    Payload::Batch(vec![
        files("zone.toml", meta),
        files("records.zone", records),
    ])
}

/// The replace of `records.zone` of `example.test` with `records`, as a hand edit gives it.
fn edited(records: &str) -> Payload {
    crate::command::tests::replace("zones/example-test/records.zone", records)
}

/// A manager over a new state root that publishes to the live snapshot it gives.
fn serving_manager() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    (dir, manager, live)
}

/// The zone `example.test` that `live` serves.
fn served(live: &Live) -> zone::Zone {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .expect("the zone")
        .clone()
}

/// The NS record of the apex of `example.test` that names `server`.
#[cfg(debug_assertions)]
fn ns(server: &str) -> dns_proto::Record<'static> {
    dns_proto::Record::new(
        dns_proto::Name::from_text("example.test").unwrap(),
        dns_proto::Class::IN,
        dns_proto::Ttl::new(300).unwrap(),
        dns_proto::RData::Ns(
            dns_proto::Name::from_text(&format!("{server}.example.test")).unwrap(),
        ),
    )
}

/// The servers that the NS set of the apex of `zone` names, each with its expiry time, sorted.
fn servers(zone: &zone::Zone) -> Vec<(String, Option<u64>)> {
    let apex = dns_proto::Name::from_text("example.test").unwrap();
    let mut servers: Vec<(String, Option<u64>)> = zone
        .holds()
        .filter(|record| record.name == apex && record.record_type() == RecordType::NS)
        .map(|record| {
            (
                record.rdata.to_string(),
                zone.expiry_of(record).map(zone::Expiry::get),
            )
        })
        .collect();
    servers.sort();
    servers
}

/// The servers of [`TWO_NS`] as a zone with the key serves them.
fn two_ns() -> Vec<(String, Option<u64>)> {
    vec![
        (String::from("ns.example.test."), Some(LATER)),
        (String::from("ns2.example.test."), None),
    ]
}

/// The refusal of the rule in `refused`: the type of its own, the setting `zones`, the file
/// `records.zone`, and the text. Gives the text.
fn refusal(refused: Result<impl std::fmt::Debug, CommandError>) -> String {
    match refused {
        Err(CommandError::Invalid(error)) => {
            assert_eq!(error.rule, Some(Rule::ApexNsExpiry), "{error}");
            assert_eq!(error.setting.as_deref(), Some("zones"), "{error}");
            assert!(
                error.file.ends_with("zones/example-test/records.zone"),
                "{error}"
            );
            assert!(
                error.problem.contains(
                    "serves no NS record at example.test. without an expiry time, and the apex \
                     keeps one"
                ),
                "{error}"
            );
            error.problem
        }
        other => panic!("not a refusal of the configuration: {other:?}"),
    }
}

/// A hand edit that marks every NS of the apex in a zone with the key is refused with the type of
/// the rule, and the running revision serves on. Break: map `ZoneError::ApexNsExpiry` with no rule
/// in `zones::refused`.
#[test]
fn a_hand_edit_that_marks_every_ns_of_the_apex_is_refused() {
    let (_dir, manager, live) = serving_manager();
    generation(&manager, "add-zone", made(&meta(true, false), TWO_NS), 100);
    assert_eq!(servers(&served(&live)), two_ns());
    refusal(manager.submit(
        crate::command::tests::command("both", edited(&both_marked())),
        UnixSeconds::new(110),
    ));
    assert_eq!(
        servers(&served(&live)),
        two_ns(),
        "the refusal changes nothing"
    );
}

/// The control: the same edit in a zone without the key is taken, and each mark is the text of a
/// comment. Break: read the marks without the key in the check.
#[test]
fn without_the_key_the_same_edit_is_taken() {
    let (_dir, manager, live) = serving_manager();
    generation(&manager, "add-zone", made(&meta(false, false), TWO_NS), 100);
    generation(&manager, "both", edited(&both_marked()), 110);
    assert_eq!(
        servers(&served(&live)),
        [
            (String::from("ns.example.test."), None),
            (String::from("ns2.example.test."), None),
        ]
    );
}

/// A turn on of the key over files whose every NS of the apex has a mark to come is refused by
/// the rule, before `expiry-past-on`, which judges no time that has passed here. Break: read the
/// files of a turn on without the key.
#[test]
fn a_turn_on_over_files_that_mark_every_ns_is_refused() {
    let (_dir, manager, live) = serving_manager();
    generation(
        &manager,
        "add-zone",
        made(&meta(false, false), &both_marked()),
        100,
    );
    let turn = crate::command::tests::command(
        "on",
        Payload::Set {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            setting: String::from("record_expiry"),
            value: String::from("true"),
        },
    );
    refusal(manager.submit(turn, UnixSeconds::new(110)));
    assert!(!served(&live).record_expiry());
}

/// A hand edit that turns the key off and marks every NS of the apex in the same revision is
/// `expiry-held`: read with the key on, its files hold those expiry times, so the turn off would
/// leave them. Break: let the refusal of the rule through the read
/// of a turn off in `record_expiry.rs`, and the rule is `apex-ns-expiry`.
#[test]
fn a_turn_off_over_files_that_mark_every_ns_is_expiry_held() {
    let (_dir, manager, live) = serving_manager();
    generation(&manager, "add-zone", made(&meta(true, false), TWO_NS), 100);
    let off = crate::command::tests::command(
        "off",
        Payload::Batch(vec![
            crate::command::tests::replace("zones/example-test/zone.toml", &meta(false, false)),
            edited(&both_marked()),
        ]),
    );
    match manager.submit(off, UnixSeconds::new(110)) {
        Err(CommandError::Invalid(error)) => {
            assert_eq!(error.rule, Some(Rule::ExpiryHeld), "{error}");
            assert_eq!(error.setting.as_deref(), Some("record_expiry"), "{error}");
            assert!(
                error
                    .problem
                    .contains("its files hold an expiry time on every NS record of the apex"),
                "{error}"
            );
        }
        other => panic!("not a refusal of the configuration: {other:?}"),
    }
    assert!(served(&live).record_expiry());
    assert_eq!(servers(&served(&live)), two_ns());
}

/// A rollback to a revision that a build from before the rule took, whose every NS of the apex has
/// an expiry time, is refused, and the revision that runs serves on. The revision is made inside
/// the hook, and the rollback outside it. Break: read the target of a rollback without the rule.
#[cfg(debug_assertions)]
#[test]
fn a_rollback_to_a_revision_that_breaks_the_rule_is_refused() {
    let (_dir, manager, live) = serving_manager();
    // A build from before the rule took the revision, and mended it with a hand edit. This build
    // refuses an edit over a running revision that does not read, so the mend is made inside the
    // hook too.
    let old = zone::testing::without_apex_ns_expiry(|| {
        generation(
            &manager,
            "old-build",
            made(&meta(true, false), &both_marked()),
            100,
        );
        let old = manager.generations.current().unwrap().unwrap();
        generation(&manager, "mended", edited(TWO_NS), 110);
        old
    });
    assert_eq!(servers(&served(&live)), two_ns());
    let back = crate::command::tests::command("back", Payload::Rollback { to: old });
    refusal(manager.submit(back, UnixSeconds::new(120)));
    assert_eq!(servers(&served(&live)), two_ns());
}

/// A zone with the key that takes updates, with one update, and the journal written again with
/// that update and then `extra`. Gives the directory.
#[cfg(debug_assertions)]
fn journal_of(
    extra: impl FnOnce(&zone::journal::Transaction) -> Vec<Transaction>,
) -> tempfile::TempDir {
    let (dir, manager, _live) = serving_manager();
    generation(&manager, "add-zone", made(&meta(true, true), TWO_NS), 100);
    generation(
        &manager,
        "other",
        Payload::Batch(vec![
            Payload::CreateFile {
                path: std::path::PathBuf::from("zones/other-test/zone.toml"),
                content: String::from("name = \"other.test\"\nkind = \"primary\"\n"),
            },
            Payload::CreateFile {
                path: std::path::PathBuf::from("zones/other-test/records.zone"),
                content: String::from(
                    "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. 1 3600 600 604800 300\n\
                     @ IN NS ns.other.test.\nns IN A 192.0.2.7\n",
                ),
            },
        ]),
        110,
    );
    manager
        .zones()
        .submit_update(command("u1", add("x", 9)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let first = frames_of(&dir).remove(0);
    let mut frames = vec![first.clone()];
    frames.extend(extra(&first));
    rewrite(&dir, &frames, false);
    dir
}

/// A frame of notes alone after `first`, at `sequence`, that gives `server` the expiry time
/// [`LATER`], or clears it for `None`.
#[cfg(debug_assertions)]
fn alone(first: &Transaction, sequence: u64, server: &str, time: Option<u64>) -> Transaction {
    Transaction {
        kind: Kind::Change,
        sequence,
        serial_before: first.serial_after,
        serial_after: first.serial_after,
        time: 220,
        command: [u8::try_from(sequence).unwrap(); 16],
        removed: Vec::new(),
        added: Vec::new(),
        noted: vec![Noted {
            record: ns(server),
            notes: time.and_then(|time| zone::Notes::new(None, zone::Expiry::new(time))),
        }],
    }
}

/// A start over a journal whose last frame gives `ns2` an expiry time stops that zone alone, for
/// its journal, with the text of the rule. The other zone serves. Break: drop the
/// check from `Zone::replay` and `Zone::folded`.
#[cfg(debug_assertions)]
#[test]
fn a_start_over_a_frame_that_breaks_the_rule_stops_its_zone_alone() {
    let dir = journal_of(|first| vec![alone(first, 2, "ns2", Some(LATER))]);
    let (_manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let (stopped, why) = &replayed.stopped[0];
    assert_eq!(stopped, &example_test());
    assert!(
        why.contains("serves no NS record at example.test. without an expiry time"),
        "{why}"
    );
    let other = zone::ZoneId::new("other-test").unwrap();
    let snapshot = live.load();
    let other = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &other)
        .expect("the other zone");
    assert!(other.stopped().is_none(), "the other zone serves");
}

/// The cut of that journal drops the frame that breaks the rule and keeps the update before it, so
/// the next start serves the zone, with the time of the files. A run whose later frame clears the
/// time again folds, so the start serves it whole and the cut is refused. Break:
/// judge the good frames of a cut one by one, in place of the fold, and the second start stops the
/// zone.
#[cfg(debug_assertions)]
#[test]
fn a_cut_takes_the_frame_that_breaks_the_rule_and_a_mended_run_needs_none() {
    let dir = journal_of(|first| vec![alone(first, 2, "ns2", Some(LATER))]);
    let CutDecision::Cut(cut) = cut_at(&dir, None, "cut-1", 5) else {
        panic!("a cut is decided");
    };
    assert_eq!(cut.at(), 1);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(servers(&served(&live)), two_ns());

    let dir = journal_of(|first| {
        vec![
            alone(first, 2, "ns2", Some(LATER)),
            alone(first, 3, "ns2", None),
        ]
    });
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(servers(&served(&live)), two_ns());
    drop(manager);
    let refused = stopped(&dir)
        .stopped()
        .decide_cut(&example_test(), None)
        .expect_err("the start does not stop it");
    assert!(
        refused
            .to_string()
            .contains("the start does not stop it for its journal"),
        "{refused}"
    );
}

/// A start over a generation whose files break the rule, as a build from before the rule left it,
/// fails for the whole server: the snapshot of the running revision does not read. A hand edit of
/// `records.zone` with the server stopped does not mend it, because the pass of the start refuses
/// an edit over a running revision that does not read. A rollback with the server stopped, to the
/// revision before, does, and the start then reads. Breaks: take the check out of
/// `Zone::from_file`, and the first start reads; read the running revision in a rollback, and the
/// rollback is refused.
#[cfg(debug_assertions)]
#[test]
fn a_start_over_files_that_break_the_rule_fails_until_a_rollback_mends_them() {
    let (dir, manager, _live) = serving_manager();
    generation(&manager, "add-zone", made(&meta(true, false), TWO_NS), 100);
    let good = manager.generations.current().unwrap().unwrap();
    zone::testing::without_apex_ns_expiry(|| {
        generation(&manager, "old-build", edited(&both_marked()), 110);
    });
    drop(manager);
    let start_fails = |manager: &ConfigManager| {
        let running = manager.generations.current().unwrap().unwrap();
        let refused = manager.snapshot_of(running).expect_err("the start fails");
        assert!(
            refused
                .to_string()
                .contains("serves no NS record at example.test. without an expiry time"),
            "{refused}"
        );
    };
    let manager = Arc::new(stopped(&dir));
    start_fails(&manager);
    std::fs::write(
        dir.path().join("config/zones/example-test/records.zone"),
        TWO_NS,
    )
    .unwrap();
    crate::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile_at_start(UnixSeconds::new(300))
        .unwrap();
    start_fails(&manager);

    let back = crate::command::tests::command("back", Payload::Rollback { to: good });
    manager.submit(back, UnixSeconds::new(310)).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).expect("the start reads");
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap();
    assert_eq!(servers(zone), two_ns());
}
