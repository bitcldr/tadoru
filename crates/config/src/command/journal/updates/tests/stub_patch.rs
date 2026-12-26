//! A change of the settings of a stub zone, as `PATCH /api/zones/{id}` makes it. A stub with no
//! trace of a journal under its id takes it. A stub with any trace takes no change of its settings,
//! and its deletion always lands; the zone made again over a journal that ends in a freeze is
//! published frozen. A hand edit of a stub's files, and a rollback over a stub, keep the checks
//! that they had before.

use super::*;
use dns_proto::Serial;
use tadoru_core::{Revision, UnixSeconds};

/// A stub of `example.test` that learns its servers from one primary.
pub(super) const LEARNED: &str =
    "name = \"example.test\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n";
/// A static stub of `example.test`, whose servers are in [`SERVERS`].
pub(super) const STATIC_STUB: &str = "name = \"example.test\"\nkind = \"stub\"\n";
/// The `records.zone` of [`STATIC_STUB`].
pub(super) const SERVERS: &str =
    "example.test. 300 IN NS ns.example.test.\nns.example.test. 300 IN A 192.0.2.9\n";

pub(super) fn path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("zones/example-test/{name}"))
}

pub(super) fn create(name: &str, content: &str) -> Payload {
    Payload::CreateFile {
        path: path(name),
        content: content.into(),
    }
}

pub(super) fn replace(name: &str, content: &str) -> Payload {
    Payload::ReplaceFile {
        path: path(name),
        content: content.into(),
    }
}

pub(super) fn delete(name: &str) -> Payload {
    Payload::DeleteFile { path: path(name) }
}

/// Submit `payload` as the command `name`, with its outcome.
pub(super) fn submitted(
    manager: &ConfigManager,
    name: &str,
    payload: Payload,
    now: i64,
) -> Result<Revision, CommandError> {
    manager
        .submit(
            crate::command::tests::command(name, payload),
            UnixSeconds::new(now),
        )
        .map(|applied| applied.revision)
}

pub(super) fn running(manager: &ConfigManager) -> u64 {
    (manager.generations.current().unwrap().unwrap()).value()
}

/// A manager that serves to a live pointer, with no zone yet.
pub(super) fn empty() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    (dir, manager, live)
}

/// The stub `example-test` that `live` serves, if it serves one.
pub(super) fn stub_of(live: &Live) -> Option<zone::StubZone> {
    live.load()
        .stubs
        .iter()
        .find(|stub| stub.id().as_str() == "example-test")
        .cloned()
}

/// The kinds of change frames in the journal of `example-test`.
pub(super) fn frames(dir: &tempfile::TempDir) -> Vec<Kind> {
    let bytes = std::fs::read(journal(dir)).unwrap();
    zone::journal::outline(&bytes)
        .unwrap()
        .frames
        .iter()
        .map(|frame| frame.kind)
        .collect()
}

/// The words of every refusal of a change of the settings of a stub that holds a journal.
pub(super) const STUB_WORDS: &str = "this stub holds the journal of a primary zone; delete the stub first, then make the zone again";

/// A `Set` of `setting` to `value` in the `zone.toml` of `example-test`, as a `PATCH` makes it.
pub(super) fn set(setting: &str, value: &str) -> Payload {
    Payload::Set {
        path: path("zone.toml"),
        setting: setting.into(),
        value: value.into(),
    }
}

/// An `Unset` of `setting` in the `zone.toml` of `example-test`, the `null` of a `PATCH`.
pub(super) fn unset(setting: &str) -> Payload {
    Payload::Unset {
        path: path("zone.toml"),
        setting: setting.into(),
    }
}

/// A learned stub and a static stub with no trace of a journal take a `Set` and an `Unset` of their
/// settings, each in one revision. The learned stub takes new primaries, and the static stub keeps
/// its servers. Break: the pass of a stub dropped from the check of a hand edit, which reads the
/// stub as a zone with records and refuses it as a revision that does not read.
#[test]
fn a_change_of_the_settings_of_a_stub_with_no_journal_lands() {
    let (_dir, manager, live) = empty();
    generation(&manager, "stub", create("zone.toml", LEARNED), 100);
    assert_eq!(
        submitted(&manager, "off", set("enabled", "false"), 110).unwrap(),
        2
    );
    assert!(!stub_of(&live).unwrap().enabled());
    assert_eq!(submitted(&manager, "on", unset("enabled"), 120).unwrap(), 3);
    assert!(stub_of(&live).unwrap().enabled());
    assert_eq!(
        submitted(&manager, "moved", set("primaries", "[\"192.0.2.10\"]"), 130).unwrap(),
        4
    );
    let stub = stub_of(&live).unwrap();
    let zone::StubSource::Learned { primaries } = stub.source() else {
        panic!("{:?}", stub.source());
    };
    assert_eq!(primaries, &["192.0.2.10:53".parse().unwrap()]);

    let (dir, manager, live) = empty();
    generation(
        &manager,
        "static",
        Payload::Batch(vec![
            create("zone.toml", STATIC_STUB),
            create("records.zone", SERVERS),
        ]),
        100,
    );
    assert_eq!(
        submitted(&manager, "off", set("enabled", "false"), 110).unwrap(),
        2
    );
    assert!(!stub_of(&live).unwrap().enabled());
    let records = dir.path().join("config/zones/example-test/records.zone");
    assert_eq!(std::fs::read_to_string(records).unwrap(), SERVERS);
}

/// One trace of a journal under the id `example-test`, made beside a running stub.
#[derive(Debug, Clone, Copy)]
pub(super) enum Trace {
    /// A file in the place of its journal, which holds no journal at all.
    File,
    /// A row of the ledger of a journal of the zone, with no file.
    Ledger,
    /// A statement of its freeze state, with no file and no journal row.
    Statement,
    /// A statement of its freeze state whose command row is gone, as a ledger damaged by hand with
    /// its foreign keys off leaves one.
    OrphanStatement,
    /// A place of its journal that cannot be looked at: its directory in the state root is a file.
    Look,
    /// History of a journal that the ledger holds with no row of `journals`, tied to this zone by
    /// the zones of the command of a place, as an update leaves it.
    Placed,
    /// A highest sequence of a journal that `journals` does not hold, which no row ties to a zone,
    /// as a ledger damaged by hand leaves it. It counts for every stub.
    Stray,
    /// History of a journal with no row whose first place names this zone and whose 64 later places
    /// name another: more places than the first look reads, so the journal is read whole, and the
    /// first place ties it here.
    Truncated,
    /// A row from before migration 5 that names no zone, whose journal file sits under another
    /// directory with a header that names this zone.
    LegacyHeader,
}

/// A journal file of the state root at `zones/<directory>/` that holds only a header, which names
/// zone `zone` and the journal `journal`.
fn header_file(dir: &tempfile::TempDir, directory: &str, zone: &str, journal: [u8; 16]) {
    let header = zone::journal::Header {
        zone: zone::ZoneId::new(zone).unwrap(),
        id: zone::journal::JournalId::new(journal),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut bytes = Vec::new();
    header.write(&mut bytes);
    let file = dir
        .path()
        .join("state/zones")
        .join(directory)
        .join(zone_store::journal::FILE);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, bytes).unwrap();
}

/// History that the ledger holds with no row of `journals` that names its zone, which counts for
/// no stub.
#[derive(Debug, Clone, Copy)]
pub(super) enum Untraced {
    /// A statement over a journal of another zone that the ledger does not record, as a restore
    /// that keeps a journal with an older ledger, then `settle-freeze --not-frozen`, leave it.
    Elsewhere,
    /// A highest sequence of a journal that no row ties, whose file of another zone names it.
    Header,
    /// A row of `journals` from before migration 5, which names no zone, with no file: a known gap.
    Legacy,
    /// The same row, of a busy journal of another zone: 65 places, each of a command of that zone.
    Busy,
}

/// The SQL of a journal `journal` with one place of a command of zone `first` and 64 places after
/// it of a command of zone `later`.
fn places_sql(journal: &str, first: &str, later: &str) -> String {
    let mut sql = format!(
        "INSERT INTO commands (id, revision, origin, summary, state, received_at)
           VALUES ('first', NULL, 'dynamic-update', 's', 'activated', 1),
                  ('later', NULL, 'dynamic-update', 's', 'activated', 2);
         INSERT INTO command_zones VALUES ('first', '{first}'), ('later', '{later}');
         INSERT INTO journal_places VALUES ('first', x'{journal}', 1);"
    );
    for sequence in 2..=65 {
        sql.push_str(&format!(
            "INSERT INTO journal_places VALUES ('later', x'{journal}', {sequence});"
        ));
    }
    sql.push_str(&format!(
        "INSERT INTO journal_highest VALUES (x'{journal}', 65)"
    ));
    sql
}

/// The ledger of `dir`, through a connection of its own with its foreign keys off, as a hand with a
/// tool of SQLite has one.
fn by_hand(dir: &tempfile::TempDir, sql: &str) {
    rusqlite::Connection::open(dir.path().join("state/state.sqlite"))
        .unwrap()
        .execute_batch(&format!("PRAGMA foreign_keys = OFF; {sql};"))
        .unwrap();
}

/// Leave `history` beside the stub of `manager`.
pub(super) fn leave_untraced(history: Untraced, dir: &tempfile::TempDir, manager: &ConfigManager) {
    let journal = [0x5a; 16];
    let hex: String = journal.iter().map(|octet| format!("{octet:02x}")).collect();
    match history {
        Untraced::Elsewhere => {
            let command = crate::command::tests::id("stated-elsewhere");
            manager
                .control
                .activate_freeze_statement(&state::FreezeStating {
                    command: &command,
                    zone: "other-test",
                    journal: Some(journal),
                    sequence: 3,
                    on: state::StatedOn::Read,
                    stated: state::Stated::NotFrozen,
                    actor: "uid:1000",
                    by: &tadoru_core::Acting::server(),
                    now: UnixSeconds::new(105),
                })
                .unwrap();
        }
        Untraced::Header => {
            by_hand(
                dir,
                &format!("INSERT INTO journal_highest VALUES (x'{hex}', 2)"),
            );
            header_file(dir, "other-test", "other-test", journal);
        }
        Untraced::Busy => {
            let journal = "ae".repeat(16);
            by_hand(
                dir,
                &format!(
                    "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                     VALUES (x'{journal}', NULL, 0, zeroblob(32), 0, 1);
                     {}",
                    places_sql(&journal, "b-test", "b-test")
                ),
            );
        }
        Untraced::Legacy => by_hand(
            dir,
            &format!(
                "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                 VALUES (x'{hex}', NULL, 0, zeroblob(32), 0, 1)"
            ),
        ),
    }
}

/// Leave `trace` beside the stub of `manager`.
pub(super) fn leave(trace: Trace, dir: &tempfile::TempDir, manager: &ConfigManager) {
    let journal = manager.journal_path(&example_test());
    match trace {
        Trace::File => {
            std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
            std::fs::write(&journal, b"not a journal").unwrap();
        }
        Trace::Ledger => {
            manager
                .control
                .record_journal(
                    new_id().octets(),
                    "example-test",
                    0,
                    [0; 32],
                    Revision::new(1),
                )
                .unwrap();
        }
        Trace::Statement | Trace::OrphanStatement => {
            let command = crate::command::tests::id("stated");
            let statement = state::FreezeStating {
                command: &command,
                zone: "example-test",
                journal: None,
                sequence: 0,
                on: state::StatedOn::Gone,
                stated: state::Stated::NotFrozen,
                actor: "uid:1000",
                by: &tadoru_core::Acting::server(),
                now: UnixSeconds::new(105),
            };
            manager
                .control
                .activate_freeze_statement(&statement)
                .unwrap();
            if let Trace::OrphanStatement = trace {
                // A connection of its own, as a hand with a tool of SQLite has one.
                rusqlite::Connection::open(dir.path().join("state/state.sqlite"))
                    .unwrap()
                    .execute_batch(
                        "PRAGMA foreign_keys = OFF; DELETE FROM commands WHERE id = 'stated';",
                    )
                    .unwrap();
            }
        }
        Trace::Look => {
            let place = journal.parent().unwrap();
            std::fs::create_dir_all(place.parent().unwrap()).unwrap();
            std::fs::write(place, b"a file where the directory of the journal goes").unwrap();
        }
        Trace::Placed => by_hand(
            dir,
            "INSERT INTO commands (id, revision, origin, summary, state, received_at)
               VALUES ('placed', NULL, 'dynamic-update', 's', 'activated', 1);
             INSERT INTO command_zones VALUES ('placed', 'example-test');
             INSERT INTO journal_places VALUES ('placed', x'6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b', 4);
             INSERT INTO journal_highest VALUES (x'6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b', 4)",
        ),
        Trace::Stray => by_hand(
            dir,
            "INSERT INTO journal_highest VALUES (x'7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c', 9)",
        ),
        Trace::Truncated => by_hand(dir, &places_sql(&"8d".repeat(16), "example-test", "b-test")),
        Trace::LegacyHeader => {
            by_hand(
                dir,
                "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                 VALUES (x'9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e', NULL, 0, zeroblob(32), 0, 1)",
            );
            header_file(dir, "moved", "example-test", [0x9e; 16]);
        }
    }
}

/// A stub with each trace of a journal takes no change of its settings, a `Set` or an `Unset`, and
/// writes nothing: the refusal names the deletion and the trace. Its deletion then lands. Control:
/// the same stub with no trace takes both. Breaks: each source of a trace left out of the look,
/// which lets its case land; a look that fails read as no trace.
#[test]
fn a_stub_with_a_trace_of_a_journal_takes_no_change_of_its_settings() {
    for trace in [
        None,
        Some(Trace::File),
        Some(Trace::Ledger),
        Some(Trace::Statement),
        Some(Trace::OrphanStatement),
        Some(Trace::Look),
        Some(Trace::Placed),
        Some(Trace::Stray),
    ] {
        let (dir, manager, live) = empty();
        generation(&manager, "stub", create("zone.toml", LEARNED), 100);
        if let Some(trace) = trace {
            leave(trace, &dir, &manager);
        }
        let file = dir.path().join("config/zones/example-test/zone.toml");
        for (step, change) in [(0, set("enabled", "false")), (1, unset("enabled"))] {
            let before = running(&manager);
            let text = std::fs::read(&file).unwrap();
            let answer = submitted(&manager, &format!("change-{step}"), change, 110 + step);
            match trace {
                None => assert_eq!(answer.unwrap(), before + 1, "control"),
                Some(trace) => {
                    let Err(CommandError::Invalid(refused)) = &answer else {
                        panic!("{trace:?}: {answer:?}");
                    };
                    let words = refused.to_string();
                    assert!(words.contains(STUB_WORDS), "{trace:?}: {words}");
                    assert_eq!(running(&manager), before, "{trace:?}");
                    assert_eq!(std::fs::read(&file).unwrap(), text, "{trace:?}");
                }
            }
        }
        submitted(&manager, "drop", delete("zone.toml"), 130).unwrap();
        assert!(stub_of(&live).is_none(), "{trace:?}");
    }
}

/// A stub over a journal that ends in a freeze, left from its primary life, by a learned stub at
/// revision 1, deleted at 2, a primary made at 3 and frozen, and a rollback to revision 1 at 4. No
/// command makes one, because a rollback over a frozen zone is refused, so the rollback skips the
/// checks on a thread of its own, and every later command runs with every check.
pub(super) fn frozen_stub() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = empty();
    generation(&manager, "stub", create("zone.toml", LEARNED), 100);
    generation(&manager, "gone", delete("zone.toml"), 110);
    generation(
        &manager,
        "primary",
        Payload::Batch(vec![
            create("zone.toml", ZONE_META),
            create("records.zone", ZONE_RECORDS),
        ]),
        120,
    );
    manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(130),
        )
        .unwrap();
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                crate::command::hand_edit::uncheck_hand_edits();
                submitted(
                    &manager,
                    "back",
                    Payload::Rollback {
                        to: Revision::new(1),
                    },
                    140,
                )
                .unwrap()
            })
            .join()
            .unwrap()
    });
    assert!(stub_of(&live).is_some());
    assert_eq!(
        frames(&dir).last(),
        Some(&Kind::Freeze),
        "{:?}",
        frames(&dir)
    );
    (dir, manager, live)
}

/// A change of the settings of a stub whose files do not build, here a value that does not read as
/// TOML, meets the traces of a journal first, as a frozen zone meets its freeze: with a trace, the
/// refusal is the one of a stub that holds a journal; with none, it is the value that does not
/// read. Break: the traces left out of the check of a command whose files do not build.
#[test]
fn a_change_of_a_stub_that_does_not_build_meets_the_traces_first() {
    for trace in [None, Some(Trace::File)] {
        let (dir, manager, _live) = empty();
        generation(&manager, "stub", create("zone.toml", LEARNED), 100);
        if let Some(trace) = trace {
            leave(trace, &dir, &manager);
        }
        let refused = submitted(&manager, "bad", set("enabled", "[not toml"), 110).unwrap_err();
        assert_eq!(
            refused.to_string().contains(STUB_WORDS),
            trace.is_some(),
            "{trace:?}: {refused}"
        );
        assert_eq!(running(&manager), 1);
    }
}

/// When a stub over a frozen journal meets its change and its deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum When {
    /// In the process that made it.
    InProcess,
    /// In a new process, before the replay of its start, where the freeze is read from the file.
    BeforeReplay,
    /// In a new process, after the replay of its start.
    AfterReplay,
}

/// A change of the settings of the stub of `manager`, which is refused with the words of a stub
/// that holds a journal, and its deletion, which lands and keeps the journal.
fn refused_then_deleted(dir: &tempfile::TempDir, manager: &ConfigManager, when: When) {
    let answer = submitted(manager, "patch", set("enabled", "false"), 200);
    let Err(CommandError::Invalid(refused)) = &answer else {
        panic!("{when:?}: {answer:?}");
    };
    assert!(
        refused.to_string().contains(STUB_WORDS),
        "{when:?}: {refused}"
    );
    submitted(manager, "drop", delete("zone.toml"), 210)
        .unwrap_or_else(|error| panic!("{when:?}: {error}"));
    assert_eq!(frames(dir).last(), Some(&Kind::Freeze), "the journal stays");
}

/// The way out of a stub over a frozen journal, in the process, before the replay of a new start
/// and after it: a change of its settings is refused with the words of a stub that holds a
/// journal, its deletion lands and keeps the journal, and the primary made again under its id is
/// published frozen, so an update is refused as frozen. Breaks: the deletion
/// of a stub refused, which meets the freeze before the replay; the journal file left out of the
/// traces.
#[test]
fn a_frozen_stub_deleted_and_made_again_is_published_frozen() {
    for when in [When::InProcess, When::BeforeReplay, When::AfterReplay] {
        let (dir, manager, live) = frozen_stub();
        let (manager, live) = match when {
            When::InProcess => {
                refused_then_deleted(&dir, &manager, when);
                (manager, live)
            }
            When::BeforeReplay => {
                drop(manager);
                let (manager, live, _replayed) =
                    restarted_with(&dir, |manager| refused_then_deleted(&dir, manager, when));
                (manager, live)
            }
            When::AfterReplay => {
                drop(manager);
                let (manager, live, _replayed) = restarted(&dir);
                refused_then_deleted(&dir, &manager, when);
                (manager, live)
            }
        };
        assert!(stub_of(&live).is_none(), "{when:?}");
        let made = Payload::Batch(vec![
            create("zone.toml", ZONE_META),
            create("records.zone", ZONE_RECORDS),
        ]);
        submitted(&manager, "make", made, 220).unwrap();
        let frozen = live
            .load()
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "example-test")
            .and_then(zone::Zone::frozen);
        assert!(frozen.is_some(), "{when:?}: published frozen");
        let refused = manager
            .zones()
            .submit_update(command("u2", add("b", 8)), UnixSeconds::new(230))
            .unwrap_err();
        assert!(matches!(refused, UpdateFailed::Frozen { .. }), "{refused}");
    }
}

/// The words of the refusal of a hand edit of a stub with no trace of a journal.
pub(super) const HAND_WORDS: &str = "is a stub zone, and a stub takes no edit of its files by hand";

/// The hand edits of a static stub: a new `zone.toml`, a new `records.zone`, a batch that mixes a
/// `Set` with a whole file, and the turn into a primary in one command.
fn hand_edits() -> Vec<Payload> {
    let more = format!(
        "{SERVERS}example.test. 300 IN NS ns2.example.test.\nns2.example.test. 300 IN A 192.0.2.10\n"
    );
    vec![
        replace("zone.toml", &format!("{STATIC_STUB}enabled = false\n")),
        replace("records.zone", &more),
        Payload::Batch(vec![
            set("enabled", "false"),
            replace("records.zone", &more),
        ]),
        Payload::Batch(vec![
            replace("zone.toml", ZONE_META),
            replace("records.zone", ZONE_RECORDS),
        ]),
    ]
}

/// A hand edit of a stub's files is refused, and writes nothing: with no trace of a journal, with
/// the ways a stub changes; with a trace, with the words that name the deletion of the stub as the
/// way out. Each set of files reads, so only the rule of a stub refuses it. Control: the `Set`
/// alone of the same stub lands. Breaks: the pass of a change of settings taken for any change of a
/// stub, which lands each hand edit; the refusal of a stub left to the check of a zone with
/// records, which gives the words of a revision that does not read.
#[test]
fn a_hand_edit_of_a_stub_keeps_its_refusal() {
    for trace in [None, Some(Trace::File), Some(Trace::Stray)] {
        let (dir, manager, live) = empty();
        generation(
            &manager,
            "static",
            Payload::Batch(vec![
                create("zone.toml", STATIC_STUB),
                create("records.zone", SERVERS),
            ]),
            100,
        );
        if let Some(trace) = trace {
            leave(trace, &dir, &manager);
        }
        let file = dir.path().join("config/zones/example-test/zone.toml");
        for (step, edit) in (0..).zip(hand_edits()) {
            let text = std::fs::read(&file).unwrap();
            let answer = submitted(&manager, &format!("edit-{step}"), edit, 110 + step);
            let Err(CommandError::Invalid(refused)) = &answer else {
                panic!("{trace:?} {step}: {answer:?}");
            };
            let words = refused.to_string();
            let expected = match trace {
                None => HAND_WORDS,
                Some(_) => STUB_WORDS,
            };
            assert!(words.contains(expected), "{trace:?} {step}: {words}");
            assert!(!words.contains("thaw"), "{trace:?} {step}: {words}");
            assert_eq!(running(&manager), 1, "{trace:?} {step}");
            assert_eq!(std::fs::read(&file).unwrap(), text, "{trace:?} {step}");
        }
        assert!(stub_of(&live).unwrap().enabled());
        let patched = submitted(&manager, "patch", set("enabled", "false"), 120);
        assert_eq!(patched.is_ok(), trace.is_none(), "{trace:?}: {patched:?}");
    }
}

/// A hand edit of a stub over a frozen journal gets the words that name the deletion of the stub as
/// the way out in the process, before the replay of a start, where the freeze is read from the
/// file, and after it, where the process holds no freeze of a stub: the same refusal each time,
/// with no thaw, which takes no stub. Break: the rule of a stub after the freeze state, which names
/// the thaw before the replay.
#[test]
fn a_hand_edit_of_a_frozen_stub_names_no_thaw() {
    for when in [When::InProcess, When::BeforeReplay, When::AfterReplay] {
        let (dir, manager, _live) = frozen_stub();
        let edit = |manager: &ConfigManager| {
            let edited = replace("zone.toml", &format!("{LEARNED}enabled = false\n"));
            let answer = submitted(manager, "edit", edited, 300);
            let Err(CommandError::Invalid(refused)) = &answer else {
                panic!("{when:?}: {answer:?}");
            };
            let words = refused.to_string();
            assert!(words.contains(STUB_WORDS), "{when:?}: {words}");
            assert!(!words.contains("thaw"), "{when:?}: {words}");
        };
        match when {
            When::InProcess => edit(&manager),
            When::BeforeReplay => {
                drop(manager);
                restarted_with(&dir, edit);
            }
            When::AfterReplay => {
                drop(manager);
                let (manager, _live, _replayed) = restarted(&dir);
                edit(&manager);
            }
        }
    }
}

/// A rollback of a stub with no trace of a journal to its earlier settings lands.
/// The rollback over a stub with a trace is in `stub_rollback.rs`.
#[test]
fn a_rollback_of_a_stub_with_no_journal_lands() {
    let (_dir, manager, live) = empty();
    generation(&manager, "stub", create("zone.toml", LEARNED), 100);
    submitted(&manager, "off", set("enabled", "false"), 110).unwrap();
    assert!(!stub_of(&live).unwrap().enabled());
    submitted(
        &manager,
        "back-to-1",
        Payload::Rollback {
            to: Revision::new(1),
        },
        120,
    )
    .unwrap();
    assert!(stub_of(&live).unwrap().enabled());
}

/// A restore over a stub over a frozen journal reads it as a stub, which no thaw takes
/// (`HeldStub`), not as a frozen zone that a thaw takes. Once the stub is deleted, the journal is
/// an orphan, which the restore names with a warning. Breaks: a frozen stub read as a held zone,
/// whose refusal names a thaw; a deletion of a stub that takes its journal with it.
#[test]
fn a_restore_over_a_frozen_stub_reads_it_as_a_stub() {
    let (_dir, manager, _live) = frozen_stub();
    let held = super::thaws::at_restore(&manager);
    assert!(
        matches!(held.as_slice(), [(id, zone_store::journal::FrozenAtRestore::HeldStub(_))] if *id == example_test()),
        "{held:?}"
    );
    submitted(&manager, "drop", delete("zone.toml"), 210).unwrap();
    let orphan = super::thaws::at_restore(&manager);
    assert!(
        matches!(
            orphan.as_slice(),
            [(_, zone_store::journal::FrozenAtRestore::Orphan(_))]
        ),
        "{orphan:?}"
    );
}

/// A change of the settings of a stub that equals the files that run, an equal `Set` or an `Unset`
/// of a key that the file does not hold, meets the traces of a journal too, with a key and without
/// one: with a trace it is refused, as a change that changes something is, and with none it is the
/// answer of no change. Break: the answer of no change given before the traces, which answers 200
/// to the refused change.
#[test]
fn an_equal_change_of_a_stub_meets_the_traces_of_a_journal() {
    for trace in [
        None,
        Some(Trace::File),
        Some(Trace::Ledger),
        Some(Trace::OrphanStatement),
    ] {
        let (dir, manager, _live) = empty();
        generation(&manager, "stub", create("zone.toml", LEARNED), 100);
        if let Some(trace) = trace {
            leave(trace, &dir, &manager);
        }
        let equal = [set("primaries", "[\"192.0.2.9\"]"), unset("default_ttl")];
        for (step, change) in (0..).zip(equal) {
            for keyed in [false, true] {
                let command = crate::command::tests::command(
                    &format!("equal-{step}-{keyed}"),
                    change.clone(),
                );
                let answer = match keyed {
                    true => manager.submit(command, UnixSeconds::new(110 + step)),
                    false => manager.submit_if_changed(command, UnixSeconds::new(110 + step)),
                };
                match trace {
                    None if keyed => assert!(answer.is_ok(), "{answer:?}"),
                    None => assert!(
                        matches!(answer, Err(CommandError::AlreadyApplied(_))),
                        "{answer:?}"
                    ),
                    Some(trace) => {
                        let Err(CommandError::Invalid(refused)) = &answer else {
                            panic!("{trace:?} {step} {keyed}: {answer:?}");
                        };
                        assert!(refused.to_string().contains(STUB_WORDS), "{refused}");
                    }
                }
            }
        }
    }
}

/// A stub made where a primary with an update lived holds that journal, so it takes no change of
/// its settings, and a stub made again after its deletion holds the same journal and takes none
/// either: only the settings of its creation stand, until that journal is deleted.
/// The refusal says so. Break: the ledger row and the file of the journal left out of the traces.
#[test]
fn a_stub_made_again_over_a_journal_still_takes_no_change() {
    let (_dir, manager, live) = empty();
    let primary = Payload::Batch(vec![
        create("zone.toml", ZONE_META),
        create("records.zone", ZONE_RECORDS),
    ]);
    generation(&manager, "primary", primary, 100);
    let done = manager
        .zones()
        .submit_update(command("u1", add("a", 7)), UnixSeconds::new(110))
        .unwrap();
    assert_eq!(done, UpdateDone::Applied);
    let whole = Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]);
    generation(&manager, "gone", whole, 120);
    for round in 0..2 {
        generation(
            &manager,
            &format!("stub-{round}"),
            create("zone.toml", LEARNED),
            130 + round,
        );
        let answer = submitted(
            &manager,
            &format!("patch-{round}"),
            set("enabled", "false"),
            140 + round,
        );
        let Err(CommandError::Invalid(refused)) = &answer else {
            panic!("{round}: {answer:?}");
        };
        let words = refused.to_string();
        assert!(words.contains(STUB_WORDS), "{words}");
        assert!(
            words.contains("A stub made again under this id holds the same journal"),
            "{words}"
        );
        assert!(stub_of(&live).unwrap().enabled());
        generation(
            &manager,
            &format!("drop-{round}"),
            delete("zone.toml"),
            150 + round,
        );
    }
}

/// A stub whose one trace is the freeze state that this process holds for its id, with no journal
/// file, no journal row and no statement: here the process notes the freeze of a frozen stub, as a
/// replay notes one, and the stub then loses its journal file and, through a connection of its own,
/// its rows in `journals`. A change of its settings and an equal one are each refused, and the
/// revision and the file stay. Break: the freeze state left out of the traces.
#[test]
fn a_stub_held_frozen_by_the_process_alone_takes_no_change() {
    let (dir, manager, _live) = frozen_stub();
    let bytes = std::fs::read(manager.journal_path(&example_test())).unwrap();
    let freeze = crate::command::journal::updates::freeze_in(&example_test(), &bytes)
        .unwrap()
        .expect("the journal of the fixture ends in a freeze");
    // The process holds the freeze, as the replay of a start notes the freezes that it reads.
    manager
        .frozen
        .lock()
        .unwrap()
        .insert(example_test(), freeze);
    manager
        .frozen_read
        .store(true, std::sync::atomic::Ordering::Release);
    std::fs::remove_file(manager.journal_path(&example_test())).unwrap();
    rusqlite::Connection::open(dir.path().join("state/state.sqlite"))
        .unwrap()
        .execute_batch(
            "PRAGMA foreign_keys = OFF; DELETE FROM journals WHERE zone = 'example-test';",
        )
        .unwrap();
    assert!(matches!(
        manager.files_held(&example_test()),
        crate::command::zone_files::freeze::Held::Frozen(_)
    ));
    assert!(
        !manager
            .control
            .journals_of("example-test", &[])
            .unwrap()
            .iter()
            .any(|journal| journal.row.zone.as_deref() == Some("example-test"))
    );
    assert!(
        !manager
            .control
            .holds_freeze_statement("example-test")
            .unwrap()
    );
    let file = dir.path().join("config/zones/example-test/zone.toml");
    let text = std::fs::read(&file).unwrap();
    let before = running(&manager);
    for (step, change) in [set("enabled", "false"), set("primaries", "[\"192.0.2.9\"]")]
        .into_iter()
        .enumerate()
    {
        let command = crate::command::tests::command(&format!("held-{step}"), change);
        let answer = manager.submit_if_changed(
            command,
            UnixSeconds::new(300 + i64::try_from(step).unwrap()),
        );
        let Err(CommandError::Invalid(refused)) = &answer else {
            panic!("{step}: {answer:?}");
        };
        assert!(refused.to_string().contains(STUB_WORDS), "{refused}");
        assert_eq!(running(&manager), before);
        assert_eq!(std::fs::read(&file).unwrap(), text);
    }
}

/// History that the ledger holds with no row of `journals`, before the replay of a start, after it,
/// and in the process. A journal that a place ties to this zone, and one that no
/// row ties, each refuse a change of the stub's settings. A journal that a statement ties to
/// another zone, one whose file names another zone, and a row from before migration 5 refuse
/// nothing, so a restore with an older ledger and a statement after it refuse no other stub, and a
/// machine with old rows keeps its stubs (the known gap). Control: a primary beside a stray row
/// takes its change. Breaks: drop the fifth source; count a journal tied elsewhere; count a legacy
/// row; leave the headers of the files out.
#[test]
fn a_stub_meets_the_history_that_the_ledger_holds_without_its_row() {
    enum Left {
        Trace(Trace),
        Untraced(Untraced),
    }
    let cases = [
        Left::Trace(Trace::Placed),
        Left::Trace(Trace::Stray),
        Left::Trace(Trace::Truncated),
        Left::Trace(Trace::LegacyHeader),
        Left::Untraced(Untraced::Elsewhere),
        Left::Untraced(Untraced::Header),
        Left::Untraced(Untraced::Legacy),
        Left::Untraced(Untraced::Busy),
    ];
    for left in cases {
        for when in [When::InProcess, When::BeforeReplay, When::AfterReplay] {
            let (dir, manager, _live) = empty();
            generation(&manager, "stub", create("zone.toml", LEARNED), 100);
            let refuses = match left {
                Left::Trace(trace) => {
                    leave(trace, &dir, &manager);
                    true
                }
                Left::Untraced(history) => {
                    leave_untraced(history, &dir, &manager);
                    false
                }
            };
            let change = |manager: &ConfigManager| {
                let answer = submitted(manager, "off", set("enabled", "false"), 200);
                match refuses {
                    true => {
                        let Err(CommandError::Invalid(refused)) = &answer else {
                            panic!("{when:?}: {answer:?}");
                        };
                        assert!(refused.to_string().contains(STUB_WORDS), "{refused}");
                    }
                    false => assert!(answer.is_ok(), "{when:?}: {answer:?}"),
                }
            };
            match when {
                When::InProcess => change(&manager),
                When::BeforeReplay => {
                    drop(manager);
                    restarted_with(&dir, change);
                }
                When::AfterReplay => {
                    drop(manager);
                    let (manager, _live, _replayed) = restarted(&dir);
                    change(&manager);
                }
            }
        }
    }

    let (dir, manager, _live) = empty();
    let primary = Payload::Batch(vec![
        create("zone.toml", ZONE_META),
        create("records.zone", ZONE_RECORDS),
    ]);
    generation(&manager, "primary", primary, 100);
    leave(Trace::Stray, &dir, &manager);
    submitted(&manager, "off", set("enabled", "false"), 110).unwrap();
    let text = std::fs::read_to_string(dir.path().join("config/zones/example-test/zone.toml"));
    assert!(text.unwrap().contains("enabled = false"));
}

/// A journal that the ledger holds no row of, as a restore that keeps a journal and puts back an
/// older ledger leaves it, takes its row with the zone of its header at the first write of an
/// update. So once the prune of the ledger drops the places and the zones of the commands, and a
/// restore elsewhere carries no journal file, its history is still tied to its zone, and a stub of
/// another id takes a change of its settings. Break: the record of the row left out of the writer,
/// which leaves the history untied and refuses every stub.
#[test]
fn the_first_write_to_a_journal_with_no_row_ties_its_history_to_its_zone() {
    let (dir, manager, _live) = empty();
    let primary = Payload::Batch(vec![
        create("zone.toml", ZONE_META),
        create("records.zone", ZONE_RECORDS),
    ]);
    generation(&manager, "primary", primary, 100);
    manager
        .zones()
        .submit_update(command("u1", add("a", 7)), UnixSeconds::new(110))
        .unwrap();
    let bytes = std::fs::read(manager.journal_path(&example_test())).unwrap();
    let journal = zone::journal::outline(&bytes).unwrap().header.id.octets();
    let hex: String = journal.iter().map(|octet| format!("{octet:02x}")).collect();
    // The older ledger of a restore holds no row of the journal.
    by_hand(
        &dir,
        &format!(
            "DELETE FROM journals WHERE journal = x'{hex}';
             DELETE FROM journal_first_revision WHERE journal = x'{hex}';"
        ),
    );
    assert!(manager.control.journal(journal).unwrap().is_none());
    manager
        .zones()
        .submit_update(command("u2", add("b", 8)), UnixSeconds::new(120))
        .unwrap();
    let row = manager.control.journal(journal).unwrap().unwrap();
    assert_eq!(row.zone.as_deref(), Some("example-test"));
    // The prune drops the commands with their places and zones, and a restore elsewhere carries no
    // journal file.
    by_hand(
        &dir,
        "DELETE FROM commands WHERE id IN ('u1', 'u2') OR revision IS NULL;",
    );
    std::fs::remove_file(manager.journal_path(&example_test())).unwrap();
    let stub = Payload::CreateFile {
        path: "zones/other-test/zone.toml".into(),
        content: "name = \"other.test\"\nkind = \"stub\"\nprimaries = [\"192.0.2.7\"]\n".into(),
    };
    generation(&manager, "other", stub, 130);
    let off = Payload::Set {
        path: "zones/other-test/zone.toml".into(),
        setting: "enabled".into(),
        value: "false".into(),
    };
    submitted(&manager, "off", off, 140).unwrap_or_else(|error| panic!("{error}"));
}

/// The words of a refusal of the witness at a restore name a way out that the running kind of its
/// zone allows: a primary keeps the thaw, a stub names its deletion
/// and a primary made at the id, and an id that holds no zone names the primary made there. No
/// way out of a stub or of no zone names a command of a journal first. Break: the words of a
/// primary for every kind.
#[test]
fn a_refusal_of_the_witness_names_a_way_out_for_the_kind_that_runs() {
    let (_dir, manager, _live) = empty();
    generation(&manager, "stub", create("zone.toml", LEARNED), 100);
    let refusal = |zone: &str, damaged: bool| crate::FrozenPastRestore::PastReach {
        zone: zone::ZoneId::new(zone).unwrap(),
        apex: String::from("example.test."),
        head: Serial::new(1),
        serial: Serial::new(1 << 31),
        damaged,
    };
    for damaged in [false, true] {
        let stub = refusal("example-test", damaged).line_for(Some(&manager));
        assert!(
            stub.contains("Zone example-test runs here as a stub zone"),
            "{stub}"
        );
        assert!(
            stub.contains("start the server, delete the stub, and make zone example-test here as a primary zone"),
            "{stub}"
        );
        assert!(
            stub.starts_with("zone example-test is frozen at serial 1 by its journal here"),
            "{stub}"
        );
        let absent = refusal("other-test", damaged).line_for(Some(&manager));
        assert!(
            absent.contains("Zone other-test is not a zone of this server"),
            "{absent}"
        );
        assert!(!absent.contains("Thaw the zone first"), "{absent}");
        let unknown = refusal("other-test", damaged).line_for(None);
        assert_eq!(unknown, refusal("other-test", damaged).to_string());
    }
    let unread = crate::FrozenPastRestore::Unread {
        zone: zone::ZoneId::new("example-test").unwrap(),
        apex: String::from("example.test."),
        why: String::from("it does not read"),
    }
    .line_for(Some(&manager));
    assert!(
        unread.contains("so no cut, remake or statement takes its journal here"),
        "{unread}"
    );

    let (_dir, manager, _live) = empty();
    let primary = Payload::Batch(vec![
        create("zone.toml", ZONE_META),
        create("records.zone", ZONE_RECORDS),
    ]);
    generation(&manager, "primary", primary, 100);
    let words = refusal("example-test", false);
    assert_eq!(words.line_for(Some(&manager)), words.to_string());
}
