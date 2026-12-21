//! A property test of the rule of a stub over writer sequences. Each sequence draws steps over the
//! id `example-test` and the stub `other-test` beside it: a stub or a primary made, a change of the
//! settings of either stub, a hand edit, a deletion, a rollback to a revision that ran, a restart
//! after the replay or with the next step before it, a source of a trace of a journal (a file that
//! holds no journal, a journal that ends in a freeze, a ledger row, a statement, a place, a stray
//! row), or history that counts for no stub.
//!
//! A model of its own says what each step must do and what the files must then hold, so an
//! admitted step that writes the wrong content fails as well as a refusal that should not be: the
//! content of each revision is the model's, not what the server wrote. Where the model cannot say,
//! as for a rollback that makes a zone over a frozen journal before the replay (which meets the
//! freeze), it takes either answer and still checks the content. A refused step must leave the
//! running revision, the files of both zones in the generation and in the configuration root, the
//! journal file and the rows of the history of journals as they were. A restore needs the command
//! line and archives, so `tadoru/src/cli/tests/restore_stub.rs` holds it.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::stub_patch::{
    LEARNED, Trace, Untraced, create, delete, leave, leave_untraced, replace, running, set,
    submitted,
};
use super::*;
use dns_proto::Serial;

/// The generator of the steps: a linear congruential one, so a failing seed runs again.
struct Random(u64);

impl Random {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % bound
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[usize::try_from(self.below(items.len() as u64)).unwrap()]
    }
}

/// The stub beside `example-test`.
const OTHER: &str = "name = \"other.test\"\nkind = \"stub\"\nprimaries = [\"192.0.2.7\"]\n";

/// What the model holds `example-test` to be: no zone, a stub with these settings, or a primary
/// with these settings and these records.
#[derive(Debug, Clone, PartialEq)]
enum Zone {
    Absent,
    Stub(toml::Table),
    Primary(toml::Table, String),
}

/// The records of the second primary that a sequence can make, beside `ZONE_RECORDS`.
fn more_records() -> String {
    format!("{ZONE_RECORDS}more IN A 192.0.2.77\n")
}

/// The settings of a stub as its `zone.toml` reads.
fn table(text: &str) -> toml::Table {
    text.parse().unwrap()
}

/// What the directory of `example-test` at `directory` holds, as the model says a zone: the
/// settings of its `zone.toml`, and for a primary the text of its `records.zone`.
fn read_zone(directory: &std::path::Path) -> Zone {
    match std::fs::read_to_string(directory.join("zone.toml")) {
        Err(_) => Zone::Absent,
        Ok(text) => {
            let read = table(&text);
            match read.get("kind").and_then(toml::Value::as_str) {
                Some("stub") => Zone::Stub(read),
                _ => Zone::Primary(
                    read,
                    std::fs::read_to_string(directory.join("records.zone")).unwrap_or_default(),
                ),
            }
        }
    }
}

/// Everything a refused step must leave: the revision, both zones in the generation and in the
/// configuration root, the journal file, and the counts of the rows of the history of journals.
fn kept(dir: &tempfile::TempDir, manager: &ConfigManager) -> String {
    let revision = running(manager);
    let mut seen = format!("revision {revision}\n");
    for root in [
        format!("state/generations/{revision}/zones"),
        String::from("config/zones"),
    ] {
        for id in ["example-test", "other-test"] {
            for name in ["zone.toml", "records.zone"] {
                let path = dir.path().join(&root).join(id).join(name);
                seen.push_str(&format!("{path:?}: {:?}\n", std::fs::read(&path).ok()));
            }
        }
    }
    let journal = manager.journal_path(&example_test());
    seen.push_str(&format!("journal: {:?}\n", std::fs::read(journal).ok()));
    let rows: String = rusqlite::Connection::open(dir.path().join("state/state.sqlite"))
        .unwrap()
        .query_row(
            "SELECT (SELECT COUNT(*) FROM journals) || ' ' ||
                    (SELECT COUNT(*) FROM journal_highest) || ' ' ||
                    (SELECT COUNT(*) FROM journal_first_revision) || ' ' ||
                    (SELECT COUNT(*) FROM journal_links) || ' ' ||
                    (SELECT COUNT(*) FROM journal_places) || ' ' ||
                    (SELECT COUNT(*) FROM freeze_statements)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    seen.push_str(&rows);
    seen
}

/// A journal of `example-test` that ends in a freeze, as a primary of its id left it.
fn frozen_journal(manager: &ConfigManager) {
    let header = zone::journal::Header {
        zone: example_test(),
        id: zone::journal::JournalId::new([0x42; 16]),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut bytes = Vec::new();
    header.write(&mut bytes);
    zone::journal::Transaction::freeze(1, Serial::new(1), 0, [0; 16])
        .write(&mut bytes)
        .unwrap();
    let path = manager.journal_path(&example_test());
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// The model of one sequence.
struct Model {
    zone: Zone,
    other: toml::Table,
    /// The content of each revision that ran, by the model.
    revisions: Vec<(u64, Zone, toml::Table)>,
    /// A trace of a journal of `example-test` stands.
    traced: bool,
    /// A trace stands that counts for every stub.
    everywhere: bool,
    /// A trace of `other-test` stands: the statement that ties history to it.
    other_traced: bool,
    /// A file stands in the place of the journal of `example-test`, and whether it ends in a
    /// freeze.
    file: Option<bool>,
    /// Each source left, once.
    planted: Vec<String>,
}

/// What a step must answer: lands, is refused, or either where the model cannot say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Expect {
    Lands,
    Refused,
    Either,
}

fn expect(lands: bool) -> Expect {
    match lands {
        true => Expect::Lands,
        false => Expect::Refused,
    }
}

/// Both parts of a rollback: refused where either part is refused, either where either part is.
fn both(one: Expect, two: Expect) -> Expect {
    match (one, two) {
        (Expect::Refused, _) | (_, Expect::Refused) => Expect::Refused,
        (Expect::Either, _) | (_, Expect::Either) => Expect::Either,
        _ => Expect::Lands,
    }
}

/// Twelve steps or so of one seed. Breaks: the rule of a stub left out of the rollback, which
/// lands a refused one; the traces of history without a row left out, which lands a refused
/// change; a rollback that writes the files of another revision than its target.
fn one_sequence(seed: u64, seen: &mut std::collections::BTreeMap<(&'static str, Expect), usize>) {
    let mut random = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let (dir, manager) = manager();
    let mut manager = Some(manager);
    let other = Payload::CreateFile {
        path: "zones/other-test/zone.toml".into(),
        content: OTHER.into(),
    };
    generation(manager.as_ref().unwrap(), "other", other, 100);
    let mut model = Model {
        zone: Zone::Absent,
        other: table(OTHER),
        revisions: Vec::new(),
        traced: false,
        everywhere: false,
        other_traced: false,
        file: None,
        planted: Vec::new(),
    };
    model.revisions.push((
        running(manager.as_ref().unwrap()),
        Zone::Absent,
        model.other.clone(),
    ));
    let mut before_replay = false;
    let mut log = Vec::new();
    let steps = 8 + random.below(8);
    for step in 0..steps {
        let now = 200 + i64::try_from(step).unwrap();
        let name = format!("s{seed}-{step}");
        let current = running(manager.as_ref().unwrap());
        let kind = random.below(12);
        // A restart, after the replay or with the next step before it.
        if kind == 10 {
            drop(manager.take());
            let (restarted, _live, _replayed) = restarted(&dir);
            manager = Some(restarted);
            before_replay = false;
            log.push(format!("{step}: restart"));
            continue;
        }
        if kind == 11 {
            drop(manager.take());
            let roots = crate::command::tests::roots_of(&dir);
            let opened = ConfigManager::open(&roots).unwrap();
            opened.recover(UnixSeconds::new(190)).unwrap();
            manager = Some(opened);
            before_replay = true;
            log.push(format!("{step}: restart, before the replay"));
            continue;
        }
        let manager_ref = manager.as_ref().unwrap();
        // A source of a trace, or history that counts for none, while no primary runs at the id.
        if kind == 9 {
            if matches!(model.zone, Zone::Primary(..)) {
                continue;
            }
            let source = random.below(8);
            let key = format!("source {source}");
            if model.planted.contains(&key) || (source <= 1 && model.file.is_some()) {
                continue;
            }
            match source {
                0 => {
                    leave(Trace::File, &dir, manager_ref);
                    model.file = Some(false);
                }
                1 => {
                    frozen_journal(manager_ref);
                    model.file = Some(true);
                }
                2 => leave(Trace::Ledger, &dir, manager_ref),
                3 => leave(Trace::Statement, &dir, manager_ref),
                4 => leave(Trace::Placed, &dir, manager_ref),
                5 => leave(Trace::Stray, &dir, manager_ref),
                6 => leave_untraced(Untraced::Elsewhere, &dir, manager_ref),
                _ => leave_untraced(Untraced::Legacy, &dir, manager_ref),
            }
            match source {
                5 => model.everywhere = true,
                6 => model.other_traced = true,
                7 => {}
                _ => model.traced = true,
            }
            model.planted.push(key);
            log.push(format!("{step}: source {source}"));
            continue;
        }
        let stub = matches!(model.zone, Zone::Stub(_));
        let blocked = model.traced || model.everywhere;
        let mut expected_zone = model.zone.clone();
        let mut expected_other = model.other.clone();
        let (what, expectation, payload) = match kind {
            0 if model.zone == Zone::Absent => {
                expected_zone = Zone::Stub(table(LEARNED));
                ("make stub", Expect::Lands, create("zone.toml", LEARNED))
            }
            1 if model.zone == Zone::Absent && model.planted.is_empty() => {
                let records = match random.below(2) {
                    0 => ZONE_RECORDS.to_string(),
                    _ => more_records(),
                };
                expected_zone = Zone::Primary(table(ZONE_META), records.clone());
                let primary = Payload::Batch(vec![
                    create("zone.toml", ZONE_META),
                    create("records.zone", &records),
                ]);
                ("make primary", Expect::Lands, primary)
            }
            2 if stub => {
                let value = random.pick(&["false", "true"]);
                if let Zone::Stub(settings) = &mut expected_zone {
                    settings.insert("enabled".into(), toml::Value::Boolean(value == "true"));
                }
                ("patch", expect(!blocked), set("enabled", value))
            }
            3 => {
                let value = random.pick(&["false", "true"]);
                expected_other.insert("enabled".into(), toml::Value::Boolean(value == "true"));
                let payload = Payload::Set {
                    path: "zones/other-test/zone.toml".into(),
                    setting: "enabled".into(),
                    value: value.into(),
                };
                (
                    "patch other",
                    expect(!model.everywhere && !model.other_traced),
                    payload,
                )
            }
            4 if stub => (
                "hand edit",
                Expect::Refused,
                replace("zone.toml", &format!("{LEARNED}default_ttl = 60\n")),
            ),
            5 if stub => {
                expected_zone = Zone::Absent;
                ("delete stub", Expect::Lands, delete("zone.toml"))
            }
            5 if matches!(model.zone, Zone::Primary(..)) => {
                expected_zone = Zone::Absent;
                let whole = Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]);
                let expectation = match blocked {
                    true => Expect::Either,
                    false => Expect::Lands,
                };
                ("delete primary", expectation, whole)
            }
            6..=8 => {
                let others: Vec<(u64, Zone, toml::Table)> = model
                    .revisions
                    .iter()
                    .filter(|(revision, _, _)| *revision != current)
                    .filter(|(revision, _, _)| {
                        dir.path()
                            .join(format!("state/generations/{revision}"))
                            .exists()
                    })
                    .cloned()
                    .collect();
                if others.is_empty() {
                    continue;
                }
                let (to, target_zone, target_other) =
                    others[usize::try_from(random.below(others.len() as u64)).unwrap()].clone();
                let zone_part = match (&model.zone, &target_zone) {
                    (now, then) if now == then => Expect::Lands,
                    (Zone::Stub(_), Zone::Absent) => Expect::Lands,
                    (Zone::Stub(_), _) => expect(!blocked),
                    // A zone made over a journal that ends in a freeze meets the freeze before the
                    // replay.
                    (Zone::Absent, _) if before_replay && model.file == Some(true) => {
                        Expect::Either
                    }
                    // A primary made over a journal that is not its own takes the rules of its
                    // journal, which this model does not hold.
                    (Zone::Absent, Zone::Primary(..)) if blocked || model.file.is_some() => {
                        Expect::Either
                    }
                    (Zone::Absent, _) => Expect::Lands,
                    (Zone::Primary(..), _) if blocked => Expect::Either,
                    (Zone::Primary(..), _) => Expect::Lands,
                };
                let other_part = expect(
                    target_other == model.other || !(model.everywhere || model.other_traced),
                );
                expected_zone = target_zone;
                expected_other = target_other;
                (
                    "rollback",
                    both(zone_part, other_part),
                    Payload::Rollback {
                        to: Revision::new(to),
                    },
                )
            }
            _ => continue,
        };
        let before = kept(&dir, manager_ref);
        let answer = submitted(manager_ref, &name, payload, now);
        log.push(format!("{step}: {what} {expectation:?}: {answer:?}"));
        let case = format!("seed {seed}: {log:#?}");
        *seen.entry((what, expectation)).or_default() += 1;
        match (expectation, &answer) {
            (Expect::Lands | Expect::Either, Ok(revision)) => {
                let generation = dir
                    .path()
                    .join(format!("state/generations/{revision}/zones"));
                let held = read_zone(&generation.join("example-test"));
                assert_eq!(held, expected_zone, "{case}");
                let other = std::fs::read_to_string(generation.join("other-test/zone.toml"))
                    .map(|text| table(&text))
                    .unwrap();
                assert_eq!(other, expected_other, "{case}");
                let projected = read_zone(&dir.path().join("config/zones/example-test"));
                assert_eq!(projected, expected_zone, "{case}: the configuration root");
                model.zone = expected_zone;
                model.other = expected_other;
                model.revisions.push((
                    (*revision).value(),
                    model.zone.clone(),
                    model.other.clone(),
                ));
            }
            (Expect::Refused | Expect::Either, Err(CommandError::Invalid(_)))
            | (Expect::Either, Err(CommandError::Frozen(_))) => {
                assert_eq!(kept(&dir, manager_ref), before, "{case}: a refusal changed");
            }
            _ => panic!("{case}"),
        }
    }
}

/// The sequences: 40 by default, or the count in `TADORU_STUB_PROPERTY_SEQUENCES` for a longer
/// campaign. Each kind of answer must come at least once over them, so the test is not vacuous.
#[test]
fn the_rule_of_a_stub_holds_over_writer_sequences() {
    let sequences: u64 = std::env::var("TADORU_STUB_PROPERTY_SEQUENCES")
        .ok()
        .and_then(|count| count.parse().ok())
        .unwrap_or(40);
    let mut seen: std::collections::BTreeMap<(&str, Expect), usize> = Default::default();
    for seed in 0..sequences {
        one_sequence(seed, &mut seen);
    }
    for each in [
        ("patch", Expect::Lands),
        ("patch", Expect::Refused),
        ("patch other", Expect::Lands),
        ("hand edit", Expect::Refused),
        ("delete stub", Expect::Lands),
        ("rollback", Expect::Lands),
        ("rollback", Expect::Refused),
        ("make stub", Expect::Lands),
        ("make primary", Expect::Lands),
    ] {
        assert!(
            seen.get(&each).is_some_and(|count| *count > 0),
            "{each:?}: {seen:?}"
        );
    }
}
