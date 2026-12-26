//! `tadoru restore` over a stub zone of the running revision that holds the journal of a primary
//! zone. A restore that changes such a stub, or turns it into a primary, is refused before its mark
//! with the way out of its deletion; one that drops it or leaves it goes on. A stub over a journal
//! that ends in a freeze names no thaw. A run that finds the mark of the same archive skips the
//! refusals, so a stop of the first run never traps it.

use super::*;
use crate::cli::archive::backup;
#[cfg(debug_assertions)]
use crate::cli::restore::{restore, restore_reporting};
#[cfg(debug_assertions)]
use crate::cli::zone_command::{freeze_zone, thaw_zone};
use dns_proto::Serial;
use tadoru_core::Revision;

/// A stub of `corp.example` that learns its servers from one primary.
const STUB: &str = "name = \"corp.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n";
/// A primary zone of `corp.example`.
const PRIMARY: &str = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                       ns IN A 192.0.2.1\n";

/// The words of the refusal of a restore over such a stub.
const REFUSED: &str = "zone corp is a stub zone that holds the journal of a primary zone";

/// Submit `payload` as the command `name`, with the server stopped.
fn submit(roots: &Roots, name: &str, payload: config::Payload) {
    let _claim = claim(roots, CONFIG_WAY_OUT).unwrap();
    let manager = open(roots).unwrap();
    manager
        .submit(
            config::Command {
                id: config::CommandId::new(name).unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload,
            },
            state::backup::now(),
        )
        .unwrap_or_else(|error| panic!("{name}: {error}"));
}

fn file(path: &str, content: &str) -> config::Payload {
    config::Payload::CreateFile {
        path: PathBuf::from(path),
        content: content.to_owned(),
    }
}

fn stub_made(roots: &Roots, name: &str) {
    submit(roots, name, file("zones/corp/zone.toml", STUB));
}

fn stub_turned_off(roots: &Roots, name: &str) {
    let off = config::Payload::Set {
        path: PathBuf::from("zones/corp/zone.toml"),
        setting: "enabled".into(),
        value: "false".into(),
    };
    submit(roots, name, off);
}

fn stub_dropped(roots: &Roots, name: &str) {
    let gone = config::Payload::DeleteFile {
        path: PathBuf::from("zones/corp/zone.toml"),
    };
    submit(roots, name, gone);
}

fn archive_of(dir: &tempfile::TempDir, roots: &Roots, name: &str) -> PathBuf {
    let archive = dir.path().join(format!("{name}.tar.gz"));
    backup(roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    archive
}

/// A trace of a journal under the id `corp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trace {
    /// A file in the place of its journal, which holds no journal.
    File,
    /// A row of `journals` of the zone, with no file.
    Ledger,
    /// A highest sequence of a journal that no row ties to a zone, as a hand leaves one.
    Stray,
}

fn journal_of(roots: &Roots) -> PathBuf {
    roots
        .state
        .path
        .join("zones/corp")
        .join(zone_store::journal::FILE)
}

fn leave(roots: &Roots, trace: Trace) {
    match trace {
        Trace::File => {
            std::fs::create_dir_all(journal_of(roots).parent().unwrap()).unwrap();
            std::fs::write(journal_of(roots), b"not a journal").unwrap();
        }
        Trace::Ledger => state::ControlStore::open(&roots.state.path)
            .unwrap()
            .record_journal([0x31; 16], "corp", 0, [0; 32], Revision::new(1))
            .unwrap(),
        Trace::Stray => rusqlite::Connection::open(roots.state.path.join(state::STATE_FILE))
            .unwrap()
            .execute_batch(
                "INSERT INTO journal_highest VALUES (x'7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c', 9)",
            )
            .unwrap(),
    }
}

/// A journal of `corp` that ends in a freeze at serial 1, as a primary left it.
fn frozen_journal(roots: &Roots) {
    let header = zone::journal::Header {
        zone: zone::ZoneId::new("corp").unwrap(),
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
    std::fs::create_dir_all(journal_of(roots).parent().unwrap()).unwrap();
    std::fs::write(journal_of(roots), bytes).unwrap();
}

/// What a refused restore must leave: the pointer of the generations, the journal and the files of
/// the config root.
type Kept = (
    Vec<u8>,
    Option<Vec<u8>>,
    std::collections::BTreeMap<PathBuf, Vec<u8>>,
);

fn kept(roots: &Roots) -> Kept {
    (
        std::fs::read(roots.state.path.join("generations/current")).unwrap(),
        std::fs::read(journal_of(roots)).ok(),
        digests_under(&roots.config.path),
    )
}

/// Where the archive takes the running stub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    /// The same stub with other settings.
    OtherSettings,
    /// A primary zone at the id.
    Primary,
}

/// A node that runs the stub `corp`, and an archive that takes it to `target`.
fn over(target: Target) -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted();
    let archive = match target {
        Target::OtherSettings => {
            stub_made(&roots, "stub");
            stub_turned_off(&roots, "off");
            let archive = archive_of(&dir, &roots, "off");
            submit(
                &roots,
                "on",
                config::Payload::Unset {
                    path: PathBuf::from("zones/corp/zone.toml"),
                    setting: "enabled".into(),
                },
            );
            archive
        }
        Target::Primary => {
            let records = zone_file(&dir, "corp.zone", PRIMARY);
            import_zone(&roots, "corp", Some("corp.example"), &records).unwrap();
            let archive = archive_of(&dir, &roots, "primary");
            let whole = config::Payload::Batch(vec![
                config::Payload::DeleteFile {
                    path: PathBuf::from("zones/corp/zone.toml"),
                },
                config::Payload::DeleteFile {
                    path: PathBuf::from("zones/corp/records.zone"),
                },
            ]);
            submit(&roots, "gone", whole);
            stub_made(&roots, "stub");
            archive
        }
    };
    (dir, roots, archive)
}

/// A restore that changes a running stub with each trace of a journal, to other stub settings or to
/// a primary, is refused before its mark with the way out of its deletion, and replaces nothing;
/// the dry run says that `--yes` refuses. Control: with no trace, the restore goes on. Breaks: the
/// check left out of the run; the check run only where a journal is frozen, as before; the restored
/// revision judged in place of the running one.
#[cfg(debug_assertions)]
#[test]
fn a_restore_that_changes_a_stub_with_a_trace_is_refused() {
    for target in [Target::OtherSettings, Target::Primary] {
        for trace in [
            None,
            Some(Trace::File),
            Some(Trace::Ledger),
            Some(Trace::Stray),
        ] {
            let (_dir, roots, archive) = over(target);
            if let Some(trace) = trace {
                leave(&roots, trace);
            }
            let case = format!("{target:?} {trace:?}");
            let before = kept(&roots);
            let mut report = Vec::new();
            restore_reporting(&roots, &archive, None, false, "0.1.0", &mut report).unwrap();
            let previewed = String::from_utf8(report).unwrap();
            assert_eq!(
                previewed.contains(&format!("with --yes, this restore is refused: {REFUSED}")),
                trace.is_some(),
                "{case}: {previewed}"
            );
            let run = restore(&roots, &archive, None, true, "0.1.0");
            match trace {
                None => run.unwrap_or_else(|error| panic!("{case}: {error}")),
                Some(_) => {
                    let error = run.unwrap_err();
                    assert!(error.contains(REFUSED), "{case}: {error}");
                    let how = match target {
                        Target::OtherSettings => "this restore changes it",
                        Target::Primary => "this restore makes it a primary zone",
                    };
                    assert!(error.contains(how), "{case}: {error}");
                    assert!(
                        error.contains("delete it with tadoru zone delete corp")
                            && error.contains("tadoru config rollback"),
                        "{error}"
                    );
                    assert!(!error.contains("thaw"), "{case}: {error}");
                    assert!(!state::backup::unfinished(&roots.state.path), "{case}");
                    assert!(kept(&roots) == before, "{case}: something changed");
                }
            }
        }
    }
}

/// A restore that drops a running stub with a trace, or holds it as it is, goes on, and the
/// journal stays. Breaks: a drop or an equal stub counted as a change.
#[cfg(debug_assertions)]
#[test]
fn a_restore_that_drops_or_keeps_a_stub_goes_on() {
    for keeps in [false, true] {
        let (dir, roots) = adopted();
        let before = archive_of(&dir, &roots, "before");
        stub_made(&roots, "stub");
        let with = archive_of(&dir, &roots, "with");
        leave(&roots, Trace::File);
        let archive = if keeps { with } else { before };
        restore(&roots, &archive, None, true, "0.1.0")
            .unwrap_or_else(|error| panic!("{keeps}: {error}"));
        assert_eq!(
            roots.config.path.join("zones/corp/zone.toml").exists(),
            keeps,
            "{keeps}"
        );
        assert_eq!(std::fs::read(journal_of(&roots)).unwrap(), b"not a journal");
    }
}

/// A running stub over a journal that ends in a freeze: a restore that changes it is refused with
/// its deletion and no thaw, which takes no stub; one that drops it or holds it as it is goes on,
/// with a warning that says so. Then the way out: the stub deleted, the restore that changed it
/// goes on. Breaks: the refusal of a frozen zone for a stub, which names the thaw; a frozen stub
/// refused for an archive that drops it or keeps it.
#[cfg(debug_assertions)]
#[test]
fn a_restore_over_a_frozen_stub_names_its_deletion() {
    let (dir, roots) = adopted();
    let before = archive_of(&dir, &roots, "before");
    stub_made(&roots, "stub");
    let with = archive_of(&dir, &roots, "with");
    stub_turned_off(&roots, "off");
    let off = archive_of(&dir, &roots, "off");
    submit(
        &roots,
        "on",
        config::Payload::Unset {
            path: PathBuf::from("zones/corp/zone.toml"),
            setting: "enabled".into(),
        },
    );
    frozen_journal(&roots);
    let error = restore(&roots, &off, None, true, "0.1.0").unwrap_err();
    assert!(error.contains(REFUSED), "{error}");
    assert!(!error.contains("thaw"), "{error}");
    assert!(!state::backup::unfinished(&roots.state.path));

    let mut report = Vec::new();
    restore_reporting(&roots, &with, None, true, "0.1.0", &mut report).unwrap();
    let said = String::from_utf8(report).unwrap();
    assert!(
        said.contains(
            "zone corp is a stub zone over a journal that ends in the freeze at serial 1"
        ) && said.contains("holds the stub as it is"),
        "{said}"
    );
    let mut report = Vec::new();
    restore_reporting(&roots, &before, None, true, "0.1.0", &mut report).unwrap();
    let said = String::from_utf8(report).unwrap();
    assert!(
        said.contains("the restored revision holds no such zone"),
        "{said}"
    );

    // The way out: the stub that runs is deleted, and the archive that changed it goes on.
    stub_made(&roots, "stub-again");
    stub_dropped(&roots, "drop");
    restore(&roots, &off, None, true, "0.1.0").unwrap_or_else(|error| panic!("{error}"));
    assert!(roots.config.path.join("zones/corp/zone.toml").exists());
}

/// A restore stopped at each step after its mark, as a crash there, then a stub left with a trace
/// before the run again: the run again finds the mark of this archive and goes on, with a warning
/// in place of the refusal, so no stop traps it. Also the stub over a frozen journal that the first
/// run made, where it stopped after its files. The control: the same archive with no mark is
/// refused. Break: the run again judged as a first run, which refuses it and leaves the mark for
/// ever.
#[cfg(debug_assertions)]
#[test]
fn a_run_again_of_an_unfinished_restore_skips_the_stub_checks() {
    // The stops before the pointer of the generations is put back: after them the stub of the
    // running revision is the one of the archive, which the check finds equal.
    for step in ["after the mark", "before the files"] {
        let (_dir, roots, archive) = over(Target::OtherSettings);
        super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(Some(step)));
        let stopped = restore(&roots, &archive, None, true, "0.1.0");
        super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(None));
        assert!(stopped.unwrap_err().contains(step), "{step}");
        assert!(state::backup::unfinished(&roots.state.path), "{step}");
        leave(&roots, Trace::File);
        let mut report = Vec::new();
        restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report)
            .unwrap_or_else(|error| panic!("{step}: {error}"));
        assert!(!state::backup::unfinished(&roots.state.path), "{step}");
        let said = String::from_utf8(report).unwrap();
        assert!(
            said.contains(&format!("warning: {REFUSED}"))
                && said.contains("A restore of this archive started here and did not finish"),
            "{step}: {said}"
        );
    }
    let (_dir, roots, archive) = over(Target::OtherSettings);
    leave(&roots, Trace::File);
    assert!(
        restore(&roots, &archive, None, true, "0.1.0").is_err(),
        "control"
    );

    // The deleted stub over a frozen journal, made again by the archive: the first run stops after
    // its files, so the stub of the archive runs over that journal, and the run again goes on.
    let (dir, roots) = adopted();
    stub_made(&roots, "stub");
    let with = archive_of(&dir, &roots, "with");
    stub_dropped(&roots, "drop");
    frozen_journal(&roots);
    super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(Some("after the publication")));
    let stopped = restore(&roots, &with, None, true, "0.1.0");
    super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(None));
    assert!(stopped.is_err());
    restore(&roots, &with, None, true, "0.1.0").unwrap_or_else(|error| panic!("{error}"));
    assert!(!state::backup::unfinished(&roots.state.path));
}

/// A restore that keeps a journal and puts back an older ledger, then a statement of its freeze
/// state, leave a highest sequence of that journal with no row of `journals`. The statement ties it
/// to its own zone, so a stub of another id still takes a change of its settings. Break: the
/// statement left out of the ties of such history, which refuses every stub.
#[cfg(debug_assertions)]
#[test]
fn a_statement_after_a_restore_with_an_older_ledger_refuses_no_other_stub() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    super::witness_commands::a_start(&roots);
    stub_made(&roots, "stub");
    let archive = archive_of(&dir, &roots, "older");
    freeze_zone(&roots, "home-arpa").unwrap();
    thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten).unwrap();
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    super::witness_commands::a_start(&roots);
    super::super::witness::settle_freeze(&roots, "home-arpa", config::Stated::NotFrozen)
        .unwrap_or_else(|error| panic!("{error}"));
    let unmatched = state::ControlStore::open(&roots.state.path)
        .unwrap()
        .unmatched_journals("corp")
        .unwrap();
    assert!(
        unmatched
            .iter()
            .any(|journal| journal.tied && !journal.this_zone),
        "the fixture leaves history with no row: {unmatched:?}"
    );
    stub_turned_off(&roots, "off");
}

/// A first run of a restore that cannot read the record of the running revision judges the zones of
/// its directory one at a time, so a traced stub there still refuses the restore before its mark;
/// where nothing judged the stubs, the first run is refused and a run again of the same archive
/// warns. A static stub whose `records.zone` of the running generation is damaged is still a stub
/// by its `zone.toml`. Each refusal replaces nothing. Breaks: a judgment error turned into a
/// warning on a first run; the stub read from every file of its zone.
#[cfg(debug_assertions)]
#[test]
fn a_restore_that_cannot_judge_its_stubs_is_refused() {
    let current = |roots: &Roots| {
        std::fs::read_to_string(roots.state.path.join("generations/current"))
            .unwrap()
            .trim()
            .to_string()
    };
    // A running record that does not read.
    let (_dir, roots, archive) = over(Target::OtherSettings);
    leave(&roots, Trace::File);
    let revision = current(&roots);
    rusqlite::Connection::open(roots.state.path.join(state::STATE_FILE))
        .unwrap()
        .execute_batch(&format!(
            "UPDATE commands SET generation = x'00' WHERE revision = {revision}"
        ))
        .unwrap();
    let before = kept(&roots);
    let error = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(error.contains(REFUSED), "{error}");
    assert!(!state::backup::unfinished(&roots.state.path));
    assert!(kept(&roots) == before);

    // Nothing judged the stubs: a first run refuses, and a run again of the same archive, or a run
    // that replaces the restore of another, warns.
    use crate::cli::restore::Run;
    for run in [Run::First, Run::Again, Run::Takeover] {
        let lines = super::super::restore_zones::stub_lines(
            Err(String::from("a directory that does not list")),
            run,
        );
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].refuses, run == Run::First, "{}", lines[0].line);
        assert!(
            lines[0].line.contains(
                "this restore cannot tell which zones of the running revision are stub zones"
            ),
            "{}",
            lines[0].line
        );
    }

    // A static stub whose records.zone of the running generation is damaged.
    let (dir, roots) = adopted();
    let servers = "corp.example. 300 IN NS ns.corp.example.\nns.corp.example. 300 IN A 192.0.2.9\n";
    submit(
        &roots,
        "static",
        config::Payload::Batch(vec![
            file(
                "zones/corp/zone.toml",
                "name = \"corp.example\"\nkind = \"stub\"\n",
            ),
            file("zones/corp/records.zone", servers),
        ]),
    );
    stub_turned_off(&roots, "off");
    let archive = archive_of(&dir, &roots, "off");
    submit(
        &roots,
        "on",
        config::Payload::Unset {
            path: PathBuf::from("zones/corp/zone.toml"),
            setting: "enabled".into(),
        },
    );
    leave(&roots, Trace::File);
    let records = roots.state.path.join(format!(
        "generations/{}/zones/corp/records.zone",
        current(&roots)
    ));
    std::fs::remove_file(&records).unwrap();
    std::fs::write(&records, b"damaged by hand\n").unwrap();
    let error = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(error.contains(REFUSED), "{error}");
    assert!(!state::backup::unfinished(&roots.state.path));
}

/// A first run of a restore whose running record does not read, and whose traced stub lost its
/// `zone.toml` in the running directory, reads that zone as one that does not read, not as no zone,
/// so the restore is refused before its mark. Break: a directory with no `zone.toml` read as no
/// zone, which lets the restore change the stub.
#[cfg(debug_assertions)]
#[test]
fn a_restore_over_a_stub_with_no_metadata_is_refused() {
    let (_dir, roots, archive) = over(Target::OtherSettings);
    leave(&roots, Trace::File);
    let revision = std::fs::read_to_string(roots.state.path.join("generations/current"))
        .unwrap()
        .trim()
        .to_string();
    rusqlite::Connection::open(roots.state.path.join(state::STATE_FILE))
        .unwrap()
        .execute_batch(&format!(
            "UPDATE commands SET generation = x'00' WHERE revision = {revision}"
        ))
        .unwrap();
    std::fs::remove_file(
        roots
            .state
            .path
            .join(format!("generations/{revision}/zones/corp/zone.toml")),
    )
    .unwrap();
    let error = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(error.contains(REFUSED), "{error}");
    assert!(error.contains("holds no zone.toml"), "{error}");
    assert!(!state::backup::unfinished(&roots.state.path));
}

/// A static stub whose `records.zone` of the running generation is damaged, over a whole journal
/// that ends in a freeze, is a stub by its `zone.toml` for the frozen journals of a restore too, so
/// a restore that drops it goes on with the warning of a stub and no refusal that names a thaw.
/// Break: the frozen journals judged with every file of the zone, which reads the damaged stub as a
/// frozen zone that a thaw takes and refuses the restore.
#[cfg(debug_assertions)]
#[test]
fn a_restore_drops_a_damaged_stub_over_a_frozen_journal() {
    let (dir, roots) = adopted();
    let before = archive_of(&dir, &roots, "before");
    let servers = "corp.example. 300 IN NS ns.corp.example.\nns.corp.example. 300 IN A 192.0.2.9\n";
    submit(
        &roots,
        "static",
        config::Payload::Batch(vec![
            file(
                "zones/corp/zone.toml",
                "name = \"corp.example\"\nkind = \"stub\"\n",
            ),
            file("zones/corp/records.zone", servers),
        ]),
    );
    frozen_journal(&roots);
    let revision = std::fs::read_to_string(roots.state.path.join("generations/current"))
        .unwrap()
        .trim()
        .to_string();
    let records = roots
        .state
        .path
        .join(format!("generations/{revision}/zones/corp/records.zone"));
    std::fs::remove_file(&records).unwrap();
    std::fs::write(&records, b"damaged by hand\n").unwrap();
    let mut report = Vec::new();
    restore_reporting(&roots, &before, None, true, "0.1.0", &mut report)
        .unwrap_or_else(|error| panic!("{error}"));
    let said = String::from_utf8(report).unwrap();
    assert!(
        said.contains(
            "zone corp is a stub zone over a journal that ends in the freeze at serial 1"
        ),
        "{said}"
    );
    assert!(!said.contains("thaw it first"), "{said}");
    assert!(!state::backup::unfinished(&roots.state.path));
}

/// A run again of a restore whose archive makes the running stub `corp` a primary zone, over a
/// journal of `corp` that ends in a freeze, which came after the first run stopped at its mark. The
/// run again takes the change of the stub as a warning, so the restored revision holds the zone
/// as a primary, whose journal the start reads: the warning of the frozen stub says that the start
/// serves the zone frozen or stops it, and not that the stub reads no journal. The control is the
/// test of a frozen stub above, whose archive holds the stub as it is and says that the journal
/// stays. Break: the words of a restored stub for every zone that the restored revision holds.
#[cfg(debug_assertions)]
#[test]
fn a_run_again_that_makes_a_frozen_stub_a_primary_says_what_the_start_does() {
    let (_dir, roots, archive) = over(Target::Primary);
    super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(Some("after the mark")));
    let stopped = restore(&roots, &archive, None, true, "0.1.0");
    super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(None));
    assert!(stopped.unwrap_err().contains("after the mark"));
    assert!(state::backup::unfinished(&roots.state.path));
    frozen_journal(&roots);
    let mut report = Vec::new();
    restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report)
        .unwrap_or_else(|error| panic!("{error}"));
    let said = String::from_utf8(report).unwrap();
    let line = said
        .lines()
        .find(|line| {
            line.starts_with(
                "warning: zone corp is a stub zone over a journal that ends in the freeze at \
                 serial 1",
            )
        })
        .unwrap_or_else(|| panic!("{said}"));
    assert!(
        line.contains(
            "the restored revision holds the zone as a primary zone: the start after the restore \
             serves it frozen"
        ),
        "{line}"
    );
    assert!(!line.contains("reads no journal"), "{line}");
}
