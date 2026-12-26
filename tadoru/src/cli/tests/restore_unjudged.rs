//! The dry run of a restore judges no frozen journal past a refusal that the run with `--yes` meets
//! first: an entry at the name of the record of the owed lists, which stops the run before its mark,
//! and a stub zone that the restore changes, which the run judges before the frozen journals. Each
//! frozen journal is then named with the words of a refusal above, never with the warning that the
//! restore goes on.

use super::*;
#[cfg(debug_assertions)]
use crate::cli::archive::backup;
#[cfg(debug_assertions)]
use crate::cli::restore::restore;
#[cfg(debug_assertions)]
use crate::cli::restore::restore_reporting;
#[cfg(debug_assertions)]
use crate::cli::zone_command::{freeze_zone, thaw_zone};

/// The words of the frozen journal of `home-arpa` that a refusal above leaves unjudged.
#[cfg(debug_assertions)]
const UNJUDGED: &str = "zone home-arpa is frozen at serial 1 by its journal here. With --yes, the \
                        refusal above stops this restore before it judges that journal";

/// The warning of the same journal where the dry run judges it: a damaged frame follows the freeze,
/// so no thaw takes it, and the restore goes on.
#[cfg(debug_assertions)]
const GOES_ON: &str = "warning: the journal of zone home-arpa ends in the freeze at serial 1 before \
                       a damaged frame, so the start stops the zone. The restore goes on";

/// The refusal of the stub `corp` in the dry run.
#[cfg(debug_assertions)]
const STUB_REFUSED: &str = "with --yes, this restore is refused: zone corp is a stub zone that \
                            holds the journal of a primary zone";

/// A stub of `corp.example` that learns its servers from one primary.
pub(super) const STUB: &str =
    "name = \"corp.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n";

/// `payload` as the command `name`, with the server stopped.
pub(super) fn submitted_as(roots: &Roots, name: &str, payload: config::Payload) {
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

/// The setting `enabled` of the stub `corp`: `false`, or unset where `on`.
pub(super) fn stub_enabled(roots: &Roots, name: &str, on: bool) {
    let path = PathBuf::from("zones/corp/zone.toml");
    let payload = match on {
        true => config::Payload::Unset {
            path,
            setting: "enabled".into(),
        },
        false => config::Payload::Set {
            path,
            setting: "enabled".into(),
            value: "false".into(),
        },
    };
    submitted_as(roots, name, payload);
}

/// A node that imported `home-arpa` at serial 1 and served it through one start, and an archive of
/// it. Where `stub` says, the node runs the stub `corp` too, turned off in the archive and on
/// after it, so the restore changes it. After the backup `home-arpa` is frozen at 1 with a damaged
/// frame after the freeze: no thaw takes it, and the restore goes on over it.
#[cfg(debug_assertions)]
fn frozen_damaged(stub: bool) -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    super::witness_commands::a_start(&roots);
    if stub {
        let made = config::Payload::CreateFile {
            path: PathBuf::from("zones/corp/zone.toml"),
            content: STUB.to_owned(),
        };
        submitted_as(&roots, "stub", made);
        stub_enabled(&roots, "off", false);
    }
    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    if stub {
        stub_enabled(&roots, "on", true);
    }
    // Right after the claim of the backup: tried again while a forked child of another test holds
    // the lock for a moment.
    crate::cli::tests::retried(|| freeze_zone(&roots, "home-arpa")).unwrap();
    let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
    let mut bytes = std::fs::read(&journal).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(&journal, bytes).unwrap();
    (dir, roots, archive)
}

/// The dry run of `roots` with `archive`, as its report.
#[cfg(debug_assertions)]
fn previewed(roots: &Roots, archive: &Path) -> String {
    let mut report = Vec::new();
    restore_reporting(roots, archive, None, false, "0.1.0", &mut report).unwrap();
    String::from_utf8(report).unwrap()
}

/// A directory at the name of the record of the owed lists refuses the run with `--yes` before its
/// mark, so the dry run names the frozen journal with the words of a refusal above, and not with
/// the warning that the restore goes on. The control: with no directory, the dry run judges the
/// journal and says that the restore goes on, and `--yes` goes on. Break: leave the blockers of the
/// owed lists out of the refusals above the check of the frozen journals.
#[cfg(debug_assertions)]
#[test]
fn a_dry_run_judges_no_frozen_journal_past_a_blocker_of_the_owed_lists() {
    for blocked in [true, false] {
        let (_dir, roots, archive) = frozen_damaged(false);
        let record = roots.state.path.join(state::backup::PENDING_LISTS);
        if blocked {
            std::fs::create_dir(&record).unwrap();
        }
        let said = previewed(&roots, &archive);
        assert_eq!(said.contains(UNJUDGED), blocked, "{blocked}: {said}");
        assert_eq!(said.contains(GOES_ON), !blocked, "{blocked}: {said}");
        let run = restore(&roots, &archive, None, true, "0.1.0");
        match blocked {
            true => {
                let refused = run.unwrap_err();
                assert!(refused.contains(&record.display().to_string()), "{refused}");
                assert!(!state::backup::unfinished(&roots.state.path));
            }
            false => run.unwrap(),
        }
    }
}

/// A stub zone that the restore changes, over a trace of a journal, refuses the run with `--yes`
/// before its check of the frozen journals. So the dry run names the stub first, and the frozen
/// journal after it with the words of a refusal above, and not with the warning that the restore
/// goes on. The control: the same stub with no trace refuses nothing, and the dry run judges the
/// journal and says that the restore goes on. Breaks: judge the stubs after the frozen journals,
/// or leave the refusal of a stub out of the refusals above that check.
#[cfg(debug_assertions)]
#[test]
fn a_dry_run_judges_no_frozen_journal_past_a_stub_that_refuses() {
    for trace in [true, false] {
        let (_dir, roots, archive) = frozen_damaged(true);
        if trace {
            let journal = roots
                .state
                .path
                .join("zones/corp")
                .join(zone_store::journal::FILE);
            std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
            std::fs::write(&journal, b"not a journal").unwrap();
        }
        let said = previewed(&roots, &archive);
        let lines: Vec<&str> = said.lines().collect();
        let stub = lines.iter().position(|line| line.starts_with(STUB_REFUSED));
        let frozen = lines
            .iter()
            .position(|line| line.contains("zone home-arpa"));
        assert_eq!(stub.is_some(), trace, "{trace}: {said}");
        assert!(frozen.is_some(), "{trace}: {said}");
        if let (Some(stub), Some(frozen)) = (stub, frozen) {
            assert!(stub < frozen, "{said}");
        }
        assert_eq!(said.contains(UNJUDGED), trace, "{trace}: {said}");
        assert_eq!(said.contains(GOES_ON), !trace, "{trace}: {said}");
        let run = restore(&roots, &archive, None, true, "0.1.0");
        assert_eq!(run.is_err(), trace, "{trace}: {run:?}");
        if let Err(refused) = run {
            assert!(
                refused.starts_with("zone corp is a stub zone that holds the journal"),
                "{refused}"
            );
        }
    }
}

/// Leave a trace of a journal under the id `corp`: a file in the place of its journal.
pub(super) fn corp_trace(roots: &Roots) {
    let journal = roots
        .state
        .path
        .join("zones/corp")
        .join(zone_store::journal::FILE);
    std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
    std::fs::write(&journal, b"not a journal").unwrap();
}

/// The row of `home.arpa` in the witness here at `serial`.
#[cfg(debug_assertions)]
fn row_at(roots: &Roots, serial: u32) {
    let store = state::testing::witness(&roots.state.path).unwrap();
    let mut row = store
        .read_all()
        .unwrap()
        .rows
        .into_iter()
        .find(|row| row.apex == b"\x04home\x04arpa\x00")
        .unwrap();
    row.serial = dns_proto::Serial::new(serial);
    store.write_row_as_is(&row).unwrap();
}

/// The words of a dry run that judged no stub zone, because the dry run of the witness refused
/// before it made its copy of the ledger.
#[cfg(debug_assertions)]
const STUBS_UNJUDGED: &str = "the dry run of the serial witness was refused before it made its copy \
                              of the ledger, so it did not judge the stub zones";

/// The words of a dry run that judged no stub zone, because it could not write its copies.
#[cfg(debug_assertions)]
const STUBS_UNWRITTEN: &str = "the dry run could not write its scratch copies, so it judged no \
                               stub zone of the running revision";

/// The run with `--yes` judges the stub zones before the serial witness, so the dry run names a stub
/// that refuses before every line of the dry run of the witness. The control: with no trace, no
/// line names the stub, and the lines of the witness are there all the same. Break: print the lines
/// of the witness before the stubs, as before.
#[cfg(debug_assertions)]
#[test]
fn a_dry_run_names_a_stub_that_refuses_before_the_serial_witness() {
    for trace in [true, false] {
        let (_dir, roots, archive) = frozen_damaged(true);
        if trace {
            corp_trace(&roots);
        }
        let said = previewed(&roots, &archive);
        let lines: Vec<&str> = said.lines().collect();
        let stub = lines.iter().position(|line| line.starts_with(STUB_REFUSED));
        let witness = lines
            .iter()
            .position(|line| line.contains("of the rows of the copy"));
        assert_eq!(stub.is_some(), trace, "{trace}: {said}");
        assert!(witness.is_some(), "{trace}: {said}");
        if let (Some(stub), Some(witness)) = (stub, witness) {
            assert!(stub < witness, "{said}");
        }
    }
}

/// A node that runs the stub `corp`, turned off in its archive and on after it, and whose archive
/// records a thaw of `home-arpa` that the journal here does not hold: the append of the thaw failed,
/// the archive was taken, a start appended the thaw so that the stub could be turned on again, and
/// the journal of before that start was put back. So the dry run of the witness settles its copy of
/// the ledger, then refuses the restore for that thaw.
#[cfg(debug_assertions)]
fn stub_over_an_unheld_thaw() -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    super::witness_commands::a_start(&roots);
    let made = config::Payload::CreateFile {
        path: PathBuf::from("zones/corp/zone.toml"),
        content: STUB.to_owned(),
    };
    submitted_as(&roots, "stub", made);
    stub_enabled(&roots, "off", false);
    freeze_zone(&roots, "home-arpa").unwrap();
    let records = roots.config.path.join("zones/home-arpa/records.zone");
    let edited = format!("{}new IN A 192.0.2.9\n", ZONE.replace("( 1 ", "( 2 "));
    std::fs::write(records, edited).unwrap();
    config::fail_next_thaw_append_for_tests();
    let waits = thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten).unwrap_err();
    assert!(
        waits.contains("the next start, which writes the thaw"),
        "{waits}"
    );
    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
    let frozen = std::fs::read(&journal).unwrap();
    super::witness_commands::a_start(&roots);
    stub_enabled(&roots, "on", true);
    std::fs::write(&journal, frozen).unwrap();
    (dir, roots, archive)
}

/// Where the dry run of the witness settled its copy of the ledger and then refused, for a thaw
/// that no journal here holds, the dry run still judges the stub zones over that copy, since the
/// run with `--yes` judges them first. The control: with no trace, no line names the stub, and the
/// refusal of the thaw stands. Break: judge the stubs only where the frozen journals are judged.
#[cfg(debug_assertions)]
#[test]
fn a_dry_run_judges_the_stubs_past_a_thaw_that_no_journal_holds() {
    for trace in [true, false] {
        let (_dir, roots, archive) = stub_over_an_unheld_thaw();
        if trace {
            corp_trace(&roots);
        }
        let said = previewed(&roots, &archive);
        assert!(
            said.contains("with --yes, this restore is refused: zone home-arpa: revision"),
            "{trace}: {said}"
        );
        assert_eq!(said.contains(STUB_REFUSED), trace, "{trace}: {said}");
        assert!(!said.contains(STUBS_UNJUDGED), "{trace}: {said}");
        let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
        assert_eq!(
            refused.starts_with("zone corp is a stub zone"),
            trace,
            "{trace}: {refused}"
        );
    }
}

/// Where the dry run of the witness refuses before it makes its copy of the ledger, here for a link
/// at the name of the state file, which holds the witness, the dry run judges no stub zone and says
/// so, and the run refuses on the link before the stubs. Where it could not
/// write its copies, it says that too. Where it refuses after it made the copy, here for a row of the
/// witness past the bound, it judges the stubs over that copy, and names the stub that refuses, as
/// with no refusal at all. Breaks run: judge nothing past a refusal of the preflight, and the row past
/// the bound names no stub; judge nothing and say nothing where no copy was made, and the link and
/// the full disk say nothing.
#[cfg(debug_assertions)]
#[test]
fn a_dry_run_says_where_it_did_not_judge_the_stubs() {
    for case in [
        "past the bound",
        "a linked state file",
        "no room",
        "control",
    ] {
        let (dir, roots, archive) = frozen_damaged(true);
        corp_trace(&roots);
        match case {
            "past the bound" => row_at(&roots, 1 + (1 << 31)),
            "a linked state file" => {
                let store = roots.state.path.join(state::STATE_FILE);
                let aside = dir.path().join("elsewhere.sqlite");
                std::fs::rename(&store, &aside).unwrap();
                std::os::unix::fs::symlink(&aside, &store).unwrap();
            }
            "no room" => super::super::restore_witness::NO_ROOM.with(|no| no.set(Some("here"))),
            _ => {}
        }
        let said = previewed(&roots, &archive);
        let judged = matches!(case, "past the bound" | "control");
        assert_eq!(
            said.contains(STUBS_UNJUDGED),
            case == "a linked state file",
            "{case}: {said}"
        );
        assert_eq!(
            said.contains(STUBS_UNWRITTEN),
            case == "no room",
            "{case}: {said}"
        );
        assert_eq!(said.contains(STUB_REFUSED), judged, "{case}: {said}");
        let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
        // The link refuses first at the check of the names of the state file, which holds the
        // ledger.
        let words = match case {
            "a linked state file" => format!(
                "{} is a link",
                roots.state.path.join(state::STATE_FILE).display()
            ),
            _ => String::from("zone corp is a stub zone"),
        };
        assert!(refused.starts_with(&words), "{case}: {refused}");
    }
}

/// A dry run that judged no stub zone says nothing of the stubs where the running revision holds
/// none, where the mark of the same archive is here, since that run takes each stub as a warning,
/// where the generation holds no `zones` folder, and where the only stub is under a name that is no
/// zone id, which the check skips too. The missing folder pins a choice: the dry run reads the
/// directory alone, as it opens no database of the node, so a zone that the record of the revision
/// holds and its directory lost gets no line. The control is the case "no room" of the test above,
/// which names the stubs it did not judge. Breaks run: drop the look for a stub zone, and the node
/// with none gets the line; drop the look at the mark, and the run again gets it.
#[cfg(debug_assertions)]
#[test]
fn a_dry_run_names_no_unjudged_stub_where_none_can_refuse() {
    for case in [
        "no stub",
        "a run again",
        "no zones folder",
        "a name that is no zone id",
    ] {
        let (_dir, roots, archive) = frozen_damaged(case == "a run again");
        let generations = config::Generations::new(&roots.state.path);
        let running = generations.current().unwrap().unwrap();
        let zones = generations.directory(running).join(zone_store::zones::DIR);
        match case {
            // The record of the revision still holds the zone, which the run with `--yes` reads
            // with the ledger; the dry run reads the directory alone, by choice, and finds none.
            "no zones folder" => std::fs::remove_dir_all(&zones).unwrap(),
            "a name that is no zone id" => {
                let folder = zones.join("Not A Zone");
                std::fs::create_dir(&folder).unwrap();
                std::fs::write(folder.join(settings::zones::META), STUB).unwrap();
            }
            _ => {}
        }
        if case == "a run again" {
            super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(Some("after the mark")));
            let stopped = restore(&roots, &archive, None, true, "0.1.0");
            super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(None));
            assert!(stopped.unwrap_err().contains("after the mark"));
            assert!(state::backup::unfinished(&roots.state.path));
            corp_trace(&roots);
        }
        super::super::restore_witness::NO_ROOM.with(|no| no.set(Some("here")));
        let said = previewed(&roots, &archive);
        assert!(
            said.contains("could not write its scratch copies"),
            "{case}: {said}"
        );
        assert!(!said.contains(STUBS_UNWRITTEN), "{case}: {said}");
        assert!(!said.contains(NAMED_TAIL), "{case}: {said}");
        assert!(!said.contains(STUB_REFUSED), "{case}: {said}");
    }
}

/// Where the files of the running revision cannot say that it holds no stub zone, the dry run that
/// judged none names the stubs it did not judge, as the check of the stubs of a run with `--yes`
/// takes such a zone for a stub: a zone folder whose `zone.toml` is gone, a generation folder that
/// is gone, a zone folder that is a link to a copy of itself, a `zone.toml` that is a FIFO, which the
/// look must not wait on, one that does not parse, and one past the bound of a file. Each case runs
/// the dry run, then the run with `--yes`, which refuses, on a thread of its own with a deadline.
/// The control is the case "no stub" of the test above, which names none. Breaks run: read a
/// missing `zone.toml` or a missing generation as no stub; follow the link, wait on the FIFO, or
/// read past the bound, as a plain read does.
#[cfg(debug_assertions)]
#[test]
fn a_dry_run_names_the_unjudged_stubs_where_the_files_do_not_say() {
    use std::sync::mpsc::RecvTimeoutError;
    for case in [
        "no zone.toml",
        "no generation",
        "a linked zone folder",
        "a fifo zone.toml",
        "a zone.toml that does not parse",
        "a zone.toml past its bound",
    ] {
        let (dir, roots, archive) = frozen_damaged(false);
        let generations = config::Generations::new(&roots.state.path);
        let running = generations.current().unwrap().unwrap();
        let generation = generations.directory(running);
        let zone = generation.join(zone_store::zones::DIR).join("home-arpa");
        let meta = zone.join(settings::zones::META);
        match case {
            "no zone.toml" => std::fs::remove_file(&meta).unwrap(),
            "no generation" => std::fs::remove_dir_all(&generation).unwrap(),
            "a linked zone folder" => {
                let copy = dir.path().join("home-arpa-copy");
                std::fs::create_dir(&copy).unwrap();
                for entry in std::fs::read_dir(&zone).unwrap() {
                    let entry = entry.unwrap();
                    std::fs::copy(entry.path(), copy.join(entry.file_name())).unwrap();
                }
                std::fs::remove_dir_all(&zone).unwrap();
                std::os::unix::fs::symlink(&copy, &zone).unwrap();
            }
            "a fifo zone.toml" => {
                std::fs::remove_file(&meta).unwrap();
                let made = std::process::Command::new("mkfifo")
                    .arg(&meta)
                    .status()
                    .unwrap();
                assert!(made.success(), "mkfifo");
            }
            "a zone.toml that does not parse" => std::fs::write(&meta, "kind = [\n").unwrap(),
            _ => {
                let mut text = String::from("name = \"home.arpa\"\nkind = \"primary\"\n");
                let past = usize::try_from(settings::MAX_FILE_BYTES).unwrap() + 1;
                text.push_str(&"#".repeat(past));
                std::fs::write(&meta, text).unwrap();
            }
        }
        let (told, said) = std::sync::mpsc::channel();
        let run = std::thread::spawn(move || {
            super::super::restore_witness::NO_ROOM.with(|no| no.set(Some("here")));
            let previewed = previewed(&roots, &archive);
            let refused = restore(&roots, &archive, None, true, "0.1.0");
            let _ = told.send((previewed, refused));
            drop(dir);
        });
        let (said, refused) = match said.recv_timeout(std::time::Duration::from_secs(60)) {
            Ok(both) => both,
            Err(RecvTimeoutError::Timeout) => panic!("{case}: the restore did not end"),
            Err(RecvTimeoutError::Disconnected) => match run.join() {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(()) => panic!("{case}: the thread ended with no answer"),
            },
        };
        assert!(
            said.contains("could not write its scratch copies"),
            "{case}: {said}"
        );
        assert!(said.contains(STUBS_UNWRITTEN), "{case}: {said}");
        assert!(refused.is_err(), "{case}: the run with --yes went on");
    }
}

/// The end of each line that names a stub zone the dry run did not judge.
#[cfg(debug_assertions)]
const NAMED_TAIL: &str = "With --yes, this restore is refused for it where it changes the stub or \
                          makes it a primary zone";

/// Where the dry run judged no stub zone, it names each stub zone of the running revision, or zone
/// that can be one, with a journal file of its id here, read from the files alone, and the run with
/// `--yes` then refuses for that same zone. The stub `corp`, which the restore changes, over a
/// journal file, over none, over a `zone.toml` that does not read, over a link, a FIFO and a
/// directory at the place of the file, and under a zone folder of the state root that is a link.
/// The primary `home-arpa` has a journal file in each case and is never named. A revision whose
/// folder is gone gets the line that the zones did not read. Each case runs on a thread with a
/// deadline. A restore checks first that each place of a journal reads, so over a FIFO, a link, a
/// directory or a linked zone folder it refuses with that place before it looks at the stubs. Those
/// cases ask the look of the dry run alone, [`config::StubAtRestore::unjudged`], and the restore
/// gives the refusal of the place. Breaks run: drop the look at the journal file, and the stub with
/// none is named; follow the zone folder that is a link, and it is named as a file here; open the
/// place of the file to look at it, and the FIFO waits.
#[cfg(debug_assertions)]
#[test]
fn a_dry_run_names_each_unjudged_stub_over_a_journal_file() {
    use std::sync::mpsc::RecvTimeoutError;
    for case in [
        "a journal file",
        "no journal file",
        "a zone.toml that does not read",
        "a link",
        "a fifo",
        "a directory",
        "a linked zone folder",
        "no generation",
        "a stub that the archive drops",
    ] {
        let (dir, roots, archive) = frozen_damaged(case != "a stub that the archive drops");
        let journal = roots
            .state
            .path
            .join("zones/corp")
            .join(zone_store::journal::FILE);
        let linked = roots.state.path.join("zones/corp");
        let generations = config::Generations::new(&roots.state.path);
        let generation = || generations.directory(generations.current().unwrap().unwrap());
        match case {
            "a journal file" => corp_trace(&roots),
            "a zone.toml that does not read" => {
                let meta = generation().join("zones/corp").join(settings::zones::META);
                std::fs::write(meta, "kind = [\n").unwrap();
                corp_trace(&roots);
            }
            "a link" => {
                std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
                std::os::unix::fs::symlink(dir.path().join("nowhere"), &journal).unwrap();
            }
            "a fifo" => {
                std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
                let made = std::process::Command::new("mkfifo")
                    .arg(&journal)
                    .status()
                    .unwrap();
                assert!(made.success(), "mkfifo");
            }
            "a directory" => std::fs::create_dir_all(&journal).unwrap(),
            "a linked zone folder" => {
                let aside = dir.path().join("corp-aside");
                std::fs::create_dir(&aside).unwrap();
                std::fs::write(aside.join(zone_store::journal::FILE), b"not a journal").unwrap();
                std::fs::create_dir_all(roots.state.path.join("zones")).unwrap();
                std::os::unix::fs::symlink(&aside, roots.state.path.join("zones/corp")).unwrap();
            }
            "no generation" => {
                corp_trace(&roots);
                std::fs::remove_dir_all(generation()).unwrap();
            }
            // The archive holds no `corp`, so the restore drops the stub and refuses nothing
            // for it.
            "a stub that the archive drops" => {
                let made = config::Payload::CreateFile {
                    path: PathBuf::from("zones/corp/zone.toml"),
                    content: STUB.to_owned(),
                };
                submitted_as(&roots, "stub", made);
                corp_trace(&roots);
            }
            _ => {}
        }
        if matches!(
            case,
            "a fifo" | "a link" | "a directory" | "a linked zone folder"
        ) {
            // The restore, on a thread with a deadline, since a FIFO is among these places.
            let (told, both) = std::sync::mpsc::channel();
            let (held_roots, held_archive) = (roots.clone(), archive.clone());
            std::thread::spawn(move || {
                let said = previewed(&held_roots, &held_archive);
                let refused = restore(&held_roots, &held_archive, None, true, "0.1.0");
                let _ = told.send((said, refused));
            });
            let (said, refused) = both
                .recv_timeout(std::time::Duration::from_secs(60))
                .unwrap_or_else(|_| panic!("{case}: the restore did not end"));
            let refusal = refused.unwrap_err();
            assert!(
                refusal.starts_with("a journal here cannot be judged: "),
                "{case}: {refusal}"
            );
            assert!(
                said.contains(&format!("with --yes, this restore is refused: {refusal}")),
                "{case}: {said}"
            );
            let (told, said) = std::sync::mpsc::channel();
            let state_root = roots.state.path.clone();
            let run = std::thread::spawn(move || {
                let _ = told.send(config::StubAtRestore::unjudged(&state_root));
                drop(dir);
            });
            let stubs = match said.recv_timeout(std::time::Duration::from_secs(60)) {
                Ok(stubs) => stubs.expect("a stub can be here").unwrap(),
                Err(RecvTimeoutError::Timeout) => panic!("{case}: the look did not end"),
                Err(RecvTimeoutError::Disconnected) => match run.join() {
                    Err(panic) => std::panic::resume_unwind(panic),
                    Ok(()) => panic!("{case}: the thread ended with no answer"),
                },
            };
            let named: Vec<_> = stubs.iter().map(|stub| stub.zone.as_str()).collect();
            assert_eq!(named, ["corp"], "{case}");
            let journal = match case {
                "a linked zone folder" => Some(format!(
                    "{} is a symbolic link, which this look does not follow",
                    linked.display()
                )),
                _ => None,
            };
            assert_eq!(
                (&stubs[0].unread, &stubs[0].journal),
                (&None, &journal),
                "{case}"
            );
            continue;
        }
        let (told, said) = std::sync::mpsc::channel();
        let run = std::thread::spawn(move || {
            super::super::restore_witness::NO_ROOM.with(|no| no.set(Some("here")));
            let previewed = previewed(&roots, &archive);
            let refused = restore(&roots, &archive, None, true, "0.1.0");
            let _ = told.send((previewed, refused));
            drop(dir);
        });
        let (said, refused) = match said.recv_timeout(std::time::Duration::from_secs(60)) {
            Ok(both) => both,
            Err(RecvTimeoutError::Timeout) => panic!("{case}: the restore did not end"),
            Err(RecvTimeoutError::Disconnected) => match run.join() {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(()) => panic!("{case}: the thread ended with no answer"),
            },
        };
        assert!(said.contains(STUBS_UNWRITTEN), "{case}: {said}");
        let named: Vec<&str> = said
            .lines()
            .filter(|line| line.ends_with(NAMED_TAIL))
            .collect();
        let expected = match case {
            "no journal file" | "no generation" | "a stub that the archive drops" => vec![],
            "a zone.toml that does not read" => vec![
                "zone corp can be a stub zone of the running revision, since its zone.toml does \
                 not read",
            ],
            _ => vec![
                "zone corp is a stub zone of the running revision, and a journal file of that id \
                 is here.",
            ],
        };
        assert_eq!(named.len(), expected.len(), "{case}: {said}");
        for (line, start) in named.iter().zip(&expected) {
            assert!(line.starts_with(start), "{case}: {line}");
        }
        assert!(
            !said.contains("zone home-arpa is a stub zone"),
            "{case}: {said}"
        );
        assert_eq!(
            said.contains("the dry run could not read the zones of the running revision"),
            case == "no generation",
            "{case}: {said}"
        );
        let refused = refused.err().unwrap_or_default();
        match case {
            "no journal file" | "a stub that the archive drops" => {
                assert!(
                    !refused.contains("zone corp is a stub"),
                    "{case}: {refused}"
                )
            }
            "no generation" => assert!(!refused.is_empty(), "{case}: the run with --yes went on"),
            _ => assert!(
                refused.starts_with("zone corp is a stub zone"),
                "{case}: {refused}"
            ),
        }
    }
}
