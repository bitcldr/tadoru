//! The commands of `tadoru zone witness` and `tadoru zone journal settle-freeze`. The words of each
//! line are the tests of `config`. These hold what the command line adds: the claim, the refusal
//! under the mark of a restore that did not finish, the message of the flags, and the actor.

use super::*;
#[cfg(debug_assertions)]
use crate::cli::zone_command::cut_journal;
use crate::cli::zone_command::{ZoneJournalCommand, ZoneWitnessCommand};
use dns_proto::Serial;

/// The words of the refusal of a state root that a restore did not finish.
const UNFINISHED: &str = "a restore of this state root started and did not finish";

/// A start of the server over `roots` in the order of the binary: the witness, the recovery, and
/// the replay with its publish. The first start of this build makes the witness and its mark.
pub(super) fn a_start(roots: &Roots) {
    // A start takes the lock of the state root first, which makes its file.
    config::make_roots(roots).unwrap();
    let _claim = crate::cli::tests::held_as_server(&roots.state.path);
    state::testing::state_file(&roots.state.path).unwrap();
    let now = state::backup::now();
    let live = std::sync::Arc::new(settings::Live::starting());
    let manager = ConfigManager::open(roots)
        .unwrap()
        .with_live(std::sync::Arc::clone(&live));
    manager.witness().open_witness(now).unwrap();
    manager.recover(now).unwrap();
    let running = manager.generations().current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
}

/// [`adopted`] after one start, which made the serial witness.
fn witnessed() -> (tempfile::TempDir, Roots) {
    let (dir, roots) = adopted();
    a_start(&roots);
    (dir, roots)
}

/// The octets of the state file and its log, which a refused command leaves as they were.
fn stores(roots: &Roots) -> Vec<Option<Vec<u8>>> {
    ["state.sqlite"]
        .iter()
        .flat_map(|name| ["", "-wal"].map(|side| format!("{name}{side}")))
        .map(|name| std::fs::read(roots.state.path.join(name)).ok())
        .collect()
}

/// Each entry under the data directory of `roots`, the roots themselves included, with its mode and
/// its size: what a refused command must leave as it was.
fn entries(roots: &Roots) -> Vec<(PathBuf, u32, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let top = roots
        .state
        .path
        .parent()
        .expect("the roots share a data directory")
        .to_path_buf();
    let mut found = Vec::new();
    let mut walk = vec![top.clone()];
    while let Some(at) = walk.pop() {
        let Ok(names) = std::fs::read_dir(&at) else {
            continue;
        };
        for name in names {
            let path = name.unwrap().path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                walk.push(path.clone());
            }
            let size = if meta.is_dir() { 0 } else { meta.len() };
            found.push((
                path.strip_prefix(&top).unwrap().to_path_buf(),
                meta.mode(),
                size,
            ));
        }
    }
    found.sort();
    found
}

/// Each of the five commands, as the command line runs it.
fn each(roots: &Roots) -> Vec<(&'static str, Result<(), String>)> {
    vec![
        ("list", witness::run(roots, ZoneWitnessCommand::List)),
        (
            "raise",
            witness::run(
                roots,
                ZoneWitnessCommand::Raise {
                    apex: String::from("other.test"),
                    serial: 40,
                    max_expire: Some(3600),
                    old_serials: None,
                },
            ),
        ),
        (
            "accept",
            witness::run(roots, ZoneWitnessCommand::Accept { max_expire: None }),
        ),
        (
            "reset",
            witness::run(
                roots,
                ZoneWitnessCommand::Reset {
                    apex: String::from("other.test"),
                },
            ),
        ),
        (
            "settle-freeze",
            witness::settle_freeze(roots, "home-arpa", config::Stated::NotFrozen).map(|_| ()),
        ),
    ]
}

/// Under the mark of a restore that did not finish, each command refuses with the words of
/// `tadoru zone export`, and changes no octet of the ledger or of the witness. The control, the
/// same root once the restore finished: `list`, `raise`, `accept` and `reset` land in turn, and
/// `settle-freeze` meets a refusal of its own. Break: drop the check of the mark.
#[test]
fn each_command_refuses_under_the_mark_of_a_restore_and_writes_nothing() {
    let (_dir, roots) = witnessed();
    let mark = state::backup::unfinished_path(&roots.state.path);
    std::fs::write(&mark, "restore of another archive\n").unwrap();
    let (before, tree) = (stores(&roots), entries(&roots));
    for (word, outcome) in each(&roots) {
        let refused = outcome.expect_err(word);
        assert!(refused.contains(UNFINISHED), "{word}: {refused}");
        assert_eq!(stores(&roots), before, "{word} wrote");
        assert_eq!(entries(&roots), tree, "{word} changed an entry or a mode");
    }

    std::fs::remove_file(&mark).unwrap();
    for (word, outcome) in each(&roots) {
        match word {
            "settle-freeze" => {
                let refused = outcome.expect_err("no zone home-arpa is in doubt");
                assert!(!refused.contains(UNFINISHED), "{refused}");
            }
            _ => outcome.unwrap_or_else(|problem| panic!("{word}: {problem}")),
        }
    }
    assert_ne!(stores(&roots), before, "the commands wrote");
}

/// Each audited command needs the state root to itself: under a claim that another process holds,
/// it refuses with the way out, and writes nothing. The control is the test above.
#[test]
fn each_command_refuses_a_held_state_root_and_writes_nothing() {
    let (_dir, roots) = witnessed();
    let held = claim(&roots, "x").unwrap();
    let (before, tree) = (stores(&roots), entries(&roots));
    for (word, outcome) in each(&roots) {
        let refused = outcome.expect_err(word);
        assert!(refused.contains("Stop the server"), "{word}: {refused}");
        assert_eq!(stores(&roots), before, "{word} wrote");
        assert_eq!(entries(&roots), tree, "{word} changed an entry or a mode");
    }
    drop(held);
}

/// On a data directory where no server ever ran, with a config root alone and a state root of mode
/// 0700 with no lock file, each command refuses before it makes a root or changes a mode, and the
/// audited ones with the words that no start made the witness. The control is the test above, whose
/// root a start made. Break: make the roots before the lock.
#[test]
fn a_command_on_a_root_that_no_start_made_changes_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let roots = super::restore_witness::empty_roots(dir.path());
    std::fs::create_dir_all(&roots.config.path).unwrap();
    std::fs::create_dir_all(&roots.state.path).unwrap();
    std::fs::set_permissions(&roots.state.path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let tree = entries(&roots);
    for (word, outcome) in each(&roots) {
        let refused = outcome.expect_err(word);
        if matches!(word, "raise" | "accept" | "reset") {
            assert!(
                refused.contains("the serial witness does not exist yet"),
                "{word}: {refused}"
            );
        }
        assert_eq!(entries(&roots), tree, "{word} changed an entry or a mode");
    }
    assert!(!roots.runtime.path.exists(), "a root was made");
}

/// Neither flag and both give the message of the witness commands, before the command reads any
/// root. The control: one flag reads the roots, and gives their refusal. The command and its
/// outcome are checked apart, because the command prints the outcome and gives an exit code.
/// Breaks: read the roots first, or write the message of the flags as its debug form.
#[test]
fn settle_freeze_takes_one_flag_before_it_reads_a_root() {
    for (not_frozen, frozen_at, reads) in [
        (false, None, false),
        (true, Some(7), false),
        (true, None, true),
        (false, Some(7), true),
    ] {
        let read = std::cell::Cell::new(false);
        let _ = zone(
            ZoneCommand::Journal {
                what: ZoneJournalCommand::SettleFreeze {
                    zone: String::from("home-arpa"),
                    not_frozen,
                    frozen_at,
                },
            },
            || {
                read.set(true);
                Err(String::from("no roots in this test"))
            },
        );
        assert_eq!(read.get(), reads, "{not_frozen} {frozen_at:?}");
        let outcome = journal_settle_freeze("home-arpa", not_frozen, frozen_at, || {
            Err(String::from("no roots in this test"))
        });
        let refused = match reads {
            true => "no roots in this test",
            false => "state one of --not-frozen or --frozen-at <serial>",
        };
        assert_eq!(
            outcome,
            Err(String::from(refused)),
            "{not_frozen} {frozen_at:?}"
        );
    }
}

/// A cut of a damaged journal says that the freeze state of the zone is not certain, and names the
/// statement. `settle-freeze --not-frozen` then records the statement with the actor `uid:<n>`, the
/// real uid of the process, and no name of the environment. Its lines name what the next start
/// does. Breaks: take the actor from `$USER`, and give the command no key files.
#[cfg(debug_assertions)]
#[test]
fn a_statement_after_a_cut_records_the_uid_of_the_process() {
    let (_dir, roots) = witnessed();
    damaged_journal(&roots, "home-arpa", "home.arpa");
    let cut = cut_journal(&roots, "home-arpa", None).unwrap();
    assert!(
        cut.contains(
            "the freeze state of zone home-arpa is not certain after this cut, so the next start \
             stops the zone with freeze-uncertain"
        ),
        "{cut}"
    );
    assert!(
        cut.contains("`tadoru zone journal settle-freeze --not-frozen home-arpa`"),
        "{cut}"
    );

    // After a loss of the facts of the signing, the report asks for the key files, and there are none.
    rusqlite::Connection::open(roots.state.path.join(state::STATE_FILE))
        .unwrap()
        .execute("UPDATE store SET signing_lost = 7 WHERE one = 1", [])
        .unwrap();
    let said = witness::settle_freeze(&roots, "home-arpa", config::Stated::NotFrozen).unwrap();
    assert!(
        said[0].starts_with("stated that zone home-arpa is not frozen as command"),
        "{said:?}"
    );
    assert!(
        said.iter()
            .any(|line| line.contains("serves again at the next start")),
        "{said:?}"
    );
    let statements = state::ControlStore::open(&roots.state.path)
        .unwrap()
        .freeze_statements_of("home-arpa")
        .unwrap();
    let uid = format!("uid:{}", rustix::process::getuid().as_raw());
    assert_eq!(
        statements
            .iter()
            .map(|statement| statement.actor.as_str())
            .collect::<Vec<_>>(),
        [uid.as_str()]
    );
    assert_eq!(witness::actor(), uid);

    // A run again finds no zone in doubt, so it refuses and records no second statement.
    let again = witness::settle_freeze(&roots, "home-arpa", config::Stated::NotFrozen);
    assert!(again.is_err(), "{again:?}");
}

/// `raise --old-serials A..B` reaches the quarantine row of the apex, which holds the stated arc,
/// and the audit row of the command, whose intent names it. The control: a raise with no statement
/// writes every serial. Break: drop the flag on its way to `config`, and the row holds every
/// serial.
#[test]
fn the_stated_old_serials_reach_the_row_and_the_audit() {
    for stated in [
        Some(state::OldSerials::new(Serial::new(10), Serial::new(39))),
        None,
    ] {
        let (_dir, roots) = witnessed();
        witness::run(
            &roots,
            ZoneWitnessCommand::Raise {
                apex: String::from("other.test"),
                serial: 40,
                max_expire: Some(3600),
                old_serials: stated,
            },
        )
        .unwrap();
        let store = state::testing::witness(&roots.state.path).unwrap();
        let row = store.read_all().unwrap().quarantine.remove(0);
        assert_eq!(row.old, stated.unwrap_or(state::OldSerials::EVERY));
        let audit = state::ControlStore::open(&roots.state.path)
            .unwrap()
            .witness_command(row.command)
            .unwrap()
            .unwrap();
        assert_eq!(audit.intent.rows[0].stated_old, stated);
    }
}

/// The ids of the audit rows of the ledger of `roots`.
#[cfg(debug_assertions)]
pub(super) fn audit_ids(roots: &Roots) -> Vec<[u8; 16]> {
    let control = state::ControlStore::open(&roots.state.path).unwrap();
    let connection = control.lock_for_tests();
    let mut statement = connection
        .prepare("SELECT command FROM witness_commands ORDER BY command")
        .unwrap();
    statement
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|id| <[u8; 16]>::try_from(id.unwrap()).unwrap())
        .collect()
}

/// The state of the audit row `id` in the ledger of `roots`, or `None` where no row stands.
#[cfg(debug_assertions)]
pub(super) fn audit_state(roots: &Roots, id: [u8; 16]) -> Option<state::AuditState> {
    state::ControlStore::open(&roots.state.path)
        .unwrap()
        .witness_command(id)
        .unwrap()
        .map(|audit| audit.state)
}
