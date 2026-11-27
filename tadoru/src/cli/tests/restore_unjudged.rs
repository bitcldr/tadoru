//! The dry run of a restore judges no frozen journal past a refusal that the run with `--yes` meets
//! first: an entry at the name of the record of the owed lists, which stops the run before its mark,
//! and a stub zone that the restore changes, which the run judges before the frozen journals. Each
//! frozen journal is then named with the words of a refusal above, never with the warning that the
//! restore goes on.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;

/// The words of the frozen journal of `home-arpa` that a refusal above leaves unjudged.
const UNJUDGED: &str = "zone home-arpa is frozen at serial 1 by its journal here. With --yes, the \
                        refusal above stops this restore before it judges that journal";

/// The warning of the same journal where the dry run judges it: a damaged frame follows the freeze,
/// so no thaw takes it, and the restore goes on.
const GOES_ON: &str = "warning: the journal of zone home-arpa ends in the freeze at serial 1 before \
                       a damaged frame, so the start stops the zone. The restore goes on";

/// The refusal of the stub `corp` in the dry run.
const STUB_REFUSED: &str = "with --yes, this restore is refused: zone corp is a stub zone that \
                            holds the journal of a primary zone";

/// A stub of `corp.example` that learns its servers from one primary.
const STUB: &str = "name = \"corp.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n";

/// `payload` as the command `name`, with the server stopped.
fn submitted_as(roots: &Roots, name: &str, payload: config::Payload) {
    let _claim = claim(roots, CONFIG_WAY_OUT).unwrap();
    let manager = open(roots).unwrap();
    manager
        .submit(
            config::Command {
                id: config::CommandId::new(name).unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                revision: None,
                payload,
            },
            state::backup::now().value(),
        )
        .unwrap_or_else(|error| panic!("{name}: {error}"));
}

/// The setting `enabled` of the stub `corp`: `false`, or unset where `on`.
fn stub_enabled(roots: &Roots, name: &str, on: bool) {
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
    freeze_zone(&roots, "home-arpa").unwrap();
    let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
    let mut bytes = std::fs::read(&journal).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(&journal, bytes).unwrap();
    (dir, roots, archive)
}

/// The dry run of `roots` with `archive`, as its report.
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
