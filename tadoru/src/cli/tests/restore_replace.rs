//! The flag `--replace-unfinished`: it decides the run before any write, every word under the mark
//! of a restore names it, and the words of a thaw that no journal here holds follow the run and the
//! layout of the state root.

use super::restore_tree::{Cut, a_node_after_its_backup, cut_at, restored};
use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::Run;

/// A node after its backup to `a`, with another backup of it to `b`.
fn two_archives() -> (tempfile::TempDir, Roots, PathBuf, PathBuf) {
    let (dir, roots, a) = a_node_after_its_backup();
    let b = dir.path().join("b.tar.gz");
    backup(&roots, Some(b.clone()), true, None, "0.1.0").unwrap();
    (dir, roots, a, b)
}

/// A run of `archive` with the flag, as `tadoru restore --replace-unfinished` runs it.
fn with_the_flag(roots: &Roots, archive: &Path, yes: bool) -> Result<(), String> {
    crate::cli::restore::restore_taking_over(roots, archive, None, yes, &mut Vec::new())
}

/// The names of the entries of the state root of `roots`, and of the folders below it, with the
/// bytes of each file.
fn state_tree(roots: &Roots) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut waiting = vec![roots.state.path.clone()];
    while let Some(next) = waiting.pop() {
        for entry in std::fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            match std::fs::symlink_metadata(&path).unwrap().is_dir() {
                true => {
                    found.push((path.clone(), Vec::new()));
                    waiting.push(path);
                }
                false => found.push((path.clone(), std::fs::read(&path).unwrap_or_default())),
            }
        }
    }
    found.sort();
    found
}

/// The flag with no mark here, and with the mark of this very archive, refuses before any write,
/// with "Nothing was changed" and a word to run without it: no stale staging folder is swept and no
/// lock, runtime root or file is made, also with --yes. Break: decide the run after the sweep of
/// the stale staging folders.
#[test]
fn the_flag_refuses_before_any_write_where_there_is_nothing_to_replace() {
    let (_dir, roots, _a, b) = two_archives();
    let stale = roots.state.path.join(".restore-stage-0123456789abcdef");
    std::fs::create_dir_all(&stale).unwrap();
    std::fs::write(stale.join("left"), b"a file that a stopped restore left").unwrap();
    let before = state_tree(&roots);
    let refused = with_the_flag(&roots, &b, true).unwrap_err();
    assert!(
        refused.contains("find out whether the restore that you meant to replace finished")
            && refused.contains("without --replace-unfinished and without --yes")
            && refused.ends_with("Nothing was changed."),
        "{refused}"
    );
    assert_eq!(state_tree(&roots), before);

    cut_at(&roots, &b, &Cut::Files);
    std::fs::create_dir_all(&stale).unwrap();
    std::fs::write(stale.join("left"), b"a file that a stopped restore left").unwrap();
    // The locks and the runtime root go first, so a run that made one would show.
    for lock in ["owner.lock", "auth.lock", "auth.gate", "prune.lock"] {
        let _ = std::fs::remove_file(roots.state.path.join(lock));
    }
    let _ = std::fs::remove_dir_all(&roots.runtime.path);
    let before = state_tree(&roots);
    let refused = with_the_flag(&roots, &b, true).unwrap_err();
    assert!(
        refused.contains("Run it again without --replace-unfinished")
            && refused.ends_with("Nothing was changed."),
        "{refused}"
    );
    assert_eq!(state_tree(&roots), before);
    assert!(!roots.runtime.path.exists());
}

/// Under the mark of a restore of another archive, each word that sends the operator to finish
/// that restore names the flag too: the start, a backup, a restore of another archive, and the
/// advice of the mark itself. Break: drop the flag from the words of the start.
#[test]
fn every_word_under_a_mark_names_the_flag() {
    let (dir, roots, a, b) = two_archives();
    cut_at(&roots, &a, &Cut::Files);
    let mark = std::fs::read_to_string(state::backup::unfinished_path(&roots.state.path)).unwrap();
    assert!(
        mark.lines()
            .last()
            .unwrap()
            .contains("--replace-unfinished"),
        "{mark}"
    );
    let start = crate::claim_state(&roots).unwrap_err().to_string();
    assert!(start.contains("--replace-unfinished"), "{start}");
    let refused = backup(
        &roots,
        Some(dir.path().join("c.tar.gz")),
        true,
        None,
        "0.1.0",
    )
    .unwrap_err();
    assert!(refused.contains("--replace-unfinished"), "{refused}");
    let (ran, _) = restored(&roots, &b, true);
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("a restore of another archive started here")
            && refused.contains("--replace-unfinished"),
        "{refused}"
    );
    // The flag goes on where those words send the operator.
    with_the_flag(&roots, &b, true).unwrap();
    assert!(!state::backup::unfinished(&roots.state.path));
}

/// The words of a thaw that the journal here does not hold, by the run: a first run starts first
/// or takes an archive of another revision; a run that replaces a restore takes an archive of
/// another revision with the flag, never a start, since no start runs under the mark; a run again
/// names the flag; a run again in a state root of the layout of a build before the state file gives
/// the empty state root. Break: choose the words by the mark alone, which gives a run that replaces
/// a restore the words of a run again.
#[test]
fn the_words_of_a_thaw_follow_the_run_and_the_layout() {
    use config::UnheldThaw;
    let zone = zone::ZoneId::new("lab").unwrap();
    let here = tempfile::tempdir().unwrap();
    std::fs::write(here.path().join(state::STATE_FILE), b"").unwrap();
    let (appended, never) = (UnheldThaw::Appended(1), UnheldThaw::Never);
    let words = |run: Run, start: &UnheldThaw, root: &Path| {
        crate::cli::restore_witness::thaw_refusal(&zone, 3, start, run, root)
    };
    assert!(words(Run::First, &appended, here.path()).contains("Start the server first"));
    assert!(words(Run::First, &never, here.path()).contains("Restore an archive of a revision"));
    let left = UnheldThaw::Left(String::from("no start appends it"));
    for start in [&never, &appended, &left] {
        let takeover = words(Run::Takeover, start, here.path());
        assert!(
            takeover.contains("an archive whose active revision does not need that thaw")
                && takeover.contains("with --replace-unfinished")
                && !takeover.contains("Start the server")
                && takeover.contains("--state-dir <that directory>")
                && takeover.contains("Nothing was replaced"),
            "{takeover}"
        );
    }
    let again = words(Run::Again, &never, here.path());
    assert!(
        again.contains("tadoru restore <archive> --replace-unfinished")
            && again.contains("an archive whose active revision does not need that thaw"),
        "{again}"
    );
    let older = tempfile::tempdir().unwrap();
    std::fs::write(
        older.path().join(state::older_build::CONTROL),
        b"an older store",
    )
    .unwrap();
    let again = words(Run::Again, &never, older.path());
    assert!(
        again.contains("--state-dir <that directory>") && !again.contains("--replace-unfinished,"),
        "{again}"
    );
}

/// The refusals of a restore whose ways out need a start or a command that refuses under a mark,
/// as a run under a mark says them, built from the real errors: the frozen journals, the witness
/// past its limit, a row of the witness past its bound, and a damaged part of the query log that a
/// start would salvage. No line names a start, the next start, a reset of the serial witness or a
/// statement of the freeze, and each names a way that is open: another archive with the flag, the
/// thaw with the server stopped where it helps, or a separate empty state root. A first run keeps
/// the words of the error. Break: the words of a node with no mark under a mark.
#[test]
fn every_refusal_under_a_mark_names_only_an_open_way() {
    use crate::cli::restore_takeover::{
        frozen_under_a_mark, state_file_under_a_mark, witness_under_a_mark,
    };
    let zone = zone::ZoneId::new("home-arpa").unwrap();
    let serial = |value: u32| dns_proto::Serial::new(value);
    let frozen = [
        config::FrozenPastRestore::PastReach {
            zone: zone.clone(),
            apex: String::from("home.arpa."),
            head: serial(1),
            serial: serial(3),
            damaged: false,
        },
        config::FrozenPastRestore::PastReach {
            zone: zone.clone(),
            apex: String::from("home.arpa."),
            head: serial(1),
            serial: serial(3),
            damaged: true,
        },
        config::FrozenPastRestore::Unread {
            zone: zone.clone(),
            apex: String::from("home.arpa."),
            why: String::from("a frame that does not read"),
        },
    ];
    let witness = [
        config::WitnessRestoreError::Merge(state::StoreError::WitnessFull { rows: 9, limit: 8 }),
        config::WitnessRestoreError::Merge(state::StoreError::WitnessPastBound {
            apex: String::from("home.arpa."),
            wire: b"\x04home\x04arpa\x00".to_vec(),
            first: 1,
            serial: 3,
        }),
    ];
    let damaged = state::state_file::StateFileError::KeptQueryLogDamaged {
        path: PathBuf::from("/state/state.sqlite"),
        problem: String::from("a page that does not read"),
        salvaged: true,
    };
    // With no mark, each of them names a way that refuses under one, which is why the words differ.
    for error in &witness {
        let text = error.to_string();
        assert!(text.contains("tadoru zone witness reset"), "{text}");
    }
    assert!(
        damaged.to_string().contains("Start the server once"),
        "{damaged}"
    );
    let mut lines: Vec<String> = frozen
        .iter()
        .map(|refusal| frozen_under_a_mark(refusal, None))
        .collect();
    lines.extend(
        witness
            .iter()
            .map(|error| witness_under_a_mark(error).unwrap()),
    );
    lines.push(state_file_under_a_mark(&damaged).unwrap());
    for line in &lines {
        let lower = line.to_lowercase();
        for closed in [
            "start the server",
            "next start",
            "witness reset",
            "settle-freeze",
        ] {
            assert!(!lower.contains(closed), "{line}");
        }
        assert!(
            line.contains("--replace-unfinished") || line.contains("--state-dir"),
            "{line}"
        );
    }
    assert!(
        lines[0].contains("tadoru zone thaw home-arpa"),
        "{}",
        lines[0]
    );
    // Under a mark, the refusals of the run end as they did, with "Nothing was replaced".
    let run = crate::cli::restore_lines::unread_refusal_under(&damaged, Run::Takeover);
    assert!(!run.contains("Start the server once"), "{run}");
    assert_eq!(
        crate::cli::restore_lines::unread_refusal_under(&damaged, Run::First),
        crate::cli::restore_lines::unread_refusal(&damaged)
    );
}

/// Only one function writes a line of a preview that says a refusal of the run with --yes, so the
/// report of a run sees each one, and no preview that said one asks for that run. Each other line
/// of code that writes "with --yes, " is listed: the helper itself, the line of a stale staging
/// folder, and the lines of a PKCS #12 file that the run takes, none of them a refusal. Break: a
/// refusal that writes the words by hand.
#[test]
fn one_function_writes_each_refusal_of_a_preview() {
    let cli = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/cli");
    let mut found = Vec::new();
    for entry in std::fs::read_dir(&cli).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "rs") {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let text = std::fs::read_to_string(&path).unwrap();
            for line in text.lines() {
                let code = line.trim_start();
                if !code.starts_with("//") && code.contains("with --yes, ") {
                    found.push(format!("{name}: {code}"));
                }
            }
        }
    }
    found.sort();
    let listed = [
        "restore.rs: \"with --yes, the restore removes {}, a staging folder that a restore which \\",
        "restore_lines.rs: format!(\"{REFUSES}with --yes, {words}\")",
        "restore_pkcs12.rs: .map(|line| format!(\"with --yes, {line}\"))",
    ];
    assert_eq!(found, listed, "{found:#?}");
}
