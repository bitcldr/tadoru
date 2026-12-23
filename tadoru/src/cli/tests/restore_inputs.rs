//! The archive and the passphrase file of a restore: a run refuses one that is a file of a root
//! before it changes anything, and it reads both through the files that it opened at its start.

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::{RESTORE_RUNS_AT, restore, restore_reporting};
use std::os::unix::fs::PermissionsExt as _;

/// A server with blocking turned off at its revision 2, an archive of it, and the passphrase file
/// that seals the archive, both beside the roots.
fn archived() -> (tempfile::TempDir, Roots, PathBuf, PathBuf) {
    let (dir, roots) = adopted();
    blocking_revision(&ConfigManager::open(&roots).unwrap(), "off", false, 200);
    let (archive, passphrase) = (dir.path().join("a.tar.gz"), dir.path().join("passphrase"));
    std::fs::write(&passphrase, "the first passphrase\n").unwrap();
    let output = Some(archive.clone());
    backup(&roots, output, false, Some(&passphrase), "0.1.0").unwrap();
    (dir, roots, archive, passphrase)
}

/// An archive in a staging folder that a restore which stopped left in the state root refuses the
/// preview and the run, before the sweep of such folders, and the archive stays. Break: look for the
/// inputs after the stage, and the run removes the archive before it refuses.
#[test]
fn an_archive_in_a_stale_stage_refuses_before_the_sweep() {
    let (_dir, roots, archive, passphrase) = archived();
    let stale = roots.state.path.join(".restore-stage-0123456789abcdef");
    std::fs::create_dir(&stale).unwrap();
    let inside = stale.join("a.tar.gz");
    std::fs::copy(&archive, &inside).unwrap();
    let bytes = std::fs::read(&inside).unwrap();
    for yes in [false, true] {
        let mut report = Vec::new();
        let refused = restore_reporting(
            &roots,
            &inside,
            Some(&passphrase),
            yes,
            "0.1.0",
            &mut report,
        )
        .expect_err("the archive is in the state root");
        assert!(
            refused.starts_with("this restore is refused: the archive ")
                && refused.contains(&format!(
                    "{} of the state root",
                    inside.canonicalize().unwrap().display()
                ))
                && refused.ends_with(
                    "Copy it to a directory outside both roots, and run this again with the copy. \
                     Nothing was changed."
                ),
            "{refused}"
        );
        assert_eq!(String::from_utf8(report).unwrap(), "", "a step ran");
        assert_eq!(std::fs::read(&inside).unwrap(), bytes, "--yes {yes}");
    }
    // The control: a copy outside both roots restores, and its sweep takes the folder.
    restore(&roots, &archive, Some(&passphrase), true, "0.1.0").unwrap();
    assert!(!stale.exists());
}

/// A passphrase file in the config root refuses before the restore makes a state root that is not
/// there. The control: the same file beside the roots restores into it. Break: look for the inputs
/// after the roots are made.
#[test]
fn a_passphrase_file_in_the_config_root_refuses_before_a_root_is_made() {
    let (_dir, roots, archive, passphrase) = archived();
    let inside = roots.config.path.join("passphrase");
    std::fs::copy(&passphrase, &inside).unwrap();
    std::fs::remove_dir_all(&roots.state.path).unwrap();
    let refused = restore(&roots, &archive, Some(&inside), true, "0.1.0")
        .expect_err("the passphrase file is in the config root");
    assert!(
        refused.starts_with("this restore is refused: the passphrase file ")
            && refused.contains(" of the config root, "),
        "{refused}"
    );
    assert!(!refused.contains("the first passphrase"), "{refused}");
    assert!(!roots.state.path.exists(), "the state root was made");
    assert!(inside.exists());
    std::fs::remove_file(&inside).unwrap();
    restore(&roots, &archive, Some(&passphrase), true, "0.1.0").unwrap();
    assert!(roots.state.path.exists());
}

/// Another archive and another passphrase file take the two paths after the restore opened them. The
/// restore goes on with the ones that it opened, and puts back their revision. Breaks: open the body
/// of the archive by its path, and its files do not match; read the head by its path, and the
/// passphrase does not match; read the passphrase by its path, and the same.
#[test]
fn a_restore_reads_the_archive_and_the_passphrase_that_it_opened() {
    let (dir, roots, archive, passphrase) = archived();
    blocking_revision(&ConfigManager::open(&roots).unwrap(), "on", true, 300);
    let (other, other_passphrase) = (dir.path().join("b.tar.gz"), dir.path().join("other"));
    std::fs::write(&other_passphrase, "the second passphrase\n").unwrap();
    let output = Some(other.clone());
    backup(&roots, output, false, Some(&other_passphrase), "0.1.0").unwrap();
    assert_eq!(held(&roots, "blocking.toml").unwrap(), "enabled = true\n");
    let swapped = std::rc::Rc::new(std::cell::Cell::new(false));
    let run: Box<dyn FnMut()> = {
        let swapped = std::rc::Rc::clone(&swapped);
        let (archive, passphrase) = (archive.clone(), passphrase.clone());
        Box::new(move || {
            std::fs::rename(&other, &archive).unwrap();
            std::fs::rename(&other_passphrase, &passphrase).unwrap();
            swapped.set(true);
        })
    };
    RESTORE_RUNS_AT.with(|at| *at.borrow_mut() = Some(("after the claim", run)));
    let restored = restore(&roots, &archive, Some(&passphrase), true, "0.1.0");
    RESTORE_RUNS_AT.with(|at| *at.borrow_mut() = None);
    assert!(restored.is_ok(), "{restored:?}");
    assert!(swapped.get(), "the paths were not swapped");
    assert_eq!(held(&roots, "blocking.toml").unwrap(), "enabled = false\n");
}

/// What `run` gives on a thread of its own, within a minute.
fn in_time<T: Send + 'static>(run: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(run()));
    let answer = answer.recv_timeout(std::time::Duration::from_secs(60));
    assert!(answer.is_ok(), "the run does not end");
    answer.unwrap()
}

/// The archive lies in a stale staging folder of mode 0300, where the restore opens it by its name
/// and the search cannot list it. The folder opens after the search. The sweep stops before the
/// archive, names it and the stale folder that went first, and the archive reads by its name. Breaks:
/// remove an input like any other entry; go on with the restore past it.
#[test]
fn the_sweep_stops_at_an_archive_in_a_folder_that_opens_late() {
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root opens every directory");
        return;
    }
    let (_dir, roots, archive, passphrase) = archived();
    let state = roots.state.path.canonicalize().unwrap();
    let [first, second] = ["0", "1"].map(|name| state.join(format!(".restore-stage-{name}")));
    for folder in [&first, &second] {
        std::fs::create_dir(folder).unwrap();
        std::fs::write(folder.join("file"), b"stale").unwrap();
    }
    let inside = second.join("a.tar.gz");
    std::fs::rename(&archive, &inside).unwrap();
    let bytes = std::fs::read(&inside).unwrap();
    let mode = |mode| std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(&second, mode(0o300)).unwrap();
    let run: Box<dyn FnMut()> = {
        let second = second.clone();
        Box::new(move || std::fs::set_permissions(&second, mode(0o700)).unwrap())
    };
    RESTORE_RUNS_AT.with(|at| *at.borrow_mut() = Some(("after the claim", run)));
    let mut report = Vec::new();
    let ran = restore_reporting(
        &roots,
        &inside,
        Some(&passphrase),
        true,
        "0.1.0",
        &mut report,
    );
    RESTORE_RUNS_AT.with(|at| *at.borrow_mut() = None);
    assert_eq!(
        std::fs::read(&inside).ok(),
        Some(bytes),
        "the archive: {ran:?}"
    );
    assert!(ran.is_err(), "the restore went on past its archive");
    let refused = ran.unwrap_err();
    assert!(
        refused.contains(&format!(
            "the archive {0} is now the file {0} of the state root, so the restore stops and the \
             file stays",
            inside.display()
        )) && refused.contains(&format!("folders removed {}", first.display()))
            && refused.ends_with("before it stopped. This run replaced nothing")
            && !refused.contains("Nothing was changed"),
        "{refused}"
    );
    let report = String::from_utf8(report).unwrap();
    assert!(report.contains("warning: ") && report.contains(".restore-stage-1 does not open"));
    assert!(!first.exists());
}

/// A probe that stays is named, and the refusal says that nothing else changed. The control, any
/// other refusal of the setup, says that nothing changed. Break: one ending for both.
#[cfg(debug_assertions)]
#[test]
fn a_refusal_that_leaves_a_probe_does_not_say_that_nothing_changed() {
    use state::backup::{Unsupported, set_setup_for_tests};
    let (_dir, roots, archive, passphrase) = archived();
    let root = roots.state.path.clone();
    for (unsupported, end) in [
        (
            Unsupported::ProbeStays(vec![String::from("/s/.tadoru-probe-1 (EPERM)")]),
            "Remove it by hand. Nothing else was changed.",
        ),
        (
            Unsupported::Overlap {
                state: root.clone(),
                config: root,
            },
            "volumes that tell case apart. Nothing was changed.",
        ),
    ] {
        let words = unsupported.to_string();
        set_setup_for_tests(Err(unsupported));
        let refused = restore(&roots, &archive, Some(&passphrase), true, "0.1.0").unwrap_err();
        assert!(
            refused.contains(&words) && refused.ends_with(end),
            "{refused}"
        );
    }
}

/// A restore takes its passphrase from a named pipe, once. Break: read the passphrase twice.
#[test]
fn a_restore_takes_its_passphrase_from_a_pipe() {
    let (dir, roots, archive, passphrase) = archived();
    let pipe = dir.path().join("pipe");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    let writer = {
        let pipe = pipe.clone();
        std::thread::spawn(move || std::fs::write(pipe, std::fs::read(passphrase).unwrap()))
    };
    let restored = in_time(move || restore(&roots, &archive, Some(&pipe), true, "0.1.0"));
    assert!(restored.is_ok(), "{restored:?}");
    in_time(move || writer.join().unwrap()).unwrap();
}

/// A directory of a root that this user may not open gets a warning with its path, and the preview
/// goes on. Break: drop the line.
#[test]
fn a_directory_that_does_not_open_gets_a_warning() {
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root opens every directory");
        return;
    }
    let (_dir, roots, archive, passphrase) = archived();
    let shut = roots.config.path.canonicalize().unwrap().join("lost+found");
    std::fs::create_dir(&shut).unwrap();
    let mode = |mode| std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(mode));
    mode(0o000).unwrap();
    let mut report = Vec::new();
    let previewed = restore_reporting(
        &roots,
        &archive,
        Some(&passphrase),
        false,
        "0.1.0",
        &mut report,
    );
    mode(0o700).unwrap();
    previewed.unwrap();
    let report = String::from_utf8(report).unwrap();
    let line = format!(
        "warning: {} does not open for this user, so the restore did not look for its archive or \
         its passphrase file there.",
        shut.display()
    );
    assert_eq!(report.matches(&line).count(), 1, "{report}");
}
