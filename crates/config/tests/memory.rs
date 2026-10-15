//! How much memory a reader of a whole generation holds at once.
//!
//! A generation can hold `MAX_TOTAL_BYTES`, so a reader that keeps a copy of the set it does not
//! need doubles what the server holds. Review found four: the check of a generation kept every
//! file to compare the names, an adoption kept its set while its command read another, the check
//! of an unchanged command copied the running set to compare it, and a read of one running file
//! read the whole generation for it.
//!
//! What is measured is how far one step raises the resident memory of a process: the peak
//! (`VmHWM` in `/proc/self/status`) after the step, less the resident memory (`VmRSS`) before it,
//! with the peak reset just before the step (`5` written to `/proc/self/clear_refs`). Each step
//! runs in a fresh child process, which this test binary starts again with an environment variable
//! naming the step. A fresh process has no freed memory to reuse, which would hide part of a set.
//!
//! Each case has a control: a step that holds one set, or two, of the same files, measured the same
//! way. The control has to reach what it holds, so a measure that cannot see a held set fails the
//! test rather than passing it. Linux only, because `/proc` is, and a process that cannot read or
//! reset its own numbers skips with the reason.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

use config::generation::FileSet;
use config::{ConfigGeneration, ConfigManager, Decided, Generations, Ownership, Roots};
use config::{Scope, Source};

/// The step a child runs, and the directory it runs it in.
const STEP: &str = "TADORU_MEMORY_STEP";
const DIRECTORY: &str = "TADORU_MEMORY_DIRECTORY";

/// Files of 4 MiB, eight of them: a set of 32 MiB, which a reader that holds it whole shows at
/// once, and a reader of one file at a time does not.
const FILE_BYTES: usize = 4 * 1024 * 1024;
const FILES: usize = 8;
const SET_BYTES: u64 = (FILE_BYTES * FILES) as u64;

/// One field of `/proc/self/status`, in bytes, or why it cannot be read.
fn status_field(name: &str) -> Result<u64, String> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|error| format!("/proc/self/status cannot be read: {error}"))?;
    let line = status
        .lines()
        .find(|line| line.starts_with(name))
        .ok_or_else(|| format!("/proc/self/status has no {name}"))?;
    let kib: u64 = line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| format!("{line:?} holds no number"))?;
    Ok(kib * 1024)
}

/// Run `step` and say how far it raised the resident memory of this process, or why that cannot
/// be measured here.
fn peak_of(step: impl FnOnce()) -> Result<u64, String> {
    std::fs::write("/proc/self/clear_refs", "5")
        .map_err(|error| format!("/proc/self/clear_refs cannot be written: {error}"))?;
    let before = status_field("VmRSS:")?;
    step();
    let peak = status_field("VmHWM:")?;
    Ok(peak.saturating_sub(before))
}

/// What a child prints, for the parent to read.
fn report(measured: Result<u64, String>) {
    match measured {
        Ok(peak) => println!("PEAK {peak} END"),
        Err(why) => println!("SKIP {why} END"),
    }
}

/// Start `test` again in a fresh child process, for `step` in `directory`, and read the peak it
/// reports. `None` where the child could not measure, after saying why.
fn in_a_child(test: &str, step: &str, directory: &Path) -> Option<u64> {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(STEP, step)
        .env(DIRECTORY, directory)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "the child of {step} failed: {stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let between = |mark: &str| {
        let (_, after) = stdout.split_once(mark)?;
        let (inside, _) = after.split_once(" END")?;
        Some(inside.to_string())
    };
    if let Some(why) = between("SKIP ") {
        eprintln!("skipped, because {why}");
        return None;
    }
    let peak = between("PEAK ")
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| panic!("no peak from the child of {step}: {stdout}"));
    eprintln!("{step}: the peak rose by {peak} bytes");
    Some(peak)
}

/// The step this process is a child for, with its directory, when it is one.
fn child_step() -> Option<(String, PathBuf)> {
    let step = std::env::var(STEP).ok()?;
    Some((step, PathBuf::from(std::env::var(DIRECTORY).unwrap())))
}

/// The controls, which any case's child can run: hold one set of `directory`, or two.
fn control(step: &str, directory: &Path) -> bool {
    match step {
        "one set" => report(peak_of(|| {
            let held = config::command::read_set(directory).unwrap();
            assert!(held.len() >= FILES);
        })),
        "two sets" => report(peak_of(|| {
            let first = config::command::read_set(directory).unwrap();
            let second = config::command::read_set(directory).unwrap();
            assert!(first.len() + second.len() >= 2 * FILES);
        })),
        _ => return false,
    }
    true
}

/// The roots of a test under `directory`.
fn roots_in(directory: &Path) -> Roots {
    let decided = |name: &str| Decided {
        path: directory.join(name),
        source: Source::Flag,
    };
    Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    }
}

/// Whether this process can measure itself. Where it cannot, the test says why and passes as
/// skipped: a sandbox without `/proc`, or one that refuses the reset, is not a defect of the code.
fn can_measure() -> bool {
    match peak_of(|| ()) {
        Ok(_) => true,
        Err(why) => {
            eprintln!("skipped, because {why}");
            false
        }
    }
}

/// The check of a generation holds one file at a time, not the generation whole. It walked the
/// directory with the reader of a whole set to compare the names, which held every file. Measured
/// on Linux, for a set of 32 MiB: about 10 MiB now, 38 MiB with the reader of a whole set, and the
/// control that holds one set reaches the set.
#[test]
fn the_check_of_a_generation_holds_one_file_at_a_time() {
    const TEST: &str = "the_check_of_a_generation_holds_one_file_at_a_time";
    if let Some((step, directory)) = child_step() {
        let generation_directory = directory.join("state/generations/1");
        if control(&step, &generation_directory) {
            return;
        }
        assert_eq!(step, "verify");
        let generation =
            ConfigGeneration::from_bytes(&std::fs::read(directory.join("generation")).unwrap())
                .unwrap();
        let store = Generations::new(&directory.join("state"));
        report(peak_of(|| store.verify(&generation).unwrap()));
        return;
    }
    if !can_measure() {
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let store = Generations::new(&dir.path().join("state"));
    store.prepare(Ownership::Owner).unwrap();
    let mut set = FileSet::new();
    for at in 0..FILES {
        let contents = vec![b'#'; FILE_BYTES];
        set.insert(
            PathBuf::from(format!("notes/fill-{at}.md")),
            (contents, Scope::Shared),
        );
    }
    let staged = store.stage(1, None, &set, Vec::new()).unwrap();
    let generation = staged.generation().clone();
    assert_eq!(store.activate(staged).unwrap(), 1);
    drop(set);
    std::fs::write(
        dir.path().join("generation"),
        generation.to_bytes().unwrap(),
    )
    .unwrap();

    let Some(control) = in_a_child(TEST, "one set", dir.path()) else {
        return;
    };
    assert!(
        control >= SET_BYTES,
        "holding one set of {SET_BYTES} bytes raised the peak by {control}, so the measure \
         does not see a held set"
    );
    let Some(peak) = in_a_child(TEST, "verify", dir.path()) else {
        return;
    };
    assert!(
        peak < SET_BYTES * 3 / 4,
        "the check held {peak} bytes at once, for a generation of {SET_BYTES}"
    );
}

/// An adoption holds one set at a time. It kept the set it hashed for its identifier while its
/// command read the config root again, so it held the configuration twice. Measured on Linux, for
/// a set of 32 MiB: about 48 MiB now, 84 MiB with the set kept, and the control that holds two
/// sets reaches the two.
#[test]
fn an_adoption_holds_one_set_at_a_time() {
    const TEST: &str = "an_adoption_holds_one_set_at_a_time";
    if let Some((step, directory)) = child_step() {
        if control(&step, &roots_in(&directory).config.path) {
            return;
        }
        assert_eq!(step, "adopt");
        let manager = ConfigManager::open(&roots_in(&directory)).unwrap();
        report(peak_of(|| {
            manager.adopt(100).unwrap().expect("it was adopted");
        }));
        return;
    }
    if !can_measure() {
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    config::prepare(&roots).unwrap();
    // Opened once here, so the record of the first boot is written before the child, and the
    // child's open reads no set.
    drop(ConfigManager::open(&roots).unwrap());
    let notes = roots.config.path.join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    let contents = vec![b'#'; FILE_BYTES];
    for at in 0..FILES {
        std::fs::write(notes.join(format!("fill-{at}.md")), &contents).unwrap();
    }

    let Some(control) = in_a_child(TEST, "two sets", dir.path()) else {
        return;
    };
    assert!(
        control >= SET_BYTES * 2,
        "holding two sets of {SET_BYTES} bytes raised the peak by {control}, so the measure \
         does not see them"
    );
    let Some(peak) = in_a_child(TEST, "adopt", dir.path()) else {
        return;
    };
    assert!(
        peak < SET_BYTES * 2,
        "the adoption held {peak} bytes at once, for a configuration of {SET_BYTES}"
    );
}

/// A command that changes nothing holds the files it names, not the running set. The check that
/// answers "already running" read the whole set and copied it, so it held the configuration twice
/// for every command, before the command did anything. Measured on Linux, for a set of 32 MiB:
/// about 13 MiB now, 73 MiB with the whole set read and copied, and the control that holds two
/// sets reaches the two.
#[test]
fn an_unchanged_command_holds_the_files_it_names() {
    const TEST: &str = "an_unchanged_command_holds_the_files_it_names";
    if let Some((step, directory)) = child_step() {
        if control(&step, &roots_in(&directory).config.path) {
            return;
        }
        assert_eq!(step, "unchanged");
        let manager = ConfigManager::open(&roots_in(&directory)).unwrap();
        let command = config::Command {
            id: config::CommandId::new("unchanged").unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            revision: None,
            payload: config::Payload::ReplaceFile {
                path: PathBuf::from("notes/fill-0.md"),
                content: "#".repeat(FILE_BYTES),
            },
        };
        report(peak_of(|| {
            let answer = manager.submit_if_changed(command, 200);
            assert!(
                matches!(answer, Err(config::CommandError::AlreadyApplied(_))),
                "{answer:?}"
            );
        }));
        return;
    }
    if !can_measure() {
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    config::prepare(&roots).unwrap();
    let notes = roots.config.path.join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    let contents = vec![b'#'; FILE_BYTES];
    for at in 0..FILES {
        std::fs::write(notes.join(format!("fill-{at}.md")), &contents).unwrap();
    }
    ConfigManager::open(&roots)
        .unwrap()
        .adopt(100)
        .unwrap()
        .expect("it was adopted");

    let Some(control) = in_a_child(TEST, "two sets", dir.path()) else {
        return;
    };
    assert!(
        control >= SET_BYTES * 2,
        "holding two sets of {SET_BYTES} bytes raised the peak by {control}, so the measure \
         does not see them"
    );
    let Some(peak) = in_a_child(TEST, "unchanged", dir.path()) else {
        return;
    };
    assert!(
        peak < SET_BYTES,
        "the check held {peak} bytes at once, for a configuration of {SET_BYTES}"
    );
}

/// A read of one running file holds that file, not the generation. The text read of the API and
/// the offline edit read the whole generation for one file. Measured on Linux, for a set of
/// 32 MiB: nothing past the file now, 33 MiB with the whole set read, and the control that holds
/// one set reaches it.
#[test]
fn a_read_of_one_file_holds_that_file() {
    const TEST: &str = "a_read_of_one_file_holds_that_file";
    if let Some((step, directory)) = child_step() {
        if control(&step, &directory.join("state/generations/1")) {
            return;
        }
        assert_eq!(step, "one file");
        let manager = ConfigManager::open(&roots_in(&directory)).unwrap();
        report(peak_of(|| {
            let read = manager.file_of(1, Path::new("server.toml")).unwrap();
            assert!(read.is_some());
        }));
        return;
    }
    if !can_measure() {
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    config::prepare(&roots).unwrap();
    let notes = roots.config.path.join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    let contents = vec![b'#'; FILE_BYTES];
    for at in 0..FILES {
        std::fs::write(notes.join(format!("fill-{at}.md")), &contents).unwrap();
    }
    let revision = ConfigManager::open(&roots)
        .unwrap()
        .adopt(100)
        .unwrap()
        .expect("it was adopted");
    assert_eq!(revision, 1);

    let Some(control) = in_a_child(TEST, "one set", dir.path()) else {
        return;
    };
    assert!(
        control >= SET_BYTES,
        "holding one set of {SET_BYTES} bytes raised the peak by {control}, so the measure \
         does not see a held set"
    );
    let Some(peak) = in_a_child(TEST, "one file", dir.path()) else {
        return;
    };
    assert!(
        peak < SET_BYTES / 2,
        "the read of one file held {peak} bytes at once, for a generation of {SET_BYTES}"
    );
}
