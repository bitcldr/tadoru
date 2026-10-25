//! How far one step raises the resident memory of a process, for a test that a reader holds
//! no more than it should.
//!
//! What is measured is the peak (`VmHWM` in `/proc/self/status`) after the step, less the
//! resident memory (`VmRSS`) before it, with the peak reset just before the step (`5` written to
//! `/proc/self/clear_refs`). Each step runs in a fresh child process, which the test binary starts
//! again with an environment variable naming the step. A fresh process has no freed memory to
//! reuse, which would hide part of what the step holds. The child's allocator also hands every
//! block of 128 KiB or more back to the system when it is freed (`MALLOC_MMAP_THRESHOLD_`), so a
//! child that builds what it needs before the step, as the case of an update does, does not keep
//! that memory resident for the step to reuse. Each case has a control, a step that
//! holds what the case must not, measured the same way, so a measure that cannot see it fails
//! the case rather than passing it. A process that cannot read or reset its own numbers skips
//! with the reason.
//!
//! One file for the memory tests of two crates. The tests of `zone` hold it in `tests/support`.
//! `config` includes it by its path, from the tests of its library and from its `tests/memory.rs`.
//! That follows the direction of the dependency, because `config` depends on `zone` and `zone`
//! never on `config`. So the file names nothing of any crate.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

/// The step a child runs, and the directory it runs it in.
pub(crate) const STEP: &str = "TADORU_MEMORY_STEP";
pub(crate) const DIRECTORY: &str = "TADORU_MEMORY_DIRECTORY";

/// One field of `/proc/self/status`, in bytes, or why it cannot be read.
pub(crate) fn status_field(name: &str) -> Result<u64, String> {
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
pub(crate) fn peak_of(step: impl FnOnce()) -> Result<u64, String> {
    std::fs::write("/proc/self/clear_refs", "5")
        .map_err(|error| format!("/proc/self/clear_refs cannot be written: {error}"))?;
    let before = status_field("VmRSS:")?;
    step();
    let peak = status_field("VmHWM:")?;
    Ok(peak.saturating_sub(before))
}

/// How far the measure can read below what a step holds. The kernel adds the pages that a step
/// touches to the resident count in batches, so `VmHWM` can trail them by a few hundred KiB. CI
/// once read a control 68 KiB low. A control passes when it reaches what it holds, less this.
pub(crate) const MISSED: u64 = 1024 * 1024;

/// What a child prints, for the parent to read.
pub(crate) fn report(measured: Result<u64, String>) {
    match measured {
        Ok(peak) => println!("PEAK {peak} END"),
        Err(why) => println!("SKIP {why} END"),
    }
}

/// Start `test` again in a fresh child process, for `step` in `directory`, and read the peak it
/// reports. `None` where the child could not measure, after saying why.
pub(crate) fn in_a_child(test: &str, step: &str, directory: &Path) -> Option<u64> {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(STEP, step)
        .env(DIRECTORY, directory)
        // A fixed threshold, which glibc reads from the environment, rather than the one it
        // raises as blocks are freed. The step then gets no freed block back unseen.
        .env("MALLOC_MMAP_THRESHOLD_", "131072")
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
pub(crate) fn child_step() -> Option<(String, PathBuf)> {
    let step = std::env::var(STEP).ok()?;
    Some((step, PathBuf::from(std::env::var(DIRECTORY).unwrap())))
}

/// Whether this process can measure itself. Where it cannot, the test says why and passes as
/// skipped: a sandbox without `/proc`, or one that refuses the reset, is not a defect of the code.
pub(crate) fn can_measure() -> bool {
    match peak_of(|| ()) {
        Ok(_) => true,
        Err(why) => {
            eprintln!("skipped, because {why}");
            false
        }
    }
}
