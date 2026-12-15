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
//! The kernel keeps three counts of the resident pages of a process (anonymous, file and shared
//! memory), each a total plus a part on each CPU. A CPU adds its part to the total only when the
//! part reaches a batch: the larger of 32 and twice the online CPUs, in pages, so 64 pages
//! (256 KiB) on a host of 32 CPUs with pages of 4 KiB. The peak that `VmHWM` reports is kept by
//! the reset and by each unmap from the totals alone. A step frees what it held before the peak is
//! read, so the peak can miss what each CPU still holds back. `VmRSS` reads the exact sum on the
//! Linux 6.12 of the build host, and the totals alone on a kernel without that change. A child
//! that the scheduler moved over many CPUs missed a batch on each: a control that held 32 MiB read
//! 2 MiB low on a busy host beside a full test run.
//!
//! So the child runs on one CPU for its whole life: the parent holds its own thread to the CPU
//! that it runs on while it starts the child, which keeps that hold, and so does each thread of
//! it. Its measure then misses less than one batch of each count at each read ([`missed`]). The
//! child sees that one CPU alone, so `available_parallelism` gives 1 there. The parent passes its own count in
//! [`CPUS`] for a step that sizes its work by the machine ([`parent_cpus`]).
//!
//! Each child prints whether it runs on one CPU alone (`HELD 1` or `HELD 0`) beside its peak. A
//! child that is not held although the parent held it fails the case. Where the parent cannot hold
//! its thread, the child runs on any CPU and the case goes on: its numbers decide it, and the
//! message of a control that fails says that the child ran free ([`note`]). A control is not
//! judged where the measure of this host can miss more than a quarter of what it holds
//! ([`control_reaches`]): the case then says why and passes as skipped.
//!
//! One file for the memory tests of two crates. The tests of `zone` hold it in `tests/support`.
//! `config` includes it by its path, from the tests of its library and from its `tests/memory.rs`.
//! That follows the direction of the dependency, because `config` depends on `zone` and `zone`
//! never on `config`. So the file names nothing of any crate.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The step a child runs, and the directory it runs it in.
pub(crate) const STEP: &str = "TADORU_MEMORY_STEP";
pub(crate) const DIRECTORY: &str = "TADORU_MEMORY_DIRECTORY";
/// The parallelism that the parent of a child had, which the child, held to one CPU, cannot see.
pub(crate) const CPUS: &str = "TADORU_MEMORY_CPUS";

/// The line of `/proc/self/status` that starts with `name`, or why it cannot be read.
fn status_line(name: &str) -> Result<String, String> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|error| format!("/proc/self/status cannot be read: {error}"))?;
    status
        .lines()
        .find(|line| line.starts_with(name))
        .map(str::to_string)
        .ok_or_else(|| format!("/proc/self/status has no {name}"))
}

/// One field of `/proc/self/status`, in bytes, or why it cannot be read.
pub(crate) fn status_field(name: &str) -> Result<u64, String> {
    let line = status_line(name)?;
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

/// The least that [`missed`] allows. CI once read a control 68 KiB low.
pub(crate) const MISSED: u64 = 1024 * 1024;

/// How far the measure can read below what a step holds, on this host, for a child held to one
/// CPU ([`on_one_cpu`]): less than one batch of each of the three counts at each of the two reads,
/// the peak and, on a kernel whose `VmRSS` reads the totals, the start. At least [`MISSED`]. With
/// pages of 4 KiB that is 1.5 MiB on 32 CPUs and 3 MiB on 64. Pages of 64 KiB make each batch 16
/// times larger. A control passes when it reaches what it holds, less this.
pub(crate) fn missed() -> u64 {
    const COUNTS: u64 = 3;
    const READS: u64 = 2;
    let batch = (2 * online_cpus()).max(32);
    (READS * COUNTS * (batch - 1) * page_size()).max(MISSED)
}

/// The online CPUs, from which the kernel sizes its batch, or the parallelism of this process
/// where the list cannot be read.
fn online_cpus() -> u64 {
    let listed = std::fs::read_to_string("/sys/devices/system/cpu/online").ok();
    let count = listed.and_then(|list| {
        list.trim().split(',').try_fold(0_u64, |sum, range| {
            let (first, last) = range.split_once('-').unwrap_or((range, range));
            let (first, last): (u64, u64) = (first.parse().ok()?, last.parse().ok()?);
            Some(sum + last.checked_sub(first)? + 1)
        })
    });
    count
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |cpus| cpus.get() as u64))
}

/// The size of a page of memory.
fn page_size() -> u64 {
    rustix::param::page_size() as u64
}

/// Whether a control that held `held` bytes and raised the peak by `control` reaches them, less
/// what the measure misses ([`missed`]). `None`, after the reason, where the measure can miss
/// more than a quarter of `held` ([`measure_fits`]), because a control that saw that little would
/// pass.
pub(crate) fn control_reaches(control: u64, held: u64) -> Option<bool> {
    measure_fits(held).then(|| control + missed() >= held)
}

/// Whether the measure of this host misses at most a quarter of `held`, the bytes of a step.
/// Where it can miss more, it says why, and the case passes as skipped.
pub(crate) fn measure_fits(held: u64) -> bool {
    let missed = missed();
    let fits = missed <= held / 4;
    if !fits {
        eprintln!(
            "skipped, because the measure can miss {missed} bytes on this host, more than a \
             quarter of the {held} bytes of the step"
        );
    }
    fits
}

/// The mark that a child prints beside its numbers: `HELD 1 END` where `/proc/self/status`
/// allows it one CPU alone, and `HELD 0 END` otherwise.
pub(crate) fn held_mark() -> String {
    let one = status_line("Cpus_allowed_list:").is_ok_and(|line| {
        let list = line.trim_start_matches("Cpus_allowed_list:").trim();
        list.parse::<u32>().is_ok()
    });
    format!("HELD {} END", u8::from(one))
}

thread_local! {
    /// What the last child of this thread says of its hold, for the message of a control.
    static NOTE: RefCell<String> = const { RefCell::new(String::new()) };
}

/// Read the mark of [`held_mark`] that the child of `step` printed. `refused` is why the parent
/// could not hold its thread when it started the child, if it could not. A child that is not held
/// although the parent held it fails here. A child that ran on any CPU, because the hold was
/// refused, leaves a note for [`note`] and on the standard error.
pub(crate) fn read_held(stdout: &str, step: &str, refused: Option<&str>) {
    let mark = between(stdout, "HELD ");
    let note = match (mark.as_deref(), refused) {
        (Some("1"), _) => String::new(),
        (Some("0"), None) => panic!("the child of {step} is not held to one CPU: {stdout}"),
        (Some("0"), Some(why)) => {
            let note = format!("; the child of {step} ran on any CPU, because {why}");
            eprintln!("note{note}");
            note
        }
        _ => panic!("no mark of the hold from the child of {step}: {stdout}"),
    };
    NOTE.with(|cell| *cell.borrow_mut() = note);
}

/// The note of the last child of this thread that ran on any CPU, empty where it was held. A
/// control puts it at the end of its message.
pub(crate) fn note() -> String {
    NOTE.with(|cell| cell.borrow().clone())
}

/// The text between `mark` and the next ` END` in `stdout`.
fn between(stdout: &str, mark: &str) -> Option<String> {
    let (_, after) = stdout.split_once(mark)?;
    let (inside, _) = after.split_once(" END")?;
    Some(inside.to_string())
}

/// What a child prints, for the parent to read: the mark of its hold, then its peak or why it
/// has none.
pub(crate) fn report(measured: Result<u64, String>) {
    println!("{}", held_mark());
    match measured {
        Ok(peak) => println!("PEAK {peak} END"),
        Err(why) => println!("SKIP {why} END"),
    }
}

/// Start `test` again in a fresh child process, for `step` in `directory`, and read the peak it
/// reports. `None` where the child could not measure, after saying why. The child runs on the CPU
/// that this thread runs on at the start, and reads the parallelism of this process in [`CPUS`].
pub(crate) fn in_a_child(test: &str, step: &str, directory: &Path) -> Option<u64> {
    let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(STEP, step)
        .env(DIRECTORY, directory)
        .env(CPUS, cpus.to_string())
        // A fixed threshold, which glibc reads from the environment, rather than the one it
        // raises as blocks are freed. The step then gets no freed block back unseen.
        .env("MALLOC_MMAP_THRESHOLD_", "131072")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let (child, refused) = on_one_cpu(|| command.spawn().unwrap());
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "the child of {step} failed: {stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    if let Some(why) = between(&stdout, "SKIP ") {
        eprintln!("skipped, because {why}");
        return None;
    }
    read_held(&stdout, step, refused.as_deref());
    let peak = between(&stdout, "PEAK ")
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| panic!("no peak from the child of {step}: {stdout}"));
    eprintln!("{step}: the peak rose by {peak} bytes");
    Some(peak)
}

/// Run `start` with this thread held to the CPU that it runs on now, then free the thread again.
/// A process that `start` starts keeps the hold, and so does each thread of it. Where the thread
/// cannot be held, `start` runs free, and the reason comes back beside its result for
/// [`read_held`].
#[cfg(target_os = "linux")]
pub(crate) fn on_one_cpu<T>(start: impl FnOnce() -> T) -> (T, Option<String>) {
    use rustix::thread::{CpuSet, sched_getaffinity, sched_getcpu, sched_setaffinity};
    let before = match sched_getaffinity(None) {
        Ok(before) => before,
        Err(error) => return (start(), Some(format!("this thread has no mask: {error}"))),
    };
    let mut one = CpuSet::new();
    one.set(sched_getcpu());
    if let Err(error) = sched_setaffinity(None, &one) {
        return (start(), Some(format!("the hold is refused: {error}")));
    }
    let started = start();
    sched_setaffinity(None, &before).unwrap();
    (started, None)
}

/// Elsewhere there is no `/proc/self/status`, so each step skips anyway.
#[cfg(not(target_os = "linux"))]
pub(crate) fn on_one_cpu<T>(start: impl FnOnce() -> T) -> (T, Option<String>) {
    (start(), Some(String::from("this system has no hold")))
}

/// The parallelism of the parent of this child, from [`CPUS`]. A child held to one CPU sees one.
// Only a step that sizes its work by the machine reads it, and most files that take this one have
// none.
#[allow(dead_code)]
pub(crate) fn parent_cpus() -> Option<usize> {
    std::env::var(CPUS).ok()?.parse().ok()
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
