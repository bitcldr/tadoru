//! The memory of the reader of the mark of a restore, by the heap profiler of `dhat`, which replaces
//! the global allocator of this test binary. One test alone, so no other test of this binary
//! allocates while it counts.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use state::backup::{Mark, PinnedRoot, unfinished_path};

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// The most bytes of a mark that the reader takes: 8 MiB for the sealed line, the base64 of a kept
/// list of 32 MiB, and 64 KiB for the rest. A smaller bound in the reader refuses these marks as too
/// long, which holds the same peak.
const MARK_MOST_BYTES: usize = 8 * 1024 * 1024 + 44_739_244 + 64 * 1024;

/// The peak of the live bytes above the start while `run` runs, by the heap profiler of `dhat` in
/// its testing mode.
fn peak_of<T>(run: impl FnOnce() -> T) -> (T, usize) {
    let profiler = dhat::Profiler::builder().testing().build();
    let answer = run();
    let stats = dhat::HeapStats::get();
    drop(profiler);
    (answer, stats.max_bytes)
}

/// The refusal of the mark `text` in a fresh state root, and the peak of its read.
fn read_of(text: &[u8]) -> (String, usize) {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::write(unfinished_path(&state), text).unwrap();
    let pinned = PinnedRoot::open(&state).unwrap();
    let (read, peak) = peak_of(|| Mark::read(&pinned).map(|_| ()));
    (read.unwrap_err().to_string(), peak)
}

/// A damaged mark of the fourth form takes no memory past twice its size while it refuses: one just
/// under the bound of the reader that is mostly line breaks, and one whose sealed line names more
/// files than a manifest can hold. Breaks: collect the lines of the mark before their count, which
/// takes 16 bytes for each line break; parse the sealed line with no bound on its names, which
/// takes 24 bytes for each name.
#[test]
fn a_damaged_mark_takes_no_memory_past_its_size() {
    let head = format!("tadoru-restore-mark-4 {}\n", "a".repeat(64));
    let mut breaks = head.clone().into_bytes();
    breaks.resize(MARK_MOST_BYTES - 1, b'\n');
    let (refused, peak) = read_of(&breaks);
    assert!(refused.contains("does not read"), "{refused}");
    assert!(
        peak <= 2 * breaks.len() + 1024 * 1024,
        "the reader held {peak} bytes for a mark of {} bytes",
        breaks.len()
    );

    let names = (8 * 1024 * 1024 - 16) / 3;
    let sealed = format!("sealed: [{}]", vec!["\"\""; names].join(","));
    let rest = "node witness: unknown\nkept list: given up\narchive: absent\nA restore of a \
                started and did not finish.\nRun it again.\n";
    let many = format!("{head}{sealed}\n{rest}").into_bytes();
    let (refused, peak) = read_of(&many);
    assert!(refused.contains("sealed files does not read"), "{refused}");
    assert!(
        peak <= 2 * many.len() + 1024 * 1024,
        "the reader held {peak} bytes for a mark of {} bytes",
        many.len()
    );
}
