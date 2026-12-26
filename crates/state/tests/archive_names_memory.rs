//! The memory of the check of the names of an archive, by the heap profiler of `dhat`, which
//! replaces the global allocator of this test binary. One test alone, so no other test of this
//! binary allocates while it counts.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::ops::ControlFlow;
use std::path::PathBuf;

use state::backup::names;
use state::backup::{Entry, Manifest};
use tadoru_core::{Revision, UnixSeconds};

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// The blocks made and the peak of the live bytes above the start while `run` runs, by the heap
/// profiler of `dhat` in its testing mode, which counts the blocks made after it starts.
fn counted<T>(run: impl FnOnce() -> T) -> (T, u64, usize) {
    let profiler = dhat::Profiler::builder().testing().build();
    let answer = run();
    let stats = dhat::HeapStats::get();
    drop(profiler);
    (answer, stats.total_blocks, stats.max_bytes)
}

/// How many times the test counts the blocks of a check that makes none. One check takes far longer
/// than the harness needs, so its blocks fall into the first count at most.
const ROUNDS: usize = 3;

/// [`counted`] of the run with the fewest blocks. The profiler counts every thread, and the main
/// thread of the harness makes a few blocks just after it starts the test, then waits. Such a block
/// can only add to a count, and a block of `run` is in every count.
fn least<T>(run: impl Fn() -> T) -> (T, u64, usize) {
    (0..ROUNDS)
        .map(|_| counted(&run))
        .min_by_key(|(_, blocks, _)| *blocks)
        .unwrap()
}

/// A manifest of revision 1 with an entry at each path, each a secret where it lies in `secrets/`.
fn manifest_of(paths: Vec<String>) -> Manifest {
    Manifest {
        version: String::from("0.9.0"),
        revision: Revision::new(1),
        created: UnixSeconds::new(0),
        encryption: None,
        entries: paths
            .into_iter()
            .map(|path| Entry {
                encrypted: path.starts_with("secrets/"),
                path: PathBuf::from(path),
                bytes: 1,
                blake3: String::new(),
            })
            .collect(),
        telemetry_copied_at: None,
        node: None,
    }
}

/// A path of `parts` parts under `top`, each part a short name, ending in `last`.
fn deep(top: &str, parts: usize, last: &str) -> String {
    let mut path = String::from(top);
    for _ in 0..parts.saturating_sub(2) {
        path.push_str("/d");
    }
    path.push('/');
    path.push_str(last);
    path
}

/// The checks of each entry copy no path: they make no call of the allocator over 10,000 valid
/// ASCII paths of 400 short parts outside `generations/`, and the peak over two paths of 4,000
/// parts stays within 4 KiB, a database among them, and a side file in another case is refused.
/// A copy of one such path passes that bound alone. The fold takes 4 bytes for each entry and its stack: over 100,000 entries of one part
/// and two paths of 4,000 parts that differ in case at the last part only, its peak stays within
/// 4 bytes for each entry and 4 KiB, and it finds the clash. The fold over the pairs that a caller
/// holds, as the backup holds its walk list, takes the same bound. Breaks: a fold that stores the
/// prefixes of the paths, a stable sort with its buffer, a check that folds a whole path into a
/// string, and a `side_file` that copies each part.
#[test]
fn the_check_of_the_names_copies_no_path() {
    let short = manifest_of(
        (0..10_000)
            .map(|at| deep("secrets", 400, &format!("k{at}")))
            .collect(),
    );
    let (checked, calls, _) = least(|| names::entries_checked(&short));
    checked.unwrap();
    assert_eq!(calls, 0, "the checks of the entries allocated");

    let long = manifest_of(vec![
        deep("secrets", 4_000, "a"),
        deep("secrets", 4_000, "keys.sqlite"),
    ]);
    let (checked, calls, peak) = least(|| names::entries_checked(&long));
    checked.unwrap();
    assert_eq!(calls, 0, "the checks of the deep entries allocated");
    assert!(
        peak <= 4 * 1024,
        "the checks of the entries held {peak} bytes"
    );
    // The check of a side file in any case reads the part that it copies no more.
    let side = manifest_of(vec![deep("secrets", 4_000, "keys.SQLITE-Wal")]);
    let refused = names::entries_checked(&side).expect_err("a side file");
    assert!(refused.to_string().contains("side file"), "{refused}");

    let mut paths: Vec<String> = (0..100_000).map(|at| format!("n{at}")).collect();
    paths.push(deep("zones", 4_000, "a.md"));
    paths.push(deep("zones", 4_000, "A.md"));
    let manifest = manifest_of(paths);
    let entries = manifest.entries.len();
    let ((), _, peak) = counted(|| {
        let mut found = 0;
        names::fold(
            &manifest.entries,
            |entry| entry.path.as_path(),
            |clash| {
                assert_eq!(clash.kind, names::Kind::CaseFiles);
                found += 1;
                ControlFlow::Continue(())
            },
        );
        assert_eq!(found, 1);
    });
    assert!(
        peak <= 4 * entries + 4 * 1024,
        "the fold held {peak} bytes for {entries} entries"
    );

    let pairs: Vec<(PathBuf, PathBuf)> = manifest
        .entries
        .iter()
        .map(|entry| (entry.path.clone(), PathBuf::new()))
        .collect();
    let ((), _, peak) = counted(|| {
        let mut found = 0;
        names::fold(
            &pairs,
            |(relative, _)| relative.as_path(),
            |_| {
                found += 1;
                ControlFlow::Continue(())
            },
        );
        assert_eq!(found, 1);
    });
    assert!(
        peak <= 4 * entries + 4 * 1024,
        "the fold of pairs held {peak} bytes for {entries} entries"
    );
}
