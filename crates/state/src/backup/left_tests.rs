//! What a restore leaves at a path, held to a real [`put_in_place`]: fixed cases of each rule, the
//! way without the passphrase under a mark, and a seeded property test over random trees.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use super::*;
use crate::backup::inside;
use crate::backup::tests::{a_server, placed as put_placed};
use crate::backup::{PinnedRoot, mark_unfinished, stage, write};

/// What stands at `path` now: the bytes and the mode of a file, or `None`.
fn file_at(path: &Path) -> Option<(Vec<u8>, u32)> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    metadata.is_file().then(|| {
        (
            std::fs::read(path).unwrap(),
            metadata.permissions().mode() & 0o7777,
        )
    })
}

/// Hold `left` against the tree after the real restore: a placed file holds the staged bytes
/// `staged` at the mode `mode`, a removed one is gone, and one that stays holds `before`.
fn agrees(
    relative: &Path,
    left: &Left,
    staged: &Option<Vec<u8>>,
    before: &Option<(Vec<u8>, u32)>,
    after: &Option<(Vec<u8>, u32)>,
    mode: u32,
) {
    match left {
        Left::Placed { mode: placed, .. } => {
            assert_eq!(*placed, mode, "{relative:?}: the mode of the probe");
            assert_eq!(
                after.as_ref(),
                staged.as_ref().map(|bytes| (bytes.clone(), mode)).as_ref(),
                "{relative:?} was not placed as said"
            );
        }
        Left::Removed => assert_eq!(after, &None, "{relative:?} stayed"),
        Left::Stays => assert_eq!(after, before, "{relative:?} changed"),
        Left::Unknown(_) => {}
    }
}

/// The mode that the restore gives a placed file at `relative`, written out here rather than read
/// from `placed_mode`.
fn literal_mode(relative: &Path) -> u32 {
    let first = relative.components().next().unwrap().as_os_str();
    let secret = ["secrets", "pki", "cluster", "telemetry"]
        .iter()
        .any(|name| first == *name);
    let database = relative
        .extension()
        .is_some_and(|extension| extension == "sqlite");
    match secret || database {
        true => 0o600,
        false => 0o640,
    }
}

/// Fixed cases against a real restore with the passphrase, whose archive carries `secrets/` and no
/// `pki/`. Each case states its answer, and the tree after the restore agrees with it. Then the
/// same archive without the passphrase leaves its secret sealed, and its file stays. Breaks: (a)
/// drop the test of `left_in_archive` in `placed`, and the sealed key is `Placed`; (b) drop the
/// test of an owned directory in `left_at`, and the file the archive lacks stays; (c) drop the
/// rule of the side effects, and `generations/1/server.toml` is `Placed`; (d) put the rule of
/// `Removed` before the rule of the kind, and the link and the directory in `secrets/tsig` are
/// `Removed`.
#[test]
fn left_at_says_what_a_real_restore_leaves() {
    let (dir, what) = a_server();
    let root = what.state_root.clone();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    std::fs::write(root.join("secrets/tsig/key"), "a newer key").unwrap();
    std::fs::write(root.join("secrets/tsig/other"), "a key the archive lacks").unwrap();
    std::fs::create_dir_all(root.join("secrets/tsig/dir")).unwrap();
    std::os::unix::fs::symlink("key", root.join("secrets/tsig/link")).unwrap();
    std::os::unix::fs::symlink("/", root.join("secrets/away")).unwrap();
    std::fs::create_dir_all(root.join("pki")).unwrap();
    std::fs::write(root.join("pki/server.p12"), "a bundle").unwrap();

    let cases: [(&str, Left); 14] = [
        (
            "secrets/tsig/key",
            Left::Placed {
                staged: PathBuf::new(),
                mode: 0o600,
            },
        ),
        ("secrets/tsig/other", Left::Removed),
        ("secrets/tsig/gone", Left::Removed),
        ("secrets/tsig/dir", Left::Unknown(Why::NotAFile)),
        ("secrets/tsig/link", Left::Unknown(Why::NotAFile)),
        ("secrets/away/x", Left::Unknown(Why::NotAFile)),
        ("pki/server.p12", Left::Stays),
        ("zones/x.p12", Left::Stays),
        ("generations/1/server.toml", Left::Unknown(Why::SideEffect)),
        ("overwritten/x.p12", Left::Unknown(Why::SideEffect)),
        ("server.p12", Left::Unknown(Why::SideEffect)),
        (".restore-stage-1/x", Left::Unknown(Why::SideEffect)),
        ("pki/server.restoring", Left::Unknown(Why::SideEffect)),
        ("pki/a.sqlite-WAL", Left::Unknown(Why::SideEffect)),
    ];
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let pinned = PinnedRoot::open(&root).unwrap();
    let mut seen = Vec::new();
    for (relative, expected) in &cases {
        let relative = Path::new(relative);
        let left = left_at(&staged, &pinned, relative);
        match (&left, expected) {
            (Left::Placed { staged: at, mode }, Left::Placed { mode: wanted, .. }) => {
                assert_eq!(mode, wanted, "{relative:?}");
                assert_eq!(*at, staged.directory.path().join(inside(relative)));
            }
            _ => assert_eq!(&left, expected, "{relative:?}"),
        }
        let staged_bytes = match &left {
            Left::Placed { staged, .. } => Some(std::fs::read(staged).unwrap()),
            _ => None,
        };
        seen.push((relative, left, staged_bytes, file_at(&root.join(relative))));
    }
    put_placed(&staged, &root).unwrap();
    for (relative, left, staged_bytes, before) in &seen {
        let after = file_at(&root.join(relative));
        agrees(
            relative,
            left,
            staged_bytes,
            before,
            &after,
            literal_mode(relative),
        );
    }

    std::fs::write(root.join("secrets/tsig/key"), "a newer key").unwrap();
    let sealed = stage(&archive, "0.1.0", None).unwrap();
    let key = Path::new("secrets/tsig/key");
    assert_eq!(left_at(&sealed, &pinned, key), Left::Stays);
    put_placed(&sealed, &root).unwrap();
    assert_eq!(std::fs::read(root.join(key)).unwrap(), b"a newer key");
}

/// The way without the passphrase: open where no mark stands, open under the mark of a run that
/// left every secret sealed, and closed under the mark of a run that opened them. Break: give true
/// always, and the last case passes.
#[test]
fn the_passphrase_can_be_left_out_only_where_the_mark_allows_it() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let staged = stage(&archive, "0.1.0", None).unwrap();
    let pinned = PinnedRoot::open(&what.state_root).unwrap();
    assert!(passphrase_can_be_left_out(&pinned, &staged.manifest));
    let mark = |sealed: &[PathBuf]| {
        mark_unfinished(
            &pinned,
            Path::new("backup.tar.gz"),
            &staged.manifest,
            sealed,
            crate::NodeMark::Known(None),
        )
        .unwrap();
    };
    mark(&staged.sealed);
    assert!(!staged.sealed.is_empty());
    assert!(passphrase_can_be_left_out(&pinned, &staged.manifest));
    mark(&[]);
    assert!(!passphrase_can_be_left_out(&pinned, &staged.manifest));
}

/// SplitMix64, so the trees of the property test are the same at each run.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        let at = usize::try_from(self.next() % from.len() as u64).unwrap();
        from[at]
    }
}

/// The directories and the names that the random trees draw from, under and outside the
/// directories that a restore owns.
const DIRECTORIES: [&str; 8] = [
    "generations/1",
    "secrets/tsig",
    "secrets/node",
    "pki",
    "pki/inner",
    "cluster",
    "zones",
    "misc",
];
const NAMES: [&str; 5] = ["a.p12", "b.crt", "c", "d.sqlite", "e.toml"];

/// Up to `count` random files below `root`, with random bytes.
fn random_files(draws: &mut Draws, root: &Path, count: u64) -> BTreeSet<PathBuf> {
    let mut made = BTreeSet::new();
    for _ in 0..count {
        let relative = Path::new(draws.pick(&DIRECTORIES)).join(draws.pick(&NAMES));
        std::fs::create_dir_all(root.join(relative.parent().unwrap())).unwrap();
        std::fs::write(root.join(&relative), draws.next().to_le_bytes()).unwrap();
        made.insert(relative);
    }
    made
}

/// The seed of the random trees.
const SEED: u64 = 0x5eed_21a0;

impl Draws {
    /// The numbers of [`SEED`] after the first `count` of them.
    fn after(count: u64) -> Self {
        Self(SEED.wrapping_add(count.wrapping_mul(0x9e37_79b9_7f4a_7c15)))
    }
}

/// The cases `cases` of the 24, which take the numbers of the seed from the number `from` up to the
/// number `to`. They meet `kinds` of the four rules.
fn agrees_over(cases: std::ops::Range<usize>, (from, to): (u64, u64), kinds: usize) {
    let mut draws = Draws::after(from);
    let mut met = std::collections::HashSet::new();
    for case in cases {
        let (dir, mut what) = a_server();
        let root = what.state_root.clone();
        let count = 1 + draws.next() % 6;
        let mut paths = random_files(&mut draws, &root, count);
        let opened = case % 2 == 0;
        if !opened {
            what.passphrase = None;
            std::fs::remove_dir_all(root.join("secrets")).unwrap();
            for directory in ["pki", "cluster"] {
                let _ = std::fs::remove_dir_all(root.join(directory));
            }
            paths.retain(|path| root.join(path).exists());
        }
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        for path in paths.clone() {
            if draws.next().is_multiple_of(3) {
                std::fs::remove_file(root.join(&path)).unwrap();
            }
        }
        let count = draws.next() % 6;
        paths.extend(random_files(&mut draws, &root, count));
        paths.insert(PathBuf::from("secrets/tsig/key"));

        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        let pinned = PinnedRoot::open(&root).unwrap();
        let mut seen = BTreeMap::new();
        for relative in &paths {
            let left = left_at(&staged, &pinned, relative);
            let staged_bytes = match &left {
                Left::Placed { staged, .. } => Some(std::fs::read(staged).unwrap()),
                _ => None,
            };
            seen.insert(
                relative.clone(),
                (left, staged_bytes, file_at(&root.join(relative))),
            );
        }
        drop(pinned);
        put_placed(&staged, &root).unwrap();
        for (relative, (left, staged_bytes, before)) in &seen {
            let after = file_at(&root.join(relative));
            agrees(
                relative,
                left,
                staged_bytes,
                before,
                &after,
                literal_mode(relative),
            );
            met.insert(std::mem::discriminant(left));
        }
    }
    assert_eq!(
        draws.0,
        Draws::after(to).0,
        "the next cases start at another number"
    );
    // The rules are `Placed`, `Removed`, `Stays` and `Unknown`.
    assert_eq!(met.len(), kinds, "the trees met another number of rules");
}

/// 24 seeded cases: a server with random files, an archive of it with and without the passphrase,
/// then random files changed, added and removed on the node. For every path of either tree,
/// `left_at` agrees with the tree after a real restore. The mode of a placed file is a literal of
/// the test. Breaks: (a) as (b) of the fixed cases; (b) `placed_mode` gives 0640 under
/// `secrets/`, in the writer and in the probe both, and the literal mode differs.
mod left_at_agrees_with_a_real_restore_over_random_trees {
    macro_rules! groups {
        ($($test:ident: $cases:expr, $numbers:expr, $kinds:literal;)*) => {
            $(
                #[test]
                fn $test() {
                    super::agrees_over($cases, $numbers, $kinds);
                }
            )*

            const GROUPS: &[(std::ops::Range<usize>, (u64, u64), usize)] =
                &[$(($cases, $numbers, $kinds)),*];
        };
    }

    groups! {
        from_case_0: 0..6, (0, 119), 4;
        from_case_6: 6..12, (119, 247), 4;
        from_case_12: 12..18, (247, 377), 4;
        from_case_18: 18..24, (377, 469), 3;
    }

    /// The groups run each case once, on the numbers that one run of all of them takes. Breaks: a
    /// case left out, and a group that starts at another number.
    #[test]
    fn the_groups_follow_each_other() {
        let mut at = (0, 0);
        for (cases, (from, to), _) in GROUPS {
            assert_eq!((cases.start, *from), at);
            at = (cases.end, *to);
        }
        assert_eq!(at.0, 24);
        // So no rule goes untried.
        assert!(GROUPS.iter().any(|(.., kinds)| *kinds == 4));
    }
}
