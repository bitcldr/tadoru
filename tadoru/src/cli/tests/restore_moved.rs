//! Tests of the watch of the state root by a restore: a state root that moved away and back at any
//! point of the run gives no success, the words say which mark stands and which run comes next, and
//! that run ends well.

use super::archive_moved::{copied, put_back, put_in};
use super::restore_accounts::role_of_alice;
use super::restore_tree::{Cut, a_node_after_its_backup, cut_at, restored};
use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::hooks::{self, at_step, set};
use crate::cli::restore::{RESTORE_STOPS_AT, restore_taking_over};

/// The sentence of a move that is over.
const MOVED: &str = "was moved while this ran";

/// Which run of a restore meets the move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    First,
    Again,
    Takeover,
}

/// A node that waits for a run of a kind.
struct Node {
    dir: tempfile::TempDir,
    roots: Roots,
    kind: Kind,
    /// The archive of the run.
    archive: PathBuf,
}

impl Node {
    fn new(kind: Kind) -> Self {
        let (dir, roots, a) = a_node_after_its_backup();
        let archive = match kind {
            Kind::First => a,
            Kind::Again => {
                cut_at(&roots, &a, &Cut::Files);
                a
            }
            Kind::Takeover => {
                let b = dir.path().join("b.tar.gz");
                backup(&roots, Some(b.clone()), true, None, "0.1.0").unwrap();
                cut_at(&roots, &a, &Cut::Files);
                b
            }
        };
        Self {
            dir,
            roots,
            kind,
            archive,
        }
    }

    fn root(&self) -> PathBuf {
        self.roots.state.path.clone()
    }

    fn run(&self) -> Result<(), String> {
        match self.kind {
            Kind::Takeover => {
                restore_taking_over(&self.roots, &self.archive, None, true, &mut Vec::new())
            }
            _ => restored(&self.roots, &self.archive, true).0,
        }
    }

    /// A move of the state root away and back, with an empty directory in its place.
    fn away_and_back(&self) -> impl FnOnce() + 'static {
        let (root, other) = (self.root(), self.dir.path().join("empty"));
        std::fs::create_dir(&other).unwrap();
        move || {
            put_in(&root, &other);
            put_back(&root, &other);
        }
    }

    /// The fingerprint that the mark names, if one stands.
    fn mark(&self) -> Option<String> {
        let pinned = state::backup::PinnedRoot::open(&self.roots.state.path).unwrap();
        state::backup::unfinished_fingerprint(&pinned)
    }

    fn ours(&self) -> String {
        state::backup::fingerprint(&state::backup::manifest_of(&self.archive).unwrap())
    }

    /// `refused` says the move once, and what the marks and the flag do where this run stands
    /// before its own mark or, with `marked`, after it. Then the run that the words name ends well.
    fn says_the_way_on(&self, refused: &str, marked: bool) {
        let case = format!("{:?}, marked {marked}: {refused}", self.kind);
        let root = self.root().canonicalize().unwrap();
        let says = |words: &str| assert_eq!(refused.matches(words).count(), 1, "{words}: {case}");
        says(MOVED);
        says(&format!(
            "Make sure that the right directory is at {}, and run",
            root.display()
        ));
        assert!(
            refused.matches("Nothing was replaced").count() <= 1,
            "{case}"
        );
        assert!(!refused.contains("Put the directory"), "{case}");
        let own = self.mark().as_ref() == Some(&self.ours());
        match (self.kind, marked) {
            (Kind::First, false) => {
                assert_eq!(self.mark(), None, "{case}");
                assert!(refused.ends_with("and run this again"), "{case}");
            }
            (Kind::Takeover, false) => {
                assert!(self.mark().is_some() && !own, "{case}");
                says("of another archive stays");
                assert!(
                    refused.ends_with("and run this again, with --replace-unfinished"),
                    "{case}"
                );
            }
            (Kind::Takeover, true) => {
                assert!(own, "{case}");
                says("The mark of this restore stays.");
                assert!(
                    refused.ends_with("the same archive again, without --replace-unfinished"),
                    "{case}"
                );
            }
            (Kind::Again, _) | (Kind::First, true) => {
                assert!(own, "{case}");
                says("mark of this restore stays");
            }
        }
        let next = match refused.contains("with --replace-unfinished") {
            true => restore_taking_over(&self.roots, &self.archive, None, true, &mut Vec::new()),
            false => restored(&self.roots, &self.archive, true).0,
        };
        next.unwrap_or_else(|error| panic!("{case}\nthe next run: {error}"));
        assert_eq!(self.mark(), None, "{case}");
        drop(crate::claim_state(&self.roots).unwrap());
    }
}

/// Where a move comes, and the words that only the look right after it gives.
type Point = (&'static str, bool, &'static str);

/// The points of a run past its first check of the setup. Each look but the first of the setup has
/// one.
const POINTS: [Point; 6] = [
    (
        "the lock of the prune",
        false,
        "putting a restore in place: ",
    ),
    (
        "before the mark",
        false,
        "this restore is refused before its mark: ",
    ),
    ("before the files", true, "putting a restore in place: "),
    ("a file", true, "putting a restore in place: "),
    (
        "before the publication",
        true,
        "the files are restored and the state file is not yet: ",
    ),
    (
        "after the sync of the pointer",
        true,
        "this restore does not finish: ",
    ),
];

/// The move of [`POINTS`] at each point, in a run of `kind`.
fn a_move_at_each_point(kind: Kind) {
    for (point, marked, words) in POINTS {
        let node = Node::new(kind);
        let segment = PathBuf::from("telemetry/log/2026/12/11/001.seg");
        let moves = node.away_and_back();
        match point {
            "the lock of the prune" => set(&hooks::BEFORE_THE_PRUNE_LOCK, moves),
            "a file" => {
                let mut moves = Some(moves);
                let run = move || {
                    if let Some(moves) = moves.take() {
                        moves();
                    }
                };
                state::backup::stops::run_before_rename(Some((segment.clone(), Box::new(run))));
            }
            step => at_step(step, moves),
        }
        let config = node.root().join("telemetry/log/2026/12/11/001.seg");
        // Only the run places this file, so it says how far the run came.
        let _ = std::fs::remove_file(&config);
        let ran = node.run();
        state::backup::stops::run_before_rename(None);
        let refused = ran.expect_err(point);
        assert!(refused.starts_with(words), "{kind:?}, {point}: {refused}");
        assert_eq!(
            config.exists(),
            marked && point != "before the files",
            "{kind:?}, {point}: {refused}"
        );
        node.says_the_way_on(&refused, marked);
    }
}

/// A state root that moved away and back stops a first run at the next look, whatever the point.
/// Breaks: each look taken out in turn, and then the next one gives other words, or none does and
/// the run says success.
#[test]
fn a_move_at_each_point_stops_a_first_run() {
    a_move_at_each_point(Kind::First);
}

/// The same for a run again of the archive of the mark. Break: the words of a first run.
#[test]
fn a_move_at_each_point_stops_a_run_again() {
    a_move_at_each_point(Kind::Again);
}

/// The same for a run that replaces the restore of another archive: it names the flag before its
/// own mark, and says to leave it out after it. Break: the flag in the words after the mark.
#[test]
fn a_move_at_each_point_stops_a_takeover() {
    a_move_at_each_point(Kind::Takeover);
}

/// The watch begins before the run takes its locks, and for a takeover before it reads the mark:
/// the first check of the setup finds the move. A state root that the restore makes has its watch
/// before the claim too. Break: begin the watch once the roots are made.
#[test]
fn a_move_before_the_claim_stops_each_run() {
    for kind in [Kind::First, Kind::Again, Kind::Takeover] {
        let node = Node::new(kind);
        let moves = node.away_and_back();
        at_step("after the watch", moves);
        let refused = node.run().expect_err("a move");
        assert!(refused.contains(MOVED), "{kind:?}: {refused}");
        assert!(
            refused.contains("Nothing was replaced") || refused.contains("Nothing was changed"),
            "{kind:?}: {refused}"
        );
        match kind {
            // The open of the watched root finds it, before the run reads the mark.
            Kind::Takeover => assert!(refused.contains("Nothing was changed"), "{refused}"),
            _ => assert!(
                refused.contains("A mark of a restore that stands"),
                "{refused}"
            ),
        }
        node.run()
            .unwrap_or_else(|error| panic!("{kind:?}: {error}"));
        assert_eq!(node.mark(), None);
    }
    let node = Node::new(Kind::First);
    std::fs::remove_dir_all(node.root()).unwrap();
    at_step("after the claim", node.away_and_back());
    let refused = node.run().expect_err("a move of a root that the run made");
    assert!(refused.contains(MOVED), "{refused}");
    node.run().unwrap();
}

/// Another directory stands at the path around the finish of a publication, and it holds the marker
/// of a restore of this archive with the same selection. The finish acts there and answers that
/// every other file is in place, which is false in the state root. The run stops, says what the
/// finish did, and the files are not placed. The run again places them. Break: no look after the
/// finish, and the run goes on past the files.
#[test]
fn the_marker_of_another_directory_skips_no_file() {
    let node = Node::new(Kind::Again);
    let root = node.root();
    let segment = root.join("telemetry/log/2026/12/11/001.seg");
    let other = node.dir.path().join("other");
    copied(&root, &other);
    let mut there = node.roots.clone();
    there.state.path = other.clone();
    cut_at(&there, &node.archive, &Cut::Publication);
    assert!(other.join(state::publish::MARKER).exists());
    std::fs::remove_file(&segment).unwrap();
    set(&hooks::BEFORE_THE_FINISH, {
        let (root, other) = (root.clone(), other.clone());
        move || put_in(&root, &other)
    });
    set(&hooks::AFTER_THE_FINISH, {
        let (root, other) = (root.clone(), other.clone());
        move || put_back(&root, &other)
    });
    let refused = node.run().unwrap_err();
    assert!(
        refused
            .contains("This run finished, in the state root or in a directory that took its place"),
        "{refused}"
    );
    assert!(!other.join(state::publish::MARKER).exists());
    assert!(!segment.exists());
    node.says_the_way_on(&refused, false);
    assert!(segment.exists());
}

/// A takeover that finishes the publication of the restore that it replaces, with a move around
/// that finish: it says that it finished it, that nothing of its archive was placed, and to run it
/// again with the flag. Break: no look after that finish.
#[test]
fn a_move_around_the_finish_of_a_takeover_says_what_it_finished() {
    let (dir, roots, a) = a_node_after_its_backup();
    let b = dir.path().join("b.tar.gz");
    backup(&roots, Some(b.clone()), true, None, "0.1.0").unwrap();
    cut_at(&roots, &a, &Cut::Publication);
    let node = Node {
        dir,
        roots,
        kind: Kind::Takeover,
        archive: b,
    };
    set(&hooks::AFTER_THE_FINISH, node.away_and_back());
    let refused = node.run().unwrap_err();
    assert!(
        refused.contains("This run finished, in the state root or in a directory")
            && refused.contains("Nothing of this archive was placed")
            && !refused.contains("Nothing was replaced"),
        "{refused}"
    );
    node.says_the_way_on(&refused, false);
}

/// A step that fails after a move says the move beside its own reason, with the way on. The same
/// failure with no move says nothing of one. Break: the error of the step passed on as it is.
#[test]
fn a_failure_of_a_restore_after_a_move_says_the_move_too() {
    for (step, marked) in [("after the finish", false), ("after the manager", true)] {
        let kind = Kind::Takeover;
        for moved in [true, false] {
            let node = Node::new(kind);
            if moved {
                at_step(step, node.away_and_back());
            }
            RESTORE_STOPS_AT.with(|at| at.set(Some(step)));
            let refused = node.run().unwrap_err();
            RESTORE_STOPS_AT.with(|at| at.set(None));
            assert!(
                refused.starts_with(&format!("a test stopped the restore {step}")),
                "{refused}"
            );
            match moved {
                true => {
                    assert!(refused.contains("Also, the state root"), "{refused}");
                    node.says_the_way_on(&refused, marked);
                }
                false => assert_eq!(refused, format!("a test stopped the restore {step}")),
            }
        }
    }
}

/// A link above the state root that names another directory once the restore runs leads it nowhere:
/// every step goes by the path that the watch resolved. Break: the given roots passed on in place
/// of the real ones.
#[test]
fn a_link_above_the_state_root_is_followed_once_by_a_restore() {
    let mut node = Node::new(Kind::First);
    let real = node.dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::rename(node.root(), real.join("state")).unwrap();
    let empty = node.dir.path().join("empty");
    std::fs::create_dir_all(empty.join("state")).unwrap();
    let link = node.dir.path().join("current");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    node.roots.state.path = link.join("state");
    at_step("after the watch", {
        let empty = empty.clone();
        move || {
            std::fs::remove_file(&link).unwrap();
            std::os::unix::fs::symlink(&empty, &link).unwrap();
        }
    });
    node.run().unwrap();
    let left = std::fs::read_dir(empty.join("state")).unwrap();
    assert_eq!(left.count(), 0, "the restore worked in the other directory");
    assert!(real.join("state").join(state::STATE_FILE).exists());
}

/// A directory above the state root that this user cannot list has no watch, and the restore goes
/// on. As root every directory has one, so the test proves nothing there and says so. Break: refuse
/// a run with no watch of a directory.
#[test]
fn a_restore_goes_on_where_a_directory_has_no_watch() {
    use std::os::unix::fs::PermissionsExt as _;
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root lists every directory");
        return;
    }
    let mut node = Node::new(Kind::First);
    let above = node.dir.path().join("above");
    std::fs::create_dir(&above).unwrap();
    std::fs::rename(node.root(), above.join("state")).unwrap();
    node.roots.state.path = above.join("state");
    std::fs::set_permissions(&above, std::fs::Permissions::from_mode(0o311)).unwrap();
    let ran = node.run();
    std::fs::set_permissions(&above, std::fs::Permissions::from_mode(0o700)).unwrap();
    ran.unwrap();
    assert_eq!(node.mark(), None);
}

/// A run again that finds no state file names each one that an earlier restore moved aside, since
/// one can hold what the node had, and with a state file it names none. Break: no look at the
/// names aside.
#[test]
fn a_run_again_with_no_state_file_names_the_one_aside() {
    for gone in [true, false] {
        let node = Node::new(Kind::Again);
        let file = node.root().join(state::STATE_FILE);
        let aside = node.root().join("state.sqlite.replaced");
        match gone {
            true => std::fs::rename(&file, &aside).unwrap(),
            false => drop(std::fs::copy(&file, &aside).unwrap()),
        }
        let older = node.root().join("state.sqlite.replaced.2");
        std::fs::write(&older, b"older").unwrap();
        let (ran, said) = restored(&node.roots, &node.archive, true);
        ran.unwrap();
        let line = format!(
            "Earlier restores moved these aside: {}, {}. ",
            aside.display(),
            older.display()
        );
        assert_eq!(said.contains(&line), gone, "{said}");
    }
}

/// The words that ask for the run with --yes, or that say that a preview ended.
const END: &str = "nothing was replaced";

/// A preview whose state root moved away and back after its last step gives no end and no success:
/// the dry run, the one over the marker of its own restore, and the one of a takeover over the
/// marker of the restore that it replaces. With no move each ends well. Break: no look before the
/// end.
#[test]
fn a_preview_ends_well_only_where_no_move_came() {
    for (kind, marker) in [
        (Kind::First, false),
        (Kind::Again, true),
        (Kind::Takeover, true),
    ] {
        let mut node = Node::new(Kind::First);
        if marker {
            let b = node.dir.path().join("b.tar.gz");
            backup(&node.roots, Some(b.clone()), true, None, "0.1.0").unwrap();
            cut_at(&node.roots, &node.archive, &Cut::Publication);
            if kind == Kind::Takeover {
                node.archive = b;
            }
        }
        let preview = || {
            let mut report = Vec::new();
            let ran = match kind {
                Kind::Takeover => {
                    restore_taking_over(&node.roots, &node.archive, None, false, &mut report)
                }
                _ => {
                    let (ran, said) = restored(&node.roots, &node.archive, false);
                    report.extend(said.into_bytes());
                    ran
                }
            };
            (ran, String::from_utf8(report).unwrap())
        };
        at_step("before the end of a preview", node.away_and_back());
        let (ran, said) = preview();
        let refused = ran.expect_err("a preview over a move");
        assert!(refused.contains(MOVED), "{kind:?}: {refused}");
        assert!(refused.contains("Nothing was replaced"), "{refused}");
        assert!(!said.contains(END), "{kind:?}: {said}");
        let (ran, said) = preview();
        ran.unwrap();
        assert!(said.contains(END), "{kind:?}: {said}");
    }
}

/// The marker of a restore of this archive in a state root with no mark of it proves no file in
/// place: the run places every file. A run that wrote its marker while the state root was moved
/// away leaves such a directory, with its own state file and with no new one. Break: take the
/// marker for a proof whatever mark stands.
#[test]
fn a_marker_with_no_mark_skips_no_file() {
    let node = Node::new(Kind::First);
    let root = node.root();
    let segment = root.join("telemetry/log/2026/12/11/001.seg");
    cut_at(&node.roots, &node.archive, &Cut::Publication);
    std::fs::remove_file(root.join(state::backup::UNFINISHED)).unwrap();
    std::fs::remove_file(root.join(state::publish::RESTORE_FILE)).unwrap();
    std::fs::remove_file(&segment).unwrap();
    assert!(root.join(state::publish::MARKER).exists());
    node.run().unwrap();
    assert!(segment.exists(), "the run skipped the files");
    assert!(!root.join(state::publish::MARKER).exists());
    assert_eq!(node.mark(), None);
    drop(crate::claim_state(&node.roots).unwrap());
}

/// The marker of a restore of this archive with a staged state file and no mark refuses, also where
/// a stop left the log of the state file under its name aside. The run removes what the words say,
/// the leftovers of an earlier restore, and every other file keeps its bytes. The preview gives the
/// same refusal and removes nothing. The words name the marker, the staged file and one way out, a
/// restore into an empty state root, also where the state root moved away and back. That restore
/// ends well and changes no file here. Break: finish the publication of the marker.
#[test]
fn a_marker_with_a_staged_state_file_and_no_mark_refuses() {
    for (live, moved) in [(true, false), (false, false), (true, true)] {
        let node = Node::new(Kind::First);
        let root = node.root();
        cut_at(&node.roots, &node.archive, &Cut::Publication);
        std::fs::remove_file(root.join(state::backup::UNFINISHED)).unwrap();
        let aside = root.join("state.sqlite.replaced");
        std::fs::write(aside.with_extension("replaced-wal"), b"the log").unwrap();
        if !live {
            std::fs::rename(root.join(state::STATE_FILE), &aside).unwrap();
        }
        let before = bytes_below(&root);
        let stage = root.join(format!("{}old", state::backup::staging::RESTORE_PREFIX));
        std::fs::create_dir(&stage).unwrap();
        let left = [
            root.join(state::backup::UNFINISHED)
                .with_extension("partial"),
            root.join(state::backup::kept_list::KEPT_LIST),
            stage.join("server.toml"),
        ];
        for path in &left {
            std::fs::write(path, b"left behind").unwrap();
        }
        let with_the_left = bytes_below(&root);
        let (ran, said) = restored(&node.roots, &node.archive, false);
        ran.unwrap();
        assert!(bytes_below(&root) == with_the_left, "the preview changed");
        if moved {
            set(&hooks::BEFORE_THE_FINISH, node.away_and_back());
        }
        let refused = node.run().unwrap_err();
        for path in left.iter().chain([&stage]) {
            assert!(!path.exists(), "{} stays", path.display());
        }
        assert!(bytes_below(&root) == before, "{live}: a file changed");
        assert_eq!(refused.contains(MOVED), moved, "{refused}");
        assert!(
            said.contains("with --yes, this restore is refused")
                && said.contains("The run with --yes is refused")
                && !said.contains("Run the same restore"),
            "{said}"
        );
        for words in [&refused, &said] {
            for name in [state::publish::MARKER, state::publish::RESTORE_FILE] {
                assert!(words.contains(&root.join(name).display().to_string()));
            }
            assert!(
                words.contains("no mark of that restore stands")
                    && words.contains("this run removed at most what an earlier restore left")
                    && words.matches("make a separate empty directory").count() == 1
                    && words.contains("--state-dir <that directory>")
                    && words.contains("Keep the state root here until the new node runs")
                    && !words.contains("run this again")
                    && !words.contains("Make sure that the right directory")
                    && !words.contains("state.sqlite.replaced"),
                "{words}"
            );
        }
        let mut empty = node.roots.clone();
        empty.state.path = node.dir.path().join("separate");
        empty.config.path = node.dir.path().join("separate-config");
        std::fs::create_dir(&empty.state.path).unwrap();
        restored(&empty, &node.archive, true).0.unwrap();
        drop(crate::claim_state(&empty).unwrap());
        assert!(bytes_below(&root) == before, "{live}: a file changed");
    }
}

/// Another installation at the path of the state root right before the finish, with the marker of
/// the restore that the run knows, a staged state file and no mark, keeps every byte: the finish
/// looks for the mark in the directory where it works. So it is for a first run, for a run again,
/// whose own root has the mark, and for a run that replaces the restore. The words name the move
/// and the way of an empty state root. Break: look for the mark before the finish.
#[test]
fn a_swap_right_before_the_finish_promotes_no_staged_file() {
    for kind in [Kind::First, Kind::Again, Kind::Takeover] {
        let mut node = Node::new(Kind::First);
        let (root, other) = (node.root(), node.dir.path().join("other"));
        let b = node.dir.path().join("b.tar.gz");
        backup(&node.roots, Some(b.clone()), true, None, "0.1.0").unwrap();
        cut_at(&node.roots, &node.archive, &Cut::Publication);
        copied(&root, &other);
        std::fs::remove_file(other.join(state::backup::UNFINISHED)).unwrap();
        std::fs::write(other.join(state::publish::RESTORE_FILE), b"others").unwrap();
        let before: Vec<Vec<u8>> = bytes_below(&other).into_iter().map(|file| file.1).collect();
        node.kind = kind;
        match kind {
            Kind::First => {
                for name in [
                    state::publish::MARKER,
                    state::publish::RESTORE_FILE,
                    state::backup::UNFINISHED,
                ] {
                    std::fs::remove_file(root.join(name)).unwrap();
                }
            }
            Kind::Again => {}
            Kind::Takeover => node.archive = b,
        }
        set(&hooks::BEFORE_THE_FINISH, {
            let (root, other) = (root.clone(), other.clone());
            move || put_in(&root, &other)
        });
        let refused = node.run().unwrap_err();
        put_back(&root, &other);
        let after: Vec<Vec<u8>> = bytes_below(&other).into_iter().map(|file| file.1).collect();
        assert!(after == before, "{kind:?}: a file of the other changed");
        assert!(
            refused.contains("no mark of that restore stands"),
            "{refused}"
        );
        assert!(
            refused.contains("is no longer the directory that this run started with")
                && refused.matches("make a separate empty directory").count() == 1
                && !refused.contains("run this again"),
            "{refused}"
        );
        node.run().unwrap();
        assert_eq!(node.mark(), None);
    }
}

/// A preview whose second read of the mark fails, beside the marker of its restore and the staged
/// state file, gives that error and names no run with --yes. Break: go on to the report of the
/// marker after any error of the look.
#[test]
fn a_preview_that_cannot_read_the_mark_names_no_run() {
    use crate::cli::restore::STAGED_HOOK;
    let node = Node::new(Kind::First);
    cut_at(&node.roots, &node.archive, &Cut::Publication);
    let mark = node.root().join(state::backup::UNFINISHED);
    STAGED_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_: &Path| {
            std::fs::remove_file(&mark).unwrap();
            std::fs::create_dir(&mark).unwrap();
        }));
    });
    let (ran, said) = restored(&node.roots, &node.archive, false);
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("reading the mark a restore left"),
        "{refused}"
    );
    for words in [&refused, &said] {
        assert!(!words.contains("--yes to finish"), "{words}");
    }
}

/// A preview over the marker of a restore of another archive, with a staged state file and with
/// none, reports the marker and ends well, and the run with --yes refuses. Break: give every
/// refusal of the look to the preview.
#[test]
fn a_preview_over_the_marker_of_another_archive_reports_it() {
    for staged in [true, false] {
        let mut node = Node::new(Kind::First);
        let root = node.root();
        let b = node.dir.path().join("b.tar.gz");
        backup(&node.roots, Some(b.clone()), true, None, "0.1.0").unwrap();
        cut_at(&node.roots, &node.archive, &Cut::Publication);
        std::fs::remove_file(root.join(state::backup::UNFINISHED)).unwrap();
        if !staged {
            std::fs::remove_file(root.join(state::publish::RESTORE_FILE)).unwrap();
        }
        let of = format!("a restore of the archive {} is between", node.ours());
        node.archive = b;
        let before = bytes_below(&root);
        let (ran, said) = restored(&node.roots, &node.archive, false);
        ran.unwrap();
        let report = format!("{of} its steps. Run the same restore with --yes to finish it");
        assert!(
            said.contains(&report) && !said.contains("is refused") && said.contains(END),
            "{said}"
        );
        let refused = node.run().unwrap_err();
        assert!(refused.contains(&of), "{refused}");
        assert!(bytes_below(&root) == before, "a file changed");
    }
}

/// A staged state file of another archive, with other accounts, beside the marker of a restore of
/// this one and no mark: the accounts of the node stay. Break: finish the publication of the
/// marker.
#[test]
fn a_staged_state_file_of_another_archive_replaces_no_accounts() {
    use crate::accounts::{AccountCommand, with_store};
    let role = |roots: &Roots, role: &str| {
        let command = AccountCommand::Role {
            name: String::from("alice"),
            role: String::from(role),
        };
        with_store(command, roots, 100).unwrap();
    };
    let node = Node::new(Kind::First);
    let root = node.root();
    let add = AccountCommand::Add {
        name: String::from("alice"),
        role: String::from("viewer"),
        password_file: None,
        display: None,
    };
    with_store(add, &node.roots, 100).unwrap();
    let passphrase = node.dir.path().join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase\n").unwrap();
    let a = node.dir.path().join("sealed.tar.gz");
    backup(
        &node.roots,
        Some(a.clone()),
        true,
        Some(&passphrase),
        "0.1.0",
    )
    .unwrap();
    // Two other installations: one leaves the marker of this archive, one the staged file.
    let [marks, stages] = ["marks", "stages"].map(|name| {
        let mut roots = node.roots.clone();
        roots.state.path = node.dir.path().join(name);
        copied(&root, &roots.state.path);
        roots
    });
    cut_at(&marks, &a, &Cut::Publication);
    role(&stages, "admin");
    let other = node.dir.path().join("other.tar.gz");
    backup(&stages, Some(other.clone()), true, None, "0.1.0").unwrap();
    cut_at(&stages, &other, &Cut::Publication);
    for (from, name) in [
        (&marks, state::publish::MARKER),
        (&stages, state::publish::RESTORE_FILE),
    ] {
        std::fs::copy(from.state.path.join(name), root.join(name)).unwrap();
    }
    let live = std::fs::read(root.join(state::STATE_FILE)).unwrap();
    let refused = restored(&node.roots, &a, true).0.unwrap_err();
    assert!(
        refused.contains("no mark of that restore stands"),
        "{refused}"
    );
    assert!(std::fs::read(root.join(state::STATE_FILE)).unwrap() == live);
    // No store opens beside the marker, so the test takes it away to look at the accounts.
    std::fs::remove_file(root.join(state::publish::MARKER)).unwrap();
    assert_eq!(role_of_alice(&node.roots), tadoru_core::Role::Viewer);
}

/// A first run whose finish worked in another directory, over the marker of a restore of this
/// archive, promises no mark there, since it found none. The run that it names ends well. Break:
/// the words of a run again.
#[test]
fn a_first_run_that_finished_elsewhere_promises_no_mark() {
    let node = Node::new(Kind::First);
    let (root, other) = (node.root(), node.dir.path().join("other"));
    copied(&root, &other);
    let mut there = node.roots.clone();
    there.state.path = other.clone();
    cut_at(&there, &node.archive, &Cut::Publication);
    for name in [state::backup::UNFINISHED, state::publish::RESTORE_FILE] {
        std::fs::remove_file(other.join(name)).unwrap();
    }
    set(&hooks::BEFORE_THE_FINISH, {
        let (root, other) = (root.clone(), other.clone());
        move || put_in(&root, &other)
    });
    set(&hooks::AFTER_THE_FINISH, {
        let (root, other) = (root.clone(), other.clone());
        move || put_back(&root, &other)
    });
    let refused = node.run().unwrap_err();
    assert!(
        refused.contains("This run finished, in the state root or"),
        "{refused}"
    );
    assert!(!refused.contains("still stands"), "{refused}");
    assert!(refused.contains("Keep the server stopped"), "{refused}");
    node.says_the_way_on(&refused, false);
}

/// Each file below `folder`, with its bytes.
fn bytes_below(folder: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        match path.is_dir() {
            true => found.extend(bytes_below(&path)),
            false => found.push((path.clone(), std::fs::read(&path).unwrap())),
        }
    }
    found.sort();
    found
}

/// A link above both roots, as `--data-dir` names it, or above each of them, that names another
/// installation once the restore runs: the restore writes both roots of the first one and nothing
/// of the other. A shared link is followed once, so a change between the two roots does not split
/// them. Breaks: the config root by the given path, and each root followed alone.
#[test]
fn a_link_above_the_roots_leads_a_restore_to_one_installation() {
    for (shared, step) in [
        (true, "after the watch"),
        (true, "between the two roots"),
        (false, "after the watch"),
    ] {
        let mut node = Node::new(Kind::First);
        let (a, b) = (node.dir.path().join("a"), node.dir.path().join("b"));
        std::fs::create_dir(&a).unwrap();
        std::fs::rename(node.root(), a.join("state")).unwrap();
        std::fs::rename(&node.roots.config.path, a.join("config")).unwrap();
        copied(&a, &b);
        std::fs::write(b.join("config/server.toml"), "# the other installation\n").unwrap();
        let before = bytes_below(&b);
        let file = a.join("config/server.toml");
        std::fs::remove_file(&file).unwrap();
        let links = ["one", "two"].map(|name| node.dir.path().join(name));
        for link in &links {
            std::os::unix::fs::symlink(&a, link).unwrap();
        }
        let [one, two] = links.clone();
        node.roots.state.path = one.join("state");
        node.roots.config.path = match shared {
            true => one.join("config"),
            false => two.join("config"),
        };
        at_step(step, {
            let b = b.clone();
            move || {
                for link in &links {
                    std::fs::remove_file(link).unwrap();
                    std::os::unix::fs::symlink(&b, link).unwrap();
                }
            }
        });
        node.run().unwrap();
        assert!(
            bytes_below(&b) == before,
            "{shared}, {step}: the other one changed"
        );
        assert!(
            file.exists(),
            "{shared}, {step}: the config root was not written"
        );
        assert!(!a.join("state").join(state::backup::UNFINISHED).exists());
    }
}

/// A link above the roots, or above one of them, that leads nowhere refuses: a program that corrects
/// it between two steps, and then changes it, could lead the two roots to two installations. Neither
/// one changes. Break: go on with the path as it was given.
#[test]
fn a_link_above_the_roots_that_leads_nowhere_refuses() {
    // A run that refuses leaves its steps on its thread, so each case has its own.
    let case = |shared: bool| {
        let mut node = Node::new(Kind::First);
        let (a, b) = (node.dir.path().join("a"), node.dir.path().join("b"));
        std::fs::create_dir(&a).unwrap();
        std::fs::rename(node.root(), a.join("state")).unwrap();
        std::fs::rename(&node.roots.config.path, a.join("config")).unwrap();
        copied(&a, &b);
        std::fs::write(b.join("config/server.toml"), "# the other installation\n").unwrap();
        let before = [bytes_below(&a), bytes_below(&b)];
        let link = node.dir.path().join("current");
        let points = |to: &Path| {
            let (link, to) = (link.clone(), to.to_path_buf());
            move || {
                let _ = std::fs::remove_file(&link);
                std::os::unix::fs::symlink(&to, &link).unwrap();
            }
        };
        points(&node.dir.path().join("nowhere"))();
        node.roots.config.path = link.join("config");
        node.roots.state.path = match shared {
            true => link.join("state"),
            false => a.join("state"),
        };
        if shared {
            at_step("between the two roots", points(&a));
        }
        at_step("after the watch", points(&b));
        let ran = node.run();
        assert!(
            [bytes_below(&a), bytes_below(&b)] == before,
            "{shared}: an installation changed"
        );
        let refused = ran.unwrap_err();
        assert!(
            refused.contains(&link.display().to_string())
                && refused.contains("is a link that leads to no directory")
                && refused.contains("Correct the link, and run this again"),
            "{refused}"
        );
    };
    for shared in [true, false] {
        std::thread::spawn(move || case(shared)).join().unwrap();
    }
}

/// A directory above the roots that is only missing is no such link: the restore makes the one of
/// `--data-dir`. Break: refuse every directory above that is not there.
#[test]
fn a_missing_directory_above_the_roots_is_made() {
    let mut node = Node::new(Kind::First);
    let new = node.dir.path().join("new/deeper");
    node.roots.state.path = new.join("state");
    node.roots.config.path = new.join("config");
    node.roots.state.source = config::Source::DataDir;
    node.roots.config.source = config::Source::DataDir;
    node.run().unwrap();
    assert!(new.join("state").join(state::STATE_FILE).exists());
    assert!(new.join("config/server.toml").exists());
}

/// A probe of the second look at the setup that does not go: the words count the root that the
/// restore made. Break: say that nothing else was changed.
#[test]
fn a_probe_that_stays_after_the_root_was_made_counts_the_root() {
    use state::backup::{Setup, Unsupported, set_setup_for_tests};
    let node = Node::new(Kind::First);
    std::fs::remove_dir_all(node.root()).unwrap();
    set_setup_for_tests(Ok(Setup::for_tests([false, false])));
    set_setup_for_tests(Err(Unsupported::ProbeStays(vec![String::from(
        "/s/.probe",
    )])));
    let refused = node.run().unwrap_err();
    assert!(
        refused.contains("Remove it by hand. This run replaced nothing. A root or a lock file"),
        "{refused}"
    );
    assert!(node.root().exists());
}

/// A state root that comes to the path after the search for the inputs found none, and that holds
/// the archive in the directory of a revision, which the restore removes, refuses, and the archive
/// keeps its bytes. Break: no second search.
#[test]
fn a_state_root_that_comes_with_the_archive_in_it_refuses() {
    let mut node = Node::new(Kind::First);
    let (root, other) = (node.root(), node.dir.path().join("other"));
    std::fs::rename(&root, &other).unwrap();
    let folder = other.join("generations/7");
    std::fs::create_dir(&folder).unwrap();
    let inside = folder.join("a.tar.gz");
    std::fs::rename(&node.archive, &inside).unwrap();
    let bytes = std::fs::read(&inside).unwrap();
    node.archive = inside;
    at_step("before the roots", {
        let root = root.clone();
        move || std::fs::rename(&other, &root).unwrap()
    });
    let refused = node.run().unwrap_err();
    assert!(refused.contains("a.tar.gz"), "{refused}");
    assert!(refused.contains("This run replaced nothing"), "{refused}");
    let at = root.join("generations/7/a.tar.gz");
    assert!(std::fs::read(at).unwrap() == bytes, "the archive changed");
    assert_eq!(node.mark(), None);
}

/// A takeover reads the mark that it replaces only under a watch: a state root that comes to the
/// path after the watch was to begin refuses, and its mark keeps its bytes. The run again ends
/// well. Break: read the mark with no watch.
#[test]
fn a_takeover_reads_no_mark_without_a_watch() {
    let node = Node::new(Kind::Takeover);
    let (root, other) = (node.root(), node.dir.path().join("other"));
    let mark = std::fs::read(root.join(state::backup::UNFINISHED)).unwrap();
    std::fs::rename(&root, &other).unwrap();
    at_step("after the watch", {
        let root = root.clone();
        move || std::fs::rename(&other, &root).unwrap()
    });
    let refused = node.run().unwrap_err();
    assert!(
        refused.contains("came to its path while this run started")
            && refused.contains("run this again"),
        "{refused}"
    );
    assert!(std::fs::read(root.join(state::backup::UNFINISHED)).unwrap() == mark);
    node.run().unwrap();
    assert_eq!(node.mark(), None);
}

/// A takeover whose finish of the other restore fails between its steps says no more that nothing
/// was replaced, since the finish can have moved a file, and says once what the mark of that
/// restore does. Break: the words of a run that finished nothing.
#[test]
fn a_finish_that_fails_after_a_move_does_not_say_that_nothing_was_replaced() {
    let (dir, roots, a) = a_node_after_its_backup();
    let b = dir.path().join("b.tar.gz");
    backup(&roots, Some(b.clone()), true, None, "0.1.0").unwrap();
    cut_at(&roots, &a, &Cut::Publication);
    let node = Node {
        dir,
        roots,
        kind: Kind::Takeover,
        archive: b,
    };
    let marker = state::publish::pending(&node.root()).unwrap().unwrap();
    // A file at the name aside: the steps go on to the move of the state file, and stop there.
    let taken = node.root().join(marker.aside());
    set(&hooks::BEFORE_THE_FINISH, {
        let (moves, taken) = (node.away_and_back(), taken.clone());
        move || {
            moves();
            std::fs::write(taken, b"taken").unwrap();
        }
    });
    let refused = node.run().unwrap_err();
    std::fs::remove_file(&taken).unwrap();
    assert!(!refused.contains("Nothing was replaced"), "{refused}");
    assert!(
        refused.contains("Nothing of this archive was placed"),
        "{refused}"
    );
    node.says_the_way_on(&refused, false);
}

/// Fail each sync of the state root after a write or a removal of the mark, until it drops.
struct NoSync;

impl Drop for NoSync {
    fn drop(&mut self) {
        state::backup::kept_list::stops_of_the_mark::fail_the_sync(false);
    }
}

/// The mark of a run stands where only the sync after its rename failed: the words follow that
/// mark, with a move and without one, and the run that they name ends well. Break: the words of
/// the mark of before.
#[test]
fn a_mark_whose_sync_failed_is_the_mark_that_the_words_name() {
    for kind in [Kind::First, Kind::Again, Kind::Takeover] {
        for moved in [true, false] {
            let node = Node::new(kind);
            let moves = node.away_and_back();
            let no_sync = NoSync;
            at_step("at the write of the mark", move || {
                state::backup::kept_list::stops_of_the_mark::fail_the_sync(true);
                if moved {
                    moves();
                }
            });
            let refused = node.run().unwrap_err();
            drop(no_sync);
            assert!(
                refused.starts_with("marking a restore as started"),
                "{refused}"
            );
            assert_eq!(node.mark(), Some(node.ours()), "{kind:?}: {refused}");
            assert!(
                refused.contains("The mark of this restore stays"),
                "{refused}"
            );
            assert!(!refused.contains("of another archive stays"), "{refused}");
            if moved {
                node.says_the_way_on(&refused, true);
                continue;
            }
            // The command that the text names, with the flag unless the text takes it away.
            let end = match kind {
                Kind::Takeover => "run the same archive again, without --replace-unfinished",
                _ => "run the same archive again",
            };
            assert!(refused.ends_with(end), "{refused}");
            restored(&node.roots, &node.archive, true).0.unwrap();
            assert_eq!(node.mark(), None);
        }
    }
}

/// Where the write of the mark fails and no mark reads after it, the words claim nothing of the
/// mark. They say to correct the error of the read first, and then the run for each of the two
/// marks, which ends well. Where the old mark still reads, they name it and the flag. Break: take a
/// mark that does not read for the old one.
#[test]
fn a_mark_that_does_not_read_after_its_write_is_not_named() {
    for (reads, moved, new) in [
        (false, false, false),
        (false, false, true),
        (false, true, false),
        (true, false, false),
    ] {
        let node = Node::new(Kind::Takeover);
        let mark = node.root().join(state::backup::UNFINISHED);
        // The mark that stands once it reads again: the old one, or the one of this run.
        let stands = match new {
            true => {
                let mut there = node.roots.clone();
                there.state.path = node.dir.path().join("there");
                copied(&node.root(), &there.state.path);
                let at = there.state.path.join(state::backup::UNFINISHED);
                std::fs::remove_file(&at).unwrap();
                cut_at(&there, &node.archive, &Cut::Files);
                std::fs::read(at).unwrap()
            }
            false => std::fs::read(&mark).unwrap(),
        };
        let moves = node.away_and_back();
        // A directory at a name of the write fails it: at the name of the mark, which then does not
        // read, or at the name of its temporary.
        let blocked = match reads {
            true => mark.with_extension("partial"),
            false => mark.clone(),
        };
        at_step("at the write of the mark", {
            let blocked = blocked.clone();
            move || {
                let _ = std::fs::remove_file(&blocked);
                std::fs::create_dir(&blocked).unwrap();
                if moved {
                    moves();
                }
            }
        });
        let refused = node.run().unwrap_err();
        std::fs::remove_dir(&blocked).unwrap();
        std::fs::write(&mark, &stands).unwrap();
        assert_eq!(
            refused.contains("of another archive stays"),
            reads,
            "{refused}"
        );
        assert!(!refused.contains("mark of this restore stays"), "{refused}");
        assert!(
            !refused.contains("Nothing was replaced") || reads,
            "{refused}"
        );
        assert_eq!(
            refused.contains("cannot say which mark stands"),
            !reads,
            "{refused}"
        );
        assert_eq!(refused.contains(MOVED), moved, "{refused}");
        let (first, then) = refused
            .split_once("correct the error of the read of the mark first. Then run this again: ")
            .unwrap_or((&refused, ""));
        assert_eq!(then.is_empty(), reads, "{refused}");
        match reads {
            true => assert!(first.contains("run this again, with --replace-unfinished")),
            false => assert!(
                then.contains("with --replace-unfinished where the mark is of the other archive")
                    && then.contains("without --replace-unfinished where it is of this archive"),
                "{refused}"
            ),
        }
        match new {
            true => restored(&node.roots, &node.archive, true).0.unwrap(),
            false => node.run().unwrap(),
        }
        assert_eq!(node.mark(), None);
    }
}

/// The removal of the mark whose sync failed leaves no mark: the words say that, that it can come
/// back, and which command is safe. That command ends well, with the mark gone and with the mark
/// back. Break: say that the mark could not be cleared.
#[test]
fn a_mark_whose_removal_is_not_durable_says_that_it_can_come_back() {
    for kind in [Kind::First, Kind::Again, Kind::Takeover] {
        for back in [false, true] {
            let node = Node::new(kind);
            let mark = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let no_sync = NoSync;
            at_step("after the sync of the pointer", {
                let (mark, at) = (
                    std::rc::Rc::clone(&mark),
                    node.root().join(state::backup::UNFINISHED),
                );
                move || {
                    *mark.borrow_mut() = std::fs::read(at).unwrap();
                    state::backup::kept_list::stops_of_the_mark::fail_the_sync(true);
                }
            });
            let refused = node.run().unwrap_err();
            drop(no_sync);
            assert_eq!(node.mark(), None, "{refused}");
            assert!(
                refused.contains("removed its mark, and the removal is not durable yet")
                    && refused.contains("After a power loss the mark can be back"),
                "{refused}"
            );
            assert_eq!(
                refused.contains("run the same archive again, without --replace-unfinished"),
                kind == Kind::Takeover,
                "{refused}"
            );
            if back {
                let at = node.root().join(state::backup::UNFINISHED);
                std::fs::write(at, mark.borrow().as_slice()).unwrap();
            }
            restored(&node.roots, &node.archive, true).0.unwrap();
            assert_eq!(node.mark(), None);
        }
    }
}
