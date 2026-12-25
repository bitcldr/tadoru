//! A run that replaces the unfinished restore of another archive: it finishes over each stuck case
//! that it may take, keeps the archive of that restore and its list, and refuses each case that it
//! may not take with nothing replaced and words that say what to do next.

use super::restore_tree::{Cut, a_node_after_its_backup, cut_at, list_of, restored};
use super::*;
use crate::cli::archive::backup;

/// The words of a list that a run says stripped, since it was judged against another archive.
const STRIPPED: &str = "A restore of another archive started here, and it may have started to \
                        replace the query log.";

/// The words of a list that a run says word for word, as the first run of its chain read it.
const KEPT: &str = "a restore of this archive started here, and its list of the redactions of this \
                    node, kept in";

/// A node after its backup to `a`, with another backup of it to `b`, of another fingerprint, both
/// with the tree of the query log.
fn a_node_with_two_archives() -> (tempfile::TempDir, Roots, PathBuf, PathBuf) {
    let (dir, roots, a) = a_node_after_its_backup();
    let b = dir.path().join("b.tar.gz");
    backup(&roots, Some(b.clone()), true, None, "0.1.0").unwrap();
    assert_ne!(
        state::backup::fingerprint(&state::backup::manifest_of(&a).unwrap()),
        state::backup::fingerprint(&state::backup::manifest_of(&b).unwrap())
    );
    (dir, roots, a, b)
}

/// A run of `archive` that replaces the restore of another archive, with what it said.
fn taken_over(roots: &Roots, archive: &Path, yes: bool) -> (Result<(), String>, String) {
    let mut report = Vec::new();
    let ran = crate::cli::restore::restore_taking_over(roots, archive, None, yes, &mut report);
    (ran, String::from_utf8(report).unwrap())
}

/// The bytes of the mark of `roots`.
fn mark_bytes(roots: &Roots) -> Vec<u8> {
    std::fs::read(state::backup::unfinished_path(&roots.state.path)).unwrap()
}

/// The fingerprint that the mark of `roots` names.
fn marked(roots: &Roots) -> String {
    let pinned = state::backup::PinnedRoot::open(&roots.state.path).unwrap();
    let mark = state::backup::Mark::read(&pinned).unwrap().unwrap();
    mark.fingerprint().to_owned()
}

/// The record `telemetry.place` of `roots` made unreadable, so a run places no tree, and what stood.
fn place_broken(roots: &Roots) -> Option<Vec<u8>> {
    let place = roots.state.path.join("telemetry.place");
    let before = std::fs::read(&place).ok();
    std::fs::write(&place, b"not a place").unwrap();
    before
}

/// A restore of A stopped after its files, then a run of B that replaces it: the run finishes,
/// says the list of A stripped, since A judged it, and ends with no mark and no list. A, stopped
/// after all its files, holds a file of the tree that B does not, B one that A does not, and the
/// two hold other bytes in a segment of both: after the run the files are those of B, the file of
/// A alone is gone, and the check of the state that a start makes passes. Break: take the run of B as a run again, which the check of the mark
/// refuses.
#[test]
fn a_run_replaces_a_restore_of_another_archive_stopped_after_its_files() {
    let (dir, roots, a, b) = a_node_with_two_archives();
    let added = |state: &Path, manifest: &mut state::backup::Manifest, name: &str| {
        let path = PathBuf::from(query_log::backup::TREE).join(name);
        let from = state.join(&path).with_file_name("001.seg");
        std::fs::copy(from, state.join(&path)).unwrap();
        manifest.entries.push(state::backup::Entry {
            path,
            bytes: 0,
            blake3: String::new(),
            encrypted: false,
        });
    };
    let (crafted_a, crafted_b) = (dir.path().join("a2.tar.gz"), dir.path().join("b2.tar.gz"));
    state::backup::older_archive::rewritten(&a, &crafted_a, None, |state, manifest| {
        added(state, manifest, "log/2026/12/11/090.seg");
    });
    state::backup::older_archive::rewritten(&b, &crafted_b, None, |state, manifest| {
        added(state, manifest, "log/2026/12/11/091.seg");
        // Other bytes in the segment that both archives hold.
        let shared = state
            .join(query_log::backup::TREE)
            .join("log/2026/12/11/001.seg");
        let mut bytes = std::fs::read(&shared).unwrap();
        bytes.extend_from_slice(b" of the archive B");
        std::fs::write(&shared, bytes).unwrap();
    });
    // A placed all its files, its segment of its own too.
    cut_at(&roots, &crafted_a, &Cut::Step("before the publication"));
    let tree = roots.state.path.join(query_log::backup::TREE);
    let segment = PathBuf::from("log/2026/12/11/001.seg");
    assert!(tree.join("log/2026/12/11/090.seg").exists());
    assert!(!tree.join("log/2026/12/11/091.seg").exists());
    let of_a = std::fs::read(tree.join(&segment)).unwrap();
    let of_b = {
        let staged = state::backup::stage(&crafted_b, "0.1.0", None).unwrap();
        std::fs::read(
            staged
                .directory
                .path()
                .join("state")
                .join(query_log::backup::TREE)
                .join(&segment),
        )
        .unwrap()
    };
    let (ran, said) = taken_over(&roots, &crafted_b, true);
    ran.unwrap_or_else(|error| panic!("{error}\n{said}"));
    assert!(said.contains(STRIPPED), "{said}");
    assert!(!state::backup::unfinished(&roots.state.path));
    assert!(!list_of(&roots).exists());
    assert!(!tree.join("log/2026/12/11/090.seg").exists());
    assert!(tree.join("log/2026/12/11/091.seg").exists());
    assert_ne!(of_b, of_a);
    assert_eq!(std::fs::read(tree.join(&segment)).unwrap(), of_b);
    drop(crate::claim_state(&roots).unwrap());
}

/// A run that replaces the restore of another archive, stopped after its own mark, then a run
/// again of its archive finishes; stopped before its mark, the mark of A keeps its bytes and a run
/// that replaces it again finishes. Break: a run again that takes the mark of B for another.
#[test]
fn a_cut_run_that_replaces_a_restore_finishes_by_a_run_again() {
    use crate::cli::restore::RESTORE_STOPS_AT;
    let (_dir, roots, a, b) = a_node_with_two_archives();
    cut_at(&roots, &a, &Cut::Files);
    let of_a = mark_bytes(&roots);
    RESTORE_STOPS_AT.with(|at| at.set(Some("after the preflight")));
    let (ran, _) = taken_over(&roots, &b, true);
    RESTORE_STOPS_AT.with(|at| at.set(None));
    assert!(ran.unwrap_err().contains("a test stopped the restore"));
    assert_eq!(mark_bytes(&roots), of_a);

    RESTORE_STOPS_AT.with(|at| at.set(Some("after the mark")));
    let (ran, _) = taken_over(&roots, &b, true);
    RESTORE_STOPS_AT.with(|at| at.set(None));
    assert!(ran.unwrap_err().contains("a test stopped the restore"));
    assert_eq!(
        marked(&roots),
        state::backup::fingerprint(&state::backup::manifest_of(&b).unwrap())
    );
    let (ran, said) = restored(&roots, &b, true);
    ran.unwrap();
    assert!(said.contains(STRIPPED), "{said}");
    assert!(!state::backup::unfinished(&roots.state.path));
}

/// The archive of the restore that the run replaces, copied into a root, refuses the run before
/// any write, with words that say to move it out, and the copy stays. Break: no input from the mark.
#[test]
fn the_archive_of_the_mark_in_a_root_refuses_the_run() {
    let (_dir, roots, a, b) = a_node_with_two_archives();
    cut_at(&roots, &a, &Cut::Files);
    let copy = roots.state.path.join("pki/kept.tar.gz");
    std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
    std::fs::copy(&a, &copy).unwrap();
    let of_a = mark_bytes(&roots);
    let (ran, _) = taken_over(&roots, &b, true);
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("is the archive of the restore that this run replaces")
            && refused.contains("Move it to a directory outside both roots")
            && refused.contains("Nothing was changed"),
        "{refused}"
    );
    assert!(copy.exists());
    assert_eq!(mark_bytes(&roots), of_a);
    std::fs::remove_file(&copy).unwrap();

    // A in a stale staging folder, which the sweep of a run removes, named by a hint that holds it
    // and by a relative hint: each refuses before the sweep, and the folder keeps its bytes.
    let stale = roots.state.path.join(".restore-stage-0123456789abcdef");
    std::fs::create_dir_all(&stale).unwrap();
    let staged_copy = stale.join("a.tar.gz");
    std::fs::copy(&a, &staged_copy).unwrap();
    let held = std::fs::read(&staged_copy).unwrap();
    let pinned = state::backup::PinnedRoot::open(&roots.state.path).unwrap();
    let manifest = state::backup::manifest_of(&a).unwrap();
    let node = state::backup::marked_node_witness(&pinned)
        .unwrap()
        .unwrap();
    for (hint, by) in [
        (staged_copy.as_path(), "by its identity"),
        (Path::new("a.tar.gz"), "by its manifest"),
    ] {
        state::backup::mark_unfinished(&pinned, hint, &manifest, &[], node).unwrap();
        let (ran, _) = taken_over(&roots, &b, true);
        let refused = ran.unwrap_err();
        assert!(
            refused.contains(by) && refused.contains("Nothing was changed"),
            "{refused}"
        );
        assert_eq!(std::fs::read(&staged_copy).unwrap(), held, "{by}");
    }
}

/// A mark that changes while the run waits for its claim stops the run, with nothing replaced.
/// Break: no second read of the mark.
#[test]
fn a_mark_that_changes_under_the_claim_stops_the_run() {
    let (_dir, roots, a, b) = a_node_with_two_archives();
    cut_at(&roots, &a, &Cut::Files);
    let path = state::backup::unfinished_path(&roots.state.path);
    let (root, of_a) = (roots.state.path.clone(), a.clone());
    // The mark rewritten in the older form, with another hint, while the run waits for its claim.
    let run: Box<dyn FnMut()> = Box::new(move || {
        let pinned = state::backup::PinnedRoot::open(&root).unwrap();
        let manifest = state::backup::manifest_of(&of_a).unwrap();
        state::backup::mark_unfinished(
            &pinned,
            Path::new("/elsewhere/a.tar.gz"),
            &manifest,
            &[],
            state::NodeMark::Unknown,
        )
        .unwrap();
    });
    crate::cli::restore::RESTORE_RUNS_AT
        .with(|runs| *runs.borrow_mut() = Some(("after the claim", run)));
    let (ran, _) = taken_over(&roots, &b, true);
    crate::cli::restore::RESTORE_RUNS_AT.with(|runs| *runs.borrow_mut() = None);
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("changed while this run waited for the claim")
            && refused.contains("Nothing was replaced"),
        "{refused}"
    );
    assert!(path.exists());
}

/// The rule of the query log: a default backup, which carries no tree, replaces a restore whose
/// mark says that it placed none. Over a mark whose list says that it may have placed one, it
/// refuses with words that name an archive of the query log and the empty state root, and no
/// empty file. Break: take a mark of no list as one that may have placed a tree.
#[test]
fn a_run_with_no_tree_replaces_only_a_restore_that_placed_none() {
    let (dir, roots, a, _b) = a_node_with_two_archives();
    let plain = dir.path().join("plain.tar.gz");
    backup(&roots, Some(plain.clone()), false, None, "0.1.0").unwrap();
    cut_at(&roots, &a, &Cut::Files);
    let of_a = mark_bytes(&roots);
    let (ran, said) = taken_over(&roots, &plain, false);
    ran.unwrap();
    assert!(
        said.contains("with --yes, this restore is refused: a restore of another archive")
            && !said.contains("Run it again with --yes"),
        "{said}"
    );
    let (ran, _) = taken_over(&roots, &plain, true);
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("it may have started to replace the query log")
            && refused.contains("tadoru backup --include-telemetry")
            && refused.contains("--state-dir <that directory>")
            && refused.contains("Nothing was replaced")
            && !refused.contains("empty file"),
        "{refused}"
    );
    assert_eq!(mark_bytes(&roots), of_a);

    let (_dir, roots, a, _b) = a_node_with_two_archives();
    let plain = roots.state.path.parent().unwrap().join("plain.tar.gz");
    backup(&roots, Some(plain.clone()), false, None, "0.1.0").unwrap();
    let before = place_broken(&roots);
    cut_at(&roots, &a, &Cut::Step("after the mark"));
    match before {
        Some(bytes) => std::fs::write(roots.state.path.join("telemetry.place"), bytes).unwrap(),
        None => std::fs::remove_file(roots.state.path.join("telemetry.place")).unwrap(),
    }
    let (ran, said) = taken_over(&roots, &plain, true);
    ran.unwrap_or_else(|error| panic!("{error}\n{said}"));
    assert!(!state::backup::unfinished(&roots.state.path));
}

/// The words of a refusal under the mark of another archive, before the mark of this run, say
/// that the mark of that restore stays, not that the mark of this one does. Break: the words of
/// a run again for every run.
#[test]
fn a_refusal_under_the_mark_of_another_archive_says_that_its_mark_stays() {
    let (dir, roots, a, b) = a_node_with_two_archives();
    cut_at(&roots, &a, &Cut::Files);
    let pinned = state::backup::PinnedRoot::open(&roots.state.path).unwrap();
    let staged_b = state::backup::stage(&b, "0.1.0", None).unwrap();
    let staged_a = state::backup::stage(&a, "0.1.0", None).unwrap();
    assert_eq!(
        crate::cli::restore_lines::mark_stays(&pinned, Some(&staged_b)),
        super::super::restore_takeover::TAKEOVER_STAYS
    );
    assert_eq!(
        crate::cli::restore_lines::mark_stays(&pinned, Some(&staged_a)),
        crate::cli::restore_lines::MARK_STAYS
    );
    drop(dir);
}

/// The preview of a run that replaces a restore: with no marker of a publication, the whole dry
/// run with the list, and the mark keeps its bytes. With the marker of the publication of A, it
/// names the marker, says that the run with --yes finishes it first and says no list, and the run
/// with --yes finishes that publication and goes on. No file of either root changes in a preview,
/// but for the locks that every preview takes. Breaks: a preview that finishes the publication;
/// the words of a marker of a run again.
#[test]
fn the_preview_of_a_run_that_replaces_a_restore_changes_nothing() {
    let (_dir, roots, a, b) = a_node_with_two_archives();
    cut_at(&roots, &a, &Cut::Files);
    let before = every_file(&roots);
    let (ran, said) = taken_over(&roots, &b, false);
    ran.unwrap();
    assert!(said.contains(STRIPPED), "{said}");
    assert_eq!(every_file(&roots), before);

    let (_dir, roots, a, b) = a_node_with_two_archives();
    cut_at(&roots, &a, &Cut::Publication);
    let marker = roots.state.path.join(state::publish::MARKER);
    assert!(marker.exists());
    let before = every_file(&roots);
    let (ran, said) = taken_over(&roots, &b, false);
    ran.unwrap();
    assert!(said.contains("nothing was replaced"), "{said}");
    assert!(
        said.contains(&marker.display().to_string())
            && said.contains("Run this again with --yes: it finishes that publication first")
            && said.contains("once the publication below is finished")
            && !said.contains("Run the same restore")
            && !said.contains(STRIPPED),
        "{said}"
    );
    assert_eq!(every_file(&roots), before);
    let (ran, said) = taken_over(&roots, &b, true);
    ran.unwrap_or_else(|error| panic!("{error}\n{said}"));
    assert!(!marker.exists());
    assert!(!state::backup::unfinished(&roots.state.path));
}

/// The refusals before the claim, each with nothing changed and a way on: no mark here, a mark of
/// this archive. After the claim, with nothing replaced: a directory of the secrets that the
/// archive does not carry with a file of the node in it. Breaks: the arm of each taken out.
#[test]
fn each_case_that_a_run_may_not_replace_refuses_with_a_way_on() {
    let (_dir, roots, a, b) = a_node_with_two_archives();
    let (ran, _) = taken_over(&roots, &b, true);
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("no restore stands unfinished here")
            && refused.contains("find out whether the restore that you meant to replace finished")
            && refused.contains("Nothing was changed"),
        "{refused}"
    );

    cut_at(&roots, &a, &Cut::Files);
    let of_a = mark_bytes(&roots);
    let (ran, _) = taken_over(&roots, &a, true);
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("the unfinished restore here is of this archive")
            && refused.contains("Run it again without --replace-unfinished to finish it")
            && refused.contains("Nothing was changed"),
        "{refused}"
    );

    let cluster = roots.state.path.join("cluster");
    std::fs::create_dir_all(&cluster).unwrap();
    std::fs::write(cluster.join("node.key"), b"a key of the restore of A").unwrap();
    let (ran, _) = taken_over(&roots, &b, true);
    let refused = ran.unwrap_err();
    assert!(
        refused.contains(&format!("{} is or holds a file", cluster.display()))
            && refused.contains("Move")
            && refused.contains(super::super::restore_takeover::TAKEOVER_STAYS),
        "{refused}"
    );
    assert_eq!(mark_bytes(&roots), of_a);
    assert!(cluster.join("node.key").exists());
}

/// Whether `said` names every redaction of the node of [`a_node_with_two_archives`] that B holds
/// too: the thirty records asked by b, each with the mark of an equal record in the archive.
fn names_the_redactions(said: &str) {
    assert_eq!(
        said.matches(", asked by b, purge not recorded, an equal record is in the archive")
            .count(),
        30,
        "{said}"
    );
}

/// The names and the bytes of each file of both roots of `roots`, less the lock files and the
/// gate that a preview makes or opens.
fn every_file(roots: &Roots) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut waiting = vec![roots.state.path.clone(), roots.config.path.clone()];
    while let Some(next) = waiting.pop() {
        let Ok(listed) = std::fs::read_dir(&next) else {
            continue;
        };
        for entry in listed {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                waiting.push(path);
            } else if !(name.ends_with(".lock") || name.ends_with(".gate") || name == "owner") {
                found.push((path.clone(), std::fs::read(&path).unwrap_or_default()));
            }
        }
    }
    found.sort();
    found
}

/// A node that holds redactions, under the mark of a restore of a default backup, `plain`, that
/// stopped in its publication after the move of the state file aside. A run that replaces it with
/// B, which places the tree, finishes that publication first and then says every redaction of the
/// node, and a run again of B after its mark says the same list word for word. The same without
/// `telemetry/` in the state root. Break: the list read before the finish.
#[test]
fn a_takeover_reads_the_list_once_the_publication_that_it_finishes_is_done() {
    use crate::cli::restore::RESTORE_STOPS_AT;
    for without_tree_here in [false, true] {
        let (dir, roots, _a, b) = a_node_with_two_archives();
        let plain = dir.path().join("plain.tar.gz");
        backup(&roots, Some(plain.clone()), false, None, "0.1.0").unwrap();
        if without_tree_here {
            std::fs::remove_dir_all(roots.state.path.join(query_log::backup::TREE)).unwrap();
        }
        state::publish::stop_after_the_move_of_the_file();
        let (ran, _) = restored(&roots, &plain, true);
        assert!(ran.is_err(), "{without_tree_here}");
        assert!(roots.state.path.join(state::publish::MARKER).exists());
        RESTORE_STOPS_AT.with(|at| at.set(Some("after the mark")));
        let (ran, said) = taken_over(&roots, &b, true);
        RESTORE_STOPS_AT.with(|at| at.set(None));
        assert!(
            ran.unwrap_err().contains("a test stopped the restore"),
            "{without_tree_here}"
        );
        // The finish of the publication comes before the list.
        let finished = said.find("a publication of a new state file that a stop cut short is");
        let listed = said.find("The archive does not hold these redactions of this node");
        assert!(finished.is_some() && finished < listed, "{said}");
        names_the_redactions(&said);
        let (ran, said) = restored(&roots, &b, true);
        ran.unwrap_or_else(|error| panic!("{error}\n{said}"));
        assert!(said.contains(KEPT), "{said}");
        names_the_redactions(&said);
    }
}

/// An older mark with no list beside it, which a restore of a default backup leaves: a run that
/// replaces it with B, which places the tree, reads the node as a first run, says every redaction,
/// and its mark holds that list judged against B. A default backup that places no tree replaces
/// such a mark and finishes. Break: the older mark with no list taken as a list that is lost.
#[test]
fn an_older_mark_with_no_list_is_replaced_with_a_fresh_read() {
    use crate::cli::restore::RESTORE_STOPS_AT;
    let older_mark_of = |roots: &Roots, plain: &Path| {
        cut_at(roots, plain, &Cut::Step("after the mark"));
        let pinned = state::backup::PinnedRoot::open(&roots.state.path).unwrap();
        let node = state::backup::marked_node_witness(&pinned)
            .unwrap()
            .unwrap();
        let manifest = state::backup::manifest_of(plain).unwrap();
        state::backup::mark_unfinished(&pinned, plain, &manifest, &[], node).unwrap();
        assert!(!list_of(roots).exists());
    };
    let (dir, roots, _a, b) = a_node_with_two_archives();
    let plain = dir.path().join("plain.tar.gz");
    backup(&roots, Some(plain.clone()), false, None, "0.1.0").unwrap();
    older_mark_of(&roots, &plain);
    RESTORE_STOPS_AT.with(|at| at.set(Some("after the mark")));
    let (ran, said) = taken_over(&roots, &b, true);
    RESTORE_STOPS_AT.with(|at| at.set(None));
    assert!(ran.unwrap_err().contains("a test stopped the restore"));
    names_the_redactions(&said);
    let pinned = state::backup::PinnedRoot::open(&roots.state.path).unwrap();
    let held = state::backup::Mark::read(&pinned).unwrap().unwrap();
    let of_b = state::backup::fingerprint(&state::backup::manifest_of(&b).unwrap());
    assert!(
        matches!(held.list(), Some(state::backup::MarkList::By { compared, .. }) if *compared == of_b),
        "{held:?}"
    );

    let (dir, roots, _a, _b) = a_node_with_two_archives();
    let plain = dir.path().join("plain.tar.gz");
    backup(&roots, Some(plain.clone()), false, None, "0.1.0").unwrap();
    let other = dir.path().join("other.tar.gz");
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    backup(&roots, Some(other.clone()), false, None, "0.1.0").unwrap();
    older_mark_of(&roots, &plain);
    let (ran, said) = taken_over(&roots, &other, true);
    ran.unwrap_or_else(|error| panic!("{error}\n{said}"));
    assert!(!state::backup::unfinished(&roots.state.path));
}

/// A takeover that stops at a file of the secrets names that file's directory to move and says to
/// leave the keys of the signed zones in place. A person who does what it says finishes the next
/// run with each key as it was. Break: name `secrets/` as a whole.
#[test]
fn a_takeover_that_stops_at_the_secrets_leaves_the_signing_keys() {
    let (dir, roots, a, b) = a_node_with_two_archives();
    cut_at(&roots, &a, &Cut::Files);
    let secrets = roots.state.path.join("secrets");
    let key = secrets.join("dnssec/lab-test/keys.toml");
    // As the server makes them, because a restore refuses a wider mode there.
    use std::os::unix::fs::DirBuilderExt as _;
    let mut builder = std::fs::DirBuilder::new();
    let builder = builder.recursive(true).mode(0o700);
    builder.create(key.parent().unwrap()).unwrap();
    std::fs::write(&key, "a signing key").unwrap();
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o600);
    std::fs::set_permissions(&key, mode).unwrap();
    let node = secrets.join("node");
    std::fs::create_dir_all(&node).unwrap();
    std::fs::write(node.join("outbound_proxy_password"), "a password").unwrap();
    let (ran, _) = taken_over(&roots, &b, true);
    let refused = ran.unwrap_err();
    let moves = "Move it out of the state root with the server stopped, and move nothing else: the \
                 keys of the signed zones in secrets/dnssec must stay in place";
    assert!(
        refused.contains(&format!("{} is or holds a file", node.display()))
            && refused.contains(moves)
            && !refused.contains(&format!("{} ", secrets.display())),
        "{refused}"
    );
    std::fs::rename(&node, dir.path().join("node.moved")).unwrap();
    let (ran, _) = taken_over(&roots, &b, true);
    ran.unwrap();
    assert!(!state::backup::unfinished(&roots.state.path));
    assert_eq!(std::fs::read(&key).unwrap(), b"a signing key");
}

/// A staged password of the PKCS #12 file beside the mark of a restore refuses a run, with a way
/// that works under that mark: no start runs and tadoru secret set refuses there. Break: the words
/// of a node with no mark.
#[test]
fn a_staged_password_under_a_mark_names_a_way_that_works() {
    let (_dir, roots, a, b) = a_node_with_two_archives();
    cut_at(&roots, &a, &Cut::Files);
    let node = roots.state.path.join("secrets/node");
    std::fs::create_dir_all(&node).unwrap();
    std::fs::write(node.join(".tls_pkcs12_password.pair"), b"a staged pair").unwrap();
    let of_a = mark_bytes(&roots);
    let (ran, _) = taken_over(&roots, &b, true);
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("a restore here did not finish, so no start runs")
            && refused.contains("--state-dir <that directory>")
            && !refused.contains("Start the server once"),
        "{refused}"
    );
    assert_eq!(mark_bytes(&roots), of_a);
}

/// A mark whose advice alone changes while the run waits for its claim stops the run, since the
/// second read compares every byte. Break: compare the marks as they read.
#[test]
fn a_mark_whose_advice_changes_under_the_claim_stops_the_run() {
    let (_dir, roots, a, b) = a_node_with_two_archives();
    cut_at(&roots, &a, &Cut::Files);
    let path = state::backup::unfinished_path(&roots.state.path);
    let changed = path.clone();
    let run: Box<dyn FnMut()> = Box::new(move || {
        let text = std::fs::read_to_string(&changed).unwrap();
        let advice = text.lines().last().unwrap().to_owned();
        std::fs::write(
            &changed,
            text.replacen(&advice, "Finish it with this build.", 1),
        )
        .unwrap();
    });
    crate::cli::restore::RESTORE_RUNS_AT
        .with(|runs| *runs.borrow_mut() = Some(("after the claim", run)));
    let (ran, _) = taken_over(&roots, &b, true);
    crate::cli::restore::RESTORE_RUNS_AT.with(|runs| *runs.borrow_mut() = None);
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("changed while this run waited for the claim"),
        "{refused}"
    );
}

/// The rule of the query log names the cause that the plan gives: a record of the place of the
/// query log that does not read, for a B that keeps the query log on disk, and the empty state
/// root as the way that always works. Break: a cause guessed from the archive.
#[test]
fn the_rule_of_the_query_log_names_the_cause_of_the_plan() {
    let (_dir, roots, a, b) = a_node_with_two_archives();
    cut_at(&roots, &a, &Cut::Files);
    std::fs::write(roots.state.path.join("telemetry.place"), b"not a place").unwrap();
    let (ran, _) = taken_over(&roots, &b, true);
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("this run leaves the query log out")
            && !refused.contains("in memory")
            && refused.contains("mend it and run this again")
            && refused.contains("--state-dir <that directory>"),
        "{refused}"
    );
}

/// B, which a check of the stage refuses for what it holds, is refused with words of a run that
/// replaces a restore, not with the words that send the operator back to finish that restore.
/// Break: the words of a run under the mark of another archive.
#[test]
fn a_refused_archive_of_a_takeover_is_not_sent_back_to_the_restore_it_replaces() {
    let (dir, roots, a, b) = a_node_with_two_archives();
    cut_at(&roots, &a, &Cut::Files);
    let crafted = dir.path().join("crafted.tar.gz");
    state::backup::older_archive::rewritten(&b, &crafted, None, |state, _| {
        std::fs::write(state.join("generations/current"), "x\n").unwrap();
    });
    let (ran, _) = taken_over(&roots, &crafted, true);
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("This run replaces the unfinished restore of another archive")
            && refused.contains("with --state-dir and --config-dir that name other directories")
            && refused.contains(super::super::restore_takeover::TAKEOVER_STAYS)
            && !refused.contains("Finish that restore first"),
        "{refused}"
    );
}

/// A refusal of the setup under the mark of A, in the hold before the publication, says that the
/// mark of that restore stays. Break: the words of a run again.
#[test]
fn a_refusal_of_the_setup_under_the_mark_of_another_archive_says_its_mark_stays() {
    let (_dir, roots, a, b) = a_node_with_two_archives();
    cut_at(&roots, &a, &Cut::Files);
    let of_a = mark_bytes(&roots);
    for at in 0..3 {
        state::backup::set_setup_for_tests(match at {
            2 => Err(state::backup::Unsupported::Moved {
                root: state::backup::Root::State,
                path: roots.state.path.clone(),
            }),
            _ => Ok(state::backup::Setup::for_tests([false, false])),
        });
    }
    let (ran, _) = taken_over(&roots, &b, true);
    let refused = ran.unwrap_err();
    assert!(
        refused.ends_with(super::super::restore_takeover::TAKEOVER_STAYS)
            && !refused.contains(crate::cli::restore_lines::MARK_STAYS),
        "{refused}"
    );
    assert_eq!(mark_bytes(&roots), of_a);
}

/// A state root whose path cannot be looked at is not taken for one with no mark: the words name
/// the path and the error. Break: every error taken for no mark.
#[test]
fn a_state_root_that_cannot_be_looked_at_is_not_taken_for_no_mark() {
    use std::os::unix::fs::PermissionsExt as _;
    if rustix::process::geteuid().is_root() {
        return;
    }
    let (_dir, roots, a, b) = a_node_with_two_archives();
    cut_at(&roots, &a, &Cut::Files);
    let parent = roots.state.path.parent().unwrap().join("closed");
    std::fs::create_dir(&parent).unwrap();
    let hidden = Roots {
        config: roots.config.clone(),
        state: Decided {
            path: parent.join("state"),
            source: Source::Flag,
        },
        runtime: roots.runtime.clone(),
    };
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o000)).unwrap();
    let (ran, _) = taken_over(&hidden, &b, true);
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("cannot be looked at")
            && !refused.contains("no restore stands unfinished"),
        "{refused}"
    );
}

/// A report that fails at its first write that holds the text given.
struct FailsAt(&'static str, String);

impl std::io::Write for FailsAt {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let text = String::from_utf8_lossy(bytes);
        if text.contains(self.0) {
            return Err(std::io::Error::other("the report broke"));
        }
        self.1.push_str(&text);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A plain A stopped after the rename of its new state file and before the removal of its
/// marker: a takeover finishes it by the removal of the marker, and a report that fails at the
/// list then gives a refusal that says that the finish came first. The marker of A is gone and the
/// mark of A keeps its bytes. Break: count a finish as done only where it moved a file.
#[test]
fn a_refusal_after_a_finish_that_deleted_the_marker_says_so() {
    let (dir, roots, _a, b) = a_node_with_two_archives();
    let plain = dir.path().join("plain.tar.gz");
    backup(&roots, Some(plain.clone()), false, None, "0.1.0").unwrap();
    state::publish::stop_after_act(11);
    let (ran, _) = restored(&roots, &plain, true);
    assert!(ran.is_err());
    let marker = roots.state.path.join(state::publish::MARKER);
    assert!(marker.exists());
    let of_a = mark_bytes(&roots);
    let mut report = FailsAt("The archive does not hold these redactions", String::new());
    let refused =
        crate::cli::restore::restore_taking_over(&roots, &b, None, true, &mut report).unwrap_err();
    assert!(refused.contains("was finished first"), "{refused}");
    assert!(!marker.exists());
    assert_eq!(mark_bytes(&roots), of_a);
}

/// An older mark whose list beside it does not read, under a B that places a tree: a preview says
/// what --yes refuses and goes on, also over the marker of the publication of A, which it names,
/// and the run with --yes refuses before the finish, so the marker stays. Break: a preview that
/// stops at the refusal of --yes.
#[test]
fn a_preview_over_an_older_list_that_does_not_read_goes_on() {
    for publication in [false, true] {
        let (_dir, roots, a, b) = a_node_with_two_archives();
        let cut = match publication {
            true => Cut::Publication,
            false => Cut::Files,
        };
        cut_at(&roots, &a, &cut);
        super::restore_tree::as_an_older_mark(&roots, &a);
        std::fs::write(list_of(&roots), b"not a list").unwrap();
        let marker = roots.state.path.join(state::publish::MARKER);
        let held = std::fs::read(&marker).ok();
        let (ran, said) = taken_over(&roots, &b, false);
        ran.unwrap_or_else(|error| panic!("{publication}: {error}"));
        assert!(
            said.contains("with --yes, ")
                && said.contains("a restore of another archive started here, and its list")
                && said.contains("does not read"),
            "{publication}: {said}"
        );
        // A preview that said a refusal of --yes asks for no run, over the marker too.
        assert!(!said.contains("again with --yes"), "{publication}: {said}");
        if publication {
            assert!(said.contains(&marker.display().to_string()), "{said}");
        } else {
            assert!(
                said.contains(
                    "nothing was replaced. The run with --yes is refused, as the lines above say"
                ),
                "{said}"
            );
        }
        let (ran, _) = taken_over(&roots, &b, true);
        assert!(ran.unwrap_err().contains("does not read"), "{publication}");
        assert_eq!(std::fs::read(&marker).ok(), held, "{publication}");
    }
}

/// A mark of the fourth form with its list, and an older list left beside it, as a rewrite that
/// stopped before the removal of the older list leaves: a takeover goes by the list of the mark
/// and does not read the one beside it, so a leftover that does not read refuses nothing. Break:
/// read the older list where the mark holds one.
#[test]
fn a_takeover_reads_no_older_list_where_the_mark_holds_one() {
    let (_dir, roots, a, b) = a_node_with_two_archives();
    cut_at(&roots, &a, &Cut::Files);
    std::fs::write(list_of(&roots), b"not a list").unwrap();
    let (ran, said) = taken_over(&roots, &b, true);
    ran.unwrap_or_else(|error| panic!("{error}\n{said}"));
    assert!(said.contains(STRIPPED), "{said}");
    assert!(!state::backup::unfinished(&roots.state.path));
}

/// A preview of a takeover by a B that places no tree, over the marker of a publication of a
/// plain A, names the marker and promises no list. Break: the line on the list for every archive.
#[test]
fn a_preview_with_no_tree_over_a_marker_promises_no_list() {
    let (dir, roots, _a, _b) = a_node_with_two_archives();
    let plain = dir.path().join("plain.tar.gz");
    backup(&roots, Some(plain.clone()), false, None, "0.1.0").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    let other = dir.path().join("other.tar.gz");
    backup(&roots, Some(other.clone()), false, None, "0.1.0").unwrap();
    state::publish::stop_after_the_marker();
    let (ran, _) = restored(&roots, &plain, true);
    assert!(ran.is_err());
    let marker = roots.state.path.join(state::publish::MARKER);
    let (ran, said) = taken_over(&roots, &other, false);
    ran.unwrap();
    assert!(said.contains(&marker.display().to_string()), "{said}");
    assert!(!said.contains("the list of the redactions"), "{said}");
}

/// The environment of the child of [`a_death_at_each_stop_of_a_takeover_loses_nothing`]: the
/// folder of its roots, and its archive.
const CHILD_ROOT: &str = "TADORU_TEST_TAKEOVER_CHILD_ROOT";
const CHILD_ARCHIVE: &str = "TADORU_TEST_TAKEOVER_CHILD_ARCHIVE";

/// A run of `archive` that replaces a restore, in a child process of this test, which ends itself
/// at `step` with no unwind and no clean-up, as a crash there would.
fn taken_over_and_died_at(dir: &Path, archive: &Path, step: &str) {
    use std::os::unix::process::ExitStatusExt as _;
    let ended = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "cli::tests::restore_takeover::a_death_at_each_stop_of_a_takeover_loses_nothing",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_ROOT, dir)
        .env(CHILD_ARCHIVE, archive)
        .env("TADORU_TEST_RESTORE_ABORT", step)
        .output()
        .unwrap();
    assert_eq!(ended.status.signal(), Some(6), "{step}: {ended:?}");
    assert!(
        String::from_utf8_lossy(&ended.stderr).contains(&format!("reached {step}")),
        "{step}: {ended:?}"
    );
}

/// A run that replaces the restore of another archive and dies at each stop: before its mark,
/// after the sync of its temporary; after its mark is durable; after its publication; and after the
/// removal of its mark at the end. Before its mark,
/// the mark of A keeps its bytes, its list inside, and a run that replaces it again finishes.
/// After its mark, a run again of B finishes, and says the list of A stripped. After the end, no
/// mark stands, and a run of B runs as a first run. Break: write the mark in place, which the death
/// before the rename shows.
#[test]
fn a_death_at_each_stop_of_a_takeover_loses_nothing() {
    if let (Ok(dir), Ok(archive)) = (std::env::var(CHILD_ROOT), std::env::var(CHILD_ARCHIVE)) {
        let dir = PathBuf::from(dir);
        let decided = |name: &str| Decided {
            path: dir.join(name),
            source: Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        let _ = taken_over(&roots, Path::new(&archive), true);
        panic!("the child did not end at its step");
    }
    let of_b = |b: &Path| state::backup::fingerprint(&state::backup::manifest_of(b).unwrap());
    for step in [
        "mark:partial",
        "mark:written",
        "after the publication",
        "finished:unlinked",
    ] {
        let (dir, roots, a, b) = a_node_with_two_archives();
        cut_at(&roots, &a, &Cut::Files);
        let of_a = mark_bytes(&roots);
        taken_over_and_died_at(dir.path(), &b, step);
        match step {
            "mark:partial" => {
                assert_eq!(mark_bytes(&roots), of_a, "{step}");
                let (ran, said) = taken_over(&roots, &b, true);
                ran.unwrap_or_else(|error| panic!("{step}: {error}\n{said}"));
                assert!(said.contains(STRIPPED), "{step}: {said}");
            }
            "finished:unlinked" => {
                assert!(!state::backup::unfinished(&roots.state.path), "{step}");
                assert!(!list_of(&roots).exists(), "{step}");
                let (ran, said) = restored(&roots, &b, true);
                ran.unwrap_or_else(|error| panic!("{step}: {error}\n{said}"));
            }
            _ => {
                assert_eq!(marked(&roots), of_b(&b), "{step}");
                let (ran, said) = restored(&roots, &b, true);
                ran.unwrap_or_else(|error| panic!("{step}: {error}\n{said}"));
                assert!(said.contains(STRIPPED), "{step}: {said}");
            }
        }
        assert!(!state::backup::unfinished(&roots.state.path), "{step}");
        assert!(!list_of(&roots).exists(), "{step}");
    }
}

/// The chains A, B, A, each placing a tree: B replaces A after A's files and stops before its own
/// files, or after its publication, then A replaces B. In each chain A says the first read word for
/// word, every line of it, and B says it stripped. At the stop before B's files, the words say
/// that a restore may have started to replace the query log, and nothing of a tree placed. No run
/// says a list that it read itself. Breaks: a fresh read at each run that replaces a restore; the
/// words that a restore placed the query log.
#[test]
fn a_chain_of_takeovers_keeps_the_first_read() {
    use crate::cli::restore::RESTORE_STOPS_AT;
    for stop in ["before the files", "after the publication"] {
        let (_dir, roots, a, b) = a_node_with_two_archives();
        let first = cut_at(&roots, &a, &Cut::Files);
        super::restore_tree::every_line_in(&first);
        RESTORE_STOPS_AT.with(|at| at.set(Some(stop)));
        let (ran, said_b) = taken_over(&roots, &b, true);
        RESTORE_STOPS_AT.with(|at| at.set(None));
        assert!(
            ran.unwrap_err().contains("a test stopped the restore"),
            "{stop}"
        );
        assert!(said_b.contains(STRIPPED), "{stop}: {said_b}");
        assert!(!said_b.contains(KEPT), "{stop}: {said_b}");
        assert!(!said_b.contains("placed the query log"), "{stop}: {said_b}");
        let (ran, said_a) = taken_over(&roots, &a, true);
        ran.unwrap_or_else(|error| panic!("{stop}: {error}\n{said_a}"));
        assert!(said_a.contains(KEPT), "{stop}: {said_a}");
        assert!(!said_a.contains(STRIPPED), "{stop}: {said_a}");
        super::restore_tree::every_line_in(&said_a);
        assert!(!state::backup::unfinished(&roots.state.path), "{stop}");
    }
}

/// The state root of `roots` under a mark of the restore of `a`, which a first run of `a` left after
/// its files.
fn under_the_mark_of(roots: &Roots, a: &Path) -> Vec<u8> {
    cut_at(roots, a, &Cut::Files);
    mark_bytes(roots)
}

/// The refusals after the claim of a run that replaces a restore, each at the level of the binary
/// with its words, "Nothing was replaced", and the mark and the state file as they were: a file
/// that the run leaves sealed, an archive with no accounts and one with no ledger, each run whole,
/// and the marker of a publication of a third archive. Before the claim, a state root of the layout of an
/// older build refuses with nothing changed. Breaks: the arm of each taken out.
#[test]
fn each_refusal_of_a_takeover_after_its_claim_says_what_to_do() {
    let state_file = |roots: &Roots| std::fs::read(roots.state.path.join(state::STATE_FILE)).ok();

    // A file left sealed: an archive with a passphrase, run with none.
    let (dir, roots, a, _b) = a_node_with_two_archives();
    let passphrase = dir.path().join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase").unwrap();
    let sealed = dir.path().join("sealed.tar.gz");
    backup(
        &roots,
        Some(sealed.clone()),
        true,
        Some(&passphrase),
        "0.1.0",
    )
    .unwrap();
    let of_a = under_the_mark_of(&roots, &a);
    let before = state_file(&roots);
    let (ran, _) = taken_over(&roots, &sealed, true);
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("can only be replaced by an archive that this run opens whole")
            && refused.contains("Give the passphrase file of this archive")
            && refused.contains("Nothing was replaced"),
        "{refused}"
    );
    assert_eq!(mark_bytes(&roots), of_a);
    assert_eq!(state_file(&roots), before);

    // No accounts, and no ledger: B rewritten with no such entry, each through the whole run.
    for (entry, words) in [
        (state::backup::accounts_entry(), "no part with the accounts"),
        (state::backup::ledger_entry(), "no part with the ledger"),
    ] {
        let (dir, roots, a, b) = a_node_with_two_archives();
        let of_a = under_the_mark_of(&roots, &a);
        let before = state_file(&roots);
        let crafted = dir.path().join("crafted.tar.gz");
        state::backup::older_archive::rewritten(&b, &crafted, None, |state, manifest| {
            manifest.entries.retain(|found| found.path != entry);
            let _ = std::fs::remove_file(state.join(&entry));
        });
        let (ran, _) = taken_over(&roots, &crafted, true);
        let refused = ran.unwrap_err();
        assert!(
            refused.contains(words)
                && refused.contains("Use an archive of tadoru backup of this build")
                && refused.contains("Nothing was replaced"),
            "{refused}"
        );
        assert_eq!(mark_bytes(&roots), of_a);
        assert!(!roots.state.path.join(state::publish::MARKER).exists());
        assert_eq!(state_file(&roots), before);
    }

    // The marker of a publication of a third archive, under the mark of A.
    let (dir, roots, a, b) = a_node_with_two_archives();
    let c = dir.path().join("c.tar.gz");
    // A second later, so its manifest, and its fingerprint, differ from those of B.
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    backup(&roots, Some(c.clone()), true, None, "0.1.0").unwrap();
    let print =
        |path: &Path| state::backup::fingerprint(&state::backup::manifest_of(path).unwrap());
    assert_ne!(print(&c), print(&b));
    cut_at(&roots, &c, &Cut::Publication);
    let pinned = state::backup::PinnedRoot::open(&roots.state.path).unwrap();
    let node = state::backup::marked_node_witness(&pinned)
        .unwrap()
        .unwrap();
    let manifest = state::backup::manifest_of(&a).unwrap();
    state::backup::mark_unfinished(&pinned, &a, &manifest, &[], node).unwrap();
    let of_a = mark_bytes(&roots);
    let marker = roots.state.path.join(state::publish::MARKER);
    let held = std::fs::read(&marker).unwrap();
    let before = state_file(&roots);
    let (ran, _) = taken_over(&roots, &b, true);
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("is between its steps")
            && refused.contains("--state-dir <that directory>")
            && refused.contains("Nothing was replaced"),
        "{refused}"
    );
    assert_eq!(mark_bytes(&roots), of_a);
    assert_eq!(std::fs::read(&marker).unwrap(), held);
    assert_eq!(state_file(&roots), before);

    // The layout of an older build: a store of its own and no state file.
    let (_dir, roots, a, b) = a_node_with_two_archives();
    let of_a = under_the_mark_of(&roots, &a);
    let aside = roots.state.path.join("state.sqlite.kept");
    std::fs::rename(roots.state.path.join(state::STATE_FILE), &aside).unwrap();
    let older = roots.state.path.join(state::older_build::CONTROL);
    std::fs::write(&older, b"an older store").unwrap();
    let (ran, _) = taken_over(&roots, &b, true);
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("a store of a build before the state file")
            && refused.contains("--state-dir <that directory>")
            && refused.contains("Nothing was changed"),
        "{refused}"
    );
    assert_eq!(mark_bytes(&roots), of_a);
    assert!(older.exists() && aside.exists());
}

/// The lines of the list of the redactions in `said`, as a run says them.
fn list_lines(said: &str) -> Vec<&str> {
    said.lines().filter(|line| line.starts_with("- ")).collect()
}

/// A plain A stopped in its publication after the move of the state file, then a takeover by B
/// that dies after it finished that publication and before it read the list: the marker of A is
/// gone and the mark of A keeps its bytes. A takeover again says the list whole, line for line the
/// list that a preview of B says on a node of the same records with no mark. Break: the list read
/// before the finish.
#[test]
fn a_death_between_the_finish_and_the_list_loses_no_redaction() {
    let plain_cut = |roots: &Roots, dir: &Path| {
        let plain = dir.join("plain.tar.gz");
        backup(roots, Some(plain.clone()), false, None, "0.1.0").unwrap();
        state::publish::stop_after_the_move_of_the_file();
        let (ran, _) = restored(roots, &plain, true);
        assert!(ran.is_err());
    };
    let (twin_dir, twin, _a, twin_b) = a_node_with_two_archives();
    let (_, said) = restored(&twin, &twin_b, false);
    let expected: Vec<String> = list_lines(&said).into_iter().map(str::to_owned).collect();
    assert!(!expected.is_empty(), "{said}");
    drop(twin_dir);

    let (dir, roots, _a, b) = a_node_with_two_archives();
    plain_cut(&roots, dir.path());
    let marker = roots.state.path.join(state::publish::MARKER);
    assert!(marker.exists());
    let of_a = mark_bytes(&roots);
    taken_over_and_died_at(dir.path(), &b, "after the finish");
    assert!(!marker.exists());
    assert_eq!(mark_bytes(&roots), of_a);
    let (ran, said) = taken_over(&roots, &b, true);
    ran.unwrap_or_else(|error| panic!("{error}\n{said}"));
    assert_eq!(list_lines(&said), expected, "{said}");
}

/// The archive of the run, written over in place with the bytes of A while the run waits for its
/// claim, keeps its inode, so the held file reads A: the stage reads another manifest than the
/// first look, and the run refuses with nothing replaced. Break: no compare of the two manifests.
#[test]
fn an_archive_written_over_while_the_run_waits_refuses() {
    use std::os::unix::fs::MetadataExt as _;
    let (_dir, roots, a, b) = a_node_with_two_archives();
    cut_at(&roots, &a, &Cut::Files);
    let of_a = mark_bytes(&roots);
    let inode = std::fs::metadata(&b).unwrap().ino();
    let (from, to) = (a.clone(), b.clone());
    let run: Box<dyn FnMut()> = Box::new(move || {
        std::fs::write(&to, std::fs::read(&from).unwrap()).unwrap();
    });
    crate::cli::restore::RESTORE_RUNS_AT
        .with(|runs| *runs.borrow_mut() = Some(("after the claim", run)));
    let (ran, _) = taken_over(&roots, &b, true);
    crate::cli::restore::RESTORE_RUNS_AT.with(|runs| *runs.borrow_mut() = None);
    assert_eq!(std::fs::metadata(&b).unwrap().ino(), inode);
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("the archive changed while this run waited for the claim")
            && refused.contains("Nothing was replaced"),
        "{refused}"
    );
    assert_eq!(mark_bytes(&roots), of_a);
    assert!(!roots.state.path.join(state::publish::MARKER).exists());
}
