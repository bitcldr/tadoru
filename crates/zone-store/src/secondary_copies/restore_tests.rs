//! The tests of the delete of the files of every secondary that a restore makes: what goes and
//! what stays, a directory at a name, a link on the way, the pinned root, and each failure of the
//! delete, then a run again.

use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};

use super::*;

/// A state root under `top` with the files of two zones, a name that is no id, a link at the
/// name of a zone, and the files that a restore keeps: a journal, a stub, and a directory that a
/// move aside made. The paths that a restore deletes, in order.
fn seeded(top: &Path) -> (PathBuf, Vec<PathBuf>) {
    let root = top.join("state");
    let zones = root.join(crate::zones::DIR);
    let corp = zones.join("corp");
    let lab = zones.join("lab");
    for directory in [&corp, &lab, &zones.join("not an id"), &top.join("outside")] {
        std::fs::create_dir_all(directory).unwrap();
    }
    for (directory, name) in [
        (&corp, COPY),
        (&corp, CHECKED),
        (&corp, DAMAGED),
        (&corp, ".secondary.zone.12.3.tmp"),
        (&corp, ".secondary.checked.12.4.tmp"),
        (&corp, NEXT),
        (&corp, ".signed.next.12.5.tmp"),
        (&corp, COMMITTED),
        (&corp, "signed.zone.damaged"),
        (&corp, "signed.next.foreign"),
        (&corp, "journal"),
        (&corp, "stub.zone"),
        (&lab, COPY),
        (&zones.join("not an id"), COPY),
        (&top.join("outside"), COPY),
        (&top.join("outside"), COMMITTED),
    ] {
        std::fs::write(directory.join(name), name).unwrap();
    }
    std::fs::create_dir(corp.join(format!("{CHECKED}.{ASIDE}"))).unwrap();
    std::os::unix::fs::symlink(top.join("outside"), zones.join("linked")).unwrap();
    let deleted = [
        ".secondary.checked.12.4.tmp",
        ".secondary.zone.12.3.tmp",
        ".signed.next.12.5.tmp",
        CHECKED,
        COPY,
        DAMAGED,
        NEXT,
    ]
    .iter()
    .map(|name| corp.join(name))
    .chain([lab.join(COPY)])
    .collect();
    (root, deleted)
}

/// The delete of a restore under `root`, through its descriptor.
fn removed(root: &Path) -> Result<Vec<PathBuf>, PlaceError> {
    let held = std::fs::File::open(root).unwrap();
    remove_for_restore(held.as_fd(), root)
}

/// Each name under `directory`, sorted.
fn names_in(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// The delete of a restore takes every file of a secondary of every zone, the copy, its check, the
/// damaged copy and the temporary files, and the next signed version with its temporary file. It
/// keeps the signed version, its damaged copy, the journal, the stub, a directory set aside,
/// a name that is no id and the target of a link at the name of a zone. The listing of the preview
/// names exactly what the delete removes, and a run again finds nothing. Break: leave
/// `secondary.zone.damaged` out of the delete, and the listing and the delete disagree.
#[test]
fn a_restore_deletes_every_file_of_a_secondary_and_keeps_the_rest() {
    let top = tempfile::tempdir().unwrap();
    let (root, deleted) = seeded(top.path());
    assert_eq!(restore_deletes(&root).unwrap(), deleted);
    assert_eq!(removed(&root).unwrap(), deleted);
    let zones = root.join(crate::zones::DIR);
    assert_eq!(
        names_in(&zones.join("corp")),
        [
            "journal",
            "secondary.checked.aside",
            "signed.next.foreign",
            COMMITTED,
            "signed.zone.damaged",
            "stub.zone"
        ]
    );
    assert!(names_in(&zones.join("lab")).is_empty());
    assert_eq!(names_in(&zones.join("not an id")), [COPY]);
    assert_eq!(names_in(&top.path().join("outside")), [COPY, COMMITTED]);
    assert!(restore_deletes(&root).unwrap().is_empty());
    assert!(removed(&root).unwrap().is_empty());
}

/// What [`kept_signed`] lists under `root`: each path, with what stands there where it is no file.
fn kept(root: &Path) -> Vec<(PathBuf, Option<&'static str>)> {
    kept_signed(root)
        .into_iter()
        .map(|kept| match kept {
            KeptSigned::File(path) => (path, None),
            KeptSigned::Other(path, what) => (path, Some(what)),
            KeptSigned::Unread(error) => panic!("{error}"),
        })
        .collect()
}

/// The listing of the signed versions that a restore keeps names the `signed.zone` of each zone,
/// before and after the delete, and nothing where no `zones` stands. The target of a link at the
/// name of a zone is not one. A link and a directory at the name are named as what they are, and
/// the target of the link stays as it is. Breaks: list the names that the delete takes; call every
/// entry a file.
#[test]
fn the_signed_versions_that_a_restore_keeps_are_listed() {
    let top = tempfile::tempdir().unwrap();
    assert!(kept(top.path()).is_empty());
    let (root, _) = seeded(top.path());
    let zones = root.join(crate::zones::DIR);
    let target = top.path().join("outside").join(COMMITTED);
    std::os::unix::fs::symlink(&target, zones.join("lab").join(COMMITTED)).unwrap();
    std::fs::create_dir_all(zones.join("mid").join(COMMITTED)).unwrap();
    let expected = [
        (zones.join("corp").join(COMMITTED), None),
        (zones.join("lab").join(COMMITTED), Some("a symbolic link")),
        (zones.join("mid").join(COMMITTED), Some("a directory")),
    ];
    assert_eq!(kept(&root), expected);
    removed(&root).unwrap();
    assert_eq!(kept(&root), expected);
    assert_eq!(std::fs::read(&target).unwrap(), COMMITTED.as_bytes());
}

/// The listing of the kept versions reads alone: with no `openat2` and with a mount at the zone,
/// it names the file where nothing is to delete, and the delete finds nothing to refuse. Where a
/// `signed.next` stands there too, the delete still refuses. A `zones` that does not read is one
/// entry of the listing and no refusal. Break: open the zone of the listing as a delete opens it.
#[test]
fn a_listing_of_the_kept_versions_refuses_nothing() {
    use super::place::hooks::BENEATH;
    use rustix::io::Errno;
    let top = tempfile::tempdir().unwrap();
    let root = top.path().join("state");
    let corp = root.join("zones/corp");
    std::fs::create_dir_all(&corp).unwrap();
    std::fs::write(corp.join(COMMITTED), COMMITTED).unwrap();
    let refusing =
        |errno| BENEATH.with(|next| *next.borrow_mut() = Some((String::from("corp"), errno)));
    for errno in [Errno::NOSYS, Errno::PERM, Errno::XDEV] {
        refusing(errno);
        assert_eq!(kept(&root), [(corp.join(COMMITTED), None)], "{errno}");
        assert!(restore_deletes(&root).unwrap().is_empty(), "{errno}");
        std::fs::write(corp.join(NEXT), NEXT).unwrap();
        refusing(errno);
        assert_eq!(kept(&root), [(corp.join(COMMITTED), None)], "{errno}");
        restore_deletes(&root).unwrap_err();
        std::fs::remove_file(corp.join(NEXT)).unwrap();
    }
    let elsewhere = top.path().join("elsewhere");
    std::fs::rename(root.join("zones"), &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, root.join("zones")).unwrap();
    assert!(matches!(
        kept_signed(&root).as_slice(),
        [KeptSigned::Unread(PlaceError::DirectoryLink(_))]
    ));
}

/// The files of a restore are known by what their names find on the disk. Where the directory of a
/// zone folds case, `signed.next` finds a `SIGNED.NEXT`, which the preview names and the delete
/// removes, and `signed.zone` finds a `SIGNED.ZONE`, which is listed as kept: the hook of the look
/// stands for that. The control, with no hook: a disk that tells the two apart keeps the file in
/// upper case, which nothing reads. Break: compare the names of the listing alone.
#[test]
fn a_file_of_a_zone_is_known_by_what_its_name_finds() {
    use super::place::hooks::FOUND;
    let top = tempfile::tempdir().unwrap();
    let root = top.path().join("state");
    let corp = root.join("zones/corp");
    std::fs::create_dir_all(&corp).unwrap();
    let upper = [corp.join("SIGNED.NEXT"), corp.join("SIGNED.ZONE")];
    for path in &upper {
        std::fs::write(path, "a version").unwrap();
    }
    let folds = corp.join(NEXT).exists();
    if !folds {
        assert!(restore_deletes(&root).unwrap().is_empty());
        assert!(kept(&root).is_empty());
        assert!(removed(&root).unwrap().is_empty());
        assert!(upper[0].exists());
    }
    FOUND.with(|found| found.set(Some((COMMITTED, "SIGNED.ZONE"))));
    assert_eq!(kept(&root), [(corp.join(COMMITTED), None)]);
    FOUND.with(|found| found.set(Some((NEXT, "SIGNED.NEXT"))));
    assert_eq!(restore_deletes(&root).unwrap(), [corp.join(NEXT)]);
    assert_eq!(removed(&root).unwrap(), [corp.join(NEXT)]);
    FOUND.with(|found| found.set(None));
    assert!(!upper[0].exists() && upper[1].exists());
}

/// The directory of a zone whose name is an id only in lower case is the directory of that id
/// where `zones` folds case. Where it does not, nothing reads it and it stays. The two names beside
/// each other give one directory. Break: take the names that are ids as they stand alone.
#[test]
fn a_zone_directory_in_upper_case_is_the_zone_where_the_disk_folds_case() {
    let names = ["CORP", "corp", "Lab", "K\u{212a}", "a b"].map(String::from);
    let ids: Vec<String> = ids_of(&names)
        .iter()
        .map(|id| id.as_str().to_owned())
        .collect();
    assert_eq!(ids, ["corp", "kk", "lab"]);
    let top = tempfile::tempdir().unwrap();
    let root = top.path().join("state");
    let upper = root.join("zones/CORP");
    std::fs::create_dir_all(&upper).unwrap();
    std::fs::write(upper.join(NEXT), NEXT).unwrap();
    let folds = root.join("zones/corp").exists();
    assert_eq!(removed(&root).unwrap().len(), usize::from(folds));
    assert_eq!(upper.join(NEXT).exists(), !folds);

    // The hook of the open stands for a directory that folds case, in the listing of what goes, the
    // delete and the listing of what stays.
    for name in [NEXT, COMMITTED] {
        std::fs::write(upper.join(name), name).unwrap();
    }
    let corp = root.join("zones/corp");
    super::place::hooks::FOUND.with(|found| found.set(Some(("corp", "CORP"))));
    assert_eq!(restore_deletes(&root).unwrap(), [corp.join(NEXT)]);
    assert_eq!(kept(&root), [(corp.join(COMMITTED), None)]);
    assert_eq!(removed(&root).unwrap(), [corp.join(NEXT)]);
    super::place::hooks::FOUND.with(|found| found.set(None));
    assert_eq!(names_in(&upper), [COMMITTED]);
}

/// A directory at the name of the copy or of the damaged copy moves aside, as no deletion of a
/// file takes it, so it never blocks a run after the mark of a restore. Break: delete it as a file,
/// and the delete fails at each run.
#[test]
fn a_directory_at_a_name_that_a_restore_deletes_moves_aside() {
    let top = tempfile::tempdir().unwrap();
    let corp = top.path().join("state/zones/corp");
    for name in [COPY, DAMAGED] {
        std::fs::create_dir_all(corp.join(name)).unwrap();
    }
    let root = top.path().join("state");
    assert_eq!(
        restore_deletes(&root).unwrap(),
        [corp.join(COPY), corp.join(DAMAGED)]
    );
    removed(&root).unwrap();
    assert_eq!(
        names_in(&corp),
        [format!("{COPY}.{ASIDE}"), format!("{DAMAGED}.{ASIDE}")]
    );
}

/// A state root with no `zones` has nothing to delete. A link at `zones` is refused by both the
/// listing and the delete, and its target keeps every file. Break: follow the link.
#[test]
fn a_link_at_zones_is_refused_and_no_root_is_no_delete() {
    let top = tempfile::tempdir().unwrap();
    let root = top.path().join("state");
    std::fs::create_dir(&root).unwrap();
    assert!(restore_deletes(&root).unwrap().is_empty());
    assert!(removed(&root).unwrap().is_empty());
    let target = top.path().join("elsewhere");
    std::fs::create_dir_all(target.join("corp")).unwrap();
    std::fs::write(target.join("corp").join(COPY), "copy").unwrap();
    std::os::unix::fs::symlink(&target, root.join(crate::zones::DIR)).unwrap();
    assert!(matches!(
        restore_deletes(&root),
        Err(PlaceError::DirectoryLink(_))
    ));
    assert!(matches!(removed(&root), Err(PlaceError::DirectoryLink(_))));
    assert!(target.join("corp").join(COPY).exists());
}

/// The delete goes through the descriptor of the root that the restore pinned: where the path
/// names another directory now, through a link, the files of the pinned root go and those of the
/// target of the link stay. Break: open `zones` by the path.
#[test]
fn the_delete_goes_through_the_pinned_root() {
    let top = tempfile::tempdir().unwrap();
    let (root, _) = seeded(top.path());
    let held = std::fs::File::open(&root).unwrap();
    let moved = top.path().join("state.moved");
    std::fs::rename(&root, &moved).unwrap();
    let other = tempfile::tempdir().unwrap();
    let (target, _) = seeded(other.path());
    std::os::unix::fs::symlink(&target, &root).unwrap();
    let gone = remove_for_restore(held.as_fd(), &root).unwrap();
    assert_eq!(gone.len(), 8);
    assert!(names_in(&moved.join("zones/lab")).is_empty());
    assert_eq!(names_in(&target.join("zones/lab")), [COPY]);
    assert!(target.join("zones/corp").join(DAMAGED).exists());
}

/// A deletion that fails, a stop after the first file, and a sync that fails each give an error
/// with what went before it gone, and a run again deletes the rest. Break: count a failed delete
/// as done, and the run again has nothing to do while a file stands.
#[test]
fn a_delete_that_fails_at_each_point_finishes_at_a_run_again() {
    for fault in [
        RestoreFault::Unlink,
        RestoreFault::StopAfterOne,
        RestoreFault::Sync,
    ] {
        let top = tempfile::tempdir().unwrap();
        let (root, deleted) = seeded(top.path());
        fail_next_restore_delete_at(fault);
        let error = removed(&root).unwrap_err().to_string();
        assert!(error.contains("failed in a test"), "{fault:?}: {error}");
        let left = restore_deletes(&root).unwrap();
        let expected = match fault {
            RestoreFault::Unlink => deleted.len(),
            RestoreFault::StopAfterOne => deleted.len() - 1,
            RestoreFault::Sync => 1,
        };
        assert_eq!(left.len(), expected, "{fault:?}");
        assert_eq!(removed(&root).unwrap(), left, "{fault:?}");
        assert!(restore_deletes(&root).unwrap().is_empty(), "{fault:?}");
    }
}

/// A state root under `top` with the copy and the check of the zone `corp` alone. The state root.
fn one_zone(top: &Path) -> PathBuf {
    let root = top.join("state");
    let corp = root.join(crate::zones::DIR).join("corp");
    std::fs::create_dir_all(&corp).unwrap();
    for name in [COPY, CHECKED] {
        std::fs::write(corp.join(name), name).unwrap();
    }
    root
}

/// A run again of the restore delete syncs the directory of each zone, also one whose files the
/// run before deleted before its sync failed: with that sync failing again, the run again fails,
/// so the restore keeps its mark, and a third run finishes. Break: sync only a directory where a
/// file went, and the run again succeeds with nothing synced.
#[test]
fn a_run_again_syncs_a_directory_whose_files_went_before() {
    let top = tempfile::tempdir().unwrap();
    let root = one_zone(top.path());
    fail_next_restore_delete_at(RestoreFault::Sync);
    removed(&root).unwrap_err();
    assert!(restore_deletes(&root).unwrap().is_empty(), "the files went");
    fail_next_restore_delete_at(RestoreFault::Sync);
    let error = removed(&root).unwrap_err().to_string();
    assert!(
        error.contains("Sync of the delete failed in a test"),
        "{error}"
    );
    assert!(removed(&root).unwrap().is_empty());
}

/// A run again with no `openat2` syncs the directory of a zone with nothing left to delete too: the
/// run before can have had `openat2`, deleted the one file and stopped before its sync. The sync
/// that fails keeps the mark, and the run that ends synced that directory. Breaks: pass such a
/// directory over, and give it back with no sync.
#[test]
fn a_run_again_with_no_openat2_syncs_a_directory_with_nothing_to_delete() {
    use super::place::hooks::{FAIL_SYNC_OF, SYNCED};
    let top = tempfile::tempdir().unwrap();
    let root = top.path().join("state");
    let corp = root.join("zones/corp");
    std::fs::create_dir_all(&corp).unwrap();
    std::fs::write(corp.join(NEXT), NEXT).unwrap();
    fail_next_restore_delete_at(RestoreFault::Sync);
    removed(&root).unwrap_err();
    assert!(names_in(&corp).is_empty(), "the file went");
    // The fault is in the sync of this directory itself.
    FAIL_SYNC_OF.with(|next| *next.borrow_mut() = Some(corp.clone()));
    with_no_openat2();
    let error = removed(&root).unwrap_err().to_string();
    assert!(error.contains("Sync failed in a test"), "{error}");
    let synced = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let seen = std::rc::Rc::clone(&synced);
    SYNCED.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |path: &Path| {
            seen.borrow_mut().push(path.to_path_buf());
        }));
    });
    with_no_openat2();
    assert!(removed(&root).unwrap().is_empty());
    SYNCED.with(|hook| *hook.borrow_mut() = None);
    assert_eq!(*synced.borrow(), [corp]);
}

/// [`remove`], as a reset calls it, syncs the directory of the zone also where its files went in a
/// run before whose sync failed, so a reset again makes them durable. Break: sync only where a file
/// went.
#[test]
fn a_remove_again_syncs_the_directory_after_a_failed_sync() {
    use super::place::hooks::{FAIL, Fail};
    let top = tempfile::tempdir().unwrap();
    let root = one_zone(top.path());
    let id = ZoneId::new("corp").unwrap();
    FAIL.with(|fail| *fail.borrow_mut() = Some(Fail::Sync));
    remove(&root, &id).unwrap_err();
    assert!(!path(&root, &id).exists());
    FAIL.with(|fail| *fail.borrow_mut() = Some(Fail::Sync));
    assert!(matches!(remove(&root, &id), Err(PlaceError::Io { .. })));
    assert!(!remove(&root, &id).unwrap());
}

/// [`remove`] moves a directory at the name of the copy aside, as at the name of its check, so a
/// reset at such a zone ends rather than fails at each run. Break: delete it as a file, and each
/// run fails with `is a directory`.
#[test]
fn a_remove_moves_a_directory_at_the_copy_aside() {
    let top = tempfile::tempdir().unwrap();
    let root = one_zone(top.path());
    let id = ZoneId::new("corp").unwrap();
    std::fs::remove_file(path(&root, &id)).unwrap();
    std::fs::create_dir(path(&root, &id)).unwrap();
    std::fs::write(path(&root, &id).join("inside"), "x").unwrap();
    assert!(remove(&root, &id).unwrap());
    let corp = root.join("zones/corp");
    assert_eq!(names_in(&corp), [format!("{COPY}.{ASIDE}")]);
    assert!(corp.join(format!("{COPY}.{ASIDE}/inside")).is_file());
}

/// A copy of the zone `id` at serial 1, for a stage.
fn a_copy(id: &ZoneId) -> Copy {
    let apex = Name::from_text("lab.example").unwrap();
    let text = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 10.0.0.53\n";
    let zone = zone::Zone::read(id.clone(), apex.clone(), text).unwrap();
    Copy::whole(id.clone(), apex, zone.holds().cloned().collect()).unwrap()
}

/// The primary, the time of the transfer and the deadline of a stage in these tests.
fn a_transfer() -> (SocketAddr, SystemTime, SystemTime) {
    let at = UNIX_EPOCH + Duration::from_secs(1_795_946_400);
    (
        "10.0.0.53:53".parse().unwrap(),
        at,
        at + Duration::from_secs(600),
    )
}

/// The stage of [`a_copy`] of `id` under `root`.
fn staged(root: &Path, id: &ZoneId) -> Result<Staged, PlaceError> {
    let (from, at, expires) = a_transfer();
    stage(root, id, &a_copy(id), from, at, expires, CopyMark::Absent)
}

/// The next open beneath of the directory of `corp` meets a system with no `openat2`.
fn with_no_openat2() {
    no_openat2_at("corp");
}

/// The next open beneath of the directory of the zone `id` meets a system with no `openat2`.
fn no_openat2_at(id: &str) {
    use super::place::hooks::BENEATH;
    BENEATH.with(|next| {
        *next.borrow_mut() = Some((String::from(id), rustix::io::Errno::NOSYS));
    });
}

/// A check of [`a_copy`], as its load writes it.
fn a_check() -> Checked {
    let (from, at, expires) = a_transfer();
    Checked::new(Serial::new(1), at, expires, from)
}

/// Where a file of a secondary must go, a system with no `openat2` refuses the listing, the
/// restore delete, a remove, a move aside and a stage over a copy, with words of their own, and
/// nothing changes. Break: fall back to an open that crosses mounts where a file stands.
#[test]
fn no_openat2_refuses_a_change_where_a_file_must_go() {
    let top = tempfile::tempdir().unwrap();
    let root = one_zone(top.path());
    let id = ZoneId::new("corp").unwrap();
    with_no_openat2();
    assert!(matches!(
        restore_deletes(&root),
        Err(PlaceError::NoBeneath(_))
    ));
    with_no_openat2();
    assert!(matches!(removed(&root), Err(PlaceError::NoBeneath(_))));
    with_no_openat2();
    let error = remove(&root, &id).unwrap_err().to_string();
    assert!(error.contains("openat2"), "{error}");
    with_no_openat2();
    assert!(matches!(
        set_aside(&root, &id),
        Err(PlaceError::NoBeneath(_))
    ));
    with_no_openat2();
    assert!(matches!(staged(&root, &id), Err(PlaceError::NoBeneath(_))));
    assert_eq!(names_in(&root.join("zones/corp")), [CHECKED, COPY]);
}

/// Where no file of a secondary stands, a system with no `openat2` changes nothing for a remove
/// and a restore, which go on, and a first copy stages and installs, so a new secondary transfers
/// on any system. A stage over that copy is then refused. Break: refuse every change with no
/// `openat2`, and a new secondary never leaves the removals and never transfers.
#[test]
fn no_openat2_passes_a_zone_with_no_file_of_a_secondary() {
    let top = tempfile::tempdir().unwrap();
    let root = top.path().join("state");
    let corp = root.join("zones/corp");
    std::fs::create_dir_all(&corp).unwrap();
    std::fs::write(corp.join("journal"), "a journal").unwrap();
    let id = ZoneId::new("corp").unwrap();
    with_no_openat2();
    assert!(!remove(&root, &id).unwrap());
    with_no_openat2();
    assert!(restore_deletes(&root).unwrap().is_empty());
    with_no_openat2();
    assert!(removed(&root).unwrap().is_empty());
    with_no_openat2();
    assert!(
        remove_all_but(&root, &BTreeSet::new())
            .unwrap()
            .failed()
            .is_empty()
    );
    with_no_openat2();
    let installed = staged(&root, &id).unwrap().install().unwrap();
    assert!(corp.join(COPY).is_file());
    installed.write_checked(&a_check()).unwrap();
    assert!(corp.join(CHECKED).is_file());
    with_no_openat2();
    assert!(matches!(staged(&root, &id), Err(PlaceError::NoBeneath(_))));
}

/// With no `openat2`, the plain open serves the first copy of a zone alone: a stage where any file
/// of the store stands, a damaged copy included, and a check written on its own, are refused.
/// Breaks: let the fallback pass a directory with a file of the store, or let a check on its own
/// take the fallback, and the write goes where no mount was ruled out.
#[test]
fn no_openat2_writes_nothing_but_a_first_copy() {
    let top = tempfile::tempdir().unwrap();
    let root = top.path().join("state");
    let corp = root.join("zones/corp");
    std::fs::create_dir_all(&corp).unwrap();
    let id = ZoneId::new("corp").unwrap();
    std::fs::write(corp.join(DAMAGED), "a damaged copy").unwrap();
    with_no_openat2();
    assert!(matches!(staged(&root, &id), Err(PlaceError::NoBeneath(_))));
    std::fs::remove_file(corp.join(DAMAGED)).unwrap();
    std::fs::write(corp.join(COPY), "a copy").unwrap();
    with_no_openat2();
    assert!(matches!(
        write_checked(&root, &id, &a_check()),
        Err(PlaceError::NoBeneath(_))
    ));
    std::fs::remove_file(corp.join(COPY)).unwrap();
    with_no_openat2();
    assert!(matches!(
        write_checked(&root, &id, &a_check()),
        Err(PlaceError::NoBeneath(_))
    ));
    assert!(names_in(&corp).is_empty());
}

/// The sweep of a start syncs the directory of each zone that it visits, also one whose files
/// went in a start before whose sync failed: with that sync failing again, the zone fails again,
/// and a third start finds it done. Break: sync only where a file went, and the second start
/// names no failure with nothing synced.
#[test]
fn the_sweep_syncs_a_directory_whose_files_went_before() {
    use super::place::hooks::{FAIL, Fail};
    let top = tempfile::tempdir().unwrap();
    let root = one_zone(top.path());
    let id = ZoneId::new("corp").unwrap();
    let failed = |swept: &Swept| {
        swept
            .failed()
            .iter()
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>()
    };
    FAIL.with(|fail| *fail.borrow_mut() = Some(Fail::Sync));
    let first = remove_all_but(&root, &BTreeSet::new()).unwrap();
    assert_eq!(failed(&first), std::slice::from_ref(&id));
    assert!(!path(&root, &id).exists());
    FAIL.with(|fail| *fail.borrow_mut() = Some(Fail::Sync));
    let again = remove_all_but(&root, &BTreeSet::new()).unwrap();
    assert_eq!(
        failed(&again),
        std::slice::from_ref(&id),
        "the sweep again syncs"
    );
    let third = remove_all_but(&root, &BTreeSet::new()).unwrap();
    assert!(third.failed().is_empty() && third.removed().is_empty());
}

/// [`remove`] moves a directory at a temporary name of the store aside, as at the name of the
/// copy, so a reset there ends. Break: delete it as a file, and each run fails.
#[test]
fn a_remove_moves_a_directory_at_a_temporary_name_aside() {
    let top = tempfile::tempdir().unwrap();
    let root = one_zone(top.path());
    let id = ZoneId::new("corp").unwrap();
    let corp = root.join("zones/corp");
    let temporary = ".secondary.zone.5.6.tmp";
    std::fs::create_dir(corp.join(temporary)).unwrap();
    assert!(remove(&root, &id).unwrap());
    assert_eq!(names_in(&corp), [format!("{temporary}.{ASIDE}")]);
}

/// The tests of a mount run in a child of this test binary, as root of a user and mount namespace
/// of its own, where it may mount. They skip where this user makes no such namespace.
mod mounts {
    use std::os::fd::AsFd as _;
    use std::path::Path;
    use std::process::Command;

    use super::super::*;
    use super::seeded;

    /// The variable that names the mark of a child, and tells it that it is the child.
    const MARK: &str = "TADORU_COPIES_NAMESPACE_MARK";

    /// Run `check` in a child of this test binary, as root of a user and mount namespace of its
    /// own, where `test` is the full name of the test that calls this. A child that ran no test
    /// fails the parent.
    fn in_a_namespace(test: &str, check: impl FnOnce()) {
        if let Some(mark) = std::env::var_os(MARK) {
            check();
            std::fs::write(mark, "ran\n").unwrap();
            return;
        }
        let works = Command::new("unshare")
            .args(["-Urm", "true"])
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        if !works {
            eprintln!("skipped: this user makes no user and mount namespace of its own");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mark = dir.path().join("mark");
        let status = Command::new("unshare")
            .arg("-Urm")
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", test, "--test-threads", "1", "--quiet"])
            .env(MARK, &mark)
            .status()
            .unwrap();
        assert!(status.success(), "the child said {status}");
        assert!(mark.exists(), "the child ran no test");
    }

    /// Mount `source` over `target`, in the namespace of the child.
    fn bind(source: &Path, target: &Path) {
        let status = Command::new("mount")
            .arg("--bind")
            .arg(source)
            .arg(target)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "mount over {}: {status}",
            target.display()
        );
    }

    /// The files of another node, bind-mounted at the directory of a zone, are never changed: the
    /// listing of the preview, the restore delete, a remove of a reset, the sweep of a start, a move
    /// aside, the delete of the temporary files, a stage and a check each refuse the mount, and
    /// every file of the other node stays. A mount there with no file of a secondary changes
    /// nothing, so a remove and a restore go on, and a stage is refused. The control: with no
    /// mount, the restore delete takes the files. Breaks: open the directory of a zone with
    /// `O_NOFOLLOW` alone, which crosses a mount, or open a zone by the plain open in one of them.
    #[test]
    fn a_mount_at_a_zone_is_never_crossed() {
        in_a_namespace(
            "secondary_copies::restore_tests::mounts::a_mount_at_a_zone_is_never_crossed",
            || {
                let top = tempfile::tempdir().unwrap();
                let (root, _) = seeded(top.path());
                let other = tempfile::tempdir().unwrap();
                let (other_root, _) = seeded(other.path());
                let source = other_root.join("zones/lab");
                for name in [CHECKED, ".secondary.zone.7.8.tmp"] {
                    std::fs::write(source.join(name), name).unwrap();
                }
                let target = root.join("zones/lab");
                bind(&source, &target);
                let id = ZoneId::new("lab").unwrap();
                let mount = |result: Result<(), PlaceError>, call: &str| {
                    assert!(
                        matches!(result, Err(PlaceError::MountPoint(_))),
                        "{call}: {result:?}"
                    );
                };
                let held = std::fs::File::open(&root).unwrap();
                mount(restore_deletes(&root).map(drop), "restore_deletes");
                mount(
                    remove_for_restore(held.as_fd(), &root).map(drop),
                    "remove_for_restore",
                );
                mount(remove(&root, &id).map(drop), "remove");
                mount(set_aside(&root, &id).map(drop), "set_aside");
                mount(remove_strays(&root, &id).map(drop), "remove_strays");
                mount(super::staged(&root, &id).map(drop), "stage");
                let (from, at, expires) = super::a_transfer();
                let checked = Checked::new(Serial::new(1), at, expires, from);
                mount(write_checked(&root, &id, &checked), "write_checked");
                let swept = remove_all_but(&root, &BTreeSet::new()).unwrap();
                assert!(
                    swept
                        .failed()
                        .iter()
                        .any(|(failed, why)| failed == &id
                            && matches!(why, PlaceError::MountPoint(_))),
                    "{:?}",
                    swept.failed()
                );
                let mut names = super::names_in(&source);
                names.sort();
                assert_eq!(names, [".secondary.zone.7.8.tmp", CHECKED, COPY]);
                assert!(other_root.join("zones/corp").join(DAMAGED).exists());
                let status = Command::new("umount").arg(&target).status().unwrap();
                assert!(status.success());

                // A mount with no file of a secondary: nothing to delete, so nothing is refused but
                // a write there.
                let empty = tempfile::tempdir().unwrap();
                bind(empty.path(), &target);
                assert!(!remove(&root, &id).unwrap());
                assert!(
                    !restore_deletes(&root)
                        .unwrap()
                        .iter()
                        .any(|path| path.starts_with(&target))
                );
                mount(
                    super::staged(&root, &id).map(drop),
                    "stage over an empty mount",
                );
                let status = Command::new("umount").arg(&target).status().unwrap();
                assert!(status.success());
                assert!(!remove_for_restore(held.as_fd(), &root).unwrap().is_empty());
            },
        );
    }

    /// A start takes no copy beneath a mount at the directory of a zone, also on a system with no
    /// `openat2`, where another device stands for the mount: a bind mount of the same device is
    /// then not told apart. With no `openat2`, a stage at a mount of another device, here a tmpfs
    /// with no file in it, is refused by the device too.
    /// The copy of a local root at a mount is refused as the copy of a secondary is.
    /// Breaks: read the copy of a start by the plain open, or take every device in the fallback,
    /// or let the read of a root at a start skip the mount.
    #[test]
    fn a_mount_at_a_zone_gives_a_start_no_copy() {
        in_a_namespace(
            "secondary_copies::restore_tests::mounts::a_mount_at_a_zone_gives_a_start_no_copy",
            || {
                let top = tempfile::tempdir().unwrap();
                let (root, _) = seeded(top.path());
                let other = tempfile::tempdir().unwrap();
                let (other_root, _) = seeded(other.path());
                let target = root.join("zones/lab");
                let id = ZoneId::new("lab").unwrap();
                let apex = Name::from_text("lab.example").unwrap();
                let mount = |read: Result<Option<Stored>, CopyUnread>, at: &str| {
                    assert!(
                        matches!(read, Err(CopyUnread::Place(PlaceError::MountPoint(_)))),
                        "{at}: {read:?}"
                    );
                };
                bind(&other_root.join("zones/lab"), &target);
                mount(
                    read_at_start(&root, &id, &apex, Signer::Refused),
                    "a bind mount",
                );
                // The copy of a local root at the zone is refused the same way.
                let root_read = read_root_at_start(&root, &id);
                assert!(
                    matches!(root_read, Err(CopyUnread::Place(PlaceError::MountPoint(_)))),
                    "the copy of a root: {root_read:?}"
                );
                let status = Command::new("umount").arg(&target).status().unwrap();
                assert!(status.success());

                let status = Command::new("mount")
                    .args(["-t", "tmpfs", "tmpfs"])
                    .arg(&target)
                    .status()
                    .unwrap();
                assert!(status.success(), "mount tmpfs: {status}");
                super::no_openat2_at("lab");
                assert!(matches!(
                    super::staged(&root, &id),
                    Err(PlaceError::MountPoint(_))
                ));
                super::no_openat2_at("lab");
                mount(
                    read_at_start(&root, &id, &apex, Signer::Refused),
                    "a tmpfs, no openat2",
                );
                let status = Command::new("umount").arg(&target).status().unwrap();
                assert!(status.success());
            },
        );
    }

    /// `zones` itself can be a mount, the volume of the operator for the zones: the deletes and
    /// the writes go on beneath it. Break: open `zones` with no mount crossed, and a node whose
    /// `zones` is a volume of its own never deletes nor writes a copy.
    #[test]
    fn a_mount_at_zones_is_the_volume_of_the_operator() {
        in_a_namespace(
            "secondary_copies::restore_tests::mounts::a_mount_at_zones_is_the_volume_of_the_operator",
            || {
                let top = tempfile::tempdir().unwrap();
                let (root, _) = seeded(top.path());
                let volume = tempfile::tempdir().unwrap();
                let (volume_root, deleted) = seeded(volume.path());
                bind(&volume_root.join("zones"), &root.join("zones"));
                let id = ZoneId::new("lab").unwrap();
                let held = std::fs::File::open(&root).unwrap();
                let rooted = |paths: Vec<PathBuf>| -> Vec<PathBuf> {
                    paths
                        .iter()
                        .map(|path| path.strip_prefix(&root).unwrap().to_path_buf())
                        .collect()
                };
                let expected: Vec<PathBuf> = deleted
                    .iter()
                    .map(|path| path.strip_prefix(&volume_root).unwrap().to_path_buf())
                    .collect();
                assert_eq!(rooted(restore_deletes(&root).unwrap()), expected);
                assert_eq!(
                    rooted(remove_for_restore(held.as_fd(), &root).unwrap()),
                    expected
                );
                super::staged(&root, &id).unwrap().install().unwrap();
                assert!(volume_root.join("zones/lab").join(COPY).is_file());
                assert!(remove(&root, &id).unwrap());
                assert!(!volume_root.join("zones/lab").join(COPY).exists());
            },
        );
    }
}
