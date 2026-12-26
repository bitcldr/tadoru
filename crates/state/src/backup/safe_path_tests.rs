//! The walk of a folder for staging: every part of its real path from `/`, each link and each `..`,
//! and the rule of an entry of an access control list.

use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use super::safe_path::{
    SafePathError, grants_a_change, kept_owner_and_mode, link_target, safe_path, sticky_refuses,
    test_heirs, walk,
};

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// A folder `name` of this user under `at`, with `mode` set past the umask.
fn folder(at: &Path, name: &str, mode: u32) -> PathBuf {
    let path = at.join(name);
    std::fs::create_dir(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

/// A folder of the tests whose own path passes, so each case changes one thing below it. Its path
/// is real, as the walk gives it: `TMPDIR` on macOS is under `/var`, a link to `/private/var`.
fn base() -> tempfile::TempDir {
    let base = tempfile::tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
    if let Err(error) = safe_path(base.path()) {
        panic!("the folder of the tests must pass the walk: {error}");
    }
    base
}

/// The device and inode of a folder that the walk gave.
fn id(folder: OwnedFd) -> (u64, u64) {
    let metadata = std::fs::File::from(folder).metadata().unwrap();
    (metadata.dev(), metadata.ino())
}

/// The device and inode of the folder at `path`.
fn id_at(path: &Path) -> (u64, u64) {
    let metadata = std::fs::metadata(path).unwrap();
    (metadata.dev(), metadata.ino())
}

/// The device and inode of the folder that `path` passes as. The real path that the walk gives must
/// name the same folder, with no link and no `..` in it.
fn passes(path: &Path) -> (u64, u64) {
    match safe_path(path) {
        Ok((folder, real)) => {
            let found = id(folder);
            assert_eq!(id_at(&real), found, "{} names the folder", real.display());
            assert_eq!(std::fs::canonicalize(&real).unwrap(), real);
            found
        }
        Err(error) => panic!("{} must pass the walk: {error}", path.display()),
    }
}

/// The walk of `path`, whose part `sticky` has the sticky bit and `mode`. It passes on Linux, where
/// the sticky bit waives the write of group and other. On macOS, the part refuses.
fn passes_where_sticky_waives(path: &Path, sticky: &Path, mode: u32) {
    if cfg!(target_os = "macos") {
        match fails(path) {
            SafePathError::Sticky {
                path: failed,
                mode: found,
            } => {
                assert_eq!(failed, sticky, "mode {mode:o}");
                assert_eq!(found, mode, "mode {mode:o}");
            }
            other => panic!("mode {mode:o}: {other}"),
        }
    } else {
        assert_eq!(passes(path), id_at(path), "mode {mode:o}");
    }
}

fn fails(path: &Path) -> SafePathError {
    match safe_path(path) {
        Ok(_) => panic!("{} must fail the walk", path.display()),
        Err(error) => error,
    }
}

#[test]
fn a_folder_passes_only_where_no_group_or_other_can_write_it_or_it_has_the_sticky_bit() {
    let base = base();
    for mode in [0o700, 0o755, 0o711] {
        let path = folder(base.path(), &format!("safe-{mode:o}"), mode);
        assert_eq!(passes(&path), id_at(&path), "mode {mode:o}");
    }
    for mode in [0o1777, 0o1770, 0o1707] {
        let path = folder(base.path(), &format!("sticky-{mode:o}"), mode);
        passes_where_sticky_waives(&path, &path, mode);
    }
    for mode in [0o720, 0o702, 0o770, 0o707, 0o777, 0o730, 0o2770] {
        let path = folder(base.path(), &format!("open-{mode:o}"), mode);
        match fails(&path) {
            SafePathError::Writable {
                path: failed,
                mode: found,
            } => {
                assert_eq!(failed, path, "mode {mode:o}");
                assert_eq!(found, mode, "mode {mode:o}");
            }
            other => panic!("mode {mode:o}: {other}"),
        }
    }
}

#[test]
fn a_part_that_another_user_owns_fails_and_a_part_of_root_passes() {
    if me() == 0 {
        // Root owns every folder that a test can make, so no part here belongs to another user.
        return;
    }
    let base = base();
    let inner = folder(base.path(), "inner", 0o700);
    // `/` belongs to root, and passes for both users.
    match walk(Path::new("/"), me() + 1) {
        Ok((folder, real)) => {
            assert_eq!(id(folder), id_at(Path::new("/")));
            assert_eq!(real, Path::new("/"));
        }
        Err(error) => panic!("/ must pass for any user: {error}"),
    }
    assert_eq!(passes(&inner), id_at(&inner));
    // For another user, the folder of the tests is the first part that this user owns.
    match walk(&inner, me() + 1) {
        Err(SafePathError::Owner { path, owner }) => {
            assert_eq!(path, base.path());
            assert_eq!(owner, me());
        }
        Ok(_) => panic!("a folder of another user must fail"),
        Err(error) => panic!("{error}"),
    }
}

#[test]
fn the_sticky_bit_does_not_waive_the_owner() {
    if me() == 0 {
        // Root owns every folder that a test can make, so no part here belongs to another user.
        return;
    }
    let base = base();
    let inner = folder(base.path(), "inner", 0o700);
    std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o1777)).unwrap();
    passes_where_sticky_waives(&inner, base.path(), 0o1777);
    let found = walk(&inner, me() + 1);
    std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    match found {
        Err(SafePathError::Owner { path, owner }) => {
            assert_eq!(path, base.path());
            assert_eq!(owner, me());
        }
        Ok(_) => panic!("a sticky folder of another user must fail"),
        Err(error) => panic!("{error}"),
    }
}

#[test]
fn a_safe_folder_under_an_open_parent_fails_at_the_parent() {
    let base = base();
    let open = folder(base.path(), "open", 0o700);
    let inner = folder(&open, "inner", 0o700);
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    match fails(&inner) {
        SafePathError::Writable { path, mode } => {
            assert_eq!(path, open);
            assert_eq!(mode, 0o777);
        }
        other => panic!("{other}"),
    }
    // With the sticky bit no other user can rename `inner`, so the same tree passes on Linux.
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o1777)).unwrap();
    passes_where_sticky_waives(&inner, &open, 0o1777);
}

#[test]
fn a_link_to_a_safe_folder_passes_and_gives_the_folder_of_its_target() {
    let base = base();
    let safe = folder(base.path(), "safe", 0o700);
    let deeper = folder(&safe, "deeper", 0o700);
    symlink("safe", base.path().join("relative")).unwrap();
    symlink(&safe, base.path().join("absolute")).unwrap();
    assert_eq!(passes(&base.path().join("relative")), id_at(&safe));
    assert_eq!(passes(&base.path().join("absolute")), id_at(&safe));
    assert_eq!(passes(&base.path().join("relative/deeper")), id_at(&deeper));
}

#[test]
fn a_link_to_a_folder_under_an_open_part_fails_at_that_part_of_the_target() {
    let base = base();
    let open = folder(base.path(), "open", 0o700);
    let inner = folder(&open, "inner", 0o700);
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    symlink("open/inner", base.path().join("relative")).unwrap();
    symlink(&inner, base.path().join("absolute")).unwrap();
    symlink("open", base.path().join("to-open")).unwrap();
    for name in ["relative", "absolute", "to-open"] {
        match fails(&base.path().join(name)) {
            SafePathError::Writable { path, mode } => {
                assert_eq!(path, open, "{name}");
                assert_eq!(mode, 0o777, "{name}");
            }
            other => panic!("{name}: {other}"),
        }
    }
}

#[test]
fn a_link_that_another_user_owns_fails_even_in_a_folder_with_the_sticky_bit() {
    let temp = std::env::temp_dir();
    let held = std::fs::metadata(&temp).unwrap();
    if me() == 0 || held.uid() != 0 || held.mode() & 0o1000 == 0 {
        // The case needs a folder of root with the sticky bit, where this user can make a link
        // that stands for a link of another user.
        return;
    }
    let link = tempfile::Builder::new()
        .prefix("safe-path-link-")
        .make_in(&temp, |path| symlink("/", path))
        .unwrap();
    match walk(link.path(), me()) {
        Ok((folder, real)) => {
            assert_eq!(id(folder), id_at(Path::new("/")));
            assert_eq!(real, Path::new("/"));
        }
        Err(error) => panic!("a link of this user to / must pass: {error}"),
    }
    match walk(link.path(), me() + 1) {
        Err(SafePathError::Owner { path, owner }) => {
            assert_eq!(path, link.path());
            assert_eq!(owner, me());
        }
        Ok(_) => panic!("a link of another user must fail"),
        Err(error) => panic!("{error}"),
    }
}

#[test]
fn the_walk_gives_the_real_path_with_no_link_and_no_dot_dot() {
    let base = base();
    let safe = folder(base.path(), "safe", 0o700);
    let deeper = folder(&safe, "deeper", 0o700);
    symlink("safe", base.path().join("link")).unwrap();
    symlink(&deeper, base.path().join("absolute")).unwrap();
    for (asked, real) in [
        ("link", &safe),
        ("link/deeper", &deeper),
        ("link/../safe/deeper", &deeper),
        ("absolute/..", &safe),
    ] {
        match safe_path(&base.path().join(asked)) {
            Ok((folder, found)) => {
                assert_eq!(&found, real, "{asked}");
                assert_eq!(id(folder), id_at(real), "{asked}");
            }
            Err(error) => panic!("{asked}: {error}"),
        }
    }
}

#[test]
fn an_empty_link_target_names_no_file() {
    let path = Path::new("/srv/backups/current");
    match link_target(Vec::new(), path) {
        Err(SafePathError::Open {
            path: failed,
            source,
        }) => {
            assert_eq!(failed, path);
            assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
        }
        Ok(target) => panic!("an empty target gave {}", target.display()),
        Err(error) => panic!("{error}"),
    }
    match link_target(b"alice".to_vec(), path) {
        Ok(target) => assert_eq!(target, Path::new("alice")),
        Err(error) => panic!("{error}"),
    }
}

#[test]
fn a_file_or_a_link_to_a_file_is_not_a_folder() {
    let base = base();
    let file = base.path().join("file");
    std::fs::write(&file, b"").unwrap();
    symlink("file", base.path().join("link")).unwrap();
    for name in ["file", "link"] {
        match fails(&base.path().join(name)) {
            SafePathError::NotFolder { path } => assert_eq!(path, file, "{name}"),
            other => panic!("{name}: {other}"),
        }
    }
}

#[test]
fn a_missing_part_fails_with_its_path() {
    let base = base();
    let missing = base.path().join("missing");
    match fails(&missing.join("inner")) {
        SafePathError::Open { path, source } => {
            assert_eq!(path, missing);
            assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
        }
        other => panic!("{other}"),
    }
}

/// A chain of `count` links under `at`, `<prefix>1` to `<prefix><count>`, whose last link names the
/// folder `target`.
fn chain(at: &Path, prefix: &str, count: usize, target: &str) -> PathBuf {
    for link in 1..count {
        symlink(
            format!("{prefix}{}", link + 1),
            at.join(format!("{prefix}{link}")),
        )
        .unwrap();
    }
    symlink(target, at.join(format!("{prefix}{count}"))).unwrap();
    at.join(format!("{prefix}1"))
}

#[test]
fn forty_links_pass_and_the_forty_first_fails() {
    let base = base();
    let safe = folder(base.path(), "safe", 0o700);
    let forty = chain(base.path(), "a", 40, "safe");
    assert_eq!(passes(&forty), id_at(&safe));
    let forty_one = chain(base.path(), "b", 41, "safe");
    match fails(&forty_one) {
        SafePathError::Links { path } => assert_eq!(path, base.path().join("b41")),
        other => panic!("{other}"),
    }
}

#[test]
fn a_loop_of_links_fails_at_the_forty_first_link() {
    let base = base();
    symlink("two", base.path().join("one")).unwrap();
    symlink("one", base.path().join("two")).unwrap();
    // The odd links are `one`, so the 41st is `one`.
    match fails(&base.path().join("one")) {
        SafePathError::Links { path } => assert_eq!(path, base.path().join("one")),
        other => panic!("{other}"),
    }
}

#[test]
fn a_dot_dot_goes_back_to_the_folder_of_the_parent() {
    let base = base();
    folder(base.path(), "a", 0o700);
    let b = folder(base.path(), "b", 0o700);
    assert_eq!(passes(&base.path().join("a/../b")), id_at(&b));
    // The path of a refusal after `..` is the real path, with no `..` in it.
    let open = folder(base.path(), "open", 0o777);
    match fails(&base.path().join("a/../open")) {
        SafePathError::Writable { path, .. } => assert_eq!(path, open),
        other => panic!("{other}"),
    }
}

#[test]
fn a_dot_dot_after_a_link_goes_to_the_parent_of_the_target() {
    let base = base();
    let x = folder(base.path(), "x", 0o700);
    folder(&x, "y", 0o700);
    let z = folder(&x, "z", 0o700);
    // A `z` beside the link too: a `..` that went back past the link would give this one.
    let wrong = folder(base.path(), "z", 0o700);
    symlink("x/y", base.path().join("link")).unwrap();
    let found = passes(&base.path().join("link/../z"));
    assert_eq!(found, id_at(&z));
    assert_ne!(found, id_at(&wrong));
}

#[test]
fn a_dot_dot_does_not_skip_the_test_of_the_part_before_it() {
    let base = base();
    let open = folder(base.path(), "open", 0o777);
    match fails(&base.path().join("open/..")) {
        SafePathError::Writable { path, .. } => assert_eq!(path, open),
        other => panic!("{other}"),
    }
}

#[test]
fn a_dot_dot_at_the_root_stays_at_the_root() {
    assert_eq!(passes(Path::new("/..")), id_at(Path::new("/")));
    assert_eq!(passes(Path::new("/../..")), id_at(Path::new("/")));
}

#[cfg(target_os = "linux")]
#[test]
fn a_folder_that_this_user_can_pass_but_not_list_passes() {
    let base = base();
    let shut = folder(base.path(), "shut", 0o700);
    let inner = folder(&shut, "inner", 0o700);
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o311)).unwrap();
    assert_eq!(passes(&inner), id_at(&inner));
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// The case of a POSIX access control list: an entry that grants a named user write sets the group
/// bits of the mode, which are the mask of the list, so the test of the mode refuses it.
#[cfg(target_os = "linux")]
#[test]
fn a_posix_acl_that_grants_a_write_fails_by_its_mask() {
    let base = base();
    let shared = folder(base.path(), "shared", 0o700);
    let set = |entries: &str| {
        std::process::Command::new("setfacl")
            .arg("-m")
            .arg(entries)
            .arg(&shared)
            .status()
    };
    match set("u:nobody:rwx") {
        Ok(status) if status.success() => {}
        // No `setfacl`, or a file system with no access control lists: no entry can grant a write.
        _ => return,
    }
    match fails(&shared) {
        SafePathError::Writable { path, mode } => {
            assert_eq!(path, shared);
            assert_eq!(mode, 0o770);
        }
        other => panic!("{other}"),
    }
    // A mask with no write takes the write away from the entry, and the folder passes.
    assert!(set("m::rx").unwrap().success());
    assert_eq!(passes(&shared), id_at(&shared));
}

#[test]
fn an_allow_entry_that_grants_a_change_fails_and_a_deny_entry_passes() {
    // The rights of `sys/acl.h` of macOS: add a file, delete, add a folder, delete a child, write
    // the list, and change the owner. A deny entry passes, as the entry "everyone deny delete" of
    // a home folder of macOS does.
    for right in [1 << 2, 1 << 4, 1 << 5, 1 << 6, 1 << 12, 1 << 13] {
        assert!(grants_a_change(true, right), "allow {right:#x}");
        assert!(
            grants_a_change(true, right | 1 << 1 | 1 << 3),
            "allow {right:#x} with a read"
        );
        assert!(!grants_a_change(false, right), "deny {right:#x}");
    }
    // Read, search, read and write the attributes and the extended attributes, read the list, and
    // synchronize change no name of the folder.
    for right in [
        1 << 1,
        1 << 3,
        1 << 7,
        1 << 8,
        1 << 9,
        1 << 10,
        1 << 11,
        1 << 20,
    ] {
        assert!(!grants_a_change(true, right), "allow {right:#x}");
    }
}

#[test]
fn a_part_with_the_sticky_bit_refuses_on_macos_whatever_else_its_mode_holds() {
    for mode in [0o1777, 0o1770, 0o1755, 0o1700, 0o3777, 0o5755] {
        assert!(sticky_refuses(mode), "mode {mode:o}");
    }
    for mode in [0o700, 0o755, 0o711, 0o2755, 0o4755, 0o777] {
        assert!(!sticky_refuses(mode), "mode {mode:o}");
    }
}

#[test]
fn a_part_keeps_its_test_only_with_the_same_device_inode_owner_and_mode() {
    let base = base();
    let checked = rustix::fs::stat(base.path()).unwrap();
    assert!(kept_owner_and_mode(&checked, &checked));
    // A child that another process adds moves the size, the links and the times, and nothing else
    // of the test.
    let mut again = checked;
    again.st_size += 1;
    again.st_nlink += 1;
    again.st_mtime += 1;
    again.st_ctime += 1;
    assert!(kept_owner_and_mode(&checked, &again));
    let mut again = checked;
    again.st_uid += 1;
    assert!(!kept_owner_and_mode(&checked, &again), "the owner");
    let mut again = checked;
    again.st_mode |= 0o002;
    assert!(!kept_owner_and_mode(&checked, &again), "the write of other");
    let mut again = checked;
    again.st_mode |= 0o020;
    assert!(!kept_owner_and_mode(&checked, &again), "the write of group");
    let mut again = checked;
    again.st_ino += 1;
    assert!(!kept_owner_and_mode(&checked, &again), "the inode");
    let mut again = checked;
    again.st_dev += 1;
    assert!(!kept_owner_and_mode(&checked, &again), "the device");
}

#[test]
fn a_relative_path_fails() {
    match fails(Path::new("tmp")) {
        SafePathError::Relative { path } => assert_eq!(path, Path::new("tmp")),
        other => panic!("{other}"),
    }
}

#[test]
fn each_refusal_names_its_part_in_the_words_of_an_operator() {
    let path = PathBuf::from("/srv/backups");
    let cases = [
        (
            SafePathError::Relative {
                path: PathBuf::from("backups"),
            },
            "backups is not an absolute path",
        ),
        (
            SafePathError::Owner {
                path: path.clone(),
                owner: 1001,
            },
            "/srv/backups is not safe: user 1001 owns it, and it is not this user or root",
        ),
        (
            SafePathError::Writable {
                path: path.clone(),
                mode: 0o775,
            },
            "/srv/backups is not safe: group or other can write it (mode 0775), and it has no \
             sticky bit",
        ),
        (
            SafePathError::Sticky {
                path: PathBuf::from("/Users/Shared"),
                mode: 0o1777,
            },
            "/Users/Shared is not safe on macOS: it has the sticky bit (mode 1777), so the access \
             control list of a folder in it can let another user swap that folder",
        ),
        (
            SafePathError::Acl { path: path.clone() },
            "/srv/backups is not safe: an entry of its access control list lets a user change it, \
             which ls -le shows",
        ),
        (
            SafePathError::NoOwners {
                path: path.clone(),
                enable: String::from("sudo diskutil enableOwnership /Volumes/Disk"),
            },
            "/srv/backups is not safe: its volume ignores the owners of files, so each account of \
             this machine can read a file in it. sudo diskutil enableOwnership /Volumes/Disk turns \
             the owners on",
        ),
        (
            SafePathError::Moved { path: path.clone() },
            "/srv/backups is not safe: it changed during the walk",
        ),
        (
            SafePathError::NotFolder { path: path.clone() },
            "/srv/backups is not a folder",
        ),
        (
            SafePathError::Links { path: path.clone() },
            "the path through /srv/backups follows more than 40 links",
        ),
        (
            SafePathError::Open {
                path,
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            },
            "cannot open /srv/backups: entity not found",
        ),
    ];
    for (error, words) in cases {
        assert_eq!(error.to_string(), words);
    }
}

/// A folder whose list gives each new file an entry that opens it is no place for a staging, and an
/// entry of the folder alone, a deny entry and one on attributes pass. Break: the inherit flag not
/// looked at, and the entry of the folder alone refuses.
#[test]
fn an_entry_that_goes_to_the_new_files_fails() {
    use crate::access_lists::Entry;
    let folder = Path::new("/a");
    let found = |allow, rights, heirs| {
        test_heirs(
            folder,
            Ok(vec![Entry {
                allow,
                rights,
                heirs,
            }]),
        )
    };
    for rights in [1 << 1, 1 << 2, 1 << 3] {
        match found(true, rights, true) {
            Err(SafePathError::Heirs { path }) => assert_eq!(path, folder),
            other => panic!("{other:?}"),
        }
        found(true, rights, false).unwrap();
        found(false, rights, true).unwrap();
    }
    found(true, 1 << 7, true).unwrap();
    let unread = test_heirs(folder, Err(std::io::Error::other("a fault")));
    assert!(matches!(unread, Err(SafePathError::Open { .. })));
}
