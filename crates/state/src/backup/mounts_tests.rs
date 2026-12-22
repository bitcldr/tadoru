//! The mount table of Linux: its parse, the mount of a path by its ID, the places of the roots,
//! and the walk of the directories below a root, with real mounts in a user and mount namespace.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use super::*;
use crate::backup::mount_walk;

/// The table parses each field of a line, with the octal escapes of a space, a tab, a line end and
/// a backslash undone, and a mount point with a space in it. A table cut short of its last line
/// end, a line that does not parse, an escape that is no escape and a table past 4 MiB are each
/// refused. Break: skip the octal escapes, and the mount point keeps `\040`.
#[test]
fn the_table_undoes_its_escapes_and_refuses_what_does_not_parse() {
    let text = "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
                31 22 0:45 /a\\134b /mnt/with\\040space\\011tab\\012end rw - tmpfs none rw\n";
    let mounts = parsed(text.as_bytes()).unwrap();
    assert_eq!(mounts.len(), 2);
    let second = &mounts[1];
    assert_eq!((second.id, second.parent, second.device), (31, 22, (0, 45)));
    assert_eq!(second.root, Path::new("/a\\b"));
    assert_eq!(second.point, Path::new("/mnt/with space\ttab\nend"));

    let cut = &text[..text.len() - 1];
    let refused = [
        cut.to_owned(),
        String::new(),
        "22 1 8:1 / / rw\n".to_owned(),
        "22 1 8:1 / /a\\9 rw - ext4 /dev/sda1 rw\n".to_owned(),
        "x 1 8:1 / / rw - ext4 /dev/sda1 rw\n".to_owned(),
        "22 1 8:1 / relative rw - ext4 /dev/sda1 rw\n".to_owned(),
        text.repeat(4 * 1024 * 1024 / text.len() + 1),
    ];
    for refused in refused {
        assert!(
            parsed(refused.as_bytes()).is_err(),
            "{:?}",
            refused.get(..80)
        );
    }
}

/// The table of a system with a bind of `STATE/secrets/node` at `/w/c/cfg`, over a tmpfs that was
/// mounted at `/w/c/cfg/inner` before it and that it covers.
const COVERED: &str = "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n\
                       29 1 0:40 / /w/c/cfg/inner rw - tmpfs none rw\n\
                       30 1 8:1 /data/state/secrets/node /w/c/cfg rw - ext4 /dev/sda1 rw\n";

/// The places of the state root and of `/w/c/cfg/inner` in the mount of `id`.
fn covered(id: u64) -> Places {
    let roots = [
        (Path::new("/data/state"), 1),
        (Path::new("/w/c/cfg/inner"), id),
    ];
    Places::of(parsed(COVERED.as_bytes()).unwrap(), roots).unwrap()
}

/// The place of a path comes from the mount of its ID, not from the mount whose point is the
/// longest prefix of the path: a covered mount there hides nothing. In the bind, mount 30, the
/// config root lies inside the state root. In the covered tmpfs, mount 29, it does not. Break:
/// take the mount of a path by the longest prefix of its point, and the bind passes.
#[test]
fn a_covered_mount_hides_no_overlap_since_the_mount_comes_from_its_id() {
    assert!(covered(30).overlap());
    assert!(!covered(29).overlap());
}

/// The table of a system with one directory of a volume, `/data/shared`, mounted by bind at `/a`
/// and at `/b`.
const TWO_BINDS: &str = "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n\
                         40 1 8:1 /data/shared /a rw - ext4 /dev/sda1 rw\n\
                         41 1 8:1 /data/shared /b rw - ext4 /dev/sda1 rw\n";

/// Two roots that a restore would make below two bind mounts of one directory overlap where their
/// rests make one path, or one below the other, and not where they differ. A root that stands, with
/// no rest, overlaps a missing root that would be made inside it through the other bind. Break:
/// compare the paths alone, and the roots made through `/a` and `/b` pass.
#[test]
fn two_roots_made_below_two_binds_of_one_directory_overlap() {
    let mounts = parsed(TWO_BINDS.as_bytes()).unwrap();
    let (a, b) = (Path::new("/a"), Path::new("/b"));
    let overlap = |one: (&Path, u64, &str), other: (&Path, u64, &str)| {
        places_overlap(
            &mounts,
            [
                (one.0, one.1, Path::new(one.2)),
                (other.0, other.1, Path::new(other.2)),
            ],
        )
        .unwrap()
    };
    assert!(overlap((a, 40, "state"), (b, 41, "state")));
    assert!(overlap((a, 40, "state"), (b, 41, "state/config")));
    assert!(overlap((a, 40, ""), (b, 41, "config")));
    assert!(!overlap((a, 40, "state"), (b, 41, "config")));
    assert!(!overlap((a, 40, "state"), (Path::new("/"), 1, "state")));
    assert!(overlap(
        (a, 40, "state"),
        (Path::new("/data"), 1, "shared/state")
    ));
}

/// A mount whose parent lies at a point that is not above its own, a chain that never reaches `/`,
/// a mount ID that the table names twice or not at all, and a path outside the point of its mount
/// each refuse: the table then does not say where the path is. A mount below `/` whose chain
/// reaches the top passes. Breaks: drop the test that a point lies below the point of its parent,
/// and the first table passes; drop the walk up the chain, and the mount below `/` refuses.
#[test]
fn a_mount_whose_chain_does_not_reach_the_top_refuses() {
    let places = |table: &str, state: &str, id: u64| {
        let roots = [(Path::new(state), id), (Path::new("/c"), 1)];
        Places::of(parsed(table.as_bytes()).unwrap(), roots)
    };
    for (table, state) in [
        (
            "1 0 8:1 / / rw - ext4 a rw\n2 1 8:1 / /x rw - ext4 a rw\n3 2 8:2 / /y/z rw - ext4 b rw\n",
            "/y/z/state",
        ),
        (
            "2 7 8:1 / /x rw - ext4 a rw\n3 2 8:2 / /x/z rw - ext4 b rw\n1 0 8:1 / / rw - ext4 a rw\n",
            "/x/z/state",
        ),
        (
            "1 0 8:1 / / rw - ext4 a rw\n3 1 8:2 / /x/z rw - ext4 b rw\n3 1 8:2 / /x/z rw - ext4 b rw\n",
            "/x/z/state",
        ),
    ] {
        assert!(places(table, state, 3).is_err(), "{table}");
    }
    let table = "1 0 8:1 / / rw - ext4 a rw\n3 1 8:2 / /x/z rw - ext4 b rw\n";
    places(table, "/x/z/state", 3).unwrap();
    assert!(places(table, "/q/state", 3).is_err());
    assert!(places(table, "/x/z/state", 9).is_err());
}

/// A directory of the state root bind-mounted at a point outside both roots lies inside the state
/// root, and a directory beside it does not. A path that the test does not give lies outside.
/// Break: compare the places by path alone, without the device, and `/srv/other`, on another
/// device at the same path below its root, counts as inside.
#[test]
fn a_bind_mount_of_a_directory_of_a_root_lies_inside_that_root() {
    let table = "1 0 8:1 / / rw - ext4 a rw\n\
                 5 1 8:1 /data/state/pki /srv/certs rw - ext4 a rw\n\
                 6 1 8:9 /data/state/pki /srv/other rw - ext4 b rw\n";
    let roots = [(Path::new("/data/state"), 1), (Path::new("/etc/tadoru"), 1)];
    let mut places = Places::of(parsed(table.as_bytes()).unwrap(), roots).unwrap();
    places.given = Some(
        [
            ("/srv/certs", 5),
            ("/srv/certs/inner", 5),
            ("/srv/other", 6),
            ("/srv", 1),
        ]
        .map(|(path, id)| (PathBuf::from(path), id))
        .to_vec(),
    );
    for (path, root) in [
        ("/srv/certs", Some(0)),
        ("/srv/certs/inner", Some(0)),
        ("/srv/other", None),
        ("/srv", None),
        ("/not/given", None),
    ] {
        assert_eq!(places.inside(Path::new(path)).unwrap(), root, "{path}");
    }
}

/// A root with `pki` and a link to a directory on another device, `/dev`.
fn a_root() -> (tempfile::TempDir, PathBuf, rustix::fd::OwnedFd) {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap().join("state");
    std::fs::create_dir_all(root.join("pki/inner")).unwrap();
    std::os::unix::fs::symlink("/dev", root.join("pki/devices")).unwrap();
    let held = rustix::fs::open(
        &root,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    (dir, root, held)
}

/// The walk of the directories below a root passes a link to a directory on another device, since
/// it follows no link, and refuses where a directory does not read: it cannot tell what lies below.
/// The second part runs as a user other than root, whom a mode of 0000 keeps out. Breaks: open
/// each child with links followed, and the link to `/dev` is a mount below; pass over a directory
/// that does not open, and the walk passes.
#[test]
fn the_walk_follows_no_link_and_refuses_a_directory_that_does_not_read() {
    use std::os::fd::AsFd as _;
    let (_dir, root, held) = a_root();
    assert_eq!(mount_walk::mount_below(held.as_fd(), &root).unwrap(), None);
    if rustix::process::geteuid().is_root() {
        return;
    }
    let shut = root.join("pki/shut");
    std::fs::create_dir(&shut).unwrap();
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).unwrap();
    let walked = mount_walk::mount_below(held.as_fd(), &root);
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(walked.is_err(), "{walked:?}");
}

/// The tests of real mounts run in a child of this test binary, as root of a user and mount
/// namespace of its own, where it may mount. They skip where this user makes no such namespace.
pub(in crate::backup) mod namespaces {
    use std::path::Path;
    use std::process::Command;

    use super::*;

    /// The variable that names the mark of a child, and tells it that it is the child.
    const MARK: &str = "TADORU_SETUP_NAMESPACE_MARK";

    /// Run `check` in a child of this test binary, the test `test` alone, in a user and mount
    /// namespace of its own.
    pub(in crate::backup) fn in_a_namespace(test: &str, check: impl FnOnce()) {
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

    pub(in crate::backup) fn mounted(arguments: &[&str], source: &Path, target: &Path) {
        std::fs::create_dir_all(target).unwrap();
        let status = Command::new("mount")
            .args(arguments)
            .arg(source)
            .arg(target)
            .status()
            .unwrap();
        assert!(status.success(), "mount at {}: {status}", target.display());
    }

    pub(in crate::backup) fn unmounted(target: &Path) {
        let status = Command::new("umount").arg(target).status().unwrap();
        assert!(status.success(), "umount {}: {status}", target.display());
    }

    /// The real table and the real mount IDs: a bind of `STATE/pki/inner` at a point outside the
    /// root has the place of a directory of the root, and the walk finds a tmpfs below the root.
    /// Breaks: take the mount of each root from the table by the longest prefix, and the bind lies
    /// outside; drop the test of the device in the walk, and the tmpfs passes.
    #[test]
    fn real_mounts_have_their_places_and_the_walk_finds_them() {
        use std::os::fd::AsFd as _;
        in_a_namespace(
            "backup::mounts::tests::namespaces::real_mounts_have_their_places_and_the_walk_finds_them",
            || {
                let (_dir, root, held) = a_root();
                let other = root.with_file_name("certs");
                mounted(&["--bind"], &root.join("pki/inner"), &other);
                let config = root.with_file_name("config");
                std::fs::create_dir_all(&config).unwrap();
                let ids = [
                    mount_id_of(held.as_fd()).unwrap(),
                    mount_id_at(&config).unwrap(),
                ];
                let places = Places::of(
                    table().unwrap(),
                    [(root.as_path(), ids[0]), (config.as_path(), ids[1])],
                )
                .unwrap();
                assert_eq!(places.inside(&other).unwrap(), Some(0));
                assert_eq!(places.inside(&config).unwrap(), Some(1));
                assert!(!places.overlap());
                unmounted(&other);

                let below = root.join("pki/m");
                mounted(&["-t", "tmpfs"], Path::new("none"), &below);
                assert_eq!(
                    mount_walk::mount_below(held.as_fd(), &root).unwrap(),
                    Some(below.clone())
                );
                unmounted(&below);
                assert_eq!(mount_walk::mount_below(held.as_fd(), &root).unwrap(), None);
            },
        );
    }
}
