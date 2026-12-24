//! The checks of a run that replaces the unfinished restore of another archive: the directories of
//! the secrets that it would leave, the look for the archive of the mark, by its hint or by its
//! manifest in the roots, and the layout of an older build.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use super::inputs::{Inputs, StartRefused};
use super::tests::a_server;
use super::{Mark, PinnedRoot, Root, UNFINISHED, mark_unfinished, stage, takeover, write};
use crate::control::NodeMark;

/// A directory of the secrets that the archive does not carry refuses where it holds a file or a
/// link at any depth, and passes where it is empty. In one that the archive carries, an entry that
/// the sweep does not remove and nothing places over refuses: a link, a pipe and a socket beside a
/// carried file, and a file at a path that the archive leaves sealed. An ordinary file that the
/// sweep removes passes. Breaks: count an empty directory; skip a carried directory whole.
#[test]
fn a_directory_of_secrets_with_an_entry_that_stays_refuses() {
    let (dir, what) = a_server();
    // A second file of the secrets, so `secrets/` stays carried where the first is sealed.
    std::fs::write(what.state_root.join("secrets/dnssec/other"), b"another key").unwrap();
    let archive = dir.path().join("plain.tar.gz");
    write(&what, &archive).unwrap();
    // With its passphrase the archive opens whole, so it carries `secrets/`.
    let passphrase = tadoru_core::Secret::new(super::tests::PASSPHRASE);
    let mut staged = stage(&archive, env!("CARGO_PKG_VERSION"), Some(&passphrase)).unwrap();
    let root = PinnedRoot::open(&what.state_root).unwrap();
    let carried = super::owned_names(&staged);
    assert!(
        carried.contains(&"secrets") && !carried.contains(&"pki"),
        "{carried:?}"
    );
    assert!(!carried.contains(&"cluster"), "{carried:?}");
    for name in ["pki", "cluster"] {
        std::fs::create_dir_all(what.state_root.join(name).join("deep")).unwrap();
    }
    let left = |staged: &super::Staged| takeover::secrets_left(staged, &root).unwrap();
    assert_eq!(left(&staged), None, "an empty directory refused");
    let secrets = what.state_root.join("secrets");
    std::fs::write(
        secrets.join("dnssec/old.key"),
        b"a key that the sweep removes",
    )
    .unwrap();
    assert_eq!(left(&staged), None);
    let a_link = secrets.join("dnssec/a link");
    std::os::unix::fs::symlink("key", &a_link).unwrap();
    assert_eq!(left(&staged), Some(secrets.clone()), "a link");
    std::fs::remove_file(&a_link).unwrap();
    let pipe = secrets.join("a pipe");
    fifo(&pipe);
    assert_eq!(left(&staged), Some(secrets.clone()), "a pipe");
    std::fs::remove_file(&pipe).unwrap();
    let socket = std::os::unix::net::UnixListener::bind(secrets.join("s")).unwrap();
    assert_eq!(left(&staged), Some(secrets.clone()), "a socket");
    drop(socket);
    std::fs::remove_file(secrets.join("s")).unwrap();
    assert_eq!(left(&staged), None);
    staged
        .sealed
        .push(std::path::PathBuf::from("secrets/dnssec/key"));
    assert!(super::owned_names(&staged).contains(&"secrets"));
    assert_eq!(left(&staged), Some(secrets.clone()), "a sealed file");
    staged.sealed.clear();
    std::fs::write(what.state_root.join("pki/deep/a.key"), b"a key").unwrap();
    assert_eq!(left(&staged), Some(what.state_root.join("pki")));
    std::fs::remove_file(what.state_root.join("pki/deep/a.key")).unwrap();
    std::os::unix::fs::symlink("/nowhere", what.state_root.join("cluster/deep/a link")).unwrap();
    assert_eq!(left(&staged), Some(what.state_root.join("cluster")));
}

/// The walk of a directory of the secrets goes as deep as the walk of the mounts and no deeper: at
/// that depth it still finds a file, and one level more refuses. Break: no bound.
#[test]
fn the_walk_of_the_secrets_stops_at_the_depth_of_the_mounts() {
    let (dir, what) = a_server();
    let archive = dir.path().join("plain.tar.gz");
    write(&what, &archive).unwrap();
    let passphrase = tadoru_core::Secret::new(super::tests::PASSPHRASE);
    let staged = stage(&archive, env!("CARGO_PKG_VERSION"), Some(&passphrase)).unwrap();
    let root = PinnedRoot::open(&what.state_root).unwrap();
    let most = super::mount_walk::MOST_DEPTH;
    let mut deepest = what.state_root.join("pki");
    // The state root counts as level 0, `pki/` as level 1: the deepest level that the walk
    // enters is one under the bound.
    for _ in 2..most {
        deepest.push("d");
    }
    std::fs::create_dir_all(&deepest).unwrap();
    std::fs::write(deepest.join("a.key"), b"a key").unwrap();
    assert_eq!(
        takeover::secrets_left(&staged, &root).unwrap(),
        Some(what.state_root.join("pki"))
    );
    std::fs::remove_file(deepest.join("a.key")).unwrap();
    std::fs::create_dir(deepest.join("d")).unwrap();
    let refused = takeover::secrets_left(&staged, &root).unwrap_err();
    assert!(refused.to_string().contains("deeper than"), "{refused}");
}

/// The layout of an older build: a store of its own with no state file and no marker refuses, also
/// where `owner.sqlite` is gone. Beside a state file, or beside a marker that reads, it passes.
/// Break: look for `owner.sqlite` alone.
#[test]
fn a_root_of_the_older_layout_is_found_by_its_stores() {
    for name in crate::older_build::FILES {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(name), b"an older store").unwrap();
        let root = PinnedRoot::open(dir.path()).unwrap();
        assert_eq!(crate::older_build::layout_left(&root).unwrap(), Some(name));
        std::fs::write(dir.path().join(sqlite_base::part::FILE), b"").unwrap();
        assert_eq!(crate::older_build::layout_left(&root).unwrap(), None);
    }
    let dir = tempfile::tempdir().unwrap();
    let root = PinnedRoot::open(dir.path()).unwrap();
    assert_eq!(crate::older_build::layout_left(&root).unwrap(), None);
}

/// The mark of a restore of `archive` in the state root of `what`, with `hint` as its archive line.
fn marked(state_root: &Path, archive: &Path, hint: &Path) -> Mark {
    let root = PinnedRoot::open(state_root).unwrap();
    let manifest = super::manifest_of(archive).unwrap();
    mark_unfinished(&root, hint, &manifest, &[], NodeMark::Unknown).unwrap();
    Mark::read(&root).unwrap().unwrap()
}

/// The inputs of a run of `b` that replaces the restore of `mark`, and whether its hint is held.
fn over(b: &Path, mark: &Mark) -> (Inputs, bool) {
    let mut inputs = Inputs::opened(b, None).unwrap();
    let held = inputs.with_the_archive_of(mark).unwrap();
    (inputs, held)
}

/// A pipe at `path`, made by `mkfifo`, which every platform of the tests has.
fn fifo(path: &Path) {
    let made = std::process::Command::new("mkfifo").arg(path).status();
    assert!(made.unwrap().success());
}

/// A copy of the archive `a` at `to`, with its folder made.
fn copied(a: &Path, to: &Path) {
    std::fs::create_dir_all(to.parent().unwrap()).unwrap();
    std::fs::copy(a, to).unwrap();
}

/// The archive of the mark is found in the roots by its manifest, in the state root, in a stale
/// staging folder and in the config root, whatever the hint names, and the hint where it names a
/// copy of A adds the hold by its identity: a copy named by the hint in a root refuses by its
/// identity, and a second copy refuses by its manifest. A relative hint, a hint of another valid
/// archive, a missing one and a pipe at the hint are not held, the look at the pipe ends within its
/// time, and a hint with U+FFFD in place of a byte that is no UTF-8 holds the file of that name. A
/// valid archive of another fingerprint and a gzip stream that is no archive pass in a root. A copy
/// at the hint that is cut short after its head is held, and the whole copy in a root still
/// refuses. Breaks: no scan where the hint holds; no scan of the config root.
#[cfg(target_os = "linux")]
#[test]
fn the_archive_of_the_mark_is_found_by_its_manifest_in_each_root() {
    let (dir, what) = a_server();
    let a = dir.path().join("a.tar.gz");
    write(&what, &a).unwrap();
    std::fs::write(
        what.state_root.join("generations/1/server.toml"),
        "max_retries = 5\n",
    )
    .unwrap();
    let b = dir.path().join("b.tar.gz");
    write(&what, &b).unwrap();
    let config = dir.path().join("config-root");
    std::fs::create_dir_all(&config).unwrap();
    let searched = |inputs: &Inputs| super::supported_setup_at(&what.state_root, &config, inputs);
    let by_manifest = |inputs: &Inputs, in_root: Root| {
        matches!(
            searched(inputs),
            Err(StartRefused::OfTheMark { by_manifest: true, root, .. }) if root == in_root
        )
    };

    // A hint that names A, outside the roots: held, and the roots pass.
    let mark = marked(&what.state_root, &a, &a);
    let (inputs, held) = over(&b, &mark);
    assert!(held);
    assert!(searched(&inputs).is_ok(), "{:?}", searched(&inputs));

    // A in a root, named by the hint: found by its identity.
    let inside = what.state_root.join("pki/a.tar.gz");
    copied(&a, &inside);
    let mark = marked(&what.state_root, &a, &inside);
    let (inputs, held) = over(&b, &mark);
    assert!(held);
    assert!(
        matches!(
            searched(&inputs),
            Err(StartRefused::OfTheMark {
                by_manifest: false,
                root: Root::State,
                ..
            })
        ),
        "{:?}",
        searched(&inputs)
    );
    std::fs::remove_file(&inside).unwrap();

    // A copy at the hint that is cut short after its head is held, and the whole copy in a stale
    // staging folder refuses by its manifest.
    let stale = what.state_root.join(".restore-stage-0123456789abcdef");
    copied(&a, &stale.join("a.tar.gz"));
    let whole = std::fs::read(&a).unwrap();
    let cut = dir.path().join("cut.tar.gz");
    let sought = super::fingerprint(&super::manifest_of(&a).unwrap());
    let short = (64..whole.len())
        .step_by(64)
        .find(|end| {
            std::fs::write(&cut, &whole[..*end]).unwrap();
            let file = std::fs::File::open(&cut).unwrap();
            matches!(super::inputs::looked(&file).0, super::inputs::Looked::Is(found) if found == sought)
        })
        .expect("a cut copy whose head reads");
    assert!(short < whole.len());
    let mark = marked(&what.state_root, &a, &cut);
    let (inputs, held) = over(&b, &mark);
    assert!(held);
    assert!(by_manifest(&inputs, Root::State), "{:?}", searched(&inputs));
    std::fs::remove_dir_all(&stale).unwrap();

    // Hints that name nothing usable, with A in the config root: found there by its manifest.
    copied(&a, &config.join("kept/a.tar.gz"));
    let pipe = dir.path().join("a-fifo");
    fifo(&pipe);
    for hint in [
        Path::new("a.tar.gz"),
        b.as_path(),
        dir.path().join("gone.tar.gz").as_path(),
        pipe.as_path(),
    ] {
        let mark = marked(&what.state_root, &a, hint);
        let (told, answer) = std::sync::mpsc::channel();
        let b = b.clone();
        let looking = mark.clone();
        std::thread::spawn(move || {
            let _ = told.send(over(&b, &looking));
        });
        let (inputs, held) = answer
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("the look at the hint ended in time");
        assert!(!held, "{hint:?}");
        assert!(
            by_manifest(&inputs, Root::Config),
            "{hint:?}: {:?}",
            searched(&inputs)
        );
    }
    std::fs::remove_dir_all(config.join("kept")).unwrap();

    // A hint with U+FFFD, as an older mark shows a name that is no UTF-8, holds the file of that
    // name where one stands, and the copy at the name that is no UTF-8 stays outside the roots.
    let lossy = dir
        .path()
        .join(std::ffi::OsStr::from_bytes(b"c\xff.tar.gz"));
    copied(&a, &lossy);
    copied(&a, &dir.path().join("c\u{FFFD}.tar.gz"));
    let mark = marked(&what.state_root, &a, &lossy);
    assert_eq!(
        mark.hint(),
        Some(dir.path().join("c\u{FFFD}.tar.gz").as_path())
    );
    let (inputs, held) = over(&b, &mark);
    assert!(held);
    assert!(searched(&inputs).is_ok());

    // A valid archive of another fingerprint and a gzip stream that is no archive pass in a root.
    copied(&b, &what.state_root.join("pki/b.tar.gz"));
    let mut stream = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut stream, &[7_u8; 4096]).unwrap();
    std::fs::write(
        what.state_root.join("pki/other.gz"),
        stream.finish().unwrap(),
    )
    .unwrap();
    let mark = marked(&what.state_root, &a, Path::new("a.tar.gz"));
    let (inputs, _) = over(&b, &mark);
    assert!(searched(&inputs).is_ok(), "{:?}", searched(&inputs));
    let _ = std::fs::remove_file(what.state_root.join(UNFINISHED));
}

/// The look fails closed: a copy of A that this user cannot read refuses as an entry that does
/// not read, with its path, under a relative hint, under a hint at that very file and in a stale
/// staging folder, where it stays. A file whose head is not told within the bound of the look
/// refuses the same way, after a read of at most that bound. A mark whose line 1 is no fingerprint refuses. Breaks: an error of the open
/// taken as no archive; no bound on the bytes of the look; no check of the fingerprint.
#[cfg(target_os = "linux")]
#[test]
fn a_file_that_the_look_cannot_read_refuses() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, what) = a_server();
    let a = dir.path().join("a.tar.gz");
    write(&what, &a).unwrap();
    let b = dir.path().join("b.tar.gz");
    std::fs::write(&b, b"the archive of this run").unwrap();
    let config = dir.path().join("config-root");
    std::fs::create_dir_all(&config).unwrap();
    let searched = |inputs: &Inputs| super::supported_setup_at(&what.state_root, &config, inputs);
    let unread_at = |inputs: &Inputs, at: &Path| matches!(searched(inputs), Err(StartRefused::Unread { path, .. }) if path == at);
    if !rustix::process::geteuid().is_root() {
        let closed = what.state_root.join("pki/a.tar.gz");
        copied(&a, &closed);
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
        for hint in [Path::new("a.tar.gz"), closed.as_path()] {
            let mark = marked(&what.state_root, &a, hint);
            let (inputs, held) = over(&b, &mark);
            assert!(!held, "{hint:?}");
            assert!(
                unread_at(&inputs, &closed),
                "{hint:?}: {:?}",
                searched(&inputs)
            );
        }
        std::fs::remove_file(&closed).unwrap();
        // A copy that cannot be read in a stale staging folder refuses, and stays.
        let stale = what
            .state_root
            .join(".restore-stage-0123456789abcdef/a.tar.gz");
        copied(&a, &stale);
        std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o000)).unwrap();
        let mark = marked(&what.state_root, &a, Path::new("a.tar.gz"));
        let (inputs, _) = over(&b, &mark);
        assert!(unread_at(&inputs, &stale), "{:?}", searched(&inputs));
        assert!(stale.exists());
        std::fs::remove_dir_all(stale.parent().unwrap()).unwrap();
    }

    // A gzip header and then empty stored blocks past the bound of the look.
    let endless = what.state_root.join("pki/endless.gz");
    let mut bytes = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    let blocks = usize::try_from(super::inputs::LOOK_MOST_BYTES / 5 + 2).unwrap();
    bytes.extend([0_u8, 0, 0, 0xff, 0xff].repeat(blocks));
    std::fs::write(&endless, &bytes).unwrap();
    let file = std::fs::File::open(&endless).unwrap();
    let (looked, read) = super::inputs::looked(&file);
    assert!(matches!(looked, super::inputs::Looked::Unread(_)));
    assert!(read <= super::inputs::LOOK_MOST_BYTES, "{read}");
    let mark = marked(&what.state_root, &a, Path::new("a.tar.gz"));
    let (inputs, _) = over(&b, &mark);
    assert!(unread_at(&inputs, &endless), "{:?}", searched(&inputs));
    std::fs::remove_file(&endless).unwrap();

    // A mark of an older form whose line 1 is no fingerprint.
    let mark_path = what.state_root.join(UNFINISHED);
    let text = std::fs::read_to_string(&mark_path).unwrap();
    let rest = text.split_once('\n').unwrap().1;
    std::fs::write(&mark_path, format!("\n{rest}")).unwrap();
    let root = PinnedRoot::open(&what.state_root).unwrap();
    let damaged = Mark::read(&root).unwrap().unwrap();
    let mut inputs = Inputs::opened(&b, None).unwrap();
    assert!(inputs.with_the_archive_of(&damaged).is_err());
    let _ = std::fs::remove_file(&mark_path);
}

/// A sweep of the stale staging folders that meets the held archive of the mark keeps it, and says
/// to move it out of both roots, not to restore a copy of it. Break: the words of the other inputs.
#[test]
fn a_sweep_that_meets_the_archive_of_the_mark_says_to_move_it() {
    let (dir, what) = a_server();
    let a = dir.path().join("a.tar.gz");
    write(&what, &a).unwrap();
    let b = dir.path().join("b.tar.gz");
    std::fs::write(&b, b"the archive of this run").unwrap();
    let stale = what
        .state_root
        .join(".restore-stage-0123456789abcdef/a.tar.gz");
    copied(&a, &stale);
    let mark = marked(&what.state_root, &a, &stale);
    let (inputs, held) = over(&b, &mark);
    assert!(held);
    let root = PinnedRoot::open(&what.state_root).unwrap();
    let place = super::staging::Place::state_root(&root).unwrap();
    let refused = super::staging::stale_beside(&place, &inputs)
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("Move it to a directory outside both roots, and run this again."),
        "{refused}"
    );
    assert!(stale.exists());
    let _ = std::fs::remove_file(what.state_root.join(UNFINISHED));
}
