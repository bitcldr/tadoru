use std::os::unix::fs::PermissionsExt as _;

use super::super::staging::hooks as staging_hooks;
use super::super::tests::{PASSPHRASE, a_server, rewrite_with, with_listed, with_unlisted};
use super::super::*;
use super::*;

const CLIENT: &str = "secrets/shared/oidc_client_secret";
const PASSWORD: &str = "secrets/node/tls_pkcs12_password";
const TSIG: &str = "secrets/tsig/keys.toml";
const TEMPORARIES: [&str; 3] = [
    "secrets/shared/.oidc_client_secret.tmp",
    "secrets/node/.tls_pkcs12_password.tmp",
    "secrets/node/.outbound_proxy_password.tmp",
];
#[path = "server_secrets_node_tests.rs"]
mod node;

/// A secret in the root `root`, as the server writes one.
fn put(root: &Path, relative: &str, text: &str) {
    let file = root.join(relative);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    for directory in file.ancestors().skip(1).take_while(|at| *at != root) {
        set_mode(directory, 0o700);
    }
    std::fs::write(&file, text).unwrap();
    set_mode(&file, 0o600);
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777
}

fn read(root: &Path, relative: &str) -> Option<String> {
    std::fs::read_to_string(root.join(relative)).ok()
}

/// [`a_server`] with the secrets `held` and no other.
fn holding(held: &[(&str, &str)]) -> (tempfile::TempDir, What, PathBuf) {
    // Argon2id at a small cost, on this thread alone.
    let cheap = mac::Cost {
        memory_kib: 64,
        passes: 1,
        lanes: 1,
    };
    mac::WRITE_COST.with(|cost| cost.set(Some(cheap)));
    let (dir, what) = a_server();
    std::fs::remove_dir_all(what.state_root.join(SECRETS)).unwrap();
    for (relative, text) in held {
        put(&what.state_root, relative, text);
    }
    let archive = dir.path().join("backup.tar.gz");
    (dir, what, archive)
}

fn paths_of(manifest: &Manifest) -> Vec<String> {
    let paths = manifest.entries.iter();
    paths
        .map(|entry| entry.path.display().to_string())
        .collect()
}

fn opened(archive: &Path) -> Staged {
    stage(
        archive,
        "0.1.0",
        Some(&tadoru_core::Secret::new(PASSPHRASE)),
    )
    .unwrap()
}

/// `archive` with the entry `path` more, which holds `plain` under the passphrase of the archive: the
/// manifest and its MAC know it.
fn with_sealed(dir: &tempfile::TempDir, archive: &Path, path: &str, plain: &[u8]) -> PathBuf {
    let path = Path::new(path);
    let mut manifest = manifest_of(archive).unwrap();
    manifest.entries.retain(|entry| entry.path != path);
    let encryption = manifest.encryption.clone().unwrap();
    let keys = encryption.keys.clone().unwrap();
    let passphrase = tadoru_core::Secret::new(PASSPHRASE);
    let sealing = mac::Sealing::of(&passphrase, &encryption, &keys).unwrap();
    let sealed = dir.path().join("sealed");
    seal_bytes(plain, &sealed, &sealing.seal, path).unwrap();
    let bytes = std::fs::read(&sealed).unwrap();
    manifest.entries.push(Entry {
        path: path.to_path_buf(),
        bytes: bytes.len() as u64,
        blake3: blake3::hash(&bytes).to_hex().to_string(),
        encrypted: true,
    });
    let listed = dir.path().join("listed.tar.gz");
    rewrite_with(archive, &listed, &manifest);
    let made = dir.path().join("made.tar.gz");
    with_unlisted(&listed, &made, |writing| {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o600);
        header.set_cksum();
        let name = Path::new("state").join(path);
        writing.append_data(&mut header, name, &bytes[..]).unwrap();
    });
    made
}

/// The words of a refusal of the backup of `what`, which wrote no archive and names no value.
fn backup_refused(what: &What, archive: &Path) -> String {
    let words = write(what, archive).expect_err("refused").to_string();
    assert!(!words.contains("MARKER"), "{words}");
    assert!(!archive.exists());
    words
}

/// The form of the temporary name here is the one that a write uses, for each secret, and the file of
/// a secret, a name beside it and a name in the other directory are none.
/// Break: change the name in `ServerSecret` alone.
#[test]
fn the_temporary_name_of_each_secret_is_known() {
    for secret in ServerSecret::all() {
        let directory = directory_of(secret);
        let temporary = directory.join(secret.temporary_name());
        assert_eq!(written_at(&temporary), Some(secret));
        assert_eq!(written_at(&temporary.join("below")), Some(secret));
        assert!(TEMPORARIES.iter().any(|path| temporary == Path::new(path)));
        for other in [
            directory.join(secret.name()),
            directory.join(format!(".{secret}.staged.tmp")),
            Path::new("secrets/tsig").join(secret.temporary_name()),
            Path::new("pki")
                .join(secret.directory())
                .join(secret.temporary_name()),
            directory,
        ] {
            assert_eq!(written_at(&other), None, "{}", other.display());
        }
    }
}

/// The temporary file of a write is in no archive, and the secrets beside it are, for each secret of
/// both sets and where a directory has the name.
/// Break: take the filter out of the walk, or name the shared one alone.
#[test]
fn an_archive_holds_no_temporary_file_of_a_write() {
    let mut held = vec![(CLIENT, "in force"), (PASSWORD, "in force")];
    held.extend(TEMPORARIES.map(|temporary| (temporary, "not committed")));
    let (_dir, what, archive) = holding(&held);
    let below = what
        .state_root
        .join("secrets/shared/other/.oidc_client_secret.tmp");
    std::fs::create_dir_all(below.parent().unwrap()).unwrap();
    std::fs::write(&below, "of another directory").unwrap();
    let paths = paths_of(&write(&what, &archive).unwrap().manifest);
    for there in [
        CLIENT,
        PASSWORD,
        "secrets/shared/other/.oidc_client_secret.tmp",
    ] {
        assert!(paths.iter().any(|path| path == there), "{there}: {paths:?}");
    }
    for temporary in TEMPORARIES {
        assert!(!paths.iter().any(|path| path == temporary), "{paths:?}");
        assert!(uncommitted(&Path::new(temporary).join("below")));
    }
    opened(&archive);
}

/// An archive that names the temporary file of a write of a shared secret, or a path below it, is
/// refused before anything of it is taken. The control: the same archive with a name beside it.
/// Break: leave the check out of the entries of an archive.
#[test]
fn an_archive_with_a_temporary_file_of_a_shared_write_is_refused() {
    let (dir, what, archive) = holding(&[(CLIENT, "in force")]);
    write(&what, &archive).unwrap();
    for (name, refused) in [
        (TEMPORARIES[0].to_owned(), true),
        (format!("{}/below", TEMPORARIES[0]), true),
        ("generations/1/.oidc_client_secret.tmp".to_owned(), false),
    ] {
        let crafted = dir.path().join("crafted.tar.gz");
        with_listed(&archive, &crafted, &name, b"planted");
        let staged = stage(&crafted, "0.1.0", what.passphrase.as_ref());
        let words = staged.map(drop).map_err(|error| error.to_string());
        match refused {
            true => assert!(
                words
                    .as_ref()
                    .is_err_and(|words| words.contains(UNCOMMITTED_REFUSAL)),
                "{name}: {words:?}"
            ),
            false => assert_eq!(words, Ok(()), "{name}"),
        }
    }
}

/// With no passphrase, anything in `secrets/` but a directory refuses the backup, by its path and
/// with no byte of it, and no archive stays. Directories alone do not. `pki/` and `cluster/` refuse
/// where the directory stands.
/// Break: look at the names that the server knows alone, or walk past the keys of the signed zones.
#[test]
fn a_backup_with_no_passphrase_refuses_each_file_of_the_secrets() {
    let key = "secrets/dnssec/0123456789abcdef0123456789abcdef/keys.toml";
    let refused = |what: &mut What, archive: &Path| {
        what.passphrase = None;
        let words = write(what, archive).expect_err("refused").to_string();
        assert!(words.contains(NO_PASSPHRASE), "{words}");
        assert!(!words.contains("MARKER"), "{words}");
        assert!(!archive.exists());
        words
    };
    for relative in [
        CLIENT,
        TEMPORARIES[0],
        key,
        "secrets/a/b/unknown",
        "secrets/loose",
    ] {
        let (_dir, mut what, archive) = holding(&[(relative, "MARKER")]);
        let words = refused(&mut what, &archive);
        assert!(words.contains(relative), "{relative}: {words}");
    }
    // A link is no directory, and it is not followed. One at `secrets` itself is found too.
    let (dir, mut what, archive) = holding(&[]);
    let link = what.state_root.join("secrets/shared/link");
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(dir.path(), &link).unwrap();
    let words = refused(&mut what, &archive);
    assert!(words.contains("secrets/shared/link"), "{words}");
    std::fs::remove_dir_all(what.state_root.join(SECRETS)).unwrap();
    std::os::unix::fs::symlink(dir.path(), what.state_root.join(SECRETS)).unwrap();
    let root = PinnedRoot::open(&what.state_root).unwrap();
    none_kept(root.handle(), root.path(), Look::First).expect_err("a link at the top");
    for directory in ["pki", "cluster"] {
        let (_dir, mut what, archive) = holding(&[]);
        std::fs::create_dir(what.state_root.join(directory)).unwrap();
        refused(&mut what, &archive);
    }

    let (_dir, mut what, archive) = holding(&[]);
    for directory in ["secrets/shared", "secrets/dnssec/empty"] {
        std::fs::create_dir_all(what.state_root.join(directory)).unwrap();
    }
    what.passphrase = None;
    write(&what, &archive).unwrap();
}

/// A directory of `secrets/` that does not read refuses the backup: it can hold a secret.
/// Break: take an error of the look for an empty directory.
#[test]
fn a_look_that_fails_refuses_the_backup() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let (_dir, mut what, archive) = holding(&[]);
    let closed = what.state_root.join("secrets/shared");
    std::fs::create_dir_all(&closed).unwrap();
    set_mode(&closed, 0o000);
    what.passphrase = None;
    let answer = write(&what, &archive);
    set_mode(&closed, 0o700);
    let words = answer.expect_err("refused").to_string();
    assert!(words.contains("secrets/shared"), "{words}");
    assert!(!archive.exists());
    write(&what, &archive).unwrap();
}

/// What a caller does at its last reads, right before the last look of the backup.
struct AtTheReads<F: FnMut()>(F);

impl<F: FnMut()> Report for AtTheReads<F> {
    fn ready(&mut self, _: &Manifest) {
        (self.0)();
    }
}

/// A secret that comes while a backup with no passphrase runs, as late as the last reads of its
/// caller, refuses it: the archive of before keeps its bytes and nothing of this one stays. With a
/// passphrase, the same run writes its archive.
/// Break: look once, or look before the caller reads.
#[test]
fn a_secret_that_comes_during_a_backup_with_no_passphrase_refuses_it() {
    for relative in [CLIENT, TEMPORARIES[0]] {
        for sealed in [false, true] {
            let (dir, mut what, _) = holding(&[]);
            let out = dir.path().join("out");
            std::fs::create_dir(&out).unwrap();
            set_mode(&out, 0o700);
            let archive = out.join("backup.tar.gz");
            std::fs::write(&archive, "the archive of before").unwrap();
            if !sealed {
                what.passphrase = None;
            }
            let root = what.state_root.clone();
            let mut late = AtTheReads(|| put(&root, relative, "MARKER"));
            let answer = write_with(&what, &archive, &mut late);
            if sealed {
                answer.unwrap();
                continue;
            }
            let words = answer.expect_err("refused").to_string();
            assert!(
                words.contains(relative) && words.contains("while the backup ran"),
                "{words}"
            );
            assert!(!words.contains("MARKER"), "{words}");
            assert_eq!(std::fs::read(&archive).unwrap(), b"the archive of before");
            let left: Vec<_> = std::fs::read_dir(&out).unwrap().collect();
            assert_eq!(left.len(), 1, "{left:?}");
        }
    }
    staging_hooks::PUBLISHING.with(|hook| assert!(hook.borrow().is_none()));
}

/// An archive with the client secret alone puts it back, over other bytes and on a root with none.
/// Break: place no shared secret where the archive holds no secret of the node.
#[test]
fn an_archive_with_the_client_secret_alone_restores_it() {
    let (_dir, what, archive) = holding(&[(CLIENT, "of the archive")]);
    write(&what, &archive).unwrap();
    let staged = opened(&archive);
    let root = PinnedRoot::open(&what.state_root).unwrap();
    for here in [Some("of this node"), None] {
        std::fs::remove_dir_all(what.state_root.join(SECRETS)).unwrap();
        if let Some(text) = here {
            put(&what.state_root, CLIENT, text);
        }
        assert_eq!(shared_here(&staged, &root), []);
        put_in_place(&staged, &root).unwrap();
        assert_eq!(
            read(&what.state_root, CLIENT).as_deref(),
            Some("of the archive")
        );
        assert_eq!(mode(&what.state_root.join(CLIENT)), 0o600);
        for directory in ["secrets", "secrets/shared"] {
            assert_eq!(mode(&what.state_root.join(directory)), 0o700);
        }
    }
}

/// What a restore does with the client secret of this node, and what it says of it before: it stays
/// where the archive holds no secret and where no passphrase opens a sealed one of other bytes, and
/// it goes where the archive holds other secrets alone.
/// Break: sweep `secrets/` for an archive that nothing opened, or say one for the other.
#[test]
fn a_restore_says_what_happens_to_the_client_secret_of_this_node() {
    let elsewhere = [(CLIENT, "of the archive"), (PASSWORD, "a password")];
    let stays = |sealed| {
        Some(SharedHere::Stays {
            file: PathBuf::new(),
            sealed,
        })
    };
    let goes = Some(SharedHere::Goes {
        file: PathBuf::new(),
    });
    for (held, open, said, after) in [
        (&elsewhere[..0], true, stays(false), Some("of this node")),
        (&elsewhere[..], false, stays(true), Some("of this node")),
        (&elsewhere[..1], false, stays(true), Some("of this node")),
        (&elsewhere[1..], true, goes, None),
        (&elsewhere[..], true, None, Some("of the archive")),
    ] {
        let (_dir, what, archive) = holding(held);
        write(&what, &archive).unwrap();
        let staged = match open {
            true => opened(&archive),
            false => stage(&archive, "0.1.0", None).unwrap(),
        };
        let _ = std::fs::remove_dir_all(what.state_root.join(SECRETS));
        put(&what.state_root, CLIENT, "of this node");
        let here = what.state_root.join(CLIENT);
        let said = said.map(|said| match said {
            SharedHere::Stays { sealed, .. } => SharedHere::Stays {
                file: here.clone(),
                sealed,
            },
            SharedHere::Goes { .. } => SharedHere::Goes { file: here.clone() },
        });
        let root = PinnedRoot::open(&what.state_root).unwrap();
        assert_eq!(
            shared_here(&staged, &root),
            Vec::from_iter(said),
            "{held:?} {open}"
        );
        put_in_place(&staged, &root).unwrap();
        assert_eq!(
            read(&what.state_root, CLIENT).as_deref(),
            after,
            "{held:?} {open}"
        );
        if after == Some("of this node") {
            assert_eq!(mode(&here), 0o600);
        }
    }
}

/// The directories of the client secret have their exact mode before the restore removes its first
/// file, with the bits above 0777 cleared, so a cut there leaves none that a start refuses.
/// Break: compare the low nine bits alone, or leave the repair to the placement.
#[test]
fn the_directories_get_their_exact_mode_before_the_first_removal() {
    for wide in [0o2700, 0o1700, 0o755, 0o500] {
        let (_dir, what, archive) = holding(&[(CLIENT, "of the archive")]);
        write(&what, &archive).unwrap();
        let staged = opened(&archive);
        // The sweep removes this one, and not the password of the PKCS #12 file, which goes last.
        put(
            &what.state_root,
            "secrets/node/outbound_proxy_password",
            "goes",
        );
        let directories = ["secrets/shared", "secrets"].map(|at| what.state_root.join(at));
        for directory in &directories {
            set_mode(directory, wide);
            assert_eq!(mode(directory), wide, "the file system keeps the bits");
        }
        let root = PinnedRoot::open(&what.state_root).unwrap();
        hooks::FAIL_AFTER.with(|left| *left.borrow_mut() = Some(0));
        let stopped = put_in_place(&staged, &root);
        hooks::FAIL_AFTER.with(|left| *left.borrow_mut() = None);
        stopped.expect_err("stopped at the first removal");
        for directory in &directories {
            assert_eq!(mode(directory), 0o700, "{wide:o}: {}", directory.display());
        }
        put_in_place(&staged, &root).unwrap();
        assert_eq!(
            read(&what.state_root, CLIENT).as_deref(),
            Some("of the archive")
        );
        assert_eq!(mode(&directories[0]), 0o700, "{wide:o}");
    }
}

/// The directories of a secret of the node get their exact mode too, where the archive holds no shared
/// one: a start refuses a set-group bit there as well.
/// Break: ask for the exact mode below `secrets/shared` alone.
#[test]
fn the_directories_of_a_node_secret_alone_get_their_exact_mode() {
    let (_dir, what, archive) = holding(&[(PASSWORD, "of the archive")]);
    write(&what, &archive).unwrap();
    let directories = ["secrets/node", "secrets"].map(|at| what.state_root.join(at));
    for directory in &directories {
        set_mode(directory, 0o2700);
        assert_eq!(mode(directory), 0o2700, "the file system keeps the bit");
    }
    let root = PinnedRoot::open(&what.state_root).unwrap();
    put_in_place(&opened(&archive), &root).unwrap();
    for directory in &directories {
        assert_eq!(mode(directory), 0o700, "{}", directory.display());
    }
}

/// A directory of another user refuses by its path, and one of this user does not. A file at the name
/// of a directory refuses before the first removal.
/// Break: leave the owner or the kind out of the walk.
#[test]
fn a_directory_of_another_user_or_a_file_in_its_place_refuses() {
    let words = owner_checked(Path::new("/x/secrets"), me() + 1, me())
        .unwrap_err()
        .to_string();
    assert!(words.contains("/x/secrets belongs to the user"), "{words}");
    owner_checked(Path::new("/x/secrets"), me(), me()).unwrap();

    let (_dir, what, archive) = holding(&[(CLIENT, "of the archive")]);
    write(&what, &archive).unwrap();
    let staged = opened(&archive);
    std::fs::remove_dir_all(what.state_root.join(SECRETS)).unwrap();
    put(&what.state_root, "secrets/shared", "a file");
    let root = PinnedRoot::open(&what.state_root).unwrap();
    let words = put_in_place(&staged, &root).unwrap_err().to_string();
    assert!(words.contains("secrets/shared is in the way"), "{words}");
    assert_eq!(
        read(&what.state_root, "secrets/shared").as_deref(),
        Some("a file")
    );
}

/// A crash after the sweep and before the client secret is placed leaves the mark, which a start
/// refuses, with the other secrets gone and the old client secret whole. The same restore again
/// finishes.
/// Break: place the client secret before the sweep, or clear the mark at a stop.
#[test]
fn a_cut_before_the_client_secret_leaves_the_mark_and_a_second_run_finishes() {
    let (_dir, what, archive) = holding(&[(CLIENT, "of the archive")]);
    write(&what, &archive).unwrap();
    let staged = opened(&archive);
    put(&what.state_root, CLIENT, "of this node");
    put(
        &what.state_root,
        "secrets/node/outbound_proxy_password",
        "goes",
    );
    let root = PinnedRoot::open(&what.state_root).unwrap();
    let marked = || {
        mark_unfinished(
            &root,
            &archive,
            &staged.manifest,
            &staged.sealed,
            crate::NodeMark::Known(None),
        )
    };
    marked().unwrap();
    hooks::WRITING.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|relative: &Path| {
            assert_ne!(relative, Path::new(CLIENT), "cut here");
        }));
    });
    let cut = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        put_in_place(&staged, &root)
    }));
    hooks::WRITING.with(|hook| *hook.borrow_mut() = None);
    assert!(cut.is_err());
    assert!(unfinished(&what.state_root));
    assert_eq!(
        read(&what.state_root, "secrets/node/outbound_proxy_password"),
        None
    );
    assert_eq!(
        read(&what.state_root, CLIENT).as_deref(),
        Some("of this node")
    );

    mark_allows(&root, &staged.manifest, &staged.sealed).unwrap();
    put_in_place(&staged, &root).unwrap();
    mark_finished(&root).unwrap();
    assert!(!unfinished(&what.state_root));
    assert_eq!(
        read(&what.state_root, CLIENT).as_deref(),
        Some("of the archive")
    );
}

/// An archive as the build before the shared secrets wrote it restores: it names none, and it can
/// hold the temporary file of a write of a secret of the node, sealed, which that build did not
/// leave out. Written by hand here, with its manifest and its MAC.
/// Break: refuse the temporary file of a secret of the node in an archive too.
#[test]
fn an_archive_of_the_build_before_restores() {
    let (dir, what, archive) = holding(&[(PASSWORD, "in force"), ("secrets/tsig/key", "a key")]);
    write(&what, &archive).unwrap();
    let old = with_sealed(&dir, &archive, TEMPORARIES[1], b"not committed");

    std::fs::remove_dir_all(what.state_root.join(SECRETS)).unwrap();
    let staged = opened(&old);
    let root = PinnedRoot::open(&what.state_root).unwrap();
    put_in_place(&staged, &root).unwrap();
    assert_eq!(
        read(&what.state_root, PASSWORD).as_deref(),
        Some("in force")
    );
    assert_eq!(
        read(&what.state_root, "secrets/tsig/key").as_deref(),
        Some("a key")
    );
    assert_eq!(
        read(&what.state_root, TEMPORARIES[1]).as_deref(),
        Some("not committed")
    );
}

type Hook = std::cell::RefCell<Option<Box<dyn FnMut(&Path)>>>;

/// Run `act` once, where `hook` comes to the path `at`.
fn once_at(
    hook: &'static std::thread::LocalKey<Hook>,
    at: &'static str,
    act: impl FnOnce() + 'static,
) {
    let mut act = Some(act);
    hook.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |relative: &Path| {
            if relative == Path::new(at)
                && let Some(act) = act.take()
            {
                act();
            }
        }));
    });
}

/// A file of the secrets, or a directory above it, that turns into a link after the walk of a backup
/// gives no byte of what the link names: the backup is refused.
/// Break: read the file by its path again, or follow a link at a directory.
#[test]
fn a_link_after_the_walk_of_a_backup_is_not_followed() {
    for at in [CLIENT, PASSWORD] {
        for parent in [false, true] {
            let (dir, what, archive) = holding(&[(at, "in force")]);
            let outside = dir.path().join("outside");
            std::fs::create_dir(&outside).unwrap();
            let name = Path::new(at).file_name().unwrap();
            std::fs::write(outside.join(name), "MARKER").unwrap();
            let file = what.state_root.join(at);
            let (from, target) = match parent {
                true => (file.parent().unwrap().to_path_buf(), outside.clone()),
                false => (file, outside.join(name)),
            };
            let aside = dir.path().join("aside");
            once_at(&hooks::READING, at, move || {
                std::fs::rename(&from, &aside).unwrap();
                std::os::unix::fs::symlink(&target, &from).unwrap();
            });
            let words = backup_refused(&what, &archive);
            hooks::READING.with(|hook| *hook.borrow_mut() = None);
            assert!(
                words.contains(at) && words.contains("follows no link"),
                "{words}"
            );
        }
    }
}

/// A shared secret with a second name refuses the backup, by its path. A secret of the node with one
/// is carried, as before.
/// Break: leave the count of the names out, or ask it of each secret.
#[test]
fn a_shared_secret_with_a_second_name_refuses_the_backup() {
    for (at, refused) in [(CLIENT, true), (PASSWORD, false)] {
        let (dir, what, archive) = holding(&[(at, "MARKER")]);
        std::fs::hard_link(what.state_root.join(at), dir.path().join("second")).unwrap();
        match refused {
            true => {
                let words = backup_refused(&what, &archive);
                assert!(words.contains(at) && words.contains("hard link"), "{words}");
            }
            false => drop(write(&what, &archive).unwrap()),
        }
    }
}

/// The longest file of a client secret: the longest value, bound to the longest provider.
fn longest_bound() -> String {
    let start = "https://id.example/";
    let issuer = format!("{start}{}", "a".repeat(2048 - start.len()));
    format!(
        "{}\n{issuer}\n{}\n{issuer}",
        "x".repeat(1024),
        "c".repeat(1024)
    )
}

/// A shared secret that the server does not take refuses the backup, by its path and with no byte of
/// it. The longest file that it takes is carried whole, with its provider.
/// Break: leave the rule or the bound out of the read.
#[test]
fn a_value_that_the_server_does_not_take_refuses_the_backup() {
    let longest = "x".repeat(1024);
    let form = "more or less than a value and its provider";
    for (text, why) in [
        ("MARKER\n", form),
        ("MARKER\nhttps://id.example", form),
        ("MARKER \u{fc}", "not printable ASCII"),
        ("", "is empty"),
        (&*format!("MARKER{longest}"), "longer than 1024 bytes"),
    ] {
        let (_dir, what, archive) = holding(&[(CLIENT, text)]);
        let words = backup_refused(&what, &archive);
        assert!(words.contains(CLIENT) && words.contains(why), "{words}");
        // A secret of the node has its own rule, which a start asks.
        // The longest value of a secret of the node is longer, and its rule takes each of these.
        let (_dir, what, archive) = holding(&[(PASSWORD, text)]);
        write(&what, &archive).unwrap();
    }
    for file in [longest, longest_bound()] {
        let (_dir, what, archive) = holding(&[(CLIENT, &file)]);
        write(&what, &archive).unwrap();
        let staged = opened(&archive);
        let carried = staged.directory.path().join(inside(Path::new(CLIENT)));
        assert_eq!(std::fs::read_to_string(carried).unwrap(), file);
    }
}

/// An archive made by hand with a shared secret that the server does not take is refused while it is
/// staged, before anything of the node changes. One that is too long is refused by its length, with
/// no passphrase too.
/// Break: open the value with no look at it, or leave its length out of the check of the manifest.
#[test]
fn an_archive_with_a_value_that_the_server_does_not_take_is_refused() {
    let (dir, what, archive) = holding(&[(PASSWORD, "a password")]);
    write(&what, &archive).unwrap();
    let longest = "x".repeat(1024);
    let too_long = format!("{}M", longest_bound());
    let refused = |plain: &str, passphrase: Option<&tadoru_core::Secret>| {
        let made = with_sealed(&dir, &archive, CLIENT, plain.as_bytes());
        let words = stage(&made, "0.1.0", passphrase).map(drop);
        words.map_err(|error| error.to_string())
    };
    let passphrase = what.passphrase.as_ref();
    for (plain, why) in [
        ("MARKER\n", "more or less than a value and its provider"),
        ("MARKER \u{fc}", "not printable ASCII"),
        ("", "is empty"),
        (&*format!("{longest}M"), "longer than 1024 bytes"),
        (&*too_long, secret_file::TOO_LONG),
    ] {
        let words = refused(plain, passphrase).unwrap_err();
        assert!(words.contains(CLIENT) && words.contains(why), "{words}");
        assert!(!words.contains("MARKER"), "{words}");
    }
    let words = refused(&too_long, None).unwrap_err();
    assert!(words.contains(secret_file::TOO_LONG), "{words}");
    assert_eq!(refused(&longest, passphrase), Ok(()));
    assert_eq!(refused(&longest_bound(), passphrase), Ok(()));
}

/// The names of the shared secrets are taken for nothing else in an archive: no file at the name of
/// their directory, no path below the file of one, and no other case of a name. Names beside them,
/// and the temporary files of the secrets of the node, pass.
/// Break: compare the exact bytes alone, or leave one of the names out.
#[test]
fn an_archive_takes_no_name_of_the_shared_secrets_for_something_else() {
    for (path, expected) in [
        ("secrets/shared", Some(DIRECTORY_REFUSAL)),
        ("secrets/SHARED", Some(CASE_REFUSAL)),
        ("Secrets/shared/oidc_client_secret", Some(CASE_REFUSAL)),
        ("secrets/Shared/other", Some(CASE_REFUSAL)),
        ("secrets/\u{17f}hared/other", Some(CASE_REFUSAL)),
        ("secrets/shared/OIDC_client_secret", Some(CASE_REFUSAL)),
        (
            "secrets/shared/oidc_client_\u{17f}ecret",
            Some(CASE_REFUSAL),
        ),
        ("secrets/shared/OIDC_client_secret/x", Some(CASE_REFUSAL)),
        ("secrets/shared/oidc_client_secret/x", Some(BELOW_REFUSAL)),
        (TEMPORARIES[0], Some(UNCOMMITTED_REFUSAL)),
        (
            "secrets/shared/.OIDC_client_secret.TMP",
            Some(UNCOMMITTED_REFUSAL),
        ),
        (
            "secrets/shared/.oidc_client_secret.tmp/x",
            Some(UNCOMMITTED_REFUSAL),
        ),
        (CLIENT, None),
        ("secrets/shared/other", None),
        ("secrets/shared/oidc_client_secret2", None),
        ("secrets/shared/\u{fc}", None),
        ("secrets/sharedx", None),
        ("secrets", None),
        (TEMPORARIES[1], None),
        ("secrets/node/TLS_PKCS12_PASSWORD", None),
        ("generations/1/shared/OIDC_client_secret", None),
    ] {
        assert_eq!(refused_in_an_archive(Path::new(path)), expected, "{path}");
    }
}

/// A backup refuses a state root where a name of the shared secrets holds something else, so no
/// archive goes out that a restore refuses.
/// Break: ask the names at a restore alone.
#[test]
fn a_backup_refuses_a_name_of_the_shared_secrets_that_holds_something_else() {
    for (at, why) in [
        ("secrets/shared", DIRECTORY_REFUSAL),
        ("secrets/shared/oidc_client_secret/x", BELOW_REFUSAL),
        ("secrets/shared/OIDC_client_secret", CASE_REFUSAL),
    ] {
        let (_dir, what, archive) = holding(&[(at, "MARKER")]);
        let words = backup_refused(&what, &archive);
        assert!(words.contains(at) && words.contains(why), "{words}");
    }
}

/// A directory of the client secret that turns into a link after the restore looked at it: the mode
/// of the target of the link stays, nothing is written there, and the restore stops.
/// Break: set the mode by the name with a link followed, or open what the name holds by then.
#[test]
fn a_link_after_the_look_at_a_directory_changes_nothing_outside() {
    let (dir, what, _) = holding(&[(CLIENT, "of this node")]);
    let outside = dir.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    set_mode(&outside, 0o755);
    let shared = what.state_root.join("secrets/shared");
    set_mode(&shared, 0o750);
    let (from, aside, target) = (shared, dir.path().join("aside"), outside.clone());
    once_at(&hooks::JUDGED, "secrets/shared", move || {
        std::fs::rename(&from, &aside).unwrap();
        std::os::unix::fs::symlink(&target, &from).unwrap();
    });
    let root = PinnedRoot::open(&what.state_root).unwrap();
    let words = restored_directory(&root, Path::new(CLIENT)).map(drop);
    hooks::JUDGED.with(|hook| *hook.borrow_mut() = None);
    let words = words.unwrap_err().to_string();
    assert!(
        words.contains("changed while the restore opened it"),
        "{words}"
    );
    assert_eq!(mode(&outside), 0o755);
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
}

/// What stands where the archive puts the client secret, and is no file, or a link at a
/// directory above it, refuses the restore before its mark, in the look that the preview and
/// the run share, and again before the first removal: the other secrets of this node stay. Once
/// it is gone, the restore runs.
/// Break: look at the owners of the directories alone.
#[test]
fn a_link_where_the_client_secret_goes_refuses_before_any_removal() {
    const OTHER: &str = "secrets/node/outbound_proxy_password";
    for (at, link) in [
        (CLIENT, true),
        (CLIENT, false),
        ("secrets/shared", true),
        ("secrets", true),
    ] {
        let (dir, what, archive) = holding(&[(CLIENT, "of the archive")]);
        write(&what, &archive).unwrap();
        let staged = opened(&archive);
        put(&what.state_root, OTHER, "stays");
        let there = what.state_root.join(at);
        std::fs::rename(&there, dir.path().join("aside")).unwrap();
        match link {
            true => std::os::unix::fs::symlink(dir.path().join("aside"), &there).unwrap(),
            false => std::fs::create_dir(&there).unwrap(),
        }
        let root = PinnedRoot::open(&what.state_root).unwrap();
        for refused in [
            places_checked(&staged, &root, false),
            put_in_place(&staged, &root).map(drop),
        ] {
            let words = refused.unwrap_err().to_string();
            assert!(words.contains(at) && words.contains("by hand"), "{words}");
        }
        assert_eq!(read(&what.state_root, OTHER).as_deref(), Some("stays"));
        match link {
            true => std::fs::remove_file(&there).unwrap(),
            false => std::fs::remove_dir(&there).unwrap(),
        }
        put_in_place(&staged, &root).unwrap();
        assert_eq!(
            read(&what.state_root, CLIENT).as_deref(),
            Some("of the archive")
        );
    }
}

/// A nested entry of the archive finds a link at a directory above it, for a shared secret and for
/// one of the node: the look before the mark refuses, though the path behind the link is there.
/// Break: look at each path from the state root, where a link above the last part is followed.
#[test]
fn a_link_above_a_nested_entry_refuses_before_the_mark() {
    for directory in ["secrets/shared", "secrets/node", "secrets/tsig"] {
        let nested = format!("{directory}/custom/value");
        let (dir, what, archive) = holding(&[(&nested, "of the archive"), (TSIG, "a key")]);
        write(&what, &archive).unwrap();
        let staged = opened(&archive);
        let there = what.state_root.join(directory);
        let aside = dir.path().join("aside");
        std::fs::rename(&there, &aside).unwrap();
        std::os::unix::fs::symlink(&aside, &there).unwrap();
        let root = PinnedRoot::open(&what.state_root).unwrap();
        let words = places_checked(&staged, &root, false)
            .unwrap_err()
            .to_string();
        let expected = format!("{directory} is a link");
        assert!(words.contains(&expected), "{words}");
        assert_eq!(
            std::fs::read_to_string(aside.join("custom/value")).unwrap(),
            "of the archive"
        );
    }
}

/// A directory of the secrets that the restore writes nothing into keeps its mode, so a secret that a
/// start refused there is not read after the restore. The look alone changes no mode at all.
/// Break: repair each directory of the server secrets, or repair in the look.
#[test]
fn a_directory_that_the_restore_does_not_write_into_keeps_its_mode() {
    let elsewhere = [(CLIENT, "of the archive")];
    for (held, open) in [(&elsewhere[..0], true), (&elsewhere[..], false)] {
        let (_dir, what, archive) = holding(held);
        write(&what, &archive).unwrap();
        let staged = match open {
            true => opened(&archive),
            false => stage(&archive, "0.1.0", None).unwrap(),
        };
        put(&what.state_root, CLIENT, "of this node");
        let shared = what.state_root.join("secrets/shared");
        set_mode(&shared, 0o500);
        let root = PinnedRoot::open(&what.state_root).unwrap();
        places_checked(&staged, &root, false).unwrap();
        put_in_place(&staged, &root).unwrap();
        assert_eq!(mode(&shared), 0o500, "{held:?}");
        assert_eq!(
            read(&what.state_root, CLIENT).as_deref(),
            Some("of this node")
        );
    }
    let (_dir, what, archive) = holding(&elsewhere);
    write(&what, &archive).unwrap();
    let staged = opened(&archive);
    let shared = what.state_root.join("secrets/shared");
    let root = PinnedRoot::open(&what.state_root).unwrap();
    set_mode(&shared, 0o500);
    places_checked(&staged, &root, false).unwrap();
    assert_eq!(mode(&shared), 0o500);
    set_mode(&shared, 0o600);
    let words = places_checked(&staged, &root, false).unwrap_err();
    assert!(words.to_string().contains("does not open for its owner"));
    assert_eq!(mode(&shared), 0o600);
}

/// A restore that stops between the `mkdir` of a directory of the secrets and its mode leaves the
/// mark, and a directory that a umask closed to its owner. The same restore again repairs it before
/// it looks below it, and finishes.
/// Break: look below the directory before its repair.
#[test]
fn a_cut_after_the_mkdir_is_finished_by_a_second_run() {
    const DEEP: &str = "secrets/tsig/deep/value";
    for (at, file) in [
        ("secrets", CLIENT),
        ("secrets/shared", CLIENT),
        ("secrets/tsig", TSIG),
        ("secrets/tsig/deep", DEEP),
    ] {
        // What a umask of 0100 leaves of the directory at that point, and one of 0400.
        for left in [0o600, 0o300] {
            let (_dir, what, archive) = holding(&[(file, "of the archive")]);
            write(&what, &archive).unwrap();
            let staged = opened(&archive);
            std::fs::remove_dir_all(what.state_root.join(SECRETS)).unwrap();
            let root = PinnedRoot::open(&what.state_root).unwrap();
            let known = crate::NodeMark::Known(None);
            mark_unfinished(&root, &archive, &staged.manifest, &staged.sealed, known).unwrap();
            once_at(&hooks::JUDGED, at, || panic!("cut here"));
            let cut = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                put_in_place(&staged, &root)
            }));
            hooks::JUDGED.with(|hook| *hook.borrow_mut() = None);
            assert!(cut.is_err());
            set_mode(&what.state_root.join(at), left);

            mark_allows(&root, &staged.manifest, &staged.sealed).unwrap();
            put_in_place(&staged, &root).unwrap_or_else(|error| panic!("{at} {left:o}: {error}"));
            mark_finished(&root).unwrap();
            assert_eq!(
                read(&what.state_root, file).as_deref(),
                Some("of the archive")
            );
            assert_eq!(mode(&what.state_root.join(at)), 0o700, "{at}");
        }
    }
}

/// A state root that moves away right before the last look of a backup with no passphrase is still
/// the one that is looked at: the secret in it refuses the archive.
/// Break: look for the secret by the path of the state root.
#[test]
fn the_last_look_is_of_the_root_that_the_backup_holds() {
    let (dir, mut what, archive) = holding(&[]);
    what.passphrase = None;
    let (root, aside) = (what.state_root.clone(), dir.path().join("aside"));
    let mut moved = AtTheReads(|| {
        put(&root, CLIENT, "MARKER");
        std::fs::rename(&root, &aside).unwrap();
    });
    let words = write_with(&what, &archive, &mut moved)
        .expect_err("refused")
        .to_string();
    assert!(
        words.contains(CLIENT) && !words.contains("MARKER"),
        "{words}"
    );
    assert!(!archive.exists());
}

/// The looks at the folder of the archive and at the state root come after the last look for a
/// secret, which takes time: a folder that moved into the state root meanwhile refuses, and the
/// caller looks at the root last.
/// Break: look for a secret after either of them.
#[test]
fn the_looks_at_the_folders_come_after_the_look_for_a_secret() {
    struct Order(std::rc::Rc<std::cell::Cell<bool>>, bool);
    impl Report for Order {
        fn last(&mut self) -> Result<(), StoreError> {
            self.1 = self.0.get();
            Ok(())
        }
    }
    let looked = std::rc::Rc::new(std::cell::Cell::new(false));
    let at_the_look = |act: Box<dyn FnOnce()>| {
        looked.set(false);
        let seen = std::rc::Rc::clone(&looked);
        staging_hooks::LOOKED.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                seen.set(true);
                act();
            }));
        });
    };
    let (dir, mut what, archive) = holding(&[]);
    what.passphrase = None;
    at_the_look(Box::new(|| {}));
    let mut order = Order(std::rc::Rc::clone(&looked), false);
    write_with(&what, &archive, &mut order).unwrap();
    assert!(
        order.1,
        "the caller looked at the root before the last look"
    );

    let out = dir.path().join("out");
    std::fs::create_dir(&out).unwrap();
    set_mode(&out, 0o700);
    let (from, into) = (out.clone(), what.state_root.join("moved"));
    let moved = into.clone();
    at_the_look(Box::new(move || std::fs::rename(&from, &into).unwrap()));
    let words = write(&what, &out.join("backup.tar.gz"))
        .expect_err("refused")
        .to_string();
    assert!(words.contains("is in the state root"), "{words}");
    assert!(!moved.join("backup.tar.gz").exists());
}
