//! The rule of the restore check of the PKCS #12 file, and the walk of its path: the row and the
//! rank of every pair of tries, the tries of real files, and the paths that the walk cannot tell.

use std::path::{Path, PathBuf};

use crate::cli::restore_pkcs12::{
    Cannot, Identities, Rank, RootId, Row, Try, Walked, node_named, row, same_bytes, walked,
};
use front::certificates::testing::{fixture, placed};
use front::certificates::{FileRead, Tried, pkcs12_tried};
use front::secrets::Held;

/// The rule, written by hand: the row of each pair of tries, the password that the restore leaves
/// first and the password here second.
const RULE: &[(Try, Try, Row)] = &[
    (Try::Accepted, Try::Accepted, Row::Opens),
    (Try::Accepted, Try::Refused, Row::Opens),
    (Try::Accepted, Try::Malformed, Row::Opens),
    (Try::Accepted, Try::Unreadable, Row::Opens),
    (Try::Refused, Try::Accepted, Row::OnlyHere),
    (Try::Malformed, Try::Accepted, Row::OnlyHere),
    (Try::Unreadable, Try::Accepted, Row::OnlyHere),
    (Try::Unknown, Try::Accepted, Row::CannotTell),
    (Try::Unknown, Try::Refused, Row::CannotTell),
    (Try::Unknown, Try::Malformed, Row::CannotTell),
    (Try::Unknown, Try::Unreadable, Row::CannotTell),
    (Try::Refused, Try::Unreadable, Row::HereUnreadable),
    (Try::Malformed, Try::Unreadable, Row::HereUnreadable),
    (Try::Unreadable, Try::Unreadable, Row::HereUnreadable),
    (Try::Refused, Try::Refused, Row::Neither),
    (Try::Refused, Try::Malformed, Row::Neither),
    (Try::Malformed, Try::Refused, Row::Neither),
    (Try::Malformed, Try::Malformed, Row::Neither),
    (Try::Unreadable, Try::Refused, Row::Neither),
    (Try::Unreadable, Try::Malformed, Row::Neither),
];

/// The rank of each row, by hand: where a password is set here or does not read, and where none is
/// set. A password here that does not read is always at stake.
const RANKS: &[(Row, Rank, Option<Rank>)] = &[
    (Row::Opens, Rank::Nothing, Some(Rank::Nothing)),
    (Row::OnlyHere, Rank::Refused, Some(Rank::Repair)),
    (Row::CannotTell, Rank::Consent, Some(Rank::Line)),
    (Row::HereUnreadable, Rank::Consent, None),
    (Row::Neither, Rank::Repair, Some(Rank::Repair)),
];

/// Every pair of tries gives the row of the table, and each row its rank, where a password is at
/// stake here and where none is set. A refusal ranks above a consent, a consent above a line, and a
/// line above nothing. Breaks: take what the restore leaves cannot be told, with a password here
/// that does not open the file, as a line; rank a consent above a refusal.
#[test]
fn every_pair_of_tries_gives_the_row_and_the_rank_of_the_rule() {
    let all = [
        Try::Accepted,
        Try::Refused,
        Try::Malformed,
        Try::Unreadable,
        Try::Unknown,
    ];
    let mut seen = 0;
    for restored in all {
        for here in all.into_iter().filter(|here| *here != Try::Unknown) {
            let (.., expected) = RULE
                .iter()
                .find(|(r, l, _)| *r == restored && *l == here)
                .unwrap_or_else(|| panic!("no row of the table for {restored:?}, {here:?}"));
            assert_eq!(row(restored, here), *expected, "{restored:?}, {here:?}");
            seen += 1;
        }
    }
    assert_eq!(seen, RULE.len());
    for (row, at_stake, unset) in RANKS {
        assert_eq!(row.rank(true), *at_stake, "{row:?} at stake");
        if let Some(unset) = unset {
            assert_eq!(row.rank(false), *unset, "{row:?} with no password here");
        }
    }
    assert!(Rank::Repair > Rank::Refused);
    assert!(Rank::Refused > Rank::Consent && Rank::Consent > Rank::Line);
    assert!(Rank::Line > Rank::Nothing);
}

/// The try of each password on five real files, by hand: the three files of one chain under
/// `secret`, `other` and the empty password, the chain with no key, whose MAC opens with `secret`,
/// and bytes that are no PKCS #12 file. Each pair of the three passwords is tried on each file
/// once, and the result of each try and the row of the pair are those of the tables. Break: map
/// `Refused` to `Malformed` in `pkcs12_tried`, and the tries of the files that a wrong password
/// meets fail, even where the row stays.
#[test]
fn the_tries_of_real_files_give_the_rows_of_the_rule() {
    let dir = tempfile::tempdir().unwrap();
    let passwords = ["secret", "other", ""];
    let files: [(&str, Vec<u8>, [Tried; 3]); 5] = [
        (
            "p256",
            fixture("p256.p12"),
            [Tried::Accepted, Tried::Refused, Tried::Refused],
        ),
        (
            "other",
            fixture("p256-other.p12"),
            [Tried::Refused, Tried::Accepted, Tried::Refused],
        ),
        (
            "empty",
            fixture("p256-empty.p12"),
            [Tried::Refused, Tried::Refused, Tried::Accepted],
        ),
        (
            "nokey",
            fixture("p256-nokey.p12"),
            [Tried::Malformed, Tried::Refused, Tried::Refused],
        ),
        (
            "bytes",
            b"these bytes are no PKCS #12 file".to_vec(),
            [Tried::Malformed, Tried::Malformed, Tried::Malformed],
        ),
    ];
    let held = |password: &str| match password {
        "" => Held::Unset,
        value => Held::Set {
            value: tadoru_core::Secret::new(value.to_owned()),
            changed_at: None,
        },
    };
    let of = |tried: Tried| match tried {
        Tried::Accepted => Try::Accepted,
        Tried::Refused => Try::Refused,
        Tried::Malformed => Try::Malformed,
        Tried::NotTried => Try::Unreadable,
    };
    for (name, bytes, expected) in &files {
        let path = placed(dir.path(), &format!("{name}.p12"), bytes, 0o600);
        for (r, restored) in passwords.iter().enumerate() {
            for (l, here) in passwords.iter().enumerate() {
                let read = pkcs12_tried(&path, None, [&held(restored), &held(here)]);
                let FileRead::Read { tries } = read else {
                    panic!("{name}: {read:?}");
                };
                assert_eq!(
                    tries,
                    [expected[r], expected[l]],
                    "{name}: {restored:?}, {here:?}"
                );
                let (.., wanted) = RULE
                    .iter()
                    .find(|(one, other, _)| *one == of(expected[r]) && *other == of(expected[l]))
                    .unwrap();
                assert_eq!(row(of(tries[0]), of(tries[1])), *wanted, "{name}");
            }
        }
    }
}

/// The identities of two roots that no walk of these tests meets.
fn far_roots() -> (tempfile::TempDir, Identities) {
    let dir = tempfile::tempdir().unwrap();
    let identity = |name: &str| {
        let path = dir.path().join(name);
        std::fs::create_dir(&path).unwrap();
        RootId::at(&path).unwrap()
    };
    let roots = [identity("state"), identity("config")];
    (dir, roots)
}

/// A path that depends on the process that reads it gives `Unknown`: each path under `/proc`, the
/// names of `/dev` that give the descriptors of the reader, the same after a `..` that the walk
/// resolves, and a link to `/proc/self/cwd` outside the roots. A relative path does too. Break:
/// drop the rule of `/proc` and `/dev/fd`, and the link reads the working directory of this test.
#[test]
fn a_path_that_depends_on_the_reader_cannot_be_told() {
    let (dir, roots) = far_roots();
    let setup = state::backup::Setup::for_tests([false; 2]);
    let link = dir.path().join("f.p12");
    std::os::unix::fs::symlink("/proc/self/cwd/server.p12", &link).unwrap();
    for path in [
        Path::new("/proc/self/cwd/server.p12"),
        Path::new("/proc/1/root/etc/server.p12"),
        Path::new("/dev/fd/3"),
        Path::new("/dev/stdin"),
        Path::new("/tmp/../proc/self/cwd/server.p12"),
        Path::new("server.p12"),
        link.as_path(),
    ] {
        assert_eq!(
            walked(path, &roots, &setup),
            Walked::Unknown(Cannot::Process),
            "{path:?}"
        );
    }
}

/// A directory of a root that the walk reaches by another path, as a bind mount of `STATE/pki` at a
/// point outside both roots gives, is `Unknown`, by a mount table that the test writes. The same
/// path under a directory that the table does not give lies outside. Break: skip the look of
/// `inside_a_root`, and the file under the bind reads as a file outside the roots.
#[cfg(target_os = "linux")]
#[test]
fn a_directory_of_a_root_reached_by_a_bind_mount_cannot_be_told() {
    let (dir, roots) = far_roots();
    let base = std::fs::canonicalize(dir.path()).unwrap();
    let certs = base.join("y/certs");
    std::fs::create_dir_all(&certs).unwrap();
    std::fs::write(certs.join("server.p12"), fixture("p256.p12")).unwrap();
    let table = format!(
        "1 0 8:1 / / rw - ext4 a rw\n5 1 8:1 /data/state/pki {} rw - ext4 a rw\n",
        certs.display()
    );
    let setup = state::backup::Setup::for_tests_with_mounts(
        [false; 2],
        &table,
        [(Path::new("/data/state"), 1), (Path::new("/etc/tadoru"), 1)],
        &[(certs.as_path(), 5)],
    )
    .unwrap();
    assert_eq!(
        walked(&certs.join("server.p12"), &roots, &setup),
        Walked::Unknown(Cannot::OtherPath)
    );
    let plain = state::backup::Setup::for_tests([false; 2]);
    assert_eq!(
        walked(&certs.join("server.p12"), &roots, &plain),
        Walked::Outside(certs.join("server.p12"))
    );
}

/// A small generator of numbers for the seeded trees, so the test needs no new crate.
struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }
}

/// Over 96 seeded trees of directories, files, relative and absolute links, `..` in targets and
/// loops, outside both roots, the walk agrees with the kernel: `Outside(T)` where
/// `std::fs::canonicalize` gives T, `Missing` where it gives ENOENT, and `Unknown` of links where
/// it gives ELOOP. A tree holds at most 12 links, so no chain is between the bound of the walk, 32,
/// and that of the kernel. A fixed chain of 12 links resolves, and one of 33 is `Unknown`. Break:
/// stop at 8 links in place of 32, and the chain of 12 gives `Unknown`.
#[test]
fn the_walk_resolves_a_path_as_the_kernel_does() {
    let (_far, roots) = far_roots();
    let setup = state::backup::Setup::for_tests([false; 2]);
    let mut kinds = [0; 3];
    for seed in 0..96 {
        let mut random = SplitMix(seed);
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let mut directories = vec![base.clone()];
        let mut names: Vec<PathBuf> = Vec::new();
        for n in 0..12 {
            let above = directories[random.below(directories.len())].clone();
            let path = above.join(format!("d{n}"));
            std::fs::create_dir(&path).unwrap();
            directories.push(path.clone());
            names.push(path);
            let file = directories[random.below(directories.len())].join(format!("f{n}"));
            std::fs::write(&file, b"x").unwrap();
            names.push(file);
        }
        for n in 0..12 {
            let at = directories[random.below(directories.len())].join(format!("l{n}"));
            let target = match random.below(4) {
                0 => names[random.below(names.len())].clone(),
                1 => PathBuf::from("..").join(format!("d{}", random.below(12))),
                2 => PathBuf::from(format!("l{}", random.below(12))),
                _ => PathBuf::from(format!("missing{n}")),
            };
            std::os::unix::fs::symlink(&target, &at).unwrap();
            names.push(at);
        }
        for path in &names {
            for tail in ["", "f0", "../f1"] {
                let asked = match tail {
                    "" => path.clone(),
                    tail => path.join(tail),
                };
                let found = walked(&asked, &roots, &setup);
                match std::fs::canonicalize(&asked) {
                    Ok(real) => {
                        assert_eq!(found, Walked::Outside(real), "seed {seed}: {asked:?}");
                        kinds[0] += 1;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        assert_eq!(found, Walked::Missing, "seed {seed}: {asked:?}");
                        kinds[1] += 1;
                    }
                    Err(error)
                        if error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) =>
                    {
                        assert_eq!(
                            found,
                            Walked::Unknown(Cannot::Links),
                            "seed {seed}: {asked:?}"
                        );
                        kinds[2] += 1;
                    }
                    Err(_) => {}
                }
            }
        }
    }
    assert!(kinds.iter().all(|count| *count > 0), "{kinds:?}");

    let dir = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(dir.path()).unwrap();
    std::fs::write(base.join("end"), b"x").unwrap();
    let chain = |links: usize| {
        let mut target = String::from("end");
        for n in 0..links {
            let name = format!("c{links}-{n}");
            std::os::unix::fs::symlink(&target, base.join(&name)).unwrap();
            target = name;
        }
        base.join(target)
    };
    assert_eq!(
        walked(&chain(12), &roots, &setup),
        Walked::Outside(base.join("end"))
    );
    assert_eq!(
        walked(&chain(33), &roots, &setup),
        Walked::Unknown(Cannot::Links)
    );
}

/// A procfs mounted at a path of its own, outside `/proc`, gives what the process that reads it
/// holds, as `/proc` does: a path through it, and a link to it outside the roots, are `Unknown`.
/// It runs as root of a user, mount and process namespace of its own, and skips where none can be
/// made. Break: drop the look at the file system of each directory, and the walk reads the working
/// directory of this test through the procfs.
#[test]
fn a_procfs_at_another_path_depends_on_the_reader() {
    let test = "cli::tests::restore_pkcs12::a_procfs_at_another_path_depends_on_the_reader";
    super::restore_pkcs12_paths::in_a_child_with(test, Path::new("/"), &["-Urmpf"], || {
        let (dir, roots) = far_roots();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let proc = base.join("p");
        std::fs::create_dir(&proc).unwrap();
        let mounted = std::process::Command::new("mount")
            .args(["-t", "proc", "proc"])
            .arg(&proc)
            .status()
            .unwrap();
        assert!(mounted.success());
        std::fs::write(base.join("server.p12"), b"here").unwrap();
        std::env::set_current_dir(&base).unwrap();
        let link = base.join("f.p12");
        std::os::unix::fs::symlink(proc.join("self/cwd/server.p12"), &link).unwrap();
        let setup = state::backup::Setup::for_tests([false; 2]);
        for path in [proc.join("self/cwd/server.p12"), link] {
            assert_eq!(
                walked(&path, &roots, &setup),
                Walked::Unknown(Cannot::Process),
                "{path:?}"
            );
        }
        std::env::set_current_dir("/").unwrap();
        let _ = std::process::Command::new("umount").arg(&proc).status();
    });
}

/// The state root seen through a bind mount of the whole root is the same directory in another
/// mount, which can show a mount below it that the view of the restore lacks, here a tmpfs at
/// `pki` of the bind: a path through it is `Unknown`, while the same path through the root lies in
/// the state root. It runs as root of a user and mount namespace of its own, and skips where none
/// can be made. Break: take a root by its device and inode alone, and the bind reads as the state
/// root.
#[test]
fn a_root_seen_through_a_bind_mount_of_it_cannot_be_told() {
    let test = "cli::tests::restore_pkcs12::a_root_seen_through_a_bind_mount_of_it_cannot_be_told";
    super::restore_pkcs12_paths::in_a_child_with(test, Path::new("/"), &["-Urm"], || {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let (state, alias, config) = (base.join("state"), base.join("alias"), base.join("config"));
        for path in [state.join("pki"), alias.clone(), config.clone()] {
            std::fs::create_dir_all(path).unwrap();
        }
        let roots = [RootId::at(&state).unwrap(), RootId::at(&config).unwrap()];
        let mount = |args: &[&str], at: &Path| {
            let mounted = std::process::Command::new("mount")
                .args(args)
                .arg(at)
                .status()
                .unwrap();
            assert!(mounted.success());
        };
        mount(&["--bind", state.to_str().unwrap()], &alias);
        mount(&["-t", "tmpfs", "none"], &alias.join("pki"));
        std::fs::write(alias.join("pki/server.p12"), b"another file").unwrap();
        let setup = state::backup::Setup::for_tests([false; 2]);
        assert_eq!(
            walked(&alias.join("pki/server.p12"), &roots, &setup),
            Walked::Unknown(Cannot::OtherPath)
        );
        assert_eq!(
            walked(&state.join("pki/server.p12"), &roots, &setup),
            Walked::InState(PathBuf::from("pki/server.p12"))
        );
        for at in [alias.join("pki"), alias] {
            let _ = std::process::Command::new("umount").arg(at).status();
        }
    });
}

/// The file of the config root and the file of the generation count as the same only where both
/// read whole as regular files of at most 64 KiB: a pipe with no writer is not read and gives no
/// wait, a file past 64 KiB and a link to an equal file are not the same, and two files that do
/// not read are not the same either. Two equal small files are. The calls run in a thread with a
/// deadline, so a read that waits fails the test. Break: compare `std::fs::read` of both, and the
/// read of the pipe waits past the deadline.
#[test]
fn two_files_are_the_same_only_where_both_read_whole() {
    let dir = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(dir.path()).unwrap();
    let (fifo, small, copy, large, larger, link) = (
        base.join("fifo"),
        base.join("small"),
        base.join("copy"),
        base.join("large"),
        base.join("larger"),
        base.join("link"),
    );
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(&small, b"bytes").unwrap();
    std::fs::write(&copy, b"bytes").unwrap();
    let past = vec![7u8; 64 * 1024 + 1];
    std::fs::write(&large, &past).unwrap();
    std::fs::write(&larger, &past).unwrap();
    std::os::unix::fs::symlink(&copy, &link).unwrap();
    let missing = base.join("missing");
    let pairs = [
        (small.clone(), copy.clone(), true),
        (fifo.clone(), small.clone(), false),
        (small.clone(), fifo, false),
        (large, larger, false),
        (small.clone(), link, false),
        (missing.clone(), missing, false),
    ];
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for (one, other, same) in pairs {
            send.send((same_bytes(&one, &other), same, one, other))
                .unwrap();
        }
    });
    for _ in 0..6 {
        let (found, same, one, other) = receive
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("a compare waited past its deadline");
        assert_eq!(found, same, "{one:?}, {other:?}");
    }
}

/// The `node.toml` of the restored revision names no PKCS #12 file only where it is not there. A
/// `node.toml` whose path does not read, here below a file, refuses with the error and says that
/// nothing was replaced, and one that names a file gives it. Break: take any error of the look at
/// the file as no file.
#[test]
fn only_a_node_toml_that_is_not_there_names_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(dir.path()).unwrap();
    assert_eq!(node_named(&base.join("node.toml")), Ok(None));
    std::fs::write(base.join("file"), b"x").unwrap();
    let refused = node_named(&base.join("file/node.toml")).unwrap_err();
    assert!(
        refused.starts_with("the node.toml of the restored revision does not read: ")
            && refused.ends_with(". Nothing was replaced"),
        "{refused}"
    );
    std::fs::write(
        base.join("node.toml"),
        "tls_pkcs12_file = '/etc/tadoru/server.p12'\n",
    )
    .unwrap();
    assert_eq!(
        node_named(&base.join("node.toml")),
        Ok(Some(PathBuf::from("/etc/tadoru/server.p12")))
    );
}
