//! A restore under a umask that takes bits away, in a process of its own, because the umask is the
//! process's and the tests of a crate run in threads of one process.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tadoru_core::Revision;

use state::backup::{
    Carry, PinnedRoot, What, mark_allows, mark_unfinished, put_in_place, stage, unfinished, write,
};

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// Under each umask, the mark, the directories that a restore makes and the files that it writes
/// get the modes that the server writes: 0600 for the mark and a secret, 0700 for a
/// directory of secrets, 0750 for any other directory and 0640 for any other file. A retry reads
/// the mark. The umask `0777` takes even the bits of the owner away, so a directory that is opened
/// before its mode is set cannot be opened.
#[test]
fn a_restore_under_a_narrow_umask_gives_the_modes_that_the_server_writes() {
    for narrow in [0o277, 0o777] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("state");
        std::fs::create_dir_all(root.join("generations/1")).unwrap();
        std::fs::create_dir_all(root.join("secrets/dnssec")).unwrap();
        std::fs::write(root.join("generations/1/server.toml"), "max_retries = 4\n").unwrap();
        std::fs::write(root.join("generations/current"), "1").unwrap();
        std::fs::write(root.join("secrets/dnssec/key"), "a signing key").unwrap();
        drop(ledger(&root));
        let what = What {
            carry: Carry::Everything,
            state_root: root.clone(),
            telemetry: false,
            passphrase: Some(tadoru_core::Secret::new("a long enough passphrase")),
            revision: Revision::new(1),
            version: String::from("0.1.0"),
            witness: false,
        };
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        std::fs::remove_dir_all(root.join("generations")).unwrap();
        std::fs::remove_dir_all(root.join("secrets")).unwrap();
        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        let pinned = PinnedRoot::open(&root).unwrap();

        // The mark, the files, and then a stop: a retry of the same archive reads the mark that the
        // run before left.
        let before = rustix::process::umask(rustix::fs::Mode::from_raw_mode(narrow));
        let marked = mark_unfinished(
            &pinned,
            Path::new("backup.tar.gz"),
            &staged.manifest,
            &staged.sealed,
            state::NodeMark::Known(None),
        );
        let placed = marked.and_then(|()| put_in_place(&staged, &pinned));
        let retried = mark_allows(&pinned, &staged.manifest, &staged.sealed);
        rustix::process::umask(before);

        placed.unwrap_or_else(|error| panic!("umask {narrow:o}: {error}"));
        retried.unwrap_or_else(|error| panic!("umask {narrow:o}, the retry: {error}"));
        assert!(unfinished(&root), "umask {narrow:o}: the mark went");
        assert_eq!(
            mode(&root.join(state::backup::UNFINISHED)),
            0o600,
            "umask {narrow:o}"
        );
        for (path, expected) in [
            ("generations", 0o750),
            ("generations/1", 0o750),
            ("generations/1/server.toml", 0o640),
            ("secrets", 0o700),
            ("secrets/dnssec", 0o700),
            ("secrets/dnssec/key", 0o600),
        ] {
            assert_eq!(mode(&root.join(path)), expected, "umask {narrow:o}: {path}");
        }
    }
}

/// The ledger of the state file of `state_root`, made as a start makes it where none stands.
fn ledger(state_root: &std::path::Path) -> state::ControlStore {
    let mut opened = state::state_file::open_at_start(state_root, &mut |_| {}).unwrap();
    opened.control().unwrap()
}
