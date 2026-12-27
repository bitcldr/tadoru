//! The modes of a restored shared secret under a umask that takes bits of the owner away, in a
//! process of its own, because the umask is the process's.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use state::backup::{Carry, PinnedRoot, What, put_in_place, stage, write};
use tadoru_core::Revision;

const CLIENT: &str = "secrets/shared/oidc_client_secret";

/// Every bit of the mode, with set-user, set-group and sticky.
fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

/// Under each umask, on a root with no secrets and on one whose directories have another mode, the
/// client secret is back at 0600 in directories of exactly 0700. Break: take the `fchmod` of a
/// restored file out, so the file has the mode that the umask left of its creation.
#[test]
fn a_restored_client_secret_has_its_modes_under_a_narrow_umask() {
    for narrow in [0o100, 0o277, 0o777] {
        for there in [None, Some(0o2700), Some(0o755)] {
            let case = format!("umask {narrow:o}, directories at {}", there.unwrap_or(0));
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("state");
            std::fs::create_dir_all(root.join("generations/1")).unwrap();
            std::fs::write(root.join("generations/1/server.toml"), "max_retries = 4\n").unwrap();
            std::fs::write(root.join("generations/current"), "1").unwrap();
            std::fs::create_dir_all(root.join("secrets/shared")).unwrap();
            std::fs::write(root.join(CLIENT), "of the archive").unwrap();
            let mut opened = state::state_file::open_at_start(&root, &mut |_| {}).unwrap();
            drop(opened.control().unwrap());
            drop(opened);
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
            let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
            match there {
                None => std::fs::remove_dir_all(root.join("secrets")).unwrap(),
                Some(there) => {
                    std::fs::write(root.join(CLIENT), "of this node").unwrap();
                    for directory in ["secrets/shared", "secrets"] {
                        let there = std::fs::Permissions::from_mode(there);
                        std::fs::set_permissions(root.join(directory), there).unwrap();
                    }
                }
            }
            let pinned = PinnedRoot::open(&root).unwrap();

            let before = rustix::process::umask(rustix::fs::Mode::from_raw_mode(narrow));
            let placed = put_in_place(&staged, &pinned);
            rustix::process::umask(before);

            placed.unwrap_or_else(|error| panic!("{case}: {error}"));
            for (path, expected) in [
                ("secrets", 0o700),
                ("secrets/shared", 0o700),
                (CLIENT, 0o600),
            ] {
                assert_eq!(mode(&root.join(path)), expected, "{case}: {path}");
            }
            let value = std::fs::read_to_string(root.join(CLIENT)).unwrap();
            assert_eq!(value, "of the archive", "{case}");
        }
    }
}
