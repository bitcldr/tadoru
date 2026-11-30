//! The fixtures that tests of the binary outside the certificates take too: the certificate files
//! that `make.sh` writes, and a file placed at a mode.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tadoru/tests/fixtures/tls"
);

/// A file that `make.sh` wrote. The script runs once per test run, into a directory that is
/// read into memory and deleted, because a key in the repository trips the secret scanner.
pub fn fixture(name: &str) -> Vec<u8> {
    static MADE: std::sync::OnceLock<std::collections::HashMap<String, Vec<u8>>> =
        std::sync::OnceLock::new();
    let made = MADE.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let output = std::process::Command::new("sh")
            .arg(Path::new(FIXTURES).join("make.sh"))
            .current_dir(dir.path())
            .output()
            .expect("make.sh runs");
        assert!(
            output.status.success(),
            "make.sh needs OpenSSL 3 and python3: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let name = entry.file_name().into_string().unwrap();
                (name, std::fs::read(entry.path()).unwrap())
            })
            .collect()
    });
    made.get(name)
        .unwrap_or_else(|| panic!("make.sh writes no {name}"))
        .clone()
}

/// Write `text` under `dir` with `mode`. A checkout leaves a key readable by everybody, so
/// every test places its own copy.
pub fn placed(dir: &Path, name: &str, text: &[u8], mode: u32) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}
