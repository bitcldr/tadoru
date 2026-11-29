//! A script that a test writes and then runs, without "text file busy". Test code only: the unit
//! tests declare it as a module, and each test crate of `tests/` includes this file by its path.
//!
//! While a test writes a script, another test of the same process can fork and hold a copy of the
//! write handle until its own exec, and a run of the script then fails with "text file busy"
//! (ETXTBSY) whatever a rename did. Once one run starts, no copy is open any more, so no later run
//! can hit it. The probe run must not do what the script does: a script written here ends at once
//! when its environment has `TADORU_PROBE`.

#![allow(clippy::expect_used)]

use std::path::Path;
use std::time::{Duration, Instant};

/// The variable that makes a script written by `write_script` end at once.
const PROBE: &str = "TADORU_PROBE";

/// Waits until the program at `path` can be run, which it proves by one run.
pub fn wait_until_runnable(path: &Path) {
    let give_up = Instant::now() + Duration::from_secs(30);
    loop {
        match std::process::Command::new(path)
            .arg("--version")
            .env(PROBE, "1")
            .stdin(std::process::Stdio::null())
            .output()
        {
            Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                assert!(
                    Instant::now() < give_up,
                    "still busy after 30 s: {}",
                    path.display()
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            _ => return,
        }
    }
}

/// Writes `script`, which starts with the line `#!/bin/sh`, as an executable at `path`, under
/// another name first and renamed after the write is closed, and waits until it can be run.
pub fn write_script(path: &Path, script: &str) {
    let body = script
        .strip_prefix("#!/bin/sh\n")
        .expect("a script that starts with #!/bin/sh");
    let mut name = path.file_name().expect("a file name").to_os_string();
    name.push(".new");
    let draft = path.with_file_name(name);
    std::fs::write(
        &draft,
        format!("#!/bin/sh\n[ -z \"${PROBE}\" ] || exit 0\n{body}"),
    )
    .expect("script");
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
    std::fs::set_permissions(&draft, mode).expect("mode");
    std::fs::rename(&draft, path).expect("rename");
    wait_until_runnable(path);
}
