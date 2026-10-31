//! The refusals of the preflight at a start of the binary. The check half of the preflight runs the
//! refusals that bind nothing, and the start runs it before the bind half, as a save does
//! (`10-web-console/03-settings-forms.md`). Each case starts the binary once with the refused
//! setting and once with the same files put right.

#![allow(clippy::expect_used)]

mod common;

use std::io::{BufRead as _, Read as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// How a start of the binary ended.
#[derive(Debug)]
enum Start {
    /// It published its revision, and the test stopped it.
    Published,
    /// It stopped by itself, with what it wrote to standard error.
    Refused(String),
}

/// Start the binary on the data directory `dir`, with `node` written as its `node.toml`, and wait
/// until it publishes its revision or stops.
fn start(node: &str, dir: &Path) -> Start {
    let config = dir.join("config");
    let runtime = dir.join("run");
    std::fs::create_dir_all(&config).expect("the config root can be made");
    std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
    std::fs::write(config.join("node.toml"), node).expect("node.toml can be written");
    let mut process = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(&runtime)
        .env("TADORU_LOG", "warn,tadoru::start=debug")
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the server starts");
    let stdout = process.stdout.take().expect("standard output is piped");
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            let Ok(line) = line else {
                return;
            };
            let published = serde_json::from_str::<serde_json::Value>(&line)
                .is_ok_and(|value| value["step"] == "published");
            if published {
                let _ = sent.send(());
                return;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if received.try_recv().is_ok() {
            let _ = process.kill();
            let _ = process.wait();
            return Start::Published;
        }
        if let Some(status) = process.try_wait().expect("the status of the server") {
            assert!(!status.success(), "the server stopped with success");
            let mut stderr = String::new();
            process
                .stderr
                .take()
                .expect("standard error is piped")
                .read_to_string(&mut stderr)
                .expect("standard error reads");
            return Start::Refused(stderr);
        }
        if Instant::now() > deadline {
            let _ = process.kill();
            let _ = process.wait();
            panic!("the server neither published nor stopped in 60 seconds");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The first lines of a `node.toml` that listens on a leased port and serves no metrics.
fn listening() -> String {
    format!(
        "listen = [\"127.0.0.1:{}\"]\nmetrics_listen = \"\"\nlog_format = \"json\"\n",
        common::port()
    )
}

/// The chain and the key of `make.sh` under `dir`, the key at mode 0600.
fn made(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let tls = dir.join("tls");
    std::fs::create_dir_all(&tls).expect("the directory of the files");
    let made = Command::new("sh")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tls/make.sh"))
        .current_dir(&tls)
        .output()
        .expect("make.sh runs");
    assert!(made.status.success(), "make.sh needs OpenSSL 3 and python3");
    let key = tls.join("p256.key");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))
        .expect("the key can be made private");
    (tls.join("p256.crt"), key)
}

/// A build without the feature `console` refuses to start on a revision with `console_listen`,
/// and says why. Control: the same files without `console_listen` start.
#[cfg(not(feature = "console"))]
#[test]
fn a_start_with_console_listen_set_refuses_in_a_build_without_the_console() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (chain, key) = made(dir.path());
    let files = format!(
        "{}tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
        listening(),
        chain.display().to_string(),
        key.display().to_string(),
    );
    let asked = format!(
        "{files}console_listen = [\"127.0.0.1:{}\"]\n",
        common::port()
    );
    // Twice on one data directory: the second start judges the files again and gives the reason,
    // rather than the answer of the first (ADR-199).
    for _ in 0..2 {
        match start(&asked, &dir.path().join("console")) {
            Start::Refused(stderr) => {
                assert!(stderr.contains("console_listen names"), "{stderr}");
                assert!(stderr.contains("this build holds no console"), "{stderr}");
                assert!(stderr.contains("were not adopted"), "{stderr}");
                assert!(!stderr.contains("already refused"), "{stderr}");
            }
            Start::Published => panic!("a start with console_listen published"),
        }
    }

    match start(&files, &dir.path().join("control")) {
        Start::Published => {}
        Start::Refused(stderr) => panic!("the control did not start: {stderr}"),
    }
}

/// A start owns the state root before it adopts anything: with another process holding it, the
/// start refuses and the ledger holds no row, so no other process records a revision between the
/// read of the next number of an adoption and its record (ADR-199, review AP-01). Control: the
/// same data directory starts once the claim is let go, and adopts revision 1.
#[test]
fn a_start_adopts_nothing_while_another_process_owns_the_state_root() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let state_root = dir.path().join("state");
    std::fs::create_dir_all(&state_root).expect("the state root can be made");
    let claim = state::Owner::take(&state_root).expect("the test takes the state root");

    match start(&listening(), dir.path()) {
        Start::Refused(stderr) => assert!(!stderr.contains("adopted"), "{stderr}"),
        Start::Published => panic!("a start published under another owner"),
    }
    let ledger = state::ControlStore::open(&state_root).expect("the ledger opens");
    assert_eq!(
        ledger.revisions(None, 10).expect("the history reads"),
        vec![]
    );
    drop(ledger);

    drop(claim);
    match start(&listening(), dir.path()) {
        Start::Published => {}
        Start::Refused(stderr) => panic!("the control did not start: {stderr}"),
    }
    let ledger = state::ControlStore::open(&state_root).expect("the ledger opens");
    let rows = ledger.revisions(None, 10).expect("the history reads");
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].revision, Some(1));
}

/// A first start that a fact outside the files refused, here a certificate file that is not there
/// yet, starts on the same data directory once the file is in place, with no edit of a file. The
/// adoption was named by the files alone, so the second start answered "already refused" for ever
/// (ADR-199).
#[test]
fn a_start_refused_for_a_missing_certificate_starts_once_it_is_there() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (chain, key) = made(dir.path());
    let later = dir.path().join("tls/later.crt");
    let node = format!(
        "{}tls_listen = [\"127.0.0.1:{}\"]\ntls_certificate_file = {:?}\n\
         tls_private_key_file = {:?}\n",
        listening(),
        common::port(),
        later.display().to_string(),
        key.display().to_string(),
    );
    let data = dir.path().join("data");
    match start(&node, &data) {
        Start::Refused(stderr) => {
            assert!(stderr.contains("tls_certificate_file names"), "{stderr}");
            assert!(stderr.contains("were not adopted"), "{stderr}");
        }
        Start::Published => panic!("a start with no certificate file published"),
    }

    std::fs::copy(&chain, &later).expect("the certificate can be put in place");
    match start(&node, &data) {
        Start::Published => {}
        Start::Refused(stderr) => panic!("the second start was refused: {stderr}"),
    }
}

/// A start whose `node.toml` names a certificate file that does not read refuses, and names the
/// setting and the file. Control: the same `node.toml` with files that read starts.
#[test]
fn a_start_with_a_certificate_file_that_does_not_read_refuses() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (chain, key) = made(dir.path());
    let node = |certificate: &Path| {
        format!(
            "{}tls_listen = [\"127.0.0.1:{}\"]\ntls_certificate_file = {:?}\n\
             tls_private_key_file = {:?}\n",
            listening(),
            common::port(),
            certificate.display().to_string(),
            key.display().to_string(),
        )
    };

    let refused = |start: Start, file: &Path| match start {
        Start::Refused(stderr) => {
            assert!(stderr.contains("tls_certificate_file names"), "{stderr}");
            assert!(stderr.contains(&file.display().to_string()), "{stderr}");
            assert!(stderr.contains("does not open"), "{stderr}");
            stderr
        }
        Start::Published => panic!("a start with a certificate that does not read published"),
    };

    // A first start adopts the files as revision 1, and the adoption refuses them.
    let missing = dir.path().join("tls/missing.crt");
    refused(
        start(&node(&missing), &dir.path().join("missing")),
        &missing,
    );

    let served = dir.path().join("served");
    let control = node(&chain);
    match start(&control, &served) {
        Start::Published => {}
        Start::Refused(stderr) => panic!("the control did not start: {stderr}"),
    }
    // The revision that runs names a file that is gone by the next start, so the start refuses to
    // serve it.
    std::fs::remove_file(&chain).expect("the certificate can be removed");
    let stderr = refused(start(&control, &served), &chain);
    assert!(
        stderr.contains("the configuration that is running cannot be served"),
        "{stderr}"
    );
}
