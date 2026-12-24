//! The refusals of the preflight at a start of the binary. The check half of the preflight runs the
//! refusals that bind nothing, and the start runs it before the bind half, as a save does.
//! Each case starts the binary once with the refused
//! setting and once with the same files put right.

#![allow(clippy::expect_used)]

mod common;
#[path = "common/free_locks.rs"]
mod free_locks;

use std::io::{BufRead as _, Read as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tadoru_core::Revision;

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
    // rather than the answer of the first.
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
/// start refuses and makes no state file, so no ledger holds a row, and no other process records a
/// revision between the read of the next number of an adoption and its record. Control: the same
/// data directory starts once the claim is let go, and adopts revision 1.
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
    // The start made no state file under the claim of another owner, so no ledger holds a row.
    assert!(
        !state_root.join(state::STATE_FILE).exists(),
        "a start made the state file under another owner"
    );

    drop(claim);
    free_locks::await_free_locks(&state_root);
    match start(&listening(), dir.path()) {
        Start::Published => {}
        Start::Refused(stderr) => panic!("the control did not start: {stderr}"),
    }
    let ledger = state::state_file::testing::control(&state_root).expect("the ledger opens");
    let rows = ledger.revisions(None, 10).expect("the history reads");
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].revision, Some(Revision::new(1)));
}

/// A first adoption stopped for real past its stage, before its mark and before its flip, and then
/// a start of the binary on that data directory: it starts, at revision 1 after a stop before the
/// flip, which the recovery finishes, and at revision 2 after a stop before the mark, which the
/// recovery writes off. The start refused both as a lost pointer.
// Its hook exists only with debug assertions.
#[cfg(debug_assertions)]
#[test]
fn a_first_adoption_stopped_past_its_stage_starts_again() {
    for (marked, revision) in [(true, 1), (false, 2)] {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let decided = |name: &str| config::Decided {
            path: dir.path().join(name),
            source: config::Source::Flag,
        };
        let roots = config::Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).expect("the roots are prepared");
        let node = listening();
        std::fs::write(dir.path().join("config/node.toml"), &node).expect("node.toml is written");
        state::state_file::testing::state_file(&roots.state.path).expect("the state file is made");
        let manager = config::ConfigManager::open(&roots).expect("the manager opens");
        config::crash_next_stage_for_tests(marked);
        let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            manager.adopt(tadoru_core::UnixSeconds::new(100))
        }));
        assert!(stopped.is_err(), "the adoption did not stop");
        drop(manager);
        let pointer = dir.path().join("state/generations/current");
        assert!(!pointer.exists(), "the pointer moved");
        assert!(
            dir.path().join("state/generations/1").is_dir(),
            "nothing was staged"
        );

        match start(&node, dir.path()) {
            Start::Published => {}
            Start::Refused(stderr) => panic!("the start after the stop ({marked}): {stderr}"),
        }
        let at = std::fs::read_to_string(&pointer).expect("the pointer reads");
        assert_eq!(at.trim(), revision.to_string(), "{marked}");
    }
}

/// A first start that stopped between the write of its first revision and the flip starts again:
/// the recovery finishes a row at `staged`, and writes off one at `received`, whose directory
/// stays, and the start adopts revision 2. A row at `failed`, which a start after a write-off
/// finds, starts at revision 2 too. The start refused each as a lost pointer before the recovery
/// could run. The state of each crash is made from a start that ran: its pointer goes, and its row
/// goes back to the state that the crash leaves.
// Its hook exists only with debug assertions.
#[cfg(debug_assertions)]
#[test]
fn a_first_start_that_stopped_before_its_flip_starts_again() {
    for (state, revision) in [("staged", 1), ("received", 2), ("failed", 2)] {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let state_root = dir.path().join("state");
        // One `node.toml` for both starts, so the second has no edit to make a revision of.
        let node = listening();
        match start(&node, dir.path()) {
            Start::Published => {}
            Start::Refused(stderr) => panic!("the first start was refused: {stderr}"),
        }
        std::fs::remove_file(state_root.join("generations/current")).expect("the pointer goes");
        {
            let ledger =
                state::state_file::testing::control(&state_root).expect("the ledger opens");
            let rows = ledger.revisions(None, 10).expect("the history reads");
            assert_eq!(rows.len(), 1, "{rows:?}");
            ledger
                .lock_for_tests()
                .execute(
                    "UPDATE commands SET state = ?2, finished_at = NULL WHERE id = ?1",
                    (rows[0].id.as_str(), state),
                )
                .expect("the row goes back");
        }

        match start(&node, dir.path()) {
            Start::Published => {}
            Start::Refused(stderr) => panic!("the start after a {state} crash: {stderr}"),
        }
        let pointer = std::fs::read_to_string(state_root.join("generations/current"))
            .expect("the pointer reads");
        assert_eq!(pointer.trim(), revision.to_string(), "{state}");
    }
}

/// A first start that a fact outside the files refused, here a certificate file that is not there
/// yet, starts on the same data directory once the file is in place, with no edit of a file. The
/// adoption was named by the files alone, so the second start answered "already refused" for ever.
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

/// A start whose key file does not read as PEM refuses and says why in fixed words, and it writes
/// nothing else, so no byte of the file. The body is no key. Break: the words of the PEM parser in the
/// refusal.
#[test]
fn a_start_with_a_damaged_key_shows_no_byte_of_it() {
    let body = "MIIEvQSyntheticBodyOfNoKeyAtAll";
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (chain, key) = made(dir.path());
    std::fs::write(&key, format!("-----BEGIN PRIVATE KEY-----{body}\n")).expect("a damaged key");
    let node = format!(
        "{}tls_listen = [\"127.0.0.1:{}\"]\ntls_certificate_file = {:?}\n\
         tls_private_key_file = {:?}\n",
        listening(),
        common::port(),
        chain.display().to_string(),
        key.display().to_string(),
    );
    let data = dir.path().join("data");
    let Start::Refused(stderr) = start(&node, &data) else {
        panic!("a start with a damaged key published");
    };
    assert_eq!(
        stderr,
        format!(
            "tadoru: the configuration files were not adopted, so nothing was started: \
             {}/config/node.toml, setting tls_private_key_file: node.toml: tls_private_key_file names \
             {}, which is not PEM: a BEGIN line is not five dashes, a label and five dashes. Put it \
             right and start again. Each start judges the files again\n",
            data.display(),
            key.display()
        )
    );
}

/// A start whose chain file holds a private key under the label of a certificate refuses, because each
/// client would get the key, and it names the place of the section and writes no byte of it. Control:
/// the same file without the section starts. Break: the check of the certificates after the leaf.
#[test]
fn a_start_with_a_key_labeled_as_a_certificate_refuses() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (chain, key) = made(dir.path());
    let node = format!(
        "{}tls_listen = [\"127.0.0.1:{}\"]\ntls_certificate_file = {:?}\n\
         tls_private_key_file = {:?}\n",
        listening(),
        common::port(),
        chain.display().to_string(),
        key.display().to_string(),
    );
    let good = std::fs::read_to_string(&chain).expect("the chain");
    let section = std::fs::read_to_string(&key)
        .expect("the key")
        .replace("PRIVATE KEY", "CERTIFICATE");
    std::fs::write(&chain, format!("{good}{section}")).expect("a chain with the key in it");
    let data = dir.path().join("data");
    let Start::Refused(stderr) = start(&node, &data) else {
        panic!("a start with a private key in the chain published");
    };
    assert_eq!(
        stderr,
        format!(
            "tadoru: the configuration files were not adopted, so nothing was started: \
             {}/config/node.toml, setting tls_certificate_file: node.toml: tls_certificate_file names \
             {}, whose certificate 3 does not read as an X.509 certificate. The server sends each \
             certificate of the chain to every client, so nothing else can be there. Put it right and \
             start again. Each start judges the files again\n",
            data.display(),
            chain.display()
        )
    );
    std::fs::write(&chain, good).expect("the chain without the key");
    assert!(matches!(start(&node, &data), Start::Published));
}

/// `tadoru zone tlsa` of a file that is no PEM names the file and the kind of the fault, and writes
/// nothing else, so no byte of the file. A good section before the damaged one changes no word. Breaks:
/// the words of the PEM parser in `tlsa::certificate`, the path left out.
#[test]
fn a_tlsa_record_of_a_damaged_file_names_the_file_and_the_fault() {
    let body = "MIIEvQSyntheticBodyOfNoKeyAtAll0";
    let dir = tempfile::tempdir().expect("a temporary directory");
    let file = dir.path().join("leaf.pem");
    for (text, fault) in [
        (
            format!("-----BEGIN PRIVATE KEY-----{body}\n-----END PRIVATE KEY-----\n"),
            "a BEGIN line is not five dashes, a label and five dashes",
        ),
        (
            format!("-----BEGIN CERTIFICATE-----\n{body}\n"),
            "a section has no END line",
        ),
        (
            format!("-----BEGIN CERTIFICATE-----\n{body}!\n-----END CERTIFICATE-----\n"),
            "a section is not base64",
        ),
        (
            format!(
                "-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n\
                 -----BEGIN CERTIFICATE-----\n{body}\n"
            ),
            "a section has no END line",
        ),
    ] {
        std::fs::write(&file, text).expect("a damaged file");
        let output = Command::new(BINARY)
            .args(["zone", "tlsa"])
            .arg(&file)
            .output()
            .expect("the command runs");
        assert!(!output.status.success() && output.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            format!(
                "tadoru zone tlsa: {}: the file is not PEM: {fault}\n",
                file.display()
            )
        );
    }
}

/// A `node.toml` that an older release loaded, with a door of `console_listen` on the port of a
/// listener of `http3_listen`: the start of this release refuses it under `console_listen`, with
/// the words of its row in `manual/server/troubleshooting.md`. Control: the same files with the
/// door on another port start, and in a build without the console, the same files without the door.
#[test]
fn a_start_refuses_a_door_whose_udp_port_a_dns_listener_holds() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (chain, key) = made(dir.path());
    let files = format!(
        "{}tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
        listening(),
        chain.display().to_string(),
        key.display().to_string(),
    );
    let port = common::port();
    let held = format!(
        "{files}http3_listen = [\"127.0.0.1:{port}\"]\nconsole_listen = [\"127.0.0.1:{port}\"]\n"
    );
    let words =
        "A door of the console keeps its UDP port for HTTP/3, so no DNS listener can take it";
    match start(&held, &dir.path().join("held")) {
        Start::Refused(stderr) => {
            assert!(stderr.contains("setting console_listen"), "{stderr}");
            assert!(
                stderr.contains(&format!(
                    "127.0.0.1:{port} is also in http3_listen. {words}"
                )),
                "{stderr}"
            );
        }
        Start::Published => panic!("a start with the UDP port of a door held published"),
    }
    let manual = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../manual/server/troubleshooting.md"),
    )
    .expect("the manual reads");
    assert!(
        manual.contains(words),
        "the row of the refusal is not in the manual"
    );

    let control = if cfg!(feature = "console") {
        format!(
            "{files}http3_listen = [\"127.0.0.1:{port}\"]\nconsole_listen = [\"127.0.0.1:{}\"]\n",
            common::port()
        )
    } else {
        format!("{files}http3_listen = [\"127.0.0.1:{port}\"]\n")
    };
    match start(&control, &dir.path().join("control")) {
        Start::Published => {}
        Start::Refused(stderr) => panic!("the control did not start: {stderr}"),
    }
}

/// Write the zone `id` at `apex` into the config root of `data`, with `meta` after its name in
/// `zone.toml` and `records` after its SOA, NS and the address of its name server.
fn zone_in(data: &Path, id: &str, apex: &str, meta: &str, records: &str) {
    let zone = data.join("config").join("zones").join(id);
    std::fs::create_dir_all(&zone).expect("the zone directory can be made");
    std::fs::write(zone.join("zone.toml"), format!("name = \"{apex}\"\n{meta}"))
        .expect("zone.toml can be written");
    std::fs::write(
        zone.join("records.zone"),
        format!(
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
             ns IN A 192.0.2.1\n{records}"
        ),
    )
    .expect("records.zone can be written");
}

/// The list of every address, which a zone took by default before the default narrowed.
const EVERY_ADDRESS: &str = "query_from = [\"0.0.0.0/0\", \"::/0\"]\n";

/// The files of an older build, where an ANAME's own zone writes every address and the zone of its
/// target writes no `query_from`: the start of this build refuses them, because the default now
/// holds the private ranges alone, narrower than the zone of the owner. The repair of the upgrade
/// note, the same list in the `zone.toml` of the target with the server stopped, lets the next
/// start on the same data directory publish its revision.
#[test]
fn a_start_refused_for_the_default_of_query_from_starts_after_the_repair() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let data = dir.path().join("data");
    zone_in(
        &data,
        "home",
        "home.example",
        EVERY_ADDRESS,
        "@ IN ANAME web.lab.example.\n",
    );
    zone_in(&data, "lab", "lab.example", "", "web IN A 192.0.2.20\n");
    match start(&listening(), &data) {
        Start::Refused(stderr) => {
            assert!(stderr.contains("reaches the zone lab"), "{stderr}");
            assert!(stderr.contains("query_from"), "{stderr}");
        }
        Start::Published => panic!("a target narrower than its owner published"),
    }
    zone_in(
        &data,
        "lab",
        "lab.example",
        EVERY_ADDRESS,
        "web IN A 192.0.2.20\n",
    );
    match start(&listening(), &data) {
        Start::Published => {}
        Start::Refused(stderr) => panic!("the start after the repair was refused: {stderr}"),
    }
}

/// The files of an older build with `acme_challenge = "dns-01"`, whose record goes into a zone that
/// writes no `query_from`: the start of this build refuses them, because the authority asks from
/// the internet and the default now holds the private ranges alone. The refusal names the line to
/// write. With that line in the `zone.toml` of the zone, written with the server stopped, the next
/// start on the same data directory publishes its revision. The directory of the authority is a
/// closed port of loopback, so no order leaves the machine.
#[test]
fn a_start_refused_for_dns01_into_the_default_starts_after_the_repair() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let data = dir.path().join("data");
    let node = format!(
        "{}tls_listen = [\"127.0.0.1:{}\"]\nacme_terms_agreed = true\n\
         acme_challenge = \"dns-01\"\nacme_names = [\"example.test\"]\n\
         acme_directory = \"https://127.0.0.1:9/directory\"\n",
        listening(),
        common::port(),
    );
    zone_in(&data, "example", "example.test", "", "");
    match start(&node, &data) {
        Start::Refused(stderr) => {
            assert!(
                stderr.contains("answers only the networks of its query_from"),
                "{stderr}"
            );
            // The line to write, whatever quoting the log gives its quotes.
            assert!(stderr.contains("Write query_from = ["), "{stderr}");
        }
        Start::Published => panic!("dns-01 into a zone of the default published"),
    }
    zone_in(&data, "example", "example.test", EVERY_ADDRESS, "");
    match start(&node, &data) {
        Start::Published => {}
        Start::Refused(stderr) => panic!("the start after the repair was refused: {stderr}"),
    }
}
