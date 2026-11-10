//! The doors of the API are off when their lists are empty, and a build without the feature
//! `console` carries no file of the console (`10-web-console/01-console-listener.md`, exit
//! criterion 2 of `10-web-console/00-phase.md`).
//!
//! The first test (Linux only, it reads `/proc`) starts the binary with empty `console_listen` and `api_listen` and reads the
//! listening TCP sockets of the process from `/proc`: only the DNS port is among them. Its control
//! gives `api_listen` an address and finds that port. The second pair of tests looks for the marks
//! of the embedded console in the binary itself.

#![allow(clippy::expect_used)]

#[cfg(target_os = "linux")]
mod common;

use std::path::Path;

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

#[cfg(target_os = "linux")]
mod doors {
    use std::collections::BTreeSet;
    use std::io::{BufRead as _, Read as _};
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};

    use super::{BINARY, common};
    use std::time::{Duration, Instant};

    /// The TCP ports that `process` listens on, from the sockets it holds open.
    fn listening_ports(process: &Child) -> BTreeSet<u16> {
        let pid = process.id();
        let held: BTreeSet<String> = std::fs::read_dir(format!("/proc/{pid}/fd"))
            .expect("the descriptors of the server")
            .filter_map(Result::ok)
            .filter_map(|entry| std::fs::read_link(entry.path()).ok())
            .filter_map(|target| {
                let target = target.to_string_lossy().into_owned();
                Some(
                    target
                        .strip_prefix("socket:[")?
                        .strip_suffix(']')?
                        .to_owned(),
                )
            })
            .collect();
        let mut ports = BTreeSet::new();
        for table in ["tcp", "tcp6"] {
            let text = std::fs::read_to_string(format!("/proc/{pid}/net/{table}"))
                .expect("the TCP table of the server");
            for line in text.lines().skip(1) {
                let columns: Vec<&str> = line.split_whitespace().collect();
                // local address, remote address, state (0A is LISTEN), ..., inode at column 9.
                let Some(&[_, local, _, state, .., inode]) = columns.get(..10) else {
                    continue;
                };
                if state != "0A" || !held.contains(inode) {
                    continue;
                }
                let port = local.rsplit(':').next().expect("a port after the colon");
                ports.insert(u16::from_str_radix(port, 16).expect("a hexadecimal port"));
            }
        }
        ports
    }

    /// Start the binary on `dir` with `node` as its `node.toml`, wait until it publishes its revision
    /// listens on `dns` and has its API socket, and hand the process to `look`. The process is killed after.
    fn running<T>(node: &str, dir: &Path, dns: u16, look: impl FnOnce(&Child) -> T) -> T {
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
                if serde_json::from_str::<serde_json::Value>(&line)
                    .is_ok_and(|value| value["step"] == "published")
                {
                    let _ = sent.send(());
                    return;
                }
            }
        });
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut published = false;
        let outcome = loop {
            published = published || received.try_recv().is_ok();
            if let Some(status) = process.try_wait().expect("the status of the server") {
                let mut stderr = String::new();
                if let Some(mut pipe) = process.stderr.take() {
                    let _ = pipe.read_to_string(&mut stderr);
                }
                panic!("the server stopped with {status}: {stderr}");
            }
            if published
                && runtime.join("api.sock").exists()
                && listening_ports(&process).contains(&dns)
            {
                break look(&process);
            }
            if Instant::now() > deadline {
                let _ = process.kill();
                let _ = process.wait();
                panic!("the server did not publish and listen in 60 seconds");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let _ = process.kill();
        let _ = process.wait();
        outcome
    }

    /// The first lines of a `node.toml` that listens on `dns` and serves no metrics.
    fn listening(dns: u16) -> String {
        format!("listen = [\"127.0.0.1:{dns}\"]\nmetrics_listen = \"\"\nlog_format = \"json\"\n")
    }

    /// The chain and the key of `make.sh` under `dir`, the key at mode 0600.
    fn made(dir: &Path) -> (String, String) {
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
        (
            tls.join("p256.crt").display().to_string(),
            key.display().to_string(),
        )
    }

    /// The lists of the control: `api_listen` on `door`, and in a build with the console also
    /// `console_listen` on it, since that build refuses no address of it.
    fn door_lists(door: u16) -> String {
        if cfg!(feature = "console") {
            format!("console_listen = [\"127.0.0.1:{door}\"]\napi_listen = []\n")
        } else {
            format!("console_listen = []\napi_listen = [\"127.0.0.1:{door}\"]\n")
        }
    }

    /// Empty `console_listen` and `api_listen` bind no port of the console or the API: the only TCP
    /// port of the server is the DNS one. Control: the same files with an `api_listen` address bind it.
    #[test]
    fn empty_console_listen_and_api_listen_bind_no_port() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let (chain, key) = made(dir.path());
        let certificate =
            format!("tls_certificate_file = {chain:?}\ntls_private_key_file = {key:?}\n");

        let dns = common::port();
        let off = format!(
            "{}{certificate}console_listen = []\napi_listen = []\n",
            listening(dns)
        );
        let ports = running(&off, &dir.path().join("off"), dns, listening_ports);
        assert_eq!(ports, BTreeSet::from([dns]), "a port besides DNS is bound");

        let dns = common::port();
        let door = common::port();
        let on = format!("{}{certificate}{}", listening(dns), door_lists(door));
        let ports = running(&on, &dir.path().join("on"), dns, listening_ports);
        assert_eq!(
            ports,
            BTreeSet::from([dns, door]),
            "the control did not bind"
        );
    }
}

/// The marks of a console that a test knows without a built console: the start of the policy of
/// the console, which only the table of `build.rs` writes (the API's own policy is
/// `default-src 'none'`), and three lines of `console/public/theme.js`, which Vite copies into
/// `console/out/` byte for byte. The test reads that one source file. It never reads
/// `console/out/`, and a plain build reads nothing of the console (ADR-351).
fn plain_marks() -> Vec<String> {
    let theme = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../console/public/theme.js"),
    )
    .expect("the theme script of the console is readable");
    let lines: Vec<&str> = theme.lines().collect();
    let at = lines
        .iter()
        .position(|line| line.contains("localStorage.getItem(\"theme\")"))
        .expect("the theme script reads the stored theme");
    let block = lines[at.saturating_sub(1)..=at + 1].join("\n");
    vec![
        "default-src 'self'; script-src 'self'; style-src 'self'".to_owned(),
        block,
    ]
}

fn holds(binary: &[u8], mark: &str) -> bool {
    String::from_utf8_lossy(binary).contains(mark)
}

/// A build without the feature `console` holds no mark of a console. They are in the binary only
/// through the embedded table.
#[cfg(not(feature = "console"))]
#[test]
fn a_build_without_the_console_carries_no_console_file() {
    let binary = std::fs::read(BINARY).expect("the binary is readable");
    for mark in plain_marks() {
        assert!(!holds(&binary, &mark), "the binary holds {mark}");
    }
}

/// Control of the test above: a build with the feature holds the same marks, so the search finds
/// them. It also holds each hashed asset name and the tag (`ETag`) of each embedded file. The
/// digest of the set is no mark, because no code of the server reads it yet.
#[cfg(feature = "console")]
#[test]
fn a_build_with_the_console_carries_its_files() {
    let binary = std::fs::read(BINARY).expect("the binary is readable");
    let files = api::console::Files::embedded();
    let mut marks = plain_marks();
    marks.push(files.policy().to_owned());
    for file in files.files() {
        marks.push(file.etag.trim_matches('"').to_owned());
        if let Some(name) = file.path.strip_prefix("assets/") {
            marks.push(name.to_owned());
        }
    }
    assert!(marks.len() > files.files().len() + 3, "{marks:?}");
    for mark in marks {
        assert!(holds(&binary, &mark), "the binary lacks {mark}");
    }
}
