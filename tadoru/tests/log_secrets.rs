//! A log line holds no value of the environment. The built server starts with a `TADORU_LOG_FORMAT`
//! and a `TADORU_LOG` that do not read, each with a sentinel, in both forms of the log, and its
//! warnings name the variable and its rule alone.

#![allow(clippy::expect_used)]

mod common;

use std::io::BufRead as _;
use std::process::{Command, Stdio};

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The first lines of a start with `variable` set to `value` and `log_format` of `node.toml`, up to
/// the line that holds `until`, read within 30 seconds.
fn lines_of_a_start(format: &str, variable: &str, value: &str, until: &str) -> Vec<String> {
    lines_with(format, "", &[(variable, value.as_ref())], until)
}

/// [`lines_of_a_start`] with each variable of `variables`, and `server` as the `server.toml`.
fn lines_with(
    format: &str,
    server: &str,
    variables: &[(&str, &std::ffi::OsStr)],
    until: &str,
) -> Vec<String> {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let config = dir.path().join("config");
    let runtime = dir.path().join("run");
    std::fs::create_dir_all(&config).expect("the config root can be made");
    std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
    std::fs::write(
        config.join("node.toml"),
        format!(
            "listen = [\"127.0.0.1:{}\"]\nmetrics_listen = \"\"\nlog_format = \"{format}\"\n",
            common::port()
        ),
    )
    .expect("node.toml can be written");
    std::fs::write(config.join("server.toml"), server).expect("server.toml can be written");
    let mut process = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--runtime-dir")
        .arg(&runtime)
        .env_remove("TADORU_LOG")
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .envs(variables.iter().copied())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the server starts");
    let stdout = process.stdout.take().expect("standard output is piped");
    let until = until.to_owned();
    // On a thread with a bound, so that a server that never writes the line fails this test
    // rather than holding the run.
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut read = Vec::new();
        for line in std::io::BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
        {
            let found = line.contains(&until);
            read.push(line);
            if found || read.len() > 200 {
                break;
            }
        }
        let _ = sent.send(read);
    });
    let read = received
        .recv_timeout(std::time::Duration::from_secs(30))
        .unwrap_or_default();
    let _ = process.kill();
    let _ = process.wait();
    read
}

/// A `TADORU_LOG_FORMAT` and a `TADORU_LOG` that do not read are warned about by name, in the text
/// form and in the JSON form, and the warning quotes no value. The warning is there, so the capture
/// reads the start. Break: the value quoted in the warning, as it was.
#[test]
fn a_warning_of_the_environment_quotes_no_value() {
    for format in ["text", "json"] {
        for (variable, value, warned) in [
            (
                "TADORU_LOG_FORMAT",
                "hunter2-format",
                "TADORU_LOG_FORMAT is not a format",
            ),
            (
                "TADORU_LOG",
                "hunter2=loud",
                "TADORU_LOG does not read as a level or a list of directives",
            ),
        ] {
            let lines = lines_of_a_start(format, variable, value, warned);
            assert!(
                lines.iter().any(|line| line.contains(warned)),
                "{format} {variable}: {lines:?}"
            );
            assert!(
                lines.iter().all(|line| !line.contains("hunter2")),
                "{format} {variable}: {lines:?}"
            );
            if format == "json" {
                let line = lines
                    .iter()
                    .find(|line| line.contains(warned))
                    .expect("the warning");
                let parsed: serde_json::Value =
                    serde_json::from_str(line).expect("a line of the JSON form");
                assert!(parsed["message"].is_string(), "{line}");
            }
        }
    }
}

/// A certificate of the trust store that does not parse is in no line, with each line of rustls on: a
/// private key under the label of a certificate reaches rustls as one. The root beside it still loads,
/// because the revision has an encrypted forwarder, which a store with no root refuses. The body is no
/// key. Break: the certificates given to `RootCertStore::add_parsable_certificates`, which prints
/// each that it refuses.
#[test]
fn a_certificate_that_does_not_parse_is_in_no_line() {
    let body = b"Qx7-SYNTH-Zk9-NOKEY-Vw3-BODY-Jp5";
    let base64 = "UXg3LVNZTlRILVprOS1OT0tFWS1WdzMtQk9EWS1KcDU=";
    let key = rcgen::KeyPair::generate().expect("a key");
    let root = rcgen::CertificateParams::new(vec![String::from("root.test")])
        .expect("the name of the root")
        .self_signed(&key)
        .expect("a root");
    let dir = tempfile::tempdir().expect("a temporary directory");
    let bundle = dir.path().join("bundle.pem");
    let damaged = format!("-----BEGIN CERTIFICATE-----\n{base64}\n-----END CERTIFICATE-----\n");
    std::fs::write(&bundle, damaged + &root.pem()).expect("the trust store");
    let published = "the running configuration took effect";
    let log = lines_with(
        "text",
        "forwarders = [\"tls://dns.test:8853 (127.0.0.1)\"]\n",
        &[
            ("SSL_CERT_FILE", bundle.as_os_str()),
            ("TADORU_LOG", "info,rustls=trace".as_ref()),
        ],
        published,
    )
    .join("\n");
    assert!(log.contains(published), "{log}");
    for four in body.windows(4) {
        let numbers: Vec<String> = four.iter().map(u8::to_string).collect();
        let hexadecimal: String = four.iter().map(|byte| format!("{byte:02x}")).collect();
        let text = String::from_utf8_lossy(four).into_owned();
        for form in [text, numbers.join(", "), hexadecimal] {
            assert!(!log.contains(&form), "{form:?} is in {log}");
        }
    }
    assert!(!log.contains(&base64[..8]), "{log}");
}

/// The production code of the workspace before its first test module, from `dir` down.
fn production_sources(dir: &std::path::Path, found: &mut Vec<(std::path::PathBuf, String)>) {
    for entry in std::fs::read_dir(dir).expect("a directory of sources") {
        let path = entry.expect("an entry").path();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if path.is_dir() {
            if !matches!(&*name, "tests" | "fuzz" | "benches" | "target") {
                production_sources(&path, found);
            }
            continue;
        }
        if !name.ends_with(".rs") || name == "tests.rs" || name.ends_with("_tests.rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("a source file");
        let production = text
            .find("#[cfg(test)]\nmod tests")
            .or_else(|| text.find("#[cfg(test)]\npub(crate) mod tests"))
            .or_else(|| text.find("#[cfg(test)]\n#[allow"))
            .map_or(text.as_str(), |at| &text[..at]);
        found.push((path, production.to_owned()));
    }
}

/// The payload of a panic is read in one place of the production code alone, the panic hook, which
/// writes it to standard error. Clippy refuses `JoinError::into_panic` and `try_into_panic`. This
/// holds the reads of a payload by type that clippy cannot see: a `downcast` to `&str` or `String`,
/// and `payload_as_str`. One exception: the guard of `resolver` `http3_cut.rs` compares a prefix of
/// the `&'static str` payload of an assert of `h3` 0.0.8, writes and keeps nothing of it, and
/// resumes every other panic, so no text of a payload reaches a log or an answer from there. Break:
/// a read of a payload anywhere else.
#[test]
fn a_panic_payload_is_read_by_the_panic_hook_alone() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut sources = Vec::new();
    production_sources(&root.join("tadoru/src"), &mut sources);
    for entry in std::fs::read_dir(root.join("crates")).expect("the crates") {
        let src = entry.expect("a crate").path().join("src");
        if src.is_dir() {
            production_sources(&src, &mut sources);
        }
    }
    assert!(
        sources.len() > 100,
        "the walk found {} files",
        sources.len()
    );
    let readers = [
        "downcast_ref::<&str>",
        "downcast_ref::<&'static str>",
        "downcast_ref::<String>",
        "downcast::<String>",
        "downcast::<&str>",
        "payload_as_str",
    ];
    let mut readings: Vec<String> = Vec::new();
    for (path, text) in &sources {
        for reader in readers {
            if text.contains(reader) {
                readings.push(format!(
                    "{}: {reader}",
                    path.strip_prefix(&root).unwrap_or(path).display()
                ));
            }
        }
    }
    assert_eq!(
        readings,
        [
            "tadoru/src/logging/errors.rs: payload_as_str",
            "crates/resolver/src/http3_cut.rs: downcast_ref::<&'static str>",
        ],
        "a payload of a panic is read outside the panic hook"
    );
}
