//! A start over a running revision that records a file under a name that the walk of the config
//! root skips, which a build before the write path refused such a name could write.
//! The start says so once for the path,
//! after the recovery and the holds and before the pass over the config root, which reads by the walk. This
//! test builds such a revision with the hook of `config` that writes as an older build did, and
//! reads the order from a real start of the binary. The hook needs debug assertions, so a test
//! build in release holds none of this.

#![cfg(debug_assertions)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::io::BufRead as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

#[test]
fn a_start_says_once_that_the_running_revision_records_a_skipped_name() {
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
    std::fs::create_dir_all(&roots.config.path).expect("the config root can be made");
    std::fs::write(
        roots.config.path.join("node.toml"),
        format!(
            "listen = [\"127.0.0.1:{}\"]\nmetrics_listen = \"\"\nlog_format = \"json\"\n",
            common::port()
        ),
    )
    .expect("node.toml can be written");
    config::prepare(&roots).expect("the roots are prepared");
    state::testing::state_file(&roots.state.path).expect("the state file is made");
    {
        let manager = config::ConfigManager::open(&roots).expect("the manager opens");
        assert_eq!(
            manager.adopt(UnixSeconds::new(100)).expect("the adoption"),
            Some(Revision::new(1))
        );
        config::older_build_for_tests(&manager, true);
        let created = config::Command {
            id: config::CommandId::new("older-build").expect("an id"),
            origin: config::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: config::Payload::CreateFile {
                path: PathBuf::from(".notes"),
                content: "# a note\n".into(),
            },
        };
        assert_eq!(
            manager
                .submit(created, UnixSeconds::new(200))
                .expect("the older build")
                .revision,
            2
        );
    }

    let mut process = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--runtime-dir")
        .arg(&roots.runtime.path)
        .env("TADORU_LOG", "warn,tadoru::start=debug")
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the server starts");
    let stdout = process.stdout.take().expect("standard output is piped");
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            let Ok(line) = line else {
                return;
            };
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else {
                continue;
            };
            let event = match value["step"].as_str() {
                Some(step) => step.to_owned(),
                None if line.contains("records .notes") => String::from("warning"),
                None => continue,
            };
            if sent.send(event).is_err() {
                return;
            }
        }
    });
    let mut seen = Vec::new();
    while seen.last().map(String::as_str) != Some("published") {
        match received.recv_timeout(std::time::Duration::from_secs(60)) {
            Ok(event) => seen.push(event),
            Err(_) => break,
        }
    }
    let _ = process.kill();
    let _ = process.wait();
    assert_eq!(
        seen,
        [
            "state",
            "witness",
            "recovered",
            "held",
            "warning",
            "reconciled",
            "published"
        ],
        "the warning once, after the recovery and the holds and before the pass over the config root"
    );
}
