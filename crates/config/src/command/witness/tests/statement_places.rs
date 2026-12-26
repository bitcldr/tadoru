//! The make of a statement of a freeze state that appends a frame, over a place of the journal that
//! turned after its decision into a named pipe, a link or a socket.

use super::freeze::example_journal;
use super::statements::{decide, in_doubt};
use super::*;
use crate::command::{JournalCommandError, Stated, StatementDecision};
use dns_proto::Serial;

/// How long the make may take before the test calls it a hang.
const DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

/// A statement decided `--frozen-at` over a journal whose freeze state is in doubt, which appends a
/// frame, is refused at its make where the place of the journal turned into a pipe, a link or a
/// socket since, in the words of the place and its way out, before it records a command, and does
/// not wait on the pipe. The control: over the journal itself, the same statement is made.
/// Break run: the read of the make by its path, and the pipe waits past the deadline and the link
/// reads as the journal that the statement decided.
#[test]
fn a_statement_whose_place_turns_after_its_decision_is_refused_at_its_make() {
    let dir = std::sync::Arc::new(in_doubt());
    let path = example_journal(&dir);
    let bytes = std::fs::read(&path).unwrap();
    let make = |dir: &tempfile::TempDir, statement| {
        ConfigManager::open(&roots_of(dir))
            .unwrap()
            .stopped()
            .make_statement(
                statement,
                &crate::command::tests::id("stated"),
                ("uid:1000", &tadoru_core::Acting::server()),
                UnixSeconds::new(NOW + 90),
            )
    };
    for place in ["pipe", "link", "socket"] {
        let StatementDecision::Statement(statement) =
            decide(&dir, Stated::FrozenAt(Serial::new(2))).unwrap()
        else {
            panic!("{place}: a statement");
        };
        assert!(statement.appends(), "{place}");
        std::fs::remove_file(&path).unwrap();
        let _socket = match place {
            "pipe" => {
                let made = std::process::Command::new("mkfifo")
                    .arg(&path)
                    .status()
                    .expect("mkfifo runs on every Unix");
                assert!(made.success(), "mkfifo said {made}");
                None
            }
            "link" => {
                let target = dir.path().join("a-journal");
                std::fs::write(&target, &bytes).unwrap();
                std::os::unix::fs::symlink(&target, &path).unwrap();
                None
            }
            _ => Some(std::os::unix::net::UnixListener::bind(&path).unwrap()),
        };
        let at = std::sync::Arc::clone(&dir);
        let (send, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = send.send(make(&at, statement).err());
        });
        let refused = answer
            .recv_timeout(DEADLINE)
            .expect("the make answers, rather than wait for ever");
        let why = match place {
            "link" => {
                "is a symbolic link, which is not followed: a journal is a file that this server \
                 writes in its place"
            }
            _ => {
                "is not a regular file, such as a named pipe, a socket or a device, so it is not \
                 read"
            }
        };
        let words = format!(
            "the journal of zone example-test is not read: {} {why}. A journal command reads only \
             a regular file, through no link. Put the journal file itself in that place. Where \
             what stands there is no journal of this node, move it away",
            path.display()
        );
        match refused {
            Some(JournalCommandError::Refused(said)) => assert_eq!(said, words, "{place}"),
            other => panic!("{place}: {other:?}"),
        }
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, &bytes).unwrap();
    }
    let StatementDecision::Statement(statement) =
        decide(&dir, Stated::FrozenAt(Serial::new(2))).unwrap()
    else {
        panic!("the control: a statement");
    };
    make(&dir, statement).expect("the control: the statement is made");
}
