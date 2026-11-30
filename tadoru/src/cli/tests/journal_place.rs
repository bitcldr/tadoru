//! `tadoru zone journal cut`, `remake` and `settle-freeze` over a place of the journal that cannot
//! be read: a named pipe, a link or a socket. Each one is refused at once in the words of the place
//! and its way out, and none of them waits on the pipe while it holds the claim of the state root.

use std::time::Duration;

use super::*;
use crate::cli::witness;
use crate::cli::zone_command::{cut_journal, remake_journal};

/// How long a journal command may take before the test calls it a hang. One of these tests takes
/// well under a second where nothing waits.
const DEADLINE: Duration = Duration::from_secs(120);

/// A journal command as the command line runs it, and what it ends with.
type Run = fn(&Roots) -> Result<(), String>;

/// The commands, each as the command line runs it on zone `home-arpa`.
const COMMANDS: [(&str, Run); 3] = [
    ("cut", |roots| {
        cut_journal(roots, "home-arpa", None).map(drop)
    }),
    ("remake", |roots| {
        remake_journal(roots, "home-arpa").map(drop)
    }),
    ("settle-freeze", |roots| {
        witness::settle_freeze(roots, "home-arpa", config::Stated::NotFrozen).map(drop)
    }),
];

/// Each journal command over a pipe, a link or a socket at the journal of `home-arpa` is refused in
/// the words of the place, with its way out, and names no other journal command; the claim of the
/// state root is free again after it. The control: over the journal itself, the cut is made.
/// Break run: read the journal of a journal command by its path, and the pipe waits past the
/// deadline and the link reads its target.
#[test]
fn each_journal_command_refuses_a_place_that_cannot_be_read() {
    let (dir, roots) = adopted();
    damaged_journal(&roots, "home-arpa", "home.arpa");
    let path = roots.state.path.join("zones/home-arpa/updates.jnl");
    let bytes = std::fs::read(&path).unwrap();
    for place in ["pipe", "link", "socket"] {
        let _ = std::fs::remove_file(&path);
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
            "the journal of zone home-arpa is not read: {} {why}. A journal command reads only a \
             regular file, through no link. Put the journal file itself in that place. Where what \
             stands there is no journal of this node, move it away",
            path.display()
        );
        for (name, run) in COMMANDS {
            let at = roots.clone();
            let (send, answer) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = send.send(run(&at));
            });
            let ended = answer.recv_timeout(DEADLINE).unwrap_or_else(|_| {
                panic!("{name} over a {place} ends, rather than wait for ever")
            });
            let error = ended.expect_err(name);
            assert_eq!(error, words, "{name} over a {place}");
            assert!(!error.contains("tadoru zone journal"), "{name}: {error}");
            drop(claim(&roots, "the test").expect("the claim is free again"));
        }
    }
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    cut_journal(&roots, "home-arpa", None).expect("the control: the cut is made");
}
