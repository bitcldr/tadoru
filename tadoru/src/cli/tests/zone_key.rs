//! Tests of the commands that change the key file of a zone. The changes themselves are in the tests of the
//! whole server.

use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt as _;

use super::*;
#[cfg(debug_assertions)]
use crate::cli::tests::adopted_with_zone;
use crate::cli::tests::{fake_roots, fake_server, http};

#[cfg(debug_assertions)]
const RECORDS: &str = "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n\
                       ns IN A 192.0.2.1\n";

/// No key, but text that a reader takes away.
const TEXT: &str = "-----BEGIN PRIVATE KEY-----\n";

/// A pipe that holds [`TEXT`] and has no writer.
fn piped() -> std::io::PipeReader {
    let (reader, mut writer) = std::io::pipe().unwrap();
    writer.write_all(TEXT.as_bytes()).unwrap();
    reader
}

/// The refusal of an import from a pipe that keeps each octet.
fn unread_by(roots: &Roots, zone: &str) -> String {
    let (mut input, mut notes) = (piped(), Vec::new());
    let refused = import(roots, zone, Path::new("-"), None, input.as_fd(), &mut notes).unwrap_err();
    let mut left = String::new();
    input.read_to_string(&mut left).unwrap();
    assert_eq!(left, TEXT, "{refused}");
    assert!(notes.is_empty());
    refused
}

/// Each look that needs no key comes before the read of the key, and in this order: the zone id, the lock
/// and the mark of a restore. [`a_closed_build_says_so`] has the look at the build.
/// Breaks: the key is read first. The mark is not asked.
#[cfg(debug_assertions)]
#[test]
fn no_key_is_read_before_the_looks() {
    let (_dir, roots) = adopted_with_zone(RECORDS);
    let mark = state::backup::unfinished_path(&roots.state.path);
    std::fs::write(&mark, "").unwrap();
    let holder = claim(&roots, "").unwrap();
    assert!(unread_by(&roots, "No Zone").contains("is not a zone id"));
    let _open = settings::open_signing_for_tests();
    let held = unread_by(&roots, "home-arpa");
    assert!(held.contains(IMPORT_WAY_OUT), "{held}");
    drop(holder);
    let restored = unread_by(&roots, "home-arpa");
    assert!(restored.contains("--replace-unfinished"), "{restored}");
    std::fs::remove_file(&mark).unwrap();
    let nowhere = import(
        &roots,
        "home-arpa",
        Path::new("no-such.pem"),
        None,
        piped().as_fd(),
        &mut Vec::new(),
    );
    assert!(nowhere.unwrap_err().contains("could not be opened"));
}

/// A user that does not own the state root is refused before the lock and the key, for both commands, and no
/// directory of the secrets comes.
/// Break: the owner is not asked.
#[cfg(debug_assertions)]
#[test]
fn another_owner_of_the_state_root_is_refused() {
    use crate::cli::secret::OWNER;
    let (_dir, roots) = adopted_with_zone(RECORDS);
    let _open = settings::open_signing_for_tests();
    OWNER.with(|cell| cell.set(Some(euid() + 1)));
    let imported = unread_by(&roots, "home-arpa");
    let asks = Settings {
        algorithm: None,
        denial: None,
        signature_days: None,
        new_key: true,
        old_ds_is_gone: None,
    };
    let made = on(&roots, "home-arpa", asks).unwrap_err();
    OWNER.with(|cell| cell.set(None));
    for (refused, command) in [(imported, "import"), (made, "on")] {
        assert!(
            refused.contains("belongs to user")
                && refused.contains(&format!("sudo -u tadoru tadoru zone signing {command} ")),
            "{refused}"
        );
    }
    assert!(!roots.state.path.join("secrets").exists());
}

/// A build that signs no zone says so for both commands. It does not look at the state root, and it sends
/// nothing to a server that runs.
/// Breaks: the words are the ones of a missing state root. The server is asked before the build.
#[test]
fn a_closed_build_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let roots = fake_roots(dir.path());
    let asks = Settings {
        algorithm: None,
        denial: None,
        signature_days: None,
        new_key: true,
        old_ds_is_gone: None,
    };
    assert_eq!(on(&roots, "a-test", asks).unwrap_err(), CLOSED);
    assert_eq!(unread_by(&roots, "a-test"), CLOSED);
    assert!(CLOSED.contains("cannot sign zones yet"));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    let seen = fake_server(dir.path(), |_| http("200 OK", "", "{}"));
    assert_eq!(on(&roots, "a-test", asks).unwrap_err(), CLOSED);
    assert!(seen.lock().unwrap().is_empty());
}

fn terminal() -> (OwnedFd, OwnedFd) {
    use rustix::pty::OpenptFlags;
    let main = rustix::pty::openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    rustix::pty::grantpt(&main).unwrap();
    rustix::pty::unlockpt(&main).unwrap();
    let name = rustix::pty::ptsname(&main, Vec::new()).unwrap();
    let flags = OFlags::RDWR | OFlags::NOCTTY;
    let other = rustix::fs::open(name.as_c_str(), flags, Mode::empty()).unwrap();
    (main, other)
}

/// A terminal is no source of a key, as standard input and by its path.
/// Break: only standard input is asked.
#[test]
fn a_terminal_is_refused() {
    let (main, other) = terminal();
    let name = rustix::pty::ptsname(&main, Vec::new()).unwrap();
    let path = Path::new(name.to_str().unwrap());
    let null = std::fs::File::open("/dev/null").unwrap();
    for (file, input) in [(Path::new("-"), other.as_fd()), (path, null.as_fd())] {
        // A line and the end of the input, so a command that reads it does not wait.
        rustix::io::write(&main, b"no key\n\x04").unwrap();
        let refused = read_key(file, input, &mut Vec::new()).err().unwrap();
        assert!(
            refused.contains("is a terminal, and a secret is not typed where it can show")
                && refused.contains("--key-file - < key.pem"),
            "{refused}"
        );
    }
}

/// An ordinary file that another user can have access to gets one line, by its path and as standard input. A
/// file of this user alone and a pipe get none.
/// Breaks: the mode of a pipe counts. The bits of the group do not count. The owner of the file is not asked.
#[test]
fn an_open_copy_of_the_key_gets_a_line() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key.pem");
    std::fs::write(&path, TEXT).unwrap();
    let lines_of = |file: &Path, input: BorrowedFd<'_>| {
        let mut notes = Vec::new();
        assert!(read_key(file, input, &mut notes).is_err());
        String::from_utf8(notes).unwrap()
    };
    for (mode, is_open) in [(0o600, false), (0o640, true), (0o604, true), (0o400, false)] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let opened = std::fs::File::open(&path).unwrap();
        for file in [path.as_path(), Path::new("-")] {
            let said = lines_of(file, opened.as_fd());
            assert_eq!(
                said.lines().count(),
                usize::from(is_open),
                "{mode:o}: {said}"
            );
            assert_eq!(
                said.contains("Delete that copy"),
                is_open,
                "{mode:o}: {said}"
            );
        }
    }
    // The owner of the file can read it, also where the mode is for that user alone.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    crate::cli::secret::EUID.with(|cell| cell.set(Some(euid() + 1)));
    let said = lines_of(&path, piped().as_fd());
    crate::cli::secret::EUID.with(|cell| cell.set(None));
    assert!(said.contains("Delete that copy"), "{said}");
    assert_eq!(lines_of(Path::new("-"), piped().as_fd()), "");
    // A pipe with a name has a mode as a file does, and no copy of the key stays in it.
    let fifo = dir.path().join("pipe");
    let mode = Mode::from_raw_mode(0o644);
    rustix::fs::mkfifoat(rustix::fs::CWD, &fifo, mode).unwrap();
    std::fs::set_permissions(&fifo, std::fs::Permissions::from_mode(0o644)).unwrap();
    let flags = OFlags::RDONLY | OFlags::NONBLOCK;
    let reader = rustix::fs::open(&fifo, flags, Mode::empty()).unwrap();
    std::fs::write(&fifo, TEXT).unwrap();
    assert_eq!(lines_of(Path::new("-"), reader.as_fd()), "");
}

/// Each event of an import, on each level, has no part of the key: after a good key and after one that
/// does not read.
/// Break: an event has the text of the file.
#[cfg(debug_assertions)]
#[test]
fn no_event_has_a_part_of_the_key() {
    let (dir, roots) = adopted_with_zone(RECORDS);
    let _open = settings::open_signing_for_tests();
    let apex = dns_proto::Name::from_text("home.arpa.").unwrap();
    let (octets, _) = config::key_file_for_tests(&apex);
    let text = String::from_utf8(octets).unwrap();
    let body = text.split('"').max_by_key(|part| part.len()).unwrap();
    let path = dir.path().join("key.pem");
    let kept = crate::aname::testing::Kept::default();
    let none = std::fs::File::open("/dev/null").unwrap();
    for (more, comes) in [("*", false), ("", true)] {
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{body}{more}\n-----END PRIVATE KEY-----\n");
        std::fs::write(&path, pem).unwrap();
        tracing::subscriber::with_default(kept.subscriber(tracing::Level::TRACE), || {
            let said = import(
                &roots,
                "home-arpa",
                &path,
                None,
                none.as_fd(),
                &mut Vec::new(),
            );
            // No assertion prints the text, because a fault here can have the key in it.
            assert!(said.is_ok() == comes, "{comes}");
            tracing::trace!("the import ended");
        });
    }
    let events = kept.text();
    assert_eq!(events.matches("the import ended").count(), 2);
    assert!(!events.contains(&body[52..84]), "a key is in the log");
}

/// The key has to come from a file, and no argument takes its text. The days are the ones of the zone file.
#[test]
fn the_arguments_are_checked() {
    use clap::Parser as _;
    let parses = |words: &str| {
        let words = format!("tadoru zone signing {words}");
        crate::Args::try_parse_from(words.split(' ')).is_ok()
    };
    for good in [
        "import a-test --key-file -",
        "import a-test --key-file key.pem --algorithm rsasha256",
        "on a-test",
        "on a-test --new-key --algorithm ed25519 --denial nsec3 --signature-days 14",
        "on a-test --signature-days 90",
        "on a-test --old-ds-is-gone 0123456789abcdef0123456789abcdef",
    ] {
        assert!(parses(good), "{good}");
    }
    for bad in [
        "import a-test",
        "import a-test key.pem",
        "import a-test --key-file - --algorithm rsasha1",
        "on a-test --signature-days 13",
        "on a-test --signature-days 91",
        "on a-test --old-ds-is-gone",
        "on a-test --old-ds-is-gone 0123456789ABCDEF0123456789ABCDEF",
        "on a-test --old-ds-is-gone yes",
        "on",
    ] {
        assert!(!parses(bad), "{bad}");
    }
}

/// With the server stopped, too, a change that came in part is a failure that keeps its words.
/// Break: such an end is a success.
#[test]
fn an_end_in_part_is_a_failure() {
    let id = ZoneId::new("a-test").unwrap();
    let whole = ended(&id, String::from("the key 7 is in its place"), true);
    assert_eq!(whole.unwrap(), "the key 7 is in its place");
    let half = ended(&id, String::from("the key 7 is in its place"), false).unwrap_err();
    assert!(
        half.starts_with("the key 7 is in its place\nThis is no success"),
        "{half}"
    );
    assert!(half.contains("tadoru zone signing show a-test"), "{half}");
}

/// The words of each end. A key that did not come is no success, and it does not read as one that was there.
/// Break: such an end gives the words of a key in its place.
#[test]
fn each_end_has_its_words() {
    let id = ZoneId::new("a-test").unwrap();
    let made = |retired: Option<&str>| KeyOutcome::Made {
        tag: 7,
        algorithm: dns_proto::Algorithm::ECDSAP256SHA256,
        retired: retired.map(str::to_owned),
    };
    let said = outcome(&id, (made(None), None)).unwrap();
    assert!(said.contains("the key 7 is in its place") && said.contains("passphrase"));
    assert!(!said.contains("of before"), "{said}");
    let said = outcome(&id, (made(Some("keys.retired-3.toml")), Some("why".into()))).unwrap();
    assert!(
        said.contains("secrets/dnssec/a-test/keys.retired-3.toml"),
        "{said}"
    );
    assert!(said.contains("Not all of the change came: why"), "{said}");
    let said = outcome(&id, (KeyOutcome::InPlaceBefore, Some("why".into()))).unwrap();
    assert!(
        said.contains("why") && !said.contains("nothing changed"),
        "{said}"
    );
    for failed in [KeyOutcome::NotInPlace, KeyOutcome::NotKnown] {
        let said = outcome(&id, (failed, Some("why".into()))).unwrap_err();
        assert!(said.contains("why") && !said.contains("already"), "{said}");
    }
    let named = || config::CommandId::new("k").unwrap();
    let failed = state::StoreError::Failed {
        operation: "reading a command",
        problem: String::from("the disk"),
    };
    // Each of the three can come after the key is in its place.
    for (error, way) in [
        (
            CommandError::NotSettled { command: named() },
            "Start the server",
        ),
        (
            CommandError::Storage(failed),
            "Once the store reads again, start the server",
        ),
        (
            CommandError::AlreadyFailed {
                id: named(),
                problem: String::from("why"),
            },
            "tadoru zone signing show a-test",
        ),
    ] {
        let said = refusal(&id, SignOnError::Command(error));
        assert!(said.contains(way), "{said}");
        assert!(!said.contains("nothing changed"), "{said}");
    }
}

/// What comes next, by the state of the zone. A key of a zone that is or was served signed is not said to
/// sign nothing, and the DS record of a new key is the last step.
/// Break: each zone that is not held gets the words of a key that waits.
#[test]
fn the_next_step_fits_the_state() {
    let next = |state: &str| next(&serde_json::json!({"name": "a.test.", "state": state})).unwrap();
    for state in ["key_ready", "not_signed"] {
        assert!(next(state).contains("signs nothing until"), "{state}");
    }
    for state in ["waits", "stopped", "signed", "a_later_one"] {
        assert_eq!(next(state), "Start the server", "{state}");
    }
    let held = next("held");
    let at = |part: &str| held.find(part).unwrap();
    assert!(at("delete that record there first") < at("start the server"));
    assert!(at("start the server") < at("override a.test. --serve"));
    assert!(at("override a.test. --serve") < at("Add the DS record of a new key 7 days after"));
    assert!(at("wait 7 days, or the TTL of that record and 3 days") < at("start the server"));
    assert!(at("shows no DS record now") < at("start the server"));
    assert!(at("Use the largest TTL that the old record had") < at("start the server"));
    assert!(at("shows the old record again, begin the wait again") < at("start the server"));
}

/// For a zone that is not held, the refusal with the server stopped says to start the server and to run the
/// same command again, which then goes over the socket. It names no edit of a file.
/// Break: the words of the change itself, which name no command.
#[test]
fn the_way_of_on_is_the_running_server() {
    let id = ZoneId::new("a-test").unwrap();
    let said = refusal(&id, SignOnError::NeedsServer);
    assert!(
        said.contains("Start the server, and run this again"),
        "{said}"
    );
    assert!(
        said.starts_with("nothing changed") && !said.contains("config edit"),
        "{said}"
    );
}
