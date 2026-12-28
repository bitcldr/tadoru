//! Tests of `tadoru secret set` from a pipe: the write and the start that reads
//! it, the reader of the value with its rule of the final line break and its bound, and no byte of
//! a value in any text.

use std::os::fd::{BorrowedFd, OwnedFd};
use std::path::Path;
use tadoru_core::UnixSeconds;

use super::*;
use crate::cli::secret::value::{Unread, read_value};
use crate::cli::secret::{AFTER_THROUGH, Bound, DESCRIPTORS, Taken, Unread as RootUnread};
use crate::secrets::Held;
use tadoru_core::BadValue;

/// A marker that no fixed text of the command holds.
const MARKER: &str = "mark-7f3a9c01-value";

/// Write all of `bytes` to `to`, as a test sends them.
pub(super) fn put(to: BorrowedFd<'_>, mut bytes: &[u8]) -> Result<(), Errno> {
    while !bytes.is_empty() {
        match rustix::io::write(to, bytes) {
            Ok(0) => return Err(Errno::IO),
            Ok(written) => bytes = &bytes[written..],
            Err(Errno::INTR) => {}
            Err(errno) => return Err(errno),
        }
    }
    Ok(())
}

/// A pipe that holds `bytes` and then its end, as standard input.
fn input(bytes: &[u8]) -> OwnedFd {
    let (read, write) = rustix::pipe::pipe().unwrap();
    let bytes = bytes.to_vec();
    // A thread, so an input longer than the pipe holds does not block the test.
    std::thread::spawn(move || {
        let _ = put(write.as_fd(), &bytes);
    });
    read
}

/// Where a prompt goes that nobody reads.
fn nowhere() -> std::fs::File {
    std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .unwrap()
}

fn set_from(roots: &Roots, bytes: &[u8]) -> Said {
    let input = input(bytes);
    let prompt = nowhere();
    set(roots, NAME, input.as_fd(), prompt.as_fd())
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777
}

/// A write with the server stopped makes the directories 0700 and the file 0600 with the bytes of
/// the value, and a second write replaces it. Break: the final line break kept, or the write
/// skipped.
#[test]
fn a_write_with_the_server_stopped_puts_the_value_in_its_file() {
    let (_dir, roots) = stopped();
    let said = set_from(&roots, b"first\n");
    assert_eq!(
        said.result,
        Ok(String::from(
            "tls_pkcs12_password is written. The server reads it at its next start"
        ))
    );
    assert_eq!(said.after, None);
    assert_eq!(std::fs::read(secret_file(&roots)).unwrap(), b"first");
    assert_eq!(mode(&secret_file(&roots)), 0o600);
    assert_eq!(mode(&roots.state.path.join("secrets")), 0o700);
    assert_eq!(mode(&roots.state.path.join("secrets/node")), 0o700);

    let said = set_from(&roots, b"second\r\n");
    assert!(said.result.is_ok(), "{said:?}");
    assert_eq!(std::fs::read(secret_file(&roots)).unwrap(), b"second");
}

/// The password of the proxy with the server stopped: its own file, and no proxy to try, so a
/// value that no kind of proxy carries is still written, by the store's rule alone. Its clear
/// leaves the password of the PKCS #12 file alone. The parser of the name takes it, and names both.
/// Break: write the password of the proxy into the file of the first name.
#[test]
fn the_password_of_the_proxy_is_written_with_the_server_stopped() {
    let (_dir, roots) = stopped();
    state::testing::state_file(&roots.state.path).unwrap();
    let proxy = NodeSecret::OutboundProxyPassword;
    let file = roots
        .state
        .path
        .join("secrets/node/outbound_proxy_password");
    let value = format!("{}\t", "a".repeat(300));
    let input = input(format!("{value}\n").as_bytes());
    let prompt = nowhere();
    let said = set(&roots, proxy, input.as_fd(), prompt.as_fd());
    assert_eq!(
        said.result,
        Ok(String::from(
            "outbound_proxy_password is written. The server reads it at its next start"
        ))
    );
    assert_eq!(std::fs::read(&file).unwrap(), value.as_bytes());
    assert_eq!(mode(&file), 0o600);
    put_secret(&roots.state.path, "pkcs12");
    assert_eq!(
        clear(&roots, proxy).result,
        Ok(String::from(
            "outbound_proxy_password is cleared. The server finds it not set at its next start"
        ))
    );
    assert!(!file.exists());
    assert_eq!(std::fs::read(secret_file(&roots)).unwrap(), b"pkcs12");

    assert_eq!(secret_name("outbound_proxy_password"), Ok(proxy.into()));
    assert_eq!(
        secret_name("outbound_proxy"),
        Err(String::from(
            "no secret that this command writes is named so. The names are tls_pkcs12_password, \
             outbound_proxy_password, oidc_client_secret"
        ))
    );
}

/// The read of a start, `Files::open`, finds the value that the command wrote, and removes a
/// temporary file of a stopped write beside it without reading it. Break: the command writes to
/// the temporary name only.
#[test]
fn a_start_after_a_write_reads_the_new_value() {
    let (_dir, roots) = stopped();
    let said = set_from(&roots, MARKER.as_bytes());
    assert!(said.result.is_ok(), "{said:?}");
    let leftover = roots
        .state
        .path
        .join("secrets/node/.tls_pkcs12_password.tmp");
    std::fs::write(&leftover, "old").unwrap();
    std::fs::set_permissions(&leftover, std::fs::Permissions::from_mode(0o600)).unwrap();

    let opened = Files::new(roots.state.path.clone()).open();
    assert_eq!(opened.removed, vec![NAME.into()]);
    match &opened.held[NAME.index()] {
        Held::Set { value, .. } => assert_eq!(value.expose(), MARKER),
        other => panic!("{other:?}"),
    }
    assert!(!leftover.exists());
}

/// A held lock with nobody on the socket is refused before the value is read, and the pipe is left
/// unread. Break: the value read first.
#[test]
fn a_held_lock_refuses_a_write_and_reads_no_value() {
    let (_dir, roots) = stopped();
    let _server = crate::cli::tests::held_as_server(&roots.state.path);
    let (read, write) = rustix::pipe::pipe().unwrap();
    put(write.as_fd(), b"v\n").unwrap();
    drop(write);
    let prompt = nowhere();
    let said = set(&roots, NAME, read.as_fd(), prompt.as_fd());
    assert!(
        refused(&said).starts_with("the state root is locked, and no server answers on "),
        "{said:?}"
    );
    let mut left = Vec::new();
    std::io::Read::read_to_end(&mut std::fs::File::from(read), &mut left).unwrap();
    assert_eq!(left, b"v\n");
    assert!(!roots.state.path.join("secrets").exists());
}

/// The value of an input, or the refusal, by its rule: one final `\n` or `\r\n` removed, and
/// nothing more.
#[test]
fn the_reader_removes_one_final_line_break_and_refuses_the_rest() {
    let long = "x".repeat(1024);
    let cases: Vec<(Vec<u8>, Result<&str, Unread>)> = vec![
        (b"v\n".to_vec(), Ok("v")),
        (b"v\r\n".to_vec(), Ok("v")),
        (b"v".to_vec(), Ok("v")),
        (format!("{long}\r\n").into_bytes(), Ok(long.as_str())),
        (b"v\n\n".to_vec(), Err(Unread::Bad(BadValue::LineBreak))),
        (b"a\nb".to_vec(), Err(Unread::Bad(BadValue::LineBreak))),
        (b"v\r".to_vec(), Err(Unread::Bad(BadValue::LineBreak))),
        (b"v\r\r\n".to_vec(), Err(Unread::Bad(BadValue::LineBreak))),
        (b"\n".to_vec(), Err(Unread::Bad(BadValue::Empty))),
        (b"".to_vec(), Err(Unread::Bad(BadValue::Empty))),
        (b"a\0b".to_vec(), Err(Unread::Bad(BadValue::Nul))),
        (b"\xff\xfe".to_vec(), Err(Unread::NotUtf8)),
        (
            format!("{long}x").into_bytes(),
            Err(Unread::Bad(BadValue::TooLong)),
        ),
        (
            format!("{long}x\n").into_bytes(),
            Err(Unread::Bad(BadValue::TooLong)),
        ),
        // At the bound: one line break goes, and what is left holds one.
        (
            format!("{}\n\n", "x".repeat(1023)).into_bytes(),
            Err(Unread::Bad(BadValue::LineBreak)),
        ),
        (
            format!("{}\r\n\r\n", "x".repeat(1022)).into_bytes(),
            Err(Unread::Bad(BadValue::LineBreak)),
        ),
        (
            format!("{}\r\n\r\n", "x".repeat(1021)).into_bytes(),
            Err(Unread::Bad(BadValue::LineBreak)),
        ),
    ];
    let prompt = nowhere();
    for (bytes, expected) in cases {
        let input = input(&bytes);
        let read = read_value(input.as_fd(), prompt.as_fd(), NAME);
        assert!(!read.echo_kept_off);
        match (read.value, expected) {
            (Ok(read), Ok(value)) => assert_eq!(read.expose(), value),
            (Err(unread), Err(expected)) => assert_eq!(unread, expected, "{bytes:?}"),
            (Ok(read), Err(expected)) => {
                panic!("{bytes:?} gave {:?}, not {expected:?}", read.expose())
            }
            (Err(unread), Ok(value)) => panic!("{bytes:?} gave {unread:?}, not {value:?}"),
        }
    }
}

/// An input far past the bound reads no more than the buffer: the rest stays in the pipe. Break:
/// a read through `std::io::stdin()`, whose buffer takes 8 KiB.
#[test]
fn the_reader_reads_no_more_than_its_buffer() {
    let (read, write) = rustix::pipe::pipe().unwrap();
    let writer = std::thread::spawn(move || {
        put(write.as_fd(), &vec![b'x'; 100 * 1024]).unwrap();
    });
    let prompt = nowhere();
    assert_eq!(
        read_value(read.as_fd(), prompt.as_fd(), NAME).value.err(),
        Some(Unread::Bad(BadValue::TooLong))
    );
    let mut rest = Vec::new();
    std::io::Read::read_to_end(&mut std::fs::File::from(read), &mut rest).unwrap();
    writer.join().unwrap();
    assert_eq!(rest.len(), 100 * 1024 - 1027);
}

/// A generator of numbers, with a fixed seed, so a failure repeats.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

/// The property of the reader: for a value of letters, an ending and a cut of the input into
/// fragments, the answer depends on the value and the ending alone. The expected answer is written
/// from the parts that were drawn and the rule, not by the reader.
#[test]
fn the_reader_answers_by_the_value_and_its_ending_whatever_the_fragments() {
    // Each ending, how many of its bytes go (one final `\n` or `\r\n`), and whether a line break
    // is left after that.
    let endings: [(&[u8], usize, bool); 8] = [
        (b"", 0, false),
        (b"\n", 1, false),
        (b"\r\n", 2, false),
        (b"\r", 0, true),
        (b"\n\n", 1, true),
        (b"\r\n\r\n", 2, true),
        (b"\nx", 0, true),
        (b"\r\nx", 0, true),
    ];
    let mut draw = Draw(0x2545_f491_4f6c_dd1d);
    let prompt = nowhere();
    for _ in 0..400 {
        // 1 to 1100 bytes of letters and spaces, which pass the rule where they are short enough.
        let length = 1 + draw.below(1100);
        let value: Vec<u8> = (0..length)
            .map(|_| b"abc XYZ09-_"[draw.below(11)])
            .collect();
        let (ending, removed, broken) = endings[draw.below(endings.len())];
        let mut bytes = value.clone();
        bytes.extend_from_slice(ending);
        // An input that fills the buffer of 1027 bytes is too long. Otherwise what is left after
        // the removal is judged, and the rule checks the length before the line breaks.
        let left = bytes.len() - removed;
        let expected = match (bytes.len() >= 1027, left > 1024, broken) {
            (true, _, _) | (false, true, _) => Err(Unread::Bad(BadValue::TooLong)),
            (false, false, true) => Err(Unread::Bad(BadValue::LineBreak)),
            (false, false, false) => Ok(value.clone()),
        };
        // The fragments, each of 1 to 7 bytes, written one at a time.
        let (read, write) = rustix::pipe::pipe().unwrap();
        let mut cuts = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let next = (at + 1 + draw.below(7)).min(bytes.len());
            cuts.push(bytes[at..next].to_vec());
            at = next;
        }
        let writer = std::thread::spawn(move || {
            for cut in cuts {
                if put(write.as_fd(), &cut).is_err() {
                    return;
                }
            }
        });
        let answer = read_value(read.as_fd(), prompt.as_fd(), NAME)
            .value
            .map(|value| value.expose().as_bytes().to_vec());
        drop(read);
        writer.join().unwrap();
        assert_eq!(answer, expected, "{length} bytes, ending {ending:?}");
    }
}

/// Each fault of each step of the files, and each refusal of a value: no text of any result holds
/// a byte of the value, and each kind of result of a write has its words and its code. Break: a
/// word of a failure that formats the value.
#[cfg(debug_assertions)]
#[test]
fn no_text_of_a_write_holds_its_value() {
    let steps = [
        Step::OpenRoot,
        Step::OpenDirectory,
        Step::MakeDirectory,
        Step::RemoveLeftover,
        Step::Create,
        Step::Write,
        Step::SyncFile,
        Step::Rename,
        Step::Look,
        Step::SyncNode,
        Step::SyncSecrets,
        Step::SyncRoot,
        Step::CleanUp,
    ];
    let clean = |said: &Said| {
        let text = match &said.result {
            Ok(line) => line.clone(),
            Err(stop) => stop.text.clone(),
        };
        assert!(!text.contains("7f3a9c01"), "{text}");
        assert!(!said.after.unwrap_or_default().contains("7f3a9c01"));
    };
    for step in steps {
        for when in [When::Before, When::After] {
            let (_dir, roots) = stopped();
            FILES_HOOK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move |files: &Result<Files, Stop>| {
                    files.as_ref().unwrap().faults.fail(step, when);
                }));
            });
            clean(&set_from(&roots, MARKER.as_bytes()));
        }
    }
    for bytes in [
        format!("{MARKER}\nx"),
        format!("{MARKER}\0"),
        MARKER.repeat(60),
    ] {
        let (_dir, roots) = stopped();
        clean(&set_from(&roots, bytes.as_bytes()));
    }

    // The words of each kind of result.
    let faulted = |faults: &'static [(Step, When)]| {
        let (_dir, roots) = stopped();
        FILES_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |files: &Result<Files, Stop>| {
                for (step, when) in faults {
                    files.as_ref().unwrap().faults.fail(*step, *when);
                }
            }));
        });
        set_from(&roots, MARKER.as_bytes()).result
    };
    assert_eq!(
        faulted(&[(Step::SyncNode, When::Before)]),
        Err(Stop::failed(format!(
            "tls_pkcs12_password is written, and a crash can still lose it: secrets/node did not \
             sync (os error {INJECTED}). Run this again"
        )))
    );
    assert_eq!(
        faulted(&[(Step::Create, When::Before)]),
        Err(Stop::failed(format!(
            "nothing changed: the temporary file could not be made (os error {INJECTED})"
        )))
    );
    assert_eq!(
        faulted(&[(Step::Rename, When::Before), (Step::Look, When::Before)]),
        Err(Stop::failed(format!(
            "it is not known whether tls_pkcs12_password changed: the temporary file could not be \
             renamed over the secret (os error {INJECTED}). Run this again: the same change run \
             again ends in the same state"
        )))
    );
}

/// A descriptor of the lock file of the checked root that this process held before the lock, and a
/// server that holds that root, are no proof: with the link of the state root moved to another root
/// after the check, the write is refused and neither root changes. Break: the
/// proof by any descriptor of the lock file.
#[test]
fn a_descriptor_of_the_lock_file_held_before_is_no_proof_for_a_write() {
    let (_dir, roots, a, b) = linked_roots();
    let _inherited = std::fs::File::open(a.join(state::owner::FILE)).unwrap();
    let _server = crate::cli::tests::held_as_server(&a);
    swap_link_after_the_check(&roots, &b);
    let said = set_from(&roots, b"new");
    assert!(
        refused(&said).starts_with("the state root moved while this ran"),
        "{said:?}"
    );
    assert_eq!(std::fs::read(secret_in(&a)).unwrap(), b"in a");
    assert_eq!(std::fs::read(secret_in(&b)).unwrap(), b"in b");
}

/// A state root swapped after the lock: the write goes into the root that was checked and locked,
/// and the new root keeps its own secret. Break: the files by the path.
#[test]
fn a_state_root_swapped_after_the_lock_keeps_the_write_in_the_root_that_was_locked() {
    let swapped = swap_at(&AFTER_THE_CLAIM, true);
    let said = set_from(&swapped.roots, b"new");
    assert!(said.result.is_ok(), "{said:?}");
    assert_eq!(std::fs::read(secret_in(&swapped.a)).unwrap(), b"new");
    assert_eq!(
        std::fs::read(secret_in(&swapped.roots.state.path)).unwrap(),
        b"in b"
    );
}

/// A directory at the name of the secret is refused by a write too, and left. Break: the words of
/// any other failure.
#[test]
fn a_directory_at_the_name_of_the_secret_is_refused_by_a_write() {
    let (_dir, roots) = stopped();
    put_secret(&roots.state.path, "v");
    let at = secret_file(&roots);
    std::fs::remove_file(&at).unwrap();
    std::fs::create_dir(&at).unwrap();
    std::fs::write(at.join("kept"), "kept").unwrap();
    assert_eq!(
        refused(&set_from(&roots, b"v")),
        directory_at_the_name(&roots)
    );
    assert_eq!(names(&at), vec![String::from("kept")]);
}

/// A state root at `state` whose active generation holds `node` as its `node.toml`, with the lock
/// file of a start, and its config root beside it.
fn active(state: &Path, node: &str) {
    active_with(state, "node.toml", node);
}

/// [`active`] with the configuration file `name` that holds `text`.
fn active_with(state: &Path, name: &str, text: &str) {
    let decided = |path: std::path::PathBuf| config::Decided {
        path,
        source: config::Source::Flag,
    };
    let roots = Roots {
        config: decided(state.with_extension("config")),
        state: decided(state.to_owned()),
        runtime: decided(state.with_extension("run")),
    };
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    std::fs::write(roots.config.path.join(name), text).unwrap();
    let manager = config::ConfigManager::open(&roots).unwrap();
    assert!(manager.adopt(UnixSeconds::new(100)).unwrap().is_some());
    drop(manager);
    drop(crate::cli::tests::owned(state));
}

/// The node of a SOCKS5 proxy with a user, and of an HTTP one.
const SOCKS5: &str =
    "outbound_proxy = \"socks5://127.0.0.1:9050\"\noutbound_proxy_user = \"dns\"\n";
const HTTP: &str = "outbound_proxy = \"http://127.0.0.1:3128\"\noutbound_proxy_user = \"dns\"\n";

fn set_proxy_password(roots: &Roots, bytes: &[u8]) -> Said {
    let input = input(bytes);
    let prompt = nowhere();
    set(
        roots,
        NodeSecret::OutboundProxyPassword,
        input.as_fd(),
        prompt.as_fd(),
    )
}

/// With the server stopped, a password of the proxy is held to the kind of the proxy of the active
/// generation, as the try of a running server holds it: 300 bytes are refused under SOCKS5 with the
/// words of the kind, and nothing is written; the same bytes pass under HTTP, and with no proxy.
/// Break: write with no try.
#[test]
fn a_stopped_write_of_the_proxy_password_is_held_to_the_active_kind() {
    let long = "a".repeat(300);
    for (node, refused_words) in [
        (SOCKS5, Some("longer than SOCKS5 carries")),
        (HTTP, None),
        ("", None),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        active(&roots.state.path, node);
        let said = set_proxy_password(&roots, long.as_bytes());
        let file = roots
            .state
            .path
            .join("secrets/node/outbound_proxy_password");
        match refused_words {
            Some(words) => {
                let text = refused(&said);
                assert!(text.contains(words) && text.contains("socks5"), "{text}");
                assert!(!text.contains(&long), "{text}");
                assert!(!file.exists());
            }
            None => {
                assert!(said.result.is_ok(), "{node}: {said:?}");
                assert_eq!(std::fs::read(&file).unwrap(), long.as_bytes());
            }
        }
    }
}

/// The kind is read through the state root that was checked and locked, never by the path: a root
/// put at the path after the lock, whose proxy is HTTP, lends nothing to the try of the root that
/// is held, whose proxy is SOCKS5, so 300 bytes are refused and neither root holds them. Break:
/// read the active generation by `roots.state.path`.
#[test]
fn a_stopped_write_reads_the_kind_through_the_root_that_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    active(&roots.state.path, SOCKS5);
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    active(&b, HTTP);
    let (path, moved, put) = (roots.state.path.clone(), a.clone(), b.clone());
    AFTER_THE_CLAIM.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::rename(&path, &moved).unwrap();
            std::fs::rename(&put, &path).unwrap();
        }));
    });
    let said = set_proxy_password(&roots, "a".repeat(300).as_bytes());
    let text = refused(&said);
    assert!(text.contains("longer than SOCKS5 carries"), "{text}");
    for root in [&a, &roots.state.path] {
        assert!(!root.join("secrets/node/outbound_proxy_password").exists());
    }
}

/// The kind is read from the `node.toml` of the active generation as its manifest records it: one
/// that is gone, or that holds other bytes, refuses the write, and nothing is written. Break: read
/// the generation with `Generations::files`, or take the defaults where it holds no `node.toml`.
#[test]
fn a_stopped_write_refuses_a_damaged_node_of_the_active_generation() {
    use std::os::unix::fs::PermissionsExt as _;
    for deleted in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        active(&roots.state.path, SOCKS5);
        let generations = config::Generations::new(&roots.state.path);
        let directory = generations.directory(generations.current().unwrap().unwrap());
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        let node = directory.join("node.toml");
        std::fs::set_permissions(&node, std::fs::Permissions::from_mode(0o644)).unwrap();
        match deleted {
            true => std::fs::remove_file(&node).unwrap(),
            // HTTP would take the value: the bytes on the disk are not the recorded ones.
            false => std::fs::write(&node, HTTP).unwrap(),
        }
        let said = set_proxy_password(&roots, "a".repeat(300).as_bytes());
        let text = refused(&said);
        assert!(text.contains("does not read"), "{deleted}: {text}");
        assert!(
            text.contains(&roots.state.path.display().to_string()),
            "{text}"
        );
        assert!(!text.contains("/proc/self/fd"), "{text}");
        assert!(
            !roots
                .state
                .path
                .join("secrets/node/outbound_proxy_password")
                .exists()
        );
    }
}

/// With the server stopped, the client secret is written for the provider of the active
/// configuration of the root. Where that names none, or no configuration is active, the value is
/// stored alone and the line says what to do next.
/// Break: write the value alone, or say nothing of it.
#[test]
fn a_stopped_write_of_the_client_secret_is_set_for_the_active_provider() {
    const NAMED: &str = "[oidc]\nissuer = \"https://id.example\"\nclient_id = \"tadoru\"\n";
    for (sign_in, file_after) in [
        (Some(NAMED), "s3cret\nhttps://id.example\ntadoru\n"),
        (Some(""), "s3cret"),
        (None, "s3cret"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        match sign_in {
            Some(text) => active_sign_in(&roots, text),
            None => started(&roots.state.path),
        }
        let input = input(b"s3cret\n");
        let prompt = nowhere();
        let shared = tadoru_core::SharedSecret::OidcClientSecret;
        let said = set(&roots, shared, input.as_fd(), prompt.as_fd());
        let line = said.result.unwrap();
        assert!(line.starts_with("oidc_client_secret is written."), "{line}");
        let bound = file_after.contains('\n');
        assert_eq!(
            !line.contains("It is not set for a provider"),
            bound,
            "{line}"
        );
        assert_eq!(
            line.contains(
                "It is set for the provider https://id.example with the client id tadoru"
            ),
            bound,
            "{line}"
        );
        let file = roots.state.path.join("secrets/shared/oidc_client_secret");
        assert_eq!(std::fs::read_to_string(file).unwrap(), file_after);
    }
}

/// [`active_with`] of `sign-in.toml`, which stands in the config root of `roots` too, as after a
/// start.
fn active_sign_in(roots: &Roots, text: &str) {
    active_with(&roots.state.path, settings::sign_in::FILE, text);
    std::fs::create_dir_all(&roots.config.path).unwrap();
    std::fs::write(roots.config.path.join(settings::sign_in::FILE), text).unwrap();
}

/// A stopped write of the client secret.
fn set_client_secret(roots: &Roots, bytes: &[u8]) -> Said {
    let input = input(bytes);
    let prompt = nowhere();
    let shared = tadoru_core::SharedSecret::OidcClientSecret;
    set(roots, shared, input.as_fd(), prompt.as_fd())
}

/// A hand edit of `sign-in.toml` that no start took yet names a provider that the next start runs,
/// and the value must not be set for the one before. The write is refused and says to start the
/// server, also where the edit does not read. Break: set the value for the provider of the active
/// revision alone.
#[test]
fn a_stopped_write_with_an_edit_that_no_start_took_is_refused() {
    const BEFORE: &str = "[oidc]\nissuer = \"https://a.example\"\nclient_id = \"t\"\n";
    const AFTER: &str = "[oidc]\nissuer = \"https://b.example\"\nclient_id = \"t\"\n";
    for (active, edited) in [
        (BEFORE, AFTER),
        ("", AFTER),
        (BEFORE, ""),
        (BEFORE, "[oidc\n"),
        (
            BEFORE,
            "[oidc]\nissuer = \"https://a.example\"\nclient_id = \"t\"\n\
             metadata_url = \"https://m.example/x\"\n",
        ),
        // Neither names a provider, and the edit still names another one.
        (
            "[oidc]\nissuer = \"https://a.example\"\n",
            "[oidc]\nissuer = \"https://a.example\"\n\
             metadata_url = \"https://m.example/x\"\n",
        ),
        (
            "[oidc]\nissuer = \"https://a.example\"\n",
            "[oidc]\nissuer = \"https://b.example\"\n",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        active_sign_in(&roots, active);
        std::fs::write(roots.config.path.join(settings::sign_in::FILE), edited).unwrap();
        let said = set_client_secret(&roots, b"s3cret\n");
        let text = match &said.result {
            Err(_) => refused(&said).to_string(),
            Ok(line) => panic!("{active:?} {edited:?}: written: {line}"),
        };
        assert!(
            text.contains("start the server once, so that it takes the edit"),
            "{active:?} {edited:?}: {text}"
        );
        let file = roots.state.path.join("secrets/shared/oidc_client_secret");
        assert!(!file.exists(), "{active:?} {edited:?}");
    }
}

/// Where the system has no directory of the descriptors, the command reads the root by its path, so
/// the active configuration still names its provider. A directory that gives another one for the
/// descriptor is a refusal, and never a root with no active configuration.
/// Break: take a root that cannot be read through its descriptor for one with no configuration.
#[test]
fn a_root_that_is_not_read_through_its_descriptor_is_never_one_with_no_configuration() {
    const NAMED: &str = "[oidc]\nissuer = \"https://a.example\"\nclient_id = \"t\"\n";
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    active_sign_in(&roots, NAMED);
    let file = roots.state.path.join("secrets/shared/oidc_client_secret");

    let none = dir.path().join("no-proc");
    DESCRIPTORS.with(|at| *at.borrow_mut() = Some(none));
    let line = set_client_secret(&roots, b"first\n").result.unwrap();
    assert!(!line.contains("It is not set for a provider"), "{line}");
    let written = std::fs::read_to_string(&file).unwrap();
    assert!(
        written.starts_with("first\nhttps://a.example\n"),
        "{written:?}"
    );

    // A directory that stands, with another directory at each number.
    let other = dir.path().join("other-proc");
    for number in 0..256 {
        std::fs::create_dir_all(other.join(number.to_string())).unwrap();
    }
    DESCRIPTORS.with(|at| *at.borrow_mut() = Some(other));
    let said = set_client_secret(&roots, b"second\n");
    DESCRIPTORS.with(|at| *at.borrow_mut() = None);
    let text = refused(&said).to_string();
    assert!(text.contains("nothing changed"), "{text}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), written);
}

/// Where the system has no directory of the descriptors, a state root that moved after the path
/// was chosen leaves another directory at the path, with no pointer. That is a refusal, and never a
/// root with no active configuration. Break: prove the root only after a pointer that was found.
#[test]
fn a_root_that_moved_before_its_pointer_is_read_is_never_one_with_no_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    active_sign_in(
        &roots,
        "[oidc]\nissuer = \"https://a.example\"\nclient_id = \"t\"\n",
    );
    let Ok(Taken::Stopped(bound)) = Bound::open(&roots, "tadoru secret set") else {
        panic!("the stopped command does not take the root");
    };
    let (path, moved) = (roots.state.path.clone(), dir.path().join("moved"));
    DESCRIPTORS.with(|at| *at.borrow_mut() = Some(dir.path().join("no-proc")));
    AFTER_THROUGH.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::rename(&path, &moved).unwrap();
            std::fs::create_dir(&path).unwrap();
        }));
    });
    let read = bound.active_reader(&roots);
    DESCRIPTORS.with(|at| *at.borrow_mut() = None);
    assert!(
        matches!(read, Err(RootUnread::Held(_))),
        "the move was not seen"
    );
}

/// A `sign-in.toml` of the active generation that does not read refuses the stopped write, and the
/// file of the secret does not change. Break: take such a file for settings that name no provider.
#[test]
fn a_damaged_sign_in_file_of_the_active_generation_refuses_the_stopped_write() {
    const NAMED: &str = "[oidc]\nissuer = \"https://a.example\"\nclient_id = \"t\"\n";
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    active_sign_in(&roots, NAMED);
    set_client_secret(&roots, b"first\n").result.unwrap();
    let file = roots.state.path.join("secrets/shared/oidc_client_secret");
    let before = std::fs::read(&file).unwrap();

    let held = roots
        .state
        .path
        .join("generations/1")
        .join(settings::sign_in::FILE);
    let mut permissions = std::fs::metadata(&held).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o600);
    std::fs::set_permissions(&held, permissions).unwrap();
    std::fs::write(&held, "[oidc\n").unwrap();

    let said = set_client_secret(&roots, b"second\n");
    let text = refused(&said).to_string();
    assert!(text.contains("do not read"), "{text}");
    assert_eq!(std::fs::read(&file).unwrap(), before);
}
