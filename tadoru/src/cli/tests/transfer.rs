//! Tests of `tadoru transfer identity`: the requests that go out, the words of each answer and of
//! each answer that is not one, the reader of an answer, the read with the server stopped, and no
//! key and no raw reason in any output. Each test names its break.
//!
//! A fake server on a real socket answers from a script, in a thread of its own, on one
//! connection, with a deadline on each step. The fake runs in the process of the test, which also
//! holds the lock of the state root, and the kernel does not name the holder of a lock to the
//! process that holds it, so a hook names this process as the holder.

use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use config::{Decided, Source};

use super::*;
use crate::cli::secret::online::LOCK_PID;

/// The bound of each step of the fake server.
const STEP: Duration = Duration::from_secs(10);
/// A pin that reads, and a fingerprint that reads.
const PIN: &str = "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8=";
const FINGERPRINT: &str = "3F:9A:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:C1";
/// The pin and the fingerprint line that they make.
const KEY_LINE: &str = "key SHA-256 mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8=, certificate SHA-256 3F:9A:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:C1";

fn roots_in(dir: &Path) -> Roots {
    let decided = |path: PathBuf| Decided {
        path,
        source: Source::Flag,
    };
    std::fs::create_dir_all(dir.join("run")).unwrap();
    std::fs::create_dir_all(dir.join("state")).unwrap();
    drop(crate::cli::tests::owned(&dir.join("state")));
    Roots {
        config: decided(dir.join("config")),
        state: decided(dir.join("state")),
        runtime: decided(dir.join("run")),
    }
}

/// The body of a `200` or a `201` of the routes.
fn shown_body(replaced: Option<bool>) -> String {
    let mut body = serde_json::json!({
        "public_key_sha256": PIN,
        "certificate_sha256": FINGERPRINT,
        "certificate": "-----BEGIN CERTIFICATE-----\nMARKER-CERT\n-----END CERTIFICATE-----\n",
        "not_before": 1_796_000_000_i64,
        "not_after": 2_111_360_000_i64,
    });
    if let Some(replaced) = replaced {
        body["replaced"] = replaced.into();
    }
    body.to_string()
}

/// One step of the fake: the status and body of the answer, or a close with no answer.
enum Step {
    Answer(u16, String),
    TakeAndClose,
}

fn problem(status: u16, kind: &str, detail: &str) -> Step {
    Step::Answer(
        status,
        serde_json::json!({"type": format!("/problems/{kind}"), "title": "t", "status": status, "detail": detail})
            .to_string(),
    )
}

/// What reached the fake.
#[derive(Debug, Clone)]
struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

struct Fake {
    seen: Arc<Mutex<Vec<Request>>>,
    thread: std::thread::JoinHandle<UnixListener>,
}

impl Fake {
    /// The fake on the socket of `roots`. The lock of the state root seems held by this process,
    /// which the fake runs in, and `server` holds it.
    fn on(roots: &Roots, steps: Vec<Step>) -> (Self, state::owner::testing::Held) {
        LOCK_PID
            .with(|held| held.set(Some(Some(rustix::process::getpid().as_raw_nonzero().get()))));
        let server = crate::cli::tests::held_as_server(&roots.state.path);
        let listener = UnixListener::bind(roots.runtime.path.join(crate::socket::SOCKET)).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let saw = Arc::clone(&seen);
        let thread = std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let began = Instant::now();
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if began.elapsed() > STEP {
                            return listener;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("the fake could not accept: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(STEP)).unwrap();
            for step in steps {
                let Some(request) = read_request(&mut stream) else {
                    break;
                };
                saw.lock().unwrap().push(request);
                match step {
                    Step::Answer(status, body) => {
                        let text = format!(
                            "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(text.as_bytes());
                    }
                    Step::TakeAndClose => break,
                }
            }
            // The rest, until the command ends its connection or the bound ends it.
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let mut rest = [0u8; 256];
            while matches!(stream.read(&mut rest), Ok(1..)) {}
            listener
        });
        (Self { seen, thread }, server)
    }

    /// The requests that reached the fake, and the connections that came after the first.
    fn finish(self) -> (Vec<Request>, usize) {
        let listener = self.thread.join().unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut more = 0;
        while listener.accept().is_ok() {
            more += 1;
        }
        let seen = self.seen.lock().unwrap().clone();
        (seen, more)
    }
}

fn read_request(stream: &mut UnixStream) -> Option<Request> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return None,
        }
    }
    let head = String::from_utf8(head).ok()?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_owned();
    let path = first.next()?.to_owned();
    let headers: Vec<(String, String)> = lines
        .filter(|line| !line.is_empty())
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            Some((key.trim().to_ascii_lowercase(), value.trim().to_owned()))
        })
        .collect();
    let length: usize = headers
        .iter()
        .find(|(key, _)| key == "content-length")
        .map_or(Some(0), |(_, value)| value.parse().ok())?;
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).ok()?;
    Some(Request {
        method,
        path,
        headers,
        body,
    })
}

/// Run `ask` against a fake that gives `steps`: the result, and what reached the fake.
fn run(ask: Ask, steps: Vec<Step>) -> (Result<Vec<String>, Stop>, Vec<Request>, usize) {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let (fake, _server) = Fake::on(&roots, steps);
    let result = identity(&roots, ask);
    LOCK_PID.with(|held| held.set(None));
    let (seen, more) = fake.finish();
    (result, seen, more)
}

fn words(result: &Result<Vec<String>, Stop>) -> String {
    match result {
        Ok(lines) => lines.join("\n"),
        Err(stop) => stop.text.clone(),
    }
}

fn parsed(words: &[&str]) -> Result<crate::cli::TransferCommand, clap::Error> {
    use clap::Parser as _;
    let args = crate::Args::try_parse_from(["tadoru", "transfer", "identity"].iter().chain(words))?;
    match args.command {
        Some(crate::Command::Transfer { what }) => Ok(what),
        other => panic!("{words:?} is not transfer: {other:?}"),
    }
}

/// The flags read: none is a read, `--make` and `--replace` are one each, and both together are
/// refused by the command line with exit code 2 before anything runs. Break: drop `conflicts_with`.
#[test]
fn the_flags_read_and_both_together_are_refused() {
    use crate::cli::TransferCommand::Identity;
    assert!(matches!(
        parsed(&[]).unwrap(),
        Identity {
            make: false,
            replace: false,
            pin: None
        }
    ));
    assert!(matches!(
        parsed(&["--make"]).unwrap(),
        Identity {
            make: true,
            replace: false,
            pin: None
        }
    ));
    assert!(matches!(
        parsed(&["--replace"]).unwrap(),
        Identity {
            make: false,
            replace: true,
            pin: None
        }
    ));
    let error = parsed(&["--make", "--replace"]).unwrap_err();
    assert_eq!(error.exit_code(), 2);
}

/// `--pin` goes with `--replace` alone, else the command line refuses it with exit code 2. It
/// takes a pin that reads, or `none`, and any other text is refused before a request with words
/// that repeat no part of it, a text that starts with a hyphen too. Breaks: drop `requires` or
/// `conflicts_with` (a `--make` with a pin is then a make); send a replace with no condition where
/// the pin does not read.
#[test]
fn a_pin_goes_with_a_replace_and_a_bad_one_is_not_repeated() {
    for flags in [&["--pin", PIN][..], &["--make", "--pin", PIN]] {
        assert_eq!(parsed(flags).unwrap_err().exit_code(), 2, "{flags:?}");
    }
    let ask = |pin: &str| asked(parsed(&["--replace", "--pin", pin]).unwrap());
    assert_eq!(
        ask(PIN).unwrap(),
        Ask::ReplaceSeen(Some(KeyPin::from_text(PIN).unwrap()))
    );
    assert_eq!(ask("none").unwrap(), Ask::ReplaceSeen(None));
    for bad in ["", "MARKER-SHORT", "-MARKER", "None", FINGERPRINT] {
        let stop = ask(bad).unwrap_err();
        assert_eq!(stop.code, 1);
        assert!(
            stop.text.starts_with("nothing changed: --pin takes"),
            "{}",
            stop.text
        );
        assert!(!stop.text.contains("MARKER") && !stop.text.contains("3F:"));
    }
}

/// `--replace --pin` sends the pin beside `replace`, and `none` as `null`. Where another identity is
/// in force, and where an older server refuses the body, it says that nothing changed. The same
/// refusal of the body of a replace with no pin is not known. Breaks: leave the pin out of the
/// body; give the older server the words of an answer that is not known.
#[test]
fn a_replace_with_a_pin_says_what_the_server_found() {
    let with_pin = Ask::ReplaceSeen(KeyPin::from_text(PIN));
    for (ask, pin) in [
        (with_pin, serde_json::json!(PIN)),
        (Ask::ReplaceSeen(None), serde_json::Value::Null),
    ] {
        let (result, seen, _) = run(ask, vec![Step::Answer(201, shown_body(Some(true)))]);
        assert!(words(&result).starts_with("replaced the client identity of transfers"));
        assert_eq!(seen[0].method, "POST");
        let body: serde_json::Value = serde_json::from_slice(&seen[0].body).unwrap();
        assert_eq!(body, serde_json::json!({"replace": true, "pin": pin}));
    }
    for (ask, step, wanted) in [
        (
            with_pin,
            problem(409, "transfer-identity-moved", "MARKER"),
            "nothing changed: the client identity of transfers in force is not the one",
        ),
        (
            with_pin,
            problem(422, "unreadable-body", "MARKER"),
            "nothing changed: the running server takes no --pin with a replace",
        ),
        (
            Ask::Replace,
            problem(422, "unreadable-body", "MARKER"),
            "it is not known whether the client identity changed",
        ),
    ] {
        let (result, seen, _) = run(ask, vec![step]);
        let stop = result.unwrap_err();
        assert_eq!(stop.code, 1);
        assert!(stop.text.starts_with(wanted), "{}", stop.text);
        assert!(!stop.text.contains("MARKER"), "{}", stop.text);
        assert_eq!(seen.len(), 1);
    }
}

/// A read goes to `GET` of the route with no body and no credential, and prints the key line of
/// the feature, the dates, and no certificate. Break: the read sends `POST`, or prints the PEM.
#[test]
fn a_read_asks_once_and_prints_the_key_line() {
    let (result, seen, more) = run(Ask::Read, vec![Step::Answer(200, shown_body(None))]);
    let lines = result.unwrap();
    assert_eq!(lines[0], KEY_LINE);
    assert_eq!(
        lines[1],
        "valid from 2026-11-30 00:53:20 UTC until 2036-11-27 00:53:20 UTC"
    );
    assert!(!lines.join("\n").contains("MARKER-CERT"));
    assert_eq!(more, 0, "one connection");
    assert_eq!(seen.len(), 1);
    assert_eq!(
        (seen[0].method.as_str(), seen[0].path.as_str()),
        ("GET", "/api/node/transfer-identity")
    );
    assert!(seen[0].body.is_empty());
    assert_eq!(seen[0].header("authorization"), None);
    assert_eq!(seen[0].header("cookie"), None);
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// `--make` sends `{}` and `--replace` sends `{"replace":true}`, both as `POST` with a JSON body
/// and no credential, and each prints its own words: made, or replaced with the advice for the
/// primaries. Break: `--replace` sends `{}`, or both say `made`.
#[test]
fn a_make_and_a_replace_send_their_bodies_and_say_what_they_did() {
    let (result, seen, _) = run(Ask::Make, vec![Step::Answer(201, shown_body(Some(false)))]);
    let said = words(&result);
    assert!(
        said.starts_with(&format!(
            "made the client identity of transfers: {KEY_LINE}"
        )),
        "{said}"
    );
    assert!(
        said.contains("client_certificate of its transfer rule"),
        "{said}"
    );
    assert_eq!(seen[0].method, "POST");
    assert_eq!(seen[0].path, "/api/node/transfer-identity");
    assert_eq!(seen[0].body, b"{}");
    assert_eq!(seen[0].header("content-type"), Some("application/json"));
    assert_eq!(seen[0].header("authorization"), None);
    let (result, seen, _) = run(
        Ask::Replace,
        vec![Step::Answer(201, shown_body(Some(true)))],
    );
    let said = words(&result);
    assert!(
        said.starts_with(&format!(
            "replaced the client identity of transfers: {KEY_LINE}"
        )),
        "{said}"
    );
    assert!(
        said.contains("every primary that pinned the old key refuses this node"),
        "{said}"
    );
    assert_eq!(seen[0].body, br#"{"replace":true}"#);
}

/// Each answer of the routes that is no success has its own words and the exit code 1, and the
/// words of a make that was refused start with `nothing changed:` where the server made nothing.
/// Break: a row takes the words of another row, such as `exists` with the words of `unreadable`.
#[test]
fn each_refusal_has_its_words() {
    let rows: Vec<(Ask, Step, &[&str], &[&str])> = vec![
        (
            Ask::Read,
            problem(404, "transfer-identity-absent", ""),
            &["has made no client identity of transfers yet", "--make"],
            &["nothing changed"],
        ),
        (
            Ask::Read,
            problem(
                503,
                "transfer-identity-unreadable",
                "pki/transfer-client/current: names no serial",
            ),
            &[
                "does not read, so no pin of it is shown",
                "--replace --pin none",
                "The server says: pki/transfer-client/current: names no serial",
            ],
            &["nothing changed"],
        ),
        (
            Ask::Read,
            problem(503, "transfer-identity-unopened", "a wrong mode"),
            &["did not open", "The server says: a wrong mode"],
            &["nothing changed"],
        ),
        (
            Ask::Read,
            problem(503, "transfer-identity-busy", ""),
            &[
                "never shows an old pin",
                "If it stays busy, an earlier change did not settle",
            ],
            &["nothing changed"],
        ),
        (
            Ask::Make,
            problem(409, "transfer-identity-exists", ""),
            &[
                "nothing changed: the node has a client identity of transfers already",
                "--replace --pin PIN",
            ],
            &[],
        ),
        (
            Ask::Make,
            problem(409, "transfer-identity-unreadable", ""),
            &["nothing changed:", "does not read", "--replace --pin none"],
            &[],
        ),
        (
            Ask::Make,
            problem(429, "busy", ""),
            &["nothing changed: another change", "compare the key"],
            &[],
        ),
        (
            Ask::Replace,
            problem(503, "transfer-identity-busy", ""),
            &["nothing changed: another change", "compare the key"],
            &[],
        ),
        (
            Ask::Make,
            problem(503, "transfer-identity-unopened", "x"),
            &["nothing changed:", "did not open"],
            &[],
        ),
        (
            Ask::Make,
            problem(503, "transfer-identity-unwritten", "no space"),
            &[
                "nothing changed:",
                "the identity of before stands",
                "for example",
                "The server says: no space",
            ],
            &[],
        ),
        (
            Ask::Replace,
            problem(503, "transfer-identity-uncertain", ""),
            &[
                "it is not known whether the client identity changed",
                "Do not run it again yet",
            ],
            &["nothing changed"],
        ),
        (
            Ask::Make,
            problem(401, "unauthorized", ""),
            &[
                "nothing changed: the server took no word for this",
                "sudo -u tadoru tadoru transfer identity --make",
            ],
            &[],
        ),
        (
            Ask::Read,
            problem(403, "forbidden", ""),
            &["the server took no word for this"],
            &["operator"],
        ),
        (
            Ask::Read,
            problem(404, "not-found", ""),
            &["is older than this command"],
            &[],
        ),
        (
            Ask::Make,
            problem(405, "method-not-allowed", ""),
            &[
                "nothing changed: the running server shows the client identity of transfers and takes no make",
            ],
            &[],
        ),
        (
            Ask::Make,
            problem(503, "unavailable", ""),
            &["nothing changed:", "starting or stopping"],
            &[],
        ),
    ];
    for (ask, step, wanted, never) in rows {
        let label = format!("{ask:?}");
        let (result, seen, _) = run(ask, vec![step]);
        let stop = result.unwrap_err();
        assert_eq!(stop.code, 1, "{label}: {}", stop.text);
        for word in wanted {
            assert!(
                stop.text.contains(word),
                "{label}: {} lacks {word}",
                stop.text
            );
        }
        for word in never {
            assert!(
                !stop.text.contains(word),
                "{label}: {} holds {word}",
                stop.text
            );
        }
        assert_eq!(seen.len(), 1, "{label}: one request, no retry");
    }
}

/// An answer that is no problem of the routes, such as the bare 503 of a request that outlasted
/// its bound, a 500, or a type that this command does not know, is not a refusal of "nothing
/// changed" for a make, which may have started: it says that it is not known, and to read first.
/// A read says the words of an answer it does not know. No retry. Break: the catch-all of a make
/// starts with `nothing changed:`.
#[test]
fn an_answer_that_may_come_from_a_make_that_started_is_not_known() {
    for step in [
        Step::Answer(503, String::new()),
        Step::Answer(
            500,
            r#"{"type":"/problems/internal","status":500}"#.to_owned(),
        ),
        problem(503, "accounts-busy", ""),
        Step::Answer(200, shown_body(Some(false))),
    ] {
        let (result, seen, _) = run(Ask::Replace, vec![step]);
        let said = words(&result);
        assert!(
            said.starts_with("it is not known whether the client identity changed"),
            "{said}"
        );
        assert!(said.contains("Do not run it again yet"), "{said}");
        assert!(!said.contains("nothing changed"), "{said}");
        assert_eq!(seen.len(), 1);
    }
    let (result, _, _) = run(Ask::Read, vec![Step::Answer(503, String::new())]);
    let said = words(&result);
    assert!(
        said.contains("answered 503 with words that this command does not know"),
        "{said}"
    );
}

/// A make whose answer never came says that it is not known and sends no second request, and a
/// read says that its answer did not come. Break: the make says `nothing changed`, or sends again.
#[test]
fn an_answer_that_did_not_come_is_not_known_for_a_make() {
    let (result, seen, more) = run(Ask::Make, vec![Step::TakeAndClose]);
    let said = words(&result);
    assert!(
        said.starts_with("it is not known whether the client identity changed"),
        "{said}"
    );
    assert!(!said.contains("nothing changed"), "{said}");
    assert_eq!((seen.len(), more), (1, 0));
    let (result, seen, more) = run(Ask::Read, vec![Step::TakeAndClose]);
    let said = words(&result);
    assert!(
        said.starts_with("the answer of the read did not come"),
        "{said}"
    );
    assert!(said.ends_with("Run it again"), "{said}");
    assert_eq!((seen.len(), more), (1, 0));
}

/// The reason of a store is printed escaped and cut: an escape byte, a byte past `~` and a
/// backslash are written as text, and a reason of more than 512 characters ends in `...`. No raw
/// control byte reaches the output. Break: print the detail as it came.
#[test]
fn a_reason_is_printed_escaped_and_cut() {
    let detail = format!("a\u{1b}[31mb\u{e9}c\\d\n{}", "x".repeat(600));
    let (result, _, _) = run(
        Ask::Read,
        vec![problem(503, "transfer-identity-unreadable", &detail)],
    );
    let said = words(&result);
    assert!(
        said.contains("a\\u{1b}[31mb\\u{e9}c\\\\d\\u{a}xxx"),
        "{said}"
    );
    assert!(said.ends_with("..."), "{said}");
    assert!(said.chars().all(|c| !c.is_control()), "{said:?}");
    let reason = said.split("The server says: ").nth(1).unwrap();
    assert_eq!(reason.chars().count(), 512 + 3);
    assert_eq!(reply::escaped("plain words"), "plain words");
}

/// A `200` or a `201` whose fields do not read is refused and prints no field: a missing field, a
/// pin that is short, a fingerprint in lower case, a field twice, a `replaced` on a read, none on
/// a make. A make says that it is not known. Break: print what came.
#[test]
fn a_success_that_does_not_read_prints_nothing_of_it() {
    let good = serde_json::from_str::<serde_json::Value>(&shown_body(None)).unwrap();
    let mut bodies: Vec<String> = Vec::new();
    for field in [
        "public_key_sha256",
        "certificate_sha256",
        "not_before",
        "not_after",
    ] {
        let mut body = good.clone();
        body.as_object_mut().unwrap().remove(field);
        bodies.push(body.to_string());
    }
    for (field, value) in [
        ("public_key_sha256", "MARKER-SHORT"),
        (
            "public_key_sha256",
            "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs9=",
        ),
        ("certificate_sha256", &FINGERPRINT.to_lowercase()),
        ("certificate_sha256", "3F:9A"),
    ] {
        let mut body = good.clone();
        body[field] = value.into();
        bodies.push(body.to_string());
    }
    bodies.push(shown_body(None).replace("\"not_after\"", "\"not_before\":1,\"not_after\""));
    bodies.push(shown_body(Some(true)));
    bodies.push(String::from("not json MARKER-RAW"));
    for body in bodies {
        let (result, _, _) = run(Ask::Read, vec![Step::Answer(200, body.clone())]);
        let said = words(&result);
        assert!(said.contains("does not read"), "{body}: {said}");
        assert!(!said.contains("MARKER") && !said.contains(PIN), "{said}");
    }
    let (result, _, _) = run(Ask::Make, vec![Step::Answer(201, shown_body(None))]);
    let said = words(&result);
    assert!(
        said.contains("it is not known whether the client identity changed"),
        "{said}"
    );
}

/// The reader of an answer never panics on any bytes and shows an identity only for a body whose
/// pin and fingerprint read: bytes from a fixed generator, and each valid body with one byte
/// changed. Break: accept a pin of the wrong length.
#[test]
fn the_reader_of_an_answer_never_panics_and_shows_only_what_reads() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let valid = shown_body(None).into_bytes();
    for round in 0..2_000_usize {
        let mut body = if round % 2 == 0 {
            (0..next() % 300).map(|_| next() as u8).collect::<Vec<u8>>()
        } else {
            valid.clone()
        };
        if round % 2 == 1 && !body.is_empty() {
            let at = usize::try_from(next()).unwrap_or(0) % body.len();
            body[at] = next() as u8;
        }
        let _ = reply::kind(&body);
        let _ = reply::reason(&body);
        if let Some(shown) = reply::shown(&body, false) {
            assert!(dns_proto::KeyPin::from_text(&shown.public_key_sha256).is_some());
            assert!(reply::fingerprint(&shown.certificate_sha256));
        }
    }
    assert!(reply::shown(&valid, false).is_some());
}

/// A process of another user on the socket, and one that holds no lock of this state root, gets
/// no request, for a read and for a make. Break: skip the check of the peer.
#[test]
fn a_process_that_is_not_the_server_gets_nothing() {
    for ask in [Ask::Read, Ask::Replace] {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_in(dir.path());
        let (fake, server) = Fake::on(&roots, vec![Step::Answer(200, shown_body(None))]);
        crate::socket::held::PEER_UID.with(|peer| peer.set(Some(12345)));
        let result = identity(&roots, ask);
        crate::socket::held::PEER_UID.with(|peer| peer.set(None));
        assert!(
            words(&result).starts_with("a process of user 12345 answers on "),
            "{result:?}"
        );
        assert!(fake.finish().0.is_empty());
        drop(server);
        std::fs::remove_file(roots.runtime.path.join(crate::socket::SOCKET)).unwrap();
        let (fake, server) = Fake::on(&roots, vec![Step::Answer(200, shown_body(None))]);
        LOCK_PID.with(|held| held.set(Some(Some(1))));
        let result = identity(&roots, ask);
        LOCK_PID.with(|held| held.set(None));
        assert!(
            words(&result).contains("does not hold the state root"),
            "{result:?}"
        );
        assert!(fake.finish().0.is_empty());
        drop(server);
    }
}

/// A made identity under the state root, by the store of the server, and its pin.
fn made_identity(state_root: &Path) -> [u8; 32] {
    let handle = front::transfer_identity::TransferIdentity::open(
        state_root,
        &crate::clock::gate(Duration::ZERO),
    );
    handle.ensure(None).unwrap().fingerprints.public_key
}

/// Every entry under `root`, with its mode and bytes, sorted: a picture of the tree.
fn picture(root: &Path) -> Vec<(String, Option<Vec<u8>>)> {
    fn walk(root: &Path, at: &Path, out: &mut Vec<(String, Option<Vec<u8>>)>) {
        for entry in std::fs::read_dir(at).unwrap() {
            let path = entry.unwrap().path();
            let shown = path.strip_prefix(root).unwrap().display().to_string();
            if path.is_dir() {
                out.push((shown, None));
                walk(root, &path, out);
            } else {
                out.push((shown, Some(std::fs::read(&path).unwrap())));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

/// With the server stopped, a read prints the pin of the store, reads the files and writes nothing:
/// a directory that nothing names and a leftover temporary file stay. An absent identity, one that
/// does not read, and a make or a replace each refuse with their words, and no output holds a byte
/// of the key. Break: the stopped read runs the open of the store, which removes the stray
/// directory, or `--make` makes one from the command.
#[test]
fn with_the_server_stopped_a_read_writes_nothing() {
    use base64::Engine as _;
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let absent = identity(&roots, Ask::Read).unwrap_err();
    assert_eq!(absent.code, 1);
    assert!(
        absent
            .text
            .contains("has made no client identity of transfers yet"),
        "{}",
        absent.text
    );
    assert!(
        absent.text.contains("no server runs to make one"),
        "{}",
        absent.text
    );
    let pin = made_identity(&roots.state.path);
    let store = roots.state.path.join("pki/transfer-client");
    let key = std::fs::read_to_string(
        std::fs::read_dir(&store)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.is_dir())
            .unwrap()
            .join("key.pem"),
    )
    .unwrap();
    std::fs::create_dir(store.join("0c01")).unwrap();
    std::fs::set_permissions(
        store.join("0c01"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    std::fs::write(store.join(".current.tmp"), "0c01\n").unwrap();
    let before = picture(&roots.state.path);
    let lines = identity(&roots, Ask::Read).unwrap();
    let wanted = base64::engine::general_purpose::STANDARD.encode(pin);
    assert!(
        lines[0].starts_with(&format!("key SHA-256 {wanted}, certificate SHA-256 ")),
        "{lines:?}"
    );
    assert!(lines[2].contains("no server runs on this state root"));
    let body: String = key
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    for line in &lines {
        assert!(!line.contains(&body) && !line.contains("PRIVATE"), "{line}");
    }
    assert_eq!(picture(&roots.state.path), before, "the read wrote nothing");
    for (ask, again) in [
        (Ask::Make, "--make`"),
        (Ask::Replace, "--replace`"),
        (Ask::ReplaceSeen(None), "--replace --pin none`"),
        (
            Ask::ReplaceSeen(KeyPin::from_text(PIN)),
            "--replace --pin PIN`",
        ),
    ] {
        let stop = identity(&roots, ask).unwrap_err();
        assert!(stop.text.contains(again), "{}", stop.text);
        assert!(
            stop.text
                .starts_with("nothing changed: the server makes the client identity"),
            "{}",
            stop.text
        );
        assert_eq!(stop.code, 1);
    }
    assert_eq!(picture(&roots.state.path), before, "no make wrote anything");
    std::fs::write(store.join("current"), "zz\n").unwrap();
    let before = picture(&roots.state.path);
    let stop = identity(&roots, Ask::Read).unwrap_err();
    assert!(
        stop.text
            .contains("does not read, so no pin of it is shown"),
        "{}",
        stop.text
    );
    assert!(stop.text.contains("--replace --pin none"), "{}", stop.text);
    assert!(stop.text.contains("The files say: "), "{}", stop.text);
    assert!(!stop.text.contains("/proc/self/fd"), "{}", stop.text);
    assert_eq!(picture(&roots.state.path), before);
}
