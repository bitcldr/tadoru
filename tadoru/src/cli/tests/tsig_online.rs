//! Tests of `tadoru tsig` over the socket: the requests that go out, the words of each answer, the
//! clause of a secret that the server made, and no secret and no `detail` of a problem in any word.
//!
//! A fake server on a real socket answers from a script, in a thread of its own, on one
//! connection, with a deadline on each step. The fake runs in the process of the test, which also
//! holds the lock of the state root, and the kernel does not name the holder of a lock to the
//! process that holds it, so a hook names this process as the holder.

use std::io::{Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use config::{Decided, Roots, Source as RootSource};

use super::*;
use crate::cli::secret::online::LOCK_PID;
use crate::cli::secret::{EUID, OWNER};
use crate::cli::tsig::input::{Form, Source};
use crate::cli::tsig::{KeyName, Told, add, key_name, list, remove};

/// A marker that no fixed text of the command holds.
const MARKER: &str = "MARKER-7s1g-online";
/// The bound of each step of the fake server.
const STEP: Duration = Duration::from_secs(10);
/// A made secret of 32 octets, as the server answers it.
const MADE: &str = "c2VjcmV0IHNlY3JldCBzZWNyZXQgc2VjcmV0IHNlY3I=";

/// The roots of a test in `dir`, with a state root that a start took once.
fn roots_in(dir: &Path) -> Roots {
    let decided = |path: PathBuf| Decided {
        path,
        source: RootSource::Flag,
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

/// What reached the fake: the request line and the body.
#[derive(Debug, Clone)]
struct Request {
    line: String,
    body: Vec<u8>,
}

/// A fake server on the socket of `roots` that answers each request with the next of `answers`,
/// then closes the connection.
struct Fake {
    thread: std::thread::JoinHandle<Vec<Request>>,
}

impl Fake {
    fn on(roots: &Roots, answers: Vec<(u16, String)>) -> Self {
        LOCK_PID
            .with(|held| held.set(Some(Some(rustix::process::getpid().as_raw_nonzero().get()))));
        let listener = UnixListener::bind(roots.runtime.path.join(crate::socket::SOCKET)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let thread = std::thread::spawn(move || {
            let began = Instant::now();
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(_) if began.elapsed() < STEP => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => return Vec::new(),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(STEP)).unwrap();
            stream.set_write_timeout(Some(STEP)).unwrap();
            let mut seen = Vec::new();
            for (status, body) in answers {
                let Some(request) = read_request(&mut stream) else {
                    break;
                };
                seen.push(request);
                let kind = match status {
                    200 | 201 => "application/json",
                    _ => "application/problem+json",
                };
                let answer = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: {kind}\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                );
                if stream.write_all(answer.as_bytes()).is_err() {
                    break;
                }
            }
            seen
        });
        Self { thread }
    }

    /// The requests that reached the fake.
    fn seen(self) -> Vec<Request> {
        self.thread.join().unwrap()
    }
}

/// One request of HTTP/1.1: its head to the empty line, then the body of its `content-length`.
fn read_request(stream: &mut UnixStream) -> Option<Request> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).ok()? == 0 {
            return None;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).ok()?;
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).ok()?;
    Some(Request {
        line: head.lines().next()?.to_owned(),
        body,
    })
}

fn problem(status: u16, kind: &str) -> (u16, String) {
    (
        status,
        format!(
            r#"{{"type":"/problems/{kind}","title":"t","status":{status},"detail":"{MARKER}"}}"#
        ),
    )
}

fn name(text: &str) -> KeyName {
    key_name(text).unwrap()
}

/// Run `add` over the fake, with a secret file of `form` that holds `bytes` where given, and give
/// what it told, what it wrote to its output, and what reached the fake.
fn add_over(
    answers: Vec<(u16, String)>,
    key: &str,
    algorithm: TsigAlgorithm,
    given: Option<(Form, &[u8])>,
) -> (Told, Vec<u8>, Vec<Request>) {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let _server = crate::cli::tests::held_as_server(&roots.state.path);
    let source = given.map(|(form, bytes)| {
        let path = dir.path().join("given");
        std::fs::write(&path, bytes).unwrap();
        Source { path, form }
    });
    let fake = Fake::on(&roots, answers);
    let (reader, writer) = rustix::pipe::pipe().unwrap();
    let told = add(
        &roots,
        &name(key),
        algorithm,
        source.as_ref(),
        std::io::stdin().as_fd(),
        writer.as_fd(),
    );
    drop(writer);
    let mut out = Vec::new();
    std::fs::File::from(reader).read_to_end(&mut out).unwrap();
    let seen = fake.seen();
    assert!(
        !roots.state.path.join("secrets").exists(),
        "a command that asked the server wrote the files"
    );
    (told, out, seen)
}

fn over<T>(answers: Vec<(u16, String)>, run: impl FnOnce(&Roots) -> T) -> (T, Vec<Request>) {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let _server = crate::cli::tests::held_as_server(&roots.state.path);
    let fake = Fake::on(&roots, answers);
    let told = run(&roots);
    (told, fake.seen())
}

fn refused(told: &Told) -> &str {
    match told {
        Err(stop) => {
            assert_eq!(stop.code, 1);
            assert!(!stop.text.contains(MARKER), "{}", stop.text);
            &stop.text
        }
        Ok(said) => panic!("it went on: {said:?}"),
    }
}

/// An add of a made secret sends the name and the algorithm alone, and prints the clause of the
/// 201 alone. Break: a body with a secret member, or the clause of another secret.
#[test]
fn a_made_secret_comes_from_the_answer_as_a_clause() {
    let answer = format!(
        r#"{{"name":"xfr.example.com","algorithm":"hmac-sha256","secret_octets":32,"made":true,"created_at":1,"durable":true,"secret_base64":"{MADE}"}}"#
    );
    let (told, out, seen) = add_over(
        vec![(201, answer)],
        "XFR.example.com.",
        TsigAlgorithm::HmacSha256,
        None,
    );
    assert_eq!(told, Ok(None));
    assert_eq!(
        std::str::from_utf8(&out).unwrap(),
        format!(
            "key \"xfr.example.com\" {{\n    algorithm hmac-sha256;\n    secret \"{MADE}\";\n}};\n"
        )
    );
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].line, "POST /api/tsig-keys HTTP/1.1");
    assert_eq!(
        seen[0].body,
        br#"{"name":"xfr.example.com","algorithm":"hmac-sha256"}"#
    );
}

/// A secret given in either form goes as the base64 of its octets, and the line names no byte of
/// it. A name with an escape goes escaped as JSON asks. Break: the text sent as it is.
#[test]
fn a_given_secret_goes_as_base64_in_each_form() {
    let octets = format!("{MARKER} \"quoted\" back\\slash");
    let answer = r#"{"name":"a\\032b.example","algorithm":"hmac-sha1","secret_octets":38,"made":false,"created_at":1,"durable":true}"#;
    for form in [Form::Text, Form::Base64] {
        let bytes = match form {
            Form::Text => octets.clone().into_bytes(),
            Form::Base64 => base64::engine::general_purpose::STANDARD
                .encode(&octets)
                .into_bytes(),
        };
        let (told, out, seen) = add_over(
            vec![(201, answer.to_owned())],
            "a\\032b.example",
            TsigAlgorithm::HmacSha1,
            Some((form, &bytes)),
        );
        assert_eq!(
            told,
            Ok(Some(String::from(
                "the key a\\032b.example is added: hmac-sha1, 38 octets"
            )))
        );
        assert!(out.is_empty());
        let sent: serde_json::Value = serde_json::from_slice(&seen[0].body).unwrap();
        assert_eq!(
            sent,
            serde_json::json!({
                "name": "a\\032b.example",
                "algorithm": "hmac-sha1",
                "secret_base64": base64::engine::general_purpose::STANDARD.encode(&octets),
            })
        );
    }
}

/// A 201 that does not name the key asked, with its algorithm and a secret of the length asked,
/// prints nothing, and does not say that the key is added: it says that this is not known, and
/// that a made secret is lost. Breaks: a clause from a secret that the answer of a given secret
/// carries; a made secret of a short length that the answer agrees with; the name not compared.
#[test]
fn an_answer_that_does_not_match_prints_no_secret() {
    let answer = |name: Option<&str>,
                  algorithm: &str,
                  octets: usize,
                  made: bool,
                  secret: Option<&str>| {
        let name = name.map_or(String::new(), |name| format!(r#""name":"{name}","#));
        let secret = secret.map_or(String::new(), |secret| {
            format!(r#","secret_base64":"{secret}""#)
        });
        format!(
            r#"{{{name}"algorithm":"{algorithm}","secret_octets":{octets},"made":{made},"created_at":1,"durable":true{secret}}}"#
        )
    };
    let made = |algorithm: &str, octets: usize, secret: Option<&str>| {
        answer(Some("x.example"), algorithm, octets, true, secret)
    };
    let not_known = "it is not known whether the key x.example was added: the server answered 201 \
                     with an answer that does not read, or that does not match what was asked. \
                     `tadoru tsig list` shows whether it is there.";
    for answer in [
        made("hmac-sha512", 32, Some(MADE)),
        made("hmac-sha256", 31, Some(MADE)),
        made("hmac-sha256", 32, None),
        made("hmac-sha256", 32, Some("not base64!")),
        made("hmac-sha256", 32, Some(&format!("{MADE}\\u0041"))),
        made("hmac-sha256", 1, Some("AA==")),
        made("hmac-sha256", 16, Some("c2VjcmV0IHNlY3JldCBzZQ==")),
        answer(None, "hmac-sha256", 32, true, Some(MADE)),
        answer(Some("other.example"), "hmac-sha256", 32, true, Some(MADE)),
        answer(Some("x.example.other"), "hmac-sha256", 32, true, Some(MADE)),
    ] {
        let (told, out, _) = add_over(
            vec![(201, answer.clone())],
            "x.example",
            TsigAlgorithm::HmacSha256,
            None,
        );
        assert_eq!(
            refused(&told),
            format!(
                "{not_known} The secret that was made is lost: where the list shows the key, \
                 remove it and make it again"
            ),
            "{answer}"
        );
        assert!(out.is_empty(), "{answer}");
    }
    let given: &[u8] = b"a given secret of 23 o";
    for answer in [
        made("hmac-sha256", 32, Some(MADE)),
        answer(Some("x.example"), "hmac-sha256", 23, false, None),
        answer(Some("x.example"), "hmac-sha256", 32, false, None),
        answer(None, "hmac-sha256", 22, false, None),
        answer(Some("other.example"), "hmac-sha256", 22, false, None),
    ] {
        let (told, out, _) = add_over(
            vec![(201, answer.clone())],
            "x.example",
            TsigAlgorithm::HmacSha256,
            Some((Form::Text, given)),
        );
        assert_eq!(
            refused(&told),
            format!("{not_known} Where it is not there, run this again"),
            "{answer}"
        );
        assert!(out.is_empty(), "{answer}");
    }
    let (told, _, _) = add_over(
        vec![(
            201,
            answer(Some("x.example"), "hmac-sha256", 22, false, None),
        )],
        "x.example",
        TsigAlgorithm::HmacSha256,
        Some((Form::Text, given)),
    );
    assert_eq!(
        told,
        Ok(Some(String::from(
            "the key x.example is added: hmac-sha256, 22 octets"
        )))
    );
}

/// A 201 with `durable: false` still prints the clause, and ends with 1.
#[test]
fn a_made_secret_that_may_not_last_is_still_printed() {
    let answer = format!(
        r#"{{"name":"x.example","algorithm":"hmac-sha256","secret_octets":32,"made":true,"created_at":1,"durable":false,"secret_base64":"{MADE}"}}"#
    );
    let (told, out, _) = add_over(
        vec![(201, answer)],
        "x.example",
        TsigAlgorithm::HmacSha256,
        None,
    );
    assert_eq!(
        refused(&told),
        "the key x.example is in place and serves, and the server could not sync it, so a crash \
         can still lose it. After a crash, `tadoru tsig list` shows whether it is there. Where it \
         is gone, add it again"
    );
    assert!(std::str::from_utf8(&out).unwrap().contains(MADE));
}

/// The words of each problem of an add, from its type alone. Break: the `detail` read.
#[test]
fn each_problem_of_an_add_has_its_words() {
    for (answer, made, words) in [
        (
            problem(409, "tsig-key-exists"),
            true,
            "nothing changed: a key of the name x.example is in place, in some case. Remove it \
             first to replace it",
        ),
        (
            problem(422, "tsig-keys-full"),
            true,
            "nothing changed: the server holds 256 keys, the most it takes. Remove one first",
        ),
        (
            problem(422, "tsig-secret"),
            false,
            "nothing changed: the server refused the secret of the key, by a rule that this \
             command does not know. The server may be of another release than this command",
        ),
        (
            problem(429, "busy"),
            true,
            "nothing changed: another change of a TSIG key is running on the server. Run this \
             again once it ends",
        ),
        (
            problem(503, "tsig-keys-unreadable"),
            true,
            "nothing changed: the key file of the server does not read, so a change would \
             replace keys that it cannot see. `tadoru tsig list` and `tadoru health` name why",
        ),
        (
            problem(503, "tsig-keys-unwritten"),
            true,
            "nothing changed: the server did not make the change: a step before it failed, or \
             the server is stopping, or its writer was busy. The log of the server says which",
        ),
        (
            problem(503, "tsig-keys-uncertain"),
            true,
            "it is not known whether the key x.example was added: the server does not know \
             whether the change took, or whether it lasts a crash. `tadoru tsig list` shows \
             whether it is there. The secret that was made is lost: where the list shows the \
             key, remove it and make it again",
        ),
        (
            problem(503, "tsig-keys-uncertain"),
            false,
            "it is not known whether the key x.example was added: the server does not know \
             whether the change took, or whether it lasts a crash. `tadoru tsig list` shows \
             whether it is there. Where it is not there, run this again",
        ),
        (
            problem(503, "unavailable"),
            true,
            "nothing changed: nothing on the server answers the routes of the TSIG keys, as while \
             it stops",
        ),
        (
            problem(404, "not-found"),
            true,
            "nothing changed: the running server has no routes of the TSIG keys: it is older than \
             this command",
        ),
        (
            problem(401, "unauthorized"),
            true,
            "nothing changed: the server proved nobody for this. For the TSIG keys, it takes the \
             word of root and of its own user on the socket. Run this as one of them, as in `sudo \
             -u tadoru tadoru tsig add x.example`, or update the server",
        ),
        (
            (500, String::from("not json")),
            true,
            "it is not known whether the key x.example was added: the server answered 500 with \
             an answer that does not read. `tadoru tsig list` shows whether it is there. The \
             secret that was made is lost: where the list shows the key, remove it and make it \
             again",
        ),
    ] {
        let given: Option<(Form, &[u8])> = match made {
            true => None,
            false => Some((Form::Text, b"a given secret of 23 o")),
        };
        let (told, out, _) = add_over(vec![answer], "x.example", TsigAlgorithm::HmacSha256, given);
        assert_eq!(refused(&told), words);
        assert!(out.is_empty());
    }
}

/// The words of a 200 of a remove that does not say that the key asked is gone.
const NOT_REMOVED: &str = "it is not known whether the key x.example was removed: the server \
                           answered 200 with an answer that does not read, or that does not name \
                           this key. Run this again: the same change run again ends in the same \
                           state";

/// The words of a `tsig-key-in-use` whose settings do not read.
const IN_USE_UNNAMED: &str = "nothing changed: the revision in force names the key x.example, at \
                              settings that the answer does not name. Take the key out of each \
                              setting first";

/// A `409 tsig-key-in-use` with `used`, the members of its settings.
fn in_use_of(used: &str) -> (u16, String) {
    (
        409,
        format!(
            r#"{{"type":"/problems/tsig-key-in-use","title":"t","status":409,"detail":"d","used_by":[{used}]}}"#
        ),
    )
}

/// A remove sends `DELETE` with the name percent-encoded, and the words of its answers: a 200
/// that does not name the key asked is not a remove, and a setting of a `tsig-key-in-use` that is
/// not one of the forms that name a key is not printed. Breaks: a path with the name as it is; the
/// name of the 200 not compared; a setting printed as the server wrote it.
#[test]
fn a_remove_sends_the_name_percent_encoded() {
    let (told, seen) = over(
        vec![(
            200,
            String::from(r#"{"name":"a\\032b.example","removed":true}"#),
        )],
        |roots| remove(roots, &name("A\\032B.example")),
    );
    assert_eq!(
        told,
        Ok(Some(String::from("the key a\\032b.example is removed")))
    );
    assert_eq!(
        seen[0].line,
        "DELETE /api/tsig-keys/a%5C032b.example HTTP/1.1"
    );
    assert!(seen[0].body.is_empty());

    let in_use = (
        409,
        format!(
            r#"{{"type":"/problems/tsig-key-in-use","title":"t","status":409,"detail":"{MARKER}","used_by":[{{"zone":"example-com","setting":"transfer.allow[0].key"}},{{"setting":"zones.notify_key"}}]}}"#
        ),
    );
    for (answer, words) in [
        (
            problem(404, "tsig-key-unknown"),
            "nothing changed: no key has the name x.example, in any case. `tadoru tsig list` \
             names each key",
        ),
        (
            in_use,
            "nothing changed: the revision in force names the key x.example, at zone \
             example-com at transfer.allow[0].key, server.toml at zones.notify_key. Take the key \
             out of each setting first",
        ),
        (
            problem(503, "tsig-keys-uncertain"),
            "it is not known whether the key x.example was removed: the server does not know \
             whether the change took, or whether it lasts a crash. Run this again: the same \
             change run again ends in the same state",
        ),
        (
            (200, String::from(r#"{"name":"x.example","removed":false}"#)),
            NOT_REMOVED,
        ),
        ((200, String::from(r#"{"removed":true}"#)), NOT_REMOVED),
        (
            (
                200,
                String::from(r#"{"name":"other.example","removed":true}"#),
            ),
            NOT_REMOVED,
        ),
        (
            in_use_of(&format!(r#"{{"zone":"example-com","setting":"{MARKER}"}}"#)),
            IN_USE_UNNAMED,
        ),
        (
            in_use_of(&format!(r#"{{"zone":"{MARKER}","setting":"notify_key"}}"#)),
            IN_USE_UNNAMED,
        ),
    ] {
        let (told, _) = over(vec![answer], |roots| remove(roots, &name("x.example")));
        assert_eq!(refused(&told), words);
    }
}

/// The list over the socket: its lines with their uses, `no TSIG key`, the fault of the file, and
/// an answer that does not read. Break: the uses left out.
#[test]
fn the_list_over_the_socket_has_its_lines() {
    let body = r#"{"keys":[{"name":"xfr.example.com","algorithm":"hmac-sha256","secret_octets":32,"made":true,"created_at":1796032800,"used_by":[{"zone":"example-com","setting":"transfer.allow[0].key"}]},{"name":"old.example.com","algorithm":"hmac-sha1","secret_octets":20,"made":false,"created_at":1796032800,"used_by":[]}],"fault":null}"#;
    let (told, seen) = over(vec![(200, body.to_owned())], list);
    assert_eq!(
        told,
        Ok(Some(String::from(
            "xfr.example.com: hmac-sha256, 32 octets, made by the server, added 2026-11-30 \
             10:00:00 UTC, used by zone example-com at transfer.allow[0].key\n\
             old.example.com: hmac-sha1, 20 octets, given, added 2026-11-30 10:00:00 UTC"
        )))
    );
    assert_eq!(seen[0].line, "GET /api/tsig-keys HTTP/1.1");
    let (told, _) = over(
        vec![(200, String::from(r#"{"keys":[],"fault":null}"#))],
        list,
    );
    assert_eq!(told, Ok(Some(String::from("no TSIG key"))));
    let (told, _) = over(
        vec![(200, String::from(r#"{"keys":[],"fault":"unsettled"}"#))],
        list,
    );
    assert!(
        refused(&told).starts_with("the key file does not read (unsettled): "),
        "{told:?}"
    );
    let (told, _) = over(vec![(200, String::from(r#"{"keys":7}"#))], list);
    assert!(
        refused(&told)
            .starts_with("the server answered the list with an answer that does not read")
    );
    let (told, _) = over(vec![problem(404, "not-found")], list);
    assert_eq!(
        refused(&told),
        "the running server has no routes of the TSIG keys: it is older than this command"
    );
}

/// A list whose setting or zone of a use is other text, such as a secret, does not read, and the
/// words name none of it. Break: `setting` that takes any word.
#[test]
fn a_list_with_other_text_in_a_use_prints_none_of_it() {
    let listed = |used: &str| {
        format!(
            r#"{{"keys":[{{"name":"x.example","algorithm":"hmac-sha256","secret_octets":32,"made":true,"created_at":1,"used_by":[{used}]}}],"fault":null}}"#
        )
    };
    for used in [
        format!(r#"{{"zone":"example-com","setting":"{MARKER}"}}"#),
        format!(r#"{{"setting":"zones.{MARKER}"}}"#),
        format!(r#"{{"zone":"{MARKER}","setting":"notify_key"}}"#),
    ] {
        let (told, _) = over(vec![(200, listed(&used))], list);
        assert!(
            refused(&told)
                .starts_with("the server answered the list with an answer that does not read"),
            "{used}"
        );
    }
}

/// A list of the most keys, each with a name of 128 octets in wire form whose octets are each
/// written `\DDD`, is far
/// more than the 64 KiB that an answer of another route can take, and reads whole. Break: the
/// list asked with the limit of the other routes.
#[test]
fn the_largest_list_reads() {
    let keys = (0..tadoru_core::TsigKeys::MAX)
        .map(|index| {
            // Labels of 63 and 62 octets: 128 octets in wire form, with their lengths and the root.
            let label = |first: usize, length: usize| {
                (0..length)
                    .map(|at| match at {
                        0 => format!("\\\\{first:03}"),
                        _ => String::from("\\\\001"),
                    })
                    .collect::<String>()
            };
            format!(
                r#"{{"name":"{}.{}","algorithm":"hmac-sha256","secret_octets":32,"made":true,"created_at":1796032800,"used_by":[]}}"#,
                label(index / 256 + 2, 63),
                label(index % 256, 62)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let body = format!(r#"{{"keys":[{keys}],"fault":null}}"#);
    assert!(
        body.len() > 2 * crate::socket::held::ANSWER_LIMIT,
        "{}",
        body.len()
    );
    let (told, _) = over(vec![(200, body)], list);
    let Ok(Some(lines)) = told else {
        panic!("the list did not read: {told:?}");
    };
    assert_eq!(lines.lines().count(), tadoru_core::TsigKeys::MAX);
    assert!(lines.lines().all(|line| {
        line.ends_with(
            ": hmac-sha256, 32 octets, made by the server, added 2026-11-30 10:00:00 UTC",
        )
    }));
}

/// Root over a state root of another user goes to the server of that root on the socket, and
/// writes nothing. Break: root refused while the server runs.
#[test]
fn root_goes_to_the_running_server() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let owner = rustix::process::geteuid().as_raw();
    EUID.with(|cell| cell.set(Some(0)));
    OWNER.with(|cell| cell.set(Some(owner)));
    let fake = Fake::on(
        &roots,
        vec![(200, String::from(r#"{"name":"x.example","removed":true}"#))],
    );
    let told = remove(&roots, &name("x.example"));
    EUID.with(|cell| cell.set(None));
    OWNER.with(|cell| cell.set(None));
    assert_eq!(told, Ok(Some(String::from("the key x.example is removed"))));
    assert_eq!(fake.seen().len(), 1);
    assert!(!roots.state.path.join("secrets").exists());
}

/// A connection that closes before the answer of an add: whether it took is not known, and a made
/// secret is lost.
#[test]
fn an_add_with_no_answer_is_not_known() {
    let (told, out, _) = add_over(Vec::new(), "x.example", TsigAlgorithm::HmacSha256, None);
    let text = refused(&told);
    assert!(
        text.starts_with("it is not known whether the key x.example was added: ")
            || text.starts_with("nothing changed: the request did not reach the server: "),
        "{text}"
    );
    assert!(out.is_empty());
}

/// The body of an add is built at its room, and holds a given secret as base64 alone.
#[test]
fn the_body_of_an_add_never_grows() {
    let octets = vec![0xa5u8; 512];
    let shown = "\\\"".repeat(64);
    let body =
        crate::cli::tsig::online::body_of(&shown, TsigAlgorithm::HmacSha512Trunc256, Some(&octets));
    // The room that `body_of` reserves. A body that grew past it would have a larger capacity.
    let room = 64 + 6 * shown.len() + "hmac-sha512-256".len() + 684;
    assert_eq!(body.capacity(), room);
    let sent: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(sent["name"], shown.as_str());
    assert_eq!(
        sent["secret_base64"],
        base64::engine::general_purpose::STANDARD
            .encode(&octets)
            .as_str()
    );
}
