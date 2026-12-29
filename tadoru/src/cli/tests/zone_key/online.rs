use std::io::{Read as _, Write as _};
use std::ops::Deref;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use state::EndsMark;

use super::*;
use crate::cli::secret::online::LOCK_PID;
use crate::cli::secret::server_of_root;
use crate::cli::tests::{fake_roots, fake_running, fake_server_of, http, key_of, problem};

const QUICK: Waits = Waits {
    floor: Duration::ZERO,
    cap: Duration::from_secs(1),
};

fn asks() -> Settings {
    Settings {
        algorithm: Some(KeyAlgorithm::Ed25519),
        denial: None,
        signature_days: Some(40),
        new_key: true,
        old_ds_is_gone: None,
    }
}

fn shows(state: &str) -> String {
    let shown = json!({"zone": "a-test", "name": "a.test.", "state": state, "keys": [], "ds": [], "warnings": []});
    http("200 OK", "", &shown.to_string())
}

/// The result of a run against a server that answers each `PUT` in turn with `answers`, the last one again
/// past the end, and the requests that it got.
fn run(state: &'static str, answers: Vec<String>) -> (Result<String, String>, Vec<String>) {
    run_as(asks(), state, answers)
}

/// [`run`] for a command that asks for `asks`.
fn run_as(
    asks: Settings,
    state: &'static str,
    answers: Vec<String>,
) -> (Result<String, String>, Vec<String>) {
    let dir = tempfile::tempdir().unwrap();
    let puts = AtomicUsize::new(0);
    let seen = fake_server_of(dir.path(), move |request| {
        match request.starts_with("PUT ") {
            true => {
                let at = puts.fetch_add(1, Ordering::SeqCst);
                answers[at.min(answers.len() - 1)].clone()
            }
            false => shows(state),
        }
    });
    let server = fake_running(dir.path());
    let id = ZoneId::new("a-test").unwrap();
    let done = on(&server, &id, asks, QUICK, &mut |_| {});
    let seen = seen.lock().unwrap();
    let puts = seen.iter().filter(|one| one.starts_with("PUT "));
    (done, puts.cloned().collect())
}

fn done(body: Value) -> String {
    http("200 OK", "", &body.to_string())
}

/// The answer for the old DS records goes to the server as its mark, and a run with none has no such field.
/// The server keeps the answer, so a zone with all in place does not hear that nothing changed. The answer can
/// come before the first signature, so the words say if the zone is signed by the read that follows.
/// Breaks: the option is not sent. The words say that nothing changed. They say that the zone is signed while
/// it waits.
#[test]
fn the_answer_for_the_old_ds_records_is_sent() {
    let text = "0123456789abcdef0123456789abcdef";
    let answers = Settings {
        algorithm: None,
        denial: None,
        signature_days: None,
        new_key: false,
        old_ds_is_gone: EndsMark::from_text(text),
    };
    let before = || vec![done(json!({"key": {"outcome": "in_place_before"}}))];
    let (said, sent) = run_as(answers, "signed", before());
    assert!(
        sent[0].contains(&format!("\"old_ds_is_gone\":\"{text}\"")),
        "{sent:?}"
    );
    let said = said.unwrap();
    assert!(said.contains("took your answer"), "{said}");
    assert!(!said.contains("nothing changed"), "{said}");
    assert!(said.contains("at its next renewal"), "{said}");
    assert!(said.contains("The zone is signed now"), "{said}");
    let said = run_as(answers, "waits", before()).0.unwrap();
    for part in [
        "took your answer",
        "at its next renewal",
        "is not signed yet",
        "Do not add a DS record",
    ] {
        assert!(said.contains(part), "{said}");
    }
    assert!(!said.contains("signed now"), "{said}");
    let (_, sent) = run("signed", before());
    assert!(!sent[0].contains("old_ds_is_gone"), "{sent:?}");
}

/// The request has the settings that were asked and no other one, and a lost answer sends the same request
/// with the same key.
/// Breaks: a setting that was not asked goes as `null`, which takes it out of the file. Each try has a key of
/// its own, so a run can make two keys.
#[test]
fn a_lost_answer_sends_the_same_change() {
    let made = json!({"revision": 9, "key": {"outcome": "made", "tag": 7, "algorithm": "ed25519",
                                             "retired": "keys.retired-1.toml"}});
    let (said, puts) = run("signed", vec![String::new(), done(made)]);
    let said = said.unwrap();
    for part in [
        "the key 7 is in its place",
        "secrets/dnssec/a-test/keys.retired-1.toml",
        "in force as revision 9",
        "needs a passphrase",
    ] {
        assert!(said.contains(part), "{said}");
    }
    assert!(!said.contains("start the server"), "{said}");
    let [first, second] = puts.as_slice() else {
        panic!("{puts:?}");
    };
    assert!(
        first.starts_with("PUT http://localhost/api/zones/a-test/signing "),
        "{first}"
    );
    assert!(key_of(first).is_some());
    assert_eq!(key_of(first), key_of(second));
    let body = |request: &str| {
        let (_, body) = request.split_once("\r\n\r\n").unwrap();
        serde_json::from_str::<Value>(body).unwrap()
    };
    let wanted = json!({"enabled": true, "new_key": true, "algorithm": "ed25519",
                        "signature_days": 40});
    assert_eq!((body(first), body(second)), (wanted.clone(), wanted));
}

/// A key that did not come, one that nobody knows of and a word of a later server are failures, and none reads
/// as one that was in its place. A refusal says that nothing was made only where that is known.
/// Breaks: each answer of 200 is a success. A change that is not at its end, or that failed, says that
/// nothing was made.
#[test]
fn each_answer_has_its_words() {
    let of = |outcome: &str, problem: Option<&str>| {
        let mut body = json!({"key": {"outcome": outcome}});
        if let Some(problem) = problem {
            body["problem"] = json!(problem);
        }
        run("signed", vec![done(body)]).0
    };
    let before = of("in_place_before", None).unwrap();
    assert!(before.contains("already, so nothing changed"), "{before}");
    let half = of("in_place_before", Some("not all of the change came: why")).unwrap_err();
    assert!(
        half.contains("why") && !half.contains("nothing changed"),
        "{half}"
    );
    for outcome in ["not_in_place", "not_known", "a_later_word"] {
        let said = of(outcome, Some("the new key did not come: why")).unwrap_err();
        assert!(said.contains("the new key did not come: why"), "{said}");
        assert!(said.contains("zone signing show a-test"), "{said}");
        assert!(
            !said.contains("already") && !said.contains("nothing changed"),
            "{said}"
        );
    }
    for (status, kind, is_known) in [
        ("409 Conflict", "signing-refused", true),
        ("403 Forbidden", "forbidden", true),
        ("409 Conflict", "already-refused", false),
        ("409 Conflict", "outcome-unknown", false),
        ("500 Internal Server Error", "storage", false),
    ] {
        let said = run("signed", vec![problem(status, kind, "the reason")]);
        let said = said.0.unwrap_err();
        // A 500 can name no end of the change, so its words stay in the log.
        let has_words = !status.starts_with("500");
        assert_eq!(said.contains("the reason"), has_words, "{kind}: {said}");
        assert!(
            has_words || said.contains("answered 500 `storage`"),
            "{said}"
        );
        assert_eq!(
            said.starts_with("nothing of this change was made"),
            is_known,
            "{kind}: {said}"
        );
        assert_eq!(
            said.contains("not known if the change came"),
            !is_known,
            "{kind}: {said}"
        );
    }
}

/// Once a try left the outcome open, the same request goes again, and no later answer of the run says that
/// nothing changed. The person looks before a new run. A 503 whose type says that nothing was written opens
/// nothing.
/// Breaks: a bare 503 counts as one that wrote nothing. A change that goes on ends the run.
#[test]
fn an_open_try_stays_open_to_the_end_of_the_run() {
    const BUSY: &str = "503 Service Unavailable";
    let refusal = || problem("409 Conflict", "signing-refused", "why");
    let open = [
        ("lost", String::new()),
        ("bare", http(BUSY, "", "")),
        (
            "still-writing",
            problem(BUSY, "still-writing", "it goes on"),
        ),
        ("later", problem(BUSY, "a-later-word", "it says so")),
        (
            "not-settled",
            problem("409 Conflict", "not-settled", "it goes on"),
        ),
    ];
    for (case, answer) in open {
        for (answers, sends) in [
            (vec![answer.clone(), refusal()], 2),
            (
                vec![answer.clone(), problem(BUSY, "stopping", "it stops")],
                4,
            ),
            (vec![answer.clone()], 4),
        ] {
            let (said, puts) = run("signed", answers);
            let said = said.unwrap_err();
            assert_eq!(puts.len(), sends, "{case}: {said}");
            assert!(
                said.contains("not known if the change came"),
                "{case}: {said}"
            );
            assert!(
                said.contains("Do not run this command again before that"),
                "{case}: {said}"
            );
            let lower = said.to_lowercase();
            assert!(
                !lower.contains("nothing changed") && !lower.contains("nothing of this change"),
                "{case}: {said}"
            );
        }
        let made = json!({"key": {"outcome": "made", "tag": 7, "algorithm": "ed25519"}});
        let (said, puts) = run("signed", vec![answer, done(made)]);
        assert!(
            said.unwrap().contains("the key 7 is in its place"),
            "{case}"
        );
        assert_eq!(key_of(&puts[0]), key_of(&puts[1]), "{case}");
    }
    for kind in [
        "accounts-busy",
        "busy",
        "configuration-moving",
        "out-of-time",
        "stopping",
        "too-many-changes",
        "unavailable",
    ] {
        let said = run("signed", vec![problem(BUSY, kind, "later"), refusal()]);
        let said = said.0.unwrap_err();
        assert!(
            said.starts_with("nothing of this change was made"),
            "{kind}: {said}"
        );
        let said = run("signed", vec![problem(BUSY, kind, "later")])
            .0
            .unwrap_err();
        assert!(
            said.contains("Nothing changed. Run this again later"),
            "{kind}: {said}"
        );
    }
}

/// Where the outcome is open, the words of the server about its last try do not show, because they can say that
/// nothing changed, or ask for a new request with a key that the person never saw. The status and the type show.
/// Break: the words of the last answer show.
#[test]
fn an_open_outcome_shows_no_words_of_the_server() {
    let stopping = problem(
        "503 Service Unavailable",
        "stopping",
        "the server is stopping and took no change. Send it again once the server is back",
    );
    let goes_on = problem(
        "409 Conflict",
        "not-settled",
        "this change is recorded and goes on, so its settings and its new key can still come. Then send this \
         request again with the same Idempotency-Key, which gets its answer",
    );
    let refusal = problem(
        "409 Conflict",
        "signing-refused",
        "nothing of it changed. Send it again",
    );
    for (answers, last) in [
        (vec![String::new(), stopping.clone()], "503 `stopping`"),
        (vec![goes_on], "409 `not-settled`"),
        (vec![String::new(), refusal], "409 `signing-refused`"),
    ] {
        let said = run("signed", answers).0.unwrap_err();
        assert!(
            said.starts_with("It is not known if the change came"),
            "{said}"
        );
        assert!(
            said.contains(&format!("the server answered {last}")),
            "{said}"
        );
        for words in [
            "took no change",
            "end it again",
            "end this",
            "Idempotency-Key",
            "nothing of",
        ] {
            assert!(!said.contains(words), "{words}: {said}");
        }
    }
    let said = run("signed", vec![stopping]).0.unwrap_err();
    assert!(
        said.contains("took no change") && said.contains("Nothing changed"),
        "{said}"
    );
}

/// A wait that the server names is kept also where the outcome is open: past the cap the run ends at once.
/// Break: an open answer loses its `Retry-After`.
#[test]
fn an_open_503_keeps_the_wait_of_the_server() {
    let body = json!({"type": "/problems/still-writing", "title": "t", "detail": "it goes on"});
    let waits = http(
        "503 Service Unavailable",
        "Retry-After: 60\r\n",
        &body.to_string(),
    );
    let (said, puts) = run("signed", vec![waits]);
    let said = said.unwrap_err();
    assert_eq!(puts.len(), 1, "{said}");
    assert!(said.contains("not known if the change came"), "{said}");
    assert!(said.contains("asks for 60 seconds"), "{said}");
}

/// A key that is in its place and a later part that failed end as a failure, with the key, the revision, the
/// reason and the way to look.
/// Break: such an end is a success.
#[test]
fn a_change_that_came_in_part_is_no_success() {
    for (key, first) in [
        (
            json!({"outcome": "made", "tag": 7, "algorithm": "ed25519"}),
            "the key 7 is in its place",
        ),
        (
            json!({"outcome": "in_place_before"}),
            "the key that was in its place stays",
        ),
    ] {
        let body = json!({"revision": 9, "key": key, "problem": "not all of the change came: why"});
        let said = run("waits", vec![done(body)]).0.unwrap_err();
        for part in [
            first,
            "in force as revision 9",
            "not all of the change came: why",
            "This is no success",
            "tadoru zone signing show a-test",
        ] {
            assert!(said.contains(part), "{part}: {said}");
        }
    }
}

/// A held name keeps its hold, and the steps do not start a server that runs.
/// Break: the steps are the ones of a stopped server.
#[test]
fn a_held_name_gets_the_steps_of_a_running_server() {
    let made = json!({"key": {"outcome": "made", "tag": 7, "algorithm": "ed25519"}});
    let said = run("held", vec![done(made)]).0.unwrap();
    assert!(said.contains("The name is still held"), "{said}");
    assert!(
        said.contains("Then run `tadoru zone signing override a.test. --serve`"),
        "{said}"
    );
    assert!(!said.contains("start the server"), "{said}");
}

/// The result of `zone signing off` against a server that answers the `PATCH` with `answer`, and the
/// requests that it got.
fn run_off(answer: String) -> (Result<String, String>, Vec<String>) {
    let dir = tempfile::tempdir().unwrap();
    let seen = fake_server_of(dir.path(), move |request| {
        if request.starts_with("PATCH ") {
            answer.clone()
        } else if request.contains("/signing ") {
            shows("not_signed")
        } else {
            http("200 OK", "ETag: \"8.abc\"\r\n", "{}")
        }
    });
    let server = fake_running(dir.path());
    let done = off(&server, &ZoneId::new("a-test").unwrap());
    let seen = seen.lock().unwrap();
    let changes = seen.iter().filter(|one| !one.starts_with("GET "));
    (done, changes.cloned().collect())
}

/// `off` sends the one setting against the revision that it read, once, and with no key, so a zone whose
/// signing is off spends no revision. The words say whether this run changed the zone.
/// Breaks: the request has a key, so each run makes a revision. It goes with no `If-Match`. A revision that
/// did not move reads as a change of this run.
#[test]
fn signing_off_sends_the_setting_against_the_read() {
    let (said, sent) = run_off(done(json!({"revision": 9})));
    let said = said.unwrap();
    assert!(said.contains("the signing is off, as revision 9"), "{said}");
    assert!(said.contains("zone a-test (a.test.)"), "{said}");
    let [change] = sent.as_slice() else {
        panic!("{sent:?}");
    };
    assert!(
        change.starts_with("PATCH http://localhost/api/zones/a-test "),
        "{change}"
    );
    assert!(
        change.to_ascii_lowercase().contains("if-match: \"8.abc\""),
        "{change}"
    );
    assert_eq!(key_of(change), None, "{change}");
    let (_, body) = change.split_once("\r\n\r\n").unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(body).unwrap(),
        json!({"signing.enabled": false})
    );
    let said = run_off(done(json!({"revision": 8}))).0.unwrap();
    assert!(said.contains("off already"), "{said}");
}

/// A refusal of `off` keeps the words of the server and says that nothing changed only where the answer
/// shows that. An answer that is lost or open names the command that says what stands, and is not sent again.
/// Breaks: a lost answer reads as a refusal, or is sent again. An open answer says that nothing changed.
#[test]
fn signing_off_says_what_is_known() {
    let (said, _) = run_off(problem(
        "409 Conflict",
        "signing-refused",
        "the DS record is there",
    ));
    let said = said.unwrap_err();
    assert!(said.starts_with("nothing changed: "), "{said}");
    assert!(said.contains("the DS record is there"), "{said}");
    for answer in [
        String::new(),
        problem("409 Conflict", "outcome-unknown", "why"),
        problem("409 Conflict", "unfinished", "why"),
        problem("500 Internal Server Error", "storage", "why"),
        done(json!({})),
    ] {
        let (said, sent) = run_off(answer);
        let said = said.unwrap_err();
        assert!(said.contains("not known if the signing is off"), "{said}");
        assert!(said.contains("tadoru zone signing show a-test"), "{said}");
        assert!(!said.contains("nothing changed"), "{said}");
        assert_eq!(sent.len(), 1, "{sent:?}");
    }
}

/// Only the running server can end a signing, so with none the command says to start it.
/// Break: the command writes the file of a stopped server, or says nothing about the start.
#[test]
fn signing_off_needs_the_running_server() {
    let dir = tempfile::tempdir().unwrap();
    let said = super::super::off(&fake_roots(dir.path()), "a-test").unwrap_err();
    assert!(said.contains("Start the server"), "{said}");
}

/// A listener that answers each request of a connection in turn. Its drop ends the thread and the
/// listener.
struct Kept {
    /// Each request with the number of its connection.
    seen: Arc<Mutex<Vec<(usize, String)>>>,
    socket: PathBuf,
    is_over: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Deref for Kept {
    type Target = Mutex<Vec<(usize, String)>>;

    fn deref(&self) -> &Self::Target {
        &self.seen
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        self.is_over.store(true, Ordering::SeqCst);
        // Wake the `accept`. Each connection of the client is closed by now.
        drop(UnixStream::connect(&self.socket));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A [`Kept`] listener that gives each request what `answer` gives. `None` closes the connection with no
/// answer.
fn kept_server(dir: &Path, answer: impl Fn(&str) -> Option<String> + Send + 'static) -> Kept {
    let socket = dir.join(crate::socket::SOCKET);
    let listener = UnixListener::bind(&socket).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let is_over = Arc::new(AtomicBool::new(false));
    let (kept, over) = (Arc::clone(&seen), Arc::clone(&is_over));
    let thread = std::thread::spawn(move || {
        for (at, stream) in listener.incoming().enumerate() {
            let Ok(mut stream) = stream else { return };
            if over.load(Ordering::SeqCst) {
                return;
            }
            while let Some(request) = one_request(&mut stream) {
                kept.lock().unwrap().push((at + 1, request.clone()));
                let Some(answer) = answer(&request) else {
                    break;
                };
                let is_last = answer.contains("Connection: close");
                if stream.write_all(answer.as_bytes()).is_err() || is_last {
                    break;
                }
            }
        }
    });
    Kept {
        seen,
        socket,
        is_over,
        thread: Some(thread),
    }
}

/// One request of `stream`, with its body, or `None` at its end.
fn one_request(stream: &mut UnixStream) -> Option<String> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = stream.read(&mut chunk).ok().filter(|read| *read > 0)?;
        bytes.extend_from_slice(&chunk[..read]);
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            continue;
        };
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length: "));
        if body.len() >= length.map_or(0, |length| length.parse().unwrap()) {
            return Some(text);
        }
    }
}

/// An answer that leaves the connection open.
fn keeps(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn kept_problem(status: &str, kind: &str) -> String {
    let body = json!({"type": format!("/problems/{kind}"), "title": "t", "detail": "the reason"});
    keeps(status, &body.to_string())
}

/// The process of this test holds the lock of the state root, or no process does.
fn holds_the_lock(is_held: bool) {
    let own = rustix::process::getpid().as_raw_nonzero().get();
    LOCK_PID.with(|holder| holder.set(Some(is_held.then_some(own))));
}

/// What an import of `MARKER-k3y` gives against the server of `dir`. `at_key` runs where the key is read.
fn brings(dir: &Path, at_key: impl FnOnce()) -> Result<String, String> {
    std::fs::create_dir_all(dir.join("state")).unwrap();
    let roots = fake_roots(dir);
    let key = || {
        at_key();
        Ok(Zeroizing::new(b"MARKER-k3y".to_vec()))
    };
    import(
        &mut || server_of_root(&roots).map_err(|stop| stop.text),
        &ZoneId::new("a-test").unwrap(),
        None,
        key,
        QUICK,
        &mut |_| {},
    )
}

fn is_post(request: &str) -> bool {
    request.starts_with("POST ")
}

fn shown_answer() -> String {
    let shown = json!({"zone": "a-test", "name": "a.test.", "state": "static", "keys": [], "ds": [],
                       "warnings": []});
    keeps("200 OK", &shown.to_string())
}

/// A process that answers on the socket and holds no lock of the state root gets no request, and the key is
/// not read. Break: the key goes to the process that answers at the path.
#[test]
fn another_listener_at_the_path_gets_no_octet_of_the_key() {
    let dir = tempfile::tempdir().unwrap();
    holds_the_lock(false);
    let seen = kept_server(dir.path(), |_| Some(shown_answer()));
    let said = brings(dir.path(), || panic!("the key was read")).unwrap_err();
    assert!(said.contains("Nothing was read from the key"), "{said}");
    assert!(seen.lock().unwrap().is_empty());
}

/// The server closed the connection that was judged. The next one is judged again, and a process that holds
/// no lock by then gets no octet of the key. Break: a new connection is not judged.
#[test]
fn a_new_connection_is_judged_again() {
    let dir = tempfile::tempdir().unwrap();
    holds_the_lock(true);
    let seen = kept_server(dir.path(), |_| {
        let shown = shown_answer();
        Some(shown.replacen("\r\n", "\r\nConnection: close\r\n", 1))
    });
    let said = brings(dir.path(), || holds_the_lock(false)).unwrap_err();
    assert!(said.contains("does not hold the state root"), "{said}");
    let seen = seen.lock().unwrap();
    assert!(!seen.iter().any(|(_, one)| is_post(one)), "{seen:?}");
}

/// The key goes over the connection that was judged. After a lost answer the same command goes again, also
/// past the `429` of the try of this run that still holds the place, and the answer is told as the result of
/// the command. Breaks: each try has a key of its own. A `429` after a lost answer ends the run.
#[test]
fn a_lost_answer_of_an_import_sends_the_same_command() {
    let dir = tempfile::tempdir().unwrap();
    holds_the_lock(true);
    let posts = AtomicUsize::new(0);
    let seen = kept_server(dir.path(), move |request| {
        if !is_post(request) {
            return Some(shown_answer());
        }
        match posts.fetch_add(1, Ordering::SeqCst) {
            0 => None,
            1 => Some(kept_problem("429 Too Many Requests", "busy")),
            _ => {
                let made = json!({"key": {"outcome": "made", "tag": 7, "algorithm": "ed25519"}});
                Some(keeps("200 OK", &made.to_string()))
            }
        }
    });
    let said = brings(dir.path(), || {}).unwrap();
    assert!(said.contains("the key 7 is in its place"), "{said}");
    assert!(said.contains("not the state of now"), "{said}");
    let seen = seen.lock().unwrap();
    let posts: Vec<_> = seen.iter().filter(|(_, one)| is_post(one)).collect();
    let [first, second, third] = posts.as_slice() else {
        panic!("{seen:?}");
    };
    assert_eq!(
        (seen[0].0, first.0, second.0, third.0),
        (1, 1, 2, 3),
        "{seen:?}"
    );
    assert!(key_of(&first.1).is_some());
    assert_eq!(key_of(&first.1), key_of(&second.1));
    assert_eq!(key_of(&first.1), key_of(&third.1));
    assert!(third.1.ends_with("MARKER-k3y"), "{}", third.1);
}

/// Each outcome and refusal of an import has its words. A key that did not come is not called unknown, and
/// nothing says that nothing changed where that is not known.
/// Breaks: `not_in_place` has the words of `not_known`. A `429` of the first try is sent again.
#[test]
fn each_answer_of_an_import_has_its_words() {
    let of = |answer: String| {
        let dir = tempfile::tempdir().unwrap();
        holds_the_lock(true);
        let seen = kept_server(dir.path(), move |request| {
            Some(match is_post(request) {
                true => answer.clone(),
                false => shown_answer(),
            })
        });
        let said = brings(dir.path(), || {});
        let posts = seen.lock().unwrap();
        (said, posts.iter().filter(|(_, one)| is_post(one)).count())
    };
    let done = |outcome: &str| {
        let body = json!({"key": {"outcome": outcome}, "problem": "the key did not come: why"});
        of(keeps("200 OK", &body.to_string())).0.unwrap_err()
    };
    for outcome in ["not_in_place", "not_known", "a_later_word"] {
        let said = done(outcome);
        assert!(said.contains("the key did not come: why"), "{said}");
        assert!(said.contains("zone signing show a-test"), "{said}");
        assert!(said.to_lowercase().contains("keep your key file"), "{said}");
        assert_eq!(
            said.contains("It is not known"),
            outcome != "not_in_place",
            "{said}"
        );
        assert!(!said.contains("nothing changed"), "{said}");
    }
    for (status, kind, is_known) in [
        ("409 Conflict", "signing-refused", true),
        ("429 Too Many Requests", "busy", true),
        ("409 Conflict", "already-refused", false),
        ("500 Internal Server Error", "storage", false),
    ] {
        let (said, posts) = of(kept_problem(status, kind));
        let said = said.unwrap_err();
        assert_eq!(posts, 1, "{kind}");
        assert_eq!(
            said.starts_with("nothing changed: "),
            is_known,
            "{kind}: {said}"
        );
        assert_eq!(
            said.contains("It is not known"),
            !is_known,
            "{kind}: {said}"
        );
    }
}

/// A `503` that wrote nothing leaves no doubt, so a `429` after it ends the run with "nothing changed". A
/// doubt of an earlier try stays past it.
/// Breaks: each `503` is a doubt. A `503` that wrote nothing ends the doubt of an earlier try.
#[test]
fn an_answer_out_of_time_leaves_no_doubt() {
    let run = |is_lost_first: bool| {
        let dir = tempfile::tempdir().unwrap();
        holds_the_lock(true);
        let posts = AtomicUsize::new(0);
        let skips = usize::from(!is_lost_first);
        let seen = kept_server(dir.path(), move |request| {
            if !is_post(request) {
                return Some(shown_answer());
            }
            match posts.fetch_add(1, Ordering::SeqCst) + skips {
                0 => None,
                1 => Some(kept_problem("503 Service Unavailable", "out-of-time")),
                2 => Some(kept_problem("429 Too Many Requests", "busy")),
                _ => Some(kept_problem("409 Conflict", "signing-refused")),
            }
        });
        let said = brings(dir.path(), || {}).unwrap_err();
        let posts = seen.lock().unwrap();
        (said, posts.iter().filter(|(_, one)| is_post(one)).count())
    };
    let (said, posts) = run(false);
    assert!(said.starts_with("nothing changed: "), "{said}");
    assert_eq!(posts, 2);
    let (said, posts) = run(true);
    assert!(said.contains("It is not known"), "{said}");
    assert_eq!(posts, 4);
}
