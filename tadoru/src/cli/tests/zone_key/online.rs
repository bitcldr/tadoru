use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::json;

use super::*;
use crate::cli::tests::{fake_running, fake_server_of, http, key_of, problem};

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
    }
}

fn shows(state: &str) -> String {
    let shown = json!({"zone": "a-test", "name": "a.test.", "state": state, "keys": [], "ds": [], "warnings": []});
    http("200 OK", "", &shown.to_string())
}

/// The result of a run against a server that answers each `PUT` in turn with `answers`, the last one again
/// past the end, and the requests that it got.
fn run(state: &'static str, answers: Vec<String>) -> (Result<String, String>, Vec<String>) {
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
    let done = on(&server, &id, asks(), QUICK, &mut |_| {});
    let seen = seen.lock().unwrap();
    let puts = seen.iter().filter(|one| one.starts_with("PUT "));
    (done, puts.cloned().collect())
}

fn done(body: Value) -> String {
    http("200 OK", "", &body.to_string())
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
