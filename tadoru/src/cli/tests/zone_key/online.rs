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
    let half = of("in_place_before", Some("not all of the change came: why")).unwrap();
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
        ("409 Conflict", "not-settled", false),
        ("409 Conflict", "already-refused", false),
        ("500 Internal Server Error", "storage", false),
    ] {
        let said = run("signed", vec![problem(status, kind, "the reason")]);
        let said = said.0.unwrap_err();
        assert!(said.contains("the reason"), "{kind}: {said}");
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
    let lost = run(
        "signed",
        vec![
            String::new(),
            problem("409 Conflict", "signing-refused", "why"),
        ],
    );
    assert!(lost.0.unwrap_err().contains("not known if the change came"));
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
