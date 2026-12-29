//! Tests of `tadoru zone signing rollover`: what goes over the socket, what a person sees before it, and how
//! `zone signing show` prints a change of a key.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Parser as _;
use utoipa::OpenApi as _;

use super::*;
use crate::cli::tests::{fake_roots, fake_server_of, http, key_of, problem};
use crate::cli::zone_command::ZoneCommand;
use crate::cli::zone_command::zone_signing::{ZoneSigningCommand, lines, show};

const QUICK: Waits = Waits {
    floor: Duration::ZERO,
    cap: Duration::from_secs(1),
};
const SEEN: &str = "0123456789abcdef0123456789abcdef";
const MARK: &str = "fedcba9876543210fedcba9876543210";
const WORDS: &str = "You say that the parent is right.";

/// The command of `line`, as the command line of this build reads it.
fn parsed(line: &str) -> Result<ZoneRolloverCommand, clap::Error> {
    let line = format!("tadoru zone signing rollover {line}");
    match crate::Args::try_parse_from(line.split(' '))?.command {
        Some(crate::Command::Zone {
            what:
                ZoneCommand::Signing {
                    what: ZoneSigningCommand::Rollover { what },
                },
        }) => Ok(what),
        other => panic!("{line}: {other:?}"),
    }
}

/// `base` with the fields of `more`.
fn with(mut base: Value, more: Value) -> Value {
    let more = more.as_object().unwrap().clone();
    base.as_object_mut().unwrap().extend(more);
    base
}

/// The read of a zone, with `more` in it.
fn zone(more: Value) -> Value {
    let base = json!({"zone": "a-test", "name": "a.test.", "state": "signed", "keys": [], "ds": [],
                      "warnings": []});
    with(base, more)
}

/// A change of a key with the choice made, and with `more` in it.
fn rolls(more: Value) -> Value {
    let base = json!({"seen": SEEN, "role": "csk", "stage": "doubled", "goal": "finish", "can": [],
                      "look": "now", "failing": false});
    with(base, more)
}

/// The read of a zone whose change asks for a word about a server and one about the parent.
fn facts() -> Value {
    let of_server =
        json!({"fact": "server_is_current", "server": "192.0.2.53:53", "words": "The server."});
    let of_parent =
        json!({"fact": "parent_names_staying_key", "names_servers": true, "words": WORDS});
    let later = json!({"fact": "a_later_one", "words": "x"});
    zone(json!({"rollover": rolls(json!({"facts": [later, of_server, of_parent]}))}))
}

#[derive(Clone, Default)]
struct Written(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Written {
    fn write(&mut self, octets: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(octets)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Written {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

/// What a run gave: its end, the changes that it sent, its notes, and what it printed and asked.
struct Ran {
    said: Result<String, String>,
    sent: Vec<String>,
    notes: Vec<String>,
    printed: String,
    asked: String,
}

impl Ran {
    fn body(&self, at: usize) -> Value {
        serde_json::from_str(self.sent[at].split("\r\n\r\n").nth(1).unwrap()).unwrap()
    }
}

/// Run `line` against a server that shows `shown` and gives `answers` in turn, the last one again past the end.
/// `typed` is the line of the terminal, with no terminal for `None`.
fn ran(line: &str, shown: Value, answers: Vec<String>, typed: Option<&'static str>) -> Ran {
    let dir = tempfile::tempdir().unwrap();
    let posts = AtomicUsize::new(0);
    let seen = fake_server_of(dir.path(), move |request| {
        match request.starts_with("POST ") {
            true => {
                let at = posts.fetch_add(1, Ordering::SeqCst);
                answers[at.min(answers.len() - 1)].clone()
            }
            false => http("200 OK", "", &shown.to_string()),
        }
    });
    let (plan, question, mut notes) = (Written::default(), Written::default(), Vec::new());
    let input = || Input {
        terminal: typed.is_some(),
        lines: Box::new(std::io::Cursor::new(typed.unwrap_or_default())),
        plan: Box::new(plan.clone()),
        question: Box::new(question.clone()),
    };
    let what = parsed(line).unwrap();
    let said = asked(&fake_roots(dir.path()), what, QUICK, input, &mut |note| {
        notes.push(note.to_owned());
    });
    let seen = seen.lock().unwrap();
    let sent = seen.iter().filter(|one| one.starts_with("POST "));
    Ran {
        said,
        sent: sent.cloned().collect(),
        notes,
        printed: plan.text(),
        asked: question.text(),
    }
}

fn done(body: Value) -> String {
    http("200 OK", "", &body.to_string())
}

/// A start with no terminal and an empty input starts the change of each role: it reads the mark of the key file
/// by itself, asks nothing, and ends well. The record of the answer waits, whatever its state is called.
/// Breaks: the start asks for the name as a statement does. The mark is not the one of the read.
#[test]
fn a_start_asks_nothing() {
    for role in ["ksk", "csk", "zsk"] {
        let mut answer =
            json!({"tag": 4711, "algorithm": "ed25519", "serial": 9, "words": "Wait."});
        if role != "zsk" {
            answer["ds"] = json!({"record": "4711 15 2 AB", "state": "add_now"});
        }
        let (line, shown) = (
            format!("start a-test --role {role}"),
            zone(json!({"key_file": MARK})),
        );
        let ran = ran(&line, shown, vec![done(answer)], None);
        let said = ran.said.as_deref().unwrap();
        assert_eq!((&*ran.printed, &*ran.asked), ("", ""), "{role}");
        assert_eq!(ran.body(0), json!({"role": role, "key_file": MARK}));
        let route = "POST http://localhost/api/zones/a-test/signing/rollover ";
        assert!(ran.sent[0].starts_with(route), "{}", ran.sent[0]);
        let record = "\nDS record of the new key, state wait:\n  a.test. IN DS 4711 15 2 AB";
        assert_eq!(said.contains(record), role != "zsk", "{said}");
        assert!(said.contains("4711, ed25519"), "{said}");
        assert!(said.ends_with("Wait."), "{said}");
    }
}

/// A start whose first version did not come is no success for a script, and its words say so.
/// Break: the problem of the answer is not read.
#[test]
fn a_start_with_a_problem_is_no_success() {
    let answer = json!({"tag": 7, "algorithm": "ed25519", "words": "Wait.",
                        "problem": "The disk is full."});
    let shown = zone(json!({"key_file": MARK}));
    let ran = ran("start a-test --role csk", shown, vec![done(answer)], None);
    let said = ran.said.unwrap_err();
    for part in ["The disk is full.", "no success", "The new key is 7"] {
        assert!(said.contains(part), "{said}");
    }
}

/// No start is sent where a key changes already, and where no key file reads.
/// Break: the start goes with no mark.
#[test]
fn a_start_needs_a_zone_at_rest() {
    let runs = zone(json!({"rollover": rolls(json!({}))}));
    for (shown, why) in [(runs, "changes already"), (zone(json!({})), "no key file")] {
        let ran = ran("start a-test --role csk", shown, vec![String::new()], None);
        let said = ran.said.unwrap_err();
        assert!(said.starts_with("nothing was changed"), "{said}");
        assert!(said.contains(why), "{said}");
        assert!(ran.sent.is_empty());
    }
}

/// A lost answer, a change that is not at its end and an outcome that did not read send the same request with the
/// same key, and the end of the run is the last answer. A new run has another key.
/// Breaks: each try has a key of its own. An outcome that did not read ends the run.
#[test]
fn an_open_end_sends_the_same_request() {
    let shown = zone(json!({"rollover": rolls(json!({}))}));
    let error = "500 Internal Server Error";
    let answers = || {
        vec![
            String::new(),
            problem("409 Conflict", "not-settled", "it goes on"),
            problem(error, "outcome-unread", "send it again"),
            done(json!({"said": "The new key stays."})),
        ]
    };
    let first = ran("finish a-test", shown.clone(), answers(), None);
    let said = first.said.as_deref().unwrap();
    assert!(
        said.starts_with("zone a-test: The new key stays.\n"),
        "{said}"
    );
    let keys: Vec<_> = first.sent.iter().map(|one| key_of(one)).collect();
    assert_eq!(keys.len(), 4);
    assert!(keys[0].is_some(), "{keys:?}");
    assert!(keys.iter().all(|key| *key == keys[0]), "{keys:?}");
    assert!((0..4).all(|at| first.body(at) == first.body(0)));
    let second = ran("finish a-test", shown, answers(), None);
    assert_ne!(key_of(&second.sent[0]), keys[0]);
}

/// A refusal says that nothing changed only where no try can have landed.
/// After an open try, the words of the server do not show, because they are about the last try alone.
/// Breaks: a refusal after a lost answer says that nothing changed. A change that failed says so too. The words of
/// the last try show.
#[test]
fn a_refusal_says_what_is_known() {
    let conflict = |kind: &str| problem("409 Conflict", kind, "the detail");
    let error = problem("500 Internal Server Error", "storage", "no disk");
    let busy = problem("503 Service Unavailable", "busy", "later");
    let unread = problem("500 Internal Server Error", "outcome-unread", "the detail");
    let cases = [
        (vec![conflict("signing-changed")], true),
        (vec![String::new(), conflict("signing-changed")], false),
        (vec![conflict("already-refused")], false),
        (vec![conflict("signing-unknown")], false),
        (vec![conflict("outcome-unknown")], false),
        (vec![unread], false),
        (vec![String::new(), busy.clone()], false),
        (vec![error], false),
        (vec![busy], true),
        (vec![String::new()], false),
    ];
    for (answers, nothing_changed) in cases {
        let shown = zone(json!({"rollover": rolls(json!({}))}));
        let ran = ran("cancel a-test", shown, answers.clone(), None);
        let said = ran.said.unwrap_err();
        let (nothing, open) = (
            said.starts_with("nothing was changed"),
            said.contains("it is not known"),
        );
        assert_eq!(
            (nothing, open),
            (nothing_changed, !nothing_changed),
            "{answers:?}: {said}"
        );
        let has_words = said.contains("the detail");
        let is_own = answers.len() == 1 && answers[0].starts_with("HTTP/1.1 409");
        assert_eq!(has_words, is_own, "{answers:?}: {said}");
        // The server keeps this one, so each try gets it, and only the log can say more.
        let is_kept = answers[0].contains("/problems/storage");
        assert_eq!(
            said.contains("The log of the server says why"),
            is_kept,
            "{said}"
        );
        assert_eq!(
            said.contains("tadoru zone signing show a-test"),
            open,
            "{said}"
        );
    }
}

/// A choice sends the mark of the step. With `--again` it first says what that costs.
/// Breaks: the two choices change places. `again` goes with each choice.
#[test]
fn a_choice_sends_the_step_that_was_read() {
    for word in ["finish", "cancel"] {
        for (option, again) in [("", false), (" --again", true)] {
            let shown = zone(json!({"rollover": rolls(json!({}))}));
            let kept = vec![done(json!({"said": "Kept."}))];
            let ran = ran(&format!("{word} a-test{option}"), shown, kept, None);
            assert!(ran.said.is_ok(), "{:?}", ran.said);
            let route = format!("/api/zones/a-test/signing/rollover/{word} ");
            assert!(ran.sent[0].contains(&route), "{}", ran.sent[0]);
            assert_eq!(ran.body(0), json!({"seen": SEEN, "again": again}));
            assert_eq!(ran.notes.len(), usize::from(again), "{:?}", ran.notes);
        }
    }
}

/// No word is sent where no key changes, or where the server cannot read the step.
/// Break: a request goes with no mark.
#[test]
fn a_word_needs_a_step() {
    let mut unread = rolls(json!({}));
    unread.as_object_mut().unwrap().remove("seen");
    for shown in [zone(json!({})), zone(json!({"rollover": unread}))] {
        for line in ["finish a-test", "cancel a-test", "confirm a-test --parent"] {
            let ran = ran(line, shown.clone(), vec![String::new()], Some("a.test\n"));
            let said = ran.said.unwrap_err();
            assert!(said.starts_with("nothing was changed"), "{line}: {said}");
            assert!(ran.sent.is_empty() && ran.asked.is_empty(), "{line}");
        }
    }
}

/// A statement prints the words of the server before it asks for the name, and sends the fact as the read gives
/// it, with the name as it was typed.
/// Breaks: the words come after the question. `names_servers` is left out. The first fact is always sent.
#[test]
fn a_statement_shows_its_words_first() {
    let kept = || vec![done(json!({"said": "Kept."}))];
    let parent = ran("confirm a-test --parent", facts(), kept(), Some("A.test\n"));
    assert!(parent.said.is_ok(), "{:?}", parent.said);
    assert!(parent.printed.contains(WORDS), "{}", parent.printed);
    assert!(parent.asked.contains("a.test."), "{}", parent.asked);
    assert_eq!(
        parent.body(0),
        json!({"seen": SEEN, "fact": "parent_names_staying_key", "names_servers": true,
               "confirm": "A.test"})
    );
    let line = "confirm a-test --server 192.0.2.53:53 --confirm a.test";
    let server = ran(line, facts(), kept(), None);
    assert!(server.said.is_ok(), "{:?}", server.said);
    assert!(server.printed.contains("The server."), "{}", server.printed);
    assert!(server.asked.is_empty(), "{}", server.asked);
    assert_eq!(
        server.body(0),
        json!({"seen": SEEN, "fact": "server_is_current", "server": "192.0.2.53:53",
               "confirm": "a.test"})
    );
    // With no terminal the words are there and nothing is sent, so they came first.
    let refused = ran("confirm a-test --parent", facts(), kept(), None);
    assert!(refused.printed.contains(WORDS), "{}", refused.printed);
    assert!(refused.sent.is_empty());
}

/// Nothing is sent with a wrong name, with no name, with no terminal, and for a fact that the server does not ask
/// for. The last one asks no question.
/// Breaks: the name is not compared. A fact about another server is sent.
#[test]
fn a_statement_with_no_name_or_no_question_is_not_sent() {
    for (line, typed) in [
        ("confirm a-test --parent", Some("b.test\n")),
        ("confirm a-test --parent", Some("\n")),
        ("confirm a-test --parent", None),
        ("confirm a-test --parent --confirm b.test", Some("a.test\n")),
    ] {
        let ran = ran(line, facts(), vec![String::new()], typed);
        let said = ran.said.unwrap_err();
        assert!(said.starts_with("nothing was changed"), "{line}: {said}");
        assert!(ran.sent.is_empty(), "{line}, {typed:?}");
    }
    let other = "confirm a-test --server 192.0.2.54:53";
    let none = zone(json!({"rollover": rolls(json!({"look": "none"}))}));
    for (line, shown, why) in [
        (other, facts(), "The last look did not leave that open"),
        ("confirm a-test --parent", none, "There is no look of now"),
    ] {
        let ran = ran(line, shown, vec![String::new()], Some("a.test\n"));
        let said = ran.said.unwrap_err();
        assert!(said.contains(why), "{said}");
        assert!(ran.sent.is_empty() && ran.asked.is_empty() && ran.printed.is_empty());
    }
}

/// A statement takes one fact and no more, and a start needs its role. Break: with none it speaks of the parent.
#[test]
fn the_command_line_takes_one_fact() {
    for wrong in [
        "start a-test",
        "start a-test --role key",
        "confirm a-test",
        "confirm a-test --parent --server 192.0.2.53:53",
        "confirm a-test --server 192.0.2.53",
    ] {
        assert!(parsed(wrong).is_err(), "{wrong}");
    }
    assert!(parsed("confirm a-test --server [2001:db8::53]:53").is_ok());
}

/// With no server, each command changes nothing and says who can do it.
/// Break: the command opens the state root.
#[test]
fn a_stopped_server_changes_no_key() {
    let dir = tempfile::tempdir().unwrap();
    for line in [
        "start a-test --role csk",
        "finish a-test",
        "cancel a-test",
        "confirm a-test --parent",
    ] {
        let (roots, what) = (fake_roots(dir.path()), parsed(line).unwrap());
        let input = || panic!("{line} asks");
        let said = asked(&roots, what, QUICK, input, &mut |_| {}).unwrap_err();
        assert!(said.contains("nothing was changed"), "{said}");
        assert!(said.contains("Start the server"), "{said}");
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

/// The lines that `show` prints for the change `more` of a CSK, joined.
fn shown_lines(more: Value) -> String {
    let key = |tag: u16, state: &str| {
        json!({"tag": tag, "algorithm": "ed25519", "role": "csk", "state": state,
               "dnskey": "257 3 15 KEY"})
    };
    let keys = json!([key(60485, "active"), key(4711, "incoming")]);
    let answer = zone(json!({"keys": keys, "rollover": rolls(more)}));
    lines(&answer).unwrap().join("\n")
}

fn edits(more: Value) -> Value {
    let base = json!({"parent_seen": true, "look_at_set": false, "steps": [
        {"action": "add", "records": ["4711 15 2 BB"]},
        {"action": "withdraw", "records": ["60485 15 2 AA", "60485 15 4 AC"],
         "only_after": "4711 15 2 BB"},
    ]});
    json!({"parent_edits": with(base, more)})
}

/// The steps at the parent keep their order, and a step that takes a record out has its condition before the
/// records. A step that this build does not know ends the list.
/// Breaks: the steps are sorted. The condition is left out. The steps after an unknown one print.
#[test]
fn the_steps_at_the_parent_keep_their_order() {
    let said = shown_lines(edits(json!({})));
    let steps = "    1. add this DS record:\n       a.test. IN DS 4711 15 2 BB\n    2. wait until each \
                 server of the parent zone shows the DS record `4711 15 2 BB`. Then take out in one \
                 change:\n       a.test. IN DS 60485 15 2 AA\n       a.test. IN DS 60485 15 4 AC";
    assert!(said.contains(steps), "{said}");
    let unseen = "no server of the parent zone answered";
    assert!(!said.contains(unseen), "{said}");
    let again = "Read this list again right before you change the parent:\n    1. ";
    assert!(said.contains(again), "{said}");

    let later = json!({"parent_seen": false, "steps": [
        {"action": "swap", "records": ["1 15 2 CC"]},
        {"action": "add", "records": ["2 15 2 DD"]},
    ]});
    let said = shown_lines(edits(later));
    assert!(said.contains(unseen), "{said}");
    assert!(
        said.contains("1. this build does not know this step"),
        "{said}"
    );
    assert!(!said.contains("CC") && !said.contains("DD"), "{said}");
}

/// Where the look did not judge each set of the parent, no record to take out prints: the person looks at the set.
/// A digest type that the server cannot compute is one step more.
/// Breaks: the records print as in the other case. The key that goes is the one that stays.
#[test]
fn a_set_that_was_not_judged_is_done_by_hand() {
    let said = shown_lines(edits(json!({"look_at_set": true})));
    for part in [
        "1. add this DS record:",
        "Take nothing out before each server shows this record:\n       a.test. IN DS 4711 15 2 BB\n",
        "take out each record of the key 60485, which goes",
        "Leave that record itself there",
    ] {
        assert!(said.contains(part), "{part}\n{said}");
    }
    assert!(!said.contains("15 2 AA"), "{said}");
    assert!(!said.contains("15 4 AC"), "{said}");

    let said = shown_lines(edits(json!({"look_at_types": "4711 15 2 BB"})));
    assert!(said.contains("    3. look at the DS records"), "{said}");
}

/// The state of a change prints with its choice, its waits, who did not confirm and what a person can say.
/// Breaks: a wait that stands still counts. A stated fact still offers its command. A count is left out.
#[test]
fn the_text_says_how_far_a_change_is() {
    let wait = |kind: &str, running: bool, over: bool| {
        json!({"kind": kind, "proved_seconds": 180_000, "needed_seconds": 604_800, "running": running,
               "over": over})
    };
    let said = shown_lines(json!({
        "goal": "cancel", "goal_since": 1_792_397_560, "next": "waits", "failing": true,
        "waits": [wait("dnskey", false, true), wait("ds", true, false), wait("later", false, false)],
        "missing": [{"of": "parent", "reason": "server_list"},
                    {"of": "zone", "reason": "silent", "origin": "ns", "server": "192.0.2.53:53"},
                    {"of": "parent", "reason": "names_leaving", "server": "192.0.2.1:53"}],
        "hidden": 2, "more": 3,
        "facts": [{"fact": "server_is_current", "server": "192.0.2.53:53", "words": "x"},
                  {"fact": "parent_names_staying_key", "names_servers": false, "words": "x",
                   "stated_at": 1_792_397_560},
                  {"fact": "later_fact", "words": "never print"}],
        "looked_at": 1_792_397_560,
    }));
    let times = "2 days and 2 hours of 7 days and 0 hours are over, and the time";
    for part in [
        "change of the CSK: the old key and the new key both sign",
        "choice: the old key stays, since 2026-10-19 08:12:40 UTC",
        "next: wait, and change nothing at the parent zone",
        "its last tries failed",
        "(dnskey): over",
        &format!("(ds): {times} counts"),
        &format!("later: {times} stands still"),
        "    the servers of the parent zone: the server does not know each name server",
        "    192.0.2.53:53, named by an NS record of the zone: no answer (silent)",
        "    192.0.2.1:53, of the servers of the parent zone: a DS record of the key that goes",
        "    2 more did not confirm. Their addresses are left out",
        "    3 more did not confirm than",
        "`tadoru zone signing rollover confirm a-test --server 192.0.2.53:53`",
        "a person said at 2026-10-19 08:12:40 UTC that the parent zone",
        "the last look at this step ended at 2026-10-19 08:12:40 UTC",
    ] {
        assert!(said.contains(part), "{part}\n{said}");
    }
    assert!(!said.contains("--parent"), "{said}");
    assert!(!said.contains("never print"), "{said}");
}

/// With no choice the text names both commands, and with no look of now it says to change nothing at the parent.
/// A word for the look that this build does not know is as none.
/// Breaks: an unknown word is as a look of now. The steps print with it.
#[test]
fn the_text_asks_for_what_is_missing() {
    let said = shown_lines(json!({"goal": null, "next": "goal", "look": "later"}));
    for part in [
        "nobody chose which key stays",
        "rollover finish a-test` keeps the new key",
        "rollover cancel a-test` keeps the old one",
        "There is no look of now at this step",
        "Change nothing at the parent zone",
    ] {
        assert!(said.contains(part), "{part}\n{said}");
    }
    let said = shown_lines(json!({"look": "stopped"}));
    assert!(
        said.contains("no look comes before the next start"),
        "{said}"
    );
    assert!(!shown_lines(json!({})).contains("Change nothing"));
    // Nobody acts on what comes with no look of now.
    let facts = json!([{"fact": "parent_names_staying_key", "names_servers": true, "words": "x"}]);
    let more = with(edits(json!({})), json!({"look": "later", "facts": facts}));
    let said = shown_lines(more);
    assert!(!said.contains("to do at the parent"), "{said}");
    assert!(!said.contains("rollover confirm"), "{said}");
}

/// Each code that the API document of this build has for a change gets words, so no person reads a bare code.
/// Break: the words of one code are left out.
#[test]
fn each_code_of_the_api_has_words() {
    let document = serde_json::to_value(api::routes::ApiDoc::openapi()).unwrap();
    let codes = |schema: &str| -> Vec<String> {
        let codes = &document["components"]["schemas"][schema]["enum"];
        let codes = codes.as_array().unwrap().iter();
        codes.map(|code| code.as_str().unwrap().into()).collect()
    };
    let none_bare = |more: Value, bare: String| {
        let said = shown_lines(more);
        assert!(!said.contains(&bare), "{bare}\n{said}");
    };
    for code in codes("RolloverStageCode") {
        none_bare(json!({"stage": code}), format!("of the CSK: {code}"));
    }
    for code in codes("RolloverNextCode") {
        none_bare(json!({"next": code}), format!("next: {code}"));
    }
    for code in codes("RolloverWaitCode") {
        let wait = json!({"kind": code, "proved_seconds": 0, "needed_seconds": 1, "running": true,
                          "over": false});
        none_bare(json!({"waits": [wait]}), format!("wait: {code}"));
    }
    for code in codes("RolloverMissingCode") {
        let missing = json!({"of": "zone", "reason": code});
        none_bare(
            json!({"missing": [missing]}),
            format!("servers of the zone: {code}"),
        );
    }
    for code in codes("RolloverGoalCode") {
        none_bare(json!({"goal": code}), format!("choice: {code}"));
    }
    for code in codes("RolloverFactCode") {
        let fact = json!({"fact": code, "server": "192.0.2.53:53", "words": "x"});
        let said = shown_lines(json!({"facts": [fact]}));
        assert!(
            said.contains("rollover confirm a-test --"),
            "{code}\n{said}"
        );
    }
    for code in codes("ParentActionCode") {
        let step = json!({"action": code, "records": ["1 15 2 AA"], "only_after": "2 15 2 BB"});
        let said = shown_lines(edits(json!({"steps": [step]})));
        assert!(said.contains("IN DS 1 15 2 AA"), "{code}\n{said}");
    }
}

/// While a key that the parent names changes, the text below the DS records sends the person to the lines of the
/// change. For a ZSK it stays as it was, because the parent zone does not name that key.
/// Break: the change of a ZSK counts as one of the parent.
#[test]
fn the_records_send_to_the_change() {
    let ds = json!([{"tag": 1, "record": "1 15 2 AB", "state": "wait",
                     "wait": {"reason": "key_change"}}]);
    let alone = "the lines on the change alone say what to do at the parent zone";
    let not_yet = "Do not add a DS record to the parent zone yet";
    for role in ["csk", "ksk", "zsk"] {
        let answer = zone(json!({"ds": ds, "rollover": rolls(json!({"role": role}))}));
        let said = lines(&answer).unwrap().join("\n");
        assert_eq!(said.contains(alone), role != "zsk", "{said}");
        assert_eq!(said.contains(not_yet), role == "zsk", "{said}");
    }
}

/// `show --json` has the steps at the parent under the names of the route, because a script reads them.
/// Break: the command gives another name to a field.
#[test]
fn the_json_has_the_steps_as_the_route_gives_them() {
    let dir = tempfile::tempdir().unwrap();
    let body = zone(json!({"rollover": rolls(edits(json!({})))}));
    let sent = body.to_string();
    fake_server_of(dir.path(), move |_| http("200 OK", "", &sent));
    let said = show(&fake_roots(dir.path()), "a-test", true).unwrap();
    let said: Value = serde_json::from_str(&said).unwrap();
    assert_eq!(said, body);
    assert_eq!(
        said["rollover"]["parent_edits"]["steps"][0]["action"],
        "add"
    );
}
