//! Tests of `tadoru zone signing override`: the forms that the server prints, and what goes over the
//! socket. The way with a held zone is in the tests of the whole server.

use std::sync::{Arc, Mutex};

use config::PrintedCommand;

use super::*;
use crate::cli::tests::{fake_roots, fake_server_of, http, problem};

const ASK: &str = "000102030405060708090a0b0c0d0e0f";

fn parsed(words: &[String]) -> Result<(String, Way, Option<String>), clap::Error> {
    use super::super::ZoneCommand;
    use super::super::zone_signing::ZoneSigningCommand;
    use clap::Parser as _;
    match crate::Args::try_parse_from(words)?.command {
        Some(crate::Command::Zone {
            what:
                ZoneCommand::Signing {
                    what: ZoneSigningCommand::Override { apex, way, confirm },
                },
        }) => Ok((apex, way, confirm)),
        other => panic!("{words:?}: {other:?}"),
    }
}

/// The words that a shell makes of `line`.
fn words(line: &str) -> Vec<String> {
    let script = format!("set -- {line}; printf '%s\\n' \"$@\"");
    let output = std::process::Command::new("sh")
        .args(["-c", &script])
        .output();
    let output = String::from_utf8(output.unwrap().stdout).unwrap();
    output.lines().map(str::to_owned).collect()
}

/// Each form that a text of the server prints runs as it is, and names the same apex.
/// Break: an option of the command has another name than the printed one.
#[test]
fn each_printed_form_parses() {
    for apex in [
        "example.org.",
        "-dash.example.",
        "it\\'s.example.",
        "a\\032b.example.",
        "\\$x.example.",
    ] {
        for (printed, way) in [
            (PrintedCommand::Serve { apex }, OverrideWay::Serve),
            (PrintedCommand::Leave { apex }, OverrideWay::Leave),
        ] {
            let line = printed.to_string();
            let (own, taken, _) =
                parsed(&words(&line)).unwrap_or_else(|error| panic!("{line}: {error}"));
            assert_eq!(name(&own), name(apex), "{line}");
            assert_eq!(taken.of(), way, "{line}");
        }
    }
}

/// The command takes one way and no more. Break: with no way it serves.
#[test]
fn one_way_is_taken() {
    let with = |options: &str| {
        parsed(&words(&format!(
            "tadoru zone signing override a.test {options}"
        )))
    };
    let (_, way, confirm) = with("--delete-zone --confirm a.test").unwrap();
    assert_eq!(
        (way.of(), confirm.as_deref()),
        (OverrideWay::Delete, Some("a.test"))
    );
    for wrong in [
        "",
        "--confirm a.test",
        "--serve --leave",
        "--leave --delete-zone",
    ] {
        assert!(with(wrong).is_err(), "{wrong}");
    }
}

const SERVE: Way = Way {
    serve: true,
    leave: false,
    delete_zone: false,
};
const LEAVE: Way = Way {
    serve: false,
    leave: true,
    delete_zone: false,
};

fn preview() -> String {
    let body = serde_json::json!({
        "apex": "a.test.",
        "lines": ["a.test. is held"],
        "ways": [
            {"action": "serve", "ask": ASK, "words": "The risk."},
            {"action": "leave", "reason": "not here"},
        ],
    });
    http("200 OK", "", &body.to_string())
}

fn done() -> String {
    http("200 OK", "", r#"{"answer": "the hold ended"}"#)
}

/// What the command says, what it prints and asks, and the bodies of the requests that take a way.
type Said = (Result<String, String>, String, String, Vec<Value>);

/// Run the command against a server that gives `answers` to the requests that take a way.
fn against(answers: &[String], way: Way, typed: Option<&str>, line: Option<&'static str>) -> Said {
    printing(Written::default(), answers, way, typed, line)
}

/// What the command wrote, and the step of a write that fails.
#[derive(Clone, Default)]
struct Written {
    octets: Arc<Mutex<Vec<u8>>>,
    fails_at: Option<&'static str>,
}

impl Written {
    fn step(&self, name: &str) -> std::io::Result<()> {
        match self.fails_at == Some(name) {
            true => Err(std::io::ErrorKind::BrokenPipe.into()),
            false => Ok(()),
        }
    }
}

impl std::io::Write for Written {
    fn write(&mut self, octets: &[u8]) -> std::io::Result<usize> {
        self.step("write")?;
        self.octets.lock().unwrap().write(octets)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.step("flush")
    }
}

/// [`against`], where the preview goes to `plan`.
fn printing(
    plan: Written,
    answers: &[String],
    way: Way,
    typed: Option<&str>,
    line: Option<&'static str>,
) -> Said {
    let dir = tempfile::tempdir().unwrap();
    let answers = Vec::from(answers);
    let answers = Mutex::new(answers.into_iter());
    let seen = fake_server_of(dir.path(), move |request| {
        match request.contains(&format!("{} HTTP/", api::signing_override::PATH)) {
            true => answers.lock().unwrap().next().unwrap_or_default(),
            false => preview(),
        }
    });
    let question = Written::default();
    let input = Input {
        terminal: line.is_some(),
        lines: Box::new(std::io::Cursor::new(line.unwrap_or_default())),
        plan: Box::new(plan.clone()),
        question: Box::new(question.clone()),
    };
    let said = run(&fake_roots(dir.path()), "A.test", way, typed, || input);
    let taken = seen.lock().unwrap();
    let taken = taken.iter().filter_map(|request| {
        let (head, body) = request.split_once("\r\n\r\n")?;
        (!head.contains("/check ")).then(|| serde_json::from_str(body).unwrap())
    });
    let text = |of: Written| String::from_utf8(of.octets.lock().unwrap().clone()).unwrap();
    (said, text(plan), text(question), taken.collect())
}

/// The command prints the lines and the risk, and sends the `ask` of that way once the person gave the
/// name. Another name, an empty line, no terminal and a closed way send nothing.
/// Breaks: the name is not compared. The act goes without the question. Another way of the preview is
/// taken.
#[test]
fn the_name_comes_before_the_act() {
    let (said, plan, question, sent) = against(&[done()], SERVE, None, Some("a.TEST\n"));
    assert_eq!(said.unwrap(), "A.test.: the hold ended");
    assert_eq!(plan, "a.test. is held\n--serve: The risk.\n");
    assert_eq!(question, "Type the name a.test. to go on: ");
    let body = serde_json::json!(
        {"apex": "A.test.", "action": "serve", "confirm": "A.test.", "ask": ASK}
    );
    assert_eq!(sent, [body]);
    let (said, _, question, sent) = against(&[done()], SERVE, Some("a.test"), None);
    assert_eq!((said.is_ok(), &*question, sent.len()), (true, "", 1));

    for (way, typed, line, says) in [
        (SERVE, None, Some("b.test\n"), "\"b.test\" is not the name"),
        (SERVE, None, Some("\n"), "\"\" is not the name"),
        (SERVE, None, Some("y\n"), "\"y\" is not the name"),
        (
            SERVE,
            Some("b.test"),
            Some("a.test\n"),
            "\"b.test\" is not the name",
        ),
        (SERVE, None, None, "add `--confirm` with the name a.test."),
        (LEAVE, Some("a.test"), None, "--leave is closed: not here"),
    ] {
        let (said, plan, _, sent) = against(&[done()], way, typed, line);
        let said = said.unwrap_err();
        assert!(
            said.starts_with("nothing was changed") && said.contains(says),
            "{said}"
        );
        assert!(plan.starts_with("a.test. is held\n"), "{plan}");
        assert!(sent.is_empty(), "{sent:?}");
    }
}

/// A preview that did not come out ends the command: it asks nothing and sends nothing, also with the
/// name in `--confirm`. Break: the error of the write or of the flush is dropped.
#[test]
fn a_preview_that_does_not_print_ends_the_command() {
    for step in ["write", "flush"] {
        for (typed, line) in [(Some("a.test"), None), (None, Some("a.test\n"))] {
            let plan = Written {
                fails_at: Some(step),
                ..Written::default()
            };
            let (said, _, question, sent) = printing(plan, &[done()], SERVE, typed, line);
            let said = said.unwrap_err();
            assert!(said.contains("the lines did not print"), "{step}: {said}");
            assert_eq!((&*question, sent.len()), ("", 0), "{step}");
        }
    }
}

/// A request whose answer is lost goes again with the same `ask`, until the server says how it ended. A
/// refusal ends the command at once. A later answer that says nothing of the first request is no end.
/// Breaks: a refusal is sent again. A lost answer is a failure with no second look. A full server ends a
/// request that can still run. A server that cannot say how it ended ends the command.
#[test]
fn a_lost_answer_is_asked_for_again() {
    let writes = || problem("503 Service Unavailable", "still-writing", "it goes on");
    let open = || problem("409 Conflict", "not-settled", "it runs");
    let changed = || problem("409 Conflict", "signing-changed", "it moved");
    let unknown = || problem("409 Conflict", "signing-unknown", "a restore ended it");
    let full = || problem("503 Service Unavailable", "too-many-changes", "it is full");
    let limited = || problem("429 Too Many Requests", "too-many-requests", "it is fast");
    let lost = || {
        problem(
            "500 Internal Server Error",
            "outcome-unread",
            "it can stand",
        )
    };
    let not_known = Err("it is not known if this was done");
    for (answers, sends, says) in [
        (vec![String::new(), open(), done()], 3, Ok("the hold ended")),
        (vec![writes(), done()], 2, Ok("the hold ended")),
        (vec![open(), done()], 1, Err("it runs")),
        (vec![changed(), done()], 1, Err("it moved")),
        (vec![writes(), changed(), done()], 2, Err("it moved")),
        (vec![writes(), unknown(), done()], 2, Err("a restore ended")),
        (vec![writes(), full(), done()], 3, Ok("the hold ended")),
        (
            vec![String::new(), limited(), done()],
            3,
            Ok("the hold ended"),
        ),
        (
            vec![writes(), full(), changed(), done()],
            3,
            Err("it moved"),
        ),
        (vec![full(), done()], 1, Err("it is full")),
        (
            [vec![writes()], vec![full(); SENDS]].concat(),
            SENDS,
            not_known,
        ),
        (vec![writes(); SENDS + 1], SENDS, not_known),
        (vec![lost(), done()], 2, Ok("the hold ended")),
        (vec![lost(); SENDS + 1], SENDS, not_known),
    ] {
        let (said, _, _, sent) = against(&answers, SERVE, Some("a.test"), None);
        assert_eq!(sent.len(), sends, "{answers:?}");
        assert!(sent.iter().all(|body| *body == sent[0]), "{sent:?}");
        match (said, says) {
            (Ok(said), Ok(says)) | (Err(said), Err(says)) => assert!(said.contains(says), "{said}"),
            other => panic!("{answers:?}: {other:?}"),
        }
    }
}

/// A clock before the build is wrong with the file of a time client too, and with no such file the clock
/// is assumed. Break: the file decides alone.
#[test]
fn the_verdict_of_a_stopped_host() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("set");
    let verdict_of = |file: &std::path::Path| host_clock(Some(file)).1;
    assert_eq!(verdict_of(&file), Clock::Assumed);
    assert_eq!(host_clock(None).1, Clock::Assumed);
    std::fs::write(&file, "").unwrap();
    assert_eq!(verdict_of(&file), Clock::Synchronized);
    for is_set in [false, true] {
        assert_eq!(
            verdict(crate::clock::floor() - Duration::from_secs(1), is_set),
            Clock::Wrong
        );
    }
}
