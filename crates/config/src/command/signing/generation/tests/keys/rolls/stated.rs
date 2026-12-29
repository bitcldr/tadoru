//! What a statement of a person rests on: the servers of the look that the person saw, the place in the store,
//! and what an earlier statement said already.

use state::GoalChoice;
use tadoru_core::rights::Authority;

use super::named::{AT_ZONE, address};
use super::said::{PARENT, current, parent};
use super::*;
use crate::command::witness::lists::tests::logged_debug;
use crate::{LooksReport, Rests, RestsNow, RolloverWord, SayRefused, SayRollover, SourcesSeen};

/// A statement holds for the servers that the person saw. Once a NOTIFY target or a name of the zone is
/// another one, it is refused, for a server that counts, for one that does not and for the parent. The step is
/// the same one all the time. It leaves no row and no fact, and a look at the servers of now takes it. A
/// choice of a goal needs no look at a server.
/// Breaks: the mark is not compared. It is compared for a server that counts alone. A statement with none
/// passes.
#[test]
fn a_statement_about_other_servers_is_refused() {
    let targets = replace(
        META,
        &format!(
            "{PLAIN}notify = [\"192.0.2.77\"]\n[signing]\nenabled = true\nsignature_days = 14\n"
        ),
    );
    let (zone, server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
    let (seen, then) = (server.mark(), server.sources_of_now());
    server.save("target", targets).unwrap();
    assert_eq!(server.mark(), seen, "the step is the same one");
    let at = address(AT_ZONE[3]);
    let words = [current(at), parent(true), parent(false)];
    let now = server.sources_of_now();
    let names = vec![dns_proto::Name::from_text("ns.example.test").unwrap()];
    let of_other_names = now.clone().map(|now| SourcesSeen {
        named: names,
        ..now
    });
    let say = |name: &str, word, sources: &Option<SourcesSeen>| {
        server.say_with(name, word, (&seen, sources.clone()), Authority::Socket)
    };
    for word in words {
        for sources in [&then, &None, &of_other_names] {
            let refused = say("k", word, sources).unwrap_err();
            assert!(
                matches!(refused, SayRefused::OtherServers(_)),
                "{word:?}: {refused:?}"
            );
            let words = refused.to_string();
            assert!(words.contains("Read the zone again"), "{words}");
            assert!(words.contains("started again since"), "{words}");
            assert!(server.override_row("k").is_none(), "{word:?}");
            assert_eq!(server.facts(), [], "{word:?}");
        }
    }
    for (number, word) in words.into_iter().enumerate() {
        let name = format!("k{number}");
        let answer = say(&name, word, &now).unwrap();
        // A repeat gets its answer, whatever the servers are now.
        assert_eq!(say(&name, word, &then).unwrap(), answer);
    }
    say("goal", RolloverWord::Cancel { again: false }, &None).unwrap();
    zone.is_clean("the end");
}

/// What a statement rests on is asked under the lock, at the newest report. A choice of a goal and a repeat do not
/// ask it. A report that changes meanwhile waits until the write is done.
/// Breaks: the caller asks it before the lock. A repeat asks it. The report changes before the write.
#[test]
fn a_statement_is_judged_right_before_its_write() {
    let (_zone, server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
    let (seen, word) = (server.mark(), current(address(AT_ZONE[3])));
    let report = LooksReport::default();
    let asked = std::cell::Cell::new(0);
    let sources = server.sources_of_now().unwrap();
    let judge = |looks: &tadoru_core::SigningLooks| {
        asked.set(asked.get() + 1);
        report.change(|looks| looks.writing = true);
        assert!(!looks.writing && !report.load().writing);
        assert_eq!(server.facts(), [], "nothing is written yet");
        let sources = sources.clone();
        Some(Rests {
            sources,
            counts: true,
        })
    };
    let say = |name: &str, word| {
        let by = tadoru_core::ChangeOrigin::Api {
            user: String::from("a"),
        };
        let by = (by, Authority::Socket, tadoru_core::Acting::server());
        let ask = SayRollover {
            zone: id(),
            seen: seen.clone(),
            word,
        };
        let rests = RestsNow {
            report: &report,
            judge: &judge,
        };
        let (signing, name) = (
            server.manager.zones().signing(),
            CommandId::new(name).unwrap(),
        );
        let before = signing
            .answer_about_rollover(&name, ("a", &by), &ask)
            .unwrap();
        let said = signing.say_of_rollover(&name, ("a", &by), &ask, Some(rests));
        (before, said.unwrap())
    };
    let (before, answer) = say("k", word);
    assert_eq!((before, asked.get(), server.facts().len()), (None, 1, 1));
    assert!(report.load().writing, "the change came after the write");
    assert_eq!(say("k", word), (Some(answer.clone()), answer));
    assert_eq!(asked.get(), 1);
    say("goal", RolloverWord::Cancel { again: false });
    assert_eq!(asked.get(), 1);
}

/// The store has no place for one more statement about a server. A server that counts gets the answer of one
/// that does not, so nobody learns which servers a look asks. One line of the log says it, with no address, no
/// zone and no command. A statement about the parent names no server, so it is refused with the reason.
/// Breaks: the refusal of the store comes back. No line says it. The line has the address.
#[test]
fn a_statement_past_the_limit_has_the_answer_of_each_other_one() {
    let (_zone, server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
    for host in 0..=state::MAX_SERVERS_OF_APEX {
        let host = 100 + u8::try_from(host).unwrap();
        server
            .say(&format!("s{host}"), current(address(host)))
            .unwrap();
    }
    let full = server.facts();
    assert_eq!(full.len(), state::MAX_SERVERS_OF_APEX + 1);
    let at = address(99);
    let says = |name: &str, counts| {
        let mut answer = None;
        let log = logged_debug(|| {
            let said = match counts {
                true => server.say(name, current(at)),
                false => server.say_for_nothing(name, current(at), &server.mark()),
            };
            answer = Some(said.unwrap());
        });
        let lines = log
            .lines()
            .filter(|line| line.contains("no room for one more"));
        let lines: Vec<_> = lines.map(String::from).collect();
        (answer.unwrap(), lines)
    };
    let (with_no_count, lines) = says("a", false);
    assert_eq!(lines, [""; 0]);
    let (answer, lines) = says("b", true);
    assert_eq!(answer, with_no_count);
    let [line] = &lines[..] else {
        panic!("one line: {lines:?}");
    };
    assert!(line.contains("WARN") && line.contains("65"), "{line}");
    for hidden in [&at.ip().to_string(), "example", "command="] {
        assert!(!line.contains(hidden), "{line}");
    }
    assert_eq!(server.facts(), full);
    assert!(!server.has_receipt());
    let refused = server.say("parent", PARENT).unwrap_err();
    assert!(refused.to_string().contains("limit"), "{refused}");
    assert_eq!(server.facts(), full);
}

/// A narrower statement about the parent leaves the wider one, and the answer does not hide that. It says what
/// the person said, that a wider one counts, and how to take it back. That way works.
/// Breaks: the answer says that the statement was kept. It does not say what was stated.
#[test]
fn the_answer_about_the_parent_says_that_a_wider_statement_counts() {
    let (_zone, server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
    let wide = server.say("wide", parent(true)).unwrap();
    let facts = server.facts();
    let narrow = server.say("narrow", parent(false)).unwrap();
    assert_eq!(server.facts(), facts);
    for answer in [&wide, &narrow] {
        assert!(!answer.contains("kept"), "{answer}");
        assert!(
            answer.contains("the parent names the key that stays"),
            "{answer}"
        );
        assert!(answer.contains("says more still counts"), "{answer}");
        assert!(answer.contains("start each wait again"), "{answer}");
        assert!(!answer.contains(&server.mark()), "{answer}");
    }
    let servers = "each server that it names for the zone has both keys";
    assert!(wide.contains(servers) && !narrow.contains(servers));
    server
        .say("back", RolloverWord::Finish { again: true })
        .unwrap();
    assert_eq!(server.facts(), []);
}
