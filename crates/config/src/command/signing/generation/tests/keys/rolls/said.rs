//! What a person says about a rollover: who can say it and when, what the audit keeps of it, and what each
//! cut leaves.

use signer::RolloverChoice;
use state::{
    AuditState, GoalChoice, NewOverride, OverrideRow, OverrideWay, SaidFact, SaidStep, SigningFact,
};
use tadoru_core::Role;
use tadoru_core::rights::{Authority, Rights};

use super::super::on::{account, on_all_zones};
use super::named::{AT_ZONE, MODES, address, needs_another};
use super::*;
use crate::command::signing::preview::OverrideError;
use crate::command::signing::rollover::said::{RolloverWord, SayRefused, SayRollover};

type Said = Result<String, SayRefused>;

/// Each word, with its way in the ledger.
fn words() -> [(RolloverWord, OverrideWay); 4] {
    let server = RolloverWord::ServerIsCurrent(address(AT_ZONE[3]));
    [
        (RolloverWord::Finish, OverrideWay::Finish),
        (RolloverWord::Cancel, OverrideWay::CancelRollover),
        (server, OverrideWay::StateServer),
        (
            RolloverWord::ParentNamesStayingKeyAlone,
            OverrideWay::StateParent,
        ),
    ]
}

impl Server {
    fn mark(&self) -> String {
        self.read_with_no_names().step_mark()
    }

    /// Say `word` about the step of now.
    fn say(&self, name: &str, word: RolloverWord) -> Said {
        self.say_at(name, word, &self.mark(), Authority::Socket)
    }

    fn say_at(&self, name: &str, word: RolloverWord, seen: &str, authority: Authority) -> Said {
        let user = String::from("a person");
        let origin = match authority {
            Authority::Server => ChangeOrigin::Signing {
                zone: String::from(id().as_str()),
            },
            _ => ChangeOrigin::Api { user },
        };
        let by = (origin, authority, tadoru_core::Acting::server());
        let ask = SayRollover {
            zone: id(),
            seen: String::from(seen),
            word,
        };
        let name = CommandId::new(name).unwrap();
        let signing = self.manager.zones().signing();
        signing.say_of_rollover(&name, ("a", &by), &ask)
    }

    fn override_row(&self, name: &str) -> Option<OverrideRow> {
        let name = CommandId::new(name).unwrap();
        self.manager.control.signing_override(&name).unwrap()
    }

    fn facts(&self) -> Vec<SigningFact> {
        self.on_basis(|store, _| store.read_all()).signing.facts
    }

    /// End the hold of the zone with the version that it served before, as a person does.
    fn release_the_hold(&self) {
        use crate::command::signing::guard::tests::name;
        use crate::command::signing::preview::OfferedWay;
        let (signing, apex) = (self.manager.zones().signing(), name(APEX));
        let shown = signing.preview_override("a", &apex).unwrap();
        let mut ways = shown.ways.iter();
        let serve = ways.find(|(way, _)| *way == OverrideWay::Serve);
        let Some((_, OfferedWay::Open { ask, .. })) = serve else {
            panic!("the hold can end: {:?}", shown.ways);
        };
        let by = ("a", &tadoru_core::Acting::socket("a"));
        let release = CommandId::new("release").unwrap();
        signing.release_hold(&release, by, &apex, ask).unwrap();
    }

    fn has_receipt(&self) -> bool {
        let rows = self.on_basis(|store, _| store.read_all());
        !rows.signing.decisions.is_empty()
    }

    /// Whether the store has what `word` says.
    fn has(&self, word: RolloverWord) -> bool {
        let is_goal = |choice| self.goal().is_some_and(|goal| goal.choice == choice);
        let has_fact = |fact| self.facts().iter().any(|row| row.fact == fact);
        match word {
            RolloverWord::Finish => is_goal(RolloverChoice::Finish),
            RolloverWord::Cancel => is_goal(RolloverChoice::Cancel),
            RolloverWord::ServerIsCurrent(at) => has_fact(SaidFact::Server(at)),
            RolloverWord::ParentNamesStayingKeyAlone => has_fact(SaidFact::Parent),
        }
    }
}

fn is_not_settled(said: &Said) -> bool {
    matches!(
        said,
        Err(SayRefused::Override(OverrideError::NotSettled(_)))
    )
}

/// A goal that `word` changes.
fn other_goal(word: RolloverWord) -> GoalChoice {
    match word {
        RolloverWord::Finish => GoalChoice::Cancel,
        _ => GoalChoice::Finish,
    }
}

/// Each word goes to the store and to the ledger, with the person, the step and the words. A repeat gets the
/// same answer and writes nothing, also after a start. Another word, another server or another step with the
/// same id is refused.
/// Breaks: the answer is the one of an end of signing. The words of the row are not compared.
#[test]
fn a_word_of_a_person_is_kept_and_audited() {
    for mode in MODES {
        for (word, way) in words() {
            let case = format!("{mode:?}, {word:?}");
            let (zone, mut server) = Zoned::doubled(mode, other_goal(word));
            let keys = zone.keys.octets(CURRENT);
            let seen = server.mark();
            let answer = server.say("k", word).unwrap();
            assert!(server.has(word), "{case}");
            assert!(!server.has_receipt(), "{case}");
            assert!(!answer.contains("signing ended"), "{case}: {answer}");
            let row = server.override_row("k").unwrap();
            assert_eq!((row.asked, row.state), (way, AuditState::Applied), "{case}");
            assert_eq!((&*row.actor, row.result.as_ref()), ("a", Some(&answer)));
            assert!(row.said.ends_with(&seen), "{case}: {}", row.said);
            let file = zone.file().identity().to_string();
            assert!(row.shown.contains(&file), "{case}: {}", row.shown);

            let stood = (server.goal(), server.facts());
            for start in ["first", "second"] {
                let again = |word, seen: &str| server.say_at("k", word, seen, Authority::Socket);
                assert_eq!(again(word, &seen).unwrap(), answer, "{case}, {start}");
                let other = match word {
                    RolloverWord::ServerIsCurrent(_) => RolloverWord::ServerIsCurrent(address(99)),
                    _ => RolloverWord::ServerIsCurrent(address(AT_ZONE[3])),
                };
                for refused in [again(other, &seen), again(word, "another step")] {
                    assert!(
                        matches!(
                            refused,
                            Err(SayRefused::Override(OverrideError::OtherCommand(_)))
                        ),
                        "{case}: {refused:?}"
                    );
                }
                assert_eq!((server.goal(), server.facts()), stood, "{case}, {start}");
                drop(server);
                server = zone.start();
            }
            assert!(zone.keys.octets(CURRENT) == keys, "{case}");
            zone.is_clean(&case);
        }
    }
}

/// The server stops between the three writes, or it goes on after a write with no known end. The receipt says
/// what became of the word, and the row and the store say the same. Until then no other word is taken.
/// Breaks: the settle does not read the receipt. The kind of the receipt is not known. The settle asks for no
/// proof. The receipt goes before the end of the row.
#[test]
fn a_word_ends_by_its_receipt_after_each_cut() {
    const LEDGER: &str = "CREATE TRIGGER no_end BEFORE UPDATE ON signing_overrides
         BEGIN SELECT RAISE(ABORT, 'the ledger takes no write, for a test'); END";
    const RECEIPT: &str = "CREATE TRIGGER no_end BEFORE DELETE ON signing_decisions
         BEGIN SELECT RAISE(ABORT, 'the store takes no write, for a test'); END";
    for (word, _) in words() {
        for (cut, is_kept) in [
            ("the row", false),
            ("the words", true),
            ("no end in the ledger", true),
            ("the receipt stays", true),
        ] {
            for starts in [false, true] {
                let case = format!("{word:?}, {cut}, {starts}");
                let (zone, mut server) = Zoned::doubled(KeyMode::Csk, other_goal(word));
                let before = (server.goal(), server.facts());
                match cut {
                    "the row" => {
                        stop_proofs(&zone.disk, None);
                        server.store(SerialWitness::fail_next_write);
                    }
                    "the words" => {
                        stop_proofs(&zone.disk, None);
                        server.store(SerialWitness::fail_next_write_after_commit);
                    }
                    "no end in the ledger" => zone.disk.outside(LEDGER),
                    _ => zone.disk.outside(RECEIPT),
                }
                let said = server.say("k", word);
                let state = server.override_row("k").unwrap().state;
                if cut == "the receipt stays" {
                    assert_eq!(state, AuditState::Applied, "{case}: {said:?}");
                } else {
                    assert!(is_not_settled(&said), "{case}: {said:?}");
                    assert_eq!(state, AuditState::Received, "{case}");
                    let other = server.say("other", RolloverWord::Finish);
                    assert!(is_not_settled(&other), "{case}: {other:?}");
                    assert!(server.override_row("other").is_none(), "{case}");
                }
                assert_eq!(server.has_receipt(), is_kept, "{case}");
                let repairs = || match cut {
                    "the row" | "the words" => let_proofs(&zone.disk),
                    _ => zone.disk.outside("DROP TRIGGER no_end"),
                };
                if starts {
                    drop(server);
                    repairs();
                    server = zone.start();
                } else {
                    repairs();
                    // A pass of the watcher.
                    let passes = |locked: crate::command::Locked<'_>| locked.retry_signing(at(60));
                    server.manager.locked_for_tests(passes);
                }
                let row = server.override_row("k").unwrap();
                let end = match is_kept {
                    true => AuditState::Applied,
                    false => AuditState::Failed,
                };
                assert_eq!(row.state, end, "{case}: {:?}", row.result);
                assert!(!server.has_receipt(), "{case}");
                match is_kept {
                    true => assert!(server.has(word), "{case}"),
                    false => assert_eq!((server.goal(), server.facts()), before, "{case}"),
                }
                server.say("other", RolloverWord::Finish).unwrap();
                zone.is_clean(&case);
            }
        }
    }
}

/// A restore ends the receipt of a word whose row has no end. The next start gives the row its end, and the
/// receipt goes. The goal went with the restore, and the row still says that the word was kept.
/// Break: the kind of the receipt is not known, so the row fails and the receipt stays.
#[test]
fn a_start_settles_the_row_of_a_restored_receipt() {
    for (word, _) in words() {
        let (zone, server) = Zoned::doubled(KeyMode::Csk, other_goal(word));
        zone.disk.outside(
            "CREATE TRIGGER no_end BEFORE UPDATE ON signing_overrides
             BEGIN SELECT RAISE(ABORT, 'the ledger takes no write, for a test'); END",
        );
        assert!(is_not_settled(&server.say("k", word)));
        drop(server);
        zone.disk.outside(
            "DROP TRIGGER no_end;
             UPDATE signing_decisions SET result = 'void', made = 1;
             DELETE FROM signing_rollovers;
             DELETE FROM signing_facts",
        );
        let server = zone.start();
        let row = server.override_row("k").unwrap();
        assert_eq!(row.state, AuditState::Applied, "{word:?}: {:?}", row.result);
        assert!(!server.has_receipt(), "{word:?}");
        assert_eq!(server.goal(), None, "{word:?}");
        // The restore took away what the word did, so the row says only what was kept.
        let says = row.result.unwrap();
        for promise in ["goes on", "next look", "counts as", "does not stop"] {
            assert!(!says.contains(promise), "{word:?}: {says}");
        }
    }
}

/// A restore takes the goal of a rollover away, and both keys stay after the hold ends. The next goal takes
/// each statement away, so none is taken before it. A ZSK needs no goal.
/// Break: the goal is not asked.
#[test]
fn nothing_is_stated_before_a_goal_is_chosen() {
    let [_, _, stated, parent] = words().map(|(word, _)| word);
    for mode in MODES {
        let (zone, server) = Zoned::doubled(mode, GoalChoice::Finish);
        drop(server);
        hold(&zone.disk.dir, APEX);
        zone.disk.outside("DELETE FROM signing_rollovers");
        let server = zone.start();
        server.release_the_hold();
        assert_eq!(server.goal(), None, "{mode:?}");
        assert!(server.served().brought.is_some(), "{mode:?}");
        for word in [stated, parent] {
            let refused = server.say("k", word);
            assert!(
                matches!(refused, Err(SayRefused::NoGoal(_))),
                "{mode:?}, {word:?}: {refused:?}"
            );
            assert!(server.override_row("k").is_none(), "{mode:?}, {word:?}");
            assert_eq!(server.facts(), [], "{mode:?}, {word:?}");
        }
        server.say("goal", RolloverWord::Finish).unwrap();
        server.say("k", parent).unwrap();
        assert!(server.has(parent), "{mode:?}");
    }
    let (_zone, server) = begun();
    assert_eq!(server.goal(), None);
    server.say("k", stated).unwrap();
}

/// The store refuses a word before it writes anything. The row then has the end and the reason at once.
/// Break: a refusal of the store counts as a write with no known end.
#[test]
fn a_refusal_of_the_store_is_the_reason_of_the_row() {
    let (_zone, server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
    // The store has a decision of this id, and the ledger has no row of it.
    let command = CommandId::new("k").unwrap();
    let (served, goal) = (server.served(), server.goal().unwrap());
    let zone_id = id();
    let step = SaidStep {
        command: &command,
        audit: [1; 16],
        apex: &served.apex,
        zone_id: zone_id.as_str(),
        key_identity: served.key.unwrap(),
        serial: served.brought.map(|brought| brought.serial),
        goal: goal.number,
    };
    server.on_basis(|store, basis| store.choose_goal(&step, GoalChoice::Finish, basis, at(1)));
    let goal = server.goal();
    let refused = server.say("k", RolloverWord::Cancel).unwrap_err();
    assert!(!matches!(
        refused,
        SayRefused::Override(OverrideError::NotSettled(_))
    ));
    let row = server.override_row("k").unwrap();
    assert_eq!(row.state, AuditState::Failed);
    let says = row.result.unwrap();
    assert!(says.contains("a decision of this command"), "{says}");
    assert_eq!(server.goal(), goal);
}

/// A word about a step that is over is refused, and nothing is written. The mark tells each part of a step
/// apart: the key file, the version and the goal.
/// Break: the mark is not compared.
#[test]
fn a_word_about_the_step_before_is_refused() {
    let looks_again = |server: &Server, seen: &str, case: &str| {
        let before = (server.goal(), server.facts());
        for (word, _) in words() {
            let refused = server.say_at("late", word, seen, Authority::Socket);
            assert!(
                matches!(refused, Err(SayRefused::LookAgain(_))),
                "{case}, {word:?}: {refused:?}"
            );
            assert!(server.override_row("late").is_none(), "{case}");
        }
        assert_eq!((server.goal(), server.facts()), before, "{case}");
    };
    let (_zone, server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
    let mut seen = server.mark();
    looks_again(&server, "", "no mark");
    // A statement is no new step.
    server
        .say("fact", RolloverWord::ParentNamesStayingKeyAlone)
        .unwrap();
    assert_eq!(server.mark(), seen);
    // The same goal again is one.
    for (name, word) in [
        ("again", RolloverWord::Finish),
        ("cancel", RolloverWord::Cancel),
        ("back", RolloverWord::Finish),
    ] {
        server.say(name, word).unwrap();
        assert_eq!(server.facts(), [], "{name}");
        looks_again(&server, &seen, name);
        seen = server.mark();
    }
    let mut other = server.read_with_no_names();
    other.brought = other.brought.map(|serial| Serial::new(serial.value() + 1));
    assert_ne!(other.step_mark(), seen);
    other.brought = None;
    assert_ne!(other.step_mark(), seen);
    let mut other = server.read_with_no_names();
    let (_other_zone, next) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
    other.file = next.read_with_no_names().file;
    assert_ne!(other.step_mark(), seen);
}

/// A person cancels and then finishes after all. The waits that were over before do not count: each one is
/// of a goal with another number.
/// Break: the number of the goal stays.
#[test]
fn a_goal_that_is_chosen_again_starts_each_wait_again() {
    for mode in MODES {
        let case = format!("{mode:?}");
        let (zone, server) = Zoned::doubled(mode, GoalChoice::Finish);
        let over = server.whole_look(&zone.file());
        assert!(over.waits.iter().any(|wait| wait.kind == WaitKind::Dnskey));
        server.say("cancel", RolloverWord::Cancel).unwrap();
        server.say("finish", RolloverWord::Finish).unwrap();
        let look = Look {
            of: server.read_for_a_look(),
            at: server.look_at_the_clock(),
            ..over
        };
        assert_eq!(server.waits().len(), look.waits.len(), "{case}");
        needs_another(&zone, &server, &look, &case);
        server.step(&server.whole_look(&zone.file())).unwrap();
        assert_eq!(zone.stage(), RolloverStage::Idle, "{case}");
    }
}

/// A server of the zone that is silent counts as current once a person says so, and a server of the parent
/// that is silent does the same. An address inside an IPv6 one is the same server.
/// Breaks: the word is not kept for the step of now. The address is taken as it was sent.
#[test]
fn a_silent_server_counts_once_a_person_says_it() {
    let (zone, server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
    let look = || {
        let mut look = server.whole_look(&zone.file());
        look.seen.servers.servers[0].1 = ZoneAnswers::default();
        let silent = (address(2), signer::ParentServerSeen::Silent);
        look.parent.now.servers.push(silent);
        look
    };
    needs_another(&zone, &server, &look(), "nothing said");
    let std::net::SocketAddr::V4(at) = address(AT_ZONE[3]) else {
        panic!("an IPv4 address");
    };
    let mapped = SocketAddr::from((at.ip().to_ipv6_mapped(), at.port()));
    server
        .say("server", RolloverWord::ServerIsCurrent(mapped))
        .unwrap();
    needs_another(&zone, &server, &look(), "the server alone");
    server
        .say("parent", RolloverWord::ParentNamesStayingKeyAlone)
        .unwrap();
    server.step(&look()).unwrap();
    assert_eq!(zone.stage(), RolloverStage::Idle);
}

/// What is in the way of a word has a name of its own, and leaves no row and no goal.
/// Breaks: each look left out. A person can still choose once the new ZSK signs.
#[test]
fn what_is_in_the_way_of_a_word_is_named() {
    let all = words().map(|(word, _)| word);
    let [finish, cancel, stated, parent] = all;
    let no_port = RolloverWord::ServerIsCurrent(SocketAddr::from((AT_ZONE, 0)));
    let refuses =
        |server: &Server, words: &[RolloverWord], case: &str, is_it: fn(&SayRefused) -> bool| {
            let before = (server.goal(), server.facts());
            let mark = server.manager.zones().signing().zones_to_look_at().unwrap();
            let mark = mark.zones.iter().find(|zone| zone.zone == id());
            let mark = mark.map_or_else(String::new, |zone| zone.step_mark());
            for word in words {
                let refused = server.say_at("k", *word, &mark, Authority::Socket);
                let refused = refused.expect_err(case);
                assert!(is_it(&refused), "{case}, {word:?}: {refused:?}");
                assert!(server.override_row("k").is_none(), "{case}, {word:?}");
            }
            assert_eq!((server.goal(), server.facts()), before, "{case}");
        };
    let no_rollover = |refused: &SayRefused| matches!(refused, SayRefused::NoRollover(_));
    let is_late = |refused: &SayRefused| matches!(refused, SayRefused::TooLate(_));
    let not_free = |refused: &SayRefused| matches!(refused, SayRefused::NotFree(_));

    let zone = Zoned::split();
    let server = zone.start();
    refuses(&server, &all, "no rollover", no_rollover);
    server.ripen(&zone.file(), 90);
    server.begin().unwrap();
    refuses(&server, &[parent], "a ZSK", |refused| {
        matches!(refused, SayRefused::NotOfTheParent(_))
    });
    server.step(&server.look(&zone.file())).unwrap();
    assert_eq!(zone.stage(), RolloverStage::ZskReplaced);
    refuses(&server, &[finish, cancel], "the new ZSK signs", is_late);
    server.say("fact", stated).unwrap();
    assert!(server.has(stated));

    let (zone, server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
    refuses(&server, &[no_port], "no port", |refused| {
        matches!(refused, SayRefused::NoPort)
    });
    // The NOTIFY target `[fe80::53%2]:53` has its link, and a statement has no place for that.
    let of_link = |text: &str| RolloverWord::ServerIsCurrent(text.parse().unwrap());
    let links = ["[fe80::53%2]:53", "[fe80::53]:53", "[2001:db8::53%2]:53"].map(of_link);
    refuses(&server, &links, "of one link", |refused| {
        matches!(refused, SayRefused::OfOneLink(_))
    });
    zone.keys.fail("read", STEP, usize::MAX);
    refuses(&server, &all, "the key file", |refused| {
        matches!(refused, SayRefused::NotRead { .. })
    });
    zone.keys.heal();
    // Another override of the name has no end yet.
    let open = CommandId::new("open").unwrap();
    let row = NewOverride {
        audit: [8; 16],
        command: &open,
        apex: &wire(APEX),
        asked: OverrideWay::Serve,
        actor: "a",
        by: &tadoru_core::Acting::server(),
        shown: "",
        said: "",
    };
    server.manager.control.record_override(&row, at(3)).unwrap();
    refuses(&server, &all, "another override", |refused| {
        matches!(refused, SayRefused::Override(OverrideError::NotSettled(_)))
    });
    // An open change of the keys.
    let (zone, server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
    zone.keys.fail("commit", STEP, usize::MAX);
    assert!(is_open(&server.change("keys")));
    refuses(&server, &all, "a change of the keys", |refused| {
        matches!(
            refused,
            SayRefused::Command(CommandError::NotSettled { .. })
        )
    });

    // A word changes no version, so a frozen zone takes it.
    let (zone, server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
    server.freeze();
    server.say("frozen", cancel).unwrap();
    assert!(server.has(cancel));
    drop(server);
    hold(&zone.disk.dir, APEX);
    refuses(&zone.start(), &all, "held", not_free);
}

/// Both keys are in place and no version has them. A person can choose, because that needs no server, and
/// nobody can state something about them.
/// Break: a statement goes to the store, and its row fails there.
#[test]
fn a_server_has_no_version_that_was_lost() {
    let zone = Zoned::with(KeyRole::Csk);
    let server = zone.start();
    server.get_ready(&zone.file());
    zone.keys.fail_the_sync();
    assert!(server.start_of("start", KeyRole::Csk).is_err());
    std::fs::remove_file(zone.disk.path(Which::Next)).unwrap();
    zone.keys.heal();
    assert!(server.settle().is_empty());
    assert_eq!(server.served().brought, None);
    let [_, _, stated, parent] = words().map(|(word, _)| word);
    for word in [stated, parent] {
        let refused = server.say("k", word).unwrap_err();
        assert!(matches!(refused, SayRefused::NoVersion(_)), "{refused:?}");
        assert!(server.override_row("k").is_none(), "{word:?}");
    }
    server.say("k", RolloverWord::Cancel).unwrap();
    assert!(server.has(RolloverWord::Cancel));
}

/// An operator can cancel the rollover of a ZSK, and the new key then goes. Where the parent names the key
/// that rolls, only an admin can say something. The server itself says nothing, and rights that were read too
/// long ago count for nothing.
/// Breaks: each word needs an admin. No word does. The age is not asked. The word of the server is taken.
#[test]
fn a_word_needs_the_right_for_its_key() {
    let not_allowed = |said: &Said| {
        matches!(
            said,
            Err(SayRefused::Command(CommandError::NotAllowed { .. }))
        )
    };
    let operator = || account(on_all_zones(), 0);
    let admin = |age| account(Rights::of_role(Role::Admin), age);
    for mode in MODES {
        let (_zone, server) = Zoned::doubled(mode, GoalChoice::Finish);
        let goal = server.goal();
        let seen = server.mark();
        for (word, _) in words() {
            for by in [operator(), Authority::Server] {
                let refused = server.say_at("k", word, &seen, by);
                assert!(not_allowed(&refused), "{word:?}: {refused:?}");
            }
            let late = server.say_at("k", word, &seen, admin(20));
            assert!(
                matches!(late, Err(SayRefused::Command(CommandError::TooLate))),
                "{word:?}: {late:?}"
            );
            assert!(server.override_row("k").is_none());
        }
        assert_eq!((server.goal(), server.facts()), (goal, Vec::new()));
        server
            .say_at("k", RolloverWord::Cancel, &seen, admin(0))
            .unwrap();
    }

    let (zone, server) = begun();
    let seen = server.mark();
    let of_server = server.say_at("k", RolloverWord::Cancel, &seen, Authority::Server);
    assert!(not_allowed(&of_server), "{of_server:?}");
    let no_zone = account(Rights::of_role(Role::Viewer), 0);
    let refused = server.say_at("k", RolloverWord::Cancel, &seen, no_zone);
    assert!(not_allowed(&refused), "{refused:?}");
    server
        .say_at("k", RolloverWord::Cancel, &seen, operator())
        .unwrap();
    server.step(&server.whole_look(&zone.file())).unwrap();
    assert_eq!(zone.stage(), RolloverStage::Idle);
}
