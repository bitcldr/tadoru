//! What a person says about a rollover: who can say it and when, what the audit keeps of it, and what each
//! cut leaves.

use signer::RolloverChoice;
use state::{
    AuditState, GoalChoice, NewOverride, OverrideRow, OverrideWay, SaidFact, SaidStep, SigningFact,
};
use tadoru_core::rights::{Authority, Rights};
use tadoru_core::{Role, SigningLooks};

use super::super::on::{account, on_all_zones};
use super::named::{AT_ZONE, MODES, address, needs_another};
use super::*;
use crate::command::signing::audit::tests::BAD_OVERRIDE;
use crate::command::signing::looks_report::LooksReport;
use crate::command::signing::preview::OverrideError;
use crate::command::signing::rollover::said::{
    Rests, RestsNow, RolloverWord, SayRefused, SayRollover, SourcesSeen,
};

pub(super) type Said = Result<String, SayRefused>;
type Judge<'a> = &'a dyn Fn(&SigningLooks) -> Option<Rests>;

const FINISH: RolloverWord = RolloverWord::Finish { again: false };
const CANCEL: RolloverWord = RolloverWord::Cancel { again: false };
/// The word of a person who looked at the DS records alone.
pub(super) const PARENT: RolloverWord = parent(false);

pub(super) const fn parent(names_servers: bool) -> RolloverWord {
    RolloverWord::ParentNamesStayingKeyAlone { names_servers }
}

/// A statement about a server for which a person can speak.
pub(super) fn current(at: SocketAddr) -> RolloverWord {
    RolloverWord::ServerIsCurrent { at }
}

/// Each word, with its way in the ledger.
fn words() -> [(RolloverWord, OverrideWay); 4] {
    let server = current(address(AT_ZONE[3]));
    [
        (FINISH, OverrideWay::Finish),
        (CANCEL, OverrideWay::CancelRollover),
        (server, OverrideWay::StateServer),
        (PARENT, OverrideWay::StateParent),
    ]
}

impl Server {
    pub(super) fn mark(&self) -> String {
        self.read_with_no_names().step_mark()
    }

    /// Say `word` about the step of now.
    pub(super) fn say(&self, name: &str, word: RolloverWord) -> Said {
        self.say_at(name, word, &self.mark(), Authority::Socket)
    }

    pub(super) fn say_at(
        &self,
        name: &str,
        word: RolloverWord,
        seen: &str,
        authority: Authority,
    ) -> Said {
        self.say_with(name, word, (seen, self.sources_of_now()), authority)
    }

    /// The servers of now, for a look that asked for no other name than those at the apex.
    pub(super) fn sources_of_now(&self) -> Option<SourcesSeen> {
        let signing = self.manager.zones().signing();
        let mark = signing.sources_mark(&id(), &[])?;
        let named = Vec::new();
        Some(SourcesSeen { mark, named })
    }

    /// Say `word` after a look of the step `seen` at the servers of `sources`.
    pub(super) fn say_with(
        &self,
        name: &str,
        word: RolloverWord,
        (seen, sources): (&str, Option<SourcesSeen>),
        authority: Authority,
    ) -> Said {
        let rests = sources.map(|sources| Rests {
            sources,
            counts: true,
        });
        self.say_on(name, word, (seen, &|_| rests.clone()), authority)
    }

    /// Say `word` about the step of now, where nobody can speak for its server.
    pub(super) fn say_for_nothing(&self, name: &str, word: RolloverWord, seen: &str) -> Said {
        let rests = self.sources_of_now().map(|sources| Rests {
            sources,
            counts: false,
        });
        self.say_on(name, word, (seen, &|_| rests.clone()), Authority::Socket)
    }

    /// Say `word` about the step `seen`, where `judge` says what it rests on.
    pub(super) fn say_on(
        &self,
        name: &str,
        word: RolloverWord,
        (seen, judge): (&str, Judge<'_>),
        authority: Authority,
    ) -> Said {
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
        let report = LooksReport::default();
        let rests = RestsNow {
            report: &report,
            judge,
        };
        signing.say_of_rollover(&name, ("a", &by), &ask, Some(rests))
    }

    pub(super) fn override_row(&self, name: &str) -> Option<OverrideRow> {
        let name = CommandId::new(name).unwrap();
        self.manager.control.signing_override(&name).unwrap()
    }

    pub(super) fn facts(&self) -> Vec<SigningFact> {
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
        let origin = ChangeOrigin::Api {
            user: String::from("a"),
        };
        let acting = tadoru_core::Acting::socket("a");
        let by = ("a", &(origin, Authority::Socket, acting));
        let release = CommandId::new("release").unwrap();
        signing.release_hold(&release, by, &apex, ask).unwrap();
    }

    pub(super) fn has_receipt(&self) -> bool {
        let rows = self.on_basis(|store, _| store.read_all());
        !rows.signing.decisions.is_empty()
    }

    /// Whether the store has what `word` says.
    fn has(&self, word: RolloverWord) -> bool {
        let is_goal = |choice| self.goal().is_some_and(|goal| goal.choice == choice);
        let has_fact = |fact| self.facts().iter().any(|row| row.fact == fact);
        match word {
            RolloverWord::Finish { .. } => is_goal(RolloverChoice::Finish),
            RolloverWord::Cancel { .. } => is_goal(RolloverChoice::Cancel),
            RolloverWord::ServerIsCurrent { at } => has_fact(SaidFact::Server(at)),
            RolloverWord::ParentNamesStayingKeyAlone { names_servers } => {
                has_fact(SaidFact::Parent { names_servers })
            }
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
        RolloverWord::Finish { .. } => GoalChoice::Cancel,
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
            assert!(!row.shown.contains(&file), "{case}: {}", row.shown);
            for key in zone.file().keys() {
                let tag = key.key().dnskey().key_tag().to_string();
                let has_tag = (row.shown.split([' ', ','])).any(|word| word == tag);
                assert!(has_tag, "{case}, {tag}: {}", row.shown);
            }

            let stood = (server.goal(), server.facts());
            for start in ["first", "second"] {
                let again = |word, seen: &str| server.say_at("k", word, seen, Authority::Socket);
                assert_eq!(again(word, &seen).unwrap(), answer, "{case}, {start}");
                let other = match word {
                    RolloverWord::ServerIsCurrent { .. } => current(address(99)),
                    _ => current(address(AT_ZONE[3])),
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
    let words = words().map(|(word, _)| (word, true));
    let nothing = (current(address(AT_ZONE[3])), false);
    for (word, counts) in words.into_iter().chain([nothing]) {
        for (cut, is_kept) in [
            ("the row", false),
            ("the words", true),
            ("no end in the ledger", true),
            ("the receipt stays", true),
        ] {
            for starts in [false, true] {
                let case = format!("{word:?}, {counts}, {cut}, {starts}");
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
                let said = match counts {
                    true => server.say("k", word),
                    false => server.say_for_nothing("k", word, &server.mark()),
                };
                let state = server.override_row("k").unwrap().state;
                if cut == "the receipt stays" {
                    assert_eq!(state, AuditState::Applied, "{case}: {said:?}");
                } else {
                    assert!(is_not_settled(&said), "{case}: {said:?}");
                    assert_eq!(state, AuditState::Received, "{case}");
                    let other = server.say("other", RolloverWord::Finish { again: true });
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
                    true => assert_eq!(server.has(word), counts, "{case}"),
                    false => assert_eq!((server.goal(), server.facts()), before, "{case}"),
                }
                server.say("other", FINISH).unwrap();
                zone.is_clean(&case);
            }
        }
    }
}

/// The receipt of a word is there, its row has no end, and one row of the overrides does not read. A start
/// that proves nothing of the name ends before it publishes anything, so no look uses the word before its
/// proof.
/// Break: a receipt names only what ended a signing or a hold.
#[test]
fn a_start_proves_a_word_where_the_ledger_gives_no_override() {
    for (word, _) in words() {
        let (zone, server) = Zoned::doubled(KeyMode::Csk, other_goal(word));
        zone.disk.outside(
            "CREATE TRIGGER no_end BEFORE UPDATE ON signing_overrides
             BEGIN SELECT RAISE(ABORT, 'the ledger takes no write, for a test'); END",
        );
        assert!(is_not_settled(&server.say("k", word)));
        assert!(server.has_receipt(), "{word:?}");
        drop(server);
        zone.disk.outside("DROP TRIGGER no_end");
        zone.disk.outside(BAD_OVERRIDE);
        stop_proofs(&zone.disk, None);
        let error = zone.recovers(|_| {}).unwrap_err();
        assert!(error.contains("takes no write"), "{word:?}: {error}");
        assert!(error.contains(APEX), "{word:?}: {error}");
        let_proofs(&zone.disk);
        let server = zone.start();
        let row = server.override_row("k").unwrap();
        assert_eq!(row.state, AuditState::Applied, "{word:?}: {:?}", row.result);
        assert!(server.has(word) && !server.has_receipt(), "{word:?}");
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
        for promise in ["goes on", "counts as", "does not stop"] {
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
        server.say("goal", FINISH).unwrap();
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
    let refused = server.say("k", CANCEL).unwrap_err();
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

/// The ledger does not give the row of a word at a repeat. The person hears that the outcome did not read, and no
/// refusal, because the word stands.
/// Break: the repeat is refused.
#[test]
fn a_word_whose_row_does_not_read_is_no_refusal() {
    let (_zone, server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
    let seen = server.mark();
    server.say("k", CANCEL).unwrap();
    // No name has this wire form.
    let store = rusqlite::Connection::open(server.manager.control.path()).unwrap();
    let spoil = "UPDATE signing_overrides SET apex = x'05'";
    assert_eq!(store.execute(spoil, []).unwrap(), 1);
    let open = server.say_at("k", CANCEL, &seen, Authority::Socket);
    assert!(
        matches!(
            open,
            Err(SayRefused::Override(OverrideError::OutcomeUnread(_)))
        ),
        "{open:?}"
    );
    assert_eq!(server.goal().unwrap().choice, RolloverChoice::Cancel);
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
    server.say("fact", PARENT).unwrap();
    assert_eq!(server.mark(), seen);
    // The same goal again is one, where the person asks for the waits again.
    for (name, word) in [
        ("again", RolloverWord::Finish { again: true }),
        ("cancel", CANCEL),
        ("back", FINISH),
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
        server.say("cancel", CANCEL).unwrap();
        server.say("finish", FINISH).unwrap();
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
    server.say("server", current(mapped)).unwrap();
    needs_another(&zone, &server, &look(), "the server alone");
    server.say("parent", PARENT).unwrap();
    server.step(&look()).unwrap();
    assert_eq!(zone.stage(), RolloverStage::Idle);
}

/// What is in the way of a word has a name of its own, and leaves no row and no goal.
/// Breaks: each look left out. A person can still choose once the new ZSK signs.
#[test]
fn what_is_in_the_way_of_a_word_is_named() {
    let [_, cancel, stated, parent] = words().map(|(word, _)| word);
    // The goal is to finish already, so only one who asks for new waits asks for something.
    let finish = RolloverWord::Finish { again: true };
    let all = [finish, cancel, stated, parent];
    let no_port = current(SocketAddr::from((AT_ZONE, 0)));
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
    let of_link = |text: &str| current(text.parse().unwrap());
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
    server.say("k", CANCEL).unwrap();
    assert!(server.has(CANCEL));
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
        server.say_at("k", CANCEL, &seen, admin(0)).unwrap();
    }

    let (zone, server) = begun();
    let seen = server.mark();
    let of_server = server.say_at("k", CANCEL, &seen, Authority::Server);
    assert!(not_allowed(&of_server), "{of_server:?}");
    let no_zone = account(Rights::of_role(Role::Viewer), 0);
    let refused = server.say_at("k", CANCEL, &seen, no_zone);
    assert!(not_allowed(&refused), "{refused:?}");
    server.say_at("k", CANCEL, &seen, operator()).unwrap();
    server.step(&server.whole_look(&zone.file())).unwrap();
    assert_eq!(zone.stage(), RolloverStage::Idle);
}

/// The goal that is chosen already changes nothing: no wait starts again, no statement goes and the audit
/// has no row. A ZSK with no choice goes on to its end, so that is its goal. A person who asks for the waits
/// again gets them, and the audit has it. The two are two questions, so one id takes one of them.
/// Breaks: each choice is a new one. No goal of a ZSK is none. The words of the row do not tell the two apart.
#[test]
fn the_same_goal_again_changes_nothing() {
    let finishes = MODES.map(|mode| Some((mode, GoalChoice::Finish)));
    let cancels = MODES.map(|mode| Some((mode, GoalChoice::Cancel)));
    for of in finishes.into_iter().chain(cancels).chain([None]) {
        let case = format!("{of:?}");
        let (zone, server) = match of {
            Some((mode, choice)) => Zoned::doubled(mode, choice),
            None => begun(),
        };
        let same = |again| match of {
            Some((_, GoalChoice::Cancel)) => RolloverWord::Cancel { again },
            _ => RolloverWord::Finish { again },
        };
        server.say("fact", current(address(99))).unwrap();
        let look = match of {
            Some(_) => server.whole_look(&zone.file()),
            None => server.look(&zone.file()),
        };
        let stands = || (server.goal(), server.facts(), server.waits(), server.mark());
        let before = stands();
        let answer = server.say("k", same(false)).unwrap();
        assert_eq!(answer, "This goal is chosen already, so nothing changed.");
        assert!(server.override_row("k").is_none(), "{case}");
        assert_eq!(stands(), before, "{case}");

        let answer = server.say("k", same(true)).unwrap();
        assert!(answer.contains("started again"), "{case}: {answer}");
        assert!(server.override_row("k").is_some(), "{case}");
        let (goal, facts, _, mark) = stands();
        assert_ne!(goal, before.0, "{case}");
        assert_ne!(mark, before.3, "{case}");
        assert_eq!(facts, [], "{case}");
        needs_another(&zone, &server, &look, &case);
        // The mark is the one of the first question, so `again` alone tells the two apart.
        let other = server.say_at("k", same(false), &before.3, Authority::Socket);
        assert!(
            matches!(
                other,
                Err(SayRefused::Override(OverrideError::OtherCommand(_)))
            ),
            "{case}: {other:?}"
        );
    }
}

/// A statement about a server for which nobody can speak has its row and the answer of one that counts, and
/// it counts for nothing, also once the server is one that a look asks and after a start. The answer names
/// no other thing than what the person said, and it does not say that the store kept it.
/// Breaks: the statement is kept in each case. It is refused. The answer says which of the two it was.
#[test]
fn a_statement_that_does_not_count_has_the_same_answer_and_no_effect() {
    let word = current(address(AT_ZONE[3]));
    let (zone, mut server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
    let silent = |server: &Server| {
        let mut look = server.whole_look(&zone.file());
        look.seen.servers.servers[0].1 = ZoneAnswers::default();
        look
    };
    let seen = server.mark();
    let answer = server.say_for_nothing("nothing", word, &seen).unwrap();
    assert!(answer.contains("192.0.2.53:53"), "{answer}");
    assert!(!answer.contains("kept"), "{answer}");
    assert!(answer.ends_with("The next look shows what is still missing"));
    let row = server.override_row("nothing").unwrap();
    assert_eq!(row.state, AuditState::Applied);
    for start in ["first", "second"] {
        assert_eq!(server.facts(), [], "{start}");
        assert!(!server.has_receipt(), "{start}");
        needs_another(&zone, &server, &silent(&server), start);
        // The answer of the row, and not of what counts now.
        let again = server.say_at("nothing", word, &seen, Authority::Socket);
        assert_eq!(again.unwrap(), answer);
        assert_eq!(server.facts(), [], "{start}");
        drop(server);
        server = zone.start();
    }
    assert_eq!(server.say("counts", word).unwrap(), answer);
    let counts = server.override_row("counts").unwrap();
    assert_eq!((&counts.said, &counts.shown), (&row.said, &row.shown));
    server.step(&silent(&server)).unwrap();
    assert_eq!(zone.stage(), RolloverStage::Idle);
    zone.is_clean("a statement");
}

/// A statement that is made again keeps the first one, so a step that rests on it goes on. The second
/// command has its own row.
/// Break: the second one takes the place of the first.
#[test]
fn a_step_goes_on_after_the_same_statement_again() {
    let (zone, server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
    let words = [current(address(AT_ZONE[3])), parent(true)];
    for (word, name) in words.into_iter().zip(["server", "parent"]) {
        server.say(name, word).unwrap();
    }
    let mut look = server.whole_look(&zone.file());
    look.seen.servers.servers[0].1 = ZoneAnswers::default();
    let facts = server.facts();
    for (word, name) in words.into_iter().zip(["server-2", "parent-2"]) {
        server.say(name, word).unwrap();
        assert!(server.override_row(name).is_some(), "{name}");
    }
    server.say("parent-3", parent(false)).unwrap();
    assert_eq!(server.facts(), facts);
    server.step(&look).unwrap();
    assert_eq!(zone.stage(), RolloverStage::Idle);
}

/// Nobody reached one server of the parent, so nobody knows each server that it names for the zone. A
/// person who looked at the DS records alone ends no wait for these servers, also where the list was whole
/// at that time. One who also looked at the name servers does, before and after a narrower statement.
/// Breaks: the scope is not kept. It is not asked. The narrower statement takes the place of the wider one.
#[test]
fn a_statement_about_the_parent_counts_for_what_the_person_looked_at() {
    for (says, goes_on) in [
        (&[false][..], false),
        (&[true], true),
        (&[false, true], true),
        (&[true, false], true),
    ] {
        let (zone, server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
        for (number, names_servers) in says.iter().enumerate() {
            let name = format!("k{number}");
            server.say(&name, parent(*names_servers)).unwrap();
        }
        let mut look = server.whole_look(&zone.file());
        look.seen.servers.is_listed = false;
        look.seen.lacks_parent_alone = true;
        let silent = (address(2), signer::ParentServerSeen::Silent);
        look.parent.now.servers.push(silent);
        if !goes_on {
            needs_another(&zone, &server, &look, &format!("{says:?}"));
            // The DS records are what the person looked at.
            look.seen.servers.is_listed = true;
        }
        server.step(&look).unwrap();
        assert_eq!(zone.stage(), RolloverStage::Idle, "{says:?}");
    }
}

/// The stored answer to a statement about the parent is for an admin, as the statement is. A person who is
/// one no more gets the own words of the other three.
/// Break: the right is asked after the stored answer.
#[test]
fn a_stored_answer_about_the_parent_needs_an_admin() {
    for (word, way) in words() {
        let (_zone, server) = Zoned::doubled(KeyMode::Csk, other_goal(word));
        let seen = server.mark();
        let admin = account(Rights::of_role(Role::Admin), 0);
        let answer = server.say_at("k", word, &seen, admin).unwrap();
        let again = server.say_at("k", word, &seen, account(on_all_zones(), 0));
        match way {
            OverrideWay::StateParent => assert!(
                matches!(
                    again,
                    Err(SayRefused::Command(CommandError::NotAllowed { .. }))
                ),
                "{again:?}"
            ),
            _ => assert_eq!(again.unwrap(), answer),
        }
    }
}

/// One account can make 200 choices and statements about a zone in a day, because each one is a row that no
/// prune takes. The next one writes nothing, and it hears when it is possible. An answer that the ledger has, a
/// goal that is chosen already, another person and the socket are not in its way, and a row of the day before
/// does not count. A change of the goal to a cancel is never refused.
/// Breaks: the count is asked before the stored answer. It has the rows of each person. It has no time. The
/// socket has the bound too. A cancel has it. A cancel that is chosen already has none.
#[test]
fn one_account_has_a_bound_of_words() {
    let (_zone, server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
    let [_, _, stated, _] = words().map(|(word, _)| word);
    let say = |name: &str, word| {
        let account = account(Rights::of_role(Role::Admin), 0);
        server.say_at(name, word, &server.mark(), account)
    };
    let now = server.manager.wall_now();
    let put = |name: String, actor: &str, before: i64| {
        let command = CommandId::new(name).unwrap();
        let row = NewOverride {
            audit: rand::random(),
            command: &command,
            apex: &wire(APEX),
            asked: OverrideWay::StateServer,
            actor,
            by: &tadoru_core::Acting::server(),
            shown: "",
            said: "",
        };
        let at = UnixSeconds::new(now - before);
        let ledger = &server.manager.control;
        ledger.record_override(&row, at).unwrap();
        let end = state::OverrideEnd::Applied("said");
        ledger.end_override(&row, end, at).unwrap();
    };
    for at in 0..199 {
        put(format!("own-{at}"), "a", 60);
        put(format!("other-{at}"), "b", 60);
    }
    for at in 0..5 {
        put(format!("other-more-{at}"), "b", 60);
        put(format!("old-{at}"), "a", 24 * 60 * 60 + 60);
    }
    let answer = say("the-last", stated).unwrap();
    let is_full = |name: &str, word| {
        let refused = say(name, word).unwrap_err();
        let SayRefused::TooMany { next, .. } = refused else {
            panic!("{name}: {refused:?}");
        };
        assert!(server.override_row(name).is_none(), "{name}");
        (next, refused.to_string())
    };
    let (next, words) = is_full("one-more", stated);
    assert_eq!(next.value(), now - 60 + 24 * 60 * 60);
    let time = crate::command::witness::utc_text(next.value());
    assert!(words.contains("200") && words.contains(&time), "{words}");
    assert!(words.contains("`tadoru zone signing rollover` on the host"));

    assert_eq!(say("the-last", stated).unwrap(), answer);
    say("chosen", FINISH).unwrap();
    server.say("on-the-socket", stated).unwrap();
    is_full("finish-again", RolloverWord::Finish { again: true });
    say("cancel", CANCEL).unwrap();
    assert_eq!(server.goal().unwrap().choice, RolloverChoice::Cancel);
    is_full("cancel-again", RolloverWord::Cancel { again: true });
    is_full("back", FINISH);
}
