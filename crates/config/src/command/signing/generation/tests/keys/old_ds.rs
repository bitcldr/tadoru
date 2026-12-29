//! The word of an admin that the old DS records of a name are gone: it lets one command sign the name
//! again, and it counts from the end of that command on, and not before.

use std::panic::{AssertUnwindSafe, catch_unwind};

use state::{AuditState, EndsMark, OverrideEnd, OverrideRow, OverrideWay};
use tadoru_core::account::Role;
use tadoru_core::rights::Rights;

use super::super::turns::outside;
use super::brought::Bare;
use super::firsts::First;
use super::imports::Pem;
use super::on::{account, ended, on, with_new_key};
use super::*;
use crate::command::SeenVersions;
use crate::command::hooks::{CRASH_BEFORE, CrashBefore};
use crate::command::signing::first::{OLD_DS_IS_GONE, OldDsWay};
use crate::command::signing::on::{KeyOutcome, SignOn, SignOnError};
use crate::command::signing::serial_room::Signs;
use crate::command::signing::turn::OldDsGone;
use crate::command::signing::word_bound::tests::{is_refused, says};

/// The mark of the ends that are open now.
fn mark(server: &Server) -> Option<EndsMark> {
    let ends = server.manager.control.open_ends(&wire(APEX)).unwrap();
    ends.map(|ends| ends.mark)
}

fn gone(ask: SignOn, mark: Option<EndsMark>) -> SignOn {
    SignOn {
        old_ds_is_gone: mark,
        ..ask
    }
}

/// The audit row of the word that came with the command `name`.
fn word(server: &Server, name: &str) -> Option<OverrideRow> {
    let id = CommandId::new(name).unwrap();
    server.manager.control.signing_override(&id).unwrap()
}

fn is_signed(server: &Server) -> bool {
    server.serves().is_ok() && server.zone().signed().is_some()
}

/// The way that a refusal for an old DS record names.
fn way_of(refused: &SignOnError) -> OldDsWay {
    match refused {
        SignOnError::OldDs { way, .. } => *way,
        other => panic!("{other:?}"),
    }
}

/// Stop `run` at `at`, as a crash does.
fn cut(at: CrashBefore, run: impl FnOnce()) {
    CRASH_BEFORE.with(|crash| crash.set(Some(at)));
    let done = catch_unwind(AssertUnwindSafe(run));
    CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(done.is_err(), "{at:?}");
}

/// A zone whose signing ended twice, by an override that has its end and by one with no known end.
struct Ended {
    disk: Disk,
    keys: Store,
    case: &'static str,
}

impl Ended {
    /// A zone that takes the settings and a key, one that takes the settings alone, and one that takes a
    /// key alone. Each one is made when its turn comes, because the end of a disk closes the signing.
    fn all() -> [fn() -> Self; 3] {
        let both = || {
            let zone = Bare::new(false);
            Self::of("both", zone.disk, zone.keys)
        };
        let settings = || {
            let zone = Bare::new(true);
            Self::of("the settings", zone.disk, zone.keys)
        };
        let key = || {
            let zone = First::new((true, false));
            Self::of("a key", zone.disk, zone.keys)
        };
        [both, settings, key]
    }

    /// A zone with its settings and its key, which waits for the word alone.
    fn waits() -> Self {
        let first = First::new((true, true));
        Self::of("the word", first.disk, first.keys)
    }

    fn of(case: &'static str, disk: Disk, keys: Store) -> Self {
        let zone = Self { disk, keys, case };
        let server = zone.start();
        ended(&server, "one", OverrideEnd::Applied("yes"));
        ended(&server, "three", OverrideEnd::Unknown);
        zone
    }

    fn start(&self) -> Server {
        self.disk
            .start_with(Clock::Synchronized, T0, self.keys.clone())
    }
}

/// The word with the mark of all open ends signs the name again, for each change that turns signing on. A
/// mark of other ends is refused with the new one. The audit has the word, and a repeat gets its answer,
/// also when its mark is an old one and after a start.
/// Breaks: the gate passes for each mark. The mark is compared before the look at the ledger. The word
/// clears nothing.
#[test]
fn the_word_of_an_admin_signs_a_name_again() {
    for zone in Ended::all() {
        let zone = zone();
        let case = zone.case;
        let server = zone.start();
        let refused = server.on("k0", &on()).unwrap_err();
        assert_eq!(way_of(&refused), OldDsWay::Answer, "{case}");
        let old = mark(&server);
        let text = refused.to_string();
        let option = format!("--old-ds-is-gone {}", old.unwrap());
        for part in ["leave at ", "by command one", "by command three", &option] {
            assert!(text.contains(part), "{case}: {text}");
        }
        assert!(text.contains(OLD_DS_IS_GONE), "{case}: {text}");

        ended(&server, "another", OverrideEnd::Applied("yes"));
        let refused = server.on("k1", &gone(on(), old)).unwrap_err();
        assert_eq!(way_of(&refused), OldDsWay::AnswerAgain, "{case}");
        let new = mark(&server);
        assert!(refused.to_string().contains(&new.unwrap().to_string()));
        assert!(!is_signed(&server), "{case}");
        assert!(word(&server, "k0").is_none() && word(&server, "k1").is_none());

        let done = server.on("k2", &gone(on(), new)).unwrap();
        assert!(is_signed(&server), "{case}");
        let row = word(&server, "k2").unwrap();
        assert_eq!(row.state, AuditState::Applied, "{case}");
        assert_eq!(row.said, OLD_DS_IS_GONE);
        assert!(row.shown.contains("by command another"), "{}", row.shown);
        assert_eq!(mark(&server), None, "{case}");

        for server in [server, zone.start()] {
            let again = server.on("k2", &gone(on(), new));
            assert_eq!(again.unwrap(), done, "{case}");
            let other = server.on("k2", &gone(on(), old));
            assert!(other.is_err(), "{case}: {other:?}");
            let nothing = server.on("k3", &gone(on(), new));
            assert!(
                matches!(nothing, Err(SignOnError::NoOldDs(_))),
                "{case}: {nothing:?}"
            );
            assert!(server.on("k4", &on()).is_ok(), "{case}");
        }
    }
}

/// An account that can turn signing on and is no admin gets the ends and no mark, also when it gives the
/// right one. No change follows.
/// Breaks: the role is not asked for. The refusal gives the mark to each account.
#[test]
fn an_admin_alone_gives_the_word() {
    for zone in Ended::all()
        .into_iter()
        .chain([Ended::waits as fn() -> Ended])
    {
        let zone = zone();
        let case = zone.case;
        let server = zone.start();
        let open = mark(&server);
        let operator = || account(Rights::of_role(Role::Operator), 0);
        for (name, ask) in [("k0", on()), ("k1", gone(on(), open))] {
            let refused = server.on_by(name, &ask, operator()).unwrap_err();
            assert_eq!(way_of(&refused), OldDsWay::AskAnAdmin, "{case}");
            let text = refused.to_string();
            assert!(text.contains("An admin has to say"), "{case}: {text}");
            assert!(text.contains("by command three"), "{case}: {text}");
            assert!(!text.contains(&open.unwrap().to_string()), "{case}: {text}");
            assert!(word(&server, name).is_none(), "{case}");
        }
        assert!(!is_signed(&server) && mark(&server) == open, "{case}");
        let admin = account(Rights::of_role(Role::Admin), 0);
        server.on_by("k2", &gone(on(), open), admin).unwrap();
        assert_eq!(mark(&server), None, "{case}");
    }
}

/// An import into a zone that waits for its first signature after an end of its signing names the command
/// that turns the signing off, which a running server takes.
/// Break: the refusal sends a person to take the table out of `zone.toml` by hand.
#[test]
fn an_import_after_an_end_names_signing_off() {
    let zone = Ended::waits();
    let server = zone.start();
    let key = Pem::of(&octets_of(&new_file(APEX, 3)));
    let refused = server.import("k0", &key).unwrap_err();
    assert_eq!(way_of(&refused), OldDsWay::ImportFirst);
    let said = refused.to_string();
    assert!(
        said.contains("run tadoru zone signing off example-test, import the key"),
        "{said}"
    );
}

/// An admin at the bound of a day gives no more words that an old DS record is gone, also where the last one of
/// them came between the look and the write. The audit has no row of the refusal, and the socket gives the word.
/// The last one of a day clears the ends, and a repeat gets its answer.
/// Breaks: the word has no bound. The first look alone asks for it. The socket has it.
#[test]
fn an_admin_has_a_bound_of_words_of_a_day() {
    let admin = || account(Rights::of_role(Role::Admin), 0);
    let fills = |manager: &ConfigManager, count| {
        let apex = dns_proto::Name::from_text(APEX).unwrap();
        let actor = tadoru_core::Acting::server();
        says(manager, (&apex, actor.id(), OverrideWay::Resume), count);
    };
    for (at, zone) in Ended::all()
        .into_iter()
        .chain([Ended::waits as fn() -> Ended])
        .enumerate()
    {
        for late in [false, true] {
            let zone = zone();
            let case = format!("{}, late: {late}", zone.case);
            let server = zone.start();
            let open = mark(&server);
            let ask = gone(on(), open);
            fills(&server.manager, 199);
            // The word alone needs one turn.
            let hooked = match late && at < 3 {
                true => Some(outside(move |manager, run| {
                    fills(manager, usize::from(run == 1))
                })),
                false => {
                    fills(&server.manager, 1);
                    None
                }
            };
            let refused = server.on_by("k", &ask, admin()).unwrap_err();
            drop(hooked);
            let SignOnError::TooMany { next, .. } = &refused else {
                panic!("{case}: {refused:?}");
            };
            is_refused(&server.manager, *next, &refused.to_string(), "on");
            let id = CommandId::new("k").unwrap();
            let has_row = server.manager.control.get(&id).unwrap().is_some();
            // A change that is refused in a later turn can have its row as failed.
            assert!(late || !has_row, "{case}");
            assert!(word(&server, "k").is_none(), "{case}");
            assert!(!is_signed(&server) && mark(&server) == open, "{case}");
            server.on("socket", &ask).unwrap();
            assert_eq!(mark(&server), None, "{case}");
        }
        let zone = zone();
        let server = zone.start();
        let ask = gone(on(), mark(&server));
        fills(&server.manager, 199);
        let done = server.on_by("k", &ask, admin()).unwrap();
        assert_eq!(mark(&server), None, "{}", zone.case);
        assert_eq!(server.on_by("k", &ask, admin()).unwrap(), done);
    }
}

/// The role is asked for again in the turn that writes the word. An admin whose rights are too old by
/// then writes none.
/// Break: the first turn alone asks.
#[test]
fn the_turn_that_writes_the_word_asks_for_the_role() {
    for zone in Ended::all() {
        let zone = zone();
        let case = zone.case;
        let server = zone.start();
        let open = mark(&server);
        let (_hooked, runs) = outside(|_, _| std::thread::sleep(std::time::Duration::from_secs(4)));
        let admin = account(Rights::of_role(Role::Admin), 17);
        let refused = server.on_by("k", &gone(on(), open), admin);
        let is_late = matches!(refused, Err(SignOnError::Command(CommandError::TooLate)));
        assert!(is_late, "{case}: {refused:?}");
        assert!(runs.get() > 0, "{case}: too old before the run");
        assert!(word(&server, "k").is_none(), "{case}");
        assert!(!is_signed(&server) && mark(&server) == open, "{case}");
    }

    // The turn that writes the word alone.
    let zone = Ended::waits();
    let server = zone.start();
    let open = mark(&server);
    let admin = account(Rights::of_role(Role::Admin), 60);
    let refused = server.on_by("k", &gone(on(), open), admin);
    let is_late = matches!(refused, Err(SignOnError::Command(CommandError::TooLate)));
    assert!(is_late, "{refused:?}");
    assert!(word(&server, "k").is_none() && mark(&server) == open);
}

/// The look at the signature itself counts the word for its own name and for the ends that the person saw
/// alone, because an end can come after the question was asked.
/// Breaks: the mark is not compared there. The name is not compared.
#[test]
fn a_signature_takes_the_word_for_its_name_and_its_ends_alone() {
    let zone = Ended::waits();
    let server = zone.start();
    let word = |apex: &str, mark: Option<EndsMark>| OldDsGone {
        command: CommandId::new("k").unwrap(),
        apex: dns_proto::Name::from_text(apex).unwrap(),
        mark: mark.unwrap(),
        acting: tadoru_core::Acting::socket("a person"),
        audit: [7; 16],
        shown: String::new(),
    };
    let signs = |word: &OldDsGone| {
        let first = server
            .manager
            .may_sign_first(&server.zone(), Signs::Server, Some(word));
        first.is_ok()
    };
    let own = server.zone().apex().to_string();
    let old = mark(&server);
    assert!(signs(&word(&own, old)));
    assert!(!signs(&word("other.test", old)));
    ended(&server, "another", OverrideEnd::Applied("yes"));
    assert!(!signs(&word(&own, old)));
    assert!(signs(&word(&own, mark(&server))));
}

/// While the word waits for the end of its command, the ends are open for each other command, for a
/// renewal, and for the start itself until it ended the command. Then the word counts.
/// Breaks: a word at `received` clears. The gate passes for another command. The word counts from the
/// decision on.
#[test]
fn a_word_counts_from_the_end_of_its_command_on() {
    for has_start in [false, true] {
        for zone in Ended::all() {
            let zone = zone();
            let case = format!("{}, {has_start}", zone.case);
            let server = zone.start();
            let open = mark(&server);
            const NO_END: &str =
                "CREATE TRIGGER no_end BEFORE UPDATE ON commands WHEN NEW.state = 'activated'
                 BEGIN SELECT RAISE(ABORT, 'the ledger takes no write, for a test'); END";
            zone.disk.outside(NO_END);
            let done = server.on("k", &gone(on(), open));
            assert!(done.is_err(), "{case}: {done:?}");
            let waits = |server: &Server| {
                let row = word(server, "k").unwrap();
                assert_eq!(row.state, AuditState::Received, "{case}");
                assert_eq!(mark(server), open, "{case}");
                let other = server.on("other", &with_new_key());
                assert!(other.is_err(), "{case}: {other:?}");
                let renewed = format!("{:?}", server.renew(T0));
                assert!(!renewed.contains("Made"), "{case}: {renewed}");
            };
            waits(&server);
            let server = if has_start {
                drop(server);
                // A start takes no trigger that is not its own, so it comes back once the store is open.
                zone.disk.outside("DROP TRIGGER no_end");
                AT_START.set(Some(NO_END));
                let server = zone.start();
                waits(&server);
                server
            } else {
                server
            };
            zone.disk.outside("DROP TRIGGER no_end");
            assert!(server.settle().is_empty(), "{case}");
            server.manager.settle_signing(at(40));
            assert_eq!(server.state("k"), CommandState::Activated, "{case}");
            let row = word(&server, "k").unwrap();
            assert_eq!(row.state, AuditState::Applied, "{case}");
            assert_eq!(mark(&server), None, "{case}");
            assert!(is_signed(&server), "{case}");
        }
    }
}

/// A word whose command fails, before or at the write of the decision, fails with it and clears nothing.
/// So the next command asks again, and one with the word works.
/// Breaks: a failed word clears. The word stays at `received` after the command failed.
#[test]
fn a_word_whose_command_failed_clears_nothing() {
    for has_start in [false, true] {
        for zone in Ended::all() {
            let zone = zone();
            let case = format!("{}, {has_start}", zone.case);
            let server = zone.start();
            let open = mark(&server);
            zone.disk.outside(
                "CREATE TRIGGER no_decision BEFORE INSERT ON signing_decisions
                 BEGIN SELECT RAISE(ABORT, 'the disk takes no write, for a test'); END",
            );
            let done = server.on("k", &gone(on(), open));
            assert!(done.is_err(), "{case}: {done:?}");
            zone.disk.outside("DROP TRIGGER no_decision");
            let server = if has_start {
                drop(server);
                zone.start()
            } else {
                assert!(server.settle().is_empty(), "{case}");
                server
            };
            assert_eq!(server.state("k"), CommandState::Failed, "{case}");
            let row = word(&server, "k").unwrap();
            assert_eq!(row.state, AuditState::Failed, "{case}");
            assert_eq!(mark(&server), open, "{case}");
            assert!(!is_signed(&server), "{case}");
            let refused = server.on("k1", &on()).unwrap_err();
            assert_eq!(way_of(&refused), OldDsWay::Answer, "{case}");
            assert!(server.on("k", &gone(on(), open)).is_err(), "{case}");
            assert!(server.on("k2", &gone(on(), open)).is_ok(), "{case}");
            assert!(is_signed(&server) && mark(&server).is_none(), "{case}");
        }
    }
}

/// A zone with its settings and its key needs the word alone. The command then changes no file and makes
/// no decision, and the next renewal signs.
/// Breaks: the word is not written. The renewal is not told.
#[test]
fn a_zone_that_waits_for_the_word_alone_gets_signed_by_its_renewal() {
    let zone = Ended::waits();
    let server = zone.start();
    let (open, key) = (mark(&server), zone.keys.identity(CURRENT));
    assert!(format!("{:?}", server.renew(T0)).contains("OldDs"));
    let states = || {
        let (mut seen, now) = (SeenVersions::default(), std::time::SystemTime::now());
        let signing = server.manager.zones().signing();
        let renewals = signing.renewals(&mut seen, now).into_iter();
        renewals.map(|renewal| renewal.state).collect::<Vec<_>>()
    };
    let before = states();
    let done = server.on("k", &gone(on(), open)).unwrap();
    assert_eq!(
        (done.revision, done.key.clone()),
        (None, KeyOutcome::InPlaceBefore)
    );
    assert!(states() != before, "nothing wakes the renewal");
    let row = word(&server, "k").unwrap();
    assert_eq!(row.state, AuditState::Applied);
    assert_eq!((mark(&server), zone.keys.identity(CURRENT)), (None, key));
    assert!(!is_signed(&server) && !zone.disk.is_open());
    assert_eq!(server.on("k", &gone(on(), open)).unwrap(), done);
    server.renew(T0);
    assert!(is_signed(&server));
}

/// The id `k` with the mark of other ends, or with no mark, is another command than the one with `open`.
fn is_another(server: &Server, open: Option<EndsMark>) {
    let other = EndsMark::from_text(&"0".repeat(32));
    assert!(other.is_some() && other != open);
    for mark in [other, None] {
        let refused = server.on("k", &gone(on(), mark)).unwrap_err().to_string();
        assert!(
            refused.contains("names another command"),
            "{mark:?}: {refused}"
        );
    }
}

/// The two rows of that command have no decision. A cut can leave the word alone: a start then says that
/// it failed, and a repeat gets that end and changes nothing. A later cut leaves the row of the command
/// too, and a start gives the word its end.
/// Breaks: a word alone is applied. The word has no end after the row of its command. The repeat runs again. A
/// repeat with another mark, or with none, gets the answer of the word.
#[test]
fn each_cut_of_the_word_alone_has_an_end() {
    for at in [CrashBefore::Rows, CrashBefore::Mark] {
        let zone = Ended::waits();
        let server = zone.start();
        let open = mark(&server);
        cut(at, || drop(server.on("k", &gone(on(), open))));
        let id = CommandId::new("k").unwrap();
        let has_row = server.manager.control.get(&id).unwrap().is_some();
        assert_eq!(has_row, at == CrashBefore::Mark, "{at:?}");
        let row = word(&server, "k").unwrap();
        assert_eq!(row.state, AuditState::Received, "{at:?}");
        assert_eq!(mark(&server), open, "{at:?}");
        assert!(
            format!("{:?}", server.renew(T0)).contains("OldDs"),
            "{at:?}"
        );
        if !has_row {
            let again = server.on("k", &gone(on(), open)).unwrap_err();
            let waits = matches!(again, SignOnError::Command(CommandError::NotSettled { .. }));
            assert!(waits, "{at:?}: {again:?}");
        }
        is_another(&server, open);
        drop(server);
        let server = zone.start();
        let row = word(&server, "k").unwrap();
        let again = server.on("k", &gone(on(), open));
        if has_row {
            assert_eq!(row.state, AuditState::Applied, "{at:?}");
            assert_eq!(again.unwrap().key, KeyOutcome::InPlaceBefore, "{at:?}");
        } else {
            assert_eq!(row.state, AuditState::Failed, "{at:?}");
            let failed = matches!(
                again,
                Err(SignOnError::Command(CommandError::AlreadyFailed { .. }))
            );
            assert!(failed, "{at:?}: {again:?}");
            assert_eq!(mark(&server), open, "{at:?}");
            assert!(
                format!("{:?}", server.renew(T0)).contains("OldDs"),
                "{at:?}"
            );
            server.on("k2", &gone(on(), open)).unwrap();
        }
        assert_eq!(mark(&server), None, "{at:?}");
        is_another(&server, open);
        server.renew(T0);
        assert!(is_signed(&server), "{at:?}");
    }
}

/// A cut left the word with no row of its command, and another change took the id. Its row says nothing of
/// the word, so the word failed and the ends stay open.
/// Breaks: each row of the id ends the word. The row of the signing of another name ends it.
#[test]
fn a_row_of_another_change_clears_nothing() {
    type Takes = fn(&Server);
    let takes: [(&str, Takes); 3] = [
        ("an update of another zone", |server| {
            server.update("k", 7).unwrap();
        }),
        ("a save", |server| {
            let note = crate::command::journal::updates::tests::note();
            server.manager.submit(command("k", note), at(30)).unwrap();
        }),
        ("the signing of another name", |server| {
            let other = EndsMark::from_text(&"0".repeat(32)).unwrap();
            let words = format!("signing on: new key false, old DS records gone {other}");
            let zone = ZoneId::new("lab-test").unwrap();
            let summary = crate::command::signing::import::says_in_place(&zone, &words);
            let new = command("k", crate::command::journal::updates::tests::note());
            let (id, origin, by) = (&new.id, &new.origin, &new.acting);
            let ledger = &server.manager.control;
            let made = ledger.record_unchanged(id, origin, by, &summary, zone.as_str(), at(30));
            assert!(matches!(made, Ok(state::Outcome::Recorded(()))), "{made:?}");
        }),
    ];
    let ways = [false, true].into_iter().cycle();
    for ((case, takes), has_start) in takes.into_iter().zip(ways) {
        let zone = Ended::waits();
        let server = zone.start();
        let open = mark(&server);
        let ask = gone(on(), open);
        let server = if has_start {
            cut(CrashBefore::Rows, || drop(server.on("k", &ask)));
            takes(&server);
            assert_eq!(server.state("k"), CommandState::Activated, "{case}");
            drop(server);
            zone.start()
        } else {
            // Neither the row of the command nor the end of the word goes in.
            zone.disk.outside(
                "CREATE TRIGGER no_row BEFORE INSERT ON commands
                 BEGIN SELECT RAISE(ABORT, 'the ledger takes no write, for a test'); END;
                 CREATE TRIGGER no_end BEFORE UPDATE ON signing_overrides
                 BEGIN SELECT RAISE(ABORT, 'the ledger takes no write, for a test'); END",
            );
            assert!(server.on("k", &ask).is_err(), "{case}");
            zone.disk
                .outside("DROP TRIGGER no_row; DROP TRIGGER no_end");
            let state = word(&server, "k").unwrap().state;
            assert_eq!(state, AuditState::Received, "{case}");
            takes(&server);
            assert_eq!(server.state("k"), CommandState::Activated, "{case}");
            server.manager.settle_signing(at(40));
            server
        };
        assert_eq!(
            word(&server, "k").unwrap().state,
            AuditState::Failed,
            "{case}"
        );
        assert_eq!(mark(&server), open, "{case}");
        assert!(
            format!("{:?}", server.renew(T0)).contains("OldDs"),
            "{case}"
        );
        server.on("k2", &gone(on(), open)).unwrap();
        assert_eq!(mark(&server), None, "{case}");
    }
}

/// A restore brings a word whose command has no end. Nothing says what became of it, so it clears nothing,
/// and a repeat is told so. A new command with the word works.
/// Break: a restore or the start after it applies the word.
#[test]
fn a_restore_clears_nothing_by_a_word_with_no_end() {
    let zone = Ended::waits();
    let server = zone.start();
    let open = mark(&server);
    cut(CrashBefore::Rows, || {
        drop(server.on("k", &gone(on(), open)))
    });
    let ledger = &server.manager.control;
    let ended = state::settle_restored_overrides(ledger, None, at(30)).unwrap();
    assert_eq!(ended, 1);
    drop(server);
    let server = zone.start();
    server.manager.settle_signing(at(40));
    assert_eq!(word(&server, "k").unwrap().state, AuditState::Unknown);
    assert_eq!(mark(&server), open);
    assert!(format!("{:?}", server.renew(T0)).contains("OldDs"));
    let again = server.on("k", &gone(on(), open));
    assert!(matches!(again, Err(SignOnError::NotKnown(_))), "{again:?}");
    server.on("k2", &gone(on(), open)).unwrap();
    assert_eq!(mark(&server), None);
    server.renew(T0);
    assert!(is_signed(&server));
}

/// The ledger does not take the end of the word after the row of its command. The ends are open until a
/// later try of the running server gives the word its end.
/// Break: an end that failed is not tried again.
#[test]
fn an_end_of_the_word_that_failed_comes_later() {
    let zone = Ended::waits();
    let server = zone.start();
    let open = mark(&server);
    zone.disk.outside(
        "CREATE TRIGGER no_end BEFORE UPDATE ON signing_overrides
         BEGIN SELECT RAISE(ABORT, 'the ledger takes no write, for a test'); END",
    );
    server.on("k", &gone(on(), open)).unwrap();
    server.renew(T0);
    assert!(mark(&server) == open && !is_signed(&server));
    zone.disk.outside("DROP TRIGGER no_end");
    server.manager.settle_signing(at(40));
    assert_eq!(word(&server, "k").unwrap().state, AuditState::Applied);
    assert_eq!(mark(&server), None);
    server.renew(T0);
    assert!(is_signed(&server));
}

/// A word that nothing asks for is refused: with no end, and for a zone that is signed.
/// Break: the mark is ignored where nothing asks for it.
#[test]
fn a_word_that_nothing_asks_for_is_refused() {
    let other = {
        let zone = Ended::waits();
        mark(&zone.start())
    };
    let bare = Bare::new(false);
    let server = bare.start();
    let refuses = |name: &str| {
        let refused = server.on(name, &gone(on(), other));
        assert!(
            matches!(refused, Err(SignOnError::NoOldDs(_))),
            "{refused:?}"
        );
        assert!(word(&server, name).is_none());
    };
    refuses("k0");
    server.on("k1", &on()).unwrap();
    refuses("k2");
}

/// A text names the first ten ends and counts the rest. The mark covers all of them.
/// Breaks: the text names each end. The mark covers the named ones alone.
#[test]
fn a_text_names_ten_ends() {
    let bare = Bare::new(false);
    let server = bare.start();
    let mut marks = Vec::new();
    for count in 1..=12 {
        ended(&server, &"e".repeat(count), OverrideEnd::Applied("yes"));
        marks.push(mark(&server).unwrap());
        let text = server.on("k", &on()).unwrap_err().to_string();
        assert_eq!(text.matches("leave at ").count(), count.min(10), "{text}");
        let rest = format!("and {} more", count.saturating_sub(10));
        assert_eq!(text.contains(&rest), count > 10, "{text}");
    }
    let shown: std::collections::BTreeSet<_> = marks.iter().map(ToString::to_string).collect();
    assert_eq!(shown.len(), 12);
    let refused = server.on("k", &gone(on(), Some(marks[9]))).unwrap_err();
    assert_eq!(way_of(&refused), OldDsWay::AnswerAgain);
    server.on("k", &gone(on(), Some(marks[11]))).unwrap();
}
