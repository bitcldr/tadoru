//! The start of a rollover of a ZSK by a person: what it needs and what it does not, its answer, and what
//! each cut leaves. The start of any rollover that a request asks for a second time is here too.

use state::GoalChoice;
use tadoru_core::Role;
use tadoru_core::rights::{Authority, Rights};

use super::super::on::{account, on_all_zones};
use super::start::is_not_settled;
use super::*;
use crate::command::signing::rollover::start::{StartRefused, StartedDs};

const ZSK: KeyRole = KeyRole::Zsk;

/// The new ZSK is in the file of `zone` and signs nothing, and the row of the zone says that this server
/// made it. No goal is there, because a ZSK needs none.
fn is_published(zone: &Zoned, server: &Server, case: &str) {
    assert_eq!(zone.stage(), RolloverStage::ZskPublished, "{case}");
    let served = server.served();
    let own = Some(*zone.file().identity().octets());
    assert_eq!((served.key, served.started), (own, own), "{case}");
    assert!(served.ds_ready.is_some(), "{case}");
    assert_eq!(server.goal(), None, "{case}");
}

/// A person starts the rollover of a ZSK that is young, or that never changes by itself. The server starts
/// none of the two. The answer has the tag of the new ZSK, and no DS record and no word of a parent. A
/// repeat gets it too, after a start of the server and after each later step.
/// Breaks: the age is asked of a person too. It is asked of nobody. The answer is the one of a KSK. The row
/// has the tag of the KSK.
#[test]
fn a_person_starts_the_rollover_of_a_zsk_of_any_age() {
    for days in [90, 0] {
        let case = format!("{days}");
        let (zone, mut server) = match days {
            0 => Zoned::ready(KeyRole::Ksk),
            _ => {
                let zone = Zoned::split();
                let server = zone.start();
                server.ripen(&zone.file(), 1);
                (zone, server)
            }
        };
        assert!(matches!(server.begin(), Err(NotRolled::NotDue)), "{case}");
        let ksk = signer::first_ds_key(&zone.file());
        let started = server.start_of("start", ZSK).unwrap();
        is_published(&zone, &server, &case);
        assert_eq!(signer::first_ds_key(&zone.file()), ksk, "{case}");
        let new = zone.incoming().remove(0);
        assert_eq!(new.key().role(), ZSK, "{case}");
        assert_eq!(started.tag, new.key().dnskey().key_tag(), "{case}");
        assert_eq!(started.serial, server.serves().ok(), "{case}");
        assert_eq!(started.problem, None, "{case}");
        assert_eq!(started.ds, Ok(StartedDs::NoneOfAZsk), "{case}");
        let text = started.ds.as_ref().unwrap().to_string();
        assert!(text.contains("signs with the new key once"), "{text}");
        assert!(!text.contains("parent") && !text.contains("DS"), "{text}");

        let row = server.row("start");
        let user = String::from("a person");
        assert_eq!(row.origin, ChangeOrigin::Api { user }, "{case}");
        let keys = KeysRow::of(&row).unwrap();
        assert_eq!(keys.kind, KeysKind::ZskRollover, "{case}");
        assert_eq!(keys.what, "start a rollover of the ZSK", "{case}");
        for stage in [
            RolloverStage::ZskPublished,
            RolloverStage::ZskReplaced,
            RolloverStage::Idle,
        ] {
            if stage != RolloverStage::ZskPublished {
                server.step(&server.look(&zone.file())).unwrap();
            }
            assert_eq!(zone.stage(), stage, "{case}");
            for _ in 0..2 {
                let octets = zone.keys.octets(CURRENT);
                let again = server.start_of("start", ZSK).unwrap();
                assert_eq!(again, started, "{case}, {stage:?}");
                assert!(zone.keys.octets(CURRENT) == octets, "{case}, {stage:?}");
                drop(server);
                server = zone.start();
            }
        }
        zone.is_clean(&case);
    }
}

/// An operator can start the rollover of a ZSK, as each other change that only concerns the zone. A person
/// with no right on the zone cannot, and the server is no person. The id of a start that the server made for
/// itself names another command.
/// Breaks: the start needs an admin. It asks for no right. A row of the server answers a person.
#[test]
fn a_start_of_a_zsk_needs_the_right_on_the_zone() {
    let zone = Zoned::split();
    let server = zone.start();
    server.ripen(&zone.file(), 90);
    for authority in [account(Rights::of_role(Role::Viewer), 0), Authority::Server] {
        let refused = server.start_by_whom("k", ZSK, authority);
        assert!(
            matches!(
                refused,
                Err(StartRefused::Command(CommandError::NotAllowed { .. }))
            ),
            "{refused:?}"
        );
        assert!(!server.has_row("k"));
    }
    server.begin().unwrap();
    let [(own, _)] = &zone.steps()[..] else {
        panic!("one row");
    };
    let refused = server.start_of(own, ZSK).unwrap_err();
    assert!(refused.to_string().contains("another command"), "{refused}");
    server.step(&server.look(&zone.file())).unwrap();
    server.step(&server.look(&zone.file())).unwrap();
    server
        .start_by_whom("k", ZSK, account(on_all_zones(), 0))
        .unwrap();
    is_published(&zone, &server, "an operator");
}

/// The server stops at each step of the start of a person. With no decision nothing is left. With one the
/// next start goes on, also with an id that looks like one of the server, and a repeat gets one answer.
/// Breaks: the row has the origin of the server. The name alone says whose start it is.
#[test]
fn the_start_of_a_zsk_by_a_person_goes_on_after_each_cut() {
    let cuts = [
        ("no decision", false),
        ("the decision", true),
        ("the rename", true),
        ("the sync of the rename", true),
        ("the result", true),
    ];
    let names = ["k", "zsk-rollover:k", "key-rollover:k"];
    for (name, (cut, applies)) in names
        .into_iter()
        .flat_map(|name| cuts.map(|cut| (name, cut)))
    {
        let case = format!("{name}, {cut}");
        let (zone, server) = Zoned::ready(KeyRole::Ksk);
        match cut {
            "no decision" => {
                stop_proofs(&zone.disk, None);
                server.store(SerialWitness::fail_next_write);
            }
            "the decision" => {
                stop_proofs(&zone.disk, None);
                server.store(SerialWitness::fail_next_write_after_commit);
            }
            "the rename" => zone.keys.fail("commit", STEP, usize::MAX),
            "the sync of the rename" => zone.keys.fail_the_sync(),
            _ => stop_ledger(&zone.disk),
        }
        let open = server.start_of(name, ZSK);
        assert!(is_not_settled(&open), "{case}: {open:?}");
        drop(server);
        zone.keys.heal();
        match cut {
            "no decision" | "the decision" => let_proofs(&zone.disk),
            "the result" => zone.disk.outside("DROP TRIGGER no_end"),
            _ => {}
        }
        let mut first = None;
        for _ in 0..2 {
            let server = zone.start();
            let again = server.start_of(name, ZSK);
            assert_eq!(again.is_ok(), applies, "{case}: {again:?}");
            match applies {
                true => is_published(&zone, &server, &case),
                false => assert_eq!(zone.keys.identity(CURRENT), Some(zone.from), "{case}"),
            }
            let again = again.ok();
            assert_eq!(first.get_or_insert_with(|| again.clone()), &again, "{case}");
            let rows = server.manager.control.commands_page(None, 100, false);
            let mut rows = rows.unwrap();
            rows.retain(|row| row.id.as_str() == name || row.origin == "signing");
            assert_eq!(rows.len(), 1, "{case}");
            assert_eq!(rows[0].origin, "api", "{case}");
        }
        zone.is_clean(&case);
    }
}

/// The ledger does not read at the start of the server after a decision, so nothing says whose start it is.
/// The change waits, its zone keeps its keys and the rest of the start goes on. It ends as a person asked
/// once the row reads, in this run or at the next start. A row that is not there is of no person, so the
/// change fails and no key stays.
/// Breaks: a read that fails counts as a start of the server. The first read decides for each later try.
#[test]
fn a_start_of_a_person_waits_for_a_ledger_that_does_not_read() {
    for (name, then) in ["zsk-rollover:k", "key-rollover:k"]
        .into_iter()
        .flat_map(|name| ["a later try", "a start", "no row"].map(|then| (name, then)))
    {
        let case = format!("{name}, {then}");
        let (zone, server) = Zoned::ready(KeyRole::Ksk);
        stop_proofs(&zone.disk, None);
        server.store(SerialWitness::fail_next_write_after_commit);
        assert!(is_not_settled(&server.start_of(name, ZSK)), "{case}");
        drop(server);
        let_proofs(&zone.disk);
        // The text is no UTF-8 then, so a read of the whole row fails. The audit and the count of the open
        // commands do not read that text.
        zone.disk.outside(&format!(
            "UPDATE commands SET changes = CAST(x'ff' || CAST(changes AS BLOB) AS TEXT)
             WHERE id = '{name}'"
        ));
        let mut server = zone.start();
        assert_eq!(zone.keys.identity(CURRENT), Some(zone.from), "{case}");
        assert!(zone.disk.is_open(), "{case}");
        assert!(server.start_of("other", ZSK).is_err(), "{case}");
        zone.disk.outside(&match then {
            "no row" => format!("DELETE FROM commands WHERE id = '{name}'"),
            _ => format!(
                "UPDATE commands SET changes = CAST(substr(CAST(changes AS BLOB), 2) AS TEXT)
                 WHERE id = '{name}'"
            ),
        });
        if then == "a start" {
            drop(server);
            server = zone.start();
        } else {
            server.settle();
        }
        assert!(!zone.disk.is_open(), "{case}");
        if then == "no row" {
            assert_eq!(zone.keys.identity(CURRENT), Some(zone.from), "{case}");
            assert_eq!(zone.stage(), RolloverStage::Idle, "{case}");
            continue;
        }
        server.start_of(name, ZSK).unwrap();
        is_published(&zone, &server, &case);
        zone.is_clean(&case);
    }
}

/// A request that comes again with an id of its own starts nothing once its rollover ended, also where it
/// was canceled and the keys are those of before. A person who reads the zone again can start the next one.
/// Breaks: the mark is not compared. It is made from the key that signs, so it is the old one after a cancel.
#[test]
fn a_start_that_comes_again_after_its_rollover_makes_no_key() {
    for (role, choice) in [KeyRole::Ksk, KeyRole::Csk, ZSK]
        .into_iter()
        .flat_map(|role| [GoalChoice::Finish, GoalChoice::Cancel].map(|to| (role, to)))
    {
        let case = format!("{role:?}, {choice:?}");
        let (zone, server) = match role {
            KeyRole::Csk => Zoned::ready(KeyRole::Csk),
            _ => Zoned::ready(KeyRole::Ksk),
        };
        let mark = server.key_mark();
        server.start_of("first", role).unwrap();
        server.choose(choice);
        while zone.stage() != RolloverStage::Idle {
            server.step(&server.whole_look(&zone.file())).unwrap();
        }
        let stands = || (zone.keys.names(), zone.keys.octets(CURRENT));
        let before = stands();
        let again = server.start_at("again", (role, mark), Authority::Socket);
        assert!(
            matches!(again, Err(StartRefused::OtherKeyFile(_))),
            "{case}: {again:?}"
        );
        assert!(!server.has_row("again"), "{case}");
        assert!(stands() == before, "{case}");
        server.start_of("again", role).unwrap();
        assert_eq!(zone.incoming().len(), 1, "{case}");
    }
}
