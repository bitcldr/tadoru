//! An override that ends the signing of a zone which stays: what the person hears, what the zone
//! serves, and what the audit has after each cut.

use dns_proto::Name;
use state::{AuditState, OverrideWay};
use tadoru_core::account::Role;
use tadoru_core::rights::{Authority, Rights};
use tadoru_core::{Acting, ChangeOrigin};

use super::super::on::account;
use super::*;
use crate::command::signing::ask::AskId;
use crate::command::signing::end_signing::NewEnd;
use crate::command::signing::lost::KEYS_DIR;
use crate::command::signing::preview::hooks::RECORDS_READ;
use crate::command::signing::preview::{OfferedWay, OverrideError};
use crate::command::signing::source_at::Found;
use crate::command::signing::word_bound::tests::{is_refused, says};
use crate::watcher::Reconciler;

const ENDED: &str = "the signing ended";

pub(super) fn by_admin() -> crate::command::By {
    let origin = ChangeOrigin::Api {
        user: String::from("ann"),
    };
    (
        origin,
        Authority::Socket,
        Acting::session("a-1", "ann", "s-1", None),
    )
}

fn offers_of(manager: &ConfigManager) -> Result<AskId, String> {
    let signing = manager.zones().signing();
    let shown = signing.preview_override("a-1", &name(APEX)).unwrap();
    let mut ways = shown.ways.into_iter();
    match ways.find(|(way, _)| *way == OverrideWay::Leave).unwrap().1 {
        OfferedWay::Open { ask, .. } => Ok(ask),
        OfferedWay::Closed { reason } => Err(reason),
    }
}

impl Server {
    /// The way `leave` of a new preview, or why it is closed.
    fn offers(&self) -> Result<AskId, String> {
        offers_of(&self.manager)
    }

    fn end_by(
        &self,
        (command, actor, apex): (&str, &str, &Name<'_>),
        ask: &AskId,
    ) -> Result<String, OverrideError> {
        self.manager.end_signing(&NewEnd {
            command: &CommandId::new(command).unwrap(),
            actor,
            by: &by_admin(),
            apex,
            way: OverrideWay::Leave,
            ask,
        })
    }

    pub(super) fn end(&self, ask: &AskId) -> Result<String, OverrideError> {
        self.end_by(("leave", "a-1", &name(APEX)), ask)
    }

    /// Write that a person looked at each end of the signing and said that its DS record is gone.
    pub(super) fn says_the_record_is_gone(&self) {
        let apex = wire(APEX);
        let ledger = &self.manager.control;
        let ends = ledger.open_ends(&apex).unwrap().unwrap();
        let resume = state::NewOverride {
            audit: [9; 16],
            command: &CommandId::new("resume").unwrap(),
            apex: &apex,
            asked: OverrideWay::Resume,
            actor: "a-1",
            by: &by_admin().2,
            shown: "s",
            said: "w",
        };
        ledger.record_resume(&resume, ends.mark, at(30)).unwrap();
        let end = state::OverrideEnd::Applied("gone");
        ledger.end_override(&resume, end, at(31)).unwrap();
    }

    /// The state of the audit row of `command`, with what it says.
    fn audit(&self, command: &str) -> Option<(AuditState, Option<String>)> {
        let command = CommandId::new(command).unwrap();
        let row = self.manager.control.signing_override(&command).unwrap();
        row.map(|row| (row.state, row.result))
    }
}

fn applied() -> Option<(AuditState, Option<String>)> {
    Some((AuditState::Applied, Some(String::from(ENDED))))
}

/// The override ends the signing of a zone that serves and of one that is held. The zone serves with no
/// signature, its `zone.toml` keeps each comment and each other key, the key file has its retired name,
/// and the audit row is applied. A repeat gets the same answer, in the same process and after a start,
/// and changes nothing. A repeat by another person, or for another name, is one of another command.
/// Breaks: the audit row has no end. The table is taken out. A repeat is a new change. The answer does
/// not compare the actor, the name or the way.
#[test]
fn a_person_ends_the_signing_of_a_zone() {
    for is_held in [false, true] {
        let zoned = Zoned::new();
        let table = format!("# a word before\n{}\n# a word after\n", signed_for(14));
        {
            let server = zoned.start();
            server.save("comments", replace(META, &table)).unwrap();
        }
        if is_held {
            hold(&zoned.disk.dir, APEX);
        }
        let server = zoned.start();
        let ask = server.offers().unwrap();
        assert_eq!(server.end(&ask).as_deref(), Ok(ENDED), "{is_held}");
        assert_eq!(server.audit("leave"), applied());
        let case = format!("held: {is_held}");
        zoned.has_left(&server, ("leave", &sentence()), &case);
        zoned.serves_after(&server, After::Zone, &case);
        let current = server.manager.generations.current().unwrap().unwrap();
        let text = server
            .manager
            .running_text(current, std::path::Path::new(META))
            .unwrap();
        assert_eq!(text, table.replace("enabled = true", "enabled = false"));
        let served = plain_serial(&server);

        for server in [server, zoned.start()] {
            assert_eq!(server.end(&ask).as_deref(), Ok(ENDED), "{case}");
            assert_eq!(server.manager.generations.current().unwrap(), Some(current));
            assert_eq!(plain_serial(&server), served, "{case}");
            for (actor, apex) in [("a-2", APEX), ("a-1", "lab.test")] {
                let other = server.end_by(("leave", actor, &name(apex)), &ask);
                assert!(
                    matches!(other, Err(OverrideError::OtherCommand(_))),
                    "{other:?}"
                );
            }
        }
    }
}

/// An account at its bound of a day ends no signing, of a zone that serves and of a held name. It has no row of
/// that, and the socket ends it. The last word of the day ends it too, and a repeat gets its answer.
/// Breaks: the end of a signing has no bound. The socket has it. It is asked before the stored answer.
#[test]
fn an_account_has_a_bound_of_ends_of_a_signing() {
    let end = |server: &Server, authority, ask: &AskId| {
        let (origin, _, acting) = by_admin();
        server.manager.end_signing(&NewEnd {
            command: &CommandId::new("leave").unwrap(),
            actor: "a-1",
            by: &(origin, authority, acting),
            apex: &name(APEX),
            way: OverrideWay::Leave,
            ask,
        })
    };
    let admin = || account(Rights::of_role(Role::Admin), 0);
    let zone = || {
        let zoned = Zoned::new();
        let server = zoned.start();
        server.save("on", replace(META, &signed_for(14))).unwrap();
        (zoned, server)
    };
    let held = || {
        let (_, payload, after) = ways().into_iter().next().unwrap();
        let zoned = Zoned::held_after(payload, after, "none");
        let server = zoned.start();
        (zoned, server)
    };
    for made in [&zone as &dyn Fn() -> (Zoned, Server), &held] {
        let (_zoned, server) = made();
        let of = (&name(APEX), "a-1", OverrideWay::Delete);
        says(&server.manager, of, 200);
        let refused = end(&server, admin(), &server.offers().unwrap()).unwrap_err();
        let OverrideError::TooMany { next, .. } = &refused else {
            panic!("{refused:?}");
        };
        is_refused(&server.manager, *next, &refused.to_string(), "override");
        assert_eq!(server.audit("leave"), None);
        end(&server, Authority::Socket, &server.offers().unwrap()).unwrap();

        let (_zoned, server) = made();
        says(&server.manager, of, 199);
        let ask = server.offers().unwrap();
        let answer = end(&server, admin(), &ask).unwrap();
        assert_eq!(end(&server, admin(), &ask), Ok(answer));
    }
}

/// Each cut of the change ends at the same place for the clients, the ledger and the audit: with a later
/// pass, after a start, and after two starts. Where the change goes back, both rows fail with its reason.
/// Breaks: a generation is no receipt of an override, so a start writes that nothing was carried out.
/// The record of the change goes before the audit row has its end.
/// A start that cannot prove the end serves the zone with no signature.
pub(super) mod each_cut_gives_the_override_the_end_of_its_change {
    use super::*;

    grouped! {
        gives_the_end(usize):
        with_a_later_pass = 0,
        after_a_start = 1,
        after_two_starts = 2,
    }
}

/// The cases that end after `starts` starts.
pub(super) fn ended_after(starts: usize) -> Vec<(Cut, usize, bool)> {
    let of_cut = |cut| [false, true].map(|is_held| (cut, starts, is_held));
    CUTS.into_iter().flat_map(of_cut).collect()
}

fn gives_the_end(starts: usize) {
    for (cut, starts, is_held) in ended_after(starts) {
        let case = format!("{cut:?}, {starts}, held: {is_held}");
        let zoned = Zoned::copied();
        if is_held {
            hold(&zoned.disk.dir, APEX);
        }
        let mut server = zoned.start();
        let ask = server.offers().unwrap();
        zoned.cut(cut);
        let ended = server.end(&ask);
        BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
        if matches!(cut, Cut::Key | Cut::Renamed) {
            assert_eq!(ended.as_deref(), Ok(ENDED), "{case}");
            assert_eq!(server.audit("leave"), applied(), "{case}");
        } else {
            let open = matches!(ended, Err(OverrideError::NotSettled(_)));
            assert!(open, "{case}: {ended:?}");
            let audit = server.audit("leave");
            assert_eq!(audit, Some((AuditState::Received, None)), "{case}");
            let again = server.end(&ask);
            assert!(
                matches!(again, Err(OverrideError::NotSettled(_))),
                "{case}: {again:?}"
            );
        }
        if starts == 2 && cut != Cut::Ledger {
            drop(server);
            server = zoned.start();
            // The fault is still there, so nothing says to a client that the signing ended.
            if !matches!(cut, Cut::Key | Cut::Renamed) {
                let says = answers(&server.live, APEX);
                assert_ne!(says, "serves", "{case}");
                let audit = server.audit("leave");
                assert_eq!(audit, Some((AuditState::Received, None)), "{case}");
            }
            assert_eq!(answers(&server.live, "lab.test"), "serves", "{case}");
        }
        zoned.repair(cut);
        if starts > 0 {
            drop(server);
            server = zoned.start();
        } else {
            super::super::super::starts::pass(&server, 90);
            if !facts(&zoned.disk).targets.is_empty() {
                server.manager.settle_signing(at(95));
            }
        }
        assert_eq!(server.audit("leave"), applied(), "{case}");
        assert_eq!(server.end(&ask).as_deref(), Ok(ENDED), "{case}");
        zoned.has_left(&server, ("leave", &sentence()), &case);
        zoned.serves_after(&server, After::Zone, &case);
    }
}

/// The change that carries out an override does not read at a start. The start proves the row of the name,
/// because nothing says what carries the override out. That proof does not let the name go: it stays withheld
/// for the change, and so does each name below it. A pass that does not read the change either leaves all
/// of it. Where the proof of the row fails too, the start publishes nothing.
/// Breaks: the read that failed stops the start. The proof of the row lets the name go. The override
/// counts as one of a generation, so a proof that fails is not asked for.
#[test]
fn a_start_goes_on_where_the_change_of_an_override_does_not_read() {
    let zoned = Zoned::new();
    let server = zoned.start();
    let ask = server.offers().unwrap();
    zoned.cut(Cut::Rows);
    server.end(&ask).unwrap_err();
    drop(server);
    UNREAD.set(Some((0, usize::MAX)));
    let roots = crate::command::tests::roots_of(&zoned.disk.dir);
    let manager = ConfigManager::open(&roots).unwrap();
    let witness = manager.witness().open_witness(at(60)).unwrap();
    let error = manager.recover(at(60)).unwrap_err().to_string();
    assert!(error.contains("the disk takes no write"), "{error}");
    assert!(error.contains(APEX), "{error}");
    drop((manager, witness));

    zoned.repair(Cut::Rows);
    let server = zoned.start();
    let stays = |when: &str| {
        for apex in [APEX, "www.example.test"] {
            assert_ne!(answers(&server.live, apex), "serves", "{when}, {apex}");
        }
        assert_eq!(answers(&server.live, "lab.test"), "serves", "{when}");
        let audit = server.audit("leave");
        assert_eq!(audit, Some((AuditState::Received, None)), "{when}");
        assert!(zoned.disk.is_open(), "{when}");
    };
    stays("after the start");
    super::super::super::starts::pass(&server, 80);
    stays("after a pass");
    UNREAD.take().unwrap();
    super::super::super::starts::pass(&server, 90);
    if !facts(&zoned.disk).targets.is_empty() {
        server.manager.settle_signing(at(95));
    }
    assert_eq!(server.audit("leave"), applied());
    zoned.serves_after(&server, After::Zone, "the change reads");
}

/// A change that is at its end, and whose last sentence the ledger does not have, does not read at a start.
/// The next try reads it, tells the ledger and lets its record go, but the running revision does not read, so
/// the clients do not get the name. The try after that finds no record of the change. It gives the name to
/// the clients and lets the owner go. So it is where a person asked for the end by an override.
/// Break: a try that finds no record of the change leaves the name withheld, and no later try looks at it.
#[test]
fn a_try_after_the_record_went_still_gives_the_name_to_the_clients() {
    for is_asked in [false, true] {
        let zoned = Zoned::new();
        let server = zoned.start();
        // The ledger takes each sentence of the change but the last one, so the record has its end and stays.
        zoned.disk.outside(
            "CREATE TRIGGER no_word BEFORE UPDATE ON commands
             WHEN OLD.state = 'activated'
             BEGIN SELECT RAISE(ABORT, 'the ledger takes no write, for a test'); END",
        );
        if is_asked {
            let ask = server.offers().unwrap();
            drop(server.end(&ask));
        } else {
            let permitted = Permitted::new();
            drop(server.save("leave", replace(META, PLAIN)));
            drop(permitted);
        }
        server.manager.settle_signing(at(40));
        assert_eq!(server.state("leave"), CommandState::Activated, "{is_asked}");
        drop(server);
        let decisions = facts(&zoned.disk).decisions;
        assert_eq!(decisions.len(), 1, "{is_asked}");
        assert!(decisions[0].end.is_some(), "{is_asked}: {decisions:?}");
        zoned.disk.outside("DROP TRIGGER no_word");
        UNREAD.set(Some((0, usize::MAX)));
        let server = zoned.start();
        assert_ne!(answers(&server.live, APEX), "serves", "{is_asked}");
        UNREAD.take().unwrap();

        let try_at = |offset| {
            let manager = &server.manager;
            manager.locked_for_tests(|locked| locked.retry_signing(at(offset)));
        };
        let generations = &server.manager.generations;
        let revision = generations.current().unwrap().unwrap();
        let file = generations.directory(revision).join(META);
        let aside = zoned.disk.dir.path().join("aside");
        std::fs::rename(&file, &aside).unwrap();
        try_at(80);
        // The record went with this try, so only this process knows that the name waits.
        assert!(!zoned.disk.is_open(), "{is_asked}");
        assert_eq!(server.state("leave"), CommandState::Activated, "{is_asked}");
        assert_ne!(answers(&server.live, APEX), "serves", "{is_asked}");
        assert!(!held(&server).is_empty(), "{is_asked}");

        std::fs::rename(&aside, &file).unwrap();
        try_at(85);
        assert_eq!(answers(&server.live, APEX), "serves", "{is_asked}");
        zoned.has_left(&server, ("leave", &sentence()), &format!("{is_asked}"));
        zoned.serves_after(&server, After::Zone, &format!("{is_asked}"));
        assert_eq!(server.audit("leave"), is_asked.then(applied).flatten());
    }
}

/// Make each end of an override fail in the ledger, or let it work again.
fn stop_the_audit(zoned: &Zoned, stops: bool) {
    zoned.disk.outside(match stops {
        true => {
            "CREATE TRIGGER no_audit BEFORE UPDATE ON signing_overrides
             BEGIN SELECT RAISE(ABORT, 'the ledger takes no write, for a test'); END"
        }
        false => "DROP TRIGGER no_audit",
    });
}

/// The audit row does not take its end. The record of the change then stays, the person hears that the
/// override is not at its end, and the next pass ends the row. The record goes after that, or it stays for
/// a key file that keeps its place. A start then ends a row that is still open too, although the ledger has
/// the last sentence of the change.
/// Breaks: the record goes first, so the next look says that nothing was carried out. A record that stays
/// for its key file does not ask for the row.
#[test]
fn the_record_of_the_change_waits_for_the_audit() {
    for (restarts, stays) in [(false, false), (true, false), (false, true), (true, true)] {
        let zoned = Zoned::copied();
        let mut server = zoned.start();
        let ask = server.offers().unwrap();
        if stays {
            let taken = KeyFileFault::NameTaken;
            zoned.keys.fail("retire", taken, usize::MAX);
        }
        stop_the_audit(&zoned, true);
        let ended = server.end(&ask);
        assert!(
            matches!(ended, Err(OverrideError::NotSettled(_))),
            "{ended:?}"
        );
        assert!(zoned.disk.is_open());
        assert_eq!(server.audit("leave"), Some((AuditState::Received, None)));
        zoned.serves_after(&server, After::Zone, "before the end of the row");
        stop_the_audit(&zoned, false);
        if restarts {
            drop(server);
            server = zoned.start();
        } else {
            super::super::super::starts::pass(&server, 90);
        }
        assert_eq!(server.audit("leave"), applied(), "{restarts}, {stays}");
        assert_eq!(zoned.disk.is_open(), stays, "{restarts}");
        if stays {
            zoned.disk.outside(
                "UPDATE signing_overrides SET state = 'received', result = NULL, settled_at = NULL",
            );
            assert_eq!(server.audit("leave"), Some((AuditState::Received, None)));
            drop(server);
            let server = zoned.start();
            assert_eq!(server.audit("leave"), applied(), "{restarts}");
            assert!(zoned.disk.is_open(), "{restarts}");
        }
    }
}

/// The permission of an override is for its command, its name and its way alone, and it ends with the
/// change. The same change by hand, a rollback and another command are refused as before, also right
/// after the override of another name.
/// Breaks: the permission is looked up by the name alone. It stays with the server. The way is not
/// compared.
#[test]
fn a_permission_is_for_one_change() {
    use crate::command::signing::turn::{Hands, Permit, Turn};
    let own = CommandId::new("leave").unwrap();
    let seen = Zoned::new().keys.identity(CURRENT);
    let permit = |command: &str, apex: &str| Permit {
        command: CommandId::new(command).unwrap(),
        apex: name(apex),
        hold: None,
        key: seen.map(Ok),
        deletes: None,
        audit: [7; 16],
    };
    let mut cases = vec![
        ("another command", permit("other", APEX), 0),
        ("another name", permit("leave", "lab.test"), 0),
    ];
    let hold_of = state::SigningHold {
        apex: wire(APEX),
        word: state::HoldWord::None,
        restore: None,
        since: at(1),
    };
    let with_hold = Permit {
        hold: Some(hold_of),
        ..permit("leave", APEX)
    };
    cases.push(("another hold", with_hold, 0));
    let of_deletion = |way| {
        let permit = Permit {
            deletes: Some(id()),
            ..permit("leave", APEX)
        };
        ("a permission to delete the zone", permit, way)
    };
    // The zone goes on, or another one takes the name.
    cases.extend([0, 1, 4].map(of_deletion));
    // The table goes, or it is off. The last five ways are no end of a zone that stays.
    cases.extend((2..ways().len()).map(|way| ("another way", permit("leave", APEX), way)));
    for (what, permit, way) in cases {
        let (says, payload, after) = ways().remove(way);
        if after == After::NoRecords && says == "the zone is off" {
            continue;
        }
        let zoned = Zoned::new();
        let server = zoned.start();
        let mut hands = Hands::whole();
        let turn = Turn::new(&mut hands);
        turn.permits(permit);
        let mut tried = server
            .manager
            .hold_for_tried(crate::command::applying::Purpose::Command)
            .unwrap();
        let mut leave = command("leave", payload);
        leave.id = own.clone();
        let made = server.manager.apply_turn(
            tried.generation().unwrap(),
            leave,
            tadoru_core::Again::Never,
            at(20).value(),
            &turn,
        );
        let refused = made.unwrap_err().to_string();
        // An override permits only the way out that its person confirmed: the zone stays, or it goes.
        let why = match what {
            "another way" | "a permission to delete the zone" => "cannot end the signing of a zone",
            _ => "this is not allowed yet",
        };
        assert!(refused.contains(why), "{what}, {says}: {refused}");
        drop(tried);
        assert!(server.serves().is_ok(), "{what}, {says}");
        assert_eq!(zoned.keys.loaded(), [CURRENT], "{what}, {says}");
    }
}

/// The key file at the place of the zone is not the one that the person saw: another one, none, or one
/// where none was. Where it moved while the change was made, the override fails and says so. Where it
/// moved between two turns of a large zone, the person looks again. The zone stays signed and the key
/// file of now stays at its place.
/// Breaks: the permission does not say the key file. No file counts as each file.
#[test]
fn a_key_file_that_the_person_did_not_see_stays() {
    use crate::command::signing::run::TurnBudget;
    use crate::command::signing::run::hooks::at_each_part;
    use crate::command::signing::turn::hooks;
    let other = || octets_of(&new_file(APEX, 2));
    for (what, was_there, now) in [
        ("another", true, Some(other())),
        ("gone", true, None),
        ("new", false, Some(other())),
    ] {
        for is_large in [false, true] {
            let case = format!("{what}, large: {is_large}");
            let zoned = Zoned::new();
            let server = zoned.start();
            let serial = server.serves();
            if !was_there {
                zoned.keys.take(CURRENT).unwrap();
            }
            let ask = server.offers().unwrap();
            let (keys, now) = (zoned.keys.clone(), now.clone());
            let moves = move || match &now {
                Some(octets) => keys.put(CURRENT, octets.clone()),
                None => drop(keys.take(CURRENT)),
            };
            if is_large {
                hooks::set_budget(Some(TurnBudget::of_records(0)));
                // The look at the records of a large zone holds no lock.
                at_each_part(move |part| {
                    if part == "size" {
                        moves();
                    }
                });
            } else {
                hooks::after_each_look(move |_, _| moves());
            }
            let ended = server.end(&ask);
            hooks::clear();
            at_each_part(|_| {});
            if is_large {
                assert_eq!(ended, Err(OverrideError::Changed), "{case}");
                assert_eq!(server.audit("leave"), None, "{case}");
            } else {
                let Err(OverrideError::Failed { problem, .. }) = ended else {
                    panic!("{case}: {ended:?}");
                };
                assert!(problem.contains("not for what stands now"), "{problem}");
                let row = Some((AuditState::Failed, Some(problem)));
                assert_eq!(server.audit("leave"), row, "{case}");
            }
            assert_eq!(server.serves(), serial, "{case}");
            assert!(!zoned.disk.is_open(), "{case}");
            assert_eq!(
                zoned.keys.names().len(),
                usize::from(what != "gone"),
                "{case}"
            );
            assert_eq!(
                zoned.keys.loaded().len(),
                zoned.keys.names().len(),
                "{case}"
            );
        }
    }
}

/// A key file whose content gives no key of the zone is one that a person saw too: the override ends the
/// signing, and the file goes or stays as in each other end. Where another file with the same fault comes
/// to the place, the override fails, and that file stays.
/// Break: the fault of the content stands for the file, so the permission is for no file that is there.
#[test]
fn an_override_ends_a_signing_whose_key_file_gives_no_key() {
    use crate::command::signing::turn::hooks;
    let later = |file: Vec<u8>| {
        let text = String::from_utf8(file).unwrap();
        text.replacen("version = 1", "version = 99", 1).into_bytes()
    };
    let own = || octets_of(&new_file(APEX, 2));
    for (what, there, other, stays) in [
        ("none", None, None, false),
        (
            "another zone",
            Some(key("other.test").0),
            Some(key("other.test").0),
            true,
        ),
        (
            "damaged",
            Some(b"no key".to_vec()),
            Some(b"no key either".to_vec()),
            false,
        ),
        ("later", Some(later(key(APEX).0)), Some(later(own())), true),
    ] {
        for is_held in [false, true] {
            for is_replaced in [false, true] {
                if is_replaced && other.is_none() {
                    continue;
                }
                let case = format!("{what}, held: {is_held}, replaced: {is_replaced}");
                let zoned = Zoned::copied();
                if is_held {
                    hold(&zoned.disk.dir, APEX);
                }
                let server = zoned.start();
                zoned.keys.take(CURRENT).unwrap();
                if let Some(octets) = there.clone() {
                    zoned.keys.put(CURRENT, octets);
                }
                let ask = server.offers().unwrap();
                if is_replaced && let Some(octets) = other.clone() {
                    assert_ne!(Some(&octets), there.as_ref(), "{case}");
                    let keys = zoned.keys.clone();
                    hooks::after_each_look(move |_, _| keys.put(CURRENT, octets.clone()));
                }
                let ended = server.end(&ask);
                hooks::clear();
                if is_replaced {
                    let failed = matches!(ended, Err(OverrideError::Failed { .. }));
                    assert!(failed, "{case}: {ended:?}");
                    assert!(plain_serial(&server).is_err(), "{case}");
                    assert_eq!(zoned.keys.names(), [CURRENT], "{case}");
                    continue;
                }
                assert_eq!(ended.as_deref(), Ok(ENDED), "{case}");
                assert_eq!(server.audit("leave"), applied(), "{case}");
                zoned.serves_after(&server, After::Zone, &case);
                assert_eq!(zoned.keys.octets(CURRENT).is_some(), stays, "{case}");
                assert_eq!(zoned.disk.is_open(), stays, "{case}");
                assert!(held(&server).is_empty(), "{case}");
            }
        }
    }
}

/// Nothing says whether the store took the decision, because its proof fails too. The audit row then
/// waits. Once the disk works, the next writer, the next pass or the next start ends it by what the store
/// has, also where the row of the change first does not take its end. A repeat hears that, and after a
/// failure the person can look again.
/// Breaks: the change is written off and its audit row waits for a restart. The row says that the
/// signing ended.
#[test]
fn an_override_with_no_known_decision_gets_its_end_later() {
    use crate::command::applying::owner::State;
    for landed in [true, false] {
        for by in ["writer", "pass", "restart", "the second pass"] {
            for is_held in [false, true] {
                let case = format!("{landed}, {by}, held: {is_held}");
                let zoned = Zoned::copied();
                if is_held {
                    hold(&zoned.disk.dir, APEX);
                }
                let mut server = zoned.start();
                let ask = server.offers().unwrap();
                stop_proofs(&zoned.disk, None);
                server.store(|store| match landed {
                    true => store.fail_next_write_after_commit(),
                    false => store.fail_next_write(),
                });
                let open = server.end(&ask);
                assert!(
                    matches!(open, Err(OverrideError::NotSettled(_))),
                    "{case}: {open:?}"
                );
                assert_eq!(held(&server), [State::Deciding], "{case}");
                let received = Some((AuditState::Received, None));
                assert_eq!(server.audit("leave"), received, "{case}");
                let_proofs(&zoned.disk);
                match by {
                    "writer" => server.update("u1", 7).unwrap(),
                    "pass" => super::super::super::starts::pass(&server, 90),
                    "restart" => {
                        drop(server);
                        server = zoned.start();
                    }
                    _ => {
                        zoned.disk.outside(
                            "CREATE TRIGGER no_end BEFORE UPDATE ON commands
                             WHEN NEW.state = 'failed'
                             BEGIN SELECT RAISE(ABORT, 'no write, for a test'); END",
                        );
                        super::super::super::starts::pass(&server, 90);
                        if !landed {
                            assert_eq!(held(&server), [State::Dropping], "{case}");
                            assert_eq!(server.audit("leave"), received, "{case}");
                        }
                        zoned.disk.outside("DROP TRIGGER no_end");
                        super::super::super::starts::pass(&server, 95);
                    }
                }
                assert!(held(&server).is_empty(), "{case}");
                let (state, says) = server.audit("leave").unwrap();
                let again = server.end(&ask);
                if landed {
                    assert_eq!(state, AuditState::Applied, "{case}");
                    assert_eq!(again.as_deref(), Ok(ENDED), "{case}");
                    zoned.serves_after(&server, After::Zone, &case);
                } else {
                    assert_eq!(state, AuditState::Failed, "{case}: {says:?}");
                    let failed = matches!(again, Err(OverrideError::Failed { .. }));
                    assert!(failed, "{case}: {again:?}");
                    assert_eq!(server.serves().is_ok(), !is_held, "{case}");
                    assert_eq!(zoned.keys.names(), [CURRENT], "{case}");
                    let next = server.offers().unwrap();
                    let next = server.end_by(("next", "a-1", &name(APEX)), &next);
                    assert_eq!(next.as_deref(), Ok(ENDED), "{case}");
                }
            }
        }
    }
}

/// A rollback to the signed revision and a pass of the watcher wait for the lock while the override has
/// it. An edit by hand that signs the zone again is in the root before the pass has its turn. Both changes
/// are judged on what the override left, so neither signs the zone again, and neither uses its
/// permission.
/// Break: a change is judged by what stood when it came.
#[test]
fn the_writers_that_wait_for_the_override_are_judged_after_it() {
    use crate::command::signing::turn::hooks;
    let zoned = Zoned::new();
    let server = zoned.start();
    let before = server.manager.generations.current().unwrap().unwrap();
    let ask = server.offers().unwrap();
    let writers = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (manager, kept) = (Arc::clone(&server.manager), Arc::clone(&writers));
    hooks::after_each_look(move |_, _| {
        let mut writers = kept.lock().unwrap();
        if !writers.is_empty() {
            return;
        }
        let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let waits = |count: usize| {
            while manager.applier.waiting() < count {
                assert!(std::time::Instant::now() < end, "a writer does not wait");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        };
        let own = Arc::clone(&manager);
        writers.push(std::thread::spawn(move || {
            // The override writes its own text into the root, so the edit comes after that. This runs
            // with the lock held, and the pass has the next turn.
            let file = own.roots.config.path.join(META);
            hooks::after_each_look(move |_, _| std::fs::write(&file, signed_for(20)).unwrap());
            let back = Payload::Rollback { to: before };
            own.submit(command("back", back), at(21))
                .map_or_else(|error| error.to_string(), |_| String::from("made"))
        }));
        waits(1);
        let own = Arc::clone(&manager);
        writers.push(std::thread::spawn(move || {
            let pass = Reconciler::new(own).reconcile_on_timer(at(22)).unwrap();
            let refused: Vec<String> = pass.refused.into_iter().map(|(_, why)| why).collect();
            assert!(pass.applied.is_empty(), "{:?}", pass.applied);
            refused.join("; ")
        }));
        waits(2);
    });
    assert_eq!(server.end(&ask).as_deref(), Ok(ENDED));
    hooks::clear();
    let mut writers = std::mem::take(&mut *writers.lock().unwrap()).into_iter();
    for who in ["the rollback", "the edit"] {
        let says = writers.next().unwrap().join().unwrap();
        assert!(says.contains("signing"), "{who}: {says}");
    }
    assert_eq!(server.audit("leave"), applied());
    let left = server.row("leave").revision;
    assert_eq!(server.manager.generations.current().unwrap(), left);
    assert!(plain_serial(&server).is_ok());
    assert_eq!(zoned.keys.names(), [RETIRED]);
}

/// An override runs, and an edit by hand, a new table and a rollback come after it. Each one is judged
/// after the end of the signing, and none has the permission. The zone signs again only with a new key,
/// and once a person said that its old DS record is gone.
/// Breaks: the permission stays after its turn. The end of the signing does not bar a new key.
#[test]
fn a_change_after_the_override_is_judged_on_its_own() {
    let zoned = Zoned::new();
    let server = zoned.start();
    let before = server.manager.generations.current().unwrap().unwrap();
    let ask = server.offers().unwrap();
    server.end(&ask).unwrap();
    let served = plain_serial(&server);
    let back = server.save("back", Payload::Rollback { to: before });
    let refused = back.unwrap_err();
    assert!(refused.to_string().contains("signing"), "{refused}");
    assert_eq!(plain_serial(&server), served);

    zoned.keys.put(CURRENT, key(APEX).0);
    let early = server.save("early", replace(META, &signed_for(14)));
    let early = early.unwrap_err().to_string();
    assert!(early.contains("the DS record of each old key"), "{early}");
    server.says_the_record_is_gone();
    server
        .save("signs", replace(META, &signed_for(14)))
        .unwrap();
    let serial = server.serves().unwrap();
    for (name, payload) in [
        ("hand", replace(META, PLAIN)),
        ("leave-again", replace(META, PLAIN)),
    ] {
        let refused = server.save(name, payload).unwrap_err();
        assert!(
            refused.to_string().contains("this is not allowed yet"),
            "{refused}"
        );
    }
    assert_eq!(server.serves(), Ok(serial));
}

/// A change that is refused after the audit row ends the row as failed with its reason, and nothing of
/// the change is left. A refusal before that leaves no row. In both cases the zone stays signed.
/// Breaks: the row stays open. The row comes before the look at what the person saw.
#[test]
fn a_refused_change_fails_the_override() {
    use crate::command::signing::turn::hooks;
    let zoned = Zoned::new();
    let server = zoned.start();
    let ask = server.offers().unwrap();
    let serial = server.serves();
    zoned.keys.fail("look", STEP, usize::MAX);
    let refused = server.end(&ask);
    zoned.keys.heal();
    let Err(OverrideError::Changed) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(server.audit("leave"), None);
    assert_eq!(server.serves(), serial);

    let used = server.end(&ask);
    assert_eq!(used, Err(OverrideError::Changed), "an answer counts once");

    let ask = server.offers().unwrap();
    let keys = zoned.keys.clone();
    hooks::after_each_look(move |_, _| keys.fail("look", STEP, usize::MAX));
    let refused = server.end_by(("second", "a-1", &name(APEX)), &ask);
    hooks::clear();
    zoned.keys.heal();
    let Err(OverrideError::Failed { problem, .. }) = &refused else {
        panic!("{refused:?}");
    };
    assert_eq!(
        server.audit("second"),
        Some((AuditState::Failed, Some(problem.clone())))
    );
    assert_eq!(server.row("second").state, CommandState::Failed);
    assert_eq!(server.serves(), serial);
    assert!(!zoned.disk.is_open());
    let again = server.end_by(("second", "a-1", &name(APEX)), &ask);
    assert_eq!(again, refused);

    let ask = server.offers().unwrap();
    assert_eq!(
        server
            .end_by(("third", "a-1", &name(APEX)), &ask)
            .as_deref(),
        Ok(ENDED)
    );
}

/// The ledger does not give the row of an override: after the change of a signed zone, after the end of a hold
/// with no signed zone, and at a repeat. The person hears that the outcome did not read, and no refusal, because
/// the signing ended.
/// Breaks: the first request is refused, after the one act or the other. The repeat is.
#[test]
fn an_override_whose_row_does_not_read_is_no_refusal() {
    use crate::command::signing::turn::hooks;

    let setups: [(fn() -> Zoned, bool); 3] = [
        (Zoned::new, true),
        (Zoned::held_plain, true),
        (Zoned::new, false),
    ];
    for (case, (setup, is_first)) in setups.into_iter().enumerate() {
        let zoned = setup();
        let server = zoned.start();
        let ask = server.offers().unwrap();
        let store = rusqlite::Connection::open(server.manager.control.path()).unwrap();
        // No name has this wire form.
        let spoil = move || {
            let spoil = "UPDATE signing_overrides SET apex = x'05'";
            assert_eq!(store.execute(spoil, []).unwrap(), 1);
        };
        if is_first {
            hooks::after_the_hold(spoil);
        } else {
            server.end(&ask).unwrap();
            spoil();
        }
        let open = server.end(&ask);
        assert!(
            matches!(open, Err(OverrideError::OutcomeUnread(_))),
            "{case}: {open:?}"
        );
        let left = facts(&zoned.disk);
        let has_left = left.holds.is_empty() && left.served_signed.is_empty();
        assert!(has_left, "{case}");
    }
}

/// The override ends the hold of a name where no zone asks for a signature: with each thing that can stand
/// there, while the server runs and with it stopped. No generation is made. The person hears what the audit
/// keeps, and a repeat hears the same, also after a start.
/// Breaks: the act asks for a zone at the name. It asks for a running server. It takes the way of a signed
/// zone, whose change nothing needs. The audit row names another command.
#[test]
fn a_person_ends_the_hold_of_a_name_with_no_signed_zone() {
    for (way, payload, after) in ways() {
        for runs in [true, false] {
            let case = format!("{way}, runs: {runs}");
            let zoned = Zoned::held_after(payload.clone(), after, "none");
            let (first, ask, current, server) = if runs {
                let server = zoned.start();
                let ask = server.offers().unwrap();
                let current = server.manager.generations.current().unwrap();
                (server.end(&ask), ask, current, server)
            } else {
                let keys = zoned.keys.clone();
                let manager = ConfigManager::open(&roots_of(&zoned.disk.dir)).unwrap();
                let open = move || Ok(Box::new(keys.clone()) as Box<dyn crate::command::KeyFiles>);
                let manager = crate::command::with_key_files(manager, open);
                let ask = offers_of(&manager).unwrap();
                let command = CommandId::new("leave").unwrap();
                let by = Acting::session("a-1", "ann", "s-1", None);
                let current = manager.generations.current().unwrap();
                let stopped = manager.stopped();
                let first = stopped.end_signing(&command, ("a-1", &by), &name(APEX), &ask);
                drop(manager);
                assert_eq!(zoned.keys.names(), [CURRENT], "{case}");
                (first, ask, current, zoned.start())
            };
            let said = first.unwrap_or_else(|error| panic!("{case}: {error:?}"));
            // With the server stopped, the key file gets its retired name at the next start.
            let first = match runs {
                true => sentence(),
                false => String::from(
                    "zone example-test ended its signing. Its key file is not retired yet",
                ),
            };
            assert_eq!(said, first, "{case}");
            zoned.ended(&server, after, &case);
            let kept = server.audit("leave").unwrap().1.unwrap();
            assert_eq!(kept, sentence(), "{case}");
            for server in [server, zoned.start()] {
                assert_eq!(server.end(&ask), Ok(kept.clone()), "{case}");
                let now = server.manager.generations.current().unwrap();
                assert_eq!(now, current, "{case}");
                zoned.ended(&server, after, &case);
            }
        }
    }
}

/// The zone at the held name has another id than the one that signed it, and a key file of another name is
/// under that id. The preview names the old key file, and the act retires that one alone.
/// Breaks: the key file of the zone at the name goes. The preview shows the directory of that zone.
#[test]
fn the_old_key_file_under_another_id_goes_alone() {
    let (way, payload, after) = ways().swap_remove(4);
    assert_eq!((way, after), ("another id", After::Other));
    let zoned = Zoned::held_after(payload, after, "none");
    let other = ZoneId::new("other").unwrap();
    let not_of_it = octets_of(&new_file("renamed.test", 1));
    zoned.keys.1.put(&other, &not_of_it);
    let server = zoned.start();

    let shown = server.manager.zones().signing();
    let shown = shown.preview_override("a-1", &name(APEX)).unwrap();
    let place = format!("The key file at {KEYS_DIR}/{}/keys.toml reads.", id());
    let named = shown.lines.iter().filter(|line| line.contains("keys.toml"));
    let named: Vec<&String> = named.collect();
    assert!(
        matches!(&named[..], [one] if one.starts_with(&place)),
        "{:?}",
        shown.lines
    );

    let ask = server.offers().unwrap();
    assert_eq!(server.end(&ask), Ok(sentence()));
    zoned.ended(&server, after, way);
    assert_eq!(zoned.keys.retired_of(), [id()]);
    assert_eq!(zoned.keys.1.octets(&other), Some(not_of_it));
}

/// The preview and the first look of the act found no key file of the name, and one comes after that. The
/// act ends nothing and its audit row fails, so the hold and the file stay, and the next preview shows it.
/// Break: the key file is looked for once.
#[test]
fn a_key_file_that_nobody_saw_keeps_the_hold() {
    let zoned = Zoned::held_plain();
    let octets = zoned.keys.take(CURRENT).unwrap();
    std::fs::remove_file(zoned.disk.path(Which::Committed)).unwrap();
    let server = zoned.start();
    let ask = server.offers().unwrap();
    let (keys, late) = (zoned.keys.clone(), octets.clone());
    RECORDS_READ.set(Some(Box::new(move || {
        keys.put(CURRENT, late.clone());
        false
    })));
    let failed = server.end(&ask);
    RECORDS_READ.set(None);
    assert!(
        matches!(failed, Err(OverrideError::Failed { .. })),
        "{failed:?}"
    );
    assert_eq!(server.audit("leave").unwrap().0, AuditState::Failed);
    assert_eq!(zoned.keys.octets(CURRENT), Some(octets));
    assert_eq!(facts(&zoned.disk).holds.len(), 1);
    assert!(plain_serial(&server).is_err(), "the hold ended");

    let again = server.offers().unwrap();
    let ended = server.end_by(("again", "a-1", &name(APEX)), &again);
    assert_eq!(ended, Ok(sentence()));
}

/// Another key file takes the place of the seen one between the two looks of one act. The act ends nothing
/// and its audit row fails, so the new file and the hold stay.
/// Break: the permission of the act names no key file.
#[test]
fn a_key_file_that_comes_during_the_act_keeps_the_hold() {
    let zoned = Zoned::held_plain();
    let server = zoned.start();
    let ask = server.offers().unwrap();
    let (keys, other) = (zoned.keys.clone(), octets_of(&new_file(APEX, 7)));
    let comes = {
        let (keys, other) = (keys.clone(), other.clone());
        move || keys.put(CURRENT, other)
    };
    // The first look is of what the person saw, and the second one is of the file that goes.
    zoned.keys.before("look", {
        let keys = keys.clone();
        move || keys.before("look", comes)
    });
    let failed = server.end(&ask);
    assert!(
        matches!(failed, Err(OverrideError::Failed { .. })),
        "{failed:?}"
    );
    assert_eq!(keys.octets(CURRENT), Some(other));
    assert_eq!(server.audit("leave").unwrap().0, AuditState::Failed);
    assert_eq!(facts(&zoned.disk).holds.len(), 1);
    assert!(plain_serial(&server).is_err(), "the hold ended");
}

/// The end of a hold that waits has no answer yet, and a repeat says so too. Once a pass ended it, the
/// repeat gives its answer. One that the store did not take is told as failed, and so is each repeat.
/// Breaks: an end that waits counts as done. The failure of the store counts as the end of the hold.
#[test]
fn the_answer_for_a_held_name_is_the_end_of_its_audit_row() {
    let zoned = Zoned::held_plain();
    let server = zoned.start();
    let ask = server.offers().unwrap();
    stop_proofs(&zoned.disk, None);
    for _ in 0..2 {
        let open = server.end(&ask);
        assert!(
            matches!(open, Err(OverrideError::NotSettled(_))),
            "{open:?}"
        );
        assert_eq!(server.audit("leave"), Some((AuditState::Received, None)));
    }
    let_proofs(&zoned.disk);
    super::super::super::starts::pass(&server, 90);
    let said = server.end(&ask).unwrap();
    assert_eq!(said, sentence());
    zoned.ended(&server, After::Zone, "after the pass");

    let zoned = Zoned::held_plain();
    let server = zoned.start();
    let ask = server.offers().unwrap();
    zoned.disk.outside(
        "CREATE TRIGGER no_decision BEFORE INSERT ON signing_decisions
         BEGIN SELECT RAISE(ABORT, 'the disk takes no write, for a test'); END",
    );
    for _ in 0..2 {
        let failed = server.end(&ask);
        assert!(
            matches!(failed, Err(OverrideError::Failed { .. })),
            "{failed:?}"
        );
    }
    assert_eq!(server.audit("leave").unwrap().0, AuditState::Failed);
    assert!(plain_serial(&server).is_err(), "the hold ended");
}

/// The person saw no zone at the held name, and then one came, or the other way round. The act is refused
/// before its audit row, and the hold stays.
/// Break: a name with no zone is judged by nothing.
#[test]
fn a_held_name_that_changed_is_looked_at_again() {
    let (_, deleted, after) = ways().swap_remove(3);
    assert_eq!(after, After::Nothing);
    let back = Payload::Batch(vec![
        create(META, PLAIN),
        create(RECORDS, &records_at(APEX, 1, 9)),
    ]);
    let empty = Zoned::held_after(deleted, after, "none");
    let gone = Payload::Batch(delete().to_vec());
    for (zoned, change) in [(empty, back), (Zoned::held_plain(), gone)] {
        let server = zoned.start();
        let ask = server.offers().unwrap();
        server.save("between", change).unwrap();
        assert_eq!(server.end(&ask), Err(OverrideError::Changed));
        assert_eq!(server.audit("leave"), None);
        assert_eq!(facts(&zoned.disk).holds.len(), 1);
        assert!(plain_serial(&server).is_err(), "the hold ended");
    }
}

/// Records that are not the ones that the person saw are refused by their digest, where no mark of a file
/// says so. No row is written, and the zone stays signed, or its hold stays where it asks for no signature.
/// Break: the digest is not compared.
#[test]
fn records_that_the_person_did_not_see_end_no_signing() {
    for zoned in [Zoned::new(), Zoned::held_plain()] {
        let server = zoned.start();
        let served = answers(&server.live, APEX);
        let ask = server.offers().unwrap();
        let ask = {
            let applying = server.manager.hold_plain();
            let asks = applying.locked().override_asks();
            let now = std::time::Instant::now();
            let mut kept = asks.take(&ask, now).unwrap();
            let Found::Read(digest) = &mut kept.found else {
                panic!("the records were not read");
            };
            digest[0] ^= 1;
            asks.keep(kept, now)
        };
        let before = facts(&zoned.disk).holds;
        assert_eq!(server.end(&ask), Err(OverrideError::Changed));
        assert_eq!(server.audit("leave"), None);
        assert_eq!(answers(&server.live, APEX), served);
        assert_eq!(facts(&zoned.disk).holds, before);
    }
}

/// A restore ends the change at a step of it. The audit row then ends by the word of the restore, and with
/// no word by what the change did. Where nothing says it, the end is unknown and stays so.
/// Breaks: a change that nothing proves counts as failed, or as made.
#[test]
fn a_restore_that_ends_the_change_ends_the_override() {
    let ended = Some(ENDED);
    for (cut, made, state, says) in [
        (Cut::Decided, "1", AuditState::Applied, ended),
        (
            Cut::Decided,
            "0",
            AuditState::Failed,
            Some("a restore ended"),
        ),
        (Cut::Decided, "NULL", AuditState::Unknown, None),
        (Cut::Rows, "1", AuditState::Applied, ended),
        (Cut::Ledger, "NULL", AuditState::Applied, ended),
    ] {
        let case = format!("{cut:?}, {made}");
        let zoned = Zoned::new();
        let server = zoned.start();
        let ask = server.offers().unwrap();
        zoned.cut(cut);
        let open = server.end(&ask);
        assert!(
            matches!(open, Err(OverrideError::NotSettled(_))),
            "{case}: {open:?}"
        );
        drop(server);
        zoned.repair(cut);
        restored(&zoned.disk, made);
        for start in ["first", "second"] {
            let server = zoned.start();
            let (own, answer) = server.audit("leave").unwrap();
            assert_eq!(own, state, "{case}, {start}");
            let fits = match (says, &answer) {
                (Some(says), Some(answer)) => answer.contains(says),
                (says, answer) => says.is_none() && answer.is_none(),
            };
            assert!(fits, "{case}, {start}: {answer:?}");
            // The record also says that nothing signs with the key file at its place again.
            assert_eq!(zoned.disk.is_open(), cut != Cut::Decided, "{case}, {start}");
            let again = server.end(&ask);
            let is_unknown = matches!(again, Err(OverrideError::NotKnown(_)));
            assert_eq!(
                is_unknown,
                state == AuditState::Unknown,
                "{case}: {again:?}"
            );
            assert_eq!(again.is_ok(), state == AuditState::Applied, "{case}");
        }
    }
}
