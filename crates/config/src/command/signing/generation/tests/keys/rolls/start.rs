//! The start of a rollover of the key that the parent names, by a person: who can start it, what is in
//! its way, and what each cut leaves.

use dns_proto::{RData, Record, RecordType};
use signer::{NextStep, RolloverChoice};
use state::GoalChoice;
use tadoru_core::Role;
use tadoru_core::rights::{Authority, Rights};

use super::super::on::{account, on_all_zones};
use super::*;
use crate::command::signing::rollover::shown::key_file_mark;
use crate::command::signing::rollover::start::{
    DsWaitsFor, LaterDs, RolloverStarted, StartRefused, StartRollover, StartedDs,
};
use crate::command::{DsState, DsWait, Renewed};

fn start_by(
    manager: &ConfigManager,
    name: &str,
    (role, key_file): (KeyRole, String),
    (origin, authority): (ChangeOrigin, Authority),
) -> Start {
    let by = (origin, authority, tadoru_core::Acting::server());
    let ask = StartRollover {
        zone: id(),
        role,
        key_file,
    };
    let name = CommandId::new(name).unwrap();
    let signing = manager.zones().signing();
    signing.start_rollover(&name, &by, &ask)
}

pub(super) fn is_not_settled(start: &Start) -> bool {
    matches!(
        start,
        Err(StartRefused::Command(CommandError::NotSettled { .. }))
    )
}

pub(super) type Start = Result<RolloverStarted, StartRefused>;

/// The DS record of the answer of a start.
fn later(started: &RolloverStarted) -> &LaterDs {
    match started.ds.as_ref() {
        Ok(StartedDs::Later(ds)) => ds,
        other => panic!("{other:?}"),
    }
}

const ROLES: [KeyRole; 2] = [KeyRole::Ksk, KeyRole::Csk];

impl Zoned {
    /// A zone whose key of the role `role` the parent can name.
    pub(super) fn with(role: KeyRole) -> Self {
        let key = |role| {
            let algorithm = NewKeyAlgorithm::EcdsaP256Sha256;
            StoredKey::generate(algorithm, role, RolloverState::Active).unwrap()
        };
        match role {
            KeyRole::Csk => {
                let policy = replace(META, &signed_for(14));
                Self::signed_by(KeyMode::Csk, vec![key(role)], policy)
            }
            _ => {
                let keys = vec![key(KeyRole::Ksk), key(KeyRole::Zsk)];
                Self::signed_by(KeyMode::KskZsk, keys, split_for(0))
            }
        }
    }

    /// The zone with its server, where the first DS wait is over.
    pub(super) fn ready(role: KeyRole) -> (Self, Server) {
        let zone = Self::with(role);
        let server = zone.start();
        server.get_ready(&zone.file());
        (zone, server)
    }

    pub(super) fn incoming(&self) -> Vec<StoredKey> {
        let keys = self.file().into_keys().into_iter();
        keys.filter(|key| key.state() == RolloverState::Incoming)
            .collect()
    }
}

impl Server {
    pub(super) fn start_of(&self, name: &str, role: KeyRole) -> Start {
        self.start_by_whom(name, role, Authority::Socket)
    }

    pub(super) fn start_by_whom(&self, name: &str, role: KeyRole, authority: Authority) -> Start {
        self.start_at(name, (role, self.key_mark()), authority)
    }

    /// A start by a person who saw the key file of the mark `key_file`.
    pub(super) fn start_at(
        &self,
        name: &str,
        (role, key_file): (KeyRole, String),
        authority: Authority,
    ) -> Start {
        let origin = match authority {
            Authority::Server => ChangeOrigin::Signing {
                zone: String::from(id().as_str()),
            },
            _ => ChangeOrigin::Api {
                user: String::from("a person"),
            },
        };
        start_by(&self.manager, name, (role, key_file), (origin, authority))
    }

    /// The mark of the key file that signs the zone, by the store. It is empty where that says none.
    pub(super) fn key_mark(&self) -> String {
        let rows = self.on_basis(|store, _| store.read_all()).signing;
        let mut served = rows.served_signed.into_iter();
        let key = served.find(|row| row.apex == wire(APEX));
        let key = key.and_then(|row| row.key);
        key.map_or_else(String::new, |key| key_file_mark(&wire(APEX), &key))
    }

    /// What the page of the signing says of each DS record.
    fn ds_states(&self) -> Vec<DsState> {
        let signing = self.manager.zones().signing();
        let shown = signing.shown(&id(), tadoru_core::Clock::Synchronized, None);
        shown
            .unwrap()
            .ds
            .into_iter()
            .map(|(_, state)| state)
            .collect()
    }
}

/// The tags of the keys that sign the SOA of `version`.
fn signers_of(version: &Zone) -> BTreeSet<u16> {
    let signatures = version.signatures(version.apex(), RecordType::SOA);
    let tag = |record: &Record<'static>| match &record.rdata {
        RData::Rrsig(signature) => signature.key_tag(),
        other => panic!("{other:?}"),
    };
    signatures.iter().map(tag).collect()
}

/// Both keys are in the file of `zone`, with the goal to finish and the end of the first DS wait of the
/// old key. So a person can finish and cancel.
fn is_doubled(zone: &Zoned, server: &Server, old: [u8; 32], case: &str) {
    assert_eq!(zone.incoming().len(), 1, "{case}");
    assert_eq!(signer::first_ds_key(&zone.file()), Ok(old), "{case}");
    let goal = server.goal().unwrap();
    assert_eq!(goal.choice, RolloverChoice::Finish, "{case}");
    let served = server.served();
    assert_eq!(served.key, zone.served_key().map(|key| *key.octets()));
    assert_eq!(served.key, Some(*zone.file().identity().octets()), "{case}");
    assert_eq!(served.ds_ready.map(|ready| ready.key), Some(old), "{case}");
    assert_eq!(served.started, None, "{case}");
    assert_eq!(server.waits(), [], "{case}");
}

/// A person starts the rollover of a KSK and of a CSK. The ledger names the person and the new key, and
/// the answer has its DS with the words that it is too early for the parent. A repeat, also after a start
/// of the server, gives the same answer and makes no key. A cancel ends with the old key alone.
/// Breaks: the row names the first key that a DS can name. The history names no key. The settle writes the mark of a ZSK start. The
/// answer is not looked up. The DS has no condition. A key file that does not read counts as another one.
#[test]
fn a_person_starts_the_rollover_of_the_key_that_the_parent_names() {
    for role in ROLES {
        let case = format!("{role:?}");
        let (zone, mut server) = Zoned::ready(role);
        let old = signer::first_ds_key(&zone.file()).unwrap();
        let started = server.start_of("start", role).unwrap();
        is_doubled(&zone, &server, old, &case);
        let serves = server.serves().unwrap();
        assert!(serves > zone.serial, "{case}");
        let brought = server.served().brought.unwrap().serial.value();
        assert_eq!((started.serial, brought), (Some(serves), serves), "{case}");
        assert_eq!(started.problem, None, "{case}");

        let new = &zone.incoming()[0];
        assert_eq!(started.tag, new.key().dnskey().key_tag(), "{case}");
        let ds = later(&started);
        assert_eq!(ds.ds, new.key().ds(zone.file().apex()).unwrap(), "{case}");
        let wait = Lengths::default().dnskey;
        assert_eq!(ds.waits_for, DsWaitsFor::Servers(wait), "{case}");
        let text = ds.to_string();
        assert!(text.contains("yet") && text.contains("73 hours"), "{text}");
        assert_eq!(server.ds_states().len(), 2, "{case}");
        let early = |state: &DsState| *state == DsState::Wait(DsWait::KeyChange);
        assert!(server.ds_states().iter().all(early), "{case}");

        let row = server.row("start");
        assert_eq!(
            row.origin,
            ChangeOrigin::Api {
                user: String::from("a person")
            }
        );
        assert_eq!(row.state, CommandState::Activated, "{case}");
        assert_eq!(KeysRow::of(&row).unwrap().kind, KeysKind::KeyRollover);
        let word = if role == KeyRole::Ksk { "KSK" } else { "CSK" };
        let new = format!(
            "the {word} changes, and the new key has the tag {}",
            started.tag
        );
        assert!(row.summary.ends_with(&new), "{case}: {}", row.summary);
        let octets = zone.keys.octets(CURRENT);
        for _ in 0..2 {
            assert_eq!(server.start_of("start", role).unwrap(), started, "{case}");
            assert!(zone.keys.octets(CURRENT) == octets, "{case}");
            assert_eq!(server.serves(), Ok(serves), "{case}");
            drop(server);
            server = zone.start();
        }
        zone.is_clean(&case);
        zone.keys.fail("read", STEP, 1);
        let unread = server.start_of("start", role).unwrap();
        assert_eq!((unread.serial, unread.ds), (Some(serves), Err(STEP)));
        assert_eq!(server.start_of("start", role).unwrap(), started, "{case}");

        server.choose(GoalChoice::Cancel);
        server.step(&server.whole_look(&zone.file())).unwrap();
        assert_eq!(zone.incoming().len(), 0, "{case}");
        assert_eq!(signer::first_ds_key(&zone.file()), Ok(old), "{case}");
        let again = server.start_of("start", role).unwrap();
        let other = Ok(StartedDs::OtherKeyFile);
        assert_eq!((again.tag, again.ds), (started.tag, other), "{case}");
    }
}

/// What is in the way of a start has a word of its own, and leaves no row, no key and no version.
/// Breaks: each look left out. The first DS of another key counts. The bound on the records is the one of
/// a change that a zone needs. A prepared key file counts for nothing. The mark of the key file is not
/// compared. A ZSK needs no first DS.
#[test]
fn what_is_in_the_way_of_a_start_is_named() {
    for case in [
        "runs",
        "runs zsk",
        "no ds",
        "other ds",
        "frozen",
        "held",
        "large",
        "other role",
        "other file",
        "zsk of a csk",
        "zsk no ds",
        "zsk runs",
        "open",
        "prepared",
    ] {
        let zone = match case {
            "runs zsk" => Zoned::split(),
            "open" | "zsk of a csk" => Zoned::with(KeyRole::Csk),
            _ => Zoned::with(KeyRole::Ksk),
        };
        let mut server = zone.start();
        let file = zone.file();
        match case {
            "no ds" | "zsk no ds" => {}
            "other ds" => server.get_ready(&new_split(&file)),
            "runs zsk" => server.ripen(&file, 90),
            _ => server.get_ready(&file),
        }
        let (mut most, mut role) = (usize::MAX, KeyRole::Ksk);
        match case {
            "runs" => drop(server.start_of("first", role).unwrap()),
            "runs zsk" => drop(server.begin().unwrap()),
            "frozen" => server.freeze(),
            "held" => {
                drop(server);
                hold(&zone.disk.dir, APEX);
                server = zone.start();
            }
            "large" => most = server.zone().served_count(),
            "other role" => role = KeyRole::Csk,
            "zsk of a csk" | "zsk no ds" => role = KeyRole::Zsk,
            "zsk runs" => {
                role = KeyRole::Zsk;
                drop(server.start_of("first", KeyRole::Ksk).unwrap());
            }
            // Another key for the zone, which is decided and has not its place.
            "open" => {
                role = KeyRole::Csk;
                zone.keys.fail("commit", STEP, usize::MAX);
                assert!(is_open(&server.change("first")));
            }
            "prepared" => zone.keys.put(NEXT, octets_of(&new_split(&file))),
            _ => {}
        }
        let stands = || {
            let files = zone.keys.names().into_iter();
            let files: Vec<_> = files
                .map(|name| (zone.keys.identity(&name), name))
                .collect();
            (files, server.serves())
        };
        let stood = stands();
        let mark = match case {
            // One digit is another one than in the mark of the key file in place.
            "other file" => format!("{}x", &server.key_mark()[..31]),
            _ => server.key_mark(),
        };
        let start = || server.start_at("k", (role, mark.clone()), Authority::Socket);
        let refused = with_most(most, start).unwrap_err();
        let is_it = match case {
            "runs" | "zsk runs" => {
                matches!(&refused, StartRefused::Runs { role, .. } if *role == KeyRole::Ksk)
            }
            "runs zsk" => {
                matches!(&refused, StartRefused::Runs { role, .. } if *role == KeyRole::Zsk)
            }
            "no ds" | "other ds" | "zsk no ds" => {
                matches!(refused, StartRefused::DsNotReady(_))
            }
            "frozen" | "held" => matches!(refused, StartRefused::NotFree(_)),
            "large" => refused.to_string().contains("records"),
            "other role" | "zsk of a csk" => matches!(refused, StartRefused::OtherRole { .. }),
            "other file" => matches!(refused, StartRefused::OtherKeyFile(_)),
            "open" => matches!(
                &refused,
                StartRefused::KeysChange { command: Some(command), .. }
                    if command.as_str() == "first"
            ),
            _ => matches!(refused, StartRefused::KeysChange { command: None, .. }),
        };
        assert!(is_it, "{case}: {refused:?}");
        assert!(!server.has_row("k"), "{case}");
        assert_eq!(stands(), stood, "{case}");
        match case {
            // The new key adds its record, and one more signature of the DNSKEY set.
            "large" => drop(with_most(most + 2, || server.start_of("k", role)).unwrap()),
            "prepared" => {
                zone.keys.take(NEXT);
                server.start_of("k", role).unwrap();
            }
            _ => {}
        }
    }
}

/// A start needs a person who is an admin. The server itself is none. The right on each zone is not enough, also for the answer of a repeat. The
/// rights are asked again under the lock that writes the key, so an admin whose rights were read too long
/// ago then starts nothing.
/// Breaks: the right on the zone alone is asked. The first look alone asks. The word of the server is taken.
#[test]
fn a_start_needs_an_admin_in_each_turn() {
    let role = KeyRole::Csk;
    let admin = || Rights::of_role(Role::Admin);
    let (zone, server) = Zoned::ready(role);
    let refused = |name| {
        let refused = server.start_by_whom(name, role, account(on_all_zones(), 0));
        assert!(
            matches!(
                refused,
                Err(StartRefused::Command(CommandError::NotAllowed { .. }))
            ),
            "{refused:?}"
        );
    };
    refused("k");
    {
        let (_hooked, runs) = outside(|_, _| std::thread::sleep(Duration::from_secs(4)));
        let late = server.start_by_whom("k", role, account(admin(), 17));
        let is_late = matches!(late, Err(StartRefused::Command(CommandError::TooLate)));
        assert!(is_late, "{late:?}");
        assert!(runs.get() > 0, "the rights were too old before the run");
    }
    assert!(!server.has_row("k"));
    assert_eq!(zone.keys.identity(CURRENT), Some(zone.from));
    let of_server = || {
        let zone = String::from(id().as_str());
        let by = (ChangeOrigin::Signing { zone }, Authority::Server);
        let refused = start_by(&server.manager, "k", (role, server.key_mark()), by);
        let is_it = matches!(
            refused,
            Err(StartRefused::Command(CommandError::NotAllowed { .. }))
        );
        assert!(is_it, "{refused:?}");
    };
    of_server();
    assert!(!server.has_row("k"));
    let started = server.start_by_whom("k", role, account(admin(), 0));
    let started = started.unwrap();
    refused("k");
    of_server();
    // Root and the user of the server.
    assert_eq!(server.start_of("k", role).unwrap(), started);
}

/// One start makes one key, also where its version is made with no lock and another change comes in
/// between. The first DS wait is asked again in the turn that writes.
/// Breaks: the reason is asked in the first look alone. Each turn makes a key.
#[test]
fn a_start_asks_again_after_its_run() {
    for goes_back in [false, true] {
        let (zone, server) = Zoned::ready(KeyRole::Csk);
        let ready = signer::first_ds_key(&zone.file()).unwrap();
        let (_hooked, runs) = outside(move |manager, _| {
            if goes_back {
                let held = manager.witness_lock();
                let drops = |store: &SerialWitness, basis: &SigningBasis| {
                    store.drop_ready(basis, &wire(APEX), ready)
                };
                held.as_ref().unwrap().on_signing(None, drops).unwrap();
            }
        });
        let done = server.start_of("k", KeyRole::Csk);
        assert!(runs.get() > 0);
        match goes_back {
            true => {
                assert!(matches!(done, Err(StartRefused::DsNotReady(_))), "{done:?}");
                assert_eq!(zone.keys.identity(CURRENT), Some(zone.from));
                assert!(!server.has_row("k"));
            }
            false => {
                let new = zone.incoming()[0].key().dnskey().key_tag();
                assert_eq!(done.unwrap().tag, new);
            }
        }
    }
}

/// The server stops at each step of a start. With no decision nothing is left. With one the next start
/// goes on, because a person asked for it and no key goes, and the zone has both keys and the goal.
/// An id of the person that looks like one of the server changes nothing.
/// Breaks: the start of the server fails it, as it fails the start of a ZSK rollover. The goal is not in
/// the decision. The id alone says whose change it is.
#[test]
fn a_start_goes_on_after_each_cut() {
    let cuts = [
        ("no decision", false),
        ("the decision", true),
        ("the rename", true),
        ("the sync of the rename", true),
        ("the result", true),
    ];
    let names = ["k", "key-rollover:k", "zsk-rollover:k"];
    for (name, (cut, applies)) in names
        .into_iter()
        .flat_map(|name| cuts.map(|cut| (name, cut)))
    {
        let (zone, server) = Zoned::ready(KeyRole::Csk);
        let old = signer::first_ds_key(&zone.file()).unwrap();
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
        let open = server.start_of(name, KeyRole::Csk);
        assert!(is_not_settled(&open), "{name}, {cut}: {open:?}");
        drop(server);
        zone.keys.heal();
        match cut {
            "no decision" | "the decision" => let_proofs(&zone.disk),
            "the result" => zone.disk.outside("DROP TRIGGER no_end"),
            _ => {}
        }
        for _ in 0..2 {
            let server = zone.start();
            let again = server.start_of(name, KeyRole::Csk);
            assert_eq!(again.is_ok(), applies, "{name}, {cut}: {again:?}");
            match applies {
                true => is_doubled(&zone, &server, old, cut),
                false => {
                    assert_eq!(zone.keys.identity(CURRENT), Some(zone.from), "{cut}");
                    assert_eq!(server.goal(), None, "{cut}");
                }
            }
            zone.is_clean(cut);
        }
    }
}

/// The new key file is in place, and its version is lost. The answer says so, the goal is there, and
/// nobody hears that a DS can go to the parent: no version has the new key, so no wait can begin. The
/// next renewal makes the version with both keys, and the waits are about that one.
/// Breaks: the goal comes with the version alone. The answer is a failure alone, or it has the serial of
/// the lost version.
#[test]
fn a_start_with_no_version_waits_for_the_next_renewal() {
    let (zone, server) = Zoned::ready(KeyRole::Csk);
    let old = signer::first_ds_key(&zone.file()).unwrap();
    zone.keys.fail_the_sync();
    assert!(server.start_of("k", KeyRole::Csk).is_err());
    std::fs::remove_file(zone.disk.path(Which::Next)).unwrap();
    zone.keys.heal();
    assert!(server.settle().is_empty());
    let started = server.start_of("k", KeyRole::Csk).unwrap();
    is_doubled(&zone, &server, old, "no version");
    assert_eq!(server.served().brought, None);
    assert_eq!(server.serves(), Ok(zone.serial));
    assert_eq!(started.serial, None);
    assert!(started.problem.is_some());
    let ds = later(&started);
    assert_eq!(ds.waits_for, DsWaitsFor::Version);
    assert!(ds.to_string().contains("yet"), "{ds}");
    assert!(!server.ds_states().contains(&DsState::AddNow));
    let file = zone.file();
    let look = seen(&file, Serial::new(zone.serial));
    let judged = judge(&file, None, &look);
    assert_eq!(judged.needs(), []);
    assert!(matches!(judged.next(&[]), NextStep::NotSettled));

    let renewed = server.renew(T0 + 12 * DAY);
    let Renewed::Moved { serial } = renewed else {
        panic!("{renewed:?}");
    };
    assert_eq!(server.serves(), Ok(serial.value()));
    is_doubled(&zone, &server, old, "renewed");
    assert_eq!(server.served().brought.unwrap().serial, serial);
    let version = server.zone();
    let signers: BTreeSet<u16> = signers_of(&version);
    let both: BTreeSet<u16> = (file.keys().iter())
        .map(|key| key.key().dnskey().key_tag())
        .collect();
    assert_eq!(signers, both);
    zone.is_clean("renewed");
}

/// A restore ends a start that was decided. The row says that it failed, and the key file says whether the
/// new key is there: the answer then has it, or it says that nothing is known where the file does not read.
/// Breaks: the row alone is asked. A key file that does not read counts as another one.
#[test]
fn a_start_that_a_restore_ended_goes_by_the_key_file() {
    for is_renamed in [false, true] {
        let case = format!("{is_renamed}");
        let (zone, server) = Zoned::ready(KeyRole::Csk);
        match is_renamed {
            true => zone.keys.fail_the_sync(),
            false => zone.keys.fail("commit", STEP, usize::MAX),
        }
        assert!(is_not_settled(&server.start_of("k", KeyRole::Csk)));
        drop(server);
        zone.keys.heal();
        zone.disk.outside(
            "UPDATE signing_targets SET state = 'failed', problem = 'a restore ended it';
             UPDATE signing_decisions SET ended_at = 1, result = 'void', made = NULL",
        );
        for start in ["first", "second"] {
            let server = zone.start();
            assert_eq!(server.state("k"), CommandState::Failed, "{case}, {start}");
            zone.keys.fail("read", STEP, 1);
            let unread = server.start_of("k", KeyRole::Csk);
            assert!(
                matches!(unread, Err(StartRefused::NotKnown { fault: STEP, .. })),
                "{case}: {unread:?}"
            );
            let again = server.start_of("k", KeyRole::Csk);
            if !is_renamed {
                let is_failed = matches!(
                    again,
                    Err(StartRefused::Command(CommandError::AlreadyFailed { .. }))
                );
                assert!(is_failed, "{case}: {again:?}");
                assert_eq!(zone.incoming().len(), 0, "{case}");
                continue;
            }
            let started = again.unwrap();
            let new = &zone.incoming()[0];
            assert_eq!(started.tag, new.key().dnskey().key_tag(), "{start}");
            assert_eq!(started.serial, None, "{start}");
            let ds = later(&started);
            let problem = started.problem.as_ref().unwrap();
            assert!(problem.contains("a restore ended"), "{problem}");
            assert_eq!(ds.waits_for, DsWaitsFor::Version, "{start}");
            assert!(ds.to_string().contains("yet"), "{ds}");
        }
    }
}

/// A start with no decision whose prepared file does not go for certain has no end yet. The first call
/// says so, as a repeat does, until a later try ends the row.
/// Break: the first call gives the error of the decision.
#[test]
fn a_start_that_leaves_a_file_has_no_end_yet() {
    let (zone, server) = Zoned::ready(KeyRole::Csk);
    zone.keys.fail("sync of discard", STEP, 1);
    server.store(SerialWitness::fail_next_write);
    for call in ["first", "repeat"] {
        let open = server.start_of("k", KeyRole::Csk);
        assert!(is_not_settled(&open), "{call}: {open:?}");
        assert_eq!(server.state("k"), CommandState::Received, "{call}");
    }
    server.settle();
    let failed = server.start_of("k", KeyRole::Csk).unwrap_err();
    let is_it = matches!(
        failed,
        StartRefused::Command(CommandError::AlreadyFailed { .. })
    );
    assert!(is_it, "{failed:?}");
    assert_eq!(zone.keys.identity(CURRENT), Some(zone.from));
    zone.is_clean("the end");
}

/// A second call of the same command starts the rollover while the first one signs with a key of its own.
/// Both answers name the key that is in place, and the other key is in no file.
/// Break: the first call goes on with its own key.
#[test]
fn two_calls_of_one_start_name_one_key() {
    let role = KeyRole::Csk;
    let (zone, server) = Zoned::ready(role);
    let seen = std::rc::Rc::new(std::cell::RefCell::new(None));
    let second = std::rc::Rc::clone(&seen);
    let seen_mark = server.key_mark();
    let (_hooked, runs) = outside(move |manager, run| {
        if run == 1 {
            let user = String::from("a person");
            let by = (ChangeOrigin::Api { user }, Authority::Socket);
            let ask = (role, seen_mark.clone());
            *second.borrow_mut() = Some(start_by(manager, "k", ask, by));
        }
    });
    let first = server.start_of("k", role).unwrap();
    assert!(runs.get() > 0);
    assert_eq!(seen.borrow_mut().take().unwrap().unwrap(), first);
    let new = zone.incoming();
    assert_eq!(new.len(), 1);
    assert_eq!(first.tag, new[0].key().dnskey().key_tag());
    assert_eq!(zone.keys.names(), [CURRENT]);
    zone.is_clean("both");
}
