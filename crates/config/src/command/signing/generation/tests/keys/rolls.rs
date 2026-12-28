//! The change of the key that signs a zone, step by step: what each step needs, and what is left where
//! one is refused, also where a look at the servers comes in the middle of it.

use std::net::SocketAddr;
use std::time::Duration;

use dns_proto::Serial;
use signer::{
    KeysSeen, Lengths, ParentSeen, RolloverFacts, RolloverStage, RolloverStep, SeenServers,
    SoaSeen, ZoneAnswers, ZoneSeen,
};
use state::{DsTtlSeen, SerialWitness, ServedSigned, SigningBasis, SigningWait, WaitKind};
use zone::sign::{Covered, ZoneKey as _};
use zone_store::zone_clock::{Ask, WaitLook};

use super::super::turns::outside;
use super::brought::Bare;
use super::turns::hold_now;
use super::*;
use crate::command::SignedZone;
use crate::command::signing::guard::hooks::with_later_build;
use crate::command::signing::on::KeyOutcome;
use crate::command::signing::rollover::hooks::{IN_WRITE, OLD_AT};
use crate::command::signing::rollover::{NotRolled, StepAsk};
use crate::command::signing::version::hooks::with_most;

mod brought;
mod cancel;
mod named;
mod said;
mod shown;
mod start;
mod start_zsk;
mod stated;

type Taken = Result<KeyFileId, NotRolled>;

/// What one look found, with what the caller has after it.
struct Look {
    of: SignedZone,
    step: RolloverStep,
    seen: ZoneSeen,
    parent: ParentSeen,
    waits: Vec<SigningWait>,
    at: WaitLook,
}

impl Zoned {
    /// A zone that a KSK and a ZSK sign, with a ZSK for 90 days.
    pub(super) fn split() -> Self {
        let key = |role| {
            let made = StoredKey::generate(
                NewKeyAlgorithm::EcdsaP256Sha256,
                role,
                RolloverState::Active,
            );
            made.unwrap()
        };
        let keys = [KeyRole::Ksk, KeyRole::Zsk].map(key).into();
        Self::signed_by(KeyMode::KskZsk, keys, split_for(90))
    }

    /// A zone that `keys` sign, by `policy`.
    fn signed_by(mode: KeyMode, keys: Vec<StoredKey>, policy: Payload) -> Self {
        let (disk, apex) = (Disk::new(), Name::from_text(APEX).unwrap());
        let algorithm = keys[0].key().algorithm();
        let file = KeyFile::new(1, &apex, algorithm, mode, keys).unwrap();
        disk.keys.put(&id(), &octets_of(&file));
        let server = disk.start(T0);
        server.save("policy", policy).unwrap();
        let serial = server.serves().unwrap();
        drop(server);
        let keys = Store::of(&disk);
        let from = keys.identity(CURRENT).unwrap();
        Self {
            disk,
            keys,
            serial,
            from,
        }
    }

    fn file(&self) -> KeyFile {
        let apex = Name::from_text(APEX).unwrap();
        KeyFile::read_from(&apex, &mut self.keys.octets(CURRENT).unwrap().as_slice()).unwrap()
    }

    fn stage(&self) -> RolloverStage {
        let seen = zone_of(Vec::new());
        judge(&self.file(), None, &seen).stage()
    }

    /// The state and the words of each step that the ledger has, with its origin.
    fn steps(&self) -> Vec<(String, String)> {
        let file = state_root(&self.disk.dir).join(state::STATE_FILE);
        let store = rusqlite::Connection::open(file).unwrap();
        let mut rows = store
            .prepare("SELECT id, origin FROM commands WHERE id LIKE '%-rollover:%' ORDER BY rowid")
            .unwrap();
        let rows = rows
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap();
        rows.map(Result::unwrap).collect()
    }
}

/// The policy of a zone with two keys, whose ZSK is due after `days`.
fn split_for(days: u16) -> Payload {
    let keys = format!("split_keys = true\nzsk_days = {days}\n");
    replace(META, &(signed_for(14) + &keys))
}

fn judge(file: &KeyFile, brought: Option<Serial>, zone: &ZoneSeen) -> signer::JudgedRollover {
    let parent = no_parent();
    let facts = RolloverFacts {
        file,
        brought,
        goal: None,
        zone,
        parent: &parent,
        stated: &[],
        ready: None,
        is_new_zsk_unused: false,
        lengths: Lengths::default(),
    };
    signer::judge_rollover(&facts).unwrap()
}

/// A look at a zone whose parent nobody asked.
fn no_parent() -> ParentSeen {
    ParentSeen {
        now: SeenServers {
            is_listed: false,
            is_ended: true,
            servers: Vec::new(),
        },
        largest_ttl: None,
        is_ttl_unknown: false,
    }
}

/// One server with the version `serial` that `file` signs.
fn seen(file: &KeyFile, serial: Serial) -> ZoneSeen {
    let of = |which: &dyn Fn(&StoredKey) -> bool| -> Vec<_> {
        let keys = file.keys().iter().filter(|key| which(key));
        keys.map(|key| key.key().dnskey().clone()).collect()
    };
    let rest = of(&|key| key.signs(Covered::Rest));
    let soa = Some(SoaSeen {
        serial,
        signed_by: rest.clone(),
    });
    let shown = ZoneAnswers {
        keys: Some(KeysSeen {
            keys: of(&|_| true),
            signed_by: of(&|key| key.signs(Covered::Keys)),
        }),
        denial_signed_by: Some(rest),
        soa: [soa.clone(), soa],
        has_spoken: true,
    };
    zone_of(vec![(SocketAddr::from(([192, 0, 2, 53], 53)), shown)])
}

/// A whole look at the servers `servers`.
fn zone_of(servers: Vec<(SocketAddr, ZoneAnswers)>) -> ZoneSeen {
    ZoneSeen {
        servers: SeenServers {
            is_listed: true,
            is_ended: true,
            servers,
        },
        without_key: Vec::new(),
        not_ended: Vec::new(),
        lacks_parent_alone: false,
    }
}

impl Server {
    fn on_basis<T>(
        &self,
        call: impl FnOnce(&SerialWitness, &SigningBasis) -> Result<T, StoreError>,
    ) -> T {
        let held = self.manager.witness_lock();
        held.as_ref().unwrap().on_signing(None, call).unwrap()
    }

    fn served(&self) -> ServedSigned {
        let rows = self.on_basis(|store, _| store.read_all());
        let mut served = rows.signing.served_signed.into_iter();
        served.find(|row| row.apex == wire(APEX)).unwrap()
    }

    fn waits(&self) -> Vec<SigningWait> {
        self.on_basis(|store, _| store.read_all()).signing.waits
    }

    fn put(&self, wait: &SigningWait, expect: Option<&SigningWait>) -> SigningWait {
        let write = |store: &SerialWitness, basis: &SigningBasis| {
            store.put_wait(basis, wait, expect, DsTtlSeen::default())
        };
        let revision = self.on_basis(write);
        SigningWait {
            revision,
            ..wait.clone()
        }
    }

    /// A wait of the version of now, which proved all of `length`.
    fn wait(&self, kind: WaitKind, length: Duration) -> SigningWait {
        let served = self.served();
        let length = u64::try_from(length.as_millis()).unwrap();
        SigningWait {
            apex: served.apex,
            kind,
            restore: self.on_basis(|_, basis| Ok(basis.restore)),
            key_identity: served.key,
            serial: served.brought.map(|brought| brought.serial.value()),
            needed_ms: length,
            proved_ms: length,
            boot_id: [7; 16],
            boot_ms: 1,
            goal: 0,
            revision: 0,
        }
    }

    /// Have the first DS wait end with the KSK of `file`, and the ZSK be `days` days old.
    fn ripen(&self, file: &KeyFile, days: i64) {
        self.get_ready(file);
        self.age(file, days);
    }

    fn get_ready(&self, file: &KeyFile) {
        let wait = self.put(&self.wait(WaitKind::Dnskey, Duration::ZERO), None);
        let ready = signer::first_ds_key(file).unwrap();
        self.on_basis(|store, basis| store.end_wait(basis, &wait, Some(ready), at(20)));
    }

    fn age(&self, file: &KeyFile, days: i64) {
        let zsk = signer::active_zsk(file).unwrap();
        let own = *file.identity().octets();
        // An hour of room, because the clock of the host goes on in the test.
        let since = self.manager.wall_now() - days * 24 * 60 * 60 - 60 * 60;
        let since = UnixSeconds::new(since);
        self.on_basis(|store, basis| store.note_zsk(basis, &wire(APEX), own, zsk, since));
    }

    fn look_at_the_clock(&self) -> WaitLook {
        let clock = self.manager.signing_clock.get().unwrap();
        let look = clock.with_signing_time(Ask::default(), |moment| moment.wait);
        look.unwrap()
    }

    /// A look at which each server is current, after the whole wait of the step that `file` holds.
    fn look(&self, file: &KeyFile) -> Look {
        self.look_on(file, None)
    }

    /// The same, with the row `wait` that the step has already.
    fn look_again(&self, file: &KeyFile, wait: &SigningWait) -> Look {
        self.look_on(file, Some(wait))
    }

    /// The zone as a look has it once it knows the names of the servers. The parent alone gives the name
    /// `ns2` in the zone.
    fn read_for_a_look(&self) -> SignedZone {
        let zone = self.read_with_no_names();
        let names = ["ns", "ns2"].map(|name| Name::from_text(&format!("{name}.{APEX}")).unwrap());
        zone.named.set(names.into()).unwrap();
        zone
    }

    /// The zone as a look reads it first.
    fn read_with_no_names(&self) -> SignedZone {
        let read = self.manager.zones().signing().zones_to_look_at().unwrap();
        let mut zones = read.zones.into_iter();
        zones.find(|zone| zone.zone == id()).unwrap()
    }

    fn look_on(&self, file: &KeyFile, held: Option<&SigningWait>) -> Look {
        let brought = self.served().brought.unwrap().serial;
        let seen = seen(file, brought);
        let judged = judge(file, Some(brought), &seen);
        let (need, lengths) = (judged.needs()[0].clone(), Lengths::default());
        let (kind, length) = match need.kind() {
            signer::WaitKind::Dnskey => (WaitKind::Dnskey, lengths.dnskey),
            _ => (WaitKind::Signature, lengths.signature),
        };
        let wait = self.put(&self.wait(kind, length), held);
        let waited = signer::Waited {
            kind: need.kind(),
            about: need.about(),
            length,
            proved: length,
            clock: signer::ClockSays::MayEnd,
        };
        let signer::NextStep::Step { step, .. } = judged.next(&[waited]) else {
            panic!("no step");
        };
        Look {
            of: self.read_for_a_look(),
            step,
            seen,
            parent: no_parent(),
            waits: vec![wait],
            at: self.look_at_the_clock(),
        }
    }

    fn freeze(&self) {
        let by = (
            crate::command::tests::by_hand(),
            crate::command::Authority::Socket,
            tadoru_core::Acting::server(),
        );
        let name = CommandId::new("freeze").unwrap();
        let made = with_later_build(|| self.manager.zones().freeze(&id(), name, by, at(15)));
        assert!(matches!(made, Ok(crate::command::Freeze::Made(_))));
    }

    fn begin(&self) -> Taken {
        self.manager.zones().signing().start_zsk_rollover(&id())
    }

    fn step(&self, look: &Look) -> Taken {
        self.step_of(look, &look.step, look.at)
    }

    fn step_of(&self, look: &Look, step: &RolloverStep, at: WaitLook) -> Taken {
        let ask = StepAsk {
            zone_seen: &look.of,
            step,
            seen: &look.seen,
            parent: &look.parent,
            lengths: Lengths::default(),
            waits: &look.waits,
            look: at,
        };
        self.manager.zones().signing().take_rollover_step(&ask)
    }
}

/// A zone in the first step of a rollover, with its server.
fn begun() -> (Zoned, Server) {
    let zone = Zoned::split();
    let server = zone.start();
    server.ripen(&zone.file(), 90);
    server.begin().unwrap();
    assert_eq!(zone.stage(), RolloverStage::ZskPublished);
    (zone, server)
}

/// A whole rollover with a start of the server after each step. Each step serves a version of its own,
/// which the row of the zone names as the one that brought the key file, and ends the wait of the step
/// before. The KSK and the end of the first DS wait stay. The old ZSK is in no key file of the zone in
/// the end, but its file has a retired name. The ledger says that the server did each step.
/// Breaks: the last step names no file to retire. The step before last retires one. A step ends the
/// first DS wait. The origin is the one of a person.
#[test]
fn a_whole_rollover_goes_step_by_step() {
    let zone = Zoned::split();
    let mut server = zone.start();
    let first = zone.file();
    let old = signer::active_zsk(&first);
    server.ripen(&first, 90);
    let ready = server.served().ds_ready;
    assert!(ready.is_some());
    let mut serial = server.serves().unwrap();
    let stages = [
        (RolloverStage::ZskPublished, 3, true, 0),
        (RolloverStage::ZskReplaced, 3, false, 0),
        (RolloverStage::Idle, 2, false, 1),
    ];
    for (number, (stage, keys, is_old, retired)) in stages.into_iter().enumerate() {
        let done = match number {
            0 => server.begin(),
            _ => server.step(&server.look(&zone.file())),
        };
        drop(server);
        server = zone.start();
        assert_eq!(zone.stage(), stage);
        let (file, served) = (zone.file(), server.served());
        assert_eq!(done.unwrap(), file.identity(), "{stage:?}");
        assert_eq!(file.keys().len(), keys, "{stage:?}");
        assert_eq!(signer::active_zsk(&file) == old, is_old, "{stage:?}");
        let now = server.serves().unwrap();
        assert!(now > serial, "{stage:?}");
        serial = now;
        assert_eq!(served.key, Some(*file.identity().octets()), "{stage:?}");
        let brought = served.brought.map(|brought| brought.serial.value());
        assert_eq!(brought, Some(serial), "{stage:?}");
        assert_eq!(served.ds_ready, ready, "{stage:?}");
        assert_eq!(server.waits(), [], "{stage:?}");
        let names = zone.keys.names().len();
        assert_eq!(names, 1 + retired, "{stage:?}");
        zone.is_clean(&format!("{stage:?}"));
    }
    let ends = zone.file();
    assert_eq!(signer::first_ds_key(&ends), signer::first_ds_key(&first));
    let mut words = Vec::new();
    for (command, origin) in zone.steps() {
        assert_eq!(origin, "signing");
        assert_eq!(server.state(&command), CommandState::Activated);
        let row = KeysRow::of(&server.row(&command)).unwrap();
        assert_eq!(row.kind, KeysKind::ZskRollover);
        words.push((row.what, row.retired.is_some()));
    }
    let said = [
        ("start a rollover of the ZSK", false),
        ("sign with the new ZSK", false),
        ("take the old ZSK away", true),
    ];
    assert_eq!(
        words,
        said.map(|(what, retires)| (String::from(what), retires))
    );
    // The audit lists each one as a change of the keys.
    let page = server.manager.control.commands_page(None, 100, false);
    let mut listed = page.unwrap();
    listed.retain(|row| row.origin == "signing");
    assert!(listed.len() == 3 && listed.iter().all(|row| row.keys));
    // Nothing says how old the new key is until the next look.
    assert!(matches!(server.begin(), Err(NotRolled::NotDue)));
}

/// A zone that asks for two keys gets a KSK and a ZSK by the change that turns its signing on. The tag in the
/// answer, in the ledger and in the DS record is the one of the KSK. After 90 days, with no other setting,
/// the ZSK rolls and the KSK stays.
/// Breaks: one key is made. The tag is the one of the last key.
#[test]
fn a_zone_that_gets_two_keys_renews_its_zsk() {
    let bare = Bare::new(false);
    let server = bare.start();
    server.save("split", on::asks_for(true)).unwrap();
    let done = server.on("k", &on::on()).unwrap();
    let zone = Zoned {
        serial: server.serves().unwrap(),
        from: bare.keys.identity(CURRENT).unwrap(),
        disk: bare.disk,
        keys: bare.keys,
    };
    let first = zone.file();
    let made = |file: &KeyFile| -> Vec<_> {
        let keys = file.keys().iter();
        keys.map(|key| (key.key().role(), key.state())).collect()
    };
    let both = [KeyRole::Ksk, KeyRole::Zsk].map(|role| (role, RolloverState::Active));
    assert_eq!(made(&first), both);
    assert!(server.zone().signed().is_some());

    let own = first.keys()[0].key().dnskey().key_tag();
    assert_ne!(own, first.keys()[1].key().dnskey().key_tag());
    let KeyOutcome::Made { tag, .. } = &done.key else {
        panic!("{done:?}");
    };
    assert_eq!(*tag, own);
    assert_eq!(KeysRow::of(&server.row("k")).unwrap().tag, own);
    let page = server.page();
    assert_eq!(page.keys.len(), 2);
    let ds: Vec<_> = page.ds.iter().map(|(ds, _)| ds.key_tag()).collect();
    assert_eq!(ds, [own]);
    assert_eq!(server.on("k", &on::on()).unwrap(), done);

    server.ripen(&first, 90);
    server.begin().unwrap();
    for _ in 0..2 {
        server.step(&server.look(&zone.file())).unwrap();
    }
    let last = zone.file();
    assert_eq!(made(&last), both);
    assert_eq!(signer::first_ds_key(&last), signer::first_ds_key(&first));
    assert_ne!(signer::active_zsk(&last), signer::active_zsk(&first));
}

/// A start with no reason leaves no row in the ledger and no key file. The same zone starts once the
/// reason is there.
/// Breaks: the days are not asked. The first DS is not asked, or another key counts for it. A frozen
/// zone starts. A held one does. The bound on the records is the one of a change that a person needs.
#[test]
fn a_start_asks_for_its_reason() {
    for case in [
        "young", "no days", "no ds", "other ds", "frozen", "held", "held now", "large", "runs",
    ] {
        let zone = Zoned::split();
        let mut server = zone.start();
        let file = zone.file();
        match case {
            "no ds" => server.age(&file, 400),
            "young" => server.ripen(&file, 89),
            "other ds" => {
                server.get_ready(&new_split(&file));
                server.age(&file, 90);
            }
            _ => server.ripen(&file, 90),
        }
        let mut most = usize::MAX;
        match case {
            "no days" => drop(server.save("days", split_for(0)).unwrap()),
            "frozen" => server.freeze(),
            "held" => {
                drop(server);
                hold(&zone.disk.dir, APEX);
                server = zone.start();
            }
            "held now" => {
                let file = state_root(&zone.disk.dir).join(state::STATE_FILE);
                hold_now(&server, &file);
            }
            "large" => most = server.zone().served_count(),
            "runs" => drop(server.begin().unwrap()),
            _ => {}
        }
        let (rows, names) = (zone.steps(), zone.keys.names());
        let refused = with_most(most, || server.begin());
        let Err(refused) = refused else {
            panic!("{case}: it started");
        };
        let is_it = match case {
            "young" | "no days" => matches!(refused, NotRolled::NotDue),
            "no ds" | "other ds" => matches!(refused, NotRolled::DsNotReady),
            "frozen" | "held" | "held now" => matches!(refused, NotRolled::NotFree),
            "runs" => matches!(refused, NotRolled::Runs),
            _ => matches!(&refused, NotRolled::Keys(why) if why.to_string().contains("records")),
        };
        assert!(is_it, "{case}: {refused:?}");
        assert_eq!(zone.steps(), rows, "{case}");
        assert_eq!(zone.keys.names(), names, "{case}");
        // The new DNSKEY record alone is what did not fit.
        if case == "large" {
            with_most(most + 1, || server.begin()).unwrap();
        }
    }
}

/// A start that comes at each look asks the store alone while the ZSK is not due: the key files are not
/// asked, so a fault of them is no failure of a start.
/// Break: the turn of the start asks for the days alone.
#[test]
fn a_young_zsk_leaves_the_key_files_alone() {
    let zone = Zoned::split();
    let server = zone.start();
    server.ripen(&zone.file(), 89);
    let before = zone.keys.all_calls();
    assert!(matches!(server.begin(), Err(NotRolled::NotDue)));
    assert_eq!(zone.keys.all_calls(), before);
    server.ripen(&zone.file(), 90);
    server.begin().unwrap();
    assert!(zone.keys.all_calls() > before);
}

/// A key file with another KSK and another ZSK.
fn new_split(file: &KeyFile) -> KeyFile {
    let algorithm = NewKeyAlgorithm::EcdsaP256Sha256;
    let key = |role| StoredKey::generate(algorithm, role, RolloverState::Active).unwrap();
    let keys = vec![key(KeyRole::Ksk), key(KeyRole::Zsk)];
    KeyFile::new(1, file.apex(), algorithm.into(), KeyMode::KskZsk, keys).unwrap()
}

/// A look takes the end of the first DS wait back while a start is on its way. The start is not decided:
/// its file goes, and the zone keeps its keys.
/// Break: the decision of a start rests on nothing.
#[test]
fn a_start_is_not_decided_once_the_first_ds_is_not_ready() {
    let zone = Zoned::split();
    let server = Arc::new(zone.start());
    let file = zone.file();
    server.ripen(&file, 90);
    let own = Arc::clone(&server);
    let ready = signer::first_ds_key(&file).unwrap();
    zone.keys.before("prepare", move || {
        own.on_basis(|store, basis| store.drop_ready(basis, &wire(APEX), ready));
    });
    let refused = server.begin().unwrap_err();
    assert!(matches!(refused, NotRolled::Keys(_)), "{refused:?}");
    assert_eq!(server.serves(), Ok(zone.serial));
    assert_eq!(zone.keys.identity(CURRENT), Some(zone.from));
    let [(command, _)] = &zone.steps()[..] else {
        panic!("one row");
    };
    assert_eq!(server.state(command), CommandState::Failed);
    zone.is_clean("not ready");
    assert!(matches!(server.begin(), Err(NotRolled::DsNotReady)));
}

/// A step whose look, wait or key file is another one now needs another look. It leaves no row in the
/// ledger and no file, and the version stays. The next look gives the step.
/// Breaks: the wait is not compared. The step is not judged again. The time of the wait is not asked.
/// The age of the look is not asked. The mark is not asked. The clock is not asked.
#[test]
fn a_step_that_was_judged_on_something_else_needs_another_look() {
    for case in [
        "other wait",
        "short",
        "old server",
        "other step",
        "old look",
        "mark",
        "clock",
        "frozen",
    ] {
        let (zone, mut server) = begun();
        if case == "clock" {
            drop(server);
            let keys = zone.keys.clone();
            server = zone.disk.start_with(Clock::Assumed, T0, keys);
        }
        let (file, serial) = (zone.file(), server.serves());
        let mut look = server.look(&file);
        let (mut mark, mut step) = (None, look.step.clone());
        let signing = || server.manager.zones().signing();
        match case {
            "other wait" => drop(server.put(&look.waits[0], Some(&look.waits[0]))),
            "short" => {
                let short = SigningWait {
                    proved_ms: look.waits[0].needed_ms - 1,
                    ..look.waits[0].clone()
                };
                look.waits[0] = server.put(&short, Some(&look.waits[0]));
            }
            "old server" => {
                let before = Serial::new(zone.serial);
                look.seen = seen(&file, before);
            }
            "other step" => {
                let (other, on) = begun();
                step = on.look(&other.file()).step;
            }
            "old look" => OLD_AT.set(1),
            "mark" => mark = Some(signing().saw_old(&look.waits[0])),
            "frozen" => {
                let by = (
                    crate::command::tests::by_hand(),
                    crate::command::Authority::Socket,
                    tadoru_core::Acting::server(),
                );
                let name = CommandId::new("freeze").unwrap();
                let made =
                    with_later_build(|| server.manager.zones().freeze(&id(), name, by, at(15)));
                assert!(made.is_ok());
            }
            _ => {}
        }
        let (rows, names) = (zone.steps(), zone.keys.names());
        let refused = server.step_of(&look, &step, look.at).unwrap_err();
        let is_it = match case {
            "frozen" => matches!(refused, NotRolled::NotFree),
            _ => matches!(refused, NotRolled::LookAgain(_)),
        };
        assert!(is_it, "{case}: {refused:?}");
        assert_eq!(zone.steps(), rows, "{case}");
        assert_eq!(zone.keys.names(), names, "{case}");
        assert_eq!(server.serves(), serial, "{case}");
        assert_eq!(zone.file().identity(), file.identity(), "{case}");
        if let Some(mark) = mark {
            // The look starts the wait again, and then the mark goes.
            let again = server.put(&look.waits[0], Some(&look.waits[0]));
            signing().old_written(&mark);
            look.waits[0] = again;
        }
        if matches!(case, "other step" | "old look" | "mark") {
            server.step(&look).unwrap();
            assert_eq!(zone.stage(), RolloverStage::ZskReplaced, "{case}");
        }
    }
}

/// What comes between the check of a step and its decision stops the step: a mark, another write of the
/// wait, and the hour of the look. Its file goes, and the row says that it failed. The keys and the
/// version stay, and a later look gives the step.
/// The look can also get too old while the decision waits for its turn to write.
/// Breaks: the decision asks for no mark. It asks for no wait. It asks for no age. The transaction asks
/// for no age.
#[test]
fn a_step_is_not_decided_once_a_look_takes_it_back() {
    for case in ["mark", "coming", "wait", "age", "age in the queue"] {
        let (zone, server) = begun();
        let server = Arc::new(server);
        let (file, serial) = (zone.file(), server.serves());
        let look = server.look(&file);
        let (own, wait) = (Arc::clone(&server), look.waits[0].clone());
        zone.keys.before("prepare", move || match case {
            "mark" => drop(own.manager.zones().signing().saw_old(&wait)),
            // The look said what it saw, and its write waits for a thread.
            "coming" => own.manager.zones().signing().old_coming(&wait),
            "wait" => drop(own.put(&wait, Some(&wait))),
            // The first question comes before the write, and the second one in it.
            "age" => OLD_AT.set(1),
            _ => OLD_AT.set(2),
        });
        let refused = server.step(&look).unwrap_err();
        assert!(matches!(refused, NotRolled::Keys(_)), "{case}: {refused:?}");
        assert_eq!(server.serves(), serial, "{case}");
        assert_eq!(zone.file().identity(), file.identity(), "{case}");
        let (command, _) = zone.steps().pop().unwrap();
        assert_eq!(server.state(&command), CommandState::Failed, "{case}");
        zone.is_clean(case);

        let signing = server.manager.zones().signing();
        for mark in signing.old_marks(&wire(APEX), &server.waits()) {
            signing.old_written(&mark);
        }
        let look = Look {
            waits: server.waits(),
            ..look
        };
        server.step(&look).unwrap();
        assert_eq!(zone.stage(), RolloverStage::ZskReplaced, "{case}");
    }
}

/// A look that sees the old keys while the decision of a step is written waits for that write. So the
/// step is decided first. The look can then come before the key file has its place, and the step fails.
/// It can also come after that, and the step goes to its end. The mark is then about a wait that is gone:
/// it stops no later step.
/// Breaks: the guard goes before the write. A mark stops each step of the apex.
#[test]
fn a_look_waits_for_the_decision_that_is_on_its_way() {
    let (zone, server) = begun();
    let (zone, server) = (std::rc::Rc::new(zone), Arc::new(server));
    let before = stands(&zone, &server);
    let look = server.look(&zone.file());
    let (own, wait) = (Arc::clone(&server), look.waits[0].clone());
    let disk = std::rc::Rc::clone(&zone);
    let (tells, told) = std::sync::mpsc::channel();
    IN_WRITE.set(Some(Box::new(move || {
        let is_held = own.manager.renewal_marks.old_seen.is_held();
        assert!(is_held, "a mark can come before the decision");
        let (command, _) = disk.steps().pop().unwrap();
        let sees = std::thread::spawn(move || {
            drop(own.manager.zones().signing().saw_old(&wait));
            let mut decisions = own
                .on_basis(|store, _| store.read_all())
                .signing
                .decisions
                .into_iter();
            // A slow thread finds no decision once the step ended. The ledger has that end before the decision
            // goes, so it is read after the decisions.
            decisions.any(|one| one.command.as_str() == command)
                || own.state(&command) != CommandState::Received
        });
        tells.send(sees).unwrap();
    })));
    let taken = server.step(&look);
    let sees = told.try_recv().expect("no look came in the write");
    assert!(sees.join().unwrap(), "the mark came before the decision");
    let signing = server.manager.zones().signing();
    if let Err(refused) = taken {
        let is_open = matches!(refused, NotRolled::Keys(CommandError::NotSettled { .. }));
        assert!(!is_open, "{refused:?}");
        for mark in signing.old_marks(&wire(APEX), &server.waits()) {
            signing.old_written(&mark);
        }
        failed(&zone, &server, &before);
    }
    assert_eq!(zone.stage(), RolloverStage::ZskReplaced);
    // The way of a failed step took the mark away. So it stands here again in each way.
    drop(signing.saw_old(&look.waits[0]));
    let next = server.look(&zone.file());
    server.step(&next).unwrap();
    assert_eq!(zone.stage(), RolloverStage::Idle);
    assert_eq!(signing.old_marks(&wire(APEX), &server.waits()), []);
}

/// The last step comes again after the zone has other keys, also while a prepared key file of a change
/// that nothing names is there. It needs another look, and the ledger and the files stay as they are.
/// Break: only the check of the key files refuses it.
#[test]
fn a_step_that_was_taken_already_needs_another_look() {
    let (zone, server) = begun();
    server.step(&server.look(&zone.file())).unwrap();
    let last = server.look(&zone.file());
    server.step(&last).unwrap();
    assert_eq!(zone.stage(), RolloverStage::Idle);
    let serial = server.serves();
    zone.keys.put(NEXT, octets_of(&zone.file()));
    let (rows, names) = (zone.steps(), zone.keys.names());
    let refused = server.step(&last).unwrap_err();
    assert!(matches!(refused, NotRolled::LookAgain(_)), "{refused:?}");
    assert_eq!(zone.steps(), rows);
    assert_eq!(zone.keys.names(), names);
    assert_eq!(server.serves(), serial);
}

/// A look sees the old keys while the signatures of a step are made with no lock. The next turn asks
/// again, so nothing is written.
/// Break: a step is judged at its first turn alone.
#[test]
fn a_look_during_the_run_of_a_step_stops_it() {
    let (zone, server) = begun();
    let look = server.look(&zone.file());
    let rows = zone.steps();
    let wait = look.waits[0].clone();
    let (_hooked, runs) = outside(move |manager, _| {
        drop(manager.zones().signing().saw_old(&wait));
    });
    let refused = server.step(&look).unwrap_err();
    assert!(matches!(refused, NotRolled::LookAgain(_)), "{refused:?}");
    assert_eq!(runs.get(), 1);
    assert_eq!(zone.steps(), rows);
    assert_eq!(zone.stage(), RolloverStage::ZskPublished);
    zone.is_clean("a run");
}

/// Where a step stops after its decision, and whether its key file is in place then.
const CUTS: [(&str, bool); 4] = [
    ("the old name", false),
    ("the retired name", false),
    ("the new name", false),
    ("the sync of the new name", true),
];

/// A zone whose next step takes the old ZSK away, where `last` says so, or lets the new one sign.
fn before_a_step(last: bool) -> (Zoned, Server) {
    let (zone, server) = begun();
    if last {
        server.step(&server.look(&zone.file())).unwrap();
    }
    (zone, server)
}

/// Decide the next step of `zone` by a new look and stop it at `cut`. `None` where the step has no such
/// cut, because it retires no file.
fn cut_at(zone: &Zoned, server: &Server, cut: &str) -> Option<Look> {
    let look = server.look(&zone.file());
    if look.step.retires().is_none() && ["the old name", "the retired name"].contains(&cut) {
        return None;
    }
    match cut {
        "the old name" => zone.keys.fail("retire", STEP, usize::MAX),
        "the retired name" => zone.keys.fail("retired", STEP, usize::MAX),
        "the new name" => zone.keys.fail("commit", STEP, usize::MAX),
        _ => zone.keys.fail_the_sync(),
    }
    let open = server.step(&look).unwrap_err();
    let is_open = matches!(open, NotRolled::Keys(CommandError::NotSettled { .. }));
    assert!(is_open, "{cut}: {open:?}");
    // The wait goes with the version, and not with the decision.
    assert_eq!(server.waits(), look.waits, "{cut}");
    Some(look)
}

/// The key file of a zone, the names of its files, and what it serves.
type Stands = (KeyFileId, Vec<String>, Result<u32, String>);

fn stands(zone: &Zoned, server: &Server) -> Stands {
    (zone.file().identity(), zone.keys.names(), server.serves())
}

/// The step that was cut failed: the ledger says so, the zone has all that it had `before`, and a new
/// look takes the step.
fn failed(zone: &Zoned, server: &Server, before: &Stands) {
    let (command, _) = zone.steps().pop().unwrap();
    assert_eq!(server.state(&command), CommandState::Failed);
    assert_eq!(stands(zone, server), *before);
    assert_eq!(zone.served_key(), Some(zone.file().identity()));
    zone.is_clean("failed");
    let [wait] = &server.waits()[..] else {
        panic!("the wait of the step went with it");
    };
    let look = server.look_again(&zone.file(), wait);
    server.step(&look).unwrap();
    assert_ne!(zone.file().identity(), before.0);
}

/// The server stops between the decision of a step and the name of its key file. Days can go by until
/// the start, and a server can show the old keys again in them, so the start fails the step. The zone
/// has both keys, also where the old file had its retired name already. Once the new file is in its
/// place, the start ends the step, and with it the wait that the step rested on.
/// Breaks: a start goes on with each step. A start also fails a step whose file is in its place.
/// The row of the zone keeps the version that brought the key file before.
#[test]
fn a_start_ends_a_decided_step_only_with_its_key_file_in_place() {
    for (last, (cut, is_named)) in [false, true]
        .into_iter()
        .flat_map(|last| CUTS.map(|cut| (last, cut)))
    {
        let case = format!("{last}, {cut}");
        let (zone, server) = before_a_step(last);
        let before = stands(&zone, &server);
        if cut_at(&zone, &server, cut).is_none() {
            continue;
        }
        drop(server);
        zone.keys.heal();
        let server = zone.start();
        if !is_named {
            failed(&zone, &server, &before);
            continue;
        }
        let stage = match last {
            true => RolloverStage::Idle,
            false => RolloverStage::ZskReplaced,
        };
        assert_eq!(zone.stage(), stage, "{case}");
        let brought = server.served().brought.unwrap().serial.value();
        assert_eq!(server.serves(), Ok(brought), "{case}");
        assert_eq!(server.waits(), [], "{case}");
        zone.is_clean(&case);
    }
}

/// The disk takes no rename for a while, and the server runs on. The step goes on while its look is
/// young, and fails once the look is too old.
/// Breaks: a later try does not ask the age. A later try fails each step. The old file keeps its
/// retired name.
#[test]
fn a_later_try_of_a_step_needs_a_young_look() {
    for (cut, is_old) in [
        ("the retired name", true),
        ("the new name", true),
        ("the new name", false),
    ] {
        let (zone, server) = before_a_step(true);
        let before = stands(&zone, &server);
        cut_at(&zone, &server, cut).unwrap();
        zone.keys.heal();
        OLD_AT.set(usize::from(is_old));
        server.settle();
        assert_eq!(OLD_AT.replace(0), 0, "{cut}");
        if is_old {
            failed(&zone, &server, &before);
            continue;
        }
        assert_eq!(zone.stage(), RolloverStage::Idle, "{cut}");
        assert_eq!(server.waits(), [], "{cut}");
        zone.is_clean(cut);
    }
}

/// A look sees the old keys of the zone again between the decision of a step and its later try. The step
/// fails, also where the wait began again on the disk before that try. A mark from before the decision
/// and a mark of another zone stop nothing.
/// Breaks: the later try asks for no mark. A mark that went counts no more. The mark of another zone
/// counts. A mark from before the decision counts.
#[test]
fn a_later_try_of_a_step_asks_for_a_look_that_saw_the_old_keys() {
    for (case, stops) in [
        ("stands", true),
        ("went", true),
        ("another zone", false),
        ("before", false),
    ] {
        let (zone, server) = before_a_step(true);
        let before = stands(&zone, &server);
        let signing = || server.manager.zones().signing();
        if case == "before" {
            let earlier = server.wait(WaitKind::Signature, Duration::from_secs(1));
            signing().old_written(&signing().saw_old(&earlier));
        }
        let look = cut_at(&zone, &server, "the new name").unwrap();
        zone.keys.heal();
        let mut wait = look.waits[0].clone();
        if case == "another zone" {
            wait.apex = wire("other.test");
        }
        let mark = (case != "before").then(|| signing().saw_old(&wait));
        if let Some(mark) = mark.as_ref().filter(|_| case == "went") {
            signing().old_written(mark);
        }
        server.settle();
        if !stops {
            assert_eq!(zone.stage(), RolloverStage::Idle, "{case}");
            continue;
        }
        if let Some(mark) = &mark {
            signing().old_written(mark);
        }
        failed(&zone, &server, &before);
    }
}

/// The first try to name the key file fails, and the look gets too old before the second one. The step
/// fails in the same call, and the old file has its name again.
/// Breaks: the age is asked at the first try alone. The old file keeps its retired name.
#[test]
fn a_look_that_gets_too_old_between_two_tries_ends_the_step() {
    // The judge asks the age once, the decision twice and the first try once, and once more right before
    // the new file moves. Then the second try does.
    for (cut, second_try) in [("retire", 5), ("retired", 5), ("commit", 6)] {
        let (zone, server) = before_a_step(true);
        let before = stands(&zone, &server);
        let look = server.look(&zone.file());
        zone.keys.fail(cut, STEP, 1);
        OLD_AT.set(second_try);
        let refused = server.step(&look).unwrap_err();
        assert_eq!(OLD_AT.replace(0), 0, "{cut}");
        let is_open = matches!(refused, NotRolled::Keys(CommandError::NotSettled { .. }));
        assert!(!is_open, "{cut}: {refused:?}");
        failed(&zone, &server, &before);
    }
}

/// A look sees the old keys while the old key file gets its retired name, or gets too old in that time.
/// The new file does not move then: the step fails in the same call, and the old file has its name again.
/// Breaks: the last question comes before the old file moves. The old file keeps its retired name.
#[test]
fn a_look_that_falls_behind_the_old_file_keeps_the_old_key() {
    for (of_zsk, case) in [true, false]
        .into_iter()
        .flat_map(|of_zsk| ["mark", "age"].map(|case| (of_zsk, case)))
    {
        let name = format!("{of_zsk}, {case}");
        let (zone, server) = match of_zsk {
            true => before_a_step(true),
            false => Zoned::doubled(KeyMode::Csk, state::GoalChoice::Finish),
        };
        let server = Arc::new(server);
        let look = |server: &Server| match of_zsk {
            true => server.look_again(&zone.file(), &server.waits()[0]),
            false => server.whole_look(&zone.file()),
        };
        let first = match of_zsk {
            true => server.look(&zone.file()),
            false => look(&server),
        };
        let before = (stands(&zone, &server), server.waits());
        let (own, wait) = (Arc::clone(&server), first.waits[0].clone());
        let (keys, old) = (zone.keys.clone(), zone.file().identity());
        zone.keys.before("retired", move || {
            assert_eq!(keys.identity(CURRENT), None, "the old file has its name");
            assert!(keys.names().len() == 2 && keys.identity(NEXT) != Some(old));
            match case {
                "mark" => drop(own.manager.zones().signing().saw_old(&wait)),
                _ => OLD_AT.set(1),
            }
        });
        let refused = server.step(&first).unwrap_err();
        assert_eq!(OLD_AT.replace(0), 0, "{name}");
        let is_failed = matches!(refused, NotRolled::Keys(CommandError::AlreadyFailed { .. }));
        assert!(is_failed, "{name}: {refused:?}");
        assert_eq!((stands(&zone, &server), server.waits()), before, "{name}");
        zone.is_clean(&name);
        let (command, _) = zone.steps().pop().unwrap();
        assert_eq!(server.state(&command), CommandState::Failed, "{name}");

        let signing = server.manager.zones().signing();
        for mark in signing.old_marks(&wire(APEX), &server.waits()) {
            signing.old_written(&mark);
        }
        server.step(&look(&server)).unwrap();
        assert_eq!(zone.stage(), RolloverStage::Idle, "{name}");
    }
}

/// A start of a rollover rests on no look, so a later try of the same server ends it. The next start of
/// the server fails it, and the rollover begins again.
/// Breaks: a change with no look counts as one with an old look. The next start goes on with it.
#[test]
fn a_start_of_a_rollover_goes_on_in_its_own_run_alone() {
    for restarts in [false, true] {
        let zone = Zoned::split();
        let mut server = zone.start();
        server.ripen(&zone.file(), 90);
        zone.keys.fail("commit", STEP, usize::MAX);
        assert!(server.begin().is_err());
        zone.keys.heal();
        if restarts {
            drop(server);
            server = zone.start();
            assert_eq!(zone.stage(), RolloverStage::Idle);
            server.begin().unwrap();
        } else {
            server.settle();
        }
        assert_eq!(zone.stage(), RolloverStage::ZskPublished);
    }
}
