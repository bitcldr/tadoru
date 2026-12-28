//! A change of the keys of a signed zone: what the clients, the key files, the row, the store and the
//! ledger have after each end of it, in the same process and after a restart.

use std::collections::{BTreeMap, BTreeSet};

use dns_proto::Name;
use signer::{KeyFileId, KeyMode, KeyRole, NewKeyAlgorithm, RolloverState, StoredKey};
use state::{KeysKind, KeysRow};
use tadoru_core::ChangeOrigin;

use zone_store::signed_zones::{PlaceError, SettleError};

use super::faults::{held, let_proofs, stop_proofs};
use super::*;
use crate::command::signing::keys::{KeyBase, KeysChanged, NewKeys};
use crate::command::signing::renew::hooks::BEFORE_SETTLE;
use crate::command::witness::restore_keys::tests::look_at;
use crate::command::{
    KeyCommit, KeyFileFault, KeyFileLook, KeyFiles, KeyRetirement, KeyStand, RetiredFiles,
    RetiredName,
};

mod alone;
mod brought;
mod copied;
mod debts;
mod doubts;
mod firsts;
mod imports;
mod keeps;
mod kinds;
pub(super) mod leaves;
mod offline;
mod old_ds;
mod on;
mod rolls;
mod room;
mod turns;

pub(super) const CURRENT: &str = "keys.toml";
const NEXT: &str = "keys.toml.next";
/// A step that says nothing of the file.
const STEP: KeyFileFault = KeyFileFault::Step {
    step: "a step of the test",
    code: None,
};

/// What runs once right before a call of this name.
type Before = (&'static str, Box<dyn FnOnce() + Send>);

#[derive(Default)]
struct Slot {
    names: BTreeMap<String, Vec<u8>>,
    /// Each call that fails, with how often it still does.
    faults: Vec<(&'static str, KeyFileFault, usize)>,
    calls: Vec<&'static str>,
    /// Each zone whose key file had to get its retired name.
    retired_of: BTreeSet<ZoneId>,
    before: Option<Before>,
}

/// The key files of `example.test`, or of the zone that [`Store::of_zone`] names, and those of the
/// other zones, which no test changes. A clone is the same directory, so it outlives a server.
#[derive(Clone)]
pub(super) struct Store(Arc<Mutex<Slot>>, Files, ZoneId);

impl Store {
    /// The files of `disk`, as its first signing used them.
    pub(super) fn of(disk: &Disk) -> Self {
        Self::of_zone(disk, &id())
    }

    pub(super) fn of_zone(disk: &Disk, zone: &ZoneId) -> Self {
        let store = Self(Arc::default(), disk.keys.clone(), zone.clone());
        store.put(CURRENT, disk.keys.octets(zone).unwrap());
        store
    }

    pub(super) fn put(&self, name: &str, octets: Vec<u8>) {
        self.0
            .lock()
            .unwrap()
            .names
            .insert(String::from(name), octets);
    }

    fn take(&self, name: &str) -> Option<Vec<u8>> {
        self.0.lock().unwrap().names.remove(name)
    }

    fn octets(&self, name: &str) -> Option<Vec<u8>> {
        self.0.lock().unwrap().names.get(name).cloned()
    }

    fn fail(&self, call: &'static str, fault: KeyFileFault, times: usize) {
        self.0.lock().unwrap().faults.push((call, fault, times));
    }

    fn heal(&self) {
        let mut slot = self.0.lock().unwrap();
        slot.faults.clear();
        slot.before = None;
    }

    /// Make the new file get its name with no sync that works. The looks before that rename work.
    fn fail_the_sync(&self) {
        self.fail("sync of commit", STEP, usize::MAX);
        let store = self.clone();
        self.before("commit", move || store.fail("confirm", STEP, usize::MAX));
    }

    fn count(&self, call: &str) -> usize {
        let slot = self.0.lock().unwrap();
        slot.calls.iter().filter(|made| **made == call).count()
    }

    /// The number of the calls of each kind.
    fn all_calls(&self) -> usize {
        self.0.lock().unwrap().calls.len()
    }

    fn retired_of(&self) -> Vec<ZoneId> {
        let slot = self.0.lock().unwrap();
        slot.retired_of.iter().cloned().collect()
    }

    fn names(&self) -> Vec<String> {
        self.0.lock().unwrap().names.keys().cloned().collect()
    }

    /// The names but for those of the retired files.
    fn loaded(&self) -> Vec<String> {
        let mut names = self.names();
        names.retain(|name| RetiredName::new(name).is_none());
        names
    }

    fn identity(&self, name: &str) -> Option<KeyFileId> {
        let octets = self.octets(name)?;
        Some(KeyFileId::read_from(&mut octets.as_slice()).unwrap())
    }

    /// Run `f` once, right before the next call `name`.
    fn before(&self, name: &'static str, f: impl FnOnce() + Send + 'static) {
        self.0.lock().unwrap().before = Some((name, Box::new(f)));
    }

    fn call(&self, name: &'static str) -> Result<(), KeyFileFault> {
        let mut slot = self.0.lock().unwrap();
        let first = slot.before.take_if(|(call, _)| *call == name);
        drop(slot);
        if let Some((_, f)) = first {
            f();
        }
        let mut slot = self.0.lock().unwrap();
        slot.calls.push(name);
        let fault = slot
            .faults
            .iter_mut()
            .find(|(call, _, left)| *call == name && *left > 0);
        match fault {
            Some((_, fault, left)) => {
                *left -= 1;
                Err(*fault)
            }
            None => Ok(()),
        }
    }

    fn rename(&self, from: &str, to: &str) {
        let octets = self.take(from).unwrap();
        self.put(to, octets);
    }
}

impl KeyFiles for Store {
    fn read(&self, zone: &ZoneId, apex: &Name<'_>) -> Result<Option<KeyFile>, KeyFileFault> {
        if *zone != self.2 {
            return self.1.read(zone, apex);
        }
        self.call("read")?;
        match self.octets(CURRENT) {
            Some(octets) => Ok(Some(KeyFile::read_from(apex, &mut octets.as_slice())?)),
            None => Ok(None),
        }
    }

    fn look(&self, zone: &ZoneId, apex: &Name<'_>) -> Result<Option<KeyFileLook>, KeyFileFault> {
        if *zone != self.2 {
            return self.1.look(zone, apex);
        }
        self.call("look")?;
        let octets = self.octets(CURRENT);
        octets.map(|octets| look_at(&octets, apex)).transpose()
    }

    fn current(&self, zone: &ZoneId) -> Result<Option<KeyFileId>, KeyFileFault> {
        if *zone != self.2 {
            return self.1.current(zone);
        }
        self.call("current")?;
        Ok(self.identity(CURRENT))
    }

    fn apex(&self, zone: &ZoneId) -> Result<Option<Name<'static>>, KeyFileFault> {
        if *zone != self.2 {
            return self.1.apex(zone);
        }
        self.call("apex")?;
        match self.octets(CURRENT) {
            Some(octets) => Ok(Some(KeyFile::apex_of(&mut octets.as_slice())?)),
            None => Ok(None),
        }
    }

    fn next(&self, zone: &ZoneId) -> Result<Option<KeyFileId>, KeyFileFault> {
        if *zone != self.2 {
            return self.1.next(zone);
        }
        self.call("next")?;
        Ok(self.identity(NEXT))
    }

    fn read_next(&self, zone: &ZoneId) -> Result<Option<KeyFile>, KeyFileFault> {
        if *zone != self.2 {
            return self.1.read_next(zone);
        }
        self.call("read_next")?;
        let Some(octets) = self.octets(NEXT) else {
            return Ok(None);
        };
        let apex = KeyFile::apex_of(&mut octets.as_slice())?;
        Ok(Some(KeyFile::read_from(&apex, &mut octets.as_slice())?))
    }

    fn prepare(
        &self,
        zone: &ZoneId,
        apex: &Name<'_>,
        from: Option<KeyFileId>,
        new: &KeyFile,
    ) -> Result<KeyFileId, KeyFileFault> {
        if *zone != self.2 {
            return self.1.prepare(zone, apex, from, new);
        }
        self.call("prepare")?;
        assert_eq!(new.apex(), apex);
        if self.identity(CURRENT) != from {
            return Err(KeyFileFault::Other);
        }
        if self.octets(NEXT).is_some() {
            return Err(KeyFileFault::NextThere);
        }
        self.put(NEXT, octets_of(new));
        Ok(new.identity())
    }

    fn commit(&self, zone: &ZoneId, from: Option<KeyFileId>, to: KeyFileId) -> KeyCommit {
        if *zone != self.2 {
            return self.1.commit(zone, from, to);
        }
        if let Err(fault) = self.call("commit") {
            return KeyCommit::NotWritten(fault);
        }
        if self.identity(CURRENT) != Some(to) {
            if self.identity(CURRENT) != from || self.identity(NEXT) != Some(to) {
                return KeyCommit::NotWritten(KeyFileFault::Other);
            }
            self.rename(NEXT, CURRENT);
        }
        match self.call("sync of commit") {
            Ok(()) => KeyCommit::Written,
            Err(fault) => KeyCommit::Unknown(fault),
        }
    }

    fn confirm(
        &self,
        zone: &ZoneId,
        from: Option<KeyFileId>,
        to: KeyFileId,
    ) -> Result<KeyStand, KeyFileFault> {
        if *zone != self.2 {
            return self.1.confirm(zone, from, to);
        }
        self.call("confirm")?;
        Ok(match self.identity(CURRENT) {
            Some(current) if current == to => KeyStand::To,
            current if current == from => KeyStand::From,
            _ => KeyStand::Other,
        })
    }

    fn next_revision(
        &self,
        id: &ZoneId,
        apex: &Name<'_>,
        leaves: Option<KeyFileId>,
    ) -> Result<u64, KeyFileFault> {
        let current = match self.read(id, apex) {
            Ok(current) => current.map_or(0, |current| current.revision()),
            Err(_) if leaves.is_some() => 0,
            Err(fault) => return Err(fault),
        };
        let names = self.names();
        let retired = names
            .iter()
            .filter_map(|name| RetiredName::new(name)?.revision());
        Ok(retired.fold(current, u64::max) + 1)
    }

    fn retired_name(
        &self,
        _: &ZoneId,
        apex: &Name<'_>,
        _: KeyFileId,
    ) -> Result<RetiredName, KeyFileFault> {
        let octets = self.octets(CURRENT).unwrap();
        let revision = KeyFile::revision_of(apex, &mut octets.as_slice()).ok();
        let mut names = (1..).map(|n| RetiredName::of(revision, n).unwrap());
        let free = names.find(|name| self.octets(name.as_str()).is_none());
        Ok(free.unwrap())
    }

    fn retire(&self, zone: &ZoneId, identity: KeyFileId, name: &RetiredName) -> KeyRetirement {
        self.0.lock().unwrap().retired_of.insert(zone.clone());
        match self.call("retire") {
            Ok(()) => {}
            Err(fault @ KeyFileFault::Step { .. }) => return KeyRetirement::Unknown(fault),
            Err(fault) => return KeyRetirement::NotRetired(fault),
        }
        match self.identity(CURRENT) {
            Some(current) if current != identity => {
                return KeyRetirement::NotRetired(KeyFileFault::Other);
            }
            Some(_) => self.rename(CURRENT, name.as_str()),
            None => assert_eq!(self.identity(name.as_str()), Some(identity)),
        }
        // A hook of this name runs once the old file has its retired name.
        if let Err(fault) = self.call("retired") {
            return KeyRetirement::Unknown(fault);
        }
        KeyRetirement::Done
    }

    fn is_retired_name_taken(&self, _: &ZoneId, name: &RetiredName) -> Result<bool, KeyFileFault> {
        Ok(self.octets(name.as_str()).is_some())
    }

    fn retired_as(
        &self,
        _: &ZoneId,
        name: &RetiredName,
    ) -> Result<Option<KeyFileId>, KeyFileFault> {
        Ok(self.identity(name.as_str()))
    }

    fn put_back(
        &self,
        _: &ZoneId,
        identity: KeyFileId,
        name: &RetiredName,
    ) -> Result<(), KeyFileFault> {
        match self.identity(CURRENT) {
            Some(current) if current == identity => {}
            Some(_) => return Err(KeyFileFault::Other),
            None => {
                assert_eq!(self.identity(name.as_str()), Some(identity));
                self.rename(name.as_str(), CURRENT);
            }
        }
        Ok(())
    }

    fn read_retired(
        &self,
        _: &ZoneId,
        name: &RetiredName,
    ) -> Result<Option<KeyFile>, KeyFileFault> {
        let Some(octets) = self.octets(name.as_str()) else {
            return Ok(None);
        };
        let apex = KeyFile::apex_of(&mut octets.as_slice())?;
        Ok(Some(KeyFile::read_from(&apex, &mut octets.as_slice())?))
    }

    fn retired(&self, _: &ZoneId) -> Result<RetiredFiles, KeyFileFault> {
        let names = self.names();
        let names = names.iter().filter_map(|name| RetiredName::new(name));
        Ok(RetiredFiles::of(names.collect()))
    }

    fn discard(&self, zone: &ZoneId) -> Result<bool, KeyFileFault> {
        if *zone != self.2 {
            return self.1.discard(zone);
        }
        self.call("discard")?;
        let was_there = self.take(NEXT).is_some();
        self.call("sync of discard")?;
        Ok(was_there)
    }

    fn zones(&self) -> Result<Vec<ZoneId>, KeyFileFault> {
        let mut zones = self.1.zones()?;
        zones.retain(|zone| *zone != id());
        zones.push(id());
        Ok(zones)
    }
}

fn octets_of(file: &KeyFile) -> Vec<u8> {
    let held = tempfile::NamedTempFile::new().unwrap();
    file.write_to(held.as_file()).unwrap();
    std::fs::read(held.path()).unwrap()
}

/// A key file of `apex` with one new key.
fn new_file(apex: &str, revision: u64) -> KeyFile {
    let algorithm = NewKeyAlgorithm::EcdsaP256Sha256;
    let key = StoredKey::generate(algorithm, KeyRole::Csk, RolloverState::Active).unwrap();
    let apex = Name::from_text(apex).unwrap();
    KeyFile::new(revision, &apex, algorithm.into(), KeyMode::Csk, vec![key]).unwrap()
}

/// The key file that the store of the serial witness on `disk` ties to the last signed version of
/// `example.test`.
fn served_key_of(disk: &Disk) -> Option<KeyFileId> {
    let store = state::testing::witness(&state_root(&disk.dir)).unwrap();
    let signed = store.read_all().unwrap().signing.served_signed;
    let own = signed.into_iter().find(|row| row.apex == wire(APEX));
    own.and_then(|row| row.key).map(KeyFileId::from_octets)
}

/// A signed zone with its key files, its serial and the key of its version.
struct Zoned {
    disk: Disk,
    keys: Store,
    serial: u32,
    from: KeyFileId,
}

impl Zoned {
    fn new() -> Self {
        let (disk, serial) = Disk::signed();
        Self::of(disk, serial)
    }

    /// The signed zone of `disk`, which serves `serial`.
    fn of(disk: Disk, serial: u32) -> Self {
        let keys = Store::of(&disk);
        let from = keys.identity(CURRENT).unwrap();
        Self {
            disk,
            keys,
            serial,
            from,
        }
    }

    fn start(&self) -> Server {
        self.disk
            .start_with(Clock::Synchronized, T0, self.keys.clone())
    }

    /// The recovery of a start that publishes nothing, where `before` runs right before it.
    fn recovers(&self, before: impl FnOnce(&ConfigManager)) -> Result<(), String> {
        let manager = ConfigManager::open(&roots_of(&self.disk.dir)).unwrap();
        let own = self.keys.clone();
        let manager = crate::command::with_key_files(manager, move || Ok(Box::new(own.clone())));
        let _witness = manager.witness().open_witness(at(10)).unwrap();
        before(&manager);
        let recovered = manager.recover(at(10));
        recovered.map(drop).map_err(|error| error.to_string())
    }

    /// The key file that the store of the serial witness ties to the last signed version.
    fn served_key(&self) -> Option<KeyFileId> {
        served_key_of(&self.disk)
    }

    /// The names of the key files are those of a zone with no open change.
    fn is_clean(&self, case: &str) {
        assert!(!self.disk.is_open(), "{case}");
        assert_eq!(self.disk.files(), (true, false), "{case}");
        assert_eq!(self.keys.loaded(), [CURRENT], "{case}");
    }
}

type Done = Result<KeysChanged, CommandError>;

impl Server {
    fn change(&self, name: &str) -> Done {
        self.change_of(name, "a new key", None)
    }

    fn change_of(&self, name: &str, what: &str, retires: Option<KeyFileId>) -> Done {
        self.change_by(name, (what, retires), &mut |base| {
            Ok(new_file(APEX, base.revision))
        })
    }

    fn change_by(
        &self,
        name: &str,
        (what, retires): (&str, Option<KeyFileId>),
        make: &mut dyn FnMut(&KeyBase<'_>) -> Result<KeyFile, CommandError>,
    ) -> Done {
        self.change_where(name, (what, retires), &mut |_| Ok(()), make)
    }

    /// A change as [`Server::change_as_asked`], which keeps the file in place where `retires` names none.
    fn change_where(
        &self,
        name: &str,
        (what, retires): (&str, Option<KeyFileId>),
        judge: &mut dyn FnMut(&KeyBase<'_>) -> Result<(), CommandError>,
        make: &mut dyn FnMut(&KeyBase<'_>) -> Result<KeyFile, CommandError>,
    ) -> Done {
        let retires = retires.or_else(|| self.in_place());
        self.change_as_asked(name, (what, retires), judge, make)
    }

    /// The identity of the key file in place.
    fn in_place(&self) -> Option<KeyFileId> {
        let open = self.manager.key_files.as_ref().unwrap();
        open().unwrap().current(&id()).unwrap_or_default()
    }

    fn change_as_asked(
        &self,
        name: &str,
        (what, retires): (&str, Option<KeyFileId>),
        judge: &mut dyn FnMut(&KeyBase<'_>) -> Result<(), CommandError>,
        make: &mut dyn FnMut(&KeyBase<'_>) -> Result<KeyFile, CommandError>,
    ) -> Done {
        self.manager.change_keys(NewKeys {
            old_ds: None,
            command: CommandId::new(name).unwrap(),
            origin: ChangeOrigin::Filesystem,
            acting: tadoru_core::Acting::server(),
            zone: id(),
            kind: KeysKind::NewKey,
            what,
            retires,
            rests_on: None,
            first_write: None,
            asks: &|| Ok(()),
            is_alone: false,
            judge,
            make,
        })
    }

    fn has_row(&self, name: &str) -> bool {
        let id = CommandId::new(name).unwrap();
        self.manager.control.get(&id).unwrap().is_some()
    }

    fn settle(&self) -> Vec<ZoneId> {
        self.manager.zones().settle_signed_versions()
    }
}

/// Make each end of a command fail in the ledger of `disk`.
fn stop_ledger(disk: &Disk) {
    disk.outside(
        "CREATE TRIGGER no_end BEFORE UPDATE ON commands
         BEGIN SELECT RAISE(ABORT, 'the ledger takes no write, for a test'); END",
    );
}

/// A rename of a signed version that did not work.
fn no_name() -> SettleError {
    SettleError::Place(PlaceError::Io {
        path: std::path::PathBuf::from("signed.next"),
        source: std::io::Error::other("the test"),
    })
}

fn is_open(done: &Done) -> bool {
    matches!(done, Err(CommandError::NotSettled { .. }))
}

/// A new key file and the version that it signs come together. The version, the row, the fact of the
/// last key and the file name one change, and so they do after a restart. The next renewal goes on
/// with the new key. A repeat gets the answer of the first run, also after a later change and a
/// restart. Another question with the same id is refused.
/// Breaks: the version is not published. The served key stays. The answer reads the zone of now. The
/// words of the question are not compared.
#[test]
fn a_change_of_keys_serves_the_version_of_its_new_key() {
    let zone = Zoned::new();
    let server = zone.start();
    let before = server.zone();
    let done = server.change("k1").unwrap();
    let serial = server.serves().unwrap();
    assert!(serial > zone.serial);
    assert_eq!(done.serial, Some(serial));
    assert_ne!(done.key, zone.from);
    assert_eq!(zone.keys.identity(CURRENT), Some(done.key));
    assert_eq!(zone.served_key(), Some(done.key));
    assert_eq!(zone.disk.row(APEX).serial.value(), serial);
    assert_eq!(server.zone().source_digest(), before.source_digest());
    assert_eq!(server.state("k1"), CommandState::Activated);
    let row = KeysRow::of(&server.row("k1")).unwrap();
    assert_eq!(
        (row.kind, row.apex.as_str()),
        (KeysKind::NewKey, "example.test.")
    );
    assert_eq!((row.key, row.serial), (*done.key.octets(), done.serial));
    let retired = row.retired.unwrap();
    assert_eq!(
        (row.algorithm, zone.keys.identity(&retired)),
        (13, Some(zone.from))
    );
    zone.is_clean("first");

    let later = server.change("k2").unwrap();
    assert_ne!(later.key, done.key);
    assert_eq!(server.change("k1").unwrap(), done);
    let other = server.change_of("k1", "another", None).unwrap_err();
    assert!(
        other.to_string().contains("names another command"),
        "{other}"
    );
    drop(server);

    let server = zone.start();
    assert_eq!(server.serves().ok(), later.serial);
    assert_eq!(server.change("k1").unwrap(), done);
    let renewed = server.renew(T0 + 12 * DAY);
    assert!(
        matches!(renewed, crate::command::Renewed::Moved { .. }),
        "{renewed:?}"
    );
    assert_eq!(zone.served_key(), Some(later.key));
}

/// A change with a retired name keeps the old file under it, whole.
/// Break: the new file goes over the old one.
#[test]
fn a_file_that_the_change_retires_stays_under_its_name() {
    let zone = Zoned::new();
    let old = zone.keys.octets(CURRENT).unwrap();
    let server = zone.start();
    let done = server.change_of("k", "retire", Some(zone.from)).unwrap();
    assert!(zone.keys.octets("keys.retired-1.toml").as_deref() == Some(&*old));
    assert_eq!(zone.keys.identity(CURRENT), Some(done.key));
    let row = KeysRow::of(&server.row("k")).unwrap();
    assert_eq!(row.retired.as_deref(), Some("keys.retired-1.toml"));
    let refused = server.change_of("k2", "retire", Some(zone.from));
    assert!(refused.is_err(), "the caller saw another file");
}

/// Each refusal comes before the row of the ledger and leaves no file.
/// Breaks: the ledger before the checks. A key file of a person is taken.
#[test]
fn a_change_that_is_refused_leaves_nothing() {
    let zone = Zoned::new();
    let server = zone.start();
    let refuses = |case: &str, done: Done| {
        assert!(done.is_err(), "{case}");
        assert!(!is_open(&done), "{case}: {done:?}");
        assert!(!server.has_row("k"), "{case}");
        assert_eq!(server.serves(), Ok(zone.serial), "{case}");
        assert!(!zone.disk.is_open(), "{case}");
        assert_eq!(zone.disk.files(), (true, false), "{case}");
        assert!(zone.keys.octets(NEXT).is_none(), "{case}");
    };
    let ask = ("a new key", None);
    let gone = |_: &KeyBase<'_>| {
        Err(CommandError::Storage(StoreError::Failed {
            operation: "changing a key",
            problem: String::from("the reason is gone"),
        }))
    };
    let refused = server.change_where("k", ask, &mut { gone }, &mut |_| {
        panic!("a base that was refused gets no key")
    });
    refuses("the caller", refused);
    let revision = server.change_by("k", ask, &mut |base| Ok(new_file(APEX, base.revision + 1)));
    refuses("another revision", revision);
    let apex = server.change_by("k", ask, &mut |base| {
        Ok(new_file("other.test", base.revision))
    });
    refuses("another apex", apex);
    server.hands.steps.store(0, Ordering::SeqCst);
    let old = zone.keys.octets(CURRENT).unwrap();
    zone.keys.put(CURRENT, octets_of(&new_file(APEX, 4)));
    refuses("a key file of a person", server.change("k"));
    zone.keys.put(CURRENT, old);
    zone.keys.put(CURRENT, b"no key file".to_vec());
    refuses("a damaged key file", server.change("k"));
}

/// The clock steps back between the first look and the decision: nothing is decided, each file goes,
/// and the row says why.
/// Break: the decision before the second look.
#[test]
fn a_clock_that_steps_back_ends_the_change_before_its_decision() {
    let zone = Zoned::new();
    let server = zone.start();
    let hands = Arc::clone(&server.hands);
    // The version is made by then, and the decision is next.
    zone.keys.before("prepare", move || {
        hands.looks.store(4, Ordering::SeqCst);
        let back = 0_u64.wrapping_sub(40 * DAY);
        hands.steps.store(back, Ordering::SeqCst);
    });
    let done = server.change("k");
    assert!(done.is_err() && !is_open(&done), "{done:?}");
    assert_eq!(server.serves(), Ok(zone.serial));
    assert_eq!(server.state("k"), CommandState::Failed);
    assert_eq!(zone.keys.identity(CURRENT), Some(zone.from));
    zone.is_clean("back");
}

/// The write of the decision fails, or has no known end. The store says it, now or at the next try.
/// Breaks: a failed write counts as one that wrote nothing. The files go while it is not known.
#[test]
fn a_change_of_keys_with_no_known_decision_is_asked_again() {
    for landed in [true, false] {
        for is_known in [true, false] {
            let case = format!("{landed}, {is_known}");
            let zone = Zoned::new();
            let server = zone.start();
            if !is_known {
                stop_proofs(&zone.disk, None);
            }
            server.store(|store| match landed {
                true => store.fail_next_write_after_commit(),
                false => store.fail_next_write(),
            });
            let done = server.change("k");
            if !is_known {
                assert!(is_open(&done), "{case}: {done:?}");
                assert_eq!(zone.disk.files(), (true, true), "{case}");
                assert!(zone.keys.octets(NEXT).is_some(), "{case}");
                let_proofs(&zone.disk);
                assert!(server.settle().is_empty(), "{case}");
            }
            let state = match landed {
                true => CommandState::Activated,
                false => CommandState::Failed,
            };
            assert_eq!(server.state("k"), state, "{case}");
            assert_eq!(server.serves().unwrap() > zone.serial, landed, "{case}");
            assert_eq!(server.change("k").is_ok(), landed, "{case}");
            zone.is_clean(&case);
        }
    }
}

/// A step of the key file that fails keeps the change open, and only its own zone waits: an update of
/// another zone and a save of another zone go through. One walk tries the rename twice and lets the
/// lock go. Once the fault is gone, the change ends, and the set has the save too.
/// Breaks: the change bars each writer. The rename is tried with no end. The set of before the save
/// is published.
#[test]
fn an_open_change_of_keys_keeps_its_own_zone_alone() {
    let zone = Zoned::new();
    let server = zone.start();
    zone.keys.fail("commit", STEP, usize::MAX);
    let done = server.change("k");
    assert!(is_open(&done), "{done:?}");
    assert_eq!(zone.keys.count("commit"), 2);
    assert_eq!(server.serves(), Ok(zone.serial));
    assert_eq!(server.state("k"), CommandState::Received);
    assert!(is_open(&server.change("k")), "a repeat");
    assert!(is_open(&server.change("k2")), "another change");
    assert!(!server.has_row("k2"));
    let edit = server.edit("edit", 2, 9);
    assert!(
        matches!(edit, Err(CommandError::NotSettled { .. })),
        "{edit:?}"
    );
    assert!(held(&server).is_empty());

    server.update("u1", 7).unwrap();
    let more = format!("{LAB}# more\n");
    server
        .save("lab", replace("zones/lab-test/zone.toml", &more))
        .unwrap();
    let revision = server.live.revision();
    zone.keys.heal();
    assert!(server.settle().is_empty());
    let done = server.change("k").unwrap();
    assert_eq!(server.serves().ok(), done.serial);
    assert_eq!(server.live.revision(), revision);
    assert_eq!(server.state("k"), CommandState::Activated);
    zone.is_clean("settled");
    server.edit("edit", 2, 9).unwrap();
}

/// The signed version is lost before the row moves. With the new key file in place the zone goes on
/// with that one, and with the old one in place it goes on with the old one. The renewal works then.
/// Breaks: the failure leaves the served key. The served key moves at each failure.
#[test]
fn a_change_that_fails_goes_on_with_the_key_file_in_place() {
    for is_after in [true, false] {
        let case = format!("{is_after}");
        let zone = Zoned::new();
        let server = zone.start();
        match is_after {
            true => zone.keys.fail_the_sync(),
            false => zone.keys.fail("commit", STEP, usize::MAX),
        }
        assert!(is_open(&server.change("k")), "{case}");
        std::fs::remove_file(zone.disk.path(Which::Next)).unwrap();
        if is_after {
            // Nothing says yet which file is in place, so nothing fails.
            assert!(server.settle().is_empty());
            assert_eq!(server.state("k"), CommandState::Received);
        }
        zone.keys.heal();
        assert!(server.settle().is_empty(), "{case}");
        assert_eq!(server.state("k"), CommandState::Failed, "{case}");
        let stands = zone.keys.identity(CURRENT);
        assert_eq!(stands == Some(zone.from), !is_after, "{case}");
        assert_eq!(zone.served_key(), stands, "{case}");
        assert_eq!(server.serves(), Ok(zone.serial), "{case}");
        zone.is_clean(&case);
        let again = server.change("k").unwrap_err();
        assert!(
            matches!(again, CommandError::AlreadyFailed { .. }),
            "{case}: {again:?}"
        );
        let renewed = server.renew(T0 + 12 * DAY);
        assert!(
            matches!(renewed, crate::command::Renewed::Moved { .. }),
            "{case}: {renewed:?}"
        );
    }
}

/// Another key file that reads is in place: the zone is held before the change fails, and the
/// prepared file, which can be the last copy of its keys, stays. A second start keeps it too.
/// Breaks: the failure before the hold. The prepared file goes where the key file in place reads.
#[test]
fn another_key_file_in_place_holds_the_zone() {
    let zone = Zoned::new();
    let server = zone.start();
    zone.keys.fail("commit", STEP, usize::MAX);
    assert!(is_open(&server.change("k")));
    let next = zone.keys.octets(NEXT).unwrap();
    zone.keys.put(CURRENT, octets_of(&new_file(APEX, 7)));
    zone.keys.heal();
    server.settle();
    assert_eq!(server.state("k"), CommandState::Failed);
    assert!(server.serves().is_err());
    drop(server);
    for _ in 0..2 {
        let server = zone.start();
        assert!(server.serves().is_err());
        assert!(zone.keys.octets(NEXT).as_deref() == Some(&*next));
        assert!(!zone.disk.is_open());
    }
}

/// The file of the version has no name yet, and the ledger takes no write: both are owed, and each
/// ends on its own. The clients have the version at once.
/// Breaks: the rename before the publication. The entry has one debt alone.
#[test]
fn a_rename_and_a_result_that_fail_are_both_owed() {
    for is_told in [true, false] {
        let zone = Zoned::new();
        let server = zone.start();
        BEFORE_SETTLE.with(|hook| *hook.borrow_mut() = Some(Box::new(|| Some(no_name()))));
        if !is_told {
            stop_ledger(&zone.disk);
        }
        let done = server.change("k");
        assert_eq!(done.is_ok(), is_told, "{done:?}");
        assert!(server.serves().unwrap() > zone.serial);
        server.update("u1", 7).ok();
        if !is_told {
            zone.disk.outside("DROP TRIGGER no_end");
        }
        assert!(server.settle().is_empty());
        assert_eq!(server.state("k"), CommandState::Activated);
        assert_eq!(server.change("k").unwrap().serial, server.serves().ok());
        zone.is_clean("settled");
    }
}

/// A stop of the server at each step, and then two starts with the same end. With no decision the
/// change is gone. With one it ends, whatever step came last.
/// Breaks: the start does not walk a change of keys. It ends the command by the journals. It leaves
/// the prepared files.
#[test]
fn a_start_ends_a_change_of_keys_from_each_step() {
    for (at, applies) in [
        ("the decision", true),
        ("the rename", true),
        ("the sync of the rename", true),
        ("the result", true),
        ("no decision", false),
    ] {
        let zone = Zoned::new();
        let server = zone.start();
        match at {
            "the decision" => {
                stop_proofs(&zone.disk, None);
                server.store(state::SerialWitness::fail_next_write_after_commit);
            }
            "no decision" => {
                stop_proofs(&zone.disk, None);
                server.store(state::SerialWitness::fail_next_write);
            }
            "the rename" => zone.keys.fail("commit", STEP, usize::MAX),
            "the sync of the rename" => zone.keys.fail_the_sync(),
            _ => stop_ledger(&zone.disk),
        }
        assert!(is_open(&server.change("k")), "{at}");
        drop(server);
        zone.keys.heal();
        match at {
            "the decision" | "no decision" => let_proofs(&zone.disk),
            "the result" => zone.disk.outside("DROP TRIGGER no_end"),
            _ => {}
        }
        let mut last = None;
        for _ in 0..2 {
            let server = zone.start();
            let serves = server.serves().unwrap();
            assert_eq!(serves > zone.serial, applies, "{at}");
            assert_eq!(server.change("k").is_ok(), applies, "{at}");
            assert_eq!(zone.served_key(), zone.keys.identity(CURRENT), "{at}");
            assert_eq!(zone.served_key() != Some(zone.from), applies, "{at}");
            zone.is_clean(at);
            assert_eq!(*last.get_or_insert(serves), serves, "{at}");
        }
    }
}

/// The key file takes no rename while a start looks. The version of before serves then, the row of
/// the command waits, and no journal decides it. Once the fault is gone, the same server ends the
/// change, and so does the next start.
/// Breaks: the recovery ends the command as one that no journal holds. The start stops the zone. The
/// version is looked for in memory alone.
#[test]
fn a_change_that_a_start_cannot_end_goes_on_later() {
    for restarts in [true, false] {
        let case = format!("{restarts}");
        let zone = Zoned::new();
        let server = zone.start();
        zone.keys.fail("commit", STEP, usize::MAX);
        assert!(is_open(&server.change("k")));
        drop(server);
        let mut server = zone.start();
        assert_eq!(server.state("k"), CommandState::Received, "{case}");
        assert_eq!(server.serves(), Ok(zone.serial), "{case}");
        assert!(zone.keys.octets(NEXT).is_some(), "{case}");
        assert_eq!(zone.disk.files(), (true, true), "{case}");
        server.update("u1", 7).unwrap();
        assert!(is_open(&server.change("k")), "{case}");
        zone.keys.heal();
        if restarts {
            drop(server);
            server = zone.start();
        } else {
            assert!(server.settle().is_empty());
        }
        let done = server.change("k").unwrap();
        assert_eq!(server.serves().ok(), done.serial, "{case}");
        assert!(done.serial > Some(zone.serial), "{case}");
        zone.is_clean(&case);
    }
}

/// The row moved, and the file of the version is gone before it has its name. The change is made,
/// the server that signed it serves it from memory, and the zone is named for a renewal.
/// Break: the loss is told to nobody.
#[test]
fn a_version_that_is_lost_after_its_row_needs_a_renewal() {
    let zone = Zoned::new();
    let server = zone.start();
    stop_ledger(&zone.disk);
    let next = zone.disk.path(Which::Next);
    BEFORE_SETTLE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::remove_file(&next).unwrap();
            None
        }));
    });
    assert!(is_open(&server.change("k")));
    let serial = server.serves().unwrap();
    assert!(serial > zone.serial);
    zone.disk.outside("DROP TRIGGER no_end");
    assert_eq!(server.settle(), [id()]);
    assert_eq!(server.change("k").unwrap().serial, Some(serial));
    let renewed = server.renew(T0 + 60);
    assert!(
        matches!(renewed, crate::command::Renewed::Moved { .. }),
        "{renewed:?}"
    );
    zone.is_clean("renewed");
}

/// The version of the zone is lost, so the zone is named for a renewal. Another change of its keys
/// gives it a version with a file, and then no renewal is asked for.
/// Break: a version that is there again stays named as lost.
#[test]
fn a_change_after_a_lost_version_ends_the_loss() {
    let zone = Zoned::new();
    let server = zone.start();
    let next = zone.disk.path(Which::Next);
    BEFORE_SETTLE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::remove_file(&next).unwrap();
            None
        }));
    });
    let first = server.change("k").unwrap();
    assert_eq!(server.settle(), [id()]);
    let second = server.change("k2").unwrap();
    assert!(second.serial > first.serial);
    assert_eq!(server.serves().ok(), second.serial);
    assert!(server.settle().is_empty());
}

/// In a hold the file alone changes: no version, no clock, and the hold and the served key stay.
/// Breaks: a hold needs a version. The key file is no input of a target whose row stays.
#[test]
fn a_change_of_keys_in_a_hold_is_the_file_alone() {
    let zone = Zoned::new();
    let server = zone.start();
    drop(server);
    hold(&zone.disk.dir, APEX);
    let server = zone.start();
    assert!(server.serves().is_err());
    let looks = server.looks();
    let done = server.change("k").unwrap();
    assert_eq!(done.serial, None);
    assert_eq!(server.looks(), looks);
    assert_eq!(zone.keys.identity(CURRENT), Some(done.key));
    assert_eq!(zone.served_key(), Some(zone.from));
    assert_eq!(server.state("k"), CommandState::Activated);
    assert!(server.serves().is_err());
    zone.is_clean("held");
}
