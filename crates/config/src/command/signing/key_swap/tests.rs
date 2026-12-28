//! The two renames of a change that retires the key file of before, over key files that keep their
//! state, so a cut leaves what a real one leaves.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use dns_proto::Name;
use signer::KeyFile;

use super::*;
use crate::command::signing::key_look::{KeyConflict, KeyLook, look};
use crate::command::{KeyFileLook, KeyStand, RetiredFiles};

pub(in crate::command::signing) const KEYS: &str = "keys.toml";
pub(in crate::command::signing) const NEXT: &str = "keys.toml.next";
pub(in crate::command::signing) const RETIRED: &str = "keys.retired-1.toml";

const FROM: KeyFileId = KeyFileId::from_octets([1; 32]);
const TO: KeyFileId = KeyFileId::from_octets([2; 32]);
const THIRD: KeyFileId = KeyFileId::from_octets([3; 32]);
const DISK: KeyFileFault = KeyFileFault::Step {
    step: "a step",
    code: Some(5),
};

/// How a call of [`Disk`] that moves a file fails.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::command::signing) enum Fail {
    Before,
    /// The file moved, and the call does not know that.
    After,
}

#[derive(Default)]
struct Held {
    names: BTreeMap<String, KeyFileId>,
    /// The names whose look fails.
    faults: BTreeMap<String, KeyFileFault>,
    /// The call that fails, each time.
    fails: Vec<(&'static str, Fail)>,
    /// A rename has no sync yet, so a power cut can take it back.
    is_unsynced: bool,
    /// The calls that move a file, in order.
    calls: Vec<&'static str>,
}

/// The key files of one zone, which keep their state over a start.
#[derive(Clone, Default)]
pub(in crate::command::signing) struct Disk(Arc<Mutex<Held>>);

impl Disk {
    pub(in crate::command::signing) fn of(names: &[(&str, KeyFileId)]) -> Self {
        let disk = Self::default();
        for (name, identity) in names {
            disk.put(name, *identity);
        }
        disk
    }

    pub(in crate::command::signing) fn put(&self, name: &str, identity: KeyFileId) {
        let mut held = self.0.lock().unwrap();
        held.names.insert(name.to_owned(), identity);
    }

    /// Fail each call of `fails` from now on, and no other one.
    pub(in crate::command::signing) fn fail(&self, fails: &[(&'static str, Fail)]) {
        self.0.lock().unwrap().fails = fails.to_vec();
    }

    pub(in crate::command::signing) fn is_unsynced(&self) -> bool {
        self.0.lock().unwrap().is_unsynced
    }

    pub(in crate::command::signing) fn fault(&self, name: &str, fault: KeyFileFault) {
        let mut held = self.0.lock().unwrap();
        held.faults.insert(name.to_owned(), fault);
    }

    pub(in crate::command::signing) fn names(&self) -> BTreeMap<String, KeyFileId> {
        self.0.lock().unwrap().names.clone()
    }

    pub(in crate::command::signing) fn calls(&self) -> Vec<&'static str> {
        std::mem::take(&mut self.0.lock().unwrap().calls)
    }

    fn at(&self, name: &str) -> Result<Option<KeyFileId>, KeyFileFault> {
        let held = self.0.lock().unwrap();
        match held.faults.get(name) {
            Some(fault) => Err(*fault),
            None => Ok(held.names.get(name).copied()),
        }
    }

    /// Run `step` as the call `call`, and fail it where a test asks for that.
    fn run<T>(
        &self,
        call: &'static str,
        step: impl FnOnce(&mut BTreeMap<String, KeyFileId>) -> T,
    ) -> Result<T, KeyFileFault> {
        let mut held = self.0.lock().unwrap();
        held.calls.push(call);
        let fails = held.fails.iter().find(|(at, _)| *at == call);
        let fails = fails.map(|(_, how)| *how);
        if fails == Some(Fail::Before) {
            return Err(DISK);
        }
        let done = step(&mut held.names);
        held.is_unsynced = fails.is_some();
        match fails {
            Some(_) => Err(DISK),
            None => Ok(done),
        }
    }
}

impl KeyFiles for Disk {
    fn read(&self, _: &ZoneId, _: &Name<'_>) -> Result<Option<KeyFile>, KeyFileFault> {
        Ok(None)
    }
    fn look(&self, _: &ZoneId, _: &Name<'_>) -> Result<Option<KeyFileLook>, KeyFileFault> {
        panic!("a change asks for no whole look")
    }
    fn current(&self, _: &ZoneId) -> Result<Option<KeyFileId>, KeyFileFault> {
        self.at(KEYS)
    }
    fn apex(&self, _: &ZoneId) -> Result<Option<Name<'static>>, KeyFileFault> {
        panic!("a change asks for no other apex")
    }
    fn next(&self, _: &ZoneId) -> Result<Option<KeyFileId>, KeyFileFault> {
        self.at(NEXT)
    }
    /// The test gives an identity and no keys, so a file there is one that does not read, and the end
    /// of a change keeps it.
    fn read_next(&self, id: &ZoneId) -> Result<Option<KeyFile>, KeyFileFault> {
        match self.next(id)? {
            Some(_) => Err(KeyFileFault::Linked),
            None => Ok(None),
        }
    }
    fn confirm(
        &self,
        _: &ZoneId,
        from: Option<KeyFileId>,
        to: KeyFileId,
    ) -> Result<KeyStand, KeyFileFault> {
        let current = self.at(KEYS)?;
        let mut held = self.0.lock().unwrap();
        if held.fails.iter().any(|(at, _)| *at == "confirm") {
            return Err(DISK);
        }
        held.is_unsynced = false;
        Ok(match current {
            current if current == Some(to) => KeyStand::To,
            current if current == from => KeyStand::From,
            _ => KeyStand::Other,
        })
    }
    fn prepare(
        &self,
        _: &ZoneId,
        _: &Name<'_>,
        _: Option<KeyFileId>,
        _: &KeyFile,
    ) -> Result<KeyFileId, KeyFileFault> {
        panic!("a walk prepares nothing")
    }
    fn commit(&self, _: &ZoneId, from: Option<KeyFileId>, to: KeyFileId) -> KeyCommit {
        let done = self.run("commit", |names| {
            let fits = names.get(KEYS).copied() == from && names.get(NEXT) == Some(&to);
            if fits {
                names.remove(NEXT);
                names.insert(KEYS.to_owned(), to);
            }
            fits
        });
        match done {
            Ok(true) => KeyCommit::Written,
            Ok(false) => KeyCommit::NotWritten(KeyFileFault::Other),
            Err(fault) => KeyCommit::Unknown(fault),
        }
    }
    fn next_revision(
        &self,
        _: &ZoneId,
        _: &Name<'_>,
        _: Option<KeyFileId>,
    ) -> Result<u64, KeyFileFault> {
        panic!("a walk makes no file")
    }
    fn retired_name(
        &self,
        _: &ZoneId,
        _: &Name<'_>,
        _: KeyFileId,
    ) -> Result<RetiredName, KeyFileFault> {
        panic!("the decision has the name")
    }
    fn retire(&self, _: &ZoneId, identity: KeyFileId, name: &RetiredName) -> KeyRetirement {
        let done = self.run("retire", |names| {
            let (current, retired) = (names.get(KEYS).copied(), names.get(name.as_str()).copied());
            match (current, retired) {
                (Some(current), None) if current == identity => {
                    names.remove(KEYS);
                    names.insert(name.as_str().to_owned(), identity);
                    KeyRetirement::Done
                }
                (None, Some(retired)) if retired == identity => KeyRetirement::Done,
                (None, None) => KeyRetirement::Missing,
                (Some(current), _) if current != identity => {
                    KeyRetirement::NotRetired(KeyFileFault::Other)
                }
                _ => KeyRetirement::NotRetired(KeyFileFault::NameTaken),
            }
        });
        done.unwrap_or_else(KeyRetirement::Unknown)
    }
    fn is_retired_name_taken(&self, _: &ZoneId, name: &RetiredName) -> Result<bool, KeyFileFault> {
        match self.at(name.as_str()) {
            Ok(found) => Ok(found.is_some()),
            Err(DISK) => Err(DISK),
            Err(_) => Ok(true),
        }
    }
    fn retired_as(
        &self,
        _: &ZoneId,
        name: &RetiredName,
    ) -> Result<Option<KeyFileId>, KeyFileFault> {
        self.at(name.as_str())
    }
    fn read_retired(&self, _: &ZoneId, _: &RetiredName) -> Result<Option<KeyFile>, KeyFileFault> {
        // As in `read_next`: the test has no keys for it, so the start moves nothing.
        Err(KeyFileFault::Linked)
    }

    fn put_back(
        &self,
        _: &ZoneId,
        identity: KeyFileId,
        name: &RetiredName,
    ) -> Result<(), KeyFileFault> {
        self.run("put back", |names| match names.get(KEYS) {
            Some(current) if *current == identity => Ok(()),
            None if names.get(name.as_str()) == Some(&identity) => {
                names.remove(name.as_str());
                names.insert(KEYS.to_owned(), identity);
                Ok(())
            }
            _ => Err(KeyFileFault::Other),
        })?
    }
    fn retired(&self, _: &ZoneId) -> Result<RetiredFiles, KeyFileFault> {
        // The start asks for them after the walk, where the zone has no key file.
        let names = self.names();
        let names = names.keys().filter_map(|name| RetiredName::new(name));
        Ok(RetiredFiles::of(names.collect()))
    }
    fn discard(&self, _: &ZoneId) -> Result<bool, KeyFileFault> {
        // The end of a change proves this way that none is there.
        assert_eq!(self.names().get(NEXT), None);
        Ok(false)
    }
    fn zones(&self) -> Result<Vec<ZoneId>, KeyFileFault> {
        // The start looks for the prepared file of each zone after the walk.
        Ok(vec![ZoneId::new("example-test").unwrap()])
    }
}

fn zone() -> ZoneId {
    ZoneId::new("corp").unwrap()
}

fn change() -> KeyChange {
    KeyChange {
        from: Some(FROM),
        to: TO,
        retires: Some(RetiredName::new(RETIRED).unwrap()),
    }
}

fn seen(disk: &Disk) -> KeyLook {
    let apex = Name::from_text("corp.test").unwrap();
    look(disk, &zone(), &apex, &change())
}

/// Each row of the three names. A row that does not fit is a conflict that keeps every file, and
/// only a look with no sure answer is tried again. Breaks: the prepared file is not looked at
/// before the old one moves; the retired name with the same octets counts as free; a file of
/// another change at one of the names counts as a cut of this one.
#[test]
fn each_state_of_the_three_names_has_its_answer() {
    use KeyConflict::{HalfMoved, Missing, NameTaken, NotPrepared, OtherPrepared};
    let conflict = KeyLook::Conflict;
    let (k, r, x) = (KEYS, RETIRED, NEXT);
    let rows: [(&[(&str, KeyFileId)], KeyLook); 14] = [
        (&[(k, FROM), (x, TO)], KeyLook::Fits),
        (&[(r, FROM), (x, TO)], KeyLook::Moved),
        (&[(k, TO), (r, FROM)], KeyLook::There),
        (&[(k, TO)], KeyLook::There),
        (&[(k, FROM)], conflict(NotPrepared)),
        (&[(k, FROM), (x, THIRD)], conflict(OtherPrepared)),
        (&[(k, FROM), (r, FROM), (x, TO)], conflict(NameTaken)),
        (&[(k, FROM), (r, THIRD), (x, TO)], conflict(NameTaken)),
        (&[(r, FROM)], conflict(HalfMoved)),
        (&[(r, FROM), (x, THIRD)], conflict(HalfMoved)),
        (&[(r, THIRD), (x, TO)], conflict(Missing)),
        (&[(r, TO), (x, TO)], conflict(Missing)),
        (&[(x, TO)], conflict(Missing)),
        (&[], conflict(Missing)),
    ];
    for (names, expected) in rows {
        let disk = Disk::of(names);
        assert_eq!(seen(&disk), expected, "{names:?}");
        assert_eq!(disk.calls(), [""; 0], "{names:?}");
    }
    assert!(!NameTaken.holds() && !HalfMoved.holds());

    // A file with no identity at the retired name takes it, and a disk that fails says nothing.
    let link = KeyFileFault::Linked;
    for (names, fault, expected) in [
        (&[(k, FROM), (x, TO)][..], link, conflict(NameTaken)),
        (&[(k, FROM), (x, TO)], DISK, KeyLook::Failed(DISK)),
        (&[(x, TO)], link, conflict(Missing)),
        (&[(x, TO)], DISK, KeyLook::Failed(DISK)),
    ] {
        let disk = Disk::of(names);
        disk.fault(RETIRED, fault);
        assert_eq!(seen(&disk), expected, "{names:?} {fault}");
    }
    let disk = Disk::of(&[(r, FROM)]);
    disk.fault(NEXT, DISK);
    assert_eq!(seen(&disk), KeyLook::Failed(DISK));
}

/// A step that fails on either side of its rename leaves both keys, and the same call ends the
/// change after it. The new file moves only once the old one is known to have its retired name.
/// Breaks: the new file goes in after an unknown answer; the new one goes over the old one.
#[test]
fn a_swap_goes_on_from_each_half() {
    let ended = BTreeMap::from([(KEYS.to_owned(), TO), (RETIRED.to_owned(), FROM)]);
    for call in ["retire", "commit"] {
        for how in [Fail::Before, Fail::After] {
            let disk = Disk::of(&[(KEYS, FROM), (NEXT, TO)]);
            disk.fail(&[(call, how)]);
            let swap = || swap_keys(&disk, &zone(), &change(), &|| true);
            assert_eq!(swap(), Err(DISK));
            let expected: &[&str] = match call {
                "retire" => &["retire"],
                _ => &["retire", "commit"],
            };
            assert_eq!(disk.calls(), expected);
            let names = disk.names();
            assert!(names.values().any(|identity| *identity == FROM));
            assert!(names.values().any(|identity| *identity == TO));
            disk.fail(&[]);
            match seen(&disk) {
                KeyLook::There => {}
                KeyLook::Fits | KeyLook::Moved => {
                    assert_eq!(swap(), Ok(true));
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(disk.names(), ended);
        }
    }
}

/// A change that stands no more once the old file has its retired name moves no new file, and the put
/// back gives the old file its place. One that retires nothing leaves the old file where it is.
/// Break: the change is asked before the retirement alone.
#[test]
fn a_change_that_stands_no_more_moves_no_new_file() {
    for retires in [true, false] {
        let change = KeyChange {
            retires: change().retires.filter(|_| retires),
            ..change()
        };
        let disk = Disk::of(&[(KEYS, FROM), (NEXT, TO)]);
        let before = disk.names();
        let stands = || {
            assert_eq!(disk.names().contains_key(KEYS), !retires);
            false
        };
        assert_eq!(swap_keys(&disk, &zone(), &change, &stands), Ok(false));
        assert!(!disk.calls().contains(&"commit"));
        assert_eq!(put_back(&disk, &zone(), &change), Ok(()));
        assert_eq!(disk.names(), before);
    }
}

/// A change with no retired name writes over the file of before, and a put back does nothing for it.
#[test]
fn a_change_that_retires_nothing_has_one_rename() {
    let change = KeyChange {
        retires: None,
        ..change()
    };
    let disk = Disk::of(&[(KEYS, FROM), (NEXT, TO)]);
    assert_eq!(put_back(&disk, &zone(), &change), Ok(()));
    assert_eq!(swap_keys(&disk, &zone(), &change, &|| true), Ok(true));
    assert_eq!(disk.calls(), ["commit"]);
    assert_eq!(disk.names(), BTreeMap::from([(KEYS.to_owned(), TO)]));
}
