//! A start after a loss of the facts of the signing: what it holds, what it withholds where a key
//! file does not say its apex, and when the mark of the loss goes.

use std::sync::atomic::{AtomicUsize, Ordering};

use settings::live::Live;
use signer::{KeyFile, KeyFileError, KeyFileId};
use state::WitnessRows;

use super::*;
use crate::command::journal::updates::tests::{add, command as update, generation, note};
use crate::command::signing::guard::tests::{META, adopted, at, id, name, wide, word};
use crate::command::signing::guard::{STOP_HELD, STOP_LOST};
use crate::command::tests::{ZONE_META, ZONE_RECORDS, replace, roots_of};
use crate::command::witness::tests::{NOW, add_zone, offline, replay, state_root, wire};
use crate::command::{
    KeyCommit, KeyFileLook, KeyFiles, KeyRetirement, KeyStand, RetiredFiles, RetiredName,
};

/// The key files of a test: what the head of each `keys.toml` says, or why the list failed.
#[derive(Debug, Clone, Default)]
pub(in crate::command) struct Keys {
    heads: BTreeMap<ZoneId, Result<Option<Name<'static>>, KeyFileFault>>,
    /// The octets of each prepared file, or why it does not read.
    prepared: BTreeMap<ZoneId, Result<Vec<u8>, KeyFileFault>>,
    list: Option<KeyFileFault>,
    /// The octets of each `keys.toml` that a renewal loads.
    loads: BTreeMap<ZoneId, Vec<u8>>,
    /// How often a start opened the files.
    opened: Arc<AtomicUsize>,
}

const DAMAGED: KeyFileFault = KeyFileFault::Content(KeyFileError::NotTheForm);
const FAILED: KeyFileFault = KeyFileFault::Step {
    step: "listing",
    code: Some(5),
};

impl Keys {
    fn head(mut self, zone: &str, head: Result<Option<&str>, KeyFileFault>) -> Self {
        let zone = ZoneId::new(zone).unwrap();
        self.heads.insert(zone, head.map(|apex| apex.map(name)));
        self
    }

    /// A `keys.toml` of `apex` in the directory `zone`.
    pub(in crate::command) fn of(self, zone: &str, apex: &str) -> Self {
        self.head(zone, Ok(Some(apex)))
    }

    /// A prepared key file in the directory `zone`, beside no `keys.toml`.
    #[cfg(debug_assertions)]
    pub(in crate::command) fn prepared(
        mut self,
        zone: &str,
        file: Result<Vec<u8>, KeyFileFault>,
    ) -> Self {
        self.prepared.insert(ZoneId::new(zone).unwrap(), file);
        self.head(zone, Ok(None))
    }

    pub(in crate::command) fn damaged(self, zone: &str) -> Self {
        self.head(zone, Err(DAMAGED))
    }

    /// The `keys.toml` of the directory `zone` with these octets.
    #[cfg(debug_assertions)]
    pub(in crate::command) fn loading(mut self, zone: &ZoneId, octets: Vec<u8>) -> Self {
        self.loads.insert(zone.clone(), octets);
        self
    }

    fn unlisted() -> Self {
        Self {
            list: Some(FAILED),
            ..Self::default()
        }
    }

    /// `manager` with these key files.
    pub(in crate::command) fn given(self, manager: ConfigManager) -> ConfigManager {
        crate::command::with_key_files(manager, self.opener())
    }

    /// How a process opens these key files.
    pub(in crate::command) fn opener(
        self,
    ) -> impl Fn() -> Result<Box<dyn KeyFiles>, KeyFileFault> + Send + Sync + 'static {
        move || {
            self.opened.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(self.clone()))
        }
    }

    pub(in crate::command) fn opened(&self) -> usize {
        self.opened.load(Ordering::Relaxed)
    }
}

/// The start asks for the list and the heads alone, and a renewal for the keys alone.
impl KeyFiles for Keys {
    fn read(&self, zone: &ZoneId, apex: &Name<'_>) -> Result<Option<KeyFile>, KeyFileFault> {
        let Some(octets) = self.loads.get(zone) else {
            return Ok(None);
        };
        Ok(Some(KeyFile::read_from(apex, &mut octets.as_slice())?))
    }
    fn look(&self, _: &ZoneId, _: &Name<'_>) -> Result<Option<KeyFileLook>, KeyFileFault> {
        panic!("the rule of the lost facts asks for no whole look")
    }
    /// The start asks it for the retired files, once the facts are known again.
    fn current(&self, zone: &ZoneId) -> Result<Option<KeyFileId>, KeyFileFault> {
        let head = self.heads[zone].clone();
        head.map(|apex| apex.map(|_| KeyFileId::from_octets([9; 32])))
    }
    fn apex(&self, zone: &ZoneId) -> Result<Option<Name<'static>>, KeyFileFault> {
        self.heads[zone].clone()
    }
    fn next(&self, _: &ZoneId) -> Result<Option<KeyFileId>, KeyFileFault> {
        panic!("the rule of the lost facts asks no next file")
    }
    fn read_next(&self, zone: &ZoneId) -> Result<Option<KeyFile>, KeyFileFault> {
        let Some(octets) = self.prepared.get(zone).cloned().transpose()? else {
            return Ok(None);
        };
        let apex = KeyFile::apex_of(&mut octets.as_slice())?;
        Ok(Some(KeyFile::read_from(&apex, &mut octets.as_slice())?))
    }
    fn prepare(
        &self,
        _: &ZoneId,
        _: &Name<'_>,
        _: Option<KeyFileId>,
        _: &KeyFile,
    ) -> Result<KeyFileId, KeyFileFault> {
        panic!("the rule of the lost facts writes no key")
    }
    fn commit(&self, _: &ZoneId, _: Option<KeyFileId>, _: KeyFileId) -> KeyCommit {
        panic!("the rule of the lost facts writes no key")
    }
    fn confirm(
        &self,
        _: &ZoneId,
        _: Option<KeyFileId>,
        _: KeyFileId,
    ) -> Result<KeyStand, KeyFileFault> {
        panic!("the rule of the lost facts proves no key")
    }
    fn is_retired_name_taken(&self, _: &ZoneId, _: &RetiredName) -> Result<bool, KeyFileFault> {
        panic!("the rule of the lost facts asks for no retired file")
    }

    fn retired_as(&self, _: &ZoneId, _: &RetiredName) -> Result<Option<KeyFileId>, KeyFileFault> {
        panic!("the rule of the lost facts asks for no retired file")
    }

    fn read_retired(&self, _: &ZoneId, _: &RetiredName) -> Result<Option<KeyFile>, KeyFileFault> {
        panic!("the rule of the lost facts reads no retired file")
    }

    fn put_back(&self, _: &ZoneId, _: KeyFileId, _: &RetiredName) -> Result<(), KeyFileFault> {
        panic!("the rule of the lost facts puts no key file back")
    }

    fn retired(&self, _: &ZoneId) -> Result<RetiredFiles, KeyFileFault> {
        Ok(RetiredFiles::default())
    }

    fn next_revision(
        &self,
        _: &ZoneId,
        _: &Name<'_>,
        _: Option<KeyFileId>,
    ) -> Result<u64, KeyFileFault> {
        panic!("the rule of the lost facts writes no key")
    }
    fn retired_name(
        &self,
        _: &ZoneId,
        _: &Name<'_>,
        _: KeyFileId,
    ) -> Result<RetiredName, KeyFileFault> {
        panic!("the rule of the lost facts retires no key")
    }
    fn retire(&self, _: &ZoneId, _: KeyFileId, _: &RetiredName) -> KeyRetirement {
        panic!("the rule of the lost facts retires no key")
    }
    fn discard(&self, _: &ZoneId) -> Result<bool, KeyFileFault> {
        panic!("the rule of the lost facts deletes no key")
    }
    fn zones(&self) -> Result<Vec<ZoneId>, KeyFileFault> {
        match self.list {
            Some(fault) => Err(fault),
            None => Ok(self.heads.keys().cloned().collect()),
        }
    }
}

/// Mark the facts of the signing as lost in the state file of `dir`, as a restore of an older
/// archive leaves it.
pub(in crate::command) fn lose(dir: &tempfile::TempDir) {
    drop(state::testing::witness(&state_root(dir)).unwrap());
    let changed = rusqlite::Connection::open(state_root(dir).join(state::STATE_FILE))
        .unwrap()
        .execute("UPDATE store SET signing_lost = 7 WHERE one = 1", [])
        .unwrap();
    assert_eq!(changed, 1);
}

fn rows(dir: &tempfile::TempDir) -> WitnessRows {
    let store = state::testing::witness(&state_root(dir)).unwrap();
    store.read_all().unwrap()
}

/// Each hold with its word, and whether the mark of the loss stands.
fn holds(dir: &tempfile::TempDir) -> (Vec<(Vec<u8>, HoldWord)>, bool) {
    let signing = rows(dir).signing;
    let holds = signing.holds.iter();
    (
        holds.map(|hold| (hold.apex.clone(), hold.word)).collect(),
        signing.lost.is_some(),
    )
}

/// The start of a server over `dir` at `now` with the key files `keys`, and `before` in the place of
/// the reconcile.
fn start_and(
    dir: &tempfile::TempDir,
    now: i64,
    keys: Keys,
    before: impl FnOnce(&ConfigManager),
) -> (ConfigManager, Arc<Live>) {
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots_of(dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    let manager = keys.given(manager);
    let at = UnixSeconds::new(now);
    manager.witness().open_witness(at).unwrap();
    manager.recover(at).unwrap();
    before(&manager);
    replay(&manager, &live, true).unwrap();
    (manager, live)
}

pub(in crate::command) fn start_with(
    dir: &tempfile::TempDir,
    now: i64,
    keys: Keys,
) -> (ConfigManager, Arc<Live>) {
    start_and(dir, now, keys, |_| {})
}

const ARCHIVE: HoldWord = HoldWord::Archive;

/// A key file holds the apex of its head, also with no zone there, and the id of its directory holds
/// nothing: here a later zone has the id `wide-test`. A directory with no `keys.toml` says nothing.
/// The mark goes with the holds. The second start opens the key files
/// once. The apex that comes back later answers nothing.
/// Breaks: the id of a directory makes a hold. The holds come after the first publication.
#[test]
fn each_apex_of_a_key_file_is_held_and_the_mark_goes() {
    let dir = adopted(ZONE_META, &wide());
    lose(&dir);
    let keys = Keys::default()
        .of("example-test", "example.test")
        .of("wide-test", "old.test")
        .head("empty", Ok(None));
    for (turn, opens) in [(1, 2), (2, 3)] {
        let (manager, live) = start_with(&dir, NOW + 10 * turn, keys.clone());
        assert_eq!(word(&at(&live, "example.test")), STOP_HELD);
        assert_eq!(word(&at(&live, "a.old.test")), STOP_HELD);
        assert_eq!(at(&live, "ns.wide.test"), "serves");
        if turn == 2 {
            add_zone(&manager, "new", 1, NOW + 30);
            assert_eq!(at(&live, "new.test"), "serves");
        }
        drop(manager);
        let expected = ["old.test", "example.test"].map(|apex| (wire(apex), ARCHIVE));
        assert_eq!(holds(&dir), (expected.to_vec(), false));
        // Each start opens them for the retired files, and the first one for the lost facts too.
        assert_eq!(keys.opened(), opens);
    }
}

/// A prepared key file can be the only file left of an apex that was served signed, also below the id
/// that a later zone has. So its apex is held too. A damaged one is no key, and holds nothing up. One
/// that does not say its apex keeps the mark, and the reason names that file. Breaks: only `keys.toml`
/// counts; a damaged one keeps the mark; one of a later build is left out.
#[cfg(debug_assertions)]
#[test]
fn the_apex_of_a_prepared_key_file_is_held() {
    let (octets, _) = crate::command::witness::restore_keys::tests::key("old.test");
    let later = KeyFileFault::Content(KeyFileError::Version);
    for (case, file, held, is_lost) in [
        ("whole", Ok(octets), true, false),
        ("damaged", Err(DAMAGED), false, false),
        ("later", Err(later), false, true),
        ("disk", Err(FAILED), false, true),
    ] {
        let dir = adopted(ZONE_META, &wide());
        lose(&dir);
        let keys = Keys::default().prepared("wide-test", file);
        let (manager, live) = start_with(&dir, NOW + 10, keys);
        let expected = held.then(|| (wire("old.test"), ARCHIVE));
        assert_eq!(word(&at(&live, "a.old.test")) == STOP_HELD, held, "{case}");
        drop(manager);
        assert_eq!(
            holds(&dir),
            (expected.into_iter().collect(), is_lost),
            "{case}"
        );
    }
    let zone = ZoneId::new("wide-test").unwrap();
    let said = said(Some((&zone, NEXT)), KeyFileFault::Linked);
    assert!(said.starts_with("secrets/dnssec/wide-test/keys.toml.next does not say"));
    assert!(said.contains("keep keys.toml.next as its only name"));
}

/// A zone with a signing policy is held with no key file too, and where its key file reads, the hold
/// says so. A hold that stood before the loss stays as it is.
/// Break: the zones with a policy are left out.
#[cfg(debug_assertions)]
#[test]
fn a_zone_with_a_policy_is_held() {
    let signed = format!("{ZONE_META}[signing]\nenabled = true\n");
    for (keys, word) in [
        (Keys::default(), HoldWord::None),
        (Keys::default().of("other", "example.test"), ARCHIVE),
    ] {
        let _open = settings::open_signing_for_tests();
        let dir = adopted(&signed, &wide());
        crate::command::signing::guard::tests::hold(&dir, "wide.test");
        lose(&dir);
        drop(start_with(&dir, NOW + 10, keys));
        let expected = [
            (wire("wide.test"), HoldWord::None),
            (wire("example.test"), word),
        ];
        assert_eq!(holds(&dir), (expected.to_vec(), false));
    }
}

/// A zone that asks for a signature is evidence in a build that refuses to sign too, as after a step
/// back to an older build. Its hold is in the store before the validation of the configuration ends
/// that start.
/// Break: a build that refuses to sign asks no `zone.toml`.
#[cfg(debug_assertions)]
#[test]
fn a_declared_policy_is_held_where_signing_is_not_open() {
    let signed = format!("{ZONE_META}[signing]\nenabled = true\n");
    let dir = {
        let _open = settings::open_signing_for_tests();
        adopted(&signed, &wide())
    };
    lose(&dir);
    let manager = Keys::default().given(ConfigManager::open(&roots_of(&dir)).unwrap());
    let at = UnixSeconds::new(NOW + 10);
    manager.witness().open_witness(at).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    let refused = manager.snapshot_of(running).unwrap_err().to_string();
    assert!(refused.contains("signing.enabled"), "{refused}");
    drop(manager);
    let expected = [(wire("example.test"), HoldWord::None)];
    assert_eq!(holds(&dir), (expected.to_vec(), false));
}

/// This server builds a catalog zone and never signs it, so it answers while an apex is not known.
/// Break: a catalog zone counts as a primary.
#[test]
fn a_catalog_zone_answers_while_an_apex_is_not_known() {
    let catalog = "name = \"catalog.test\"\nkind = \"catalog\"\n\
                   query_from = [\"0.0.0.0/0\", \"::/0\"]\n";
    let dir = adopted(ZONE_META, &[("zones/catalog/zone.toml", catalog)]);
    lose(&dir);
    let (_manager, live) = start_with(&dir, NOW + 10, Keys::default().damaged("bad"));
    assert_eq!(at(&live, "catalog.test"), "serves");
    assert_eq!(word(&at(&live, "example.test")), STOP_LOST);
}

/// Each fault names the place that it is of and a way out that ends it. Only a file that no other
/// step repairs has the move of the file, after the good copy, and the words of what it risks.
/// Breaks: a fault of a directory names the file. The move comes first, or has no risk beside it.
#[test]
fn each_fault_has_its_place_and_its_way_out() {
    use KeyFileFault::{Content, Linked, Refused, Spelling, TooManyNames};
    use tadoru_core::SecretFault::{
        DirectoryLink, DirectoryNotADirectory, DirectoryUnread, DirectoryWrongMode,
        DirectoryWrongOwner, Link, NotAFile, WrongMode, WrongOwner,
    };
    const DIRECTORY: &str = "make it a directory of the mode 0700";
    const FILE: &str = "make it a regular file of the mode 0600";
    const LIST: &str = "secrets/dnssec/ does not say";
    const HEAD: &str = "secrets/dnssec/bad/keys.toml does not say";
    let zone = ZoneId::new("bad").unwrap();
    let at = |zone: Option<&ZoneId>, fault, place: &str, way_out: &str, moves: bool| {
        let said = said(zone.map(|zone| (zone, "keys.toml")), fault);
        assert!(said.starts_with(place), "{said}");
        assert!(
            said.contains(&format!("({fault}). The way out: {way_out}")),
            "{said}"
        );
        let risk = said.find("give the file another name");
        assert_eq!(risk.is_some(), moves, "{said}");
        if let Some(risk) = risk {
            assert!(risk > said.find("copy").unwrap(), "{said}");
            for word in [
                "answer with no signature",
                "remove the DS record at the parent. Then wait 7 days from the moment when each \
                 server of the parent zone no longer has it, or the TTL of the record and 3 days \
                 where that is longer",
                "turned off, and let no other zone and no forward answer for its names",
            ] {
                assert!(said[risk..].contains(word), "{word}: {said}");
            }
        }
    };
    // A new directory in the place of a link holds no keys, so the link has its own way out.
    let link =
        "put the directory that the link names in the place of the link, with all that it holds";
    let places = "secrets/ or secrets/dnssec/ does not say";
    at(None, Refused(DirectoryLink), places, link, false);
    let places = "secrets/, secrets/dnssec/ or secrets/dnssec/bad/ does not say";
    at(Some(&zone), Refused(DirectoryLink), places, link, false);
    let link = "put the file that the link names in the place of the link";
    at(Some(&zone), Refused(Link), HEAD, link, false);
    let moved = KeyFileFault::Step {
        step: KeyFileFault::ROOT_MOVED,
        code: None,
    };
    at(
        None,
        moved,
        "the state root does not say",
        "put the state root back",
        false,
    );
    for fault in [
        DirectoryNotADirectory,
        DirectoryUnread,
        DirectoryWrongMode,
        DirectoryWrongOwner,
    ] {
        let places = "secrets/ or secrets/dnssec/ does not say";
        at(None, Refused(fault), places, DIRECTORY, false);
        let places = "secrets/, secrets/dnssec/ or secrets/dnssec/bad/ does not say";
        at(Some(&zone), Refused(fault), places, DIRECTORY, false);
    }
    for fault in [NotAFile, WrongMode, WrongOwner] {
        at(Some(&zone), Refused(fault), HEAD, FILE, false);
    }
    at(
        Some(&zone),
        Linked,
        HEAD,
        "keep keys.toml as its only name",
        false,
    );
    let place = "secrets/dnssec/bad/ does not say";
    at(
        Some(&zone),
        Spelling,
        place,
        "give the directory its name in lower case",
        false,
    );
    at(
        None,
        TooManyNames,
        LIST,
        "it can hold at most 20000 names, so move each name",
        false,
    );
    let cause = "correct the cause that the error names";
    at(
        None,
        FAILED,
        "the state root, secrets/ or secrets/dnssec/ does",
        cause,
        false,
    );
    let places = "the state root, secrets/, secrets/dnssec/, secrets/dnssec/bad/ or \
                  secrets/dnssec/bad/keys.toml does not say";
    at(Some(&zone), FAILED, places, cause, false);
    let unread = Content(KeyFileError::Unread(std::io::ErrorKind::Other));
    at(Some(&zone), unread, HEAD, cause, false);
    let later = Content(KeyFileError::Version);
    at(
        Some(&zone),
        later,
        HEAD,
        "start the build that wrote the file",
        true,
    );
    for error in [KeyFileError::NotTheForm, KeyFileError::TooLarge] {
        at(
            Some(&zone),
            Content(error),
            HEAD,
            "put a good copy of the file back",
            true,
        );
    }
}

/// The reason of a zone names the first place and counts the others, so many files that do not read
/// give no long reason. Break: join each place.
#[test]
fn a_reason_names_the_first_place_and_the_count() {
    let mut evidence = Evidence::default();
    assert_eq!(evidence.reason(), None);
    for (n, end) in [
        (0, None),
        (1, Some("names 1 more place")),
        (2, Some("names 2 more places")),
    ] {
        let zone = ZoneId::new(&format!("bad-{n}")).unwrap();
        evidence.fault(Some((&zone, "keys.toml")), DAMAGED);
        let reason = evidence.reason().unwrap();
        assert!(
            reason.contains("dnssec/bad-0/") && !reason.contains("dnssec/bad-1/"),
            "{reason}"
        );
        match end {
            Some(end) => assert!(reason.ends_with(end), "{reason}"),
            None => assert!(!reason.contains("The log names"), "{reason}"),
        }
    }
    for n in 3..5_000 {
        evidence.generation(n);
    }
    let reason = evidence.reason().unwrap();
    assert!(reason.ends_with("names 4999 more places"), "{reason}");
    assert!(reason.len() < 1_000, "{}", reason.len());
}

/// While one key file does not say its apex, or the list of them fails, no primary answers from the
/// first publication on, also with a row of its own in the witness, and also one that a later
/// generation adds. The apexes that are known are held in the store, the stop of the others is in no
/// store, and the mark stays. A second start does the same. Once the file is moved away, the held
/// names alone stay stopped.
/// Breaks: the mark goes with one apex open. An open apex stops nothing. A read of the store ends the
/// stop. The stop goes to the store.
#[test]
fn no_primary_answers_while_one_apex_is_not_known() {
    let known = || Keys::default().of("gone", "old.test");
    let later = KeyFileFault::Content(KeyFileError::Version);
    for (keys, said, held) in [
        (known().damaged("bad"), "secrets/dnssec/bad/keys.toml", true),
        (
            known().head("bad", Err(FAILED)),
            "correct the cause that the error names",
            true,
        ),
        (
            known().head("bad", Err(later)),
            "the build that wrote the file",
            true,
        ),
        (
            Keys::unlisted(),
            "secrets/ or secrets/dnssec/ does not say",
            false,
        ),
    ] {
        let dir = adopted(ZONE_META, &wide());
        lose(&dir);
        let expected = match held {
            true => vec![(wire("old.test"), ARCHIVE)],
            false => Vec::new(),
        };
        for turn in [1, 2] {
            let (manager, live) = start_with(&dir, NOW + 10 * turn, keys.clone());
            for apex in ["example.test", "ns.wide.test"] {
                let reason = at(&live, apex);
                assert_eq!(word(&reason), STOP_LOST, "{said}: {apex}: {reason}");
                assert!(reason.contains(said), "{reason}");
            }
            manager.witness_lock().as_mut().unwrap().reload().unwrap();
            if turn == 1 {
                add_zone(&manager, "new", 1, NOW + 15);
            }
            assert_eq!(word(&at(&live, "new.test")), STOP_LOST);
            drop(manager);
            assert_eq!(holds(&dir), (expected.clone(), true), "{said}");
        }
        let left = match held {
            true => known(),
            false => Keys::default(),
        };
        let (_manager, live) = start_with(&dir, NOW + 40, left);
        for apex in ["example.test", "ns.wide.test", "new.test"] {
            assert_eq!(at(&live, apex), "serves", "{said}: {apex}");
        }
        assert_eq!(holds(&dir), (expected, false), "{said}");
    }
}

/// The first generation of a server, which has no parent, withholds its primaries too.
/// Break: the first generation passes over the stop.
#[test]
fn a_first_generation_withholds_its_primaries() {
    let (dir, manager) = crate::command::tests::manager();
    drop(manager);
    lose(&dir);
    let root = dir.path().join("config");
    for (path, text) in [
        (META, ZONE_META),
        ("zones/example-test/records.zone", ZONE_RECORDS),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let keys = Keys::default().damaged("bad");
    let (_manager, live) = start_and(&dir, NOW, keys, |manager| {
        manager.adopt(UnixSeconds::new(NOW)).unwrap();
    });
    assert_eq!(word(&at(&live, "example.test")), STOP_LOST);
    assert_eq!(rows(&dir).rows, [], "a zone that is not served gets no row");
}

/// While one apex is not known, a start moves no row of a primary, and no update of one lands.
/// Break: the guard of the journal and of the rows does not ask for the open apex.
#[test]
fn an_open_apex_bars_each_primary() {
    let dir = adopted("name = \"example.test\"\nkind = \"primary\"\n", &wide());
    let before = rows(&dir).rows;
    offline(&dir, NOW + 11, |manager| {
        let newer = ZONE_RECORDS.replacen("( 1 ", "( 2 ", 1);
        let payload = replace("zones/example-test/records.zone", &newer);
        generation(manager, "newer", payload, NOW + 11);
    });
    lose(&dir);
    let (manager, _live) = start_with(&dir, NOW + 20, Keys::default().damaged("bad"));
    assert_eq!(rows(&dir).rows, before);
    let reason = manager.signing_bar(&id()).unwrap();
    assert!(
        reason.contains("the facts of the signing are lost"),
        "{reason}"
    );
    let updated = manager
        .zones()
        .submit_update(update("u1", add("w", 3)), UnixSeconds::new(NOW + 21));
    assert!(updated.is_err(), "{updated:?}");
    drop(manager);
    assert_eq!(rows(&dir).rows, before);
    // A file that is no zone lands beside them.
    let (manager, _live) = start_with(&dir, NOW + 30, Keys::default().damaged("bad"));
    generation(&manager, "note", note(), NOW + 31);
}

/// A store with its facts opens no key file, whatever is there. A loss on a machine with no key file
/// clears the mark once, and every zone answers.
/// Break: each start looks below `secrets/`.
#[test]
fn a_server_that_signed_nothing_answers() {
    let dir = adopted(ZONE_META, &wide());
    let keys = Keys::unlisted();
    let (_, live) = start_with(&dir, NOW + 10, keys.clone());
    assert_eq!(at(&live, "example.test"), "serves");
    assert_eq!(keys.opened(), 0);
    lose(&dir);
    let keys = Keys::default();
    for turn in [2, 3] {
        let (_, live) = start_with(&dir, NOW + 10 * turn, keys.clone());
        assert_eq!(at(&live, "example.test"), "serves");
        assert_eq!(at(&live, "ns.wide.test"), "serves");
        assert_eq!(holds(&dir), (Vec::new(), false));
        assert_eq!(keys.opened(), 1);
    }
}

/// A server that nobody gave the key files to does not take that for a machine with none. The
/// process of a restore holds nothing and leaves the mark to the next start. Holds that the store does
/// not take end the start.
/// Breaks: no key files count as none. An error of the write is passed over.
#[test]
fn a_start_takes_nothing_for_granted() {
    let dir = adopted(ZONE_META, &wide());
    lose(&dir);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    let signing = store.read_all().unwrap().signing;
    let run =
        |rows: &SigningRows, by| manager.hold_lost_facts(&store, rows, by, UnixSeconds::new(NOW));
    let open = run(&signing, OpenedBy::Server { knows_keys: false })
        .unwrap()
        .unwrap();
    assert!(open.contains("the state root, secrets/ or"), "{open}");
    assert_eq!(run(&signing, OpenedBy::Restore).unwrap(), None);
    assert!(store.read_all().unwrap().signing.lost.is_some());
    let other = SigningRows {
        lost: Some(UnixSeconds::new(8)),
        ..*signing
    };
    let failed = run(&other, OpenedBy::Server { knows_keys: true }).unwrap_err();
    assert!(matches!(failed, WitnessStartError::Signing(_)), "{failed}");
}

/// The log of a lost witness counts the holds that this same start makes: `accept` leaves out the
/// name of a key file. The control: with no key file, the log says nothing of a signed zone.
/// Break: the log judges the rows from before the holds.
#[cfg(debug_assertions)]
#[test]
fn the_log_of_a_lost_witness_knows_the_new_holds() {
    for signed in [true, false] {
        let dir = adopted(ZONE_META, &wide());
        drop(start_with(&dir, NOW, Keys::default()));
        state::testing::witness_dropped(&state_root(&dir)).unwrap();
        let keys = match signed {
            true => Keys::default().of("example-test", "example.test"),
            false => Keys::default(),
        };
        let logs = crate::testing::logged(|| drop(start_with(&dir, NOW + 10, keys)));
        assert!(logs.contains("the serial witness is lost"), "{logs}");
        assert_eq!(
            logs.contains("writes no row of a signed zone"),
            signed,
            "{logs}"
        );
    }
}

/// While no store is open, lost facts do not say that no protected name ties a zone, so such a zone
/// counts as one that can come back.
/// Break: the mark of the lost facts is not looked at.
#[test]
fn lost_facts_let_no_zone_go() {
    let (dir, manager, _live) = crate::command::journal::updates::tests::serving();
    drop(manager);
    let gone = ZoneId::new("gone").unwrap();
    let asks = || {
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        manager.can_come_back(&gone)
    };
    assert_eq!(asks(), Ok(false));
    lose(&dir);
    assert!(asks().is_err());
}
