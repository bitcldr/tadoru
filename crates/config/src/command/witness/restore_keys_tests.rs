use std::os::unix::fs::OpenOptionsExt as _;
use std::sync::{Arc, Mutex};

use dns_proto::Serial;
use state::{RestoreId, ServedSigned, SigningHold, WitnessRow, WitnessState};
use tadoru_core::UnixSeconds;

use super::*;
use crate::command::{KeyFileLook, KeyRetirement, RetiredFiles, RetiredName};

/// Key files in a directory of a test, with the calls that a plan makes. A clone is the same directory.
#[derive(Clone)]
pub(in crate::command) struct Files {
    pub(in crate::command) root: Arc<tempfile::TempDir>,
    /// The fault that the next call of this name gives.
    pub(in crate::command) fault: Arc<Mutex<Option<(&'static str, KeyFileFault)>>>,
    pub(in crate::command) calls: Arc<Mutex<Vec<String>>>,
}

impl Files {
    pub(in crate::command) fn new() -> Self {
        Self {
            root: Arc::new(tempfile::tempdir().unwrap()),
            fault: Arc::default(),
            calls: Arc::default(),
        }
    }

    fn call(&self, name: &'static str, zone: &ZoneId) -> Result<(), KeyFileFault> {
        self.calls.lock().unwrap().push(format!("{name} {zone}"));
        let mut fault = self.fault.lock().unwrap();
        match fault.take_if(|(at, _)| *at == name) {
            Some((_, fault)) => Err(fault),
            None => Ok(()),
        }
    }

    pub(in crate::command) fn put(&self, zone: &ZoneId, octets: &[u8]) {
        let path = slot_of(self.root.path(), zone);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, octets).unwrap();
    }

    pub(in crate::command) fn octets(&self, zone: &ZoneId) -> Option<Vec<u8>> {
        std::fs::read(slot_of(self.root.path(), zone)).ok()
    }

    fn identity(&self, path: &Path) -> Result<Option<KeyFileId>, KeyFileFault> {
        match File::open(path) {
            Ok(mut file) => Ok(Some(KeyFileId::read_from(&mut file)?)),
            Err(_) => Ok(None),
        }
    }

    pub(in crate::command) fn next_of(&self, zone: &ZoneId) -> PathBuf {
        slot_of(self.root.path(), zone).with_extension("toml.next")
    }

    fn plan(
        &self,
        zones: &[(ZoneId, Name<'static>)],
        archive: Vec<(ZoneId, StagedKey)>,
        unfinished: bool,
    ) -> Result<RestoreKeys, String> {
        RestoreKeys::plan((self, self.root.path()), zones, archive, unfinished)
    }
}

/// What [`KeyFiles::look`] gives of a file with `octets`.
pub(in crate::command) fn look_at(
    octets: &[u8],
    apex: &Name<'_>,
) -> Result<KeyFileLook, KeyFileFault> {
    Ok(KeyFileLook {
        identity: KeyFileId::read_from(&mut &*octets)?,
        keys: KeyFile::read_from(apex, &mut &*octets),
        apex: KeyFile::apex_of(&mut &*octets).ok(),
    })
}

impl KeyFiles for Files {
    fn read(&self, zone: &ZoneId, apex: &Name<'_>) -> Result<Option<KeyFile>, KeyFileFault> {
        self.call("read", zone)?;
        match File::open(slot_of(self.root.path(), zone)) {
            Ok(mut file) => Ok(Some(KeyFile::read_from(apex, &mut file)?)),
            Err(_) => Ok(None),
        }
    }

    fn look(&self, zone: &ZoneId, apex: &Name<'_>) -> Result<Option<KeyFileLook>, KeyFileFault> {
        self.call("look", zone)?;
        let octets = self.octets(zone);
        octets.map(|octets| look_at(&octets, apex)).transpose()
    }

    fn current(&self, zone: &ZoneId) -> Result<Option<KeyFileId>, KeyFileFault> {
        self.call("current", zone)?;
        self.identity(&slot_of(self.root.path(), zone))
    }

    fn apex(&self, zone: &ZoneId) -> Result<Option<Name<'static>>, KeyFileFault> {
        self.call("apex", zone)?;
        match File::open(slot_of(self.root.path(), zone)) {
            Ok(mut file) => Ok(Some(KeyFile::apex_of(&mut file)?)),
            Err(_) => Ok(None),
        }
    }

    fn next(&self, zone: &ZoneId) -> Result<Option<KeyFileId>, KeyFileFault> {
        self.identity(&self.next_of(zone))
    }

    fn read_next(&self, zone: &ZoneId) -> Result<Option<KeyFile>, KeyFileFault> {
        self.call("read_next", zone)?;
        let Ok(octets) = std::fs::read(self.next_of(zone)) else {
            return Ok(None);
        };
        let apex = KeyFile::apex_of(&mut octets.as_slice())?;
        Ok(Some(KeyFile::read_from(&apex, &mut octets.as_slice())?))
    }

    fn prepare(
        &self,
        zone: &ZoneId,
        _: &Name<'_>,
        from: Option<KeyFileId>,
        new: &KeyFile,
    ) -> Result<KeyFileId, KeyFileFault> {
        self.call("prepare", zone)?;
        assert_eq!((from, self.current(zone)?), (None, None));
        let path = self.next_of(zone);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut options = std::fs::OpenOptions::new();
        let file = options.write(true).create_new(true).mode(0o600).open(path);
        new.write_to(&file.map_err(|_| KeyFileFault::NextThere)?)
            .unwrap();
        Ok(new.identity())
    }

    fn commit(&self, zone: &ZoneId, from: Option<KeyFileId>, to: KeyFileId) -> KeyCommit {
        if let Err(fault) = self.call("commit", zone) {
            return KeyCommit::Unknown(fault);
        }
        assert_eq!(from, None);
        assert_eq!(self.next(zone).unwrap(), Some(to));
        std::fs::rename(self.next_of(zone), slot_of(self.root.path(), zone)).unwrap();
        KeyCommit::Written
    }

    fn confirm(
        &self,
        zone: &ZoneId,
        from: Option<KeyFileId>,
        to: KeyFileId,
    ) -> Result<KeyStand, KeyFileFault> {
        self.call("confirm", zone)?;
        match self.current(zone)? {
            Some(current) if current == to => Ok(KeyStand::To),
            current if current == from => Ok(KeyStand::From),
            _ => Ok(KeyStand::Other),
        }
    }

    fn is_retired_name_taken(&self, _: &ZoneId, _: &RetiredName) -> Result<bool, KeyFileFault> {
        panic!("a restore asks for no retired file")
    }

    fn retired_as(&self, _: &ZoneId, _: &RetiredName) -> Result<Option<KeyFileId>, KeyFileFault> {
        panic!("a restore asks for no retired file")
    }

    fn read_retired(
        &self,
        zone: &ZoneId,
        name: &RetiredName,
    ) -> Result<Option<KeyFile>, KeyFileFault> {
        self.call("read_retired", zone)?;
        let mut fault = self.fault.lock().unwrap();
        if let Some((_, fault)) = fault.take_if(|(at, _)| *at == name.as_str()) {
            return Err(fault);
        }
        let path = slot_of(self.root.path(), zone).with_file_name(name.as_str());
        let Ok(octets) = std::fs::read(path) else {
            return Ok(None);
        };
        let apex = KeyFile::apex_of(&mut octets.as_slice())?;
        Ok(Some(KeyFile::read_from(&apex, &mut octets.as_slice())?))
    }

    fn put_back(
        &self,
        zone: &ZoneId,
        identity: KeyFileId,
        name: &RetiredName,
    ) -> Result<(), KeyFileFault> {
        self.call("put_back", zone)?;
        let slot = slot_of(self.root.path(), zone);
        let from = slot.with_file_name(name.as_str());
        assert_eq!(self.identity(&from), Ok(Some(identity)));
        assert!(!slot.exists());
        std::fs::rename(from, slot).unwrap();
        Ok(())
    }

    fn retired(&self, zone: &ZoneId) -> Result<RetiredFiles, KeyFileFault> {
        self.call("retired", zone)?;
        let slot = slot_of(self.root.path(), zone);
        let Ok(entries) = std::fs::read_dir(slot.parent().unwrap()) else {
            return Ok(RetiredFiles::default());
        };
        let names = entries
            .filter_map(|entry| RetiredName::new(entry.unwrap().file_name().to_str().unwrap()));
        Ok(RetiredFiles::of(names.collect()))
    }

    fn next_revision(
        &self,
        _: &ZoneId,
        _: &Name<'_>,
        _: Option<KeyFileId>,
    ) -> Result<u64, KeyFileFault> {
        panic!("a restore asks for no revision")
    }

    fn retired_name(
        &self,
        _: &ZoneId,
        _: &Name<'_>,
        _: KeyFileId,
    ) -> Result<RetiredName, KeyFileFault> {
        panic!("a restore retires no key file")
    }

    fn retire(&self, _: &ZoneId, _: KeyFileId, _: &RetiredName) -> KeyRetirement {
        panic!("a restore retires no key file")
    }

    fn discard(&self, zone: &ZoneId) -> Result<bool, KeyFileFault> {
        self.call("discard", zone)?;
        Ok(std::fs::remove_file(self.next_of(zone)).is_ok())
    }

    fn zones(&self) -> Result<Vec<ZoneId>, KeyFileFault> {
        let Ok(listed) = std::fs::read_dir(self.root.path().join("secrets/dnssec")) else {
            return Ok(Vec::new());
        };
        let mut zones: Vec<ZoneId> = listed
            .filter_map(|entry| ZoneId::new(entry.unwrap().file_name().to_str()?).ok())
            .collect();
        zones.sort();
        Ok(zones)
    }
}

pub(in crate::command) fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

pub(in crate::command) fn id(text: &str) -> ZoneId {
    ZoneId::new(text).unwrap()
}

/// A key file of `apex` with one RSA key, which is a test key of the crate that signs.
pub(in crate::command) fn rsa_file(apex: &str) -> Vec<u8> {
    const FILE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../signer/fuzz/seeds/key_file/rsa"
    ));
    let own = "apex = \"example.org.\"";
    assert!(FILE.contains(own));
    FILE.replace(own, &format!("apex = \"{apex}.\"")).into()
}

/// The octets of a new key file of `apex`, and its identity.
pub(in crate::command) fn key(apex: &str) -> (Vec<u8>, KeyFileId) {
    let (octets, identity) = key_file_for_tests(&name(apex));
    (octets, KeyFileId::from_octets(identity))
}

/// The limits that `state` names by itself, because it cannot depend on `signer` or `zone`.
#[test]
fn the_limits_of_state_are_those_of_a_key_file_and_a_zone_id() {
    assert_eq!(state::backup::KEY_FILE_LIMIT, KeyFile::MAX_OCTETS);
    assert_eq!(state::backup::ZONE_ID_LIMIT, ZoneId::MAX);
}

/// A zone at `apex` with the serial `serial`.
fn zone_at(zone: &str, apex: &str, serial: u32) -> zone::Zone {
    let text = format!(
        "$ORIGIN {apex}\n$TTL 60\n@ IN SOA ns1 admin {serial} 3600 900 604800 300\n@ IN NS ns1\n\
         ns1 IN A 192.0.2.53\n"
    );
    zone::Zone::read(id(zone), name(apex), &text).unwrap()
}

/// The row of `zone`, first served at `first` and last at `serial`.
fn row_of(zone: &zone::Zone, state: WitnessState, (first, serial): (u32, u32)) -> WitnessRow {
    WitnessRow {
        apex: apex_key(zone.apex()),
        first: Serial::new(first),
        serial: Serial::new(serial),
        digest: Some(zone.digest().octets()),
        digest_version: zone::ContentDigest::VERSION,
        state,
        zone_id: Some(zone.id().to_string()),
        served_at: UnixSeconds::new(100),
        max_expire: None,
        spent_at: None,
    }
}

fn freeze_at(serial: u32) -> zone::journal::Frozen {
    zone::journal::Frozen {
        sequence: 1,
        serial: Serial::new(serial),
        since: 100,
    }
}

/// The facts of `zone`, frozen at `head` where one is given, with the row `row` in a store that is
/// `lost` or not.
fn facts(
    zone: &zone::Zone,
    head: Option<u32>,
    row: Option<WitnessRow>,
    lost: bool,
) -> HeldFacts<'_> {
    let rows = WitnessRows {
        rows: row.into_iter().collect(),
        ..WitnessRows::default()
    };
    let mut facts = HeldFacts::published(&rows, lost, &apex_key(zone.apex()));
    facts.zone = Some((zone, head.map(|head| FrozenJournal::Whole(freeze_at(head)))));
    facts
}

fn no_step(_: &'static str) -> Result<(), String> {
    Ok(())
}

/// Every pair of what stands at a slot and what the archive has, with each history of the node: an
/// unfinished restore or none, and the key with which this node signed last. The model beside it is
/// the rule in words: a file of this node never changes, only an empty slot gets a key, and `node`
/// needs the identity of the last signed version. After an unfinished restore a key that stood is
/// named, also where the archive has the same one. Breaks: a placement over a file, any file that
/// reads as `node`, no key of the last version as a match, and a key with no proof left out.
#[test]
fn each_slot_ends_as_the_rule_says() {
    let (first, first_id) = key("example.com");
    let (second, second_id) = key("example.com");
    let (foreign, _) = key("example.net");
    let damaged = b"version = 1\nnot a key file\n".to_vec();
    let later = of_later_build(&first);
    let zones = [(id("z1"), name("Example.COM"))];
    let apex = apex_key(&name("example.com"));
    let here = [
        None,
        Some(&first),
        Some(&second),
        Some(&foreign),
        Some(&damaged),
    ];
    let mut seen = 0;
    for at in here {
        for from in 0..7 {
            for unfinished in [false, true] {
                for own in [None, Some(first_id), Some(second_id)] {
                    let files = Files::new();
                    if let Some(octets) = at {
                        files.put(&id("z1"), octets);
                    }
                    let staged = files.root.path().join("staged");
                    let at_path = |octets: &[u8]| {
                        std::fs::write(&staged, octets).unwrap();
                        Some(StagedKey::At(staged.clone()))
                    };
                    let archived = match from {
                        0 => None,
                        1 => Some(StagedKey::Sealed),
                        2 => Some(StagedKey::TooLong),
                        3 => at_path(&first),
                        4 => at_path(&foreign),
                        5 => at_path(&later),
                        _ => at_path(&damaged),
                    };
                    let archive = archived.map(|key| (id("z1"), key)).into_iter().collect();
                    let plan = files.plan(&zones, archive, unfinished).unwrap();

                    let placed = at.is_none() && from == 3;
                    let after = match at {
                        None if placed => Some(first_id),
                        Some(octets) if *octets == first => Some(first_id),
                        Some(octets) if *octets == second => Some(second_id),
                        _ => None,
                    };
                    let word = match after {
                        None => HoldWord::None,
                        after if after == own => HoldWord::Node,
                        _ => HoldWord::Archive,
                    };
                    let case = format!("{at:?} {from} {unfinished} {own:?}");
                    let own = own.map(|own| *own.octets());
                    assert_eq!(plan.word(&apex, own.as_ref()), word, "{case}");
                    assert_eq!(plan.known(), at.is_some() || from != 0, "{case}");
                    let unproved = match after {
                        Some(after) if unfinished && !placed => {
                            vec![(apex.clone(), *after.octets())]
                        }
                        _ => Vec::new(),
                    };
                    assert_eq!(plan.unproved(), unproved, "{case}");

                    let count = plan.place(&files, &mut no_step).unwrap();
                    assert_eq!(count, usize::from(placed), "{case}");
                    let stands = files.octets(&id("z1"));
                    let expected = if placed { Some(&first) } else { at };
                    assert_eq!(stands.as_ref(), expected, "{case}");
                    let calls = files.calls.lock().unwrap();
                    let synced = calls.iter().any(|call| call == "confirm z1");
                    assert_eq!(synced, after.is_some(), "{case}");
                    seen += 1;
                }
            }
        }
    }
    assert_eq!(seen, 5 * 7 * 2 * 3);
}

/// The octets of a key file with the version of a later build.
fn of_later_build(octets: &[u8]) -> Vec<u8> {
    let text = std::str::from_utf8(octets).unwrap();
    assert!(text.starts_with("version = 1\n"));
    text.replacen("version = 1\n", "version = 2\n", 1)
        .into_bytes()
}

/// A key of the archive that does not load can be a good one, and so can a file that gives an error
/// of its read. Both refuse before anything changes, with a way out and no path of the staging
/// folder. A file of a later build stays out, and the steps name that build before a new DS. Where
/// the slot has a key that reads, the key of the archive stays out with a line. Breaks: take each
/// file that does not read for no key, refuse beside a key that reads, and one text for both.
#[test]
fn a_key_of_the_archive_that_can_be_good_refuses() {
    let (octets, _) = key("example.com");
    let zones = [(id("z1"), name("example.com"))];
    let files = Files::new();
    let staged = files.root.path().join("staged");
    let archive = || vec![(id("z1"), StagedKey::At(staged.clone()))];
    // No private key of P-256 is zero, so ring loads none of these.
    let text = String::from_utf8(octets.clone()).unwrap();
    let at = text.find("private = \"").unwrap() + "private = \"".len();
    let end = at + text[at..].find('"').unwrap();
    let zero = "A".repeat(43) + "=";
    let not_loaded = format!("{}{zero}{}", &text[..at], &text[end..]);
    std::fs::write(&staged, not_loaded).unwrap();
    let mut file = File::open(&staged).unwrap();
    let error = KeyFile::read_from(&name("example.com"), &mut file).unwrap_err();
    assert!(matches!(error, KeyFileError::Key(_)), "{error:?}");
    let mut refused = vec![files.plan(&zones, archive(), false).err().unwrap()];
    // Over an unfinished restore, a run of this archive with no passphrase is refused, so the text
    // sends nobody there.
    let over = files.plan(&zones, archive(), true).err().unwrap();
    for way in [
        "the archive of that restore",
        "--replace-unfinished",
        "new empty roots with no",
    ] {
        assert!(over.contains(way), "{over}");
    }
    assert!(!over.contains("restore with no passphrase"), "{over}");
    // A key that reads at the slot stays in any case, so the restore goes on with it.
    let (here, here_id) = key("example.com");
    files.put(&id("z1"), &here);
    for unfinished in [false, true] {
        let plan = files.plan(&zones, archive(), unfinished).unwrap();
        assert!(!plan.waits());
        let said = plan.lines(files.root.path()).join("\n");
        assert!(
            said.contains("left out, because they do not load now"),
            "{said}"
        );
        let apex = apex_key(&name("example.com"));
        assert_eq!(plan.word(&apex, Some(here_id.octets())), HoldWord::Node);
    }
    // One that does not read is no reason to go on.
    files.put(&id("z1"), b"junk");
    assert!(files.plan(&zones, archive(), false).is_err());
    std::fs::remove_file(slot_of(files.root.path(), &id("z1"))).unwrap();
    // A directory opens and does not read.
    std::fs::remove_file(&staged).unwrap();
    std::fs::create_dir(&staged).unwrap();
    refused.push(files.plan(&zones, archive(), false).err().unwrap());
    std::fs::remove_dir(&staged).unwrap();
    refused.push(files.plan(&zones, archive(), false).err().unwrap());
    for refused in refused {
        assert!(refused.contains("Nothing was replaced"), "{refused}");
        assert!(refused.contains("with no passphrase"), "{refused}");
        let path = staged.display().to_string();
        assert!(!refused.contains(&path) && !refused.contains(&zero));
    }

    std::fs::write(&staged, of_later_build(&octets)).unwrap();
    let plan = files.plan(&zones, archive(), false).unwrap();
    assert!(!plan.waits());
    let root = files.root.path();
    assert!(
        plan.lines(root)
            .join("\n")
            .contains("a later build wrote them")
    );
    let apex = apex_key(&name("example.com"));
    let zone = zone_at("z1", "example.com.", 7);
    let fenced = row_of(&zone, WitnessState::Fenced, (1, 7));
    let steps = plan.steps(&apex, &facts(&zone, None, Some(fenced), false), root);
    assert_in_order(
        &steps,
        &[
            "the later build",
            "witness raise",
            "make a new key",
            START,
            "--serve",
        ],
    );
}

/// Break: take a fault that proves nothing of the file as an empty or a damaged slot.
#[test]
fn a_key_file_that_cannot_be_judged_refuses_before_anything() {
    let (octets, _) = key("example.com");
    let zones = [(id("z1"), name("example.com"))];
    let files = Files::new();
    files.put(&id("z1"), &octets);
    let step = KeyFileFault::Step {
        step: "reading a key file failed",
        code: Some(5),
    };
    for fault in [
        step,
        KeyFileFault::Linked,
        KeyFileFault::Content(KeyFileError::Version),
    ] {
        *files.fault.lock().unwrap() = Some(("read", fault));
        let refused = files.plan(&zones, Vec::new(), false).err().unwrap();
        assert!(refused.contains("secrets/dnssec/z1/keys.toml"), "{refused}");
        assert!(refused.contains("Nothing was replaced"), "{refused}");
        assert!(refused.contains(&fault.to_string()), "{refused}");
    }
    assert_eq!(files.octets(&id("z1")), Some(octets));
}

/// A key file of a zone that the restored revision lacks stays, and says that a zone was signed. An
/// entry of the archive with no zone is left out and named. A slot with no file at all is no part
/// of the plan. Breaks: only the zones of the revision count, and an entry that goes in silence.
#[test]
fn a_key_with_no_zone_stays_out_and_counts() {
    let (octets, _) = key("example.org");
    let zones = [(id("z1"), name("example.com"))];
    let files = Files::new();
    let none = files.plan(&zones, Vec::new(), true).unwrap();
    assert!(!none.known() && none.lines(files.root.path()).is_empty());
    assert!(none.unproved().is_empty());
    assert_eq!(*files.calls.lock().unwrap(), Vec::<String>::new());

    files.put(&id("gone"), &octets);
    let kept = files.plan(&zones, Vec::new(), true).unwrap();
    assert!(kept.known());
    assert!(kept.lines(files.root.path()).is_empty());
    // A directory with no key file, such as one of retired keys, says nothing.
    std::fs::remove_file(slot_of(files.root.path(), &id("gone"))).unwrap();
    assert!(!files.plan(&zones, Vec::new(), true).unwrap().known());

    let archive = vec![(id("other"), StagedKey::Sealed)];
    let named = files.plan(&zones, archive, false).unwrap();
    assert!(named.known());
    let lines = named.lines(files.root.path());
    assert!(
        matches!(
            lines.as_slice(),
            [line] if line.contains("zone id other") && line.contains("left out")
        ),
        "{lines:?}"
    );
}

/// A cut before each step, then the same run again: the key is in its slot, a `keys.toml.next` of
/// before is gone, and one of the restore never blocks the next run. Breaks: no `discard`, and an
/// error of a step as a warning.
#[test]
fn a_cut_at_each_step_ends_at_the_next_run() {
    let (octets, identity) = key("example.com");
    let zones = [(id("z1"), name("example.com"))];
    let cuts = [
        "before a key file is prepared",
        "before a key file is placed",
    ];
    for cut in cuts {
        let files = Files::new();
        let staged = files.root.path().join("staged");
        std::fs::write(&staged, &octets).unwrap();
        let archive = || vec![(id("z1"), StagedKey::At(staged.clone()))];
        std::fs::create_dir_all(files.next_of(&id("z1")).parent().unwrap()).unwrap();
        std::fs::write(files.next_of(&id("z1")), b"of another change").unwrap();
        let plan = files.plan(&zones, archive(), false).unwrap();
        let mut stop = |at| match at == cut {
            true => Err(String::from("cut")),
            false => Ok(()),
        };
        assert_eq!(plan.place(&files, &mut stop), Err(String::from("cut")));
        assert_eq!(files.octets(&id("z1")), None);
        let again = files.plan(&zones, archive(), true).unwrap();
        assert_eq!(again.place(&files, &mut no_step), Ok(1), "{cut}");
        assert_eq!(files.octets(&id("z1")), Some(octets.clone()));
        assert!(!files.next_of(&id("z1")).exists());
    }
    // A fault of `prepare` is a stop after the damaged file went.
    for call in ["discard", "prepare", "commit", "confirm"] {
        let files = Files::new();
        let staged = files.root.path().join("staged");
        std::fs::write(&staged, &octets).unwrap();
        std::fs::create_dir_all(files.next_of(&id("z1")).parent().unwrap()).unwrap();
        std::fs::write(files.next_of(&id("z1")), b"damaged").unwrap();
        let archive = vec![(id("z1"), StagedKey::At(staged.clone()))];
        let plan = files.plan(&zones, archive.clone(), false).unwrap();
        let fault = KeyFileFault::Step {
            step: "the disk is full",
            code: Some(28),
        };
        *files.fault.lock().unwrap() = Some((call, fault));
        let failed = plan.place(&files, &mut no_step).unwrap_err();
        assert!(failed.contains("(os error 28)"), "{failed}");
        assert!(failed.contains("its mark stays"), "{failed}");
        let is_left = files.next_of(&id("z1")).exists();
        assert_eq!(is_left, ["discard", "commit"].contains(&call), "{call}");
        let again = files.plan(&zones, archive, true).unwrap();
        again.place(&files, &mut no_step).unwrap();
        assert_eq!(
            files.identity(&slot_of(files.root.path(), &id("z1"))),
            Ok(Some(identity))
        );
    }
}

/// A prepared key file beside an empty slot can be the only copy of a newer key, also of another apex
/// that had the id before. So the plan refuses, names the file, and deletes nothing, also over an
/// unfinished restore. The control is a slot that gets no key: there the file is not in the way.
/// Breaks: no look at the file; one that cannot be judged goes; the apex of the slot alone counts.
#[test]
fn a_prepared_key_that_the_archive_has_not_refuses() {
    let (octets, _) = key("example.com");
    let zones = [(id("z1"), name("example.com"))];
    let (newer, _) = key("example.com");
    let (reused, _) = key("example.net");
    let later = of_later_build(&newer);
    let step = KeyFileFault::Step {
        step: "reading a key file failed",
        code: Some(5),
    };
    for (prepared, fault, why) in [
        (&newer, None, "holds a key of example.com"),
        (&reused, None, "holds a key of example.net"),
        (&later, None, "cannot be judged"),
        (&octets, Some(step), "(os error 5)"),
        (
            &octets,
            Some(KeyFileFault::Refused(tadoru_core::SecretFault::WrongMode)),
            "cannot be judged",
        ),
    ] {
        for unfinished in [false, true] {
            let files = Files::new();
            let staged = files.root.path().join("staged");
            std::fs::write(&staged, &octets).unwrap();
            let next = files.next_of(&id("z1"));
            std::fs::create_dir_all(next.parent().unwrap()).unwrap();
            std::fs::write(&next, prepared).unwrap();
            *files.fault.lock().unwrap() = fault.map(|fault| ("read_next", fault));
            let archive = vec![(id("z1"), StagedKey::At(staged))];
            let refused = files.plan(&zones, archive, unfinished).err().unwrap();
            for word in [
                why,
                "secrets/dnssec/z1/keys.toml.next",
                "Nothing was replaced",
            ] {
                assert!(refused.contains(word), "{refused}");
            }
            // Only a key of this zone can be the one that its parent names.
            let serves = refused.contains("If the parent of the zone names this key");
            assert_eq!(serves, why.ends_with("example.com"), "{refused}");
            assert_eq!(std::fs::read(&next).unwrap(), *prepared);
            *files.fault.lock().unwrap() = None;
            assert!(files.plan(&zones, Vec::new(), unfinished).is_ok());
        }
    }
}

fn rows(held: &[(&str, HoldWord)], served: &[(&str, Option<KeyFileId>)]) -> SigningRows {
    SigningRows {
        holds: held
            .iter()
            .map(|(apex, word)| SigningHold {
                apex: apex_key(&name(apex)),
                word: *word,
                restore: Some(RestoreId::random()),
                since: UnixSeconds::new(1),
            })
            .collect(),
        served_signed: served
            .iter()
            .map(|(apex, key)| ServedSigned {
                apex: apex_key(&name(apex)),
                since: UnixSeconds::new(1),
                key: key.map(|key| *key.octets()),
                ds_ready: None,
                brought: None,
                zsk: None,
                started: None,
            })
            .collect(),
        ..SigningRows::default()
    }
}

/// The published result fits only where no key waits, each word is still true, and each key with no
/// proof has its hold. Breaks: end the restore with no look, or look only at the keys to place.
#[test]
fn a_published_result_that_no_longer_fits_is_built_again() {
    let (octets, identity) = key("example.com");
    let (_, other) = key("example.com");
    let apex = "example.com";
    let zones = [(id("z1"), name(apex))];
    let files = Files::new();
    let staged = files.root.path().join("staged");
    std::fs::write(&staged, &octets).unwrap();
    let archive = || vec![(id("z1"), StagedKey::At(staged.clone()))];
    let none = rows(&[(apex, HoldWord::None)], &[(apex, None)]);
    let of_archive = rows(&[(apex, HoldWord::Archive)], &[(apex, None)]);
    let of_node = rows(&[(apex, HoldWord::Node)], &[(apex, Some(identity))]);
    let empty = rows(&[], &[]);

    // The slot is empty and the archive has the key, or has none.
    let plan = files.plan(&zones, archive(), true).unwrap();
    assert!(!plan.fits(&none) && !plan.fits(&of_archive) && !plan.fits(&empty));
    let plan = files.plan(&zones, Vec::new(), true).unwrap();
    assert!(plan.fits(&none) && plan.fits(&of_archive) && plan.fits(&empty));
    assert!(!plan.fits(&of_node));

    // The key stands.
    files.put(&id("z1"), &octets);
    let plan = files.plan(&zones, archive(), true).unwrap();
    assert!(plan.fits(&of_archive) && plan.fits(&of_node));
    assert!(!plan.fits(&none) && !plan.fits(&empty));
    let plan = files.plan(&zones, Vec::new(), true).unwrap();
    assert!(plan.fits(&of_archive) && plan.fits(&of_node));
    assert!(!plan.fits(&empty));
    assert!(!plan.fits(&rows(&[], &[(apex, Some(other))])));
    assert!(plan.fits(&rows(&[], &[(apex, Some(identity))])));

    // No key file is here or in the archive.
    assert!(RestoreKeys::NONE.fits(&none) && RestoreKeys::NONE.fits(&empty));
    assert!(!RestoreKeys::NONE.fits(&of_node));
}

/// Each printed move names a file that does not stand, quoted for a shell, for a slot that reads
/// and for a damaged one. A shell that runs it keeps every file, also where the command runs
/// again. Breaks: a fixed name, a path with no quotes, and a move that replaces.
#[test]
fn a_printed_move_replaces_nothing() {
    let (octets, _) = key("example.com");
    let (other, _) = key("example.com");
    let zones = [(id("z1"), name("example.com"))];
    let files = Files {
        root: Arc::new(tempfile::Builder::new().prefix("a b'c").tempdir().unwrap()),
        ..Files::new()
    };
    let root = files.root.path();
    let staged = root.join("staged");
    std::fs::write(&staged, &octets).unwrap();
    let slot = slot_of(root, &id("z1"));
    let zone = zone_at("z1", "example.com.", 7);
    let mut kept = Vec::new();
    for round in 1..4 {
        for (at, held) in [(other.clone(), false), (b"junk".to_vec(), true)] {
            files.put(&id("z1"), &at);
            let archive = vec![(id("z1"), StagedKey::At(staged.clone()))];
            let plan = files.plan(&zones, archive, false).unwrap();
            let apex = apex_key(&name("example.com"));
            let said = match held {
                true => plan.steps(&apex, &facts(&zone, None, None, false), root),
                false => plan.lines(root).join("\n"),
            };
            let from = said.find("`mv -n ").unwrap() + 1;
            let command = &said[from..from + said[from..].find('`').unwrap()];
            kept.push(at);
            for _ in 0..2 {
                std::process::Command::new("sh")
                    .args(["-c", command])
                    .stderr(std::process::Stdio::null())
                    .status()
                    .unwrap();
            }
            assert!(!slot.exists(), "{round}: {command}");
            let mut asides: Vec<Vec<u8>> = std::fs::read_dir(slot.parent().unwrap())
                .unwrap()
                .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
                .collect();
            asides.sort();
            kept.sort();
            assert_eq!(asides, kept, "{round}: {command}");
        }
    }
}

/// The lines of a slot name its path, and say how a person takes the key of the archive where
/// another file has the slot. No octet of a key is in them.
#[test]
fn the_lines_say_what_stays_and_what_comes() {
    let (octets, _) = key("example.com");
    let (other, _) = key("example.com");
    let zones = [(id("z1"), name("example.com"))];
    let files = Files::new();
    let root = files.root.path().to_owned();
    let staged = root.join("staged");
    std::fs::write(&staged, &octets).unwrap();
    let archive = || vec![(id("z1"), StagedKey::At(staged.clone()))];
    let path = slot_of(&root, &id("z1"));
    let path = path.display();
    let lines = |archive, unfinished| {
        let plan = files.plan(&zones, archive, unfinished).unwrap();
        plan.lines(&root).join("\n")
    };
    assert_eq!(
        lines(archive(), false),
        format!(
            "{path} comes from the archive, with signing keys of {}",
            name("example.com")
        )
    );
    files.put(&id("z1"), &other);
    let said = lines(archive(), true);
    assert!(said.contains(&format!("{path} stays")), "{said}");
    assert!(
        said.contains(&format!("run `mv -n -- {path} {path}.aside`")),
        "{said}"
    );
    assert!(said.contains("not known to be of this node"), "{said}");
    files.put(&id("z1"), b"junk");
    assert!(lines(Vec::new(), false).contains("it is damaged"));
    assert!(lines(vec![(id("z1"), StagedKey::Sealed)], false).contains("no passphrase"));
    assert!(lines(vec![(id("z1"), StagedKey::TooLong)], false).contains("longer than"));
    let text = String::from_utf8(octets).unwrap();
    let private = text
        .lines()
        .find_map(|line| line.strip_prefix("private = "))
        .unwrap()
        .trim_matches('"')
        .to_owned();
    std::fs::remove_file(slot_of(&root, &id("z1"))).unwrap();
    for said in [said, lines(archive(), false)] {
        assert!(!said.contains(&private));
    }
}

/// The place of each command in the steps of a hold, or `None` where they do not name it.
fn order(steps: &str, commands: &[&str]) -> Vec<Option<usize>> {
    commands.iter().map(|command| steps.find(command)).collect()
}

fn assert_in_order(steps: &str, commands: &[&str]) {
    let found = order(steps, commands);
    assert!(found.iter().all(Option::is_some), "{commands:?}: {steps}");
    assert!(found.is_sorted(), "{commands:?}: {steps}");
}

const STOPPED: &str = "with the server stopped";
const START: &str = "start the server";
const SERVE: &str = "`tadoru zone signing override example.com --serve`";
const LEAVE: &str = "`tadoru zone signing override example.com --leave`";
/// Up to its serial.
const RAISE: &str = "`tadoru zone witness raise example.com ";
const RESET: &str = "`tadoru zone witness reset example.com`";
const THAW: &str = "`tadoru zone thaw home-1`";
const BUMP: &str = "`tadoru zone thaw --serial-bump home-1`";
const ASIDE: &str = "`mv -n -- /s/updates.jnl /s/updates.jnl.aside`";
const REMAKE: &str = "`tadoru zone journal remake home-1`";
const IMPORT: &str = "`tadoru zone signing import <zone> --key-file <file>`";
const NEW_KEY: &str = "`tadoru zone signing on <zone> --new-key`";
const OLD_DS: &str = "delete the DS record of the zone at the parent zone";
const NEW_DS: &str = "after that add its DS record at the parent zone";
const MOVE: &str = "`mv -n -- /s/keys.toml /s/keys.toml.aside`";
const AGAIN: &str = "run this restore again";

/// The commands of `steps`, each in the order of the text, with the words that say when the server
/// stops and starts.
fn commands(steps: &str) -> Vec<&'static str> {
    let all = [
        STOPPED, START, SERVE, LEAVE, RAISE, RESET, THAW, BUMP, ASIDE, REMAKE, IMPORT, NEW_KEY,
        OLD_DS, NEW_DS, MOVE, AGAIN,
    ];
    let mut found: Vec<(usize, &str)> = all
        .into_iter()
        .flat_map(|command| {
            steps
                .match_indices(command)
                .map(move |(at, _)| (at, command))
        })
        .collect();
    found.sort_unstable();
    found.into_iter().map(|(_, command)| command).collect()
}

fn blocked(archived: Archived) -> HeldSlot {
    HeldSlot::Blocked {
        path: PathBuf::from("/s/keys.toml"),
        aside: PathBuf::from("/s/keys.toml.aside"),
        archived,
    }
}

/// Every slot, zone and row of the witness: each command of the steps in full and in its order. The
/// table beside it is written out from the rule: a file goes out of the way, a run again or the row
/// of the witness, the thaw of a frozen zone, a key, and then the start before `--serve`. The DS record of
/// an old key goes before the new key is made, and the one of the new key comes last. The way out with no key has the row,
/// the start and the thaw of its own, and stands beside each of the others but a run again. A
/// damaged journal is moved away before the row, and needs no thaw then. Breaks: a thaw of such a
/// zone, a step that points at another one, no start before `--serve`, a row of the witness that
/// the steps pass over, and no `--leave` beside a key that reads.
#[test]
fn the_steps_of_each_hold_are_whole_and_in_order() {
    let fenced = |highest| HeldRow::Fenced {
        lowest: Serial::new(8),
        highest: Serial::new(highest),
    };
    let missing = HeldRow::Missing {
        wrote: [Some(Serial::new(5)), None],
    };
    let rows = [
        (HeldRow::Serves, &[][..], None),
        (fenced(9), &[STOPPED, RAISE, RESET], Some("9")),
        (
            fenced(1 << 30),
            &[STOPPED, RAISE, RESET],
            Some("10007 --max-expire <seconds>"),
        ),
        (missing, &[STOPPED, RAISE], Some("<serial>")),
        (HeldRow::Ended, &[STOPPED, RESET], None),
    ];
    let slots = [
        (HeldSlot::Reads, &[][..], true, false),
        (
            HeldSlot::Empty {
                archived: Archived::No,
            },
            &[],
            true,
            true,
        ),
        (
            HeldSlot::Empty {
                archived: Archived::Yes,
            },
            &[AGAIN],
            false,
            true,
        ),
        (
            HeldSlot::Empty {
                archived: Archived::ByLaterBuild,
            },
            &[AGAIN],
            true,
            true,
        ),
        (blocked(Archived::No), &[MOVE], true, true),
        (blocked(Archived::Yes), &[MOVE, AGAIN], false, true),
        (blocked(Archived::ByLaterBuild), &[MOVE, AGAIN], true, true),
    ];
    for (row, witness, serial) in rows {
        let row = (row, serial.is_some_and(|serial| serial.contains("expire")));
        for (slot, first, serves, has_no_key) in &slots {
            let steps = hold_steps("example.com", &HeldZone::Gone, slot, row);
            assert_eq!(commands(&steps), [LEAVE], "{steps}");
            let frozen = |bump| HeldZone::Frozen {
                zone: id("home-1"),
                bump,
            };
            let damaged = HeldZone::Damaged {
                zone: id("home-1"),
                journal: PathBuf::from("/s/updates.jnl"),
                aside: PathBuf::from("/s/updates.jnl.aside"),
            };
            for (zone, repair, thaw) in [
                (HeldZone::There, &[][..], None),
                (frozen(false), &[], Some(THAW)),
                (frozen(true), &[], Some(BUMP)),
                (damaged, &[STOPPED, ASIDE, REMAKE], None),
            ] {
                let steps = hold_steps("example.com", &zone, slot, row);
                let mut wanted = first.to_vec();
                if *serves {
                    wanted.extend(repair.iter().chain(witness));
                    if *has_no_key {
                        wanted.extend(thaw.iter().flat_map(|thaw| [START, thaw]));
                        wanted.extend([STOPPED, IMPORT, OLD_DS, STOPPED, NEW_KEY]);
                    }
                    wanted.extend([START, SERVE]);
                    wanted.extend(has_no_key.then_some(NEW_DS));
                }
                if zone != HeldZone::There || *serves {
                    wanted.extend(repair.iter().chain(witness).chain(&[START]));
                    wanted.extend(thaw);
                    wanted.push(LEAVE);
                }
                assert_eq!(commands(&steps), wanted, "{steps}");
                assert_eq!(
                    steps.contains("Or, to end its signing, "),
                    wanted.contains(&LEAVE)
                );
                let raise = serial.map(|serial| format!("{RAISE}{serial}`"));
                let raises = raise.map_or(0, |raise| steps.matches(&raise).count());
                let each = wanted.iter().filter(|command| **command == RAISE);
                assert_eq!(raises, each.count(), "{steps}");
            }
        }
    }
}

/// The row of a hold comes from the witness in the order of its stops. A fenced row that no raise can
/// pass is reset: the last serial that a raise takes still needs one after it. The head of a frozen
/// journal is of the source, so it bounds nothing. Breaks: a range that leaves out its end, a fence
/// before the mark of a spent history, whose reset ends the fence too, and a range from the head.
#[test]
fn the_row_of_a_hold_is_the_stop_of_the_witness() {
    const LAST: u32 = (1 << 31) - 1;
    let zone = zone_at("z1", "example.com.", 7);
    let row = |state, serials| Some(row_of(&zone, state, serials));
    let says = |head, row, lost| facts(&zone, head, row, lost).judged(Path::new("/s")).1;
    let fenced = |lowest, highest| HeldRow::Fenced {
        lowest: Serial::new(lowest),
        highest: Serial::new(highest),
    };
    for lost in [false, true] {
        for state in [WitnessState::Fenced, WitnessState::Served] {
            let mut spent = row_of(&zone, state, (1, 7));
            spent.spent_at = Some(UnixSeconds::new(9));
            assert_eq!(says(None, Some(spent), lost), HeldRow::Ended);
        }
        let served = row(WitnessState::Served, (1, LAST));
        assert_eq!(says(None, served, lost), HeldRow::Serves);
        for (serial, head, wanted) in [
            (7, None, fenced(8, LAST)),
            (LAST - 1, None, fenced(LAST, LAST)),
            (LAST, None, HeldRow::Ended),
            (LAST - 1, Some(0), fenced(LAST, LAST)),
            (7, Some(20), fenced(8, LAST)),
        ] {
            let row = row(WitnessState::Fenced, (1, serial));
            assert_eq!(says(head, row, lost), wanted, "{serial} {head:?}");
        }
    }
    let missing = HeldRow::Missing {
        wrote: [None, None],
    };
    assert_eq!(says(None, None, true), missing);
    assert_eq!(says(None, None, false), HeldRow::Serves);
    let past = state::PastBoundRow {
        apex: apex_key(zone.apex()),
        first: Serial::new(1),
        serial: Serial::new(LAST + 1),
    };
    let rows = WitnessRows {
        past_bound: vec![past],
        ..WitnessRows::default()
    };
    let held = HeldFacts::published(&rows, false, &apex_key(zone.apex()));
    assert_eq!(
        held.judged(Path::new("/s")),
        (HeldZone::Gone, HeldRow::Ended)
    );
}

/// The thaw of a frozen zone names the zone by its id, and moves the serial where the thaw itself
/// needs it: after a raise, for a row ahead of the zone or with other records, and for files behind
/// the head. A row past its bound is reset at its serial, which the zone can be behind. Breaks: the
/// apex in the place of the id, no bump after a raise, and none after the reset of such a row.
#[test]
fn the_thaw_of_a_held_zone_bumps_where_the_witness_needs_it() {
    let files = Files::new();
    let plan = files.plan(&[], Vec::new(), false).unwrap();
    let zone = zone_at("home-1", "example.com.", 7);
    let served = |serial| Some(row_of(&zone, WitnessState::Served, (1, serial)));
    let fenced = Some(row_of(&zone, WitnessState::Fenced, (1, 7)));
    let mut other = served(7);
    other.as_mut().unwrap().digest = Some([0; 32]);
    let mut spent = served(7);
    spent.as_mut().unwrap().spent_at = Some(UnixSeconds::new(9));
    for (case, head, row, lost, wanted) in [
        ("as at the freeze", 7, served(7), false, THAW),
        ("ahead of the head and the row", 6, served(5), false, THAW),
        ("a reset keeps the row", 7, spent, false, THAW),
        ("fenced", 7, fenced, false, BUMP),
        ("no row after a loss", 7, None, true, BUMP),
        ("the row is ahead", 7, served(8), false, BUMP),
        ("other records", 7, other, false, BUMP),
        ("behind the head", 8, served(5), false, BUMP),
        ("no row says what the freeze served", 7, None, false, BUMP),
    ] {
        let facts = facts(&zone, Some(head), row, lost);
        let steps = plan.steps(&apex_key(zone.apex()), &facts, files.root.path());
        assert!(steps.contains(wanted), "{case}: {steps}");
    }
    let past = state::PastBoundRow {
        apex: apex_key(zone.apex()),
        first: Serial::new(8).minus(1 << 31),
        serial: Serial::new(8),
    };
    let rows = WitnessRows {
        past_bound: vec![past],
        ..WitnessRows::default()
    };
    let mut held = HeldFacts::published(&rows, false, &apex_key(zone.apex()));
    held.zone = Some((&zone, Some(FrozenJournal::Whole(freeze_at(6)))));
    let steps = plan.steps(&apex_key(zone.apex()), &held, files.root.path());
    assert!(steps.contains(BUMP), "past the bound: {steps}");
}

/// A path that no line shows as it is gets no command: a shell would act on the path that the line
/// shows. The words name the slot. Breaks: the path with its octets replaced, in either text.
#[test]
fn a_path_that_no_line_can_show_gets_words() {
    use std::os::unix::ffi::OsStringExt as _;
    let (octets, _) = key("example.com");
    let (other, _) = key("example.com");
    let zones = [(id("home-1"), name("example.com"))];
    let zone = zone_at("home-1", "example.com.", 7);
    let words = "in the directory secrets/dnssec/home-1 of the state root, give keys.toml another \
                 name";
    for odd in [&b"a\xffb"[..], b"a\nb", b"a\x1bb"] {
        let files = Files::new();
        // A file system can refuse the name, so only the text of the path is odd.
        let root = Path::new("/s").join(std::ffi::OsString::from_vec(odd.to_vec()));
        let staged = files.root.path().join("staged");
        std::fs::write(&staged, &octets).unwrap();
        for at in [&other[..], b"junk"] {
            files.put(&id("home-1"), at);
            let archive = vec![(id("home-1"), StagedKey::At(staged.clone()))];
            let plan = files.plan(&zones, archive, false).unwrap();
            let steps = plan.steps(
                &apex_key(zone.apex()),
                &facts(&zone, None, None, false),
                &root,
            );
            let blocked = at == b"junk";
            for (said, moves) in [(plan.lines(&root).join("\n"), true), (steps, blocked)] {
                assert!(!said.contains("mv -n"), "{said}");
                assert_eq!(said.contains(words), moves, "{said}");
            }
        }
    }
}

/// Each command that this file prints comes from [`PrintedCommand`], which the table of the command
/// line knows whole. Break: a command in the text of a step.
#[test]
fn no_text_of_a_step_writes_a_command_by_itself() {
    let source = include_str!("restore_keys.rs");
    for start in ["`tadoru", "`mv", "`rm", "`systemctl"] {
        assert!(!source.contains(start), "{start}");
    }
}

/// The plan gives the table what stands at the slot after the restore. Break: the steps by the
/// word.
#[test]
fn the_steps_of_a_plan_come_from_the_slot() {
    let (octets, _) = key("example.com");
    let (foreign, _) = key("example.net");
    let zones = [(id("z1"), name("example.com"))];
    let apex = apex_key(&name("example.com"));
    let files = Files::new();
    let root = files.root.path().to_owned();
    let staged = root.join("staged");
    std::fs::write(&staged, &octets).unwrap();
    let zone = zone_at("z1", "example.com.", 7);
    let steps = |archive| {
        let plan = files.plan(&zones, archive, false).unwrap();
        plan.steps(&apex, &facts(&zone, None, None, false), &root)
    };
    let at = || vec![(id("z1"), StagedKey::At(staged.clone()))];
    assert!(steps(Vec::new()).contains("signing import"));
    assert!(steps(vec![(id("z1"), StagedKey::Sealed)]).contains("run this restore again"));
    assert!(!steps(at()).contains("signing import"));
    files.put(&id("z1"), &foreign);
    let blocked = steps(at());
    assert!(blocked.contains("`mv -n -- ") && blocked.contains("run this restore again"));
    assert!(steps(Vec::new()).contains("signing import"));
    files.put(&id("z1"), &octets);
    assert!(!steps(Vec::new()).contains("signing import"));
}

/// A backup asks this of the octets that it seals. Break: take each file of the right name.
#[test]
fn only_a_whole_key_file_of_the_zone_reads() {
    let (octets, _) = key("example.com");
    let apex = name("example.com");
    assert_eq!(key_file_reads(&apex, &octets), Ok(()));
    assert!(key_file_reads(&apex, &octets[..octets.len() - 1]).is_err());
    assert_eq!(
        key_file_reads(&name("example.net"), &octets),
        Err(KeyFileError::OtherApex)
    );
}
