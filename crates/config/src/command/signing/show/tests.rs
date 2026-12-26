use std::sync::Arc;

use settings::live::Live;
use signer::KeyFileError;
use state::HoldWord;

use super::*;
use crate::command::signing::guard::tests::{
    adopted, hold, id as zone, name, serve_signed, sign_live_for,
};
use crate::command::signing::lost::tests::lose;
use crate::command::signing::start::tests::Fixture;
use crate::command::tests::{ZONE_META, roots_of};
use crate::command::witness::restore_keys::tests::{Files, key};
use crate::command::witness::tests::{NOW, started, state_root};

const APEX: &str = "example.test";
const GATE: Clock = Clock::Synchronized;

fn with(manager: ConfigManager, files: &Files) -> ConfigManager {
    let files = files.clone();
    crate::command::with_key_files(manager, move || Ok(Box::new(files.clone())))
}

/// A running server of `dir` over `files`.
fn running(dir: &tempfile::TempDir, files: &Files) -> (ConfigManager, Arc<Live>) {
    let (manager, live, _witness, replayed) = started(dir, NOW + 10, |_| {});
    replayed.unwrap();
    (with(manager, files), live)
}

fn shown(manager: &ConfigManager) -> SigningShown {
    manager.zones().signing().shown(&zone(), GATE).unwrap()
}

/// Each file below `dir`, with its octets.
fn octets(dir: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut all = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        match path.is_dir() {
            true => all.extend(octets(&path)),
            false => all.push((path.clone(), std::fs::read(&path).unwrap())),
        }
    }
    all.sort();
    all
}

/// A zone with no policy: with no key it is not signed, and with one its key is ready. The DS is the
/// one that the key gives for the apex. A key file that does not read is said and hides nothing else.
/// Breaks: the state asks for no key; the DS of another name; a damaged key file ends the answer.
#[test]
fn a_zone_that_is_not_signed_shows_its_key() {
    let dir = adopted(ZONE_META, &[]);
    let files = Files::new();
    let (manager, _live) = running(&dir, &files);
    let bare = shown(&manager);
    assert_eq!(bare.state, ShownState::NotSigned);
    assert_eq!((bare.keys.len(), bare.ds.len()), (0, 0));
    assert_eq!((&bare.apex, bare.serials), (&name(APEX), None));

    let (file, _) = key(APEX);
    files.put(&zone(), &file);
    let ready = shown(&manager);
    assert_eq!(ready.state, ShownState::KeyReady);
    let read = KeyFile::read_from(&name(APEX), &mut file.as_slice()).unwrap();
    let own = read.keys()[0].key();
    assert_eq!(ready.keys[0].dnskey, *own.dnskey());
    assert_eq!(ready.ds, [(own.ds(&name(APEX)).unwrap(), DsState::Wait)]);

    files.put(&zone(), b"version = 1\nnot a key file\n");
    let damaged = shown(&manager);
    assert_eq!(damaged.state, ShownState::NotSigned);
    assert!(damaged.keys.is_empty() && damaged.ds.is_empty());
    assert!(matches!(
        damaged.key_fault,
        Some(KeyFileFault::Content(KeyFileError::NotTheForm))
    ));
}

/// A zone with a policy and no signed version waits, a name that is held says so before anything
/// else, and with the server stopped the generations say the name. A zone that nothing knows is
/// refused. Breaks: a policy alone is signed; the hold comes after the policy; a stopped server knows
/// no zone.
#[test]
fn a_zone_that_waits_or_is_held_says_so() {
    let dir = adopted(ZONE_META, &[]);
    let files = Files::new();
    files.put(&zone(), &key(APEX).0);
    let (manager, live) = running(&dir, &files);
    sign_live_for(&live, &zone(), 30);
    let waits = shown(&manager);
    let reason = zone::Zone::WAITS_FOR_SIGNATURE.to_owned();
    assert_eq!(waits.state, ShownState::Waits(reason));
    assert_eq!((waits.serials, waits.ds.len()), (None, 1));
    drop(manager);

    let stopped = || with(ConfigManager::open(&roots_of(&dir)).unwrap(), &files);
    assert_eq!(shown(&stopped()).state, ShownState::KeyReady);
    hold(&dir, APEX);
    for manager in [stopped(), running(&dir, &files).0] {
        let held = shown(&manager);
        assert_eq!(held.state, ShownState::Held);
        assert_eq!(held.hold.unwrap().word, HoldWord::None);
        assert_eq!(held.ds.len(), 1);
    }
    let other = ZoneId::new("no-such-zone").unwrap();
    let refused = stopped().zones().signing().shown(&other, GATE);
    assert!(matches!(refused, Err(ShowError::NoZone { .. })));
}

/// A list of the retired files that failed, and key files that do not open, hide nothing else: the
/// hold, the state and the keys that read are there. Break: the fault ends the answer.
#[test]
fn a_fault_of_the_key_files_hides_nothing_else() {
    let dir = adopted(ZONE_META, &[]);
    hold(&dir, APEX);
    let files = Files::new();
    files.put(&zone(), &key(APEX).0);
    let (manager, _live) = running(&dir, &files);
    *files.fault.lock().unwrap() = Some(("retired", KeyFileFault::Linked));
    let listed = shown(&manager);
    assert_eq!(listed.retired, Err(KeyFileFault::Linked));
    assert_eq!((listed.state, listed.ds.len()), (ShownState::Held, 1));
    assert!(listed.hold.is_some() && listed.key_fault.is_none());

    let manager = crate::command::with_key_files(manager, || Err(KeyFileFault::Linked));
    let closed = shown(&manager);
    assert_eq!(closed.retired, Err(KeyFileFault::Linked));
    assert_eq!(closed.key_fault, Some(KeyFileFault::Linked));
    assert_eq!(closed.state, ShownState::Held);
}

/// Where the facts of the signing are lost, or the store does not read, the answer says so, and `None`
/// for the hold says nothing. A zone with no policy that the server stops says why, and is not one that
/// is only not signed. Breaks: the loss is not asked; a store that does not read is one with no name;
/// the policy comes before the stop.
#[test]
fn an_answer_with_no_facts_says_so() {
    let files = Files::new();
    let stopped = |dir: &tempfile::TempDir| {
        let manager = with(ConfigManager::open(&roots_of(dir)).unwrap(), &files);
        shown(&manager)
    };
    let dir = adopted(ZONE_META, &[]);
    assert_eq!(stopped(&dir).warnings, []);
    lose(&dir);
    assert_eq!(stopped(&dir).warnings, [SignWarning::FactsUnknown]);

    let dir = adopted(ZONE_META, &[]);
    let store = rusqlite::Connection::open(state_root(&dir).join(state::STATE_FILE)).unwrap();
    store.execute("DROP TABLE signing_waits", []).unwrap();
    drop(store);
    assert_eq!(stopped(&dir).warnings, [SignWarning::FactsUnknown]);

    let dir = adopted(ZONE_META, &[]);
    serve_signed(&dir, APEX);
    let served = shown(&running(&dir, &files).0);
    assert!(
        matches!(&served.state, ShownState::Stopped(reason) if !reason.is_empty()),
        "{served:?}"
    );
    assert_eq!((served.hold, served.warnings), (None, vec![]));
}

/// A zone that serves a signed version shows the served serial beside the one of its source. The
/// call changes no file. Breaks: the two serials are one; the call writes.
#[test]
fn a_signed_zone_shows_both_serials_and_nothing_is_written() {
    let fixture = Fixture::new();
    fixture.prepare(3, fixture.frame.clone());
    let (manager, live) = fixture.start().unwrap();
    let files = Files::new();
    let manager = with(manager, &files);
    let zones = live.snapshot().zones.clone();
    let served = zones.iter().find(|one| *one.id() == zone()).unwrap();
    let serials = (served.served_soa().serial, served.soa().serial);
    assert_ne!(serials.0, serials.1);
    let before = octets(&state_root(&fixture.dir));
    let signed = shown(&manager);
    assert_eq!(signed.state, ShownState::Signed);
    assert_eq!(signed.serials, Some(serials));
    assert!(octets(&state_root(&fixture.dir)) == before);
}

/// Each warning is there only where it is true, at its bound and past it: signatures of 16 days allow
/// the EXPIRE of 7 days that the zone has, and those of 15 days do not. Breaks: `>=` for the EXPIRE;
/// the gate is not asked; the count of the retired files is that of the shown ones.
#[test]
fn each_warning_stands_at_its_bound() {
    const WEEK: u32 = 7 * 86_400;
    let dir = adopted(ZONE_META, &[]);
    let files = Files::new();
    files.put(&zone(), &key(APEX).0);
    let (manager, live) = running(&dir, &files);
    sign_live_for(&live, &zone(), 16);
    assert_eq!(shown(&manager).warnings, []);
    sign_live_for(&live, &zone(), 15);
    let at_most = WEEK - 43_200;
    let too_long = SignWarning::ExpireTooLong {
        expire: WEEK,
        at_most,
    };
    assert_eq!(shown(&manager).warnings, [too_long]);

    let place = files.next_of(&zone());
    for revision in 1..=25 {
        let name = format!("keys.retired-{revision}.toml");
        std::fs::write(place.with_file_name(name), "").unwrap();
    }
    let all = manager
        .zones()
        .signing()
        .shown(&zone(), Clock::Assumed)
        .unwrap();
    assert_eq!(
        all.warnings,
        [
            SignWarning::NoProofOfTime,
            too_long,
            SignWarning::RetiredKeys
        ]
    );
    let retired = all.retired.unwrap();
    assert_eq!((retired.names.len(), retired.total), (20, 25));
    assert_eq!(retired.names[0].as_str(), "keys.retired-25.toml");
}

/// A start deletes what a cut proof of the file system left, also for a zone that is not signed, and
/// before anything that can end it early. Break: the start does not ask, or asks only where the store
/// protects a name.
#[test]
fn a_start_deletes_the_files_of_a_cut_proof() {
    let dir = adopted(ZONE_META, &[]);
    let place = state_root(&dir).join("zones/example-test");
    std::fs::create_dir_all(&place).unwrap();
    let left = [1, 2].map(|n| place.join(format!(".signing.probe.{n}.tmp")));
    for path in &left {
        std::fs::write(path, "").unwrap();
    }
    running(&dir, &Files::new());
    assert!(left.iter().all(|path| !path.exists()));
}
