use std::sync::Arc;

use settings::live::Live;
use state::HoldWord;

use super::*;
use crate::command::Payload;
use crate::command::journal::updates::tests::generation;
use crate::command::signing::guard::tests::{
    adopted, hold, id as zone, name, serve_signed, sign_live_for,
};
use crate::command::signing::lost::tests::lose;
use crate::command::signing::start::tests::Fixture;
use crate::command::tests::{ZONE_META, replace, roots_of};
use crate::command::witness::restore_keys::tests::{Files, key};
use crate::command::witness::tests::{NOW, started, state_root};
use zone::PolicyAlgorithm;
use zone::signed_file::Denial;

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
    manager
        .zones()
        .signing()
        .shown(&zone(), GATE, None)
        .unwrap()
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
    assert_eq!(
        ready.ds,
        [(
            own.ds(&name(APEX)).unwrap(),
            DsState::Wait(DsWait::NotServed)
        )]
    );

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
    assert_eq!(waits.state.stop(), Some(SigningStop::WaitsForSignature));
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
    let refused = stopped().zones().signing().shown(&other, GATE, None);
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
    assert_eq!(served.state.stop(), Some(SigningStop::SignedBefore));
    assert_eq!((served.hold, served.warnings), (None, vec![]));
}

/// Each reason that a rule of the signing writes gives its own code, and one of another rule gives
/// `Other`, also where it names a word of these in its middle. Breaks: a word is compared with the
/// whole reason; a word is looked for anywhere.
#[test]
fn each_stop_has_its_code() {
    let of = |reason: &str| ShownState::Stopped(reason.to_owned()).stop().unwrap();
    for (word, stop) in [
        (STOP_HELD, SigningStop::Held),
        (STOP_UNSIGNED, SigningStop::SignedBefore),
        (STOP_LOST, SigningStop::Lost),
        (STOP_OWED, SigningStop::Owed),
        (STOP_FILES, SigningStop::Files),
    ] {
        assert_eq!(
            of(&format!("{word}: secrets/dnssec/a/keys.toml: why")),
            stop
        );
        assert_eq!(
            of(&format!("a disk fault: {word}: why")),
            SigningStop::Other
        );
    }
    assert_eq!(of(NOT_SERVED), SigningStop::NotServed);
    for state in [
        ShownState::NotSigned,
        ShownState::KeyReady,
        ShownState::Signed,
        ShownState::Held,
    ] {
        assert_eq!(state.stop(), None);
    }
}

/// The answer waits while a writer holds the lock of the applier, so no change of keys is between
/// its two renames. After the close of the manager there is no answer. Break: the read takes no lock.
#[test]
fn a_read_waits_for_the_writer() {
    let dir = adopted(ZONE_META, &[]);
    let (manager, _live) = running(&dir, &Files::new());
    let held = crate::command::hold_applier_for_tests(&manager).unwrap();
    let (sends, answers) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let manager = &manager;
        scope.spawn(move || sends.send(shown(manager).state).unwrap());
        let early = answers.recv_timeout(std::time::Duration::from_millis(200));
        drop(held);
        assert!(early.is_err(), "{early:?}");
        assert_eq!(answers.recv().unwrap(), ShownState::NotSigned);
    });
    manager.close();
    let closed = manager.zones().signing().shown(&zone(), GATE, None);
    assert!(matches!(closed, Err(ShowError::Stopping)), "{closed:?}");
}

/// A read that gets the lock after its time opens no key file, and one in its time does. Break: the
/// time is not asked behind the lock.
#[test]
fn a_read_past_its_time_opens_no_key_file() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    let dir = adopted(ZONE_META, &[]);
    let (manager, _live) = running(&dir, &Files::new());
    let opened = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&opened);
    let manager = crate::command::with_key_files(manager, move || {
        counted.fetch_add(1, Ordering::SeqCst);
        Err(KeyFileFault::Linked)
    });
    let read = |until| manager.zones().signing().shown(&zone(), GATE, Some(until));
    let held = crate::command::hold_applier_for_tests(&manager).unwrap();
    // The time is over before the lock is free, however late the worker comes. In all of that time but
    // a moment, the worker waits for the lock.
    let until = Instant::now() + Duration::from_secs(1);
    let (asks, asked) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let late = scope.spawn(move || {
            asks.send(()).unwrap();
            read(until)
        });
        asked.recv().unwrap();
        while Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(held);
        let late = late.join().unwrap();
        assert!(matches!(late, Err(ShowError::Late)), "{late:?}");
    });
    assert_eq!(opened.load(Ordering::SeqCst), 0);
    assert!(read(Instant::now() + Duration::from_secs(600)).is_ok());
    assert_eq!(opened.load(Ordering::SeqCst), 1);
}

/// A `zone.toml` that takes no update, so a generation can change the files of the zone.
const PLAIN: &str = "name = \"example.test\"\nkind = \"primary\"\n";

/// `example.test` with no records of its own, as the kind and the lines of `rest` say.
fn turned(rest: &str) -> Payload {
    Payload::Batch(vec![
        replace(
            "zones/example-test/zone.toml",
            &format!("name = \"{APEX}\"\n{rest}"),
        ),
        Payload::DeleteFile {
            path: "zones/example-test/records.zone".into(),
        },
    ])
}

/// A secondary with no copy yet and a catalog zone are not signed, and no key file of one is read. A stop
/// with a cause of the signing is shown with its code, also behind another stop, and the hold of the name
/// comes before both. A secondary gets that stop once its copy loads, so with no copy it has only the stop
/// for the missing copy. With the server stopped, nothing stops the zone. Breaks: a missing copy is a stop
/// of the signing; the kind hides each stop; only the first stop counts; the kind is not asked before the
/// key file; the kind comes before the hold.
#[test]
fn a_zone_that_is_never_signed_here_says_so() {
    let kinds = [
        "kind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n",
        "kind = \"catalog\"\n",
    ];
    for kind in kinds {
        let dir = adopted(PLAIN, &[]);
        let files = Files::new();
        let (manager, _live) = running(&dir, &files);
        generation(&manager, "turned", turned(kind), NOW + 20);
        drop(manager);
        files.put(&zone(), &key(APEX).0);
        for step in ["plain", "served", "held"] {
            match step {
                "served" => serve_signed(&dir, APEX),
                "held" => hold(&dir, APEX),
                _ => {}
            }
            let (server, _live) = running(&dir, &files);
            let stopped = with(ConfigManager::open(&roots_of(&dir)).unwrap(), &files);
            files.calls.lock().unwrap().clear();
            let (online, offline) = (shown(&server), shown(&stopped));
            let stop = online.state.stop();
            let is_stopped = step == "served" && kind.contains("catalog");
            let expected = is_stopped.then_some(SigningStop::SignedBefore);
            assert_eq!(stop, expected, "{kind} {step}: {online:?}");
            match step {
                "plain" => assert_eq!(online.state, ShownState::NotSigned, "{kind}"),
                "served" if !is_stopped => assert_eq!(online.state, ShownState::NotSigned),
                "held" => assert_eq!(online.state, ShownState::Held, "{kind}"),
                _ => {}
            }
            let is_held = step == "held";
            let state = match is_held {
                true => ShownState::Held,
                false => ShownState::NotSigned,
            };
            assert_eq!(offline.state, state, "{kind} {step}");
            for answer in [online, offline] {
                assert_eq!(answer.hold.is_some(), is_held, "{kind} {step}");
                assert_eq!((answer.keys.len(), answer.ds.len()), (0, 0), "{kind}");
                assert_eq!((answer.key_fault, answer.serials), (None, None), "{kind}");
            }
            let calls = files.calls.lock().unwrap().clone();
            assert!(
                calls.iter().all(|call| !call.starts_with("read")),
                "{calls:?}"
            );
        }
    }
    let stop = |kind, reason: &str| {
        let facts = Facts {
            apex: name(APEX),
            policy: None,
            kind,
            served: Some(Served {
                stopped: Some(reason.to_owned()),
                is_signed: false,
                serials: (Serial::new(1), Serial::new(1)),
                expire: 1,
            }),
        };
        state_of(&facts, false, false)
    };
    let before = format!("{STOP_UNSIGNED}: why");
    let both = crate::command::witness::with_witness_stop(zone::Zone::UNLOADED, &before);
    assert_eq!(stop(Kind::NeverSigned, &both), ShownState::Stopped(before));
    assert_eq!(
        stop(Kind::NeverSigned, zone::Zone::UNLOADED),
        ShownState::NotSigned
    );
}

/// A zone that a running server no longer holds is not there, though an older generation holds it. With
/// the server stopped, that generation still says its name. A stub zone is not there on either way. A zone
/// that is turned off keeps its answer. Break: a running server asks the older generations.
#[test]
fn a_deleted_zone_is_not_there_while_a_server_runs() {
    let ask = |manager: &ConfigManager| manager.zones().signing().shown(&zone(), GATE, None);
    let gone = |answer: Result<SigningShown, ShowError>| {
        assert!(
            matches!(answer, Err(ShowError::NoZone { .. })),
            "{answer:?}"
        );
    };
    let files = Files::new();
    let dir = adopted(PLAIN, &[]);
    let (manager, _live) = running(&dir, &files);
    let off = replace(
        "zones/example-test/zone.toml",
        &format!("enabled = false\n{PLAIN}"),
    );
    generation(&manager, "off", off, NOW + 20);
    assert_eq!(ask(&manager).unwrap().state, ShownState::NotSigned);
    let deleted = ["zone.toml", "records.zone"].map(|file| Payload::DeleteFile {
        path: format!("zones/example-test/{file}").into(),
    });
    generation(
        &manager,
        "deleted",
        Payload::Batch(deleted.into()),
        NOW + 30,
    );
    gone(ask(&manager));
    drop(manager);
    let stopped = with(ConfigManager::open(&roots_of(&dir)).unwrap(), &files);
    assert_eq!(ask(&stopped).unwrap().apex, name(APEX));

    let dir = adopted(PLAIN, &[]);
    let (manager, _live) = running(&dir, &files);
    let stub = turned("kind = \"stub\"\nprimaries = [\"192.0.2.53\"]\n");
    generation(&manager, "stub", stub, NOW + 20);
    gone(ask(&manager));
    drop(manager);
    gone(ask(&with(
        ConfigManager::open(&roots_of(&dir)).unwrap(),
        &files,
    )));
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

/// The longest EXPIRE is half of the days of a signature less one day, worked out in seconds.
/// Breaks: the limit of 30 days for each. The half in whole days, which gives 6 days for 15.
#[test]
fn an_expire_is_too_long_one_second_past_its_limit() {
    for (days, at_most) in [
        (14, 518_400),
        (15, 561_600),
        (30, 1_209_600),
        (90, 3_801_600),
    ] {
        assert_eq!(LongExpire::of(at_most, days), None, "{days}");
        let expire = at_most + 1;
        let long = LongExpire { expire, at_most };
        assert_eq!(LongExpire::of(expire, days), Some(long), "{days}");
    }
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
    let long_expire = || {
        let signing = manager.zones().signing();
        let looked = signing.renewals(&mut Default::default(), std::time::SystemTime::now());
        looked[0].long_expire
    };
    sign_live_for(&live, &zone(), 16);
    assert_eq!(shown(&manager).warnings, []);
    assert_eq!(long_expire(), None);
    sign_live_for(&live, &zone(), 15);
    let at_most = WEEK - 43_200;
    let too_long = SignWarning::ExpireTooLong {
        expire: WEEK,
        at_most,
    };
    assert_eq!(shown(&manager).warnings, [too_long]);
    let expire = WEEK;
    assert_eq!(long_expire(), Some(LongExpire { expire, at_most }));

    let place = files.next_of(&zone());
    for revision in 1..=25 {
        let name = format!("keys.retired-{revision}.toml");
        std::fs::write(place.with_file_name(name), "").unwrap();
    }
    let all = manager
        .zones()
        .signing()
        .shown(&zone(), Clock::Assumed, None)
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

/// The reason of the lost facts names the key file of any zone, and that of a file can have a path or a
/// count over every zone. So both have other words, whichever stop comes first. Every other reason stays.
/// Breaks: the words of a file go out as they are; only the first stop counts; a word is looked for anywhere.
#[test]
fn what_can_tell_of_another_zone_has_words_in_its_place() {
    use crate::command::witness::with_witness_stop;
    let lost = format!("{STOP_LOST}: why. secrets/dnssec/b/keys.toml does not say its apex");
    let held = format!("{STOP_HELD}: why");
    for reason in [
        lost.clone(),
        with_witness_stop("the journal does not read", &lost),
        with_witness_stop(&with_witness_stop(&held, &lost), "witness-bound: why"),
    ] {
        let words = SigningStop::in_place_of(&reason).unwrap();
        assert_eq!(SigningStop::of(words), SigningStop::Lost);
        assert!(!words.contains("secrets"), "{words}");
    }
    let files =
        format!("{STOP_FILES}: /srv/tadoru/generations: no space. All zones have 900 records");
    for reason in [files.clone(), with_witness_stop(&held, &files)] {
        let words = SigningStop::in_place_of(&reason).unwrap();
        assert_eq!(SigningStop::of(words), SigningStop::Files);
        assert!(!words.contains("/srv") && !words.contains("900"), "{words}");
    }
    let both = with_witness_stop(&files, &lost);
    let words = SigningStop::in_place_of(&both).unwrap();
    assert_eq!(SigningStop::of(words), SigningStop::Lost);
    for reason in [
        held.clone(),
        with_witness_stop("the journal does not read", &held),
        format!("a disk fault: {STOP_LOST}: why"),
    ] {
        assert_eq!(SigningStop::in_place_of(&reason), None, "{reason}");
    }
}

/// The read says what `[signing]` would sign with, also where it asks for no signature, with each
/// default filled in. A zone that asks for none has no end of a signing.
/// Breaks: a table that is off gives nothing. A default is another one. A zone with no signature
/// reads a wait.
#[test]
fn a_zone_says_what_it_would_sign_with() {
    let off = format!(
        "{ZONE_META}[signing]\nenabled = false\nalgorithm = \"ed25519\"\ndenial = \"nsec3\"\n\
         signature_days = 45\n"
    );
    let usual = (PolicyAlgorithm::EcdsaP256Sha256, Denial::Nsec, 30);
    let other = (PolicyAlgorithm::Ed25519, Denial::Nsec3, 45);
    for (meta, expected) in [(ZONE_META.to_owned(), usual), (off, other)] {
        let dir = adopted(&meta, &[]);
        let (manager, _live) = running(&dir, &Files::new());
        let read = shown(&manager);
        let declared = read.declared.unwrap();
        let said = (
            declared.algorithm(),
            declared.denial(),
            declared.signature_days(),
        );
        assert_eq!(said, expected);
        assert_eq!(read.stop_wait, None);
    }
}
