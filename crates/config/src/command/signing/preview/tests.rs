use std::cell::Cell;
use std::rc::Rc;

use settings::live::Live;
use tadoru_core::{Clock, CommandId};
use zone_store::signed_zones::Which;

use super::*;
use crate::command::journal::hooks::updates::NO_ROOM_FOR;
use crate::command::journal::updates::Head;
use crate::command::journal::updates::tests::{
    add, command, generation, generation_of_files, serving, update,
};
use crate::command::signing::guard::tests::{adopted, hold, id, name, serve_signed, signed_meta};
use crate::command::signing::lost::tests::lose;
use crate::command::signing::start::tests::Fixture;
use crate::command::tests::{ZONE_META, by_hand, replace, roots_of};
use crate::command::witness::restore_keys::tests::{Files, key, rsa_file};
use crate::command::witness::tests::sweeps::clock_with;
use crate::command::witness::tests::{NOW, offline, started, state_root};
use crate::command::witness::with_witness_stop;

const APEX: &str = "example.test";
const SERVE: OverrideWay = OverrideWay::Serve;
const LEAVE: OverrideWay = OverrideWay::Leave;
const DELETE: OverrideWay = OverrideWay::Delete;

fn with(manager: ConfigManager, files: &Files) -> ConfigManager {
    let files = files.clone();
    crate::command::with_key_files(manager, move || Ok(Box::new(files.clone())))
}

fn running(dir: &tempfile::TempDir, files: &Files) -> (ConfigManager, Arc<Live>) {
    let (server, live, _witness, replayed) = started(dir, NOW + 10, |_| {});
    replayed.unwrap();
    (with(server, files), live)
}

fn stopped(dir: &tempfile::TempDir, files: &Files) -> ConfigManager {
    with(ConfigManager::open(&roots_of(dir)).unwrap(), files)
}

/// Key files with one that fits [`APEX`], and its identity.
fn keyed() -> (Files, KeyFileId) {
    let files = Files::new();
    let (octets, identity) = key(APEX);
    files.put(&id(), &octets);
    (files, identity)
}

fn preview_at(manager: &ConfigManager, apex: &str) -> Result<Preview, OverrideError> {
    let signing = manager.zones().signing();
    signing.preview_override("a", &name(apex))
}

fn preview(manager: &ConfigManager) -> Preview {
    preview_at(manager, "EXAMPLE.test").unwrap()
}

fn way_of(preview: &Preview, way: OverrideWay) -> &OfferedWay {
    &preview.ways.iter().find(|(own, _)| *own == way).unwrap().1
}

/// What `preview` says of `way`: the words, or the reason that closes it.
fn says(preview: &Preview, way: OverrideWay) -> Result<&str, &str> {
    match way_of(preview, way) {
        OfferedWay::Open { words, .. } => Ok(words),
        OfferedWay::Closed { reason } => Err(reason),
    }
}

fn ask_of(preview: &Preview, way: OverrideWay) -> AskId {
    match way_of(preview, way) {
        OfferedWay::Open { ask, .. } => *ask,
        OfferedWay::Closed { reason } => panic!("{way:?}: {reason}"),
    }
}

fn take(
    manager: &ConfigManager,
    actor: &str,
    apex: &str,
    way: OverrideWay,
    ask: &AskId,
) -> Result<super::super::ask::Ask, OverrideError> {
    let applying = manager.hold_for(Purpose::Read).unwrap();
    let taken = applying.locked().take_kept(actor, &name(apex), way, ask)?;
    applying.locked().stands_again(&name(apex), &taken)?;
    Ok(taken)
}

fn change(dir: &tempfile::TempDir, sql: &str) {
    let file = state_root(dir).join(state::STATE_FILE);
    let store = rusqlite::Connection::open(file).unwrap();
    assert_eq!(store.execute(sql, []).unwrap(), 1, "{sql}");
}

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|octet| format!("{octet:02x}")).collect()
}

fn in_zones(dir: &tempfile::TempDir, place: &str) -> std::path::PathBuf {
    state_root(dir).join("zones").join(place)
}

fn journal(dir: &tempfile::TempDir) -> std::path::PathBuf {
    in_zones(dir, "example-test/updates.jnl")
}

/// Move `at` out of the state root, and give the place that it has then.
fn aside(dir: &tempfile::TempDir, at: &std::path::Path) -> std::path::PathBuf {
    let aside = dir.path().join("aside");
    std::fs::rename(at, &aside).unwrap();
    aside
}

/// Wait until the file system gives a later time than the last change of `at`. Its clock moves in steps,
/// of 10 ms on some kernels, and two changes in one step leave the same mark.
fn past_the_mark_of(dir: &std::path::Path, at: &std::path::Path) {
    use std::os::unix::fs::MetadataExt as _;
    let changed = |path: &std::path::Path| {
        let at = std::fs::symlink_metadata(path).unwrap();
        (at.ctime(), at.ctime_nsec())
    };
    let (mark, probe) = (changed(at), dir.join("clock"));
    let asked = Instant::now();
    loop {
        std::fs::write(&probe, "now").unwrap();
        if changed(&probe) > mark {
            return;
        }
        let waited = asked.elapsed();
        assert!(waited < Duration::from_secs(30), "the clock stands still");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn damage(dir: &tempfile::TempDir) {
    let mut octets = std::fs::read(journal(dir)).unwrap();
    let at = octets.len() - 40;
    octets[at] ^= 1;
    std::fs::write(journal(dir), octets).unwrap();
}

/// Give the last frame of the journal a kind that this build does not know, with a right checksum.
fn later_kind(dir: &tempfile::TempDir) {
    let mut octets = std::fs::read(journal(dir)).unwrap();
    let read = zone::journal::outline(&octets).unwrap();
    let length = usize::try_from(read.frames.last().unwrap().length).unwrap();
    let (from, to) = (octets.len() - length, octets.len() - 32);
    // The kind stands after the length and its check.
    octets[from + 8] = 200;
    let checksum = blake3::hash(&octets[from..to]);
    octets[to..].copy_from_slice(checksum.as_bytes());
    std::fs::write(journal(dir), octets).unwrap();
}

/// Damage the journal, and give its header to `change`.
fn damaged_with(dir: &tempfile::TempDir, change: impl FnOnce(&mut zone::journal::Header)) {
    damage(dir);
    let octets = std::fs::read(journal(dir)).unwrap();
    let mut header = zone::journal::outline(&octets).unwrap().header;
    change(&mut header);
    let mut other = Vec::new();
    header.write(&mut other);
    other.extend_from_slice(&octets[zone::journal::Header::OCTETS..]);
    std::fs::write(journal(dir), other).unwrap();
}

/// Put a whole journal with no transaction in the place, with the header of the one there, or with
/// the one of another zone.
fn empty_journal(dir: &tempfile::TempDir, zone: &str) {
    let octets = std::fs::read(journal(dir)).unwrap();
    let mut header = zone::journal::outline(&octets).unwrap().header;
    header.zone = ZoneId::new(zone).unwrap();
    let mut octets = Vec::new();
    header.write(&mut octets);
    std::fs::write(journal(dir), octets).unwrap();
}

/// Freeze the zone in its journal. No command does it to a signed zone yet.
fn freeze(dir: &tempfile::TempDir) {
    let mut octets = std::fs::read(journal(dir)).unwrap();
    let read = zone::journal::outline(&octets).unwrap();
    let last = read.frames.last().unwrap();
    let freeze = zone::journal::Transaction::freeze(
        last.sequence + 1,
        last.serial_after,
        last.time + 1,
        [3; 16],
    );
    freeze.write(&mut octets).unwrap();
    std::fs::write(journal(dir), octets).unwrap();
}

fn checkpoint(manager: &ConfigManager) {
    let by = (
        by_hand(),
        tadoru_core::rights::Authority::Socket,
        tadoru_core::Acting::server(),
    );
    let zones = manager.zones();
    zones
        .checkpoint(&id(), by, UnixSeconds::new(NOW + 1))
        .unwrap();
}

/// A cut `iot` that the files have and the journal takes away.
fn a_cut_that_goes(manager: &ConfigManager) {
    let mut cut = vec![0, 2, 0, 1, 0, 0, 1, 0x2c, 0, 15];
    cut.extend_from_slice(b"\x02ns\x05other\x04test\x00");
    let at = |name, rest: &[u8]| {
        let sent = command(name, update(rest, b"\x03iot"));
        let zones = manager.zones();
        zones
            .submit_update(sent, UnixSeconds::new(NOW + 1))
            .unwrap();
    };
    at("cut", &cut);
    checkpoint(manager);
    at("gone", &[0, 2, 0, 255, 0, 0, 0, 0, 0, 0]);
}

/// A forward that needs the cut, by a build that checked the files alone.
fn forward(dir: &tempfile::TempDir) {
    offline(dir, NOW + 3, |manager| {
        let text = "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n";
        generation_of_files(manager, "forward", replace("server.toml", text), NOW + 3);
    });
}

/// What a test does on the server before it stops, and on its files after it. Then what serve, leave
/// and delete say with a running server and with a stopped one, where `Ok` is open.
type Case = (
    &'static str,
    fn(&ConfigManager),
    fn(&tempfile::TempDir),
    [[Result<&'static str, &'static str>; 3]; 2],
);

const NEEDS_SERVER: Result<&str, &str> = Err("only a running server makes them");
const NEEDS_START: Result<&str, &str> = Err("Start the server first");
const OPEN_SERVE: Result<&str, &str> = Ok("did not sign with this key file last");
const OPEN_LEAVE: Result<&str, &str> = Ok("refuse the zone while the parent or a cache");
const NOT_DELETED: Result<&str, &str> = Err("whose records do not read");

/// The three ways of one held signed zone with a journal, with a running and with a stopped server.
/// Only the wait for new signatures and the end of the signing need the server. A zone that waits for its signature has no conflict with
/// a forward yet, and the change that signs it checks that.
/// Deletion is open only for a damaged journal of this zone, and for one that is not in its directory
/// while the ledger knows changes of it.
/// Breaks: a conflict counts as damaged; the place is not looked at; a directory that is gone, a whole
/// file, one of another zone, one of another ID, one of a later build or one with no header is damage;
/// a doubt closes nothing; a freeze
/// is not asked; the published zone is judged in place of the source; a stopped server serves with no
/// version; the reason of the damage is not in the words.
#[test]
fn the_records_decide_the_ways_with_and_with_no_server() {
    let doubt = |why| [[Err(why); 3]; 2];
    let damaged = |why| {
        let closed = Err("--delete-zone");
        [[closed, closed, Ok(why)], [closed, closed, NEEDS_START]]
    };
    let whole = [OPEN_SERVE, OPEN_LEAVE, NOT_DELETED];
    let cases: [Case; 15] = [
        (
            "readable",
            |_| {},
            |_| {},
            [whole, [NEEDS_SERVER, NEEDS_START, NOT_DELETED]],
        ),
        (
            "frozen",
            |_| {},
            freeze,
            [
                [
                    OPEN_SERVE,
                    Err("tadoru zone thaw example-test"),
                    NOT_DELETED,
                ],
                [
                    NEEDS_SERVER,
                    Err("tadoru zone thaw example-test"),
                    NOT_DELETED,
                ],
            ],
        ),
        (
            "a link",
            |_| {},
            |dir| {
                let at = journal(dir);
                std::os::unix::fs::symlink(aside(dir, &at), &at).unwrap();
            },
            doubt("Put the journal file itself in that place"),
        ),
        (
            "gone",
            checkpoint,
            |dir| std::fs::remove_file(journal(dir)).unwrap(),
            doubt("the journal of zone example-test is gone"),
        ),
        (
            "no directory of the zones",
            |_| {},
            |dir| drop(aside(dir, &in_zones(dir, ""))),
            doubt("state/zones is not there"),
        ),
        (
            "no directory of the zone",
            |_| {},
            |dir| drop(aside(dir, &in_zones(dir, "example-test"))),
            doubt("state/zones/example-test is not there"),
        ),
        (
            "the journal of another zone",
            |_| {},
            |dir| empty_journal(dir, "other-test"),
            doubt("belongs to zone other-test, not to example-test. The file is not proven"),
        ),
        (
            "an older journal",
            |_| {},
            |dir| empty_journal(dir, "example-test"),
            doubt("which is known. The file is not proven"),
        ),
        (
            "no header",
            |_| {},
            |dir| std::fs::write(journal(dir), [0; 200]).unwrap(),
            doubt("The file is not proven to be a damaged journal of this zone"),
        ),
        (
            "a damaged journal of another zone",
            |_| {},
            |dir| {
                damaged_with(dir, |header| {
                    header.zone = ZoneId::new("other-test").unwrap()
                })
            },
            doubt("The file is not proven to be a damaged journal of this zone"),
        ),
        (
            "a damaged journal from before",
            |_| {},
            |dir| {
                damaged_with(dir, |header| {
                    header.id = zone::journal::JournalId::new([9; 16])
                })
            },
            doubt("The file is not proven to be a damaged journal of this zone"),
        ),
        (
            "a frame of a later build",
            |_| {},
            later_kind,
            doubt("Start the build that wrote it"),
        ),
        ("damaged", |_| {}, damage, damaged("damaged")),
        (
            "lost",
            |_| {},
            |dir| std::fs::remove_file(journal(dir)).unwrap(),
            damaged("the journal is lost"),
        ),
        (
            "a conflict",
            a_cut_that_goes,
            forward,
            [whole, [NEEDS_SERVER, NEEDS_START, NOT_DELETED]],
        ),
    ];
    for (case, leave, after, expected) in cases {
        let (fixture, ()) = Fixture::left_by(leave);
        let dir = &fixture.dir;
        after(dir);
        hold(dir, APEX);
        let (files, identity) = keyed();
        let (server, _live) = running(dir, &files);
        for (manager, runs) in [(server, true), (stopped(dir, &files), false)] {
            let shown = preview(&manager);
            for (way, expected) in WAYS.into_iter().zip(expected[usize::from(!runs)]) {
                let said = says(&shown, way);
                let fits = match (said, expected) {
                    (Ok(said), Ok(words)) | (Err(said), Err(words)) => said.contains(words),
                    _ => false,
                };
                assert!(fits, "{case}, runs {runs}, {way:?}: {said:?}");
            }
            let lines = shown.lines.join("\n");
            assert_eq!(lines.contains("The server is stopped"), !runs, "{lines}");
            assert!(lines.contains(" IN DS "), "{lines}");
            assert!(!lines.contains(&hex(identity.octets())));
            if let Ok(words) = says(&shown, DELETE) {
                let restore = words.find("restore the file from there first").unwrap();
                let again = words.find("and ask again").unwrap();
                assert!(restore < again && again < words.find("This way deletes").unwrap());
                assert!(!words.contains("no record is lost"), "{words}");
                let stays = "no longer uses the changes in its journal. If the file of the journal is there, it stays";
                assert!(words.contains(stays), "{words}");
                assert!(
                    words.contains("not known if the zone was frozen"),
                    "{words}"
                );
                assert!(words.contains("zones/example-test/"));
                let line = shown.lines.iter().find(|line| line.contains("do not read"));
                assert!(
                    line.is_some_and(|line| line.contains("journal")),
                    "{line:?}"
                );
            }
        }
    }
}

/// A stop of another cause closes the ways after which a signed zone serves, with its reason, and it is
/// no damage. Breaks: the stop closes nothing. It opens the deletion.
#[test]
fn another_stop_closes_each_way_that_serves() {
    let fixture = Fixture::new();
    hold(&fixture.dir, APEX);
    let (files, _) = keyed();
    let (server, live) = running(&fixture.dir, &files);
    assert!(says(&preview(&server), SERVE).is_ok());
    let zones = live.snapshot().zones.clone();
    let held = zones.iter().find(|zone| *zone.id() == id()).unwrap();
    let stop = with_witness_stop("a check, for a test", held.explicit_stop().unwrap());
    let set = zones.with_stopped(&[(id(), Arc::from(stop))]);
    live.publish_zones(Arc::new(set), |_| {});
    let shown = preview(&server);
    for way in [SERVE, LEAVE] {
        let why = says(&shown, way).unwrap_err();
        assert!(
            why.contains("another cause stops the zone: a check, for a test"),
            "{why}"
        );
    }
    assert!(says(&shown, DELETE).is_err_and(|why| why.contains("--leave")));
}

/// The end of the hold of a zone with no `[signing]` does not need the zone to serve, so no damage and
/// no conflict closes it. Break: the stop of another cause is asked for it.
#[test]
fn an_unsigned_zone_can_leave_whatever_stops_it() {
    let (files, _) = keyed();
    type Stopped = (fn(&ConfigManager), fn(&tempfile::TempDir));
    let cases: [Stopped; 2] = [(|_| {}, damage), (a_cut_that_goes, forward)];
    for (leave, after) in cases {
        let (dir, manager, _live) = serving();
        drop(manager);
        let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        let sent = command("u1", add("a", 1));
        let zones = manager.zones();
        zones
            .submit_update(sent, UnixSeconds::new(NOW + 1))
            .unwrap();
        leave(&manager);
        drop(manager);
        after(&dir);
        hold(&dir, APEX);
        let (server, _live) = running(&dir, &files);
        let stops = preview(&server).lines.join("\n");
        assert!(stops.contains("Another cause stops it"), "{stops}");
        for manager in [server, stopped(&dir, &files)] {
            let shown = preview(&manager);
            assert!(says(&shown, LEAVE).is_ok(), "{shown:?}");
            assert!(says(&shown, SERVE).is_err_and(|why| why.contains("[signing]")));
            assert!(says(&shown, DELETE).is_err_and(|why| why.contains("--leave")));
        }
    }
}

/// A read that fails gives an error with its reason, and no way: of the journal, and of the file that
/// names the zone. The second read of a damaged journal does the same. Break: a failed read is damage
/// or doubt.
#[test]
fn a_read_that_fails_offers_nothing() {
    let fixture = Fixture::new();
    hold(&fixture.dir, APEX);
    let (files, _) = keyed();
    let (server, _live) = running(&fixture.dir, &files);
    for manager in [server, stopped(&fixture.dir, &files)] {
        NO_ROOM_FOR.set(Some("example-test/updates.jnl".into()));
        let failed = preview_at(&manager, APEX);
        NO_ROOM_FOR.set(None);
        match failed {
            Err(OverrideError::Unknown(why)) => assert!(why.contains("memory"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert!(preview_at(&manager, APEX).is_ok());

        let revision = manager.generations.current().unwrap().unwrap();
        let meta = manager.generations.directory(revision);
        let meta = meta.join("zones/example-test/zone.toml");
        let kept = meta.with_extension("kept");
        std::fs::rename(&meta, &kept).unwrap();
        let failed = preview_at(&manager, APEX);
        std::fs::rename(&kept, &meta).unwrap();
        match failed {
            Err(OverrideError::Unknown(why)) => assert!(why.contains("zone.toml"), "{why}"),
            other => panic!("{other:?}"),
        }
    }
    damage(&fixture.dir);
    let (server, _live) = running(&fixture.dir, &files);
    for (manager, runs) in [(server, true), (stopped(&fixture.dir, &files), false)] {
        hooks::NO_PROOF.set(true);
        let failed = preview_at(&manager, APEX);
        hooks::NO_PROOF.set(false);
        match failed {
            Err(OverrideError::Unknown(why)) => assert!(why.contains("memory"), "{why}"),
            other => panic!("{other:?}"),
        }
        let shown = preview(&manager);
        match says(&shown, DELETE) {
            Ok(_) => assert!(runs),
            Err(why) => assert!(!runs && why.contains("Start the server first"), "{why}"),
        }
    }
}

/// The zone comes from the configuration: one that is turned off is found by its apex, and a held name
/// with no zone has none. Breaks: the published set gives the zone; a zone that is off is none.
#[test]
fn a_zone_that_is_off_is_not_a_missing_zone() {
    let _open = settings::open_signing_for_tests();
    let dir = adopted(&format!("enabled = false\n{}", signed_meta()), &[]);
    hold(&dir, APEX);
    hold(&dir, "none.test");
    let (files, _) = keyed();
    let (server, _live) = running(&dir, &files);
    for (manager, runs) in [(server, true), (stopped(&dir, &files), false)] {
        let off = preview(&manager);
        assert!(says(&off, SERVE).is_err_and(|why| why.contains("Turn it on")));
        match says(&off, LEAVE) {
            Ok(words) => assert!(runs && words.contains("above the name"), "{words}"),
            Err(why) => assert!(!runs && why.contains("Start the server first"), "{why}"),
        }
        assert!(says(&off, DELETE).is_err());
        let lines = off.lines.join("\n");
        assert!(lines.contains("The zone example-test asks for a signature, is turned off"));
        assert!(
            lines.contains("secrets/dnssec/example-test/keys.toml reads"),
            "{lines}"
        );

        let none = preview_at(&manager, "none.test").unwrap();
        assert!(says(&none, SERVE).is_err_and(|why| why.contains("[signing]")));
        assert!(says(&none, LEAVE).is_ok_and(|words| words.contains("above the name")));
        assert!(says(&none, DELETE).is_err());
        let lines = none.lines.join("\n");
        assert!(lines.contains("No zone is at the name."), "{lines}");
        assert!(
            lines.contains("Nothing names the directory of the key file."),
            "{lines}"
        );
    }
}

/// With each key file, what `--serve` says: the end of the signing needs none, and each other way out
/// follows the fault. The last key of this node has its own words, also after a restore, and another
/// one after a restore has both risks, the stronger one first. Breaks: a fault of the key file closes
/// the end of the signing; the word of the hold is asked before the last key; one risk is left out.
#[test]
fn the_words_follow_the_key_file() {
    let _open = settings::open_signing_for_tests();
    let dir = adopted(&signed_meta(), &[]);
    hold(&dir, APEX);
    serve_signed(&dir, APEX);
    let files = Files::new();
    let (good, identity) = key(APEX);
    let set_key = |octets: &[u8]| {
        let octets = hex(octets);
        change(&dir, &format!("UPDATE served_signed SET key = x'{octets}'"));
    };
    let archive = || change(&dir, "UPDATE signing_holds SET word = 'archive'");
    let serve = |files: &Files| {
        let (manager, _live) = running(&dir, files);
        let shown = preview(&manager);
        assert!(says(&shown, LEAVE).is_ok());
        assert!(says(&shown, DELETE).is_err_and(|why| why.contains("--leave")));
        says(&shown, SERVE)
            .map(str::to_owned)
            .map_err(str::to_owned)
    };
    let refused = |files: &Files, step: &str| {
        let said = serve(files);
        assert!(
            said.as_ref().is_err_and(|why| why.contains(step)),
            "{said:?}"
        );
    };
    refused(
        &files,
        "no key file is at secrets/dnssec/example-test/keys.toml",
    );
    files.put(&id(), b"no key");
    refused(&files, "Import a key");
    files.put(&id(), &key("other.test").0);
    refused(&files, "Put back the file of this node");

    files.put(&id(), &good);
    let other = "This node did not sign with this key file last. If the parent zone has DS records and \
                 none of them fits";
    let backup = "can also be the one of the backup";
    let last = "This node signed with this key file last. It does not know if another server";
    let cache = "While the parent has the old DS record, each cache gets it again.";
    let unknown = serve(&files).unwrap();
    assert!(
        unknown.contains(other) && !unknown.contains(backup),
        "{unknown}"
    );
    assert!(
        unknown.contains(cache) && unknown.contains("no DS record, they take it as an unsigned")
    );
    archive();
    set_key(&[7; 32]);
    let both = serve(&files).unwrap();
    assert!(
        both.find(other).unwrap() < both.find(backup).unwrap(),
        "{both}"
    );
    set_key(identity.octets());
    let own = serve(&files).unwrap();
    assert!(own.starts_with(last) && !own.contains(backup), "{own}");
    assert!(own.contains(cache));
}

/// A key file with two keys under a policy for one closes `--serve`, and so does one key under a policy
/// for two, because the step that signs refuses both. The reason names the setting. With the number of
/// keys that the zone asks for, `--serve` is open. Break: the preview compares the algorithm alone.
#[test]
fn a_key_file_with_another_number_of_keys_closes_serve() {
    let _open = settings::open_signing_for_tests();
    for split_keys in [false, true] {
        let meta = format!("{}split_keys = {split_keys}\n", signed_meta());
        let dir = adopted(&meta, &[]);
        hold(&dir, APEX);
        serve_signed(&dir, APEX);
        let files = Files::new();
        let serve = |octets: &[u8]| {
            files.put(&id(), octets);
            let (manager, _live) = running(&dir, &files);
            let shown = preview(&manager);
            assert!(says(&shown, LEAVE).is_ok());
            says(&shown, SERVE)
                .map(str::to_owned)
                .map_err(str::to_owned)
        };
        let (one, two) = (key(APEX).0, two_keys());
        let (fits, other, has) = match split_keys {
            false => (one, two, "has two keys, and the zone asks for one"),
            true => (two, one, "has one key, and the zone asks for two"),
        };
        let refused = serve(&other).unwrap_err();
        assert!(
            refused.contains(has) && refused.contains("split_keys"),
            "{refused}"
        );
        let open = serve(&fits);
        assert!(open.is_ok(), "{split_keys}: {open:?}");
    }
}

/// A held name with one RSA key, whose table asks for two. The server makes no RSA key, so the reason says
/// to put the setting back. That way opens `--serve`.
/// Break: the reason of each algorithm says to make new keys.
#[test]
fn a_held_name_with_an_rsa_key_gets_no_offer_of_new_keys() {
    let _open = settings::open_signing_for_tests();
    let files = Files::new();
    files.put(&id(), &rsa_file(APEX));
    for (table, is_open) in [("split_keys = true\nzsk_days = 40\n", false), ("", true)] {
        let meta = format!("{}algorithm = \"rsasha256\"\n{table}", signed_meta());
        let dir = adopted(&meta, &[]);
        hold(&dir, APEX);
        serve_signed(&dir, APEX);
        let (manager, _live) = running(&dir, &files);
        let shown = preview(&manager);
        let said = says(&shown, SERVE);
        assert_eq!(said.is_ok(), is_open, "{said:?}");
        if let Err(why) = said {
            assert!(
                why.contains("Put split_keys back, and take zsk_days out too")
                    && !why.contains("Make new keys"),
                "{why}"
            );
        }
    }
}

/// The octets of a key file of [`APEX`] with a key for the keys and one for the rest.
fn two_keys() -> Vec<u8> {
    let new = signer::NewKeyAlgorithm::EcdsaP256Sha256;
    let keys = [signer::KeyRole::Ksk, signer::KeyRole::Zsk]
        .map(|role| signer::StoredKey::generate(new, role, signer::RolloverState::Active).unwrap());
    let mode = signer::KeyMode::KskZsk;
    let file = KeyFile::new(1, &name(APEX), new.into(), mode, keys.into()).unwrap();
    let written = tempfile::NamedTempFile::new().unwrap();
    file.write_to(written.as_file()).unwrap();
    std::fs::read(written.path()).unwrap()
}

/// A name with nothing to end has no preview, and neither has one while the facts are lost or with no
/// key files. A zone with no policy can only leave. Breaks: a signed policy alone offers a way; the
/// loss is not asked; key files that are not open read as none.
#[test]
fn a_name_that_nothing_judges_has_no_preview() {
    let _open = settings::open_signing_for_tests();
    let files = Files::new();
    let dir = adopted(&signed_meta(), &[]);
    let (server, _live) = running(&dir, &files);
    for manager in [server, stopped(&dir, &files)] {
        let nothing = Err(OverrideError::NothingToEnd { apex: name(APEX) });
        assert_eq!(preview_at(&manager, APEX), nothing);
    }

    let dir = adopted(ZONE_META, &[]);
    serve_signed(&dir, APEX);
    let (server, _live) = running(&dir, &files);
    for manager in [server, stopped(&dir, &files)] {
        let shown = preview(&manager);
        assert!(says(&shown, SERVE).is_err_and(|why| why.contains("[signing]")));
        assert!(says(&shown, LEAVE).is_ok());
        assert!(says(&shown, DELETE).is_err());
    }
    let bare = ConfigManager::open(&roots_of(&dir)).unwrap();
    assert_eq!(preview_at(&bare, APEX), Err(OverrideError::NoKeyFiles));
    lose(&dir);
    let lost = preview_at(&stopped(&dir, &files), APEX);
    assert_eq!(lost, Err(OverrideError::Lost));
}

/// An override of the name with no end gives no id, also where it cleared the hold already, and one of
/// another name changes nothing. Breaks: the row is not asked; it is asked after the hold; the row of
/// any name counts.
#[test]
fn an_override_with_no_end_comes_first() {
    let _open = settings::open_signing_for_tests();
    let dir = adopted(&signed_meta(), &[]);
    hold(&dir, APEX);
    let (files, _) = keyed();
    let manager = stopped(&dir, &files);
    drop(received(&manager, 1, "other.test"));
    assert!(preview_at(&manager, APEX).is_ok());
    drop(received(&manager, 2, APEX));
    for cleared in [false, true] {
        if cleared {
            change(&dir, "DELETE FROM signing_holds");
        }
        match preview_at(&manager, APEX) {
            Err(OverrideError::NotSettled(why)) => {
                assert!(
                    why.contains("end:2") && why.contains("A running server ends it by itself"),
                    "{why}"
                );
            }
            other => panic!("{other:?}"),
        }
    }
}

/// Write the row of a `leave` of `apex` at `received`, and give what ends it.
fn received(
    manager: &ConfigManager,
    number: u8,
    apex: &str,
) -> impl FnOnce(state::OverrideEnd<'_>) {
    let apex = apex_key(&name(apex));
    let write = move |end: Option<state::OverrideEnd<'_>>| {
        let command = CommandId::new(format!("end:{number}")).unwrap();
        let new = state::NewOverride {
            audit: [number; 16],
            command: &command,
            apex: &apex,
            asked: LEAVE,
            actor: "a",
            by: &tadoru_core::Acting::socket("a"),
            shown: "s",
            said: "w",
        };
        let at = UnixSeconds::new(60);
        match end {
            None => manager.control.record_override(&new, at).unwrap(),
            Some(end) => drop(manager.control.end_override(&new, end, at).unwrap()),
        }
    };
    write(None);
    move |end| write(Some(end))
}

/// An end of the signing that nobody cleared, applied or not known, is in the preview, with its risk in
/// the words of `--serve`, and an end that comes in takes the answer away. Breaks: the ends are not
/// read; they are not compared; the words do not say them.
#[test]
fn an_open_end_is_shown_and_bound() {
    let _open = settings::open_signing_for_tests();
    let dir = adopted(&signed_meta(), &[]);
    hold(&dir, APEX);
    let (files, _) = keyed();
    let (manager, _live) = running(&dir, &files);
    let ends_in = |shown: &Preview| {
        let lines = shown.lines.iter();
        lines.filter(|line| line.contains("old DS records")).count()
    };
    let risk = "An earlier override ended the signing of this name, or may have ended it";
    let before = preview(&manager);
    assert_eq!(ends_in(&before), 0);
    assert!(!says(&before, SERVE).unwrap().contains(risk));
    received(&manager, 1, APEX)(state::OverrideEnd::Applied("done"));
    let taken = take(&manager, "a", APEX, SERVE, &ask_of(&before, SERVE));
    assert_eq!(taken, Err(OverrideError::Changed));

    let one = preview(&manager);
    assert_eq!(ends_in(&one), 1);
    assert!(says(&one, SERVE).unwrap().contains(risk));
    received(&manager, 2, APEX)(state::OverrideEnd::Unknown);
    let two = preview(&manager);
    assert_eq!(ends_in(&two), 2);
    let last = two.lines.last().unwrap();
    assert!(
        last.contains("`leave` at 1970-01-01") && last.contains("may have ended"),
        "{last}"
    );
    assert!(take(&manager, "a", APEX, SERVE, &ask_of(&two, SERVE)).is_ok());
}

/// An answer is taken for its own person, name and way, once, and gives what was shown and what the
/// records were. Breaks: one id opens each way; an id goes to another person or name; a second call
/// takes it.
#[test]
fn an_answer_holds_for_its_own_call() {
    let fixture = Fixture::new();
    hold(&fixture.dir, APEX);
    // Two names with no zone, of which the server knows the same.
    let alike = ["one.test", "two.test"];
    for apex in alike {
        serve_signed(&fixture.dir, apex);
    }
    let (files, _) = keyed();
    let (manager, _live) = running(&fixture.dir, &files);
    let shown = preview(&manager);
    let serve = ask_of(&shown, SERVE);
    let taken = take(&manager, "a", APEX, SERVE, &serve).unwrap();
    assert_eq!(taken.shown, shown.lines.join("\n"));
    assert_eq!(Ok(taken.said.as_str()), says(&shown, SERVE));
    assert_eq!(taken.found, Found::Read(fixture.zone.digest().octets()));
    let changed = Err(OverrideError::Changed);
    assert_eq!(take(&manager, "a", APEX, SERVE, &serve), changed);
    for (actor, apex, way) in [
        ("b", APEX, LEAVE),
        ("a", "other.test", LEAVE),
        ("a", APEX, SERVE),
        ("a", APEX, OverrideWay::Resume),
    ] {
        let leave = ask_of(&preview(&manager), LEAVE);
        let taken = take(&manager, actor, apex, way, &leave);
        assert_eq!(taken, changed, "{actor} {apex} {way:?}");
        assert_eq!(take(&manager, "a", APEX, LEAVE, &leave), changed, "used up");
    }
    let leave = || ask_of(&preview_at(&manager, alike[0]).unwrap(), LEAVE);
    assert_eq!(take(&manager, "a", alike[1], LEAVE, &leave()), changed);
    assert!(take(&manager, "a", alike[0], LEAVE, &leave()).is_ok());
}

/// Each thing that moves after a preview takes its answers away, with no read of the records: the key
/// file, the journal by hand, the row, the hold, and the hold with the mark of the served zone.
/// Breaks: one of them is not noted; a name with nothing to end any more gives that error.
#[test]
fn an_answer_ends_where_something_moved() {
    let (fixture, dir) = {
        let fixture = Fixture::new();
        hold(&fixture.dir, APEX);
        let dir = fixture.dir.path().to_owned();
        (fixture, dir)
    };
    let (files, _) = keyed();
    let (manager, _live) = running(&fixture.dir, &files);
    let journal = dir.join("state/zones/example-test/updates.jnl");
    let again = |change: &dyn Fn()| {
        let leave = ask_of(&preview(&manager), LEAVE);
        change();
        manager.witness_lock().as_mut().unwrap().reload().unwrap();
        let taken = take(&manager, "a", APEX, LEAVE, &leave);
        assert_eq!(taken, Err(OverrideError::Changed));
        assert_eq!(take(&manager, "a", APEX, LEAVE, &leave), taken, "used up");
    };
    again(&|| files.put(&id(), &key(APEX).0));
    again(&|| {
        let octets = std::fs::read(&journal).unwrap();
        std::fs::remove_file(&journal).unwrap();
        std::fs::write(&journal, octets).unwrap();
    });
    again(&|| change(&fixture.dir, "UPDATE signing_holds SET since = 2"));
    again(&|| change(&fixture.dir, "UPDATE signing_holds SET word = 'archive'"));
    again(&|| change(&fixture.dir, "UPDATE witness SET serial = serial + 1"));
    again(&|| change(&fixture.dir, "DELETE FROM signing_holds"));
}

/// The records are read outside the lock, so a save lands during the read, and the preview then reads
/// again and shows the new state, also where the first read failed. A journal that a hand moves, a
/// directory that comes back or goes and comes back, and a head that moves alone do the same. Where
/// something moves each time, there is no answer. Breaks: the lock is held for the read; the second
/// look is not compared, or comes after the error; one of these is not noted; it goes on for ever.
#[test]
fn a_change_during_the_read_reads_again() {
    let fixture = Fixture::new();
    hold(&fixture.dir, APEX);
    let (files, _) = keyed();
    let (manager, _live) = running(&fixture.dir, &files);
    let manager = Arc::new(manager);
    let path = journal(&fixture.dir);
    let run = |moves: usize, change: Rc<dyn Fn(usize)>| {
        let reads = Rc::new(Cell::new(0));
        let count = Rc::clone(&reads);
        let hook = move || {
            count.set(count.get() + 1);
            if count.get() <= moves {
                change(count.get());
            }
            true
        };
        hooks::RECORDS_READ.set(Some(Box::new(hook)));
        let shown = preview_at(&manager, APEX);
        hooks::RECORDS_READ.set(None);
        (shown, reads.get())
    };
    let saves = Arc::clone(&manager);
    let save: Rc<dyn Fn(usize)> = Rc::new(move |time| {
        let text = format!("# save {time}\n");
        let name = format!("save-{time}");
        generation(&saves, &name, replace("server.toml", &text), NOW + 20);
    });
    let (shown, reads) = run(1, Rc::clone(&save));
    assert_eq!(reads, 2);
    let leave = ask_of(&shown.unwrap(), LEAVE);
    assert!(take(&manager, "a", APEX, LEAVE, &leave).is_ok());

    let failed = Rc::clone(&save);
    let failed: Rc<dyn Fn(usize)> = Rc::new(move |_| {
        NO_ROOM_FOR.set(None);
        failed(2);
    });
    NO_ROOM_FOR.set(Some("example-test/updates.jnl".into()));
    let (shown, reads) = run(1, failed);
    NO_ROOM_FOR.set(None);
    assert!(says(&shown.unwrap(), LEAVE).is_ok());
    assert_eq!(reads, 2);

    for place in ["", "example-test"] {
        let at = in_zones(&fixture.dir, place);
        let (from, to) = (aside(&fixture.dir, &at), at.clone());
        let back: Rc<dyn Fn(usize)> = Rc::new(move |_| std::fs::rename(&from, &to).unwrap());
        let (shown, reads) = run(1, back);
        let shown = shown.unwrap();
        assert!(says(&shown, LEAVE).is_ok(), "{shown:?}");
        assert!(says(&shown, DELETE).is_err(), "{shown:?}");
        assert_eq!(reads, 2, "{place:?} comes back");
        let away = fixture.dir.path().join("away");
        let root = fixture.dir.path().to_path_buf();
        let there_and_back: Rc<dyn Fn(usize)> = Rc::new(move |_| {
            past_the_mark_of(&root, &at);
            std::fs::rename(&at, &away).unwrap();
            std::fs::rename(&away, &at).unwrap();
        });
        assert_eq!(run(1, there_and_back).1, 2, "{place:?} goes and comes back");
    }

    let head = manager.head(&id()).unwrap();
    let Head::At { place, .. } = head else {
        panic!("{head:?}");
    };
    let heads = Arc::clone(&manager);
    let unsettled = Head::Unsettled { known: place };
    let move_head: Rc<dyn Fn(usize)> = Rc::new(move |_| heads.set_head(&id(), unsettled));
    assert_eq!(run(1, move_head).1, 2);
    manager.set_head(&id(), head);

    let root = fixture.dir.path().to_path_buf();
    let touch: Rc<dyn Fn(usize)> = Rc::new(move |_| {
        past_the_mark_of(&root, &path);
        let octets = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, octets).unwrap();
    });
    let (shown, reads) = run(1, Rc::clone(&touch));
    assert!(shown.is_ok(), "{shown:?}");
    assert_eq!(reads, 2);
    let (shown, reads) = run(usize::MAX, touch);
    assert!(
        matches!(shown, Err(OverrideError::NotSettled(_))),
        "{shown:?}"
    );
    assert_eq!(reads, TRIES);
}

/// With the server stopped, `--serve` is open only over a version that the row names, made by this key
/// file, whose signatures are in their time. The answer holds only in that time, and while the file of
/// the version stands.
/// Breaks: the key of the version, its policy or its time is not asked; one end of the time is not
/// asked again; the file is not noted.
#[test]
fn a_stopped_server_serves_a_version_that_stands() {
    let fixture = Fixture::new();
    let (files, _) = keyed();
    let (server, _live) = running(&fixture.dir, &files);
    let wall = u64::try_from(NOW).unwrap() + 60;
    let (_clock_dir, clock) = clock_with(wall, Clock::Synchronized);
    let renewed = server.zones().renew_signatures(&id(), &clock);
    assert!(
        matches!(renewed, crate::command::Renewed::Moved { .. }),
        "{renewed:?}"
    );
    drop(server);
    hold(&fixture.dir, APEX);

    let manager = stopped(&fixture.dir, &files);
    let at = |wall: fn() -> i64| manager.set_wall_clock_for_tests(wall);
    let needs = |shown: &Preview| {
        says(shown, SERVE).is_err_and(|why| why.contains("Start the server, and ask again"))
    };
    at(|| NOW + 100);
    let good = preview(&manager);
    assert!(says(&good, SERVE).is_ok(), "{good:?}");
    assert!(take(&manager, "a", APEX, SERVE, &ask_of(&good, SERVE)).is_ok());
    let out_of_time: [fn() -> i64; 2] = [|| NOW + 100 * 86_400, || NOW - 100 * 86_400];
    for wall in out_of_time {
        let later = preview(&manager);
        at(wall);
        let taken = take(&manager, "a", APEX, SERVE, &ask_of(&later, SERVE));
        assert_eq!(taken, Err(OverrideError::Changed));
        let ended = preview(&manager);
        assert!(needs(&ended), "{ended:?}");
        at(|| NOW + 100);
    }

    let version = in_zones(&fixture.dir, "example-test").join(Which::Committed.name());
    let octets = std::fs::read(&version).unwrap();
    let reads = Rc::new(Cell::new(0));
    let (count, other) = (Rc::clone(&reads), version.clone());
    // Written over in its place, so that the directory does not tell it.
    let hook = move || {
        count.set(count.get() + 1);
        if count.get() == 1 {
            std::fs::write(&other, b"no version").unwrap();
        }
        true
    };
    hooks::RECORDS_READ.set(Some(Box::new(hook)));
    let torn = preview(&manager);
    hooks::RECORDS_READ.set(None);
    assert!(needs(&torn), "{torn:?}");
    assert_eq!(reads.get(), 2);
    std::fs::write(&version, &octets).unwrap();
    let gone = preview(&manager);
    std::fs::write(&version, b"no version").unwrap();
    let taken = take(&manager, "a", APEX, SERVE, &ask_of(&gone, SERVE));
    assert_eq!(taken, Err(OverrideError::Changed));
    std::fs::write(&version, octets).unwrap();
    files.put(&id(), &key(APEX).0);
    let other = preview(&manager);
    assert!(needs(&other), "{other:?}");
}

/// A version of the same records, keys and policy that the row no longer names does not serve again,
/// also in its time: its serial is an old one.
/// Break: the row is not compared with the header of the file.
#[test]
fn a_version_that_the_row_does_not_name_never_serves() {
    const LATER: i64 = 20 * 86_400;
    let fixture = Fixture::new();
    let (files, _) = keyed();
    let (server, _live) = running(&fixture.dir, &files);
    let version = in_zones(&fixture.dir, "example-test").join(Which::Committed.name());
    let [old, new] = [60, LATER].map(|after| {
        let wall = u64::try_from(NOW + after).unwrap();
        let (_dir, clock) = clock_with(wall, Clock::Synchronized);
        let renewed = server.zones().renew_signatures(&id(), &clock);
        assert!(
            matches!(renewed, crate::command::Renewed::Moved { .. }),
            "{renewed:?}"
        );
        std::fs::read(&version).unwrap()
    });
    drop(server);
    hold(&fixture.dir, APEX);
    let manager = stopped(&fixture.dir, &files);
    manager.set_wall_clock_for_tests(|| NOW + LATER + 100);
    for (octets, is_open) in [(&new, true), (&old, false), (&new, true)] {
        std::fs::write(&version, octets).unwrap();
        assert_eq!(says(&preview(&manager), SERVE).is_ok(), is_open);
    }
}
