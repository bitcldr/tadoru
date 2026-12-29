//! What the looks at the servers of a signed zone read and write, with real keys and the real store.

use dns_proto::Name;
use signer::KeyFileId;
use state::{DsTtlSeen, RunningWait, SigningWait, WaitKind};
use zone_store::zone_clock::{Ask, Wait};

use super::keys::{CURRENT, Store};
use super::*;
use crate::command::signing::ds_gone::{LookRoute, NoParentSaid, NotYet};
use crate::command::signing::guard::hooks::after_judged;
use crate::command::signing::rollover::hooks::{IN_WRITE, OLD_AT};
use crate::command::witness::apex_key;
use crate::command::{DsTimes, ParentKind, SignWarning, SigningShown, StopReason, StopWait};
use crate::command::{
    KeyFileFault, LookKeyFault, LookNotWritten, LookRead, LookUnread, LookWrite, SignedZone,
};

const LAB_META: &str = "zones/lab-test/zone.toml";

fn read(server: &Server) -> LookRead {
    server.manager.zones().signing().zones_to_look_at().unwrap()
}

/// The only zone that a look can ask about.
pub(super) fn looked_at(server: &Server) -> SignedZone {
    let mut zones = read(server).zones;
    assert_eq!(zones.len(), 1);
    zones.remove(0)
}

const TEN_DAYS_MS: u64 = 10 * DAY_MS;

/// The first wait of `seen`, begun.
fn first_wait(seen: &SignedZone) -> SigningWait {
    SigningWait {
        apex: apex_key(&seen.apex),
        kind: WaitKind::Dnskey,
        restore: None,
        key_identity: Some(*seen.file.identity().octets()),
        serial: Some(seen.version.served_soa().serial.value()),
        needed_ms: 1_000,
        proved_ms: 0,
        boot_id: [7; 16],
        boot_ms: 100,
        goal: 0,
        revision: 0,
    }
}

pub(super) fn put(
    server: &Server,
    seen: &SignedZone,
    wait: &SigningWait,
    expect: Option<&SigningWait>,
) -> Result<Option<u64>, LookNotWritten> {
    let write = LookWrite::PutWait {
        wait,
        expect,
        ds_ttl: DsTtlSeen::default(),
    };
    server.manager.zones().signing().write_look(seen, write)
}

/// Break: give a zone with no policy to a look, or wait for the applier before the node is known to
/// sign none.
#[test]
fn a_node_with_no_signed_zone_has_nothing_to_look_at() {
    let disk = Disk::new();
    let server = disk.start(T0);
    let applying = server.manager.hold_applying().unwrap();
    let manager = Arc::clone(&server.manager);
    let (done, found) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let zones = manager.zones().signing().zones_to_look_at();
        done.send(zones.unwrap().zones.len()).unwrap();
    });
    // The bound is far past what any host needs. It only ends a read that waits for the lock.
    let found = found.recv_timeout(std::time::Duration::from_secs(120));
    drop(applying);
    reader.join().unwrap();
    assert_eq!(found, Ok(0));
}

/// Break: lose a write, or write over a row that another look wrote.
#[test]
fn a_look_writes_over_what_it_read() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let seen = looked_at(&server);
    assert_eq!(seen.version.served_soa().serial.value(), serial);
    assert!(seen.waits.is_empty() && seen.ready.is_none() && seen.servers.is_empty());
    let revision = put(&server, &seen, &first_wait(&seen), None).unwrap();

    let read = looked_at(&server);
    let [wait] = read.waits.as_slice() else {
        panic!("{:?}", read.waits);
    };
    assert_eq!(Some(wait.revision), revision);
    // Another look wrote the row in between.
    let again = put(&server, &seen, &first_wait(&seen), None);
    assert!(matches!(again, Err(LookNotWritten::Changed)));

    let key = *read.file.identity().octets();
    let end = LookWrite::EndWait {
        expect: wait,
        ready: Some(key),
        at: at(30),
    };
    server
        .manager
        .zones()
        .signing()
        .write_look(&read, end)
        .unwrap();
    let ended = looked_at(&server);
    assert_eq!(ended.ready, Some(key));
    assert!(ended.waits.is_empty());

    let at_server = LookWrite::SawParent {
        ds_ttl: known(60),
        named: &["192.0.2.9:53".parse().unwrap()],
        begun: RunningWait {
            restore: None,
            proved_ms: 0,
            boot_id: [7; 16],
            boot_ms: 100,
        },
        cut: true,
    };
    let signing = server.manager.zones().signing();
    signing.write_look(&ended, at_server).unwrap();
    let seen = looked_at(&server);
    assert_eq!(seen.servers.len(), 1);
    assert!(seen.lost.is_some());
}

/// Break: refuse a write because a save made another version.
#[test]
fn a_save_that_keeps_the_key_file_keeps_the_look() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let seen = looked_at(&server);
    let more = format!("{}www IN A 192.0.2.7\n", records_at(APEX, serial + 1, 1));
    server.save("edit", replace(RECORDS, &more)).unwrap();
    put(&server, &seen, &first_wait(&seen), None).unwrap();
    let read = looked_at(&server);
    assert!(read.version.served_soa().serial.value() > serial);
    assert_eq!(read.waits.len(), 1);
}

fn is_changed(written: &Result<Option<u64>, LookNotWritten>) -> bool {
    matches!(written, Err(LookNotWritten::Changed))
}

/// Break: write for a key file that is not in place any more.
#[test]
fn a_new_key_file_between_the_read_and_the_write_writes_nothing() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let seen = looked_at(&server);
    disk.keys.put(&id(), &key(APEX).0);
    let written = put(&server, &seen, &first_wait(&seen), None);
    assert!(is_changed(&written), "{written:?}");
    // The key file is not the one that signed, so no look asks about the zone.
    let found = read(&server);
    assert!(found.zones.is_empty() && found.faults.is_empty());
}

/// Break: write for an apex that is not served signed any more.
#[test]
fn an_end_of_signing_between_the_read_and_the_write_writes_nothing() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let seen = looked_at(&server);
    // What the end of signing does to the row of the apex.
    disk.outside("DELETE FROM served_signed");
    let written = put(&server, &seen, &first_wait(&seen), None);
    assert!(is_changed(&written), "{written:?}");
}

/// Break: take the last restore of the write for that of the read.
#[test]
fn a_restore_between_the_read_and_the_write_writes_nothing() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let seen = looked_at(&server);
    drop(server);
    disk.outside("UPDATE store SET last_restore = x'01010101010101010101010101010101'");
    let server = disk.start(T0);
    let written = put(&server, &seen, &first_wait(&seen), None);
    assert!(is_changed(&written), "{written:?}");
}

/// The first wait of the zone, stored, and the read after it.
fn waiting(server: &Server) -> SignedZone {
    let seen = looked_at(server);
    put(server, &seen, &first_wait(&seen), None).unwrap();
    looked_at(server)
}

fn end(server: &Server, seen: &SignedZone) -> Result<Option<u64>, LookNotWritten> {
    let write = LookWrite::EndWait {
        expect: &seen.waits[0],
        ready: Some(*seen.file.identity().octets()),
        at: at(30),
    };
    server.manager.zones().signing().write_look(seen, write)
}

/// Break: end a wait by a look that did not ask a server that the zone has now.
#[test]
fn a_save_that_changes_the_servers_of_the_zone_refuses_the_look() {
    let targets = format!(
        "{PLAIN}notify = [\"192.0.2.77\"]\n[signing]\nenabled = true\nsignature_days = 14\n"
    );
    let named = |serial| format!("{}@ IN NS ns.example.net.\n", records_at(APEX, serial, 1));
    // A name that only a parent gives, inside the zone.
    let glued = |serial| format!("{}ns9 IN A 192.0.2.9\n", records_at(APEX, serial, 1));
    for what in ["target", "name", "address", "parent"] {
        let (disk, serial) = Disk::signed();
        let server = disk.start(T0);
        let seen = waiting(&server);
        let only_parent = dns_proto::Name::from_text("ns9.example.test").unwrap();
        seen.named.set(vec![only_parent]).unwrap();
        let payload = match what {
            "target" => replace(META, &targets),
            "name" => replace(RECORDS, &named(serial + 1)),
            "address" => replace(RECORDS, &records_at(APEX, serial + 1, 9)),
            _ => replace(RECORDS, &glued(serial + 1)),
        };
        server.save(what, payload).unwrap();
        let written = end(&server, &seen);
        assert!(is_changed(&written), "{what}: {written:?}");
        // The next look starts from the new list and can write.
        let now = looked_at(&server);
        end(&server, &now).unwrap();
    }
}

/// The rows of the store, with no read of the looks, which gives no zone that is stopped or held.
pub(super) fn rows(disk: &Disk) -> state::SigningRows {
    let store = state::testing::witness(&state_root(&disk.dir)).unwrap();
    *store.read_all().unwrap().signing
}

/// A new target, a stop and a hold refuse each write that adds time, begins a wait or ends one, and
/// let each write through that takes time away.
/// Breaks: a server that showed an old thing is not stored, and a later look counts over it. A wait
/// grows, begins or ends by a list that is not the one of the zone.
#[test]
fn only_what_takes_time_away_is_written_over_another_list() {
    let targets = format!(
        "{PLAIN}notify = [\"192.0.2.77\"]\n[signing]\nenabled = true\nsignature_days = 14\n"
    );
    let server_at = "192.0.2.9:53".parse().unwrap();
    for what in ["target", "stop", "hold"] {
        let (disk, _) = Disk::signed();
        let server = disk.start(T0);
        // The first DS wait ended, so a withdraw and a drop have a row to take away.
        let seen = looked_at(&server);
        let first = first_wait(&seen);
        let revision = put(&server, &seen, &first, None).unwrap().unwrap();
        let first = SigningWait { revision, ..first };
        let end = LookWrite::EndWait {
            expect: &first,
            ready: Some([3; 32]),
            at: at(10),
        };
        server
            .manager
            .zones()
            .signing()
            .write_look(&seen, end)
            .unwrap();
        let seen = looked_at(&server);
        let proved = SigningWait {
            proved_ms: 500,
            ..first_wait(&seen)
        };
        put(&server, &seen, &proved, None).unwrap();
        let seen = looked_at(&server);
        let saw = LookWrite::SawParent {
            ds_ttl: DsTtlSeen::default(),
            named: &[server_at],
            begun: RunningWait {
                restore: None,
                proved_ms: 0,
                boot_id: [7; 16],
                boot_ms: 100,
            },
            cut: true,
        };
        let signing = server.manager.zones().signing();
        signing.write_look(&seen, saw).unwrap();
        let seen = looked_at(&server);
        match what {
            "target" => drop(server.save(what, replace(META, &targets)).unwrap()),
            "stop" => {
                let zones = server.live.snapshot().zones.clone();
                let stopped = zones.with_stopped(&[(id(), "test: stopped".into())]);
                server.live.publish_zones(Arc::new(stopped), |_| {});
            }
            _ => hold(&disk.dir, APEX),
        }
        let write = |write| server.manager.zones().signing().write_look(&seen, write);
        let old = &seen.waits[0];
        let of_list = seen.servers[0].wait;
        let lost = seen.lost.unwrap();
        let cut = SigningWait {
            boot_id: [0; 16],
            ..old.clone()
        };
        let put_over = |wait| LookWrite::PutWait {
            wait,
            expect: Some(old),
            ds_ttl: DsTtlSeen::default(),
        };
        let more = SigningWait {
            proved_ms: old.proved_ms + 1,
            ..cut.clone()
        };
        let counts = old.clone();
        let other = SigningWait {
            serial: old.serial.map(|serial| serial + 1),
            proved_ms: 0,
            ..cut.clone()
        };
        let shorter = SigningWait {
            needed_ms: old.needed_ms - 1,
            ..cut.clone()
        };
        let booted = SigningWait {
            proved_ms: 0,
            boot_id: [7; 16],
            ..old.clone()
        };
        let timed = SigningWait {
            proved_ms: 1,
            ..cut.clone()
        };
        let withdraw = |wait, expect| LookWrite::WithdrawReady {
            key: [3; 32],
            wait,
            expect: Some(expect),
        };
        let server_of = |wait| LookWrite::KeepServer {
            server: server_at,
            read: of_list,
            wait,
        };
        let lost_of = |wait| LookWrite::KeepLost { read: lost, wait };
        let cut_of = |wait: RunningWait| RunningWait {
            boot_id: [0; 16],
            ..wait
        };
        let adds = [
            LookWrite::EndWait {
                expect: old,
                ready: None,
                at: at(30),
            },
            put_over(&more),
            put_over(&counts),
            put_over(&other),
            put_over(&shorter),
            server_of(None),
            server_of(Some(of_list)),
            lost_of(None),
            lost_of(Some(lost)),
            withdraw(&booted, old),
            withdraw(&timed, old),
        ];
        for one in adds {
            let written = write(one);
            assert!(is_changed(&written), "{what} {one:?}: {written:?}");
        }
        assert_eq!(rows(&disk).servers.len(), 1, "{what}");

        write(server_of(Some(cut_of(of_list)))).unwrap();
        write(lost_of(Some(cut_of(lost)))).unwrap();
        let revision = write(put_over(&cut)).unwrap().unwrap();
        let cut = SigningWait {
            revision,
            ..cut.clone()
        };
        let again = SigningWait {
            proved_ms: 0,
            ..cut.clone()
        };
        let again = LookWrite::PutWait {
            wait: &again,
            expect: Some(&cut),
            ds_ttl: DsTtlSeen::default(),
        };
        let revision = write(again).unwrap().unwrap();
        let zero = SigningWait {
            proved_ms: 0,
            revision,
            ..cut.clone()
        };
        let drop_ready = LookWrite::DropReady { key: [3; 32] };
        if what == "stop" {
            write(drop_ready).unwrap();
            assert!(looked_ready(&disk).is_none(), "{what}");
            assert_eq!(write(withdraw(&zero, &zero)).unwrap(), None, "{what}");
        } else {
            assert!(write(withdraw(&zero, &zero)).unwrap().is_some(), "{what}");
            assert!(looked_ready(&disk).is_none(), "{what}");
            write(drop_ready).unwrap();
        }
        let rows = rows(&disk);
        assert_eq!(rows.waits[0].proved_ms, 0, "{what}");
        assert_eq!(rows.servers[0].wait.boot_id, [0; 16], "{what}");
        assert_eq!(rows.parents[0].lost.unwrap().boot_id, [0; 16], "{what}");
    }
}

/// The wait before a zone can go unsigned starts again with its length where the zone stopped or is held after the read of
/// the look, and it takes a shorter length only in a zone that runs.
/// Break: a shorter length passes where the zone does not run, or the new start does not.
#[test]
fn a_new_start_of_the_wait_to_go_unsigned_passes_a_stop_and_a_hold() {
    let day = 24 * 60 * 60 * 1_000;
    for what in ["runs", "stop", "hold"] {
        let (disk, _) = Disk::signed();
        let server = disk.start(T0);
        let seen = looked_at(&server);
        let counts = SigningWait {
            kind: WaitKind::Unsigned,
            serial: None,
            needed_ms: 10 * day,
            proved_ms: 9 * day,
            ..first_wait(&seen)
        };
        put(&server, &seen, &counts, None).unwrap();
        let seen = looked_at(&server);
        match what {
            "runs" => {}
            "stop" => {
                let zones = server.live.snapshot().zones.clone();
                let stopped = zones.with_stopped(&[(id(), "test: stopped".into())]);
                server.live.publish_zones(Arc::new(stopped), |_| {});
            }
            _ => hold(&disk.dir, APEX),
        }
        let old = &seen.waits[0];
        let again = SigningWait {
            proved_ms: 0,
            boot_id: [0; 16],
            ..old.clone()
        };
        let shorter = SigningWait {
            needed_ms: 7 * day,
            ..again.clone()
        };
        if what != "runs" {
            let written = put(&server, &seen, &shorter, Some(old));
            assert!(is_changed(&written), "{what}: {written:?}");
            assert_eq!(rows(&disk).waits[0].proved_ms, 9 * day, "{what}");
        }
        let revision = put(&server, &seen, &again, Some(old)).unwrap().unwrap();
        let again = SigningWait { revision, ..again };
        let written = put(&server, &seen, &shorter, Some(&again));
        let needed = if what == "runs" { 7 * day } else { 10 * day };
        assert_eq!(written.is_ok(), what == "runs", "{what}: {written:?}");
        let row = &rows(&disk).waits[0];
        assert_eq!((row.needed_ms, row.proved_ms), (needed, 0), "{what}");
    }
}

/// The read gives the serial of the version that brought the key file, and a look keeps the age of
/// the active ZSK, which a hold refuses.
/// Breaks: the read gives no serial. The write keeps nothing, or passes a hold.
#[test]
fn a_look_keeps_the_age_of_the_zone_signing_key() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let seen = looked_at(&server);
    assert_eq!(seen.brought, Some(seen.version.served_soa().serial));
    let keep = |seen: &SignedZone, zsk: u8, seconds| {
        let write = LookWrite::KeepZsk {
            key_file: *seen.file.identity().octets(),
            zsk: [zsk; 32],
            now: at(seconds),
        };
        server.manager.zones().signing().write_look(seen, write)
    };
    let kept = || {
        let row = rows(&disk).served_signed.into_iter().next().unwrap();
        row.zsk.map(|zsk| zsk.key)
    };
    keep(&seen, 5, 20).unwrap();
    assert_eq!(kept(), Some([5; 32]));
    hold(&disk.dir, APEX);
    assert!(is_changed(&keep(&seen, 6, 30)));
    assert_eq!(kept(), Some([5; 32]));
}

/// The key with which the first DS wait of the zone ended, as the store holds it.
fn looked_ready(disk: &Disk) -> Option<[u8; 32]> {
    let row = rows(disk).served_signed.into_iter().next().unwrap();
    row.ds_ready.map(|ready| ready.key)
}

/// Break: take the wait of another apex than the one that was checked.
#[test]
fn a_wait_of_another_apex_is_not_written() {
    let (disk, _) = Disk::signed();
    let lab: ZoneId = ZoneId::new("lab-test").unwrap();
    disk.keys.put(&lab, &key("lab.test").0);
    let server = disk.start(T0);
    let signing = "[signing]\nenabled = true\nsignature_days = 14\n";
    let meta = format!("{LAB}{signing}");
    server.save("lab-policy", replace(LAB_META, &meta)).unwrap();
    let found = read(&server).zones;
    let of = |apex: &str| {
        let at = found
            .iter()
            .position(|zone| zone.apex.to_string() == format!("{apex}."));
        &found[at.unwrap()]
    };
    let (own, other) = (of(APEX), of("lab.test"));
    let mut wait = first_wait(other);
    wait.apex = wire("lab.test");
    put(&server, other, &wait, None).unwrap();
    let found = read(&server).zones;
    let other = found.iter().find(|zone| !zone.waits.is_empty()).unwrap();
    let write = LookWrite::EndWait {
        expect: &other.waits[0],
        ready: None,
        at: at(30),
    };
    let written = server.manager.zones().signing().write_look(own, write);
    assert!(is_changed(&written), "{written:?}");
    let left = read(&server).zones;
    assert_eq!(left.iter().map(|zone| zone.waits.len()).sum::<usize>(), 1);
}

/// Break: forget the largest TTL of a DS set, at a restart or at a look that saw no DS.
#[test]
fn a_read_gives_the_largest_ttl_of_a_ds_set() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let seen = looked_at(&server);
    assert_eq!(seen.ds_ttl.largest, None);
    let saw = |ds_ttl| LookWrite::SawParent {
        ds_ttl,
        named: &[],
        begun: RunningWait {
            restore: None,
            proved_ms: 0,
            boot_id: [7; 16],
            boot_ms: 100,
        },
        cut: false,
    };
    let signing = server.manager.zones().signing();
    signing.write_look(&seen, saw(known(3_600))).unwrap();
    drop(server);
    let server = disk.start(T0);
    let seen = looked_at(&server);
    assert_eq!(seen.ds_ttl.largest, Some(3_600));
    let signing = server.manager.zones().signing();
    signing
        .write_look(&seen, saw(DsTtlSeen::default()))
        .unwrap();
    assert_eq!(looked_at(&server).ds_ttl.largest, Some(3_600));
}

/// Break: take a row that says another time of the first signed serve for the one of the read.
#[test]
fn another_row_of_the_served_zone_refuses_the_look() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let seen = waiting(&server);
    disk.outside("UPDATE served_signed SET since = since + 1");
    let written = end(&server, &seen);
    assert!(is_changed(&written), "{written:?}");
    end(&server, &looked_at(&server)).unwrap();
}

/// Break: give a version that the witness row does not name.
#[test]
fn a_version_that_is_not_that_of_the_row_is_not_looked_at() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let before = server.live.snapshot().zones.clone();
    server.edit("edit", serial + 1, 7).unwrap();
    assert_eq!(read(&server).zones.len(), 1);
    server.live.publish_zones(before, |_| {});
    assert!(read(&server).zones.is_empty());
}

/// Break: give an empty list for a read that failed, or leave a zone out with no word.
#[test]
fn a_read_that_fails_says_so() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let fault = |server: &Server| {
        let found = read(server);
        assert!(found.zones.is_empty());
        found.faults
    };
    disk.keys.put(&id(), b"no key file");
    assert_eq!(fault(&server), [(id(), LookKeyFault::Unreadable)]);
    let slot = disk.keys.next_of(&id()).with_extension("");
    std::fs::remove_file(slot).unwrap();
    assert_eq!(fault(&server), [(id(), LookKeyFault::Missing)]);

    NOT_OPENED.set(Some(KeyFileFault::Linked));
    let found = server.manager.zones().signing().zones_to_look_at();
    NOT_OPENED.set(None);
    assert!(matches!(found, Err(LookUnread::KeyFiles)), "{found:?}");
}

/// A hold of the clock that came after the look read it stops the end of a wait.
/// Break: end the wait on the verdict that the look had.
#[test]
fn a_clock_that_stepped_since_the_look_ends_no_wait() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let seen = waiting(&server);
    server
        .hands
        .wall
        .store(T0 - 86_400, std::sync::atomic::Ordering::SeqCst);
    let written = end(&server, &seen);
    assert!(is_changed(&written), "{written:?}");
    assert_eq!(rows(&disk).waits.len(), 1);
}

/// A read tells what it did before it gives up the lock of the applier, and a write that waits for
/// that lock asks then what the caller owes: it ends no wait, and a sighting of the parent starts
/// waits that count nothing.
/// Breaks: ask before the lock. Keep the boot of a sighting while something is owed.
#[test]
fn a_write_that_waited_for_a_read_asks_what_is_owed_under_the_lock() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let seen = waiting(&server);
    let owed = Arc::new(AtomicBool::new(false));
    let applying = server.manager.hold_applying().unwrap();
    let (manager, owes) = (Arc::clone(&server.manager), Arc::clone(&owed));
    let writer = std::thread::spawn(move || {
        let write = LookWrite::EndWait {
            expect: &seen.waits[0],
            ready: Some(*seen.file.identity().octets()),
            at: at(30),
        };
        let owes = || owes.load(SeqCst);
        let signing = manager.zones().signing();
        let ended = signing.write_look_unless(&seen, write, &owes);
        (ended, seen)
    });
    // The writer stands at the lock of the applier before the caller owes anything.
    let limit = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while server.manager.applier.waiting() == 0 && !writer.is_finished() {
        assert!(
            std::time::Instant::now() < limit,
            "no writer came to the lock"
        );
        std::thread::yield_now();
    }
    owed.store(true, SeqCst);
    drop(applying);
    let (ended, seen) = writer.join().unwrap();
    assert!(is_changed(&ended), "{ended:?}");
    assert_eq!(rows(&disk).waits.len(), 1);

    let named = ["192.0.2.9:53".parse().unwrap()];
    let saw = LookWrite::SawParent {
        ds_ttl: DsTtlSeen::default(),
        named: &named,
        begun: RunningWait {
            restore: None,
            proved_ms: 0,
            boot_id: [7; 16],
            boot_ms: 100,
        },
        cut: true,
    };
    let signing = server.manager.zones().signing();
    signing.write_look_unless(&seen, saw, &|| true).unwrap();
    let rows = rows(&disk);
    assert_eq!(rows.servers[0].wait.boot_id, [0; 16]);
    assert_eq!(rows.parents[0].lost.map(|lost| lost.boot_id), Some([0; 16]));
}

/// The read of the looks calls its caller once, with the lock of the applier held where it read,
/// and with nothing where it failed or panicked.
/// Breaks: tell after the lock went. Tell nothing of a read that failed.
#[test]
fn a_read_tells_what_it_read_under_the_lock() {
    use std::sync::Mutex;
    use std::sync::mpsc::channel;

    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let told: Mutex<Vec<Option<usize>>> = Mutex::default();
    let (locked, is_locked) = channel();
    let other = Mutex::new(None);
    let manager = Arc::clone(&server.manager);
    let tells = |read: Option<&LookRead>| {
        told.lock().unwrap().push(read.map(|read| read.zones.len()));
        let (manager, locked) = (Arc::clone(&manager), locked.clone());
        *other.lock().unwrap() = Some(std::thread::spawn(move || {
            let applying = manager.hold_applying();
            locked.send(()).unwrap();
            drop(applying);
        }));
        let free = is_locked.recv_timeout(std::time::Duration::from_millis(200));
        assert!(free.is_err(), "the lock of the applier is free");
    };
    server
        .manager
        .zones()
        .signing()
        .zones_told_to(&tells)
        .unwrap();
    other.lock().unwrap().take().unwrap().join().unwrap();
    assert_eq!(*told.lock().unwrap(), [Some(1)]);

    NOT_OPENED.set(Some(KeyFileFault::Linked));
    let failed = Mutex::new(Vec::new());
    let tells = |read: Option<&LookRead>| failed.lock().unwrap().push(read.is_some());
    let found = server.manager.zones().signing().zones_told_to(&tells);
    NOT_OPENED.set(None);
    assert!(found.is_err());
    assert_eq!(*failed.lock().unwrap(), [false]);
}

/// Break: tell nothing of a read that panics.
#[test]
fn a_read_that_panics_tells_that_it_gave_nothing() {
    let told = std::sync::Mutex::new(Vec::new());
    let tells = |read: Option<&LookRead>| told.lock().unwrap().push(read.is_some());
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _teller = crate::command::signing::looks::Teller::new(&tells);
        panic!("the read of the test");
    }));
    assert!(panicked.is_err());
    assert_eq!(*told.lock().unwrap(), [false]);
}

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// The whole wait of the looks for the DS record of `seen`.
pub(super) fn ds_wait(server: &Server, seen: &SignedZone) -> SigningWait {
    // The last look of the wait is one of now.
    let clock = server.manager.signing_clock.get().unwrap();
    let now = clock.with_signing_time(Ask::default(), |moment| moment.wait);
    let last = Wait::begin(None, &now.unwrap()).stored();
    SigningWait {
        kind: WaitKind::Unsigned,
        serial: None,
        needed_ms: TEN_DAYS_MS,
        proved_ms: TEN_DAYS_MS,
        boot_id: last.boot_id,
        boot_ms: last.boot_ms,
        ..first_wait(seen)
    }
}

/// A public name, which has a parent that the looks ask.
pub(super) const PUBLIC: &str = "example.org";
const PUBLIC_META: &str = "zones/example-org/zone.toml";
const PUBLIC_RECORDS: &str = "zones/example-org/records.zone";
const PUBLIC_PLAIN: &str = "name = \"example.org\"\nkind = \"primary\"\n";

pub(super) fn public_id() -> zone::ZoneId {
    zone::ZoneId::new("example-org").unwrap()
}

/// A disk whose one signed zone has the public name.
pub(super) fn public() -> Disk {
    let records = records_at(PUBLIC, 1, 8);
    let disk = Disk::with(&[(PUBLIC_META, PUBLIC_PLAIN), (PUBLIC_RECORDS, &records)]);
    disk.keys.put(&public_id(), &key(PUBLIC).0);
    let signed = format!("{PUBLIC_PLAIN}[signing]\nenabled = true\nsignature_days = 14\n");
    let server = disk.start(T0);
    server
        .save("policy-org", replace(PUBLIC_META, &signed))
        .unwrap();
    disk
}

/// What the save `name`, which takes the signing table of the public zone away, is answered.
fn public_off(server: &Server, name: &str) -> Result<(), String> {
    let saved = server.save(name, replace(PUBLIC_META, PUBLIC_PLAIN));
    saved.map(drop).map_err(|error| error.to_string())
}

/// The public zone with the whole wait of the looks stored, and its server with the key files of
/// `keys`, which can retire one.
fn waited(disk: &Disk, keys: &Store) -> (Server, SignedZone) {
    let server = disk.start_with(tadoru_core::Clock::Synchronized, T0, keys.clone());
    let seen = looked_at(&server);
    put(&server, &seen, &ds_wait(&server, &seen), None).unwrap();
    let stored = looked_at(&server);
    (server, stored)
}

/// Forward the names under `suffix`, in a save with the name `command`.
pub(super) fn forward(server: &Server, command: &str, suffix: &str) {
    let text = format!("[[forward]]\nsuffix = \"{suffix}\"\nto = [\"192.0.2.53\"]\n");
    server.save(command, replace("server.toml", &text)).unwrap();
}

/// What the save `name`, which takes the signing table of `example.test` away, is answered.
fn signing_off(server: &Server, name: &str) -> Result<(), String> {
    let saved = server.save(name, replace(META, PLAIN));
    saved.map(drop).map_err(|error| error.to_string())
}

/// A change that ends signing names what the looks miss. No row of another kind, goal or restore
/// counts, and no row that is short of its length, also where a larger DS TTL came since.
/// Breaks: any full wait counts. The length of the row alone counts. A wait of another restore
/// counts.
#[test]
fn a_wait_that_is_not_whole_keeps_the_zone_signed() {
    let refused = |change: &dyn Fn(&mut SigningWait), ttl_days: u32, says: &str| {
        let disk = public();
        let server = disk.start(T0);
        let seen = looked_at(&server);
        let mut wait = ds_wait(&server, &seen);
        change(&mut wait);
        put(&server, &seen, &wait, None).unwrap();
        if ttl_days > 0 {
            let ttl = DsTtlSeen {
                largest: Some(ttl_days * 24 * 60 * 60),
                is_unknown: false,
            };
            saw_ttl(&server, &seen, ttl);
        }
        let refused = public_off(&server, "off").unwrap_err();
        assert!(refused.contains(says), "{refused}");
        assert_eq!(rows(&disk).served_signed.len(), 1);
    };
    let not_seen = "Remove each DS record";
    refused(&|wait| wait.kind = WaitKind::Ds, 0, not_seen);
    refused(&|wait| wait.goal = 1, 0, not_seen);
    refused(
        &|wait| wait.restore = Some(state::RestoreId::new([1; 16])),
        0,
        not_seen,
    );
    refused(&|wait| wait.proved_ms = DAY_MS, 0, "has 9 days left");
    refused(&|wait| wait.needed_ms += DAY_MS, 0, "has 1 day left");
    refused(&|_| {}, 30, "has 23 days left");
    let silent = "last look at the parent did not show";
    refused(&|wait| wait.boot_id = [0; 16], 0, silent);
    // A silent look before the end of the wait says that no time counts.
    let stands = |wait: &mut SigningWait| (wait.proved_ms, wait.boot_id) = (DAY_MS, [0; 16]);
    refused(
        &stands,
        0,
        "no time counts until one does. The wait for the DS record has 9 days left",
    );
}

/// Store what a look saw of the TTL of the DS record of `seen`.
fn saw_ttl(server: &Server, seen: &SignedZone, ds_ttl: DsTtlSeen) {
    let saw = LookWrite::SawParent {
        ds_ttl,
        named: &[],
        begun: RunningWait {
            restore: None,
            proved_ms: 0,
            boot_id: [7; 16],
            boot_ms: 100,
        },
        cut: false,
    };
    let signing = server.manager.zones().signing();
    signing.write_look(seen, saw).unwrap();
}

/// A TTL of the DS record that no look could read keeps the long wait, also where a later look read
/// one, over a start of the server.
/// Break: the end of signing does not read the mark.
#[test]
fn a_ds_ttl_that_was_not_read_keeps_the_zone_signed_after_a_start() {
    for is_unknown in [false, true] {
        let disk = public();
        {
            let server = disk.start(T0);
            let seen = looked_at(&server);
            if is_unknown {
                let unread = DsTtlSeen {
                    largest: None,
                    is_unknown: true,
                };
                saw_ttl(&server, &seen, unread);
            }
            let read = DsTtlSeen {
                largest: Some(3_600),
                is_unknown: false,
            };
            saw_ttl(&server, &seen, read);
        }
        let server = disk.start(T0);
        let seen = looked_at(&server);
        let mut wait = ds_wait(&server, &seen);
        (wait.needed_ms, wait.proved_ms) = (7 * DAY_MS, 7 * DAY_MS);
        put(&server, &seen, &wait, None).unwrap();
        let applying = server.manager.hold_applying().unwrap();
        let apex = name(PUBLIC);
        match applying.locked().ds_gone(&public_id(), &apex, None) {
            Ok(_) => assert!(!is_unknown, "the unread TTL is not counted"),
            Err(NotYet::Runs(left)) => {
                assert!(is_unknown, "a read TTL makes the wait longer");
                assert_eq!(left.as_millis(), u128::from(3 * DAY_MS));
            }
            Err(_) => panic!("{is_unknown}: the wait is not the one that was put"),
        }
    }
}

/// Where a look says that a DS showed again, or the clock lets no wait end, a whole wait does not
/// count.
/// Breaks: the marks are not asked. The clock is not asked.
#[test]
fn a_ds_that_shows_again_or_a_held_clock_keeps_the_zone_signed() {
    let disk = public();
    let (server, mut seen) = waited(&disk, &Store::of_zone(&disk, &public_id()));
    let wait = seen.waits.remove(0);

    server.manager.zones().signing().old_coming(&wait);
    let refused = public_off(&server, "marked").unwrap_err();
    assert!(refused.contains("saw a DS record"), "{refused}");
    // The row is gone from the marks once it is written again.
    let mark = server.manager.zones().signing().saw_old(&wait);
    server.manager.zones().signing().old_written(&mark);

    server
        .hands
        .wall
        .store(T0 - 86_400, std::sync::atomic::Ordering::SeqCst);
    let refused = public_off(&server, "held").unwrap_err();
    assert!(refused.contains("lets no wait end"), "{refused}");
    assert_eq!(rows(&disk).served_signed.len(), 1);
}

/// What the judge says of the end of the signing of the zone with `said`.
fn judged(server: &Server, said: Option<&NoParentSaid>) -> Result<state::Permission, NotYet> {
    let applying = server.manager.hold_applying().unwrap();
    let judged = applying.locked().ds_gone(&id(), &name(APEX), said);
    judged.map(|(permission, _, _)| permission)
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// A name of local use with no route over its parent leaves only with the confirmation of this zone
/// and its key file. No wait of the looks counts for it, and the refusal says what to confirm.
/// Breaks: no confirmation is asked. A whole wait is enough. The key file or the zone of the
/// confirmation is not read.
#[test]
fn a_name_of_local_use_leaves_only_with_the_confirmation() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let seen = looked_at(&server);
    put(&server, &seen, &ds_wait(&server, &seen), None).unwrap();
    // A route beside the parent says nothing about it.
    forward(&server, "beside", "other.test");

    let refused = signing_off(&server, "off").unwrap_err();
    let confirm = "no parent zone has a DS record of this zone, and no resolver has its key as a \
                   trust anchor";
    assert!(refused.contains(confirm), "{refused}");
    assert!(refused.contains("takes no such confirmation"), "{refused}");
    let leave = "`tadoru zone signing override example.test. --leave`";
    assert!(refused.contains(leave), "{refused}");
    assert_eq!(rows(&disk).served_signed.len(), 1);
    assert_eq!(judged(&server, None), Err(NotYet::Unconfirmed));
    assert_eq!(server.manager.zones().signing().asked_looks(), []);

    let said = NoParentSaid {
        apex: name(APEX),
        key: seen.file.identity(),
    };
    let permitted = judged(&server, Some(&said)).unwrap();
    let text = format!("{permitted:?}");
    assert!(text.contains("a person confirmed that no parent"), "{text}");

    let other_key = NoParentSaid {
        key: KeyFileId::from_octets([3; 32]),
        ..said.clone()
    };
    let other_zone = NoParentSaid {
        apex: name("other.test"),
        ..said
    };
    for said in [other_key, other_zone] {
        assert_eq!(judged(&server, Some(&said)), Err(NotYet::Unconfirmed));
    }
}

/// A route over the parent that comes after the person confirmed asks the wait of the looks again.
/// Breaks: the routes are not read.
#[test]
fn a_route_over_the_parent_ends_what_the_confirmation_is_for() {
    let stub = Payload::CreateFile {
        path: "zones/test/zone.toml".into(),
        content: String::from("name = \"test\"\nkind = \"stub\"\nprimaries = [\"192.0.2.53\"]\n"),
    };
    for is_stub in [false, true] {
        let (disk, _) = Disk::signed();
        let server = disk.start(T0);
        let said = NoParentSaid {
            apex: name(APEX),
            key: looked_at(&server).file.identity(),
        };
        assert!(judged(&server, Some(&said)).is_ok());
        match is_stub {
            true => drop(server.save("route", stub.clone()).unwrap()),
            false => forward(&server, "route", "test"),
        }
        assert_eq!(judged(&server, Some(&said)), Err(NotYet::Routed));
    }
}

/// Only a name of local use has no parent to ask.
/// Breaks: each name with no route over its parent counts.
#[test]
fn only_a_name_of_local_use_has_no_parent_to_ask() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let applying = server.manager.hold_applying().unwrap();
    let served = applying.locked().live.as_ref().map(|live| live.snapshot());
    let served = served.unwrap();
    for (apex, none) in [
        (APEX, true),
        ("corp.internal", true),
        ("corp.lan", false),
        ("example.org", false),
        (".", false),
    ] {
        let found = LookRoute::of(&served, &name(apex)) == LookRoute::LocalUse;
        assert_eq!(found, none, "{apex}");
    }
}

/// A whole wait whose last look is too old, or of another boot, ends nothing. The refusal asks for a
/// look at the zone, and says so. A refusal of a caller with no right to change the zone asks for
/// none, and neither does one of a name of local use.
/// Breaks: the age is not asked. The refusal asks for no look, or each refusal does. The caller
/// with no right reaches it.
#[test]
fn a_look_that_is_too_old_ends_nothing_and_asks_for_another() {
    let disk = public();
    let server = disk.start(T0);
    let seen = looked_at(&server);
    let wait = ds_wait(&server, &seen);
    put(&server, &seen, &wait, None).unwrap();
    let signing = || server.manager.zones().signing();

    let mut beside = command("beside", replace(PUBLIC_META, PUBLIC_PLAIN));
    let rights = tadoru_core::rights::Rights::default();
    beside.authority = crate::Authority::Account {
        rights,
        word: tadoru_core::rights::Word::Role,
        read: std::time::Instant::now(),
    };
    let refused = server.manager.submit(beside, at(20)).unwrap_err();
    assert!(
        matches!(refused, CommandError::NotAllowed { .. }),
        "{refused}"
    );
    assert_eq!(signing().asked_looks(), []);

    crate::command::signing::rollover::hooks::OLD_AT.set(1);
    let refused = public_off(&server, "old").unwrap_err();
    let says = "more than 1 hour old. The server looks at the parent again now";
    assert!(refused.contains(says), "{refused}");
    let asked = signing().asked_looks();
    assert_eq!((asked.len(), &asked[0].0), (1, &public_id()));
    // An ask of another number stays.
    signing().look_ended(&public_id(), asked[0].1 + 1);
    assert_eq!(signing().asked_looks(), asked);
    signing().look_ended(&public_id(), asked[0].1);
    assert_eq!(signing().asked_looks(), []);

    let other_boot = SigningWait {
        boot_id: [7; 16],
        ..wait.clone()
    };
    let stored = looked_at(&server).waits.remove(0);
    put(&server, &seen, &other_boot, Some(&stored)).unwrap();
    let refused = public_off(&server, "boot").unwrap_err();
    assert!(refused.contains("more than 1 hour old"), "{refused}");
    assert_eq!(signing().asked_looks().len(), 1);
    assert_eq!(rows(&disk).served_signed.len(), 1);
    signing().keep_asked_looks(&Default::default());
    assert_eq!(signing().asked_looks(), []);
}

/// The right to end is asked again where the decision is written: a DS that a look saw, a write of
/// the look that did not end, the age of the look, and the clock. A look says the first two and its
/// age passes also while the write waits for its turn. A clock that lets no wait end asks for no
/// look.
/// Breaks: the marks are not asked again, or are not held to the write. The age or the clock is not
/// asked again. The transaction asks for no word of a look. The clock refusal asks for a look.
#[test]
fn what_permits_the_end_is_asked_again_at_the_write() {
    #[derive(Debug, Clone, Copy)]
    enum Comes {
        Ds,
        NotWritten,
        Age,
        AgeInTheWrite,
        ComingInTheWrite,
        NotWrittenInTheWrite,
        HeldClock,
    }
    for comes in [
        Comes::Ds,
        Comes::NotWritten,
        Comes::Age,
        Comes::AgeInTheWrite,
        Comes::ComingInTheWrite,
        Comes::NotWrittenInTheWrite,
        Comes::HeldClock,
    ] {
        let disk = public();
        let (server, mut seen) = waited(&disk, &Store::of_zone(&disk, &public_id()));
        let wait = seen.waits.remove(0);
        let manager = Arc::clone(&server.manager);
        let hands = Arc::clone(&server.hands);
        after_judged(move || {
            let signing = manager.zones().signing();
            match comes {
                Comes::Ds => drop(signing.saw_old(&wait)),
                Comes::NotWritten => signing.write_failed(&wait),
                Comes::Age => OLD_AT.set(1),
                Comes::AgeInTheWrite => IN_WRITE.set(Some(Box::new(|| OLD_AT.set(1)))),
                Comes::ComingInTheWrite => {
                    let manager = Arc::clone(&manager);
                    IN_WRITE.set(Some(Box::new(move || {
                        manager.zones().signing().old_coming(&wait);
                    })));
                }
                Comes::NotWrittenInTheWrite => {
                    let manager = Arc::clone(&manager);
                    IN_WRITE.set(Some(Box::new(move || {
                        manager.zones().signing().write_failed(&wait);
                    })));
                }
                Comes::HeldClock => hands.wall.store(T0 - 86_400, Ordering::SeqCst),
            }
        });
        let refused = public_off(&server, "off").unwrap_err();
        let (said, asked) = match comes {
            Comes::HeldClock => ("lets no wait end now", 0),
            _ => ("not for what stands now", 1),
        };
        assert!(refused.contains(said), "{comes:?}: {refused}");
        let looks = server.manager.zones().signing().asked_looks();
        assert_eq!(looks.len(), asked, "{comes:?}");
        assert_eq!(rows(&disk).served_signed.len(), 1, "{comes:?}");
        IN_WRITE.set(None);
        OLD_AT.set(0);
    }
}

/// A look that says it saw a DS waits for a decision that is being written.
/// Break: let go of the marks before the write.
#[test]
fn the_marks_are_held_until_the_end_is_written() {
    let disk = public();
    let (server, _) = waited(&disk, &Store::of_zone(&disk, &public_id()));
    let manager = Arc::clone(&server.manager);
    let held = Arc::new(AtomicUsize::new(0));
    let found = Arc::clone(&held);
    after_judged(move || {
        IN_WRITE.set(Some(Box::new(move || {
            let is_held = manager.renewal_marks.old_seen.is_held();
            found.store(1 + usize::from(is_held), Ordering::SeqCst);
        })));
    });
    public_off(&server, "off").unwrap();
    assert_eq!(held.load(Ordering::SeqCst), 2);
}

/// The whole wait of the looks for the DS record lets the signing end, with no person. A key file
/// that moved after the judgment keeps the zone signed.
/// Breaks: ask for a person also where the looks saw no DS for the whole wait. The permission of
/// the looks names no key file.
#[test]
fn the_whole_wait_for_the_ds_lets_the_signing_end() {
    let disk = public();
    let keys = Store::of_zone(&disk, &public_id());
    let (server, _) = waited(&disk, &keys);
    let other = key(PUBLIC).0;
    after_judged(move || keys.put(CURRENT, other));
    let refused = public_off(&server, "moved").unwrap_err();
    assert!(refused.contains("not for what stands now"), "{refused}");
    assert_eq!(rows(&disk).served_signed.len(), 1);
    drop(server);

    let disk = public();
    let (server, _) = waited(&disk, &Store::of_zone(&disk, &public_id()));
    public_off(&server, "off").unwrap();
    assert!(rows(&disk).served_signed.is_empty());
}

/// A route over the parent, one that runs and one that the same change brings, ends what the looks
/// saw of it.
/// Breaks: the route of the running configuration is not asked, or that of the proposed one.
#[test]
fn a_route_over_the_parent_ends_what_the_looks_saw() {
    let route = "[[forward]]\nsuffix = \"org\"\nto = [\"192.0.2.53\"]\n";
    let disk = public();
    let (server, _) = waited(&disk, &Store::of_zone(&disk, &public_id()));
    let both = Payload::Batch(vec![
        replace("server.toml", route),
        replace(PUBLIC_META, PUBLIC_PLAIN),
    ]);
    let refused = server.save("both", both).unwrap_err().to_string();
    assert!(
        refused.contains("after this change a [[forward]]"),
        "{refused}"
    );
    assert_eq!(rows(&disk).served_signed.len(), 1);
    forward(&server, "route", "org");
    let refused = public_off(&server, "routed").unwrap_err();
    assert!(refused.contains("so no look asks the parent"), "{refused}");
    let leave = "`tadoru zone signing override example.org. --leave`";
    assert!(refused.contains(leave), "{refused}");
    assert_eq!(server.manager.zones().signing().asked_looks(), []);
    assert_eq!(rows(&disk).served_signed.len(), 1);
}

/// A way out that no override gives, such as a delete of the zone, is told to end the signing first.
/// Break: name the override for an edit of the table alone.
#[test]
fn a_delete_is_told_to_end_the_signing_first() {
    let disk = public();
    let server = disk.start(T0);
    let delete = Payload::Batch(
        [PUBLIC_META, PUBLIC_RECORDS]
            .map(|path| Payload::DeleteFile { path: path.into() })
            .to_vec(),
    );
    let refused = server.save("delete", delete).unwrap_err().to_string();
    let says = "`tadoru zone signing override example.org. --leave`, which shows the risk first, \
                and then sends this change";
    assert!(refused.contains(says), "{refused}");
}

/// The read of the signing of the zone `id`.
fn shown(server: &Server, id: &zone::ZoneId) -> SigningShown {
    let signing = server.manager.zones().signing();
    signing
        .shown(id, tadoru_core::Clock::Synchronized, None)
        .unwrap()
}

/// The read says of each state of the wait what a change that ends the signing meets there, with the
/// times of the wait where a row has them. It asks for no look and writes no row.
/// Breaks: the read asks for a look. A reason is another one. A time is that of another row.
#[test]
fn the_read_says_what_the_end_of_signing_meets() {
    let disk = public();
    let server = disk.start(T0);
    let seen = looked_at(&server);
    let stands = |server: &Server| {
        let before = rows(&disk);
        let stands = shown(server, &public_id()).stop_wait.unwrap();
        assert_eq!(server.manager.zones().signing().asked_looks(), []);
        assert_eq!(rows(&disk), before);
        stands
    };
    let days = |proved: u64, needed: u64| {
        Some(DsTimes {
            proved: proved * DAY_MS / 1_000,
            needed: needed * DAY_MS / 1_000,
        })
    };
    let said = |reason, times| StopWait { reason, times };

    assert_eq!(stands(&server), said(StopReason::NotSeen, None));
    let whole = ds_wait(&server, &seen);
    let mut revision = None;
    let mut store = |wait: &SigningWait| {
        let expect = revision.map(|revision| SigningWait {
            revision,
            ..wait.clone()
        });
        revision = put(&server, &seen, wait, expect.as_ref()).unwrap();
    };
    let short = SigningWait {
        proved_ms: 3 * DAY_MS,
        ..whole.clone()
    };
    store(&short);
    assert_eq!(stands(&server), said(StopReason::Running, days(3, 10)));
    store(&SigningWait {
        boot_id: [0; 16],
        boot_ms: 0,
        ..short.clone()
    });
    assert_eq!(stands(&server), said(StopReason::Standing, days(3, 10)));
    store(&SigningWait {
        boot_id: [0; 16],
        boot_ms: 0,
        ..whole.clone()
    });
    assert_eq!(stands(&server), said(StopReason::NotLast, days(10, 10)));
    store(&SigningWait {
        boot_id: [9; 16],
        ..whole.clone()
    });
    assert_eq!(stands(&server), said(StopReason::OldLook, days(10, 10)));
    store(&whole);
    assert_eq!(stands(&server), said(StopReason::Over, days(10, 10)));

    // A write that takes the last look away did not end, so the row can lack it.
    let signing = server.manager.zones().signing();
    store(&short);
    let row = rows(&disk).waits.into_iter().next().unwrap();
    signing.write_failed(&row);
    assert_eq!(stands(&server), said(StopReason::Standing, days(3, 10)));
    signing.write_ended(&row);
    store(&whole);
    let row = rows(&disk).waits.into_iter().next().unwrap();
    signing.write_failed(&row);
    assert_eq!(stands(&server), said(StopReason::NotLast, days(10, 10)));
    signing.write_ended(&row);

    let row = rows(&disk).waits.into_iter().next().unwrap();
    server.manager.zones().signing().old_coming(&row);
    assert_eq!(stands(&server), said(StopReason::SeenAgain, None));
    let mark = server.manager.zones().signing().saw_old(&row);
    server.manager.zones().signing().old_written(&mark);

    let wall = &server.hands.wall;
    wall.store(T0 - 86_400, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(stands(&server).reason, StopReason::Clock);
    wall.store(T0, std::sync::atomic::Ordering::SeqCst);

    forward(&server, "route", "org");
    assert_eq!(stands(&server), said(StopReason::ParentRouted, None));
    assert_eq!(
        shown(&server, &public_id()).parent_kind,
        Some(ParentKind::Routed)
    );
}

/// The read names the parent of a name as the looks take it, and a name of local use has no wait.
/// Breaks: each name reads as public. The end of the signing of a local name reads as a wait.
#[test]
fn the_read_names_the_parent_of_a_name() {
    let disk = public();
    let server = disk.start(T0);
    let shown_public = shown(&server, &public_id());
    assert_eq!(shown_public.parent_kind, Some(ParentKind::Public));

    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let local = shown(&server, &id());
    assert_eq!(local.parent_kind, Some(ParentKind::LocalUse));
    let stands = local.stop_wait.unwrap();
    assert_eq!((stands.reason, stands.times), (StopReason::LocalUse, None));
    forward(&server, "route", "test");
    let routed = shown(&server, &id());
    assert_eq!(routed.parent_kind, Some(ParentKind::Routed));
    assert_eq!(routed.stop_wait.unwrap().reason, StopReason::ParentRouted);
    // A freeze is refused before the looks are asked.
    super::thaws::freeze(&server);
    let frozen = shown(&server, &id()).stop_wait.unwrap();
    assert_eq!(frozen.reason, StopReason::Frozen);
}

/// The read warns of no proof of time until a person resumes the clock, and not where a time client
/// set it.
/// Breaks: the resume is not read. The gate is not read.
#[test]
fn the_time_warning_ends_with_a_resume() {
    let disk = public();
    let server = disk.start(T0);
    let warns = |gate| {
        let signing = server.manager.zones().signing();
        let shown = signing.shown(&public_id(), gate, None).unwrap();
        shown.warnings.contains(&SignWarning::NoProofOfTime)
    };
    assert!(warns(tadoru_core::Clock::Assumed));
    assert!(!warns(tadoru_core::Clock::Synchronized));
    server
        .manager
        .signing_clock
        .get()
        .unwrap()
        .resume()
        .unwrap();
    assert!(!warns(tadoru_core::Clock::Assumed));
}
