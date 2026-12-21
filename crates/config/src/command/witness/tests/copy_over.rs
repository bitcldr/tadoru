//! The transport of a copy across a load, a check and a start: the stamp of a load names the
//! transport that the header of its staged copy names, a check keeps it, and a start reads it from
//! the header, `tcp` where the header names none. A word that this build does not know serves.

use std::net::SocketAddr;

use super::copies::*;
use super::*;
use crate::command::copies::{CheckDone, CopyLoaded, CopyTransfer, LoadRefused};
use zone::copy::{Copy, CopyHeader, CopyOver, CopyStamp, StoredOver};
use zone_store::secondary_copies::{Checked, damaged_path, path};

const TCP: StoredOver = StoredOver::Known(CopyOver::Tcp);
const TLS: StoredOver = StoredOver::Known(CopyOver::Tls);
const QUIC: StoredOver = StoredOver::Known(CopyOver::Quic);

/// The second primary of the zone of [`two_primaries`], which a whole transfer at the same serial
/// comes from.
fn other() -> SocketAddr {
    "192.0.2.54:53".parse().unwrap()
}

/// The secondary `copy.test` of [`secondary`] with a second primary, [`other`].
fn two_primaries() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, _live) = serving();
    drop(manager);
    let writer = ConfigManager::open(&roots_of(&dir)).unwrap();
    writer.recover(UnixSeconds::new(NOW)).unwrap();
    let meta = copy_meta(&["192.0.2.53", "192.0.2.54"]);
    generation(&writer, "secondary", meta, NOW + 10);
    drop(writer);
    let (manager, live) = start(&dir, NOW + 100);
    (dir, manager, live)
}

/// The whole copy `copy` from `from` over `over`, staged as the refresh task stages it, at `now`.
fn load_over(
    manager: &ConfigManager,
    copy: Copy,
    from: SocketAddr,
    over: CopyOver,
    now: i64,
) -> Result<CopyLoaded, LoadRefused> {
    let mut load = load_from(manager, copy.clone(), from, CopyTransfer::Whole, now);
    load.staged = zone_store::secondary_copies::stage_keyed(
        &manager.roots.state.path,
        &copy_id(),
        &copy,
        from,
        at(now),
        load.expires,
        zone::copy::CopyMark::Off,
        None,
        over,
    )
    .unwrap();
    assert_eq!(load.staged.over(), over);
    manager.zones().load_copy(load, UnixSeconds::new(now))
}

/// The stamp that the book holds and the set serves, which are one stamp.
fn stamp(manager: &ConfigManager, live: &Live) -> CopyStamp {
    let held = manager
        .zones()
        .held_copy(&copy_id())
        .unwrap()
        .stamp()
        .clone();
    let snapshot = live.snapshot();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &copy_id())
        .unwrap();
    assert_eq!(
        zone.copy_stamp(),
        Some(&held),
        "the book and the set hold one stamp"
    );
    held
}

/// The header of the copy on the disk.
fn header_on_disk(manager: &ConfigManager) -> CopyHeader {
    let text = std::fs::read_to_string(path(&manager.roots.state.path, &copy_id())).unwrap();
    CopyHeader::read(&text).unwrap()
}

fn bytes_on_disk(dir: &tempfile::TempDir) -> Vec<u8> {
    std::fs::read(path(&state_root(dir), &copy_id())).unwrap()
}

fn state_root(dir: &tempfile::TempDir) -> std::path::PathBuf {
    roots_of(dir).state.path
}

/// A load over TLS stamps `tls` in memory and on the disk, a check keeps it with the
/// primary of the load, and a start reads it back from the header, as a check after the start
/// keeps it too. Breaks: the stamp of a load built with `tcp`; the start that takes `tcp`.
#[test]
fn a_load_over_tls_keeps_its_transport_across_a_check_and_a_restart() {
    let (dir, manager, live) = two_primaries();
    let loaded = load_over(
        &manager,
        copy_of(5, ""),
        primary(),
        CopyOver::Tls,
        NOW + 200,
    );
    assert!(
        matches!(loaded, Ok(CopyLoaded::Served { .. })),
        "{loaded:?}"
    );
    assert_eq!(stamp(&manager, &live).over(), TLS);
    assert_eq!(header_on_disk(&manager).over(), TLS);
    let check = Checked::new(
        Serial::new(5),
        at(NOW + 300),
        at(NOW + 300 + i64::from(WEEK)),
        other(),
    );
    let checked = manager
        .zones()
        .checked(&copy_id(), &check, UnixSeconds::new(NOW + 300));
    assert_eq!(checked.unwrap(), CheckDone::Checked);
    let after = stamp(&manager, &live);
    assert_eq!((after.from(), after.over()), (primary(), TLS));
    assert_eq!(after.checked(), at(NOW + 300));
    drop(manager);
    let (manager, live) = start(&dir, NOW + 400);
    let started = stamp(&manager, &live);
    assert_eq!((started.from(), started.over()), (primary(), TLS));
    assert_eq!(started.checked(), at(NOW + 300));
    let checked = manager
        .zones()
        .checked(&copy_id(), &check, UnixSeconds::new(NOW + 500));
    assert_eq!(checked.unwrap(), CheckDone::Checked);
    assert_eq!(stamp(&manager, &live).over(), TLS);
}

/// A whole transfer at the serial that serves, from another primary over QUIC, writes its own
/// primary and transport in the header on the disk, and the stamp that serves keeps the pair of the
/// first transfer until a restart, which reads the pair of the file. Breaks: the kept stamp built
/// from the stage; a start that takes the transport from elsewhere than the header.
#[test]
fn a_transfer_at_the_same_serial_moves_the_transport_on_the_disk_and_at_a_restart() {
    let (dir, manager, live) = two_primaries();
    load_over(
        &manager,
        copy_of(5, ""),
        primary(),
        CopyOver::Tls,
        NOW + 200,
    )
    .unwrap();
    let loaded = load_over(&manager, copy_of(5, ""), other(), CopyOver::Quic, NOW + 240);
    assert!(
        matches!(loaded, Ok(CopyLoaded::Current { .. })),
        "{loaded:?}"
    );
    let header = header_on_disk(&manager);
    assert_eq!((header.from(), header.over()), (other(), QUIC));
    let kept = stamp(&manager, &live);
    assert_eq!((kept.from(), kept.over()), (primary(), TLS));
    drop(manager);
    let (manager, live) = start(&dir, NOW + 400);
    let started = stamp(&manager, &live);
    assert_eq!((started.from(), started.over()), (other(), QUIC));
}

/// A load over TCP writes no line of the transport, a start reads `tcp`, and the start leaves
/// the bytes of the file as they were. Break: a read at the start that adds a comment line to the
/// file.
#[test]
fn a_copy_over_tcp_starts_as_tcp_and_keeps_its_bytes() {
    let (dir, manager, live) = secondary();
    load_over(
        &manager,
        copy_of(5, ""),
        primary(),
        CopyOver::Tcp,
        NOW + 200,
    )
    .unwrap();
    assert_eq!(stamp(&manager, &live).over(), TCP);
    drop(manager);
    let before = bytes_on_disk(&dir);
    assert!(!String::from_utf8_lossy(&before).contains(";over="));
    let (manager, live) = start(&dir, NOW + 400);
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    assert_eq!(stamp(&manager, &live).over(), TCP);
    drop(manager);
    assert_eq!(bytes_on_disk(&dir), before);
}

/// A copy whose header names a word that this build does not know, as a later build can write
/// it, serves at a start with the transport `unknown`: no move aside, the bytes of the file stay,
/// and the deadline is the one of the header. Break: refuse an unknown word.
#[test]
fn a_copy_with_a_word_that_this_build_does_not_know_serves_at_a_start() {
    let (dir, manager, _live) = secondary();
    load_over(
        &manager,
        copy_of(5, ""),
        primary(),
        CopyOver::Tls,
        NOW + 200,
    )
    .unwrap();
    drop(manager);
    let file = path(&state_root(&dir), &copy_id());
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("\n;over=tls\n"), "{text}");
    let later = text.replacen("\n;over=tls\n", "\n;over=doh9\n", 1);
    std::fs::write(&file, &later).unwrap();
    let (manager, live) = start(&dir, NOW + 400);
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    let started = stamp(&manager, &live);
    assert_eq!(
        (started.from(), started.over()),
        (primary(), StoredOver::Unknown)
    );
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    assert_eq!(
        held.deadline().at(),
        CopyHeader::read(&later).unwrap().expires()
    );
    assert!(!damaged_path(&state_root(&dir), &copy_id()).exists());
    drop(manager);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), later);
}
