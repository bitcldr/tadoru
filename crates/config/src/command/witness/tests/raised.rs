//! A signed zone after a restore, from the refusal of `accept` to the copy of its secondary: the
//! printed raise runs as it is, the server signs a version past the raised row, and a secondary
//! admits that version. The copy goes from one to the other in memory, so this shows its admission
//! and not its transfer over the network.

use tadoru_core::Clock;
use zone::copy::Copy;

use super::copies::{copy_apex, copy_id, copy_of, load, secondary, standing};
use super::restore_frozen::{checked, preflight_of};
use super::signed::{accept, left_out, put_row, raise};
use super::sweeps::clock_with;
use super::thaws::{freeze, thaw};
use super::*;
use crate::command::signing::guard::hooks::with_later_build;
use crate::command::signing::guard::tests::{adopted, signed_meta};
use crate::command::signing::lost::tests::Keys;
use crate::command::signing::renew::Renewed;

const LAB: &str =
    "$TTL 300\n@ IN SOA ns admin 7 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.7\n";

/// A node that signs `copy.test`, whose source has the serial `source`. A restore left its row fenced
/// at `row`, and no signed version is on its disk. With it, the octets of its key file.
fn restored(source: u32, row: u32) -> (tempfile::TempDir, Vec<u8>) {
    let meta = signed_meta().replace("example.test", "copy.test");
    let records = LAB.replace("admin 7 ", &format!("admin {source} "));
    let dir = adopted(
        "name = \"example.test\"\nkind = \"primary\"\n",
        &[
            ("zones/copy-test/zone.toml", meta.as_str()),
            ("zones/copy-test/records.zone", records.as_str()),
            (
                "zones/lab-test/zone.toml",
                "name = \"lab.test\"\nkind = \"primary\"\n",
            ),
            ("zones/lab-test/records.zone", LAB),
        ],
    );
    put_row(&dir, "copy.test", row, WitnessState::Fenced);
    let (key, _) = crate::command::witness::restore_keys::key_file_for_tests(&copy_apex());
    (dir, key)
}

/// [`signs_in`] with the server stopped again.
fn signs(dir: &tempfile::TempDir, key: &[u8], now: i64) -> (u32, Copy) {
    let (_manager, _live, signed) = signs_in(dir, key, now);
    signed
}

/// Start the node of `dir` and give `copy.test` its signatures, as the server does. It gives the
/// server, the serial that the zone serves then, and its transfer.
fn signs_in(
    dir: &tempfile::TempDir,
    key: &[u8],
    now: i64,
) -> (ConfigManager, Arc<Live>, (u32, Copy)) {
    let (manager, live, _witness, replayed) = started(dir, now, |_| {});
    replayed.unwrap();
    let stop = stop_in(&live, "copy-test").unwrap();
    assert!(stop.is_some(), "it serves with no signature");
    let keys = Keys::default().loading(&copy_id(), key.to_vec());
    let manager = keys.given(manager);
    let wall = u64::try_from(now).unwrap() + 60;
    let (_clock_dir, clock) = clock_with(wall, Clock::Synchronized);
    let renewed = manager.zones().renew_signatures(&copy_id(), &clock);
    let Renewed::Moved { serial } = renewed else {
        panic!("{renewed:?}");
    };
    let zones = live.snapshot().zones.clone();
    let zone = zones.iter().find(|zone| *zone.id() == copy_id()).unwrap();
    assert_eq!(zone.served_soa().serial, serial);
    let mut records: Vec<_> = zone.transfer_order().cloned().collect();
    // The second SOA record ends a transfer, and no copy has it.
    records.pop();
    let copy = Copy::whole_signed(copy_id(), copy_apex(), records).unwrap();
    (manager, live, (serial.value(), copy))
}

/// The serial of the source says nothing of the one that was served, so `accept` writes no row and
/// prints the raise. That command runs as it is. The node then signs one past the raised row, or at
/// the serial of its source where that is ahead. A secondary behind the row, at it, or with no copy
/// admits the version. One that is ahead of the raise keeps what it has, and a second raise to
/// its serial brings the zone past it. Break: the version counts from the source, or takes the
/// serial of the raise.
#[test]
fn a_raised_signed_zone_reaches_each_secondary() {
    const ROW: u32 = 500;
    const RAISED: u32 = ROW + 10_000;
    let _open = settings::open_signing_for_tests();
    for source in [7, 100_000, 3_000_000_000] {
        let (dir, key) = restored(source, ROW);
        let accepted = accept(&dir);
        assert!(accepted.written.is_none());
        let why = left_out(&accepted, "copy-test").unwrap();
        let printed = why.split("raise copy.test. ").nth(1).unwrap();
        let serial: u32 = printed.split('`').next().unwrap().parse().unwrap();
        assert_eq!(serial, RAISED, "{why}");
        raise(&dir, "copy.test", Serial::new(serial), None).unwrap();
        let (served, version) = signs(&dir, &key, NOW + 60);
        let wanted = match Serial::new(source).is_ahead_of(Serial::new(RAISED)) {
            true => source,
            false => RAISED + 1,
        };
        assert_eq!(served, wanted, "{source}");

        let ahead = served + 1_000;
        for held in [None, Some(ROW - 100), Some(ROW), Some(ahead)] {
            let (_dir, manager, live) = secondary();
            if let Some(held) = held {
                load(&manager, copy_of(held, ""), NOW + 200).unwrap();
            }
            let loaded = load(&manager, version.clone(), NOW + 300);
            let stands = || standing(&manager, &live).0.unwrap();
            if held != Some(ahead) {
                assert!(loaded.is_ok(), "{held:?}: {loaded:?}");
                assert_eq!(stands(), (served, None), "{held:?}");
                continue;
            }
            assert!(loaded.is_err());
            assert_eq!(stands(), (ahead, None));
            raise(&dir, "copy.test", Serial::new(ahead), None).unwrap();
            let (past, version) = signs(&dir, &key, NOW + 400);
            assert_eq!(past, ahead + 1);
            load(&manager, version, NOW + 500).unwrap();
            assert_eq!(stands(), (past, None));
        }
    }
}

/// A frozen signed zone whose row lies half the serial space past the head of its journal comes back
/// after a restore: the restore takes its journal, the printed raise runs, the start signs one past
/// it with the zone still frozen, and the thaw ends the freeze. The thaw has no edit, so it moves no
/// row, and a restart serves the same version. Breaks: a restore, a raise or a thaw that counts from
/// the head of the journal.
#[test]
fn a_frozen_signed_zone_far_past_its_head_comes_back() {
    const HEAD: u32 = 7;
    const FAR: u32 = HEAD + (1 << 31) - 1;
    let _open = settings::open_signing_for_tests();
    let (dir, key) = restored(HEAD, HEAD);
    raise(&dir, "copy.test", Serial::new(HEAD + 1), None).unwrap();
    let (manager, live, _) = signs_in(&dir, &key, NOW + 50);
    // No freeze of a signed zone is taken yet. A restore can bring one.
    with_later_build(|| freeze(&manager, "copy-test", NOW + 60));
    drop((manager, live));

    assert!(checked(&dir, &preflight_of(&[("copy.test", FAR)]), false).is_empty());
    let mut fenced = row(&rows_of(&dir), "copy.test").unwrap().clone();
    (fenced.first, fenced.serial) = (Serial::new(FAR), Serial::new(FAR));
    fenced.state = WitnessState::Fenced;
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    store.write_row_as_is(&fenced).unwrap();
    drop(store);
    // No archive holds the signed version.
    let zone = state_root(&dir).join(crate::ZONES_DIR).join("copy-test");
    std::fs::remove_file(zone.join("signed.zone")).unwrap();

    let raised = FAR + 10_000;
    let why = left_out(&accept(&dir), "copy-test").unwrap().to_owned();
    assert!(
        why.contains(&format!("raise copy.test. {raised}`")),
        "{why}"
    );
    raise(&dir, "copy.test", Serial::new(raised), None).unwrap();

    let frozen = |live: &Live| {
        let zones = live.snapshot().zones.clone();
        let zone = zones.iter().find(|zone| *zone.id() == copy_id()).unwrap();
        (zone.frozen().is_some(), zone.served_soa().serial.value())
    };
    let (manager, live, (served, _)) = signs_in(&dir, &key, NOW + 100);
    assert_eq!(served, raised + 1);
    assert_eq!(frozen(&live), (true, served));
    let thawed = thaw(&manager, "copy-test", NOW + 200, false).unwrap();
    assert!(
        matches!(thawed, crate::command::Thaw::Made(_)),
        "{thawed:?}"
    );
    assert_eq!(frozen(&live), (false, served));
    drop((manager, live));
    let (_manager, live, _witness, replayed) = started(&dir, NOW + 300, |_| {});
    replayed.unwrap();
    assert_eq!(stop_in(&live, "copy-test"), Some(None));
    assert_eq!(frozen(&live), (false, served));
}
