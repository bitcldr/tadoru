//! The first signature of a zone whose serial leaves too few serials for a signed zone.

use dns_proto::Serial;

use super::brought::Bare;
use super::firsts::First;
use super::on::{on, with_new_key};
use super::*;
use crate::command::Renewed;
use crate::command::signing::guard::hooks::with_later_build;
use crate::command::signing::on::SignOnError;
use crate::command::witness::tests::offline;

const BOUND: u32 = (1 << 31) - 1;
const WAY_OUT: &str = "tadoru zone witness reset example.test";
const TURN_ON: &str = "Then turn the signing on";
const SIGNS_ITSELF: &str = "Then the server signs the zone";

/// Move the first serial of the history back, so that the serial of the zone leaves `left`.
fn leaves(disk: &Disk, left: u32) {
    let store = state::testing::witness(&state_root(&disk.dir)).unwrap();
    let row = disk.row(APEX);
    let ahead = BOUND - left;
    let first = Serial::new(row.serial.value().wrapping_sub(ahead));
    store.write_row_as_is(&WitnessRow { first, ..row }).unwrap();
}

/// A zone with no signature whose serial leaves one serial less than a signed zone needs is not turned
/// on, by the command, a save and a dry run, with a key and with none. The refusal names the way out,
/// and nothing of the change stays. With one serial more, it is turned on.
/// Breaks: the room is not asked, by the command or by the save. The limit is one off.
#[test]
fn a_zone_with_too_few_serials_is_not_turned_on() {
    for has_key in [false, true] {
        let zone = Bare::new(has_key);
        leaves(&zone.disk, zone::SIGNED_ROOM - 1);
        let server = zone.start();
        for ask in [on(), with_new_key()] {
            let refused = server.refuses(&zone.keys, &ask, "on");
            assert!(
                matches!(refused, SignOnError::NoSerialRoom { .. }),
                "{refused}"
            );
            let says = refused.to_string();
            assert!(says.contains(WAY_OUT), "{says}");
            assert!(says.contains("leaves 33554431 serials"), "{says}");
            assert!(says.contains("the last serial of example.test"), "{says}");
            assert!(says.ends_with(TURN_ON), "{says}");
        }
        let policy = || replace(META, &signed_for(14));
        let dry = server
            .manager
            .check(&command("dry", policy()), false, at(20));
        for refused in [
            server.save("save", policy()).map(drop),
            dry.outcome.map(drop),
        ] {
            let refused = refused.unwrap_err().to_string();
            assert!(refused.contains(WAY_OUT), "{refused}");
            assert!(refused.contains(TURN_ON), "{refused}");
        }
        assert_eq!(zone.keys.octets(NEXT), None);
        assert_eq!(zone.keys.identity(CURRENT), zone.from);
        assert!(server.zone().signed().is_none() && server.serves().is_ok());
        drop(server);

        leaves(&zone.disk, zone::SIGNED_ROOM);
        let server = zone.start();
        assert!(server.on("k", &on()).is_ok());
        assert!(server.zone().signed().is_some());
    }
}

/// The way out that the refusal names. A zone with no signature takes the last serial of its history, as
/// a client can ask for. The reset with the server stopped gives it a new history at that serial. The
/// zone serves on, it is turned on, and its next signatures come.
/// Break: the reset keeps the first serial.
#[test]
fn a_new_history_lets_the_zone_be_turned_on() {
    let zone = Bare::new(false);
    let server = zone.start();
    let last = zone.disk.row(APEX).first.value() + BOUND;
    server.edit("far", last, 9).unwrap();
    assert_eq!(server.serves(), Ok(last));
    let refused = server.on("k1", &on()).unwrap_err();
    assert!(
        refused.to_string().contains("leaves 0 serials"),
        "{refused}"
    );
    drop(server);

    offline(&zone.disk.dir, NOW + 30, |manager| {
        let reset = manager.witness().reset_witness(APEX, "uid:1000", at(30));
        let after = reset.unwrap().rows[0].new.unwrap();
        assert_eq!(
            (after.first, after.serial),
            (Serial::new(last), Serial::new(last))
        );
    });
    let server = zone.start();
    assert_eq!(server.serves(), Ok(last));
    assert!(server.zone().signed().is_none());
    server.on("k2", &on()).unwrap();
    assert_eq!(server.serves(), Ok(last + 1));
    assert!(server.zone().signed().is_some());
    let renewed = server.renew(T0 + 20 * 24 * 60 * 60);
    assert!(matches!(renewed, Renewed::Moved { .. }), "{renewed:?}");
    assert_eq!(server.serves(), Ok(last + 2));
}

/// A zone that waits for its first signature gets none in that room, by a change of its keys and by a
/// renewal, which waits for a change of the zone. A zone with no row has all serials and is signed.
/// Breaks: the change of keys does not ask. A zone with no row is refused.
#[test]
fn a_zone_that_waits_for_its_signature_needs_the_room_too() {
    let first = First::new((true, true));
    leaves(&first.disk, 5);
    let server = first.start();
    let refused = server.change("k").unwrap_err().to_string();
    assert!(refused.contains(WAY_OUT), "{refused}");
    assert!(refused.contains(SIGNS_ITSELF), "{refused}");
    let renewed = server.renew(T0);
    let Renewed::Refused(why) = &renewed else {
        panic!("{renewed:?}");
    };
    assert!(why.to_string().contains(WAY_OUT), "{why}");
    assert!(why.to_string().ends_with(SIGNS_ITSELF), "{why}");
    assert_eq!(why.try_again(), crate::command::TryAgain::AtAChange);
    first.waits(&server, first.from, "a renewal");

    let first = First::new((false, true));
    let server = first.start();
    assert!(server.change("k").is_ok());
    assert!(server.zone().signed().is_some());
}

/// One save turns the signing on and writes a serial that leaves too few. The refusal names the lower
/// serial as the way out, because a new history does not help. With the last serial that leaves enough,
/// the same save signs the zone with it.
/// Breaks: only the last serial of the zone is asked. The way out is always the new history.
#[test]
fn a_save_that_moves_the_serial_into_the_room_is_not_signed() {
    let zone = Bare::new(true);
    let server = zone.start();
    let row = zone.disk.row(APEX);
    let far = row.first.value() + BOUND - zone::SIGNED_ROOM;
    let save = |serial| {
        Payload::Batch(vec![
            replace(META, &signed_for(14)),
            replace(RECORDS, &records_at(APEX, serial, 9)),
        ])
    };
    for serial in [far + 1, row.first.value() + BOUND] {
        let refused = server
            .save(&format!("far{serial}"), save(serial))
            .unwrap_err()
            .to_string();
        let says = format!("the serial in the records of example.test. is {serial}");
        assert!(refused.contains(&says), "{refused}");
        let last = format!("The last serial of the zone is {}", row.serial);
        assert!(refused.contains(&last), "{refused}");
        assert!(refused.contains(TURN_ON), "{refused}");
        assert!(!refused.contains(WAY_OUT), "{refused}");
        assert!(server.zone().signed().is_none(), "{serial}");
        assert_eq!(zone.disk.row(APEX), row, "{serial}");
    }
    server.save("near", save(far)).unwrap();
    assert!(server.zone().signed().is_some());
    assert_eq!(server.serves(), Ok(far));
}

/// The same edit of a zone that waits for its first signature, with the server stopped. The renewal
/// after the start does not sign it, and a lower serial in the file lets it.
/// Break: only the last serial of the zone is asked.
#[test]
fn a_renewal_takes_no_first_serial_in_that_room() {
    let first = First::new((true, true));
    let row = first.disk.row(APEX);
    let writes = |serial, offset| {
        offline(&first.disk.dir, NOW + offset, |manager| {
            let edit = replace(RECORDS, &records_at(APEX, serial, 9));
            let edit = command(&format!("e{offset}"), edit);
            with_later_build(|| manager.submit(edit, at(offset))).unwrap();
        });
    };
    writes(row.first.value() + BOUND, 5);
    let server = first.start();
    assert_eq!(first.disk.row(APEX), row);
    let renewed = server.renew(T0);
    let Renewed::Refused(why) = &renewed else {
        panic!("{renewed:?}");
    };
    let why = why.to_string();
    assert!(why.contains("the serial in the records of"), "{why}");
    assert!(why.ends_with(SIGNS_ITSELF), "{why}");
    assert!(server.zone().signed().is_none());
    drop(server);

    let near = row.serial.value() + 7;
    writes(near, 6);
    let server = first.start();
    let renewed = server.renew(T0);
    assert!(matches!(renewed, Renewed::Moved { .. }), "{renewed:?}");
    assert_eq!(server.serves(), Ok(near));
}

/// A signed zone in that room is no first one: a repeat of the turning on, an edit, a change of its
/// settings and a renewal go on after a start.
/// Break: the room is asked of each zone.
#[test]
fn a_signed_zone_with_few_serials_goes_on() {
    let zone = Bare::new(true);
    let server = zone.start();
    server.on("k", &on()).unwrap();
    drop(server);
    leaves(&zone.disk, 20);
    let server = zone.start();
    let serial = server.serves().unwrap();
    assert!(server.on("again", &on()).is_ok());
    server.edit("edit", 5, 9).unwrap();
    server.save("days", replace(META, &signed_for(20))).unwrap();
    let renewed = server.renew(T0 + 30 * 24 * 60 * 60);
    assert!(matches!(renewed, Renewed::Moved { .. }), "{renewed:?}");
    let last = server.serves().unwrap();
    assert!(serial < last && last <= serial + 20, "{serial}, {last}");
}
