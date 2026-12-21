//! Thirty days of renewals of certificates against the ledger arm: each day an ACME add and its
//! removal, and a tick of the real rounds every 3 hours, with a wall clock and an instant of the
//! test that move together.

#![allow(clippy::unwrap_used)]

use std::time::{Duration, Instant};
use tadoru_core::UnixSeconds;

use dns_proto::Name;
use tadoru_core::acme::{AcmeOutcome, acme_id};

use super::journals::{OWNER, VALUE, acme_serving, try_add};
use crate::command::journal::acme::AcmeRecord;

const DAY: i64 = 24 * 60 * 60;
const WALL: i64 = 1_800_000_000;
/// 7 days and 1 hour of frame time.
const HOLD: i64 = 7 * DAY + 3_600;

/// Thirty days of renewals keep the rows of the last 7 days and 1 hour of frame time. An add of
/// day 0 that no removal lets go stays all the time. Every other row goes once the frame time is
/// more than 7 days and 1 hour past its stamp, which the first tick after its finish writes.
/// Breaks: the cutoff of 7 days alone, which takes the rows of day 23 at the first of the last two
/// ticks, a margin of 2 hours, which keeps them at the second, and a held add taken.
#[test]
fn thirty_days_of_renewals_keep_the_rows_of_the_last_7_days_and_1_hour() {
    let (_dir, manager, live) = acme_serving();
    let start = Instant::now();
    let held = acme_id();
    let other = "A".repeat(43);
    let record = AcmeRecord::add(&live.load(), "example.test", &other).unwrap();
    assert_eq!(
        manager
            .zones()
            .submit_acme_record(record, held.clone(), UnixSeconds::new(WALL)),
        AcmeOutcome::Applied
    );
    let zone = zone::ZoneId::new("example-test").unwrap();
    let owner = Name::from_text(OWNER).unwrap();
    let mut renewals = Vec::new();
    let mut seconds = 0;
    while seconds <= 30 * DAY {
        let wall = WALL + seconds;
        if seconds % DAY == 0 {
            let (add, removal) = (acme_id(), acme_id());
            assert_eq!(try_add(&manager, &live, &add, wall), AcmeOutcome::Applied);
            let remove = AcmeRecord::remove(zone.clone(), owner.clone(), VALUE, add.clone());
            assert_eq!(
                manager.zones().submit_acme_record(
                    remove.unwrap(),
                    removal.clone(),
                    UnixSeconds::new(wall + 60)
                ),
                AcmeOutcome::Applied
            );
            renewals.push((seconds / DAY, add, removal));
        }
        let at = start + Duration::from_secs((seconds + 120).unsigned_abs());
        manager.prune_rounds(&|| UnixSeconds::new(wall + 120), &|| false, &|| at, 0);
        seconds += 3 * 3_600;
    }
    // A tick half an hour later, at 30 days and 1,920 s of frame time, inside the hour that the
    // margin adds, keeps the rows of day 23. A tick at 30 days and 3,721 s, a second past that hour
    // for them, takes them. The rows of day d have the stamp of d days and 120 s.
    for last in [30 * DAY + 1_920, 30 * DAY + 3_721] {
        let at = start + Duration::from_secs(last.unsigned_abs());
        manager.prune_rounds(&|| UnixSeconds::new(WALL + last), &|| false, &|| at, 0);
        let cutoff = last - 120 - HOLD;
        for (day, add, removal) in &renewals {
            let stays = day * DAY >= cutoff;
            assert_eq!(stays, *day >= 23 + i64::from(last > 30 * DAY + 3_600));
            for id in [add, removal] {
                let present = manager.control.get(id).unwrap().is_some();
                assert_eq!(present, stays, "day {day} at {last}");
            }
        }
    }
    assert!(
        manager.control.get(&held).unwrap().is_some(),
        "the held add"
    );
}
