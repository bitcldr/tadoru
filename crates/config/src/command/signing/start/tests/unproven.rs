//! A zone that a start stopped because the disk took no write for its proof comes back with no restart.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use dns_proto::{RData, RecordType};
use zone::journal::{Added, Transaction};
use zone_store::journal::Journal;

use super::*;
use crate::command::applying::owner::State;

fn owes(manager: &ConfigManager) -> bool {
    manager.locked_for_tests(|locked| locked.unsettled().owes())
}

fn try_again(manager: &ConfigManager, offset: i64) {
    manager.settle_signing(UnixSeconds::new(NOW + offset));
}

/// How `alpha.test` and `example.test` answer, by the first word of a stop.
fn both(live: &Live) -> [String; 2] {
    [ALPHA, APEX].map(|apex| word(&answers(live, apex)).to_owned())
}

fn zone_at(live: &Live, apex: &str) -> Arc<Zone> {
    let zones = live.snapshot().zones.clone();
    let apex = Name::from_text(apex).unwrap();
    Arc::clone(zones.at_apex(&apex).unwrap())
}

/// Two zones wait, and the disk takes the write of one of them. That one answers, and the other one stays
/// as it is. Later the other one comes back too, and the first one stays the very zone that it was.
/// Breaks: a try that failed ends the pass. The set is made from the disk for every zone.
#[test]
fn each_zone_comes_back_by_itself() {
    let (fixture, ..) = with_alpha(0);
    fixture.prepare(3, fixture.frame.clone());
    stop_writes(&fixture, "");
    let (manager, live) = fixture.start().unwrap();
    let stopped = || String::from(STOP_FILES);
    let serves = || String::from("serves");
    assert_eq!(both(&live), [stopped(), stopped()]);
    // The zone that fails is the first one of the pass.
    for (fails, now) in [(true, [stopped(), serves()]), (false, [serves(), serves()])] {
        let other = zone_at(&live, APEX);
        let_writes(&fixture);
        if fails {
            fail_writes(&fixture, "WHEN OLD.name LIKE 'alpha.test%'", TAKES_NONE);
        }
        try_again(&manager, 20);
        assert_eq!(both(&live), now, "{fails}");
        if fails {
            assert!(owes(&manager));
        } else {
            assert!(Arc::ptr_eq(&other, &zone_at(&live, APEX)));
        }
    }
    assert!(!owes(&manager));
}

/// A read of the journal that failed says nothing of it, so the zone waits for the next try. A journal
/// that is damaged stops the zone for that, and no later try looks at it again.
/// Breaks: each reason counts as damage. Damage keeps the zone in the list.
#[test]
fn a_journal_that_does_not_read_is_not_a_damaged_one() {
    use std::os::unix::fs::PermissionsExt as _;
    for is_damaged in [false, true] {
        let fixture = prepared("frame");
        stop_writes(&fixture, "");
        let (manager, live) = fixture.start().unwrap();
        let_writes(&fixture);
        let journal = fixture.root().join("zones/example-test/updates.jnl");
        let octets = std::fs::read(&journal).unwrap();
        let mode = |mode| {
            std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(mode)).unwrap()
        };
        if is_damaged {
            let mut damaged = octets.clone();
            let last = damaged.len() - 1;
            damaged[last] ^= 1;
            std::fs::write(&journal, damaged).unwrap();
        } else {
            mode(0);
        }
        let before = fixture.serial();
        try_again(&manager, 20);
        let says = answers(&live, APEX);
        assert_eq!(fixture.serial(), before);
        assert_eq!(owes(&manager), !is_damaged, "{says}");
        assert_eq!(word(&says) == STOP_FILES, !is_damaged, "{says}");
        match is_damaged {
            true => std::fs::write(&journal, &octets).unwrap(),
            false => mode(0o600),
        }
        try_again(&manager, 40);
        match is_damaged {
            false => assert_eq!(answers(&live, APEX), "serves"),
            true => {
                assert!(says.contains("then restart the server") && answers(&live, APEX) == says)
            }
        }
        drop(manager);
        assert_eq!(fixture.answers(), "serves", "{is_damaged}");
    }
}

/// Until the clients have the zone, the process keeps its stop, and a panic on that way keeps the zone in
/// the list. The next try gives it.
/// Breaks: the stop goes before the publication. The zone leaves the list before it.
#[test]
fn a_zone_has_its_stop_until_the_clients_have_it() {
    let fixture = prepared("frame");
    stop_writes(&fixture, "");
    let (panics, seen) = (
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicUsize::new(0)),
    );
    let (fails, count) = (Arc::clone(&panics), Arc::clone(&seen));
    let with = |manager: ConfigManager| {
        manager.with_zones_commit(Box::new(move |zones: &Arc<zone::Zones>| {
            let apex = Name::from_text(APEX).unwrap();
            if zones.at_apex(&apex).unwrap().explicit_stop().is_none() {
                count.fetch_add(1, Ordering::SeqCst);
                assert!(
                    !fails.load(Ordering::SeqCst),
                    "a commit that fails, for a test"
                );
            }
        }))
    };
    let (manager, live) = fixture.start_with(with).unwrap();
    let_writes(&fixture);
    let has_stop =
        || manager.locked_for_tests(|locked| locked.zone_book().stop_reason(&id()).is_some());
    assert!(catch_unwind(AssertUnwindSafe(|| try_again(&manager, 20))).is_err());
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    assert_eq!(word(&answers(&live, APEX)), STOP_FILES);
    assert!(owes(&manager) && has_stop());
    panics.store(false, Ordering::SeqCst);
    try_again(&manager, 40);
    assert_eq!(answers(&live, APEX), "serves");
    assert!(!owes(&manager) && !has_stop());
}

/// While a change bars every writer, no zone is tried. It comes back in the first pass after that.
/// Break: the try does not look at the bar.
#[test]
fn no_zone_comes_back_beside_an_open_change() {
    let fixture = prepared("frame");
    stop_writes(&fixture, "");
    let (manager, live) = fixture.start().unwrap();
    let_writes(&fixture);
    let command = CommandId::new("open").unwrap();
    let serial = fixture.serial();
    manager.locked_for_tests(|locked| {
        locked.owner().put(&command, Some(State::Walking));
        locked.retry_unproven(UnixSeconds::new(NOW + 20));
        assert_eq!(word(&answers(&live, APEX)), STOP_FILES);
        assert_eq!(fixture.serial(), serial);
        locked.owner().put(&command, None);
        locked.retry_unproven(UnixSeconds::new(NOW + 40));
    });
    assert_eq!(answers(&live, APEX), "serves");
}

/// Another program appended a transaction to the journal after the start read it. The journal is whole, and
/// it says more than the start proved. So the zone stops, its files and its row stay, and no later try
/// looks at it.
/// Break: the end of the journal is not compared with the one of the start.
#[test]
fn a_journal_with_another_end_brings_no_zone_back() {
    let fixture = prepared("frame");
    stop_writes(&fixture, "");
    let (manager, live) = fixture.start().unwrap();
    let_writes(&fixture);
    let zones = fixture.root().join(crate::ZONES_DIR);
    let (mut journal, reading) = Journal::open_reading(&zones, &id()).unwrap();
    let last = &reading.transactions.last().unwrap().0;
    let of_apex = |added: &&Added| added.record.record_type() == RecordType::SOA;
    let before = last.added.iter().find(of_apex).unwrap().record.clone();
    let mut after = before.clone();
    let serial = last.serial_after.plus(1);
    if let RData::Soa(soa) = &mut after.rdata {
        soa.serial = serial;
    }
    let mut change = zone::Change::default();
    change.removed.push(before);
    change.added.push(after);
    let serials = (last.serial_after, serial);
    let time = NOW.unsigned_abs();
    let more = Transaction::change(last.sequence + 1, serials, time, [7; 16], &change).unwrap();
    journal.append(&more).unwrap();
    drop(journal);
    let (files, serial) = (fixture.octets(), fixture.serial());
    try_again(&manager, 20);
    let says = answers(&live, APEX);
    assert!(says.contains("not the one that the start read"), "{says}");
    assert!(!owes(&manager));
    assert_eq!((fixture.octets(), fixture.serial()), (files, serial));
}
