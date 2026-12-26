//! Random orders of saves, renewals, faults and restarts against a model.

use std::collections::BTreeMap;

use super::*;
use crate::command::signing::run::TurnBudget;
use crate::command::signing::turn::hooks;
use crate::command::{RenewalDue, Renewed};

/// After each step no serial goes back, one serial has one content, and the zone serves the records
/// of the revision that is active, whole. A change that failed never runs, and one that says
/// `activated` was the active revision. After a last restart no decision is open. A renewal wherever a
/// look says that one is due leaves no zone that is due, and each signature that is served is in its
/// time.
/// Breaks: a version whose decision failed is served. Its serial is used again with other records
/// after the row moved. A change with no known end is dropped. A look says of a zone past half of its
/// days that it is not due.
#[test]
fn no_order_of_faults_mixes_two_generations() {
    let mut counts = BTreeMap::new();
    for seed in 1..=10_u64 {
        let mut state = seed.wrapping_mul(0x5851_f42d_4c95_7f2d);
        let mut draw = |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        let (disk, first) = Disk::signed();
        let mut wall = T0;
        let mut server = disk.start(wall);
        let mut contents = BTreeMap::new();
        // The digest of the records that each command would bring.
        let mut asked = Vec::new();
        let (mut last_row, mut serial) = (first, 1_u32);
        let mut steps = Vec::new();
        for step in 0..12 {
            let what = draw(8);
            steps.push(what);
            let case = format!("{seed}, {steps:?}");
            let name = format!("c-{step}");
            let host = u8::try_from(draw(200)).unwrap() + 10;
            // Half of the versions of the saves are made with no lock held.
            let budget = (draw(2) == 0).then_some(TurnBudget::RENEWAL);
            hooks::set_budget(budget);
            match what {
                0..=4 => {
                    serial += 1;
                    match what {
                        1 => server.store(state::SerialWitness::fail_next_write),
                        2 => server.store(state::SerialWitness::fail_next_write_after_commit),
                        3 => BEFORE_POINTER.with(|hook| {
                            *hook.borrow_mut() =
                                Some(Box::new(|_| fail_pointer_sync_for_tests(true)));
                        }),
                        4 => fail_pointer_sync_for_tests(true),
                        _ => {}
                    }
                    let saved = server.edit(&name, serial, host);
                    BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
                    fail_pointer_sync_for_tests(false);
                    let word = match &saved {
                        Ok(_) => "saved",
                        Err(CommandError::NotSettled { .. }) => "open",
                        Err(_) => "refused",
                    };
                    *counts.entry((what, word)).or_insert(0_usize) += 1;
                    let text = records_at(APEX, serial, host);
                    let apex = dns_proto::Name::from_text(APEX).unwrap();
                    let records = Zone::read(id(), apex, &text).unwrap();
                    asked.push((name, records.source_digest()));
                }
                5 => {
                    wall += 10 * DAY;
                    server.hands.wall.store(wall, Ordering::SeqCst);
                    if let Renewed::Moved { serial } = server.renew(wall) {
                        assert!(serial.value() > last_row, "{case}");
                    }
                }
                6 => {
                    let update = server.update(&name, 7 + u8::try_from(step).unwrap());
                    assert!(update.is_ok(), "{case}: {update:?}");
                }
                _ => {
                    drop(server);
                    server = disk.start(wall);
                }
            }
            let row = disk.row(APEX).serial.value();
            assert!(row >= last_row, "{case}");
            last_row = row;
            let serves = server.serves();
            let own = *serves
                .as_ref()
                .unwrap_or_else(|why| panic!("{case}: {why}"));
            assert!(own <= row, "{case}");
            let digest = server.zone().digest();
            assert_eq!(*contents.entry(own).or_insert(digest), digest, "{case}");
        }
        drop(server);
        let server = disk.start(wall);
        let case = format!("{seed}, {steps:?}");
        assert!(!disk.is_open(), "{case}");
        assert_eq!(server.serves(), Ok(disk.row(APEX).serial.value()), "{case}");
        // Past half of the days, and before the end of a signature.
        wall += 10 * DAY;
        server.hands.wall.store(wall, Ordering::SeqCst);
        let row = disk.row(APEX).serial.value();
        assert_eq!(made_new(&server, wall), None, "{case}");
        assert!(disk.row(APEX).serial.value() > row, "{case}");
        let now = at_second(wall);
        let times = server.zone().signature_times(now).unwrap();
        assert!(times.hold_at(now), "{case}");
        assert!(disk.row(APEX).serial.value() >= last_row, "{case}");
        // A change that came while another one was open has no row.
        let state = |name: &str| {
            let id = CommandId::new(name).unwrap();
            server.manager.control.get(&id).unwrap()
        };
        for (name, _) in &asked {
            let Some(row) = state(name) else {
                continue;
            };
            let is_final = matches!(row.state, CommandState::Activated | CommandState::Failed);
            assert!(is_final, "{case}, {name}: {row:?}");
        }
        // The last change that became active gave the records.
        let active = asked
            .iter()
            .rfind(|(name, _)| state(name).is_some_and(|row| row.state == CommandState::Activated));
        if let Some((name, digest)) = active {
            assert_eq!(server.zone().source_digest(), *digest, "{case}, {name}");
        }
    }
    hooks::clear();
    for fault in [
        (0, "saved"),
        (1, "refused"),
        (2, "saved"),
        (3, "open"),
        (4, "refused"),
    ] {
        assert!(counts.contains_key(&fault), "{fault:?}: {counts:?}");
    }
}

fn at_second(seconds: u64) -> std::time::SystemTime {
    std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds)
}

/// Renew each zone that a look says is due at `wall`, as the task does, and give one that is due after
/// that.
fn made_new(server: &Server, wall: u64) -> Option<crate::command::Renewal> {
    let signing = server.manager.zones().signing();
    let mut seen = crate::command::SeenVersions::default();
    let now = at_second(wall);
    for _ in 0..3 {
        signing.settle_open(at(60));
        let mut found = signing.renewals(&mut seen, now).into_iter();
        let is_due = |due| match due {
            RenewalDue::Now => true,
            RenewalDue::At(at) => at <= now,
            // Nothing holds or stops the zone, and no change is open after a restart.
            RenewalDue::Never => panic!("a zone that nothing holds is never due"),
        };
        let due = found.find(|renewal| is_due(renewal.due))?;
        assert_eq!(due.zone, id());
        server.renew(wall);
    }
    signing.renewals(&mut seen, now).pop()
}
