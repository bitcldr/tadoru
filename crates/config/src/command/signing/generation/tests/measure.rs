//! The memory of a save that signs two zones of 100,000 records at once, and how long a save and a
//! renewal hold the lock of the applier, for the benchmarks. The keys are P-256, as the server makes
//! them.
//!
//! ```bash
//! cargo test -p config --lib -- --ignored measure_a_save_of_two_large_zones --nocapture
//! ```

use super::rounds::create;
use super::*;
use crate::peak::{peak_of, status_field};

/// The records of `apex` at `serial`: a zone of `zone::MAX_RECORDS` records, one at each name but
/// the first, whose first host is at `192.0.2.<host>`.
fn large(apex: &str, serial: u32, host: u8) -> String {
    let mut text = records_at(apex, serial, host);
    for at in 0..zone::MAX_RECORDS - 3 {
        text.push_str(&format!("h{at} IN A 192.0.2.7\n"));
    }
    text
}

/// The whole resident memory at the peak of each step, and its time: with one zone, with two, and of
/// a start that reads both.
#[test]
#[ignore = "a measure for the benchmark page, run by hand"]
fn measure_a_save_of_two_large_zones() {
    let two = [("example", "example.test"), ("new", "new.test")];
    let disk = Disk::new();
    disk.keys
        .put(&ZoneId::new("new-test").unwrap(), &key("new.test").0);
    let server = disk.start(T0);
    let step = |name: &str, payload: Payload| {
        let began = std::time::Instant::now();
        let raised = peak_of(|| {
            server.save(name, payload).unwrap();
        });
        let took = began.elapsed().as_secs();
        let whole = raised.and_then(|_| status_field("VmHWM:"));
        let served = server.spent();
        println!("MEASURE {name}: {whole:?} in {took} s, {served} records served");
    };
    let records = |zone: &str| format!("zones/{zone}-test/records.zone");
    let other = "name = \"new.test\"\nkind = \"primary\"\n";
    step(
        "sources",
        Payload::Batch(vec![
            replace(RECORDS, &large(APEX, 2, 8)),
            create("zones/new-test/zone.toml", other),
            create(&records("new"), &large("new.test", 1, 5)),
        ]),
    );
    step("sign-one", replace(META, &signed_for(14)));
    step("edit-one", replace(RECORDS, &large(APEX, 3, 9)));
    step(
        "sign-other",
        replace(
            "zones/new-test/zone.toml",
            &format!("{other}[signing]\nenabled = true\n"),
        ),
    );
    for (name, serial) in [("edit-two", 4), ("edit-two-again", 5)] {
        let host = u8::try_from(serial).unwrap();
        let edits = two.map(|(zone, apex)| replace(&records(zone), &large(apex, serial, host)));
        step(name, Payload::Batch(edits.to_vec()));
    }
    drop(server);
    let raised = peak_of(|| {
        let server = disk.start(T0);
        assert!(server.serves().is_ok());
    });
    let whole = raised.and_then(|_| status_field("VmHWM:"));
    println!("MEASURE start: {whole:?}");
}

/// The policy of `example.test` with NSEC3, which gives each empty name a record of its own.
fn with_nsec3() -> String {
    format!("{}denial = \"nsec3\"\n", signed_for(14))
}

/// `names` hosts of one record each. With `deep` each one has an empty name above it.
fn hosts(names: usize, deep: bool) -> String {
    let above = if deep { "a." } else { "" };
    (0..names)
        .map(|at| format!("{above}h{at} IN A 192.0.2.7\n"))
        .collect()
}

/// Do `step` and print how long it held the lock each time that it had it.
fn holds(name: &str, server: &Server, step: impl FnOnce()) {
    crate::gate::reads::take_holds();
    let began = std::time::Instant::now();
    step();
    let took = began.elapsed().as_millis();
    let mut each: Vec<u128> = crate::gate::reads::take_holds()
        .iter()
        .map(std::time::Duration::as_millis)
        .collect();
    let longest = each.iter().max().copied();
    each.truncate(12);
    let served = server.zone().served_count();
    println!(
        "MEASURE {name}: longest {longest:?} ms of {each:?}, {took} ms in all, {served} records"
    );
}

/// The longest hold of the lock: a zone at the most records, with its first signature, an edit of one
/// address, a dry run of that edit and a renewal. The same edit with no signature is beside it. Then the largest versions that a turn makes itself: one with 1,000 new
/// signatures, and one with 10,000 records whose signatures stay. Last a small signed zone beside an
/// unsigned one of 10,000 and of 100,000 names, whose set is checked whole.
#[test]
#[ignore = "a measure for the benchmark page, run by hand"]
fn measure_the_holds_of_the_lock() {
    for (name, names, deep) in [
        ("most", 99_990, true),
        ("few", 480, false),
        ("kept", 2_450, false),
    ] {
        let disk = Disk::new();
        let server = disk.start(T0);
        let text =
            |serial, host| format!("{}{}", records_at(APEX, serial, host), hosts(names, deep));
        let policy = match deep {
            true => with_nsec3(),
            false => signed_for(14),
        };
        holds(&format!("{name}, sources"), &server, || {
            server.save("text", replace(RECORDS, &text(2, 8))).unwrap();
        });
        holds(&format!("{name}, unsigned edit"), &server, || {
            server.save("text2", replace(RECORDS, &text(3, 9))).unwrap();
        });
        holds(&format!("{name}, first"), &server, || {
            server.save("policy", replace(META, &policy)).unwrap();
        });
        holds(&format!("{name}, dry run"), &server, || {
            let dry = command("dry", replace(RECORDS, &text(4, 9)));
            server.manager.check(&dry, false, at(20)).outcome.unwrap();
        });
        holds(&format!("{name}, edit"), &server, || {
            server.save("edit", replace(RECORDS, &text(4, 10))).unwrap();
        });
        holds(&format!("{name}, renewal"), &server, || {
            let renewed = server.renew(T0 + 12 * DAY);
            assert!(
                matches!(renewed, crate::command::Renewed::Moved { .. }),
                "{renewed:?}"
            );
        });
    }
    for names in [10_000, 99_990] {
        let (disk, _) = Disk::signed();
        let server = disk.start(T0);
        let other = format!("{}{}", records_at("big.test", 1, 5), hosts(names, false));
        let meta = "name = \"big.test\"\nkind = \"primary\"\n";
        server
            .save(
                "big",
                Payload::Batch(vec![
                    create("zones/big-test/zone.toml", meta),
                    create("zones/big-test/records.zone", &other),
                ]),
            )
            .unwrap();
        holds(&format!("beside {names}, edit"), &server, || {
            server.edit("edit", 2, 9).unwrap();
        });
        holds(&format!("beside {names}, renewal"), &server, || {
            server.renew(T0 + 12 * DAY);
        });
        holds(&format!("beside {names}, other"), &server, || {
            let note = replace("zones/lab-test/zone.toml", &format!("{LAB}# a note\n"));
            server.save("note", note).unwrap();
        });
    }
}

/// How long a caller with a version waits for the lock while other writers come back to back.
#[test]
#[ignore = "a measure for the benchmark page, run by hand"]
fn measure_the_wait_beside_steady_writers() {
    use std::sync::atomic::AtomicBool;

    use crate::command::signing::admission::Until;
    use crate::command::signing::run::TurnBudget;

    for writers in [1_u8, 4, 16] {
        let disk = Disk::new();
        let server = disk.start(T0);
        let ends = AtomicBool::new(false);
        let mut waits = Vec::new();
        let updates = std::sync::Mutex::new(Vec::new());
        let began = std::time::Instant::now();
        std::thread::scope(|scope| {
            for writer in 0..writers {
                let (server, ends, updates) = (&server, &ends, &updates);
                scope.spawn(move || {
                    for round in 0_u32.. {
                        if ends.load(Ordering::SeqCst) {
                            break;
                        }
                        let host = u8::try_from(round % 200).unwrap();
                        let began = std::time::Instant::now();
                        server.update(&format!("w{writer}-{round}"), host).unwrap();
                        updates.lock().unwrap().push(began.elapsed());
                    }
                });
            }
            let runner = server.manager.runner(TurnBudget::RENEWAL);
            let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
            // A caller that never gets the lock shows the time of all that is left.
            let until = Until {
                deadline: Some(end),
            };
            while waits.len() < 200 && std::time::Instant::now() < end {
                let began = std::time::Instant::now();
                let applier = &server.manager.applier;
                let guard = runner.hold_until(until, applier);
                waits.push(began.elapsed());
                drop(guard.ok());
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            ends.store(true, Ordering::SeqCst);
        });
        let took = began.elapsed().as_secs_f64();
        waits.sort();
        let mut updates = updates.into_inner().unwrap();
        updates.sort();
        println!(
            "MEASURE {writers} writers, {} waits: mean {:?}, half {:?}, 99 of 100 {:?}, longest {:?}",
            waits.len(),
            waits.iter().sum::<std::time::Duration>() / u32::try_from(waits.len()).unwrap(),
            waits[waits.len() / 2],
            waits[waits.len() * 99 / 100],
            waits[waits.len() - 1]
        );
        println!(
            "MEASURE {writers} writers, {:.0} updates in a second: half {:?}, 99 of 100 {:?}, longest {:?}",
            updates.len() as f64 / took,
            updates[updates.len() / 2],
            updates[updates.len() * 99 / 100],
            updates[updates.len() - 1]
        );
    }
}
