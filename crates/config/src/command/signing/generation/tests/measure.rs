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
    crate::gate::hooks::take_holds();
    let began = std::time::Instant::now();
    step();
    let took = began.elapsed().as_millis();
    let mut each: Vec<u128> = crate::gate::hooks::take_holds()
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
/// address, a dry run of that edit and a renewal. The same edit with no signature is beside it. Then
/// the largest versions that a turn makes itself: one with 1,000 new signatures, and one with 10,000
/// records whose signatures stay. Last a small signed zone beside an unsigned one of 10,000 and of
/// 100,000 names, whose set is checked whole.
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

/// The longest hold of a save of a zone at the most records, signed on one server and with no signature
/// on another one. Both get the same edits of one address in turn, so a busy host slows both.
#[test]
#[ignore = "a measure for the benchmark page, run by hand"]
fn measure_a_signed_save_against_an_unsigned_one() {
    let text = |serial, host| format!("{}{}", records_at(APEX, serial, host), hosts(99_990, true));
    let (plain_disk, signed_disk) = (Disk::new(), Disk::new());
    let servers = [&plain_disk, &signed_disk].map(|disk| disk.start(T0));
    for server in &servers {
        server.save("text", replace(RECORDS, &text(2, 8))).unwrap();
    }
    servers[1]
        .save("policy", replace(META, &with_nsec3()))
        .unwrap();
    let mut longest = [Vec::new(), Vec::new()];
    for round in 0..7_u8 {
        for (server, longest) in servers.iter().zip(&mut longest) {
            crate::gate::hooks::take_holds();
            let save = replace(RECORDS, &text(3 + u32::from(round), 9 + round));
            server.save(&format!("edit{round}"), save).unwrap();
            let holds = crate::gate::hooks::take_holds();
            // The first save of each server warms it.
            if round > 0 {
                longest.push(holds.into_iter().max().unwrap().as_millis());
            }
        }
    }
    for (name, mut longest) in ["unsigned", "signed"].into_iter().zip(longest) {
        let each = longest.clone();
        longest.sort_unstable();
        let median = (longest[2] + longest[3]) / 2;
        println!("MEASURE {name} save: longest hold {median} ms at the median of {each:?}");
    }
}

/// The longest hold of a checkpoint of a zone of about 100,000 records after one update, signed on one
/// server and with no signature on another one, in turn.
#[test]
#[ignore = "a measure for the benchmark page, run by hand"]
fn measure_a_checkpoint_of_a_large_zone() {
    let text = format!("{}{}", records_at("lab.test", 2, 8), hosts(99_990, false));
    let (plain_disk, signed_disk) = (Disk::new(), Disk::new());
    let lab = ZoneId::new("lab-test").unwrap();
    signed_disk.keys.put(&lab, &key("lab.test").0);
    let servers = [&plain_disk, &signed_disk].map(|disk| disk.start(T0));
    let meta = |text: &str| replace("zones/lab-test/zone.toml", text);
    let signed = format!("{LAB}[signing]\nenabled = true\n");
    for (server, policy) in servers.iter().zip([LAB, &signed]) {
        // A zone with updates takes no edit of its records.
        let quiet = meta("name = \"lab.test\"\nkind = \"primary\"\n");
        server.save("quiet", quiet).unwrap();
        let records = replace("zones/lab-test/records.zone", &text);
        server.save("text", records).unwrap();
        server.save("policy", meta(policy)).unwrap();
    }
    let mut longest = [Vec::new(), Vec::new()];
    for round in 0..7_u8 {
        for (server, longest) in servers.iter().zip(&mut longest) {
            let zones = server.manager.zones();
            let update = command_in("lab", &format!("w{round}"), moves_one(0, 9 + round));
            zones.submit_update(update, at(30)).unwrap();
            let by = (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            );
            crate::gate::hooks::take_holds();
            let done = zones.checkpoint(&lab, by, at(40)).unwrap();
            assert!(format!("{done:?}").contains("Made("), "{done:?}");
            let holds = crate::gate::hooks::take_holds();
            // The first checkpoint of each server warms it.
            if round > 0 {
                longest.push(holds.into_iter().max().unwrap().as_millis());
            }
        }
    }
    for (name, mut longest) in ["unsigned", "signed"].into_iter().zip(longest) {
        let each = longest.clone();
        longest.sort_unstable();
        let median = (longest[2] + longest[3]) / 2;
        println!("MEASURE {name} checkpoint: longest hold {median} ms at the median of {each:?}");
    }
}

/// How many updates a second the server takes from writers that send them back to back, and how long
/// one waits. Beside them a caller with a finished version asks for the lock each 5 ms, or nobody does.
/// `TMPDIR` says on which disk.
#[test]
#[ignore = "a measure for the benchmark page, run by hand"]
fn measure_the_wait_beside_steady_writers() {
    for asks in [true, false] {
        for writers in [1_u8, 4, 8, 16] {
            beside_writers(writers, asks);
        }
    }
}

/// An update that gives `w<writer>.lab.test` the one address `192.0.2.<host>`, so each one changes a
/// record where the host is another one than before.
fn moves_one(writer: u8, host: u8) -> dns_proto::Update<'static> {
    let name = [b"\x02w", &[b'a' + writer][..], b"\x03lab\x04test\x00"].concat();
    let mut octets = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 2, 0, 0];
    octets.extend_from_slice(b"\x03lab\x04test\x00\x00\x06\x00\x01");
    octets.extend_from_slice(&name);
    octets.extend_from_slice(&[0, 1, 0, 255, 0, 0, 0, 0, 0, 0]);
    octets.extend_from_slice(&name);
    octets.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, host]);
    dns_proto::Update::parse(&octets).unwrap().into_owned()
}

fn beside_writers(writers: u8, asks: bool) {
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    use crate::command::signing::admission::Until;
    use crate::command::signing::run::TurnBudget;

    const TIME: Duration = Duration::from_secs(5);
    let serial = |server: &Server| {
        let zones = server.live.snapshot().zones.clone();
        let lab = zones.iter().find(|zone| zone.id().as_str() == "lab-test");
        lab.unwrap().soa().serial.value()
    };
    let disk = Disk::new();
    let server = disk.start(T0);
    let first = serial(&server);
    let ends = AtomicBool::new(false);
    let (mut waits, mut ended) = (Vec::new(), 0);
    let updates = std::sync::Mutex::new(Vec::new());
    let began = Instant::now();
    let end = began + TIME;
    std::thread::scope(|scope| {
        for writer in 0..writers {
            let (server, ends, updates) = (&server, &ends, &updates);
            scope.spawn(move || {
                let mut own = Vec::new();
                for round in 0_u32.. {
                    if ends.load(Ordering::SeqCst) {
                        break;
                    }
                    let host = u8::try_from(round % 200 + 1).unwrap();
                    let update = moves_one(writer, host);
                    let update = command_in("lab", &format!("w{writer}-{round}"), update);
                    let began = Instant::now();
                    let zones = server.manager.zones();
                    zones.submit_update(update, at(30)).unwrap();
                    own.push(began.elapsed());
                }
                updates.lock().unwrap().append(&mut own);
            });
        }
        let runner = server.manager.runner(TurnBudget::RENEWAL);
        while asks && Instant::now() < end {
            let began = Instant::now();
            // A caller that never gets the lock shows the time of all that is left.
            let until = Until {
                deadline: Some(end),
            };
            let applier = &server.manager.applier;
            match runner.hold_until(until, applier) {
                Ok(guard) => {
                    waits.push(began.elapsed());
                    drop(guard);
                }
                Err(_) => {
                    ended += 1;
                    println!("MEASURE an ended wait: {:?}", began.elapsed());
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(end.saturating_duration_since(Instant::now()));
        ends.store(true, Ordering::SeqCst);
    });
    let took = began.elapsed().as_secs_f64();
    let mut updates = updates.into_inner().unwrap();
    // Each update moved a record, so each one moved the serial.
    let moved = serial(&server).wrapping_sub(first);
    let shown = |times: &mut Vec<Duration>| {
        times.sort();
        let at = |of: usize| times.get(times.len() * of / 100).or(times.last()).copied();
        format!(
            "half {:?}, 99 of 100 {:?}, longest {:?}",
            at(50),
            at(99),
            times.last()
        )
    };
    println!(
        "MEASURE {writers} writers, a caller {asks}: {:.0} updates in a second ({} updates, {moved} \
         serials): {}",
        updates.len() as f64 / took,
        updates.len(),
        shown(&mut updates),
    );
    if asks {
        println!(
            "MEASURE {writers} writers, the caller: {} turns, {ended} ended: {}",
            waits.len(),
            shown(&mut waits),
        );
    }
}
