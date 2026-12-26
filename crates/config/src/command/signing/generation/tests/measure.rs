//! The memory of a save that signs two zones of 100,000 records at once, for the benchmarks. The
//! keys are P-256, as the server makes them.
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
