//! The cost of the ZONEMD verification of the saved copies at a start, at `zone::MAX_SET_RECORDS`,
//! for the benchmarks: ten secondaries of `zone::MAX_RECORDS` records each, the SOA, the NS, the
//! address of the name server and the ZONEMD record among them, each copy marked `verified` by
//! SHA-384. The start runs under `off` and under `verify`, each with one worker, as a start read
//! its copies before the workers, and with the workers of the machine. Each line gives the median of three starts and the rise of the peak
//! of a start in a fresh child process.
//!
//! ```bash
//! cargo test --release -p config --lib -- --ignored measure_a_start_with_saved_copies --nocapture
//! ```

use std::path::Path;

use zone::copy::{Copy, CopyMark};
use zone::zonemd::{HashAlgorithm, Scheme};
use zone::{MAX_RECORDS, MAX_SET_RECORDS};

use super::copies::*;
use super::*;
use crate::command::copies::start::hooks_of_the_start::set_workers;

/// The secondaries of the measure.
const ZONES: usize = 10;

/// The name of the child entry below, which the harness starts by its full name.
const CHILD: &str = "command::witness::tests::copy_zonemd_measure::a_child_of_the_measure_of_a_start_with_saved_copies";

/// The steps of the measure: the state root it starts over, and the workers, `None` for the
/// parallelism of the machine.
const STEPS: [(&str, &str, Option<usize>); 4] = [
    ("off-one-worker", "off", Some(1)),
    ("off", "off", None),
    ("verify", "verify", None),
    ("verify-one-worker", "verify", Some(1)),
];

/// The id of secondary `n`.
fn id_of(n: usize) -> zone::ZoneId {
    zone::ZoneId::new(&format!("copy{n}-test")).unwrap()
}

/// The copy of secondary `n` at serial 5, of exactly `MAX_RECORDS` records with its ZONEMD record
/// by SHA-384.
fn big_copy(n: usize) -> Copy {
    let apex = format!("copy{n}.test.");
    let mut text = format!(
        ";tadoru secondary copy, form 1\n;serial=5\n;from=192.0.2.53:53\n\
         ;transferred=2026-11-29T10:00:00Z\n;expires=2026-12-06T10:00:00Z\n\
         {apex} 300 IN SOA ns.{apex} admin.{apex} 5 3600 600 604800 300\n\
         {apex} 300 IN NS ns.{apex}\nns.{apex} 300 IN A 192.0.2.5\n"
    );
    for at in 0..MAX_RECORDS - 4 {
        text.push_str(&format!(
            "h{at}.{apex} 300 IN A 10.{}.{}.{}\n",
            at >> 16,
            (at >> 8) & 255,
            at & 255
        ));
    }
    let apex_name = dns_proto::Name::from_text(&apex).unwrap();
    let plain = Copy::read(id_of(n), apex_name.clone(), &text).unwrap().1;
    let digest = zone::zonemd::simple_digest(&apex_name, plain.received(), HashAlgorithm::Sha384);
    drop(plain);
    let hex: String = digest.iter().map(|octet| format!("{octet:02x}")).collect();
    text.push_str(&format!("{apex} 300 IN ZONEMD 5 1 1 {hex}\n"));
    Copy::read(id_of(n), apex_name, &text).unwrap().1
}

/// A server directory at `at` for the ten secondaries under `zonemd`, each copy on the disk, and a
/// first start done, so each row of the witness stands and the starts that are timed write none.
fn made(at: &Path, copies: &[Copy], zonemd: &str) {
    std::fs::create_dir_all(at).unwrap();
    let roots = crate::command::tests::roots_of_path(at);
    crate::prepare(&roots).unwrap();
    let writer = ConfigManager::open(&roots).unwrap();
    writer.recover(UnixSeconds::new(NOW)).unwrap();
    let files = (0..ZONES)
        .map(|n| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/copy{n}-test/zone.toml")),
            content: format!(
                "name = \"copy{n}.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n\
                 zonemd = \"{zonemd}\"\n"
            ),
        })
        .collect();
    generation(&writer, "secondaries", Payload::Batch(files), NOW + 10);
    drop(writer);
    for (n, copy) in copies.iter().enumerate() {
        let mark = CopyMark::Verified {
            scheme: Scheme::Simple,
            algorithm: HashAlgorithm::Sha384,
        };
        copy_left_marked(&roots.state.path, &id_of(n), copy, NOW + 200, mark);
    }
    let (manager, live) = started_over(at);
    serves_all(&manager, &live);
}

/// The wall clock of each start of the measure.
fn wall() -> i64 {
    NOW + 300
}

/// A start over the server directory at `at`, as the start of the tests of a copy runs it.
fn started_over(at: &Path) -> (ConfigManager, Arc<Live>) {
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of_path(at))
        .unwrap()
        .with_live(Arc::clone(&live))
        .with_difference_lists(crate::command::witness::lists::DifferenceLists::Kept);
    manager.set_wall_clock_for_tests(wall);
    manager
        .witness()
        .open_witness(UnixSeconds::new(wall()))
        .unwrap();
    manager.recover(UnixSeconds::new(wall())).unwrap();
    replay(&manager, &live, true).unwrap();
    (manager, live)
}

/// Each secondary serves its copy.
fn serves_all(manager: &ConfigManager, live: &Live) {
    for n in 0..ZONES {
        let id = id_of(n);
        assert!(manager.zones().held_copy(&id).is_some(), "{id}");
        let snapshot = live.load();
        let zone = snapshot.zones.iter().find(|zone| zone.id() == &id).unwrap();
        assert_eq!(zone.stopped(), None, "{id}");
    }
}

/// The child entry of the measure, which the harness starts with no `--ignored`, so it runs
/// though the measure is ignored. With no step it does nothing. The harness holds the child to
/// one CPU, so the parallelism that it sees is 1: a step of the workers of the machine takes the
/// count of the parent instead, which the parent printed.
#[test]
fn a_child_of_the_measure_of_a_start_with_saved_copies() {
    use crate::peak::{child_step, parent_cpus, peak_of, report};
    let Some((step, directory)) = child_step() else {
        return;
    };
    let Some((_, root, workers)) = STEPS.iter().find(|(name, ..)| *name == step) else {
        return;
    };
    let machine = parent_cpus().expect("the parent names its parallelism");
    let workers = workers.unwrap_or(machine);
    set_workers(Some(workers));
    let expected = if step.ends_with("one-worker") {
        1
    } else {
        machine
    };
    assert_eq!(workers, expected, "{step}");
    println!("WORKERS {workers} END");
    report(peak_of(|| {
        let (manager, live) = started_over(&directory.join(root));
        serves_all(&manager, &live);
    }));
}

/// The time and the peak of a start with ten saved copies at the bound of a set, under `off` and
/// under `verify`, each with one worker and with the workers of the machine. It prints
/// them. The fixture is built before any time is taken, and the time covers the start alone.
#[test]
#[ignore = "a measure for the benchmark page, run by hand in a release build"]
fn measure_a_start_with_saved_copies() {
    use crate::peak::{can_measure, in_a_child};
    let copies: Vec<Copy> = (0..ZONES).map(big_copy).collect();
    let records: usize = copies.iter().map(|copy| copy.received().count()).sum();
    for copy in &copies {
        assert_eq!(copy.received().count(), MAX_RECORDS);
    }
    assert_eq!(records, MAX_SET_RECORDS);
    let root = tempfile::tempdir().unwrap();
    for zonemd in ["off", "verify"] {
        made(&root.path().join(zonemd), &copies, zonemd);
    }
    drop(copies);
    // The count that each child takes for the workers of the machine, from `in_a_child`.
    let machine = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    println!("MEASURE copies {ZONES} records {records} workers {machine}");
    for (step, at, workers) in STEPS {
        set_workers(workers);
        let state = root.path().join(at);
        let mut times: Vec<f64> = (0..3)
            .map(|_| {
                let began = std::time::Instant::now();
                let started = started_over(&state);
                let took = began.elapsed();
                serves_all(&started.0, &started.1);
                drop(started);
                took.as_secs_f64() * 1000.0
            })
            .collect();
        times.sort_by(f64::total_cmp);
        let peak = can_measure()
            .then(|| in_a_child(CHILD, step, root.path()))
            .flatten();
        println!(
            "MEASURE start {step} workers {} time {:.0} ms peak {peak:?}",
            workers.unwrap_or(machine),
            times[1]
        );
    }
    set_workers(None);
}
