//! How far the resident memory of a process rises for each version of a zone that it holds, set
//! beside `Zone::footprint`, the charge that the budget of retained versions reads.
//!
//! The charge must never be below what a version holds, or the versions that transfers keep pass
//! the budget unseen. Each case runs in a fresh child process, which the test binary starts again
//! with an environment variable that names the case. The child builds the text of the zone, then
//! reads it into several versions that it keeps, and reads `VmRSS` of `/proc/self/status` after
//! each. The first version also fills the free lists of the allocator with the blocks that a read
//! frees, and a later read can take them again, so the first version reads low. Each later version
//! gives its own step. The gate takes the largest step, not the mean of the steps, so one version
//! that the charge undercounts cannot hide behind the others. Blocks of 128 KiB or more go back to
//! the system when they are freed (`MALLOC_MMAP_THRESHOLD_`), so no large freed block is taken again
//! unseen.
//!
//! The gate is that the largest step is at most the charge of a version, with no tolerance. Each
//! case of the gate is sized so that each step is 8 MiB or more, far above the batches in which the
//! kernel counts pages, and a step below that fails the case, so no shape is held to less. The steps
//! agree within a tenth, so the slope is steady. The ratio of the charge to the largest step is
//! printed, and gates nothing.
//!
//! Two controls fail the cases if the measure cannot see memory: a buffer of known size, and many
//! small blocks kept after a warm-up that freed as many, which a reuse of freed blocks would hide.
//! Linux with glibc only, because `/proc` and the allocator are. Run the table for the benchmark
//! page by hand, in a release build:
//! `cargo test -p zone --release --test footprint -- --ignored --nocapture measure_the_footprint`.
#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Command, Stdio};

use dns_proto::Name;
use zone::{Zone, ZoneId};

#[allow(dead_code)]
#[path = "support/peak.rs"]
mod peak;
use peak::{
    MISSED, can_measure, control_reaches, held_mark, measure_fits, missed, note, on_one_cpu,
    read_held, status_field,
};

/// The case that a child runs.
const STEP: &str = "TADORU_FOOTPRINT_STEP";

/// The versions that a child keeps. The first warms the allocator, and the rest are measured.
const VERSIONS: usize = 6;

/// The size of the buffer of the first control.
const CONTROL: u64 = 64 * 1024 * 1024;

/// The zones of the case `load`, each of 10 records.
const LOADED: usize = 1_000;

/// The small blocks of a batch of the second control, and the octets that a batch keeps: a request
/// of 40 octets is a chunk of 48 in glibc on 64-bit Linux, and its slot in the vector holds 24 more.
const SMALL: usize = 200_000;
const SMALL_HELD: u64 = 200_000 * (48 + 24);

const HEAD: &str = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                    ns IN A 192.0.2.1\n";

/// `count` lines of `line`, each with its number in place of `#`.
fn lines(count: usize, line: &str) -> String {
    (0..count)
        .map(|n| line.replace('#', &n.to_string()) + "\n")
        .collect()
}

/// The text of the zone of `case`, a shape and a count, such as `flat:20000`.
fn text_of(case: &str) -> String {
    let (shape, count) = case.split_once(':').unwrap();
    let count: usize = count.parse().unwrap();
    let body = match shape {
        // One address at each owner.
        "flat" => lines(count, "h# IN A 10.0.0.1"),
        // Ten addresses at each owner.
        "dense" => (0..count)
            .map(|n| format!("h{} IN A 10.0.{}.{}\n", n / 10, n % 10, n % 250))
            .collect(),
        // One address at each owner, three labels deep, so each record makes three names.
        "deep" => lines(count, "x#.y#.z# IN A 10.0.0.1"),
        // A TXT record of 1,004 octets at each owner.
        "txt" => {
            let strings = vec![format!("\"{}\"", "t".repeat(250)); 4].join(" ");
            lines(count, &format!("t# IN TXT {strings}"))
        }
        // One address with a time at each owner.
        "timed" => lines(count, "h# IN A 10.0.0.1 ;refreshed=2026-10-21T12:00:00Z"),
        // A cut with its server and the address of the server.
        "cuts" => lines(count, "c# IN NS ns.c#\nns.c# IN A 10.0.0.1"),
        // An SVCB record of 32,764 ids of one octet, the most that its data holds.
        "svcb" => {
            let ids = vec!["h"; 32_764].join(",");
            lines(count, &format!("s# IN SVCB 1 . alpn={ids}"))
        }
        // An APL record of 16,383 prefixes of no octet, the most that its data holds.
        "apl" => {
            let items = vec!["1:0.0.0.0/0"; 16_383].join(" ");
            lines(count, &format!("a# IN APL {items}"))
        }
        other => panic!("no shape {other}"),
    };
    format!("{HEAD}{body}")
}

fn read(text: &str) -> Zone {
    Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        text,
    )
    .unwrap()
}

/// What a child measured.
#[derive(Debug)]
struct Measured {
    /// The rise of `VmRSS` for each version after the first.
    steps: Vec<u64>,
    /// The charge of one version.
    footprint: u64,
    records: usize,
    names: usize,
}

impl Measured {
    fn largest(&self) -> u64 {
        self.steps.iter().copied().max().unwrap_or(0)
    }

    fn smallest(&self) -> u64 {
        self.steps.iter().copied().min().unwrap_or(0)
    }

    /// The charge of a version over its largest step.
    fn ratio(&self) -> f64 {
        self.footprint as f64 / self.largest().max(1) as f64
    }
}

/// Print what a child measured, for the parent to read, after the mark of its hold.
fn report(steps: &[u64], footprint: u64, records: usize, names: usize) {
    let steps: Vec<String> = steps.iter().map(u64::to_string).collect();
    println!("{}", held_mark());
    println!(
        "STEPS {} FOOT {footprint} RECORDS {records} NAMES {names} END",
        steps.join(",")
    );
}

/// The child of `case`: keep the versions, or the blocks of a control, and print each step.
fn child(case: &str) {
    let rss = || status_field("VmRSS:").unwrap();
    if case == "control" {
        let before = rss();
        let buffer = vec![7u8; CONTROL as usize];
        let after = rss();
        std::hint::black_box(&buffer);
        report(&[after - before], CONTROL, 0, 0);
        return;
    }
    if case == "small" {
        // The warm-up frees as many small blocks as a batch holds, so the first batch takes them
        // again unseen. Each later batch shows what it keeps.
        let warm: Vec<Vec<u8>> = (0..SMALL).map(|_| vec![1u8; 40]).collect();
        drop(std::hint::black_box(warm));
        let mut kept: Vec<Vec<Vec<u8>>> = Vec::new();
        let mut at = rss();
        let mut steps = Vec::new();
        for _ in 0..VERSIONS {
            kept.push((0..SMALL).map(|_| vec![1u8; 40]).collect());
            let now = rss();
            steps.push(now.saturating_sub(at));
            at = now;
        }
        std::hint::black_box(&kept);
        report(&steps[1..], SMALL_HELD, 0, 0);
        return;
    }
    if case == "load" {
        let text = text_of("flat:7");
        let before = rss();
        let zones: Vec<Zone> = (0..LOADED)
            .map(|n| {
                let id = ZoneId::new(&format!("z{n}")).unwrap();
                let apex = Name::from_text(&format!("z{n}.test")).unwrap();
                Zone::read(id, apex, &text).unwrap()
            })
            .collect();
        let footprint = zones.iter().map(Zone::footprint).sum::<usize>();
        let records = zones.iter().map(Zone::records).sum();
        let names = zones.iter().map(Zone::names).sum();
        let after = rss();
        std::hint::black_box(&zones);
        report(&[after - before], footprint as u64, records, names);
        return;
    }
    let text = text_of(case);
    let mut kept = vec![read(&text)];
    let mut at = rss();
    let mut steps = Vec::new();
    for _ in 1..VERSIONS {
        kept.push(read(&text));
        let now = rss();
        steps.push(now.saturating_sub(at));
        at = now;
    }
    let zone = &kept[0];
    let footprint = u64::try_from(zone.footprint()).unwrap();
    report(&steps, footprint, zone.records(), zone.names());
    std::hint::black_box(&kept);
}

/// Whether this process is a child, after it ran its case.
fn ran_as_child() -> bool {
    match std::env::var(STEP) {
        Ok(case) => {
            child(&case);
            true
        }
        Err(_) => false,
    }
}

/// Start `test` again in a fresh child process for `case`, held to one CPU as the harness holds
/// each child, and read what it measured.
fn in_a_child(test: &str, case: &str) -> Measured {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            test,
            "--nocapture",
            "--test-threads=1",
            "--include-ignored",
        ])
        .env(STEP, case)
        .env("MALLOC_MMAP_THRESHOLD_", "131072")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let (child, refused) = on_one_cpu(|| command.spawn().unwrap());
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "the child of {case} failed: {stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    read_held(&stdout, case, refused.as_deref());
    let (_, after) = stdout
        .split_once("STEPS ")
        .unwrap_or_else(|| panic!("no measure from {case}: {stdout}"));
    let (inside, _) = after.split_once(" END").unwrap();
    let words: Vec<&str> = inside.split(' ').collect();
    let number = |at: usize| words[at].parse::<u64>().unwrap();
    Measured {
        steps: words[0]
            .split(',')
            .map(|step| step.parse().unwrap())
            .collect(),
        footprint: number(2),
        records: number(4) as usize,
        names: number(6) as usize,
    }
}

/// The cases of the gate, one for each shape, each of 8 MiB a version or more.
const GATED: [&str; 8] = [
    "flat:20000",
    "dense:40000",
    "deep:20000",
    "txt:6000",
    "timed:20000",
    "cuts:10000",
    "svcb:6",
    "apl:10",
];

/// The measure sees a buffer that the child writes, less what the measure misses at most.
#[test]
fn the_measure_sees_a_buffer_that_is_held() {
    const TEST: &str = "the_measure_sees_a_buffer_that_is_held";
    if ran_as_child() || !can_measure() {
        return;
    }
    let control = in_a_child(TEST, "control");
    let Some(reaches) = control_reaches(control.largest(), CONTROL) else {
        return;
    };
    assert!(
        reaches,
        "a buffer of {CONTROL} octets raised the memory by {}{}",
        control.largest(),
        note()
    );
}

/// The measure sees a batch of 200,000 small blocks kept after a warm-up that freed as many: the
/// largest step of the batches after the first holds what a batch keeps, less what the measure
/// misses.
#[test]
fn the_measure_sees_small_blocks_kept_after_a_warm_up() {
    const TEST: &str = "the_measure_sees_small_blocks_kept_after_a_warm_up";
    if ran_as_child() || !can_measure() {
        return;
    }
    let control = in_a_child(TEST, "small");
    let Some(reaches) = control_reaches(control.largest(), SMALL_HELD) else {
        return;
    };
    assert!(
        reaches,
        "batches of {SMALL_HELD} octets raised the memory by {:?}{}",
        control.steps,
        note()
    );
}

/// The charge of each version holds what the process holds for it, for zones of addresses at one
/// owner each and ten at one owner, of three names to a record, of large TXT records, of records
/// with times, of cuts with glue, and of SVCB and APL records of the worst shape.
#[test]
fn the_footprint_holds_what_a_version_of_a_zone_holds() {
    const TEST: &str = "the_footprint_holds_what_a_version_of_a_zone_holds";
    if ran_as_child() || !can_measure() {
        return;
    }
    for case in GATED {
        let measured = in_a_child(TEST, case);
        let (largest, smallest) = (measured.largest(), measured.smallest());
        eprintln!(
            "{case}: steps {:?} charge {} ratio {:.2}",
            measured.steps,
            measured.footprint,
            measured.ratio()
        );
        assert!(
            smallest >= 8 * MISSED,
            "{case}: a step of {smallest} is too small for the strict gate"
        );
        // A measure that can miss more than a quarter of a step cannot judge the case here.
        if !measure_fits(smallest) {
            continue;
        }
        assert!(
            largest - smallest <= (largest / 10).max(missed()),
            "{case}: the steps {:?} are not steady{}",
            measured.steps,
            note()
        );
        // A step of 8 MiB or more is far above the batches of the kernel, so the gate holds with
        // no tolerance: the slack of the charge, and not the tolerance of the measure, covers the
        // room that the allocator keeps between the blocks.
        assert!(
            largest <= measured.footprint,
            "{case}: a version raised the memory by {largest}, and is charged {}",
            measured.footprint
        );
    }
}

/// The table for the benchmarks: the largest step of a version and its charge, for zones of 1,000,
/// 10,000 and 100,000 records, of 300,000 names, and of the other shapes. Its children run as the
/// case of the gate. Run by hand, in a release build, with the command at the top of this file.
#[test]
#[ignore = "a measure for the benchmark page, run by hand"]
fn measure_the_footprint() {
    const TEST: &str = "measure_the_footprint";
    if ran_as_child() || !can_measure() {
        return;
    }
    let cases = [
        "flat:1000",
        "flat:10000",
        // With the 3 records of the head, the most that a zone holds (`zone::MAX_RECORDS`), and
        // with three names a record, close to the most names (`zone::MAX_NAMES`).
        "flat:99997",
        "dense:99997",
        "deep:99997",
        "txt:20000",
        "timed:99997",
        "cuts:30000",
        "svcb:16",
        "apl:64",
    ];
    for case in cases {
        let measured = in_a_child(TEST, case);
        let largest = measured.largest();
        println!(
            "MEASURE {case} records {} names {} steps {:?} largest {largest} footprint {} \
             ratio {:.2} per-record {} per-name {}",
            measured.records,
            measured.names,
            measured.steps,
            measured.footprint,
            measured.ratio(),
            largest / measured.records.max(1) as u64,
            largest / measured.names.max(1) as u64
        );
    }
}

/// The memory of a load of 1,000 zones: the rise of `VmRSS` for reading and keeping them, and the
/// sum of their charges. One set takes at most [`zone::MAX_ZONES`] zones, so none is built.
#[test]
#[ignore = "a measure for the benchmark page, run by hand"]
fn measure_a_load_of_zones() {
    const TEST: &str = "measure_a_load_of_zones";
    if ran_as_child() || !can_measure() {
        return;
    }
    let measured = in_a_child(TEST, "load");
    println!(
        "MEASURE load of {LOADED} zones records {} rss {} footprint {}",
        measured.records,
        measured.largest(),
        measured.footprint
    );
}
