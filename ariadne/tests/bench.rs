//! What the benchmark harness in `bench/` must be true of.
//!
//! The harness is scripts and a configuration fixture, so nothing compiles it and nothing else
//! notices when it drifts. Three things are worth holding:
//!
//! - Every fixture file still validates. A setting that is renamed in `crates/config/` leaves the
//!   fixture refused, and the first sign of that would otherwise be a failed run on the day
//!   somebody wanted a number.
//! - `bench/run.sh` prints the numbers that `docs/99-reference/benchmarks.md` says a record holds.
//!   Recording a run is meant to be a copy rather than a formatting job.
//! - The query files match their claim, which `bench/queries.py --self-test` asserts.
//!
//! The runs themselves are not here and not in CI. A shared runner's numbers say more about the
//! runner than about this server. See `docs/04-blocking-and-first-deploy/14-benchmark-harness.md`.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::path::PathBuf;
use std::process::Command;

const BINARY: &str = env!("CARGO_BIN_EXE_ariadne");

/// The workspace root, from this crate.
fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace root is one directory up")
        .to_path_buf()
}

/// One file under `bench/`, as text.
fn bench(name: &str) -> String {
    let path = root().join("bench").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// Every fixture file, and the zone directory, as `ariadne config validate` sees them.
///
/// The fixture is a template that `run.sh` copies, so the copy is what a run reads. Validating the
/// template is the same question: a file the reader refuses is refused either way.
#[test]
fn every_fixture_file_validates() {
    // The zone directory needs its records, which `queries.py` writes. Validating the directory
    // without them is a different refusal, so this test validates the files that stand alone and
    // asserts the zone's own `zone.toml` says what the forward expects.
    let files = [
        "config/under-test/node.toml",
        "config/under-test/server.toml",
        "config/under-test/blocking.toml",
        "config/under-test/clients.toml",
        "config/upstream/node.toml",
        "config/upstream/server.toml",
        "config/upstream/blocking.toml",
        "config/upstream/clients.toml",
    ];
    for name in files {
        let path = root().join("bench").join(name);
        let output = Command::new(BINARY)
            .arg("config")
            .arg("validate")
            .arg(&path)
            .output()
            .expect("the binary runs");
        assert!(
            output.status.success(),
            "bench/{name} is refused:\n{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// The forward, the zone and the query generator agree on one suffix.
///
/// Three files name it. A change to one of them leaves a run where every query reaches the real
/// DNS, or reaches an upstream that holds nothing, and the number that comes out is of neither.
#[test]
fn one_suffix_runs_through_the_whole_fixture() {
    let suffix = "bench.example";

    let server = bench("config/under-test/server.toml");
    assert!(
        server.contains(&format!("suffix = \"{suffix}\"")),
        "the server under test does not forward {suffix} anywhere"
    );

    let zone = bench("config/upstream/zones/bench-example/zone.toml");
    assert!(
        zone.contains(&format!("name = \"{suffix}\"")),
        "the upstream does not hold the zone {suffix}"
    );

    let queries = bench("queries.py");
    assert!(
        queries.contains(&format!("SUFFIX = \"{suffix}\"")),
        "queries.py builds names under some other suffix"
    );

    // The forward has to be `insecure`, because `bench.example` has no chain to the root. A
    // validating resolver answers SERVFAIL for every name in a zone the public tree does not hold,
    // and a run of SERVFAIL measures nothing.
    assert!(
        server.contains("dnssec = \"insecure\""),
        "the forward validates a zone with no chain to the root, so every answer is SERVFAIL"
    );
}

/// The upstream and the server under test do not fight over one port.
#[test]
fn the_two_instances_listen_on_different_ports() {
    let under = listen_of(&bench("config/under-test/node.toml"));
    let upstream = listen_of(&bench("config/upstream/node.toml"));
    assert_ne!(
        under, upstream,
        "both instances listen on {under}, so the second one to start cannot bind"
    );

    // The forward points at the upstream rather than at the server itself. The configuration reader
    // refuses a forward that points at this node, so this would be a refused revision, and the
    // message at a benchmark run is a worse place to find out.
    let server = bench("config/under-test/server.toml");
    assert!(
        server.contains(&format!("to = [\"{upstream}\"]")),
        "the forward does not point at the upstream at {upstream}"
    );
}

/// The `listen` address in a node file.
fn listen_of(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix("listen = [\"")?.strip_suffix("\"]"))
        .map(str::to_string)
        .expect("a node file sets listen")
}

/// `bench/run.sh` prints the numbers the record says it holds, in that order.
///
/// The two are meant to be one shape, so copying a run into `benchmarks.md` needs no editing. This
/// is the test that keeps a number added on one side from being missing on the other.
#[test]
fn the_record_block_holds_what_the_record_says_it_holds() {
    let documented = record_rows(
        &std::fs::read_to_string(root().join("docs/99-reference/benchmarks.md"))
            .expect("benchmarks.md is there"),
    );
    let printed = printed_rows(&bench("run.sh"));

    assert!(
        documented.len() >= 8,
        "benchmarks.md documents {} numbers, which is fewer than the design names: {documented:?}",
        documented.len()
    );
    assert_eq!(
        printed, documented,
        "bench/run.sh prints {printed:?} and benchmarks.md says a record holds {documented:?}"
    );
}

/// The row labels of the table under `## Results` in `benchmarks.md`.
fn record_rows(page: &str) -> Vec<String> {
    let at = page
        .find("## Results")
        .expect("benchmarks.md has a Results section");
    let section = &page[at..];
    let end = section[1..]
        .find("\n## ")
        .map(|found| found + 1)
        .unwrap_or(section.len());
    table_rows(&section[..end])
}

/// The first cell of every row of the first table in this text, without its header.
fn table_rows(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        if !line.starts_with('|') {
            // A blank line after the rows have started ends the table, and a later table in the
            // same section is not this one.
            if !out.is_empty() {
                break;
            }
            continue;
        }
        let first = line
            .trim_matches('|')
            .split('|')
            .next()
            .unwrap_or_default()
            .trim();
        // The header and the separator are not rows.
        if first.is_empty() || first == "Number" || first.chars().all(|character| character == '-')
        {
            continue;
        }
        out.push(first.to_string());
    }
    out
}

/// The row labels `bench/run.sh` prints, in the order it prints them.
fn printed_rows(script: &str) -> Vec<String> {
    script
        .lines()
        .map(str::trim)
        .filter_map(|line| {
            let rest = line.strip_prefix("printf '| ")?;
            let label = rest.split(" |").next()?;
            Some(label.trim().to_string())
        })
        .collect()
}

/// The prefill pass reads the hot names, and never the file being measured.
///
/// This is the bug that made the mixed load meaningless. A pass over `mixed.txt` caches the names
/// that are supposed to miss, and the measured window then reports every query as a hit. Nothing
/// else in the harness notices, because the run succeeds and prints a number.
#[test]
fn the_prefill_reads_the_hot_names_and_not_the_measured_file() {
    let script = bench("run.sh");
    let prefill: Vec<&str> = script
        .lines()
        .map(str::trim)
        .skip_while(|line| !line.starts_with("say \"prefill:"))
        .take(4)
        .collect();
    let text = prefill.join(" ");
    assert!(
        text.contains("hot.txt"),
        "the prefill does not name hot.txt: {text}"
    );
    assert!(
        !text.contains("$file"),
        "the prefill reads the file being measured, which caches the names that must miss: {text}"
    );

    // The other half of the same defect: the fixture, not the run order, is what holds the ratio.
    let queries = bench("queries.py");
    assert!(
        queries.contains("--miss-ttl"),
        "queries.py gives the miss names no TTL of their own, so the cache keeps them"
    );
}

/// `manual/benchmarks.md` names every subcommand and flag an operator runs.
///
/// The page is how somebody with the hardware learns what to type. A flag added to `run.sh` and not
/// to the page is a flag nobody outside this repository finds, which is the same rule
/// `manual/cli.md` and `manual/configuration.md` are held to.
///
/// It is the operator's half of the script rather than all of it. `--binary`, `--scratch` and the
/// sizing flags are for somebody changing the harness, and `bench/README.md` has those.
#[test]
fn the_manual_page_names_what_an_operator_runs() {
    let page = std::fs::read_to_string(root().join("manual/benchmarks.md"))
        .expect("manual/benchmarks.md is there");
    let script = bench("run.sh");

    for spoken in [
        "serve",
        "load",
        "--listen",
        "--generator",
        "--server",
        "--local",
        "--group",
        "--no-blocking",
        "--lists",
    ] {
        assert!(
            script.contains(spoken),
            "bench/run.sh no longer takes {spoken}, and the page still teaches it"
        );
        assert!(
            page.contains(spoken),
            "bench/run.sh takes {spoken} and manual/benchmarks.md never says so"
        );
    }

    // Every row of the record block, so an operator can read what the run printed. The same labels
    // the design record documents, held by `the_record_block_holds_what_the_record_says_it_holds`.
    for label in printed_rows(&script) {
        assert!(
            page.contains(&label),
            "the record has a row for '{label}' and manual/benchmarks.md does not explain it"
        );
    }

    // The page has a place for the numbers, because the whole point is to write them down.
    assert!(
        page.contains("## Results"),
        "the page teaches a run and gives the numbers nowhere to go"
    );
}

/// The query files give the hit ratio they claim, which `queries.py` asserts about its own output.
///
/// It runs the generator rather than reimplementing it, because a second implementation of the
/// ratio would be the thing that drifts. Small counts, so the test is fast: the ratio is a share
/// and it does not need 100,000 queries to be wrong.
#[test]
fn the_query_files_match_their_intent() {
    let Some(python) = python() else {
        // The harness needs python3 and `cargo test` does not. A machine without it still builds
        // and tests this server, so this says what it skipped rather than failing for a reason
        // that is nothing to do with the code.
        //
        // A skip is invisible in a log, so `.github/workflows/ci.yml` asserts python3 is there
        // before it runs the tests. That is what keeps this from passing everywhere for nothing.
        println!("skipped: python3 is not on the path, so bench/queries.py cannot run here");
        return;
    };

    let out = tempfile::tempdir().expect("a temporary directory");
    let output = Command::new(&python)
        .arg(root().join("bench/queries.py"))
        .arg("--out")
        .arg(out.path())
        .args(["--hot", "50", "--mixed", "1000", "--hit-ratio", "0.95"])
        .arg("--self-test")
        .output()
        .expect("python3 runs");
    assert!(
        output.status.success(),
        "queries.py --self-test failed:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    // The files it claims to have written are there, and the zone is one of them: the run needs the
    // answers as much as the questions.
    for name in ["hot.txt", "mixed.txt", "records.zone"] {
        assert!(
            out.path().join(name).exists(),
            "queries.py said it succeeded and wrote no {name}"
        );
    }

    // A bad ratio has to fail, or the self-test is decoration. 1.5 is not a share.
    let refused = Command::new(&python)
        .arg(root().join("bench/queries.py"))
        .arg("--out")
        .arg(out.path())
        .args(["--hit-ratio", "1.5"])
        .output()
        .expect("python3 runs");
    assert!(
        !refused.status.success(),
        "queries.py took a hit ratio of 1.5, which is not a share"
    );
}

/// The python3 on this machine, or `None`.
fn python() -> Option<PathBuf> {
    let found = Command::new("python3").arg("--version").output().ok()?;
    found.status.success().then(|| PathBuf::from("python3"))
}

/// Both scripts refuse what they cannot do, rather than running half a benchmark.
///
/// A missing `dnsperf` is the case that matters. A run that starts without it, does the prefill and
/// then fails is a run that left two servers behind.
#[test]
fn the_scripts_name_what_they_need() {
    for (name, needs) in [
        ("run.sh", vec!["dnsperf", "dig", "python3"]),
        ("profile.sh", vec!["dnsperf", "cargo"]),
    ] {
        let script = bench(name);
        for tool in needs {
            assert!(
                script.contains(tool),
                "bench/{name} never mentions {tool}, which it cannot run without"
            );
        }
        assert!(
            script.contains("set -euo pipefail"),
            "bench/{name} runs on after a step fails"
        );
    }

    // A same-machine number is not the target, and `run.sh` has to say so in the block it prints
    // rather than leaving a reader to remember.
    let run = bench("run.sh");
    assert!(
        run.contains("Not the target"),
        "run.sh --local prints a record that does not say it came from one machine"
    );
}
