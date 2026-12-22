//! What the benchmark harness in `tools/bench/` must be true of.
//!
//! The harness is scripts and a configuration fixture, so nothing compiles it and nothing else
//! notices when it drifts. Three things are worth holding:
//!
//! - Every fixture file still validates. A setting that is renamed in `crates/config/` leaves the
//!   fixture refused, and the first sign of that would otherwise be a failed run on the day
//!   somebody wanted a number.
//! - `tools/bench/run.sh` prints the numbers that a record of a run holds, in the order of the table of
//!   records of the benchmark. Recording a run is meant to be a copy rather than a formatting job.
//! - The query files match their claim, which `tools/bench/queries.py --self-test` asserts.
//!
//! The runs themselves are not here and not in CI. A shared runner's numbers say more about the
//! runner than about this server.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::path::PathBuf;
use std::process::Command;

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The workspace root, from this crate.
fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace root is one directory up")
        .to_path_buf()
}

/// One file under `tools/bench/`, as text.
fn bench(name: &str) -> String {
    let path = root().join("tools/bench").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// Every fixture file, and the zone directory, as `tadoru config validate` sees them.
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
        let path = root().join("tools/bench").join(name);
        let output = Command::new(BINARY)
            .arg("config")
            .arg("validate")
            .arg(&path)
            .output()
            .expect("the binary runs");
        assert!(
            output.status.success(),
            "tools/bench/{name} is refused:\n{}{}",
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

/// The numbers that a record of a run holds, in order: a copy of the table under "Results" of the
/// benchmark record. A number that a record gains changes that table, this list and `tools/bench/run.sh`
/// together.
const RECORD_ROWS: [&str; 10] = [
    "Queries per second",
    "Queries completed",
    "Queries lost",
    "Latency average, with its range",
    "Latency standard deviation",
    "Response codes seen",
    "Average packet size",
    "Memory at the end",
    "Cache entries at the end",
    "Cache hit ratio the server reports",
];

/// `tools/bench/run.sh` prints the numbers the record says it holds, in that order.
///
/// The two are meant to be one shape, so copying a run into the record needs no editing. This is
/// the test that keeps a number added on one side from being missing on the other.
#[test]
fn the_record_block_holds_what_the_record_says_it_holds() {
    let printed = printed_rows(&bench("run.sh"));
    assert_eq!(
        printed, RECORD_ROWS,
        "tools/bench/run.sh prints {printed:?} and a record holds {RECORD_ROWS:?}"
    );
}

/// The row labels `tools/bench/run.sh` prints, in the order it prints them.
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

/// `manual/server/benchmarks.md` names every subcommand and flag an operator runs.
///
/// The page is how somebody with the hardware learns what to type. A flag added to `run.sh` and not
/// to the page is a flag nobody outside this repository finds, which is the same rule
/// `manual/server/cli.md` and `manual/server/configuration.md` are held to.
///
/// It is the operator's half of the script rather than all of it. `--binary`, `--scratch` and the
/// sizing flags are for somebody changing the harness, and `tools/bench/README.md` has those.
#[test]
fn the_manual_page_names_what_an_operator_runs() {
    let page = std::fs::read_to_string(root().join("manual/server/benchmarks.md"))
        .expect("manual/server/benchmarks.md is there");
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
            "tools/bench/run.sh no longer takes {spoken}, and the page still teaches it"
        );
        assert!(
            page.contains(spoken),
            "tools/bench/run.sh takes {spoken} and manual/server/benchmarks.md never says so"
        );
    }

    // Each script that the page tells an operator to run is where the page says it is.
    let mut named = 0;
    for word in page.split(|c: char| c.is_whitespace() || "\"'`(),".contains(c)) {
        let word = word.strip_prefix("./").unwrap_or(word);
        if word.starts_with("tools/bench/") || word.starts_with("bench/") {
            named += 1;
            assert!(
                root().join(word).exists(),
                "manual/server/benchmarks.md names {word}, and it is not there"
            );
        }
    }
    assert!(
        named >= 2,
        "the page names only {named} files of tools/bench/"
    );

    // Every row of the record block, so an operator can read what the run printed. The same labels
    // the benchmark record documents, held by
    // `the_record_block_holds_what_the_record_says_it_holds`.
    for label in printed_rows(&script) {
        assert!(
            page.contains(&label),
            "the record has a row for '{label}' and manual/server/benchmarks.md does not explain it"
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
        println!("skipped: python3 is not on the path, so tools/bench/queries.py cannot run here");
        return;
    };

    let out = tempfile::tempdir().expect("a temporary directory");
    let output = Command::new(&python)
        .arg(root().join("tools/bench/queries.py"))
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
    for name in ["hot.txt", "mixed.txt", "cold.txt", "records.zone"] {
        assert!(
            out.path().join(name).exists(),
            "queries.py said it succeeded and wrote no {name}"
        );
    }

    // A bad ratio has to fail, or the self-test is decoration. 1.5 is not a share.
    let refused = Command::new(&python)
        .arg(root().join("tools/bench/queries.py"))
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

/// `tools/bench/run.sh` with `--assemble-only` for one mode, into a fresh scratch directory.
///
/// The roots are written and nothing starts, so the test needs no `dig` and no free port. It
/// returns `None` where `python3` is missing, which `queries.py` needs for the zone records, and
/// says so, as `the_query_files_match_their_intent` does.
fn assembled(args: &[&str]) -> Option<tempfile::TempDir> {
    python()?;
    let scratch = tempfile::tempdir().expect("a temporary directory");
    let output = Command::new("bash")
        .arg(root().join("tools/bench/run.sh"))
        .args(args)
        .arg("--assemble-only")
        .arg("--scratch")
        .arg(scratch.path())
        .args(["--hot", "50", "--mixed", "1000", "--blocked", "50"])
        .output()
        .expect("bash runs");
    assert!(
        output.status.success(),
        "run.sh {args:?} failed:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Some(scratch)
}

/// The text of one file of an assembled root.
fn read(scratch: &tempfile::TempDir, name: &str) -> String {
    let path = scratch.path().join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// `serve --no-upstream` writes the root of the server under test alone, and its forward points at
/// `--upstream`, which is on another machine.
///
/// A forward left at the template's loopback address sends every miss of a two machine run to a
/// port where nothing listens, and the run then measures timeouts.
#[test]
fn the_forward_of_a_root_without_an_upstream_points_at_the_upstream_option() {
    let Some(scratch) = assembled(&[
        "serve",
        "--no-upstream",
        "--upstream",
        "192.0.2.7:5301",
        "--group",
        "five",
    ]) else {
        println!(
            "skipped: python3 is not on the path, so tools/bench/run.sh cannot assemble a root"
        );
        return;
    };

    let server = read(&scratch, "under-test/config/server.toml");
    assert!(
        server.contains("to = [\"192.0.2.7:5301\"]"),
        "the forward does not point at --upstream:\n{server}"
    );
    assert!(
        read(&scratch, "under-test/config/clients.toml").contains("group = \"five\""),
        "--group five did not put the generator in group five"
    );
    assert!(
        !scratch.path().join("upstream").exists(),
        "--no-upstream wrote a root for the upstream, which runs elsewhere"
    );
}

/// The root of `upstream` is the upstream alone, and it passes `tadoru config validate`.
#[test]
fn the_root_of_the_upstream_mode_alone_validates() {
    let Some(scratch) = assembled(&[
        "upstream",
        "--upstream",
        "127.0.0.1:5399",
        "--upstream-metrics",
        "127.0.0.1:9199",
    ]) else {
        println!(
            "skipped: python3 is not on the path, so tools/bench/run.sh cannot assemble a root"
        );
        return;
    };

    assert!(
        !scratch.path().join("under-test").exists(),
        "the mode upstream wrote a root for the server under test"
    );
    let node = read(&scratch, "upstream/config/node.toml");
    assert!(
        node.contains("listen = [\"127.0.0.1:5399\"]"),
        "the upstream does not listen on --upstream:\n{node}"
    );
    assert!(
        node.contains("metrics_listen = \"127.0.0.1:9199\""),
        "the upstream serves no metrics for the generator to read:\n{node}"
    );

    // The files, and the zone directory with the records that `queries.py` wrote beside it.
    let root = scratch.path().join("upstream/config");
    for name in [
        "node.toml",
        "server.toml",
        "blocking.toml",
        "clients.toml",
        "zones/bench-example",
    ] {
        let output = Command::new(BINARY)
            .args(["config", "validate", "--alone"])
            .arg(root.join(name))
            .output()
            .expect("the binary runs");
        assert!(
            output.status.success(),
            "upstream/config/{name} is refused:\n{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// The default `serve` holds both roots, and the upstream keeps its metrics off, as the template says.
///
/// Only the mode `upstream` turns the metrics of the upstream on. A default run that did would put a
/// listener on a second port of a one machine run.
#[test]
fn the_default_serve_holds_both_roots_and_the_upstream_serves_no_metrics() {
    let Some(scratch) = assembled(&["serve"]) else {
        println!(
            "skipped: python3 is not on the path, so tools/bench/run.sh cannot assemble a root"
        );
        return;
    };
    assert!(
        scratch.path().join("under-test/config/node.toml").exists(),
        "serve wrote no root for the server under test"
    );
    assert!(
        read(&scratch, "upstream/config/node.toml").contains("metrics_listen = \"\""),
        "the upstream of a default serve serves metrics"
    );
}

/// The combinations that make no sense are refused, with a non-zero exit.
#[test]
fn the_options_that_contradict_the_mode_are_refused() {
    for (args, said) in [
        (&["upstream", "--no-upstream"][..], "contradict each other"),
        (&["load", "--no-upstream"], "--no-upstream is for serve"),
        (
            &["load", "--assemble-only"],
            "--assemble-only is for serve and upstream",
        ),
    ] {
        let output = Command::new("bash")
            .arg(root().join("tools/bench/run.sh"))
            .args(args)
            .output()
            .expect("bash runs");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && stderr.contains(said),
            "run.sh {args:?} was not refused with '{said}':\n{stderr}"
        );
    }
}

/// Only the samples of the repository lose their comment lines. A directory of full lists is read as
/// it was downloaded, so both servers of a comparison read the same bytes.
#[test]
fn the_comment_lines_are_dropped_from_the_samples_alone() {
    // The default directory is the samples of the repository, so every comment line goes.
    let Some(sampled) = assembled(&["serve", "--no-upstream"]) else {
        println!(
            "skipped: python3 is not on the path, so tools/bench/run.sh cannot assemble a root"
        );
        return;
    };
    let list = read(&sampled, "under-test/config/blocklists/hagezi-pro.txt");
    assert!(
        list.lines()
            .all(|line| !line.trim_start().starts_with(['#', '!']) && !line.trim().is_empty()),
        "a comment line of a sample is still in the copy"
    );

    // Another directory is copied byte for byte, comment lines and all.
    let lists = tempfile::tempdir().expect("a temporary directory");
    for name in ["hagezi-pro", "oisd-domainswild2", "adguard-dns"] {
        let source = root().join(format!("crates/blocklist/tests/lists/{name}.txt"));
        let mut text = std::fs::read_to_string(&source)
            .unwrap_or_else(|error| panic!("{}: {error}", source.display()));
        text.insert_str(
            0,
            "# A header of the publisher, and a count.\n! Another comment\n",
        );
        std::fs::write(lists.path().join(format!("{name}.txt")), text).expect("a list is written");
    }
    let lists_path = lists.path().to_str().expect("a utf-8 path");
    let Some(full) = assembled(&["serve", "--no-upstream", "--lists", lists_path]) else {
        return;
    };
    for name in ["hagezi-pro", "oisd-domainswild2", "adguard-dns"] {
        let given = std::fs::read(lists.path().join(format!("{name}.txt"))).expect("a list");
        let copied = std::fs::read(
            full.path()
                .join(format!("under-test/config/blocklists/{name}.txt")),
        )
        .expect("a copy");
        assert_eq!(given, copied, "{name} was changed on its way into the root");
    }
}

/// The fixture the comparison needs: the upstream thins its own query log, and the server under test
/// leaves the cache at its default size, which holds the 1,000 answers of a run.
#[test]
fn the_fixture_thins_the_upstream_log_and_leaves_the_cache_size_alone() {
    assert!(
        bench("config/upstream/server.toml")
            .lines()
            .any(|line| line.trim() == "keep_one_row_in = 1000"),
        "the upstream keeps every row of its query log, which takes the generator's CPU"
    );
    assert!(
        !bench("config/under-test/server.toml").contains("cache_bytes"),
        "the server under test sets its cache size, and the comparison runs both servers at the default"
    );
}

/// `tools/bench/side-test.sh` passes: the readings and the processes of `tools/bench/side.sh`.
///
/// The readings use a fake /proc and /sys under a temporary directory. The processes are stand-ins
/// that the script starts and ends itself. It needs no root, no real server and no fixed port. It
/// is bash, so the test skips only where `bash` is not there, which no machine of this repository
/// is.
#[test]
fn the_readings_of_the_server_side_pass_their_own_test() {
    let output = Command::new("bash")
        .arg(root().join("tools/bench/side-test.sh"))
        .output()
        .expect("bash runs");
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && said.contains(" 0 failed"),
        "tools/bench/side-test.sh failed:\n{said}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // A test that ran nothing passes too. The count says it ran.
    let passed: u32 = said
        .lines()
        .find_map(|line| line.strip_suffix(" failed")?.split_once(" passed, "))
        .and_then(|(count, _)| count.trim().parse().ok())
        .expect("the test prints its count");
    // A machine without `setsid` or `/proc` skips whole blocks and says so, which a lower floor
    // lets pass. A machine that skips nothing must run them all.
    let floor = if said.contains("skipped:") { 100 } else { 200 };
    assert!(
        passed >= floor,
        "tools/bench/side-test.sh ran only {passed} checks"
    );
}

/// The roots that `side.sh start tadoru` assembles are ones that the real binary accepts, console
/// included.
///
/// A console address with no certificate is refused by the reader of the settings, so a server
/// that was started with it would not have started. The stand-in binary is never run:
/// `--prepare-only` writes the roots and the certificate, and the real binary is asked about each
/// file.
#[test]
fn the_roots_of_start_tadoru_validate_with_a_console() {
    let tools = ["python3", "openssl", "ss", "setsid"];
    for tool in tools {
        let found = Command::new(tool).arg("--version").output();
        // `ss` and `setsid` take other flags, so only a missing program counts.
        if found.is_err() {
            eprintln!("skipped: {tool} is not here");
            return;
        }
    }
    let scratch = tempfile::tempdir().expect("a temporary directory");
    let aside = tempfile::tempdir().expect("a temporary directory");
    let stand_in = aside.path().join("server");
    std::fs::write(&stand_in, "#!/bin/sh\nexit 0\n").expect("the stand-in is written");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&stand_in, std::fs::Permissions::from_mode(0o755))
            .expect("the stand-in is made executable");
    }
    let output = Command::new("bash")
        .arg(root().join("tools/bench/side.sh"))
        .args(["start", "tadoru", "--prepare-only", "--scratch"])
        .arg(scratch.path())
        .args(["--listen", "127.0.0.1:5399", "--upstream", "127.0.0.1:5398"])
        .arg("--lists")
        .arg(root().join("crates/blocklist/tests/lists"))
        .arg("--binary")
        .arg(&stand_in)
        .env("SIDE_RUN_ARGS", "--hot 50 --mixed 1000 --blocked 50")
        .output()
        .expect("bash runs");
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "side.sh start --prepare-only failed:\n{said}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let config = scratch.path().join("under-test/config");
    let node = std::fs::read_to_string(config.join("node.toml")).expect("node.toml is written");
    assert!(
        node.contains("console_listen") && node.contains("tls_certificate_file"),
        "the console is set without a certificate, or not set:\n{node}"
    );
    for name in ["node.toml", "server.toml", "blocking.toml", "clients.toml"] {
        let output = Command::new(BINARY)
            .arg("config")
            .arg("validate")
            .arg(config.join(name))
            .output()
            .expect("the binary runs");
        assert!(
            output.status.success(),
            "{name} of start tadoru is refused:\n{}{}\n{node}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// The functions that `tools/bench/lib.sh` holds, in the order of the file. The benchmark scripts
/// share them, so each one parses `dnsperf` and reads metrics the same way.
const LIBRARY_FUNCTIONS: [&str; 8] = [
    "wait_for",
    "check_answers",
    "check_blocked",
    "platform",
    "metric",
    "metric_reading",
    "dropped_text",
    "stat_of",
];

/// The source line of the library, with the directive that lets shellcheck follow it.
const SOURCE_DIRECTIVE: &str = "# shellcheck source=tools/bench/lib.sh";
const SOURCE_LINE: &str = ". \"$here/lib.sh\"";

/// The names of the functions that a script defines at column 0, in order.
fn defined_functions(script: &str) -> Vec<String> {
    script
        .lines()
        .filter_map(|line| line.split_once("() {").map(|(name, _)| name))
        .filter(|name| {
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
        .map(str::to_string)
        .collect()
}

/// The index of the line of `script` that sources the library, after its directive.
fn source_line_of(script: &str, name: &str) -> usize {
    let lines: Vec<&str> = script.lines().collect();
    let at = lines
        .iter()
        .position(|line| *line == SOURCE_LINE)
        .unwrap_or_else(|| panic!("tools/bench/{name} does not source lib.sh as `{SOURCE_LINE}`"));
    assert!(
        at > 0 && lines[at - 1] == SOURCE_DIRECTIVE,
        "tools/bench/{name} sources lib.sh without `{SOURCE_DIRECTIVE}` on the line above, so \
         shellcheck -x does not follow it"
    );
    at
}

/// `tools/bench/lib.sh` holds the shared functions, and `run.sh` sources it and defines none of them.
///
/// A copy left in `run.sh` wins over the library, because it is defined later. The tests of the
/// library then test code that no run calls.
#[test]
fn the_library_holds_the_shared_functions_and_run_sh_none_of_them() {
    let library = bench("lib.sh");
    assert_eq!(
        defined_functions(&library),
        LIBRARY_FUNCTIONS,
        "tools/bench/lib.sh defines other functions than the list"
    );
    let run = bench("run.sh");
    let own = defined_functions(&run);
    for name in LIBRARY_FUNCTIONS {
        assert!(
            !own.iter().any(|defined| defined == name),
            "tools/bench/run.sh defines {name} again, which hides the one of lib.sh"
        );
        // A call is the name at the start of a command or of a command substitution, so a word
        // of a message, such as "Server platform:", does not count.
        let called = run.lines().map(str::trim_start).any(|line| {
            !line.starts_with('#')
                && (line.starts_with(&format!("{name} "))
                    || line.contains(&format!("$({name} "))
                    || line.contains(&format!("$({name})")))
        });
        assert!(called, "tools/bench/run.sh never calls {name} of lib.sh");
    }
    let at = source_line_of(&run, "run.sh");
    let first = run
        .lines()
        .position(|line| line.contains("() {"))
        .expect("run.sh defines a function");
    assert!(
        at < first,
        "tools/bench/run.sh sources lib.sh after its first function"
    );
    source_line_of(&bench("scrape-test.sh"), "scrape-test.sh");
}

/// A bash that sources `tools/bench/lib.sh`, with a stand-in `dig` first on the path, and runs
/// `call`. `die` prints its message and exits 1, as the one of `run.sh` does.
fn with_library(dig: &str, call: &str, scratch: &std::path::Path) -> std::process::Output {
    use std::os::unix::fs::PermissionsExt;
    let tools = scratch.join("tools");
    std::fs::create_dir_all(&tools).expect("the directory of the stand-in");
    let stand_in = tools.join("dig");
    std::fs::write(&stand_in, format!("#!/bin/sh\n{dig}\n")).expect("dig is written");
    std::fs::set_permissions(&stand_in, std::fs::Permissions::from_mode(0o755))
        .expect("dig is made executable");
    let path = format!(
        "{}:{}",
        tools.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    Command::new("bash")
        .arg("-c")
        .arg(format!(
            "die() {{ printf '%s\\n' \"$*\" >&2; exit 1; }}\n. \"$1\"\n{call}"
        ))
        .arg("bash")
        .arg(root().join("tools/bench/lib.sh"))
        .env("PATH", path)
        .env("BENCH_WAIT_TRIES", "1")
        .env("SERVER", "127.0.0.1:5399")
        .env("GENERATOR", "192.0.2.7")
        .env("SCRATCH", scratch)
        .output()
        .expect("bash runs")
}

/// The wait of the library counts a TXT answer only. What `dig` prints on a timeout is on its
/// standard output as well, and the wait must not take it for an answer.
#[test]
fn the_wait_of_the_library_takes_no_error_text_of_dig_for_an_answer() {
    let scratch = tempfile::tempdir().expect("a temporary directory");
    let call = "wait_for 127.0.0.1:5399 h00000.bench.example";
    let timeout = with_library(
        "echo ';; connection timed out; no servers could be reached'\nexit 9",
        call,
        scratch.path(),
    );
    assert!(
        !timeout.status.success(),
        "the wait took the timeout text of dig for an answer"
    );
    let answer = with_library("echo '\"xxxxxxxxxx\"'", call, scratch.path());
    assert!(
        answer.status.success(),
        "the wait did not take a TXT answer"
    );
}

/// The whole text that `dig` prints for one answer, with the status and the answer line given.
fn dig_text(status: &str, answer: &str) -> String {
    format!(
        "cat <<'EOF'\n;; ->>HEADER<<- opcode: QUERY, status: {status}, id: 1\n;; ANSWER SECTION:\n\
         {answer}\n\n;; MSG SIZE  rcvd: 512\nEOF"
    )
}

/// The checks of an answer stop the run on a wrong answer, and pass a right one.
///
/// A run that measures a server that answers REFUSED, the wrong records or no block measures
/// nothing, and these two checks are the only thing that says so before the rate is taken.
#[test]
fn the_checks_of_an_answer_refuse_a_wrong_one() {
    let scratch = tempfile::tempdir().expect("a temporary directory");
    std::fs::write(scratch.path().join("blocked.txt"), "ads.example A\n")
        .expect("blocked.txt is written");
    let txt = "h00000.bench.example. 3600 IN TXT \"xxxxxxxxxxxxxxxxxxxx\"";
    let blocked = |address: &str| format!("ads.example. 2 IN A {address}");

    let good = with_library(&dig_text("NOERROR", txt), "check_answers", scratch.path());
    assert!(
        good.status.success() && String::from_utf8_lossy(&good.stdout).trim() == "512",
        "check_answers did not pass a right answer and print its size: {}{}",
        String::from_utf8_lossy(&good.stdout),
        String::from_utf8_lossy(&good.stderr)
    );
    let block = with_library(
        &dig_text("NOERROR", &blocked("0.0.0.0")),
        "check_blocked",
        scratch.path(),
    );
    assert!(
        block.status.success(),
        "check_blocked did not pass a block of 0.0.0.0: {}",
        String::from_utf8_lossy(&block.stderr)
    );

    for (label, dig, call, said) in [
        (
            "REFUSED",
            dig_text("REFUSED", txt),
            "check_answers",
            "answered REFUSED. Add 192.0.2.7 to allow_recursion",
        ),
        (
            "a wrong TXT",
            dig_text(
                "NOERROR",
                "h00000.bench.example. 3600 IN TXT \"yyyyyyyyyyyy\"",
            ),
            "check_answers",
            "and the fixture says a run of x",
        ),
        (
            "a block of another address",
            dig_text("NOERROR", &blocked("192.0.2.1")),
            "check_blocked",
            "and a blocked name answers 0.0.0.0",
        ),
    ] {
        let output = with_library(&dig, call, scratch.path());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.code() == Some(1) && stderr.contains(said),
            "{call} did not stop on {label} with '{said}': {stderr}"
        );
    }
}

/// `tools/bench/scrape-test.sh` passes. It holds how a record reads the dropped-rows counter of
/// the query log, through `dropped_text` of the library.
#[test]
fn the_scrape_test_passes() {
    let output = Command::new("bash")
        .arg(root().join("tools/bench/scrape-test.sh"))
        .output()
        .expect("bash runs");
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && said.contains("scrape-test: ok"),
        "tools/bench/scrape-test.sh failed:\n{said}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The workflow lint runs the pinned shellcheck over every script of `tools/bench/`, after the
/// step that puts it first on the path, and follows the library with `-x`.
#[test]
fn the_workflow_lint_checks_the_benchmark_scripts() {
    let ci = std::fs::read_to_string(root().join(".github/workflows/ci.yml"))
        .expect(".github/workflows/ci.yml is there");
    let lines: Vec<&str> = ci.lines().map(str::trim).collect();
    let at = |line: &str| {
        lines
            .iter()
            .position(|found| *found == line)
            .unwrap_or_else(|| panic!("ci.yml lacks `{line}`"))
    };
    let first = at("echo \"$RUNNER_TEMP/shellcheck-v${SHELLCHECK_VERSION}\" >> \"$GITHUB_PATH\"");
    let step = at("- name: shellcheck of the benchmark scripts");
    let found = at("mapfile -t scripts < <(find tools/bench -name '*.sh' | sort)");
    let floor = at(
        "[ \"${#scripts[@]}\" -ge 8 ] || { echo \"::error::only ${#scripts[@]} scripts under tools/bench\"; exit 1; }",
    );
    let checked = at("shellcheck -x \"${scripts[@]}\"");
    assert!(
        first < step && step < found && found < floor && floor < checked && checked - step == 5,
        "the step of shellcheck over tools/bench is not one step after the install of shellcheck"
    );
    let scripts = std::fs::read_dir(root().join("tools/bench"))
        .expect("tools/bench")
        .filter(|entry| {
            entry
                .as_ref()
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .ends_with(".sh")
        })
        .count();
    assert!(
        scripts >= 8,
        "tools/bench holds {scripts} scripts, under the floor of the step"
    );
}

/// The adapter template defines each function that `tools/bench/side.sh` calls, and no other.
///
/// The two lists are written apart, and a function that one has and the other lacks makes
/// `check-adapter` refuse the file that the template teaches an operator to write.
#[test]
fn the_adapter_template_defines_each_function_that_side_calls() {
    let side = bench("side.sh");
    let start = side
        .find("ADAPTER_FUNCTIONS=(")
        .expect("side.sh lists the functions of an adapter");
    let list = &side[start..];
    let list = &list[..list.find(')').expect("the list ends")];
    let mut called: Vec<String> = list
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|word| word.starts_with("reference_"))
        .map(str::to_string)
        .collect();
    called.sort();
    called.dedup();

    let template = bench("reference.example.sh");
    let mut defined: Vec<String> = template
        .lines()
        .filter_map(|line| line.strip_suffix("() {"))
        .filter(|name| name.starts_with("reference_"))
        .map(str::to_string)
        .collect();
    defined.sort();

    assert_eq!(
        called.len(),
        6,
        "side.sh calls {called:?}, and an adapter has six"
    );
    assert_eq!(
        defined, called,
        "the template defines {defined:?} and side.sh calls {called:?}"
    );
    // The query log is the fourth argument of the start.
    assert!(
        template.contains("local listen=\"$1\" upstream=\"$2\" lists=\"$3\" query_log=\"$4\""),
        "reference_start of the template does not take the query log as its fourth argument"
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
                "tools/bench/{name} never mentions {tool}, which it cannot run without"
            );
        }
        assert!(
            script.contains("set -euo pipefail"),
            "tools/bench/{name} runs on after a step fails"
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

// ---- tools/bench/compare.sh: the plan and the refusals -------------------------------------------
//
// Every run here is a dry run in a repository of its own, so nothing starts, no machine is reached,
// and the tree of this checkout, which may have changes, does not decide the result.

/// A git repository in a temporary directory, with `tools/bench/compare.sh` committed in it.
struct Checkout {
    dir: tempfile::TempDir,
    /// Beside the repository, so a file of the test never makes its tree dirty.
    aside: tempfile::TempDir,
}

impl Checkout {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let bench = dir.path().join("tools/bench");
        std::fs::create_dir_all(&bench).expect("a tools/bench directory");
        std::fs::copy(
            root().join("tools/bench/compare.sh"),
            bench.join("compare.sh"),
        )
        .expect("compare.sh is copied");
        let aside = tempfile::tempdir().expect("a temporary directory");
        let checkout = Self { dir, aside };
        checkout.git(&["init", "-q"]);
        checkout.git(&["add", "-A"]);
        checkout.git(&["commit", "-q", "-m", "start"]);
        checkout
    }

    fn git(&self, args: &[&str]) -> String {
        let mut command = Command::new("git");
        // `git rebase -x` sets these for its command: a git of a temporary checkout must not follow them.
        for name in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_COMMON_DIR",
            "GIT_NAMESPACE",
            "GIT_CEILING_DIRECTORIES",
        ] {
            command.env_remove(name);
        }
        let output = command
            .arg("-C")
            .arg(self.dir.path())
            .args([
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(args)
            .output()
            .expect("git runs");
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    /// A binary that prints `tadoru 0.1.0 (BUILD)` for `--version`, and nothing else.
    fn binary_naming(&self, build: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = self.aside.path().join(format!("stand-in-{build}"));
        std::fs::write(&path, format!("#!/bin/sh\necho 'tadoru 0.1.0 ({build})'\n"))
            .expect("a stand-in binary");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("a mode for it");
        path
    }

    /// `compare.sh --dry-run` with every required flag, then `extra`. The output directory is a
    /// name that the test checks is never made.
    fn dry_run(&self, extra: &[&str]) -> std::process::Output {
        let head = self.git(&["rev-parse", "HEAD"]);
        let binary = self.binary_naming(&head[..12]);
        Command::new("bash")
            .arg(self.dir.path().join("tools/bench/compare.sh"))
            .args([
                "--dry-run",
                "--server",
                "bench@192.0.2.2",
                "--listen",
                "192.0.2.2:5300",
                "--generator",
                "192.0.2.3",
                "--machine",
                "x86",
                "--reference",
                "/home/bench/reference.sh",
                "--lists",
                "/home/bench/lists",
                "--scratch",
                "/home/bench/scratch",
                "--out",
            ])
            .arg(self.dir.path().join("record"))
            .arg("--binary")
            .arg(binary)
            .args(extra)
            .output()
            .expect("bash runs")
    }
}

/// The steps of the plan, as `(run, server, load, step, rate)`. A step of the pre-flight has the
/// run `preflight` and no load.
fn plan_of(output: &std::process::Output) -> Vec<Vec<String>> {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.strip_prefix("plan "))
        .map(|rest| rest.split(' ').map(str::to_string).collect())
        .collect()
}

fn stderr_of(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

/// The servers in the order that their first load starts in one run.
fn order_of_run(plan: &[Vec<String>], run: &str) -> Vec<String> {
    let mut order: Vec<String> = Vec::new();
    for step in plan
        .iter()
        .filter(|step| step[0] == run && step[3] == "start")
    {
        if !order.contains(&step[1]) {
            order.push(step[1].clone());
        }
    }
    order
}

/// Each server comes first in one run of three, as the fairness rule on the turns says.
#[test]
fn the_plan_rotates_the_servers_over_the_runs() {
    let checkout = Checkout::new();
    let output = checkout.dry_run(&["--runs", "3", "--loads", "hot", "--rates", "1000"]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let plan = plan_of(&output);
    assert_eq!(
        order_of_run(&plan, "1"),
        ["tadoru", "reference", "reference-log"]
    );
    assert_eq!(
        order_of_run(&plan, "2"),
        ["reference", "reference-log", "tadoru"]
    );
    assert_eq!(
        order_of_run(&plan, "3"),
        ["reference-log", "tadoru", "reference"]
    );
}

/// The server with its query log on takes the hot and mixed loads only. The others take all four,
/// in the fixed order hot, mixed, blocked, cold.
#[test]
fn the_server_with_its_log_on_takes_two_loads() {
    let checkout = Checkout::new();
    let output = checkout.dry_run(&["--runs", "1", "--rates", "1000"]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let plan = plan_of(&output);
    let loads = |server: &str| -> Vec<String> {
        plan.iter()
            .filter(|step| step[0] == "1" && step[1] == server && step[3] == "start")
            .map(|step| step[2].clone())
            .collect()
    };
    assert_eq!(loads("tadoru"), ["hot", "mixed", "blocked", "cold"]);
    assert_eq!(loads("reference"), ["hot", "mixed", "blocked", "cold"]);
    assert_eq!(loads("reference-log"), ["hot", "mixed"]);
}

/// Each load goes idle check, fresh start, prefill, warm-up, rungs, stop, and the next load begins
/// only after that stop, so no two servers run at once. The pre-flight comes before run 1.
#[test]
fn each_load_starts_fresh_and_no_two_servers_run_at_once() {
    let checkout = Checkout::new();
    let output = checkout.dry_run(&["--runs", "2"]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let plan = plan_of(&output);

    let first_run = plan
        .iter()
        .position(|step| step[0] == "1")
        .expect("a run 1");
    assert!(
        plan[..first_run].iter().all(|step| step[0] == "preflight"),
        "something other than the pre-flight comes before run 1"
    );
    assert!(
        plan[..first_run].iter().any(|step| step[0] == "preflight"),
        "there is no pre-flight"
    );

    let mut running: Option<String> = None;
    let mut last_step = String::new();
    let mut last_key = String::new();
    for step in &plan {
        let name = step[1].clone();
        // A pre-flight step is `preflight SERVER STEP`: no load in it.
        let (load, what) = if step[0] == "preflight" {
            (String::new(), step[2].as_str())
        } else {
            (step[2].clone(), step[3].as_str())
        };
        let this = format!("{} {name} {load}", step[0]);
        match what {
            "idle" => {
                assert!(running.is_none(), "an idle check while {running:?} runs");
            }
            "start" => {
                assert!(running.is_none(), "{this} starts while {running:?} runs");
                assert_eq!(
                    last_step, "idle",
                    "{this} starts with no idle check before it"
                );
                assert_eq!(
                    last_key, this,
                    "{this} starts after the idle check of another load"
                );
                running = Some(this.clone());
            }
            "stop" => {
                assert_eq!(
                    running.as_deref(),
                    Some(this.as_str()),
                    "{this} stops what is not running"
                );
                running = None;
            }
            _ => {
                assert_eq!(
                    running.as_deref(),
                    Some(this.as_str()),
                    "{this} {what} while it is not running"
                );
            }
        }
        last_step = what.to_string();
        last_key = this;
    }
    assert!(running.is_none(), "the plan ends with {running:?} running");
}

/// Every rung of every load, for each server in each run, and the cold ladder of x86 stops lower.
#[test]
fn every_rung_is_planned_and_the_cold_ladder_of_x86_stops_at_150000() {
    let checkout = Checkout::new();
    let output = checkout.dry_run(&["--runs", "3"]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let plan = plan_of(&output);
    let rungs = |run: &str, server: &str, load: &str| -> Vec<String> {
        plan.iter()
            .filter(|step| {
                step[0] == run && step[1] == server && step[2] == load && step[3] == "rung"
            })
            .map(|step| step[4].clone())
            .collect()
    };
    for run in ["1", "2", "3"] {
        for server in ["tadoru", "reference"] {
            for load in ["hot", "mixed", "blocked"] {
                assert_eq!(
                    rungs(run, server, load),
                    ["25000", "50000", "100000", "150000", "200000"],
                    "run {run}, {server}, {load}"
                );
            }
            assert_eq!(
                rungs(run, server, "cold"),
                ["25000", "50000", "100000", "125000", "150000"],
                "run {run}, {server}, cold"
            );
        }
        assert_eq!(
            rungs(run, "reference-log", "mixed"),
            ["25000", "50000", "100000", "150000", "200000"]
        );
        assert!(rungs(run, "reference-log", "cold").is_empty());
    }

    let pi = checkout.dry_run(&["--runs", "1", "--machine", "pi"]);
    // The later `--machine` wins, so the plan holds the ladder of a Pi for every load.
    assert!(pi.status.success(), "{}", stderr_of(&pi));
    let pi_plan = plan_of(&pi);
    let pi_rungs: Vec<&str> = pi_plan
        .iter()
        .filter(|step| {
            step[0] == "1" && step[1] == "tadoru" && step[2] == "cold" && step[3] == "rung"
        })
        .map(|step| step[4].as_str())
        .collect();
    assert_eq!(pi_rungs, ["5000", "10000", "20000", "40000", "60000"]);
}

/// `--rates`, `--loads`, `--runs` and `--only` change the plan as they say.
#[test]
fn the_options_shape_the_plan() {
    let checkout = Checkout::new();
    let output = checkout.dry_run(&[
        "--runs",
        "2",
        "--loads",
        "mixed hot",
        "--rates",
        "300 600",
        "--only",
        "reference",
    ]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let plan = plan_of(&output);
    assert!(
        plan.iter().all(|step| step[1] == "reference"),
        "--only reference plans another server: {plan:?}"
    );
    let run_one: Vec<String> = plan
        .iter()
        .filter(|step| step[0] == "1" && step[3] == "start")
        .map(|step| step[2].clone())
        .collect();
    assert_eq!(
        run_one,
        ["hot", "mixed"],
        "the loads come in the order hot, mixed, blocked, cold"
    );
    let rates: Vec<&str> = plan
        .iter()
        .filter(|step| step[0] == "2" && step[2] == "hot" && step[3] == "rung")
        .map(|step| step[4].as_str())
        .collect();
    assert_eq!(rates, ["300", "600"]);
    assert!(
        plan.iter().all(|step| step[0] != "3"),
        "--runs 2 plans a third run"
    );
}

/// A dry run starts nothing and makes nothing: no record directory, and no command of it runs.
#[test]
fn a_dry_run_makes_no_directory_and_names_each_command() {
    let checkout = Checkout::new();
    let output = checkout.dry_run(&["--runs", "1"]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert!(
        !checkout.dir.path().join("record").exists(),
        "a dry run made the record directory"
    );
    let said = String::from_utf8_lossy(&output.stdout);
    for command in [
        "would run on bench@192.0.2.2: git -C",
        "check-adapter --reference /home/bench/reference.sh",
        "queries.py --out",
        "would compare the sha256 of records.zone",
        "side.sh facts",
    ] {
        assert!(
            said.contains(command),
            "the dry run never names '{command}':\n{said}"
        );
    }
}

/// A tree with changes is refused, and `--allow-dirty` lets it through.
#[test]
fn a_tree_with_changes_is_refused_unless_allowed() {
    let checkout = Checkout::new();
    std::fs::write(checkout.dir.path().join("untracked.txt"), "x").expect("a file");
    let refused = checkout.dry_run(&[]);
    assert!(!refused.status.success(), "a tree with changes was taken");
    assert!(
        stderr_of(&refused).contains("has changes"),
        "{}",
        stderr_of(&refused)
    );
    assert!(plan_of(&refused).is_empty(), "a refused run printed a plan");

    let allowed = checkout.dry_run(&["--allow-dirty"]);
    assert!(allowed.status.success(), "{}", stderr_of(&allowed));
    assert!(stderr_of(&allowed).contains("every block will say so"));
}

/// A binary whose `--version` names another commit than the head is refused.
#[test]
fn a_binary_of_another_commit_is_refused() {
    let checkout = Checkout::new();
    let other = checkout.binary_naming("0123456789ab");
    let refused = Command::new("bash")
        .arg(checkout.dir.path().join("tools/bench/compare.sh"))
        .args([
            "--dry-run",
            "--server",
            "s@h",
            "--listen",
            "192.0.2.2:5300",
            "--generator",
            "192.0.2.3",
        ])
        .args([
            "--machine",
            "x86",
            "--reference",
            "/r",
            "--lists",
            "/l",
            "--scratch",
            "/s",
            "--out",
            "/o",
        ])
        .arg("--binary")
        .arg(&other)
        .output()
        .expect("bash runs");
    assert!(
        !refused.status.success(),
        "a binary of another commit was taken"
    );
    assert!(
        stderr_of(&refused).contains("names 0123456789ab"),
        "{}",
        stderr_of(&refused)
    );

    let nameless = checkout.aside.path().join("nameless");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(&nameless, "#!/bin/sh\necho 'tadoru 0.1.0'\n").expect("a binary");
        std::fs::set_permissions(&nameless, std::fs::Permissions::from_mode(0o755))
            .expect("a mode");
    }
    let refused = checkout.dry_run(&["--binary", nameless.to_str().expect("a utf-8 path")]);
    assert!(
        !refused.status.success(),
        "a binary that names no commit was taken"
    );
    assert!(stderr_of(&refused).contains("names no commit"));
}

/// The flags that make no sense are refused, each with its own words.
#[test]
fn the_flags_are_checked() {
    let checkout = Checkout::new();
    for (extra, said) in [
        (&["--loads", "hot warm"][..], "--loads takes"),
        (&["--only", "other"], "--only takes"),
        (&["--runs", "0"], "--runs takes"),
        (&["--rates", "100 x"], "--rates takes"),
        (&["--listen", "192.0.2.2"], "--listen takes ADDR:PORT"),
        (&["--machine", "laptop"], "has no ladder of its own"),
        (&["--no-such-flag"], "unknown argument"),
    ] {
        let output = checkout.dry_run(extra);
        assert!(!output.status.success(), "{extra:?} was taken");
        assert!(
            stderr_of(&output).contains(said),
            "{extra:?} was refused without '{said}':\n{}",
            stderr_of(&output)
        );
    }
    // Each flag that is required is missed once, with the others given.
    let required = [
        ("--server", "bench@192.0.2.2"),
        ("--listen", "192.0.2.2:5300"),
        ("--generator", "192.0.2.3"),
        ("--machine", "x86"),
        ("--reference", "/home/bench/reference.sh"),
        ("--lists", "/home/bench/lists"),
        ("--scratch", "/home/bench/scratch"),
        ("--out", "/nowhere/record"),
    ];
    for (missing, _) in required {
        let mut command = Command::new("bash");
        command
            .arg(checkout.dir.path().join("tools/bench/compare.sh"))
            .arg("--dry-run");
        for (flag, value) in required {
            if flag != missing {
                command.arg(flag).arg(value);
            }
        }
        let output = command.output().expect("bash runs");
        assert!(!output.status.success(), "{missing} was not needed");
        assert!(
            stderr_of(&output).contains(&format!("{missing} is required")),
            "{missing} was refused without saying so:\n{}",
            stderr_of(&output)
        );
    }
}
