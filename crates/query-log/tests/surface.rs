//! The public surface of the reads of the query log, from outside the crate: a page leaves the
//! store as a body alone, and the raw reads, the raw stats and the snapshot of a flow are no way
//! in.
//!
//! Each case compiles from a file of its own in `tests/surface_cases/` against the built crate,
//! as the cases of the gate of `config` do: one case must compile, and each other must fail with
//! its own error code and with no other. The rustc of `rust-toolchain.toml` compiles each one to
//! metadata alone, against the rlib of `query-log` that this test links.
//!
//! The feature `bench-internals` opens the raw modules for five benches: `reads`, `peak`, `life`,
//! `start` and `redact`. It is the door of the benches, and three checks here keep it shut
//! everywhere else: each test first asserts that this build has it off, a read of the manifests,
//! those of the fuzz targets too, and of `cargo metadata` finds no crate that turns it on, and a
//! read of the workflows, the commands of xtask, the aliases of cargo and `scripts/` finds no
//! command that names it, apart from the three commands that build those benches, and no
//! `--all-features`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

#[path = "support/tokens.rs"]
mod reader;

use reader::{At, paths, tokens, use_bindings, visible_use};

/// The commands that alone name the door: the steps of the checks that build the benches that
/// read the raw modules.
const DOOR_COMMANDS: [&str; 3] = [
    "cargo clippy -p query-log --benches --features test-support,bench-internals -- -D warnings",
    "cargo check --release -p query-log --benches --features test-support,bench-internals",
    "cargo bench -p query-log --no-run --features test-support,bench-internals",
];

/// The door of the benches is shut in this build. A run with it on would compile the cases
/// against the raw modules, so it fails here first, by name.
fn door_shut() {
    if cfg!(feature = "bench-internals") {
        panic!(
            "the feature bench-internals of query-log is on: it is the door of five benches \
             alone, and the tests of the surface run with it off"
        );
    }
}

/// What a case needs: the rustc, the rlib of `query-log`, and the folders of the crates that it
/// depends on.
struct Build {
    rustc: PathBuf,
    rlib: PathBuf,
    dependencies: Vec<PathBuf>,
}

/// The root of the workspace, two folders above this crate.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the crate query-log sits two folders below the root")
        .to_path_buf()
}

/// The channel that `rust-toolchain.toml` pins, such as `1.100.0`.
fn channel() -> String {
    let path = root().join("rust-toolchain.toml");
    let text = std::fs::read_to_string(&path).expect("rust-toolchain.toml reads");
    text.lines()
        .find_map(|line| line.trim().strip_prefix("channel = \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .expect("rust-toolchain.toml names a channel")
        .to_string()
}

/// The rustc beside the cargo that built this test, or the `rustc` of the path, asked for the
/// pinned channel.
fn rustc(channel: &str) -> PathBuf {
    let beside =
        Path::new(env!("CARGO")).with_file_name(format!("rustc{}", std::env::consts::EXE_SUFFIX));
    let rustc = if beside.is_file() {
        beside
    } else {
        PathBuf::from("rustc")
    };
    let version = Command::new(&rustc)
        .arg("-vV")
        .env("RUSTUP_TOOLCHAIN", channel)
        .current_dir(root())
        .output()
        .expect("rustc runs");
    let version = String::from_utf8_lossy(&version.stdout);
    assert!(
        version
            .lines()
            .any(|line| line == format!("release: {channel}")),
        "{} is not the rustc of rust-toolchain.toml ({channel}):\n{version}",
        rustc.display()
    );
    rustc
}

/// The directory of the profile that built this test: the parent of the nearest `build` or
/// `deps` above the test binary.
fn profile() -> PathBuf {
    let exe = std::env::current_exe().expect("the test binary has a path");
    exe.ancestors()
        .find(|dir| {
            dir.file_name()
                .is_some_and(|name| name == "build" || name == "deps")
        })
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("no build or deps folder above {}", exe.display()))
        .to_path_buf()
}

/// Each folder of the profile that holds the output of a unit, in both layouts.
fn unit_folders(profile: &Path) -> Vec<PathBuf> {
    let mut folders = Vec::new();
    let deps = profile.join("deps");
    if deps.is_dir() {
        folders.push(deps);
    }
    let Ok(crates) = std::fs::read_dir(profile.join("build")) else {
        return folders;
    };
    for one in crates.flatten() {
        let Ok(hashes) = std::fs::read_dir(one.path()) else {
            continue;
        };
        for hash in hashes.flatten() {
            let out = hash.path().join("out");
            if out.is_dir() {
                folders.push(out);
            }
        }
    }
    folders
}

/// The rlib of `query-log` that this test links: the newest one that is not newer than the test
/// binary, as cargo builds the library right before it links a test of it.
fn linked_rlib(folders: &[PathBuf]) -> Option<PathBuf> {
    let exe = std::env::current_exe().expect("the test binary has a path");
    let built = std::fs::metadata(&exe)
        .and_then(|metadata| metadata.modified())
        .expect("the test binary has a time");
    folders
        .iter()
        .filter_map(|folder| std::fs::read_dir(folder).ok())
        .flat_map(|entries| entries.flatten())
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with("libquery_log-") && name.ends_with(".rlib")
        })
        .filter_map(|entry| Some((entry.metadata().ok()?.modified().ok()?, entry.path())))
        .filter(|(modified, _)| *modified <= built)
        .max()
        .map(|(_, path)| path)
}

fn build() -> &'static Build {
    static BUILD: OnceLock<Build> = OnceLock::new();
    BUILD.get_or_init(|| {
        let channel = channel();
        let profile = profile();
        let dependencies = unit_folders(&profile);
        let rlib = linked_rlib(&dependencies).unwrap_or_else(|| {
            panic!(
                "no libquery_log-*.rlib older than the test binary under {}",
                profile.display()
            )
        });
        println!("the cases compile against {}", rlib.display());
        Build {
            rustc: rustc(&channel),
            rlib,
            dependencies,
        }
    })
}

/// The error codes in the output of rustc, such as `E0603`, in order, each once.
fn codes(output: &str) -> Vec<String> {
    let mut codes: Vec<String> = Vec::new();
    for (at, _) in output.match_indices("error[E") {
        let code: String = output[at + 6..].chars().take(5).collect();
        if !codes.contains(&code) {
            codes.push(code);
        }
    }
    codes
}

/// Compile the case `file` against the built crate: whether it compiled, and what rustc said.
fn compile(file: &str) -> (bool, String) {
    let case = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/surface_cases")
        .join(file);
    compile_path(&case)
}

/// Compile the case at `case` against the built crate: whether it compiled, and what rustc said.
fn compile_path(case: &Path) -> (bool, String) {
    let build = build();
    let out = tempfile::tempdir().unwrap();
    let mut command = Command::new(&build.rustc);
    command
        .args([
            "--edition",
            "2024",
            "--crate-type",
            "lib",
            "--emit",
            "metadata",
        ])
        .args(["--error-format", "short", "--cap-lints", "allow"])
        .arg("--extern")
        .arg(format!("query_log={}", build.rlib.display()))
        .arg("-o")
        .arg(out.path().join("case.rmeta"))
        .env("RUSTUP_TOOLCHAIN", channel())
        .current_dir(root());
    for folder in &build.dependencies {
        command
            .arg("-L")
            .arg(format!("dependency={}", folder.display()));
    }
    let output = command.arg(case).output().expect("rustc runs");
    let said = String::from_utf8_lossy(&output.stderr).into_owned();
    (output.status.success(), said)
}

/// The case `file` compiles.
fn compiles(file: &str) {
    door_shut();
    let (compiled, said) = compile(file);
    assert!(compiled, "{file} did not compile:\n{said}");
}

/// The case `file` fails with `code` and with no other code.
fn fails_with(file: &str, code: &str) {
    door_shut();
    let (compiled, said) = compile(file);
    assert!(!compiled, "{file} compiled, and it must fail with {code}");
    assert_eq!(
        codes(&said),
        [code],
        "{file} must fail with {code} alone:\n{said}"
    );
}

/// A crate outside reads a page body and matches each answer with no wildcard. Break: a variant
/// more in `ReadError`, and the match of the case fails.
#[test]
fn the_surface_of_the_reads_compiles_and_names_each_answer() {
    compiles("ok.rs");
}

/// The raw reads are no way in. Break: `mod reads` is `pub` again.
#[test]
fn the_raw_reads_are_no_way_in() {
    fails_with("reads_module.rs", "E0603");
}

/// The raw stats are no way in. Break: the root re-exports `Stats` and `View` again, or `mod stats`
/// is `pub`.
#[test]
fn the_raw_stats_are_no_way_in() {
    fails_with("stats_root.rs", "E0432");
    fails_with("stats_module.rs", "E0603");
}

/// By the compiler: the page of a flow is a body, not a `Page`.
#[test]
fn a_page_of_a_flow_is_a_body() {
    fails_with("page_of_flow.rs", "E0308");
}

/// S-8, by the compiler: a top list of a flow is a body, not the raw answer. Break: `Flow::top`
/// gives the raw answer.
#[test]
fn a_top_list_of_a_flow_is_a_body() {
    fails_with("top_of_flow.rs", "E0308");
}

/// A body and a chunk have no clone, no text and no way to their buffer. Breaks: a body or a
/// chunk implements `Clone` by hand, or a chunk implements `Display`, `Deref`, `From<Vec<u8>>`
/// or `Into<Vec<u8>>`.
#[test]
fn a_body_and_a_chunk_have_no_copy_text_or_conversion() {
    fails_with("body_clone.rs", "E0277");
    fails_with("chunk_clone.rs", "E0277");
    fails_with("body_display.rs", "E0277");
    fails_with("chunk_display.rs", "E0277");
    fails_with("chunk_deref.rs", "E0614");
    fails_with("chunk_into.rs", "E0277");
    fails_with("chunk_from.rs", "E0277");
}

/// A body of the stats has no clone and no text. Breaks: `TopBody` implements `Clone` by hand,
/// or `BlockedBody` implements `Display`.
#[test]
fn a_body_of_the_stats_has_no_copy_or_text() {
    fails_with("stats_body_clone.rs", "E0277");
    fails_with("stats_body_display.rs", "E0277");
}

/// The snapshot, the chunks and the held rows of a flow are no way in. Break: `flow.rs`
/// re-exports `Snapshot`, `Chunk` and `Held` again.
#[test]
fn the_snapshot_of_a_flow_is_no_way_in() {
    fails_with("flow_snapshot_type.rs", "E0432");
    fails_with("flow_chunk_type.rs", "E0432");
    fails_with("flow_held_type.rs", "E0432");
}

/// `Flow::snapshot` is crate private with the door shut. Break: it is `pub`.
#[test]
fn the_snapshot_of_a_flow_is_crate_private_with_the_door_shut() {
    fails_with("flow_snapshot_call.rs", "E0624");
}

#[test]
fn the_codes_of_an_output_are_read_in_order_and_once() {
    let said = "a.rs:1:1: error[E0603]: x\na.rs:2:1: error[E0432]: y\nb.rs: error[E0603]: z\n";
    assert_eq!(codes(said), ["E0603", "E0432"]);
    assert!(codes("warning: unused\n").is_empty());
}

/// Each manifest of a member of the workspace, the crates, the binary and `xtask`, and of each
/// workspace of fuzz targets of a crate.
fn manifests() -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(root().join("crates"))
        .unwrap()
        .flat_map(|entry| {
            let crate_root = entry.unwrap().path();
            [
                crate_root.join("Cargo.toml"),
                crate_root.join("fuzz/Cargo.toml"),
            ]
        })
        .filter(|path| path.exists())
        .collect();
    found.push(root().join("Cargo.toml"));
    found.push(root().join("tadoru/Cargo.toml"));
    found.push(root().join("xtask/Cargo.toml"));
    found.sort();
    found
}

/// Whether a line of the manifest of the query log may name the door: the line of the feature,
/// or a `required-features` of a bench.
fn a_line_of_the_door(line: &str) -> bool {
    let line = line.trim();
    line == "bench-internals = [\"test-support\"]"
        || line == "required-features = [\"test-support\", \"bench-internals\"]"
}

/// The lines of `text` that name the door, with their numbers.
fn naming_the_door(text: &str) -> Vec<(usize, &str)> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| line.contains("bench-internals"))
        .map(|(at, line)| (at + 1, line))
        .collect()
}

/// The manifests: only the manifest of the query log names the door, by the line of its
/// feature and the `required-features` of its benches. So no crate turns it on, by a dependency,
/// a dev-dependency, a dependency of a target or a feature that forwards it, and no feature of
/// the query log forwards it either. A workspace of fuzz targets resolves on its own, so its
/// manifest is read too. Breaks: the dev-dependencies of `crates/api/Cargo.toml` ask for
/// `bench-internals`; the fuzz targets of the query log ask for it.
#[test]
fn no_manifest_turns_the_door_on() {
    door_shut();
    let own = root().join("crates/query-log/Cargo.toml");
    let mut wrong = Vec::new();
    let mut feature = false;
    for manifest in manifests() {
        let text = std::fs::read_to_string(&manifest).unwrap();
        for (at, line) in naming_the_door(&text) {
            if manifest == own && a_line_of_the_door(line) {
                feature |= line.trim().starts_with("bench-internals");
                continue;
            }
            wrong.push(format!("{}:{at}: {}", manifest.display(), line.trim()));
        }
    }
    assert!(
        wrong.is_empty(),
        "lines that turn the door on:\n{}",
        wrong.join("\n")
    );
    assert!(
        feature,
        "the manifest of the query log declares the feature"
    );
}

/// The resolve: `cargo metadata` with the default features resolves each member of the
/// workspace with its dev-dependencies, which is more than any build but that of the benches
/// asks for. In it, the query log has no `bench-internals`. Breaks: the dev-dependencies as
/// above, and a feature of the query log, such as `test-support`, that forwards the door.
#[test]
fn the_resolve_of_the_workspace_leaves_the_door_shut() {
    door_shut();
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version", "1", "--offline"])
        .current_dir(root())
        .output()
        .expect("cargo metadata runs");
    assert!(
        output.status.success(),
        "cargo metadata failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let id = metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|package| package["name"] == "query-log")
        .and_then(|package| package["id"].as_str())
        .expect("the workspace holds query-log");
    let node = metadata["resolve"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|node| node["id"] == id)
        .expect("the resolve holds query-log");
    let features: Vec<&str> = node["features"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert!(
        !features.contains(&"bench-internals"),
        "the resolve turns the door on: {features:?}"
    );
}

/// The files of the commands that the checks run: every workflow, the commands of xtask, the
/// configuration of cargo with its aliases, and each file under `scripts/` where there is one.
fn command_files() -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(root().join(".github/workflows"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "yml" || extension == "yaml")
        })
        .collect();
    found.push(root().join("xtask/src/dev.rs"));
    found.push(root().join(".cargo/config.toml"));
    found.push(root().join(".cargo/config"));
    let mut folders = vec![root().join("scripts")];
    while let Some(folder) = folders.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                folders.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// The lines of `text` that turn the door on and are none of [`DOOR_COMMANDS`]: a line with
/// `--all-features`, or one that names `bench-internals` and is not a run of one of them. A line
/// of a comment runs nothing.
fn wrong_commands(text: &str) -> Vec<(usize, &str)> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| {
            if line.trim_start().starts_with('#') {
                return false;
            }
            if line.contains("--all-features") {
                return true;
            }
            if !line.contains("bench-internals") {
                return false;
            }
            let command = line.trim().trim_start_matches("run:").trim();
            !DOOR_COMMANDS.contains(&command)
        })
        .map(|(at, line)| (at + 1, line))
        .collect()
}

/// The commands: no workflow, command of xtask, alias of cargo or script runs with
/// `--all-features`, or names the door in a command other than the three that build the
/// benches. Each of the three runs in the gate. Breaks: a command of xtask with `--features bench-internals`, a step with
/// `--all-features`, an alias of cargo with `--all-features`.
#[test]
fn no_command_opens_the_door_but_the_bench_checks() {
    door_shut();
    let mut wrong = Vec::new();
    let mut ci = String::new();
    for file in command_files() {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        for (at, line) in wrong_commands(&text) {
            wrong.push(format!("{}:{at}: {}", file.display(), line.trim()));
        }
        if file.ends_with(".github/workflows/ci.yml") {
            ci = text;
        }
    }
    assert!(
        wrong.is_empty(),
        "commands that open the door:\n{}",
        wrong.join("\n")
    );
    for command in DOOR_COMMANDS {
        assert!(
            ci.lines()
                .any(|line| line.trim().trim_start_matches("run:").trim() == command),
            "ci.yml runs {command}"
        );
    }
}

#[test]
fn a_command_that_opens_the_door_is_found() {
    let text = "run: cargo test --all-features\n\
                run: cargo test -p query-log --features bench-internals\n\
                run: cargo bench -p query-log --no-run --features test-support,bench-internals\n\
                run: cargo test\n\
                # the door, `bench-internals`, opens for the benches alone\n\
                run: cargo test --all-features # a comment after a command\n\
                every = \"test --workspace --all-features\"\n";
    let found: Vec<usize> = wrong_commands(text).into_iter().map(|(at, _)| at).collect();
    assert_eq!(found, [1, 2, 6, 7]);
}

/// The types that never leave a flow in a return of a public method: the rows of a page, the
/// snapshot and the rows of the flow, and the raw answers of the stats, which a body holds.
const HELD_INSIDE: [&str; 10] = [
    "Page",
    "Published",
    "Snapshot",
    "Held",
    "HourStats",
    "Rounded",
    "RankedTop",
    "BlockedTop",
    "Hourly",
    "Latency",
];

/// The source files of the flow: `src/flow.rs` and each file under `src/flow/`, but the tests.
fn flow_sources() -> Vec<PathBuf> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = vec![src.join("flow.rs")];
    let mut folders = vec![src.join("flow")];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                folders.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs")
                && !path.to_string_lossy().ends_with("_tests.rs")
                && path.file_name().is_some_and(|name| name != "testing.rs")
            {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// The public methods of each `impl Flow`, `impl Feed` and `impl Health` of `text`: the name, the
/// attributes before it and the return type, as text. A method of another impl, a `pub(crate)`
/// one and a trait impl are not read.
fn public_returns(text: &str) -> Vec<(String, String, String)> {
    let mut found = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut at = 0;
    while at < lines.len() {
        let line = lines[at];
        let opens = ["Flow", "Feed", "Health"].iter().any(|name| {
            line.starts_with(&format!("impl {name} "))
                || (line.starts_with("impl<") && line.contains(&format!("> {name} ")))
        });
        if !opens {
            at += 1;
            continue;
        }
        let mut depth = 0i32;
        let mut inside = at;
        loop {
            let line = lines[inside];
            depth += line.matches('{').count() as i32;
            depth -= line.matches('}').count() as i32;
            let trimmed = line.trim_start();
            if trimmed.starts_with("pub fn ") || trimmed.starts_with("pub const fn ") {
                let mut signature = String::new();
                let mut end = inside;
                while !lines[end].contains('{') && !lines[end].trim_end().ends_with(';') {
                    signature.push_str(lines[end].trim());
                    signature.push(' ');
                    end += 1;
                }
                signature.push_str(lines[end].trim());
                let name = signature
                    .split("fn ")
                    .nth(1)
                    .and_then(|rest| rest.split(['(', '<']).next())
                    .unwrap_or_default()
                    .to_string();
                let returns = signature
                    .split_once("->")
                    .map(|(_, rest)| rest.split(" where ").next().unwrap_or(rest))
                    .map(|rest| rest.trim_end_matches('{').trim().to_string())
                    .unwrap_or_default();
                let attributes: Vec<&str> = lines[..inside]
                    .iter()
                    .rev()
                    .take_while(|line| {
                        let line = line.trim_start();
                        line.starts_with("#[") || line.starts_with("///")
                    })
                    .copied()
                    .collect();
                found.push((name, attributes.join("\n"), returns));
            }
            inside += 1;
            if depth <= 0 && inside > at + 1 || inside >= lines.len() {
                break;
            }
        }
        at = inside;
    }
    found
}

/// Whether the type `text` names one of [`HELD_INSIDE`] as a whole word, in any place.
fn names_a_held_type(text: &str) -> Option<&'static str> {
    let words: Vec<&str> = text
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .collect();
    HELD_INSIDE.into_iter().find(|held| words.contains(held))
}

/// By a read of the source: no public method of a flow, its feed or its health returns a
/// page of rows, a snapshot or a row that waits, in any place of its type: alone, in an `Option`,
/// an `Arc`, a `Box`, a `Vec`, a slice, a tuple, a `Result` or an `impl Iterator`. The one
/// exception is `snapshot`, `pub` under the door of the benches alone. No such method returns a
/// raw answer of the stats either. Breaks: `Flow` gets `pub fn rows_now(&self) -> Page`, `pub fn
/// newest(&self) -> Option<Page>`, and `pub fn top_now(&self) -> Rounded<RankedTop>`.
#[test]
fn no_public_method_of_a_flow_returns_its_rows() {
    door_shut();
    let mut wrong = Vec::new();
    let mut methods = 0;
    for file in flow_sources() {
        let text = std::fs::read_to_string(&file).unwrap();
        for (name, attributes, returns) in public_returns(&text) {
            methods += 1;
            let Some(held) = names_a_held_type(&returns) else {
                continue;
            };
            let door = attributes.contains("#[cfg(feature = \"bench-internals\")]");
            if name == "snapshot" && door {
                continue;
            }
            wrong.push(format!(
                "{}: pub fn {name} -> {returns} names {held}",
                file.display()
            ));
        }
    }
    assert!(
        methods >= 12,
        "the scan found {methods} public methods of a flow"
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_scan_of_the_returns_reads_each_shape() {
    let text = "impl Flow {\n\
                \x20   pub fn a(&self) -> Option<Page> {\n\
                \x20   }\n\
                \x20   pub fn b(\n\
                \x20       &self,\n\
                \x20   ) -> Result<(u8, Box<Held>), E> {\n\
                \x20   }\n\
                \x20   pub(crate) fn c(&self) -> Page {\n\
                \x20   }\n\
                \x20   #[cfg(feature = \"bench-internals\")]\n\
                \x20   pub fn snapshot(&self) -> Arc<Snapshot> {\n\
                \x20   }\n\
                \x20   pub fn d(&self) -> impl Iterator<Item = &Published<u8>> {\n\
                \x20   }\n\
                \x20   pub fn e(&self) -> PageBody {\n\
                \x20   }\n\
                }\n\
                impl Other {\n\
                \x20   pub fn f(&self) -> Page {\n\
                \x20   }\n\
                }\n";
    let found = public_returns(text);
    let names: Vec<&str> = found.iter().map(|(name, _, _)| name.as_str()).collect();
    assert_eq!(names, ["a", "b", "snapshot", "d", "e"]);
    let held: Vec<Option<&str>> = found
        .iter()
        .map(|(_, _, returns)| names_a_held_type(returns))
        .collect();
    assert_eq!(
        held,
        [
            Some("Page"),
            Some("Held"),
            Some("Snapshot"),
            Some("Published"),
            None
        ]
    );
    assert!(found[2].1.contains("bench-internals"));
}

/// Compile the source `text` as a case of its own, named `name`, against the built crate: whether
/// it compiled, and what rustc said.
fn compile_text(name: &str, text: &str) -> (bool, String) {
    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join(format!("{name}.rs"));
    std::fs::write(&file, text).unwrap();
    compile_path(&file)
}

/// The error codes that rustc gave at each line of the case `name`, from its short output.
fn codes_by_line(name: &str, output: &str) -> BTreeMap<usize, BTreeSet<String>> {
    let mut found: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    let mark = format!("{name}.rs:");
    for line in output.lines() {
        let Some(at) = line.find(&mark) else {
            continue;
        };
        let rest = &line[at + mark.len()..];
        let number: String = rest.chars().take_while(char::is_ascii_digit).collect();
        let Some(code_at) = rest.find("error[E") else {
            continue;
        };
        let code: String = rest[code_at + 6..].chars().take(5).collect();
        if let Ok(number) = number.parse() {
            found.entry(number).or_default().insert(code);
        }
    }
    found
}

/// Compile one case of `rows`, one row a line, and give each row whose line did not fail with
/// exactly its codes, with what rustc said there.
fn rows_that_pass(name: &str, rows: &[(String, &[&str])]) -> Vec<String> {
    let text: String = rows.iter().map(|(row, _)| format!("{row}\n")).collect();
    let (_, said) = compile_text(name, &text);
    let found = codes_by_line(name, &said);
    let mut wrong = Vec::new();
    for (at, (row, codes)) in rows.iter().enumerate() {
        let got = found.get(&(at + 1)).cloned().unwrap_or_default();
        let want: BTreeSet<String> = codes.iter().map(|code| (*code).to_owned()).collect();
        if got != want {
            wrong.push(format!(
                "{row}: {got:?}, and it must fail with {codes:?} alone"
            ));
        }
    }
    wrong
}

/// The code of a `use` of a name that a private module names: the module is private.
const NAMED: &[&str] = &["E0603"];

/// The codes of a `use` of a name that a private module names for the tests and the benches alone:
/// the name does not resolve, and the module is private.
const HIDDEN: &[&str] = &["E0432", "E0603"];

/// The paths of the inside of the segment log, which stage 12e2 closed: each reader that gives rows
/// or lists with no lease, each raw writer, the types that hold the index and the trailer of a
/// segment, and the owner of the part. Each one is no way in from outside the crate, by the codes
/// of its row: [`NAMED`] where its module names it, and [`HIDDEN`] where the module names it only
/// for the tests and the benches. `segment::start` names the private module of the start.
const CLOSED_PATHS: [(&str, &[&str]); 43] = [
    ("frame::read", NAMED),
    ("frame::read_within", NAMED),
    ("frame::read_where", NAMED),
    ("frame::read_seal", NAMED),
    ("frame::clients_of", NAMED),
    ("frame::decode_body", NAMED),
    ("frame::state", NAMED),
    ("frame::write", NAMED),
    ("frame::Footer", NAMED),
    ("frame::Trailer", NAMED),
    ("rollup::each_frame", HIDDEN),
    ("rollup::frames_of", HIDDEN),
    ("rollup::frames_checked", HIDDEN),
    ("rollup::hourly_lists", HIDDEN),
    ("rollup::read_month", HIDDEN),
    ("rollup::months", NAMED),
    ("rollup::Months", NAMED),
    ("rollup::MonthFile", HIDDEN),
    ("rollup::Rollups", NAMED),
    ("rollup::rewrite_alone", NAMED),
    ("segment::start", NAMED),
    ("segment::start_into", NAMED),
    ("segment::survey", NAMED),
    ("segment::open_next", NAMED),
    ("segment::open_next_with", NAMED),
    ("segment::OpenSegment", NAMED),
    ("segment::Known", NAMED),
    ("segment::remove_segment", NAMED),
    ("segment::set_aside", HIDDEN),
    ("segment::link_aside", NAMED),
    ("index::Cache", NAMED),
    ("index::Catalog", NAMED),
    ("index::Dictionary", NAMED),
    ("index::SegmentEntry", NAMED),
    ("durable::Tree", NAMED),
    ("retention::prune", NAMED),
    ("retention::bind", NAMED),
    ("retention::Account", NAMED),
    ("part::Part", NAMED),
    ("part::Started", NAMED),
    ("part::read_redactions", NAMED),
    ("reads::Reads", NAMED),
    ("stats::Stats", NAMED),
];

/// Each closed reader and writer is no way in, by its path: a `use` of it fails with the codes of
/// its row, and with no other. So a row with a name that its module does not hold fails too. The
/// start of a flow is crate private with the door shut. Breaks: `pub mod segment;` with no gate,
/// `pub struct Part` with `pub struct Started`, `pub fn read_redactions`, and a row `frame::raed`.
#[test]
fn each_closed_reader_and_writer_is_no_way_in() {
    door_shut();
    let rows: Vec<(String, &[&str])> = CLOSED_PATHS
        .iter()
        .map(|(path, codes)| (format!("pub use query_log::{path} as _;"), *codes))
        .collect();
    let wrong = rows_that_pass("closed_paths", &rows);
    assert!(
        wrong.is_empty(),
        "closed paths that open:\n{}",
        wrong.join("\n")
    );
    let start = [(
        "pub fn start() { let _ = query_log::flow::Flow::start; }".to_owned(),
        &["E0624"][..],
    )];
    let wrong = rows_that_pass("flow_start", &start);
    assert!(
        wrong.is_empty(),
        "the start of a flow opens:\n{}",
        wrong.join("\n")
    );
}

/// Whether the source `text` declares an item named `name`: a function, a type, a trait, a const
/// or a static.
fn declares(text: &str, name: &str) -> bool {
    ["fn", "struct", "enum", "trait", "type", "const", "static"]
        .iter()
        .any(|kind| {
            let mark = format!("{kind} {name}");
            text.match_indices(&mark).any(|(at, _)| {
                let after = text[at + mark.len()..].chars().next();
                !after.is_some_and(|next| next.is_alphanumeric() || next == '_')
            })
        })
}

/// The texts of the files of the module `module` of `src/`: its file and its folder.
fn module_texts(module: &str) -> Vec<String> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut texts = Vec::new();
    if let Ok(text) = std::fs::read_to_string(src.join(format!("{module}.rs"))) {
        texts.push(text);
    }
    let mut folders = vec![src.join(module)];
    while let Some(folder) = folders.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                folders.push(path);
            } else if let Ok(text) = std::fs::read_to_string(&path) {
                texts.push(text);
            }
        }
    }
    texts
}

/// Each name of [`CLOSED_PATHS`] is an item that its module declares, so a row of `E0432` is a name
/// that the module hides, not a name that no module holds. Break: a row `rollup::raed_month`.
#[test]
fn each_closed_name_is_an_item_of_its_module() {
    let missing: Vec<&str> = CLOSED_PATHS
        .iter()
        .filter(|(path, _)| {
            let (module, name) = path.split_once("::").unwrap();
            !module_texts(module).iter().any(|text| declares(text, name))
        })
        .map(|(path, _)| *path)
        .collect();
    assert!(
        missing.is_empty(),
        "closed paths that name no item of their module: {missing:?}"
    );
    assert!(declares("pub fn read(file: &[u8])", "read"));
    assert!(!declares("pub fn read_within(file: &[u8])", "read"));
}

#[test]
fn the_codes_of_a_case_are_read_by_line() {
    let said = "/tmp/x/case.rs:2:9: error[E0603]: module `frame` is private\n\
                /tmp/x/case.rs:2:9: error[E0603]: module `frame` is private\n\
                /tmp/x/case.rs:4:1: error[E0432]: unresolved import\n\
                /tmp/x/other.rs:1:1: error[E0412]: no type\n\
                warning: unused\n";
    let found = codes_by_line("case", said);
    assert_eq!(found.len(), 2);
    assert_eq!(found[&2].iter().collect::<Vec<_>>(), ["E0603"]);
    assert_eq!(found[&4].iter().collect::<Vec<_>>(), ["E0432"]);
}

/// The words of `text` in their order, each with its line, as a shell, TOML and a build script
/// split them: by spaces, commas, brackets and `=`, with the text inside quotes split again on
/// those and on `"`. So `RUSTFLAGS="--cfg fuzzing"`, `--cfg=fuzzing`,
/// `'build.rustflags=["--cfg","fuzzing"]'` and `"cargo:rustc-cfg=fuzzing"` each give a word of the
/// cfg, then `fuzzing`. A `#` that starts a word begins a comment to the end of its line.
fn words(text: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (at, line) in text.lines().enumerate() {
        let mut word = String::new();
        let mut chars = line.chars();
        let push = |word: &mut String, found: &mut Vec<(usize, String)>| {
            if !word.is_empty() {
                found.push((at + 1, std::mem::take(word)));
            }
        };
        while let Some(char) = chars.next() {
            match char {
                '"' | '\'' => {
                    push(&mut word, &mut found);
                    let quoted: String = chars.by_ref().take_while(|next| *next != char).collect();
                    let split = |next: char| {
                        next.is_whitespace() || matches!(next, '"' | '\'' | ',' | '[' | ']' | '=')
                    };
                    for inside in quoted.split(split).filter(|inside| !inside.is_empty()) {
                        found.push((at + 1, inside.to_owned()));
                    }
                }
                '#' if word.is_empty() => break,
                ' ' | '\t' | ',' | '[' | ']' | '=' => push(&mut word, &mut found),
                _ => word.push(char),
            }
        }
        push(&mut word, &mut found);
    }
    found
}

/// The lines of `text` that set `cfg(fuzzing)` for a build: a word `--cfg`, or a word that ends in
/// `rustc-cfg` as a build script prints it, and the next word `fuzzing`, over the words of the
/// whole file. Only cargo-fuzz sets the cfg, and the frames of the log open to a build with it.
fn fuzzing_cfgs(text: &str) -> Vec<usize> {
    let words = words(text);
    let mut found = Vec::new();
    for (at, (line, word)) in words.iter().enumerate() {
        let next = words.get(at + 1).map(|(_, next)| next.as_str());
        if (word == "--cfg" || word.ends_with("rustc-cfg")) && next == Some("fuzzing") {
            found.push(*line);
        }
    }
    found
}

/// The files that can set a cfg for a build besides the commands: each `.cargo/config` and
/// `.cargo/config.toml` of the workspace, and each `build.rs`, but those of the workspaces of the
/// fuzz targets and of the build output.
fn cfg_files() -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut folders = vec![root()];
    while let Some(folder) = folders.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                let skipped = matches!(name.as_str(), "target" | ".git" | "node_modules" | "fuzz");
                if !skipped {
                    folders.push(path);
                }
                continue;
            }
            let in_cargo = path
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|parent| parent == ".cargo");
            if name == "build.rs" || (in_cargo && (name == "config" || name == "config.toml")) {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// No workflow, command of xtask, alias of cargo, script, config of cargo or build script sets
/// `cfg(fuzzing)`, which opens the frames of the log. Breaks: a match of the text `fuzzing`, the
/// check dropped, and a `.cargo/config.toml` in `crates/query-log/` with the cfg in its flags.
#[test]
fn no_command_sets_the_cfg_of_a_fuzz_build() {
    let mut wrong = Vec::new();
    let mut files = command_files();
    files.extend(cfg_files());
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        for at in fuzzing_cfgs(&text) {
            wrong.push(format!("{}:{at}", file.display()));
        }
    }
    assert!(
        wrong.is_empty(),
        "commands that set cfg(fuzzing):\n{}",
        wrong.join("\n")
    );
}

/// The reader of the cfg finds each form of a flag, a config and a build script, and passes a
/// comment, a feature named so, a check of the cfg, and another cfg. Break: no split on `=`.
#[test]
fn a_command_that_sets_the_cfg_of_a_fuzz_build_is_found() {
    let wrong = "RUSTFLAGS=\"--cfg fuzzing\" cargo test\n\
                 cargo rustc -- --cfg=fuzzing\n\
                 rustflags = [\"--cfg\", \"fuzzing\"]\n\
                 rustflags = [\"--cfg fuzzing\"]\n\
                 env: { RUSTFLAGS: '--cfg fuzzing' }\n\
                 rustflags = [\n\
                 \x20   \"--cfg\",\n\
                 \x20   \"fuzzing\",\n\
                 ]\n\
                 RUSTFLAGS=--cfg=fuzzing cargo test\n\
                 cargo test --config 'build.rustflags=[\"--cfg\",\"fuzzing\"]'\n\
                 println!(\"cargo:rustc-cfg=fuzzing\");\n\
                 println!(\"cargo::rustc-cfg=fuzzing\");\n";
    assert_eq!(fuzzing_cfgs(wrong), [1, 2, 3, 4, 5, 7, 10, 11, 12, 13]);
    let right = "# --cfg fuzzing\n\
                 run: cargo +nightly fuzz run frame_body # --cfg fuzzing\n\
                 cargo test -- --cfg fuzzing_extra\n\
                 cargo test --cfg\n\
                 cargo-fuzz sets cfg(fuzzing) itself\n\
                 features = [\"fuzzing\"]\n\
                 println!(\"cargo:rustc-check-cfg=cfg(fuzzing)\");\n";
    assert_eq!(fuzzing_cfgs(right), Vec::<usize>::new());
}

/// The modules of `lib.rs`, by their `pub mod` lines: each public one with no `cfg` above it, and
/// each one that is public only behind the door of the benches, alone or with a fuzz build.
struct Modules {
    public: Vec<String>,
    closed: Vec<String>,
}

/// The modules of `src/lib.rs`, read from its `pub mod <name>;` lines and the attributes right
/// above each one.
fn modules() -> Modules {
    let lib = std::fs::read_to_string(src().join("lib.rs")).unwrap();
    let lines: Vec<&str> = lib.lines().collect();
    let mut public = Vec::new();
    let mut closed = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let Some(name) = line
            .strip_prefix("pub mod ")
            .and_then(|rest| rest.strip_suffix(';'))
        else {
            continue;
        };
        let attributes: Vec<&str> = lines[..at]
            .iter()
            .rev()
            .map(|line| line.trim())
            .take_while(|line| line.starts_with("#[") || line.starts_with("//"))
            .filter(|line| line.starts_with("#["))
            .collect();
        let door = attributes.iter().any(|attribute| {
            *attribute == "#[cfg(feature = \"bench-internals\")]"
                || *attribute == "#[cfg(any(fuzzing, feature = \"bench-internals\"))]"
        });
        if door {
            closed.push(name.to_owned());
        } else if !attributes
            .iter()
            .any(|attribute| attribute.starts_with("#[cfg("))
        {
            public.push(name.to_owned());
        }
    }
    Modules { public, closed }
}

/// A path of a `use` from the crate: with `crate`, `self` and `super` at its head left out.
fn from_crate(path: &[String]) -> Vec<String> {
    let mut path = path.to_vec();
    while path
        .first()
        .is_some_and(|first| matches!(first.as_str(), "crate" | "self" | "super"))
    {
        path.remove(0);
    }
    path
}

/// The faults of `source`, the file `file`, by visibility and not by name: each `use` of any
/// visibility that gives a module of `roots` another name, each `use` that is not private and
/// passes one on under its own name or makes a glob of one, and each `use crate as ..` and
/// `extern crate self as ..`. No chain of names needs a reader then, as its first link fails.
fn renames_of(file: &str, source: &str, roots: &[String]) -> Vec<String> {
    let tokens = tokens_but_tests(source);
    let mut bad = Vec::new();
    for at in 0..tokens.len() {
        let line = tokens[at].line;
        if tokens[at].is("extern")
            && tokens.get(at + 1).is_some_and(|token| token.is("crate"))
            && tokens.get(at + 2).is_some_and(|token| token.is("self"))
        {
            bad.push(format!("{file}:{line}: gives the crate another name"));
        }
        if !tokens[at].is("use") {
            continue;
        }
        let visible = visible_use(&tokens, at);
        for binding in use_bindings(&tokens, at).0 {
            // `use crate as ..`, and `use self as ..` at the root, give the crate another name.
            if let [only] = binding.path.as_slice()
                && (only == "crate" || (only == "self" && file == "lib.rs"))
            {
                bad.push(format!("{file}:{line}: gives the crate another name"));
                continue;
            }
            let path = from_crate(&binding.path);
            match path.as_slice() {
                [module] if roots.contains(module) && binding.local.as_ref() != Some(module) => {
                    bad.push(format!(
                        "{file}:{line}: gives the module {module} another name"
                    ));
                }
                [module] if roots.contains(module) && visible => {
                    bad.push(format!("{file}:{line}: passes the module {module} on"));
                }
                [module, star] if roots.contains(module) && star == "*" && visible => {
                    bad.push(format!("{file}:{line}: a glob of the module {module}"));
                }
                _ => {}
            }
        }
    }
    bad
}

/// No `use` outside the tree of a closed module, or of `backup`, gives that module another name,
/// and no `pub use` makes a glob of one, whatever the chain of names after it. Breaks: `use
/// crate::frame as f;` with `use f as g;` and `pub use g::*;` in a module of `flow.rs`, `pub(crate)
/// use segment as seg;` in `lib.rs` with `pub use crate::seg::Known;` in `backup.rs`, `pub use
/// backup as restore;` in `lib.rs`, and `pub use crate::backup::*;` in `flow.rs`.
#[test]
fn no_closed_module_takes_another_name() {
    let mut roots = modules().closed;
    roots.push("backup".to_owned());
    let mut bad = Vec::new();
    for (file, source) in sources() {
        let others: Vec<String> = roots
            .iter()
            .filter(|root| !in_closed_tree(&file, std::slice::from_ref(*root)))
            .cloned()
            .collect();
        bad.extend(renames_of(&file, &source, &others));
    }
    assert!(
        bad.is_empty(),
        "closed modules under another name:\n{}",
        bad.join("\n")
    );
}

/// The reader of the names of a module: an alias, one in braces, one of `self`, `_`, and a public
/// glob fail. The module by its own name, an item under another name, and a private glob pass.
#[test]
fn the_reader_of_the_names_of_a_module_finds_each_form() {
    let roots = [
        "frame".to_owned(),
        "segment".to_owned(),
        "backup".to_owned(),
    ];
    let text = "use crate::frame as f;\n\
                pub(crate) use segment as seg;\n\
                use crate::{segment as s, frame};\n\
                use crate::segment::{self as here, Known};\n\
                use super::frame as _;\n\
                pub use crate::backup::*;\n\
                pub use backup as restore;\n\
                pub(crate) use crate::frame;\n\
                pub use crate::backup;\n\
                pub(super) use crate::segment;\n\
                use crate as c;\n\
                extern crate self as c2;\n\
                pub(in crate::flow) use crate::frame::*;\n\
                use crate::segment;\n\
                use crate::segment::{self, Known};\n\
                use crate::segment::survey as list;\n\
                use crate::frame::*;\n\
                pub(crate) use crate::segment::Known as Kept;\n\
                #[cfg(test)]\n\
                use crate::frame as in_tests;\n";
    let lines: Vec<usize> = renames_of("x.rs", text, &roots)
        .iter()
        .map(|fault| fault.split(':').nth(1).unwrap().parse().unwrap())
        .collect();
    assert_eq!(lines, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]);
}

/// The modules that stage 12e2 and the stages before it closed: the inside of the segment log, and
/// its raw reads and stats.
const MUST_BE_CLOSED: [&str; 8] = [
    "durable",
    "frame",
    "index",
    "reads",
    "retention",
    "rollup",
    "segment",
    "stats",
];

/// The source folder of the crate.
fn src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// Whether the file `relative` of `src/` is a test, a fixture of the tests or a seed of the fuzz
/// targets, which a release build does not hold.
fn a_test_file(relative: &str) -> bool {
    let name = relative.rsplit('/').next().unwrap_or(relative);
    name.ends_with("_tests.rs")
        || name == "tests.rs"
        || name == "testing.rs"
        || name == "gate.rs"
        || name == "gate_off.rs"
        || name == "hooks.rs"
        || name == "seeds.rs"
        || name == "page_seeds.rs"
        || relative
            .split('/')
            .any(|part| part.ends_with("_tests") || part == "fixtures")
}

/// Whether the file `relative` of `src/` is in the tree of one of `closed`.
fn in_closed_tree(relative: &str, closed: &[String]) -> bool {
    let top = relative.split('/').next().unwrap_or(relative);
    let top = top.strip_suffix(".rs").unwrap_or(top);
    closed.iter().any(|module| module == top)
}

/// Each `.rs` file of `src/` but the tests, by its path from `src/`, with its text.
fn sources() -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut folders = vec![src()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                folders.push(path);
                continue;
            }
            let relative = path
                .strip_prefix(src())
                .unwrap()
                .to_string_lossy()
                .into_owned();
            if relative.ends_with(".rs") && !a_test_file(&relative) {
                found.push((relative, std::fs::read_to_string(&path).unwrap()));
            }
        }
    }
    found.sort();
    found
}

/// The tokens of `source` with each item under `#[cfg(test)]` left out: the attribute, and the item
/// after it to its `;` or the end of its braces. The depth counts over `()`, `[]` and `{}` from the
/// start of the item. A field or a parameter has neither end: it ends at a comma of depth 0, or
/// at a closing delimiter below the depth of its start, which closes what holds it and stays.
fn tokens_but_tests(source: &str) -> Vec<At> {
    let all = tokens(source);
    let mut kept = Vec::new();
    let mut at = 0;
    while at < all.len() {
        let test_cfg = all[at].is_mark('#')
            && all.get(at + 1).is_some_and(|token| token.is_mark('['))
            && all.get(at + 2).is_some_and(|token| token.is("cfg"))
            && all.get(at + 3).is_some_and(|token| token.is_mark('('))
            && all.get(at + 4).is_some_and(|token| token.is("test"))
            && all.get(at + 5).is_some_and(|token| token.is_mark(')'));
        if !test_cfg {
            kept.push(all[at].clone());
            at += 1;
            continue;
        }
        at += 7;
        let mut depth = 0usize;
        while let Some(token) = all.get(at) {
            if token.is_mark('(') || token.is_mark('[') || token.is_mark('{') {
                depth += 1;
            } else if token.is_mark(')') || token.is_mark(']') || token.is_mark('}') {
                let Some(inside) = depth.checked_sub(1) else {
                    break;
                };
                depth = inside;
                if depth == 0 && token.is_mark('}') {
                    at += 1;
                    break;
                }
            } else if depth == 0 && (token.is_mark(';') || token.is_mark(',')) {
                at += 1;
                break;
            }
            at += 1;
        }
    }
    kept
}

/// The words and the marks of `tokens`, joined by spaces.
fn joined(tokens: &[At]) -> String {
    let texts: Vec<String> = tokens
        .iter()
        .map(|at| match &at.token {
            reader::Token::Word(word) => word.clone(),
            reader::Token::Mark(mark) => mark.to_string(),
        })
        .collect();
    texts.join(" ")
}

/// The guard of the tests ends a field or a parameter under `#[cfg(test)]` at its comma, or at
/// the closing delimiter around it, which it keeps, and an item at its `;` or its braces, whatever
/// commas and `;` its parentheses and brackets hold. The cases hold a field in the middle of a
/// struct and at its end, a test fn with three parameters, two test parameters, and a test field of
/// a struct expression in an `impl`. Each public item after them reads in its place: the `Debug`
/// impl after the struct, and the function after the `impl` at the top. Break: the guard that
/// counts the depth over braces alone, which ends an item at a `;` of a bracket, and takes the
/// closing brace of a struct with a field at its end.
#[test]
fn the_guard_of_the_tests_ends_a_field_and_a_parameter() {
    let debug_after = ["x.rs impl std fmt Debug for S", "x.rs - after"];
    let kept_after = ["x.rs S kept", "x.rs - after"];
    let cases: [(&str, &str, &[&str]); 5] = [
        (
            "struct S {\n\
             \x20   a: u8,\n\
             \x20   #[cfg(test)]\n\
             \x20   b: Vec<[u8; 4]>,\n\
             \x20   c: (u8, u8),\n\
             }\n\
             impl std::fmt::Debug for S { fn fmt() {} }\n\
             pub fn after() {}\n",
            "struct S { a : u8 , c : ( u8 , u8 ) , } \
             impl std : : fmt : : Debug for S { fn fmt ( ) { } } pub fn after ( ) { }",
            &debug_after,
        ),
        (
            "struct S {\n\
             \x20   a: u8,\n\
             \x20   #[cfg(test)]\n\
             \x20   pub(crate) b: Mutex<Option<u8>>\n\
             }\n\
             impl std::fmt::Debug for S { fn fmt() {} }\n\
             pub fn after() {}\n",
            "struct S { a : u8 , } \
             impl std : : fmt : : Debug for S { fn fmt ( ) { } } pub fn after ( ) { }",
            &debug_after,
        ),
        (
            "impl S {\n\
             \x20   #[cfg(test)]\n\
             \x20   fn edited(\n\
             \x20       number: u32,\n\
             \x20       rows: [Row<u8>; 2],\n\
             \x20       edit: impl FnOnce(&mut H, u8),\n\
             \x20   ) -> Vec<u8> {\n\
             \x20       let [a, b] = [1; 2];\n\
             \x20   }\n\
             \x20   pub fn kept() {}\n\
             }\n\
             pub fn after() {}\n",
            "impl S { pub fn kept ( ) { } } pub fn after ( ) { }",
            &kept_after,
        ),
        (
            "impl S {\n\
             \x20   fn append_with(\n\
             \x20       body: u8,\n\
             \x20       #[cfg(test)] encoded: impl FnOnce(u8, u8),\n\
             \x20       accept: u8,\n\
             \x20       #[cfg(test)] last: [u8; 2]\n\
             \x20   ) -> u8 {\n\
             \x20       #[cfg(test)]\n\
             \x20       let appended = self.append_with(body, || {}, [0; 2]);\n\
             \x20       0\n\
             \x20   }\n\
             \x20   pub fn kept() {}\n\
             }\n\
             pub fn after() {}\n",
            "impl S { fn append_with ( body : u8 , accept : u8 , ) ~ > u8 { 0 } \
             pub fn kept ( ) { } } pub fn after ( ) { }",
            &kept_after,
        ),
        (
            "impl S {\n\
             \x20   pub fn kept() -> Self {\n\
             \x20       Self {\n\
             \x20           a: 1,\n\
             \x20           #[cfg(test)]\n\
             \x20           b: 2,\n\
             \x20       }\n\
             \x20   }\n\
             }\n\
             pub fn after() {}\n",
            "impl S { pub fn kept ( ) ~ > Self { Self { a : 1 , } } } pub fn after ( ) { }",
            &kept_after,
        ),
    ];
    let all: BTreeSet<String> = ["S".to_owned()].into();
    for (text, want, want_rows) in cases {
        assert_eq!(joined(&tokens_but_tests(text)), want, "{text}");
        let (rows, _) = api_of("x.rs", text, None, &all, &BTreeSet::new());
        assert_eq!(rows, want_rows, "{text}");
    }
}

/// Whether the item that starts at `at` stands under the door of the benches alone: an attribute
/// `#[cfg(feature = ...)]` right before it, whose string the reader blanked. The door is the one
/// feature of a `cfg` alone in this crate.
fn under_the_door(tokens: &[At], at: usize, raw: &[&str]) -> bool {
    let line = tokens[at].line;
    let mut above = line.saturating_sub(1);
    while above > 0 {
        let text = raw[above - 1].trim();
        if text == "#[cfg(feature = \"bench-internals\")]" {
            return true;
        }
        if !text.starts_with("#[") && !text.starts_with("//") {
            return false;
        }
        above -= 1;
    }
    false
}

/// An item of the code that reaches a closed module: its file, its path from the crate, and the
/// name that it takes, or `*` for a glob.
type Reach = (String, String, String);

/// Each `pub use` and `pub type` of `source`, the file `file`, that reaches a module of `closed`,
/// whatever name it takes. A plain `use` that gives a closed module a local name makes a path
/// through that name reach it too. The door of the benches does not count.
fn exports_of(file: &str, source: &str, closed: &[String]) -> Vec<Reach> {
    let raw: Vec<&str> = source.lines().collect();
    let tokens = tokens_but_tests(source);
    let lead = |path: &[String]| -> Vec<String> {
        let mut path = path.to_vec();
        while path
            .first()
            .is_some_and(|first| matches!(first.as_str(), "crate" | "self" | "super"))
        {
            path.remove(0);
        }
        path
    };
    let mut aliases: Vec<(String, String)> = Vec::new();
    for at in 0..tokens.len() {
        if tokens[at].is("use") {
            for binding in use_bindings(&tokens, at).0 {
                let path = lead(&binding.path);
                if let ([module], Some(local)) = (path.as_slice(), &binding.local)
                    && closed.contains(module)
                {
                    aliases.push((local.clone(), module.clone()));
                }
            }
        }
    }
    let closed_of = |path: &[String]| -> Option<Vec<String>> {
        let path = lead(path);
        let first = path.first()?;
        if closed.contains(first) {
            return Some(path);
        }
        let (_, module) = aliases.iter().find(|(local, _)| local == first)?;
        let mut real = vec![module.clone()];
        real.extend(path[1..].iter().cloned());
        Some(real)
    };
    let mut found = Vec::new();
    for at in 0..tokens.len() {
        if !tokens[at].is("pub") || under_the_door(&tokens, at, &raw) {
            continue;
        }
        let Some(next) = tokens.get(at + 1) else {
            continue;
        };
        if next.is("use") {
            for binding in use_bindings(&tokens, at + 1).0 {
                if let Some(path) = closed_of(&binding.path) {
                    let local = binding.local.unwrap_or_else(|| "*".to_owned());
                    found.push((file.to_owned(), path.join("::"), local));
                }
            }
        } else if next.is("type") {
            let name = tokens.get(at + 2).and_then(At::word).unwrap_or("?");
            let end = (at..tokens.len())
                .find(|end| tokens[*end].is_mark(';'))
                .unwrap_or(tokens.len());
            for (_, path) in paths(&tokens[at + 3..end]) {
                if path.len() > 1
                    && let Some(path) = closed_of(&path)
                {
                    found.push((file.to_owned(), path.join("::"), format!("type {name}")));
                }
            }
        }
    }
    found
}

/// The approved exports of the closed modules: by their file, their path from the crate and the
/// name that each takes. Each one is a type with no reader, a constant, an error, or a fixture of
/// the tests of other crates. A row more needs a review: it is no way to a row, a list or a file
/// with no lease.
const EXPORTS: &[(&str, &str, &str)] = &[
    ("backup.rs", "segment::SET_ASIDE", "SET_ASIDE"),
    ("faults.rs", "durable::DurableError", "DurableError"),
    ("faults.rs", "durable::Step", "Step"),
    ("faults.rs", "durable::Untrusted", "Untrusted"),
    ("faults.rs", "frame::Fault", "Fault"),
    ("faults.rs", "frame::Refusal", "Refusal"),
    ("faults.rs", "frame::Unwritable", "Unwritable"),
    ("faults.rs", "index::CacheFull", "CacheFull"),
    ("faults.rs", "retention::NoRoom", "NoRoom"),
    ("faults.rs", "rollup::MonthError", "MonthError"),
    ("faults.rs", "segment::HeadWaits", "HeadWaits"),
    ("faults.rs", "segment::SegmentError", "SegmentError"),
    ("flow.rs", "retention::AsideRoom", "AsideRoom"),
    ("flow.rs", "retention::Bound", "Bound"),
    ("flow.rs", "retention::Retained", "Retained"),
    ("flow.rs", "rollup::ListsOwed", "ListsOwed"),
    ("flow.rs", "segment::Aside", "Aside"),
    ("flow.rs", "segment::Damage", "Damage"),
    ("flow.rs", "segment::DarkBound", "DarkBound"),
    ("flow.rs", "segment::Evidence", "Evidence"),
    ("flow.rs", "segment::More", "More"),
    ("flow.rs", "segment::Stayed", "Stayed"),
    ("flow.rs", "segment::Uncounted", "Uncounted"),
    ("lib.rs", "durable::counts::SyncHold", "SyncHold"),
    (
        "lib.rs",
        "durable::counts::hold_syncs_for_tests",
        "hold_syncs_for_tests",
    ),
    ("lib.rs", "index::Carried", "Carried"),
    ("lib.rs", "reads::Ask", "Ask"),
    ("lib.rs", "reads::BodyChunk", "BodyChunk"),
    ("lib.rs", "reads::BodyHold", "BodyHold"),
    ("lib.rs", "reads::Busy", "Busy"),
    ("lib.rs", "reads::CHUNK_BYTES", "CHUNK_BYTES"),
    ("lib.rs", "reads::Fault", "Fault"),
    ("lib.rs", "reads::FaultKind", "FaultKind"),
    ("lib.rs", "reads::PageBody", "PageBody"),
    ("lib.rs", "reads::READ_THREADS", "READ_THREADS"),
    ("lib.rs", "reads::READ_TIME", "READ_TIME"),
    ("lib.rs", "reads::ReadError", "ReadError"),
    ("lib.rs", "reads::page_json", "page_json"),
    ("lib.rs", "reads::seeded_page", "seeded_page"),
    ("lib.rs", "stats::BlockedBody", "BlockedBody"),
    ("lib.rs", "stats::HourStats", "HourStats"),
    ("lib.rs", "stats::HourlyBody", "HourlyBody"),
    ("lib.rs", "stats::LatencyBody", "LatencyBody"),
    ("lib.rs", "stats::Rounded", "Rounded"),
    ("lib.rs", "stats::STATS_AT_ONCE", "STATS_AT_ONCE"),
    ("lib.rs", "stats::StatsError", "StatsError"),
    ("lib.rs", "stats::TopBody", "TopBody"),
    ("lib.rs", "stats::VIEW_EVERY", "VIEW_EVERY"),
    ("lib.rs", "stats::blocked_json", "blocked_json"),
    ("lib.rs", "stats::hours_json", "hours_json"),
    ("lib.rs", "stats::latency_json", "latency_json"),
    ("lib.rs", "stats::seeded_blocked", "seeded_blocked"),
    ("lib.rs", "stats::seeded_hours", "seeded_hours"),
    ("lib.rs", "stats::seeded_latency", "seeded_latency"),
    ("lib.rs", "stats::seeded_top", "seeded_top"),
    ("lib.rs", "stats::top_json", "top_json"),
];

/// The modules of `lib.rs` hold the eight that must stay closed, each behind the door alone.
/// Break: `pub mod segment;` with no gate.
#[test]
fn the_inside_of_the_log_stays_behind_the_door() {
    let modules = modules();
    for module in MUST_BE_CLOSED {
        assert!(
            modules.closed.iter().any(|closed| closed == module),
            "{module} is not behind the door alone: {:?}",
            modules.closed
        );
        assert!(!modules.public.iter().any(|public| public == module));
    }
}

/// Each export of a closed module is in [`EXPORTS`], by its path and the name that it takes,
/// whatever that name is. Breaks: `pub use crate::segment::survey as list_segments;` in
/// `backup.rs`, and `use crate::segment as seg;` with `pub use seg::survey;` in `flow.rs`.
#[test]
fn each_export_of_a_closed_module_is_approved() {
    let closed = modules().closed;
    let mut found = BTreeSet::new();
    for (file, source) in sources() {
        if in_closed_tree(&file, &closed) {
            continue;
        }
        found.extend(exports_of(&file, &source, &closed));
    }
    let approved: BTreeSet<Reach> = EXPORTS
        .iter()
        .map(|(file, path, local)| ((*file).to_owned(), (*path).to_owned(), (*local).to_owned()))
        .collect();
    let new: Vec<String> = found
        .difference(&approved)
        .map(|(file, path, local)| format!("{file}: {path} as {local}"))
        .collect();
    assert!(
        new.is_empty(),
        "exports of a closed module that no review approved:\n{}",
        new.join("\n")
    );
    let stale: Vec<String> = approved
        .difference(&found)
        .map(|(file, path, local)| format!("{file}: {path} as {local}"))
        .collect();
    assert!(
        stale.is_empty(),
        "approved exports that are gone:\n{}",
        stale.join("\n")
    );
}

/// The reader of the exports finds each form: a plain path, an alias, a glob, the module itself, a
/// local name of a module, a `pub type`, and a path through `crate::`. It passes a private `use`,
/// the door, a test and a comment. The forms that cannot build, as a re-export of a crate-private
/// module, are here as text.
#[test]
fn the_reader_of_the_exports_finds_each_form() {
    let closed = vec!["segment".to_owned(), "rollup".to_owned()];
    let text = "pub use crate::segment::survey;\n\
                pub use crate::segment::survey as list_segments;\n\
                pub use segment::*;\n\
                pub use crate::rollup as months;\n\
                use crate::segment as seg;\n\
                pub use seg::{open_next, start as begin};\n\
                pub type Log = crate::segment::Log;\n\
                use crate::segment::survey;\n\
                pub(crate) use crate::segment::start;\n\
                #[cfg(feature = \"bench-internals\")]\n\
                pub use crate::segment::Known;\n\
                #[cfg(test)]\n\
                pub use crate::segment::Report;\n\
                // pub use crate::segment::Shape;\n\
                pub use crate::flow::Flow;\n";
    let found: Vec<(String, String)> = exports_of("x.rs", text, &closed)
        .into_iter()
        .map(|(_, path, local)| (path, local))
        .collect();
    let want = [
        ("segment::survey", "survey"),
        ("segment::survey", "list_segments"),
        ("segment::*", "*"),
        ("rollup", "months"),
        ("segment::open_next", "open_next"),
        ("segment::start", "begin"),
        ("segment::Log", "type Log"),
    ];
    let want: Vec<(String, String)> = want
        .iter()
        .map(|(path, local)| ((*path).to_owned(), (*local).to_owned()))
        .collect();
    assert_eq!(found, want);
}

/// One row of the manifest of the public surface: a file, the type of an `impl` around the item or
/// `-`, and the item: a `pub fn`, or a `pub const` or `pub static` with `const ` or `static `.
type ApiRow = String;

/// The public functions, consts and statics of `source`, the file `file`, as rows of the manifest,
/// with each public trait and its methods, and each `impl` of a trait that names a type of
/// `types`. With `types` given, as in a closed tree, only the items of an `impl` of one of them,
/// and the `impl`s of a trait that name one. The type of an `impl` that comes through a `use .. as`
/// of the file is the type that the `use` names. A `pub const` or `pub static` whose type is a
/// function or a closure is refused, as a way to call a closed reader from outside.
fn api_of(
    file: &str,
    source: &str,
    types: Option<&BTreeSet<String>>,
    all_types: &BTreeSet<String>,
    closed_types: &BTreeSet<String>,
) -> (Vec<ApiRow>, Vec<String>) {
    let tokens = tokens_but_tests(source);
    let mut aliases: BTreeMap<String, String> = BTreeMap::new();
    for at in 0..tokens.len() {
        if tokens[at].is("use") {
            for binding in use_bindings(&tokens, at).0 {
                if let (Some(last), Some(local)) = (binding.path.last(), &binding.local)
                    && last != local
                {
                    aliases.insert(local.clone(), last.clone());
                }
            }
        }
    }
    let mut rows = Vec::new();
    let mut refused = Vec::new();
    // The open `impl` blocks and `trait` bodies: the depth inside them, and the type or the trait.
    let mut impls: Vec<(usize, String)> = Vec::new();
    let mut traits: Vec<(usize, String)> = Vec::new();
    let mut depth = 0usize;
    let mut at = 0;
    while at < tokens.len() {
        let token = &tokens[at];
        let item_start = at == 0
            || tokens[at - 1].is_mark('}')
            || tokens[at - 1].is_mark(';')
            || tokens[at - 1].is_mark('{')
            || tokens[at - 1].is_mark(']')
            || tokens[at - 1].is("unsafe");
        if token.is_mark('{') {
            depth += 1;
        } else if token.is_mark('}') {
            depth = depth.saturating_sub(1);
            impls.retain(|(open, _)| *open <= depth);
            traits.retain(|(open, _)| *open <= depth);
        } else if token.is("impl") && item_start {
            if let Some(head) = impl_head(&tokens, at) {
                let self_type = aliases
                    .get(&head.name)
                    .cloned()
                    .unwrap_or_else(|| head.name.clone());
                let named = |word: &String| {
                    let word = aliases.get(word).unwrap_or(word);
                    all_types.contains(word)
                };
                if head.of_trait && head.words.iter().any(named) {
                    let words: Vec<&str> = head
                        .words
                        .iter()
                        .map(|word| aliases.get(word).unwrap_or(word).as_str())
                        .collect();
                    rows.push(format!("{file} impl {}", words.join(" ")));
                }
                // In a closed tree, an inherent `impl` goes on a struct, an enum or a union of the
                // closed trees, or on a listed type. Any other head, as a type alias or a chain of
                // names, can hide a method of a type of outside them.
                if types.is_some_and(|types| {
                    !head.of_trait
                        && !types.contains(&self_type)
                        && !closed_types.contains(&self_type)
                }) {
                    refused.push(format!(
                        "{file}:{}: an impl of {}, which is no type of the closed trees and no listed type",
                        token.line, head.name
                    ));
                }
                impls.push((depth + 1, self_type));
                at = head.open;
                depth += 1;
            }
        } else if token.is("pub")
            && tokens.get(at + 1).is_some_and(|next| next.is("trait"))
            && types.is_none()
        {
            let name = tokens.get(at + 2).and_then(At::word).unwrap_or_default();
            rows.push(format!("{file} trait {name}"));
            if let Some(open) = (at..tokens.len()).find(|open| tokens[*open].is_mark('{')) {
                traits.push((depth + 1, name.to_owned()));
                at = open;
                depth += 1;
            }
        } else if token.is("fn")
            && let Some((open, name)) = traits.last()
            && *open == depth
        {
            let method = tokens.get(at + 1).and_then(At::word).unwrap_or_default();
            rows.push(format!("{file} {name} {method}"));
        } else if token.is("pub") && tokens.get(at + 1).is_some_and(|next| !next.is_mark('(')) {
            let mut look = at + 1;
            while tokens.get(look).is_some_and(|word| {
                word.is("const") || word.is("unsafe") || word.is("async") || word.is("extern")
            }) && !tokens.get(look + 1).is_some_and(|next| next.is_mark(':'))
                && !(tokens[look].is("const")
                    && tokens.get(look + 2).is_some_and(|next| next.is_mark(':')))
            {
                look += 1;
            }
            let in_impl = impls.last().map(|(_, name)| name.clone());
            let wanted = match (types, &in_impl) {
                (None, _) => true,
                (Some(types), Some(name)) => types.contains(name),
                (Some(_), None) => false,
            };
            let kind = tokens.get(look).and_then(At::word).unwrap_or_default();
            let name = tokens.get(look + 1).and_then(At::word).unwrap_or_default();
            let place = in_impl.unwrap_or_else(|| "-".to_owned());
            if wanted && kind == "fn" {
                rows.push(format!("{file} {place} {name}"));
            } else if wanted && (kind == "const" || kind == "static") {
                let end = (look..tokens.len())
                    .find(|end| tokens[*end].is_mark('=') || tokens[*end].is_mark(';'))
                    .unwrap_or(tokens.len());
                let typed = &tokens[look..end];
                if typed.iter().any(|token| {
                    token.is("fn")
                        || token.is("Fn")
                        || token.is("FnMut")
                        || token.is("FnOnce")
                        || token.is("impl")
                }) {
                    refused.push(format!(
                        "{file}:{}: {kind} {name} has the type of a function",
                        token.line
                    ));
                }
                rows.push(format!("{file} {place} {kind} {name}"));
            }
        }
        at += 1;
    }
    (rows, refused)
}

/// The head of an `impl`: its type, the words of its head past the generics of the `impl`, whether
/// it is of a trait, and the index of its `{`.
struct ImplHead {
    name: String,
    words: Vec<String>,
    of_trait: bool,
    open: usize,
}

/// The head of the `impl` at `at`. Its type is the last word of the path after `for`, or of the
/// first path after the generics of the `impl`. None for an `impl` with no braces.
fn impl_head(tokens: &[At], at: usize) -> Option<ImplHead> {
    let mut look = at + 1;
    let mut angle = 0usize;
    let mut head: Vec<(usize, &At)> = Vec::new();
    let mut words = Vec::new();
    let mut opened = false;
    while look < tokens.len() && !tokens[look].is_mark('{') && !tokens[look].is_mark(';') {
        if tokens[look].is_mark('<') {
            angle += 1;
        } else if tokens[look].is_mark('>') {
            angle = angle.saturating_sub(1);
        } else if angle == 0 {
            head.push((look, &tokens[look]));
        }
        // The generics of the `impl` itself, right after it, are no word of the head.
        if look == at + 1 && tokens[look].is_mark('<') {
            opened = true;
        }
        if !(opened && angle > 0)
            && let Some(word) = tokens[look].word()
        {
            words.push(word.to_owned());
        }
        if opened && angle == 0 {
            opened = false;
        }
        look += 1;
    }
    if !tokens.get(look).is_some_and(|token| token.is_mark('{')) {
        return None;
    }
    let of_trait = head.iter().any(|(_, token)| token.is("for"));
    let start = head
        .iter()
        .position(|(_, token)| token.is("for"))
        .map_or(0, |for_at| for_at + 1);
    let mut name = None;
    let mut index = start;
    while let Some((_, token)) = head.get(index) {
        match token.word() {
            Some(word) if word != "dyn" && word != "unsafe" => {
                name = Some(word.to_owned());
                let joined = head
                    .get(index + 1)
                    .is_some_and(|(_, next)| next.is_mark(':'))
                    && head
                        .get(index + 2)
                        .is_some_and(|(_, next)| next.is_mark(':'));
                if !joined {
                    break;
                }
                index += 3;
            }
            Some(_) => index += 1,
            None => break,
        }
    }
    name.map(|name| ImplHead {
        name,
        words,
        of_trait,
        open: look,
    })
}

/// The names of the structs, the enums and the unions that the files of the closed trees declare.
fn types_inside(sources: &[(String, String)], closed: &[String]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for (file, source) in sources {
        if !in_closed_tree(file, closed) {
            continue;
        }
        let tokens = tokens(source);
        for (at, token) in tokens.iter().enumerate() {
            if (token.is("struct") || token.is("enum") || token.is("union"))
                && let Some(name) = tokens.get(at + 1).and_then(At::word)
            {
                found.insert(name.to_owned());
            }
        }
    }
    found
}

/// The types inside the closed trees whose public methods and trait impls the manifest tracks by
/// name, such as `rollup::Counting` and `durable::Removal`, which the benches use. The scan found
/// each of them once through a type of the same name that the store of before declared outside the
/// closed trees: these are all 22 of those names that the closed trees still declare. That store
/// is gone, so they are named here, and a new public method of one of them fails the check of the
/// manifest, also of one that has no row yet.
const TRACKED: &[&str] = &[
    "Begin",
    "Bound",
    "Counted",
    "Counting",
    "Hour",
    "Key",
    "Known",
    "Limits",
    "Live",
    "Measure",
    "Pruned",
    "Published",
    "Reached",
    "Removal",
    "Room",
    "Seen",
    "SetAside",
    "Shape",
    "Stall",
    "Taken",
    "Tally",
    "Written",
];

/// The names of the types that the files outside the closed trees declare.
fn types_outside(sources: &[(String, String)], closed: &[String]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for (file, source) in sources {
        if in_closed_tree(file, closed) {
            continue;
        }
        let tokens = tokens_but_tests(source);
        for (at, token) in tokens.iter().enumerate() {
            if (token.is("struct") || token.is("enum") || token.is("trait") || token.is("union"))
                && let Some(name) = tokens.get(at + 1).and_then(At::word)
            {
                found.insert(name.to_owned());
            }
        }
    }
    found
}

/// The rows of the public surface of the crate today: each public item outside the closed trees,
/// and each `pub fn` of an `impl` inside them of an approved export or of a type declared outside
/// them. And the consts and statics refused.
fn api_now() -> (BTreeSet<ApiRow>, Vec<String>) {
    let closed = modules().closed;
    let sources = sources();
    let mut types = types_outside(&sources, &closed);
    let closed_types = types_inside(&sources, &closed);
    types.extend(EXPORTS.iter().map(|(_, _, local)| (*local).to_owned()));
    types.extend(TRACKED.iter().map(|name| (*name).to_owned()));
    let mut rows = BTreeSet::new();
    let mut refused = Vec::new();
    for (file, source) in &sources {
        let (found, bad) = match in_closed_tree(file, &closed) {
            true => api_of(file, source, Some(&types), &types, &closed_types),
            false => api_of(file, source, None, &types, &closed_types),
        };
        rows.extend(found);
        refused.extend(bad);
    }
    (rows, refused)
}

/// The manifest of the public surface, `tests/surface_api.txt`.
const MANIFEST: &str = "tests/surface_api.txt";

/// Each public function outside the closed trees, each public method of an approved export, of a
/// type of outside them or of a type of [`TRACKED`] in an `impl` inside, and each public const
/// and static are in the
/// manifest, and no const or static holds a function. So a wrapper that reads a closed module and
/// gives plain data out fails here, whatever its name, until a review adds its row. Set
/// `TADORU_WRITE_SURFACE_API=1` to write the manifest again. Breaks: `Flow::names_now` in an `impl
/// Flow` in `src/stats/`, and `pub const READ: fn(..) = crate::part::read_redactions` in
/// `part.rs`.
#[test]
fn each_public_function_is_in_the_manifest() {
    let (rows, refused) = api_now();
    assert!(
        refused.is_empty(),
        "a public const or static that holds a function:\n{}",
        refused.join("\n")
    );
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(MANIFEST);
    if std::env::var_os("TADORU_WRITE_SURFACE_API").is_some() {
        let text: String = rows.iter().map(|row| format!("{row}\n")).collect();
        std::fs::write(&path, text).unwrap();
    }
    let listed: BTreeSet<ApiRow> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    let new: Vec<&ApiRow> = rows.difference(&listed).collect();
    assert!(
        new.is_empty(),
        "public items not in {MANIFEST}: add each one once a review shows that it gives no row, \
         list or name with no lease:\n{}",
        new.iter()
            .map(|row| row.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
    let gone: Vec<&ApiRow> = listed.difference(&rows).collect();
    assert!(
        gone.is_empty(),
        "rows of {MANIFEST} whose item is gone:\n{}",
        gone.iter()
            .map(|row| row.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// The reader of the public surface: a function, a method of an `impl` with generics, an `impl`
/// of a trait that names a listed type, an `impl` through a `use .. as`, a const and a static, a
/// const of a function type refused also in an `impl`, a public trait with its methods, and a
/// crate-private function and a test left out. In a closed tree, only the items of a listed type.
#[test]
fn the_reader_of_the_public_surface_finds_each_form() {
    let text = "use crate::flow::Flow as F;\n\
                pub fn a() -> impl Iterator<Item = u8> { std::iter::empty() }\n\
                impl<T: Copy> Held<T> { pub fn b(&self) {} pub(crate) fn c() {} }\n\
                impl std::fmt::Debug for Flow { fn fmt() {} }\n\
                impl From<&F> for Vec<String> { fn from(_: &F) -> Self { Vec::new() } }\n\
                impl crate::flow::Flow { pub fn names_now(&self) {} }\n\
                impl F { pub const fn d() {} pub const RAW: fn() = raw; }\n\
                pub const E: u32 = 1;\n\
                pub static F2: u32 = 2;\n\
                pub const READ: fn(&Path) -> u32 = read;\n\
                pub trait Names { fn names(&self) -> Vec<String>; }\n\
                #[cfg(test)]\n\
                mod tests { pub fn g() {} }\n";
    let all: BTreeSet<String> = ["Flow".to_owned(), "Held".to_owned()].into();
    let (rows, refused) = api_of("x.rs", text, None, &all, &BTreeSet::new());
    assert_eq!(
        rows,
        [
            "x.rs - a",
            "x.rs Held b",
            "x.rs impl std fmt Debug for Flow",
            "x.rs impl From Flow for Vec String",
            "x.rs Flow names_now",
            "x.rs Flow d",
            "x.rs Flow const RAW",
            "x.rs - const E",
            "x.rs - static F2",
            "x.rs - const READ",
            "x.rs trait Names",
            "x.rs Names names",
        ]
    );
    assert_eq!(refused.len(), 2, "{refused:?}");
    let only: BTreeSet<String> = ["Flow".to_owned()].into();
    let held: BTreeSet<String> = ["Held".to_owned()].into();
    let (rows, refused) = api_of("x.rs", text, Some(&only), &only, &held);
    assert_eq!(
        rows,
        [
            "x.rs impl std fmt Debug for Flow",
            "x.rs impl From Flow for Vec String",
            "x.rs Flow names_now",
            "x.rs Flow d",
            "x.rs Flow const RAW",
        ]
    );
    assert_eq!(refused.len(), 1, "{refused:?}");
}

/// In a closed tree, an inherent `impl` through a type alias, through a chain of `use .. as`, or
/// of a type that is not of the closed trees is refused, with a method or an associated const. An
/// `impl` of a struct of the closed trees, or of a listed type through one `use .. as`, passes.
#[test]
fn an_impl_in_a_closed_tree_names_a_type_that_the_reader_knows() {
    let text = "type QlogEscape = crate::flow::Flow;\n\
                impl QlogEscape { pub fn raw_marks() {} }\n\
                type Q = crate::flow::Flow;\n\
                impl Q { pub const RAW: fn() = raw; }\n\
                use crate::flow::Flow as A;\n\
                use A as B;\n\
                impl B { pub fn names_hop(&self) {} }\n\
                impl Other { pub fn x() {} }\n\
                struct Local;\n\
                impl Local { pub fn here() {} }\n\
                impl A { pub fn listed(&self) {} }\n";
    let listed: BTreeSet<String> = ["Flow".to_owned()].into();
    let inside: BTreeSet<String> = ["Local".to_owned()].into();
    let (rows, refused) = api_of("x.rs", text, Some(&listed), &listed, &inside);
    let lines: Vec<&str> = refused
        .iter()
        .map(|fault| fault.split(':').nth(1).unwrap())
        .collect();
    assert_eq!(lines, ["2", "4", "7", "8"], "{refused:?}");
    assert!(rows.contains(&"x.rs Flow listed".to_owned()), "{rows:?}");
}

/// No public module of `lib.rs`, nor the root, gives a closed name, by a qualified `use` of
/// it. Each row fails at its line with `E0432`, as the module holds no such name, or with `E0603`
/// alone where [`PRIVATE_HERE`] lists the pair. Two pairs
/// are the items of their module: the read and the write of `telemetry.place`, which their own case
/// calls with the types of `place_file`. Breaks, each one with what it needs to build: `pub use
/// crate::segment::survey;` in `backup.rs`, `pub use rollup::months;` in `lib.rs`, and `pub
/// use crate::durable::Tree;` in `flow.rs` with `allow(unnameable_types)` on `Tree`.
#[test]
fn no_public_module_gives_a_closed_name() {
    door_shut();
    let legitimate = [("place_file", "read"), ("place_file", "write")];
    let mut names: Vec<&str> = CLOSED_PATHS
        .iter()
        .filter_map(|(path, _)| path.rsplit("::").next())
        .collect();
    names.sort_unstable();
    names.dedup();
    let mut modules = modules().public;
    modules.push(String::new());
    let mut wrong = Vec::new();
    for module in &modules {
        let rows: Vec<(String, &[&str])> = names
            .iter()
            .filter(|name| !legitimate.contains(&(module.as_str(), **name)))
            .map(|name| {
                let path = match module.is_empty() {
                    true => format!("query_log::{name}"),
                    false => format!("query_log::{module}::{name}"),
                };
                let code = match PRIVATE_HERE.contains(&(module.as_str(), *name)) {
                    true => &["E0603"][..],
                    false => &["E0432"][..],
                };
                (format!("pub use {path} as _;"), code)
            })
            .collect();
        let case = format!(
            "qualified_{}",
            if module.is_empty() { "root" } else { module }
        );
        wrong.extend(rows_that_pass(&case, &rows));
    }
    assert!(
        wrong.is_empty(),
        "public modules that give a closed name:\n{}",
        wrong.join("\n")
    );
    let (compiled, said) = compile_text(
        "place_file_own",
        "pub fn own(root: &std::path::Path, recorded: &query_log::place_file::Recorded) {\n\
         let _: query_log::place_file::PlaceFile = query_log::place_file::read(root);\n\
         let _ = query_log::place_file::write(root, recorded);\n\
         }\n",
    );
    assert!(
        compiled,
        "the read and the write of place_file are its own:\n{said}"
    );
}

/// The pairs of a public module, or the root, and a closed name, where the module holds a private
/// item of that name: a `use` of it gives `E0603`. Each other pair gives `E0432`, as the module
/// holds no such name.
const PRIVATE_HERE: &[(&str, &str)] = &[
    ("backup", "Part"),
    ("part", "Part"),
    ("part", "Started"),
    ("part", "read_redactions"),
];

/// The files outside the crate that may take a glob of the crate `query_log`: none. A glob brings
/// `backup` in by its bare name, past the reader of the callers.
const CRATE_GLOBS: &[&str] = &[];

/// The words that one caller alone may name outside the crate, by the crate path of each, with
/// the file of that caller.
const RESTRICTED: [(&str, &str); 4] = [
    ("copy_tree", "crates/state/src/backup/tree.rs"),
    ("hold_cut", "crates/state/src/backup/tree.rs"),
    ("target_redactions", "tadoru/src/cli/restore_query_log.rs"),
    ("staged_segments", "tadoru/src/cli/restore_query_log.rs"),
];

/// The faults of the file `file` with `source` outside the crate, by visibility and not by name.
/// Each `use` that is not private and binds `query_log`, `query_log::backup` or a word of
/// [`RESTRICTED`]. Each glob of `query_log` or of `query_log::backup`, each rename of either, each
/// `use` of a name that a `use` gave `backup`, and `extern crate query_log as ..`. Each word of
/// [`RESTRICTED`] that a path or a `use` binds to `query_log::backup` in a file that is not its
/// caller. In the file of its caller, the word stands only in the full path
/// `query_log::backup::<word>`, and no `use` binds it.
fn restricted_faults(file: &str, source: &str) -> Vec<String> {
    let tokens = tokens(source);
    let restricted = |word: &str| RESTRICTED.iter().any(|(name, _)| *name == word);
    let caller_of = |word: &str| {
        RESTRICTED
            .iter()
            .find(|(name, _)| *name == word)
            .map(|(_, caller)| *caller)
    };
    // The local names of `query_log::backup` that a private `use` keeps under its own name.
    let mut modules: Vec<String> = Vec::new();
    for at in 0..tokens.len() {
        if tokens[at].is("use") {
            for binding in use_bindings(&tokens, at).0 {
                if binding.path == ["query_log", "backup"]
                    && binding.local.as_deref() == Some("backup")
                {
                    modules.push("backup".to_owned());
                }
            }
        }
    }
    let mut bad = Vec::new();
    // A path to a word of the module: through the crate in full, or through a local name of it.
    let word_of = |path: &[String]| -> Option<(String, bool)> {
        match path {
            [krate, module, word, ..] if krate == "query_log" && module == "backup" => {
                Some((word.clone(), true))
            }
            [module, word, ..] if modules.contains(module) => Some((word.clone(), false)),
            _ => None,
        }
    };
    for at in 0..tokens.len() {
        let line = tokens[at].line;
        if tokens[at].is("extern")
            && tokens.get(at + 1).is_some_and(|token| token.is("crate"))
            && tokens
                .get(at + 2)
                .is_some_and(|token| token.is("query_log"))
            && tokens.get(at + 3).is_some_and(|token| token.is("as"))
        {
            bad.push(format!("{file}:{line}: renames the crate query_log"));
        }
        if !tokens[at].is("use") {
            continue;
        }
        let visible = visible_use(&tokens, at);
        for binding in use_bindings(&tokens, at).0 {
            let path = binding.path.as_slice();
            let local = binding.local.as_deref();
            let last = path.last().map(String::as_str).unwrap_or_default();
            let of_crate = path.first().is_some_and(|first| first == "query_log");
            let of_module = path.first().is_some_and(|first| modules.contains(first));
            if visible
                && (path == ["query_log"] || path == ["query_log", "backup"] || restricted(last))
            {
                bad.push(format!(
                    "{file}:{line}: passes {} on with a use that is not private",
                    path.join("::")
                ));
            }
            match path {
                [krate, star]
                    if krate == "query_log" && star == "*" && !CRATE_GLOBS.contains(&file) =>
                {
                    bad.push(format!("{file}:{line}: a glob of the crate query_log"));
                }
                [krate] if krate == "query_log" && local != Some("query_log") => {
                    bad.push(format!("{file}:{line}: renames the crate query_log"));
                }
                [krate, module]
                    if krate == "query_log" && module == "backup" && local != Some("backup") =>
                {
                    bad.push(format!("{file}:{line}: renames query_log::backup"));
                }
                [module] if modules.contains(module) => {
                    bad.push(format!(
                        "{file}:{line}: takes {module}, which is query_log::backup, again"
                    ));
                }
                _ => {}
            }
            if (of_crate || of_module)
                && path
                    .get(if of_crate { 2 } else { 1 })
                    .is_some_and(|word| word == "*")
                && (of_module || path.get(1).is_some_and(|module| module == "backup"))
            {
                bad.push(format!("{file}:{line}: a glob of query_log::backup"));
            }
            if let Some((word, _)) = word_of(path)
                && restricted(&word)
            {
                bad.push(format!(
                    "{file}:{line}: a use binds {word} of query_log::backup"
                ));
            }
        }
    }
    // The paths of a `use` are its bindings, which the loop above reads.
    let uses: Vec<(usize, usize)> = (0..tokens.len())
        .filter(|at| tokens[*at].is("use"))
        .map(|at| (at, use_bindings(&tokens, at).1))
        .collect();
    for (at, path) in paths(&tokens) {
        if uses.iter().any(|(start, end)| (*start..*end).contains(&at)) {
            continue;
        }
        let line = tokens[at].line;
        if let Some((word, full)) = word_of(&path)
            && restricted(&word)
        {
            let caller = caller_of(&word).unwrap_or_default();
            if file != caller {
                bad.push(format!(
                    "{file}:{line}: {word} of query_log::backup, which only {caller} may name"
                ));
            } else if !full {
                bad.push(format!(
                    "{file}:{line}: {word} of query_log::backup not by its full path"
                ));
            }
        }
    }
    bad.sort();
    bad.dedup();
    bad
}

/// Each `.rs` file of the workspace outside `crates/query-log/`, by its path from the root, with
/// its text: no build output and no fuzz corpus.
fn workspace_sources() -> Vec<(String, String)> {
    let root = root();
    let mut found = Vec::new();
    let mut folders = vec![root.clone()];
    while let Some(folder) = folders.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                if !matches!(
                    name.as_str(),
                    "target" | ".git" | "node_modules" | "corpus" | "artifacts"
                ) {
                    folders.push(path);
                }
                continue;
            }
            let relative = path
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            if name.ends_with(".rs")
                && !relative.starts_with("crates/query-log/")
                && let Ok(text) = std::fs::read_to_string(&path)
            {
                found.push((relative, text));
            }
        }
    }
    found.sort();
    found
}

/// The copy of the tree and the hold of its cut are for the backup of `state` alone, and the
/// redactions of a target and the segments of a staged archive for the restore alone. Outside the
/// crate, no other file names them through `query_log::backup`, and none takes a glob of it. In the
/// crate, they stand in `backup.rs` and `backup/` alone, and no other file names them. Breaks:
/// `copy_tree(root, into, || Ok(()), |_| Ok(None))` in `crates/api/src/lib.rs`, a call of
/// `target_redactions` in `crates/state/src/backup.rs`, and `pub use backup::copy_tree as
/// clone_tree;` in `lib.rs`.
#[test]
fn the_copy_and_the_lists_of_a_restore_have_one_caller_each() {
    let mut bad = Vec::new();
    for (file, source) in workspace_sources() {
        bad.extend(restricted_faults(&file, &source));
    }
    for (file, source) in sources() {
        if file == "backup.rs" || file.starts_with("backup/") {
            continue;
        }
        let tokens = tokens_but_tests(&source);
        for token in &tokens {
            if let Some(word) = token.word()
                && RESTRICTED.iter().any(|(restricted, _)| *restricted == word)
            {
                bad.push(format!(
                    "crates/query-log/src/{file}:{}: {word} outside backup",
                    token.line
                ));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "callers past their one caller:\n{}",
        bad.join("\n")
    );
}

/// Whether the line `line` of a manifest gives a `package` key the value `query-log`: in double or
/// single quotes, with any spaces, or with an escape in the value, which the reader does not undo
/// and so refuses.
fn renames_the_package(line: &str) -> bool {
    let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    compact.match_indices("package=").any(|(at, key)| {
        let before = compact[..at].chars().last();
        if before.is_some_and(|before| before.is_alphanumeric() || before == '_' || before == '-') {
            return false;
        }
        let rest = &compact[at + key.len()..];
        let Some(quote) = rest
            .chars()
            .next()
            .filter(|quote| *quote == '"' || *quote == '\'')
        else {
            return false;
        };
        let value: String = rest[1..]
            .chars()
            .take_while(|next| *next != quote)
            .collect();
        value == "query-log" || value.contains('\\')
    })
}

#[test]
fn the_reader_of_a_rename_of_the_package_reads_each_quote() {
    assert!(renames_the_package(
        "qlog = { package = \"query-log\", path = \"../query-log\" }"
    ));
    assert!(renames_the_package(
        "qlog = { package = 'query-log', path = '../query-log' }"
    ));
    assert!(renames_the_package("package='query-log'"));
    assert!(renames_the_package(
        "qlog = { package = \"query\\u002dlog\" }"
    ));
    assert!(!renames_the_package(
        "query-log = { path = \"../query-log\" }"
    ));
    assert!(!renames_the_package("subpackage = \"query-log\""));
    assert!(!renames_the_package("other = { package = \"query-logs\" }"));
}

/// No manifest of the workspace takes the crate `query-log` under another name, which the reader of
/// the callers would not follow. Break: `qlog = { package = "query-log", path = "../query-log" }`
/// in the manifest of `api`.
#[test]
fn no_manifest_renames_the_crate() {
    let mut bad = Vec::new();
    for manifest in manifests() {
        let Ok(text) = std::fs::read_to_string(&manifest) else {
            continue;
        };
        for (at, line) in text.lines().enumerate() {
            if renames_the_package(line) {
                bad.push(format!("{}:{}", manifest.display(), at + 1));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "manifests that rename query-log:\n{}",
        bad.join("\n")
    );
}

/// The reader of the callers: a path, a `use`, a renamed crate, a renamed module, a glob, and a
/// call in the file of the caller fail or pass as they must. The homonyms of the workspace pass: a
/// function `copy_tree` of its own in `config` and in `front`, and a comment or a string.
#[test]
fn the_reader_of_the_callers_follows_each_binding() {
    let faults = |file: &str, text: &str| restricted_faults(file, text).len();
    let other = "crates/api/src/x.rs";
    assert_eq!(
        faults(
            other,
            "fn f() { query_log::backup::copy_tree(a, b, || Ok(()), |_| Ok(None)); }"
        ),
        1
    );
    assert_eq!(
        faults(other, "fn f() { ::query_log::backup::hold_cut(a); }"),
        1
    );
    assert_eq!(
        faults(
            other,
            "use query_log::backup::copy_tree as clone;\nfn f() { clone(); }"
        ),
        1
    );
    // A rename of the crate or of the module fails by itself, so no path through it needs a reader.
    assert_eq!(
        faults(
            other,
            "use query_log::backup as b;\nfn f() { b::target_redactions(); }"
        ),
        1
    );
    assert_eq!(
        faults(
            other,
            "use query_log as q;\nfn f() { q::backup::staged_segments(); }"
        ),
        1
    );
    assert_eq!(faults(other, "pub(crate) use query_log::backup as qb;"), 2);
    assert_eq!(faults(other, "use query_log::backup as b;\nuse b as c;"), 1);
    assert_eq!(faults(other, "extern crate query_log as q;"), 1);
    // A glob of the crate fails, as it brings `backup` in by its bare name.
    assert_eq!(
        faults(
            other,
            "use query_log::*;\nfn f() { backup::copy_tree(a, b, || Ok(()), |_| Ok(None)); }"
        ),
        1
    );
    assert_eq!(faults(other, "use ::query_log::*;"), 1);
    // A binding that keeps its name, then a rename or a pass on of it, fails at that link.
    assert_eq!(
        faults(
            other,
            "use query_log::backup;\nuse backup as b;\nfn f() { b::copy_tree(a, b, || Ok(()), |_| Ok(None)); }"
        ),
        1
    );
    assert_eq!(faults(other, "pub(crate) use query_log::backup;"), 1);
    assert_eq!(faults(other, "pub(super) use query_log::backup;"), 1);
    assert_eq!(faults(other, "pub(in crate::x) use query_log::backup;"), 1);
    assert_eq!(faults(other, "pub use query_log;"), 1);
    assert_eq!(
        faults(other, "pub(crate) use ::query_log::backup::copy_tree;"),
        2
    );
    // In the file of the caller, a word stands only in its full path, never bound by a use.
    let tree = "crates/state/src/backup/tree.rs";
    assert_eq!(
        faults(tree, "pub(crate) use ::query_log::backup::copy_tree;"),
        2
    );
    assert_eq!(
        faults(
            tree,
            "use ::query_log::backup::copy_tree;\nfn f() { copy_tree(); }"
        ),
        1
    );
    assert_eq!(
        faults(
            tree,
            "use query_log::backup;\nfn f() { backup::copy_tree(); }"
        ),
        1
    );
    assert_eq!(
        faults(tree, "use query_log::backup;\nfn f() { backup::TREE; }"),
        0
    );
    assert_eq!(faults(other, "use query_log::backup::*;"), 1);
    assert_eq!(
        faults(other, "use query_log::backup::{TREE, copy_tree};"),
        1
    );
    assert_eq!(
        faults(
            "crates/state/src/backup/tree.rs",
            "fn f() { ::query_log::backup::copy_tree(); ::query_log::backup::hold_cut(); }"
        ),
        0
    );
    assert_eq!(
        faults(
            "tadoru/src/cli/restore_query_log.rs",
            "fn f() { query_log::backup::target_redactions(); query_log::backup::staged_segments(); }"
        ),
        0
    );
    // The helpers of the same name in config and in front, and a word in a comment or a string.
    assert_eq!(
        faults(
            "crates/config/src/command/witness/tests/restored.rs",
            "fn copy_tree(from: &Path, to: &Path) {}\nfn g() { copy_tree(a, b); }"
        ),
        0
    );
    assert_eq!(
        faults(
            "crates/front/src/self_signed/tests.rs",
            "fn copy_tree(a: &Path) {}\nfn g() { super::copy_tree(a); }"
        ),
        0
    );
    assert_eq!(
        faults(
            other,
            "// query_log::backup::copy_tree\nfn f() { let _ = \"query_log::backup::copy_tree\"; }"
        ),
        0
    );
    assert_eq!(
        faults(other, "use query_log::backup::{TREE, make_lock};"),
        0
    );
}
