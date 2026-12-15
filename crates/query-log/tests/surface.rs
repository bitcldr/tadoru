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
//! read of the workflows, the `justfile`, the aliases of cargo and `scripts/` finds no command that
//! names it, apart from the three commands that build those benches, and no `--all-features`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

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

/// The files of the commands that the checks run: every workflow, the `justfile`, the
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
    found.push(root().join("justfile"));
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

/// The commands: no workflow, recipe, alias of cargo or script runs with `--all-features`, or
/// names the door in a command other than the three that build the benches. Each of the three
/// runs in the gate. Breaks: a recipe with `--features bench-internals`, a step with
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

/// No workflow, recipe, alias of cargo, script, config of cargo or build script sets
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
