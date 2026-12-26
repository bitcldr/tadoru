//! The cases of the gate of the command applier (`config::gate`), each compiled from a file of its
//! own in `tests/gate_cases/` against the built crate.
//!
//! Two cases must compile. Each of the other five must fail with its own error code, and with no
//! other: stable rustdoc does not check the code of a `compile_fail` doctest, so the doctests of
//! the module cannot tell one refusal from another, or a refusal from a typo.
//!
//! Each case runs the rustc of `rust-toolchain.toml`, which built the crate, against the rlib of
//! `config` in the build directory of this test, and makes metadata only, so nothing links. That
//! takes a fraction of a second a case, in debug and in release alike.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// What a case of the gate needs: the rustc, the rlib of `config`, and the folders of the crates
/// that it depends on.
struct Build {
    rustc: PathBuf,
    rlib: PathBuf,
    dependencies: Vec<PathBuf>,
}

/// The repository root, two folders above this crate.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the crate config sits two folders below the root")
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

/// The rustc beside the cargo that built this test, which is the toolchain that built the crate.
/// Where there is none, the `rustc` of the path, asked for the pinned channel.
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

/// The directory of the profile that built this test: the parent of the nearest `build` (where
/// each unit has a folder of its own, `<profile>/build/<crate>/<hash>/out`) or `deps` (where all
/// units share `<profile>/deps`) above the test binary.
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

/// The rlib of `config` that this test links: the newest one that is not newer than the test
/// binary, as cargo builds the library right before it links a test of it. Another rlib built then
/// is a build of the same tree with other features. The dep-info file of the test cannot say: on a
/// stable rustc it names the source files of the test alone, and no rlib.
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
            name.starts_with("libconfig-") && name.ends_with(".rlib")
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
            let searched: Vec<String> = dependencies
                .iter()
                .map(|folder| folder.display().to_string())
                .collect();
            panic!(
                "no libconfig-*.rlib older than the test binary in the folders under {}: {}",
                profile.display(),
                searched.join(", ")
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

/// The error codes in the output of rustc, such as `E0451`, in order, each once.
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

/// Compile the case `file` against the built crate, and give whether it compiled with what rustc
/// said.
fn compile(file: &str) -> (bool, String) {
    let build = build();
    let case = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/gate_cases")
        .join(file);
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
        .arg(format!("config={}", build.rlib.display()))
        .arg("-o")
        .arg(out.path().join("case.rmeta"))
        .env("RUSTUP_TOOLCHAIN", channel())
        .current_dir(root());
    for folder in &build.dependencies {
        command
            .arg("-L")
            .arg(format!("dependency={}", folder.display()));
    }
    let output = command.arg(&case).output().expect("rustc runs");
    let said = String::from_utf8_lossy(&output.stderr).into_owned();
    (output.status.success(), said)
}

/// The case `file` compiles.
fn compiles(file: &str) {
    let (compiled, said) = compile(file);
    assert!(compiled, "{file} did not compile:\n{said}");
}

/// The case `file` fails with `code` and with no other code.
fn fails_with(file: &str, code: &str) {
    let (compiled, said) = compile(file);
    assert!(!compiled, "{file} compiled, and it must fail with {code}");
    assert_eq!(
        codes(&said),
        [code],
        "{file} must fail with {code} alone:\n{said}"
    );
}

#[test]
fn a_gate_its_guard_and_a_turn_write_and_the_gate_locks_again() {
    compiles("one_gate.rs");
}

#[test]
fn a_turn_of_each_of_two_gates_writes_its_own_state() {
    compiles("two_gates.rs");
}

#[test]
fn a_turn_is_never_made_outside_its_module() {
    fails_with("turn_literal.rs", "E0451");
}

#[test]
fn the_state_of_a_gate_is_no_field_to_read() {
    fails_with("state_field.rs", "E0616");
}

#[test]
fn a_turn_does_not_outlive_its_guard() {
    fails_with("turn_past_guard.rs", "E0597");
}

#[test]
fn a_guard_does_not_go_while_its_turn_is_used() {
    fails_with("guard_dropped.rs", "E0505");
}

#[test]
fn a_guard_does_not_go_to_another_thread() {
    fails_with("guard_moved.rs", "E0277");
}

#[test]
fn the_codes_of_an_output_are_read_in_order_and_once() {
    let said = "a.rs:1:1: error[E0451]: x\na.rs:2:1: error[E0616]: y\nb.rs: error[E0451]: z\n";
    assert_eq!(codes(said), ["E0451", "E0616"]);
    assert!(codes("warning: unused\n").is_empty());
}
