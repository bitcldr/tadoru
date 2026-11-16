//! The clock floor: a time this binary cannot come before.
//!
//! A DNSSEC signature is judged against the wall clock, and a machine with no battery for its clock
//! starts in 1970. So the build writes a time into the binary, and a clock earlier than it is wrong
//! for certain. See `docs/07-dnssec-validation/05-clock-sanity-gate.md`.
//!
//! It also records the commit of the build. `TADORU_COMMIT` names it, and `GET /api/info` and
//! `tadoru --version` show it (`docs/10-web-console/02-session-and-node.md`). The script runs no
//! `git`, because a source archive has no repository.
//!
//! And it records the version that the binary names. `TADORU_RELEASE_VERSION` names it in a build
//! of the release workflow: the version of `Cargo.toml`, or that version and `dev.N` in a build of
//! main. `tadoru_core::effective_version` checks it, and a name of another version fails the build.
//! Without it the binary names the version of `Cargo.toml`
//! (`18-ops-polish/01-packaging-final.md`, "The version rules").

#[path = "src/commit.rs"]
mod commit;

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

/// The margin the floor takes off: one day, which covers a build machine whose clock is some hours
/// ahead.
const MARGIN: u64 = 86_400;

fn main() -> ExitCode {
    // The time of the commit, where a release workflow sets it, and nothing where it does not.
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    println!("cargo:rerun-if-env-changed=TADORU_COMMIT");
    println!("cargo:rerun-if-env-changed=TADORU_RELEASE_VERSION");
    // A rerun instruction turns off the rule that reruns this script for any change in the package,
    // so the sources are named. Without it a build of changed code would keep the floor of the
    // build before it, which only catches less as the months pass.
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=Cargo.toml");
    let commit = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok());
    let built = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    // The earlier of the two. A commit time in the future is a developer's clock, and the build
    // machine's catches it. An older floor is always safe, because it only catches less.
    let floor = commit.map_or(built, |commit| commit.min(built));
    println!(
        "cargo:rustc-env=TADORU_CLOCK_FLOOR={}",
        floor.saturating_sub(MARGIN)
    );

    let release = match std::env::var("TADORU_RELEASE_VERSION") {
        Ok(text) => Some(text),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(text)) => {
            eprintln!("TADORU_RELEASE_VERSION is {text:?}, and a version is ASCII");
            return ExitCode::FAILURE;
        }
    };
    match tadoru_core::effective_version(env!("CARGO_PKG_VERSION"), release.as_deref()) {
        Ok(version) => println!("cargo:rustc-env=TADORU_EFFECTIVE_VERSION={version}"),
        Err(why) => {
            eprintln!("TADORU_RELEASE_VERSION: {why}");
            return ExitCode::FAILURE;
        }
    }

    // Text that is not Unicode is not a hash either, so it fails the build as a typo does.
    let named = match std::env::var("TADORU_COMMIT") {
        Ok(text) => Some(text),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(text)) => {
            eprintln!(
                "TADORU_COMMIT is {text:?}, and it takes 7 to 40 lower-case hexadecimal digits"
            );
            return ExitCode::FAILURE;
        }
    };
    // Set always, empty where there is no commit, so a `TADORU_BUILD` of the shell never reaches
    // the binary past the check.
    match commit::check(named.as_deref()) {
        Ok(build) => {
            println!("cargo:rustc-env=TADORU_BUILD={}", build.unwrap_or_default());
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}
