//! The clock floor: a time this binary cannot come before.
//!
//! A DNSSEC signature is judged against the wall clock, and a machine with no battery for its clock
//! starts in 1970. So the build writes a time into the binary, and a clock earlier than it is wrong
//! for certain. See `docs/07-dnssec-validation/05-clock-sanity-gate.md`.

use std::time::{SystemTime, UNIX_EPOCH};

/// The margin the floor takes off: one day, which covers a build machine whose clock is some hours
/// ahead.
const MARGIN: u64 = 86_400;

fn main() {
    // The time of the commit, where a release workflow sets it, and nothing where it does not.
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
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
        "cargo:rustc-env=ARIADNE_CLOCK_FLOOR={}",
        floor.saturating_sub(MARGIN)
    );
}
