//! The paths of production code that cross the test hooks of `state`, in a build of the crate with
//! neither `cfg(test)` nor debug assertions, where each hook is its fallback. CI runs it as
//! `cargo test --release -p state --test release_paths`: a test of the crate itself builds it with
//! `cfg(test)` and runs the real hooks. Each test takes an ordinary path through one module
//! `hooks` and checks the ordinary result, so a fallback that turns a fault on fails it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use state::backup::{
    Carry, PinnedRoot, What, mark_allows, mark_unfinished, put_in_place, stage, unfinished, write,
};
use tadoru_core::Revision;

/// A backup with a passphrase and a restore of it cross the hooks of `state::backup`: the count of
/// the checksums and the steps after the databases and the generations (`backup::hooks`), the runs
/// of Argon2id and the cost of the archive (`mac`), the points of the staging (`staging`), and the
/// sweep and the stops of a restore. With each fallback, the archive writes, stages and goes back
/// in place whole.
/// Break: a fallback of the sweep that refuses a removal, or a fallback of the staging that says
/// that the claim fails, fails the restore.
#[test]
fn a_backup_and_its_restore_go_through_every_fallback_of_the_backup() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    std::fs::create_dir_all(root.join("generations/1")).unwrap();
    std::fs::create_dir_all(root.join("secrets/dnssec")).unwrap();
    std::fs::write(root.join("generations/1/server.toml"), "max_retries = 4\n").unwrap();
    std::fs::write(root.join("generations/current"), "1").unwrap();
    std::fs::write(root.join("secrets/dnssec/key"), "a signing key").unwrap();
    let mut opened = state::state_file::open_at_start(&root, &mut |_| {}).unwrap();
    drop(opened.control().unwrap());
    let what = What {
        carry: Carry::Everything,
        state_root: root.clone(),
        telemetry: false,
        passphrase: Some(tadoru_core::Secret::new("a long enough passphrase")),
        revision: Revision::new(1),
        version: String::from("0.1.0"),
        witness: false,
    };
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    std::fs::remove_dir_all(root.join("generations/1")).unwrap();
    std::fs::remove_dir_all(root.join("secrets")).unwrap();
    // A generation that the archive does not hold, which the sweep of the restore removes.
    std::fs::create_dir_all(root.join("generations/9")).unwrap();
    std::fs::write(root.join("generations/9/server.toml"), "max_retries = 9\n").unwrap();

    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let pinned = PinnedRoot::open(&root).unwrap();
    mark_unfinished(
        &pinned,
        Path::new("backup.tar.gz"),
        &staged.manifest,
        &staged.sealed,
        state::NodeMark::Known(None),
    )
    .unwrap();
    put_in_place(&staged, &pinned).unwrap();
    mark_allows(&pinned, &staged.manifest, &staged.sealed).unwrap();

    assert!(
        unfinished(&root),
        "the mark of the restore stays until the start finishes it"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("generations/1/server.toml")).unwrap(),
        "max_retries = 4\n"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("secrets/dnssec/key")).unwrap(),
        "a signing key"
    );
    assert!(
        !root.join("generations/9").exists(),
        "the sweep removed the generation that the archive does not hold"
    );
}

/// A backup with the query log and a restore of it into the state root cross the hooks of
/// `backup::query_log`: the identity of the state root that a test can give in place of the file
/// system's, and the step before the write of `telemetry.place`. With each fallback, the plan
/// takes the identity of the state root from the file system, and the restore writes the place
/// that it planned and puts the tree of the log back.
/// Break: a fallback `identity_of` that gives an identity of its own fails the plan.
#[test]
fn a_restore_of_the_query_log_reads_the_identity_of_the_state_root_from_the_disk() {
    use std::os::unix::fs::MetadataExt as _;

    use query_log::place_file::{self, PlaceFile};
    use query_log::{Root, Storage};
    use state::backup::{QueryLogPlan, plan_query_log, write_query_log_place};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    std::fs::create_dir_all(root.join("generations/1")).unwrap();
    std::fs::write(root.join("generations/1/server.toml"), "max_retries = 4\n").unwrap();
    std::fs::write(root.join("generations/current"), "1").unwrap();
    let mut opened = state::state_file::open_at_start(&root, &mut |_| {}).unwrap();
    drop(opened.control().unwrap());
    let tree = root.join(query_log::backup::TREE);
    std::fs::create_dir_all(tree.join("rollups")).unwrap();
    query_log::backup::make_lock(&tree).unwrap();
    std::fs::write(tree.join("rollups/2026-12.rollup"), "a month").unwrap();
    let what = What {
        carry: Carry::Everything,
        state_root: root.clone(),
        telemetry: true,
        passphrase: None,
        revision: Revision::new(1),
        version: String::from("0.1.0"),
        witness: false,
    };
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    std::fs::remove_dir_all(&tree).unwrap();
    let runtime = dir.path().join("run");
    std::fs::create_dir(&runtime).unwrap();

    let mut staged = stage(&archive, "0.1.0", None).unwrap();
    let pinned = PinnedRoot::open(&root).unwrap();
    let plan = plan_query_log(&mut staged, &pinned, &runtime, Storage::Disk).unwrap();
    let QueryLogPlan::StateRoot {
        place: Some(place), ..
    } = &plan
    else {
        panic!("a state root with no telemetry.place takes a new place: {plan:?}");
    };
    let metadata = std::fs::metadata(&root).unwrap();
    assert_eq!(place.place.root(), Root::State);
    assert_eq!(
        place.identity,
        (metadata.dev(), metadata.ino()),
        "the identity of the state root as the file system gives it"
    );
    mark_unfinished(
        &pinned,
        Path::new("backup.tar.gz"),
        &staged.manifest,
        &staged.sealed,
        state::NodeMark::Known(None),
    )
    .unwrap();
    write_query_log_place(&plan, &pinned).unwrap();
    assert_eq!(place_file::read(&root), PlaceFile::Read(*place));
    put_in_place(&staged, &pinned).unwrap();
    assert_eq!(
        std::fs::read_to_string(tree.join("rollups/2026-12.rollup")).unwrap(),
        "a month"
    );
}
