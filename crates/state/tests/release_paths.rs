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

/// A command through the ledger crosses the hooks of `control`: the hooks of an open of a writer
/// and of a read alone, the write queue, the fault of the write of activated, the fault of a
/// close, and the count of the opens of the state file (`state_file::hooks`). With each fallback,
/// the command records, takes the state activated, the ledger folds its log at its close, and a
/// read alone sees the command.
/// Break: a fallback `activation_fails` that refuses, or a fallback `close_fails` that says yes,
/// fails the test.
#[test]
fn a_command_through_the_ledger_goes_through_every_fallback_of_the_ledger() {
    use tadoru_core::{ChangeOrigin, CommandId, CommandState, UnixSeconds};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    std::fs::create_dir_all(&root).unwrap();
    let mut opened = state::state_file::open_at_start(&root, &mut |_| {}).unwrap();
    let ledger = opened.control().unwrap();
    drop(opened);
    let id = CommandId::new("a-command").unwrap();
    let at = UnixSeconds::new(1_000);
    ledger
        .record(&id, &ChangeOrigin::Filesystem, "a change", at)
        .unwrap();
    ledger
        .set_state(&id, CommandState::Activated, None, at)
        .unwrap();
    ledger.close().unwrap();

    let read = state::ControlStore::open_read_only(&root).unwrap();
    let recorded = read
        .get(&id)
        .unwrap()
        .expect("the command is in the ledger");
    assert_eq!(recorded.state, CommandState::Activated);
}

/// A start, a second start, the first snapshot of a backup and the build of a restore cross the
/// hooks of `state_file`: the count of the opens with a writer, the step after the steps of the
/// parts, the step between the two copies of the first snapshot, the fault of the build at each
/// part and the recovery of the copy of the node. With each fallback, the start makes each part, a
/// second start finds the file whole, the snapshot copies both parts, and the build of a restore
/// makes its file and joins the ledger. The dry run of a restore crosses the look at its copy
/// (`restore_check::hooks`). The recovery of the copy of a node has a test of its own below.
/// Break: a fallback `building` that fails, or a fallback `copied` that panics, fails the test.
#[test]
fn a_start_and_a_second_start_go_through_every_fallback_of_the_state_file() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    std::fs::create_dir_all(&root).unwrap();
    drop(state::state_file::open_at_start(&root, &mut |_| {}).unwrap());
    let mut again = state::state_file::open_at_start(&root, &mut |_| {}).unwrap();
    drop(again.control().unwrap());
    drop(again);
    let snapshot = state::state_file::first_snapshot(&root, &dir.path().join("parts")).unwrap();
    assert!(snapshot.accounts.is_some_and(|accounts| accounts.is_file()));
    let ledger = snapshot.ledger.expect("the snapshot copies the ledger");
    assert!(ledger.is_file());

    // The build of a restore over the file of the node, each part in its turn, and the join of the
    // ledger that the snapshot copied.
    let sources = state::state_file::BuildSources {
        accounts: None,
        witness: state::state_file::RestoreWitness::Kept,
        query_log: state::state_file::QueryLogSource::Node,
    };
    let build = state::state_file::restore_build(&root, &root, &sources).unwrap();
    drop(state::state_file::restore_built(build, &ledger).unwrap());

    // The dry run of a restore over the state root, which checks a copy of its state file.
    let pinned = PinnedRoot::open(&root).unwrap();
    let staging = dir.path().join("staging");
    std::fs::create_dir_all(&staging).unwrap();
    state::state_file::restore_preview(&pinned, false, &staging, false, &|_| {
        state::state_file::RestoreWitness::Kept
    })
    .unwrap();
}

/// The copy of the ledger of a node whose schema is damaged reads the node point by point, which
/// crosses the faults of the reads of the copy (`node_copy::hooks`). With each fallback, the copy
/// says that the ledger is damaged and still reads the mark of the witness by a point read.
/// Break: a fallback `read_fails` that gives an error, or a fallback `point_fails` that says yes,
/// fails the test.
#[test]
fn a_copy_of_a_damaged_ledger_of_a_node_reads_it_point_by_point() {
    use tadoru_core::{ChangeOrigin, CommandId, UnixSeconds};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    std::fs::create_dir_all(&root).unwrap();
    let mut opened = state::state_file::open_at_start(&root, &mut |_| {}).unwrap();
    let ledger = opened.control().unwrap();
    drop(opened);
    let id = CommandId::new("a-command").unwrap();
    ledger
        .record(
            &id,
            &ChangeOrigin::Filesystem,
            "a change",
            UnixSeconds::new(1_000),
        )
        .unwrap();
    ledger.close().unwrap();
    // The mark that the witness exists, and a trigger of the ledger gone, as a writer that breaks
    // the rules drops it.
    let file = root.join(state::state_file::STATE_FILE);
    let connection = rusqlite::Connection::open(&file).unwrap();
    let trigger: String = connection
        .query_row(
            "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'commands' \
             ORDER BY name LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    connection
        .execute_batch(&format!(
            "INSERT INTO witness_since (one, at) VALUES (1, 5000); DROP TRIGGER \"{trigger}\""
        ))
        .unwrap();
    drop(connection);

    let (to, files) = (dir.path().join("copy"), dir.path().join("files"));
    std::fs::create_dir_all(&to).unwrap();
    std::fs::create_dir_all(&files).unwrap();
    let copy = state::ControlStore::node_copy(&root, (&to, &files)).unwrap();
    assert!(
        matches!(copy.ledger, state::NodeLedger::Damaged { .. }),
        "{:?}",
        copy.ledger
    );
    assert_eq!(
        copy.mark,
        state::NodeMark::Known(Some(UnixSeconds::new(5000))),
        "the point read of the mark"
    );
}

/// The build of a restore over a node file with a hot journal, as a crash in the middle of a write
/// leaves it, recovers a copy of the file with a connection of its own before it reads the parts:
/// the parts are read through a copy attached to read alone, which cannot roll a hot journal back.
/// So the build passes, and it holds no row of the write that the journal undoes. This crosses the
/// skip of the recovery that a test asks for (`state_file::build::hooks`).
/// Break: a fallback `recovery_fails` that says yes fails the test.
#[test]
fn a_restore_build_over_a_hot_journal_recovers_a_copy_of_the_node_file() {
    let dir = tempfile::tempdir().unwrap();
    let made = dir.path().join("made");
    let node = dir.path().join("node");
    std::fs::create_dir_all(&made).unwrap();
    std::fs::create_dir_all(&node).unwrap();
    drop(state::state_file::open_at_start(&made, &mut |_| {}).unwrap());
    let file = state::state_file::STATE_FILE;
    let journal = format!("{file}-journal");
    let live = rusqlite::Connection::open(made.join(file)).unwrap();
    live.execute_batch(
        "PRAGMA journal_mode = DELETE;
         PRAGMA cache_size = 1;
         BEGIN;
         WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 3000)
         INSERT INTO accounts SELECT hex(randomblob(16)), hex(randomblob(16)), 'viewer', NULL,
                                     NULL, 1, 1 FROM n;",
    )
    .unwrap();
    for name in [file, journal.as_str()] {
        std::fs::copy(made.join(name), node.join(name)).unwrap();
    }
    drop(live);
    let hot = std::fs::read(node.join(&journal)).unwrap();
    assert!(hot.len() > 512 && hot[0] != 0, "the journal is hot");

    let target = dir.path().join("target");
    std::fs::create_dir_all(&target).unwrap();
    let sources = state::state_file::BuildSources {
        accounts: None,
        witness: state::state_file::RestoreWitness::Kept,
        query_log: state::state_file::QueryLogSource::Node,
    };
    let build = state::state_file::restore_build(&target, &node, &sources).unwrap();
    let built = rusqlite::Connection::open(build.file()).unwrap();
    let accounts: i64 = built
        .query_row("SELECT count(*) FROM accounts", [], |row| row.get(0))
        .unwrap();
    assert_eq!(accounts, 0, "no row of the write that the journal undoes");
}

/// Two changes of records through the ledger each draw the random part of their command id
/// (`control::hooks::drawn`, which a test of another crate sets). With the fallback, the two
/// random parts differ.
/// Break: a fallback `drawn` that gives fixed octets gives both the same random part.
#[test]
fn two_changes_of_records_draw_two_command_ids() {
    use state::{
        AnswerBody, JournalBases, RecordKey, RecordKind, RecordLimits, RecordRequest, RecordStart,
        RecordStarted,
    };
    use tadoru_core::UnixSeconds;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    std::fs::create_dir_all(&root).unwrap();
    let mut opened = state::state_file::open_at_start(&root, &mut |_| {}).unwrap();
    let ledger = opened.control().unwrap();
    drop(opened);
    let wide = std::num::NonZeroU64::MAX;
    let limits = RecordLimits {
        caller_journal: wide,
        caller_quiet: wide,
        zone_journal: wide,
        server_journal: wide,
        audit_rows: wide,
        audit_seconds: wide,
        zone_pinned: wide,
        server_pinned: wide,
    };
    let mut ids = Vec::new();
    for octet in [1_u8, 2] {
        let request = RecordRequest {
            key: RecordKey::new([octet; 16]),
            caller: "account-1",
            fingerprint: [0x11; 32],
            precondition: None,
            revision: Revision::new(1),
            zone: "example-test",
            user: "operator",
            summary: "zone records example-test: 1 add",
            counts_shared_quotas: true,
            kind: RecordKind::Change,
        };
        let started = ledger
            .start_record_change(
                &request,
                &limits,
                &JournalBases::new(Revision::new(1)),
                UnixSeconds::new(100),
                |_| RecordStart::NotHeld {
                    problem: String::from("no zone has the id example-test"),
                    body: AnswerBody::new(b"{}".to_vec()).unwrap(),
                },
            )
            .unwrap();
        match started {
            RecordStarted::New(id) => ids.push(id),
            other => panic!("the start wrote nothing: {other:?}"),
        }
    }
    // The id is `records:<key>:<drawn>`: the keys differ, and so must the drawn parts.
    let drawn: Vec<&str> = ids
        .iter()
        .map(|id| id.as_str().rsplit(':').next().unwrap_or_default())
        .collect();
    assert_ne!(drawn[0], drawn[1], "{ids:?}");
}
