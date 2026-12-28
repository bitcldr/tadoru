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
    std::fs::create_dir_all(root.join("secrets/tsig")).unwrap();
    std::fs::write(root.join("generations/1/server.toml"), "max_retries = 4\n").unwrap();
    std::fs::write(root.join("generations/current"), "1").unwrap();
    std::fs::write(root.join("secrets/tsig/key"), "a signing key").unwrap();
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
        std::fs::read_to_string(root.join("secrets/tsig/key")).unwrap(),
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
        .record(
            &id,
            &ChangeOrigin::Filesystem,
            &tadoru_core::Acting::server(),
            "a change",
            at,
        )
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
            &tadoru_core::Acting::server(),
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
         INSERT INTO accounts
                 (id, name, role, display, verifier, created_at, updated_at)
             SELECT hex(randomblob(16)), hex(randomblob(16)), 'viewer', NULL,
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
            by: &tadoru_core::Acting::server(),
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

/// A fresh state root with a state file, made as a start makes it, and the lock of the root.
fn started_root(dir: &Path) -> std::path::PathBuf {
    let root = dir.join("state");
    std::fs::create_dir_all(&root).unwrap();
    drop(state::Owner::take(&root).unwrap());
    drop(state::state_file::open_at_start(&root, &mut |_| {}).unwrap());
    root
}

/// The checks of the access lists cross the hooks of `access_lists`: the look of a backup beside a
/// server under its share, and the look at a key of TLS in the state root. The take, the account
/// command and the backup of the tests above cross the others. With each fallback, everything
/// passes, on a root that a mode keeps from being listed too, so off macOS no check looks.
/// Break: a fallback that refuses.
#[cfg(not(target_os = "macos"))]
#[test]
fn the_checks_of_the_access_lists_go_through_every_fallback() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let root = started_root(dir.path());
    state::prune_lock::PruneLock::make(&root).unwrap();
    let held = state::prune_lock::PruneLock::share(&root).unwrap().unwrap();
    let key = root.join("key.pem");
    std::fs::write(&key, "").unwrap();
    std::fs::create_dir_all(root.join("secrets")).unwrap();
    std::fs::set_permissions(root.join("secrets"), PermissionsExt::from_mode(0o000)).unwrap();
    held.check_lists(&root).unwrap();
    let key = std::fs::File::open(&key).unwrap();
    let look = state::check_key(&root, std::os::fd::AsFd::as_fd(&key)).unwrap();
    assert_eq!(look, state::KeyLook::Passes);
    std::fs::set_permissions(root.join("secrets"), PermissionsExt::from_mode(0o700)).unwrap();
}

/// An account command that removes an account crosses the hooks of `auth`: the watch of a busy
/// write before and after its transaction, the stop before the cut of the log, the fault of the
/// cut, and the point after the read of a publication. With each fallback, the write commits, the
/// cut runs and ends, and no cut is owed.
/// Break: a fallback `cut_fails` that says yes leaves a cut owed, and a fallback `stop_before_cut`
/// that panics fails the removal.
#[test]
fn an_account_command_goes_through_every_fallback_of_the_accounts() {
    use state::{AuthStore, LogCut, Removed};
    use tadoru_core::{Role, UnixSeconds};

    let dir = tempfile::tempdir().unwrap();
    let root = started_root(dir.path());
    let store = AuthStore::open(&root).unwrap();
    let by = tadoru_core::Acting::cli("release test", "release test");
    let now = UnixSeconds::new(1_793_188_800);
    store
        .create_account(
            "admin",
            Role::Admin,
            None,
            None,
            state::Vouch::Host,
            &by,
            now,
        )
        .unwrap()
        .unwrap();
    let viewer = store
        .create_account(
            "viewer",
            Role::Viewer,
            None,
            None,
            state::Vouch::Host,
            &by,
            now,
        )
        .unwrap()
        .unwrap();
    let removed = store
        .remove_account(&viewer.id, state::Vouch::Host, &by, now)
        .unwrap();
    assert!(matches!(removed, Removed::Applied(_)), "{removed:?}");
    assert_eq!(
        store.log_cut_pending(),
        None,
        "the cut after the delete ended"
    );
    store.publish_log_cut();
    assert!(
        matches!(store.cut_log(), LogCut::Clean | LogCut::Cut),
        "a cut with nothing owed"
    );
    assert_eq!(store.log_cut_pending(), None);
    assert_eq!(store.accounts().unwrap().len(), 1);
}

/// A make and a hold of each lock file cross the hooks of `flock`: the stop after the new file of
/// a make, its link, the `flock` of a hold, the point where a hold finds the lock busy, and the
/// point right after its `flock`. With each fallback, the lock of a fresh root is made with mode
/// 0644 and held, and an exclusive hold of the locks of the accounts waits for a shared one and
/// then takes them.
/// Break: a fallback `link` or `stopped` that fails the make, or a fallback `flock` that fails,
/// fails the take of the root.
#[test]
fn the_locks_of_a_fresh_root_are_made_and_held_through_every_fallback_of_the_locks() {
    use std::os::unix::fs::PermissionsExt;

    use state::auth_lock::{AuthLock, Shared};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    std::fs::create_dir_all(&root).unwrap();
    let owner = state::Owner::take(&root).unwrap();
    let mode = std::fs::metadata(root.join(state::owner::FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o644);
    drop(owner);

    let Shared::Held(shared) = AuthLock::share_now(&root).unwrap() else {
        panic!("no other process holds the locks of the accounts");
    };
    let (asked, waits) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        // The exclusive hold says that it waits; then the shared hold goes.
        waits
            .recv_timeout(std::time::Duration::from_secs(30))
            .unwrap();
        drop(shared);
    });
    let mut said = false;
    let exclusive = AuthLock::take_waiting(&root, || {
        said = true;
        let _ = asked.send(());
    })
    .unwrap();
    holder.join().unwrap();
    assert!(said, "the exclusive hold waited for the shared one");
    drop(exclusive);
}

/// A publication over an old state file of mode 0644 crosses the hooks of `publish`: each sync, the
/// point after each act, and the narrowing of each name that goes aside. With each fallback, the
/// new file takes the name, and the old one goes aside with the mode of a database.
/// Break: a fallback `syncing`, `reached` or `narrowing` that fails stops the publication.
#[test]
fn a_publication_over_a_wide_old_file_goes_through_every_fallback_of_the_publication() {
    use std::os::unix::fs::PermissionsExt;

    use state::publish::{FILE, Kind, MARKER, NEW_FILE, publish};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join(FILE), b"the old file").unwrap();
    std::fs::set_permissions(root.join(FILE), std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(root.join(NEW_FILE), b"the new file").unwrap();
    let held = state::auth_lock::AuthLock::take_waiting(root, || {}).unwrap();
    let published = publish(root, Kind::Salvage, &held).unwrap();
    assert_eq!(std::fs::read(root.join(FILE)).unwrap(), b"the new file");
    assert_eq!(std::fs::read(&published.aside).unwrap(), b"the old file");
    let mode = std::fs::metadata(&published.aside)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, state::DATABASE_MODE);
    assert!(!root.join(MARKER).exists(), "the marker went");
    assert!(!root.join(NEW_FILE).exists());
}

/// A rewrite of the state file crosses the hooks of `rewrite`: the gate and the step of each act,
/// the fault of each system call, the free space of the root, the effective user, and the note of
/// the hold. With each fallback, the rewrite runs whole as the user of the files.
/// Break: a fallback `fails` that says yes fails the rewrite, a fallback `euid` that gives another
/// user refuses it, and a fallback `free` that gives no room fails the read of the free space.
#[test]
fn a_rewrite_of_the_state_file_goes_through_every_fallback_of_the_rewrite() {
    use state::rewrite::{Root, Store, look, rewrite, sweep};

    let dir = tempfile::tempdir().unwrap();
    let root = started_root(dir.path());
    let pinned = Root::open(&root).unwrap().expect("the root stands");
    let claim = pinned.claim().unwrap();
    let accounts = pinned.take_accounts_waiting(|| {}).unwrap();
    pinned.still_here().unwrap();
    sweep(&pinned, Store::State).unwrap();
    let looked = look(&pinned, Store::State)
        .unwrap()
        .expect("the state file stands");
    let free = pinned.free_bytes().unwrap();
    assert!(free >= looked.needed_bytes, "{free} free");
    let rewritten = rewrite(&pinned, Store::State, &looked).unwrap();
    assert_eq!(rewritten.file, state::STATE_FILE);
    assert!(rewritten.after_bytes > 0);
    // The start takes the claim and the locks of the accounts itself.
    drop((accounts, claim, pinned));
    drop(state::state_file::open_at_start(&root, &mut |_| {}).unwrap());
}

/// A write of the times of a zone crosses the hooks of `record_times`: the note of the begin of
/// its transaction, and the point before its commit. Each fallback is a point that does nothing,
/// and the next start reads the zone with its point.
#[test]
fn a_write_of_the_times_goes_through_every_fallback_of_the_times() {
    use state::{TimesHead, TimesPoint, TimesWrite};

    let dir = tempfile::tempdir().unwrap();
    let root = started_root(dir.path());
    let mut opened = state::state_file::open_at_start(&root, &mut |_| {}).unwrap();
    let times = opened.record_times().unwrap();
    let point = TimesPoint {
        version: [1; 16],
        revision: Revision::new(3),
        record: [2; 32],
        files: [3; 32],
        head: TimesHead::Files,
    };
    times
        .store
        .write("example-test", TimesWrite::Whole { rows: &[] }, &point)
        .unwrap();
    drop(times);
    drop(opened);
    let mut again = state::state_file::open_at_start(&root, &mut |_| {}).unwrap();
    let zones = again.record_times().unwrap().zones;
    assert_eq!(zones["example-test"].point, point);
}

/// The writes and reads of the serial witness cross the hooks of `witness`: the seams of a store,
/// the faults of a write before and after its commit, of a read, of a settle and of the rollback
/// of a write that keeps nothing, the count of the writes of a whole set, the begin of each batch,
/// and the batches of a prune. With each fallback, every write commits and reads back, an audited
/// command settles, a prune deletes its entry, and a merge of a copy writes its row.
/// Break: a fallback `fails_next_write`, `fails_after_commit`, `fails_next_read`,
/// `fails_next_settle` or `fails_next_undo` that says yes fails the test.
#[test]
fn the_writes_of_the_serial_witness_go_through_every_fallback_of_the_witness() {
    use dns_proto::Serial;
    use state::{
        APPLIED_KEEP_SECONDS, AppliedCommand, AppliedState, FreezeHead, SerialWitness,
        WitnessCommandKind, WitnessRow, WitnessState, WitnessWrite, new_command_id,
    };
    use tadoru_core::UnixSeconds;

    fn apex(text: &str) -> Vec<u8> {
        let mut wire = Vec::new();
        for label in text.split('.') {
            wire.push(u8::try_from(label.len()).unwrap());
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        wire
    }
    fn served(name: &str, serial: u32, digest: Option<[u8; 32]>) -> WitnessRow {
        WitnessRow {
            apex: apex(name),
            first: Serial::new(serial),
            serial: Serial::new(serial),
            digest,
            digest_version: 1,
            state: WitnessState::Served,
            zone_id: Some(name.replace('.', "-")),
            served_at: UnixSeconds::new(1_791_374_400),
            max_expire: digest.map(|_| 604_800),
            spent_at: None,
        }
    }
    fn witness_of(root: &Path) -> (state::ControlStore, SerialWitness) {
        let mut opened = state::state_file::open_at_start(root, &mut |_| {}).unwrap();
        let control = opened.control().unwrap();
        let store = opened.witness(&control).unwrap().store;
        (control, store)
    }

    let dir = tempfile::tempdir().unwrap();
    let root = started_root(&dir.path().join("node"));
    let (control, store) = witness_of(&root);
    let now = UnixSeconds::new(1_793_188_800);
    store
        .record(&[WitnessWrite::Serve(served("home.arpa", 7, Some([1; 32])))])
        .unwrap();
    store
        .record_long(&[WitnessWrite::Serve(served("lan", 9, Some([2; 32])))])
        .unwrap();
    assert_eq!(store.read_all().unwrap().rows.len(), 2);

    // An audited command: its intent rolls back, its rows commit, and its entry settles.
    let writes = [WitnessWrite::Raise {
        row: served("raised.arpa", 5, None),
        head: FreezeHead::NotFrozen,
        stated_expire: Some(604_800),
        stated_old: None,
    }];
    let intent = store
        .intent_of(WitnessCommandKind::Raise, &writes, now)
        .unwrap();
    let file = store.file().unwrap();
    let command = AppliedCommand {
        command: new_command_id(),
        kind: WitnessCommandKind::Raise,
        lineage: file.lineage,
        history_lost: file.history_lost,
        fingerprint: intent.fingerprint(),
    };
    store.record_command(&command, &writes, now).unwrap();
    assert!(
        store.quarantine_of(&apex("raised.arpa")).unwrap().is_some(),
        "the raise wrote its quarantine row"
    );
    store
        .settle_applied(command.command, AppliedState::Applied, now)
        .unwrap();
    let later = UnixSeconds::new(now.value() + APPLIED_KEEP_SECONDS + 1);
    assert_eq!(store.prune_applied(later).unwrap(), 1);

    // A merge of a copy writes its row, after a preview that keeps nothing.
    let other = started_root(&dir.path().join("copy"));
    let (_, copy) = witness_of(&other);
    copy.record(&[WitnessWrite::Serve(served("copy.arpa", 3, Some([3; 32])))])
        .unwrap();
    let restore = state::RestoreSigning {
        id: state::RestoreId::new([9; 16]),
        keeps_ledger: true,
        ran: state::RanBefore {
            node: state::RanPointer::Unknown,
            archive: state::RanPointer::Unknown,
        },
        word: &|_, _| state::HoldWord::None,
        unproved: &[],
    };
    store.preview_merge(&copy, &control, &restore, now).unwrap();
    store.merge(&copy, &control, &restore, now).unwrap();
    let rows = store.read_all().unwrap().rows;
    assert!(
        rows.iter().any(|row| row.apex == apex("copy.arpa")),
        "{rows:?}"
    );
}

/// Two threads that each write accounts through one store of the server, whose writes take the
/// mutex of the part by the deadline of the write queue, meet that mutex taken by the other: each
/// timed wait of the take goes through the hook after it (`part_lock::hooks::woke`). With the
/// fallback, the wait goes on with the lock that it woke with, and every write lands.
/// Break: a fallback `woke` that takes the mutex again while it still holds its guard makes the
/// writes hang, and the test fails at its limit.
#[test]
fn two_writers_of_one_part_wait_for_each_other_through_the_fallback_of_the_take() {
    use std::sync::Arc;

    use tadoru_core::{Role, UnixSeconds};

    const WRITES: usize = 300;
    let dir = tempfile::tempdir().unwrap();
    let root = started_root(dir.path());
    let mut opened = state::state_file::open_at_start(&root, &mut |_| {}).unwrap();
    let store = Arc::new(opened.auth().unwrap());
    let (done, finished) = std::sync::mpsc::channel();
    for writer in ["a", "b"] {
        let store = Arc::clone(&store);
        let done = done.clone();
        std::thread::spawn(move || {
            let by = tadoru_core::Acting::cli("release test", "release test");
            let now = UnixSeconds::new(1_793_188_800);
            for at in 0..WRITES {
                let name = format!("{writer}-{at}");
                store
                    .create_account(
                        &name,
                        Role::Viewer,
                        None,
                        None,
                        state::Vouch::Host,
                        &by,
                        now,
                    )
                    .unwrap()
                    .unwrap();
            }
            let _ = done.send(writer);
        });
    }
    for _ in 0..2 {
        finished
            .recv_timeout(std::time::Duration::from_secs(120))
            .expect("both writers end within the limit");
    }
    assert_eq!(store.accounts().unwrap().len(), 2 * WRITES);
}

/// The setup check of a restore crosses the seam of `backup::hooks::setup`. With its fallback, the
/// call reads the real roots, two folders of mode 0700 side by side, and leaves the root as it was.
/// On Linux the volume tells case and the forms apart, and the call passes. Off Linux it refuses,
/// since it cannot read the access control list of an open root there. Break: a fallback that
/// gives an answer, such as a refusal, fails the call on Linux.
#[test]
fn the_setup_check_of_a_restore_goes_through_the_fallback_of_its_seam() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let config = dir.path().join("config");
    for root in [&state, &config] {
        std::fs::create_dir_all(root).unwrap();
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let pinned = PinnedRoot::open(&state).unwrap();
    match state::backup::supported_setup(&pinned, &config) {
        Ok(setup) if cfg!(target_os = "linux") => {
            assert!(!setup.folds_normal_forms(state::backup::Root::State));
        }
        Err(state::backup::Unsupported::NotSupportedHere { .. })
            if cfg!(not(target_os = "linux")) => {}
        found => panic!("{found:?}"),
    }
    assert_eq!(std::fs::read_dir(&state).unwrap().count(), 0);
}
