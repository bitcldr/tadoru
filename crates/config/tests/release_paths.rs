//! The paths of production code that cross the test hooks of `config`, in a build of the crate with
//! neither `cfg(test)` nor debug assertions, where each hook is its fallback. CI runs it as
//! `cargo test --release -p config --test release_paths`: a test of the crate itself builds it with
//! `cfg(test)` and runs the real hooks. Each test takes an ordinary path through one module
//! `hooks` and checks the ordinary result, so a fallback that turns a fault on fails it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use config::{ChangeOrigin, Command, CommandId, ConfigManager, Decided, Payload, Roots, Source};
use tadoru_core::{CommandState, Revision, UnixSeconds};

#[path = "release_paths/journal.rs"]
mod journal;

/// Each file under `dir`, at any depth, or none where it is not there.
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return found;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        match path.is_dir() {
            true => found.extend(files_under(&path)),
            false => found.push(path),
        }
    }
    found
}

/// The three roots of a server in `dir`.
fn roots_in(dir: &Path) -> Roots {
    let decided = |name: &str| Decided {
        path: dir.join(name),
        source: Source::Flag,
    };
    Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    }
}

/// A first adoption, a save of `node.toml`, a pass of the watcher over a hand edit and the
/// recovery of a second open cross the hooks of the root of the applier (`command::hooks`): the
/// state file of an open, the points of a crash of a save and of its stage, the steps between the
/// commands of a pass, the place of the telemetry store that a `node.toml` asks for, the switch of
/// an older build and the count of files, the time at which a command finished, the fault of a
/// projection and the fault of the read of the ledger at a recovery. With each fallback, each
/// command is activated at its own time, and the config root holds what it wrote.
/// Break: a fallback of `projection_fails` that gives an error leaves the config root behind, a
/// fallback of `finished_later` that adds a second moves the time of the row, and a fallback of
/// `max_files` of 0 refuses every set.
#[test]
fn a_save_a_pass_and_a_start_go_through_every_fallback_of_the_applier() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let manager = Arc::new(ConfigManager::open(&roots).unwrap());
    let first = manager
        .adopt(UnixSeconds::new(100))
        .unwrap()
        .expect("the first start adopts the root");

    let node = roots.config.path.join(settings::node::FILE);
    let saved = format!(
        "{}# A note of the operator.\n",
        std::fs::read_to_string(&node).unwrap()
    );
    let id = CommandId::new("save-node").unwrap();
    let applied = manager
        .submit(
            Command {
                id: id.clone(),
                origin: ChangeOrigin::Api {
                    user: String::from("admin"),
                },
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: Payload::ReplaceFile {
                    path: PathBuf::from(settings::node::FILE),
                    content: saved.clone(),
                },
            },
            UnixSeconds::new(200),
        )
        .unwrap();
    assert!(applied.revision > first);
    assert_eq!(std::fs::read_to_string(&node).unwrap(), saved);
    let row = manager
        .command_of(&id)
        .unwrap()
        .expect("the row of the save");
    assert_eq!(row.state, CommandState::Activated);
    assert_eq!(row.finished_at, Some(UnixSeconds::new(200)));

    let notes = roots.config.path.join("notes.md");
    std::fs::write(&notes, "# Notes\n").unwrap();
    let reconciled = config::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile(UnixSeconds::new(300))
        .unwrap();
    assert_eq!(reconciled.applied.len(), 1, "{:?}", reconciled.refused);
    let (_, passed) = reconciled.applied[0].clone();
    assert!(passed > applied.revision);
    drop(manager);

    let manager = ConfigManager::open(&roots).unwrap();
    let recovered = manager.recover(UnixSeconds::new(400)).unwrap();
    assert!(recovered.is_empty(), "nothing was left to recover");
    assert_eq!(manager.verified_current().unwrap(), Some(passed));
    assert_eq!(std::fs::read_to_string(&notes).unwrap(), "# Notes\n");
}

/// A save over a hand edit that no pass read yet, a save of a file in a new directory, a listing of
/// the generations and a pass of the watcher cross the hooks of the store, of the walk and of the
/// record of the lists that a pass owes (`generation::hooks`, `walk::hooks`,
/// `watcher::pending::hooks`) that a save and a pass reach: the step before the pointer, a listing
/// whose entries read, each point of a step of the walk, the sync of the directory of the copy that
/// the projection keeps of the edit, and the read and the flush of the record. With each fallback,
/// the edit has its copy, the file is in the config root, every revision lists, and the pass
/// applies the edit.
/// Not reached: the faults of a discard (`discard_fails`, `removal_fails`), which only a discard
/// of a generation reaches, and no save here discards one. The write of the record of the lists
/// that a pass owes is in the next test.
/// Break: a fallback of `listing_fails` that gives an error fails the listing. A fallback of
/// `sync_fails` of the walk that says yes fails the copy of the edit, so the save leaves the config
/// root behind. A fallback of `flush_fails` of the record that gives an error fails the pass, and
/// a fallback of `before_pointer` that panics fails the save.
#[test]
fn the_store_the_walk_and_a_pass_go_through_the_fallbacks_that_they_reach() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let manager = Arc::new(ConfigManager::open(&roots).unwrap());
    let first = manager
        .adopt(UnixSeconds::new(100))
        .unwrap()
        .expect("the first start adopts the root");

    // A hand edit of `node.toml` that no pass read, and a save of the file over it: the projection
    // keeps a copy of the edit before it writes the saved text.
    let node = roots.config.path.join(settings::node::FILE);
    let running = std::fs::read_to_string(&node).unwrap();
    std::fs::write(&node, format!("{running}# An edit by hand.\n")).unwrap();
    let saved = format!("{running}# A note of the operator.\n");
    let over = manager
        .submit(
            Command {
                id: CommandId::new("save-over-an-edit").unwrap(),
                origin: ChangeOrigin::Api {
                    user: String::from("admin"),
                },
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: Payload::ReplaceFile {
                    path: PathBuf::from(settings::node::FILE),
                    content: saved.clone(),
                },
            },
            UnixSeconds::new(150),
        )
        .unwrap();
    assert_eq!(std::fs::read_to_string(&node).unwrap(), saved);
    let copies = files_under(&roots.state.path.join(state::backup::COPIES));
    assert_eq!(copies.len(), 1, "one copy of the edit: {copies:?}");
    assert!(
        std::fs::read_to_string(&copies[0])
            .unwrap()
            .ends_with("# An edit by hand.\n")
    );

    let applied = manager
        .submit(
            Command {
                id: CommandId::new("save-notes").unwrap(),
                origin: ChangeOrigin::Api {
                    user: String::from("admin"),
                },
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: Payload::CreateFile {
                    path: PathBuf::from("notes/today.md"),
                    content: String::from("# Today\n"),
                },
            },
            UnixSeconds::new(200),
        )
        .unwrap();
    let written = roots.config.path.join("notes/today.md");
    assert_eq!(std::fs::read_to_string(&written).unwrap(), "# Today\n");

    std::fs::write(&written, "# Today, by hand\n").unwrap();
    let reconciled = config::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile(UnixSeconds::new(300))
        .unwrap();
    assert_eq!(reconciled.applied.len(), 1, "{:?}", reconciled.refused);
    let (_, passed) = reconciled.applied[0].clone();
    assert_eq!(
        manager.kept().unwrap(),
        vec![first, over.revision, applied.revision, passed]
    );
    assert_eq!(manager.verified_current().unwrap(), Some(passed));
}

/// The files of `example.test`: its `zone.toml`, which lets the address `192.0.2.1` update it, and
/// its `records.zone` at `serial`, with `extra` lines.
fn zone_files(serial: u32, extra: &str) -> (String, String) {
    let meta = "name = \"example.test\"\nkind = \"primary\"\n\
                query_from = [\"0.0.0.0/0\", \"::/0\"]\n\
                [[update.allow]]\nfrom = [\"192.0.2.1\"]\n\
                names = [\"example.test\", \"*.example.test\"]\ntypes = [\"*\"]\n";
    let records = format!(
        "$TTL 300\n\
         @  IN SOA ns.example.test. admin.example.test. ( {serial} 3600 600 604800 300 )\n\
         @  IN NS  ns.example.test.\n\
         ns IN A   192.0.2.1\n{extra}"
    );
    (meta.to_owned(), records)
}

/// A command `name` from the operator with `payload`.
fn operator_command(name: &str, payload: Payload) -> Command {
    Command {
        id: CommandId::new(name).unwrap(),
        origin: operator(),
        authority: tadoru_core::rights::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload,
    }
}

/// The operator at the command line.
fn operator() -> ChangeOrigin {
    ChangeOrigin::Api {
        user: String::from("operator"),
    }
}

/// An update of `example.test` from `192.0.2.1` that adds `label.example.test A 192.0.2.9`.
fn add_host(name: &str, label: &[u8]) -> Command {
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
    bytes.push(u8::try_from(label.len()).unwrap());
    bytes.extend_from_slice(label);
    bytes.extend_from_slice(b"\x07example\x04test\x00");
    bytes.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 9]);
    let zone = zone::ZoneId::new("example-test").unwrap();
    Command {
        id: CommandId::new(name).unwrap(),
        origin: ChangeOrigin::DynamicUpdate {
            zone: zone.as_str().into(),
        },
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ZoneUpdate {
            zone,
            update: dns_proto::Update::parse(&bytes).unwrap().into_owned(),
            sender: zone::Sender::new(
                std::net::IpAddr::from([192, 0, 2, 1]),
                zone::Transport::Stream,
            ),
            transport: tadoru_core::Transport::Tcp,
        },
    }
}

/// An update, a read of the gauge of the journals, a freeze, a thaw, a checkpoint, a remake of the
/// journal, a checkpoint with the server stopped, and a statement over the journal once it is gone
/// cross the hooks of the files of a zone and of the commands that run with the server stopped
/// (`command::zone_files::hooks`, `command::stopped::hooks`): the counts of the reads of the gauge,
/// of the reads of `files_held`, of the builds and the replays of a checkpoint and of the records,
/// the step between the two locks of a freeze, the faults of the append of a thaw and of the read
/// of the running thaws, the journal of a test before the append of a thaw, the staging that
/// panics, the step before the lock of a checkpoint with the server stopped, the steps of a new
/// journal that fail, and the stops of a statement that writes no frame. With each fallback, the
/// gauge counts the update, the thaw is in the journal, each checkpoint is made, the remake puts
/// its journal in place, and the statement is made.
/// Not reached: the count of the reads of a trigger (`trigger_read`), which only a due checkpoint
/// of a quiet zone with no update policy reaches, the count of the warnings of the room
/// (`room_warned`), which only a rollback past the room of the set reaches, and the stops of a
/// statement that appends a frame.
/// Break: a fallback of `thaw_append_fails` that gives an error leaves the thaw unfinished, one of
/// `step_fails` that gives words fails the remake, one of `gauge_read` that panics fails the read
/// of the gauge, and one of `statement_stops` that gives an error fails the statement.
#[test]
fn a_zone_frozen_thawed_checkpointed_and_remade_goes_through_every_fallback_of_its_files() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let live = Arc::new(settings::live::Live::starting());
    let manager = ConfigManager::open(&roots)
        .unwrap()
        .with_live(Arc::clone(&live));
    let (meta, records) = zone_files(1, "");
    let file = |name: &str, content: String| Payload::CreateFile {
        path: PathBuf::from(format!("zones/example-test/{name}")),
        content,
    };
    manager
        .submit(
            operator_command(
                "add-zone",
                Payload::Batch(vec![file("zone.toml", meta), file("records.zone", records)]),
            ),
            UnixSeconds::new(100),
        )
        .unwrap();
    let zone = zone::ZoneId::new("example-test").unwrap();
    manager
        .zones()
        .submit_update(add_host("u1", b"a"), UnixSeconds::new(200))
        .unwrap();
    let counts = manager.zones().journal_transactions();
    assert_eq!(
        counts.get(&zone),
        Some(&config::JournalCount::Count(1)),
        "{counts:?}"
    );

    let config::Freeze::Made(frozen) = manager
        .zones()
        .freeze(
            &zone,
            CommandId::new("freeze-1").unwrap(),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap()
    else {
        panic!("a freeze is made");
    };
    let records = roots.config.path.join("zones/example-test/records.zone");
    let (_, thawed) = zone_files(frozen.serial.plus(1).value(), "b IN A 192.0.2.10\n");
    std::fs::write(&records, &thawed).unwrap();
    let thaw = manager
        .zones()
        .thaw(
            &zone,
            CommandId::new("thaw-1").unwrap(),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            config::ThawSerial::AsWritten,
        )
        .unwrap();
    assert!(matches!(thaw, config::Thaw::Made(_)), "{thaw:?}");

    manager
        .zones()
        .submit_update(add_host("u2", b"c"), UnixSeconds::new(500))
        .unwrap();
    let checkpointed = manager
        .zones()
        .checkpoint(
            &zone,
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(600),
        )
        .unwrap();
    assert!(
        matches!(checkpointed, config::Checkpointed::Made(_)),
        "{checkpointed:?}"
    );
    manager
        .zones()
        .submit_update(add_host("u3", b"d"), UnixSeconds::new(650))
        .unwrap();
    drop(manager);

    let manager = ConfigManager::open(&roots)
        .unwrap()
        .with_live(Arc::new(settings::live::Live::starting()));
    assert!(
        manager.recover(UnixSeconds::new(655)).unwrap().is_empty(),
        "nothing to recover"
    );
    let stopped = manager
        .stopped()
        .checkpoint_with_server_stopped(
            &zone,
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(660),
        )
        .unwrap();
    assert!(
        matches!(stopped.checkpointed, config::Checkpointed::Made(_)),
        "{:?}",
        stopped.checkpointed
    );
    manager
        .zones()
        .submit_update(add_host("u4", b"e"), UnixSeconds::new(670))
        .unwrap();
    drop(manager);

    // The journal goes with the update past the checkpoint, as a disk that lost it, so the start
    // stops the zone for its journal and a remake makes it again from the files.
    let journal = roots.state.path.join("zones/example-test/updates.jnl");
    std::fs::remove_file(&journal).unwrap();
    let manager = ConfigManager::open(&roots).unwrap();
    let config::RemakeDecision::Remake(remake) = manager.stopped().decide_remake(&zone).unwrap()
    else {
        panic!("a remake is decided");
    };
    let origin = operator();
    let id = CommandId::new("remake-1").unwrap();
    let command = state::JournalCommand {
        id: &id,
        origin: &origin,
        by: &tadoru_core::Acting::server(),
        summary: "zone journal remake example-test",
        now: UnixSeconds::new(700),
    };
    let made = manager.stopped().make_remake(remake, &command).unwrap();
    let reading = zone::journal::read(&std::fs::read(&journal).unwrap()).unwrap();
    assert_eq!(
        reading.header.id.octets(),
        made,
        "the new journal is in place"
    );
    drop(manager);

    // The journal goes again, so its freeze state is in doubt, and a statement that it is not
    // frozen writes no frame.
    std::fs::remove_file(&journal).unwrap();
    let manager = ConfigManager::open(&roots).unwrap();
    let config::StatementDecision::Statement(statement) = manager
        .stopped()
        .decide_statement(&zone, config::Stated::NotFrozen, UnixSeconds::new(900))
        .unwrap()
    else {
        panic!("a statement is decided");
    };
    let made = manager
        .stopped()
        .make_statement(
            statement,
            &CommandId::new("statement-1").unwrap(),
            ("uid:1000", &tadoru_core::Acting::server()),
            UnixSeconds::new(900),
        )
        .unwrap();
    assert_eq!(made.zone, zone);
}

/// The apex of the secondary of the release test of the copies.
const COPY_APEX: &str = "copy.test";

/// The serial of the copy that the test loads, and checks again.
const COPY_SERIAL: u32 = 7;

/// The primary that the secondary names, which gives the copy. No task asks it.
fn copy_primary() -> std::net::SocketAddr {
    std::net::SocketAddr::from(([127, 0, 0, 1], 53))
}

fn copy_id() -> zone::ZoneId {
    zone::ZoneId::new("copy-test").unwrap()
}

/// The seconds of `at` since the epoch, as the commands of `config` read time.
fn seconds(at: std::time::SystemTime) -> i64 {
    i64::try_from(
        at.duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

/// The manager of `roots` started as the binary starts one: over the ledger of the step of the
/// state file, its witness open from that step, recovered, and the snapshot of its running
/// revision replayed and published into `live`.
fn started(roots: &Roots, live: &Arc<settings::live::Live>, now: i64) -> ConfigManager {
    let mut opened = state::state_file::open_at_start(&roots.state.path, &mut |_| {}).unwrap();
    let manager = config::open_started(roots, opened.control().unwrap())
        .unwrap()
        .with_live(Arc::clone(live));
    manager
        .witness()
        .open_started(&mut opened, UnixSeconds::new(now))
        .unwrap();
    manager.recover(UnixSeconds::new(now)).unwrap();
    let running = manager.verified_current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
    manager
}

/// The whole copy of the secondary at [`COPY_SERIAL`], staged under the state root of `roots`,
/// with the deadline `expires`.
fn copy_load(roots: &Roots, expires: std::time::SystemTime) -> config::CopyLoad {
    let text = format!(
        ";tadoru secondary copy, form 1\n;serial={COPY_SERIAL}\n;from={}\n\
         ;transferred=2026-11-29T10:00:00Z\n;expires=2026-12-06T10:00:00Z\n\
         {COPY_APEX}. 300 IN SOA ns.{COPY_APEX}. admin.{COPY_APEX}. {COPY_SERIAL} 3600 600 7200 300\n\
         {COPY_APEX}. 300 IN NS ns.{COPY_APEX}.\nns.{COPY_APEX}. 300 IN A 192.0.2.5\n",
        copy_primary()
    );
    let apex = dns_proto::Name::from_text(COPY_APEX).unwrap();
    let copy = zone::copy::Copy::read(copy_id(), apex, &text).unwrap().1;
    let transferred = std::time::SystemTime::now();
    let staged = zone_store::secondary_copies::stage(
        &roots.state.path,
        &copy_id(),
        &copy,
        copy_primary(),
        transferred,
        expires,
        zone::copy::CopyMark::Off,
    )
    .unwrap();
    config::CopyLoad {
        id: copy_id(),
        copy,
        staged,
        from: copy_primary(),
        transferred,
        expires,
        transfer: config::CopyTransfer::Whole,
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(600),
        zonemd: settings::zones::ZonemdPolicy::Off,
    }
}

/// The config root of `roots` with a secondary of [`COPY_APEX`] and the files of `extra`, written
/// at `now` with the server stopped.
fn with_secondary(roots: &Roots, extra: Vec<Payload>, now: i64) {
    let secondary = format!(
        "name = \"{COPY_APEX}\"\nkind = \"secondary\"\nprimaries = [\"{}\"]\nzonemd = \"off\"\n",
        copy_primary()
    );
    let mut files = vec![Payload::CreateFile {
        path: PathBuf::from(format!("zones/{}/zone.toml", copy_id())),
        content: secondary,
    }];
    files.extend(extra);
    let writer = ConfigManager::open(roots).unwrap();
    writer
        .submit(
            operator_command("add-zones", Payload::Batch(files)),
            UnixSeconds::new(now),
        )
        .unwrap();
}

/// The copy of the local root at `serial`, as its task transfers it.
fn root_records(serial: u32) -> zone::copy::RootRecords {
    let text = format!(
        ";tadoru secondary copy, form 1\n;serial={serial}\n;from=192.0.2.53:53\n\
         ;transferred=2026-11-29T10:00:00Z\n;expires=2026-12-06T10:00:00Z\n\
         . 86400 IN SOA a.root-servers.net. nstld.verisign-grs.com. {serial} 1800 900 604800 86400\n\
         . 518400 IN NS a.root-servers.net.\ncom. 172800 IN NS ns.com.\n\
         ns.com. 172800 IN A 192.0.2.53\n"
    );
    zone::copy::RootRecords::read(zone::ZoneId::new("root").unwrap(), &text)
        .unwrap()
        .1
}

/// A load of the copy of a secondary, a load of the same serial, a check, a load of the copy of
/// the local root, and a start that reads the copy back cross the hooks of the copies
/// (`command::copies::hooks`): a step of a load that fails or stops, the row of a copy of the root
/// that fails, the step before the lock of a load and of a check, the count of the digests under
/// the lock, and the workers of a start and its read of a copy. With each fallback, the copy loads
/// and serves, the load of the same serial finds it current, the check holds it, the root loads,
/// and the start serves the copy.
/// Not reached: the step after the verification of a copy at a start (`at_verified`), which only a
/// copy with a ZONEMD value other than `off` reaches, and the refusals of the set of a start that
/// name no copy (`names_nothing`), which only a set that refuses its copies reaches.
/// Break: a fallback of `fail_at` that fails the step refuses the load, one of `crashes_after`
/// that says yes stops it, and one of `row_fails_at` that fails refuses the load of the root.
#[test]
fn a_copy_loaded_checked_and_started_goes_through_every_fallback_of_the_copies() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let now = std::time::SystemTime::now();
    with_secondary(
        &roots,
        vec![
            Payload::CreateFile {
                path: PathBuf::from("zones/root/zone.toml"),
                content: String::from("name = \".\"\nkind = \"local_root\"\n"),
            },
            Payload::ReplaceFile {
                path: PathBuf::from("server.toml"),
                content: String::from("resolution = \"recurse\"\n"),
            },
        ],
        seconds(now),
    );
    let live = Arc::new(settings::live::Live::starting());
    let manager = started(&roots, &live, seconds(now));

    let expires = now + std::time::Duration::from_secs(1_000);
    let loaded = manager
        .zones()
        .load_copy(copy_load(&roots, expires), UnixSeconds::new(seconds(now)))
        .unwrap();
    assert!(
        matches!(loaded, config::CopyLoaded::Served { .. }),
        "{loaded:?}"
    );
    let again = manager
        .zones()
        .load_copy(copy_load(&roots, expires), UnixSeconds::new(seconds(now)))
        .unwrap();
    assert!(
        matches!(again, config::CopyLoaded::Current { .. }),
        "{again:?}"
    );
    let check = zone_store::secondary_copies::Checked::new(
        dns_proto::Serial::new(COPY_SERIAL),
        now,
        expires,
        copy_primary(),
    );
    manager
        .zones()
        .checked(&copy_id(), &check, UnixSeconds::new(seconds(now)))
        .unwrap();

    let from = *live
        .snapshot()
        .local_root
        .as_ref()
        .expect("the revision holds a local root")
        .sources()
        .iter()
        .next()
        .unwrap();
    let root = zone::ZoneId::new("root").unwrap();
    let records = root_records(7);
    let staged = zone_store::secondary_copies::stage(
        &roots.state.path,
        &root,
        &records,
        from,
        now,
        expires,
        zone::copy::CopyMark::Verified {
            scheme: zone::zonemd::Scheme::Simple,
            algorithm: zone::zonemd::HashAlgorithm::Sha384,
        },
    )
    .unwrap();
    let load = config::RootLoad {
        id: root,
        since: live.local_root().since(),
        digest: records.digest(),
        records,
        staged,
        from,
        transferred: now,
        transfer: config::CopyTransfer::Whole,
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(600),
        expire: None,
        holds: Box::new(|| config::AskHolds::Holds),
    };
    manager
        .zones()
        .load_root(load, UnixSeconds::new(seconds(now)))
        .unwrap();
    drop(manager);

    let live = Arc::new(settings::live::Live::starting());
    let manager = started(&roots, &live, seconds(now) + 10);
    let apex = dns_proto::Name::from_text(COPY_APEX).unwrap();
    let served = live.snapshot();
    let copy = served
        .zones
        .covering(&apex)
        .expect("the start serves the copy");
    assert_eq!(copy.soa().serial, dns_proto::Serial::new(COPY_SERIAL));
    drop(manager);
}

/// A tick of the rounds of the prunes, a prune of a journal that is not due, the reads of the syncs
/// of the catalog zones, and a sync of a catalog zone that adds one fresh member cross the hooks of
/// the prunes and of the syncs (`command::prune::hooks`, `command::catalog_sync::hooks`): the arms
/// of the rounds, each point of a batch of the ledger and around the delete of the audit, the count
/// of the bases, the marks of the lock of a prune, a ledger that reads, a zone that is due by its
/// own size, the zones that the plans read, the failed reads of the syncs and the rows of one page,
/// and the step before the lock of a sync, its refusal, the deletion of the copy of a fresh member
/// and the mark after the deletions. With each fallback, each arm of the rounds runs and works, the
/// small journal is not pruned, the syncs read empty, and the sync applies.
/// Not reached: the step after the copy of a prune, its rounds that the updates outrun, and the
/// record of its base, which only a due prune reaches.
/// Break: a fallback of `fake_arm` that turns the arms off leaves the rounds with no event, one of
/// `due_at_one` that says yes prunes the small journal, one of `unread` that fails the read refuses
/// it, and one of `after_removal` or `removal_fails` that fails refuses the sync.
#[test]
fn a_tick_of_prunes_and_the_reads_of_the_syncs_go_through_every_fallback_of_their_hooks() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let now = std::time::SystemTime::now();
    let (meta, records) = zone_files(1, "");
    let file = |name: &str, content: String| Payload::CreateFile {
        path: PathBuf::from(format!("zones/example-test/{name}")),
        content,
    };
    let catalog = Payload::CreateFile {
        path: PathBuf::from("zones/catalog-test/zone.toml"),
        content: String::from(
            "name = \"catalog.test\"\nkind = \"secondary_catalog\"\n\
             primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n",
        ),
    };
    with_secondary(
        &roots,
        vec![
            file("zone.toml", meta),
            file("records.zone", records),
            catalog,
        ],
        seconds(now),
    );
    let live = Arc::new(settings::live::Live::starting());
    let manager = started(&roots, &live, seconds(now));
    // An update, a checkpoint, more revisions than the store keeps, and an update: the journal
    // holds a frame at or below the base that no kept revision needs, which a prune can drop, and
    // too few to be due.
    let zone = zone::ZoneId::new("example-test").unwrap();
    manager
        .zones()
        .submit_update(add_host("u1", b"a"), UnixSeconds::new(seconds(now)))
        .unwrap();
    manager
        .zones()
        .checkpoint(
            &zone,
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(seconds(now)),
        )
        .unwrap();
    for turn in 0..11 {
        let path = PathBuf::from("notes/a.md");
        let content = format!("{turn}\n");
        let payload = match turn {
            0 => Payload::CreateFile { path, content },
            _ => Payload::ReplaceFile { path, content },
        };
        manager
            .submit(
                operator_command(&format!("note-{turn}"), payload),
                UnixSeconds::new(seconds(now)),
            )
            .unwrap();
    }
    manager
        .zones()
        .submit_update(add_host("u2", b"b"), UnixSeconds::new(seconds(now)))
        .unwrap();
    state::prune_lock::PruneLock::make(&roots.state.path).unwrap();

    // A round starts no batch once its 50 ms are over, so a slow machine can end it before its last
    // arm. The next round then starts again with all of them.
    let mut tried = 0;
    let rounds = loop {
        let rounds = manager.prune_rounds(
            &|| UnixSeconds::new(seconds(now)),
            &|| false,
            &std::time::Instant::now,
            0,
        );
        for event in &rounds.events {
            assert!(event.outcome.is_ok(), "{event:?}");
        }
        tried += 1;
        if rounds.end != config::command::RoundsEnd::Budget || tried == 1000 {
            break rounds;
        }
    };
    assert_eq!(
        rounds.end,
        config::command::RoundsEnd::Done,
        "{tried}: {rounds:?}"
    );
    let kinds: Vec<config::command::PruneKind> =
        rounds.events.iter().map(|event| event.kind).collect();
    assert_eq!(
        kinds,
        [
            config::command::PruneKind::Window,
            config::command::PruneKind::Audit,
            config::command::PruneKind::Ledger
        ],
        "each arm runs"
    );
    let pruned = manager
        .zones()
        .run_one_due_prune(std::time::Instant::now(), false);
    assert!(pruned.is_none(), "a small journal is not due: {pruned:?}");

    let syncs = manager.zones().catalog_syncs(UnixSeconds::new(0)).unwrap();
    assert!(syncs.rows.is_empty(), "{syncs:?}");
    let after = manager
        .zones()
        .catalog_syncs_after(Revision::new(0))
        .unwrap();
    assert!(after.rows.is_empty(), "{after:?}");

    // A copy of the catalog that lists one member, and a sync that adds the member as fresh.
    let catalog = zone::ZoneId::new("catalog-test").unwrap();
    let apex = dns_proto::Name::from_text("catalog.test").unwrap();
    let text = "$TTL 0\n@ IN SOA invalid. invalid. 1 3600 600 604800 0\n@ IN NS invalid.\n\
                version IN TXT \"2\"\nm1.zones IN PTR one.partner.example.\n";
    let read = zone::Zone::read(catalog.clone(), apex.clone(), text).unwrap();
    let copy =
        zone::copy::Copy::whole(catalog.clone(), apex, read.holds().cloned().collect()).unwrap();
    let primary = std::net::SocketAddr::from(([192, 0, 2, 53], 53));
    let expires = now + std::time::Duration::from_secs(604_800);
    let staged = zone_store::secondary_copies::stage(
        &roots.state.path,
        &catalog,
        &copy,
        primary,
        now,
        expires,
        zone::copy::CopyMark::Off,
    )
    .unwrap();
    let load = config::CopyLoad {
        id: catalog.clone(),
        copy,
        staged,
        from: primary,
        transferred: now,
        expires,
        transfer: config::CopyTransfer::Whole,
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(600),
        zonemd: settings::zones::ZonemdPolicy::Verify,
    };
    manager
        .zones()
        .load_copy(load, UnixSeconds::new(seconds(now)))
        .unwrap();
    let synced = manager
        .zones()
        .submit_catalog_sync(
            config::SyncTry {
                catalog,
                release: None,
                attempt: 1,
            },
            0,
            UnixSeconds::new(seconds(now)),
        )
        .unwrap();
    assert!(
        matches!(synced, config::Synced::Applied { .. }),
        "{synced:?}"
    );
}

/// A pass of the watcher over a hand edit that changes `blocking.toml` and a list of bytes that is
/// not text writes the record of the lists that the pass owes before its commands, and deletes it
/// after them (`watcher::pending::hooks`): the write, the flush and the read of the record. With
/// each fallback, the pass applies both commands, the running revision holds the bytes of the list,
/// and no record is left on the state root.
/// Break: a fallback of `publish_fails` that gives an error fails the write of the record, so the
/// pass applies nothing.
#[test]
fn a_pass_that_owes_a_list_writes_its_record_through_the_fallbacks() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let manager = Arc::new(ConfigManager::open(&roots).unwrap());
    manager
        .adopt(UnixSeconds::new(100))
        .unwrap()
        .expect("the first start adopts the root");
    let list = "blocklists/x.txt";
    let made = |name: &str, path: &str, content: &str| Command {
        id: CommandId::new(name).unwrap(),
        origin: ChangeOrigin::Api {
            user: String::from("admin"),
        },
        authority: tadoru_core::rights::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::CreateFile {
            path: PathBuf::from(path),
            content: content.to_owned(),
        },
    };
    manager
        .submit(made("list", list, "old.example\n"), UnixSeconds::new(150))
        .unwrap();
    let blocking = roots.config.path.join(settings::blocking::FILE);
    let source = format!("[[source]]\nid = \"home\"\npath = \"{list}\"\n");
    let payload = match blocking.exists() {
        true => Payload::ReplaceFile {
            path: PathBuf::from(settings::blocking::FILE),
            content: source,
        },
        false => Payload::CreateFile {
            path: PathBuf::from(settings::blocking::FILE),
            content: source,
        },
    };
    manager
        .submit(
            Command {
                id: CommandId::new("source").unwrap(),
                origin: ChangeOrigin::Api {
                    user: String::from("admin"),
                },
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload,
            },
            UnixSeconds::new(160),
        )
        .unwrap();

    // One edit by hand takes the source away and writes the list as Latin-1 bytes, so the list is
    // owed from the change of `blocking.toml` to its own command.
    let latin = b"caf\xe9.example\n";
    std::fs::write(&blocking, b"").unwrap();
    std::fs::write(roots.config.path.join(list), latin).unwrap();
    let reconciled = config::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile(UnixSeconds::new(200))
        .unwrap();
    assert_eq!(reconciled.applied.len(), 2, "{:?}", reconciled.refused);
    let running = manager.verified_current().unwrap().unwrap();
    assert_eq!(
        manager
            .file_of(running, std::path::Path::new(list))
            .unwrap()
            .as_deref(),
        Some(&latin[..])
    );
    assert!(
        !roots.state.path.join(state::backup::PENDING_LISTS).exists(),
        "no record is left"
    );
}

// The root of a test crate finds its modules beside it, and cargo would take a file beside it for a
// test of its own, so each part names its file under `release_paths/`.
#[path = "release_paths/witness.rs"]
mod witness;

/// A release build keeps each wait of a rollover, whatever a test asks: the pace of `signer` gives its
/// argument. The test runs itself again in a process of its own that has the word of the pace. The run of
/// the three crates together has the feature `test-support` on, and the run of `config` alone has it off.
/// Break: the fallback `of` of the pace gives a shorter wait, or it reads the word.
#[cfg(not(debug_assertions))]
#[test]
fn a_release_build_keeps_each_wait_of_a_rollover() {
    use std::time::Duration;
    const WORD: &str = "TADORU_TEST_SIGNING_PACE";
    for seconds in [0, 1, 30, 3_600, 86_400, 864_000] {
        let length = Duration::from_secs(seconds);
        assert_eq!(signer::pace::of(length), length);
    }
    if std::env::var_os(WORD).is_none() {
        let run = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["a_release_build_keeps_each_wait_of_a_rollover", "--exact"])
            .env(WORD, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&run.stdout);
        assert!(run.status.success() && said.contains("1 passed"), "{said}");
    }
}
