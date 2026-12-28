mod aging;
mod aging_chains;
mod apex_ns;
mod appends;
mod asks;
mod catalog_journals;
mod checkpoints;
mod convert;
mod convert_secondary;
mod cut_frames;
mod cuts;
#[cfg(debug_assertions)]
mod damaged_kind;
mod expiry_key;
mod first_journal;
#[cfg(unix)]
mod freeze_roots;
mod freezes;
mod gauges;
mod hand_edits;
pub(in crate::command) mod held_reads;
mod held_zones;
mod identifiers;
mod journal_places;
mod journal_readers;
mod keys;
mod log_fields;
mod marks;
#[cfg(debug_assertions)]
mod notes_chains;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod outline;
mod prunes;
mod recovery;
mod remakes;
mod replay_of_one;
mod rights;
mod rollbacks;
mod room_of_set;
mod root_reserve;
mod rules;
mod secondaries;
mod secondary_journals;
mod serials;
mod states_of_zones;
#[cfg(debug_assertions)]
mod stopped_freezes;
mod stops;
mod stub_patch;
mod stub_property;
mod stub_rollback;
mod thaws;

use super::*;
use crate::command::tests::{ZONE_META, ZONE_RECORDS, id, manager};
use crate::command::zone_files::checkpoint::{
    CHECKPOINT_RETRY_SECONDS, CHECKPOINT_RETRY_TRANSACTIONS, CHECKPOINT_WAIT_SECONDS,
};
use crate::command::{CutDecision, Gone, JournalCommandError, RemakeDecision};
use dns_proto::Update;
use settings::live::Live;
use tadoru_core::{ChangeOrigin, Transport};
use tadoru_core::{Revision, UnixSeconds};
use zone::journal::Kind;

/// An update to `example.test` that adds `new.example.test A 192.0.2.9`.
pub(in crate::command) fn add_host() -> Update<'static> {
    update(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 9], b"\x03new")
}

/// An update to `example.test` with one record of class IN at `owner`, then the rest of the
/// record from the type on.
pub(in crate::command) fn update(rest: &[u8], owner: &[u8]) -> Update<'static> {
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
    bytes.extend_from_slice(owner);
    bytes.extend_from_slice(b"\x07example\x04test\x00");
    bytes.extend_from_slice(rest);
    Update::parse(&bytes).unwrap().into_owned()
}

/// The line of [`ZONE_META`] that lets every address ask the zone.
const EVERY_ADDRESS: &str = "query_from = [\"0.0.0.0/0\", \"::/0\"]\n";

/// `server` as `server.toml`, and [`ZONE_META`] with no `query_from` of its own, so the list of
/// `[zones]` that `server` writes decides for the zone.
fn narrowed_table(server: &str) -> Payload {
    Payload::Batch(vec![
        crate::command::tests::replace("server.toml", server),
        crate::command::tests::replace(
            "zones/example-test/zone.toml",
            &ZONE_META.replacen(EVERY_ADDRESS, "", 1),
        ),
    ])
}

/// The `zone.toml` of a zone at `apex`, whose policy lets [`sender`] change every type at every
/// name of the zone. It answers every address, so that sender is inside its `query_from`.
fn meta(apex: &str) -> String {
    format!(
        "name = \"{apex}\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n[[update.allow]]\nfrom = [\"192.0.2.1\"]\n\
         names = [\"{apex}\", \"*.{apex}\"]\ntypes = [\"*\"]\n"
    )
}

/// A sender that no rule of a test zone names.
pub(in crate::command) fn stranger() -> std::net::IpAddr {
    std::net::IpAddr::from([198, 51, 100, 1])
}

/// `command` as sent by `address` over `over`.
pub(in crate::command) fn sent_by(
    mut command: Command,
    address: std::net::IpAddr,
    over: Transport,
) -> Command {
    if let Payload::ZoneUpdate {
        sender, transport, ..
    } = &mut command.payload
    {
        let way = match over {
            Transport::Udp => zone::Transport::Udp,
            _ => zone::Transport::Stream,
        };
        *sender = zone::Sender::new(address, way);
        *transport = over;
    }
    command
}

/// The sender of every update of these tests, which the policy of each test zone names.
fn sender() -> std::net::IpAddr {
    std::net::IpAddr::from([192, 0, 2, 1])
}

pub(in crate::command) fn command(name: &str, update: Update<'static>) -> Command {
    Command {
        id: id(name),
        origin: ChangeOrigin::DynamicUpdate {
            zone: "example-test".into(),
        },
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ZoneUpdate {
            zone: zone::ZoneId::new("example-test").unwrap(),
            update,
            sender: zone::Sender::new(sender(), zone::Transport::Stream),
            transport: Transport::Tcp,
        },
    }
}

/// A manager that serves `example.test`, with its live pointer.
pub(in crate::command) fn serving() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    serving_with(|manager| manager)
}

/// [`serving`], with `hooks` given the manager before the zone is made.
pub(in crate::command) fn serving_with(
    hooks: impl FnOnce(ConfigManager) -> ConfigManager,
) -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = hooks(manager.with_live(Arc::clone(&live)));
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    manager
        .submit(
            Command {
                id: id("add-zone"),
                origin: ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: Payload::Batch(vec![
                    files("zone.toml", ZONE_META),
                    files("records.zone", ZONE_RECORDS),
                ]),
            },
            UnixSeconds::new(100),
        )
        .unwrap();
    (dir, manager, live)
}

fn holds_new(live: &Live) -> bool {
    let name = dns_proto::Name::from_text("new.example.test").unwrap();
    live.load()
        .zones
        .iter()
        .any(|zone| zone.holds().any(|record| record.name == name))
}

pub(in crate::command) fn journal(dir: &tempfile::TempDir) -> std::path::PathBuf {
    dir.path()
        .join("state")
        .join(crate::ZONES_DIR)
        .join("example-test")
        .join(FILE)
}

#[cfg(debug_assertions)]
fn transactions(dir: &tempfile::TempDir) -> Vec<(u64, u32, u32)> {
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (_, reading) =
        Journal::open_reading(&zones, &zone::ZoneId::new("example-test").unwrap()).unwrap();
    reading
        .transactions
        .iter()
        .map(|(transaction, _)| {
            (
                transaction.sequence,
                transaction.serial_before.value(),
                transaction.serial_after.value(),
            )
        })
        .collect()
}

/// The update that adds `<label>.example.test A 192.0.2.<last>`.
pub(in crate::command) fn add(label: &str, last: u8) -> Update<'static> {
    let mut owner = vec![u8::try_from(label.len()).unwrap()];
    owner.extend_from_slice(label.as_bytes());
    update(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last], &owner)
}

pub(in crate::command) fn generation(
    manager: &ConfigManager,
    name: &str,
    payload: Payload,
    now: i64,
) {
    manager
        .submit(
            crate::command::tests::command(name, payload),
            UnixSeconds::new(now),
        )
        .unwrap();
}

/// A generation checked against its files alone, as a build before the replay of the check
/// made one ([`FILES_ALONE`]).
pub(in crate::command) fn generation_of_files(
    manager: &ConfigManager,
    name: &str,
    payload: Payload,
    now: i64,
) {
    FILES_ALONE.with(|files_alone| files_alone.set(true));
    generation(manager, name, payload, now);
}

pub(in crate::command) fn note() -> Payload {
    Payload::CreateFile {
        path: std::path::PathBuf::from("notes/a.md"),
        content: "x\n".into(),
    }
}

/// The revision of a checkpoint that was made.
fn made(checkpointed: Result<crate::command::Checkpointed, crate::CommandError>) -> crate::Applied {
    match checkpointed {
        Ok(crate::command::Checkpointed::Made(applied)) => applied,
        other => panic!("a checkpoint is made: {other:?}"),
    }
}

/// The marks of zone `example-test` in the generation of `revision`.
fn marks_at(
    manager: &ConfigManager,
    revision: u64,
) -> (Option<crate::generation::ZoneMarks>, bool) {
    let record = manager
        .recorded_generation(Revision::new(revision))
        .unwrap()
        .unwrap();
    let marks = record
        .journals
        .iter()
        .find(|marks| marks.zone == "example-test")
        .cloned();
    (
        marks,
        record.unmarked.iter().any(|zone| zone == "example-test"),
    )
}

/// The bound of the text of `example.test` as the live pointer serves it.
fn text_bound(live: &Live) -> u64 {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .text_bound()
}

/// The room of the set of the running revision, as the writers count it.
fn running_room(manager: &ConfigManager, live: &Live) -> u64 {
    let record = manager
        .recorded_generation(live.load().revision)
        .unwrap()
        .unwrap();
    manager.locked_for_tests(|locked| locked.running_set(&record, true).unwrap())
}

/// A note file of `bytes` octets, for a generation of a known size.
fn sized_note(name: &str, bytes: usize) -> Payload {
    Payload::CreateFile {
        path: std::path::PathBuf::from(format!("notes/{name}.md")),
        content: "x".repeat(bytes),
    }
}

/// The text of a refusal that is a refusal of the configuration.
fn invalid(refused: Result<impl std::fmt::Debug, CommandError>) -> String {
    match refused {
        Err(CommandError::Invalid(error)) => error.to_string(),
        other => panic!("not a refusal of the configuration: {other:?}"),
    }
}

/// How many times this thread warned that a rollback or a restore passes the room of the set.
fn room_warnings() -> usize {
    crate::command::zone_files::room::ROOM_WARNINGS.with(std::cell::Cell::get)
}

/// The other zone of the tests of the room: `other.test`, with the files of `example.test`.
pub(in crate::command) fn add_room_zone(manager: &ConfigManager) {
    let file = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    generation(
        manager,
        "add-other",
        Payload::Batch(vec![
            file(
                "zone.toml",
                &ZONE_META.replace("example.test", "other.test"),
            ),
            file(
                "records.zone",
                &ZONE_RECORDS.replace("example.test", "other.test"),
            ),
        ]),
        150,
    );
}

/// The update `name` of `a.other.test`, A 192.0.2.`last`.
pub(in crate::command) fn other_command(name: &str, last: u8) -> Command {
    let mut change = command(name, other_update(last));
    if let Payload::ZoneUpdate { zone, .. } = &mut change.payload {
        *zone = zone::ZoneId::new("other-test").unwrap();
    }
    change.origin = ChangeOrigin::DynamicUpdate {
        zone: "other-test".into(),
    };
    change
}

/// Every file under `dir`, with its bytes, so a test sees that nothing was written.
pub(in crate::command) fn tree(
    dir: &std::path::Path,
) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut files = std::collections::BTreeMap::new();
    let mut walk = vec![dir.to_path_buf()];
    while let Some(at) = walk.pop() {
        for entry in std::fs::read_dir(&at).unwrap().flatten() {
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                walk.push(path);
            } else if !path.to_string_lossy().contains(".sqlite") {
                files.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
    }
    files
}

/// What the ledger holds, by its rows: each command with its state and its revision, and the
/// highest place of each journal. A test compares it before and after a step that must
/// record nothing.
pub(in crate::command) fn ledger(
    dir: &tempfile::TempDir,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let control = state::ControlStore::open(&dir.path().join("state")).unwrap();
    let commands = control
        .audit(UnixSeconds::new(0), 100_000)
        .unwrap()
        .iter()
        .map(|row| {
            format!(
                "{} {:?} {:?} {:?}",
                row.id, row.state, row.revision, row.problem
            )
        })
        .collect();
    let unfinished = control
        .unfinished()
        .unwrap()
        .iter()
        .map(|row| row.id.to_string())
        .collect();
    (commands, unfinished, control.zones_with_journals().unwrap())
}

/// A manager as `tadoru zone checkpoint` opens it with the server stopped: a live pointer of
/// its own that nothing published into.
fn stopped_manager(dir: &tempfile::TempDir) -> (ConfigManager, Arc<Live>) {
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    (manager, live)
}

/// Whether zone `example-test` is due for a checkpoint.
fn due(manager: &ConfigManager) -> bool {
    manager
        .checkpoints
        .lock()
        .unwrap()
        .due
        .contains_key(&example_test())
}

/// The moment `seconds` past `t0`, for a tick that a test drives by hand.
fn at(t0: std::time::Instant, seconds: i64) -> std::time::Instant {
    t0 + std::time::Duration::from_secs(u64::try_from(seconds).unwrap())
}

/// The update `u<n>` of `h<n>.example.test`.
fn update_n(manager: &ConfigManager, n: usize, now: i64) {
    manager
        .zones()
        .submit_update(
            command(&format!("u{n}"), add(&format!("h{n}"), 1)),
            UnixSeconds::new(now),
        )
        .unwrap();
}

/// A manager that serves `example.test`, with a preflight that fails while `fail` is set.
fn failing() -> (
    tempfile::TempDir,
    ConfigManager,
    Arc<Live>,
    Arc<std::sync::atomic::AtomicBool>,
) {
    let (dir, manager, live) = serving();
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let failing = Arc::clone(&fail);
    let manager = manager.with_preflight(Box::new(move |_: &settings::Snapshot| {
        if failing.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(crate::MachineRefusal::Bind(
                crate::command::SettingRefusal::new("listen", "a preflight that fails"),
            ));
        }
        Ok(())
    }));
    (dir, manager, live, fail)
}

/// The update of `a.other.test`, A 192.0.2.`last`.
fn other_update(last: u8) -> Update<'static> {
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    bytes.extend_from_slice(b"\x05other\x04test\x00");
    bytes.extend_from_slice(&[0, 6, 0, 1]);
    bytes.extend_from_slice(b"\x01a\x05other\x04test\x00");
    bytes.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last]);
    Update::parse(&bytes).unwrap().into_owned()
}

/// Give the head `At` of `example-test` another history than its journal holds, at the same
/// place, as a journal that another process wrote again leaves it.
fn with_another_history(manager: &ConfigManager) {
    let Some(Head::At {
        place,
        revision,
        header_base,
        ..
    }) = manager.head(&example_test())
    else {
        panic!("a head");
    };
    manager.set_head(
        &example_test(),
        Head::At {
            place,
            history: [9; 32],
            revision,
            header_base,
        },
    );
}

/// The words that a refusal of a checkpoint, a freeze or a thaw gives where its reading finds
/// the journal unlike what this process wrote, up to transaction `last`.
fn differs_words(last: u64) -> String {
    format!(
        "this process stops it for its journal until a start of the server reads the journal \
         again: the journal differs from what this process wrote: the file holds another \
         history up to transaction {last}"
    )
}

/// The serial of `example-test` after the last transaction of its journal in `dir`.
fn last_serial(dir: &tempfile::TempDir) -> u32 {
    let reading = zone::journal::read(&std::fs::read(journal(dir)).unwrap()).unwrap();
    reading.transactions.last().unwrap().0.serial_after.value()
}

/// Append `transactions` to the journal of `example-test` in `dir`, and record the last of them
/// in the ledger of `manager`, as the command that appends a freeze records it.
#[cfg(debug_assertions)]
fn append_marks(dir: &tempfile::TempDir, manager: &ConfigManager, transactions: &[Transaction]) {
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (mut opened, reading) = Journal::open(&zones, &example_test()).unwrap();
    for transaction in transactions {
        opened.append(transaction).unwrap();
    }
    let last = transactions.last().unwrap().sequence;
    manager
        .control
        .lock_for_tests()
        .execute(
            &format!(
                "INSERT INTO journal_highest (journal, sequence) VALUES (?1, {last})
                 ON CONFLICT (journal) DO UPDATE SET sequence = {last}"
            ),
            [reading.header.id.octets().as_slice()],
        )
        .unwrap();
}

/// The zone `example-test` as `live` serves it.
fn example_served(live: &Live) -> zone::Zone {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .clone()
}

/// A manager whose `example-test` took one update and then a freeze, started again over it.
#[cfg(debug_assertions)]
fn frozen_start() -> (tempfile::TempDir, ConfigManager, Arc<Live>, Replayed, u32) {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    let serial = last_serial(&dir);
    append_marks(
        &dir,
        &manager,
        &[Transaction::freeze(
            2,
            Serial::new(serial),
            1_791_374_400,
            [6; 16],
        )],
    );
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    (dir, manager, live, replayed, serial)
}

/// The origin of the freezes of these tests: a person on the command line.
fn operator() -> ChangeOrigin {
    ChangeOrigin::Api {
        user: "operator".into(),
    }
}

/// The transactions of the journal of `example-test` in `dir`.
fn journal_of(dir: &tempfile::TempDir) -> Vec<Transaction> {
    zone::journal::read(&std::fs::read(journal(dir)).unwrap())
        .unwrap()
        .transactions
        .into_iter()
        .map(|(transaction, _)| transaction)
        .collect()
}

/// The zone of [`serving`] after an update, frozen, with the freeze.
fn frozen_serving() -> (
    tempfile::TempDir,
    ConfigManager,
    Arc<Live>,
    zone::journal::Frozen,
) {
    let (dir, manager, live) = serving();
    update_n(&manager, 0, 200);
    let crate::command::Freeze::Made(frozen) = manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-1"),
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
    (dir, manager, live, frozen)
}

/// The `records.zone` of `example-test` in the config root.
fn root_records(dir: &tempfile::TempDir) -> std::path::PathBuf {
    dir.path().join("config/zones/example-test/records.zone")
}

/// The records of `example-test` at serial `serial`, with `extra` lines after them.
fn records_at(serial: u32, extra: &str) -> String {
    format!(
        "$TTL 300\n\
         @  IN SOA ns.example.test. admin.example.test. ( {serial} 3600 600 604800 300 )\n\
         @  IN NS  ns.example.test.\n\
         ns IN A   192.0.2.1\n{extra}"
    )
}

/// A thaw of the frozen zone of [`frozen_serving`] by hand, as the command applier takes it
/// from any caller: its `records.zone` replaced by `records`, with `thaw` as the transaction.
fn thaw_command(name: &str, records: String, thaw: crate::generation::ThawRecord) -> Command {
    Command {
        id: id(name),
        origin: operator(),
        authority: tadoru_core::rights::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::Thaw {
            zone: example_test(),
            files: vec![Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
                content: records,
            }],
            thaw,
        },
    }
}

/// The thaw that follows `frozen`, to serial `serial`.
fn thaw_of(frozen: zone::journal::Frozen, serial: u32) -> crate::generation::ThawRecord {
    crate::generation::ThawRecord {
        zone: "example-test".into(),
        sequence: frozen.sequence + 1,
        serial_before: frozen.serial,
        serial_after: Serial::new(serial),
        time: 1_791_400_000,
        command: [9; 16],
        bumped_from: None,
    }
}

/// The edit of `example-test` at the serial of `frozen`, written into the config root, and the
/// text that `--serial-bump` makes of it.
fn bump_edit(dir: &tempfile::TempDir, frozen: zone::journal::Frozen) -> (String, String) {
    let edit = records_at(
        frozen.serial.value(),
        "; kept by hand\nnew IN A 192.0.2.9\n",
    );
    std::fs::write(root_records(dir), &edit).unwrap();
    let bumped = edit.replace(
        &format!("( {} ", frozen.serial),
        &format!("( {} ", frozen.serial.plus(1)),
    );
    (edit, bumped)
}

/// Run `thaw` under a crash at `at`, as a crash leaves the roots: the panic is caught, and the
/// manager is dropped.
fn thaw_crashing(manager: ConfigManager, at: crate::command::CrashBefore) {
    crate::command::CRASH_BEFORE.with(|crash| crash.set(Some(at)));
    let thawed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.zones().thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::Bump,
        )
    }));
    assert!(thawed.is_err(), "the crash at {at:?} came: {thawed:?}");
    crate::command::CRASH_BEFORE.with(|crash| crash.set(None));
    drop(manager);
}

/// The refusal of a hand edit of `example-test` by `payload` as the command `name`: its
/// message, after a check that the running revision did not move.
fn refused_edit(manager: &ConfigManager, name: &str, payload: Payload) -> String {
    let revision = manager.generations.current().unwrap();
    let error = manager
        .submit(
            crate::command::tests::command(name, payload),
            UnixSeconds::new(400),
        )
        .expect_err("the hand edit is refused");
    assert_eq!(manager.generations.current().unwrap(), revision, "{name}");
    error.to_string()
}

/// A file of a zone, by its directory and its name.
fn zone_file(zone: &str, name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("zones/{zone}/{name}"))
}

/// A zone with no update policy, `static-test`, made by revision 1 of its own and edited once
/// by hand, and the revision that made it.
fn static_zone(manager: &ConfigManager) -> u64 {
    let file = |name: &str, content: &str| Payload::CreateFile {
        path: zone_file("static-test", name),
        content: content.into(),
    };
    let records = ZONE_RECORDS.replace("example.test", "static.test");
    generation(
        manager,
        "static",
        Payload::Batch(vec![
            file(
                "zone.toml",
                "name = \"static.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
            ),
            file("records.zone", &records),
        ]),
        300,
    );
    let made = manager.generations.current().unwrap().unwrap();
    generation(
        manager,
        "static-edit",
        crate::command::tests::replace(
            "zones/static-test/records.zone",
            &format!("{records}host IN A 192.0.2.85\n"),
        ),
        310,
    );
    made.value()
}

/// A client that waits while `wanted` says so.
pub(in crate::command) fn waits_while(wanted: &dyn Fn() -> bool) -> crate::Client<'_> {
    crate::Client {
        wanted,
        ..crate::Client::OF_THE_SERVER
    }
}

/// A queue of updates that a test gives the manager, which answers each call by the closure of its
/// name.
struct Queue {
    waiting: Box<dyn Fn(&zone::ZoneId) -> usize + Send + Sync>,
    longest: Box<dyn Fn(&zone::ZoneId) -> std::time::Duration + Send + Sync>,
    close: Box<dyn Fn(&zone::ZoneId) + Send + Sync>,
    open: Box<dyn Fn(&zone::ZoneId) + Send + Sync>,
}

impl crate::command::UpdatesWaiting for Queue {
    fn waiting(&self, zone: &zone::ZoneId) -> usize {
        (self.waiting)(zone)
    }

    fn longest(&self, zone: &zone::ZoneId) -> std::time::Duration {
        (self.longest)(zone)
    }

    fn close(&self, zone: &zone::ZoneId) {
        (self.close)(zone);
    }

    fn open(&self, zone: &zone::ZoneId) {
        (self.open)(zone);
    }

    fn doubt(&self, _: &zone::ZoneId) -> crate::DoubtShare {
        Box::new(())
    }

    fn in_doubt(&self, _: &zone::ZoneId) -> bool {
        false
    }
}

/// The manager of `dir` opened again as a start opens it: recovered, with what the recovery
/// did, then replayed and published.
fn started(dir: &tempfile::TempDir) -> (ConfigManager, Arc<Live>, crate::command::Recovered) {
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    let recovered = manager.recover(UnixSeconds::new(190)).unwrap();
    replay_start(&manager, &live);
    (manager, live, recovered)
}

/// A thaw whose generation is active and whose append failed, so its journal ends in its
/// freeze, as a crash between the flip and the append leaves it.
pub(in crate::command) fn thaw_not_appended() -> (tempfile::TempDir, zone::journal::Frozen) {
    let (dir, manager, _live, frozen) = frozen_serving();
    crate::command::zone_files::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
    manager
        .submit(
            thaw_command(
                "thaw-1",
                records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
                thaw_of(frozen, frozen.serial.plus(1).value()),
            ),
            UnixSeconds::new(400),
        )
        .unwrap();
    assert_eq!(
        journal_of(&dir).last().unwrap().kind,
        zone::journal::Kind::Freeze
    );
    (dir, frozen)
}

/// The journal of `dir` written again with the id `id` and the replacement `replacement` in its
/// header, and the same transactions, with `serial` as the serial of its last freeze where
/// given.
fn rewrite_journal(
    dir: &tempfile::TempDir,
    id: [u8; 16],
    replacement: Option<zone::journal::Replacement>,
    serial: Option<u32>,
) {
    let reading = zone::journal::read(&std::fs::read(journal(dir)).unwrap()).unwrap();
    let mut out = Vec::new();
    Header {
        id: zone::journal::JournalId::new(id),
        replacement,
        ..reading.header
    }
    .write(&mut out);
    let last = reading.transactions.len() - 1;
    for (at, (transaction, _)) in reading.transactions.iter().enumerate() {
        let mut transaction = transaction.clone();
        if at == last
            && let Some(serial) = serial
        {
            transaction.serial_before = Serial::new(serial);
            transaction.serial_after = Serial::new(serial);
        }
        transaction.write(&mut out).unwrap();
    }
    std::fs::write(journal(dir), out).unwrap();
}

/// An empty journal of zone `example-test` that the ledger records in place, as an earlier
/// start left it, then gone from the disk. The next start serves the files of the zone. Gives
/// the id of the journal that went.
#[cfg(debug_assertions)]
pub(in crate::command) fn missing_in_place(
    dir: &tempfile::TempDir,
    manager: &ConfigManager,
) -> zone::journal::JournalId {
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let revision = manager.generations.current().unwrap().unwrap();
    manager
        .control
        .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
        .unwrap();
    Journal::create(&dir.path().join("state").join(crate::ZONES_DIR), &header).unwrap();
    manager.control.record_in_place(header.id.octets()).unwrap();
    std::fs::remove_file(journal(dir)).unwrap();
    header.id
}

/// A generation that takes away the update policy of `example.test`.
fn without_policy(manager: &ConfigManager, now: i64) {
    generation(
        manager,
        "no-policy",
        crate::command::tests::replace(
            "zones/example-test/zone.toml",
            "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
        ),
        now,
    );
}

/// The manager of a start over the state root of `dir`, in the order of the binary. First the
/// recovery, then `before`, as the reconcile of the start. That can publish a generation with
/// its journals replayed. Last `replay_and_publish`, the method the binary calls, with a
/// publish to `live`.
pub(in crate::command) fn restarted_with(
    dir: &tempfile::TempDir,
    before: impl FnOnce(&ConfigManager),
) -> (ConfigManager, Arc<Live>, Replayed) {
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.recover(UnixSeconds::new(190)).unwrap();
    before(&manager);
    let replayed = replay_start(&manager, &live);
    (manager, live, replayed)
}

/// `replay_and_publish` on the running revision, with a publish to `live`.
fn replay_start(manager: &ConfigManager, live: &Arc<Live>) -> Replayed {
    let running = manager.generations.current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), crate::command::CommandError>(())
        })
        .unwrap()
}

/// [`restarted`], with what the recovery of that one start did.
pub(in crate::command) fn restarted_recovered(
    dir: &tempfile::TempDir,
) -> (
    ConfigManager,
    Arc<Live>,
    Replayed,
    crate::command::Recovered,
) {
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    let recovered = manager.recover(UnixSeconds::new(190)).unwrap();
    let replayed = replay_start(&manager, &live);
    (manager, live, replayed, recovered)
}

pub(in crate::command) fn restarted(
    dir: &tempfile::TempDir,
) -> (ConfigManager, Arc<Live>, Replayed) {
    restarted_with(dir, |_| {})
}

/// Whether the zone that `live` serves holds a record at `label.example.test`.
fn serves(live: &Live, label: &str) -> bool {
    let name = dns_proto::Name::from_text(&format!("{label}.example.test")).unwrap();
    live.load()
        .zones
        .iter()
        .any(|zone| zone.holds().any(|record| record.name == name))
}

fn example_test() -> zone::ZoneId {
    zone::ZoneId::new("example-test").unwrap()
}

/// 2026-10-16 12:00:00 UTC, in seconds since 1970.
const NOON: i64 = 1_792_152_000;

/// A generation whose `server.toml` names `scheme` in `[zones]`.
fn scheme(manager: &ConfigManager, name: &str, scheme: &str, now: i64) {
    let text = format!("[zones]\nserial = \"{scheme}\"\n");
    generation(
        manager,
        name,
        crate::command::tests::replace("server.toml", &text),
        now,
    );
}

/// A zone whose marked journal was made again as a remake: the first update makes journal 1,
/// a generation marks it, and the ledger records a remake of it. `write` puts the file of the
/// remake in place. Gives the id of the remake and the ledger.
fn remade(
    in_place: bool,
    write: impl FnOnce(&std::path::Path, &Header, &[u8]),
) -> (tempfile::TempDir, [u8; 16], state::ControlStore) {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "note", note(), 250);
    let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
    let revision = manager.generations.current().unwrap().unwrap();
    drop(manager);
    let old = std::fs::read(journal(&dir)).unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: Some(zone::journal::Replacement::Remake {
            from: Some(zone::journal::JournalId::new(first)),
        }),
    };
    let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
    let remake = state::Replacement::Remake { from: Some(first) };
    ledger
        .record_replacement(
            header.id.octets(),
            "example-test",
            0,
            [0; 32],
            revision,
            remake,
            state::FreezeRead::Unread,
        )
        .unwrap();
    if in_place {
        ledger.record_in_place(header.id.octets()).unwrap();
    }
    write(
        &dir.path().join("state").join(crate::ZONES_DIR),
        &header,
        &old,
    );
    (dir, header.id.octets(), ledger)
}

/// A note at `name`, a change of the configuration that touches no zone.
fn note_at(name: &str) -> Payload {
    Payload::CreateFile {
        path: std::path::PathBuf::from(format!("notes/{name}.md")),
        content: "x\n".into(),
    }
}

/// The marks of the zone in the running generation.
fn running_marks(manager: &ConfigManager) -> crate::generation::ZoneMarks {
    let revision = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(revision).unwrap().unwrap();
    assert!(record.unmarked.is_empty(), "{:?}", record.unmarked);
    assert_eq!(record.journals.len(), 1, "{:?}", record.journals);
    record.journals[0].clone()
}

/// The marks of the zone in the running generation, and whether it lists the zone.
fn running_record(manager: &ConfigManager) -> (Vec<crate::generation::ZoneMarks>, Vec<String>) {
    let revision = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(revision).unwrap().unwrap();
    (record.journals, record.unmarked)
}

/// The manager of a journal command: the root opened with no server and no start.
fn stopped(dir: &tempfile::TempDir) -> ConfigManager {
    ConfigManager::open(&crate::command::tests::roots_of(dir)).unwrap()
}

/// A marked zone: an update makes journal 1, and a generation marks it. Gives its id.
fn marked() -> (tempfile::TempDir, [u8; 16]) {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "note", note(), 250);
    let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
    (dir, first)
}

/// The reading of the start of zone `example-test`, as `decide_remake` runs it.
fn reading_of(manager: &ConfigManager) -> Result<OneReplay, Stop> {
    let revision = manager.generations.current().unwrap().unwrap();
    let snapshot = crate::command::tests::served_of(manager, revision.value());
    let served = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .clone();
    let record = manager.recorded_generation(revision).unwrap().unwrap();
    let zones = manager.roots.state.path.join(crate::ZONES_DIR);
    manager.replay_one(
        &zones,
        &served,
        ZoneRecord::in_generation(&record, &example_test()),
        revision.value(),
        ReadFor::Start,
    )
}

/// A remake of a lost marked journal: decided and made with the server stopped, as the command
/// runs it. `last` stops after that step, as a crash would. Gives the decision.
fn remake_lost(dir: &tempfile::TempDir, name: &str, last: u8) -> RemakeDecision {
    let manager = stopped(dir);
    let decided = manager.stopped().decide_remake(&example_test()).unwrap();
    if let RemakeDecision::Remake(remake) = &decided {
        // A command of the command line records the user, as the other commands do.
        let origin = tadoru_core::ChangeOrigin::Api {
            user: "operator".into(),
        };
        let id = id(name);
        let command = state::JournalCommand {
            id: &id,
            origin: &origin,
            by: &tadoru_core::Acting::server(),
            summary: "zone journal remake example-test",
            now: UnixSeconds::new(500),
        };
        manager.make_remake_through(remake, &command, last).unwrap();
    }
    decided
}

/// A marked zone whose journal holds transactions 1 to 3, marked at 0 and 3, with what `case`
/// leaves of its file: the last frame `damaged`, the last frame `short`, or the file whole.
/// Gives the id of the journal.
fn three(case: &str) -> (tempfile::TempDir, [u8; 16]) {
    let (dir, manager, _live) = serving();
    for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2), ("u3", "c", 3)] {
        manager
            .zones()
            .submit_update(command(name, add(label, last)), UnixSeconds::new(200))
            .unwrap();
    }
    generation(&manager, "note", note(), 250);
    let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    match case {
        "damaged" => *bytes.last_mut().unwrap() ^= 1,
        "short" => bytes.truncate(bytes.len() - 10),
        _ => {}
    }
    std::fs::write(journal(&dir), &bytes).unwrap();
    (dir, first)
}

/// Give the record of the running revision a base mark and a head mark of the zone in
/// `journal`, each a sequence and a checksum, in place of its marks or its entry as unmarked.
#[cfg(debug_assertions)]
fn set_marks(
    manager: &ConfigManager,
    journal: [u8; 16],
    base: (u64, [u8; 32]),
    head: (u64, [u8; 32]),
) {
    let revision = manager.generations.current().unwrap().unwrap();
    let mut record = manager.recorded_generation(revision).unwrap().unwrap();
    let mark = |(sequence, checksum)| crate::generation::JournalMark {
        journal,
        sequence,
        checksum,
    };
    record.journals = vec![crate::generation::ZoneMarks {
        zone: "example-test".into(),
        base: mark(base),
        head: mark(head),
    }];
    record.unmarked.retain(|zone| zone != "example-test");
    manager
        .control
        .lock_for_tests()
        .execute(
            "UPDATE commands SET generation = ?1 WHERE revision = ?2",
            (
                record.to_bytes().unwrap(),
                i64::try_from(revision.value()).unwrap(),
            ),
        )
        .unwrap();
}

/// A journal of four frames, of which the second adds an alias where the first added an
/// address, the third removes the address, and the fourth differs from the head mark of the
/// running revision. Gives the directory and the id of the journal.
#[cfg(debug_assertions)]
fn mended_four() -> (tempfile::TempDir, [u8; 16]) {
    let (dir, manager, _live) = serving();
    for (name, label, last) in [
        ("u1", "a", 1),
        ("u2", "b", 2),
        ("u3", "c", 3),
        ("u4", "d", 4),
    ] {
        manager
            .zones()
            .submit_update(command(name, add(label, last)), UnixSeconds::new(200))
            .unwrap();
    }
    generation(&manager, "note", note(), 250);
    let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
    drop(manager);
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
    let mut frames: Vec<Transaction> = reading
        .transactions
        .iter()
        .map(|(transaction, _)| transaction.clone())
        .collect();
    let address = frames[0]
        .added
        .iter()
        .find(|added| added.record.record_type() == dns_proto::RecordType::A)
        .unwrap()
        .record
        .clone();
    let alias = dns_proto::Record {
        rdata: dns_proto::RData::Cname(dns_proto::Name::from_text("b.example.test").unwrap()),
        ..address.clone()
    };
    frames[1]
        .added
        .retain(|added| added.record.record_type() == dns_proto::RecordType::SOA);
    frames[1].added.push(zone::journal::Added {
        record: alias,
        refreshed: None,
        how: zone::journal::Addition::New,
    });
    frames[2].removed.push(zone::journal::Removed {
        record: address,
        how: zone::journal::Removal::Deleted,
    });
    std::fs::remove_file(journal(&dir)).unwrap();
    let mut again = Journal::create(&zones, &reading.header).unwrap();
    for transaction in &frames {
        again.append(transaction).unwrap();
    }
    drop(again);
    set_marks(&stopped(&dir), first, (0, [0; 32]), (4, [9; 32]));
    (dir, first)
}

/// A cut of zone `example-test` at `at`, or at its default point, decided and made with the
/// server stopped, as the command runs it. `last` stops after that step, as a crash would.
/// Gives the decision.
fn cut_at(dir: &tempfile::TempDir, at: Option<u64>, name: &str, last: u8) -> CutDecision {
    let manager = stopped(dir);
    let decided = manager.stopped().decide_cut(&example_test(), at).unwrap();
    if let CutDecision::Cut(cut) = &decided {
        let origin = tadoru_core::ChangeOrigin::Api {
            user: "operator".into(),
        };
        let id = id(name);
        let command = state::JournalCommand {
            id: &id,
            origin: &origin,
            by: &tadoru_core::Acting::server(),
            summary: "zone journal cut example-test",
            now: UnixSeconds::new(500),
        };
        manager.make_cut_through(cut, &command, last).unwrap();
    }
    decided
}

/// The audit rows of the cut commands.
#[cfg(debug_assertions)]
fn cut_rows(dir: &tempfile::TempDir) -> i64 {
    stopped(dir)
        .control
        .lock_for_tests()
        .query_row(
            "SELECT count(*) FROM commands WHERE summary = 'zone journal cut example-test'",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// `recovered` runs the recovery of a start over the state root of `dir`, with no server.
fn recovered(dir: &tempfile::TempDir) -> crate::command::Recovered {
    stopped(dir).recover(UnixSeconds::new(190)).unwrap()
}

/// The update `rest` at `owner` in the zone `apex`, both in wire form, `owner` relative.
pub(in crate::command) fn update_in(apex: &[u8], rest: &[u8], owner: &[u8]) -> Update<'static> {
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    bytes.extend_from_slice(apex);
    bytes.extend_from_slice(&[0, 6, 0, 1]);
    bytes.extend_from_slice(owner);
    bytes.extend_from_slice(apex);
    bytes.extend_from_slice(rest);
    Update::parse(&bytes).unwrap().into_owned()
}

pub(in crate::command) const OTHER: &[u8] = b"\x05other\x04test\x00";

pub(in crate::command) fn command_other(name: &str, update: Update<'static>) -> Command {
    Command {
        id: id(name),
        origin: ChangeOrigin::DynamicUpdate {
            zone: "other-test".into(),
        },
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ZoneUpdate {
            zone: other_test(),
            update,
            sender: zone::Sender::new(sender(), zone::Transport::Stream),
            transport: Transport::Tcp,
        },
    }
}

/// A second zone, `other.test`, whose `mail` is an alias of `ns`.
fn add_other(manager: &ConfigManager) {
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    generation(
        manager,
        "add-other",
        Payload::Batch(vec![
            files("zone.toml", &meta("other.test")),
            files(
                "records.zone",
                "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. (1 3600 600 604800 300)\n\
                 @ IN NS ns.other.test.\nns IN A 192.0.2.2\nmail IN CNAME ns.other.test.\n",
            ),
        ]),
        120,
    );
}

fn other_test() -> zone::ZoneId {
    zone::ZoneId::new("other-test").unwrap()
}

/// The state of the test above where the journal mends the rule, with the last frame of the
/// journal of `other.test` then damaged. The start stops `other.test`, and the MX of
/// `example.test` at `mail.other.test` stays in the files.
fn mended_then_damaged() -> tempfile::TempDir {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let delete = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
    manager
        .zones()
        .submit_update(command_other("o1", delete), UnixSeconds::new(200))
        .unwrap();
    let address = update_in(OTHER, &address_record(25), b"\x04mail");
    manager
        .zones()
        .submit_update(command_other("o2", address), UnixSeconds::new(201))
        .unwrap();
    let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
    let edit = crate::command::tests::replace("zones/example-test/records.zone", &records);
    generation(&manager, "mx", edit, 300);
    drop(manager);
    damage_other(&dir);
    dir
}

/// The refusal of a journal command is `Refused`, and names `rule`.
fn refused_with<T: std::fmt::Debug>(outcome: Result<T, JournalCommandError>, rule: &str) {
    match outcome {
        Err(JournalCommandError::Refused(reason)) => {
            assert!(reason.contains(rule), "{reason}");
        }
        other => panic!("a refusal that names {rule}: {other:?}"),
    }
}

/// The journal of `other.test` takes two updates, and its last frame is then damaged, so the
/// start stops the zone.
fn other_stopped(dir: &tempfile::TempDir, manager: ConfigManager) {
    for (name, last) in [("m1", 26), ("m2", 27)] {
        let more = update_in(OTHER, &address_record(last), b"\x04more");
        manager
            .zones()
            .submit_update(command_other(name, more), UnixSeconds::new(200))
            .unwrap();
    }
    drop(manager);
    damage_other(dir);
}

/// The A record 192.0.2.`last`, from its type on.
fn address_record(last: u8) -> [u8; 14] {
    [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last]
}

/// Flip an octet in the last transaction of the journal of `other.test`, so the start stops it.
fn damage_other(dir: &tempfile::TempDir) {
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let path = zones.join("other-test").join(FILE);
    let mut bytes = std::fs::read(&path).unwrap();
    let at = bytes.len() - 40;
    bytes[at] ^= 0x01;
    std::fs::write(&path, &bytes).unwrap();
}

/// Hold that the start stopped `other.test` alone and kept the replay of `example.test`.
fn other_alone_stopped(replayed: &Replayed) {
    let stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.clone()).collect();
    assert_eq!(stopped, [other_test()]);
    let kept = replayed
        .replayed
        .iter()
        .any(|(id, _)| *id == example_test());
    assert!(kept, "{:?}", replayed.replayed);
}

/// The MX of `example.test` at `mail.other.test`, which the files of `other.test` hold as an
/// alias.
fn mx_at_other_mail() -> Update<'static> {
    let mut mx = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0, 19, 0, 10];
    mx.extend_from_slice(b"\x04mail");
    mx.extend_from_slice(OTHER);
    update(&mx, b"\x02mx")
}

/// A manager that serves `example.test` and `other.test`, where an update of `other.test`
/// made `alias.other.test` an alias and its publish panicked. The journal holds the alias,
/// the zone served lacks it, and the head of `other.test` is `Unsettled`.
pub(in crate::command) fn unsettled_alias() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let (armed, hook) = armed_hook();
    let manager = manager.with_live(Arc::clone(&live)).with_zones_commit(hook);
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    let batch = vec![
        files("zone.toml", ZONE_META),
        files("records.zone", ZONE_RECORDS),
    ];
    generation(&manager, "add-zone", Payload::Batch(batch), 100);
    add_other(&manager);
    let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 15];
    alias.extend_from_slice(b"\x02ns\x05other\x04test\x00");
    let alias = command_other("o1", update_in(OTHER, &alias, b"\x05alias"));
    unsettle(&manager, &armed, alias);
    assert!(!holds_new_named(&live, "alias.other.test"));
    (dir, manager, live)
}

use std::sync::atomic::AtomicBool;

/// A zones hook that panics once each time `armed` is set.
fn armed_hook() -> (Arc<AtomicBool>, Box<dyn settings::live::ZonesCommitted>) {
    use std::sync::atomic::Ordering;
    let armed = Arc::new(AtomicBool::new(false));
    let set = Arc::clone(&armed);
    let hook = Box::new(move |_: &Arc<zone::Zones>| {
        if set.swap(false, Ordering::SeqCst) {
            panic!("a zones hook that fails once");
        }
    });
    (armed, hook)
}

/// Submit `command` with the hook armed, so its publish panics and its zone is `Unsettled`.
fn unsettle(manager: &ConfigManager, armed: &AtomicBool, command: Command) {
    use std::sync::atomic::Ordering;
    let Payload::ZoneUpdate { zone, .. } = command.payload.clone() else {
        panic!("an update");
    };
    armed.store(true, Ordering::SeqCst);
    let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager
            .zones()
            .submit_update(command, UnixSeconds::new(200))
    }));
    assert!(first.is_err(), "the hook panicked");
    assert!(matches!(manager.head(&zone), Some(Head::Unsettled { .. })));
}

/// A zone `<label>.test` with a cut at `iot`, added by a generation at `now`.
fn add_cut_zone(manager: &ConfigManager, label: &str, now: i64) {
    let files = |name: &str, content: String| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{label}-test/{name}")),
        content,
    };
    generation(
        manager,
        &format!("add-{label}"),
        Payload::Batch(vec![
            files("zone.toml", meta(&format!("{label}.test"))),
            files(
                "records.zone",
                format!(
                    "$TTL 300\n@ IN SOA ns.{label}.test. admin.{label}.test. \
                     (1 3600 600 604800 300)\n@ IN NS ns.{label}.test.\n\
                     ns IN A 192.0.2.3\niot IN NS ns.iot.{label}.test.\n\
                     ns.iot IN A 192.0.2.53\n"
                ),
            ),
        ]),
        now,
    );
}

/// An update of `<label>.test` that deletes its cut at `iot`, then a generation with a
/// `[[forward]]` under the cut of each zone in `labels`. The generation is checked against its
/// files alone, which still hold the cuts. The replay of each of those zones at the start then
/// breaks a check.
fn forward_under_deleted_cuts(manager: &ConfigManager, labels: &[&str]) {
    let mut forwards = String::new();
    for (at, label) in labels.iter().enumerate() {
        let apex = [
            &[u8::try_from(label.len()).unwrap()],
            label.as_bytes(),
            b"\x04test\x00",
        ]
        .concat();
        let zone = format!("{label}-test");
        let command = Command {
            id: id(&format!("cut-{label}")),
            origin: ChangeOrigin::DynamicUpdate { zone: zone.clone() },
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: Payload::ZoneUpdate {
                zone: zone::ZoneId::new(&zone).unwrap(),
                update: update_in(&apex, &[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot"),
                sender: zone::Sender::new(sender(), zone::Transport::Stream),
                transport: Transport::Tcp,
            },
        };
        let now = 230 + i64::try_from(at).unwrap();
        manager
            .zones()
            .submit_update(command, UnixSeconds::new(now))
            .unwrap();
        forwards.push_str(&format!(
            "[[forward]]\nsuffix = \"iot.{label}.test\"\nto = [\"192.0.2.53\"]\n"
        ));
    }
    generation_of_files(
        manager,
        "forward",
        crate::command::tests::replace("server.toml", &forwards),
        260,
    );
}

/// A start over `dir` in the order of `restarted`, with the settings of `server` in place of
/// those of the generation. No generation holds a set that its check refuses, so a test of what
/// the start itself checks builds that set here.
fn started_with_server(
    dir: &tempfile::TempDir,
    server: &str,
) -> (Arc<Live>, Result<Replayed, crate::command::CommandError>) {
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.recover(UnixSeconds::new(190)).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    let mut snapshot = manager.snapshot_of(running).unwrap();
    let raw: settings::raw::Server = toml::from_str(server).unwrap();
    let path = std::path::Path::new(settings::server::FILE);
    snapshot.server = settings::server::Server::validate(raw, path).unwrap();
    let replayed = manager.zones().replay_and_publish(snapshot, |snapshot| {
        live.publish(snapshot);
        Ok::<(), crate::command::CommandError>(())
    });
    (live, replayed)
}

/// A `[[forward]]` at `iot.example.test`, a name inside `example.test` without a cut.
const FORWARD: &str = "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n";

/// An update of `example.test` that adds a cut at `iot`, then a generation with [`FORWARD`].
fn forward_at_added_cut(manager: &ConfigManager) {
    let mut cut = vec![0, 2, 0, 1, 0, 0, 1, 0x2c, 0, 16];
    cut.extend_from_slice(b"\x02ns\x07example\x03org\x00");
    manager
        .zones()
        .submit_update(
            command("cut", update(&cut, b"\x03iot")),
            UnixSeconds::new(200),
        )
        .unwrap();
    let forward = crate::command::tests::replace("server.toml", FORWARD);
    generation(manager, "forward", forward, 260);
}

/// `zone.toml` of `example.test` with a second update rule, and the same apex.
#[cfg(debug_assertions)]
fn policy_meta() -> String {
    format!(
        "{ZONE_META}[[update.allow]]\nfrom = [\"192.0.2.0/24\"]\nnames = [\"*.example.test\"]\n\
         types = [\"A\"]\n"
    )
}

/// Stage `files` over `parent` with `marks` as the command `staged`, and stop there, as a crash
/// before the flip does. Gives the revision of the staged generation.
#[cfg(debug_assertions)]
fn left_staged(
    manager: &ConfigManager,
    parent: u64,
    files: &crate::generation::FileSet,
    marks: crate::generation::Marks,
) -> u64 {
    let Outcome::Recorded(revision) = manager
        .control
        .record(
            &id("staged"),
            &ChangeOrigin::Filesystem,
            &tadoru_core::Acting::server(),
            "an edit",
            UnixSeconds::new(300),
        )
        .unwrap()
    else {
        panic!("a new identifier");
    };
    let staged = manager
        .generations
        .stage_with_marks(
            revision,
            Some(Revision::new(parent)),
            files,
            Vec::new(),
            marks,
        )
        .unwrap();
    let bytes = staged.generation().to_bytes().unwrap();
    drop(staged);
    manager.control.stage_again_for_tests(&id("staged"), &bytes);
    revision.value()
}

/// The marks that `revision` records.
#[cfg(debug_assertions)]
fn marks_of(manager: &ConfigManager, revision: u64) -> crate::generation::Marks {
    let record = manager
        .recorded_generation(Revision::new(revision))
        .unwrap()
        .unwrap();
    crate::generation::Marks {
        zones: record.journals,
        unmarked: record.unmarked,
        thaws: Vec::new(),
        moves: Vec::new(),
        catalogs: Default::default(),
    }
}

/// A generation that puts `extra` after the records of `example.test` in its file.
fn with_records(manager: &ConfigManager, extra: &str) {
    generation(
        manager,
        "records",
        crate::command::tests::replace(
            "zones/example-test/records.zone",
            &format!("{ZONE_RECORDS}{extra}"),
        ),
        110,
    );
}

/// An MX record of preference 10 that names `mail` in the zone `apex`, in wire form from the
/// type on.
fn mx_to(apex: &[u8]) -> Vec<u8> {
    let target = [b"\x04mail".as_slice(), apex].concat();
    let length = u8::try_from(2 + target.len()).unwrap();
    let mut rest = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0, length, 0, 10];
    rest.extend_from_slice(&target);
    rest
}

/// The update `update` of the zone `<label>.test`.
pub(in crate::command) fn command_in(label: &str, name: &str, update: Update<'static>) -> Command {
    let zone = format!("{label}-test");
    Command {
        id: id(name),
        origin: ChangeOrigin::DynamicUpdate { zone: zone.clone() },
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ZoneUpdate {
            zone: zone::ZoneId::new(&zone).unwrap(),
            update,
            sender: zone::Sender::new(sender(), zone::Transport::Stream),
            transport: Transport::Tcp,
        },
    }
}

/// The updates that make `example.test` and `other.test` need each other's replay: each
/// turns its `mail` from an alias into an address, and each names the other's `mail` in an
/// MX record once that host is an address.
fn need_each_other(manager: &ConfigManager) {
    with_records(manager, "mail IN CNAME ns.example.test.\n");
    let delete_alias = || [0, 5, 0, 255, 0, 0, 0, 0, 0, 0];
    let address = |last: u8| [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last];
    manager
        .zones()
        .submit_update(
            command("e1", update(&delete_alias(), b"\x04mail")),
            UnixSeconds::new(200),
        )
        .unwrap();
    manager
        .zones()
        .submit_update(
            command("e2", update(&address(25), b"\x04mail")),
            UnixSeconds::new(201),
        )
        .unwrap();
    let mx = update_in(OTHER, &mx_to(b"\x07example\x04test\x00"), b"\x02mx");
    manager
        .zones()
        .submit_update(command_other("o1", mx), UnixSeconds::new(202))
        .unwrap();
    let alias = update_in(OTHER, &delete_alias(), b"\x04mail");
    manager
        .zones()
        .submit_update(command_other("o2", alias), UnixSeconds::new(203))
        .unwrap();
    let other_address = update_in(OTHER, &address(26), b"\x04mail");
    manager
        .zones()
        .submit_update(command_other("o3", other_address), UnixSeconds::new(204))
        .unwrap();
    manager
        .zones()
        .submit_update(
            command("e3", update(&mx_to(OTHER), b"\x02mx")),
            UnixSeconds::new(205),
        )
        .unwrap();
}

/// Two updates, then one octet flipped inside the second frame, so the start finds the journal
/// damaged.
fn damaged_journal() -> tempfile::TempDir {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(201))
        .unwrap();
    drop(manager);
    let path = journal(&dir);
    let mut damaged = std::fs::read(&path).unwrap();
    let at = damaged.len() - 40;
    damaged[at] ^= 0x01;
    std::fs::write(&path, &damaged).unwrap();
    dir
}

/// What the live snapshot says about `example.test`: `None` where it holds no such zone,
/// `Some(None)` where the zone answers, and `Some(Some(reason))` where the zone is stopped.
fn stop_of(live: &Live) -> Option<Option<String>> {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .map(|zone| zone.stopped().map(str::to_owned))
}

/// A journal of `example.test` made by hand, with no row in the ledger.
#[cfg(debug_assertions)]
pub(in crate::command) fn hand_made_journal(dir: &tempfile::TempDir) {
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::ZONES_DIR), &header).unwrap();
}

/// Abort each insert into `table` of the ledger of `manager`, as a fault of the ledger.
#[cfg(debug_assertions)]
fn refuse_inserts(manager: &ConfigManager, table: &str) {
    manager
        .control
        .lock_for_tests()
        .execute_batch(&format!(
            "CREATE TRIGGER no_{table} BEFORE INSERT ON {table}
             BEGIN SELECT RAISE(ABORT, 'no {table}'); END;"
        ))
        .unwrap();
}

fn holds_new_named(live: &Live, text: &str) -> bool {
    let name = dns_proto::Name::from_text(text).unwrap();
    live.load()
        .zones
        .iter()
        .any(|zone| zone.holds().any(|record| record.name == name))
}

/// Whether the update was refused, because the zone `example-test` is stopped for a reason
/// with `words`. The check of the generation before the update stops such a zone, as the start
/// does. After a generation checked against its files alone, `bound` refuses the update
/// instead, as lost.
fn refused_and_stopped(
    manager: &ConfigManager,
    error: &UpdateFailed,
    files_alone: bool,
    words: &str,
) -> bool {
    let UpdateFailed::Failed { reason } = error else {
        return false;
    };
    if files_alone {
        return reason.contains("lost");
    }
    let states = manager
        .zones()
        .zone_states(&manager.live().unwrap().snapshot());
    reason.contains("is stopped")
        && reason.contains(words)
        && states.iter().any(|(id, state, why)| {
            *id == example_test() && *state == ZoneState::Stopped && why.contains(words)
        })
}

/// The generation `note`, with the replay or checked against its files alone.
fn note_of(manager: &ConfigManager, files_alone: bool) {
    match files_alone {
        true => generation_of_files(manager, "note", note(), 250),
        false => generation(manager, "note", note(), 250),
    }
}

/// A journal of zone `example-test` under `dir` with one transaction that names `command`.
#[cfg(debug_assertions)]
fn journal_naming(dir: &tempfile::TempDir, command: &str) -> JournalPlace {
    let header = Header {
        zone: zone::ZoneId::new("example-test").unwrap(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let mut journal = Journal::create(&zones, &header).unwrap();
    journal
        .append(&Transaction {
            kind: Kind::Change,
            sequence: 1,
            serial_before: Serial::new(1),
            serial_after: Serial::new(2),
            time: 1,
            command: command_digest(&id(command)),
            removed: Vec::new(),
            added: Vec::new(),
            noted: Vec::new(),
        })
        .unwrap();
    JournalPlace {
        journal: header.id.octets(),
        sequence: 1,
    }
}

fn origin() -> tadoru_core::ChangeOrigin {
    ChangeOrigin::DynamicUpdate {
        zone: "example-test".into(),
    }
}

fn wanted(names: &[&str]) -> std::collections::HashSet<[u8; 16]> {
    names.iter().map(|name| command_digest(&id(name))).collect()
}

/// A manager that serves ten zones of 100,000 records, `zone::MAX_SET_RECORDS` in all, for the
/// measures below. Each zone holds the SOA, the NS of its apex and its address, and its hosts,
/// and its policy lets [`sender`] change it. The first update of `zone0` made its journal.
#[cfg(debug_assertions)]
struct Million {
    _dir: tempfile::TempDir,
    manager: ConfigManager,
    live: Arc<Live>,
    /// The time of the last command, in seconds.
    clock: i64,
}

#[cfg(debug_assertions)]
impl Million {
    const ZONES: usize = 10;
    const HOSTS: usize = zone::MAX_RECORDS - 3;

    fn apex(at: usize) -> String {
        format!("zone{at}.test")
    }

    /// The address that host `host` starts with.
    fn address(host: usize) -> std::net::Ipv4Addr {
        std::net::Ipv4Addr::from(0x0a00_0000 + u32::try_from(host).expect("a host number"))
    }

    /// The name of host `host` of `zone0`.
    fn owner(host: usize) -> String {
        format!("host{host}.group{}.{}", host % 100, Self::apex(0))
    }

    fn id() -> zone::ZoneId {
        zone::ZoneId::new("zone0").expect("an id")
    }

    /// The set, served, and the first update of `zone0`.
    fn new() -> Self {
        let started = std::time::Instant::now();
        let (dir, manager) = manager();
        let live = Arc::new(Live::starting());
        let manager = manager.with_live(Arc::clone(&live));
        let mut files = Vec::new();
        for at in 0..Self::ZONES {
            let origin = Self::apex(at);
            let mut records = format!(
                "$TTL 300\n\
                 @ IN SOA ns.{origin}. admin.{origin}. ( 1 3600 600 604800 300 )\n\
                 @ IN NS  ns.{origin}.\n\
                 ns IN A 192.0.2.1\n"
            );
            for host in 0..Self::HOSTS {
                records.push_str(&format!(
                    "host{host}.group{} IN A {}\n",
                    host % 100,
                    Self::address(host)
                ));
            }
            let path = |name: &str| std::path::PathBuf::from(format!("zones/zone{at}/{name}"));
            files.push(Payload::CreateFile {
                path: path("zone.toml"),
                content: meta(&origin),
            });
            files.push(Payload::CreateFile {
                path: path("records.zone"),
                content: records,
            });
        }
        manager
            .submit(
                Command {
                    id: id("add-zones"),
                    origin: ChangeOrigin::Filesystem,
                    authority: tadoru_core::rights::Authority::Server,
                    acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload: Payload::Batch(files),
                },
                UnixSeconds::new(100),
            )
            .expect("the generation of one million records");
        let held: usize = live
            .snapshot()
            .zones
            .iter()
            .filter(|zone| zone.origin() == Origin::Operator)
            .map(|zone| zone.holds().count())
            .sum();
        assert_eq!(held, zone::MAX_SET_RECORDS, "the records of the set");
        println!(
            "setup: the generation of the set took {:?}",
            started.elapsed()
        );
        let mut million = Self {
            _dir: dir,
            manager,
            live,
            clock: 200,
        };
        // The first update makes the journal, which every later one opens.
        million.apply("first", Self::moved(0, 0));
        million
    }

    /// One record of the update section: of class IN with a lifetime of 300, or of class NONE,
    /// which deletes that record.
    fn record(name: &str, class: dns_proto::Class, rdata: dns_proto::RData<'static>) -> Vec<u8> {
        let ttl = if class == dns_proto::Class::IN {
            300
        } else {
            0
        };
        let mut out = Vec::new();
        dns_proto::Record::new(
            dns_proto::Name::from_text(name).expect("a name"),
            class,
            dns_proto::Ttl::new(ttl).expect("a lifetime"),
            rdata,
        )
        .write(&mut out)
        .expect("a record");
        out
    }

    /// An update of `zone0` with these records in its update section.
    fn message(records: &[Vec<u8>]) -> Update<'static> {
        let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0];
        bytes.extend_from_slice(&u16::try_from(records.len()).expect("a count").to_be_bytes());
        bytes.extend_from_slice(&[0, 0]);
        dns_proto::Name::from_text(&Self::apex(0))
            .expect("the apex")
            .write(&mut bytes);
        bytes.extend_from_slice(&[0, 6, 0, 1]);
        for record in records {
            bytes.extend_from_slice(record);
        }
        Update::parse(&bytes).expect("an update").into_owned()
    }

    /// Host `host` moves from the address it started with to 192.168.x.y, numbered by `step`:
    /// its record goes and the new one comes, so the zone keeps its size.
    fn moved(host: usize, step: usize) -> Update<'static> {
        let next =
            std::net::Ipv4Addr::from(0xc0a8_0000 + u32::try_from(step).expect("a step number"));
        Self::message(&[
            Self::record(
                &Self::owner(host),
                dns_proto::Class::NONE,
                dns_proto::RData::A(Self::address(host)),
            ),
            Self::record(
                &Self::owner(host),
                dns_proto::Class::IN,
                dns_proto::RData::A(next),
            ),
        ])
    }

    /// An add of a record that a host holds, which changes nothing.
    fn unchanged() -> Update<'static> {
        let host = Self::HOSTS / 2;
        Self::message(&[Self::record(
            &Self::owner(host),
            dns_proto::Class::IN,
            dns_proto::RData::A(Self::address(host)),
        )])
    }

    fn command(name: &str, update: Update<'static>) -> Command {
        Command {
            id: id(name),
            origin: ChangeOrigin::DynamicUpdate {
                zone: "zone0".into(),
            },
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: Payload::ZoneUpdate {
                zone: Self::id(),
                update,
                sender: zone::Sender::new(sender(), zone::Transport::Stream),
                transport: Transport::Tcp,
            },
        }
    }

    /// The time of the next command.
    fn tick(&mut self) -> i64 {
        self.clock += 1;
        self.clock
    }

    /// Send `update` as command `name`, which applies, and give the time it took. The
    /// command is built before the clock starts.
    fn apply(&mut self, name: &str, update: Update<'static>) -> std::time::Duration {
        let command = Self::command(name, update);
        let now = self.tick();
        let (took, done) = timed(|| {
            self.manager
                .zones()
                .submit_update(command, UnixSeconds::new(now))
        });
        assert_eq!(done.expect("an update"), UpdateDone::Applied);
        took
    }

    /// Hold that the journal of `zone0` has `total` transactions, and `after_base` of them after
    /// the base that the live revision records for it, so a phase runs on the journal that its
    /// label names.
    fn journal_holds(&self, total: usize, after_base: usize) {
        let zones = self.manager.roots.state.path.join(crate::ZONES_DIR);
        let (_, reading) =
            Journal::open_reading(&zones, &Self::id()).expect("the journal of zone0");
        let record = self
            .manager
            .recorded_generation(self.live.revision())
            .expect("the record of the live revision")
            .expect("a record of the live revision");
        let base = record
            .journals
            .iter()
            .find(|marks| marks.zone == "zone0")
            .map_or(0, |marks| marks.base.sequence);
        let after = reading
            .transactions
            .iter()
            .filter(|(transaction, _)| transaction.sequence > base)
            .count();
        assert_eq!(
            (reading.transactions.len(), after),
            (total, after_base),
            "the journal of zone0: its transactions, and those after the base {base}"
        );
    }
}

/// Print the median and the most of `times`, under `label`.
#[cfg(debug_assertions)]
fn report(label: &str, mut times: Vec<std::time::Duration>) {
    times.sort_unstable();
    let middle = times[times.len() / 2];
    let most = times[times.len() - 1];
    println!(
        "{label}: median {middle:?}, most {most:?}, {} runs",
        times.len()
    );
}

/// Run `step`, and give how long it took and what it gave. The clock stops before the caller
/// looks at the output or drops it, so neither counts.
#[cfg(debug_assertions)]
fn timed<T>(step: impl FnOnce() -> T) -> (std::time::Duration, T) {
    let started = std::time::Instant::now();
    let output = step();
    (started.elapsed(), output)
}

/// The journal of `dir` as a prune leaves it after its rename and before the ledger takes the
/// new base: header base `base`, with the checksum of that frame, and every frame past it, byte
/// for byte.
fn pruned_by_hand(dir: &tempfile::TempDir, base: u64) {
    let bytes = std::fs::read(journal(dir)).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    let checksum = reading
        .transactions
        .iter()
        .find(|(transaction, _)| transaction.sequence == base)
        .map(|(_, checksum)| *checksum)
        .unwrap();
    let header = Header {
        base,
        base_checksum: checksum,
        ..reading.header.clone()
    };
    let mut pruned = Vec::new();
    header.write(&mut pruned);
    for (transaction, _) in reading
        .transactions
        .iter()
        .filter(|(transaction, _)| transaction.sequence > base)
    {
        transaction.write(&mut pruned).unwrap();
    }
    std::fs::write(journal(dir), pruned).unwrap();
}

/// A marked zone whose checkpoint marks transaction 3, with one update after it, and its
/// journal as a prune to 3 left it before the ledger took the base. Gives the journal.
fn pruned_before_the_ledger() -> (tempfile::TempDir, [u8; 16]) {
    let (dir, manager, _live) = serving();
    for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2), ("u3", "c", 3)] {
        manager
            .zones()
            .submit_update(command(name, add(label, last)), UnixSeconds::new(200))
            .unwrap();
    }
    made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(300),
    ));
    manager
        .zones()
        .submit_update(command("u4", add("d", 4)), UnixSeconds::new(310))
        .unwrap();
    let journal = manager.control.places_of(&id("u4")).unwrap()[0].journal;
    drop(manager);
    pruned_by_hand(&dir, 3);
    (dir, journal)
}

/// The journal of `dir` with its header changed by `change`, and its frames as they are.
fn header_changed(dir: &tempfile::TempDir, change: impl FnOnce(&mut Header)) {
    let bytes = std::fs::read(journal(dir)).unwrap();
    let (mut header, length) = Header::read(&bytes).unwrap();
    change(&mut header);
    let mut changed = Vec::new();
    header.write(&mut changed);
    changed.extend_from_slice(&bytes[length..]);
    std::fs::write(journal(dir), changed).unwrap();
}

/// A marked zone with a checkpoint at 3 and an update after it, stopped. Gives the journal.
fn checkpointed_at_three() -> (tempfile::TempDir, [u8; 16]) {
    let (dir, manager, _live) = serving();
    for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2), ("u3", "c", 3)] {
        manager
            .zones()
            .submit_update(command(name, add(label, last)), UnixSeconds::new(200))
            .unwrap();
    }
    made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(300),
    ));
    manager
        .zones()
        .submit_update(command("u4", add("d", 4)), UnixSeconds::new(310))
        .unwrap();
    let journal = manager.control.places_of(&id("u4")).unwrap()[0].journal;
    (dir, journal)
}

/// A command at `received` whose transaction 5 the file of `dir` holds, for the recovery.
fn waiting_at_five(dir: &tempfile::TempDir) -> ConfigManager {
    let manager = stopped(dir);
    manager
        .control
        .record_without_revision(
            &id("u5"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(400),
        )
        .unwrap();
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (mut file, _) = Journal::open(&zones, &example_test()).unwrap();
    file.append(&Transaction {
        kind: Kind::Change,
        sequence: 5,
        serial_before: Serial::new(5),
        serial_after: Serial::new(6),
        time: 400,
        command: command_digest(&id("u5")),
        removed: Vec::new(),
        added: Vec::new(),
        noted: Vec::new(),
    })
    .unwrap();
    manager
}

/// A zone with five updates, a checkpoint that marks its journal at 5, `after` generations
/// after it, and one update more. With eleven, the revisions from before the checkpoint are
/// gone, so every kept revision marks 5. The lock of the prune is made, as the server makes it
/// at its start. Gives the manager, what it serves, and the journal.
fn checkpointed_then(after: u64) -> (tempfile::TempDir, ConfigManager, Arc<Live>, [u8; 16]) {
    let (dir, manager, live) = serving();
    for (name, label, last) in [
        ("u1", "a", 1),
        ("u2", "b", 2),
        ("u3", "c", 3),
        ("u4", "d", 4),
        ("u5", "e", 5),
    ] {
        manager
            .zones()
            .submit_update(command(name, add(label, last)), UnixSeconds::new(200))
            .unwrap();
    }
    made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(300),
    ));
    generation(&manager, "note-0", note(), 310);
    for turn in 1..after {
        generation(
            &manager,
            &format!("note-{turn}"),
            crate::command::tests::replace("notes/a.md", &format!("{turn}\n")),
            310 + i64::try_from(turn).unwrap(),
        );
    }
    manager
        .zones()
        .submit_update(command("u6", add("f", 6)), UnixSeconds::new(400))
        .unwrap();
    let journal = manager.control.places_of(&id("u6")).unwrap()[0].journal;
    state::prune_lock::PruneLock::make(&dir.path().join("state")).unwrap();
    (dir, manager, live, journal)
}

pub(in crate::command) fn due_for_a_prune()
-> (tempfile::TempDir, ConfigManager, Arc<Live>, [u8; 16]) {
    checkpointed_then(11)
}

/// The header base of the journal of `dir`, and its sequences.
fn journal_frames(dir: &tempfile::TempDir) -> (u64, Vec<u64>) {
    let bytes = std::fs::read(journal(dir)).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    (
        reading.header.base,
        reading
            .transactions
            .iter()
            .map(|(transaction, _)| transaction.sequence)
            .collect(),
    )
}

/// Wait until nothing holds the lock of the prune, as a second prune of a test needs.
///
/// The kernel keeps a `flock` until the last copy of its open file closes. A child process that
/// another test starts has a copy of each open file until it runs its program. So the lock of a prune
/// that ended can stay held for that moment, and the next prune then skips its tick. This takes the
/// lock and lets it go with an unlock, which a copy cannot hold back.
///
/// # Panics
///
/// Where the lock stays held. A test that holds the lock itself calls `run_one_due_prune`.
pub(in crate::command) fn await_prune_lock(manager: &ConfigManager) {
    use rustix::fs::{FlockOperation, flock};
    let path = manager.roots.state.path.join(state::prune_lock::FILE);
    let Ok(file) = std::fs::File::open(&path) else {
        return;
    };
    let started = std::time::Instant::now();
    while let Err(error) = flock(&file, FlockOperation::NonBlockingLockExclusive) {
        assert_eq!(error, rustix::io::Errno::WOULDBLOCK, "{}", path.display());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "{} stays held",
            path.display()
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    flock(&file, FlockOperation::Unlock).unwrap();
}

fn prune_with(manager: &ConfigManager, busy: bool) -> Option<crate::command::Pruned> {
    await_prune_lock(manager);
    crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
    let ran = manager
        .zones()
        .run_one_due_prune(std::time::Instant::now(), busy);
    crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
    ran.map(|(zone, outcome)| {
        assert_eq!(zone, example_test());
        outcome.unwrap()
    })
}

fn prune_now(manager: &ConfigManager) -> Option<crate::command::Pruned> {
    prune_with(manager, false)
}

fn copy_of(dir: &tempfile::TempDir) -> std::path::PathBuf {
    journal(dir).with_file_name(zone_store::journal::rewrite::PRUNED)
}

fn records_version(manager: &ConfigManager) -> Option<String> {
    manager
        .zones()
        .zone_view()?
        .records_version(&example_test())
}

/// The warnings of the log under `f` that hold `text`, at the warn level and above.
pub(in crate::command) fn warnings(text: &str, f: impl FnOnce()) -> usize {
    #[derive(Clone, Default)]
    struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    // A second dispatcher for the whole binary, as `zones.rs` says, so a callsite that another
    // thread meets first still reads as wanted here.
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_max_level(tracing::Level::WARN)
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    let log = String::from_utf8_lossy(&kept.0.lock().unwrap()).into_owned();
    log.matches(text).count()
}

/// The time at which the row of `key` settled, where it did.
fn settled_at(manager: &ConfigManager, key: &state::RecordKey) -> Option<i64> {
    match manager
        .control
        .stored_record_change(key, UnixSeconds::new(9_999))
        .unwrap()
        .unwrap()
        .result()
    {
        state::RecordResult::Settled { at, .. } => Some(*at),
        state::RecordResult::Pending { .. } => None,
    }
}

/// 192.0.2.7, which frame 6 of [`due_for_a_prune`] adds once [`rewritten_journal`] wrote it
/// again.
fn seven() -> dns_proto::RData<'static> {
    dns_proto::RData::A(std::net::Ipv4Addr::new(192, 0, 2, 7))
}

/// The octets of the journal at `path` with its last frame written again, whole and with its
/// own checksum, to add 192.0.2.7 in place of 192.0.2.6: the same length, another history.
fn rewritten_journal(path: &std::path::Path) -> Vec<u8> {
    let bytes = std::fs::read(path).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    let (last, _) = reading.transactions.last().unwrap();
    let mut before = Vec::new();
    last.write(&mut before).unwrap();
    let mut changed = last.clone();
    changed
        .added
        .iter_mut()
        .find(|added| matches!(added.record.rdata, dns_proto::RData::A(_)))
        .unwrap()
        .record
        .rdata = seven();
    let mut after = Vec::new();
    changed.write(&mut after).unwrap();
    assert_eq!(after.len(), before.len());
    assert_ne!(after, before);
    let mut octets = bytes[..bytes.len() - before.len()].to_vec();
    octets.extend_from_slice(&after);
    octets
}

/// Another file with `octets` under the name of `path`, as a process that restores or syncs
/// files puts one there.
fn swap_in(path: &std::path::Path, octets: &[u8]) {
    let next = path.with_extension("swap");
    std::fs::write(&next, octets).unwrap();
    std::fs::rename(&next, path).unwrap();
}

/// Whether `live` serves `f.example.test` at 192.0.2.7. A stopped zone holds no record.
fn holds_seven(live: &Live) -> bool {
    let name = dns_proto::Name::from_text("f.example.test").unwrap();
    live.load().zones.iter().any(|zone| {
        zone.holds()
            .any(|record| record.name == name && record.rdata == seven())
    })
}

/// A prune whose renamed journal `change` alters at the step of the check of it that `hook`
/// names.
#[cfg(debug_assertions)]
fn renamed_and_changed(
    change: Box<dyn FnOnce(&std::path::Path)>,
    hook: &'static std::thread::LocalKey<
        std::cell::RefCell<Option<zone_store::journal::rewrite::OnFile>>,
    >,
) {
    let (dir, manager, live, journal) = due_for_a_prune();
    let Some(Head::At { place, .. }) = manager.head(&example_test()) else {
        panic!("a head");
    };
    let kept = manager.kept_history(&example_test());
    hook.with(|hook| *hook.borrow_mut() = Some(change));
    assert!(matches!(
        prune_now(&manager),
        Some(crate::command::Pruned::Done { base: 5, .. })
    ));
    assert_eq!(
        manager.head(&example_test()),
        Some(Head::Unsettled { known: place })
    );
    assert_eq!(manager.kept_history(&example_test()), kept);
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 5);
    assert!(!copy_of(&dir).exists());
    // A generation first: it serves none of the octets of that file.
    generation(
        &manager,
        "after",
        crate::command::tests::replace("notes/a.md", "after\n"),
        510,
    );
    assert!(!holds_seven(&live));
    let Some(Some(reason)) = stop_of(&live) else {
        panic!("a stop");
    };
    assert!(
        reason.contains(
            "the journal differs from what this process wrote: the pruned journal is not the \
             copy that the prune read again"
        ),
        "{reason}"
    );
    let refused = manager
        .zones()
        .submit_update(command("u7", add("g", 7)), UnixSeconds::new(500))
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("is stopped, and takes no update in this process"),
        "{refused}"
    );
}
