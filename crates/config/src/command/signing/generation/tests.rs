//! A save that signs zones, with real keys and the real store: what the clients, the files, the row
//! and the ledger have after each end of it, and after a restart.

use std::sync::atomic::{AtomicU64, AtomicUsize};

use settings::live::Live;
use tadoru_core::{Clock, CommandState};
use zone_store::signed_zones::Which;

use super::*;
use crate::command::DryRun;
use crate::command::journal::updates::UpdateFailed;
use crate::command::journal::updates::tests::command_in;
use crate::command::signing::guard::tests::{META, adopted, at as answers, hold, id, word};
use crate::command::signing::key_look::tests::disk_fault;
use crate::command::signing::start::tests::state_of;
use crate::command::tests::{command, replace, roots_of};
use crate::command::witness::lists::DifferenceLists;
use crate::command::witness::restore_keys::tests::{Files, key};
use crate::command::witness::tests::generation::records_at;
use crate::command::witness::tests::sweeps::{clock_judged, clock_that};
use crate::command::witness::tests::{NOW, started, state_root, wire};
use crate::generation::pointer_sync::fail_pointer_sync_for_tests;
use crate::generation::{BEFORE_POINTER, FAIL_DISCARD};

mod beside;
mod dry;
mod ended;
mod faults;
mod first_ds;
mod keys;
mod last;
mod leftovers;
mod looks;
#[cfg(target_os = "linux")]
mod measure;
mod property;
mod room;
mod rounds;
mod sources;
mod start_holds;
mod starts;
mod tables;
mod thaws;
mod turns;
mod unsigned;

const APEX: &str = "example.test";
const RECORDS: &str = "zones/example-test/records.zone";
const DAY: u64 = 24 * 60 * 60;
const T0: u64 = NOW as u64 + 60;

/// A DS set that was seen with the TTL `ttl`.
fn known(ttl: u32) -> state::DsTtlSeen {
    state::DsTtlSeen {
        largest: Some(ttl),
        is_unknown: false,
    }
}

/// The `zone.toml` of a primary with no update policy, so its files take an edit.
const PLAIN: &str = "name = \"example.test\"\nkind = \"primary\"\n";

/// The `zone.toml` of a zone that takes an update.
const LAB: &str = "name = \"lab.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\"]\n\
                   [[update.allow]]\nfrom = [\"192.0.2.1\"]\nnames = [\"lab.test\", \"*.lab.test\"]\ntypes = [\"*\"]\n";

fn signed_for(days: u16) -> String {
    format!("{PLAIN}[signing]\nenabled = true\nsignature_days = {days}\n")
}

fn at(offset: i64) -> UnixSeconds {
    UnixSeconds::new(NOW + offset)
}

thread_local! {
    /// What a second connection runs on the store once the next start opened it and before it goes on.
    static AT_START: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
    /// The manager of a start that runs on this thread, for a hook that acts in the middle of it.
    static STARTING: std::cell::RefCell<std::sync::Weak<ConfigManager>> =
        const { std::cell::RefCell::new(std::sync::Weak::new()) };
    /// At which of the next opens of the key files `example.test` gets another key file. 0 is none.
    static SWAP_AT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Why each open of the key files fails, where it does.
    static NOT_OPENED: std::cell::Cell<Option<crate::command::KeyFileFault>> =
        const { std::cell::Cell::new(None) };
    /// The words of the machine check that refuses each change of the next server, where it does.
    static REFUSED_PORT: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Run `call` on the store of `manager`.
fn on_store_of(manager: &ConfigManager, call: impl FnOnce(&state::SerialWitness)) {
    let held = manager.witness_lock();
    let done = held.as_ref().unwrap().on_signing(None, |store, _| {
        call(store);
        Ok(())
    });
    done.unwrap();
}

/// The clock of a server, which a test moves.
struct Hands {
    wall: AtomicU64,
    /// The seconds that the clock steps by before the last look of a change, which is the one of its
    /// decision. The look before the row and the judgment after it come first.
    steps: AtomicU64,
    /// How many samples were read. Each look takes two.
    looks: AtomicUsize,
    /// The gate says `Assumed`, so the clock of this run lets no wait end.
    assumed: std::sync::atomic::AtomicBool,
    /// How many of the next publications panic before the clients have the set.
    panics: AtomicUsize,
    /// What runs once at the next publication of zones alone, right before the clients have the set.
    publishes: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

/// A server of `example.test`, whose files take an edit, and of `lab.test`, which takes updates.
struct Server {
    manager: Arc<ConfigManager>,
    live: Arc<Live>,
    hands: Arc<Hands>,
    _clock: tempfile::TempDir,
}

/// The disk of the server, with its key files.
struct Disk {
    dir: tempfile::TempDir,
    keys: Files,
    _open: settings::SigningOpen,
}

impl Disk {
    fn new() -> Self {
        Self::with(&[])
    }

    /// A disk whose first start also adopts `files`, in place of the ones at the same path.
    fn with(files: &[(&str, &str)]) -> Self {
        let open = settings::open_signing_for_tests();
        let lab = records_at("lab.test", 1, 8);
        let keys = Files::new();
        keys.put(&id(), &key(APEX).0);
        let labs = [
            ("zones/lab-test/zone.toml", LAB),
            ("zones/lab-test/records.zone", &lab),
        ];
        let dir = adopted(PLAIN, &[&labs, files].concat());
        Self {
            dir,
            keys,
            _open: open,
        }
    }

    /// A disk whose zone is signed, with the serial that it serves.
    fn signed() -> (Self, u32) {
        let disk = Self::new();
        let server = disk.start(T0);
        server
            .save("policy", replace(META, &signed_for(14)))
            .unwrap();
        let serial = server.serves().unwrap();
        (disk, serial)
    }

    /// A start with a clock at `wall`, whose changes have their key files from its first step on.
    fn start(&self, wall: u64) -> Server {
        self.start_by(Clock::Synchronized, wall)
    }

    fn start_by(&self, gate: Clock, wall: u64) -> Server {
        self.start_with(gate, wall, self.keys.clone())
    }

    /// The same, with the key files of `files`.
    fn start_with(
        &self,
        gate: Clock,
        wall: u64,
        files: impl crate::command::KeyFiles + Clone + 'static,
    ) -> Server {
        let live = Arc::new(Live::starting());
        let manager = ConfigManager::open(&roots_of(&self.dir)).unwrap();
        let own = self.keys.clone();
        let manager = crate::command::with_key_files(manager, move || {
            let is_next = SWAP_AT.with(|at| {
                let left = at.get();
                at.set(left.saturating_sub(1));
                left == 1
            });
            if is_next {
                own.put(&id(), &key(APEX).0);
            }
            match NOT_OPENED.get() {
                Some(fault) => Err(fault),
                None => Ok(Box::new(files.clone())),
            }
        });
        let manager = match REFUSED_PORT.with(|port| port.borrow().clone()) {
            None => manager,
            Some(words) => manager.with_preflight(Box::new(move |_: &Snapshot| {
                let refused = crate::command::SettingRefusal::new("listen", &words);
                Err(crate::MachineRefusal::Bind(refused))
            })),
        };
        let hands = Arc::new(Hands {
            wall: AtomicU64::new(wall),
            steps: AtomicU64::new(0),
            looks: AtomicUsize::new(0),
            assumed: std::sync::atomic::AtomicBool::new(false),
            panics: AtomicUsize::new(0),
            publishes: Mutex::new(None),
        });
        let own = Arc::clone(&hands);
        let reads = move |_| {
            let is_first = own.looks.fetch_add(1, Ordering::SeqCst) < 4;
            let step = match is_first {
                true => 0,
                false => own.steps.load(Ordering::SeqCst),
            };
            own.wall.load(Ordering::SeqCst).wrapping_add(step)
        };
        let own = Arc::clone(&hands);
        let judge = move || match own.assumed.load(Ordering::SeqCst) {
            true => Clock::Assumed,
            false => gate,
        };
        let (dir, clock) = clock_judged(judge, wall, reads);
        let own = Arc::clone(&hands);
        let root = state_root(&self.dir);
        let at_commit = root.clone();
        let commit = move |snapshot: &Snapshot| {
            start_holds::published(&at_commit, snapshot);
            let left = own.panics.load(Ordering::SeqCst);
            if left > 0 {
                own.panics.store(left - 1, Ordering::SeqCst);
                panic!("the publication of the test");
            }
        };
        let own = Arc::clone(&hands);
        let commit_zones = move |_: &Arc<zone::Zones>| {
            let first = own.publishes.lock().unwrap().take();
            if let Some(first) = first {
                first();
            }
        };
        let manager = manager
            .with_live(Arc::clone(&live))
            .with_difference_lists(DifferenceLists::Kept)
            .with_commit(Box::new(commit))
            .with_zones_commit(Box::new(commit_zones));
        let manager = Arc::new(manager);
        STARTING.with(|starting| *starting.borrow_mut() = Arc::downgrade(&manager));
        manager.witness().open_witness(at(10)).unwrap();
        if let Some(sql) = AT_START.take() {
            self.outside(sql);
        }
        manager.recover(at(10)).unwrap();
        manager.zones().signing().hold_at_start(at(10)).unwrap();
        match start_holds::FIRST_SAVE.take() {
            false => drop(manager.adopt(at(10)).unwrap()),
            true => {
                let note = crate::command::journal::updates::tests::note();
                manager.submit(command("first", note), at(10)).unwrap();
            }
        }
        let running = manager.generations.current().unwrap().unwrap();
        let snapshot = manager.snapshot_of(running).unwrap();
        let publish = |snapshot: Snapshot| {
            start_holds::published(&root, &snapshot);
            live.publish(snapshot);
            Ok::<(), CommandError>(())
        };
        let zones = manager.zones();
        zones.replay_and_publish(snapshot, publish).unwrap();
        manager.zones().sign_by(Arc::new(clock));
        Server {
            manager,
            live,
            hands,
            _clock: dir,
        }
    }

    fn path(&self, which: Which) -> std::path::PathBuf {
        state_root(&self.dir)
            .join("zones/example-test")
            .join(which.name())
    }

    /// Which of the two files of `example.test` stand: `signed.zone` and `signed.next`.
    fn files(&self) -> (bool, bool) {
        let is_there = |which| self.path(which).symlink_metadata().is_ok();
        (is_there(Which::Committed), is_there(Which::Next))
    }

    /// The row of `apex` without its time, which each proof of the row moves.
    fn row(&self, apex: &str) -> WitnessRow {
        let store = state::testing::witness(&state_root(&self.dir)).unwrap();
        let mut rows = store.read_all().unwrap().rows.into_iter();
        let row = rows.find(|row| row.apex == wire(apex)).unwrap();
        WitnessRow {
            served_at: at(0),
            ..row
        }
    }

    /// Run `sql` on the state file from outside of the server.
    fn outside(&self, sql: &str) {
        let file = state_root(&self.dir).join(state::STATE_FILE);
        let connection = rusqlite::Connection::open(file).unwrap();
        connection.execute_batch(sql).unwrap();
    }

    /// How many decisions the store holds that did not end.
    fn is_open(&self) -> bool {
        let store = state::testing::witness(&state_root(&self.dir)).unwrap();
        let facts = store.read_all().unwrap();
        !facts.signing.decisions.is_empty()
    }

    /// Whether the files of a revision `revision` are there.
    fn has(&self, revision: Revision) -> bool {
        let root = state_root(&self.dir).join(crate::generation::DIRECTORY);
        root.join(revision.to_string()).exists()
    }
}

impl Server {
    fn save(&self, name: &str, payload: Payload) -> Result<crate::command::Applied, CommandError> {
        self.manager.submit(command(name, payload), at(20))
    }

    /// The records of `example.test` at `serial`, with its host at `192.0.2.<host>`.
    fn edit(
        &self,
        name: &str,
        serial: u32,
        host: u8,
    ) -> Result<crate::command::Applied, CommandError> {
        self.save(name, replace(RECORDS, &records_at(APEX, serial, host)))
    }

    /// The serial of `example.test`, or the first word of why it does not answer.
    fn serves(&self) -> Result<u32, String> {
        let says = answers(&self.live, APEX);
        match says == "serves" {
            true => Ok(self.zone().served_soa().serial.value()),
            false => Err(String::from(word(&says))),
        }
    }

    fn zone(&self) -> Zone {
        let zones = self.live.snapshot().zones.clone();
        let own = zones.iter().find(|zone| *zone.id() == id()).unwrap();
        own.clone()
    }

    /// Whether the server has `lab.test`.
    fn has_lab(&self) -> bool {
        let zones = self.live.snapshot().zones.clone();
        zones.iter().any(|zone| zone.id().as_str() == "lab-test")
    }

    /// The records that the zones of the operator spend of the whole set.
    fn spent(&self) -> usize {
        let set = self.live.snapshot();
        let own = set.zones.iter();
        let own = own.filter(|zone| zone.origin() == Origin::Operator);
        own.map(Zone::served_count).sum()
    }

    fn state(&self, name: &str) -> CommandState {
        state_of(&self.manager, &CommandId::new(name).unwrap())
    }

    fn row(&self, name: &str) -> state::Recorded {
        let id = CommandId::new(name).unwrap();
        self.manager.control.get(&id).unwrap().unwrap()
    }

    /// An update of `lab.test`, which is not signed.
    fn update(&self, name: &str, host: u8) -> Result<(), UpdateFailed> {
        let mut octets = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
        octets.extend_from_slice(b"\x03lab\x04test\x00\x00\x06\x00\x01\x01u\x03lab\x04test\x00");
        octets.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, host]);
        let update = dns_proto::Update::parse(&octets).unwrap().into_owned();
        let update = command_in("lab", name, update);
        self.manager
            .zones()
            .submit_update(update, at(30))
            .map(|_| ())
    }

    fn store(&self, call: impl FnOnce(&state::SerialWitness)) {
        on_store_of(&self.manager, call);
    }

    fn looks(&self) -> usize {
        self.hands.looks.load(Ordering::SeqCst)
    }

    fn renew(&self, wall: u64) -> crate::command::Renewed {
        let (_dir, clock) = clock_that(Clock::Synchronized, wall, |wall| wall);
        self.manager.zones().renew_signatures(&id(), &clock)
    }
}

/// A first policy signs the zone in the save, and each later edit gives a version of the new
/// records. The row, the file and the answer name one version, and so do they after a restart.
/// Breaks: the version is published with the records of before. The file keeps its first name. The
/// decision stays open.
#[test]
fn a_save_signs_a_zone_and_each_change_of_it() {
    let disk = Disk::new();
    let server = disk.start(T0);
    let before = disk.row(APEX).serial.value();
    let plain = server.zone();
    server
        .save("policy", replace(META, &signed_for(14)))
        .unwrap();
    let first = server.serves().unwrap();
    assert_eq!(first, before + 1);
    assert!(server.zone().signed().is_some());
    assert_eq!(server.zone().source_digest(), plain.source_digest());
    assert_eq!(disk.row(APEX).serial.value(), first);
    assert_eq!(disk.files(), (true, false));
    assert_eq!(server.state("policy"), CommandState::Activated);
    assert!(!disk.is_open());

    let made = server.edit("edit", 2, 9).unwrap();
    assert_eq!(server.live.revision(), made.revision);
    let second = server.serves().unwrap();
    assert!(second > first);
    assert_ne!(server.zone().source_digest(), plain.source_digest());
    assert_eq!(disk.row(APEX).serial.value(), second);
    assert_eq!(disk.files(), (true, false));
    server.update("u1", 7).unwrap();
    drop(server);

    let server = disk.start(T0);
    assert_eq!(server.serves(), Ok(second));
    assert!(!disk.is_open());
    // No end of the signing is made yet.
    let refused = server.save("plain", replace(META, PLAIN)).unwrap_err();
    let says = refused.to_string();
    assert!(
        says.contains("was served signed or is held. The change "),
        "{says}"
    );
    assert_eq!(server.serves(), Ok(second));
}

/// Another count of days alone moves no file and no row. A renewal with the same records then gives
/// signatures of the new days.
/// Break: the zone is taken over with the policy of before.
#[test]
fn other_days_count_from_the_next_renewal() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let (octets, row) = (
        std::fs::read(disk.path(Which::Committed)).unwrap(),
        disk.row(APEX),
    );
    let looks = server.looks();
    server.save("days", replace(META, &signed_for(30))).unwrap();
    assert_eq!(server.looks(), looks, "no zone was signed");
    assert_eq!(server.serves(), Ok(serial));
    assert!(std::fs::read(disk.path(Which::Committed)).unwrap() == octets);
    assert_eq!(disk.row(APEX), row);
    assert_eq!(server.state("days"), CommandState::Activated);

    let later = T0 + 12 * DAY;
    let renewed = server.renew(later);
    assert!(
        matches!(renewed, crate::command::Renewed::Moved { .. }),
        "{renewed:?}"
    );
    let wall = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(later);
    let times = server.zone().signature_times(wall).unwrap();
    let days = times.earliest_end.duration_since(wall).unwrap().as_secs() / DAY;
    assert!(days > 14, "{days}");
}

/// Each refusal leaves no file, no revision and no open change, and the zone serves what it served.
/// The refusals with no look at the clock come before the first signature.
/// Breaks: the size is asked after the versions. The key is not compared. The gate of the clock is
/// not asked. The times of the signatures are not compared at the last look. The draft of a refused
/// change stays.
#[test]
fn a_refused_save_leaves_nothing() {
    for case in [
        "no key",
        "other key",
        "room",
        "clock",
        "forward",
        "back",
        "a little back",
    ] {
        let (disk, serial) = Disk::signed();
        // The signatures that an edit keeps begin an hour before `T0`, so a minute before this time.
        let wall = match case {
            "a little back" => T0 - 60 * 60 + 60,
            _ => T0,
        };
        let server = disk.start(wall);
        let own = disk.keys.octets(&id()).unwrap();
        match case {
            "no key" => std::fs::remove_dir_all(disk.keys.root.path().join("secrets")).unwrap(),
            "other key" => disk.keys.put(&id(), &key(APEX).0),
            _ => {}
        }
        let row = disk.row(APEX);
        let signs = match case {
            "room" => {
                let served = server.spent();
                let reserve = server.live.record_reserve();
                reserve.set(zone::MAX_SET_RECORDS - served + 1);
                false
            }
            "clock" => {
                server.hands.wall.store(T0 - DAY, Ordering::SeqCst);
                true
            }
            "forward" => {
                server.hands.steps.store(600, Ordering::SeqCst);
                true
            }
            "back" => {
                server
                    .hands
                    .steps
                    .store(600_u64.wrapping_neg(), Ordering::SeqCst);
                true
            }
            "a little back" => {
                let hands = &server.hands;
                hands.steps.store(120_u64.wrapping_neg(), Ordering::SeqCst);
                true
            }
            _ => false,
        };
        let refused = server.edit("edit", 2, 9).unwrap_err();
        assert!(
            matches!(refused, CommandError::Invalid(_)),
            "{case}: {refused:?}"
        );
        if case == "a little back" {
            let times = NotMade::Times.to_string();
            assert!(refused.to_string().contains(&times), "{refused}");
        }
        assert_eq!(server.looks() > 0, signs, "{case}");
        let edit = CommandId::new("edit").unwrap();
        match (case, server.manager.control.get(&edit).unwrap()) {
            // Nothing is wrong with the edit, so the same command can come again.
            ("clock", row) => assert!(row.is_none(), "{row:?}"),
            (_, row) => {
                let ledger = row.unwrap();
                assert_eq!(ledger.state, CommandState::Failed, "{case}");
                assert!(!disk.has(ledger.revision.unwrap()), "{case}");
            }
        }
        assert_eq!(server.serves(), Ok(serial), "{case}");
        assert_eq!(disk.files(), (true, false), "{case}");
        assert_eq!(disk.row(APEX), row, "{case}");
        assert!(!disk.is_open(), "{case}");
        server.live.record_reserve().set(0);
        server.update("u1", 7).unwrap();
        drop(server);
        disk.keys.put(&id(), &own);
        let server = disk.start(T0);
        assert_eq!(server.serves(), Ok(serial), "{case}");
        server.edit("again", 2, 9).unwrap();
        assert!(server.serves().unwrap() > serial, "{case}");
    }
}

/// A dry run names the zones that the save signs, with the refusals of the save that need no
/// signature. It asks no clock and writes nothing.
/// Breaks: it makes the versions. It names a zone that only gets other days. It passes with no key.
#[test]
fn a_dry_run_makes_no_signature() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let records = replace(RECORDS, &records_at(APEX, 2, 9));
    let days = replace(META, &signed_for(30));
    let check = |server: &Server, payload: &Payload| {
        let command = command("dry", payload.clone());
        server.manager.check(&command, false, at(20))
    };
    let signs = |checked: DryRun| match checked.outcome.unwrap() {
        crate::command::CheckedChange::Passed { signs, .. } => signs,
        other => panic!("{other:?}"),
    };
    assert_eq!(signs(check(&server, &records)), [id()]);
    assert!(signs(check(&server, &days)).is_empty());
    assert_eq!(server.looks(), 0);
    assert_eq!(server.serves(), Ok(serial));
    assert_eq!(disk.files(), (true, false));
    drop(server);
    let server = disk.start(T0);
    std::fs::remove_dir_all(disk.keys.root.path().join("secrets")).unwrap();
    let refused = check(&server, &records).outcome.unwrap_err();
    assert!(
        refused.to_string().contains("no new signed version"),
        "{refused}"
    );
    assert_eq!(server.looks(), 0);
}

/// A server with no signed zone writes no decision and asks no clock.
/// Break: each generation is a decision.
#[test]
fn a_change_of_an_unsigned_zone_is_no_decision() {
    let disk = Disk::new();
    let server = disk.start(T0);
    server.edit("edit", 2, 9).unwrap();
    assert_eq!(server.serves(), Ok(2));
    assert_eq!(server.looks(), 0);
    let zones = std::fs::read_dir(state_root(&disk.dir).join("zones"));
    let is_signed = zones.into_iter().flatten().any(|entry| {
        let directory = entry.unwrap().path();
        [Which::Committed, Which::Next]
            .iter()
            .any(|which| directory.join(which.name()).exists())
    });
    assert!(!is_signed);
}

/// An edit of the files by hand waits with no row while the clock allows no signature, over starts
/// and passes, and other files go on. A later pass with a good clock takes it.
/// Breaks: the refusal is recorded, so no later pass judges the edit. The whole pass waits. The start
/// signs.
#[test]
fn an_edit_by_hand_waits_for_the_clock() {
    let (disk, serial) = Disk::signed();
    let root = disk.dir.path().join("config");
    let text = records_at(APEX, 2, 9);
    std::fs::write(root.join(RECORDS), &text).unwrap();
    for start in 1..=6 {
        let (manager, _live, _witness, replayed) = started(&disk.dir, NOW + 10, |manager| {
            // The pass of a start comes before the first set, so there is no clock.
            assert!(manager.no_signing_now(&[id()]).is_some());
        });
        replayed.unwrap();
        let watcher = crate::watcher::Reconciler::new(Arc::new(manager));
        let pass = watcher.reconcile_at_start(at(20 + start)).unwrap();
        assert!(
            pass.applied.is_empty() && pass.refused.is_empty(),
            "{pass:?}"
        );
        assert_eq!(pass.waiting, [id()], "{start}");
    }
    let server = disk.start(T0);
    server.hands.wall.store(T0 - DAY, Ordering::SeqCst);
    let watcher = crate::watcher::Reconciler::new(Arc::clone(&server.manager));
    let lab = "zones/lab-test/zone.toml";
    std::fs::write(root.join(lab), format!("{LAB}# a note\n")).unwrap();
    let pass = watcher.reconcile(at(40)).unwrap();
    assert_eq!(pass.applied.len(), 1, "{pass:?}");
    assert!(pass.refused.is_empty(), "{pass:?}");
    assert_eq!(pass.waiting, [id()]);
    assert_eq!(server.serves(), Ok(serial));
    server.hands.wall.store(T0, Ordering::SeqCst);
    let pass = watcher.reconcile(at(50)).unwrap();
    assert_eq!(pass.applied.len(), 1, "{pass:?}");
    assert!(pass.waiting.is_empty(), "{pass:?}");
    assert!(server.serves().unwrap() > serial);
    assert_eq!(std::fs::read_to_string(root.join(RECORDS)).unwrap(), text);
}
