//! The fixture of the tests of the sync of a secondary catalog zone: a started server with its
//! witness and its live pointer, the secondary catalog zone `catalog.test` that copies from
//! 192.0.2.53 and takes the names under `partner.example`, the copies of the catalog, and the loads
//! of the copies of its members.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use dns_proto::Name;
use tadoru_core::{ChangeOrigin, CommandId};
use zone::ZoneId;
use zone::catalog::{Label, member_id};
use zone::copy::Copy;

use super::{PlanRead, SyncTry, Synced};
use crate::command::copies::{CopyAsk, CopyLoad, CopyLoaded, CopyTransfer, LoadRefused};
use crate::command::seams::MachineRefusal;
use crate::command::tests::{id, manager, roots_of};
use crate::command::{Command, CommandError, ConfigManager, Payload};
use settings::live::Live;

/// The moment of the first start of each test.
pub(super) const NOW: i64 = 1_791_374_400;

/// A week, the EXPIRE of the SOA of each copy.
pub(super) const WEEK: i64 = 604_800;

/// The id of the secondary catalog zone.
pub(super) const CATALOG: &str = "catalog-test";

/// The `zone.toml` of the secondary catalog zone, before the lines of a test.
pub(super) const CATALOG_META: &str = "name = \"catalog.test\"\nkind = \"secondary_catalog\"\n\
                                       primaries = [\"192.0.2.53\"]\n\
                                       member_names = [\"partner.example\", \"example.com\"]\n";

thread_local! {
    /// The wall clock of the start of a test, so a start judges the deadline of a copy on the
    /// disk at the moment of the test.
    static WALL: Cell<i64> = const { Cell::new(NOW) };
}

fn wall() -> i64 {
    WALL.with(Cell::get)
}

/// The id of the secondary catalog zone.
pub(super) fn catalog_id() -> ZoneId {
    ZoneId::new(CATALOG).unwrap()
}

/// The name of `text`.
pub(super) fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// The id of the member `zone` at `label`, as the sync makes it. The label is in the text form of
/// a master file, with its escapes.
pub(super) fn member(zone: &str, label: &str) -> ZoneId {
    let owner = name(&format!("{label}.invalid"));
    let first = owner.labels().next().unwrap();
    member_id(&name(zone), &Label::new(first).unwrap())
}

/// The primary of the catalog and of each member.
pub(super) fn primary() -> SocketAddr {
    "192.0.2.53:53".parse().unwrap()
}

/// The moment `now` seconds after 1970.
pub(super) fn at(now: i64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(u64::try_from(now).unwrap())
}

/// One member of a copy of the catalog: its label, its zone and its groups.
pub(super) type Listed<'a> = (&'a str, &'a str, &'a [&'a str]);

/// The copy of `catalog.test` at `serial` that lists `members`.
pub(super) fn catalog_copy(serial: u32, members: &[Listed<'_>]) -> Copy {
    let mut text = format!(
        "$TTL 0\n@ IN SOA invalid. invalid. {serial} 3600 600 {WEEK} 0\n@ IN NS invalid.\n\
         version IN TXT \"2\"\n"
    );
    for (label, zone, groups) in members {
        text.push_str(&format!("{label}.zones IN PTR {zone}.\n"));
        for group in *groups {
            text.push_str(&format!("group.{label}.zones IN TXT \"{group}\"\n"));
        }
    }
    copy_of(catalog_id(), name("catalog.test"), &text)
}

/// The copy of the member `zone` at `serial`, with an address beside its SOA and its NS.
pub(super) fn member_copy(id: &ZoneId, zone: &str, serial: u32) -> Copy {
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin {serial} 3600 600 {WEEK} 300\n@ IN NS ns\nns IN A 192.0.2.5\n"
    );
    copy_of(id.clone(), name(zone), &text)
}

/// The copy of zone `id` at `apex` whose records the zone file `text` holds.
pub(super) fn copy_of(id: ZoneId, apex: Name<'static>, text: &str) -> Copy {
    let zone = zone::Zone::read(id.clone(), apex.clone(), text).unwrap();
    Copy::whole(id, apex, zone.holds().cloned().collect()).unwrap()
}

/// A started server with its witness, its live pointer and a secondary catalog zone.
pub(super) struct Server {
    pub(super) dir: tempfile::TempDir,
    /// The manager of the start that runs, `None` only inside a restart.
    slot: Option<ConfigManager>,
    pub(super) live: Arc<Live>,
    /// The moment of the next command.
    clock: Cell<i64>,
    /// The count of the commands, which names each one.
    count: Cell<usize>,
    /// The number of the last try of a sync that [`Server::sync_as`] made.
    tries: Cell<u32>,
    /// The id of the row that each sync of [`Server::sync_as`] wrote, by the name that the test
    /// gave it.
    named: RefCell<HashMap<String, CommandId>>,
    /// Whether the preflight refuses every revision.
    pub(super) refuse: Arc<AtomicBool>,
    /// Whether the commit hook panics, as a hook of the server that fails after the flip.
    pub(super) panic_commit: Arc<AtomicBool>,
}

impl Server {
    /// A server whose secondary catalog zone holds [`CATALOG_META`] and `lines`, started at
    /// [`NOW`] with the witness seeded.
    pub(super) fn new(lines: &str) -> Self {
        let (dir, writer) = manager();
        writer
            .submit(
                Command {
                    id: id("catalog"),
                    origin: ChangeOrigin::Filesystem,
                    authority: tadoru_core::rights::Authority::Server,
                    acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload: Payload::CreateFile {
                        path: PathBuf::from("zones/catalog-test/zone.toml"),
                        content: format!("{CATALOG_META}{lines}"),
                    },
                },
                UnixSeconds::new(NOW - 100),
            )
            .unwrap();
        drop(writer);
        let refuse = Arc::new(AtomicBool::new(false));
        let panic_commit = Arc::new(AtomicBool::new(false));
        let (manager, live) = start(&dir, NOW, &refuse, &panic_commit);
        Self {
            dir,
            slot: Some(manager),
            live,
            clock: Cell::new(NOW + 10),
            count: Cell::new(0),
            tries: Cell::new(0),
            named: RefCell::new(HashMap::new()),
            refuse,
            panic_commit,
        }
    }

    /// The manager of the start that runs.
    pub(super) fn manager(&self) -> &ConfigManager {
        self.slot.as_ref().expect("a start runs")
    }

    /// The moment of the next step, ten seconds after the last.
    pub(super) fn now(&self) -> i64 {
        let now = self.clock.get();
        self.clock.set(now + 10);
        now
    }

    /// The next name of a command.
    fn next(&self, what: &str) -> String {
        let count = self.count.get() + 1;
        self.count.set(count);
        format!("{what}-{count}")
    }

    /// Stop the server, and start it again at the next moment, as after a crash.
    pub(super) fn restart(&mut self) {
        self.slot = None;
        let now = self.now();
        let (manager, live) = start(&self.dir, now, &self.refuse, &self.panic_commit);
        self.slot = Some(manager);
        self.live = live;
    }

    /// Stop the server, take `payload` as a hand edit while no server runs, through a manager that
    /// writes alone, as the fixture writes its first revision, and start it again at the next
    /// moment.
    pub(super) fn restart_revised(&mut self, payload: Payload) {
        self.slot = None;
        let writer = ConfigManager::open(&roots_of(&self.dir)).unwrap();
        let now = self.now();
        writer
            .submit(
                Command {
                    id: id(&self.next("stopped")),
                    origin: ChangeOrigin::Filesystem,
                    authority: tadoru_core::rights::Authority::Server,
                    acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload,
                },
                UnixSeconds::new(now),
            )
            .unwrap();
        drop(writer);
        let now = self.now();
        let (manager, live) = start(&self.dir, now, &self.refuse, &self.panic_commit);
        self.slot = Some(manager);
        self.live = live;
    }

    /// Submit `payload` as a change of the configuration.
    pub(super) fn revise(&self, payload: Payload) -> Result<Revision, CommandError> {
        let command = Command {
            id: id(&self.next("revise")),
            origin: ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload,
        };
        let now = self.now();
        self.manager()
            .submit(command, UnixSeconds::new(now))
            .map(|done| done.revision)
    }

    /// The command of a sync of the catalog, which releases `release` where it names a digest.
    pub(super) fn sync_command(
        &self,
        name: &str,
        release: Option<zone::catalog::PlanDigest>,
    ) -> Command {
        Command {
            id: id(name),
            origin: crate::command::tests::by_hand(),
            authority: tadoru_core::rights::Authority::Socket,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: Payload::CatalogSync {
                catalog: catalog_id(),
                release,
            },
        }
    }

    /// Try `attempt` of a sync of the catalog now, which releases `release` where it names a
    /// digest.
    pub(super) fn sync_try(
        &self,
        release: Option<zone::catalog::PlanDigest>,
        attempt: u32,
    ) -> Result<Synced, CommandError> {
        let now = self.now();
        self.sync_try_at(release, attempt, 0, now)
    }

    /// Try `attempt` of a sync of the catalog at `now`, with `added_in_window` new names in the
    /// window.
    pub(super) fn sync_try_at(
        &self,
        release: Option<zone::catalog::PlanDigest>,
        attempt: u32,
        added_in_window: usize,
        now: i64,
    ) -> Result<Synced, CommandError> {
        let sync = SyncTry {
            catalog: catalog_id(),
            release: release.map(|digest| crate::SyncRelease {
                digest,
                authority: crate::Authority::Socket,
                acting: tadoru_core::Acting::server(),
            }),
            attempt,
        };
        self.manager()
            .zones()
            .submit_catalog_sync(sync, added_in_window, UnixSeconds::new(now))
    }

    /// Sync the catalog as a new try, and name the row that it writes `name`
    /// ([`Server::named`]).
    pub(super) fn sync_as(&self, name: &str) -> Result<Synced, CommandError> {
        let attempt = self.tries.get() + 1;
        self.tries.set(attempt);
        let before = self.newest_row();
        let synced = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.sync_try(None, attempt)
        }));
        let after = self.newest_row();
        if let Some(row) = after.filter(|row| Some(&row.id) != before.as_ref().map(|row| &row.id))
            && matches!(row.origin, ChangeOrigin::Catalog { .. })
        {
            self.named.borrow_mut().insert(name.to_string(), row.id);
        }
        synced.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    /// The newest row of a revision, as a crash leaves it too.
    fn newest_row(&self) -> Option<state::Recorded> {
        self.manager()
            .control
            .revisions(None, 1)
            .ok()
            .and_then(|rows| rows.into_iter().next())
    }

    /// The id of the row that the sync `name` of [`Server::sync_as`] wrote, or the id `name`.
    pub(super) fn named(&self, name: &str) -> CommandId {
        self.named
            .borrow()
            .get(name)
            .cloned()
            .unwrap_or_else(|| id(name))
    }

    /// Sync the catalog as a new command, and give the revision that it applied.
    pub(super) fn synced(&self) -> u64 {
        match self.sync_as(&self.next("sync")) {
            Ok(Synced::Applied { applied, .. }) => applied.revision.value(),
            other => panic!("the sync did not apply: {other:?}"),
        }
    }

    /// The plan of the catalog now.
    pub(super) fn plan(&self) -> PlanRead {
        let now = self.now();
        self.manager()
            .zones()
            .catalog_plan(&catalog_id(), 0, UnixSeconds::new(now))
            .unwrap()
    }

    /// Load `copy` of zone `id` from the primary now, with the deadline of a week.
    pub(super) fn load(&self, id: &ZoneId, copy: Copy) -> Result<CopyLoaded, LoadRefused> {
        let now = self.now();
        let load = self.copy_load(id, copy, now);
        self.manager()
            .zones()
            .load_copy(load, UnixSeconds::new(now))
    }

    /// Load `copy` of zone `id` from the primary now, with a deadline `seconds` after now, and
    /// give the moment of the load.
    pub(super) fn load_until(&self, id: &ZoneId, copy: Copy, seconds: i64) -> i64 {
        let now = self.now();
        let mut load = self.copy_load(id, copy, now);
        load.expires = at(now + seconds);
        load.staged.set_expires(load.expires).unwrap();
        self.manager()
            .zones()
            .load_copy(load, UnixSeconds::new(now))
            .unwrap();
        now
    }

    /// Load `copy` of the member `id` for a try of the generation `generation`.
    pub(super) fn load_asked(
        &self,
        id: &ZoneId,
        copy: Copy,
        generation: u64,
    ) -> Result<CopyLoaded, LoadRefused> {
        let now = self.now();
        let load = self.copy_load(id, copy, now);
        let ask = CopyAsk {
            parent: None,
            expire: None,
            generation,
            holds: Box::new(|| crate::command::copies::AskHolds::Holds),
            key: None,
            key_turn: 0,
            channel_turn: 0,
            catalog: self.is_catalog(id),
        };
        self.manager()
            .zones()
            .load_copy_asked(load, &ask, UnixSeconds::new(now))
            .map(|committed| committed.done().clone())
    }

    /// Load `copy` of zone `id` now, as a try that signed with `key` asks it, for the generation
    /// and the key turn in force, staged with the key in its header as the refresh task stages it.
    pub(super) fn load_keyed(
        &self,
        id: &ZoneId,
        copy: Copy,
        key: &str,
    ) -> Result<CopyLoaded, LoadRefused> {
        let now = self.now();
        let mut load = self.copy_load(id, copy.clone(), now);
        load.staged = zone_store::secondary_copies::stage_keyed(
            &self.manager().roots.state.path,
            id,
            &copy,
            primary(),
            at(now),
            at(now + WEEK),
            zone::copy::CopyMark::Off,
            Some(&name(key)),
            zone::copy::CopyOver::Tcp,
        )
        .unwrap();
        let snapshot = self.live.snapshot();
        let book = self
            .manager()
            .zones()
            .secondary_book(&snapshot, id, snapshot.encrypted_secondaries.get(id))
            .unwrap();
        let ask = CopyAsk {
            parent: None,
            expire: None,
            generation: book.generation,
            holds: Box::new(|| crate::command::copies::AskHolds::Holds),
            key: Some(name(key)),
            key_turn: book.key_turn,
            channel_turn: book.channel_turn,
            catalog: self.is_catalog(id),
        };
        self.manager()
            .zones()
            .load_copy_asked(load, &ask, UnixSeconds::new(now))
            .map(|committed| committed.done().clone())
    }

    /// Whether the revision in force makes the secondary `id` a catalog zone.
    pub(super) fn is_catalog(&self, id: &ZoneId) -> bool {
        let snapshot = self.live.snapshot();
        let secondary = self.manager().secondary_of(&snapshot, id).unwrap();
        secondary.unwrap().is_catalog()
    }

    /// The key turn of the secondary `id` in the applier.
    pub(super) fn key_turn(&self, id: &ZoneId) -> u64 {
        let snapshot = self.live.snapshot();
        self.manager()
            .zones()
            .secondary_book(&snapshot, id, snapshot.encrypted_secondaries.get(id))
            .unwrap()
            .key_turn
    }

    /// The load of `copy` of zone `id`, transferred at `now`, with its staged file.
    pub(super) fn copy_load(&self, id: &ZoneId, copy: Copy, now: i64) -> CopyLoad {
        let staged = zone_store::secondary_copies::stage(
            &self.manager().roots.state.path,
            id,
            &copy,
            primary(),
            at(now),
            at(now + WEEK),
            zone::copy::CopyMark::Off,
        )
        .unwrap();
        CopyLoad {
            id: id.clone(),
            copy,
            staged,
            from: primary(),
            transferred: at(now),
            expires: at(now + WEEK),
            transfer: CopyTransfer::Whole,
            deadline: Instant::now() + Duration::from_secs(600),
            zonemd: settings::zones::ZonemdPolicy::Verify,
        }
    }

    /// Put `copy` of zone `id` on the disk by hand, as a run before left it.
    pub(super) fn leave_copy(&self, id: &ZoneId, copy: &Copy) {
        let now = self.now();
        zone_store::secondary_copies::stage(
            &self.manager().roots.state.path,
            id,
            copy,
            primary(),
            at(now),
            at(now + WEEK),
            zone::copy::CopyMark::Off,
        )
        .unwrap()
        .install()
        .unwrap();
    }

    /// Whether the `secondary.zone` of zone `id` is on the disk.
    pub(super) fn copy_file(&self, id: &ZoneId) -> bool {
        zone_store::secondary_copies::path(&self.manager().roots.state.path, id).exists()
    }

    /// The revision in force.
    pub(super) fn revision(&self) -> u64 {
        (self.manager().generations.current().unwrap().unwrap()).value()
    }

    /// The `zone.toml` of zone `id` in the revision in force, or `None`.
    pub(super) fn meta(&self, id: &ZoneId) -> Option<String> {
        let path = PathBuf::from(format!("zones/{id}/zone.toml"));
        self.manager()
            .file_of(Revision::new(self.revision()), &path)
            .unwrap()
            .map(|bytes| String::from_utf8(bytes).unwrap())
    }

    /// The zone `id` that the live pointer serves.
    pub(super) fn served(&self, id: &ZoneId) -> Option<zone::Zone> {
        let snapshot = self.live.snapshot();
        crate::command::copies::served_zone(&snapshot, id).cloned()
    }

    /// The generation of the secondary `id` in the applier, and the copy that it holds.
    pub(super) fn book(&self, id: &ZoneId) -> Option<(u64, bool)> {
        let snapshot = self.live.snapshot();
        self.manager()
            .zones()
            .secondary_book(&snapshot, id, snapshot.encrypted_secondaries.get(id))
            .map(|book| (book.generation, book.copy.is_some()))
    }
}

/// A start over `dir` at `now` with the witness and the live pointer, whose preflight refuses
/// where `refuse` says so, and whose commit hook panics where `panic_commit` says so. The replay
/// of the start publishes the running revision.
pub(super) fn start(
    dir: &tempfile::TempDir,
    now: i64,
    refuse: &Arc<AtomicBool>,
    panic_commit: &Arc<AtomicBool>,
) -> (ConfigManager, Arc<Live>) {
    let live = Arc::new(Live::starting());
    let refusing = Arc::clone(refuse);
    let preflight = move |_: &settings::live::Snapshot| match refusing.load(Ordering::SeqCst) {
        true => Err(MachineRefusal::Node(String::from(
            "the preflight of a test refuses",
        ))),
        false => Ok(()),
    };
    let panics = Arc::clone(panic_commit);
    let commit = move |_: &settings::live::Snapshot| {
        assert!(
            !panics.load(Ordering::SeqCst),
            "the commit hook of a test panics"
        );
    };
    let manager = ConfigManager::open(&roots_of(dir))
        .unwrap()
        .with_live(Arc::clone(&live))
        .with_preflight(Box::new(preflight))
        .with_commit(Box::new(commit));
    WALL.with(|clock| clock.set(now));
    manager.set_wall_clock_for_tests(wall);
    manager
        .witness()
        .open_witness(UnixSeconds::new(now))
        .unwrap();
    manager.recover(UnixSeconds::new(now)).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), CommandError>(())
        })
        .unwrap();
    (manager, live)
}
