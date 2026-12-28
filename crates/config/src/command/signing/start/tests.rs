//! The start over what a crash left of the signed version of a zone. The versions are seeded,
//! because no path of this build makes them.

use std::path::PathBuf;
use std::sync::OnceLock;

use dns_proto::Serial;
use settings::live::Live;
use state::{SerialWitness, SigningBasis};
use zone::signed_file::Header;

use super::hooks::{AT_READ, READ_ROOM, UNREAD};
use super::*;
use crate::command::applying::Purpose;
use crate::command::journal::record_recovery::tests::pending::cut_at;
use crate::command::journal::record_recovery::tests::{crashed_after_its_frame, left_received};
use crate::command::journal::updates::tests::{add, command as update, generation, note, serving};
use crate::command::signing::end::tests::prepare_on;
use crate::command::signing::guard::hooks::{WITNESS_LOOKS, with_later_build};
use crate::command::signing::guard::tests::{
    adopted, at as answers, hold, id, serve_signed, signed_meta, word,
};
use crate::command::tests::disk_copy::{Tree, are_new_disks, made_once};
use crate::command::tests::{ZONE_RECORDS, replace};
use crate::command::witness::STOP_BOUND;
use crate::command::witness::tests::{
    NOW, offline, signed_with_an_open_decision, started, started_with, state_root, wire,
};
use crate::command::{Command, ConfigManager, Payload};
use crate::generation::pointer_sync::{fail_pointer_sync_for_tests, taken};
use tadoru_core::{CommandId, CommandState, Revision};

mod unproven;

const APEX: &str = "example.test";
const KEY: [u8; 32] = [7; 32];

/// A server whose zone `example.test` has one update in its journal, and then a signing policy.
/// Its row names the records with no signature.
pub(in crate::command::signing) struct Fixture {
    pub(in crate::command::signing) dir: tempfile::TempDir,
    /// The zone as the journal leaves it.
    pub(in crate::command::signing) zone: Zone,
    /// The header of the frame of the update, as a version made for it names it.
    pub(in crate::command::signing) frame: Change,
    _open: settings::SigningOpen,
}

/// A change of the files under the command `name`.
fn by_file(name: &str, payload: Payload) -> Command {
    Command {
        id: CommandId::new(name).unwrap(),
        origin: tadoru_core::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload,
    }
}

/// Write `write` in the store of the state root `root`, with the pointer that it was judged under.
fn serve_in(root: &Path, write: &SignedServe) {
    let basis = SigningBasis {
        active: write.judged_in,
        ..SigningBasis::default()
    };
    let store = state::testing::witness(root).unwrap();
    let at = UnixSeconds::new(NOW + 3);
    store
        .serve_signed(std::slice::from_ref(write), &basis, at)
        .unwrap();
}

/// The line of a zone whose records can expire.
const EXPIRES: &str = "record_expiry = true\n";

/// Give the zone in `dir` its signing policy, with the server stopped, and the lines `more` first.
fn signs(dir: &tempfile::TempDir, more: &str) {
    offline(dir, NOW + 2, |manager| {
        let edit = by_file(
            "policy",
            replace(
                "zones/example-test/zone.toml",
                &format!("{more}{}", signed_meta()),
            ),
        );
        let made = with_later_build(|| manager.submit(edit, UnixSeconds::new(NOW + 2)));
        made.unwrap();
    });
}

/// What the copies of a [`Fixture`] are made of.
pub(in crate::command::signing) struct Made {
    disk: Tree,
    zone: Zone,
    frame: Change,
}

impl Made {
    pub(in crate::command::signing) fn of(fixture: Fixture) -> Self {
        Self {
            disk: Tree::read(fixture.dir.path()),
            zone: fixture.zone,
            frame: fixture.frame,
        }
    }

    pub(in crate::command::signing) fn copied(&self) -> Fixture {
        let open = settings::open_signing_for_tests();
        Fixture {
            dir: self.disk.copied(),
            zone: self.zone.clone(),
            frame: self.frame.clone(),
            _open: open,
        }
    }
}

impl Fixture {
    /// A copy of one disk of this process. All copies share what a new disk draws at random, so a test
    /// that compares two disks takes [`Fixture::of_its_own`].
    pub(in crate::command::signing) fn new() -> Self {
        static MADE: OnceLock<Made> = OnceLock::new();
        Self::copied(&MADE, Self::of_its_own)
    }

    /// [`Fixture::new`] on a new disk.
    pub(in crate::command::signing) fn of_its_own() -> Self {
        Self::left_by(|_| {}).0
    }

    /// A copy of the disk of `made`, which `make` gives the first time.
    fn copied(made: &'static OnceLock<Made>, make: fn() -> Self) -> Self {
        made_once(made, || Made::of(make())).copied()
    }

    /// [`Fixture::new`], where `leave` runs on the server after its update and right before it stops.
    pub(in crate::command::signing) fn left_by<T>(
        leave: impl FnOnce(&ConfigManager) -> T,
    ) -> (Self, T) {
        Self::left_and(leave, |_| {}, "")
    }

    /// [`Fixture::new`], where the zone keeps an expiry time of a record, and the server orders its
    /// certificate with a record of the zone.
    pub(in crate::command::signing) fn with_expiry() -> Self {
        static MADE: OnceLock<Made> = OnceLock::new();
        Self::copied(&MADE, Self::made_with_expiry)
    }

    pub(in crate::command::signing) fn made_with_expiry() -> Self {
        // Its own command, because a zone that waits for its first signature takes no such line.
        let expires = |dir: &tempfile::TempDir| {
            offline(dir, NOW + 2, |manager| {
                let meta = format!("{EXPIRES}{}", crate::command::tests::ZONE_META);
                let edit = by_file("expiry", replace("zones/example-test/zone.toml", &meta));
                (manager.submit(edit, UnixSeconds::new(NOW + 2))).unwrap();
                let node = "tls_listen = [\"192.0.2.1:8853\"]\nacme_terms_agreed = true\n\
                            acme_challenge = \"dns-01\"\nacme_names = [\"example.test\"]\n";
                let edit = by_file("node", replace(settings::node::FILE, node));
                (manager.submit(edit, UnixSeconds::new(NOW + 2))).unwrap();
            });
        };
        Self::left_and(|_| {}, expires, EXPIRES).0
    }

    /// [`Fixture::left_by`], where `stopped` runs with the server stopped, before the
    /// policy, and `more` is what the file of the zone says beside the policy.
    fn left_and<T>(
        leave: impl FnOnce(&ConfigManager) -> T,
        stopped: impl FnOnce(&tempfile::TempDir),
        more: &str,
    ) -> (Self, T) {
        let open = settings::open_signing_for_tests();
        let (dir, manager, _live) = serving();
        drop(manager);
        let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        manager
            .zones()
            .submit_update(update("u1", add("a", 1)), UnixSeconds::new(NOW + 1))
            .unwrap();
        let zones = live.snapshot().zones.clone();
        let zone = zones.iter().find(|zone| *zone.id() == id()).unwrap();
        let zone = zone.clone();
        let left = leave(&manager);
        drop(manager);
        stopped(&dir);
        signs(&dir, more);
        let octets = std::fs::read(state_root(&dir).join("zones/example-test/updates.jnl"));
        let octets = octets.unwrap();
        let read = zone::journal::outline(&octets).unwrap();
        let last = read.frames.last().unwrap();
        let frame = Change::Journal {
            journal: read.header.id,
            sequence: last.sequence,
            checksum: last.checksum,
            command: last.command,
        };
        let fixture = Self {
            dir,
            zone,
            frame,
            _open: open,
        };
        (fixture, left)
    }

    /// A server whose zone has the policy, and never took an update. No frame made a version of it.
    pub(in crate::command::signing) fn with_no_journal() -> Self {
        static MADE: OnceLock<Made> = OnceLock::new();
        Self::copied(&MADE, Self::made_with_no_journal)
    }

    fn made_with_no_journal() -> Self {
        let open = settings::open_signing_for_tests();
        let (dir, manager, _live) = serving();
        drop(manager);
        let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        let zones = live.snapshot().zones.clone();
        let zone = zones.iter().find(|zone| *zone.id() == id()).unwrap();
        let zone = zone.clone();
        drop(manager);
        signs(&dir, "");
        Self {
            dir,
            zone,
            frame: Change::Renewal,
            _open: open,
        }
    }

    /// The zone with each frame of its journal, as a start reads it.
    fn replayed(&self) -> Zone {
        let (_manager, live) = self.start().unwrap();
        let zones = live.snapshot().zones.clone();
        zones
            .iter()
            .find(|zone| *zone.id() == id())
            .unwrap()
            .clone()
    }

    /// Put `command` back at `received`, as a crash between the frame and the ledger leaves it.
    pub(in crate::command::signing) fn leave_received(&self, command: &CommandId) {
        let roots = crate::command::tests::roots_of(&self.dir);
        left_received(&ConfigManager::open(&roots).unwrap(), command);
    }

    /// State with the server stopped that the zone was not frozen.
    pub(in crate::command::signing) fn states_not_frozen(&self) {
        let roots = crate::command::tests::roots_of(&self.dir);
        let manager = ConfigManager::open(&roots).unwrap();
        let (stopped, at) = (manager.stopped(), UnixSeconds::new(NOW + 8));
        let decided = stopped.decide_statement(&id(), state::Stated::NotFrozen, at);
        let Ok(crate::command::StatementDecision::Statement(statement)) = decided else {
            panic!("{decided:?}");
        };
        let command = CommandId::new("states").unwrap();
        let made = (manager.stopped()).make_statement(
            statement,
            &command,
            ("uid:1000", &tadoru_core::Acting::socket("uid:1000")),
            at,
        );
        assert!(made.is_ok(), "{made:?}");
    }

    pub(in crate::command::signing) fn root(&self) -> PathBuf {
        state_root(&self.dir)
    }

    pub(in crate::command::signing) fn path(&self, which: Which) -> PathBuf {
        self.root().join("zones/example-test").join(which.name())
    }

    pub(in crate::command::signing) fn store(&self) -> SerialWitness {
        state::testing::witness(&self.root()).unwrap()
    }

    pub(in crate::command::signing) fn row(&self) -> WitnessRow {
        let rows = self.store().read_all().unwrap().rows;
        rows.into_iter().find(|row| row.apex == wire(APEX)).unwrap()
    }

    pub(in crate::command::signing) fn serial(&self) -> u32 {
        self.row().serial.value()
    }

    fn base(&self) -> Base {
        let row = self.row();
        Base::Row {
            serial: row.serial,
            digest_version: row.digest_version,
            digest: row.digest,
        }
    }

    /// Prepare a version `ahead` serials after the row, made by `change` on the row that stands.
    pub(in crate::command::signing) fn prepare(&self, ahead: u32, change: Change) -> Header {
        self.prepare_on(ahead, self.base(), change)
    }

    fn prepare_on(&self, ahead: u32, base: Base, change: Change) -> Header {
        let serial = self.serial() + ahead;
        prepare_on(&self.root(), &self.zone, serial, KEY, (base, change))
    }

    /// Move the row to the version of `header`, as the serve of it does.
    fn serve(&self, header: &Header) {
        let row = self.row();
        self.serve_of(&serve_of(
            (&id(), &wire(APEX)),
            Some(&row),
            &self.zone,
            header,
            self.running().value(),
        ));
    }

    fn serve_of(&self, write: &SignedServe) {
        serve_in(&self.root(), write);
    }

    fn running(&self) -> Revision {
        let roots = crate::command::tests::roots_of(&self.dir);
        let manager = ConfigManager::open(&roots).unwrap();
        manager.generations.current().unwrap().unwrap()
    }

    /// Prepare a version of a zone that had the id of this one and the apex `old.test`, as after a
    /// change of the name.
    pub(in crate::command::signing) fn prepare_of_another(&self, change: Change) -> Header {
        let text =
            "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n";
        let apex = Name::from_text("old.test").unwrap();
        let zone = Zone::read(id(), apex, text).unwrap();
        prepare_on(&self.root(), &zone, 5, KEY, (Base::NoRow, change))
    }

    /// The octets of the two files.
    pub(in crate::command::signing) fn octets(&self) -> [Option<Vec<u8>>; 2] {
        [Which::Committed, Which::Next].map(|which| std::fs::read(self.path(which)).ok())
    }

    fn settle(&self, header: &Header) {
        settle(&self.root(), &id(), self.zone.apex(), header).unwrap();
    }

    pub(in crate::command::signing) fn start(
        &self,
    ) -> Result<(ConfigManager, Arc<Live>), CommandError> {
        self.start_with(|manager| manager)
    }

    /// [`Fixture::start`] of the server that `with` gives.
    pub(in crate::command::signing) fn start_with(
        &self,
        with: impl FnOnce(ConfigManager) -> ConfigManager,
    ) -> Result<(ConfigManager, Arc<Live>), CommandError> {
        self.start_and(with, |_| {})
    }

    /// [`Fixture::start_with`], where `before` runs right before the start reads the journals.
    pub(in crate::command::signing) fn start_and(
        &self,
        with: impl FnOnce(ConfigManager) -> ConfigManager,
        before: impl FnOnce(&ConfigManager),
    ) -> Result<(ConfigManager, Arc<Live>), CommandError> {
        let (manager, live, _witness, replayed) = started_with(&self.dir, NOW + 10, with, before);
        replayed.map(|_| (manager, live))
    }

    /// Start once, and give how the zone answers, by the first word of a stop. The reason of a stop
    /// for the signed files says how the zone comes back.
    fn answers(&self) -> String {
        let (_manager, live) = self.start().unwrap();
        let says = answers(&live, APEX);
        if says == "serves" {
            let zones = live.snapshot().zones.clone();
            let zone = zones.iter().find(|zone| *zone.id() == id()).unwrap();
            assert_eq!(zone.served_soa().serial, self.row().serial);
            assert_eq!(zone.source_digest(), self.zone.source_digest());
        }
        if says.starts_with(STOP_FILES) {
            let says_how =
                says.contains("restart the server") || says.contains("then start the server");
            assert!(says_how, "{says}");
        }
        word(&says).to_owned()
    }

    /// Which of the two files stand: `signed.zone` and `signed.next`.
    pub(in crate::command::signing) fn files(&self) -> (bool, bool) {
        let is_there = |which| self.path(which).symlink_metadata().is_ok();
        (is_there(Which::Committed), is_there(Which::Next))
    }

    /// The names that went aside.
    pub(in crate::command::signing) fn aside(&self) -> usize {
        let dir = std::fs::read_dir(self.root().join("zones/example-test")).unwrap();
        let names = dir.map(|entry| entry.unwrap().file_name().into_string().unwrap());
        names
            .filter(|name| name == zone_store::signed_zones::DAMAGED)
            .count()
    }
}

pub(in crate::command::signing) fn state_of(
    manager: &ConfigManager,
    command: &CommandId,
) -> CommandState {
    manager.control.get(command).unwrap().unwrap().state
}

fn release() -> Change {
    Change::Release { audit: [9; 16] }
}

fn decision() -> Change {
    Change::Decision {
        command: String::from("signs"),
    }
}

const WAITS: &str = zone::Zone::WAITS_FOR_SIGNATURE;

/// A version that the row names serves, from either name, whatever made it, and has its own name
/// after the start. A copy of it goes. The row stays.
/// Breaks: `signed.next` is not looked at. The change is asked before the row. The copy stays.
#[test]
fn the_version_of_the_row_serves() {
    for change in ["frame", "decision", "renewal", "release"] {
        for place in ["next", "zone", "both"] {
            let fixture = Fixture::new();
            let made = match change {
                "frame" => fixture.frame.clone(),
                "decision" => decision(),
                "renewal" => Change::Renewal,
                _ => release(),
            };
            let header = fixture.prepare(3, made);
            fixture.serve(&header);
            if place != "next" {
                let copy = std::fs::read(fixture.path(Which::Next)).unwrap();
                fixture.settle(&header);
                if place == "both" {
                    std::fs::write(fixture.path(Which::Next), copy).unwrap();
                }
            }
            let serial = fixture.serial();
            for start in [1, 2] {
                assert_eq!(fixture.answers(), "serves", "{change}, {place}, {start}");
                assert_eq!(fixture.files(), (true, false), "{change}, {place}");
                assert_eq!(fixture.serial(), serial, "{change}, {place}");
            }
        }
    }
}

/// A version of the last frame, made on the row that stands, serves: its row moves and then its
/// file. One with another frame, another base or other records goes, and the row stays.
/// Breaks: each comparison left out.
#[test]
fn the_version_of_the_last_frame_serves() {
    let fixture = Fixture::new();
    let serial = fixture.serial();
    fixture.prepare(3, fixture.frame.clone());
    for start in [1, 2] {
        assert_eq!(fixture.answers(), "serves", "{start}");
        assert_eq!(fixture.files(), (true, false), "{start}");
        assert_eq!(fixture.serial(), serial + 3, "{start}");
    }

    for field in [
        "journal", "sequence", "checksum", "command", "no base", "serial", "digest", "version",
        "source",
    ] {
        let mut fixture = Fixture::new();
        let mut change = fixture.frame.clone();
        let mut base = fixture.base();
        if let (
            Change::Journal {
                journal,
                sequence,
                checksum,
                command,
            },
            Base::Row {
                serial,
                digest_version,
                digest,
            },
        ) = (&mut change, &mut base)
        {
            match field {
                "journal" => *journal = zone::journal::JournalId::new([1; 16]),
                "sequence" => *sequence += 1,
                "checksum" => checksum[31] ^= 1,
                "command" => command[15] ^= 1,
                "serial" => *serial = Serial::new(serial.value() - 1),
                "digest" => digest.as_mut().unwrap()[0] ^= 1,
                "version" => *digest_version += 1,
                _ => {}
            }
        }
        if field == "no base" {
            base = Base::NoRow;
        }
        if field == "source" {
            let text = "$TTL 300\n@ IN SOA ns admin 9 3600 600 604800 300\n@ IN NS ns\n\
                        ns IN A 192.0.2.1\n";
            let apex = fixture.zone.apex().clone();
            fixture.zone = Zone::read(id(), apex, text).unwrap();
        }
        fixture.prepare_on(3, base, change);
        for start in [1, 2] {
            assert_eq!(fixture.answers(), WAITS, "{field}, {start}");
            assert_eq!(fixture.files(), (false, false), "{field}, {start}");
            assert_eq!(fixture.serial(), serial, "{field}, {start}");
        }
    }
}

/// A renewal and a release that the row does not name go, also where a hold stands for the
/// release. So does the version of a decision that the store does not hold.
/// Breaks: a release stays. A release goes with no look at the row. A decision stays.
#[test]
fn a_version_that_no_fact_names_goes() {
    for (change, held, stays) in [
        (Change::Renewal, false, false),
        (release(), false, false),
        (release(), true, false),
        (Change::Renewal, true, true),
        (decision(), false, false),
        (decision(), true, false),
    ] {
        let fixture = Fixture::new();
        fixture.prepare(3, change.clone());
        if held {
            hold(&fixture.dir, APEX);
        }
        let serial = fixture.serial();
        for start in [1, 2] {
            let says = fixture.answers();
            assert_eq!(says != WAITS, held, "{change:?}, {start}: {says}");
            assert_eq!(
                fixture.files(),
                (false, stays),
                "{change:?}, {held}, {start}"
            );
            assert_eq!(fixture.serial(), serial, "{change:?}, {start}");
        }
    }
}

/// A held zone with a release that its row names keeps the file and the row, and does not serve.
/// Break: the kind alone decides for a held zone.
#[test]
fn a_release_that_the_row_names_stays_where_a_hold_stands() {
    let fixture = Fixture::new();
    let header = fixture.prepare(3, release());
    fixture.serve(&header);
    hold(&fixture.dir, APEX);
    for _ in 0..2 {
        assert_ne!(fixture.answers(), "serves");
        assert_eq!(fixture.files(), (false, true));
    }
}

/// A damaged file goes aside at either name, whether its head or its body is wrong, and the good
/// one at the other name serves.
/// Breaks: a damaged `signed.zone` ends the judgment. A damaged file is deleted, or stays.
#[test]
fn a_damaged_file_goes_aside() {
    for at_head in [false, true] {
        for (bad, good) in [
            (Which::Committed, true),
            (Which::Next, true),
            (Which::Committed, false),
            (Which::Next, false),
        ] {
            let fixture = Fixture::new();
            let header = fixture.prepare(3, Change::Renewal);
            fixture.serve(&header);
            let mut octets = std::fs::read(fixture.path(Which::Next)).unwrap();
            if bad == Which::Next {
                fixture.settle(&header);
            }
            // A head that is whole gives the version, and only the reading of the body finds it.
            let place = if at_head { 0 } else { octets.len() - 1 };
            octets[place] ^= 1;
            std::fs::write(fixture.path(bad), octets).unwrap();
            if !good {
                let other = match bad {
                    Which::Next => Which::Committed,
                    Which::Committed => Which::Next,
                };
                std::fs::remove_file(fixture.path(other)).unwrap();
            }
            let says = if good { "serves" } else { WAITS };
            // A copy beside a good `signed.zone` goes by its head, and nobody reads its body.
            let aside = usize::from(at_head || !(good && bad == Which::Next));
            for start in [1, 2] {
                let case = format!("{at_head}, {bad:?}, {good}, {start}");
                assert_eq!(fixture.answers(), says, "{case}");
                assert_eq!(fixture.files(), (good, false), "{case}");
                assert_eq!(fixture.aside(), aside, "{case}");
            }
        }
    }
}

/// A `signed.next` that does not read says nothing, so the zone stops and each file stays, also
/// beside a good `signed.zone`. Each start logs the stop once, with its reason. Once the file reads, the
/// start finishes.
/// Breaks: a read error counts as damage, or as no file; the stop is not logged.
#[test]
fn a_file_that_does_not_read_stays() {
    let fixture = Fixture::new();
    let header = fixture.prepare(3, Change::Renewal);
    fixture.serve(&header);
    let octets = std::fs::read(fixture.path(Which::Next)).unwrap();
    fixture.settle(&header);
    std::fs::write(fixture.path(Which::Next), octets).unwrap();
    let before = fixture.octets();
    UNREAD.with(|unread| unread.set(Some(Which::Next)));
    for start in [1, 2] {
        let log = crate::testing::logged(|| {
            assert_eq!(fixture.answers(), STOP_FILES, "{start}");
        });
        assert_eq!(log.matches("the zone is stopped").count(), 1, "{log}");
        assert!(
            log.contains(STOP_FILES) && log.contains(id().as_str()),
            "{log}"
        );
        assert_eq!(fixture.octets(), before, "{start}");
    }
    UNREAD.with(|unread| unread.set(None));
    assert_eq!(fixture.answers(), "serves");
    assert_eq!(fixture.files(), (true, false));
}

/// A link at `signed.next` is no version, so it stops nothing and stays.
/// Break: a link stops the zone.
#[test]
fn a_link_is_no_version() {
    let fixture = Fixture::new();
    let header = fixture.prepare(3, Change::Renewal);
    fixture.serve(&header);
    fixture.settle(&header);
    std::os::unix::fs::symlink("elsewhere", fixture.path(Which::Next)).unwrap();
    for start in [1, 2] {
        assert_eq!(fixture.answers(), "serves", "{start}");
        assert_eq!(fixture.files(), (true, true), "{start}");
    }
}

/// Where `signed.zone` does not read now, or belongs to another zone, no version takes its name. The
/// zone stops alone, and both files and the row stay.
/// Breaks: the version takes the name over a file that does not read. The apex is not compared.
#[test]
fn no_version_takes_the_name_of_a_file_that_stays() {
    for kept in ["unread", "another zone"] {
        for made in ["named", "frame"] {
            let fixture = Fixture::new();
            match kept {
                "unread" => fixture.settle(&fixture.prepare(2, Change::Renewal)),
                _ => {
                    let header = fixture.prepare_of_another(Change::Renewal);
                    let apex = Name::from_text("old.test").unwrap();
                    settle(&fixture.root(), &id(), &apex, &header).unwrap();
                }
            }
            match made {
                "named" => fixture.serve(&fixture.prepare(3, Change::Renewal)),
                _ => drop(fixture.prepare(3, fixture.frame.clone())),
            }
            let before = (fixture.octets(), fixture.serial());
            if kept == "unread" {
                UNREAD.with(|unread| unread.set(Some(Which::Committed)));
            }
            for start in [1, 2] {
                let (_manager, live) = fixture.start().unwrap();
                let says = answers(&live, APEX);
                assert_eq!(word(&says), STOP_FILES, "{kept}, {made}, {start}");
                assert!(
                    says.contains("then restart") || says.contains("Then restart"),
                    "{says}"
                );
                let after = (fixture.octets(), fixture.serial());
                assert!(after == before, "{kept}, {made}, {start}");
            }
            UNREAD.with(|unread| unread.set(None));
            if kept == "unread" {
                assert_eq!(fixture.answers(), "serves", "{made}");
                assert_eq!(fixture.files(), (true, false), "{made}");
            }
        }
    }
}

/// A `signed.next` of another zone stays, whatever made it, also where a hold stands.
/// Break: the kind of its change decides before its apex.
#[test]
fn a_prepared_file_of_another_zone_stays() {
    for change in [release(), Change::Renewal] {
        for held in [false, true] {
            let fixture = Fixture::new();
            fixture.prepare_of_another(change.clone());
            if held {
                hold(&fixture.dir, APEX);
            }
            let before = fixture.octets();
            for start in [1, 2] {
                assert_ne!(fixture.answers(), "serves");
                assert!(fixture.octets() == before, "{change:?}, {held}, {start}");
            }
        }
    }
}

/// Where the pointer is not durable, no row and no `signed.next` moves, and the zone stops. The
/// next start finishes. A zone with nothing in `signed.next` serves all the same.
/// Breaks: no sync of the pointer. A sync for each start.
#[test]
fn no_row_moves_on_a_pointer_that_is_not_durable() {
    for change in ["frame", "renewal", "settled"] {
        let fixture = Fixture::new();
        let made = match change {
            "frame" => fixture.frame.clone(),
            _ => Change::Renewal,
        };
        let header = fixture.prepare(3, made);
        if change == "settled" {
            fixture.serve(&header);
            fixture.settle(&header);
        }
        let (serial, files) = (fixture.serial(), fixture.files());
        fail_pointer_sync_for_tests(true);
        taken();
        let says = fixture.answers();
        // A zone with nothing in `signed.next` costs no sync.
        assert_eq!(taken(), usize::from(change != "settled"), "{change}");
        fail_pointer_sync_for_tests(false);
        match change {
            "settled" => assert_eq!(says, "serves"),
            _ => assert_eq!(says, STOP_FILES),
        }
        assert_eq!((fixture.serial(), fixture.files()), (serial, files));
        let says = if change == "renewal" { WAITS } else { "serves" };
        assert_eq!(fixture.answers(), says, "{change}");
    }
}

/// A table of the witness that takes no other row: SQLite then answers a write there as it answers a full
/// disk. The connection of the witness reaches no table of a test, so this is an own one, which is empty.
pub(in crate::command::signing) const NO_ROOM_TABLE: &str = "DROP TABLE rekey_pending;
     CREATE TABLE rekey_pending (no_room INTEGER PRIMARY KEY AUTOINCREMENT, apex BLOB);
     INSERT INTO sqlite_sequence (name, seq) VALUES ('rekey_pending', 9223372036854775807);";

/// The step of a trigger that meets [`NO_ROOM_TABLE`].
pub(in crate::command::signing) const TAKES_NONE: &str =
    "INSERT INTO rekey_pending (apex) VALUES (x'00')";

/// Make the disk of `fixture` take no write of a row of the witness, where `when` says so.
pub(in crate::command::signing) fn stop_writes(fixture: &Fixture, when: &str) {
    outside(fixture, NO_ROOM_TABLE);
    fail_writes(fixture, when, TAKES_NONE);
}

/// Run `step` before each write of a row of the witness, where `when` says so.
fn fail_writes(fixture: &Fixture, when: &str, step: &str) {
    outside(
        fixture,
        &format!("CREATE TRIGGER no_write BEFORE UPDATE ON witness {when} BEGIN {step}; END"),
    );
}

pub(in crate::command::signing) fn let_writes(fixture: &Fixture) {
    outside(fixture, "DROP TRIGGER no_write");
}

/// Run `call` on the store of `manager`.
fn on_store_of(manager: &ConfigManager, call: impl FnOnce(&SerialWitness)) {
    let held = manager.witness_lock();
    let done = held.as_ref().unwrap().on_signing(None, |store, _| {
        call(store);
        Ok(())
    });
    done.unwrap();
}

fn outside(fixture: &Fixture, sql: &str) {
    let file = fixture.root().join(state::STATE_FILE);
    let connection = rusqlite::Connection::open(file).unwrap();
    connection.execute_batch(sql).unwrap();
}

/// The version of `change` in `signed.next`, and in its row where the row names it.
fn prepared(change: &str) -> Fixture {
    let fixture = Fixture::new();
    let mut older = fixture.frame.clone();
    if let Change::Journal { sequence, .. } = &mut older {
        *sequence += 1;
    }
    let made = match change {
        "frame" => fixture.frame.clone(),
        "named" | "renewal" => Change::Renewal,
        "an older frame" => older,
        _ => release(),
    };
    let header = fixture.prepare(3, made);
    if change == "named" {
        fixture.serve(&header);
    }
    fixture
}

/// Where the disk takes no write that proves a row or moves it, the zone stops alone: the server
/// starts, and no file and no row changed. A file that goes because the row does not name it needs that
/// proof too. Each later try leaves the zone so while the disk takes no write. The first one after that
/// gives the clients the zone with no restart, and a restart gives the same.
/// Breaks: the start ends with the error. A failed proof counts. The files move before the rows. A try
/// that failed is the last one.
#[test]
fn a_zone_with_no_proof_waits_for_the_disk_alone() {
    for change in ["frame", "named", "release", "renewal", "an older frame"] {
        let fixture = prepared(change);
        let (serial, before) = (fixture.serial(), fixture.octets());
        stop_writes(&fixture, "");
        let (manager, live) = fixture.start().unwrap();
        for offset in [0, 20, 40] {
            if offset > 0 {
                manager.settle_signing(UnixSeconds::new(NOW + offset));
            }
            let says = answers(&live, APEX);
            assert_eq!(word(&says), STOP_FILES, "{change}: {says}");
            assert!(says.contains("is full"), "{change}: {says}");
            assert!(says.contains("with no restart"), "{change}: {says}");
            assert_eq!(fixture.serial(), serial, "{change}");
            assert!(fixture.octets() == before, "{change}");
        }
        let_writes(&fixture);
        manager.settle_signing(UnixSeconds::new(NOW + 60));
        let (says, files) = match change {
            "frame" | "named" => ("serves", (true, false)),
            _ => (WAITS, (false, false)),
        };
        assert_eq!(answers(&live, APEX), says, "{change}");
        assert_eq!(fixture.files(), files, "{change}");
        assert_eq!(fixture.serial() == serial, change != "frame", "{change}");
        assert!(!manager.locked_for_tests(|locked| locked.unsettled().owes()));
        drop(manager);
        assert_eq!(fixture.answers(), says, "{change}");
        assert_eq!(fixture.files(), files, "{change}");
    }
}

/// An index that each write of a row of the witness writes too, and that no read of the rows needs.
const WITH_INDEX: &str =
    "DROP TABLE rekey_pending; CREATE TABLE rekey_pending (apex BLOB, other TEXT);
     CREATE INDEX damaged ON rekey_pending (other);
     CREATE TRIGGER no_write BEFORE UPDATE ON witness
     BEGIN INSERT INTO rekey_pending VALUES (x'00', 'a'); END;";

/// Before each write of a row of the witness, write to an index of zeros. The next start gets it once it
/// has read the store, because the open of the store looks at each index.
fn damage_at_the_read(fixture: &Fixture) {
    let file = fixture.root().join(state::STATE_FILE);
    AT_READ.set(Some(Box::new(move || {
        let connection = rusqlite::Connection::open(&file).unwrap();
        connection.execute_batch(WITH_INDEX).unwrap();
        let number = |sql: &str| connection.query_row(sql, [], |row| row.get::<_, usize>(0));
        let root = number("SELECT rootpage FROM sqlite_schema WHERE name = 'damaged'").unwrap();
        let size = number("PRAGMA page_size").unwrap();
        assert_eq!(number("PRAGMA wal_checkpoint(TRUNCATE)").unwrap(), 0);
        drop(connection);
        let mut octets = std::fs::OpenOptions::new().write(true).open(&file).unwrap();
        let place = u64::try_from((root - 1) * size).unwrap();
        std::io::Seek::seek(&mut octets, std::io::SeekFrom::Start(place)).unwrap();
        std::io::Write::write_all(&mut octets, &vec![0; size]).unwrap();
    })));
}

/// Cut the log of the store inside the page of an index right before the next start reads a version. Only
/// a write of a row of the witness meets that page.
fn cut_at_the_read(fixture: &Fixture) {
    let file = fixture.root().join(state::STATE_FILE);
    AT_READ.set(Some(Box::new(move || {
        let connection = rusqlite::Connection::open(&file).unwrap();
        connection.execute_batch(WITH_INDEX).unwrap();
        connection.execute_batch("REINDEX damaged").unwrap();
        let number = |sql: &str| connection.query_row(sql, [], |row| row.get::<_, usize>(0));
        let root = number("SELECT rootpage FROM sqlite_schema WHERE name = 'damaged'").unwrap();
        let size = number("PRAGMA page_size").unwrap();
        let log = file.with_file_name(format!("{}-wal", state::STATE_FILE));
        let octets = std::fs::read(&log).unwrap();
        let frame = octets.len() - size - 24;
        let page = u32::from_be_bytes(octets[frame..][..4].try_into().unwrap());
        assert_eq!(usize::try_from(page).unwrap(), root);
        let log = std::fs::OpenOptions::new().write(true).open(&log).unwrap();
        log.set_len(u64::try_from(frame + 24 + size / 2).unwrap())
            .unwrap();
    })));
}

/// An error that is not one of a disk that takes no write ends the start, and no file changed: a rule of
/// the store that the write breaks, and damage of the store that the reads do not meet. A file that ends
/// inside a page is such damage, and SQLite calls it an error of the disk.
/// Breaks: each error of SQLite counts as a disk that takes no write. A file that ends inside a page does.
#[test]
fn a_start_ends_where_the_store_is_damaged() {
    for change in ["frame", "named"] {
        for says in ["a rule, for a test", "malformed", "disk I/O error"] {
            let fixture = prepared(change);
            let (serial, before) = (fixture.serial(), fixture.octets());
            match says {
                "malformed" => damage_at_the_read(&fixture),
                "disk I/O error" => cut_at_the_read(&fixture),
                _ => fail_writes(&fixture, "", "SELECT RAISE(ABORT, 'a rule, for a test')"),
            }
            let done = fixture.start().map(|(_, live)| answers(&live, APEX));
            let refused = done.unwrap_err().to_string();
            assert!(refused.contains(says), "{change}: {refused}");
            assert!(
                refused.contains("a row of the witness"),
                "{change}: {refused}"
            );
            assert_eq!(fixture.serial(), serial, "{change}");
            assert!(fixture.octets() == before, "{change}");
        }
    }
}

/// The two changes of another program: another serial, and a fence alone.
const CHANGES: [&str; 2] = ["serial = 900", "state = 'fenced'"];

/// Make `change` in the row of `name` from outside, once the next start has it.
fn changes_at_the_read(fixture: &Fixture, name: &str, change: &str) {
    let file = fixture.root().join(state::STATE_FILE);
    let sql = format!("UPDATE witness SET {change} WHERE name LIKE '{name}%'");
    AT_READ.set(Some(Box::new(move || {
        let connection = rusqlite::Connection::open(file).unwrap();
        assert_eq!(connection.execute(&sql, []).unwrap(), 1);
    })));
}

/// Another program changes the row after the server read it: its serial, or its state alone. The start
/// ends then, whether the disk takes the write of the start or not, and no file changed. A row of another
/// zone counts too, where the write moves a row.
/// Breaks: the rows are not compared after a failed write. Only those of the write are. The state of a
/// row does not count.
#[test]
fn a_start_ends_where_a_row_changed() {
    for (takes, change) in [false, true]
        .into_iter()
        .flat_map(|takes| CHANGES.map(|one| (takes, one)))
    {
        let fixture = prepared("named");
        let before = fixture.octets();
        if !takes {
            stop_writes(&fixture, "WHEN NEW.served_at != OLD.served_at");
        }
        changes_at_the_read(&fixture, "example.test", change);
        let refused = fixture.start().map(drop).unwrap_err().to_string();
        assert!(
            refused.contains("a row changed"),
            "{takes}, {change}: {refused}"
        );
        assert!(fixture.octets() == before, "{takes}, {change}");
    }
    for change in CHANGES {
        // The version of the other zone has its name, so no write of the start is for its row.
        let (fixture, alpha, header) = with_alpha(0);
        settle(&fixture.root(), alpha.id(), alpha.apex(), &header).unwrap();
        fixture.prepare(3, fixture.frame.clone());
        stop_writes(&fixture, "WHEN OLD.name LIKE 'example.test%'");
        changes_at_the_read(&fixture, "alpha.test", change);
        let refused = fixture.start().map(drop).unwrap_err().to_string();
        assert!(refused.contains("a row changed"), "{change}: {refused}");
    }
}

/// Another program writes the row that the start would move to, and the disk then takes no write. The
/// question before the writes moved nothing, so that row is no row of the start, and the start ends.
/// The row has its value already, so the write that fails is the one beside it.
/// Break: each write of the start can have moved the row.
#[test]
fn a_move_that_the_start_did_not_make_ends_it() {
    let fixture = Fixture::new();
    let version = fixture.prepare(3, fixture.frame.clone()).version();
    let before = fixture.octets();
    let digest: String = (version.digest.octets().iter())
        .map(|octet| format!("{octet:02x}"))
        .collect();
    let file = fixture.root().join(state::STATE_FILE);
    let sql = format!(
        "UPDATE witness SET serial = {}, digest = x'{digest}' WHERE name LIKE 'example.test%';
         {NO_ROOM_TABLE}
         CREATE TRIGGER no_write BEFORE INSERT ON served_signed BEGIN {TAKES_NONE}; END;",
        version.serial.value(),
    );
    AT_READ.set(Some(Box::new(move || {
        let connection = rusqlite::Connection::open(file).unwrap();
        connection.execute_batch(&sql).unwrap();
    })));
    let refused = fixture.start().map(drop).unwrap_err().to_string();
    assert!(refused.contains("a row changed"), "{refused}");
    assert_eq!(fixture.serial(), version.serial.value());
    assert!(fixture.octets() == before);
}

/// The write went in and its sync failed, so nothing says that it stands. The zone stops with its file,
/// and the next start serves the version, which its row names now.
/// Break: a row that the start itself moved counts as one that changed.
#[test]
fn a_move_with_no_known_end_stops_only_its_zone() {
    let fixture = prepared("frame");
    let (serial, before) = (fixture.serial(), fixture.octets());
    let fails = |manager: &ConfigManager| {
        on_store_of(manager, SerialWitness::fail_next_write_after_commit);
    };
    let (manager, live) = fixture.start_and(|manager| manager, fails).unwrap();
    assert_eq!(word(&answers(&live, APEX)), STOP_FILES);
    assert_ne!(fixture.serial(), serial);
    assert!(fixture.octets() == before);
    drop(manager);
    assert_eq!(fixture.answers(), "serves");
    assert_eq!(fixture.files(), (true, false));
}

/// A version that has the name `signed.zone` serves with no proof, and what waits beside it stays for a
/// later start.
/// Breaks: the zone stops. The file beside it goes with no proof.
#[test]
fn a_committed_version_serves_where_the_proof_fails() {
    for next in ["a copy", "of no row"] {
        let fixture = Fixture::new();
        let header = fixture.prepare(3, Change::Renewal);
        fixture.serve(&header);
        let copy = std::fs::read(fixture.path(Which::Next)).unwrap();
        fixture.settle(&header);
        match next {
            "a copy" => std::fs::write(fixture.path(Which::Next), copy).unwrap(),
            _ => drop(fixture.prepare(4, Change::Renewal)),
        }
        let before = fixture.octets();
        stop_writes(&fixture, "");
        assert_eq!(fixture.answers(), "serves", "{next}");
        assert!(fixture.octets() == before, "{next}");
        let_writes(&fixture);
        assert_eq!(fixture.answers(), "serves", "{next}");
        assert_eq!(fixture.files(), (true, false), "{next}");
    }
}

/// The proofs of the rows are one write and the moves of the rows are another one, so where the disk
/// takes only one of them, only the zones of the other one stop. Here the row of `alpha.test` needs its
/// proof, and the row of `example.test` moves.
/// Breaks: each failed write stops all of the zones. The stop comes from the first look at the store
/// alone.
#[test]
fn a_write_that_fails_stops_only_its_own_zones() {
    let moved = "NEW.serial <> OLD.serial";
    // The first look at the store comes before the proof of `alpha.test`, so this one passes there.
    let after_the_proof = format!(
        "{moved} AND (SELECT served_at FROM witness WHERE name LIKE 'alpha.test%') <> {}",
        NOW + 3
    );
    for (when, says) in [
        ("NEW.serial = OLD.serial", [STOP_FILES, "serves"]),
        (moved, ["serves", STOP_FILES]),
        (after_the_proof.as_str(), ["serves", STOP_FILES]),
    ] {
        let (fixture, ..) = with_alpha(0);
        fixture.prepare(3, fixture.frame.clone());
        let before = fixture.octets();
        stop_writes(&fixture, &format!("WHEN {when}"));
        let (manager, live) = fixture.start().unwrap();
        let both = || [ALPHA, APEX].map(|apex| word(&answers(&live, apex)).to_owned());
        assert_eq!(both(), says, "{when}");
        assert_eq!(fixture.octets() == before, says[1] == STOP_FILES, "{when}");
        drop(manager);
        let_writes(&fixture);
        let (_manager, live) = fixture.start().unwrap();
        for apex in [ALPHA, APEX] {
            assert_eq!(answers(&live, apex), "serves", "{when}: {apex}");
        }
    }
}

/// Where the rows do not read after the failed write, nothing says what the zones served, so the start
/// publishes nothing. The look at the store before a move is such a write too.
/// Breaks: each failed write counts as a disk that takes no write. A failed look counts with no read of
/// the rows after it.
#[test]
fn a_start_ends_where_the_rows_do_not_read() {
    for change in ["frame", "named"] {
        for is_gone in [true, false] {
            let fixture = prepared(change);
            let before = fixture.octets();
            stop_writes(&fixture, "");
            let refused = fixture.start_and(
                |manager| manager,
                |manager| match is_gone {
                    true => outside(&fixture, "ALTER TABLE witness RENAME TO gone"),
                    false => on_store_of(manager, SerialWitness::fail_next_read),
                },
            );
            let refused = refused.map(drop).unwrap_err().to_string();
            assert!(
                refused.contains("witness"),
                "{change}, {is_gone}: {refused}"
            );
            assert!(fixture.octets() == before, "{change}, {is_gone}");
        }
    }
}

/// While a change of the signing of the zone is open, no octet of its files changes. A zone that was
/// served signed says what stops it, also where the store lost the key, as after a restore.
/// Breaks: the look at the change comes after the judgment. A name with no key counts as one that
/// was never served signed.
#[test]
fn an_open_change_keeps_each_file() {
    for (place, knows_key) in [
        (Which::Committed, true),
        (Which::Next, true),
        (Which::Next, false),
    ] {
        let fixture = Fixture::new();
        let header = fixture.prepare(3, release());
        if place == Which::Committed {
            fixture.settle(&header);
            fixture.prepare(4, release());
        }
        signed_with_an_open_decision(&fixture.dir, APEX, "goes");
        if !knows_key {
            let store = rusqlite::Connection::open(fixture.root().join(state::STATE_FILE)).unwrap();
            let changed = store.execute("UPDATE served_signed SET key = NULL", []);
            assert_eq!(changed, Ok(1));
        }
        let (serial, files) = (fixture.serial(), fixture.files());
        for start in [1, 2] {
            let case = format!("{place:?}, {knows_key}, {start}");
            let (_manager, live) = fixture.start().unwrap();
            let says = answers(&live, APEX);
            assert_eq!(word(&says), STOP_FILES, "{case}");
            assert!(says.contains("restart the server"), "{case}: {says}");
            let is_gone = place == Which::Next;
            assert_eq!(says.contains("its file is gone"), is_gone, "{case}: {says}");
            assert_eq!(
                (fixture.serial(), fixture.files()),
                (serial, files),
                "{case}"
            );
        }
    }
}

pub(in crate::command::signing) const ALPHA: &str = "alpha.test";

/// [`Fixture::new`] with a second signed zone `alpha.test`, whose apex has `more` more addresses. Its
/// row names the version at its `signed.next`. It gives the second zone and that version.
pub(in crate::command::signing) fn with_alpha(more: usize) -> (Fixture, Zone, Header) {
    with_static(ALPHA, more)
}

/// [`with_alpha`], with the second zone at `name`.
fn with_static(name: &str, more: usize) -> (Fixture, Zone, Header) {
    let fixture = Fixture::new();
    let zone_id = ZoneId::new(&name.replace('.', "-")).unwrap();
    let mut text = String::from(
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
    );
    for last in 0..more {
        text.push_str(&format!("@ IN A 198.51.100.{last}\n"));
    }
    offline(&fixture.dir, NOW + 3, |manager| {
        let create = |file: &str, content: String| Payload::CreateFile {
            path: PathBuf::from(format!("zones/{}/{file}", name.replace('.', "-"))),
            content,
        };
        let edit = by_file(
            "alpha",
            Payload::Batch(vec![
                create("zone.toml", signed_meta().replace(APEX, name)),
                create("records.zone", text.clone()),
            ]),
        );
        let made = with_later_build(|| manager.submit(edit, UnixSeconds::new(NOW + 3)));
        made.unwrap();
    });
    let apex = Name::from_text(name).unwrap();
    let zone = Zone::read(zone_id.clone(), apex, &text).unwrap();
    let made = (Base::NoRow, Change::Renewal);
    let header = prepare_on(&fixture.root(), &zone, 5, KEY, made);
    fixture.serve_of(&serve_of(
        (&zone_id, &wire(name)),
        None,
        &zone,
        &header,
        fixture.running().value(),
    ));
    (fixture, zone, header)
}

/// Start with `free` records left in the set, and give how the zones `alpha.test` and
/// `example.test` answer.
fn start_with_room(fixture: &Fixture, free: usize) -> [String; 2] {
    start_in(fixture, free, [ALPHA, APEX])
}

/// [`start_with_room`], for the zones `names`.
fn start_in(fixture: &Fixture, free: usize, names: [&str; 2]) -> [String; 2] {
    let (_manager, live, _witness, replayed) = started(&fixture.dir, NOW + 10, |manager| {
        let reserve = manager.live.as_ref().unwrap().record_reserve();
        reserve.set(zone::MAX_SET_RECORDS - free);
    });
    replayed.unwrap();
    names.map(|apex| word(&answers(&live, apex)).to_owned())
}

/// The least count of free records with which a set of `zones` fits.
fn least_room(zones: Vec<Zone>) -> usize {
    let zones = Zones::new(zones, zone::Served::default()).unwrap();
    let fits = |free: &usize| zones.room_for(zone::MAX_SET_RECORDS - free).is_ok();
    (1..1_000).find(fits).unwrap()
}

/// The zone `zone` with the version at its `signed.next`.
fn signed_next(fixture: &Fixture, zone: &Zone) -> Zone {
    let file = read(&fixture.root(), zone.id(), zone.apex(), Which::Next);
    file.unwrap().unwrap().onto(zone.clone()).unwrap()
}

/// Two zones whose versions do not fit into the set together: the first one serves, the other one
/// stops alone, and its row and its file stay.
/// Breaks: the row moves before the admission. The set is refused whole.
#[test]
fn a_version_that_does_not_fit_stops_alone() {
    let (fixture, alpha, _) = with_alpha(0);
    fixture.prepare(3, fixture.frame.clone());
    let serial = fixture.serial();
    // One record too few for both.
    let both = [&alpha, &fixture.zone].map(|zone| signed_next(&fixture, zone));
    let one = least_room(both.to_vec()) - 1;
    for _ in 0..2 {
        assert_eq!(start_with_room(&fixture, one), ["serves", STOP_FILES]);
        assert_eq!((fixture.serial(), fixture.files()), (serial, (false, true)));
    }
    assert_eq!(start_with_room(&fixture, 1_000), ["serves", "serves"]);
    assert_eq!(
        (fixture.serial(), fixture.files()),
        (serial + 3, (true, false))
    );
}

/// The version of the first zone does not fit even alone. Its records with no signature take no room
/// from the other zone, whose version fits once the first zone stops. The row and the file of the
/// first zone stay.
/// Break: a zone whose version is not admitted counts with its records.
#[test]
fn a_zone_that_stops_leaves_its_room_to_the_other() {
    let (fixture, alpha, header) = with_alpha(60);
    fixture.prepare(3, fixture.frame.clone());
    let signed = [&alpha, &fixture.zone].map(|zone| signed_next(&fixture, zone));
    let alone = signed.clone().map(|zone| least_room(vec![zone]));
    let free = alone[0] - 1;
    // The control of the numbers: the other version fits alone, and not beside the first records.
    assert!(alone[1] <= free);
    assert!(least_room(vec![alpha.clone(), signed[1].clone()]) > free);
    let place = fixture
        .root()
        .join("zones/alpha-test")
        .join(Which::Next.name());
    let octets = std::fs::read(&place).unwrap();
    for start in [1, 2] {
        assert_eq!(start_with_room(&fixture, free), [STOP_FILES, "serves"]);
        assert!(std::fs::read(&place).unwrap() == octets, "{start}");
        let rows = fixture.store().read_all().unwrap().rows;
        let row = rows.iter().find(|row| row.apex == wire(ALPHA));
        assert!(names(row, &header), "{start}: {row:?}");
    }
}

/// Take the row of `example.test` away, and fill the witness to the limit of its rows.
fn fill_the_store(fixture: &Fixture) {
    let file = fixture.root().join(state::STATE_FILE);
    let store = rusqlite::Connection::open(&file).unwrap();
    store
        .execute("DELETE FROM witness WHERE apex = ?1", [wire(APEX)])
        .unwrap();
    let held: usize = store
        .query_row("SELECT COUNT(*) FROM witness", [], |row| row.get(0))
        .unwrap();
    let missing = state::MAX_WITNESS_ROWS - held;
    let fill = store.unchecked_transaction().unwrap();
    for number in 0..missing {
        let name = format!("z{number}.fill");
        fill.prepare_cached(
            "INSERT INTO witness (apex, name, first, serial, digest, digest_version, state,
                 zone_id, served_at)
             VALUES (?1, ?2, 1, 1, NULL, 1, 'served', NULL, 1)",
        )
        .unwrap()
        .execute(rusqlite::params![wire(&name), name])
        .unwrap();
    }
    fill.commit().unwrap();
    drop(store);
}

/// At the limit of the rows of the witness, a version that needs a new row stops its zone alone at
/// each start. The file stays, and the other zone serves.
/// Break: the refusal for a limit ends the start.
#[test]
fn a_full_store_stops_the_zone_with_no_row_alone() {
    let (fixture, _alpha, _) = with_alpha(0);
    let header = fixture.prepare_on(3, Base::NoRow, fixture.frame.clone());
    fill_the_store(&fixture);
    let before = fixture.octets();
    for start in [1, 2] {
        let (_manager, live) = fixture.start().unwrap();
        let says = [ALPHA, APEX].map(|apex| word(&answers(&live, apex)).to_owned());
        assert_eq!(says, ["serves", STOP_FILES], "{start}");
        assert!(fixture.octets() == before, "{start}: {header:?}");
    }
    let limit = StoreError::SigningFull {
        what: "apexes served signed",
        count: 2,
        limit: 1,
    };
    assert!(is_refusal(&limit));
}

/// Two versions that fit alone and not together, by the records of the set or by those that a start
/// reads. The store does not take the one of `example.test`, which leaves its room to the other
/// zone, whichever comes first. So the other zone serves at each start, and the files and the rows
/// stay.
/// Breaks: the store is asked only after the admission. The room of a version that the store refuses
/// stays taken.
#[test]
fn a_version_that_the_store_refuses_leaves_its_room() {
    for name in [ALPHA, "zulu.test"] {
        for limit in ["set", "read"] {
            let (fixture, zone, header) = with_static(name, 0);
            let own = fixture.prepare_on(3, Base::NoRow, fixture.frame.clone());
            fill_the_store(&fixture);
            let both = [&fixture.zone, &zone].map(|zone| signed_next(&fixture, zone));
            let free = match limit {
                "set" => least_room(both.to_vec()) - 1,
                _ => 1_000,
            };
            let read = own.records().max(header.records());
            READ_ROOM.with(|room| room.set((limit == "read").then_some(read)));
            let before = fixture.octets();
            for start in [1, 2] {
                let says = start_in(&fixture, free, [name, APEX]);
                assert_eq!(says, ["serves", STOP_FILES], "{name}, {limit}, {start}");
                assert!(fixture.octets() == before, "{name}, {limit}, {start}");
                let rows = fixture.store().read_all().unwrap().rows;
                assert_eq!(rows.len(), state::MAX_WITNESS_ROWS);
            }
            READ_ROOM.with(|room| room.set(None));
        }
    }
}

/// The first zone stops because its `signed.zone` must stay, after its version was read. The start
/// has room to read one version, and the other zone gets it at each start. Both files of the first
/// zone stay.
/// Break: a zone with no room to be read is not judged again.
#[test]
fn a_zone_whose_file_stays_leaves_its_room() {
    let (fixture, _zone, header) = with_alpha(0);
    let own = fixture.prepare(3, fixture.frame.clone());
    let folder = fixture.root().join("zones/alpha-test");
    let [committed, next] = [Which::Committed, Which::Next].map(|which| folder.join(which.name()));
    // A file of another zone, which no start replaces.
    std::fs::copy(fixture.path(Which::Next), &committed).unwrap();
    let octets = || [&committed, &next].map(|path| std::fs::read(path).unwrap());
    let before = octets();
    READ_ROOM.with(|room| room.set(Some(own.records().max(header.records()))));
    for start in [1, 2] {
        let says = start_in(&fixture, 1_000, [ALPHA, APEX]);
        assert_eq!(says, [STOP_FILES, "serves"], "{start}");
        assert!(octets() == before, "{start}");
    }
    READ_ROOM.with(|room| room.set(None));
}

/// A row past the bound stops its zone, and nothing says which file counts. Both files stay, also a
/// prepared release, and the other zone serves at each start.
/// Break: a row past the bound counts as no row.
#[test]
fn a_row_past_the_bound_keeps_each_file() {
    for held in [false, true] {
        let (fixture, _alpha, _) = with_alpha(0);
        fixture.settle(&fixture.prepare(2, Change::Renewal));
        fixture.prepare(3, release());
        let mut row = fixture.row();
        row.serial = row.first.plus(1 << 31);
        fixture.store().write_row_as_is(&row).unwrap();
        if held {
            hold(&fixture.dir, APEX);
        }
        let before = fixture.octets();
        for start in [1, 2] {
            let (_manager, live) = fixture.start().unwrap();
            assert_eq!(answers(&live, ALPHA), "serves", "{start}");
            assert_eq!(word(&answers(&live, APEX)), STOP_BOUND, "{start}");
            assert!(fixture.octets() == before, "{held}, {start}");
        }
    }
}

/// A start with no witness judges no signed zone, and looks for none on the disk.
/// Break: the protected names are read before the witness.
#[test]
fn a_start_with_no_witness_looks_for_none() {
    let (dir, manager, live) = serving();
    let mut snapshot = Snapshot::clone(&live.load());
    let applying = manager.hold_for(Purpose::Recovery).unwrap();
    WITNESS_LOOKS.with(|looks| looks.set(0));
    let done = applying
        .locked()
        .signing_start(&mut snapshot, &Replayed::default(), UnixSeconds::new(NOW))
        .unwrap();
    assert!(!done.changes_the_publish());
    assert_eq!(WITNESS_LOOKS.with(std::cell::Cell::get), 0);
    drop(applying);
    drop((manager, dir));
}

/// A command whose frame is in the journal ends once the zone serves a version with that frame, and
/// not before. A version of other records ends nothing.
/// Breaks: the command ends at its frame. The sources are not compared. It never ends.
#[test]
fn a_command_ends_when_its_change_is_served() {
    let command = CommandId::new("u1").unwrap();
    for case in ["frame", "row", "none", "other records"] {
        let mut fixture = Fixture::new();
        fixture.leave_received(&command);
        let header = match case {
            "none" => None,
            "other records" => {
                let text = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                            ns IN A 192.0.2.1\n";
                let apex = fixture.zone.apex().clone();
                fixture.zone = Zone::read(id(), apex, text).unwrap();
                Some(fixture.prepare(3, Change::Renewal))
            }
            "row" => Some(fixture.prepare(3, Change::Renewal)),
            _ => Some(fixture.prepare(3, fixture.frame.clone())),
        };
        if let Some(header) = header.filter(|_| case != "frame") {
            fixture.serve(&header);
        }
        let serves = matches!(case, "frame" | "row");
        for start in [1, 2] {
            let (manager, live) = fixture.start().unwrap();
            assert_eq!(answers(&live, APEX) == "serves", serves, "{case}, {start}");
            let state = match serves {
                true => CommandState::Activated,
                false => CommandState::Received,
            };
            assert_eq!(state_of(&manager, &command), state, "{case}, {start}");
        }
    }
}

/// Where the ledger fails after the publication, the zone serves, the command stays, and the next
/// start ends it.
/// Break: the failure ends the start.
#[test]
fn a_command_stays_where_the_ledger_fails_after_the_publication() {
    let command = CommandId::new("u1").unwrap();
    let fixture = Fixture::new();
    fixture.leave_received(&command);
    fixture.prepare(3, fixture.frame.clone());
    let ledger = |manager: &ConfigManager, sql: &str| {
        manager.control.lock_for_tests().execute_batch(sql).unwrap();
    };
    let (manager, live, _witness, replayed) = started(&fixture.dir, NOW + 10, |manager| {
        ledger(
            manager,
            "CREATE TRIGGER no_end BEFORE UPDATE ON commands WHEN OLD.id = 'u1'
             BEGIN SELECT RAISE(ABORT, 'no end, for a test'); END",
        );
    });
    replayed.unwrap();
    assert_eq!(answers(&live, APEX), "serves");
    assert_eq!(state_of(&manager, &command), CommandState::Received);
    ledger(&manager, "DROP TRIGGER no_end");
    drop(manager);
    let (manager, live) = fixture.start().unwrap();
    assert_eq!(answers(&live, APEX), "serves");
    assert_eq!(state_of(&manager, &command), CommandState::Activated);
}

/// A change of records whose frame is served gets its own receipt after the publication, and with
/// no version it stays pending and holds the zone.
/// Breaks: its command ends with no receipt. The row waits for a later start.
#[test]
fn a_change_of_records_ends_with_its_receipt() {
    for serves in [true, false] {
        let (fixture, (key, command)) =
            Fixture::left_by(|manager| crashed_after_its_frame(manager, "k1"));
        let mut fixture = fixture;
        if serves {
            // The journal is one frame past the zone that the server served.
            fixture.zone = fixture.replayed();
            fixture.prepare(3, fixture.frame.clone());
        }
        for start in [1, 2] {
            let (manager, live) = fixture.start().unwrap();
            assert_eq!(answers(&live, APEX) == "serves", serves, "{start}");
            let row = manager
                .control
                .stored_record_change(&key, UnixSeconds::new(NOW))
                .unwrap()
                .unwrap();
            let is_pending = matches!(row.result(), state::RecordResult::Pending { .. });
            assert_eq!(is_pending, !serves, "{start}: {row:?}");
            let ended = state_of(&manager, &command) == CommandState::Activated;
            assert_eq!(ended, serves, "{start}");
            assert_eq!(manager.owed_barrier(&id()).is_some(), !serves, "{start}");
        }
    }
}

/// Where the version cannot get its name, the zone serves it from memory, and the next start gives
/// it the name. Here a directory has the name.
/// Break: the failure stops the zone, or ends the start.
#[test]
fn a_version_serves_where_its_name_does_not_change() {
    let fixture = Fixture::new();
    fixture.prepare(3, fixture.frame.clone());
    let place = fixture.path(Which::Committed);
    std::fs::create_dir(&place).unwrap();
    assert_eq!(fixture.answers(), "serves");
    assert_eq!(fixture.files(), (true, true));
    std::fs::remove_dir(&place).unwrap();
    assert_eq!(fixture.answers(), "serves");
    assert_eq!(fixture.files(), (true, false));
}

/// A cut keeps the whole frame of a pending change at its sequence, in a journal with a new id. The
/// version is made for that journal, and the change then gets its receipt once, for its first place.
/// Break: the publication is asked for the journal of the place.
#[test]
fn a_change_whose_frame_a_cut_kept_ends_with_its_receipt() {
    let (mut fixture, (key, command)) = Fixture::left_and(
        |manager| crashed_after_its_frame(manager, "k1"),
        |dir| {
            // The cut goes over damage and says that it did not read the end. Here it is one that did,
            // so the freeze state of the zone is certain.
            cut_at(dir, 2);
            let roots = crate::command::tests::roots_of(dir);
            let manager = ConfigManager::open(&roots).unwrap();
            let control = manager.control.lock_for_tests();
            let changed = control
                .execute(
                    "UPDATE journals SET freeze_read = 'read' WHERE freeze_read = 'unread'",
                    [],
                )
                .unwrap();
            assert_eq!(changed, 1);
        },
        "",
    );
    let (manager, live) = fixture.start().unwrap();
    assert_eq!(answers(&live, APEX), WAITS);
    drop((manager, live));
    fixture.zone = fixture.replayed();
    fixture.prepare(3, fixture.frame.clone());
    let mut receipts = Vec::new();
    for start in [1, 2] {
        let (manager, live) = fixture.start().unwrap();
        assert_eq!(answers(&live, APEX), "serves", "{start}");
        let row = manager
            .control
            .stored_record_change(&key, UnixSeconds::new(NOW))
            .unwrap()
            .unwrap();
        assert!(
            matches!(
                row.result(),
                state::RecordResult::Settled {
                    settled: state::RecordSettled::Applied { .. },
                    ..
                }
            ),
            "{start}: {row:?}"
        );
        assert_eq!(state_of(&manager, &command), CommandState::Activated);
        receipts.push(row.result().clone());
    }
    assert_eq!(receipts[0], receipts[1]);
}

/// Each kind of fixture that is a copy is as a new disk is, and serves as one. A change of a copy does
/// not reach the next one.
/// Breaks: a kind gives the disk of another kind. The copies share a directory. The frame is the one of
/// another disk.
#[test]
fn a_copy_of_a_fixture_is_as_a_new_one() {
    type Make = fn() -> Fixture;
    let journal: &[&str] = &[
        "commands.generation",
        "journal_first_revision.journal",
        "journal_highest.journal",
        "journal_places.journal",
        "journals.journal",
        "store.lineage",
        "store.made_at",
    ];
    let kinds: [(Make, Make, &[&str]); 3] = [
        (Fixture::of_its_own, Fixture::new, journal),
        (Fixture::made_with_expiry, Fixture::with_expiry, journal),
        (
            Fixture::made_with_no_journal,
            Fixture::with_no_journal,
            &["commands.generation", "store.lineage", "store.made_at"],
        ),
    ];
    for (make, copied, random) in kinds {
        let (one, other) = (make(), make());
        for _ in 0..2 {
            let copy = copied();
            let disks = [&one, &other].map(|fixture| fixture.dir.path());
            are_new_disks(disks, &[copy.dir.path()], random);
            assert_eq!(copy.zone.digest(), one.zone.digest());
            assert_eq!(copy.serial(), one.serial());
            copy.prepare(3, copy.frame.clone());
            let serves = copy.frame != Change::Renewal;
            assert_eq!(copy.answers() == "serves", serves);
        }
    }
}

/// Whatever two files stand beside the row, the start serves exactly the version that the row names
/// after it, the row moves only to the version of the last frame, and no file that the row names
/// goes. A second start changes nothing more.
/// Break: each rule of the judgment alone.
#[test]
fn each_mixture_of_files_is_judged_alike_twice() {
    let mut seed: u64 = 0x5eed_0013;
    let mut draw = |sides: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % sides
    };
    for round in 0..60 {
        let fixture = Fixture::new();
        let base = fixture.base();
        let mut change = || match draw(5) {
            0 | 1 => fixture.frame.clone(),
            2 => Change::Renewal,
            3 => release(),
            _ => decision(),
        };
        let (first, second) = (change(), change());
        let first_at = draw(3);
        // `signed.zone`, where it is there, and `signed.next`, each at a serial of its own or both
        // at one.
        let committed = (first_at > 0).then(|| {
            let header = fixture.prepare_on(3, base, first.clone());
            fixture.settle(&header);
            header
        });
        let ahead = if draw(3) == 0 { 3 } else { 4 };
        let next = (draw(4) > 0).then(|| fixture.prepare_on(ahead, base, second.clone()));
        let named = match draw(3) {
            0 => committed.as_ref(),
            1 => next.as_ref(),
            _ => None,
        };
        if let Some(named) = named {
            fixture.serve(named);
        }
        let case = format!("{round}: {committed:?}, {next:?}, the row names {named:?}");
        let row = fixture.serial();
        let framed = next
            .as_ref()
            .is_some_and(|header| header.made().change == fixture.frame);
        let mut left = None;
        for start in [1, 2] {
            let says = fixture.answers();
            // `answers` compares the serial that the zone serves with the row.
            let moved = named.is_none() && framed;
            assert_eq!(
                says == "serves",
                named.is_some() || moved,
                "{case}, {start}"
            );
            let serial = if moved { row + ahead } else { row };
            assert_eq!(fixture.serial(), serial, "{case}, {start}");
            let root = fixture.root();
            let head = |which| read_header(&root, &id(), which).unwrap();
            let files = (head(Which::Committed), head(Which::Next));
            if says == "serves" {
                let version = files.0.as_ref().unwrap().version();
                assert_eq!(version.serial.value(), serial, "{case}, {start}");
            } else {
                assert_eq!(files.0, committed, "{case}, {start}");
            }
            assert!(files.1.is_none(), "{case}, {start}: {files:?}");
            let before = left.replace(files.clone());
            assert!(
                before.is_none_or(|before| before == files),
                "{case}, {start}"
            );
        }
    }
}

/// A generation of the start publishes the zone with no signature first. The rule of the start
/// then publishes the same revision again, with the version, also for a zone with no journal, where
/// nothing else asks for it. It publishes where it stops the zone too.
/// Break: the start does not publish for a signed zone.
#[test]
fn the_start_publishes_again_for_a_signed_zone() {
    let _open = settings::open_signing_for_tests();
    for stops in [false, true] {
        let dir = adopted(&signed_meta(), &[]);
        let root = state_root(&dir);
        let apex = Name::from_text(APEX).unwrap();
        let zone = Zone::read(id(), apex.clone(), ZONE_RECORDS).unwrap();
        let made = (Base::NoRow, Change::Renewal);
        let header = prepare_on(&root, &zone, 5, KEY, made);
        let roots = crate::command::tests::roots_of(&dir);
        let manager = ConfigManager::open(&roots).unwrap();
        let running = manager.generations.current().unwrap().unwrap();
        drop(manager);
        let write = serve_of((&id(), &wire(APEX)), None, &zone, &header, running.value());
        serve_in(&root, &write);
        settle(&root, &id(), &apex, &header).unwrap();
        if stops {
            prepare_on(&root, &zone, 6, KEY, (Base::NoRow, Change::Renewal));
        }
        let mut before = None;
        let (_manager, live, _witness, replayed) = started(&dir, NOW + 10, |manager| {
            generation(manager, "note", note(), NOW + 9);
            before = Some(manager.live.as_ref().unwrap().revision());
            fail_pointer_sync_for_tests(stops);
        });
        fail_pointer_sync_for_tests(false);
        replayed.unwrap();
        assert_eq!(live.revision(), before.unwrap());
        let says = if stops { STOP_FILES } else { "serves" };
        assert_eq!(word(&answers(&live, APEX)), says);
    }
}

/// Where the store refuses a version for what it holds of the zone, here an entry with no key that
/// an archive brought, the zone stops alone at each start. Its file and its row stay.
/// Break: the refusal ends the start.
#[test]
fn a_version_that_the_store_refuses_stops_alone() {
    let fixture = Fixture::new();
    fixture.prepare(3, fixture.frame.clone());
    serve_signed(&fixture.dir, APEX);
    let serial = fixture.serial();
    for start in [1, 2] {
        assert_eq!(fixture.answers(), STOP_FILES, "{start}");
        assert_eq!((fixture.serial(), fixture.files()), (serial, (false, true)));
    }
}
