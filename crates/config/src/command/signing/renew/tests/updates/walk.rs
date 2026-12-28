//! A walk of drawn writes, renewals, faults and restarts over one signed zone, held against a model
//! of its records, a run that signs all of it again, and the row of the witness.
//!
//! After each step:
//!
//! - the records that serve are those of the model. A write whose end nobody knows is wholly there
//!   or wholly not, and once its command has an end it stays on that side;
//! - a run that keeps no old signature gives the same records as the version that serves, but for
//!   the times and the octets of the signatures, and each signature of that version is right;
//! - the serial that the clients get never goes back, one serial never has two versions, and where
//!   nothing is open the row of the witness names the version that serves;
//! - a write that succeeds has its command `activated`;
//! - a write that is refused changes nothing, and where nothing was open before, it leaves nothing
//!   open. An update gets no SERVFAIL while the zone is in doubt, because SERVFAIL says that
//!   nothing took effect.
//!
//! A stop of the server is a panic at a hook here, not the end of a process.
//!
//! A panic names its seed and lists the steps. For [`a_long_walk_of_writes_faults_and_restarts`],
//! `TADORU_WALK_SEED=N` runs that seed alone, and `TADORU_WALK_STEPS` sets the count of steps. The draws come from the seed only: keys, signatures
//! and journal ids are new in each run, and no draw depends on them.

use std::collections::BTreeMap;

use rand::rngs::StdRng;
use rand::{Rng as _, SeedableRng as _};
use tadoru_core::acme::AcmeOutcome;
use zone::sign::{self, Draft, Judged, Limit, Reuse, SignatureDays, SigningRules, ZoneKey};
use zone::signed_file::Denial;

use super::*;
use crate::command::journal::acme::AcmeRecord;
use crate::command::journal::expiry_sweep::{ExpiryOutcome, SweepRecorded};
use crate::command::journal::record_submit::tests::submission_of;
use crate::command::journal::record_submit::{RecordChangeAnswer, RecordChangeOutcome};
use crate::command::{Freeze, Thaw, ThawSerial};

/// Whether a checkpoint of a signed zone that is not frozen works. Either way it changes no answer.
const CHECKPOINT_WORKS: bool = true;

/// The steps of one seed.
const STEPS: usize = 60;

/// The records of the zone, as [`records`] gives them, each with its expiry time.
type Records = BTreeMap<String, Option<u64>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Op {
    UpdateAdd,
    UpdateDelete,
    UpdateAgain,
    Repeat,
    ApiAdd,
    ApiRemove,
    AcmeAdd,
    AcmeRemove,
    Sweep,
    Time,
    Renew,
    Settle,
    Freeze,
    Thaw,
    Checkpoint,
    Restart,
}

/// Each step, with how often it is drawn.
const OPS: [(Op, u32); 16] = [
    (Op::UpdateAdd, 14),
    (Op::UpdateDelete, 6),
    (Op::UpdateAgain, 3),
    (Op::Repeat, 3),
    (Op::ApiAdd, 10),
    (Op::ApiRemove, 4),
    (Op::AcmeAdd, 5),
    (Op::AcmeRemove, 3),
    (Op::Sweep, 5),
    (Op::Time, 6),
    (Op::Renew, 3),
    (Op::Settle, 3),
    (Op::Freeze, 2),
    (Op::Thaw, 4),
    (Op::Checkpoint, 2),
    (Op::Restart, 5),
];

/// The steps that take effect at least once over all seeds: each kind of write, the freeze and the
/// thaw.
const TAKE_EFFECT: [Op; 10] = [
    Op::UpdateAdd,
    Op::UpdateDelete,
    Op::ApiAdd,
    Op::ApiRemove,
    Op::AcmeAdd,
    Op::AcmeRemove,
    Op::Sweep,
    Op::Time,
    Op::Freeze,
    Op::Thaw,
];

#[derive(Debug, Clone, Copy)]
enum Fault {
    /// A panic right after this step of a signed write.
    Stop(Step),
    /// The journal takes nothing of the append.
    Append,
    /// The journal takes a part of the append.
    Torn,
    /// The sync of the append fails, and the frame goes.
    Sync,
    /// The sync of the append fails, and the frame stays.
    SyncKeeps,
    /// The sync of the append fails, and so does the take back.
    Retract,
    /// The store takes no row.
    Row,
    /// The store takes the row and says that it did not.
    RowUnsaid,
    /// The ledger takes no new command.
    LedgerBegin,
    /// The ledger takes no end of a command.
    LedgerEnd,
    /// The sync of the pointer of the configuration fails.
    Pointer,
}

const FAULTS: [Fault; 17] = [
    Fault::Stop(Step::Version),
    Fault::Stop(Step::Open),
    Fault::Stop(Step::Begun),
    Fault::Stop(Step::Append),
    Fault::Stop(Step::Frame),
    Fault::Stop(Step::Row),
    Fault::Stop(Step::Served),
    Fault::Append,
    Fault::Torn,
    Fault::Sync,
    Fault::SyncKeeps,
    Fault::Retract,
    Fault::Row,
    Fault::RowUnsaid,
    Fault::LedgerBegin,
    Fault::LedgerEnd,
    Fault::Pointer,
];

/// The faults that keep an open write open, for a step that comes while the zone is in doubt.
const HOLDS: [Fault; 3] = [Fault::LedgerEnd, Fault::Row, Fault::Retract];

/// What one step does to the records, where it takes effect.
#[derive(Debug, Clone)]
enum Change {
    /// Nothing of the records.
    Keep,
    Add(String, Option<u64>),
    Remove(String),
    /// Each record whose line starts so goes.
    Delete(String),
    /// Each record whose time is at this one or before goes.
    Sweep(u64),
}

impl Change {
    fn of(&self, mut records: Records) -> Records {
        match self {
            Self::Keep => {}
            Self::Add(record, expires) => {
                let held = records.entry(record.clone()).or_default();
                *held = expires.or(*held);
            }
            Self::Remove(record) => {
                records.remove(record);
            }
            Self::Delete(start) => records.retain(|record, _| !record.starts_with(start)),
            Self::Sweep(now) => records.retain(|_, expires| expires.is_none_or(|at| at > *now)),
        }
        records
    }
}

/// What the caller heard of a step.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Heard {
    In,
    /// Refused, or passed over. Nothing took effect.
    Out(String),
    Unknown(String),
}

/// What the records can be, and which writes of no known end that needs.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Candidate {
    records: Records,
    took: BTreeSet<String>,
}

/// One record as a line: its owner, its type and its data.
fn records(zone: &Zone) -> BTreeSet<String> {
    let kept = zone.holds().filter_map(|record| {
        let kind = record.record_type();
        if kind == dns_proto::RecordType::SOA {
            return None;
        }
        let mut data = Vec::new();
        record.rdata.write_canonical(&mut data).unwrap();
        let data = match &record.rdata {
            dns_proto::RData::A(address) => address.to_string(),
            dns_proto::RData::Txt(_) => String::from_utf8_lossy(&data[1..]).into_owned(),
            _ => format!("{data:?}"),
        };
        let owner = record.name.to_string().to_ascii_lowercase();
        Some(format!("{owner} {kind} {data}"))
    });
    kept.collect()
}

fn a_line(label: &str, last: u8) -> String {
    format!("{label}.{APEX}. A 192.0.2.{last}")
}

fn txt_line(value: &str) -> String {
    format!("_acme-challenge.{APEX}. TXT {value}")
}

/// The delete of each A record of `label`.
fn delete(label: &str) -> dns_proto::Update<'static> {
    let mut owner = vec![u8::try_from(label.len()).unwrap()];
    owner.extend_from_slice(label.as_bytes());
    update_of(&[0, 1, 0, 255, 0, 0, 0, 0, 0, 0], &owner)
}

/// The change of the API that adds or removes one A record.
fn api_lists(label: &str, last: u8, remove: bool, expires: Option<u64>) -> zone::Lists {
    let owner = dns_proto::Name::from_text(&format!("{label}.{APEX}.")).unwrap();
    let address = std::net::Ipv4Addr::new(192, 0, 2, last);
    let item = zone::Item::new(owner, dns_proto::RData::A(address));
    let text = format!("{label}.{APEX}. IN A {address}");
    let mut lists = zone::Lists::default();
    if remove {
        lists.remove.push(zone::Sent { item, text });
        return lists;
    }
    if let Some(at) = expires {
        lists.notes.push(zone::Note {
            item: item.clone(),
            comment: zone::NoteField::Keep,
            expires_at: zone::NoteField::Set(at),
        });
    }
    let add = zone::Add {
        item,
        lifetime: None,
    };
    lists.add.push(zone::Sent { item: add, text });
    lists
}

/// The call of one step.
type Call = Box<dyn FnOnce(&mut Walk<'_>) -> Heard>;

struct Walk<'f> {
    seed: u64,
    fixture: &'f Fixture,
    keys: Vec<u8>,
    signer: KeyFile,
    server: Option<Updated>,
    wall: u64,
    rng: StdRng,
    log: Vec<String>,
    candidates: Vec<Candidate>,
    /// The version of each serial that a client got, and the last of them.
    served: BTreeMap<u32, String>,
    top: u32,
    /// The updates that the walk sent, by name.
    updates: Vec<(String, dns_proto::Update<'static>)>,
    /// The ACME values that the walk added, each with its command.
    challenges: Vec<(&'static str, CommandId)>,
    count: u32,
    steps: usize,
    /// The commands of the writes that were refused. None of them succeeds later.
    refused: BTreeSet<String>,
    seen: Seen,
    /// What the last update that applied said.
    said: std::cell::Cell<Option<UpdateDone>>,
}

/// What the walks reached.
#[derive(Debug, Default)]
struct Seen {
    ops: BTreeMap<Op, u32>,
    /// The steps of each kind that took effect.
    took: BTreeMap<Op, u32>,
    faults: BTreeMap<String, u32>,
    heard: BTreeMap<&'static str, u32>,
}

impl Drop for Walk<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "seed {}: the steps (`a_long_walk_of_writes_faults_and_restarts` with TADORU_WALK_SEED={} \
                 runs them again):\n{}",
                self.seed,
                self.seed,
                self.log.join("\n")
            );
        }
    }
}

/// The values that an ACME client proves with.
const VALUES: [&str; 2] = [
    "JeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk",
    "Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmE",
];

impl<'f> Walk<'f> {
    fn new(seed: u64, fixture: &'f Fixture) -> Self {
        let keys = key_octets(1);
        let apex = dns_proto::Name::from_text(APEX).unwrap();
        let signer = KeyFile::read_from(&apex, &mut keys.as_slice()).unwrap();
        moved(&Run::of(fixture, Some(&keys)).renew(T0));
        let server = Updated::of(fixture, &keys);
        let start = records(&server.run.zone());
        let mut walk = Self {
            seed,
            fixture,
            keys,
            signer,
            server: Some(server),
            wall: T0,
            rng: StdRng::seed_from_u64(seed),
            log: Vec::new(),
            candidates: vec![Candidate {
                records: start.into_iter().map(|record| (record, None)).collect(),
                took: BTreeSet::new(),
            }],
            served: BTreeMap::new(),
            top: 0,
            updates: Vec::new(),
            challenges: Vec::new(),
            count: 0,
            steps: 0,
            refused: BTreeSet::new(),
            seen: Seen::default(),
            said: std::cell::Cell::new(None),
        };
        walk.check();
        walk
    }

    fn server(&self) -> &Updated {
        self.server.as_ref().unwrap()
    }

    fn restart(&mut self) {
        drop(self.server.take());
        let server = Updated::by(self.fixture, &self.keys, self.wall, Clock::Synchronized);
        self.server = Some(server);
    }

    /// What holds the zone open: a command with no end, a prepared version, a reserve, or a state.
    fn open(&self) -> Vec<String> {
        let server = self.server();
        let mut open: Vec<String> = self
            .commands("state = 'received'")
            .into_iter()
            .map(|(_, id, _)| format!("the command {id}"))
            .collect();
        if self.fixture.files().1 {
            open.push(String::from("signed.next"));
        }
        if server.run.live.record_reserve().pending() != 0 {
            open.push(String::from("a record reserve"));
        }
        if let Some(reason) = server.is_unsettled() {
            open.push(format!("unsettled: {reason}"));
        }
        if server.shares.is_in_doubt() {
            open.push(String::from("a share in the doubt"));
        }
        open
    }

    /// The commands of the ledger that `when` says, in order: row, id and state.
    fn commands(&self, when: &str) -> Vec<(i64, String, String)> {
        let ledger = self.server().run.manager.control.lock_for_tests();
        let sql = format!("SELECT rowid, id, state FROM commands WHERE {when} ORDER BY rowid");
        let mut read = ledger.prepare(&sql).unwrap();
        let rows = read.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)));
        rows.unwrap().map(Result::unwrap).collect()
    }

    fn last_row(&self) -> i64 {
        let rows = self.commands("1");
        rows.last().map_or(0, |(row, ..)| *row)
    }

    fn label(&mut self) -> (String, u8) {
        let label = format!("w{}", self.rng.random_range(0..5));
        (label, self.rng.random_range(1..3))
    }

    fn next_name(&mut self, start: &str) -> String {
        self.count += 1;
        format!("{start}{}", self.count)
    }

    fn send(&self, name: &str, change: dns_proto::Update<'static>) -> Heard {
        let server = self.server();
        let client = Client {
            wanted: &|| true,
            commits: &|| Some(server.shares.one()),
            deadline: None,
        };
        let now = i64::try_from(self.wall).unwrap();
        let at = UnixSeconds::new(now);
        let zones = server.run.manager.zones();
        match zones.submit_update_while(update(name, change), at, client, &|| at) {
            Ok(done) => {
                self.said.set(Some(done));
                Heard::In
            }
            // The one end with no answer to the client.
            Err(error @ UpdateFailed::NotKnown { .. }) => Heard::Unknown(error.to_string()),
            Err(error) => {
                let says_nothing = matches!(error, UpdateFailed::Frozen { .. })
                    || error.rcode() == dns_proto::Rcode::SERVFAIL;
                // The server holds this at the time of its answer: a doubt can end in the turn that
                // gives it.
                assert!(
                    !(says_nothing && server.shares.is_in_doubt()),
                    "seed {}: {error}, while the zone is in doubt",
                    self.seed
                );
                Heard::Out(error.to_string())
            }
        }
    }

    fn api(&self, key: &str, lists: zone::Lists) -> Heard {
        let sent = submission_of(id().as_str(), key, None, "op", lists);
        let now = i64::try_from(self.wall).unwrap();
        let at = || UnixSeconds::new(now);
        let zones = self.server().run.manager.zones();
        let RecordChangeOutcome::Answered(answer) =
            zones.submit_record_change(&sent, &at, &|| true, &at)
        else {
            panic!("a change with no answer");
        };
        match answer {
            RecordChangeAnswer::Stored(stored) if stored.status == 200 => Heard::In,
            RecordChangeAnswer::Stored(stored) => {
                Heard::Out(String::from_utf8_lossy(&stored.body).into_owned())
            }
            RecordChangeAnswer::Again {
                command: Some(_),
                detail,
                ..
            } => Heard::Unknown(detail),
            RecordChangeAnswer::Again { detail, .. } => Heard::Out(detail),
            RecordChangeAnswer::Internal { detail, .. } => Heard::Unknown(detail),
            other => panic!("{other:?}"),
        }
    }

    fn acme(&self, record: AcmeRecord, command: CommandId) -> Heard {
        let zones = self.server().run.manager.zones();
        let now = UnixSeconds::new(i64::try_from(self.wall).unwrap());
        match zones.submit_acme_record(record, command, now) {
            AcmeOutcome::Applied => Heard::In,
            AcmeOutcome::RefusedFinal(why) | AcmeOutcome::RefusedRetry(why) => Heard::Out(why),
            AcmeOutcome::Unsettled(why) => Heard::Unknown(why),
            // A removal that found no record wrote nothing.
            AcmeOutcome::Gone => Heard::Out(String::from("gone")),
        }
    }

    fn sweep(&self) -> Heard {
        let manager = &self.server().run.manager;
        let clock = manager.signing_clock.get().unwrap();
        let now = UnixSeconds::new(i64::try_from(self.wall).unwrap());
        match manager.zones().submit_record_expiry(&id(), clock, now) {
            ExpiryOutcome::Removed { .. } => Heard::In,
            ExpiryOutcome::Failed {
                recorded: SweepRecorded::Received,
                reason,
            } => Heard::Unknown(reason),
            other => Heard::Out(format!("{other:?}")),
        }
    }

    fn freeze(&mut self) -> Heard {
        let name = CommandId::new(self.next_name("freeze")).unwrap();
        let by = (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        );
        let at = UnixSeconds::new(i64::try_from(self.wall).unwrap());
        match self
            .server()
            .run
            .manager
            .zones()
            .freeze_keyed(&id(), name, by, at)
        {
            Ok(Freeze::Made(_)) => Heard::In,
            Ok(other) => Heard::Out(format!("{other:?}")),
            // A freeze changes no record, so an end that nobody knows asks nothing of the model.
            Err(error) => Heard::Unknown(error.to_string()),
        }
    }

    fn thaw(&mut self) -> Heard {
        let name = CommandId::new(self.next_name("thaw")).unwrap();
        let by = (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        );
        let at = UnixSeconds::new(i64::try_from(self.wall).unwrap());
        let zones = self.server().run.manager.zones();
        match zones.thaw_keyed(&id(), name, by, at, ThawSerial::AsWritten) {
            Ok(Thaw::Made(_)) => Heard::In,
            Ok(other) => Heard::Out(format!("{other:?}")),
            Err(error) => Heard::Unknown(error.to_string()),
        }
    }

    fn checkpoint(&self) {
        let by = (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        );
        let at = UnixSeconds::new(i64::try_from(self.wall).unwrap());
        let is_frozen = self.server().run.zone().frozen().is_some();
        let done = self.server().run.manager.zones().checkpoint(&id(), by, at);
        if !is_frozen && self.open().is_empty() {
            assert_eq!(
                done.is_ok(),
                CHECKPOINT_WORKS,
                "seed {}: {done:?}",
                self.seed
            );
        }
    }

    fn renew(&self) -> Heard {
        match self.server().run.renew(self.wall) {
            Renewed::Same | Renewed::Moved { .. } => Heard::In,
            // A later call proves the row, so this is no refusal.
            Renewed::Waits(why) => Heard::Unknown(format!("{why:?}")),
            other => Heard::Out(format!("{other:?}")),
        }
    }

    /// Run `op`, and say what it does to the records where it takes effect.
    fn call(&mut self, op: Op) -> (Change, Call) {
        match op {
            Op::UpdateAdd => {
                let (label, last) = self.label();
                let (name, change) = (self.next_name("x"), add(&label, last));
                self.updates.push((name.clone(), change.clone()));
                let effect = Change::Add(a_line(&label, last), None);
                (effect, Box::new(move |walk| walk.send(&name, change)))
            }
            Op::UpdateDelete => {
                let (label, _) = self.label();
                let (name, change) = (self.next_name("x"), delete(&label));
                self.updates.push((name.clone(), change.clone()));
                let effect = Change::Delete(format!("{label}.{APEX}. A "));
                (effect, Box::new(move |walk| walk.send(&name, change)))
            }
            Op::UpdateAgain => {
                let held: Vec<String> = self.candidates[0]
                    .records
                    .keys()
                    .filter(|record| record.starts_with('w'))
                    .cloned()
                    .collect();
                let Some(record) = held.first() else {
                    return (Change::Keep, Box::new(|_| Heard::Out(String::new())));
                };
                let (label, _) = record.split_once('.').unwrap();
                let last = record.rsplit('.').next().unwrap().parse().unwrap();
                let (name, change) = (self.next_name("x"), add(label, last));
                let effect = Change::Add(record.clone(), None);
                (effect, Box::new(move |walk| walk.send(&name, change)))
            }
            Op::Repeat => {
                let ended = self.commands("state IN ('activated', 'failed')");
                let sent: Vec<_> = self
                    .updates
                    .iter()
                    .filter(|(name, _)| ended.iter().any(|(_, id, _)| id == name))
                    .cloned()
                    .collect();
                if sent.is_empty() {
                    return (Change::Keep, Box::new(|_| Heard::Out(String::new())));
                }
                let (name, change) = sent[self.rng.random_range(0..sent.len())].clone();
                (Change::Keep, Box::new(move |walk| walk.send(&name, change)))
            }
            Op::ApiAdd | Op::ApiRemove => {
                let (label, last) = self.label();
                let remove = op == Op::ApiRemove;
                let expires = (!remove && self.rng.random_bool(0.5))
                    .then(|| self.wall + self.rng.random_range(1..6) * DAY);
                let effect = match remove {
                    true => Change::Remove(a_line(&label, last)),
                    false => Change::Add(a_line(&label, last), expires),
                };
                let lists = api_lists(&label, last, remove, expires);
                let key = self.next_name("k");
                (effect, Box::new(move |walk| walk.api(&key, lists)))
            }
            Op::AcmeAdd => {
                let value = VALUES[self.rng.random_range(0..VALUES.len())];
                let command = CommandId::new(format!("acme:{:032x}", self.count)).unwrap();
                self.count += 1;
                self.challenges.push((value, command.clone()));
                let record = AcmeRecord::add(&self.server().run.live.load(), APEX, value).unwrap();
                let effect = Change::Add(txt_line(value), None);
                (effect, Box::new(move |walk| walk.acme(record, command)))
            }
            Op::AcmeRemove => {
                if self.challenges.is_empty() {
                    return (Change::Keep, Box::new(|_| Heard::Out(String::new())));
                }
                let at = self.rng.random_range(0..self.challenges.len());
                let (value, add) = self.challenges[at].clone();
                let owner = format!("_acme-challenge.{APEX}.");
                let owner = dns_proto::Name::from_text(&owner).unwrap();
                let record = AcmeRecord::remove(id(), owner, value, add).unwrap();
                let command = CommandId::new(format!("acme:{:032x}", self.count)).unwrap();
                self.count += 1;
                let effect = Change::Remove(txt_line(value));
                (effect, Box::new(move |walk| walk.acme(record, command)))
            }
            Op::Sweep => (Change::Sweep(self.wall), Box::new(|walk| walk.sweep())),
            Op::Time | Op::Renew => (Change::Keep, Box::new(|walk| walk.renew())),
            Op::Settle => (
                Change::Keep,
                Box::new(|walk| {
                    walk.server().run.settle();
                    Heard::In
                }),
            ),
            Op::Freeze => (Change::Keep, Box::new(|walk| walk.freeze())),
            Op::Thaw => (Change::Keep, Box::new(|walk| walk.thaw())),
            Op::Checkpoint => (
                Change::Keep,
                Box::new(|walk| {
                    walk.checkpoint();
                    Heard::In
                }),
            ),
            Op::Restart => (
                Change::Keep,
                Box::new(|walk| {
                    walk.restart();
                    Heard::In
                }),
            ),
        }
    }

    fn arm(&self, fault: Fault) {
        let server = self.server();
        match fault {
            Fault::Stop(step) => STOP_AFTER.set(Some(step)),
            Fault::Append => FAIL_NEXT_APPEND.set(true),
            Fault::Torn => TEAR_NEXT_APPEND.set(true),
            Fault::Sync => FAIL_NEXT_SYNC.set(true),
            Fault::SyncKeeps => {
                FAIL_NEXT_SYNC.set(true);
                KEEP_NEXT_TAIL.set(true);
            }
            Fault::Retract => {
                FAIL_NEXT_SYNC.set(true);
                RETRACT_FAILS_AT.set(Some(0));
            }
            Fault::Row => server.run.store(state::SerialWitness::fail_next_write),
            Fault::RowUnsaid => server
                .run
                .store(state::SerialWitness::fail_next_write_after_commit),
            Fault::LedgerBegin => server.ledger(&stops("INSERT", "1")),
            Fault::LedgerEnd => server.ledger(&stops("UPDATE", "1")),
            Fault::Pointer => fail_pointer_sync_for_tests(true),
        }
    }

    /// Take back what of a fault is left. The store keeps its fault for its next write.
    fn disarm(&self) {
        STOP_AFTER.set(None);
        FAIL_NEXT_APPEND.set(false);
        TEAR_NEXT_APPEND.set(false);
        FAIL_NEXT_SYNC.set(false);
        KEEP_NEXT_TAIL.set(false);
        RETRACT_FAILS_AT.set(None);
        fail_pointer_sync_for_tests(false);
        self.server().ledger("DROP TRIGGER IF EXISTS temp.stops_b");
    }

    fn step(&mut self) {
        let total: u32 = OPS.iter().map(|(_, weight)| weight).sum();
        let mut drawn = self.rng.random_range(0..total);
        let op = OPS
            .iter()
            .find(|(_, weight)| match drawn.checked_sub(*weight) {
                Some(left) => {
                    drawn = left;
                    false
                }
                None => true,
            });
        let op = op.unwrap().0;
        let may_fail = !matches!(op, Op::Settle | Op::Checkpoint | Op::Restart);
        let fault = (may_fail && self.rng.random_bool(0.3))
            .then(|| FAULTS[self.rng.random_range(0..FAULTS.len())]);
        // What broke the disk, the store or the ledger can still be broken for the next write.
        let in_doubt = may_fail && self.server().shares.is_in_doubt();
        let fault = match in_doubt && self.rng.random_bool(0.6) {
            true => Some(HOLDS[self.rng.random_range(0..HOLDS.len())]),
            false => fault,
        };
        if op == Op::Time {
            self.wall += self.rng.random_range(1..9) * DAY;
            self.restart();
        }
        let (change, run) = self.call(op);
        *self.seen.ops.entry(op).or_default() += 1;
        let was_open = self.open();
        let was_frozen = self.server().run.zone().frozen().is_some();
        let (row, serial) = (self.last_row(), self.top);
        self.steps += 1;
        self.log.push(format!(
            "{}: {op:?} {change:?} {fault:?}, serial {serial}",
            self.steps
        ));
        if let Some(fault) = fault {
            *self.seen.faults.entry(format!("{fault:?}")).or_default() += 1;
            self.arm(fault);
        }
        let held = records(&self.server().run.zone());
        let done = catch_unwind(AssertUnwindSafe(|| run(self)));
        self.disarm();
        let heard = match done {
            Ok(heard) => heard,
            Err(panic) => {
                let said = panic.downcast_ref::<String>();
                if !said.is_some_and(|said| said.starts_with("a stop after")) {
                    std::panic::resume_unwind(panic);
                }
                match self.rng.random_bool(0.5) {
                    true => self.restart(),
                    false => drop(self.server().run.settle()),
                }
                Heard::Unknown(String::from("a stop"))
            }
        };
        let said = self.said.take();
        self.log.push(format!("    {heard:?} {said:?}"));
        let kind = match heard {
            Heard::In => "in",
            Heard::Out(_) => "out",
            Heard::Unknown(_) => "unknown",
        };
        *self.seen.heard.entry(kind).or_default() += 1;
        self.resolve();
        let new = self.commands(&format!("rowid > {row}"));
        match &heard {
            Heard::In => {
                assert!(
                    new.iter().all(|(_, _, state)| state == "activated"),
                    "seed {}: a success, and the ledger has {new:?}",
                    self.seed
                );
                assert!(
                    said != Some(UpdateDone::Applied) || !new.is_empty(),
                    "seed {}: an update that applied has no command",
                    self.seed
                );
                for candidate in &mut self.candidates {
                    candidate.records = change.of(candidate.records.clone());
                }
            }
            Heard::Out(why) => {
                // An update that would change nothing can end as `activated` after its SERVFAIL:
                // the ledger did not take that end, and a later turn gives it again. Nothing takes
                // effect by that, so only a write that would change something is held to its row.
                let changes = matches!(op, Op::Freeze | Op::Thaw)
                    || self
                        .candidates
                        .iter()
                        .any(|candidate| change.of(candidate.records.clone()) != candidate.records);
                if changes {
                    self.refused
                        .extend(new.iter().map(|(_, name, _)| name.clone()));
                }
                if was_open.is_empty() {
                    let mut open = self.open();
                    // A ledger that takes no end of a command keeps the row of a refused one, and a
                    // later start ends it. Nothing else stays open.
                    if matches!(fault, Some(Fault::LedgerEnd)) {
                        open.retain(|open| {
                            !new.iter()
                                .any(|(_, name, _)| *open == format!("the command {name}"))
                        });
                    }
                    assert!(
                        open.is_empty(),
                        "seed {}: refused ({why}), and open: {open:?}",
                        self.seed
                    );
                }
            }
            Heard::Unknown(_) => {
                // A write with no row has its step for a name.
                let name = new
                    .first()
                    .map_or_else(|| format!("step {}", self.steps), |row| row.1.clone());
                let took: Vec<Candidate> = self
                    .candidates
                    .iter()
                    // A write that would change nothing needs no second candidate.
                    .filter(|candidate| change.of(candidate.records.clone()) != candidate.records)
                    .map(|candidate| {
                        let mut took = candidate.clone();
                        took.records = change.of(took.records);
                        took.took.insert(name.clone());
                        took
                    })
                    .collect();
                self.candidates.extend(took);
                self.resolve();
            }
        }
        for (_, name, _) in self.commands("state = 'activated'") {
            assert!(
                !self.refused.contains(&name),
                "seed {}: {name} was refused, and the ledger says activated",
                self.seed
            );
        }
        self.check();
        let moved = match op {
            // Neither changes a record: a freeze and a thaw say so, a renewal moves the serial.
            Op::Freeze | Op::Thaw => true,
            Op::Time | Op::Renew => self.top > serial,
            _ => records(&self.server().run.zone()) != held,
        };
        if heard == Heard::In && moved {
            *self.seen.took.entry(op).or_default() += 1;
        }
        let is_frozen = self.server().run.zone().frozen().is_some();
        // A renewal signs a frozen zone again, as any signed zone.
        if was_frozen && is_frozen && was_open.is_empty() && !matches!(op, Op::Time | Op::Renew) {
            assert_eq!(self.top, serial, "seed {}: a frozen zone moved", self.seed);
        }
        let keeps = matches!(op, Op::Settle | Op::Checkpoint | Op::Restart | Op::Repeat)
            || said == Some(UpdateDone::Unchanged);
        let refused = matches!(heard, Heard::Out(_)) && !matches!(op, Op::Time | Op::Renew);
        if was_open.is_empty() && (keeps || refused) {
            assert_eq!(self.top, serial, "seed {}: the serial moved", self.seed);
        }
    }

    /// Take from the ledger the end of each write that had none.
    fn resolve(&mut self) {
        for (_, name, state) in self.commands("state IN ('activated', 'failed')") {
            let knows = |candidate: &Candidate| candidate.took.contains(&name);
            if !self.candidates.iter().any(knows) {
                continue;
            }
            let is_in = state == "activated";
            self.candidates
                .retain(|candidate| knows(candidate) == is_in);
            assert!(
                !self.candidates.is_empty(),
                "seed {}: the ledger says {state} of {name}, and no earlier answer allows it",
                self.seed
            );
            for candidate in &mut self.candidates {
                candidate.took.remove(&name);
            }
        }
    }

    /// Hold the version that serves against the model, a full run and the row.
    fn check(&mut self) {
        let seed = self.seed;
        let server = self.server();
        let serves = server.run.serves();
        let Ok(serial) = serves else {
            panic!("seed {seed}: the zone does not serve: {serves:?}");
        };
        let zone = server.run.zone();
        let actual = records(&zone);
        let ledger = self.commands("state NOT IN ('activated', 'failed')");
        let open: BTreeSet<&String> = ledger.iter().map(|(_, name, _)| name).collect();
        let shown: Vec<&Candidate> = self
            .candidates
            .iter()
            .filter(|candidate| candidate.records.keys().eq(actual.iter()))
            .collect();
        assert!(
            !shown.is_empty(),
            "seed {seed}: the zone serves {actual:#?}, and the model has {:#?}",
            self.candidates
        );
        // A write with no end can still wait to be served. Once the zone served it, no candidate
        // without it matches, so it cannot go again.
        let waits = |candidate: &Candidate| {
            shown.iter().any(|shown| {
                shown.took.is_subset(&candidate.took)
                    && candidate
                        .took
                        .difference(&shown.took)
                        .all(|name| open.contains(name))
            })
        };
        let kept: Vec<Candidate> = self
            .candidates
            .iter()
            .filter(|candidate| waits(candidate))
            .cloned()
            .collect();
        self.candidates = kept;

        assert!(
            serial >= self.top,
            "seed {seed}: the serial went back to {serial}"
        );
        self.top = serial;
        let digest = format!("{:?}", zone.digest());
        let first = self.served.entry(serial).or_insert_with(|| digest.clone());
        assert_eq!(
            *first, digest,
            "seed {seed}: two versions with serial {serial}"
        );

        let open = self.open();
        if open.is_empty() {
            let row = self.fixture.row();
            assert_eq!(row.serial.value(), serial, "seed {seed}: the row");
            let says = format!("{:?}", row.digest);
            let has = format!("{:?}", Some(zone.digest().octets()));
            assert_eq!(says, has, "seed {seed}: the digest of the row");
        }
        self.signs_as_a_full_run(&zone);
    }

    fn signs_as_a_full_run(&self, zone: &Zone) {
        let seed = self.seed;
        let keys = self.signer.keys();
        let free = Limit {
            signatures: usize::MAX,
            octets: usize::MAX,
            stop: &|| false,
        };
        let rules = SigningRules {
            days: SignatureDays::new(30).unwrap(),
            denial: Denial::Nsec,
        };
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(self.wall);
        let source = Arc::new(zone.clone());
        let draft = Draft::of(source, Reuse::Nothing, rules, keys, at, &free).unwrap();
        let judged = draft.judge(sign::Base::default(), keys, &free).unwrap();
        let Judged::Changed(changed) = judged else {
            panic!("seed {seed}: there was no version before");
        };
        let full = changed
            .finish(zone.served_soa().serial, keys, &free)
            .unwrap();
        assert_eq!(
            sign::check::unsigned_form(zone),
            sign::check::unsigned_form(full.zone()),
            "seed {seed}: a full run serves other records"
        );
        sign::check::signatures(zone, keys, self.wall, ZoneKey::made);
    }

    /// With no fault, a restart ends what is open, and the zone takes a write again.
    fn end(&mut self) {
        let seed = self.seed;
        // A restart can end a freeze or a thaw that had no end.
        self.restart();
        if self.server().run.zone().frozen().is_some() {
            let heard = self.thaw();
            assert_eq!(heard, Heard::In, "seed {seed}: the last thaw");
            self.restart();
        }
        self.resolve();
        self.check();
        self.restart();
        self.check();
        assert_eq!(self.open(), Vec::<String>::new(), "seed {seed}: at the end");
        let heard = self.send("last", add("last", 1));
        assert_eq!(heard, Heard::In, "seed {seed}: the last update");
        assert!(self.server().has("last"), "seed {seed}");
    }
}

fn walk(seed: u64, steps: usize) -> Seen {
    let fixture = Fixture::with_expiry();
    let mut walk = Walk::new(seed, &fixture);
    for _ in 0..steps {
        walk.step();
    }
    walk.end();
    std::mem::take(&mut walk.seen)
}

fn walks(seeds: impl IntoIterator<Item = u64>, steps: usize) {
    let number = |name: &str| {
        let value = std::env::var(name).ok()?;
        Some(value.parse::<u64>().unwrap())
    };
    let steps = number("TADORU_WALK_STEPS").map_or(steps, |steps| usize::try_from(steps).unwrap());
    if let Some(seed) = number("TADORU_WALK_SEED") {
        let seen = walk(seed, steps);
        eprintln!("seed {seed}: {seen:?}");
        return;
    }
    let mut seen = Seen::default();
    for seed in seeds {
        // A run that hangs names its seed too.
        eprintln!("seed {seed} starts");
        let one = walk(seed, steps);
        for (op, count) in one.ops {
            *seen.ops.entry(op).or_default() += count;
        }
        for (fault, count) in one.faults {
            *seen.faults.entry(fault).or_default() += count;
        }
        for (op, count) in one.took {
            *seen.took.entry(op).or_default() += count;
        }
        for (heard, count) in one.heard {
            *seen.heard.entry(heard).or_default() += count;
        }
    }
    // So each step was drawn, each fault was armed and each kind of answer came, and each kind of
    // write, the freeze and the thaw took effect at least once.
    for op in TAKE_EFFECT {
        assert!(
            seen.took.contains_key(&op),
            "{op:?} never took effect: {seen:?}"
        );
    }
    assert_eq!(seen.ops.len(), OPS.len(), "{seen:?}");
    assert_eq!(seen.faults.len(), FAULTS.len(), "{seen:?}");
    assert_eq!(seen.heard.len(), 3, "{seen:?}");
}

/// Breaks: a take back leaves the frame in the journal. The answer goes out before the row moves. A
/// new version keeps the serial of the old one. A start gives its version and moves no row. A run
/// keeps the old signature of a set that changed. A write that was taken back stays `activated`. A
/// version serves before its frame is proven. The sweep removes a record before its time. An update
/// gets a SERVFAIL while the zone is in doubt.
mod a_walk_of_writes_faults_and_restarts_keeps_what_it_answered {
    use super::Op::{self, *};
    use super::{FAULTS, Fault, OPS, Step, TAKE_EFFECT};

    /// What the walk of a seed reaches at least.
    pub(super) struct Share {
        /// The steps that take effect.
        pub(super) took: &'static [Op],
        /// More steps that it draws.
        pub(super) drawn: &'static [Op],
        /// The faults that it arms.
        pub(super) faults: &'static [Fault],
    }

    macro_rules! seeds {
        ($($test:ident: $seed:literal, $took:expr, $drawn:expr, $faults:expr;)*) => {
            /// Each seed with its share.
            const SHARES: &[(u64, Share)] = &[$(
                ($seed, Share { took: &$took, drawn: &$drawn, faults: &$faults }),
            )*];

            $(
                #[test]
                fn $test() {
                    super::walk_of(SHARES.iter().find(|(seed, _)| *seed == $seed).unwrap());
                }
            )*
        };
    }

    // The draws of a seed are the same each time. Three seeds are here for one break each: 6 catches
    // a start that moves no row, 14 a version that serves before its frame is proven, and 16 a
    // SERVFAIL in a doubt.
    seeds! {
        with_seed_0: 0, [UpdateAdd], [Checkpoint], [Fault::Stop(Step::Begun), Fault::Torn];
        with_seed_1: 1, [Sweep], [Settle], [Fault::Stop(Step::Served), Fault::Pointer];
        with_seed_2: 2, [ApiRemove, AcmeAdd, AcmeRemove], [], [Fault::Stop(Step::Append), Fault::Stop(Step::Frame)];
        with_seed_3: 3, [Freeze], [Repeat], [Fault::Row, Fault::LedgerEnd];
        with_seed_4: 4, [Time], [], [Fault::Sync, Fault::RowUnsaid];
        with_seed_5: 5, [UpdateDelete], [Renew], [Fault::Stop(Step::Version), Fault::Retract];
        with_seed_6: 6, [Thaw], [], [Fault::Stop(Step::Open), Fault::SyncKeeps];
        with_seed_14: 14, [], [UpdateAgain], [Fault::Append, Fault::LedgerBegin];
        with_seed_16: 16, [ApiAdd], [Restart], [Fault::Stop(Step::Row)];
    }

    /// Over all seeds, each step is drawn, each fault is armed, and each kind of write, the freeze and
    /// the thaw take effect.
    /// Breaks: a seed left out. A seed that two tests run. A share that leaves a step or a fault to no
    /// seed.
    #[test]
    fn the_shares_of_the_seeds_make_each_step_and_fault() {
        let seeds = SHARES.iter().map(|(seed, _)| *seed);
        assert!(seeds.eq([0, 1, 2, 3, 4, 5, 6, 14, 16]));
        let took = |op: &Op| SHARES.iter().any(|(_, share)| share.took.contains(op));
        let drawn = |op: &Op| SHARES.iter().any(|(_, share)| share.drawn.contains(op));
        for op in &TAKE_EFFECT {
            assert!(took(op), "{op:?} takes effect for no seed");
        }
        for (op, _) in &OPS {
            assert!(took(op) || drawn(op), "no seed draws {op:?}");
        }
        for fault in FAULTS.map(|fault| format!("{fault:?}")) {
            let arms = |share: &Share| share.faults.iter().any(|one| format!("{one:?}") == fault);
            let is_armed = SHARES.iter().any(|(_, share)| arms(share));
            assert!(is_armed, "no seed arms {fault}");
        }
    }
}

/// The walk of one seed, which reaches its share. Each kind of answer comes in each walk.
fn walk_of(
    (seed, share): &(
        u64,
        a_walk_of_writes_faults_and_restarts_keeps_what_it_answered::Share,
    ),
) {
    let seen = walk(*seed, STEPS);
    for op in share.took {
        assert!(
            seen.took.contains_key(op),
            "{op:?} never took effect: {seen:?}"
        );
    }
    for op in share.drawn {
        assert!(seen.ops.contains_key(op), "{op:?} was not drawn: {seen:?}");
    }
    for fault in share.faults.iter().map(|fault| format!("{fault:?}")) {
        assert!(
            seen.faults.contains_key(&fault),
            "{fault} was not armed: {seen:?}"
        );
    }
    assert_eq!(seen.heard.len(), 3, "{seen:?}");
}

/// The same walk over many seeds. `TADORU_WALK_SEEDS` sets their count.
#[test]
#[ignore = "many minutes: the weekly workflow runs it"]
fn a_long_walk_of_writes_faults_and_restarts() {
    let seeds = std::env::var("TADORU_WALK_SEEDS").ok();
    let seeds = seeds.map_or(300, |seeds| seeds.parse().unwrap());
    walks(0..seeds, STEPS);
}
