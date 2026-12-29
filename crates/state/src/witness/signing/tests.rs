use dns_proto::Serial;
use rusqlite::Connection;

use super::*;
use crate::error::StoreError;
use crate::witness::tests::{NOW, apex, by_hand, served, store};
use crate::witness::{SerialWitness, WitnessRow, WitnessWrite};

mod cuts;
mod decide;
mod ends;
mod in_use;
mod key_alone;
mod lists;
mod looks;
mod model;
mod release;
mod restore;
mod rests_on;
mod rollovers;
mod serve;

const EXPIRE: u32 = 604_800;
const AT: UnixSeconds = UnixSeconds::new(NOW);
const ID: RestoreId = RestoreId::new([0xb1; 16]);
const ID2: RestoreId = RestoreId::new([0xb2; 16]);

fn command(text: &str) -> CommandId {
    CommandId::new(text).unwrap()
}

/// A DS set that was seen with the TTL `ttl`.
fn known(ttl: u32) -> DsTtlSeen {
    DsTtlSeen {
        largest: Some(ttl),
        is_unknown: false,
    }
}

/// A DS set that was seen with a TTL that no look could read.
const NO_TTL: DsTtlSeen = DsTtlSeen {
    largest: None,
    is_unknown: true,
};

/// The base of a target: the serial and the digest of a row of [`served`] with version 1.
fn base(serial: u32) -> BaseRow {
    BaseRow {
        serial: Serial::new(serial),
        digest: Some([1; 32]),
        digest_version: 1,
    }
}

fn new_row(serial: u32, digest: u8) -> NewRow {
    NewRow {
        serial: Serial::new(serial),
        digest: [digest; 32],
        digest_version: 1,
        expire: EXPIRE,
    }
}

/// A target whose row stays at `base`, with nothing else.
fn stays(name: &str, base: Option<BaseRow>) -> SigningTarget {
    SigningTarget {
        apex: apex(name),
        zone_id: Some(String::from("zone")),
        base,
        row: TargetRow::Stays,
        fact: SignedFact::Keep,
        ends_hold: None,
        source: Some([3; 32]),
        key_before: None,
        key_after: None,
        frames: None,
        end: None,
        permission: None,
        retired_name: None,
        key_note: None,
        rollover: None,
    }
}

fn signed(name: &str, base: Option<BaseRow>, serial: u32) -> SigningTarget {
    SigningTarget {
        row: TargetRow::Signed(new_row(serial, 2)),
        fact: SignedFact::Set,
        key_after: Some([5; 32]),
        ..stays(name, base)
    }
}

fn unsigned(name: &str, base: Option<BaseRow>, serial: u32, fact: SignedFact) -> SigningTarget {
    SigningTarget {
        row: TargetRow::Unsigned(new_row(serial, 4)),
        fact,
        ..stays(name, base)
    }
}

/// The end of signing of an apex whose zone is gone, with a key file to retire. The first letter of
/// `name` is the audit id.
fn leaves(name: &str, base: Option<BaseRow>, hold: Option<RestoreId>) -> SigningTarget {
    SigningTarget {
        fact: SignedFact::End,
        ends_hold: hold.map(Some),
        source: None,
        key_before: Some([5; 32]),
        permission: Some(Permission::asked([name.as_bytes()[0]; 16])),
        retired_name: Some(String::from("keys.retired-3.toml")),
        ..stays(name, base)
    }
}

/// Another key file for an apex whose row stays, with the retired name of the old one.
fn replaces(name: &str, base: Option<BaseRow>) -> SigningTarget {
    SigningTarget {
        key_before: Some([5; 32]),
        key_after: Some([6; 32]),
        retired_name: Some(String::from("keys.retired-3.toml")),
        ..stays(name, base)
    }
}

fn decision(name: &str, kind: DecisionKind, targets: Vec<SigningTarget>) -> NewDecision {
    NewDecision {
        command: command(name),
        kind,
        targets,
    }
}

const GENERATION: DecisionKind = DecisionKind::Generation {
    revision: 9,
    before: Some(8),
};

/// The revision that runs before the pointer of [`GENERATION`] moves, and the one after it.
const BEFORE: Option<u64> = Some(8);
const AFTER: Option<u64> = Some(9);

fn basis(store: &SerialWitness, active: Option<u64>) -> SigningBasis {
    let (restore, lost) = read::store_row(&store.lock()).unwrap();
    SigningBasis {
        restore,
        lost,
        active,
    }
}

/// No target of `command` has its new key file in place.
fn each_not_after(store: &SerialWitness, command: &CommandId) -> Vec<(Vec<u8>, KeyStood)> {
    let decision = store.decision(command).unwrap();
    let targets = decision.into_iter().flat_map(|decision| decision.targets);
    targets
        .map(|stored| (stored.target.apex, KeyStood::NotAfter))
        .collect()
}

/// The end of the cleanup of `apex` in `command`, where `found` is the key file under its retired
/// name.
fn debt(
    store: &SerialWitness,
    command: &CommandId,
    apex: &[u8],
    found: Option<[u8; 32]>,
) -> DebtEnd {
    let decision = store.decision(command).unwrap();
    let mut targets = decision.into_iter().flat_map(|decision| decision.targets);
    let stored = targets.find(|stored| stored.target.apex == apex);
    match found {
        Some(found) => DebtEnd::Retired(found),
        None if stored.is_some_and(|stored| stored.target.retired_name.is_some()) => {
            DebtEnd::Missing
        }
        None => DebtEnd::NoFile,
    }
}

/// Each write with what stands and with the pointer in its phase. The tests of a basis that is not
/// what stands call the writes themselves.
trait InPhase {
    fn decides(&self, new: &NewDecision, now: UnixSeconds) -> Result<(), StoreError>;
    fn settles(
        &self,
        command: &CommandId,
        apexes: &[Vec<u8>],
        now: UnixSeconds,
    ) -> Result<Settled, StoreError>;
    fn fails_target(
        &self,
        command: &CommandId,
        apex: &[u8],
        problem: &str,
        now: UnixSeconds,
    ) -> Result<Settled, StoreError>;
    fn fails(&self, command: &CommandId, problem: &str, now: UnixSeconds)
    -> Result<(), StoreError>;
    fn cleans(
        &self,
        command: &CommandId,
        apex: &[u8],
        found: Option<[u8; 32]>,
    ) -> Result<Settled, StoreError>;
    fn forgets(&self, command: &CommandId) -> Result<(), StoreError>;
    fn holds(
        &self,
        holds: &[NewHold],
        cause: HoldCause,
        now: UnixSeconds,
    ) -> Result<(), StoreError>;
}

impl InPhase for SerialWitness {
    fn decides(&self, new: &NewDecision, now: UnixSeconds) -> Result<(), StoreError> {
        self.decide(new, &basis(self, BEFORE), now)
    }

    fn settles(
        &self,
        command: &CommandId,
        apexes: &[Vec<u8>],
        now: UnixSeconds,
    ) -> Result<Settled, StoreError> {
        self.settle(command, apexes, &basis(self, AFTER), now)
    }

    fn fails_target(
        &self,
        command: &CommandId,
        apex: &[u8],
        problem: &str,
        now: UnixSeconds,
    ) -> Result<Settled, StoreError> {
        self.fail_target(
            command,
            apex,
            (problem, Some(KeyStood::NotAfter)),
            &basis(self, AFTER),
            now,
        )
    }

    fn fails(
        &self,
        command: &CommandId,
        problem: &str,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        let stood = each_not_after(self, command);
        self.fail_decision(command, (problem, &stood), &basis(self, BEFORE), now)
    }

    fn cleans(
        &self,
        command: &CommandId,
        apex: &[u8],
        found: Option<[u8; 32]>,
    ) -> Result<Settled, StoreError> {
        let debt = debt(self, command, apex, found);
        self.clean(command, apex, &debt, &basis(self, AFTER), AT)
    }

    fn forgets(&self, command: &CommandId) -> Result<(), StoreError> {
        self.forget_decision(command, &basis(self, AFTER))
    }

    fn holds(
        &self,
        holds: &[NewHold],
        cause: HoldCause,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        self.hold(holds, cause, &basis(self, AFTER), now)
    }
}

/// Serve `name` at `serial`, with a history that starts at `first`.
fn serve(store: &SerialWitness, name: &str, first: u32, serial: u32) {
    if at(store, name).is_none() {
        store
            .record(&[WitnessWrite::Serve(served(name, first, first))])
            .unwrap();
    }
    store
        .record(&[WitnessWrite::Serve(served(name, first, serial))])
        .unwrap();
}

/// The first and the last serial and the first octet of the digest of the row of `name`.
fn at(store: &SerialWitness, name: &str) -> Option<(u32, u32, u8)> {
    let apex = apex(name);
    store
        .read_all()
        .unwrap()
        .rows
        .into_iter()
        .find(|row| row.apex == apex)
        .map(|row: WitnessRow| {
            (
                row.first.value(),
                row.serial.value(),
                row.digest.map_or(0, |digest| digest[0]),
            )
        })
}

fn rows(store: &SerialWitness) -> SigningRows {
    *store.read_all().unwrap().signing
}

/// The names that are served signed.
fn signed_names(store: &SerialWitness) -> Vec<String> {
    rows(store)
        .served_signed
        .iter()
        .map(|served| crate::witness::apex_text(&served.apex).unwrap())
        .collect()
}

/// Each hold as its name, its word and its restore.
fn holds_of(store: &SerialWitness) -> Vec<(String, HoldWord, Option<RestoreId>)> {
    rows(store)
        .holds
        .into_iter()
        .map(|hold| {
            (
                crate::witness::apex_text(&hold.apex).unwrap(),
                hold.word,
                hold.restore,
            )
        })
        .collect()
}

/// The state and the cleanup of each target of the decision `name`, and its result.
fn states(
    store: &SerialWitness,
    name: &str,
) -> (Vec<(TargetState, Cleanup)>, Option<DecisionResult>) {
    let decision = store.decision(&command(name)).unwrap().unwrap();
    (
        decision
            .targets
            .iter()
            .map(|target| (target.state, target.cleanup))
            .collect(),
        decision.head.end.map(|end| end.result),
    )
}

/// The problem of a refusal of a decision, or a panic with what came instead.
fn refused<T: std::fmt::Debug>(result: Result<T, StoreError>) -> String {
    match result {
        Err(StoreError::SigningRefused { problem, .. }) => problem,
        other => panic!("not a refusal: {other:?}"),
    }
}

fn conflict<T: std::fmt::Debug>(result: Result<T, StoreError>) -> String {
    match result {
        Err(StoreError::SigningConflict { problem, .. }) => problem,
        other => panic!("not a conflict: {other:?}"),
    }
}

/// Nothing says what either side ran.
pub(super) const UNKNOWN: RanBefore = RanBefore {
    node: RanPointer::Unknown,
    archive: RanPointer::Unknown,
};

/// A restore with the id `id` that gives each held zone `word`.
fn restore_of<'a>(
    id: RestoreId,
    keeps_ledger: bool,
    word: &'a super::restore::KeyFileWord<'a>,
) -> RestoreSigning<'a> {
    RestoreSigning {
        id,
        keeps_ledger,
        ran: UNKNOWN,
        word,
        unproved: &[],
    }
}

/// Every row of every table of the signing, and the two columns of the store row.
fn dump(connection: &Connection) -> Vec<String> {
    dump_of(connection, &SCHEMA)
}

/// Every value of `columns` of each table.
fn dump_of(connection: &Connection, tables: &[(&str, &str)]) -> Vec<String> {
    let mut lines = Vec::new();
    for (table, columns) in tables {
        let mut statement = connection
            .prepare(&format!("SELECT {columns} FROM {table} ORDER BY 1, 2"))
            .unwrap();
        let width = statement.column_count();
        let mut rows = statement.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            let cells: Vec<String> = (0..width)
                .map(|at| format!("{:?}", row.get_ref(at).unwrap()))
                .collect();
            lines.push(format!("{table}: {}", cells.join(", ")));
        }
    }
    lines
}
