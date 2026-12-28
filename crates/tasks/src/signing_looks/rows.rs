//! The writes of one look, each from the rows that its read gave.
//!
//! A write that was made changes the rows here too, so a later write of the same look compares with
//! what stands now. All of it is on the blocking pool.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use config::{LookNotWritten, LookWrite, SignedZone};
use dns_proto::Serial;
use signer::{
    FirstDs, FirstDsError, FirstDsFacts, FirstDsWait, KeyRole, Lengths, ParentEvidence, ParentSeen,
    ParentServerSeen, RolloverFacts, SeenServers, StepIdentity, Waited, Word, ZoneSeen,
    first_ds_key, judge_first_ds, judge_rollover,
};
use state::{DsTtlSeen, RestoreId, RunningWait, SigningServer, SigningWait, WaitKind};
use tadoru_core::UnixSeconds;
use tokio::sync::mpsc;
use zone_store::zone_clock::{Ask, Evidence, SharedClock, StoredWait, Wait, WaitLook};

use super::Store;
use super::debt::{Debts, Number};
use super::rollover::row_kind;
use crate::evidence::ParentShown;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::signing_looks::rows";

/// How long a server that no parent names any more stays in the list, and how long the list stays
/// not whole after it lost one.
pub(super) const HISTORY_WAIT: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// What the clock says now for a wait, `None` where it stopped. It can wait for a write.
pub(super) fn wait_look(clock: &SharedClock) -> Option<WaitLook> {
    let ask = Ask {
        newest_inception: None,
        since: &[],
    };
    clock.with_signing_time(ask, |moment| moment.wait).ok()
}

/// The rows of one zone, as the read gave them and the writes of this look left them.
#[derive(Debug, Clone, Default)]
pub(super) struct Rows {
    pub(super) ready: Option<[u8; 32]>,
    pub(super) waits: Vec<SigningWait>,
    pub(super) lost: Option<RunningWait>,
    pub(super) servers: Vec<SigningServer>,
}

impl Rows {
    pub(super) fn of(zone: &SignedZone) -> Self {
        Self {
            ready: zone.ready,
            waits: zone.waits.clone(),
            lost: zone.lost,
            servers: zone.servers.clone(),
        }
    }
}

impl Rows {
    /// Whether the wait before the zone can go unsigned has time, or ran at its last look.
    pub(super) fn has_unsigned_time(&self) -> bool {
        let mut waits = self.waits.iter();
        waits.any(|row| {
            row.kind == WaitKind::Unsigned && (row.proved_ms > 0 || row.boot_id != [0; 16])
        })
    }

    /// Whether the next look of the wait before an end of signing comes soon, as for a rollover:
    /// the wait runs, a server of the parent already shows no DS record while the wait is not
    /// whole, or this look took away what the wait had.
    pub(super) fn unsigned_runs(&self, parent: &ParentShown, had_time: bool) -> bool {
        let mut waits = self.waits.iter();
        let is_whole =
            waits.any(|row| row.kind == WaitKind::Unsigned && row.proved_ms >= row.needed_ms);
        let is_absent = |(_, seen): &(SocketAddr, ParentServerSeen)| {
            matches!(
                seen,
                ParentServerSeen::Absent | ParentServerSeen::AbsentUnsigned
            )
        };
        let has_time = self.has_unsigned_time();
        !is_whole && (has_time || parent.servers.servers.iter().any(is_absent))
            || had_time && !has_time
    }
}

/// The store, the clock and the zone of one look.
pub(super) struct Writer<S> {
    pub(super) store: Arc<S>,
    pub(super) clock: Arc<SharedClock>,
    pub(super) zone: Arc<SignedZone>,
    pub(super) debts: Debts,
    /// The last debt that was made when this look began.
    pub(super) began: Number,
    /// Held while a write of this look can run, so the stop of the task waits for it.
    pub(super) writes: mpsc::Sender<()>,
}

impl<S> Clone for Writer<S> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            clock: Arc::clone(&self.clock),
            zone: Arc::clone(&self.zone),
            debts: self.debts.clone(),
            began: self.began,
            writes: self.writes.clone(),
        }
    }
}

/// What the parent said, for the writes of the list of the servers.
pub(super) struct ListWrites {
    /// The TTL of the DS sets of this look.
    pub(super) ds_ttl: DsTtlSeen,
    /// The servers that the parent names.
    pub(super) named: BTreeSet<SocketAddr>,
    /// Whether a server that the parent names can be missing in `named`.
    pub(super) lost: bool,
    /// Whether this look knows each server that the parent names.
    pub(super) knows_named: bool,
}

impl<S: Store> Writer<S> {
    /// Make `write`, and give what it gave where it ended. Each write is judged on its own: one that
    /// the zone refuses now says nothing of the next one, which can take time away and still pass.
    /// The debts of the zone are kept here, as their type says.
    pub(super) fn write(&self, write: LookWrite<'_>) -> Option<Option<u64>> {
        let zone = &self.zone.zone;
        let owed = match &write {
            LookWrite::WithdrawReady { key, .. } | LookWrite::DropReady { key } => {
                self.debts.key(zone, *key)
            }
            LookWrite::PutWait {
                wait,
                expect: Some(old),
                ..
            } if starts_again(wait, old) => self.debts.again(zone),
            _ => None,
        };
        let owes = || self.debts.is_open(zone);
        // The row of the wait before an end of signing, which a save reads with no debt in sight.
        let ds_wait = match &write {
            LookWrite::PutWait { wait, .. } if wait.kind == WaitKind::Unsigned => {
                Some((*wait).clone())
            }
            _ => None,
        };
        // A write that takes the last look away says so first. A save that waits behind the write
        // then finds the word, also before this task hears that the write did not end.
        if let Some(wait) = ds_wait.as_ref().filter(|wait| wait.boot_id == [0; 16]) {
            self.store.write_failed(wait);
        }
        match self.store.write(&self.zone, write, &owes) {
            Ok(revision) => {
                if let Some(wait) = &ds_wait {
                    self.store.write_ended(wait);
                }
                if let Some(owed) = owed {
                    self.debts.paid(zone, owed);
                }
                Some(revision)
            }
            Err(error) => {
                if let LookNotWritten::Store(error) = error {
                    tracing::warn!(
                        target: TARGET,
                        zone = zone.as_str(),
                        error = &error as &(dyn std::error::Error + 'static),
                        "a look at a signed zone could not write what it saw"
                    );
                }
                self.debts.cut(zone);
                None
            }
        }
    }

    /// Write what the zone owes, before the look counts anything.
    pub(super) fn pay(&self, rows: &mut Rows) {
        let zone = &self.zone.zone;
        let debt = self.debts.of(zone);
        if let Some((key, number)) = debt.key
            && self.write(LookWrite::DropReady { key }).is_some()
        {
            rows.ready = rows.ready.filter(|ready| *ready != key);
            self.debts.paid(zone, number);
        }
        if let Some(number) = debt.again {
            let mut all = true;
            for at in 0..rows.waits.len() {
                let next = started_again(&rows.waits[at]);
                all &= self.put(rows, next, Some(at), DsTtlSeen::default());
            }
            if all {
                self.debts.paid(zone, number);
            }
        }
        // What a read set after this look began stays for a later one.
        let unread = debt.unread.filter(|&number| number <= self.began);
        if (debt.cut.is_some() || unread.is_some()) && self.cut(rows) {
            for number in [debt.cut, unread].into_iter().flatten() {
                self.debts.paid(zone, number);
            }
        }
    }

    /// Count no time from an earlier look for each wait for a step, and say whether that is on the
    /// disk. The rows of the history rest on what the parent says, so they stay.
    pub(super) fn cut_waits(&self, rows: &mut Rows) -> bool {
        self.cut_waits_where(rows, |_| true)
    }

    /// [`Self::cut_waits`] for the waits for a step alone, which a server of the zone can hold back.
    pub(super) fn cut_step_waits(&self, rows: &mut Rows) {
        self.cut_waits_where(rows, |kind| kind != WaitKind::Unsigned);
    }

    fn cut_waits_where(&self, rows: &mut Rows, is_cut: impl Fn(WaitKind) -> bool) -> bool {
        let mut all = true;
        for at in 0..rows.waits.len() {
            if !is_cut(rows.waits[at].kind) {
                continue;
            }
            let next = SigningWait {
                boot_id: [0; 16],
                ..rows.waits[at].clone()
            };
            all &= self.put(rows, next, Some(at), DsTtlSeen::default());
        }
        all
    }

    /// Count no time from an earlier look, for each wait of the zone, and say whether that is on the
    /// disk. It takes time away only, so a zone that changed does not refuse it.
    fn cut(&self, rows: &mut Rows) -> bool {
        let mut all = self.cut_waits(rows);
        for at in 0..rows.servers.len() {
            let row = rows.servers[at].clone();
            let wait = cut(row.wait);
            let write = LookWrite::KeepServer {
                server: row.server,
                read: row.wait,
                wait: Some(wait),
            };
            match self.write(write) {
                Some(_) => rows.servers[at].wait = wait,
                None => all = false,
            }
        }
        if let Some(read) = rows.lost {
            let wait = cut(read);
            let write = LookWrite::KeepLost {
                read,
                wait: Some(wait),
            };
            match self.write(write) {
                Some(_) => rows.lost = Some(wait),
                None => all = false,
            }
        }
        all
    }

    /// Put `next` in place of the wait `old` of `rows`, and say whether it is written.
    pub(super) fn put(
        &self,
        rows: &mut Rows,
        next: SigningWait,
        old: Option<usize>,
        ds_ttl: DsTtlSeen,
    ) -> bool {
        let expect = old.map(|at| rows.waits[at].clone());
        let written = self.write(LookWrite::PutWait {
            wait: &next,
            expect: expect.as_ref(),
            ds_ttl,
        });
        let Some(Some(revision)) = written else {
            return false;
        };
        keep(rows, SigningWait { revision, ..next }, old);
        true
    }

    /// The waits of a change of the zone signing key that `seen` starts again: a server showed
    /// what the step waits for the end of, or a DNSKEY set that no key of the zone signed.
    pub(super) fn old_of_rollover(&self, rows: &Rows, seen: &ZoneSeen) -> Vec<SigningWait> {
        let Some(brought) = self.zone.brought.filter(|_| self.rolls_zsk()) else {
            return Vec::new();
        };
        // No server of a parent takes part in such a change.
        let parent = ParentSeen {
            now: SeenServers {
                is_listed: false,
                is_ended: false,
                servers: Vec::new(),
            },
            largest_ttl: None,
            is_ttl_unknown: false,
        };
        let facts = RolloverFacts {
            file: &self.zone.file,
            brought: Some(brought),
            goal: self.zone.rollover_goal(),
            zone: seen,
            parent: &parent,
            // No statement counts against what a server shows.
            stated: &[],
            ready: rows.ready,
            is_new_zsk_unused: false,
            lengths: Lengths::default(),
        };
        let Ok(judged) = judge_rollover(&facts) else {
            return Vec::new();
        };
        let file = *self.zone.file.identity().octets();
        let restore = self.zone.restore;
        let is_old = |row: &SigningWait| {
            let mut needs = judged.needs().iter();
            needs.any(|need| row_kind(need.kind()) == row.kind && need.word() == Word::OldAgain)
        };
        let goal = self.zone.goal.as_ref().map_or(0, |goal| goal.goal);
        let has_time = |row: &&SigningWait| row.proved_ms > 0 || row.boot_id != [0; 16];
        (rows.waits.iter())
            .filter(|row| row.key_identity == Some(file) && row.goal == goal)
            .filter(|row| row.serial == Some(brought.value()))
            .filter(|row| row.restore.map(RestoreId::octets) == restore)
            .filter(has_time)
            .filter(|row| is_old(row))
            .cloned()
            .collect()
    }

    /// Start each wait of `old` again. The mark goes first, so no step rests on the row while its
    /// write runs, and the mark stays where the write does not end.
    pub(super) fn start_again_marked(&self, rows: &mut Rows, old: &[SigningWait]) {
        for wait in old {
            let mark = self.store.saw_old(wait);
            self.start_marked(rows, &mark);
        }
    }

    /// Start again each wait that a mark stands for, from a look whose write of that did not end.
    pub(super) fn marked(&self, rows: &mut Rows) {
        let apex = self.zone.witness_apex();
        for mark in self.store.old_marks(&apex, &rows.waits) {
            self.start_marked(rows, &mark);
        }
    }

    fn start_marked(&self, rows: &mut Rows, mark: &S::Mark) {
        let Some(at) = rows.waits.iter().position(|row| S::is_about(mark, row)) else {
            return;
        };
        let next = started_again(&rows.waits[at]);
        if self.put(rows, next, Some(at), DsTtlSeen::default()) {
            self.store.old_written(mark);
        }
    }

    /// Begin again each wait for the old DS, because a server of the parent shows a DS set that is
    /// too large to judge.
    pub(super) fn too_many(&self, rows: &mut Rows, ds_ttl: DsTtlSeen) {
        for at in 0..rows.waits.len() {
            let row = &rows.waits[at];
            if row.kind != WaitKind::Ds {
                continue;
            }
            let next = started_again(row);
            self.put(rows, next, Some(at), ds_ttl);
        }
    }

    /// The rows of the wait before the zone can go unsigned that [`Self::ds_shown`] starts again.
    pub(super) fn unsigned_again(&self, rows: &Rows, parent: &ParentShown) -> Vec<usize> {
        if gone_word(parent) != Evidence::OldAgain {
            return Vec::new();
        }
        let needed = self.unsigned_needs(parent);
        let is_to_write = |row: &SigningWait| {
            let has_time = row.proved_ms > 0 || row.boot_id != [0; 16];
            has_time || row.needed_ms < needed
        };
        (rows.waits.iter().enumerate())
            .filter(|(_, row)| row.kind == WaitKind::Unsigned && is_to_write(row))
            .map(|(at, _)| at)
            .collect()
    }

    /// A server of the parent shows a DS record, so the wait before the zone can go unsigned
    /// begins again, at once. The mark goes first, so the end of signing does not rest on the row
    /// while its write runs, and the mark stays where the write does not end. The TTL of the DS set
    /// is stored with it, and alone where no row starts again, so no later wait is too short for it.
    pub(super) fn ds_shown(&self, rows: &mut Rows, parent: &ParentShown) {
        let ds_ttl = parent.ds_ttl();
        let needed = self.unsigned_needs(parent);
        let mut is_kept = false;
        for at in self.unsigned_again(rows, parent) {
            let row = &rows.waits[at];
            let mark = self.store.saw_old(row);
            let next = SigningWait {
                needed_ms: row.needed_ms.max(needed),
                ..started_again(row)
            };
            if self.put(rows, next, Some(at), ds_ttl) {
                is_kept = true;
                self.store.old_written(&mark);
            }
        }
        if ds_ttl.is_seen() && !is_kept {
            let restore = self.zone.restore.map(RestoreId::new);
            self.write(LookWrite::SawParent {
                ds_ttl,
                named: &[],
                begun: RunningWait {
                    restore,
                    proved_ms: 0,
                    boot_id: [0; 16],
                    boot_ms: 0,
                },
                cut: false,
            });
        }
    }

    /// Run the wait before the zone can go unsigned by what the whole look showed. It begins at the
    /// first look where no server of the parent shows a DS record, and its row stays when it is
    /// whole: the end of signing reads it. `look` is the clock right after the last answer.
    pub(super) fn run_unsigned(
        &self,
        rows: &mut Rows,
        parent: &ParentShown,
        look: Option<WaitLook>,
    ) {
        let evidence = gone_word(parent);
        let needed = self.unsigned_needs(parent);
        let old = (rows.waits.iter()).position(|row| row.kind == WaitKind::Unsigned);
        let Some(row) = old
            .map(|at| &rows.waits[at])
            .filter(|row| self.is_first(row))
        else {
            if let (Some(look), Evidence::Confirms) = (look, evidence) {
                let begun = running(Wait::begin(self.zone.restore, &look));
                let next = SigningWait {
                    apex: self.zone.witness_apex(),
                    kind: WaitKind::Unsigned,
                    restore: self.zone.restore.map(RestoreId::new),
                    key_identity: Some(*self.zone.file.identity().octets()),
                    serial: None,
                    needed_ms: needed,
                    proved_ms: 0,
                    boot_id: [0; 16],
                    boot_ms: 0,
                    goal: 0,
                    revision: 0,
                };
                self.put(rows, with_time(next, begun), old, parent.ds_ttl());
            }
            return;
        };
        let row = row.clone();
        let Ok(mut run) = Wait::from_stored(&stored(time_of(&row))) else {
            return;
        };
        match look {
            Some(look) => {
                run.look(self.zone.restore, &look, evidence);
            }
            None if evidence == Evidence::OldAgain => run.start_again(),
            None => run.cut(),
        }
        let next = SigningWait {
            needed_ms: row.needed_ms.max(needed),
            ..with_time(row, running(run))
        };
        self.put(rows, next, old, parent.ds_ttl());
    }

    /// The length of the wait before the zone can go unsigned, in milliseconds: as long as a
    /// resolver can keep a DS record of the zone that it has.
    fn unsigned_needs(&self, parent: &ParentShown) -> u64 {
        // A TTL that could not be read once stays a mark, also beside a known one.
        let largest = self.zone.ds_ttl.largest.max(parent.largest_ttl);
        let is_unknown = largest.is_none() || self.zone.ds_ttl.is_unknown || parent.ttl_unknown;
        let needed = Lengths::default().ds_after(largest, is_unknown);
        u64::try_from(needed.as_millis()).unwrap_or(u64::MAX)
    }

    /// Keep what the look knows of the list of the servers: what the parent names, the servers that
    /// it named before, and the mark that the list lost one.
    pub(super) fn list(&self, rows: &mut Rows, seen: &ListWrites) {
        let restore = self.zone.restore.map(RestoreId::new);
        let look = wait_look(&self.clock);
        let named: Vec<SocketAddr> = seen.named.iter().copied().collect();
        let begun = look.map_or(
            RunningWait {
                restore,
                proved_ms: 0,
                boot_id: [0; 16],
                boot_ms: 0,
            },
            |look| running(Wait::begin(self.zone.restore, &look)),
        );
        if seen.ds_ttl.is_seen() || !named.is_empty() || seen.lost {
            self.write(LookWrite::SawParent {
                ds_ttl: seen.ds_ttl,
                named: &named,
                begun,
                cut: seen.lost,
            });
        }
        let evidence = match seen.knows_named {
            true => Evidence::Confirms,
            false => Evidence::Silent,
        };
        let gone: Vec<SigningServer> = (rows.servers.iter())
            .filter(|row| !seen.named.contains(&row.server))
            .cloned()
            .collect();
        for row in gone {
            let Some(wait) = self.advanced(row.wait, evidence, look) else {
                continue;
            };
            self.write(LookWrite::KeepServer {
                server: row.server,
                read: row.wait,
                wait,
            });
        }
        // A loss in this look made the mark again, so its wait begins anew.
        if let (Some(read), false) = (rows.lost, seen.lost)
            && let Some(wait) = self.advanced(read, evidence, look)
        {
            self.write(LookWrite::KeepLost { read, wait });
        }
    }

    /// The wait of a row of the list after this look, `Some(None)` where it is over, and `None`
    /// where the row cannot be read.
    fn advanced(
        &self,
        read: RunningWait,
        evidence: Evidence,
        look: Option<WaitLook>,
    ) -> Option<Option<RunningWait>> {
        let mut wait = Wait::from_stored(&stored(read)).ok()?;
        let Some(look) = look else {
            wait.cut();
            return Some(Some(running(wait)));
        };
        let over = wait
            .ends(HISTORY_WAIT, self.zone.restore, &look, evidence)
            .is_ok();
        Some((!over).then(|| running(wait)))
    }

    /// Whether `row` is of the key file and the restore of this look, as the wait for the first DS
    /// writes it.
    fn is_first(&self, row: &SigningWait) -> bool {
        row.goal == 0
            && row.restore.map(RestoreId::octets) == self.zone.restore
            && row.key_identity == Some(*self.zone.file.identity().octets())
    }

    fn zsks(&self) -> usize {
        let keys = self.zone.file.keys().iter();
        keys.filter(|key| key.key().role() == KeyRole::Zsk).count()
    }

    pub(super) fn rolls_zsk(&self) -> bool {
        self.zsks() > 1
    }

    /// Whether a change of a key runs, so two keys have one role. Its wait has the row of the first
    /// DS.
    pub(super) fn rolls_a_key(&self) -> bool {
        self.rolls_zsk() || self.zone.file.keys().len() - self.zsks() > 1
    }

    /// Judge `seen` for the first DS, from what `rows` hold now.
    pub(super) fn judged(
        &self,
        rows: &Rows,
        seen: &ZoneSeen,
        parent: &SeenServers<ParentServerSeen>,
    ) -> Result<FirstDs, FirstDsError> {
        let running = first_row(rows).and_then(|at| {
            let row = &rows.waits[at];
            let brought = Serial::new(row.serial?);
            self.is_first(row).then_some(StepIdentity {
                file: self.zone.file.identity(),
                brought,
                goal: None,
            })
        });
        let facts = FirstDsFacts {
            file: &self.zone.file,
            ready: rows.ready,
            goal: None,
            running,
            serving: self.zone.version.served_soa().serial,
        };
        judge_first_ds(&facts, seen, parent)
    }

    /// The row of `rows` that is the wait `wait`.
    fn row_of(&self, rows: &Rows, wait: &FirstDsWait) -> Option<usize> {
        first_row(rows).filter(|&at| {
            let row = &rows.waits[at];
            self.is_first(row) && row.serial == Some(wait.about().brought.value())
        })
    }

    /// Whether `judged` says something old that the rows do not say yet.
    pub(super) fn is_old(&self, rows: &Rows, judged: &FirstDs) -> bool {
        match judged {
            FirstDs::GoesBack(_) => true,
            FirstDs::Waits(wait) => {
                wait.word() == Word::OldAgain
                    && !self.rolls_a_key()
                    && self.row_of(rows, wait).is_some_and(|at| {
                        rows.waits[at].proved_ms > 0 || rows.waits[at].boot_id != [0; 16]
                    })
            }
            FirstDs::Stands => false,
        }
    }

    /// Store at once that a server shows something old, so that a crash of the look loses nothing
    /// of it.
    pub(super) fn old(&self, rows: &mut Rows, judged: &FirstDs) {
        match judged {
            FirstDs::GoesBack(wait) => self.goes_back(rows, wait),
            FirstDs::Waits(wait) => {
                if let Some(at) = self.row_of(rows, wait) {
                    let next = started_again(&rows.waits[at]);
                    self.put(rows, next, Some(at), DsTtlSeen::default());
                }
            }
            FirstDs::Stands => {}
        }
    }

    /// A new row for `wait`, with no time proved.
    fn new_row(&self, wait: &FirstDsWait) -> SigningWait {
        let about = wait.about();
        SigningWait {
            apex: self.zone.witness_apex(),
            kind: WaitKind::Dnskey,
            restore: self.zone.restore.map(RestoreId::new),
            key_identity: Some(*about.file.octets()),
            serial: Some(about.brought.value()),
            needed_ms: u64::try_from(wait.length().as_millis()).unwrap_or(u64::MAX),
            proved_ms: 0,
            boot_id: [0; 16],
            boot_ms: 0,
            goal: 0,
            revision: 0,
        }
    }

    /// Take back that the key was ready, because a server went back.
    fn goes_back(&self, rows: &mut Rows, wait: &FirstDsWait) {
        let Ok(key) = first_ds_key(&self.zone.file) else {
            return;
        };
        if rows.ready != Some(key) {
            return;
        }
        // The row of a change of a key keeps its time, so only the key goes.
        if self.rolls_a_key() {
            if self.write(LookWrite::DropReady { key }).is_some() {
                rows.ready = None;
            }
            return;
        }
        let next = self.new_row(wait);
        let old = first_row(rows);
        let expect = old.map(|at| rows.waits[at].clone());
        let written = self.write(LookWrite::WithdrawReady {
            key,
            wait: &next,
            expect: expect.as_ref(),
        });
        if let Some(Some(revision)) = written {
            rows.ready = None;
            keep(rows, SigningWait { revision, ..next }, old);
        }
    }

    /// Run the wait of the first DS by what the whole look showed. `look` is the clock right after
    /// the last answer, and `now` is the time of the host.
    pub(super) fn conclude(
        &self,
        rows: &mut Rows,
        judged: &FirstDs,
        look: Option<WaitLook>,
        now: UnixSeconds,
    ) {
        let wait = match judged {
            FirstDs::GoesBack(wait) => return self.goes_back(rows, wait),
            FirstDs::Waits(wait) if !self.rolls_a_key() => wait,
            FirstDs::Waits(_) | FirstDs::Stands => return,
        };
        let evidence = match wait.word() {
            Word::Confirms => Evidence::Confirms,
            Word::Silent => Evidence::Silent,
            Word::OldAgain => Evidence::OldAgain,
        };
        let Some(at) = self.row_of(rows, wait) else {
            // A wait begins only at a look that confirms.
            if let (Some(look), Evidence::Confirms) = (look, evidence) {
                let begun = running(Wait::begin(self.zone.restore, &look));
                let next = with_time(self.new_row(wait), begun);
                let old = first_row(rows);
                self.put(rows, next, old, DsTtlSeen::default());
            }
            return;
        };
        let row = rows.waits[at].clone();
        let Ok(mut run) = Wait::from_stored(&stored(time_of(&row))) else {
            return;
        };
        let Some(look) = look else {
            match evidence {
                Evidence::OldAgain => run.start_again(),
                Evidence::Confirms | Evidence::Silent => run.cut(),
            }
            {
                self.put(
                    rows,
                    with_time(row, running(run)),
                    Some(at),
                    DsTtlSeen::default(),
                );
                return;
            }
        };
        run.look(self.zone.restore, &look, evidence);
        let waited = Waited {
            kind: signer::WaitKind::Dnskey,
            about: wait.about(),
            length: wait.length(),
            proved: run.proved(),
            clock: match look.end() {
                Ok(()) => signer::ClockSays::MayEnd,
                Err(_) => signer::ClockSays::Held,
            },
        };
        let Some(key) = wait.ends(&waited) else {
            {
                self.put(
                    rows,
                    with_time(row, running(run)),
                    Some(at),
                    DsTtlSeen::default(),
                );
                return;
            }
        };
        let ended = self.write(LookWrite::EndWait {
            expect: &row,
            ready: Some(key),
            at: now,
        });
        if ended.is_some() {
            rows.waits.remove(at);
            rows.ready = Some(key);
        }
    }
}

/// What a look at the parent says for the wait before a zone can go unsigned: each server of the
/// whole parent says that no DS is there, or one shows a DS record, or neither is known.
fn gone_word(parent: &ParentShown) -> Evidence {
    let has_ds = |(_, seen): &(SocketAddr, ParentServerSeen)| {
        matches!(seen, ParentServerSeen::Names(_) | ParentServerSeen::TooMany)
    };
    if parent.servers.servers.iter().any(has_ds) {
        return Evidence::OldAgain;
    }
    let seen = ParentSeen {
        now: parent.servers.clone(),
        largest_ttl: parent.largest_ttl,
        is_ttl_unknown: parent.ttl_unknown,
    };
    match seen.evidence() {
        ParentEvidence::Absent | ParentEvidence::AbsentUnsigned => Evidence::Confirms,
        ParentEvidence::Names(_) | ParentEvidence::Unknown => Evidence::Silent,
    }
}

/// Whether `wait` takes away what `old` proved.
fn starts_again(wait: &SigningWait, old: &SigningWait) -> bool {
    wait.proved_ms == 0 && wait.boot_id == [0; 16] && (old.proved_ms > 0 || old.boot_id != [0; 16])
}

/// The row of the wait for the first DS, which a change of a key uses too.
fn first_row(rows: &Rows) -> Option<usize> {
    (rows.waits.iter()).position(|row| row.kind == WaitKind::Dnskey)
}

fn keep(rows: &mut Rows, next: SigningWait, old: Option<usize>) {
    match old {
        Some(at) => rows.waits[at] = next,
        None => rows.waits.push(next),
    }
}

pub(super) fn stored(wait: RunningWait) -> StoredWait {
    StoredWait {
        proved_ms: wait.proved_ms,
        restore_id: wait.restore.map(RestoreId::octets),
        boot_id: wait.boot_id,
        boot_ms: wait.boot_ms,
    }
}

fn cut(wait: RunningWait) -> RunningWait {
    RunningWait {
        boot_id: [0; 16],
        ..wait
    }
}

pub(super) fn running(wait: Wait) -> RunningWait {
    let row = wait.stored();
    RunningWait {
        restore: row.restore_id.map(RestoreId::new),
        proved_ms: row.proved_ms,
        boot_id: row.boot_id,
        boot_ms: row.boot_ms,
    }
}

pub(super) fn time_of(row: &SigningWait) -> RunningWait {
    RunningWait {
        restore: row.restore,
        proved_ms: row.proved_ms,
        boot_id: row.boot_id,
        boot_ms: row.boot_ms,
    }
}

pub(super) fn with_time(row: SigningWait, time: RunningWait) -> SigningWait {
    SigningWait {
        restore: time.restore,
        proved_ms: time.proved_ms,
        boot_id: time.boot_id,
        boot_ms: time.boot_ms,
        ..row
    }
}

/// `row` with no time proved, as after a look that saw the old thing.
fn started_again(row: &SigningWait) -> SigningWait {
    SigningWait {
        proved_ms: 0,
        boot_id: [0; 16],
        ..row.clone()
    }
}
