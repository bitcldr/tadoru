//! What a look at the servers of the signed zones starts from, and what it writes.
//!
//! The task of the looks asks the network with no lock of this crate. So each write compares what
//! its read gave: the zone at the apex, the key file, the last restore, the row that says since when
//! the apex is served signed, and the revision of a wait. A write that adds time to a wait, begins
//! one or ends one also asks that the zone serves, that no hold stands on it, that the same servers
//! are named for it, and that nobody chose a goal or stated a fact for its rollover since the read. A
//! write that takes time away does not ask that: what a server showed
//! stays true. A save that keeps all of this does not make what the servers showed false, so the
//! version can be another one.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};

use dns_proto::{Name, RData, RecordType, Serial};
use settings::live::Live;
use settings::zone_defaults::ZoneDefaults;
use sha2::Digest as _;
use signer::{KeyFile, RolloverGoal, RolloverStatement};
use state::{
    ApexSeen, DsTtlSeen, HoldWord, LookWrite, RunningWait, SigningFact, SigningRollover,
    SigningServer, SigningWait, StoreError,
};
use tadoru_core::{Revision, UnixSeconds};
use zone::{Found, Zone, ZoneId};
use zone_store::zone_clock::Ask;

use super::ds_gone::LookRoute;
use super::guard::Candidate;
use super::rollover::{goal_of, stated};
use super::show::ParentKind;
use crate::command::applying::Purpose;
use crate::command::handles::SigningHandle;
use crate::command::ids::field;
use crate::command::witness::apex_key;

/// A signed zone as a look takes it. All of it is of one moment.
#[derive(Debug)]
pub struct SignedZone {
    pub zone: ZoneId,
    pub apex: Name<'static>,
    /// The version in force.
    pub version: Arc<Zone>,
    pub file: KeyFile,
    /// Since when the apex is served signed.
    pub since: UnixSeconds,
    /// The serial of the version that brought the key file, `None` where nothing says it.
    pub brought: Option<Serial>,
    /// When that version came, by the clock of the host.
    pub brought_at: Option<UnixSeconds>,
    /// The TTL of each DS set that a parent server showed: the largest one that is known, and
    /// whether one was seen whose TTL is not known.
    pub ds_ttl: DsTtlSeen,
    /// The NOTIFY targets of the zone.
    pub targets: Vec<SocketAddr>,
    /// The last restore, which a wait that runs is compared with.
    pub restore: Option<[u8; 16]>,
    /// The key with which the first DS wait ended.
    pub ready: Option<[u8; 32]>,
    pub waits: Vec<SigningWait>,
    /// Where the rollover goes, `None` where nobody chose.
    pub goal: Option<SigningRollover>,
    /// What a person stated for the step of the rollover.
    pub facts: Vec<SigningFact>,
    /// The new ZSK of the rollover that runs signed nothing yet, as the start of it left the zone.
    pub is_new_zsk_unused: bool,
    /// The wait since a server did not fit the list of the apex.
    pub lost: Option<RunningWait>,
    /// The servers that a parent named.
    pub servers: Vec<SigningServer>,
    /// The names of the servers that the look asks for, from the parent and from the apex. The look
    /// sets it once. A write that adds time also asks that each has the addresses in the zone that
    /// it had at the read.
    pub named: OnceLock<Vec<Name<'static>>>,
}

impl SignedZone {
    /// The apex as the rows of the witness hold it.
    pub fn witness_apex(&self) -> Vec<u8> {
        apex_key(&self.apex)
    }

    /// The goal, as the judgment of a rollover takes it.
    pub fn rollover_goal(&self) -> Option<RolloverGoal> {
        self.goal.as_ref().map(goal_of)
    }

    /// What a person stated for the goal of now.
    pub fn statements(&self) -> Vec<RolloverStatement> {
        let goal = self.rollover_goal();
        let facts = self.facts.iter();
        facts.filter_map(|fact| stated(fact, goal)).collect()
    }

    /// The number of the goal, or 0 for none.
    pub(super) fn goal_number(&self) -> u64 {
        self.goal.as_ref().map_or(0, |goal| goal.goal)
    }

    /// Whether the list of the servers still comes from what it came from at the read: the names that
    /// `zone` has, their addresses in it, and the NOTIFY targets, with the defaults `defaults`.
    pub(super) fn has_sources_of(&self, zone: &Arc<Zone>, defaults: &ZoneDefaults) -> bool {
        let is_same_list = Arc::ptr_eq(zone, &self.version)
            || names_of(zone) == names_of(&self.version) && same_addresses(zone, self);
        let targets = settings::notify::targets_of(zone, defaults);
        is_same_list && same_set(targets.targets(), &self.targets)
    }

    /// The mark of what the list of the servers comes from, at the read. It is right once the look set
    /// [`Self::named`]. [`SigningHandle::sources_mark`] gives the one of now for the same names.
    pub fn sources_mark(&self) -> [u8; 32] {
        let named = self.named.get().map(Vec::as_slice).unwrap_or_default();
        mark_of_sources(&self.version, &self.targets, named)
    }
}

/// What the read of the looks gave.
#[derive(Debug, Default)]
pub struct LookRead {
    /// Each zone that a look can ask about.
    pub zones: Vec<SignedZone>,
    /// Each served signed zone that is left out because its key file is not there to read.
    pub faults: Vec<(ZoneId, LookKeyFault)>,
    /// Each name whose hold what its parent shows can end, with its zone.
    pub held: Vec<(ZoneId, Name<'static>)>,
}

/// Tells a read of the looks to its caller once, with `None` where the read did not get that far.
pub(super) struct Teller<'a> {
    told: &'a dyn Fn(Option<&LookRead>),
    is_done: bool,
}

impl<'a> Teller<'a> {
    pub(super) fn new(told: &'a dyn Fn(Option<&LookRead>)) -> Self {
        Self {
            told,
            is_done: false,
        }
    }

    fn tell(&mut self, read: Option<&LookRead>) {
        if !std::mem::replace(&mut self.is_done, true) {
            (self.told)(read);
        }
    }
}

impl Drop for Teller<'_> {
    fn drop(&mut self) {
        self.tell(None);
    }
}

/// Why the key file of one zone gives no look. It names no path and holds no part of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LookKeyFault {
    #[error("the zone has no key file")]
    Missing,
    #[error("the key file of the zone cannot be read")]
    Unreadable,
}

/// Why the read of the looks gave nothing at all.
#[derive(Debug, thiserror::Error)]
pub enum LookUnread {
    #[error("the server is stopping, or a change is not settled")]
    Shut,
    #[error("the key files cannot be opened")]
    KeyFiles,
    #[error("the serial witness is not there, or it is behind its store")]
    Witness,
    #[error("the facts of the signing are lost")]
    FactsLost,
    #[error(transparent)]
    Store(StoreError),
}

/// Why a write of a look did not end.
#[derive(Debug, thiserror::Error)]
pub enum LookNotWritten {
    /// The zone is not signed or served any more, or something that the write compares with the
    /// read is another one. Nothing is written, and the next look starts again.
    #[error("the signing of the zone changed while the look ran")]
    Changed,
    /// The store failed. The failure can come after the commit, so the caller reads again.
    #[error(transparent)]
    Store(StoreError),
}

impl From<StoreError> for LookNotWritten {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::SigningStale { .. } => Self::Changed,
            error => Self::Store(error),
        }
    }
}

impl SigningHandle<'_> {
    /// The mark of what the list of the servers of the zone `id` comes from now, for a look that asked for
    /// the names `named`. It is the one of [`SignedZone::sources_mark`] as long as that look asked the
    /// servers of now. `None` where no server runs or none has the zone. It takes no lock. It is good in
    /// this process alone, and it tells nobody a server.
    pub fn sources_mark(self, id: &ZoneId, named: &[Name<'static>]) -> Option<[u8; 32]> {
        let published = self.manager.live.as_ref()?.snapshot();
        let zone = published.zones.iter().find(|zone| zone.id() == id)?;
        let targets = settings::notify::targets_of(zone, published.server.zone_defaults());
        Some(mark_of_sources(zone, targets.targets(), named))
    }

    /// Which parent a look at the zone `id` asks now, as [`SigningShown::parent_kind`](crate::SigningShown) has
    /// it. `None` where no server runs or none has the zone. It takes no lock.
    pub fn parent_kind(self, id: &ZoneId) -> Option<ParentKind> {
        let published = self.manager.live.as_ref()?.snapshot();
        let zone = published.zones.iter().find(|zone| zone.id() == id)?;
        Some(ParentKind::of(LookRoute::of(&published, zone.apex())))
    }

    /// Each zone that is served signed and that a look can ask about: it is served now, no hold
    /// stands on its name, the version that it serves is that of its witness row, and its key file
    /// is the one that signed. It takes no lock where no zone has a policy.
    ///
    /// It waits for the lock of the applier, and holds it while it reads, so the version and the key
    /// file of a zone are of one moment.
    ///
    /// # Errors
    ///
    /// [`LookUnread`]. An empty list with no error says that no zone can be asked about now.
    pub fn zones_to_look_at(self) -> Result<LookRead, LookUnread> {
        self.zones_told_to(&|_| {})
    }

    /// [`Self::zones_to_look_at`], which also calls `told` once with what it read, `None` where it
    /// failed or panicked. `told` runs before the lock of the applier goes, so a write of a look
    /// that comes after this read sees all that `told` did.
    ///
    /// # Errors
    ///
    /// [`LookUnread`].
    pub fn zones_told_to(self, told: &dyn Fn(Option<&LookRead>)) -> Result<LookRead, LookUnread> {
        let manager = self.manager;
        let is_signed = |zone: &Zone| Candidate::Zone(zone).is_signed();
        let live = manager.live.as_ref();
        let Some(live) = live.filter(|live| live.snapshot().zones.iter().any(is_signed)) else {
            let read = LookRead::default();
            told(Some(&read));
            return Ok(read);
        };
        let Ok(_applying) = manager.hold_for(Purpose::Read) else {
            told(None);
            return Err(LookUnread::Shut);
        };
        // Declared after the lock, so it goes before it, also in a panic.
        let mut teller = Teller::new(told);
        let read = self.read_signed(live);
        teller.tell(read.as_ref().ok());
        read
    }

    /// The read of [`Self::zones_to_look_at`]. The caller holds the lock of the applier.
    fn read_signed(self, live: &Live) -> Result<LookRead, LookUnread> {
        let manager = self.manager;
        let is_signed = |zone: &Zone| Candidate::Zone(zone).is_signed();
        let files = manager.key_files.as_ref().ok_or(LookUnread::KeyFiles)?;
        let files = files().map_err(|_| LookUnread::KeyFiles)?;
        let published = live.snapshot();
        let (rows, of_rows) = {
            let held = manager.witness_lock();
            let held = held.as_ref().filter(|held| !held.is_behind());
            let held = held.ok_or(LookUnread::Witness)?;
            let rows = held.on_signing(None, |store, _| store.read_all());
            let rows = rows.map_err(LookUnread::Store)?.signing;
            let of_rows: Vec<_> = (published.zones.iter())
                .filter(|zone| is_signed(zone))
                .filter_map(|zone| published.zones.at_apex(zone.apex()))
                .filter_map(|zone| {
                    let row = held.row_at(&apex_key(zone.apex()))?;
                    Some((Arc::clone(zone), row.serial, row.digest))
                })
                .collect();
            (rows, of_rows)
        };
        if rows.lost.is_some() {
            return Err(LookUnread::FactsLost);
        }
        let defaults = published.server.zone_defaults();
        let restore = rows.last_restore.map(state::RestoreId::octets);
        let mut read = LookRead::default();
        for hold in rows.holds.iter().filter(|hold| hold.word == HoldWord::Node) {
            let zone = (published.zones.iter())
                .find(|zone| apex_key(zone.apex()) == hold.apex && is_signed(zone));
            read.held
                .extend(zone.map(|zone| (zone.id().clone(), zone.apex().clone())));
        }
        for (zone, serial, digest) in of_rows {
            let apex = apex_key(zone.apex());
            let Some(served) = rows.served_signed.iter().find(|row| row.apex == apex) else {
                continue;
            };
            let is_held = rows.holds.iter().any(|hold| hold.apex == apex);
            if is_held || zone.stopped().is_some() {
                continue;
            }
            // The digest walks the zone, so it comes after each cheaper reason to leave it out.
            let is_of_row = zone.signed().is_some()
                && serial == zone.served_soa().serial
                && digest == Some(zone.digest().octets());
            if !is_of_row {
                continue;
            }
            let file = match files.read(zone.id(), zone.apex()) {
                Ok(Some(file)) => file,
                Ok(None) => {
                    read.faults.push((zone.id().clone(), LookKeyFault::Missing));
                    continue;
                }
                Err(_) => {
                    let fault = LookKeyFault::Unreadable;
                    read.faults.push((zone.id().clone(), fault));
                    continue;
                }
            };
            if served.key != Some(*file.identity().octets()) {
                continue;
            }
            let parent = rows.parents.iter().find(|row| row.apex == apex);
            let of_apex = |row: &&SigningServer| row.apex == apex;
            read.zones.push(SignedZone {
                zone: zone.id().clone(),
                apex: zone.apex().clone(),
                file,
                since: served.since,
                brought: served.brought.map(|brought| brought.serial),
                brought_at: served.brought.map(|brought| brought.at),
                ds_ttl: parent.map(|row| row.ds_ttl).unwrap_or_default(),
                targets: settings::notify::targets_of(&zone, defaults)
                    .targets()
                    .to_vec(),
                restore,
                ready: served.ds_ready.map(|ready| ready.key),
                is_new_zsk_unused: served.started.is_some() && served.started == served.key,
                waits: (rows.waits.iter())
                    .filter(|wait| wait.apex == apex)
                    .cloned()
                    .collect(),
                goal: (rows.rollovers.iter())
                    .find(|row| row.apex == apex)
                    .cloned(),
                facts: (rows.facts.iter())
                    .filter(|row| row.apex == apex)
                    .cloned()
                    .collect(),
                lost: parent.and_then(|row| row.lost),
                servers: rows.servers.iter().filter(of_apex).cloned().collect(),
                version: zone,
                named: OnceLock::new(),
            });
        }
        Ok(read)
    }

    /// Write `write` of the look that started from `seen`, and give the revision of a wait where the
    /// write made one.
    ///
    /// # Errors
    ///
    /// [`LookNotWritten`].
    pub fn write_look(
        self,
        seen: &SignedZone,
        write: LookWrite<'_>,
    ) -> Result<Option<u64>, LookNotWritten> {
        self.write_look_unless(seen, write, &|| false)
    }

    /// The gate of each write of a look: under the lock of the applier, held to the commit, it asks
    /// whether the caller still owes something of this zone and what the clock says now.
    ///
    /// While `owes` says so, no write adds time, begins or ends a wait, or takes a row of the
    /// history away, and a sighting of the parent starts waits that count nothing yet. A write that
    /// ends a wait or takes a row away also needs a clock that lets a wait end.
    ///
    /// # Errors
    ///
    /// [`LookNotWritten`].
    pub fn write_look_unless(
        self,
        seen: &SignedZone,
        mut write: LookWrite<'_>,
        owes: &dyn Fn() -> bool,
    ) -> Result<Option<u64>, LookNotWritten> {
        let manager = self.manager;
        let _applying = manager
            .hold_for(Purpose::Write)
            .map_err(|_| LookNotWritten::Changed)?;
        // A read tells what it owes before it gives up this lock.
        if owes() {
            if write.adds_time() {
                return Err(LookNotWritten::Changed);
            }
            if let LookWrite::SawParent { begun, .. } = &mut write {
                begun.boot_id = [0; 16];
            }
        }
        let live = manager.live.as_ref().ok_or(LookNotWritten::Changed)?;
        let published = live.snapshot();
        let apex = apex_key(&seen.apex);
        let zone = published.zones.at_apex(&seen.apex);
        let zone = zone.filter(|zone| *zone.id() == seen.zone && Candidate::Zone(zone).is_signed());
        let zone = zone.ok_or(LookNotWritten::Changed)?;
        if !is_of_apex(&write, &apex) {
            return Err(LookNotWritten::Changed);
        }
        let adds = !takes_time_away(&write);
        if adds {
            let has_sources = seen.has_sources_of(zone, published.server.zone_defaults());
            if zone.stopped().is_some() || !has_sources {
                return Err(LookNotWritten::Changed);
            }
        }
        let files = manager.key_files.as_ref().and_then(|open| open().ok());
        let current = files.and_then(|files| files.current(&seen.zone).ok().flatten());
        if current != Some(seen.file.identity()) {
            return Err(LookNotWritten::Changed);
        }
        let active = manager.generations.current();
        let active = active.map_err(|_| LookNotWritten::Changed)?;
        let clock = match ends_a_wait(&write) {
            true => Some(manager.signing_clock.get().ok_or(LookNotWritten::Changed)?),
            false => None,
        };
        let asked = ApexSeen {
            since: seen.since,
            unheld: adds,
            said: adds.then_some((seen.goal_number(), &seen.facts)),
        };
        let store_write = || {
            let held = manager.witness_lock();
            let held = held.as_ref().filter(|held| !held.is_behind());
            let held = held.ok_or(LookNotWritten::Changed)?;
            let written = held.on_signing(active.map(Revision::value), |store, basis| {
                if basis.restore.map(state::RestoreId::octets) != seen.restore {
                    return Err(StoreError::SigningStale {
                        what: "last restore",
                    });
                }
                store.look_write(basis, &apex, asked, &write)
            })?;
            Ok(written)
        };
        // A write that ends a wait asks the clock again here, and holds its verdict to the commit,
        // as the decision of a step does: a hold of the clock can have come since the look read it.
        match clock {
            None => store_write(),
            Some(clock) => clock
                .with_signing_time(Ask::default(), |moment| match moment.wait.end() {
                    Ok(()) => store_write(),
                    Err(_) => Err(LookNotWritten::Changed),
                })
                .map_err(|_| LookNotWritten::Changed)?,
        }
    }
}

/// Whether `write` ends a wait, which only a clock that lets one end can do.
fn ends_a_wait(write: &LookWrite<'_>) -> bool {
    matches!(
        write,
        LookWrite::EndWait { .. }
            | LookWrite::KeepServer { wait: None, .. }
            | LookWrite::KeepLost { wait: None, .. }
    )
}

/// Whether each wait that `write` carries is of `apex`. The other writes carry no apex.
fn is_of_apex(write: &LookWrite<'_>, apex: &[u8]) -> bool {
    let waits = match *write {
        LookWrite::PutWait { wait, expect, .. } | LookWrite::WithdrawReady { wait, expect, .. } => {
            [Some(wait), expect]
        }
        LookWrite::EndWait { expect, .. } => [Some(expect), None],
        LookWrite::SawParent { .. }
        | LookWrite::KeepServer { .. }
        | LookWrite::KeepLost { .. }
        | LookWrite::DropReady { .. }
        | LookWrite::KeepZsk { .. } => [None, None],
    };
    waits.into_iter().flatten().all(|wait| wait.apex == apex)
}

/// Whether `write` can only make a wait longer: it keeps what a server showed, or it takes back or
/// takes away time. Such a write is made also where the zone stopped or names other servers, so that
/// no later look counts time over what was seen.
fn takes_time_away(write: &LookWrite<'_>) -> bool {
    match *write {
        LookWrite::SawParent { .. } | LookWrite::DropReady { .. } => true,
        // The wait that a withdraw begins has no time and no last look to count from.
        LookWrite::WithdrawReady { wait, .. } => wait.proved_ms == 0 && wait.boot_id == [0; 16],
        LookWrite::PutWait { wait, expect, .. } => expect.is_some_and(|old| no_more(wait, old)),
        LookWrite::KeepServer { read, wait, .. } | LookWrite::KeepLost { read, wait } => {
            wait.is_some_and(|wait| is_cut(wait, read))
        }
        LookWrite::EndWait { .. } | LookWrite::KeepZsk { .. } => false,
    }
}

/// Whether `wait` is the wait `old` with no more time, no shorter length and no last look to count
/// from.
fn no_more(wait: &SigningWait, old: &SigningWait) -> bool {
    wait.kind == old.kind
        && wait.restore == old.restore
        && wait.key_identity == old.key_identity
        && wait.serial == old.serial
        && wait.goal == old.goal
        && wait.needed_ms >= old.needed_ms
        && wait.proved_ms <= old.proved_ms
        && wait.boot_id == [0; 16]
}

/// [`no_more`] for a wait of the list of the servers.
fn is_cut(wait: RunningWait, old: RunningWait) -> bool {
    wait.restore == old.restore && wait.proved_ms <= old.proved_ms && wait.boot_id == [0; 16]
}

/// Whether each name that the look asked for has the same addresses in `zone` as in the version of
/// the read. A name that only a parent gives can be inside the zone.
fn same_addresses(zone: &Zone, seen: &SignedZone) -> bool {
    let held = |zone: &Zone, name: &Name<'_>| {
        let mut addresses = zone.addresses_at(name);
        addresses.sort_unstable();
        addresses
    };
    let named = seen.named.get().into_iter().flatten();
    named
        .into_iter()
        .all(|name| held(zone, name) == held(&seen.version, name))
}

/// Each name server that the apex of `zone` names, with the addresses that the zone holds for a
/// name at or below its apex, in order.
fn names_of(zone: &Zone) -> Vec<(Name<'static>, Vec<IpAddr>)> {
    let Found::Data(set) = zone.look_up(zone.apex(), RecordType::NS) else {
        return Vec::new();
    };
    let mut names: Vec<(Name<'static>, Vec<IpAddr>)> = (set.iter())
        .filter_map(|record| match &record.rdata {
            RData::Ns(name) => Some(name),
            _ => None,
        })
        .map(|name| {
            let mut addresses = zone.addresses_at(name);
            addresses.sort_unstable();
            (name.clone(), addresses)
        })
        .collect();
    names.sort_by_cached_key(|(name, _)| apex_key(name));
    names
}

/// A digest of the three lists that [`SignedZone::has_sources_of`] compares: the names that the apex of
/// `zone` has, the addresses in it of each name of `named`, and the NOTIFY targets. The order of a list and
/// a value that comes twice change nothing. Each list and each part has its length before it.
///
/// A person can get the mark who can not see each of these servers. So it has a random part of this process,
/// or the person could try each address until the mark fits. It also says whether `zone` has its own list of
/// targets. Else the person writes a guess into that list, and an equal mark says that the server has the same
/// target for the zone.
fn mark_of_sources(zone: &Zone, targets: &[SocketAddr], named: &[Name<'static>]) -> [u8; 32] {
    static OWN: OnceLock<[u8; 32]> = OnceLock::new();
    keyed_mark_of_sources(OWN.get_or_init(rand::random), zone, targets, named)
}

pub(in crate::command::signing) fn keyed_mark_of_sources(
    own: &[u8; 32],
    zone: &Zone,
    targets: &[SocketAddr],
    named: &[Name<'static>],
) -> [u8; 32] {
    let of_named: BTreeMap<Vec<u8>, Vec<IpAddr>> = (named.iter())
        .map(|name| (apex_key(name), zone.addresses_at(name)))
        .collect();
    let of_apex = names_of(zone).into_iter();
    let of_apex: BTreeMap<_, _> = of_apex
        .map(|(name, addresses)| (apex_key(&name), addresses))
        .collect();
    let targets: BTreeSet<Vec<u8>> = (targets.iter())
        .map(|target| {
            // Two links can have the same address.
            let link = match target {
                SocketAddr::V4(_) => 0,
                SocketAddr::V6(target) => target.scope_id(),
            };
            let (address, port) = (octets_of(target.ip()), target.port().to_be_bytes());
            [&address[..], &port, &link.to_be_bytes()].concat()
        })
        .collect();
    let mut hasher = sha2::Sha256::new();
    field(own, &mut hasher);
    let count = |count: usize, hasher: &mut _| field(&(count as u64).to_be_bytes(), hasher);
    for list in [of_apex, of_named] {
        count(list.len(), &mut hasher);
        for (name, mut addresses) in list {
            addresses.sort_unstable();
            field(&name, &mut hasher);
            count(addresses.len(), &mut hasher);
            for address in addresses {
                field(&octets_of(address), &mut hasher);
            }
        }
    }
    let has_own_targets = zone.overrides().notify().is_some();
    field(&[u8::from(has_own_targets)], &mut hasher);
    count(targets.len(), &mut hasher);
    for target in targets {
        field(&target, &mut hasher);
    }
    hasher.finalize().into()
}

fn octets_of(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    }
}

/// Whether two lists of targets name the same servers.
fn same_set(now: &[SocketAddr], then: &[SocketAddr]) -> bool {
    now.iter().all(|one| then.contains(one)) && then.iter().all(|one| now.contains(one))
}
