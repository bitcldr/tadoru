//! The stop of a zone at the clock of a query.
//!
//! A copy of a secondary answers by its deadline cell ([`zone::Zone::copy_deadline`]). Past it, the
//! copy answers as a zone stopped `expired`, on every path that reads the stop. The query path reads
//! the cell itself, with no lock of `config` and no wait for the refresh task. The task still
//! publishes the stop later, for the report, the API, NOTIFY and the next start.
//!
//! [`served`] is the one read of the stop. It loads the cell once, and gives both the stop and what
//! is left of the deadline from that load. So an answer never carries data after a load that saw the
//! cell passed, and never EDNS EXPIRE 0 with data.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The reason of a copy past its deadline: the text of the stop that `config` publishes for it.
pub(crate) const EXPIRED: &str = "expired";

/// The wall clock of one query: read once, at its first use, and the same for every read of the
/// query. A query that meets no copy never reads it.
///
/// It is the wall clock, `SystemTime::now()`, because the refresh task stamps the deadline cell with
/// that clock. A wall clock that jumps back makes a copy serve longer by the size of the jump, as
/// the deadline itself does. A published stop stays.
///
/// A clock is also the record of whether the work read a copy: [`served`] marks it touched at each
/// read of the cell of a copy, whatever the verdict. Work that is touched writes nothing to a store
/// that another query reads, because the deadline of a copy moves with no publish. A read past a
/// cut that meets a published stop marks it too ([`published`]): the lift of the stop of a primary
/// moves no cache generation.
///
/// A clone shares the reading and the mark, so a blocking step that takes a clone keeps one moment
/// for the query. [`Clock::for_flight`] shares the reading and has a mark of its own.
pub(crate) struct Clock {
    // One reading for every clone, allocated at the first read or the first clone. `Clone` is
    // written by hand, so a clone never gets an empty cell of its own.
    at: OnceLock<Arc<OnceLock<SystemTime>>>,
    // Whether the work read the cell of a copy, or met a zone with a published stop past a cut.
    // Shared by the clones, allocated at the first touch or the first clone.
    touched: OnceLock<Arc<AtomicBool>>,
    // Where a test clock reads its time.
    #[cfg(test)]
    wall: Wall,
}

impl Clock {
    /// The clock of one query, which reads the wall at its first use. It allocates nothing until
    /// its first read, its first clone or its first touch.
    pub(crate) fn new() -> Self {
        Self {
            at: OnceLock::new(),
            touched: OnceLock::new(),
            #[cfg(test)]
            wall: Wall::Real,
        }
    }

    /// The clock of work that no query leads, such as a prefetch or a background refresh: a moment
    /// of its own, read at its first use, and a mark of its own.
    pub(crate) fn for_work() -> Self {
        Self::new()
    }

    /// The clock of a flight that the query of this clock leads: the same moment, so the leader
    /// keeps one moment for its query, and a mark of its own, so the flight tells its readers what
    /// it read.
    pub(crate) fn for_flight(&self) -> Self {
        Self {
            at: OnceLock::from(Arc::clone(self.cell())),
            touched: OnceLock::new(),
            #[cfg(test)]
            wall: self.wall.clone(),
        }
    }

    /// The moment of the query: the wall clock at the first call, and the same moment after it.
    pub(crate) fn now(&self) -> SystemTime {
        *self.cell().get_or_init(|| self.read_wall())
    }

    /// Mark the work of this clock as one that read the cell of a copy, or that read a route past
    /// a cut in a zone with a published stop, which holds no cut until a publish lifts the stop.
    pub(crate) fn touch(&self) {
        self.flag().store(true, Ordering::Relaxed);
    }

    /// Whether the work of this clock read the cell of a copy, or read a route past a cut in a zone
    /// with a published stop. The mark takes a relaxed store: a reader in another task gets the
    /// answer of the work through the channel of the flight, which orders the two.
    pub(crate) fn touched(&self) -> bool {
        self.touched
            .get()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
    }

    fn cell(&self) -> &Arc<OnceLock<SystemTime>> {
        self.at.get_or_init(Arc::default)
    }

    fn flag(&self) -> &Arc<AtomicBool> {
        self.touched.get_or_init(Arc::default)
    }

    #[cfg(not(test))]
    fn read_wall(&self) -> SystemTime {
        SystemTime::now()
    }
}

impl Clone for Clock {
    /// The same reading and the same mark. The shared cells are made first, so a clone made before
    /// the first read reads the moment of the original, not one of its own.
    fn clone(&self) -> Self {
        Self {
            at: OnceLock::from(Arc::clone(self.cell())),
            touched: OnceLock::from(Arc::clone(self.flag())),
            #[cfg(test)]
            wall: self.wall.clone(),
        }
    }
}

/// The clocks of the two looks of a probe at the trust of its route: before its network work, and
/// after it against the policy in force. A probe that starts before the deadline of a copy and ends
/// after it sees the route closed at its last look, and decides nothing.
pub(crate) struct ProbeClocks {
    pub(crate) first: Clock,
    pub(crate) last: Clock,
}

impl ProbeClocks {
    /// Two clocks of their own, each read at its first use.
    pub(crate) fn new() -> Self {
        Self {
            first: Clock::new(),
            last: Clock::new(),
        }
    }
}

/// The answer of [`crate::DnsService::handle`] from what the body of the entry points gave.
pub(crate) fn single(streamed: crate::Streamed, out: &mut Vec<u8>) -> crate::Response {
    match streamed {
        crate::Streamed::Once(response) => response,
        // Never reached: the transport check of a transfer refuses every one that comes through
        // this entry point. Dropping it gives its places back.
        crate::Streamed::Transfer(transfer) => {
            drop(transfer);
            out.clear();
            crate::Response::Drop
        }
    }
}

#[cfg(test)]
impl crate::DnsService {
    /// [`crate::DnsService::handle`] at `clock`, the clock that the reads of the query take.
    pub(crate) async fn handle_at(
        &self,
        query: &[u8],
        ctx: crate::QueryContext,
        out: &mut Vec<u8>,
        clock: &Clock,
    ) -> crate::Response {
        let mut signer = None;
        let streamed = self
            .answer(query, ctx, out, (crate::Entry::Single, clock), &mut signer)
            .await;
        crate::tsig::sealed(signer.as_deref(), single(streamed, out), out)
    }

    /// [`crate::DnsService::probe`] with `first` and `last` as the clocks of its two looks, and no
    /// count. Its one test routes a walk to loopback, which needs debug assertions.
    #[cfg(debug_assertions)]
    pub(crate) async fn probe_at(
        &self,
        suffix: &dns_proto::Name<'static>,
        first: Clock,
        last: Clock,
    ) -> crate::Probed {
        self.probe_uncounted(suffix, ProbeClocks { first, last })
            .await
    }
}

/// What a zone answers at the clock of a query, from one load of its deadline cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Served<'z> {
    /// SERVFAIL for every name: the stop that `config` published, or [`EXPIRED`] for a copy whose
    /// cell passed and whose stop is not published yet.
    Stopped(&'z str),
    /// The zone answers. `left` is what the cell held at the same load, in whole seconds, for EDNS
    /// EXPIRE, and `None` for a zone with no cell.
    Serves { left: Option<Duration> },
}

/// What `zone` answers at `clock`. A published stop comes first, and the clock is not read for it.
/// A zone with no cell, such as a primary, a stub, a zone of this build or a copy that `config` gave
/// no cell, serves, and the clock is not read for it either. A copy with a cell reads the cell once:
/// it passed where nothing is left at the moment of the query, as `CopyDeadline::expired` reads it.
/// Each read of the cell of a copy marks `clock` touched, whatever the verdict.
pub(crate) fn served<'z>(zone: &'z zone::Zone, clock: &Clock) -> Served<'z> {
    if let Some(reason) = zone.stopped() {
        return Served::Stopped(reason);
    }
    let Some(deadline) = zone.copy_deadline() else {
        return Served::Serves { left: None };
    };
    clock.touch();
    let at = deadline.at();
    #[cfg(test)]
    tests::loaded();
    match whole_seconds(at).saturating_sub(whole_seconds(clock.now())) {
        0 => Served::Stopped(EXPIRED),
        left => Served::Serves {
            left: Some(Duration::from_secs(left)),
        },
    }
}

/// Whether `zone` holds a stop that `config` published, as the read of a route past a cut meets it
/// for the work of `clock`. A zone under a published stop holds no cut, so the name stays with the
/// zone, and the work takes no exit there. A publish lifts the stop of a primary with no new cache
/// generation, so the read marks `clock` touched where the zone holds one: work that the stop
/// shaped goes into no store that another query reads. The read takes no wall clock. Only
/// `past_a_cut` reads it, and the guard of the stops names it.
pub(crate) fn published(zone: &zone::Zone, clock: &Clock) -> bool {
    let stopped = zone.stopped().is_some();
    if stopped {
        clock.touch();
    }
    stopped
}

/// Whether `zone` is stopped at `clock`: its published stop, or a copy past its deadline.
pub(crate) fn stopped(zone: &zone::Zone, clock: &Clock) -> bool {
    matches!(served(zone, clock), Served::Stopped(_))
}

/// Whether `zone` holds a stop that `config` published. A copy past its deadline with no stop
/// published yet is not one. Only a build that keeps the deadline beside what it builds, and judges
/// it later at the clock of each use, reads this: the route of the server of a stub
/// ([`CopyGate`]), and the local answer of the designation, which the answer of
/// `_dns.resolver.arpa` judges at the clock of its query. The guard of the stops names them.
pub(crate) fn published_alone(zone: &zone::Zone) -> bool {
    zone.stopped().is_some()
}

/// The deadline cell of `zone`, where it is a copy that answers by one and holds no published stop.
/// The read takes no clock and marks none.
pub(crate) fn cell_of(zone: &zone::Zone) -> Option<&zone::copy::CopyDeadline> {
    match published_alone(zone) {
        true => None,
        false => zone.copy_deadline(),
    }
}

/// Whether `cell` passed at `clock`, as [`served`] reads the cell of a copy. The read marks `clock`
/// touched, whatever the verdict.
pub(crate) fn passed(cell: &zone::copy::CopyDeadline, clock: &Clock) -> bool {
    clock.touch();
    cell.expired(clock.now())
}

/// Whether the zones of `policy` hold a copy that answers by a deadline cell. The work of such a
/// policy can rest on the cell with no read of it in the pipeline: a walk of a stub judges the
/// route that a copy gave at its own clock ([`CopyGate`]). So a store written before any answer
/// comes, such as the hold of a query whose deadline ended first, is not written for it.
pub(crate) fn rests_on_copies(policy: &crate::policy::Policy) -> bool {
    policy
        .settings
        .zones
        .iter()
        .any(|zone| zone.copy_deadline().is_some())
}

/// The deadline of a route that a copy gave the walk of a stub. The route holds while the copy
/// serves, and past the cell the walk reads the name as a zone that gives no address, the route of
/// a published stop. The walk judges it at its own clock, so the cell moves the route with no build.
#[derive(Debug)]
pub(crate) struct CopyGate(pub(crate) zone::copy::CopyDeadline);

impl resolver::stub::Deadline for CopyGate {
    fn passed(&self, now: SystemTime) -> bool {
        self.0.expired(now)
    }
}

/// Whether `zone` can be stopped at some clock: it holds a published stop or a deadline cell. A
/// check of this reads no clock and marks none.
pub(crate) fn may_stop(zone: &zone::Zone) -> bool {
    zone.stopped().is_some() || zone.copy_deadline().is_some()
}

/// Whether a name of `zones` can be stopped at some clock: one of a zone there, or one that the set
/// withholds, which [`zone::Zones::iter`] does not give.
pub(crate) fn any_may_stop(zones: &zone::Zones) -> bool {
    zones.withheld().len() > 0 || zones.iter().any(may_stop)
}

/// Whether the stop state of a secondary differs between `running` and `new`: one serves in one
/// set and is stopped or holds no copy in the other, or a secondary is in one set alone. A change of
/// serial alone is no change, and neither is a change of the reason of a stop: the zone holds no
/// cut before and after. A secondary is a zone that carries who may notify it, as the update path
/// reads it, and a stopped zone keeps that.
///
/// A publish that changes a stop moves the cache generation. Nothing judged under one state, an
/// answer, a failure, a hold or a flight, is then used under the other.
pub(crate) fn stops_moved(running: &zone::Zones, new: &zone::Zones) -> bool {
    fn states(zones: &zone::Zones) -> Vec<(&zone::ZoneId, u8)> {
        let mut states: Vec<(&zone::ZoneId, u8)> = zones
            .iter()
            .filter(|zone| zone.overrides().notifiers().is_some())
            .map(|zone| {
                let state = match (zone.stopped(), zone.held_soa()) {
                    (None, _) => 0,
                    (Some(_), Some(_)) => 1,
                    (Some(_), None) => 2,
                };
                (zone.id(), state)
            })
            .collect();
        states.sort();
        states
    }
    states(running) != states(new)
}

/// The apexes of the secondaries of `zones` with a published stop, a copy that is not loaded
/// included, lowercase and sorted. The identity of the answers of a snapshot holds them, so a
/// restore under other stops refuses the file.
pub(crate) fn stopped_secondaries(zones: &zone::Zones) -> Vec<String> {
    let mut apexes: Vec<String> = zones
        .iter()
        .filter(|zone| zone.overrides().notifiers().is_some() && zone.stopped().is_some())
        .map(|zone| zone.apex().to_string().to_ascii_lowercase())
        .collect();
    apexes.sort();
    apexes
}

/// The whole seconds since 1970 of `at`, and 0 for a time before 1970, as the cell holds them.
fn whole_seconds(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Where the clock of a test reads its time.
#[cfg(test)]
#[derive(Clone)]
pub(crate) enum Wall {
    /// The wall clock, as outside a test. Each read counts on the thread that reads it
    /// ([`tests::wall_reads`]), whichever clock reads it.
    Real,
    /// The wall clock moved `ahead`, with a count of each read in `reads`. The clones and the
    /// flights of the clock carry the same count, so a read on a blocking thread counts too. A
    /// clock made anew reads the wall with no offset, so a test that sets `ahead` past a deadline
    /// sees it by its verdict.
    Counted {
        reads: Arc<std::sync::atomic::AtomicUsize>,
        ahead: Duration,
    },
    /// No read: the test fails where the clock is read.
    Unread,
}

#[cfg(test)]
impl Clock {
    /// A clock that reads its time from `wall`.
    pub(crate) fn of_wall(wall: Wall) -> Self {
        Self {
            wall,
            ..Self::new()
        }
    }

    /// A clock whose moment is `at`, already read.
    pub(crate) fn fixed(at: SystemTime) -> Self {
        Self {
            at: OnceLock::from(Arc::new(OnceLock::from(at))),
            wall: Wall::Unread,
            ..Self::new()
        }
    }

    /// Which moment this clock shares: the address of its shared reading, made here where it is
    /// not yet. Two clocks with one moment give the same value. The wall is not read.
    pub(crate) fn moment_of(&self) -> usize {
        Arc::as_ptr(self.cell()) as usize
    }

    fn read_wall(&self) -> SystemTime {
        match &self.wall {
            Wall::Real => {
                tests::count_read();
                SystemTime::now()
            }
            Wall::Counted { reads, ahead } => {
                reads.fetch_add(1, Ordering::Relaxed);
                SystemTime::now() + *ahead
            }
            Wall::Unread => panic!("the clock of this query was read"),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
