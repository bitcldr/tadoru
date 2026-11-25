//! The address sets of ANAME owners.
//!
//! The flattening task of the binary looks up the targets of each owner and writes the set of the
//! owner here. A query at an owner reads the map once and never waits for a lookup.
//!
//! One pointer holds the map of owners, and one pointer per owner holds its set. The task writes a
//! set after each lookup, and a target with a short lifetime is looked up every few seconds. So a
//! write to an owner that the map holds swaps the pointer of that owner alone, and copies nothing.
//! The map is copied only where an owner comes or goes.
//!
//! Each reload hands its revision to the map before queries see the new policy. A set from a lookup
//! of another revision is refused. The hand-over drops the set of an owner whose ANAME records
//! changed, and every set where a rebinding setting changed, so no query reads a set that the
//! policy it runs under forbids or that answers for other targets.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use arc_swap::{ArcSwap, ArcSwapOption};
use dns_proto::{Name, RData, Record, RecordType, Ttl};
use tadoru_core::Revision;
use zone::ZoneId;

/// Which set: the zone that holds the owner, and the name of the owner. Two zones never share a
/// set. The owner of a name that a wildcard covers is the wildcard owner, as
/// `zone::Found::Flattened` names it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OwnerKey {
    zone: ZoneId,
    owner: Name<'static>,
}

impl OwnerKey {
    pub fn new(zone: ZoneId, owner: Name<'static>) -> Self {
        Self { zone, owner }
    }

    /// The zone that holds the owner.
    pub fn zone(&self) -> &ZoneId {
        &self.zone
    }
}

/// The owner, then the zone that holds it, as a log line names an owner.
impl core::fmt::Display for OwnerKey {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(out, "{} in {}", self.owner, self.zone)
    }
}

/// How long after its last good lookup a set is kept, stale or not. A set past it is dropped, and
/// the owner answers SERVFAIL.
pub const STALE_LIMIT: Duration = Duration::from_secs(86_400);

/// The lifetime of an answer from a stale set, in seconds: the figure of RFC 8767 section 4.
pub const STALE_TTL: u32 = 30;

/// How long past its lifetime a set that has not failed answers with zero: the time its next
/// lookup has to replace it. The clock alone decides, so a set that no new set replaced by then is
/// stale, whatever its lookup does later. A task that stopped, or a timer that never fired, cannot
/// keep a set fresh until its stale limit.
pub const LOOKUP_WAIT: Duration = Duration::from_secs(30);

/// The addresses of one owner, joined from all its targets, and how long they hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatSet {
    a: Vec<Ipv4Addr>,
    aaaa: Vec<Ipv6Addr>,
    /// When the lifetime of the set ends. An answer counts down to it, and a set past it that has
    /// not failed answers with zero for [`LOOKUP_WAIT`].
    expires: Instant,
    /// When the set is dropped.
    stale_until: Instant,
    /// Whether a lookup after the one that made the set failed. A failed set is stale past its
    /// lifetime, and so is one that no new set replaced within [`LOOKUP_WAIT`] of it.
    failed: bool,
    /// The chain of names that each lookup of the set read, the target first, with the type it
    /// asked: the chain that `DnsService::flatten_lookup_of` judged. The hand-over of a revision,
    /// and the publish of new zones, judge each chain again under the policy that comes, and drop
    /// the set where one fails. One chain per target and
    /// type, so 16 at most for the 8 targets of an owner, of at most `zone::MAX_CHAIN` + 1 names.
    chains: Vec<(RecordType, Vec<Name<'static>>)>,
}

impl FlatSet {
    /// A set of these addresses, each once and in order, so the same addresses make the same set.
    pub fn new(
        mut a: Vec<Ipv4Addr>,
        mut aaaa: Vec<Ipv6Addr>,
        expires: Instant,
        stale_until: Instant,
    ) -> Self {
        a.sort_unstable();
        a.dedup();
        aaaa.sort_unstable();
        aaaa.dedup();
        Self {
            a,
            aaaa,
            expires,
            stale_until,
            failed: false,
            chains: Vec::new(),
        }
    }

    /// The same set, with `chains`, the chain of names that each of its lookups read.
    #[must_use]
    pub fn with_chains(self, chains: Vec<(RecordType, Vec<Name<'static>>)>) -> Self {
        Self { chains, ..self }
    }

    /// The chain of names that each lookup of the set read, with the type it asked.
    pub fn chains(&self) -> &[(RecordType, Vec<Name<'static>>)] {
        &self.chains
    }

    /// The set that a lookup read at `read_at`, where every answer arrived at `read_at` and the
    /// first runs out `lifetime` later. [`FlatSet::read_until`] has the rules.
    pub fn read(a: Vec<Ipv4Addr>, aaaa: Vec<Ipv6Addr>, read_at: Instant, lifetime: Ttl) -> Self {
        let expires = read_at + Duration::from_secs(u64::from(lifetime.seconds()));
        Self::read_until(a, aaaa, read_at, expires, lifetime)
    }

    /// The set that a lookup read at `read_at`, the moment its last answer arrived. It is fresh
    /// until `expires`, the moment its first answer runs out. `least` is the smallest lifetime
    /// that an answer or the ANAME records gave, in whole seconds as they gave it.
    ///
    /// A set whose `least` is under two seconds, zero included, counts as zero. The set answers
    /// with zero from the read on, so no client keeps an address that the next lookup, a second
    /// later, can change, and its [`LOOKUP_WAIT`] starts at the read. The class goes by `least`
    /// rather than by the time left at the read, because that time is always a little less than
    /// the whole seconds of the answer. A set that a slow lookup read after `expires` counts as
    /// zero too. It is the replacement of the last set, so it is not stale, and its wait starts at
    /// the read. The set is dropped [`STALE_LIMIT`] after the read.
    pub fn read_until(
        a: Vec<Ipv4Addr>,
        aaaa: Vec<Ipv6Addr>,
        read_at: Instant,
        expires: Instant,
        least: Ttl,
    ) -> Self {
        let expires = if least.seconds() < 2 || expires <= read_at {
            read_at
        } else {
            expires
        };
        Self::new(a, aaaa, expires, read_at + STALE_LIMIT)
    }

    /// The same set after a lookup that failed, or after a lookup that did not. A failed set
    /// answers as before until its lifetime ends, and then as stale until its stale limit.
    #[must_use]
    pub fn with_failed(self, failed: bool) -> Self {
        Self { failed, ..self }
    }

    /// Whether a lookup after the one that made the set failed.
    pub fn failed(&self) -> bool {
        self.failed
    }

    pub fn a(&self) -> &[Ipv4Addr] {
        &self.a
    }

    pub fn aaaa(&self) -> &[Ipv6Addr] {
        &self.aaaa
    }

    pub fn expires(&self) -> Instant {
        self.expires
    }

    pub fn stale_until(&self) -> Instant {
        self.stale_until
    }

    /// The state of this set at `now`, or `None` for a set past its stale limit, which answers
    /// nothing. It reads the clock as [`FlatSet::ttl_at`] does: a set that answers with zero while
    /// its next lookup has time is fresh.
    pub fn state_at(&self, now: Instant) -> Option<State> {
        if now >= self.stale_until {
            return None;
        }
        let waiting = now < self.expires + LOOKUP_WAIT;
        if now < self.expires || (!self.failed && waiting) {
            Some(State::Fresh)
        } else {
            Some(State::Stale)
        }
    }

    /// The lifetime of an answer from this set at `now`, or `None` for a set past its stale
    /// limit, which answers nothing.
    ///
    /// - A fresh set answers with the whole seconds left until its lifetime ends, so no client
    ///   holds it past the lifetime of its sources, and never past its stale limit.
    /// - Past that, a set whose next lookup has not failed answers with zero for [`LOOKUP_WAIT`],
    ///   the time that lookup has to replace it. The clock alone decides, whether the lookup runs
    ///   or not.
    /// - Then the set is stale: a set whose lookup failed, and one that no new set replaced within
    ///   [`LOOKUP_WAIT`], whatever its lookup does later. A stale set answers with [`STALE_TTL`],
    ///   never past its stale limit: a query a few seconds before the limit gets those few seconds.
    pub fn ttl_at(&self, now: Instant) -> Option<Ttl> {
        let dropped = self.stale_until.checked_duration_since(now)?;
        if dropped.is_zero() {
            return None;
        }
        let seconds = |left: Duration| u32::try_from(left.as_secs()).unwrap_or(u32::MAX);
        let fresh = self.expires.saturating_duration_since(now);
        let waiting = now < self.expires + LOOKUP_WAIT;
        let left = match (fresh.is_zero(), self.failed, waiting) {
            (false, _, _) => seconds(fresh.min(dropped)),
            (true, false, true) => 0,
            (true, _, _) => seconds(dropped).min(STALE_TTL),
        };
        Ttl::new(left.min(Ttl::MAX))
    }
}

/// What a set is to a query at a moment, as [`FlatSet::state_at`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Within its lifetime, or past it and waiting for a lookup that has not failed.
    Fresh,
    /// Past its lifetime, after a failed lookup or a wait that ran out, and before its stale limit.
    Stale,
}

impl State {
    /// The label of `state` in `dns_aname_sets`, with `missing` for no state: an owner with no
    /// set, or with a set past its stale limit.
    pub fn label(state: Option<Self>) -> &'static str {
        match state {
            Some(Self::Fresh) => "fresh",
            Some(Self::Stale) => "stale",
            None => "missing",
        }
    }
}

/// The lifetime that one answer of a lookup gives a set: the smallest lifetime of the records of
/// `answers`, each CNAME and DNAME of a chain included, so a short-lived alias over a long-lived
/// address gives a short lifetime.
///
/// An answer with no record of `qtype` is a denial, and the lifetime of the denial counts too: the
/// smaller of the lifetime of the SOA in `authorities` and its minimum (RFC 2308 section 5). So an
/// AAAA record added at a target appears within the negative lifetime. A denial with no SOA counts
/// as zero, because nothing says how long it holds. The flattening task takes the smallest of these
/// over every answer of a lookup, and the lifetime of the ANAME records.
pub fn lifetime_of(answers: &[Record<'_>], authorities: &[Record<'_>], qtype: RecordType) -> Ttl {
    let mut least = answers
        .iter()
        .map(|record| record.ttl.seconds())
        .fold(Ttl::MAX, u32::min);
    if !answers.iter().any(|record| record.record_type() == qtype) {
        let denial = authorities.iter().find_map(|record| match &record.rdata {
            RData::Soa(soa) => Some(record.ttl.seconds().min(soa.minimum)),
            _ => None,
        });
        least = least.min(denial.unwrap_or(0));
    }
    Ttl::new(least).unwrap_or(Ttl::ZERO)
}

/// Whether `record` is a record of the chain of `names`: one owned by a name of the chain, or a
/// DNAME owned by a name above one of them, which made the CNAME of that step (RFC 6672 section
/// 2.3). Its lifetime bounds the chain as the lifetime of the CNAME does.
pub fn on_chain(names: &[Name<'static>], record: &Record<'static>) -> bool {
    names.contains(&record.name)
        || (record.record_type() == RecordType::DNAME
            && names
                .iter()
                .any(|name| *name != record.name && name.is_subdomain_of(&record.name)))
}

/// The names of the chain of aliases from `target` in `answers`, in order: the target, then the
/// target of each CNAME owned by the name reached so far. Where no CNAME is, a DNAME above the name
/// rewrites it, as a server that synthesizes no CNAME leaves it to the reader (RFC 6672 section
/// 3.3). The walk stops at the bound of a chain, and at a name it met before, so a loop ends.
pub fn chain(target: &Name<'static>, answers: &[Record<'static>]) -> Vec<Name<'static>> {
    let mut names = vec![target.clone()];
    for _ in 0..zone::MAX_CHAIN {
        let at = names.last().unwrap_or(target);
        let alias = answers.iter().find_map(|record| match &record.rdata {
            RData::Cname(next) if record.name == *at => Some(next.clone()),
            _ => None,
        });
        let next = alias.or_else(|| {
            answers.iter().find_map(|record| match &record.rdata {
                RData::Dname(into) if record.name != *at && at.is_subdomain_of(&record.name) => {
                    match at.rewritten(&record.name, into) {
                        dns_proto::Rewrite::Into(next) => Some(next),
                        dns_proto::Rewrite::NotBelow | dns_proto::Rewrite::TooLong => None,
                    }
                }
                _ => None,
            })
        });
        match next {
            Some(next) if !names.contains(&next) => names.push(next),
            _ => break,
        }
    }
    names
}

/// The last good address set of each ANAME owner, written by the flattening task and read by a
/// query.
#[derive(Debug, Default)]
pub struct Flattened {
    slots: ArcSwap<HashMap<OwnerKey, Arc<ArcSwapOption<FlatSet>>>>,
    /// The revision that the last reload handed over, and how many hand-overs and publishes of
    /// zones moved the policy. A write of a set and a hand-over take this lock, so no set of an
    /// older revision lands after the hand-over dropped the sets. A query takes no lock.
    fence: Mutex<Fence>,
}

/// What a lookup of the flattening task started under: the revision that the last reload handed
/// over, and the count of the hand-overs and the publishes of zones. A set that a lookup read is
/// written only where neither moved since it started ([`Flattened::insert_read`]), because the
/// policy that judged its chain may no longer be the one in force. A publish of zones moves the
/// count with no revision. Review found a set that a lookup across a publish stored after the
/// publish judged the sets again.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Fence {
    revision: Revision,
    moves: u64,
}

/// The sets that a new revision drops at its hand-over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Dropped {
    /// The sets of these owners, whose ANAME records changed. Every other set stays.
    These(Vec<OwnerKey>),
    /// Every set, because a rebinding setting changed and the check is on.
    All,
}

impl Flattened {
    /// A map with no owner, that takes the sets of lookups of `revision`. A service built with new
    /// settings keeps its revision and gets a map of its own.
    pub(crate) fn at(revision: Revision) -> Self {
        Self {
            slots: ArcSwap::default(),
            fence: Mutex::new(Fence { revision, moves: 0 }),
        }
    }

    /// The set of one owner, as it is now.
    pub fn get(&self, key: &OwnerKey) -> Option<Arc<FlatSet>> {
        self.slots.load().get(key)?.load_full()
    }

    /// Make a slot for the set of an owner, with no set in it yet. An owner that the map holds
    /// keeps its slot and its set.
    pub fn add(&self, key: OwnerKey) {
        if self.slots.load().contains_key(&key) {
            return;
        }
        self.slots.rcu(|map| {
            let mut next = HashMap::clone(map);
            next.entry(key.clone()).or_default();
            next
        });
    }

    /// Write the set that a lookup of `revision` read for an owner that the map holds, in place of
    /// the one it had, and say whether it was written. Only the slot changes.
    ///
    /// A set is refused for an owner that the map does not hold: a lookup can end after its owner
    /// is gone, and its set must not bring it back. A set is refused where `revision` is not the
    /// revision that the last reload handed over: the lookup ran under a policy that queries no
    /// longer read.
    pub fn insert(&self, key: &OwnerKey, revision: Revision, set: FlatSet) -> bool {
        let fence = self.fence.lock().unwrap_or_else(PoisonError::into_inner);
        if fence.revision != revision {
            return false;
        }
        self.store(key, set)
    }

    /// Write the set that a lookup read, which started under `fence` ([`Flattened::fence`]), as
    /// [`Flattened::insert`] does. It is refused where a hand-over or a publish of zones moved the
    /// fence since, because the chains of the set were judged under a policy that is no longer in
    /// force. The lookup of the task writes through here.
    pub fn insert_read(&self, key: &OwnerKey, fence: Fence, set: FlatSet) -> bool {
        let now = self.fence.lock().unwrap_or_else(PoisonError::into_inner);
        if *now != fence {
            return false;
        }
        self.store(key, set)
    }

    /// Put `set` in the slot of `key`, where the map holds one, under the lock of the fence.
    fn store(&self, key: &OwnerKey, set: FlatSet) -> bool {
        match self.slots.load().get(key) {
            Some(slot) => {
                slot.store(Some(Arc::new(set)));
                true
            }
            None => false,
        }
    }

    /// Drop the set of `key` after a lookup of `revision` that a rule of the owner's zone refused
    /// (`DnsService::flatten_lookup_of`), and say whether it was taken, as [`Flattened::fail`]
    /// does. A refusal is no passing failure: the last set came from a chain that the rule now
    /// refuses as well, so the owner answers Not Ready until a lookup passes.
    pub fn forbid(&self, key: &OwnerKey, revision: Revision) -> bool {
        let fence = self.fence.lock().unwrap_or_else(PoisonError::into_inner);
        if fence.revision != revision {
            return false;
        }
        match self.slots.load().get(key) {
            Some(slot) => {
                slot.store(None);
                true
            }
            None => false,
        }
    }

    /// The fence that a lookup starting now runs under.
    pub fn fence(&self) -> Fence {
        *self.fence.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take a failed lookup of `revision` for an owner that the map holds, and say whether it was
    /// taken. The set of the owner, where it has one, is marked failed, so it answers as stale past
    /// its lifetime. A set past its stale limit answers nothing, failed or not, and stays as it is.
    ///
    /// The failure is refused for an owner that the map does not hold, or where `revision` is not
    /// the revision that the last reload handed over, as a set is. The check and the mark take the
    /// lock of the hand-over, so a failure that a reload discards marks nothing.
    pub fn fail(&self, key: &OwnerKey, revision: Revision, now: Instant) -> bool {
        let fence = self.fence.lock().unwrap_or_else(PoisonError::into_inner);
        if fence.revision != revision {
            return false;
        }
        let slots = self.slots.load();
        let Some(slot) = slots.get(key) else {
            return false;
        };
        if let Some(set) = slot.load_full()
            && !set.failed
            && now < set.stale_until
        {
            slot.store(Some(Arc::new(FlatSet::clone(&set).with_failed(true))));
        }
        true
    }

    /// The revision that the last reload handed over: the one revision whose sets are written.
    pub fn revision(&self) -> Revision {
        self.fence
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .revision
    }

    /// Take the revision that a reload is about to put in force, before any query reads it. From
    /// here on, only a set of this revision is written. Each owner that `dropped` names keeps its
    /// slot and loses its set, and so does each owner whose set `keeps` refuses: the policy that
    /// comes judges the chains of each set again. Such an owner answers Not Ready until its next
    /// lookup.
    pub(crate) fn hand_over(
        &self,
        revision: Revision,
        dropped: &Dropped,
        keeps: impl Fn(&OwnerKey, &FlatSet) -> bool,
    ) {
        let mut fence = self.fence.lock().unwrap_or_else(PoisonError::into_inner);
        fence.revision = revision;
        fence.moves += 1;
        let slots = self.slots.load();
        match dropped {
            Dropped::These(owners) => {
                for slot in owners.iter().filter_map(|owner| slots.get(owner)) {
                    slot.store(None);
                }
            }
            Dropped::All => {
                for slot in slots.values() {
                    slot.store(None);
                }
            }
        }
        Self::judge(&slots, keeps);
    }

    /// Drop each set that `keeps` refuses, for the publish of new zones under the same revision.
    /// It takes the lock of the hand-over and moves the fence, so a lookup that started before
    /// writes no set after it ([`Flattened::insert_read`]).
    pub(crate) fn judge_again(&self, keeps: impl Fn(&OwnerKey, &FlatSet) -> bool) {
        let mut fence = self.fence.lock().unwrap_or_else(PoisonError::into_inner);
        fence.moves += 1;
        Self::judge(&self.slots.load(), keeps);
    }

    /// Drop each set of `slots` that `keeps` refuses.
    fn judge(
        slots: &HashMap<OwnerKey, Arc<ArcSwapOption<FlatSet>>>,
        keeps: impl Fn(&OwnerKey, &FlatSet) -> bool,
    ) {
        for (key, slot) in slots {
            if slot.load().as_deref().is_some_and(|set| !keeps(key, set)) {
                slot.store(None);
            }
        }
    }

    /// Drop an owner and its set, for an owner that is gone. A lookup that ends after this finds
    /// no slot, or writes into the slot that it read before, which nothing reads any more.
    pub fn remove(&self, key: &OwnerKey) {
        self.slots.rcu(|map| {
            let mut next = HashMap::clone(map);
            next.remove(key);
            next
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn key(zone: &str, owner: &str) -> OwnerKey {
        OwnerKey::new(
            ZoneId::new(zone).expect("an id"),
            Name::from_text(owner).expect("a name"),
        )
    }

    /// The same addresses in another order, or twice, make the same set.
    #[test]
    fn a_set_holds_each_address_once_in_order() {
        let now = Instant::now();
        let set = FlatSet::new(
            vec![
                Ipv4Addr::new(192, 0, 2, 2),
                Ipv4Addr::new(192, 0, 2, 1),
                Ipv4Addr::new(192, 0, 2, 2),
            ],
            vec![
                "2001:db8::2".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
            ],
            now,
            now,
        );
        assert_eq!(
            set.a(),
            [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)]
        );
        assert_eq!(
            set.aaaa(),
            [
                "2001:db8::1".parse::<Ipv6Addr>().unwrap(),
                "2001:db8::2".parse().unwrap()
            ]
        );
    }

    /// An answer carries the whole seconds left until the set stops being fresh: with a lifetime of
    /// 100, an answer at the read carries 100, and one 60 seconds later carries 40. Past the
    /// lifetime, the set answers with zero until [`LOOKUP_WAIT`] ends, and as stale after it.
    #[test]
    fn the_lifetime_of_an_answer_counts_down_to_the_end_of_the_set() {
        let now = Instant::now();
        let set = FlatSet::read(Vec::new(), Vec::new(), now, Ttl::new(100).unwrap());
        assert_eq!(set.ttl_at(now), Ttl::new(100));
        assert_eq!(set.ttl_at(now + Duration::from_secs(60)), Ttl::new(40));
        assert_eq!(set.ttl_at(now + Duration::from_millis(99_500)), Ttl::new(0));
        assert_eq!(set.ttl_at(now + Duration::from_secs(100)), Ttl::new(0));
        assert_eq!(set.ttl_at(now + Duration::from_secs(129)), Ttl::new(0));
        assert_eq!(set.ttl_at(now + STALE_LIMIT), None);
    }

    /// A set whose next lookup has not ended [`LOOKUP_WAIT`] past its lifetime answers as stale, so a
    /// task that stopped cannot keep it fresh.
    #[test]
    fn a_set_that_nothing_replaces_goes_stale_after_the_wait() {
        let now = Instant::now();
        let set = FlatSet::read(Vec::new(), Vec::new(), now, Ttl::new(100).unwrap());
        let end = now + Duration::from_secs(100);
        assert_eq!(
            set.ttl_at(end + LOOKUP_WAIT - Duration::from_secs(1)),
            Ttl::new(0)
        );
        assert_eq!(set.ttl_at(end + LOOKUP_WAIT), Ttl::new(STALE_TTL));
        assert!(!set.failed());
        assert!(set.with_failed(true).failed());
    }

    /// A lifetime longer than the stale limit answers with no more than the time left before the
    /// limit, because the set is dropped there.
    #[test]
    fn a_fresh_answer_never_reaches_past_the_stale_limit() {
        let now = Instant::now();
        let set = FlatSet::read(Vec::new(), Vec::new(), now, Ttl::new(172_800).unwrap());
        assert_eq!(set.ttl_at(now), Ttl::new(86_400));
        assert_eq!(set.ttl_at(now + Duration::from_secs(86_000)), Ttl::new(400));
    }

    fn record(owner: &str, ttl: u32, rdata: RData<'static>) -> Record<'static> {
        Record::new(
            Name::from_text(owner).expect("a name"),
            dns_proto::Class::IN,
            Ttl::new(ttl).expect("a lifetime"),
            rdata,
        )
    }

    fn soa(ttl: u32, minimum: u32) -> Record<'static> {
        record(
            "example.org",
            ttl,
            RData::Soa(dns_proto::Soa {
                mname: Name::from_text("ns.example.org").expect("a name"),
                rname: Name::from_text("admin.example.org").expect("a name"),
                serial: dns_proto::Serial::new(1),
                refresh: 3_600,
                retry: 600,
                expire: 604_800,
                minimum,
            }),
        )
    }

    /// The lifetime of an answer is the smallest of its records, the aliases of a chain included,
    /// and of its denial where it holds no record of the type asked for.
    #[test]
    fn the_lifetime_of_an_answer_is_its_shortest_record() {
        let alias = record(
            "www.example.org",
            5,
            RData::Cname(Name::from_text("cdn.example.org").expect("a name")),
        );
        let address = record(
            "cdn.example.org",
            3_600,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        );
        assert_eq!(
            lifetime_of(&[alias.clone(), address.clone()], &[], RecordType::A),
            Ttl::new(5).unwrap()
        );
        assert_eq!(
            lifetime_of(&[address], &[soa(60, 30)], RecordType::A),
            Ttl::new(3_600).unwrap()
        );
        // NODATA for AAAA: the smaller of the SOA lifetime and its minimum.
        assert_eq!(
            lifetime_of(&[], &[soa(3_600, 30)], RecordType::AAAA),
            Ttl::new(30).unwrap()
        );
        assert_eq!(
            lifetime_of(&[alias], &[soa(3_600, 60)], RecordType::AAAA),
            Ttl::new(5).unwrap()
        );
        assert_eq!(lifetime_of(&[], &[], RecordType::AAAA), Ttl::ZERO);
    }

    /// A lifetime of zero or one answers with zero right after the read and a second later, and a
    /// lifetime of two answers with two.
    #[test]
    fn a_lifetime_under_two_seconds_answers_with_zero() {
        let now = Instant::now();
        for lifetime in [0, 1] {
            let set = FlatSet::read(Vec::new(), Vec::new(), now, Ttl::new(lifetime).unwrap());
            assert_eq!(set.ttl_at(now), Ttl::new(0), "{lifetime}");
            assert_eq!(
                set.ttl_at(now + Duration::from_secs(1)),
                Ttl::new(0),
                "{lifetime}"
            );
        }
        let set = FlatSet::read(Vec::new(), Vec::new(), now, Ttl::new(2).unwrap());
        assert_eq!(set.ttl_at(now), Ttl::new(2));
        // A lifetime of one counts as zero, so its wait ends 30 seconds after the read.
        let set = FlatSet::read(Vec::new(), Vec::new(), now, Ttl::new(1).unwrap());
        assert_eq!(
            set.ttl_at(now + LOOKUP_WAIT - Duration::from_secs(1)),
            Ttl::new(0)
        );
        assert_eq!(set.ttl_at(now + LOOKUP_WAIT), Ttl::new(STALE_TTL));
    }

    /// The class of a set goes by the whole seconds of its answers. An answer of two seconds that
    /// arrived a moment before the read leaves a little less than two seconds, and the set still
    /// keeps them. An answer of one second makes a set of zero, whatever time it leaves, and so
    /// does a read after the first answer ran out.
    #[test]
    fn the_class_of_a_set_goes_by_the_lifetime_of_its_answers() {
        let arrived = Instant::now();
        let read_at = arrived + Duration::from_millis(5);
        let two = Ttl::new(2).unwrap();
        let set = FlatSet::read_until(
            Vec::new(),
            Vec::new(),
            read_at,
            arrived + Duration::from_secs(2),
            two,
        );
        assert_eq!(set.expires(), arrived + Duration::from_secs(2));
        assert_eq!(set.ttl_at(read_at), Ttl::new(1));
        let one = Ttl::new(1).unwrap();
        let set = FlatSet::read_until(
            Vec::new(),
            Vec::new(),
            read_at,
            read_at + Duration::from_secs(5),
            one,
        );
        assert_eq!(set.expires(), read_at);
        assert_eq!(set.ttl_at(read_at), Ttl::new(0));

        // A slow lookup read the set 40 seconds after its first answer of 20 seconds ran out.
        // The set answers zero while its next lookup has time, and never as stale.
        let late = read_at + Duration::from_secs(60);
        let set = FlatSet::read_until(
            Vec::new(),
            Vec::new(),
            late,
            read_at + Duration::from_secs(20),
            Ttl::new(20).unwrap(),
        );
        assert_eq!(set.expires(), late);
        assert_eq!(set.ttl_at(late), Ttl::new(0));
        assert_eq!(set.ttl_at(late + Duration::from_secs(29)), Ttl::new(0));
    }

    /// A failed lookup keeps the set. It answers as before until its lifetime ends, then with 30
    /// seconds, then with the seconds left before the stale limit, and past the limit with
    /// nothing.
    #[test]
    fn a_failed_lookup_keeps_the_set_as_stale_until_the_limit() {
        let now = Instant::now();
        let set =
            FlatSet::read(Vec::new(), Vec::new(), now, Ttl::new(100).unwrap()).with_failed(true);
        assert_eq!(set.ttl_at(now + Duration::from_secs(90)), Ttl::new(10));
        assert_eq!(set.ttl_at(now + Duration::from_secs(100)), Ttl::new(30));
        assert_eq!(set.ttl_at(now + Duration::from_secs(43_200)), Ttl::new(30));
        let near = now + STALE_LIMIT - Duration::from_secs(10);
        assert_eq!(set.ttl_at(near), Ttl::new(10));
        assert_eq!(set.ttl_at(now + STALE_LIMIT), None);
    }

    /// A set belongs to one owner of one zone, and a write or a removal touches that one alone.
    #[test]
    fn a_set_is_read_by_the_zone_and_the_owner() {
        let now = Instant::now();
        let flattened = Flattened::default();
        let set = FlatSet::new(vec![Ipv4Addr::new(192, 0, 2, 1)], Vec::new(), now, now);
        flattened.add(key("home", "home.arpa"));
        assert_eq!(flattened.get(&key("home", "home.arpa")), None);
        assert!(flattened.insert(&key("home", "home.arpa"), Revision::new(0), set.clone()));
        assert_eq!(
            flattened.get(&key("home", "HOME.arpa")).as_deref(),
            Some(&set)
        );
        assert_eq!(flattened.get(&key("other", "home.arpa")), None);
        flattened.add(key("other", "home.arpa"));
        assert!(flattened.insert(&key("other", "home.arpa"), Revision::new(0), set.clone()));
        flattened.remove(&key("home", "home.arpa"));
        assert_eq!(flattened.get(&key("home", "home.arpa")), None);
        assert_eq!(
            flattened.get(&key("other", "home.arpa")).as_deref(),
            Some(&set)
        );
    }

    /// A set for an owner that the map does not hold is dropped, so a lookup that ends after its
    /// owner is gone does not bring the owner back. A slot that a write read before the removal
    /// is a slot that nothing reads.
    #[test]
    fn a_set_for_a_removed_owner_stays_out() {
        let now = Instant::now();
        let flattened = Flattened::default();
        let set = FlatSet::new(vec![Ipv4Addr::new(192, 0, 2, 1)], Vec::new(), now, now);
        assert!(!flattened.insert(&key("home", "home.arpa"), Revision::new(0), set.clone()));
        assert_eq!(flattened.get(&key("home", "home.arpa")), None);

        flattened.add(key("home", "home.arpa"));
        let read_before = flattened.slots.load_full();
        flattened.remove(&key("home", "home.arpa"));
        if let Some(slot) = read_before.get(&key("home", "home.arpa")) {
            slot.store(Some(Arc::new(set.clone())));
        }
        assert_eq!(flattened.get(&key("home", "home.arpa")), None);
        assert!(!flattened.insert(&key("home", "home.arpa"), Revision::new(0), set));
        assert_eq!(flattened.get(&key("home", "home.arpa")), None);
    }

    /// A new set for an owner that the map holds replaces the set alone, and the map stays the
    /// same map. Adding an owner that the map holds keeps its set.
    #[test]
    fn a_new_set_for_a_known_owner_copies_no_map() {
        let now = Instant::now();
        let flattened = Flattened::default();
        let first = FlatSet::new(vec![Ipv4Addr::new(192, 0, 2, 1)], Vec::new(), now, now);
        let second = FlatSet::new(vec![Ipv4Addr::new(192, 0, 2, 2)], Vec::new(), now, now);
        flattened.add(key("home", "home.arpa"));
        assert!(flattened.insert(&key("home", "home.arpa"), Revision::new(0), first));
        let before = flattened.slots.load_full();
        assert!(flattened.insert(&key("home", "home.arpa"), Revision::new(0), second.clone()));
        flattened.add(key("home", "home.arpa"));
        assert!(Arc::ptr_eq(&before, &flattened.slots.load_full()));
        assert_eq!(
            flattened.get(&key("home", "home.arpa")).as_deref(),
            Some(&second)
        );
    }

    /// A set is fresh while it answers with its lifetime or with zero, stale while it answers
    /// with the 30 seconds of a stale set, and nothing past its stale limit.
    #[test]
    fn the_state_of_a_set_follows_its_answers() {
        let now = Instant::now();
        let set = FlatSet::read(Vec::new(), Vec::new(), now, Ttl::new(100).unwrap());
        let failed = set.clone().with_failed(true);
        let after = |seconds| now + Duration::from_secs(seconds);
        for (at, state, of_failed) in [
            (0, Some(State::Fresh), Some(State::Fresh)),
            (100, Some(State::Fresh), Some(State::Stale)),
            (129, Some(State::Fresh), Some(State::Stale)),
            (130, Some(State::Stale), Some(State::Stale)),
            (86_400, None, None),
        ] {
            assert_eq!(set.state_at(after(at)), state, "{at}");
            assert_eq!(failed.state_at(after(at)), of_failed, "{at} failed");
            let stale = set.ttl_at(after(at)) == Ttl::new(STALE_TTL);
            assert_eq!(state == Some(State::Stale), stale, "{at}");
        }
    }

    /// A hand-over takes the revision before any query reads it. A set of another revision is
    /// refused from then on. A hand-over drops the sets of the owners it names, or every set, and
    /// keeps every slot.
    #[test]
    fn a_hand_over_refuses_another_revision_and_can_drop_every_set() {
        let now = Instant::now();
        let flattened = Flattened::default();
        let set = FlatSet::new(vec![Ipv4Addr::new(192, 0, 2, 1)], Vec::new(), now, now);
        let home = key("home", "home.arpa");
        flattened.add(home.clone());
        assert!(flattened.insert(&home, Revision::new(0), set.clone()));

        flattened.hand_over(Revision::new(1), &Dropped::These(Vec::new()), |_, _| true);
        assert_eq!(flattened.get(&home).as_deref(), Some(&set));
        assert!(
            !flattened.insert(&home, Revision::new(0), set.clone()),
            "an older revision"
        );
        assert!(
            !flattened.insert(&home, Revision::new(2), set.clone()),
            "a revision not handed over"
        );
        assert!(flattened.insert(&home, Revision::new(1), set.clone()));

        let other = key("other", "home.arpa");
        flattened.add(other.clone());
        assert!(flattened.insert(&other, Revision::new(1), set.clone()));
        flattened.hand_over(
            Revision::new(2),
            &Dropped::These(vec![other.clone()]),
            |_, _| true,
        );
        assert_eq!(flattened.get(&home).as_deref(), Some(&set));
        assert_eq!(flattened.get(&other), None);

        flattened.hand_over(Revision::new(3), &Dropped::All, |_, _| true);
        assert_eq!(flattened.get(&home), None);
        assert!(
            flattened.insert(&home, Revision::new(3), set.clone()),
            "the slot stays"
        );
        assert_eq!(flattened.get(&home).as_deref(), Some(&set));
    }

    /// A failure marks the set failed, once, and leaves a set past its stale limit as it is. It is
    /// refused, as a set is, for an owner that the map does not hold or another revision.
    #[test]
    fn a_failure_marks_the_set_of_its_revision() {
        let now = Instant::now();
        let flattened = Flattened::default();
        let home = key("home", "home.arpa");
        assert!(!flattened.fail(&home, Revision::new(0), now), "no slot");
        flattened.add(home.clone());
        assert!(
            flattened.fail(&home, Revision::new(0), now),
            "a slot with no set"
        );
        assert_eq!(flattened.get(&home), None);
        let set = FlatSet::read(Vec::new(), Vec::new(), now, Ttl::new(60).unwrap());
        assert!(flattened.insert(&home, Revision::new(0), set.clone()));
        assert!(flattened.fail(&home, Revision::new(0), now));
        assert_eq!(
            flattened.get(&home).as_deref(),
            Some(&set.clone().with_failed(true))
        );
        assert!(flattened.insert(&home, Revision::new(0), set.clone()));
        assert!(flattened.fail(&home, Revision::new(0), set.stale_until()));
        assert_eq!(
            flattened.get(&home).as_deref(),
            Some(&set),
            "past its limit"
        );
        flattened.hand_over(Revision::new(1), &Dropped::These(Vec::new()), |_, _| true);
        assert!(
            !flattened.fail(&home, Revision::new(0), now),
            "another revision"
        );
        assert_eq!(flattened.get(&home).as_deref(), Some(&set));
    }

    /// The addresses of a lookup are those at the end of the chain from the target. An address
    /// record of another name in the same answer section stays out, and a loop of aliases ends.
    #[test]
    fn only_the_chain_counts() {
        let record = |owner: &str, ttl: u32, rdata: RData<'static>| {
            Record::new(
                Name::from_text(owner).unwrap(),
                dns_proto::Class::IN,
                Ttl::new(ttl).unwrap(),
                rdata,
            )
        };
        let name = |text: &str| Name::from_text(text).unwrap();
        let target = name("www.example.org");
        let answers = vec![
            record(
                "other.example.org",
                5,
                RData::A(Ipv4Addr::new(192, 168, 1, 1)),
            ),
            record(
                "www.example.org",
                300,
                RData::Cname(name("cdn.example.net")),
            ),
            record(
                "cdn.example.net",
                300,
                RData::A(Ipv4Addr::new(192, 0, 2, 10)),
            ),
        ];
        assert_eq!(
            chain(&target, &answers),
            [name("www.example.org"), name("cdn.example.net")]
        );
        let looped = vec![
            record("a.example", 300, RData::Cname(name("b.example"))),
            record("b.example", 300, RData::Cname(name("a.example"))),
        ];
        assert_eq!(
            chain(&name("a.example"), &looped),
            [name("a.example"), name("b.example")]
        );
    }

    /// A DNAME with no CNAME beside it rewrites the name it covers, so the chain reaches the
    /// address under the new name.
    #[test]
    fn a_dname_alone_rewrites_the_chain() {
        let name = |text: &str| Name::from_text(text).unwrap();
        let answers = vec![
            Record::new(
                name("old.example.org"),
                dns_proto::Class::IN,
                Ttl::new(5).unwrap(),
                RData::Dname(name("new.example.org")),
            ),
            Record::new(
                name("www.new.example.org"),
                dns_proto::Class::IN,
                Ttl::new(300).unwrap(),
                RData::A(Ipv4Addr::new(192, 0, 2, 10)),
            ),
        ];
        assert_eq!(
            chain(&name("www.old.example.org"), &answers),
            [name("www.old.example.org"), name("www.new.example.org")]
        );
    }

    /// A DNAME above a name of the chain is a record of the chain, so its lifetime bounds the set.
    /// A DNAME of another tree is not.
    #[test]
    fn a_dname_above_the_chain_belongs_to_it() {
        let name = |text: &str| Name::from_text(text).unwrap();
        let record = |owner: &str, rdata: RData<'static>| {
            Record::new(
                name(owner),
                dns_proto::Class::IN,
                Ttl::new(5).unwrap(),
                rdata,
            )
        };
        let names = [name("www.old.example.org"), name("www.new.example.org")];
        assert!(on_chain(
            &names,
            &record("old.example.org", RData::Dname(name("new.example.org")))
        ));
        assert!(!on_chain(
            &names,
            &record("other.example.org", RData::Dname(name("x.example")))
        ));
        assert!(!on_chain(
            &names,
            &record("old.example.org", RData::A(Ipv4Addr::new(192, 0, 2, 1)))
        ));
    }
}
