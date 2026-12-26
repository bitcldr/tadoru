//! What one resolution has spent, and what it is in the middle of.
//!
//! A walk from the root sends many queries, and a nested lookup for a name server's address sends
//! more. RFC 9520 section 3 requires a bound on all of them together. So one [`Walk`] belongs to one
//! question from a client, and every nested lookup borrows it rather than making its own. A chain of
//! lookups then spends from one budget and cannot multiply the work.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use dns_proto::{Class, Name, Question, Record, RecordType};
use tadoru_core::Evidence;
use tadoru_core::hops::HopProofs;

use crate::allowance::{Allowance, Budget, Used};
use crate::chase::Judged;
use crate::hop_proofs::proofs_from;
use crate::local_root::Installed;
use crate::offer::Offer;
use crate::path::{Path, Purpose};

/// The bounds of one resolution.
///
/// RFC 9520 section 3 asks for bounds and gives no numbers, so each number carries its reason. The
/// fifth bound is the deadline, which the caller passes. One number an operator can reason about
/// beats a count and a timeout that multiply into a number nobody predicted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Queries charged, which is the bound that fires. Every attempt counts: a retry, a stream after
    /// a truncated datagram, a retry without an OPT record, and every query of a nested lookup.
    pub queries: u32,
    /// Alias restarts, CNAME and DNAME together. A chain of four is common behind a content
    /// network, and twelve is past any real one.
    pub aliases: u32,
    /// Address lookups for name servers named outside their zone. Each one is a resolution of its
    /// own, and eight servers with no usable address is a zone nobody can resolve.
    pub lookups: u32,
    /// Replies the rules refuse. A server that answers with what the reader refuses is spending
    /// this server's budget, so the walk stops asking rather than reading more of them.
    pub refused: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            queries: 64,
            aliases: 12,
            lookups: 8,
            refused: 16,
        }
    }
}

/// Which bound a resolution hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bound {
    Queries,
    Aliases,
    Lookups,
    Refused,
    /// The chain questions one chase may ask.
    Chain,
}

impl Bound {
    /// A stable label for metrics and logs.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Queries => "queries",
            Self::Aliases => "aliases",
            Self::Lookups => "lookups",
            Self::Refused => "refused",
            Self::Chain => "chain",
        }
    }
}

/// What a resolution spent against each bound.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Spent {
    pub queries: u32,
    pub aliases: u32,
    pub lookups: u32,
    pub refused: u32,
}

/// What one question has spent, and what it is in the middle of. Shared with every nested address
/// lookup, so no nesting multiplies the work.
///
/// The records collected across alias restarts are not here, and that is the point. A nested
/// lookup meets aliases of its own on the way to an address, and those records belong to nobody's
/// answer. Sharing one collection leaks them into what the client reads.
#[derive(Debug)]
pub struct Walk {
    /// The proofs of the aliases of the records that the last walk ended with.
    hops: Option<Box<HopProofs>>,
    limits: Limits,
    spent: Spent,
    /// The queries of this resolution, counted before each one leaves, by every exchange of it and
    /// of its nested lookups. `spent.queries` is not used; this is the count.
    budget: Budget,
    /// Names whose addresses this resolution is already resolving, so a cycle between two zones
    /// ends. A handful at most, because the lookup count bounds how many start, so a scan beats a
    /// hash.
    resolving: Vec<Name<'static>>,
    /// Whether this resolution sent a whole name after a shortened one failed. One at most, so a
    /// zone that denies every shortened name costs one whole name on the wire rather than one per
    /// step.
    fell_back: bool,
    /// Which address was asked which question, which bounds what one server receives for one
    /// question (RFC 9520 section 3.1). Keyed by the question as well as the address, because a
    /// walk asks one server many questions: its own, and the lookups of the servers it names. A
    /// count by address alone made three unrelated questions to one root address refuse a fourth.
    /// Found by review.
    sent: Vec<Sent>,
    /// What each address may still receive for each question, by transport (RFC 9520 section 3.1).
    /// Apart from `sent`, because a shortened query spends from the same allowance as a whole one
    /// with the same name, type and class, and must not stop the walk from asking it whole.
    /// Found by review.
    allowances: Vec<(Sent, Allowance)>,
    /// The widest SCOPE a server returned to an EDNS Client Subnet option of this resolution, or
    /// `None` where no reply to one came back. The widest, so an answer built from several
    /// replies is held to the most specific network any of them named.
    subnet_scope: Option<u8>,
    /// When the earliest reply arrived whose records the answer holds, or `None` where none did.
    /// A time to live counts from the time a reply arrived (RFC 1035 section 3.2.1). The answer
    /// joins records from several replies, so the earliest one holds for all of them.
    arrived: Option<Instant>,
    /// The local copy of the root whose reply holds records of the answer, or `None` where no
    /// reply of a copy does. The one of the earliest generation, where replies of two copies do,
    /// so the tag never names the newer copy for records that the older one gave.
    copy: Option<Arc<Installed>>,
    /// The count of flushes this resolution started under, where the walk is given the count.
    /// A write the walk makes after the count moved is
    /// dropped.
    seen: Option<tadoru_core::Seen>,
    /// The names that a reply of this resolution said are aliases, in a chain that the reader
    /// refused. The lookup of the address of a server reads it, because a server named by an alias
    /// is not used (RFC 2181 section 10.3). Each is a name that went out, so the bound on queries
    /// bounds the list.
    aliased: Vec<Name<'static>>,
    /// The exchanges of this resolution and of its nested lookups, for the query log.
    /// [`Path::off`] for a walk whose
    /// caller writes no row.
    path: Path,
    /// Why the exchanges asked now are asked: the question, or a lookup or a chain question nested
    /// in it. Each step of the walk takes it.
    purpose: Purpose,
    /// The wall clock of this resolution, read at the first use of a route with a deadline and the
    /// same for the rest of it, its nested lookups included.
    wall: Option<SystemTime>,
    /// Whether this resolution is a chain question that another driver sent to the walk, whose
    /// first entry has not come yet ([`Walk::fetching_chain`]).
    chain_fetch: bool,
    /// The replies to the questions of the types that a chase asks, for a second ask of one, or
    /// `None` where the walk got none. Boxed, because a walk is part of a large future.
    pub(crate) held: Option<Box<crate::iterate::HeldReplies>>,
}

impl Walk {
    /// Take the proofs of the walk.
    pub(crate) fn take_hops(&mut self) -> Option<Box<HopProofs>> {
        self.hops.take()
    }

    pub fn new(limits: Limits) -> Self {
        Self {
            hops: None,
            limits,
            spent: Spent::default(),
            budget: Budget::new(limits.queries),
            resolving: Vec::new(),
            fell_back: false,
            sent: Vec::new(),
            allowances: Vec::new(),
            subnet_scope: None,
            arrived: None,
            copy: None,
            seen: None,
            aliased: Vec::new(),
            path: Path::off(),
            purpose: Purpose::Answer,
            wall: None,
            chain_fetch: false,
            held: None,
        }
    }

    /// The wall clock of this resolution: read at the first call, and the same moment at each call
    /// after it. One resolution judges each route with a deadline at one moment, so two lookups of
    /// one walk never disagree.
    pub(crate) fn wall(&mut self) -> SystemTime {
        *self.wall.get_or_insert_with(read_wall)
    }

    /// The same walk, its datagrams offering what `offer`, the state of the client question, says.
    /// Before the first exchange, because it starts the count of the walk again.
    #[must_use]
    pub fn offering(mut self, offer: &Offer) -> Self {
        self.budget = Budget::offering(self.limits.queries, offer.clone());
        self
    }

    /// The same walk, for a chain question that another driver sends to the walk. A DS question at
    /// the suffix of a `[[forward]]` then goes to the parent zone, where the DS records live.
    #[must_use]
    pub(crate) fn fetching_chain(mut self) -> Self {
        self.chain_fetch = true;
        self
    }

    /// Whether this is the first entry of a chain question of another driver. The first call
    /// takes the mark, so a lookup or a restart of the same resolution never has it.
    pub(crate) fn take_chain_fetch(&mut self) -> bool {
        std::mem::take(&mut self.chain_fetch)
    }

    /// The same walk, recording its exchanges in `path`, a child of the path of its caller.
    #[must_use]
    pub fn tracing(mut self, path: Path) -> Self {
        self.path = path;
        self
    }

    /// The path this walk records into.
    pub(crate) fn path_mut(&mut self) -> &mut Path {
        &mut self.path
    }

    /// The path of this walk, taken for its caller to absorb. An off path stays behind.
    pub(crate) fn take_path(&mut self) -> Path {
        std::mem::replace(&mut self.path, Path::off())
    }

    /// Why the exchanges asked now are asked.
    pub(crate) const fn purpose(&self) -> Purpose {
        self.purpose
    }

    /// Ask the exchanges from now on for `purpose`, and answer the purpose before, for the caller
    /// to put back when its nested question ends, as [`Walk::restore_arrived`] puts back the time.
    pub(crate) fn replace_purpose(&mut self, purpose: Purpose) -> Purpose {
        std::mem::replace(&mut self.purpose, purpose)
    }

    /// The same, started under the count of flushes `seen`.
    #[must_use]
    pub fn seeing(mut self, seen: Option<tadoru_core::Seen>) -> Self {
        self.seen = seen;
        self
    }

    /// The count of flushes this resolution started under.
    pub fn seen(&self) -> Option<tadoru_core::Seen> {
        self.seen
    }

    /// Record the SCOPE a server returned to this resolution's client subnet option. Zero where
    /// the reply carried none.
    pub fn note_subnet_scope(&mut self, scope: u8) {
        self.subnet_scope = Some(self.subnet_scope.map_or(scope, |held| held.max(scope)));
    }

    /// Put `held` in place of the widest SCOPE, and answer that one.
    pub(crate) fn replace_subnet_scope(&mut self, held: Option<u8>) -> Option<u8> {
        std::mem::replace(&mut self.subnet_scope, held)
    }

    /// The widest SCOPE a reply to this resolution returned, or `None` where none came back.
    pub const fn subnet_scope(&self) -> Option<u8> {
        self.subnet_scope
    }

    /// Record the time a reply arrived whose records go into the answer, or the time the walk read
    /// them from the cache.
    pub fn note_arrived(&mut self, at: Instant) {
        self.arrived = Some(self.arrived.map_or(at, |held| held.min(at)));
    }

    /// When the earliest reply arrived whose records the answer holds, or `None` where none did.
    pub const fn arrived(&self) -> Option<Instant> {
        self.arrived
    }

    /// Put back the time `arrived` gave before a nested walk. A nested walk asks for the address of
    /// a server or for a set the chase needs, and its records do not go into the answer. Found by
    /// review: the first version kept the time of a nested reply, which is earlier than the answer.
    pub fn restore_arrived(&mut self, held: Option<Instant>) {
        self.arrived = held;
    }

    /// Record the local copy of the root that gave a reply whose records go into the answer, where
    /// a copy gave it. The chain reply of a chain question carries it.
    pub(crate) fn note_copy(&mut self, copy: Option<&Arc<Installed>>) {
        let Some(copy) = copy else {
            return;
        };
        if self
            .copy
            .as_ref()
            .is_none_or(|held| copy.generation() < held.generation())
        {
            self.copy = Some(Arc::clone(copy));
        }
    }

    /// Put `held` in place of the copy that gave records of the answer, and answer that one. A
    /// nested walk asks for the address of a server or for a set the chase needs, and its records
    /// do not go into the answer, so it starts with none and puts back the one before it.
    pub(crate) fn replace_copy(&mut self, held: Option<Arc<Installed>>) -> Option<Arc<Installed>> {
        std::mem::replace(&mut self.copy, held)
    }

    /// Start the same question again from the start, after the walk withdrew the local copy of
    /// the root. The answer of the first walk is dropped, with when it arrived and the copy that
    /// gave it. Each address may receive each question once more, because the first replies were
    /// judged by what the copy proved. The bounds, and what the walk spent of them, stay.
    pub(crate) fn start_again(&mut self) {
        self.arrived = None;
        self.copy = None;
        self.sent.clear();
        self.held = None;
        self.allowances.clear();
    }

    pub fn spent(&self) -> Spent {
        Spent {
            queries: self.budget.spent(),
            ..self.spent
        }
    }

    /// The count of the queries of this resolution, which every exchange of it spends from before
    /// each query leaves. An exchange that reaches the bound stops there, whatever it was in the
    /// middle of.
    pub fn budget(&self) -> &Budget {
        &self.budget
    }

    /// Permission to start one exchange: the bound has a query left.
    ///
    /// The bound is held at each query rather than here. An exchange can send five, and a reserve
    /// of five before it, the first version, refused a server that would have answered with one
    /// query at 60 of 64. Testing after the exchange, the version before that, let it finish four
    /// past the bound. Both found by review.
    pub fn permit(&self) -> Result<(), Bound> {
        self.permits(1)
    }

    /// Permission to have `exchanges` in flight at once, each with a query left. A hedge takes two.
    pub fn permits(&self, exchanges: u32) -> Result<(), Bound> {
        match self.budget.left() >= exchanges {
            true => Ok(()),
            false => Err(Bound::Queries),
        }
    }

    /// Whether `address` was already asked `question` whole in this resolution.
    ///
    /// One first exchange per address and whole question. The exchange can send five at most, and
    /// each is another form of the question rather than the same one again: a stream after a
    /// truncated datagram, the question without an OPT record after a server refused it, and the
    /// steps of the case sequence. What the address may still receive is
    /// [`Self::allowance`], which every exchange to it for the question spends from. A count of
    /// queries tested before an exchange let a second exchange take an address from two to six.
    /// Found by review.
    ///
    /// Not a bound on the resolution, because another address can still answer.
    pub fn asked(&self, address: SocketAddr, question: &Question<'_>) -> bool {
        self.sent.iter().any(|sent| sent.is(address, question))
    }

    /// What `address` may still receive for `question` in this resolution, by transport.
    pub fn allowance(&self, address: SocketAddr, question: &Question<'_>) -> Allowance {
        self.allowances
            .iter()
            .find(|(sent, _)| sent.is(address, question))
            .map_or(Allowance::FULL, |(_, allowance)| *allowance)
    }

    /// Take what one exchange with `address` for the whole `question` sent from the allowance of the
    /// address, and hold the address to the question. The budget counted the queries as they left.
    pub fn charge(&mut self, address: SocketAddr, question: &Question<'_>, used: Used) {
        self.spend_on(address, question, used);
        if !self.asked(address, question) {
            self.sent.push(Sent::of(address, question));
        }
    }

    /// The same, without holding the address to the question. For a shortened query, and for a
    /// second exchange such as the question again without the client subnet option. The allowance
    /// spends all the same.
    pub fn spend_on(&mut self, address: SocketAddr, question: &Question<'_>, used: Used) {
        match self
            .allowances
            .iter_mut()
            .find(|(sent, _)| sent.is(address, question))
        {
            Some((_, allowance)) => *allowance = allowance.after(used),
            None => self
                .allowances
                .push((Sent::of(address, question), Allowance::FULL.after(used))),
        }
    }

    /// Count `queries` against the bound that no exchange of this walk counted, such as a test's
    /// walk that starts with most of its bound spent.
    pub fn spend(&mut self, queries: u32) {
        self.budget.add(queries);
    }

    /// Charge the aliases a reply led through, which is the count [`crate::step::Reading`] carries.
    /// The reader follows a chain inside one reply, and those aliases spend from the same count as
    /// a restart does.
    pub fn follow(&mut self, aliases: usize) -> Result<(), Bound> {
        let aliases = u32::try_from(aliases).unwrap_or(u32::MAX);
        self.spent.aliases = self.spent.aliases.saturating_add(aliases);
        match self.spent.aliases <= self.limits.aliases {
            true => Ok(()),
            false => Err(Bound::Aliases),
        }
    }

    /// Take this resolution's one fallback to the whole name, where it has not been taken.
    pub fn fall_back(&mut self) -> bool {
        !std::mem::replace(&mut self.fell_back, true)
    }

    /// Charge one reply the rules refused. The reply that reaches the bound ends the resolution.
    pub fn refuse(&mut self) -> Result<(), Bound> {
        self.spent.refused = self.spent.refused.saturating_add(1);
        match self.spent.refused < self.limits.refused {
            true => Ok(()),
            false => Err(Bound::Refused),
        }
    }

    /// Start an address lookup for `server`.
    ///
    /// `Ok(false)` where this resolution is already resolving that name. The lookup is skipped
    /// rather than followed, because following it is a cycle: `ns.example.org` answers for
    /// `example.com`, and `ns.example.com` answers for `example.org`. The set is per resolution, so
    /// depth cannot defeat it.
    ///
    /// Every `Ok(true)` is paired with one [`Walk::end_lookup`].
    pub fn begin_lookup(&mut self, server: &Name<'_>) -> Result<bool, Bound> {
        if self.resolving.iter().any(|name| name == server) {
            return Ok(false);
        }
        if self.spent.lookups >= self.limits.lookups {
            return Err(Bound::Lookups);
        }
        self.spent.lookups += 1;
        self.resolving.push(server.clone().into_owned());
        Ok(true)
    }

    /// Record that a reply said `name` is an alias, in a chain that the reader refused.
    pub(crate) fn note_alias(&mut self, name: &Name<'_>) {
        if !self.aliased(name) {
            self.aliased.push(name.clone().into_owned());
        }
    }

    /// Whether a reply of this resolution said `name` is an alias, in a chain that the reader
    /// refused.
    pub(crate) fn aliased(&self, name: &Name<'_>) -> bool {
        self.aliased.iter().any(|known| known == name)
    }

    /// Whether this resolution is looking up the address of `server` now.
    pub(crate) fn looks_up(&self, server: &Name<'_>) -> bool {
        self.resolving.iter().any(|name| name == server)
    }

    pub fn end_lookup(&mut self, server: &Name<'_>) {
        if let Some(index) = self.resolving.iter().rposition(|name| name == server) {
            self.resolving.remove(index);
        }
    }
}

/// One question sent to one address: the name, the type and the class, which is the query RFC 9520
/// section 3.1 counts.
#[derive(Debug)]
struct Sent {
    address: SocketAddr,
    name: Name<'static>,
    qtype: RecordType,
    qclass: Class,
}

impl Sent {
    fn of(address: SocketAddr, question: &Question<'_>) -> Self {
        Self {
            address,
            name: question.name.clone().into_owned(),
            qtype: question.qtype,
            qclass: question.qclass,
        }
    }

    fn is(&self, address: SocketAddr, question: &Question<'_>) -> bool {
        self.address == address
            && self.name == question.name
            && self.qtype == question.qtype
            && self.qclass == question.qclass
    }
}

/// The records collected across alias restarts, for one question.
///
/// Not in [`Walk`]. A nested lookup has a collection of its own, so its aliases never reach the
/// client's answer.
#[derive(Debug, Default)]
pub(crate) struct Collected {
    records: Vec<Record<'static>>,
    /// The proofs of the aliases that a wildcard made, from each step.
    hops: Option<Box<HopProofs>>,
}

impl Collected {
    pub(crate) fn extend(&mut self, records: Vec<Record<'static>>) {
        self.records.extend(records);
    }

    /// [`Self::extend`] with a step whose NSEC and NSEC3 sets are `evidence`, and whose sets
    /// `judged` holds where the walk validates.
    pub(crate) fn extend_proved(
        &mut self,
        records: Vec<Record<'static>>,
        evidence: &Evidence,
        judged: &[Judged],
    ) {
        if let Some(proofs) = proofs_from(&records, || evidence.clone(), judged) {
            self.hops.get_or_insert_default().merge(proofs);
        }
        self.records.extend(records);
    }

    /// Whether the chain collected so far already passed through `name`. A restart at such a name
    /// is a loop across zones, which no bound needs to wait for.
    ///
    /// The names passed through are the owners of the CNAME records. A DNAME's owner is not one of
    /// them, because a DNAME does not rewrite its owner. Found by review.
    pub(crate) fn passed(&self, name: &Name<'_>) -> bool {
        self.records
            .iter()
            .any(|record| record.record_type() == RecordType::CNAME && record.name == *name)
    }

    /// The records, for an end of `walk`, which keeps the proofs.
    pub(crate) fn into_records(self, walk: &mut Walk) -> Vec<Record<'static>> {
        walk.hops = self.hops;
        self.records
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::upstream::UpstreamProtocol;
    use std::net::Ipv4Addr;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn address(last: u8) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::new(192, 0, 2, last), 53))
    }

    fn question(text: &str) -> Question<'static> {
        Question {
            name: name(text),
            qtype: RecordType::A,
            qclass: dns_proto::Class::IN,
        }
    }

    /// A permit needs one query left, and two for a hedge. The bound itself holds at each query.
    #[test]
    fn a_permit_needs_a_query_left() {
        let mut walk = Walk::new(Limits {
            queries: 10,
            ..Limits::default()
        });
        walk.spend(8);
        assert_eq!(walk.permits(2), Ok(()), "8 spent, and two left of 10");
        walk.spend(1);
        assert_eq!(walk.permit(), Ok(()), "one left");
        assert_eq!(walk.permits(2), Err(Bound::Queries), "no room for a hedge");
        walk.spend(1);
        assert_eq!(walk.permit(), Err(Bound::Queries));
        assert_eq!(walk.spent().queries, 10);
    }

    /// A walk given an offer shares it with the caller: a loss that the caller saw is the walk's,
    /// and a loss in the walk is the caller's. Its bound of queries stays the bound of its limits.
    /// The control, a walk with no offer given, has one of its own. Break: give `Walk::offering` a
    /// new offer, and the walk reads the setting.
    #[test]
    fn a_walk_given_an_offer_shares_it() {
        let offer = Offer::default();
        let walk = Walk::new(Limits {
            queries: 10,
            ..Limits::default()
        })
        .offering(&offer);
        assert!(offer.lost(4096));
        assert_eq!(walk.budget().offer().size_for(4096), 1232);
        assert_eq!(walk.budget().left(), 10);
        let other = Offer::default();
        let given = Walk::new(Limits::default()).offering(&other);
        assert!(given.budget().offer().lost(4096));
        assert!(other.smaller());
        let alone = Walk::new(Limits::default());
        assert_eq!(alone.budget().offer().size_for(4096), 4096);
    }

    /// One address is asked one question once, and another address is still asked. Another
    /// question to the same address is not held to the first.
    #[test]
    fn an_address_is_asked_one_question_once() {
        let mut walk = Walk::new(Limits::default());
        let (asked, other) = (question("www.example.com"), question("ns.example.net"));
        assert!(!walk.asked(address(1), &asked));
        walk.charge(address(1), &asked, Used::default());
        assert!(walk.asked(address(1), &asked));
        assert!(!walk.asked(address(2), &asked));
        assert!(!walk.asked(address(1), &other));
    }

    /// A shortened query and a whole one with the same name, type and class to one address are one
    /// query to RFC 9520 section 3.1, so they spend one allowance. The shortened one does not stop
    /// the walk from asking the question whole. Another class is another query.
    #[test]
    fn a_shortened_query_spends_the_allowance_of_the_whole_one() {
        let mut walk = Walk::new(Limits::default());
        let asked = question("example.com");
        let udp = UpstreamProtocol::Udp;
        let two = Used::one(udp).and(Used::one(udp));
        walk.spend_on(address(1), &asked, two);
        assert!(
            !walk.asked(address(1), &asked),
            "the shortened query held the address"
        );
        assert_eq!(walk.allowance(address(1), &asked).left(udp), 1);
        walk.charge(address(1), &asked, Used::one(udp));
        assert!(walk.asked(address(1), &asked));
        assert_eq!(walk.allowance(address(1), &asked).left(udp), 0);
        assert_eq!(
            walk.allowance(address(2), &asked).left(udp),
            3,
            "another address"
        );
        let chaos = Question {
            qclass: dns_proto::Class::CH,
            ..asked.clone()
        };
        assert_eq!(
            walk.allowance(address(1), &chaos).left(udp),
            3,
            "another class"
        );
        assert!(!walk.asked(address(1), &chaos));
    }

    /// The answer's time is the earliest reply it holds, in whatever order the replies are noted.
    #[test]
    fn the_earliest_reply_is_the_time_of_the_answer() {
        let mut walk = Walk::new(Limits::default());
        assert_eq!(walk.arrived(), None);
        let first = Instant::now();
        let later = first + std::time::Duration::from_secs(2);
        walk.note_arrived(later);
        walk.note_arrived(first);
        walk.note_arrived(later);
        assert_eq!(walk.arrived(), Some(first));
    }

    /// The copy of the answer is the earliest generation noted, a reply of a server notes none,
    /// and a nested walk starts with none and gives back the one before it. Breaks: keep the last
    /// generation noted. Let a reply of a server clear it.
    #[test]
    fn the_copy_of_the_answer_is_the_earliest_noted() {
        use crate::local_root::{CopyGeneration, test_copy};
        let generation = |copy: Option<Arc<Installed>>| copy.map(|copy| copy.generation());
        let (four, three, five, nine) = (
            test_copy(CopyGeneration::new(4)),
            test_copy(CopyGeneration::new(3)),
            test_copy(CopyGeneration::new(5)),
            test_copy(CopyGeneration::new(9)),
        );
        let mut walk = Walk::new(Limits::default());
        walk.note_copy(None);
        assert!(walk.replace_copy(None).is_none());
        walk.note_copy(Some(&four));
        walk.note_copy(Some(&three));
        walk.note_copy(None);
        walk.note_copy(Some(&five));
        let held = walk.replace_copy(None);
        assert!(held.as_ref().is_some_and(|held| Arc::ptr_eq(held, &three)));
        walk.note_copy(Some(&nine));
        assert_eq!(
            generation(walk.replace_copy(held)),
            Some(CopyGeneration::new(9))
        );
        assert_eq!(
            generation(walk.replace_copy(None)),
            Some(CopyGeneration::new(3))
        );
    }

    #[test]
    fn the_alias_bound_counts_every_alias_followed() {
        let mut walk = Walk::new(Limits::default());
        assert_eq!(walk.follow(10), Ok(()));
        assert_eq!(
            walk.follow(2),
            Ok(()),
            "twelve is the bound, and it is allowed"
        );
        assert_eq!(walk.follow(1), Err(Bound::Aliases));
    }

    #[test]
    fn the_refused_reply_that_reaches_the_bound_ends_the_walk() {
        let mut walk = Walk::new(Limits {
            refused: 2,
            ..Limits::default()
        });
        assert_eq!(walk.refuse(), Ok(()));
        assert_eq!(walk.refuse(), Err(Bound::Refused));
    }

    /// A name already being resolved is skipped rather than resolved again, and it is free to
    /// resolve once its lookup ends.
    #[test]
    fn a_name_being_resolved_is_not_resolved_again() {
        let mut walk = Walk::new(Limits::default());
        assert_eq!(walk.begin_lookup(&name("ns.example.org")), Ok(true));
        assert_eq!(walk.begin_lookup(&name("ns.example.org")), Ok(false));
        walk.end_lookup(&name("ns.example.org"));
        assert_eq!(walk.begin_lookup(&name("ns.example.org")), Ok(true));
        assert_eq!(walk.spent().lookups, 2, "the skipped one cost nothing");
    }

    #[test]
    fn the_lookup_bound_stops_the_ninth_lookup() {
        let mut walk = Walk::new(Limits::default());
        for index in 0..8 {
            let server = name(&format!("ns{index}.example.org"));
            assert_eq!(walk.begin_lookup(&server), Ok(true));
            walk.end_lookup(&server);
        }
        assert_eq!(
            walk.begin_lookup(&name("ns8.example.org")),
            Err(Bound::Lookups)
        );
    }
}

/// The wall clock, as [`Walk::wall`] reads it.
#[cfg(not(test))]
fn read_wall() -> SystemTime {
    SystemTime::now()
}

/// The wall clock in a test build: the source that a test set on this thread, or the wall clock.
#[cfg(test)]
fn read_wall() -> SystemTime {
    wall_source::read()
}

/// The source of the wall clock of the walks on one thread of a test, which a test sets to count
/// its reads.
#[cfg(test)]
pub(crate) mod wall_source {
    use std::cell::RefCell;
    use std::time::SystemTime;

    thread_local! {
        static SOURCE: RefCell<Option<Box<dyn FnMut() -> SystemTime>>> = const { RefCell::new(None) };
    }

    /// Read the wall clock from `source` on this thread, until the value that this gives goes.
    pub(crate) fn set(source: impl FnMut() -> SystemTime + 'static) -> Set {
        SOURCE.with(|held| *held.borrow_mut() = Some(Box::new(source)));
        Set
    }

    /// The source of [`set`], which ends where this goes.
    pub(crate) struct Set;

    impl Drop for Set {
        fn drop(&mut self) {
            SOURCE.with(|held| *held.borrow_mut() = None);
        }
    }

    pub(super) fn read() -> SystemTime {
        SOURCE.with(|held| match held.borrow_mut().as_mut() {
            Some(source) => source(),
            None => SystemTime::now(),
        })
    }
}
