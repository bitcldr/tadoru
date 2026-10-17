//! What one resolution has spent, and what it is in the middle of.
//!
//! A walk from the root sends many queries, and a nested lookup for a name server's address sends
//! more. RFC 9520 section 3 requires a bound on all of them together. So one [`Walk`] belongs to one
//! question from a client, and every nested lookup borrows it rather than making its own. A chain of
//! lookups then spends from one budget and cannot multiply the work.
//!
//! See `docs/05-recursive-resolver/01-iterative-resolution.md`.

use std::net::SocketAddr;
use std::time::Instant;

use dns_proto::{Name, Question, Record, RecordType};

use crate::client::Exchange;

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
    /// The chain questions one chase may ask (`07-dnssec-validation/01-chain-of-trust.md`).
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
    limits: Limits,
    spent: Spent,
    /// Names whose addresses this resolution is already resolving, so a cycle between two zones
    /// ends. A handful at most, because the lookup count bounds how many start, so a scan beats a
    /// hash.
    resolving: Vec<Name<'static>>,
    /// Whether this resolution sent a whole name after a shortened one failed. One at most, so a
    /// zone that denies every shortened name costs one whole name on the wire rather than one per
    /// step (`03-qname-minimization.md`).
    fell_back: bool,
    /// Which address was asked which question, which bounds what one server receives for one
    /// question (RFC 9520 section 3.1). Keyed by the question as well as the address, because a
    /// walk asks one server many questions: its own, and the lookups of the servers it names. A
    /// count by address alone made three unrelated questions to one root address refuse a fourth.
    /// Found by review.
    sent: Vec<Sent>,
    /// The widest SCOPE a server returned to an EDNS Client Subnet option of this resolution, or
    /// `None` where no reply to one came back. The widest, so an answer built from several
    /// replies is held to the most specific network any of them named
    /// (`05-recursive-resolver/08-ecs.md`).
    subnet_scope: Option<u8>,
    /// When the earliest reply arrived whose records the answer holds, or `None` where none did.
    /// A time to live counts from the time a reply arrived (RFC 1035 section 3.2.1). The answer
    /// joins records from several replies, so the earliest one holds for all of them.
    arrived: Option<Instant>,
    /// The count of flushes this resolution started under, where the walk is given the count
    /// (`06-advanced-cache/04-cache-api.md`). A write the walk makes after the count moved is
    /// dropped.
    seen: Option<tadoru_core::Seen>,
    /// The names that a reply of this resolution said are aliases, in a chain that the reader
    /// refused. The lookup of the address of a server reads it, because a server named by an alias
    /// is not used (RFC 2181 section 10.3). Each is a name that went out, so the bound on queries
    /// bounds the list.
    aliased: Vec<Name<'static>>,
}

impl Walk {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            spent: Spent::default(),
            resolving: Vec::new(),
            fell_back: false,
            sent: Vec::new(),
            subnet_scope: None,
            arrived: None,
            seen: None,
            aliased: Vec::new(),
        }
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

    pub const fn spent(&self) -> Spent {
        self.spent
    }

    /// Permission to send one exchange, taken before it is sent.
    ///
    /// The whole of what an exchange can charge is reserved, rather than the bound tested after the
    /// fact. One exchange charges up to [`Exchange::MOST_QUERIES`], so a walk that tested afterwards
    /// finishes three past its bound. The walk stops with a query or two unspent instead. Review
    /// found the overshoot.
    pub fn permit(&self) -> Result<(), Bound> {
        self.permits(1)
    }

    /// Permission to have `exchanges` in flight at once, taken before the first is sent. A hedge
    /// takes two, so the second send cannot pass the bound the first left room for.
    pub fn permits(&self, exchanges: u32) -> Result<(), Bound> {
        let reserved = Exchange::MOST_QUERIES.saturating_mul(exchanges);
        match self.spent.queries.saturating_add(reserved) <= self.limits.queries {
            true => Ok(()),
            false => Err(Bound::Queries),
        }
    }

    /// Whether `address` was already asked `question` in this resolution.
    ///
    /// One exchange per address and question, which is what RFC 9520 section 3.1 bounds. The
    /// exchange sends four at most, and each is another form of the question rather than the same
    /// one again: a stream after a truncated datagram, and the question without an OPT record after
    /// a server refused it. A count of queries tested before an exchange let a second exchange take
    /// an address from two to six. Found by review.
    ///
    /// Not a bound on the resolution, because another address can still answer.
    pub fn asked(&self, address: SocketAddr, question: &Question<'_>) -> bool {
        self.sent.iter().any(|sent| sent.is(address, question))
    }

    /// Charge what one exchange with `address` for `question` cost.
    pub fn charge(&mut self, address: SocketAddr, question: &Question<'_>, queries: u32) {
        self.spent.queries = self.spent.queries.saturating_add(queries);
        if !self.asked(address, question) {
            self.sent.push(Sent {
                address,
                name: question.name.clone().into_owned(),
                qtype: question.qtype,
            });
        }
    }

    /// Charge queries against the budget without holding the address to the question.
    ///
    /// For priming, which asks the hints and a root server on the caller's behalf. Marking those
    /// questions asked would stop the walk from asking the same address the same question for the
    /// client, such as the address of a root server's own name. Found by review.
    pub fn spend(&mut self, queries: u32) {
        self.spent.queries = self.spent.queries.saturating_add(queries);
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

/// One question sent to one address.
#[derive(Debug)]
struct Sent {
    address: SocketAddr,
    name: Name<'static>,
    qtype: RecordType,
}

impl Sent {
    fn is(&self, address: SocketAddr, question: &Question<'_>) -> bool {
        self.address == address && self.name == question.name && self.qtype == question.qtype
    }
}

/// The records collected across alias restarts, for one question.
///
/// Not in [`Walk`]. A nested lookup has a collection of its own, so its aliases never reach the
/// client's answer.
#[derive(Debug, Default)]
pub(crate) struct Collected(Vec<Record<'static>>);

impl Collected {
    pub(crate) fn extend(&mut self, records: Vec<Record<'static>>) {
        self.0.extend(records);
    }

    /// Whether the chain collected so far already passed through `name`. A restart at such a name
    /// is a loop across zones, which no bound needs to wait for.
    ///
    /// The names passed through are the owners of the CNAME records. A DNAME's owner is not one of
    /// them, because a DNAME does not rewrite its owner. Found by review.
    pub(crate) fn passed(&self, name: &Name<'_>) -> bool {
        self.0
            .iter()
            .any(|record| record.record_type() == RecordType::CNAME && record.name == *name)
    }

    pub(crate) fn into_records(self) -> Vec<Record<'static>> {
        self.0
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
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

    /// The reserve is the most one exchange can charge, so the walk never passes its bound.
    #[test]
    fn a_permit_reserves_what_one_exchange_can_charge() {
        let mut walk = Walk::new(Limits {
            queries: 8,
            ..Limits::default()
        });
        let asked = question("www.example.com");
        assert_eq!(walk.permit(), Ok(()));
        walk.charge(address(1), &asked, 4);
        assert_eq!(walk.permit(), Ok(()), "4 spent, and 4 more fit in 8");
        walk.charge(address(2), &asked, 1);
        assert_eq!(
            walk.permit(),
            Err(Bound::Queries),
            "5 spent, and 4 more pass 8"
        );
    }

    /// One address is asked one question once, and another address is still asked. Another
    /// question to the same address is not held to the first.
    #[test]
    fn an_address_is_asked_one_question_once() {
        let mut walk = Walk::new(Limits::default());
        let (asked, other) = (question("www.example.com"), question("ns.example.net"));
        assert!(!walk.asked(address(1), &asked));
        walk.charge(address(1), &asked, 4);
        assert!(walk.asked(address(1), &asked));
        assert!(!walk.asked(address(2), &asked));
        assert!(!walk.asked(address(1), &other));
        assert_eq!(
            walk.spent().queries,
            4,
            "the charge is what the exchange sent"
        );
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
