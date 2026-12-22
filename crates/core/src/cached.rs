//! What a flush of the cache asks for and removes, and what a browse of it reads, as plain data.
//!
//! Here because two crates that do not depend on each other both need it. The query path does the
//! work, and the API answers with it. No tokio and no serde, which this crate has neither of.

mod held;

pub use held::{
    Found, Held, HeldCounts, HeldName, HeldState, HeldType, Search, SearchText, Trouble,
};

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::ops::Bound;
use std::sync::atomic::{AtomicU64, Ordering};

use dns_proto::{IpNet, Name, Record, RecordType, Ttl};

use crate::value::Validation;

/// What a flush removes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Flush {
    /// The entries at one name, and what answers it from above: a denial of a name above it, a
    /// DNAME above it, and the closest cut above it.
    Name(Name<'static>),
    /// One name and every name below it, and what answers it from above.
    Below(Name<'static>),
    /// Everything, the root's cut too.
    All,
}

/// How much a flush removed, per store.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flushed {
    /// Names of the answer cache, of every generation.
    pub answers: usize,
    /// Tailored answers, each for one network.
    pub tailored: usize,
    /// Zone cuts of the delegation store.
    pub delegations: usize,
    /// Links of the chains of trust, in every store.
    pub links: usize,
    /// Zones of the span store, each the spans of one zone on one route.
    pub spans: usize,
}

/// How many flushes of a store or of the server ran, so a resolution that started before one
/// stores nothing after it. The server keeps one, and each
/// chain store of `resolver` keeps one of its own.
///
/// A flush does not stop a resolution in flight, and that resolution can bring back what the flush
/// removed. A walk that read the old cut of a domain before the flush asks the old provider, and
/// its answer arrives after. So each resolution takes a [`Seen`] at its start, and each write it
/// makes is dropped where the count moved since.
///
/// A flush runs from [`Flushes::begin`] to the drop of what it returns, and moves the count at both
/// ends. The first move comes before it removes anything, so a write the test lets through lands
/// before the removal and goes with it. The second comes after, so a resolution that read the count
/// while the removal ran is dropped too. A resolution that starts after the flush reads only what
/// the flush left.
///
/// A count read while a flush runs holds nothing. A resolution that starts then can
/// read a store that the flush has not reached yet, such as a cut of the walk, and write into one
/// that the flush already passed, such as a chain store, before the second move. That write would
/// outlive the flush. So a flush also marks itself running, and a read that sees a mark holds
/// nothing. The count of the flushes that run tells such a read, where the count itself cannot: two
/// flushes at once leave it even. Each chain store of `resolver` counts its flushes with one too.
///
/// The two looks of a read are two loads, not one snapshot. A read that saw the count of a flush
/// that runs sees its mark at the later look, or that flush ended in between, and its end moved the
/// count past what the read saw, which [`Flushes::since`] refuses. The test of every order of the
/// steps proves this under the `SeqCst` of every load and store here, and under no weaker order.
///
/// Most stores make the test before the write takes their lock. A flush that moves the count and
/// then passes that store in the moment between the two lets one answer through. The window is one
/// lock acquisition, and a second flush removes what it let through. The chain store of `resolver`
/// makes it under the lock of its write, so no flush lets a link through that way.
#[derive(Debug, Default)]
pub struct Flushes {
    /// How many flushes began or ended.
    count: AtomicU64,
    /// How many flushes run now.
    running: AtomicU64,
}

/// The count of [`Flushes`] one resolution started under, and whether a flush ran as it was read.
/// Two are equal where they read one count in one state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    at: u64,
    during: bool,
}

/// One flush of a store or of the server, from [`Flushes::begin`] to its drop. The drop moves the
/// count again and ends the mark, so a removal that unwinds still ends the flush, and the store or
/// the server does not stay flushing for good.
#[derive(Debug)]
#[must_use = "the flush ends where this drops"]
pub struct Running<'a>(&'a Flushes);

/// One step of the counts of a flush. The orders below are the whole protocol, and the test of
/// every order runs them step by step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// A flush marks itself running.
    Mark,
    /// A flush moves the count.
    Move,
    /// A flush ends its mark.
    Unmark,
}

/// One step of the read of a [`Seen`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Look {
    Count,
    Running,
}

impl Flushes {
    /// The start of a flush: the mark comes before the move. A read whose look at the count comes
    /// after the move looks at the mark after it too, and sees it, unless the flush ended between
    /// the two looks; then the end moved the count again, and `since` refuses the read.
    const START: &[Part] = &[Part::Mark, Part::Move];

    /// The end of a flush: the move comes before the end of the mark. A read that sees no mark at
    /// its later look, after this end, either looked at the count after this move, or saw a count
    /// that this move left behind, which `since` refuses.
    const END: &[Part] = &[Part::Move, Part::Unmark];

    /// The read: the count, then whether a flush runs, in the opposite order of the start.
    const READ: [Look; 2] = [Look::Count, Look::Running];

    /// The count now, for a read that starts.
    ///
    /// It runs the looks of `READ` and nothing else, in their order. The test of every order
    /// drives the same looks, so a read made another way is not the read that the test proves.
    pub fn seen(&self) -> Seen {
        let mut seen = Seen {
            at: 0,
            during: false,
        };
        for look in Self::READ {
            self.look(look, &mut seen);
        }
        seen
    }

    /// Begin a flush, before it removes anything. It ends where the value drops, after the last
    /// removal.
    ///
    /// It runs the parts of `START` and nothing else, as the drop runs those of `END`, for the
    /// reason that [`Flushes::seen`] gives.
    pub fn begin(&self) -> Running<'_> {
        for part in Self::START {
            self.step(*part);
        }
        Running(self)
    }

    /// Whether a flush ran since `seen`, or ran while it was read, so a write of that resolution is
    /// dropped.
    pub fn since(&self, seen: Seen) -> bool {
        seen.during || self.count.load(Ordering::SeqCst) != seen.at
    }

    fn step(&self, part: Part) {
        match part {
            Part::Mark => self.running.fetch_add(1, Ordering::SeqCst),
            Part::Move => self.count.fetch_add(1, Ordering::SeqCst),
            Part::Unmark => self.running.fetch_sub(1, Ordering::SeqCst),
        };
    }

    fn look(&self, look: Look, seen: &mut Seen) {
        match look {
            Look::Count => seen.at = self.count.load(Ordering::SeqCst),
            Look::Running => seen.during = self.running.load(Ordering::SeqCst) != 0,
        }
    }
}

/// It runs the parts of `Flushes::END` and nothing else, in their order, as the test of every
/// order drives them.
impl Drop for Running<'_> {
    fn drop(&mut self) {
        for part in Flushes::END {
            self.0.step(*part);
        }
    }
}

/// One label, in lowercase, so labels that differ in case alone are one label. The order is the
/// canonical order of RFC 4034 section 6.1, which for one label is the order of its bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Label(Vec<u8>);

impl Label {
    /// The label, where it is 1 to 63 bytes long (RFC 1035 section 2.3.4).
    pub fn new(bytes: &[u8]) -> Option<Self> {
        (1..=63)
            .contains(&bytes.len())
            .then(|| Self(bytes.to_ascii_lowercase()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The master file form of the label, escaped as a name is (RFC 1035 section 5.1).
impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Name::fmt_label(f, &self.0)
    }
}

/// What a value of one type at a name says: the `kind` of an entry in a browse, with what each
/// kind carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// Records, each with the time to live that is left.
    Records(Vec<Record<'static>>),
    /// The name holds nothing of this type (RFC 2308 section 2.2). The SOA says where the time to
    /// live came from, and carries what is left. `None` for a bare denial, which came with no SOA.
    NoRecords { soa: Option<Record<'static>> },
    /// Asking did not work (RFC 9520 section 3.2).
    Failed,
    /// The name does not exist, as the part of the entry holds it, for a question of this type
    /// alone (RFC 2308 section 2.1): the part that this type is routed to is not the part of the
    /// name, as for DS at the apex of a stub. The SOA carries what is left, and is `None` for a
    /// bare denial. The denial of the part of the name is `does_not_exist`, apart from this.
    NoName { soa: Option<Record<'static>> },
}

/// One value the answer cache holds at a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub rtype: RecordType,
    pub kind: Kind,
    /// What is left, which is what a client is told. For a stale value, the stale answer time to
    /// live, which is what a client is told of one.
    pub ttl: Ttl,
    /// Past its time to live, and kept for serve-stale.
    pub stale: bool,
    pub validation: Validation,
    /// The apex of the stub whose part of the cache holds this entry, and `None` for the shared
    /// part. A query of this type for the name reads that part: at the apex of a stub, a DS
    /// question goes to the route above it.
    pub stub: Option<Name<'static>>,
    /// The suffix of the `[[forward]]` whose part of the cache holds this entry, and
    /// `None` for every other part.
    pub forward: Option<Name<'static>>,
}

/// The denial of a whole name (RFC 2308 section 2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameDenied {
    /// The SOA of the denial, with the time to live that is left, and `None` for a bare denial.
    pub soa: Option<Record<'static>>,
    pub ttl: Ttl,
    pub stale: bool,
    pub validation: Validation,
}

/// How much the answer cache holds, whole.
///
/// The names count each owner once, over the shared part and the part of each stub and of each
/// forward at its trust epoch, as the browse lists them. The bytes count the whole
/// cache, because the memory bound holds the whole cache, and each shard measures its tables
/// rather than tracking them per part.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AnswerTotals {
    /// Owner names that the shared part of the current generation, or the part of a stub or of a
    /// forward at its trust epoch, holds, each once.
    pub names: usize,
    /// Owner names that another part holds, each once: an older generation, or an older trust
    /// epoch of a stub or a forward. No query reaches them, and they stay until eviction or their
    /// time to live removes them.
    pub older: usize,
    /// The bytes the whole cache accounts for, the parts of the stubs and the forwards included.
    pub bytes: usize,
}

/// What the answer cache holds at one name of the current generation, and below it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answers {
    /// One per type, in the order of the type number.
    pub entries: Vec<Entry>,
    pub does_not_exist: Option<NameDenied>,
    /// The closest name above that holds a live denial of the whole name, which answers this name
    /// too (RFC 8020).
    pub denied_by: Option<Name<'static>>,
    pub totals: AnswerTotals,
}

/// The names below a browsed name, by the label directly below it. Each store adds the names it
/// holds, and a name two stores hold counts once, so the three stores fill one count.
#[derive(Debug, Default)]
pub struct BelowNames {
    labels: BTreeMap<Label, HashSet<Name<'static>>>,
}

impl BelowNames {
    pub fn new() -> Self {
        Self::default()
    }

    /// Count `name` under the label directly below `browsed`, where it is strictly below it.
    pub fn add(&mut self, browsed: &Name<'_>, name: &Name<'_>) {
        if name == browsed || !name.is_subdomain_of(browsed) {
            return;
        }
        let label = name
            .label_count()
            .checked_sub(browsed.label_count() + 1)
            .and_then(|at| name.labels().nth(at))
            .and_then(Label::new);
        let Some(label) = label else {
            return;
        };
        let names = self.labels.entry(label).or_default();
        if !names.contains(name) {
            names.insert(name.clone().into_owned());
        }
    }

    /// How many names are counted under `label`.
    pub fn names_under(&self, label: &Label) -> usize {
        self.labels.get(label).map_or(0, HashSet::len)
    }

    /// How many labels are directly below the browsed name.
    pub fn labels(&self) -> usize {
        self.labels.len()
    }

    /// Every name counted, each once.
    pub fn names(&self) -> impl Iterator<Item = &Name<'static>> {
        self.labels.values().flatten()
    }

    /// One page of the labels, and the `after` of the next page where another label follows this
    /// one. A page in the order [`Order::MostNames`] has no next page.
    pub fn page(&self, page: &Page) -> (Vec<Below>, Option<Label>) {
        if page.order == Order::MostNames {
            return (self.most_names(page.limit), None);
        }
        let after = match &page.after {
            Some(after) => Bound::Excluded(after),
            None => Bound::Unbounded,
        };
        let mut listed = self.labels.range((after, Bound::Unbounded));
        let below: Vec<Below> = listed
            .by_ref()
            .take(page.limit)
            .map(|(label, names)| Below {
                label: label.clone(),
                names: names.len(),
                held: Held::default(),
            })
            .collect();
        let more = match listed.next() {
            Some(_) => below.last().map(|last| last.label.clone()),
            None => None,
        };
        (below, more)
    }

    /// The `limit` labels with the most names, and labels with as many names in canonical order.
    fn most_names(&self, limit: usize) -> Vec<Below> {
        let mut ranked: Vec<(&Label, usize)> = self
            .labels
            .iter()
            .map(|(label, names)| (label, names.len()))
            .collect();
        // The map gives the labels in canonical order, and the sort is stable.
        ranked.sort_by_key(|(_, names)| std::cmp::Reverse(*names));
        ranked
            .into_iter()
            .take(limit)
            .map(|(label, names)| Below {
                label: label.clone(),
                names,
                held: Held::default(),
            })
            .collect()
    }
}

/// One answer stored for one network (RFC 7871 section 7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailoredAnswer {
    pub rtype: RecordType,
    /// The network the answer is stored under. `None` where `store_clients` is off, because a
    /// network stored for a client subnet comes from a client's address.
    pub network: Option<IpNet>,
    /// What is left of the shortest time to live among the records.
    pub ttl: Ttl,
    /// The records, each with the time to live that is left.
    pub records: Vec<Record<'static>>,
}

/// How much the store of tailored answers holds, whole.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TailoredTotals {
    pub answers: usize,
    /// The bytes the store holds against its own bound: the records and the names. Not the tables
    /// that hold them, which the bound does not count.
    pub bytes: usize,
}

/// The servers of one zone cut, as the delegation store of the recursive mode holds them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cut {
    /// What is left of the NS set's time to live. Zero where it died, which a cut outlives.
    pub ttl: Ttl,
    /// Whether every server of the zone is known to fail now (RFC 9520 section 3.2).
    pub failing: bool,
    pub servers: Vec<CutServer>,
}

/// One server of a cut, and the addresses the store holds for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CutServer {
    pub name: Name<'static>,
    pub addresses: Vec<IpAddr>,
}

/// How much the delegation stores hold, whole: the store of the walk from the root and that of the
/// walk of each stub.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CutTotals {
    /// The names of the cuts, each once, though several stores hold it.
    pub cuts: usize,
    pub bytes: usize,
}

/// The order in which a browse lists the labels below a name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Order {
    /// The canonical order of RFC 4034 section 6.1.
    #[default]
    Name,
    /// The label with the most names at or below it first. A browse in this order has one page: the
    /// counts move between two browses, so no label says where the next page starts.
    MostNames,
}

/// Which labels below a name one browse lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    limit: usize,
    after: Option<Label>,
    order: Order,
}

impl Page {
    /// The most labels one page lists.
    pub const MOST: usize = 1000;
    /// The labels one page lists where the caller does not say.
    pub const DEFAULT: usize = 100;

    /// A page of `limit` labels after `after`, or `None` where `limit` is outside 1 to
    /// [`Page::MOST`].
    pub fn new(limit: usize, after: Option<Label>) -> Option<Self> {
        (1..=Self::MOST).contains(&limit).then_some(Self {
            limit,
            after,
            order: Order::Name,
        })
    }

    /// The same page in `order`.
    pub fn ordered(self, order: Order) -> Self {
        Self { order, ..self }
    }

    /// The most labels listed.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// The label the page starts after.
    pub fn after(&self) -> Option<&Label> {
        self.after.as_ref()
    }
}

/// One label below a browsed name, and how many names at or below it hold something.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Below {
    pub label: Label,
    pub names: usize,
    /// What the answer cache holds at the name of the label itself.
    pub held: Held,
}

/// How much the span store holds, whole.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpanTotals {
    /// Zones of the current generation, each the spans of one zone on one route, and for the walk
    /// of a stub or a validating forward at its trust epoch.
    pub zones: usize,
    /// Zones of an older generation, or of an older trust epoch of a stub or a forward. No lookup
    /// reaches them, and they stay until the bound of the store removes them.
    pub older: usize,
    /// The bytes that the zones of both kinds account for.
    pub bytes: usize,
}

/// How much each store holds, whole.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Totals {
    pub answers: AnswerTotals,
    /// How many names of the answer cache have a type that failed, and how many hold something
    /// stale.
    pub states: HeldCounts,
    pub tailored: TailoredTotals,
    pub delegations: CutTotals,
    pub spans: SpanTotals,
}

/// What the three stores hold at one name, and which labels below it hold something.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Survey {
    pub name: Name<'static>,
    /// The apex of the stub whose part of the cache the name is read in, where a stub routes the
    /// name, and `None` for the shared part.
    pub stub: Option<Name<'static>>,
    /// The suffix of the `[[forward]]` whose part of the cache the name is read in,
    /// where one routes the name, and `None` for every other part.
    pub forward: Option<Name<'static>>,
    pub entries: Vec<Entry>,
    pub does_not_exist: Option<NameDenied>,
    pub denied_by: Option<Name<'static>>,
    pub tailored: Vec<TailoredAnswer>,
    /// The cut at this exact name, from the store of the walk of its route: the walk of its stub,
    /// or the walk from the root. `None` where neither holds one, as in the forwarding mode outside
    /// every stub.
    pub delegation: Option<Cut>,
    /// The labels of this page, in the order the page asks for. Empty where `names_hidden` is set.
    pub below: Vec<Below>,
    /// How many labels are directly below the name, on this page or not. Zero where `names_hidden`
    /// is set.
    pub labels: usize,
    /// The `after` of the next page, or `None` for the last page.
    pub more: Option<Label>,
    /// Whether `store_names` is off, so the browse names no name the caller did not send.
    pub names_hidden: bool,
    pub totals: Totals,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A label keeps no case, sorts by its bytes, and is 1 to 63 bytes long.
    #[test]
    fn a_label_is_lowercase_and_sorts_by_its_bytes() {
        assert_eq!(Label::new(b"WWW"), Label::new(b"www"));
        assert!(Label::new(b"a").unwrap() < Label::new(b"aa").unwrap());
        assert!(Label::new(b"aa").unwrap() < Label::new(b"b").unwrap());
        assert!(Label::new(b"").is_none());
        assert!(Label::new(&[b'a'; 64]).is_none());
        assert_eq!(Label::new(b"a;b").unwrap().to_string(), r"a\;b");
    }

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    /// A name counts once under the label directly below the browsed name, however many stores
    /// add it, and the browsed name itself and a name beside it do not count.
    #[test]
    fn a_name_counts_once_under_its_label() {
        let browsed = name("example");
        let mut below = BelowNames::new();
        for text in [
            "a.example",
            "A.example",
            "b.x.example",
            "c.x.example",
            "example",
            "other",
        ] {
            below.add(&browsed, &name(text));
        }
        let x = Label::new(b"x").unwrap();
        assert_eq!(below.names_under(&Label::new(b"a").unwrap()), 1);
        assert_eq!(below.names_under(&x), 2);
        let (page, more) = below.page(&Page::new(Page::MOST, None).unwrap());
        assert_eq!(page.len(), 2);
        assert!(more.is_none());
    }

    /// Pages join up: two labels a page over three give two and a `more`, then the third and no
    /// `more`.
    #[test]
    fn pages_join_up() {
        let browsed = name("example");
        let mut below = BelowNames::new();
        for text in ["c.example", "a.example", "b.example"] {
            below.add(&browsed, &name(text));
        }
        let (first, more) = below.page(&Page::new(2, None).unwrap());
        let labels: Vec<String> = first.iter().map(|below| below.label.to_string()).collect();
        assert_eq!(labels, ["a", "b"]);
        let (second, last) = below.page(&Page::new(2, more).unwrap());
        let labels: Vec<String> = second.iter().map(|below| below.label.to_string()).collect();
        assert_eq!(labels, ["c"]);
        assert!(last.is_none());
    }

    /// A seen count holds until a flush begins, and stays moved.
    #[test]
    fn a_flush_moves_what_a_resolution_saw() {
        let flushes = Flushes::default();
        let seen = flushes.seen();
        assert!(!flushes.since(seen));
        let running = flushes.begin();
        assert!(flushes.since(seen), "moved at the begin");
        drop(running);
        assert!(flushes.since(seen));
        assert!(!flushes.since(flushes.seen()));
    }

    /// A count read between the two moves of a flush does not hold, before the second move too, so
    /// a write that rests on it is dropped while the flush runs. One read after the flush holds.
    #[test]
    fn a_read_during_a_flush_does_not_hold() {
        let flushes = Flushes::default();
        let running = flushes.begin();
        let during = flushes.seen();
        assert!(flushes.since(during), "before the second move");
        drop(running);
        assert!(flushes.since(during), "after the flush");
        assert!(!flushes.since(flushes.seen()));
    }

    /// Two flushes at once: a read after the first ends and before the second ends does not hold,
    /// though the count is even then, and a read after both holds.
    #[test]
    fn a_read_while_two_flushes_run_does_not_hold() {
        let flushes = Flushes::default();
        let first = flushes.begin();
        let second = flushes.begin();
        drop(first);
        let between = flushes.seen();
        assert!(flushes.since(between));
        drop(second);
        assert!(flushes.since(between));
        assert!(!flushes.since(flushes.seen()));
    }

    /// A removal that unwinds still ends its flush, so the server does not stay flushing.
    #[test]
    fn a_flush_that_unwinds_ends() {
        let flushes = Flushes::default();
        let unwound = std::panic::catch_unwind(|| {
            let _running = flushes.begin();
            panic!("the removal");
        });
        assert!(unwound.is_err());
        assert!(!flushes.since(flushes.seen()));
    }

    /// Every order of the steps of two flushes and of the read of a count, with a check of the
    /// count after each step from the read on. The steps of a flush are the two parts of its begin
    /// (`Flushes::START`), its removal, and the two parts of its end (`Flushes::END`). The read has
    /// its two looks (`Flushes::READ`). 12! / (5! 5! 2!) orders, 16632, with the protocol as it is.
    ///
    /// A count that holds at a check after the removal of a flush was read after that removal, so
    /// it never saw what the flush removed. A count that holds at a check after a flush moved the
    /// count at its begin was read after the removal of that flush too, so a check between the move
    /// and the removal does not hold, and a write it stands for never lands in a store that the
    /// removal does not reach. The first clause catches a begin that does not move the count, which
    /// the second passes. A removal moves no count, so a break that the second catches fails the
    /// first one step later: the second names the case of a write before the removal, and fails
    /// first. And a count read after both flushes end holds.
    ///
    /// The steps run on one thread, one after another, so the test holds for the orders that
    /// `SeqCst` allows, and it would not see a weaker order of the atomics.
    #[test]
    fn every_order_of_two_flushes_and_a_read() {
        #[derive(Clone, Copy)]
        enum Step {
            Flush(usize),
            Read,
        }
        fn orders(left: [usize; 3], order: &mut Vec<Step>, out: &mut Vec<Vec<Step>>) {
            if left == [0; 3] {
                out.push(order.clone());
                return;
            }
            for (at, step) in [(0, Step::Flush(0)), (1, Step::Flush(1)), (2, Step::Read)] {
                if left[at] > 0 {
                    let mut fewer = left;
                    fewer[at] -= 1;
                    order.push(step);
                    orders(fewer, order, out);
                    order.pop();
                }
            }
        }
        let (start, end) = (Flushes::START.len(), Flushes::END.len());
        let steps = start + 1 + end;
        let mut all = Vec::new();
        orders(
            [steps, steps, Flushes::READ.len()],
            &mut Vec::new(),
            &mut all,
        );
        for order in all {
            let flushes = Flushes::default();
            let mut seen = Seen {
                at: 0,
                during: false,
            };
            let mut done = [0_usize; 2];
            let mut looks = 0;
            // The index of the first look of the read, and of the first move and the removal of
            // each flush.
            let mut read_at = None;
            let mut moved_at = [None; 2];
            let mut removed_at = [None; 2];
            for (index, step) in order.iter().enumerate() {
                match *step {
                    Step::Flush(flush) => {
                        let at = done[flush];
                        match at.checked_sub(start) {
                            None => {
                                if Flushes::START[at] == Part::Move {
                                    moved_at[flush] = Some(index);
                                }
                                flushes.step(Flushes::START[at]);
                            }
                            Some(0) => removed_at[flush] = Some(index),
                            Some(past) => flushes.step(Flushes::END[past - 1]),
                        }
                        done[flush] += 1;
                    }
                    Step::Read => {
                        read_at.get_or_insert(index);
                        flushes.look(Flushes::READ[looks], &mut seen);
                        looks += 1;
                    }
                }
                if looks < Flushes::READ.len() || flushes.since(seen) {
                    continue;
                }
                for removed in removed_at.iter().flatten() {
                    assert!(
                        read_at.is_some_and(|read| read > *removed),
                        "a count that holds after a removal was read before it"
                    );
                }
                for (moved, removed) in moved_at.iter().zip(removed_at) {
                    if moved.is_some() {
                        assert!(
                            removed
                                .zip(read_at)
                                .is_some_and(|(removed, read)| read > removed),
                            "a count that holds after a move was read before the removal"
                        );
                    }
                }
            }
            let ended = |flush: usize| {
                order
                    .iter()
                    .rposition(|step| matches!(step, Step::Flush(at) if *at == flush))
            };
            if read_at > ended(0).max(ended(1)) {
                assert!(!flushes.since(seen), "a read after both flushes holds");
            }
        }
    }

    /// A page lists 1 to 1000 labels, and a limit outside that is no page.
    #[test]
    fn a_page_lists_one_to_a_thousand_labels() {
        assert!(Page::new(0, None).is_none());
        assert!(Page::new(Page::MOST + 1, None).is_none());
        assert_eq!(
            Page::new(Page::MOST, None).map(|page| page.limit()),
            Some(1000)
        );
    }
}
