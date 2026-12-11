//! Where the alias chain of an answer section ends.
//!
//! A server that meets a CNAME at the name starts again at its target, and one that meets a DNAME
//! above the name substitutes the name and starts again too (RFC 1034 section 4.3.2 step 3a, RFC
//! 6672 section 3.2). So the records that answer a question are the ones at the name the chain
//! ends at. The DNSSEC check reads that name to know what a denial is about, the forwarder reads
//! it to tell a referral from an answer, and the route of a stub reads it to know whether a chain
//! leaves the stub. `Step::read` holds the same rules for the walk, in its own reader, because it
//! also keeps the records of each link and holds a DNAME to the zone asked. The chase of aliases
//! across routes in the pipeline (`alias_step`) is another reader, for its own purpose.
//!
//! The order of the answer section decides nothing. Each name the chain reaches has one link, or
//! the chain is broken there, so where the chain ends is a function of the records and not of the
//! order they came in. The reader this replaced took the first alias of a name, and a reply with
//! two of them ended where its first record said. Found by review.
//!
//! Each step reads the answer section once, and makes at most one rewrite of a name, so a chain
//! costs its steps times the records. The first version read the section again for each copy of
//! an alias. Found by review.

use dns_proto::{Class, Name, Question, RData, Record, RecordType, Rewrite};

use crate::step::{Asked, Query, dname_target};

/// The most aliases a chain follows inside one reply. A chain that needs more ends as
/// [`ChainEnd::TooLong`]. A DNAME can lead a chain on without a repeated name, so a loop check
/// alone does not end every chain. The pipeline reads the same bound where it scans a reply that
/// this client took, so the two cannot drift.
pub const MOST_ALIASES: usize = 16;

/// Where the chain of aliases from the question's name ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainEnd {
    /// The chain ends at this name. The records of the type asked for at it are the answer.
    Terminal(Name<'static>),
    /// The chain comes back to a name it has been to. `at` is the name whose alias closes it.
    Looped { at: Name<'static> },
    /// The chain needs more than [`MOST_ALIASES`] aliases. It may well be finite, so it proves
    /// nothing about the reply: the forwarder does not read it as a referral. `at` is the name it
    /// stopped at, which owns an alias.
    TooLong { at: Name<'static> },
    /// The link at `at` cannot be read: two CNAME records with two targets, two DNAMEs above it
    /// that disagree, a DNAME above it whose payload is not a name, or a CNAME that disagrees with
    /// the one a DNAME implies. A name owns one alias (RFC 1034 section 3.6.2), so which of two
    /// the chain goes on through would be a guess. `Step::read` reads each of these as a broken
    /// chain too.
    Ambiguous { at: Name<'static> },
}

impl ChainEnd {
    /// Where the chain of `answers` from the name of `question` ends.
    ///
    /// Only records of the question's class are read, or of every class where it asks for every
    /// class. An alias in one class does not carry a question in another (RFC 1034 section 3.6.2).
    /// The first version read every class. Found by review.
    ///
    /// A link is a CNAME at the name, or a DNAME strictly above it (RFC 6672 section 2.3). Where
    /// the server sent no CNAME beside the DNAME, the DNAME alone is the link, as `Step::read`
    /// reads it. RFC 6672 section 3.4 has a recursive server make that CNAME, and section 5.3.1
    /// lets a reply leave it out. The first version followed only a CNAME, so it ended such a
    /// chain at the asked name. Found by review.
    ///
    /// The type asked for decides two things. A question for a CNAME ends at its own name, because
    /// the alias there is the answer, whether a DNAME made it or not (RFC 6672 section 3.1). A
    /// question for every type stops at an ordinary CNAME, which is what it asks for (RFC 1034
    /// section 4.3.2 step 3a). A link that a DNAME makes is not ordinary: the server went on to
    /// the target before it looked at the type (RFC 6672 section 3.2). So the chain goes on
    /// there. The first version let that CNAME answer an ANY question. Found by review.
    pub fn of(answers: &[Record<'_>], question: &Question<'_>) -> Self {
        let mut at: Name<'static> = question.name.clone().into_owned();
        if question.qtype == RecordType::CNAME {
            return Self::Terminal(at);
        }
        let mut seen: Vec<Name<'static>> = vec![at.clone()];
        loop {
            let target = match link_at(answers, &at, question.qclass, None) {
                Link::None | Link::Overflow => return Self::Terminal(at),
                Link::Broken => return Self::Ambiguous { at },
                Link::Ordinary(_) if question.qtype == RecordType::ANY => {
                    return Self::Terminal(at);
                }
                Link::Ordinary(target) | Link::Implied(target) => target,
            };
            if seen.contains(&target) {
                return Self::Looped { at };
            }
            // `seen` holds the question's name and one name per alias followed.
            if seen.len() > MOST_ALIASES {
                return Self::TooLong { at };
            }
            at = target;
            seen.push(at.clone());
        }
    }

    /// Whether `answers` hold the answer to `question`: a record of its type and class at the end
    /// of the chain, or any record there where it asks for every type. A question for a CNAME is
    /// answered by a DNAME above the name as well, because the CNAME it implies is the answer and
    /// the reply need not carry it (RFC 6672 section 3.1), as `Step::read` reads it. A chain with
    /// no end has nothing at its end.
    ///
    /// ANY alone takes any record. The other query types, MAILA and MAILB among them, take the
    /// ordinary rule, and no record has their type.
    pub fn is_answered_in(&self, answers: &[Record<'_>], question: &Question<'_>) -> bool {
        let Self::Terminal(end) = self else {
            return false;
        };
        let held = answers.iter().any(|record| {
            record.name == *end
                && in_class(record.class, question.qclass)
                && (question.qtype == RecordType::ANY || record.record_type() == question.qtype)
        });
        held || (question.qtype == RecordType::CNAME
            && implies_alias(answers, end, question.qclass))
    }
}

/// The names an answer's aliases lead through, and why the walk of them stopped.
///
/// Where [`ChainEnd`] says where the answer of a question is, this says every name the answer leads
/// a client through, which is what a blocking rule and the scrub of a forwarded answer read.
/// The two read one link rule, so a DNAME
/// means one thing in both: the alias it implies is a link, sent as a CNAME or not (RFC 6672
/// section 3.1). They differ in one rule of the type asked for. A question for every type stops
/// [`ChainEnd`] at an ordinary CNAME, which is its answer, and this walks on, because a forwarder
/// can answer such a question with the chain walked and the address in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasWalk {
    /// The target of each link, in the order the walk reached them. The question's name is not one.
    pub targets: Vec<Name<'static>>,
    /// Why the walk stopped.
    pub end: WalkEnd,
}

/// Why a walk of an answer's aliases stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkEnd {
    /// No link at the last name, or a link back to a name the walk read. Every name was read.
    Ended,
    /// A link past [`MOST_ALIASES`], to a name the walk never read.
    TooLong,
    /// A link that cannot be read, as [`ChainEnd::Ambiguous`] says.
    Ambiguous,
    /// A name the walk reached is an alias and owns other data, which no name may
    /// ([`crowded_at`]).
    Crowded,
}

/// Why an answer's aliases cannot be walked, for a reply that is refused for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    TooLong,
    Ambiguous,
    Crowded,
}

impl Unreadable {
    /// A stable label for a log line or a test.
    pub const fn label(self) -> &'static str {
        match self {
            Self::TooLong => "too_long",
            Self::Ambiguous => "ambiguous",
            Self::Crowded => "crowded",
        }
    }
}

impl AliasWalk {
    /// Walk the aliases of `answers` from the name of `question`, on the link rule of
    /// [`ChainEnd::of`]: a DNAME above the name, then a CNAME at it, in the question's class.
    ///
    /// A question for a CNAME reads its own name alone, because the alias there is its answer and
    /// the chain it starts is not followed (RFC 1034 section 4.3.2). Every other question follows
    /// every link, a question for every type included.
    pub fn of(answers: &[Record<'_>], question: &Question<'_>) -> Self {
        Self::walk(answers, question, None)
    }

    /// Walk the aliases of a reply from a server of `asked.zone` as `Step::read` reads them, in
    /// class IN. That is the reply the walk of the resolver refuses where it cannot be walked.
    ///
    /// Three rules more than [`Self::of`], each one the reader's. A DNAME owned outside the zone is
    /// no link, because the server does not speak for it. A target outside the zone is the last
    /// name read, because the walk asks for it again from the closest delegation it knows, and what
    /// the reply says about it is not read. And a shortened query reads its first name, as a
    /// question for every type reads the name of an ordinary CNAME, because the reader stops there.
    /// The first version read the names after them as well, so a reply the reader would have read
    /// cleanly was refused for records it never read. Found by review.
    pub fn in_zone(answers: &[Record<'_>], asked: Asked<'_>) -> Self {
        Self::in_zone_with_forwarded(answers, asked, &[])
    }

    /// [`Self::in_zone`] for a walk that stops at an alias into a name of `forwarded`, the
    /// suffixes of the `[[forward]]` entries, as `Step::read_with_forwarded` reads the reply. Such
    /// a target is the last name read, as a target outside the zone is.
    pub fn in_zone_with_forwarded(
        answers: &[Record<'_>],
        asked: Asked<'_>,
        forwarded: &[Name<'static>],
    ) -> Self {
        let question = Question {
            name: asked.name.clone(),
            qtype: asked.qtype,
            qclass: Class::IN,
        };
        Self::walk(answers, &question, Some((asked, forwarded)))
    }

    /// The walk of [`Self::of`], and of [`Self::in_zone_with_forwarded`] where `scope` is the
    /// query that went out, with the suffixes of the forwards.
    fn walk(
        answers: &[Record<'_>],
        question: &Question<'_>,
        scope: Option<(Asked<'_>, &[Name<'static>])>,
    ) -> Self {
        let forwarded = scope.map_or(&[][..], |(_, forwarded)| forwarded);
        let scope = scope.map(|(asked, _)| asked);
        let zone = scope.map(|asked| asked.zone);
        let mut at: Name<'static> = question.name.clone().into_owned();
        let mut targets: Vec<Name<'static>> = Vec::new();
        let end = loop {
            let (target, ordinary) = match link_at(answers, &at, question.qclass, zone) {
                Link::None => break WalkEnd::Ended,
                Link::Broken => break WalkEnd::Ambiguous,
                // The chain ends here, and the name is still below a DNAME, so it owns nothing. The
                // first version read it as a name with no alias, and an address beside the DNAME
                // went to the cache as the direct answer. Found by review.
                Link::Overflow => match crowded_at(answers, &at, question.qclass, zone) {
                    true => break WalkEnd::Crowded,
                    false => break WalkEnd::Ended,
                },
                Link::Ordinary(target) => (target, true),
                Link::Implied(target) => (target, false),
            };
            if crowded_at(answers, &at, question.qclass, zone) {
                break WalkEnd::Crowded;
            }
            if question.qtype == RecordType::CNAME {
                break WalkEnd::Ended;
            }
            if let Some(asked) = scope
                && (asked.query == Query::Shortened || (ordinary && asked.qtype == RecordType::ANY))
            {
                break WalkEnd::Ended;
            }
            if target == question.name || targets.contains(&target) {
                break WalkEnd::Ended;
            }
            // The reader's own bound in a zone, which follows twelve aliases in one reply and refuses
            // the next. Sixteen read names past it that the reader never reads. Found by review.
            let bound = match scope {
                Some(_) => crate::step::MAX_ALIASES,
                None => MOST_ALIASES,
            };
            if targets.len() == bound {
                break WalkEnd::TooLong;
            }
            let outside = zone.is_some_and(|zone| !target.is_subdomain_of(zone))
                || crate::step::forward_owning(forwarded, &target).is_some();
            at = target;
            targets.push(at.clone());
            if outside {
                break WalkEnd::Ended;
            }
        };
        Self { targets, end }
    }

    /// Why the answer cannot be walked, where it cannot.
    pub fn fault(&self) -> Option<Unreadable> {
        match self.end {
            WalkEnd::Ended => None,
            WalkEnd::TooLong => Some(Unreadable::TooLong),
            WalkEnd::Ambiguous => Some(Unreadable::Ambiguous),
            WalkEnd::Crowded => Some(Unreadable::Crowded),
        }
    }
}

/// Whether `name`, an alias of the walk, owns a record that no alias may own beside it.
///
/// A name with a CNAME has no other data (RFC 1034 section 3.6.2, RFC 2181 section 10.1), and a
/// name below a DNAME has none either (RFC 6672 section 2.4), a DNAME whose rewrite is too long
/// included. DNSSEC adds two exceptions, an NSEC and the signatures over the CNAME and the NSEC (RFC
/// 4035 section 2.5). So every record at the name is read, in each class the name is an alias in,
/// and not only the type asked for: an A query answered with a CNAME and an MX at one name is as
/// broken as one with an A there. A signature over an A record beside a CNAME is broken too,
/// because it signs data the name cannot own. A record of another class says nothing about an alias
/// in this one. Found by review.
///
/// Two reads of the section: one for the classes the name is an alias in, and one for the records
/// beside it. Each record costs one probe of [`Classes`] in each, so a hostile answer costs each name
/// of the walk two passes, and not a pass for each record.
///
/// The exceptions of DNSSEC hold beside an ordinary CNAME alone. A name below a DNAME is in no zone,
/// so no zone holds an NSEC for it: an NSEC there, or a signature over one, is a denial of a name
/// that does not exist, and it crowds the name. The CNAME that the DNAME implies may be sent, with
/// its signature where a server signs what it makes. The first version allowed the NSEC below a
/// DNAME as well, so a signed DNAME and a signed NSEC at the name below it passed, and were served
/// with AD or stored as the answer to a question for the NSEC. Found by review.
///
/// Where `zone` is the zone of the server that sent the answer, a DNAME owned outside it makes no
/// alias, as it makes no link.
fn crowded_at(
    answers: &[Record<'_>],
    name: &Name<'_>,
    qclass: Class,
    zone: Option<&Name<'_>>,
) -> bool {
    let mut aliased = Classes::new(qclass);
    let mut below = Classes::new(qclass);
    for record in answers {
        if !in_class(record.class, qclass) {
            continue;
        }
        match record.record_type() {
            RecordType::CNAME if record.name == *name => aliased.insert(record.class),
            RecordType::DNAME if dname_above(record, name, zone) => below.insert(record.class),
            _ => {}
        }
    }
    if aliased.is_empty() && below.is_empty() {
        return false;
    }
    answers.iter().any(|record| {
        record.name == *name
            && match !below.is_empty() && below.contains(record.class) {
                true => !implied_beside(record),
                false => aliased.contains(record.class) && !beside_alias(record),
            }
    })
}

/// The classes a name is an alias in.
///
/// One class for a question of one class, because only its records are read. A question for every
/// class reads every class, so a set over the sixteen bits of a class holds them, and each record
/// costs one probe. The first version kept a list and scanned it for each record, so an answer that
/// gave each record a class of its own cost the square of its records. Found by review.
enum Classes {
    /// The class of the question, and whether the name is an alias in it.
    One { class: Class, aliased: bool },
    /// A bit for each class the name is an alias in, and whether any is set.
    Every { bits: Box<[u64; 1024]>, any: bool },
}

impl Classes {
    fn new(qclass: Class) -> Self {
        match qclass == Class::ANY {
            true => Self::Every {
                bits: Box::new([0; 1024]),
                any: false,
            },
            false => Self::One {
                class: qclass,
                aliased: false,
            },
        }
    }

    /// The word of the bitmap that holds `class`, and the bit of it.
    fn bit(class: Class) -> (usize, u64) {
        let value = usize::from(class.value());
        (value / 64, 1 << (value % 64))
    }

    fn insert(&mut self, class: Class) {
        #[cfg(test)]
        tests::probed();
        match self {
            Self::One {
                class: held,
                aliased,
            } => *aliased |= *held == class,
            Self::Every { bits, any } => {
                let (word, bit) = Self::bit(class);
                if let Some(word) = bits.get_mut(word) {
                    *word |= bit;
                    *any = true;
                }
            }
        }
    }

    fn contains(&self, class: Class) -> bool {
        #[cfg(test)]
        tests::probed();
        match self {
            Self::One {
                class: held,
                aliased,
            } => *aliased && *held == class,
            Self::Every { bits, .. } => {
                let (word, bit) = Self::bit(class);
                bits.get(word).is_some_and(|word| word & bit != 0)
            }
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::One { aliased, .. } => !aliased,
            Self::Every { any, .. } => !any,
        }
    }
}

/// Whether a record may sit at a name that is an alias: the CNAME itself, an NSEC, and a signature
/// over either of them (RFC 4035 section 2.5).
fn beside_alias(record: &Record<'_>) -> bool {
    match &record.rdata {
        RData::Rrsig(signature) => matches!(
            signature.type_covered(),
            RecordType::CNAME | RecordType::NSEC
        ),
        _ => matches!(record.record_type(), RecordType::CNAME | RecordType::NSEC),
    }
}

/// Whether a record may sit at a name below a DNAME: the CNAME the DNAME implies, and a signature
/// over it. The NSEC that `beside_alias` allows is not one of them.
fn implied_beside(record: &Record<'_>) -> bool {
    match &record.rdata {
        RData::Rrsig(signature) => signature.type_covered() == RecordType::CNAME,
        _ => record.record_type() == RecordType::CNAME,
    }
}

/// Whether a DNAME above `name` makes it an alias, which is the CNAME the DNAME implies.
pub(crate) fn implies_alias(answers: &[Record<'_>], name: &Name<'_>, qclass: Class) -> bool {
    matches!(link_at(answers, name, qclass, None), Link::Implied(_))
}

/// Whether a DNAME above `name` rewrites it, into a name or past 255 octets. Either way the name is
/// not where its data is, so a reply says nothing about it that a denial could keep.
pub(crate) fn below_dname(answers: &[Record<'_>], name: &Name<'_>, qclass: Class) -> bool {
    matches!(
        link_at(answers, name, qclass, None),
        Link::Implied(_) | Link::Overflow
    )
}

/// Whether a record of `class` is read for a question of `qclass`: the same class, or any class
/// where the question asks for every class (RFC 1035 section 3.2.5).
fn in_class(class: Class, qclass: Class) -> bool {
    qclass == Class::ANY || class == qclass
}

/// The link of the chain at one name.
enum Link {
    /// The chain ends here.
    None,
    /// A CNAME at the name, with no DNAME above it.
    Ordinary(Name<'static>),
    /// The alias a DNAME above the name implies, sent as a CNAME or not.
    Implied(Name<'static>),
    /// A DNAME above the name rewrites it past 255 octets. The chain ends here, and a server
    /// answers YXDOMAIN (RFC 6672 section 2.2), but the name is still below the DNAME, so it owns
    /// nothing beside it (section 2.4).
    Overflow,
    /// A link that cannot be read.
    Broken,
}

/// Whether `record` is a DNAME strictly above `name`, and owned at or below `zone` where there is
/// one. `Step::read` reads no DNAME owned above the zone asked: that is another zone's data.
fn dname_above(record: &Record<'_>, name: &Name<'_>, zone: Option<&Name<'_>>) -> bool {
    record.record_type() == RecordType::DNAME
        && record.name != *name
        && name.is_subdomain_of(&record.name)
        && zone.is_none_or(|zone| record.name.is_subdomain_of(zone))
}

/// The link at `name`, by the rules of `Step::read`: a DNAME above the name first, then a CNAME
/// at it. The answer section is read once. `zone` is the zone of the server that sent the answer,
/// where the walk reads it as `Step::read` does.
fn link_at(
    answers: &[Record<'_>],
    name: &Name<'_>,
    qclass: Class,
    zone: Option<&Name<'_>>,
) -> Link {
    let mut alias: Option<&Name<'_>> = None;
    let mut dname: Option<(&Name<'_>, &RData<'_>)> = None;
    for record in answers {
        #[cfg(test)]
        tests::visited();
        if !in_class(record.class, qclass) {
            continue;
        }
        match &record.rdata {
            RData::Cname(target) if record.name == *name => match alias {
                None => alias = Some(target),
                // The same alias twice is one alias, written twice.
                Some(first) if first == target => {}
                Some(_) => return Link::Broken,
            },
            data if dname_above(record, name, zone) => {
                match dname {
                    None => dname = Some((&record.name, data)),
                    // The same DNAME twice is one DNAME. Two of them above one name say two
                    // things about it: a DNAME has no names below it (RFC 6672 section 2.4).
                    Some((owner, payload)) if *owner == record.name && payload == data => {}
                    Some(_) => return Link::Broken,
                }
            }
            _ => {}
        }
    }
    let Some((owner, payload)) = dname else {
        return match alias {
            Some(target) => Link::Ordinary(target.clone().into_owned()),
            None => Link::None,
        };
    };
    // A DNAME whose payload is not one name has no target, and following it is a guess.
    let Some(to) = dname_target(payload) else {
        return Link::Broken;
    };
    #[cfg(test)]
    tests::rewrote();
    match (name.rewritten(owner, &to), alias) {
        (Rewrite::Into(target), None) => Link::Implied(target),
        (Rewrite::Into(target), Some(sent)) if *sent == target => Link::Implied(target),
        // A rewrite past 255 octets ends the chain where it is, and a server answers it with
        // YXDOMAIN (RFC 6672 section 2.2). A CNAME beside it, or one that disagrees with the
        // rewrite, is a reply that says two things.
        (Rewrite::TooLong, None) => Link::Overflow,
        _ => Link::Broken,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::Ttl;
    use std::cell::Cell;

    mod forwarded;

    thread_local! {
        /// The records `link_at` read and the rewrites it made, on this thread.
        static COST: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
    }

    pub(super) fn visited() {
        COST.with(|cost| cost.set((cost.get().0 + 1, cost.get().1)));
    }

    pub(super) fn rewrote() {
        COST.with(|cost| cost.set((cost.get().0, cost.get().1 + 1)));
    }

    thread_local! {
        /// The probes of the classes an alias is in, on this thread.
        static PROBES: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn probed() {
        PROBES.with(|probes| probes.set(probes.get() + 1));
    }

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).expect("a name this test wrote")
    }

    fn record(owner: &str, class: Class, rdata: RData<'static>) -> Record<'static> {
        Record::new(name(owner), class, Ttl::new(300).unwrap(), rdata)
    }

    fn cname(owner: &str, target: &str) -> Record<'static> {
        record(owner, Class::IN, RData::Cname(name(target)))
    }

    fn dname(owner: &str, target: &str) -> Record<'static> {
        record(owner, Class::IN, RData::Dname(name(target)))
    }

    fn a(owner: &str) -> Record<'static> {
        record(owner, Class::IN, RData::A([192, 0, 2, 1].into()))
    }

    fn end(answers: &[Record<'_>], qname: &str, qtype: RecordType) -> ChainEnd {
        let question = Question {
            name: name(qname),
            qtype,
            qclass: Class::IN,
        };
        ChainEnd::of(answers, &question)
    }

    fn terminal(text: &str) -> ChainEnd {
        ChainEnd::Terminal(name(text))
    }

    /// Every order of `records`.
    fn orders(records: &[Record<'static>]) -> Vec<Vec<Record<'static>>> {
        if records.len() <= 1 {
            return vec![records.to_vec()];
        }
        let mut out = Vec::new();
        for first in 0..records.len() {
            let mut rest = records.to_vec();
            let head = rest.remove(first);
            for mut tail in orders(&rest) {
                tail.insert(0, head.clone());
                out.push(tail);
            }
        }
        out
    }

    /// A chain of three aliases ends at its last target in every order of the section, and the
    /// records beside it change nothing.
    #[test]
    fn a_chain_ends_at_its_last_target_in_every_order() {
        let records = [
            cname("a.example", "b.example"),
            cname("b.example", "c.example"),
            cname("c.example", "d.example"),
            a("d.example"),
        ];
        let all = orders(&records);
        assert_eq!(all.len(), 24);
        for order in all {
            assert_eq!(
                end(&order, "a.example", RecordType::A),
                terminal("d.example"),
                "{order:?}"
            );
        }
    }

    /// No alias at the name ends the chain there.
    #[test]
    fn a_name_with_no_alias_is_the_end() {
        let records = [a("a.example"), cname("other.example", "a.example")];
        assert_eq!(
            end(&records, "a.example", RecordType::A),
            terminal("a.example")
        );
    }

    /// Two aliases of one name with two targets fork the chain, in both orders. The first version
    /// took the first of them.
    #[test]
    fn two_targets_at_one_name_are_ambiguous_in_both_orders() {
        let one = [
            cname("www.example", "a.example"),
            cname("www.example", "b.example"),
            a("a.example"),
        ];
        let other = [one[1].clone(), one[0].clone(), one[2].clone()];
        let forked = ChainEnd::Ambiguous {
            at: name("www.example"),
        };
        assert_eq!(end(&one, "www.example", RecordType::A), forked);
        assert_eq!(end(&other, "www.example", RecordType::A), forked);
    }

    /// The same alias written twice is one alias, and the chain goes on through it.
    #[test]
    fn the_same_alias_twice_is_one_alias() {
        let records = [
            cname("www.example", "a.example"),
            cname("www.example", "a.example"),
            a("a.example"),
        ];
        assert_eq!(
            end(&records, "www.example", RecordType::A),
            terminal("a.example")
        );
    }

    /// A chain that comes back to a name it has been to loops, at the name that closes the loop,
    /// whichever record comes first. The loop has three names, so the bound alone would stop the
    /// chain at another of them.
    #[test]
    fn a_loop_stops_at_the_name_that_closes_it() {
        let records = [
            cname("a.example", "b.example"),
            cname("b.example", "c.example"),
            cname("c.example", "d.example"),
            cname("d.example", "b.example"),
        ];
        for order in orders(&records) {
            assert_eq!(
                end(&order, "a.example", RecordType::A),
                ChainEnd::Looped {
                    at: name("d.example")
                },
                "{order:?}"
            );
        }
        let to_itself = [cname("a.example", "a.example")];
        assert_eq!(
            end(&to_itself, "a.example", RecordType::A),
            ChainEnd::Looped {
                at: name("a.example")
            }
        );
    }

    /// A chain of exactly [`MOST_ALIASES`] aliases ends, and one more is too long, which is not a
    /// loop. Review found the first version calling it one.
    #[test]
    fn the_bound_on_aliases_holds_at_its_edge() {
        let chain = |links: usize| -> Vec<Record<'static>> {
            (0..links)
                .map(|hop| cname(&format!("h{hop}.example"), &format!("h{}.example", hop + 1)))
                .collect()
        };
        assert_eq!(
            end(&chain(16), "h0.example", RecordType::A),
            terminal("h16.example")
        );
        assert_eq!(
            end(&chain(17), "h0.example", RecordType::A),
            ChainEnd::TooLong {
                at: name("h16.example")
            }
        );
    }

    /// An ANY question stops at an ordinary CNAME: the alias is what it asks for.
    #[test]
    fn an_any_question_stops_at_an_ordinary_cname() {
        let records = [cname("www.example", "a.example"), a("a.example")];
        assert_eq!(
            end(&records, "www.example", RecordType::ANY),
            terminal("www.example")
        );
    }

    /// An ANY question goes on through the CNAME a DNAME above its name explains, and stops at an
    /// ordinary CNAME after it, as a server reads it (RFC 6672 section 3.2).
    #[test]
    fn an_any_question_follows_the_cname_a_dname_explains() {
        let below = [
            dname("old.example", "new.example"),
            cname("www.old.example", "www.new.example"),
        ];
        assert_eq!(
            end(&below, "www.old.example", RecordType::ANY),
            terminal("www.new.example")
        );

        let mut then = below.to_vec();
        then.push(cname("www.new.example", "cdn.example"));
        assert_eq!(
            end(&then, "www.old.example", RecordType::ANY),
            terminal("www.new.example")
        );
    }

    /// A DNAME above the name decides the link. One that rewrites the name somewhere else than
    /// the CNAME says breaks the chain, as `Step::read` reads it. A DNAME at the name itself, one
    /// beside it, or one of another class is no link, so the CNAME is ordinary and an ANY question
    /// stops there.
    #[test]
    fn a_dname_explains_only_the_alias_it_implies() {
        let alias = cname("www.old.example", "www.new.example");
        let disagrees = [dname("old.example", "elsewhere.example"), alias.clone()];
        assert_eq!(
            end(&disagrees, "www.old.example", RecordType::ANY),
            ChainEnd::Ambiguous {
                at: name("www.old.example")
            }
        );
        let cases = [
            (
                "at the name itself",
                dname("www.old.example", "new.example"),
            ),
            ("beside the name", dname("new.example", "old.example")),
            (
                "another class",
                record("old.example", Class::CH, RData::Dname(name("new.example"))),
            ),
        ];
        for (case, dname) in cases {
            assert_eq!(
                end(&[dname, alias.clone()], "www.old.example", RecordType::ANY),
                terminal("www.old.example"),
                "{case}"
            );
        }
    }

    /// A DNAME with no CNAME beside it is a link on its own, for every type and for ANY (RFC 6672
    /// section 5.3.1). The first version ended the chain at the asked name.
    #[test]
    fn a_dname_without_its_cname_is_a_link() {
        let records = [dname("old.example", "new.example"), a("www.new.example")];
        for qtype in [RecordType::A, RecordType::ANY, RecordType::DNAME] {
            assert_eq!(
                end(&records, "www.old.example", qtype),
                terminal("www.new.example"),
                "{qtype}"
            );
        }
    }

    /// Two DNAMEs above one name that say two things, and a DNAME whose payload is not a name,
    /// break the chain. The same DNAME twice is one.
    #[test]
    fn a_dname_that_cannot_be_read_breaks_the_chain() {
        let broken = ChainEnd::Ambiguous {
            at: name("www.old.example"),
        };
        let two = [
            dname("old.example", "new.example"),
            dname("old.example", "other.example"),
        ];
        assert_eq!(end(&two, "www.old.example", RecordType::A), broken);
        let nested = [
            dname("example", "elsewhere.example"),
            dname("old.example", "new.example"),
        ];
        assert_eq!(end(&nested, "www.old.example", RecordType::A), broken);
        // Only the parser makes an opaque DNAME, from a payload that is not one name, so the
        // record is built on the wire: the target name and one byte after it.
        let mut bytes = Vec::new();
        name("old.example").write(&mut bytes);
        bytes.extend_from_slice(&RecordType::DNAME.value().to_be_bytes());
        bytes.extend_from_slice(&[0, 1, 0, 0, 1, 44]);
        let mut payload = Vec::new();
        name("new.example").write(&mut payload);
        payload.push(0);
        bytes.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(&payload);
        let (opaque, _) = Record::parse(&bytes, 0).unwrap();
        assert!(matches!(opaque.rdata, RData::Unknown(_)), "{opaque:?}");
        assert_eq!(end(&[opaque], "www.old.example", RecordType::A), broken);
        let twice = [
            dname("old.example", "new.example"),
            dname("old.example", "new.example"),
        ];
        assert_eq!(
            end(&twice, "www.old.example", RecordType::A),
            terminal("www.new.example")
        );
    }

    /// A rewrite past 255 octets ends the chain at the name it would rewrite, and a CNAME beside
    /// it breaks the chain (RFC 6672 section 2.2).
    #[test]
    fn a_rewrite_past_255_octets_ends_the_chain() {
        let label = "a".repeat(63);
        let long = format!("{label}.{label}.{label}.example");
        let overflow = dname("example", &format!("{label}.example.net"));
        assert_eq!(
            end(std::slice::from_ref(&overflow), &long, RecordType::A),
            terminal(&long)
        );
        let beside = [overflow, cname(&long, "x.example.net")];
        assert_eq!(
            end(&beside, &long, RecordType::A),
            ChainEnd::Ambiguous { at: name(&long) }
        );
    }

    /// Only records of the question's class are read: a CNAME of another class is no alias here,
    /// and a record of another class at the end is no answer. A question for every class reads
    /// every class. The first version read every class for every question.
    #[test]
    fn only_the_class_of_the_question_is_read() {
        let chaos = |owner: &str, rdata| record(owner, Class::CH, rdata);
        let question = |qclass, qtype| Question {
            name: name("www.example"),
            qtype,
            qclass,
        };
        let records = [
            a("www.example"),
            chaos("www.example", RData::Cname(name("other.example"))),
        ];
        let asked = question(Class::IN, RecordType::A);
        let ended = ChainEnd::of(&records, &asked);
        assert_eq!(ended, terminal("www.example"));
        assert!(ended.is_answered_in(&records, &asked));

        let other = [chaos("www.example", RData::A([192, 0, 2, 1].into()))];
        let ended = ChainEnd::of(&other, &asked);
        assert!(!ended.is_answered_in(&other, &asked));

        let every = question(Class::ANY, RecordType::A);
        assert_eq!(ChainEnd::of(&records, &every), terminal("other.example"));
        let ended = ChainEnd::of(&other, &every);
        assert!(ended.is_answered_in(&other, &every));
    }

    /// The answer is a record of the type at the end, any record there for ANY alone, and for a
    /// question for a CNAME the alias a DNAME implies as well.
    #[test]
    fn the_answer_is_at_the_end_of_the_chain() {
        let question = |qname: &str, qtype| Question {
            name: name(qname),
            qtype,
            qclass: Class::IN,
        };
        let answered = |records: &[Record<'static>], qname: &str, qtype| {
            let asked = question(qname, qtype);
            ChainEnd::of(records, &asked).is_answered_in(records, &asked)
        };
        let chain = [
            cname("www.example", "a.example"),
            a("a.example"),
            a("x.example"),
        ];
        assert!(answered(&chain, "www.example", RecordType::A));
        assert!(!answered(&chain[..1], "www.example", RecordType::A));
        assert!(!answered(&[a("x.example")], "www.example", RecordType::A));
        assert!(answered(&chain, "www.example", RecordType::ANY));
        assert!(!answered(
            &[a("www.example")],
            "www.example",
            RecordType::new(253)
        ));
        let bare = [dname("old.example", "new.example")];
        assert!(answered(&bare, "www.old.example", RecordType::CNAME));
        assert!(!answered(&bare, "www.old.example", RecordType::A));
        let looped = [cname("www.example", "www.example"), a("www.example")];
        assert!(!answered(&looped, "www.example", RecordType::A));
    }

    /// Each step reads the section once and rewrites one name at most, however many copies of an
    /// alias and however many DNAMEs it holds. The first version read the section again for each
    /// copy of the alias. Found by review.
    #[test]
    fn a_step_reads_the_section_once() {
        let copies = 2_000;
        let mut records: Vec<Record<'static>> = (0..copies)
            .map(|_| cname("www.old.example", "www.new.example"))
            .collect();
        records.extend((0..copies).map(|n| dname(&format!("n{n}.example"), "elsewhere.example")));
        records.push(dname("old.example", "new.example"));
        COST.with(|cost| cost.set((0, 0)));
        let ended = end(&records, "www.old.example", RecordType::ANY);
        let (visits, rewrites) = COST.with(Cell::get);
        assert_eq!(ended, terminal("www.new.example"));
        // Two steps: the alias at the asked name, and the end at its target. Only the first has
        // a DNAME above its name.
        assert_eq!(visits, 2 * records.len());
        assert_eq!(rewrites, 1);
    }

    /// A question for a CNAME ends at its own name, alias or not.
    #[test]
    fn a_cname_question_ends_at_its_own_name() {
        let records = [cname("www.example", "a.example"), a("a.example")];
        assert_eq!(
            end(&records, "www.example", RecordType::CNAME),
            terminal("www.example")
        );
    }

    /// Every other type follows an ordinary alias and one a DNAME explains alike, the query-only
    /// types among them.
    #[test]
    fn every_other_type_follows_every_alias() {
        let records = [
            dname("old.example", "new.example"),
            cname("www.old.example", "www.new.example"),
            cname("www.new.example", "cdn.example"),
        ];
        for qtype in [
            RecordType::A,
            RecordType::DNAME,
            RecordType::RRSIG,
            RecordType::new(253),
            RecordType::new(254),
        ] {
            assert_eq!(
                end(&records, "www.old.example", qtype),
                terminal("cdn.example"),
                "{qtype}"
            );
        }
    }

    fn rrsig(owner: &str, covered: RecordType) -> Record<'static> {
        let rrsig = dns_proto::Rrsig::new(
            covered,
            dns_proto::Algorithm::ED25519,
            2,
            300,
            9,
            1,
            7,
            name("example"),
            vec![1; 64],
        );
        record(owner, Class::IN, RData::Rrsig(rrsig))
    }

    fn nsec(owner: &str, next: &str) -> Record<'static> {
        let nsec = dns_proto::Nsec {
            next_domain_name: name(next),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[
                RecordType::CNAME,
                RecordType::RRSIG,
                RecordType::NSEC,
            ]),
        };
        record(owner, Class::IN, RData::Nsec(nsec))
    }

    fn mx(owner: &str) -> Record<'static> {
        record(
            owner,
            Class::IN,
            RData::Mx {
                preference: 10,
                exchange: name("mail.example"),
            },
        )
    }

    fn walked(answers: &[Record<'_>], qname: &str, qtype: RecordType) -> AliasWalk {
        let question = Question {
            name: name(qname),
            qtype,
            qclass: Class::IN,
        };
        AliasWalk::of(answers, &question)
    }

    fn targets(names: &[&str]) -> Vec<Name<'static>> {
        names.iter().map(|text| name(text)).collect()
    }

    /// Every record at an alias is read, not only the type asked for. An MX beside the CNAME of an A
    /// question, an address beside the CNAME of a CNAME question, and a signature over an address
    /// beside a CNAME are each data the alias cannot own. An NSEC and the signatures over the CNAME
    /// and the NSEC are what RFC 4035 section 2.5 allows there. Found by review.
    #[test]
    fn every_record_at_an_alias_is_read() {
        let crowded = [
            (
                vec![
                    cname("q.example", "t.example"),
                    mx("q.example"),
                    a("t.example"),
                ],
                RecordType::A,
            ),
            (
                vec![cname("q.example", "t.example"), a("q.example")],
                RecordType::CNAME,
            ),
            (
                vec![
                    cname("q.example", "t.example"),
                    rrsig("q.example", RecordType::A),
                    a("t.example"),
                ],
                RecordType::A,
            ),
            (
                vec![
                    cname("q.example", "t.example"),
                    a("q.example"),
                    a("t.example"),
                ],
                RecordType::ANY,
            ),
        ];
        for (answers, qtype) in crowded {
            for order in orders(&answers) {
                assert_eq!(
                    walked(&order, "q.example", qtype).end,
                    WalkEnd::Crowded,
                    "{order:?}"
                );
            }
        }
        let allowed = vec![
            cname("q.example", "t.example"),
            rrsig("q.example", RecordType::CNAME),
            nsec("q.example", "z.example"),
            rrsig("q.example", RecordType::NSEC),
            a("t.example"),
        ];
        let walk = walked(&allowed, "q.example", RecordType::A);
        assert_eq!(
            (walk.end, walk.targets),
            (WalkEnd::Ended, targets(&["t.example"]))
        );
    }

    /// The rule holds at every name the walk reaches, and the case of an owner does not hide it.
    /// A record of another class at the name says nothing about an alias in this one.
    #[test]
    fn a_crowded_target_and_a_crowded_owner_in_capitals_are_read() {
        let at_target = [
            cname("q.example", "t.example"),
            cname("t.example", "u.example"),
            mx("t.example"),
            a("u.example"),
        ];
        assert_eq!(
            walked(&at_target, "q.example", RecordType::A).end,
            WalkEnd::Crowded
        );
        let capitals = [
            cname("q.example", "t.example"),
            a("Q.EXAMPLE"),
            a("t.example"),
        ];
        assert_eq!(
            walked(&capitals, "q.example", RecordType::A).end,
            WalkEnd::Crowded
        );
        let other_class = [
            cname("q.example", "t.example"),
            record("q.example", Class::CH, RData::A([192, 0, 2, 9].into())),
            a("t.example"),
        ];
        assert_eq!(
            walked(&other_class, "q.example", RecordType::A).end,
            WalkEnd::Ended
        );
    }

    /// A DNAME is a link, sent with its CNAME or not, as `ChainEnd` reads it. So the walk reaches
    /// the name it rewrites into. A name below a DNAME owns nothing, so data at it beside the DNAME
    /// is crowded (RFC 6672 section 2.4).
    #[test]
    fn a_dname_is_walked_with_its_cname_or_without_it() {
        let bare = [dname("example", "other.test"), a("www.other.test")];
        let walk = walked(&bare, "www.example", RecordType::A);
        assert_eq!(
            (walk.end, walk.targets.clone()),
            (WalkEnd::Ended, targets(&["www.other.test"]))
        );
        let with_cname = [
            dname("example", "other.test"),
            cname("www.example", "www.other.test"),
            a("www.other.test"),
        ];
        assert_eq!(walked(&with_cname, "www.example", RecordType::A), walk);
        let below = [
            dname("example", "other.test"),
            a("www.example"),
            a("www.other.test"),
        ];
        assert_eq!(
            walked(&below, "www.example", RecordType::A).end,
            WalkEnd::Crowded
        );
        let disagrees = [
            dname("example", "other.test"),
            cname("www.example", "else.test"),
        ];
        assert_eq!(
            walked(&disagrees, "www.example", RecordType::A).end,
            WalkEnd::Ambiguous
        );
    }

    /// A DNAME that rewrites the name past 255 octets ends the chain there, and the name is still
    /// below it, so it owns nothing (RFC 6672 sections 2.2 and 2.4). The DNAME alone ends the walk
    /// at the name, and an address beside it crowds the name, in either order. The first version
    /// read the overflow as a name with no alias, so the address went to the cache as the direct
    /// answer. Found by review.
    #[test]
    fn an_overflowing_dname_owns_the_name_below_it() {
        let label = "a".repeat(63);
        let long = format!("{label}.{label}.{label}.example");
        let overflow = dname("example", &format!("{label}.example.net"));
        let alone = walked(std::slice::from_ref(&overflow), &long, RecordType::A);
        assert_eq!((alone.end, alone.targets), (WalkEnd::Ended, Vec::new()));
        let beside = [overflow.clone(), a(&long)];
        for order in orders(&beside) {
            assert_eq!(walked(&order, &long, RecordType::A).end, WalkEnd::Crowded);
        }
        let elsewhere = [overflow, a("www.example.net")];
        assert_eq!(walked(&elsewhere, &long, RecordType::A).end, WalkEnd::Ended);
    }

    /// The exceptions of DNSSEC hold beside an ordinary CNAME alone. Below a DNAME, an NSEC and a
    /// signature over one crowd the name, for a question of any type, every type and the NSEC type
    /// alike, and below a DNAME whose rewrite is too long as well. The CNAME the DNAME implies and a
    /// signature over it do not. Beside an ordinary CNAME the NSEC stays allowed. The first version
    /// allowed the NSEC below a DNAME, so a signed DNAME and a signed NSEC at the name below it
    /// passed. Found by review.
    #[test]
    fn nothing_of_dnssec_but_the_alias_sits_below_a_dname() {
        let label = "a".repeat(63);
        let long = format!("{label}.{label}.{label}.example");
        let overflow = dname("example", &format!("{label}.example.net"));
        let rewrite = dname("example", "other.test");
        let implied = cname("www.example", "www.other.test");
        for qtype in [RecordType::A, RecordType::ANY, RecordType::NSEC] {
            for side in [
                nsec("www.example", "z.example"),
                rrsig("www.example", RecordType::NSEC),
            ] {
                let below = [rewrite.clone(), implied.clone(), side.clone()];
                assert_eq!(
                    walked(&below, "www.example", qtype).end,
                    WalkEnd::Crowded,
                    "{qtype} {side:?}"
                );
                let side = Record {
                    name: name(&long),
                    ..side
                };
                let past = [overflow.clone(), side.clone()];
                assert_eq!(
                    walked(&past, &long, qtype).end,
                    WalkEnd::Crowded,
                    "{qtype} {side:?}"
                );
            }
            let signed = [
                rewrite.clone(),
                implied.clone(),
                rrsig("www.example", RecordType::CNAME),
            ];
            assert_eq!(
                walked(&signed, "www.example", qtype).end,
                WalkEnd::Ended,
                "{qtype}"
            );
            let ordinary = [
                cname("www.example", "www.other.test"),
                nsec("www.example", "z.example"),
                rrsig("www.example", RecordType::NSEC),
            ];
            assert_eq!(
                walked(&ordinary, "www.example", qtype).end,
                WalkEnd::Ended,
                "{qtype}"
            );
        }
    }

    /// A question of every class reads every class, and a name is an alias in each class it owns a
    /// CNAME in. An answer that gives each record a class of its own costs one probe of the classes
    /// per record and pass, not a scan for each. Thousands of aliases of one name to one target, each
    /// in another class, crowd the name only where an address shares a class with one of them. The
    /// first version scanned a list of classes, which made such an answer cost the square of its
    /// records. Found by review.
    #[test]
    fn a_question_of_every_class_probes_each_record_once() {
        let classes: u16 = 4_000;
        let aliases: Vec<Record<'static>> = (1..=classes)
            .map(|class| {
                record(
                    "q.example",
                    Class::new(class),
                    RData::Cname(name("t.example")),
                )
            })
            .collect();
        let question = Question {
            name: name("q.example"),
            qtype: RecordType::A,
            qclass: Class::ANY,
        };
        let address = |class: u16| {
            record(
                "q.example",
                Class::new(class),
                RData::A([192, 0, 2, 1].into()),
            )
        };
        let mut crowded = aliases.clone();
        crowded.push(address(classes));
        let mut apart = aliases;
        apart.push(address(classes + 1));
        for (answers, end) in [(crowded, WalkEnd::Crowded), (apart, WalkEnd::Ended)] {
            PROBES.with(|probes| probes.set(0));
            let walk = AliasWalk::of(&answers, &question);
            let probes = PROBES.with(Cell::get);
            assert_eq!(walk.end, end);
            // The name asked for and, where it is not crowded, the target: two passes of each.
            assert!(
                probes <= 4 * answers.len(),
                "{probes} probes for {}",
                answers.len()
            );
        }
    }

    /// Sixteen links are walked, and a seventeenth to a new name is past the bound. A link back to a
    /// name the walk read ends it, because every name was read. A CNAME question reads its own name,
    /// and an ANY question walks on, where `ChainEnd` stops.
    #[test]
    fn the_walk_holds_its_bound_and_its_two_question_rules() {
        let hop = |n: usize| format!("h{n}.example");
        let chain = |links: usize| -> Vec<Record<'static>> {
            (0..links).map(|n| cname(&hop(n), &hop(n + 1))).collect()
        };
        let walk = walked(&chain(16), &hop(0), RecordType::A);
        assert_eq!((walk.end, walk.targets.len()), (WalkEnd::Ended, 16));
        let walk = walked(&chain(17), &hop(0), RecordType::A);
        assert_eq!((walk.end, walk.targets.len()), (WalkEnd::TooLong, 16));
        assert_eq!(walk.fault(), Some(Unreadable::TooLong));
        let mut looped = chain(16);
        looped.push(cname(&hop(16), &hop(3)));
        assert_eq!(walked(&looped, &hop(0), RecordType::A).end, WalkEnd::Ended);

        let answers = [cname("q.example", "t.example"), a("t.example")];
        assert!(
            walked(&answers, "q.example", RecordType::CNAME)
                .targets
                .is_empty()
        );
        assert_eq!(
            walked(&answers, "q.example", RecordType::ANY).targets,
            targets(&["t.example"])
        );
        assert_eq!(
            end(&answers, "q.example", RecordType::ANY),
            terminal("q.example")
        );
    }

    /// The walk of a reply from a server of a zone reads what `Step::read` reads, and each case
    /// against [`AliasWalk::of`], which reads on. A target outside the zone is the last name read,
    /// so a crowded name there is not read. A DNAME owned above the zone is no link, so it makes no
    /// alias of the name. A question for every type reads the name of an ordinary CNAME and stops,
    /// and goes on through the alias a DNAME implies. A shortened query reads its first name. The
    /// first version read every name for the walk as well. Found by review.
    #[test]
    fn a_walk_in_a_zone_reads_what_the_reader_reads() {
        let zone = name("example.com");
        let walk_in = |answers: &[Record<'static>], qname: &str, qtype, query| {
            let asked = name(qname);
            AliasWalk::in_zone(
                answers,
                Asked {
                    name: &asked,
                    qtype,
                    zone: &zone,
                    query,
                },
            )
        };
        let outside = [
            cname("www.example.com", "www.other.test"),
            cname("www.other.test", "x.test"),
            a("www.other.test"),
        ];
        let walk = walk_in(&outside, "www.example.com", RecordType::A, Query::Whole);
        assert_eq!(
            (walk.end, walk.targets),
            (WalkEnd::Ended, targets(&["www.other.test"]))
        );
        assert_eq!(
            walked(&outside, "www.example.com", RecordType::A).end,
            WalkEnd::Crowded
        );

        let above = [dname("com", "net"), a("www.example.com")];
        let walk = walk_in(&above, "www.example.com", RecordType::A, Query::Whole);
        assert_eq!((walk.end, walk.targets), (WalkEnd::Ended, Vec::new()));
        assert_eq!(
            walked(&above, "www.example.com", RecordType::A).end,
            WalkEnd::Crowded
        );

        let behind = [
            cname("www.example.com", "t.example.com"),
            cname("t.example.com", "u.example.com"),
            a("t.example.com"),
        ];
        let walk = walk_in(&behind, "www.example.com", RecordType::ANY, Query::Whole);
        assert_eq!((walk.end, walk.targets), (WalkEnd::Ended, Vec::new()));
        assert_eq!(
            walked(&behind, "www.example.com", RecordType::ANY).end,
            WalkEnd::Crowded
        );
        let at_name = [
            cname("www.example.com", "t.example.com"),
            a("www.example.com"),
        ];
        assert_eq!(
            walk_in(&at_name, "www.example.com", RecordType::ANY, Query::Whole).end,
            WalkEnd::Crowded
        );
        let implied = [
            dname("old.example.com", "new.example.com"),
            cname("www.new.example.com", "x.example.com"),
            a("www.new.example.com"),
        ];
        assert_eq!(
            walk_in(
                &implied,
                "www.old.example.com",
                RecordType::ANY,
                Query::Whole
            )
            .end,
            WalkEnd::Crowded
        );

        let shortened = [
            cname("sub.example.com", "t.example.com"),
            cname("t.example.com", "u.example.com"),
            mx("t.example.com"),
        ];
        let walk = walk_in(
            &shortened,
            "sub.example.com",
            RecordType::A,
            Query::Shortened,
        );
        assert_eq!((walk.end, walk.targets), (WalkEnd::Ended, Vec::new()));
        assert_eq!(
            walk_in(&shortened, "sub.example.com", RecordType::A, Query::Whole).end,
            WalkEnd::Crowded
        );
    }

    /// In a zone the walk holds the reader's bound of twelve aliases in one reply. A crowded name
    /// past it is not read, and the walk is too long, where [`AliasWalk::of`] reads on to sixteen
    /// and finds it crowded. A crowded name inside the bound is read. The first version walked
    /// sixteen in a zone as well. Found by review.
    #[test]
    fn a_walk_in_a_zone_holds_the_bound_of_the_reader() {
        let zone = name("example.com");
        let hop = |n: usize| format!("h{n}.example.com");
        let crowded_at = |at: usize| -> Vec<Record<'static>> {
            let mut records: Vec<Record<'static>> =
                (0..14).map(|n| cname(&hop(n), &hop(n + 1))).collect();
            records.push(mx(&hop(at)));
            records
        };
        let asked = name(&hop(0));
        let in_zone = |records: &[Record<'static>]| {
            AliasWalk::in_zone(
                records,
                Asked {
                    name: &asked,
                    qtype: RecordType::A,
                    zone: &zone,
                    query: Query::Whole,
                },
            )
        };
        let past = crowded_at(13);
        let walk = in_zone(&past);
        assert_eq!(
            (walk.end, walk.targets.len()),
            (WalkEnd::TooLong, crate::step::MAX_ALIASES)
        );
        assert_eq!(walked(&past, &hop(0), RecordType::A).end, WalkEnd::Crowded);
        assert_eq!(in_zone(&crowded_at(11)).end, WalkEnd::Crowded);
    }

    /// Every answer over three names, each record a CNAME to one of them or an address, up to four
    /// records, in every order. The walk says the same in every order. Where it ended and no DNAME
    /// is in the answer, `ChainEnd` ends where the walk did. And a walk that cannot be read is an
    /// answer `cacheable` keeps nothing of, because both read one rule.
    #[test]
    fn the_walk_agrees_with_itself_the_chain_end_and_the_cache_over_small_answers() {
        let names = ["q.example", "t.example", "u.example"];
        let mut kinds: Vec<Record<'static>> = Vec::new();
        for owner in names {
            kinds.push(a(owner));
            for target in names {
                kinds.push(cname(owner, target));
            }
        }
        let question = Question {
            name: name("q.example"),
            qtype: RecordType::A,
            qclass: Class::IN,
        };
        let mut checked = 0;
        // Each set of up to four distinct record kinds, as a bit mask over the twelve.
        for mask in 0u32..(1 << kinds.len()) {
            if mask.count_ones() > 4 {
                continue;
            }
            let answers: Vec<Record<'static>> = (0..kinds.len())
                .filter(|bit| mask & (1 << bit) != 0)
                .map(|bit| kinds[bit].clone())
                .collect();
            let first = AliasWalk::of(&answers, &question);
            for order in orders(&answers) {
                assert_eq!(AliasWalk::of(&order, &question), first, "{order:?}");
            }
            let last = first
                .targets
                .last()
                .cloned()
                .unwrap_or_else(|| question.name.clone().into_owned());
            match (&first.end, ChainEnd::of(&answers, &question)) {
                (WalkEnd::Ended, ChainEnd::Terminal(at)) => assert_eq!(at, last, "{answers:?}"),
                (WalkEnd::Ended, ChainEnd::Looped { .. }) => {}
                (WalkEnd::Ambiguous, ChainEnd::Ambiguous { .. }) => {}
                // ChainEnd reads no data beside an alias.
                (WalkEnd::Crowded, _) => {}
                (walk, chain) => panic!("{walk:?} against {chain:?} for {answers:?}"),
            }
            if matches!(first.end, WalkEnd::Ambiguous | WalkEnd::Crowded) {
                let query =
                    dns_proto::Message::query(1, dns_proto::Opcode::QUERY, question.clone());
                let mut reply = dns_proto::Message::response_to(&query, 1232).into_owned();
                reply.answers = answers.clone();
                assert!(
                    crate::cacheable(&reply, &question).sets.is_empty(),
                    "{answers:?}"
                );
            }
            checked += 1;
        }
        assert!(checked > 700, "{checked} answers");
    }
}
