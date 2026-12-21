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

/// Of two targets of aliases at one name, the one the walk of the resolver follows: the first in the
/// canonical order of RFC 4034 section 6.1.
///
/// A name owns one CNAME (RFC 1034 section 3.6.2), but some name servers answer with two, each
/// pointing at a server of their own, and public resolvers follow one of them. Refusing the reply
/// made such a name answer SERVFAIL in the recursive mode alone. The order of the section still
/// decides nothing, because the choice reads the targets alone. The walk keeps the alias it follows
/// and drops the other, so the answer it builds holds one chain, and the readers after it, which
/// refuse two aliases at one name, never see two.
fn first_alias<'r, 'a>(known: Option<&'r Name<'a>>, target: &'r Name<'a>) -> &'r Name<'a> {
    match known {
        Some(known) if known.canonical_cmp(target).is_le() => known,
        _ => target,
    }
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
    let mut several = false;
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
                // Two aliases with two targets. The walk of the resolver follows the one that
                // `Step::read` follows ([`first_alias`]), and every other reader refuses the reply.
                Some(_) if zone.is_some() => {
                    several = true;
                    alias = Some(first_alias(alias, target));
                }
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
    // Below a DNAME, a name owns the one CNAME the DNAME implies, so a second one is a reply that
    // says two things, as before.
    if several {
        return Link::Broken;
    }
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
mod tests;
