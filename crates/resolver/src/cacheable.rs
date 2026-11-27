//! Which records from an upstream's answer may be remembered.
//!
//! The rule exists because an upstream can put anything in a reply. An answer
//! for `example.com` that also offers a new address for `bank.example` is the
//! classic cache poisoning attempt, and a resolver that stored the second
//! record would serve it to everybody who asked.
//!
//! The class travels with the question. An alias in one class does not carry a
//! query in another to a name it could not otherwise reach.
//!
//! The obvious rule is wrong. "Only records at or under the queried name"
//! throws away an ordinary alias: `www.example` is a CNAME to `cdn.other`, and
//! the address that answers the question lives under `cdn.other`, outside the
//! queried name. What works is to follow the chain the upstream itself
//! returned, and to accept nothing the chain did not reach.

use dns_proto::{Class, Message, Name, Question, RData, Rcode, Record, RecordType, Ttl};
use tadoru_core::{Denial, NegativeAnswer, RecordSet};

/// The longest alias chain a reply may contain.
///
/// A chain is a list of names in the answer section, so it cannot be longer
/// than the section itself, but a reply that points a name at itself makes a
/// loop rather than a long chain. Both are bounded here.
const MAX_CHAIN: usize = 16;

/// What is worth remembering from one reply.
#[derive(Debug, Default)]
pub struct Cacheable {
    /// Record sets, each stored at the name its own records are at.
    pub sets: Vec<RecordSet>,
    /// The denial at the end of the chain, when the reply was one.
    pub denial: Option<NegativeAnswer>,
}

/// The record sets from `reply` worth remembering for `question`.
///
/// Empty when there is nothing to keep, which is the answer for a query type
/// that must not be cached, for a reply that is not a plain positive answer,
/// and for a reply whose records the question never reached.
///
/// Only the answer section is read. The authority section holds the SOA of a negative answer, which
/// the cache stores under a different rule, and the additional section is a forwarder's least
/// trustworthy input and answers nothing it was asked.
pub fn cacheable(reply: &Message<'_>, question: &Question<'_>) -> Cacheable {
    // ANY asks for every type at a name, and a cached answer to it cannot say
    // whether it held every type or only the ones we happened to fetch. Serving
    // a subset as though it were complete is a wrong answer, so nothing from
    // such a reply is stored: not the reply, and not the records inside it. An
    // ANY response is not a statement that the absent types are absent.
    if question.qtype.is_query_only() {
        return Cacheable::default();
    }

    // A question for the RRSIG type is the same case in a smaller form. It asks for the signatures
    // over every type at a name, and an upstream can answer with some of them. Each signature is
    // kept inside the set it covers (`signed` below), so a set of the RRSIG type would be a second
    // copy of them that can disagree with the first.
    if question.qtype == RecordType::RRSIG {
        return Cacheable::default();
    }

    // A truncated reply is part of an answer. The client asks again over a
    // stream rather than returning one, so this is a guard rather than a case
    // that happens.
    //
    // NXDOMAIN joins NOERROR here, because it is an answer: the name does not
    // exist, and remembering that is the point of this file's other half.
    if reply.flags.truncated() || !matches!(reply.rcode(), Rcode::NOERROR | Rcode::NXDOMAIN) {
        return Cacheable::default();
    }

    // An answer whose aliases cannot be walked keeps nothing: two links at one name, or a name that
    // is an alias and owns other data, of any type and not only the one asked for. This reads the
    // link rule of the walk the pipeline reads, a DNAME included, so the cache and the scrub agree
    // on which answers have one chain (`alias_chain`). A chain past the bound is read below, link
    // by link. Found by review.
    if matches!(
        crate::AliasWalk::of(&reply.answers, question).end,
        crate::WalkEnd::Ambiguous | crate::WalkEnd::Crowded
    ) {
        return Cacheable::default();
    }

    let mut sets: Vec<RecordSet> = Vec::new();
    let mut wanted = question.name.clone();

    for _ in 0..MAX_CHAIN {
        // The aliases at the name the chain has reached. A CNAME is the only
        // record that can carry the chain on, and RFC 1034 section 3.6.2 allows
        // nothing beside one. They are read before the answer, because the two
        // together are a shape the guard below refuses.
        let aliases: Vec<&Record<'_>> = reply
            .answers
            .iter()
            .filter(|record| {
                record.name == wanted
                    && record.record_type() == RecordType::CNAME
                    && record.class == question.qclass
            })
            .collect();

        // The records of the type that was asked for, at the name the chain has
        // reached. This is the end of the chain when it is there.
        let direct = collect(reply, &wanted, question.qtype, question.qclass);

        // A name owns an alias or it owns other data, and never both. A reply
        // that holds an alias and the type asked for at one name is malformed,
        // and its two halves give different answers: whoever reads the records
        // first decides which. Keeping the direct records would drop the alias,
        // so the next query for this name would be answered out of the cache
        // with no chain in it, and blocking would never see the target the first
        // answer carried.
        // Nothing from such a reply is kept. Review found it.
        //
        // DNSSEC is the exception: a signature and a denial record sit beside a
        // CNAME legally (RFC 4035). A signature travels inside the set it covers
        // (`signed` below), and a question for its type ends above, so it is
        // never a type beside the alias here. A question for the NSEC type at an
        // alias still leaves this reply uncached rather than cached wrong.
        // `cache::NameEntry::insert` holds the same position for the same reason.
        if question.qtype != RecordType::CNAME && direct.is_some() && !aliases.is_empty() {
            return Cacheable::default();
        }

        if let Some(set) = direct {
            if question.qtype == RecordType::CNAME {
                // A CNAME that points at its own name answers nothing and is a
                // loop for whoever follows it. A name with two of them is a
                // reply the DNS does not allow (RFC 1034 section 3.6.2), and
                // storing both would leave whoever reads the set later to guess
                // between them. This branch is the one way into a set of
                // aliases, because it is the only place a query asks for them.
                if set.count() > 1 || points_at_itself(reply, &wanted) {
                    return Cacheable { sets, denial: None };
                }
            }
            let Some(set) = signed(reply, set) else {
                return Cacheable { sets, denial: None };
            };
            sets.push(set);
            return Cacheable { sets, denial: None };
        }

        // Otherwise the chain goes on, through the one alias it is allowed.
        let alias = match aliases[..] {
            // A DNAME above the name makes it an alias, and the reply sent no CNAME
            // for it (RFC 6672 section 5.3.1). The chain goes on at a name this does
            // not store a link to, so the links before it are kept and no denial: the
            // name is not denied, it is somewhere else. Read as a denial, such a reply
            // stored a NODATA for a name that has an answer. Found by review. A DNAME
            // whose rewrite of the name is too long is the same: the answer is
            // YXDOMAIN (RFC 6672 section 2.2), and a NODATA would say another thing.
            [] if crate::alias_chain::below_dname(&reply.answers, &wanted, question.qclass) => {
                return Cacheable { sets, denial: None };
            }
            // No alias and nothing of the type asked for. The chain ended here,
            // and a denial is what such a reply carries.
            [] => return denied(reply, question, &wanted, sets),
            [alias] => alias,
            // Two aliases at one name is a reply the DNS does not allow. Which of
            // them the chain follows would be a guess, and a cache that guessed
            // would serve both to whoever asked for the alias next.
            //
            // Reading it as a denial is a guess as well, and that is what this
            // branch did. It manufactured a NODATA, or an NXDOMAIN, for a
            // question the reply never answered. The denial then displaced the
            // alias this server already held for the name, because a denial of
            // one type says the name is not an alias. So one malformed reply
            // emptied a name. Nothing from such a reply is kept, which is the
            // position the guard above takes for the other malformed shape.
            // Review found it.
            _ => return Cacheable::default(),
        };
        // A record of type CNAME whose rdata is not one. Reading that as a
        // denial is the same guess, so the same answer: nothing is kept.
        let RData::Cname(target) = &alias.rdata else {
            return Cacheable::default();
        };

        // A name that points at itself is a loop, and a chain that returns to a
        // name it has already been to is the same thing with more steps.
        if *target == wanted || sets.iter().any(|set: &RecordSet| *set.name() == *target) {
            return Cacheable { sets, denial: None };
        }

        // One record is always a set, but this code path reads network input
        // and the crate does not panic on network input, whatever it knows.
        let Some(link) = RecordSet::new(vec![alias.clone().into_owned()]) else {
            return Cacheable { sets, denial: None };
        };
        let Some(link) = signed(reply, link) else {
            return Cacheable { sets, denial: None };
        };
        sets.push(link);
        wanted = target.clone().into_owned();
    }

    Cacheable { sets, denial: None }
}

/// The denial at the end of a chain that reached no answer.
///
/// Two shapes, and only one of them has a response code of its own. NXDOMAIN
/// says the name does not exist. NODATA has to be recognized by shape (RFC 2308
/// section 2.2): NOERROR, no answer of the type asked for, and an SOA in the
/// authority section.
///
/// A negative answer with no SOA is a bare denial where [`is_bare`] holds. RFC 2308 section 5
/// advises against keeping one, because nothing says how long it is good for. So it carries no
/// lifetime here (`ttl` is zero), and the cache keeps it for the time an operator sets, or not at
/// all. Its proof is the NSEC
/// and NSEC3 sets of the authority section, which the chase judges for a denial with no SOA too.
/// Any other negative answer with no usable SOA keeps no denial.
fn denied(
    reply: &Message<'_>,
    question: &Question<'_>,
    terminal: &Name<'_>,
    sets: Vec<RecordSet>,
) -> Cacheable {
    let rtype = match reply.rcode() {
        Rcode::NXDOMAIN => None,
        // NOERROR with nothing of the type asked for. The walk arrived here
        // because it found no answer, so the shape is already established.
        Rcode::NOERROR => Some(question.qtype),
        _ => return Cacheable { sets, denial: None },
    };

    // NXDOMAIN needs the zone above the name, and NODATA takes the name's own zone as well. An
    // SOA owned by exactly the denied name says that name is a zone apex, which is a name that
    // exists: an answer that denies its existence and carries its SOA contradicts itself. A
    // NODATA is the opposite, and the apex of a zone with no record of one type is the ordinary
    // case. Review found the first version taking either for both.
    let strictly_above = rtype.is_none();
    let Some((soa, ttl)) = authority_soa(reply, question.qclass, terminal, strictly_above) else {
        if !is_bare(reply, terminal, None) {
            return Cacheable { sets, denial: None };
        }
        // The answer section is empty, so `terminal` is the name asked and `sets` is empty.
        let evidence =
            crate::evidence::denial_evidence(reply, &Name::root(), None).unwrap_or_default();
        let denial = Denial::bare()
            .with_evidence(evidence)
            .unwrap_or_else(Denial::bare);
        return Cacheable {
            sets,
            denial: Some(NegativeAnswer {
                name: terminal.clone().into_owned(),
                class: question.qclass,
                rtype,
                denial,
                ttl: Ttl::ZERO,
            }),
        };
    };

    // The records that can prove the denial, owned inside the zone of its SOA, with the signatures
    // over that SOA. None of it is trusted here.
    let zone = soa.name.clone();
    let evidence = crate::evidence::denial_evidence(reply, &zone, Some(&zone)).unwrap_or_default();
    let unproved = Denial::new(soa);
    let denial = unproved.clone().with_evidence(evidence).unwrap_or(unproved);
    Cacheable {
        sets,
        denial: Some(NegativeAnswer {
            name: terminal.clone().into_owned(),
            class: question.qclass,
            rtype,
            denial,
            ttl,
        }),
    }
}

/// The SOA of a negative answer, with the lifetime it gives that answer.
///
/// RFC 2308 section 5: the smaller of the record's own time to live and the
/// MINIMUM field inside it. Section 4 redefined that field as exactly this, so
/// the two are two statements of the same thing and the smaller is the one to
/// believe.
///
/// The record has to be able to be the zone's, which RFC 2308 section 3 asks for and this took
/// on trust. The zone of a denied name is that name or one above it, so an SOA owned by anything
/// else is a record about another zone. Two things came out of taking any of them: the lifetime
/// of the denial was a number an upstream chose for a zone nobody asked about, and that zone's
/// SOA travelled to the client in the answer this rebuilds, where a stub reads it as the
/// authority for the name it asked. Found by review.
///
/// What this cannot do is prove which zone. The root is above every name, so an SOA owned by the
/// root passes for any denial, and nothing here holds the delegation chain that would say
/// otherwise. A validator checks a denial rather than believing it, and until it does this refuses
/// what cannot be the zone rather than proving what is.
///
/// `strictly_above` is for NXDOMAIN, where the owner cannot be the denied name itself.
fn authority_soa(
    reply: &Message<'_>,
    class: Class,
    denied: &Name<'_>,
    strictly_above: bool,
) -> Option<(Record<'static>, Ttl)> {
    let record = reply.authorities.iter().find(|record| {
        record.record_type() == RecordType::SOA
            && record.class == class
            && denied.is_subdomain_of(&record.name)
            && !(strictly_above && *denied == record.name)
    })?;
    let RData::Soa(soa) = &record.rdata else {
        return None;
    };

    let minimum = Ttl::new(soa.minimum)?;
    let ttl = record.ttl.min(minimum);
    Some((record.clone().into_owned(), ttl))
}

/// Whether `reply`, a NOERROR or an NXDOMAIN for `denied` with nothing of the type asked, is a bare
/// denial that the cache can keep.
///
/// - The answer section is empty. An alias chain with nothing at its end denies nothing, and the
///   chase of its target runs on the route of the target.
/// - The authority section holds no SOA, of any owner or class. A reply with an SOA that is not the
///   zone's is a suspect reply rather than a bare one, so nothing of it is kept.
/// - A NOERROR holds no NS record. With one, it is a referral (RFC 2308 section 2.2).
/// - An NXDOMAIN can hold the NS set of a zone above the name, which is the answer of type 4 of RFC
///   2308 section 2.1. Each NS record is owned by a name strictly above `denied`, and, where `zone`
///   names the zone asked, at or above it: the NS set of a cut below the zone asked is a
///   delegation, not the servers of the zone that denied the name. The forward
///   knows no zone, so it passes `None`.
/// - An NXDOMAIN holds no other record owned at or below `denied`: such a record says the name
///   exists, so the reply contradicts itself. An NSEC3 record and a signature over one are the
///   exception, because the owner of an NSEC3 is a hash and says nothing of a name that exists
///   (RFC 5155 section 7.2.8). A name can spell that hash, and its denial carries the NSEC3 at it.
///
/// The question is not read here. A forward checks the question of the reply before it reaches
/// this (`case::read_reply`), and the walk checks it in `Step::read`. So `denied` is the name the
/// caller asked.
pub(crate) fn is_bare(reply: &Message<'_>, denied: &Name<'_>, zone: Option<&Name<'_>>) -> bool {
    if !reply.answers.is_empty() {
        return false;
    }
    let nxdomain = match reply.rcode() {
        Rcode::NXDOMAIN => true,
        Rcode::NOERROR => false,
        _ => return false,
    };
    reply
        .authorities
        .iter()
        .all(|record| match (record.record_type(), &record.rdata) {
            (RecordType::SOA, _) => false,
            (RecordType::NS, _) => {
                nxdomain
                    && *denied != record.name
                    && denied.is_subdomain_of(&record.name)
                    && zone.is_none_or(|zone| zone.is_subdomain_of(&record.name))
            }
            (RecordType::NSEC3, _) => true,
            (_, RData::Rrsig(rrsig)) if rrsig.type_covered() == RecordType::NSEC3 => true,
            _ => !(nxdomain && record.name.is_subdomain_of(denied)),
        })
}

/// The records at one name, of one type, as a set.
///
/// Records of a type that was neither asked for nor part of the chain are left
/// behind. A name the chain reached is not an invitation to store everything
/// there: an upstream that answers an address query with an address and a mail
/// record has volunteered the second one, and nothing asked for it.
fn collect(
    reply: &Message<'_>,
    name: &Name<'_>,
    rtype: RecordType,
    class: Class,
) -> Option<RecordSet> {
    let records: Vec<Record<'static>> = reply
        .answers
        .iter()
        .filter(|record| {
            record.name == *name && record.record_type() == rtype && record.class == class
        })
        .map(|record| record.clone().into_owned())
        .collect();

    RecordSet::new(records)
}

/// The set with the RRSIG records over it from the answer section: at its owner, in its class, and
/// covering its type.
///
/// A signature over a set nobody kept is left behind, as `collect` leaves a record behind. What a
/// signature proves is not asked here. The validator asks that.
///
/// `None` where `RecordSet::with_signatures` refuses what this chose. The filter below is the rule
/// that method holds, so a refusal is a bug here, and the set is not kept rather than kept with
/// its signatures silently gone.
fn signed(reply: &Message<'_>, set: RecordSet) -> Option<RecordSet> {
    let signatures: Vec<Record<'static>> = reply
        .answers
        .iter()
        .filter(|record| {
            record.name == *set.name()
                && record.class == set.class()
                && matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == set.rtype())
        })
        .map(|record| record.clone().into_owned())
        .collect();
    if signatures.is_empty() {
        return Some(set);
    }
    set.with_signatures(signatures)
}

/// Whether any alias at `name` points back at `name`.
///
/// The class is not checked, because a loop in any class is a loop and this
/// only ever refuses to store something.
fn points_at_itself(reply: &Message<'_>, name: &Name<'_>) -> bool {
    reply.answers.iter().any(|record| {
        record.name == *name
            && matches!(&record.rdata, dns_proto::RData::Cname(target) if target == name)
    })
}

#[cfg(test)]
mod tests;
