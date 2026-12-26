//! Read one reply from a name server and say what it is.
//!
//! This is the part of the walk with no IO in it. It takes a reply and what went out, and it
//! answers with one of six outcomes: an answer, a referral, an alias to follow, a denial, a reason
//! to stop shortening the name, or nothing useful. It touches no socket and no store, so every rule
//! of the iterative walk is a test with a hand-written message.
//!
//! The tests run in one order, and the order is the rule. An alias comes first, then an answer,
//! then a denial, and a referral last. Read in another order, a resolver either loops or accepts
//! a lie.

use std::time::{Duration, Instant};

use dns_proto::{Class, Message, Name, RData, Rcode, Record, RecordType, Rewrite};
use tadoru_core::{Evidence, RecordSet};

use crate::delegation::{Delegation, Known, Signer, Source};

/// How many aliases one reply can lead the walk through before the reader calls it broken.
///
/// The walk's own bound on alias restarts is 12, CNAME and DNAME together, and a chain inside one
/// reply spends from the same count. So one reply that holds more than that is a chain the walk
/// refuses anyway. The walk counts the aliases this reader collects against its own bound.
pub(crate) const MAX_ALIASES: usize = 12;

/// The suffix of `forwarded` that owns `name`: one at or above it. A name of a `[[forward]]` is
/// that forward's to answer, of every type, DS included, as the pipeline routes a question there.
pub(crate) fn forward_owning<'f>(
    forwarded: &'f [Name<'static>],
    name: &Name<'_>,
) -> Option<&'f Name<'static>> {
    forwarded.iter().find(|suffix| name.is_subdomain_of(suffix))
}

/// Which of the two kinds of query went out.
///
/// A query that carries a shortened name asks whether a zone cut is there, rather than asking the
/// question. So an alias or an answer at that name says "stop
/// shortening" rather than "follow" or "done". Reading the two alike restarts the walk at an
/// alias of a name the client never asked about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Query {
    /// The name the walk works on, with the client's type.
    Whole,
    /// A name shorter than that, sent to find the next zone cut.
    Shortened,
}

/// What went out, which is what a reply is read against.
#[derive(Debug, Clone, Copy)]
pub struct Asked<'a> {
    /// The name that went out. For a shortened query that is the outbound name rather than the
    /// client's, and every rule below reads it.
    pub name: &'a Name<'a>,
    pub qtype: RecordType,
    /// The apex of the zone whose server was asked.
    pub zone: &'a Name<'a>,
    pub query: Query,
}

/// What one reply says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// A server of the zone answered for the name, with AA set. `records` is the answer as the
    /// client reads it: each alias this reply led through, then the records of the type asked for,
    /// each with the RRSIG records over it. `evidence` is the NSEC and NSEC3 sets of the authority
    /// section, which prove a wildcard answer where a signature says it is one.
    Answered {
        records: Vec<Record<'static>>,
        evidence: Evidence,
    },
    /// A zone further down, with the glue that survived the rules.
    Referred(Delegation),
    /// Follow this name and start again. `records` holds the aliases this reply led through, which
    /// stay in the client's answer. `evidence` is the NSEC and NSEC3 sets of the reply, which prove
    /// an alias that a wildcard made.
    Restart {
        effective: Name<'static>,
        records: Vec<Record<'static>>,
        evidence: Evidence,
    },
    /// The name does not exist, or holds nothing of this type. `records` holds the aliases that
    /// led to it, because a chain can end in a denial inside one reply (RFC 2308 section 2.1).
    Denied {
        denial: Denial,
        records: Vec<Record<'static>>,
    },
    /// The walk can stop shortening the name and ask the real question. Only a shortened query
    /// gets this, and it carries what the reply said about the outbound name so the walk can
    /// store it under that name and the fixed type.
    StopShortening(Intermediate),
    /// A DNAME rewrites the name into one past 255 octets. The answer is YXDOMAIN, with the DNAME
    /// and the aliases that led to it (RFC 6672 section 2.2). `evidence` is the NSEC and NSEC3
    /// sets of the reply, which prove an alias that a wildcard made.
    TooLong {
        records: Vec<Record<'static>>,
        evidence: Evidence,
    },
    /// This server said nothing about the name. Ask the next one.
    Useless(Useless),
}

/// What [`Step::read`] found, with how many aliases it followed to get there.
///
/// The count travels beside the step rather than being read back from its records. A CNAME record
/// in an answer can be the answer rather than a link, and a DNAME that overflows adds no CNAME at
/// all, so counting records missed an ANY question led through a DNAME and the rewrite that
/// overflowed. Found by review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    pub step: Step,
    /// Aliases followed inside this reply, CNAME and DNAME together, which the walk charges against
    /// its bound. A DNAME and the CNAME it implies are one alias.
    pub followed: usize,
}

/// A denial, with what the walk needs to store it and to say how far it reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    /// The name the denial is about. That is the end of the chain this reply led through, and for
    /// a shortened query it is the outbound name rather than the client's.
    ///
    /// The reach of an NXDOMAIN starts here (RFC 8020), and not at the zone that said it. The apex
    /// of that zone is the owner of `soa` where there is one. There is no field for it, because
    /// without an SOA nothing in the reply names it: the zone asked is where the walk sent the
    /// question, and the server can hold a zone below it. Review found the first version filling
    /// that gap with the zone asked.
    pub name: Name<'static>,
    pub kind: DenialKind,
    /// `None` where the server sent no SOA of that zone. The client gets the answer either way.
    /// A reply that held no SOA at all can be a bare denial ([`Denial::is_bare`]), which the cache
    /// keeps for the time the operator sets, because no record gives it a lifetime (RFC 2308
    /// section 5). A reply whose SOA the reader refused gives the cache nothing. The signatures
    /// over the SOA are inside the set.
    pub soa: Option<RecordSet>,
    /// The NSEC and NSEC3 sets that can prove the denial, each with its signatures. Nothing in it
    /// is trusted until the proof reader of denials says what it proves. With no SOA, the sets are
    /// those owned inside the zone asked, because no record names a zone below it. A missing SOA is
    /// not a missing proof.
    pub evidence: Evidence,
    /// Whether the reply that said it is a bare denial that the cache can keep: an empty answer
    /// section, no SOA of any kind, and no referral (`cacheable::is_bare`). `false` for one whose
    /// reply held an SOA that the reader refused. The reply of the walk drops what the reader
    /// refused, so this is what keeps the shape of the reply the server sent.
    /// Read through
    /// [`Denial::is_bare`], which also asks that `soa` is `None`.
    pub(crate) bare: bool,
}

impl Denial {
    /// Whether this is a bare denial that the cache can keep: no SOA, and a reply that its server
    /// sent with no SOA of any kind and no referral. A denial with an SOA is never bare.
    pub fn is_bare(&self) -> bool {
        self.bare && self.soa.is_none()
    }
}

/// What a reply to a shortened query said about the outbound name, which the walk stores before it
/// asks the real question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Intermediate {
    /// Records at the outbound name: an alias of it, or records of the fixed type.
    Records(Vec<Record<'static>>),
    /// The outbound name holds nothing of the fixed type. A denial of one type at one name rather
    /// than of the name, so the walk goes on below it.
    NoData(Denial),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenialKind {
    /// No name below this one exists either (RFC 8020).
    NoName,
    /// The name exists and holds nothing of this type.
    NoData,
}

/// Why a reply said nothing.
///
/// Named rather than a flag, because an operator reading a log line needs to know whether a
/// server sent a sideways referral or failed to answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Useless {
    /// A response code other than NOERROR and NXDOMAIN.
    Failed(Rcode),
    /// The question section is not the question that went out.
    OtherQuestion,
    /// An answer or a denial with AA clear, which is a server talking about a zone it does not
    /// hold.
    NotAuthoritative,
    /// No answer, no denial and no referral.
    Empty,
    /// NS records at two owners, which is two delegations in one message.
    TwoDelegations,
    /// A referral to the zone just asked or to one above it, which is a loop or a step back.
    NotDeeper,
    /// A referral to a zone the name is not inside.
    Sideways,
    /// Every server of a referral is an alias, which RFC 2181 section 10.3 leaves undefined.
    NoServers,
    /// An alias in the answer section that neither answers the question nor leads to its answer,
    /// with no SOA that makes the reply a NODATA. A server that repeats the alias that sent the walk
    /// to this name sends that. Not lame: the server holds the zone and answered something.
    Unrelated,
    /// Two aliases of one name with two targets, a chain that returns to a name, or a chain past
    /// [`MAX_ALIASES`]. So is a DNAME whose payload is not a name, and a CNAME beside a DNAME that
    /// disagrees with the one the DNAME implies.
    BrokenChain,
    /// The reply says the name exists and denies it in the same message.
    Contradicts,
}

impl Useless {
    /// Whether the reply says its server does not hold the zone it was asked about, which RFC
    /// 4697 section 2.2 calls lame.
    ///
    /// Three reasons say that. An answer or a denial without AA, a reply with nothing in it, and
    /// a referral to the zone asked or above it. Each is a server that the parent lists for the
    /// zone and that does not serve it. A failure code is not one of them. RFC 9520 reads it as a
    /// failed resolution, and it can pass once the server recovers.
    pub fn is_lame(&self) -> bool {
        matches!(self, Self::NotAuthoritative | Self::Empty | Self::NotDeeper)
    }
}

/// What the reader makes of an alias in the answer section that leads nowhere, with no SOA beside
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stray {
    /// Nothing: [`Useless::Unrelated`], so the walk asks the next server.
    Refuse,
    /// A NODATA of the name asked, the reading before the walk refused it.
    Deny,
}

impl Step {
    /// Read a reply against what went out.
    ///
    /// `now` is when the reply arrived, which is where the lifetime of a referral's records starts.
    pub fn read(reply: &Message<'_>, asked: Asked<'_>, now: Instant) -> Reading {
        Self::read_with(reply, asked, now, Stray::Refuse, &[])
    }

    /// [`Step::read`] for a walk that never follows an alias into a name of `forwarded`, the
    /// suffixes of the `[[forward]]` entries. A link to such a name is a restart there, as a link
    /// to a name outside the zone asked is, so nothing the reply says at or past that name is read.
    pub fn read_with_forwarded(
        reply: &Message<'_>,
        asked: Asked<'_>,
        now: Instant,
        forwarded: &[Name<'static>],
    ) -> Reading {
        Self::read_with(reply, asked, now, Stray::Refuse, forwarded)
    }

    /// [`Step::read_with_forwarded`], with the rule for an alias that leads nowhere given.
    /// `Stray::Deny` is the reading before [`Useless::Unrelated`], which the probes of a negative
    /// trust anchor keep so that their result does not move with the reader.
    pub(crate) fn read_with(
        reply: &Message<'_>,
        asked: Asked<'_>,
        now: Instant,
        stray: Stray,
        forwarded: &[Name<'static>],
    ) -> Reading {
        let useless = |why| Reading {
            step: Self::Useless(why),
            followed: 0,
        };
        if !answers_the_question(reply, asked) {
            return useless(Useless::OtherQuestion);
        }
        // YXDOMAIN is an answer in one case: a DNAME that rewrites the name past 255 octets, where
        // the server sends that code with the DNAME (RFC 6672 section 2.2). The first version read
        // every YXDOMAIN as a failure, so it refused the reply a compliant server sends. Found by
        // review.
        let rcode = reply.rcode();
        let answering = [Rcode::NOERROR, Rcode::NXDOMAIN, Rcode::YXDOMAIN];
        if !answering.contains(&rcode) {
            return useless(Useless::Failed(rcode));
        }
        // AA splits the reader in two. An alias, an answer and a denial count only with AA set.
        // So a CNAME in the answer section of a referral never sends the walk anywhere. A referral
        // is read on both sides, because a server that sets AA on one is common enough to meet.
        let mut followed = 0;
        let step = match reply.flags.authoritative() {
            true => authoritative(reply, asked, now, stray, forwarded, &mut followed),
            false => referral(reply, asked, now),
        };
        // Every record kept goes on with the signatures over it, so the walk's reply carries them
        // to the cache and to a client that set DO.
        let step = match step {
            Self::Answered { records, evidence } => Self::Answered {
                records: with_signatures(reply, records),
                evidence,
            },
            Self::Restart {
                effective,
                records,
                evidence,
            } => Self::Restart {
                effective,
                records: with_signatures(reply, records),
                evidence,
            },
            Self::Denied { denial, records } => Self::Denied {
                denial,
                records: with_signatures(reply, records),
            },
            Self::TooLong { records, evidence } => Self::TooLong {
                records: with_signatures(reply, records),
                evidence,
            },
            Self::StopShortening(Intermediate::Records(records)) => {
                Self::StopShortening(Intermediate::Records(with_signatures(reply, records)))
            }
            other => other,
        };
        // A YXDOMAIN beside anything but an overflowing DNAME is a failure. A reason the reader
        // already found stays, because it says more than the code does.
        match step {
            Self::TooLong { .. } | Self::Useless(_) => Reading { step, followed },
            _ if rcode == Rcode::YXDOMAIN => useless(Useless::Failed(rcode)),
            Self::StopShortening(_) => Reading { step, followed: 0 },
            _ => Reading { step, followed },
        }
    }
}

/// Whether the question section is the one question that went out, in class IN.
fn answers_the_question(reply: &Message<'_>, asked: Asked<'_>) -> bool {
    match reply.questions.as_slice() {
        [question] => {
            question.name == *asked.name
                && question.qtype == asked.qtype
                && question.qclass == Class::IN
        }
        _ => false,
    }
}

/// The alias, the answer and the denial, in that order.
fn authoritative(
    reply: &Message<'_>,
    asked: Asked<'_>,
    now: Instant,
    stray: Stray,
    forwarded: &[Name<'static>],
    followed: &mut usize,
) -> Step {
    let mut effective: Name<'static> = asked.name.clone().into_owned();
    let mut records: Vec<Record<'static>> = Vec::new();

    // The alias first. A question for a CNAME record, or for every type, is answered with a CNAME
    // at the name rather than led through it, because the alias is what the client asked for
    // (RFC 1034 section 4.3.2 step 3a).
    //
    // A DNAME is the other case. The server substitutes the name before it looks for the type, so
    // the type does not stop the rewrite (RFC 6672 section 3.2), and an ANY question follows it
    // like any other. A CNAME question stops at the CNAME the DNAME implies, because that CNAME is
    // what it asks for. The first version stopped an ANY question there too. Found by review.
    let stops_at_alias = asked.qtype == RecordType::CNAME || asked.qtype == RecordType::ANY;
    loop {
        let (link, target, implied) = match link_at(reply, &effective, asked.zone) {
            Link::None => break,
            Link::Broken => return Step::Useless(Useless::BrokenChain),
            Link::TooLong(dname) => {
                // The name exists through the DNAME, so an NXDOMAIN beside it says two things at
                // once. And the rewrite is one more alias, held to the same bound. Found by review.
                if reply.rcode() == Rcode::NXDOMAIN {
                    return Step::Useless(Useless::Contradicts);
                }
                if *followed == MAX_ALIASES {
                    return Step::Useless(Useless::BrokenChain);
                }
                // For a shortened query as well. The client's name is below the shortened one, so
                // its rewrite is longer still. Found by review.
                *followed += 1;
                push_new(&mut records, dname);
                return Step::TooLong {
                    records,
                    evidence: evidence_in(reply, asked.zone),
                };
            }
            // A plain alias at the name, for a question that asks for the alias. The answer below
            // takes it, and the checks on the way hold it as they hold any other record. An ANY
            // question whose alias leads into a name of a forward stops at that name instead, as
            // every other type does, so the pipeline reads the aliases before it as a hand-off.
            Link::Alias {
                implied: false,
                target,
                ..
            } if stops_at_alias
                && (asked.qtype == RecordType::CNAME
                    || forward_owning(forwarded, &target).is_none()) =>
            {
                break;
            }
            Link::Alias {
                link,
                target,
                implied,
            } => (link, target, implied),
        };
        // A shortened name is not the client's. A DNAME above it rewrites the client's name as
        // well, and the minimisation makes that rewrite from the DNAME. So the CNAME it implies for
        // the shortened name is not made at all. Found by review.
        if asked.query == Query::Shortened {
            let said = match implied {
                true => link.into_iter().take(1).collect(),
                false => link,
            };
            return Step::StopShortening(Intermediate::Records(said));
        }
        // A question for the alias, where the alias comes from a DNAME. The CNAME the DNAME implies
        // is the answer, and the reply need not carry it, so the answer below cannot find it. The
        // name exists through the DNAME, so an NXDOMAIN beside it says two things at once.
        if implied && asked.qtype == RecordType::CNAME {
            if reply.rcode() == Rcode::NXDOMAIN {
                return Step::Useless(Useless::Contradicts);
            }
            link.into_iter()
                .for_each(|record| push_new(&mut records, record));
            return Step::Answered {
                records,
                evidence: evidence_in(reply, asked.zone),
            };
        }
        // A chain that returns to a name it has been to is a loop, and one past the bound is a
        // chain the walk refuses anyway. The names it has been to are the owners of its CNAME
        // records. A DNAME's owner is not one of them, because a DNAME does not rewrite its owner.
        // Reading every owner refused a chain that reaches a DNAME's owner by another alias. Found
        // by review.
        let seen = target == *asked.name || aliases(&records).any(|owner| *owner == target);
        if seen || *followed == MAX_ALIASES {
            return Step::Useless(Useless::BrokenChain);
        }
        *followed += 1;
        link.into_iter()
            .for_each(|record| push_new(&mut records, record));
        // A server authoritative for the alias is not authoritative for a target outside its
        // zone. So what the reply says about that target is not read, and the walk asks again
        // from the closest delegation it knows. A target that a `[[forward]]` owns is not the
        // public tree's to answer either, inside the zone too, so the walk stops there.
        if !target.is_subdomain_of(asked.zone) || forward_owning(forwarded, &target).is_some() {
            return Step::Restart {
                effective: target,
                records,
                evidence: evidence_in(reply, asked.zone),
            };
        }
        effective = target;
    }

    // Then the answer: the records at the effective name of the type asked for, or of every type.
    let answer: Vec<Record<'static>> = reply
        .answers
        .iter()
        .filter(|record| {
            record.class == Class::IN
                && record.name == effective
                && (asked.qtype == RecordType::ANY || record.record_type() == asked.qtype)
        })
        .map(|record| record.clone().into_owned())
        .collect();
    if reply.rcode() == Rcode::NXDOMAIN && exists(reply, &effective) {
        return Step::Useless(Useless::Contradicts);
    }
    if !answer.is_empty() {
        if asked.query == Query::Shortened {
            return Step::StopShortening(Intermediate::Records(answer));
        }
        records.extend(answer);
        return Step::Answered {
            records,
            evidence: evidence_in(reply, asked.zone),
        };
    }

    // An NS set with no SOA and nothing of this type is a referral, and RFC 2308 section 2.2 reads
    // it as one whatever the AA bit says. A server that sets AA on a referral is wrong, and reading
    // its referral as a NODATA denies a name that exists. So the referral rules decide, and a
    // referral that breaks one says nothing. Review found the first version answering NODATA here.
    //
    // After an alias, a NOERROR with no SOA of the target's zone does not settle the target, NS
    // set or not. With one, it is a delegation of the target. Without one, it is a server that
    // stopped at its own alias. RFC 2308 section 2.2 can read that as a NODATA of the target, but
    // nothing in the reply proves it, and a signed zone sends no proof with it. So the walk asks
    // for the target from the closest delegation it knows (RFC 1034 section 5.3.3), at the cost of
    // one more walk down. Read as a NODATA, it gave a SERVFAIL for want of a proof in a signed
    // zone, and an alias with no address in an unsigned one: `outlook.cloud.microsoft` and the
    // server of its zone. The SOA that counts is one the denial below would keep: an SOA of a
    // parent or of another zone bounds no denial of the target, and made the same NODATA with no
    // SOA. Found by review.
    if reply.rcode() == Rcode::NOERROR
        && !records.is_empty()
        && soa_of(reply, &effective, asked.zone, DenialKind::NoData).is_none()
    {
        return Step::Restart {
            effective,
            records,
            evidence: evidence_in(reply, asked.zone),
        };
    }
    // With no alias at the name, an alias in the answer section that leads nowhere makes no NODATA
    // either. It is a server repeating the alias that sent the walk here, or answering another
    // question, so the walk asks the next server. Records of another type at the name stay a
    // NODATA, as before. A shortened query keeps the NODATA reading, which stops the shortening and
    // asks the whole name: refusing it could end the zone for a name it holds. Found by review.
    let has_soa = reply
        .authorities
        .iter()
        .any(|record| record.class == Class::IN && record.record_type() == RecordType::SOA);
    let has_ns = reply
        .authorities
        .iter()
        .any(|record| record.class == Class::IN && record.record_type() == RecordType::NS);
    let stray_alias = reply.answers.iter().any(|record| {
        record.class == Class::IN
            && matches!(record.record_type(), RecordType::CNAME | RecordType::DNAME)
    });
    if reply.rcode() == Rcode::NOERROR && !has_soa && records.is_empty() {
        let refuse = stray == Stray::Refuse && asked.query == Query::Whole;
        match (has_ns, stray_alias && refuse) {
            (true, _) => return referral(reply, asked, now),
            (false, true) => return Step::Useless(Useless::Unrelated),
            // A NODATA with no SOA (RFC 2308 section 2.2, type 3).
            (false, false) => {}
        }
    }

    // Then a denial. NXDOMAIN says the name does not exist. NOERROR with nothing of this type is
    // NODATA: an SOA in the authority section says how long it lasts, and a reply with no alias,
    // nothing of this type, and neither an SOA nor an NS set is NODATA as well (RFC 2308 section
    // 2.2). After an alias, only the first of the two reaches here.
    let kind = match reply.rcode() {
        Rcode::NXDOMAIN => DenialKind::NoName,
        _ => DenialKind::NoData,
    };
    let soa = soa_of(reply, &effective, asked.zone, kind);
    // From the zone of the SOA, which holds the denied name, rather than from the zone asked. A
    // server of `com` that also answers for `example.com` must not attach its proof of `bank.com`.
    // With no SOA, from the zone asked, so a signed bare denial keeps its proof: the first version
    // kept none, and the chase then read a missing proof.
    let evidence = match &soa {
        Some(soa) => evidence_in(reply, soa.name()),
        None => evidence_in(reply, asked.zone),
    };
    let bare = soa.is_none() && crate::cacheable::is_bare(reply, &effective, Some(asked.zone));
    let denial = Denial {
        name: effective,
        kind,
        soa,
        evidence,
        bare,
    };
    // At a shortened name, a NODATA says the name exists and holds nothing of the fixed type. That
    // proves the zone asked holds the name, so there is no cut there, and RFC 9156 section 3 has
    // the walk stop shortening. Returning it as a denial ends the walk with an answer about a name
    // the client never asked about. Found by review.
    if asked.query == Query::Shortened && kind == DenialKind::NoData {
        return Step::StopShortening(Intermediate::NoData(denial));
    }
    Step::Denied { denial, records }
}

/// Whether the reply shows `name` exists. A record owned by it in the answer section does, and so
/// does an SOA or an NS set owned by it in the authority section: the first says `name` is the apex
/// of a zone, and the second says a zone is cut there.
///
/// An NXDOMAIN beside any of them denies a name the same message proves. Testing only the type
/// asked for let an NXDOMAIN beside a record of another type stand. Found by review.
///
/// An alias counts as well. After a chain the reader has left the name that owns one, so the only
/// alias this finds is one a question for the alias, or for every type, did not follow. The server
/// did not follow it either (RFC 1034 section 4.3.2 step 3a), so its NXDOMAIN is about the alias
/// itself rather than about the target. The first version exempted it on the reading of RFC 2308
/// section 2.1 that suits a followed chain. Review found that too.
fn exists(reply: &Message<'_>, name: &Name<'_>) -> bool {
    let owned = reply
        .answers
        .iter()
        .any(|record| record.class == Class::IN && record.name == *name);
    let cut = reply.authorities.iter().any(|record| {
        let rtype = record.record_type();
        record.class == Class::IN
            && (rtype == RecordType::SOA || rtype == RecordType::NS)
            && record.name == *name
    });
    owned || cut
}

/// What the answer section says `name` is an alias of.
enum Alias<'r, 'a> {
    None,
    One(&'r Record<'a>),
    /// Two aliases of one name with two targets, and the one the walk follows. A name owns one
    /// CNAME (RFC 1034 section 3.6.2), but some name servers send two, and public resolvers follow
    /// one of them. The walk follows the target first in the canonical order
    /// (as `alias_chain` chooses it), so the order of the section decides nothing, and it
    /// keeps that alias alone. Refused, such a reply made the name answer SERVFAIL in the recursive
    /// mode alone. Below a DNAME the reply is still refused.
    Many(&'r Record<'a>),
}

fn alias_at<'r, 'a>(reply: &'r Message<'a>, name: &Name<'_>) -> Alias<'r, 'a> {
    let mut found: Option<&'r Record<'a>> = None;
    let mut several = false;
    for record in reply.answers.iter().filter(|record| {
        record.class == Class::IN
            && record.record_type() == RecordType::CNAME
            && record.name == *name
    }) {
        match found {
            None => found = Some(record),
            // The same alias twice is one alias, and a reply that repeats itself is not lying.
            Some(first) if first.rdata == record.rdata => {}
            Some(first) => {
                several = true;
                found = Some(match (&first.rdata, &record.rdata) {
                    (RData::Cname(known), RData::Cname(target))
                        if target.canonical_cmp(known).is_lt() =>
                    {
                        record
                    }
                    (RData::Cname(_), RData::Cname(_)) => first,
                    // A record of the type whose payload is not a name has no target. It stays
                    // the one found, so the link below refuses it whatever the order.
                    (RData::Cname(_), _) => record,
                    _ => first,
                });
            }
        }
    }
    match (found, several) {
        (Some(record), false) => Alias::One(record),
        (Some(record), true) => Alias::Many(record),
        (None, _) => Alias::None,
    }
}

/// The next link of the chain at `name`.
enum Link {
    None,
    /// Two aliases with two targets, or a DNAME the reader cannot read.
    Broken,
    /// A DNAME rewrites `name` past 255 octets, and this is the DNAME.
    TooLong(Record<'static>),
    /// An alias to `target`. `link` is what the client's answer gains: the CNAME, with the DNAME
    /// first where one `implied` it.
    Alias {
        link: Vec<Record<'static>>,
        target: Name<'static>,
        implied: bool,
    },
}

/// What the reply says `name` leads to: a DNAME above it first, then a CNAME at it.
///
/// A DNAME comes first. It rewrites every name strictly below its owner and never the owner
/// itself (RFC 6672 section 2.3), and a name below it exists only through it. One owned above the
/// zone asked is another zone's data, and this server does not speak for it.
///
/// The CNAME the DNAME implies goes in the answer whether the server sent it or not, because a
/// recursive server synthesizes it for its clients (RFC 6672 section 3.4). Where the server
/// sent a CNAME at the name, it has to be the one the DNAME implies, or the reply says two things
/// about one name. The implied CNAME carries the DNAME's time to live, which is what RFC 6672
/// section 3.1 gives the one a server synthesizes.
fn link_at(reply: &Message<'_>, name: &Name<'_>, zone: &Name<'_>) -> Link {
    let alias = alias_at(reply, name);
    let mut found: Option<(&Record<'_>, Name<'static>)> = None;
    for record in reply.answers.iter().filter(|record| {
        record.class == Class::IN
            && record.record_type() == RecordType::DNAME
            && record.name != *name
            && name.is_subdomain_of(&record.name)
            && record.name.is_subdomain_of(zone)
    }) {
        let Some(target) = dname_target(&record.rdata) else {
            return Link::Broken;
        };
        match &found {
            None => found = Some((record, target)),
            // The same DNAME twice is one DNAME.
            Some((first, known)) if first.name == record.name && *known == target => {}
            Some(_) => return Link::Broken,
        }
    }
    let Some((dname, to)) = found else {
        return match alias {
            Alias::None => Link::None,
            Alias::One(record) | Alias::Many(record) => match &record.rdata {
                RData::Cname(target) => Link::Alias {
                    link: vec![record.clone().into_owned()],
                    target: target.clone().into_owned(),
                    implied: false,
                },
                _ => Link::Broken,
            },
        };
    };
    let target = match name.rewritten(&dname.name, &to) {
        Rewrite::Into(target) => target,
        // A server that finds the rewrite too long stops there and synthesizes nothing (RFC 6672
        // section 3.2). So a CNAME at the name beside it is a reply that says two things.
        Rewrite::TooLong => {
            return match alias {
                Alias::None => Link::TooLong(dname.clone().into_owned()),
                Alias::One(_) | Alias::Many(_) => Link::Broken,
            };
        }
        // The filter above keeps only a DNAME strictly above the name.
        Rewrite::NotBelow => return Link::Broken,
    };
    let cname = match alias {
        Alias::None => Record::new(
            name.clone().into_owned(),
            Class::IN,
            dname.ttl,
            RData::Cname(target.clone()),
        ),
        Alias::One(record) if matches!(&record.rdata, RData::Cname(sent) if *sent == target) => {
            record.clone().into_owned()
        }
        Alias::One(_) | Alias::Many(_) => return Link::Broken,
    };
    Link::Alias {
        link: vec![dname.clone().into_owned(), cname],
        target,
        implied: true,
    }
}

/// The name a DNAME points at.
///
/// `dns-proto` types a DNAME whose payload is one name. A DNAME it keeps opaque holds something
/// else, such as bytes after the name, and following it is a guess. So it has no target.
pub(crate) fn dname_target(rdata: &RData<'_>) -> Option<Name<'static>> {
    match rdata {
        RData::Dname(target) => Some(target.clone().into_owned()),
        _ => None,
    }
}

/// The names a chain passed through, which are the owners of its CNAME records.
fn aliases<'r>(records: &'r [Record<'static>]) -> impl Iterator<Item = &'r Name<'static>> {
    records
        .iter()
        .filter(|record| record.record_type() == RecordType::CNAME)
        .map(|record| &record.name)
}

/// Add `record` to the answer unless it is there already. One DNAME can imply the aliases of
/// several names of one chain, and the answer carries it once.
fn push_new(records: &mut Vec<Record<'static>>, record: Record<'static>) {
    if !records.contains(&record) {
        records.push(record);
    }
}

/// The SOA of the zone that denied `denied`, as a set.
///
/// The owner has to be the apex of a zone that holds the denied name, and a zone this server
/// speaks for. So it is at or above the denied name, and at or below the zone asked. An NXDOMAIN
/// takes an owner strictly above the name: an SOA at the denied name says that name is an apex,
/// which is a name that exists. `resolver::cacheable` holds the same rule for a forwarded answer.
fn soa_of(
    reply: &Message<'_>,
    denied: &Name<'_>,
    zone: &Name<'_>,
    kind: DenialKind,
) -> Option<RecordSet> {
    let record = reply.authorities.iter().find(|record| {
        record.class == Class::IN
            && record.record_type() == RecordType::SOA
            && denied.is_subdomain_of(&record.name)
            && record.name.is_subdomain_of(zone)
            && !(kind == DenialKind::NoName && record.name == *denied)
    })?;
    let signatures = reply
        .authorities
        .iter()
        .filter(|signature| {
            signature.class == record.class
                && signature.name == record.name
                && matches!(&signature.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == RecordType::SOA)
        })
        .map(|signature| signature.clone().into_owned())
        .collect();
    RecordSet::new(vec![record.clone().into_owned()])?.with_signatures(signatures)
}

/// The NSEC and NSEC3 sets of the authority section owned inside `zone`, each with its signatures.
/// Empty where there are none.
fn evidence_in(reply: &Message<'_>, zone: &Name<'_>) -> Evidence {
    crate::evidence::denial_evidence(reply, zone, None).unwrap_or_default()
}

/// Each record of `records` with the RRSIG records of the answer section over it: at its owner, in
/// its class, covering its type. A signature over a record nobody kept stays behind, and a
/// signature already among the records is not added twice.
fn with_signatures(reply: &Message<'_>, mut records: Vec<Record<'static>>) -> Vec<Record<'static>> {
    let signatures: Vec<Record<'static>> = reply
        .answers
        .iter()
        .filter(|signature| {
            let RData::Rrsig(rrsig) = &signature.rdata else {
                return false;
            };
            records.iter().any(|record| {
                record.name == signature.name
                    && record.class == signature.class
                    && record.record_type() == rrsig.type_covered()
            })
        })
        .map(|signature| signature.clone().into_owned())
        .collect();
    for signature in signatures {
        push_new(&mut records, signature);
    }
    records
}

/// The referral, and the rules it has to pass.
fn referral(reply: &Message<'_>, asked: Asked<'_>, now: Instant) -> Step {
    let servers: Vec<&Record<'_>> = reply
        .authorities
        .iter()
        .filter(|record| record.class == Class::IN && record.record_type() == RecordType::NS)
        .collect();
    let has_soa = reply
        .authorities
        .iter()
        .any(|record| record.class == Class::IN && record.record_type() == RecordType::SOA);

    // A referral is NOERROR, NS records and no SOA. The SOA is what makes a reply a denial, so one
    // beside the NS records is a denial without AA rather than a referral.
    let Some(first) = servers.first() else {
        let says_something =
            !reply.answers.is_empty() || has_soa || reply.rcode() == Rcode::NXDOMAIN;
        return Step::Useless(match says_something {
            true => Useless::NotAuthoritative,
            false => Useless::Empty,
        });
    };
    if has_soa || reply.rcode() != Rcode::NOERROR {
        return Step::Useless(Useless::NotAuthoritative);
    }

    // One NS set at one owner. The owner is the apex of the child zone.
    let apex = &first.name;
    if servers.iter().any(|record| record.name != *apex) {
        return Step::Useless(Useless::TwoDelegations);
    }
    // Strictly below the zone asked, so every referral goes one cut deeper. And an ancestor of the
    // name, the name itself included, so the walk stays inside the namespace it asked about.
    if *apex == *asked.zone || !apex.is_subdomain_of(asked.zone) {
        return Step::Useless(Useless::NotDeeper);
    }
    if !asked.name.is_subdomain_of(apex) {
        return Step::Useless(Useless::Sideways);
    }

    // A server whose own name the reply shows to be an alias is dropped. RFC 2181 section 10.3
    // says an NS record points at a name with addresses, and an alias there has no meaning.
    let usable: Vec<Record<'static>> = servers
        .iter()
        .filter(|record| match &record.rdata {
            RData::Ns(target) => !is_alias(reply, target),
            _ => false,
        })
        .map(|record| (*record).clone().into_owned())
        .collect();
    let Some(set) = RecordSet::new(usable) else {
        return Step::Useless(Useless::NoServers);
    };
    let targets: Vec<&Name<'static>> = set
        .rdata()
        .iter()
        .filter_map(|rdata| match rdata {
            RData::Ns(target) => Some(target),
            _ => None,
        })
        .collect();

    let addresses = glue(reply, asked.zone, &targets)
        .into_iter()
        .map(|set| Known::arrived(set, now, Source::Additional))
        .collect();
    let servers = Known::arrived(set, now, Source::Parent);
    let signer = signer_of(reply, apex, asked.zone, now);
    // The rules above are the constructor's own, so a refusal here is a rule the two disagree on.
    // Saying nothing is the safe reading of that.
    let delegation = Delegation::new(apex.clone().into_owned(), servers, addresses)
        .and_then(|delegation| delegation.with_signer(signer));
    match delegation {
        Some(delegation) => Step::Referred(delegation),
        None => Step::Useless(Useless::NoServers),
    }
}

/// What the authority section of a referral says about signing at the cut.
///
/// The child's DS set, with the signatures over it, where the parent sent one. Otherwise the sets
/// that can prove it has none: the NSEC at the child's apex, which is the parent's NSEC of the
/// delegation point (RFC 4035 section 5.2), and the NSEC3 sets. Otherwise nothing. None of it is
/// trusted here: a chase checks it with the parent's keys. A server speaks for its own zone, so the
/// sets are owned inside the zone asked, and in class IN.
fn signer_of(reply: &Message<'_>, apex: &Name<'_>, zone: &Name<'_>, now: Instant) -> Signer {
    let found = crate::evidence::Found::of(reply, zone);
    if let Some(ds) = found.set(apex, RecordType::DS) {
        let expires_at = signed_expiry(now, &ds);
        return Signer::Signed {
            ds: Known::new(ds, expires_at, Source::Parent),
        };
    }
    let proves_no_ds = |owner: &Name<'_>, rtype: RecordType| {
        rtype == RecordType::NSEC3 || (rtype == RecordType::NSEC && owner == apex)
    };
    let sets: Vec<RecordSet> = found.denials(proves_no_ds);
    let expires_at = sets.iter().map(|set| signed_expiry(now, set)).min();
    match (Evidence::new(sets, vec![]), expires_at) {
        (Some(evidence), Some(expires_at)) => Signer::Unsigned {
            evidence: Known::new(evidence, expires_at, Source::Parent),
        },
        _ => Signer::Unknown,
    }
}

/// When a set with signatures stops being usable: after its own TTL, and never later than the
/// smallest original TTL of its signatures, from its arrival. The wire TTL is not signed, and the
/// original TTL is (RFC 4035 section 5.3.3). An original TTL with its high bit set is zero (RFC
/// 2181 section 8).
pub(crate) fn signed_expiry(now: Instant, set: &RecordSet) -> Instant {
    let original = set
        .signatures()
        .iter()
        .map(|rrsig| match rrsig.original_ttl() {
            ttl if ttl > dns_proto::Ttl::MAX => 0,
            ttl => ttl,
        })
        .min();
    let seconds = match original {
        Some(original) => set.ttl().seconds().min(original),
        None => set.ttl().seconds(),
    };
    now.checked_add(Duration::from_secs(u64::from(seconds)))
        .unwrap_or(now)
}

/// The NS set a zone gave about itself in an authoritative reply, with the glue that goes with it.
///
/// Stored at a higher rank than the parent's referral, so a zone's answer for one name improves the
/// delegation for every later name in it (RFC 2181 section 5.4.1). An NS set in the answer section
/// of a question for the zone's own NS records is `Source::Answer`. One in the authority section is
/// `Source::Zone`.
///
/// Only the set owned by the zone asked. A server of that zone that answers for a zone below it
/// holds that zone as well, but the store checks every set against the zone that sent it, and this
/// reply came from a server of the zone asked. The walk meets the child's own set when it asks the
/// child. The rules of a referral hold otherwise: class IN, a server shown to be an alias dropped,
/// and glue kept only for a named server at or below the apex.
///
/// Read after [`Step::read`] said the reply is an answer, a denial or an alias, which is what makes
/// its question and its response code the ones that went out.
pub(crate) fn own_servers(
    reply: &Message<'_>,
    asked: Asked<'_>,
    now: Instant,
) -> Option<Delegation> {
    if !reply.flags.authoritative() {
        return None;
    }
    let zone = asked.zone;
    let owned = |record: &&Record<'_>| {
        record.class == Class::IN && record.record_type() == RecordType::NS && record.name == *zone
    };
    let asked_for_them = asked.qtype == RecordType::NS && *asked.name == *zone;
    let (records, source): (Vec<&Record<'_>>, Source) = match asked_for_them {
        true => (reply.answers.iter().filter(owned).collect(), Source::Answer),
        false => (
            reply.authorities.iter().filter(owned).collect(),
            Source::Zone,
        ),
    };
    let usable: Vec<Record<'static>> = records
        .into_iter()
        .filter(|record| matches!(&record.rdata, RData::Ns(target) if !is_alias(reply, target)))
        .map(|record| record.clone().into_owned())
        .collect();
    let set = RecordSet::new(usable)?;
    let targets: Vec<&Name<'static>> = set
        .rdata()
        .iter()
        .filter_map(|rdata| match rdata {
            RData::Ns(target) => Some(target),
            _ => None,
        })
        .collect();
    let addresses = glue(reply, zone, &targets)
        .into_iter()
        .map(|set| Known::arrived(set, now, Source::Additional))
        .collect();
    let servers = Known::arrived(set, now, source);
    Delegation::new(zone.clone().into_owned(), servers, addresses)
}

/// Whether any section of the reply shows `name` to be an alias.
///
/// A CNAME at the name is one. So is a DNAME strictly above it, because a DNAME rewrites every
/// name below its owner (RFC 6672 section 2.3), and such a name is an alias of the rewritten one.
/// Found by review.
pub(crate) fn is_alias(reply: &Message<'_>, name: &Name<'_>) -> bool {
    reply
        .answers
        .iter()
        .chain(&reply.authorities)
        .chain(&reply.additionals)
        .any(|record| {
            let rtype = record.record_type();
            record.class == Class::IN
                && ((rtype == RecordType::CNAME && record.name == *name)
                    || (rtype == RecordType::DNAME
                        && record.name != *name
                        && name.is_subdomain_of(&record.name)))
        })
}

/// The address records of a reply that the rules keep, one set per name and type.
///
/// Two conditions. The owner is one of the servers the NS set names, which refuses an address for
/// a name nobody delegated to. And the owner is at or below `zone`, the zone of the server that
/// sent the reply, which is the bailiwick rule. A server of that zone can say what it likes about a
/// name in it, so its word on an address there costs nothing new. An address for a name outside
/// that zone is another zone's data, and a server named there is used by name and resolved on its
/// own.
///
/// So sibling glue is kept: an address for a server outside the child zone but inside the parent,
/// which RFC 9471 section 2.2 names. The first version kept glue under the child apex alone, and a
/// live run found `com` unreachable. The root's referral to `com` names `a.gtld-servers.net`, whose
/// zone is served from `nstld.com`, which is back inside `com`. Only the parent's glue breaks that
/// circle, and every other resolver reads it.
///
/// A server inside the child zone with no address here is left in the NS set with none. RFC 9471
/// section 3 says the referral is broken, but another server of the set can still answer, so the
/// walk reads it as one server it cannot use rather than as a failure.
pub(crate) fn glue(
    reply: &Message<'_>,
    zone: &Name<'_>,
    targets: &[&Name<'static>],
) -> Vec<RecordSet> {
    let mut groups: Vec<Vec<Record<'static>>> = Vec::new();
    let kept = reply.additionals.iter().filter(|record| {
        let rtype = record.record_type();
        record.class == Class::IN
            && (rtype == RecordType::A || rtype == RecordType::AAAA)
            && record.name.is_subdomain_of(zone)
            && targets.iter().any(|target| **target == record.name)
    });
    for record in kept {
        let group = groups.iter_mut().find(|group| {
            group.first().is_some_and(|first| {
                first.name == record.name && first.record_type() == record.record_type()
            })
        });
        match group {
            Some(group) => group.push(record.clone().into_owned()),
            None => groups.push(vec![record.clone().into_owned()]),
        }
    }
    groups.into_iter().filter_map(RecordSet::new).collect()
}

#[cfg(test)]
mod tests;
