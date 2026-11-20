//! Read one reply from a name server and say what it is.
//!
//! This is the part of the walk with no IO in it. It takes a reply and what went out, and it
//! answers with one of six outcomes: an answer, a referral, an alias to follow, a denial, a reason
//! to stop shortening the name, or nothing useful. It touches no socket and no store, so every
//! rule of `docs/05-recursive-resolver/01-iterative-resolution.md` is a test with a hand-written
//! message.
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

/// Which of the two kinds of query went out.
///
/// A query that carries a shortened name asks whether a zone cut is there, rather than asking the
/// question (`03-qname-minimization.md`). So an alias or an answer at that name says "stop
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
    /// section, which prove a wildcard answer where a signature says it is one
    /// (`07-dnssec-validation/03-denial-of-existence.md`).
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
    /// store it under that name and the fixed type (`03-qname-minimization.md`).
    StopShortening(Intermediate),
    /// A DNAME rewrites the name into one past 255 octets. The answer is YXDOMAIN, with the DNAME
    /// and the aliases that led to it (RFC 6672 section 2.2).
    TooLong { records: Vec<Record<'static>> },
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
    /// The NSEC and NSEC3 sets that can prove the denial, each with its signatures. Nothing in it is
    /// trusted until the proof reader of `07-dnssec-validation/03-denial-of-existence.md` says what
    /// it proves. With no SOA, the sets are those owned inside the zone asked, because no record
    /// names a zone below it. A missing SOA is not a missing proof.
    pub evidence: Evidence,
    /// Whether the reply that said it is a bare denial that the cache can keep: an empty answer
    /// section, no SOA of any kind, and no referral (`cacheable::is_bare`). `false` for one whose
    /// reply held an SOA that the reader refused. The reply of the walk drops what the reader
    /// refused, so this is what keeps the shape of the reply the server sent
    /// (`11-console-parity/05-resolver-and-forwarders.md`, "A bare denial"). Read through
    /// [`Denial::is_bare`], which also asks that `soa` is `None`.
    pub(crate) bare: bool,
}

impl Denial {
    /// Whether this is a bare denial that the cache can keep: no SOA, and a reply that its server
    /// sent with no SOA of any kind and no referral. A denial with an SOA is never bare
    /// (review BT-A-005).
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
        Self::read_with(reply, asked, now, Stray::Refuse)
    }

    /// [`Step::read`], with the rule for an alias that leads nowhere given. `Stray::Deny` is the
    /// reading before [`Useless::Unrelated`], which the probes of a negative trust anchor keep so
    /// that their result does not move with the reader.
    pub(crate) fn read_with(
        reply: &Message<'_>,
        asked: Asked<'_>,
        now: Instant,
        stray: Stray,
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
            true => authoritative(reply, asked, now, stray, &mut followed),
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
            Self::TooLong { records } => Self::TooLong {
                records: with_signatures(reply, records),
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
                return Step::TooLong { records };
            }
            // A plain alias at the name, for a question that asks for the alias. The answer below
            // takes it, and the checks on the way hold it as they hold any other record.
            Link::Alias { implied: false, .. } if stops_at_alias => break,
            Link::Alias {
                link,
                target,
                implied,
            } => (link, target, implied),
        };
        // A shortened name is not the client's. A DNAME above it rewrites the client's name as
        // well, and `03-qname-minimization.md` makes that rewrite from the DNAME. So the CNAME it
        // implies for the shortened name is not made at all. Found by review.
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
        // from the closest delegation it knows.
        if !target.is_subdomain_of(asked.zone) {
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
    // question, so the walk asks the next server. Found by the plan pass. Records of another type
    // at the name stay a NODATA, as before. A shortened query keeps the NODATA reading, which stops
    // the shortening and asks the whole name: refusing it could end the zone for a name it holds.
    // Found by review.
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
    // kept none, and the chase then read a missing proof (review BT-P-002).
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
    /// Two aliases of one name with two targets. A name owns one CNAME (RFC 1034 section 3.6.2),
    /// and which of two the walk followed would be the order of the section.
    Many,
}

fn alias_at<'r, 'a>(reply: &'r Message<'a>, name: &Name<'_>) -> Alias<'r, 'a> {
    let mut found: Option<&'r Record<'a>> = None;
    for record in reply.answers.iter().filter(|record| {
        record.class == Class::IN
            && record.record_type() == RecordType::CNAME
            && record.name == *name
    }) {
        match found {
            None => found = Some(record),
            // The same alias twice is one alias, and a reply that repeats itself is not lying.
            Some(first) if first.rdata == record.rdata => {}
            Some(_) => return Alias::Many,
        }
    }
    match found {
        Some(record) => Alias::One(record),
        None => Alias::None,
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
            Alias::Many => Link::Broken,
            Alias::One(record) => match &record.rdata {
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
                Alias::One(_) | Alias::Many => Link::Broken,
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
        Alias::One(_) | Alias::Many => return Link::Broken,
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

/// What the authority section of a referral says about signing at the cut
/// (`07-dnssec-validation/01-chain-of-trust.md`).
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
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Opcode, Question, Soa, Ttl};
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).expect("a name this test wrote")
    }

    fn ttl(seconds: u32) -> Ttl {
        Ttl::new(seconds).expect("a lifetime this test wrote")
    }

    fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
        Record::new(name(owner), Class::IN, ttl(300), rdata)
    }

    fn a(owner: &str, address: [u8; 4]) -> Record<'static> {
        record(owner, RData::A(Ipv4Addr::from(address)))
    }

    fn aaaa(owner: &str) -> Record<'static> {
        record(owner, RData::Aaaa(Ipv6Addr::LOCALHOST))
    }

    fn cname(owner: &str, target: &str) -> Record<'static> {
        record(owner, RData::Cname(name(target)))
    }

    fn ns(owner: &str, target: &str) -> Record<'static> {
        Record::new(
            name(owner),
            Class::IN,
            ttl(172_800),
            RData::Ns(name(target)),
        )
    }

    fn soa(owner: &str) -> Record<'static> {
        record(
            owner,
            RData::Soa(Soa {
                mname: name("ns1.example.com"),
                rname: name("hostmaster.example.com"),
                serial: 1,
                refresh: 7200,
                retry: 3600,
                expire: 604_800,
                minimum: 3600,
            }),
        )
    }

    fn dname(owner: &str, target: &str) -> Record<'static> {
        record(owner, RData::Dname(name(target)))
    }

    /// A reply to `qname`/`qtype`, with the response code and the AA bit given.
    fn reply(qname: &str, qtype: RecordType, rcode: Rcode, aa: bool) -> Message<'static> {
        let query = Message::query(
            7,
            Opcode::QUERY,
            Question {
                name: name(qname),
                qtype,
                qclass: Class::IN,
            },
        );
        let mut reply = Message::response_to(&query, 1232).into_owned();
        reply.edns = None;
        reply.set_rcode(rcode);
        reply.flags = reply.flags.with_authoritative(aa);
        reply
    }

    /// Read `reply` as the answer to a whole query for `qname`/`qtype`, sent to a server of `zone`.
    fn read(reply: &Message<'_>, qname: &str, qtype: RecordType, zone: &str) -> Step {
        read_as(reply, qname, qtype, zone, Query::Whole)
    }

    fn read_as(
        reply: &Message<'_>,
        qname: &str,
        qtype: RecordType,
        zone: &str,
        query: Query,
    ) -> Step {
        let (qname, zone) = (name(qname), name(zone));
        let asked = Asked {
            name: &qname,
            qtype,
            zone: &zone,
            query,
        };
        Step::read(reply, asked, Instant::now()).step
    }

    fn referred(step: Step) -> Delegation {
        match step {
            Step::Referred(delegation) => delegation,
            other => panic!("not a referral: {other:?}"),
        }
    }

    fn glue_names(delegation: &Delegation) -> Vec<String> {
        delegation
            .addresses()
            .iter()
            .map(|known| format!("{} {}", known.value().name(), known.value().rtype()))
            .collect()
    }

    // The answer.

    #[test]
    fn an_authoritative_answer_ends_the_walk() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        message.answers.push(a("www.example.com", [192, 0, 2, 1]));

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        assert_eq!(
            step,
            Step::Answered {
                records: vec![a("www.example.com", [192, 0, 2, 1])],
                evidence: Evidence::default(),
            }
        );
    }

    /// An answer without AA is a server talking about a zone it does not hold.
    #[test]
    fn an_answer_without_aa_says_nothing() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
        message.answers.push(a("www.example.com", [192, 0, 2, 1]));

        let step = read(&message, "www.example.com", RecordType::A, "com");

        assert_eq!(step, Step::Useless(Useless::NotAuthoritative));
    }

    /// A record of the type asked for at another name is not the answer, and a record of another
    /// type at the name is not either. What is left of the reply is a NODATA.
    #[test]
    fn only_the_type_asked_for_at_the_name_is_the_answer() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        message.answers.push(a("bank.example.com", [6, 6, 6, 6]));
        message.answers.push(aaaa("www.example.com"));
        message.authorities.push(soa("example.com"));

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        assert!(
            matches!(&step, Step::Denied { denial, .. } if denial.kind == DenialKind::NoData),
            "{step:?}"
        );
    }

    /// An ANY question takes every type at the name.
    #[test]
    fn an_any_question_takes_every_type_at_the_name() {
        let mut message = reply("www.example.com", RecordType::ANY, Rcode::NOERROR, true);
        message.answers.push(a("www.example.com", [192, 0, 2, 1]));
        message.answers.push(aaaa("www.example.com"));

        let step = read(&message, "www.example.com", RecordType::ANY, "example.com");

        assert_eq!(
            step,
            Step::Answered {
                records: vec![
                    a("www.example.com", [192, 0, 2, 1]),
                    aaaa("www.example.com")
                ],
                evidence: Evidence::default(),
            }
        );
    }

    /// A record of another class is not part of this namespace, so it answers nothing.
    #[test]
    fn a_record_of_another_class_is_not_the_answer() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        let mut chaos = a("www.example.com", [6, 6, 6, 6]);
        chaos.class = Class::CH;
        message.answers.push(chaos);
        message.authorities.push(soa("example.com"));

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        assert!(matches!(step, Step::Denied { .. }), "{step:?}");
    }

    // The alias.

    /// The alias is read before anything else. With AA set, a CNAME and an NS set for its target's
    /// zone in one reply are an alias to follow, not a delegation of the name asked.
    #[test]
    fn an_alias_is_read_before_a_referral() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        message
            .answers
            .push(cname("www.example.com", "cdn.provider.test"));
        message
            .authorities
            .push(ns("provider.test", "ns1.provider.test"));
        message
            .additionals
            .push(a("ns1.provider.test", [6, 6, 6, 6]));

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        assert_eq!(
            step,
            Step::Restart {
                effective: name("cdn.provider.test"),
                evidence: Evidence::default(),
                records: vec![cname("www.example.com", "cdn.provider.test")]
            }
        );
    }

    /// A referral can carry a CNAME in its answer section to send the walk elsewhere. Without AA
    /// the alias counts for nothing, and the reply is read as the referral it is.
    #[test]
    fn an_alias_without_aa_is_not_followed() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
        message
            .answers
            .push(cname("www.example.com", "attacker.test"));
        message
            .authorities
            .push(ns("example.com", "ns1.example.com"));
        message
            .additionals
            .push(a("ns1.example.com", [192, 0, 2, 53]));

        let delegation = referred(read(&message, "www.example.com", RecordType::A, "com"));

        assert_eq!(delegation.apex(), &name("example.com"));
    }

    /// A question for the alias itself is answered with the alias (RFC 1034 section 4.3.2 step 3a).
    #[test]
    fn a_cname_question_is_answered_with_the_alias() {
        let mut message = reply("www.example.com", RecordType::CNAME, Rcode::NOERROR, true);
        message
            .answers
            .push(cname("www.example.com", "cdn.example.com"));
        message.answers.push(a("cdn.example.com", [192, 0, 2, 1]));

        let step = read(
            &message,
            "www.example.com",
            RecordType::CNAME,
            "example.com",
        );

        assert_eq!(
            step,
            Step::Answered {
                records: vec![cname("www.example.com", "cdn.example.com")],
                evidence: Evidence::default(),
            }
        );
    }

    #[test]
    fn an_any_question_is_answered_with_the_alias() {
        let mut message = reply("www.example.com", RecordType::ANY, Rcode::NOERROR, true);
        message
            .answers
            .push(cname("www.example.com", "cdn.example.com"));
        message.answers.push(a("cdn.example.com", [192, 0, 2, 1]));

        let step = read(&message, "www.example.com", RecordType::ANY, "example.com");

        assert_eq!(
            step,
            Step::Answered {
                records: vec![cname("www.example.com", "cdn.example.com")],
                evidence: Evidence::default(),
            }
        );
    }

    /// Records for the target are read from the same reply where the zone asked holds the target.
    #[test]
    fn a_target_inside_the_zone_is_answered_from_the_same_reply() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        message
            .answers
            .push(cname("www.example.com", "cdn.example.com"));
        message.answers.push(a("cdn.example.com", [192, 0, 2, 1]));

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        assert_eq!(
            step,
            Step::Answered {
                records: vec![
                    cname("www.example.com", "cdn.example.com"),
                    a("cdn.example.com", [192, 0, 2, 1])
                ],
                evidence: Evidence::default(),
            }
        );
    }

    /// A server authoritative for the alias is not authoritative for its target. What it says
    /// about a target outside its zone is left behind, and the walk asks again.
    #[test]
    fn a_target_outside_the_zone_is_asked_again() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        message
            .answers
            .push(cname("www.example.com", "cdn.provider.test"));
        message.answers.push(a("cdn.provider.test", [6, 6, 6, 6]));

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        assert_eq!(
            step,
            Step::Restart {
                effective: name("cdn.provider.test"),
                evidence: Evidence::default(),
                records: vec![cname("www.example.com", "cdn.provider.test")]
            }
        );
    }

    /// A chain can end in a denial in one reply, and the response code is about the end of it
    /// (RFC 2308 section 2.1).
    #[test]
    fn a_chain_ending_in_nxdomain_denies_the_target() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NXDOMAIN, true);
        message
            .answers
            .push(cname("www.example.com", "gone.example.com"));
        message.authorities.push(soa("example.com"));

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        let Step::Denied { denial, records } = step else {
            panic!("not a denial: {step:?}");
        };
        assert_eq!(denial.name, name("gone.example.com"));
        assert_eq!(denial.kind, DenialKind::NoName);
        assert_eq!(
            records,
            vec![cname("www.example.com", "gone.example.com")],
            "the alias was not collected"
        );
    }

    /// An NXDOMAIN about a target outside the zone is a denial this server cannot give. The alias
    /// is still the zone's own data, so the walk follows it.
    #[test]
    fn nxdomain_for_a_target_outside_the_zone_restarts() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NXDOMAIN, true);
        message
            .answers
            .push(cname("www.example.com", "cdn.provider.test"));

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        assert!(
            matches!(&step, Step::Restart { effective, .. } if *effective == name("cdn.provider.test")),
            "{step:?}"
        );
    }

    #[test]
    fn two_aliases_of_one_name_are_refused() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        message
            .answers
            .push(cname("www.example.com", "one.example.com"));
        message
            .answers
            .push(cname("www.example.com", "two.example.com"));

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        assert_eq!(step, Step::Useless(Useless::BrokenChain));
    }

    /// The same alias twice is one alias.
    #[test]
    fn the_same_alias_twice_is_followed() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        message
            .answers
            .push(cname("www.example.com", "cdn.example.com"));
        message
            .answers
            .push(cname("www.example.com", "cdn.example.com"));
        message.answers.push(a("cdn.example.com", [192, 0, 2, 1]));

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        assert!(matches!(step, Step::Answered { .. }), "{step:?}");
    }

    #[test]
    fn an_alias_loop_is_refused() {
        let mut message = reply("a.example.com", RecordType::A, Rcode::NOERROR, true);
        message
            .answers
            .push(cname("a.example.com", "b.example.com"));
        message
            .answers
            .push(cname("b.example.com", "a.example.com"));

        let step = read(&message, "a.example.com", RecordType::A, "example.com");

        assert_eq!(step, Step::Useless(Useless::BrokenChain));
    }

    #[test]
    fn a_chain_past_the_bound_is_refused() {
        let mut message = reply("h0.example.com", RecordType::A, Rcode::NOERROR, true);
        for hop in 0..=MAX_ALIASES {
            message.answers.push(cname(
                &format!("h{hop}.example.com"),
                &format!("h{}.example.com", hop + 1),
            ));
        }

        let step = read(&message, "h0.example.com", RecordType::A, "example.com");

        assert_eq!(step, Step::Useless(Useless::BrokenChain));
    }

    /// A chain at the bound is walked. Twelve aliases is the bound, and a thirteenth is past it.
    #[test]
    fn a_chain_at_the_bound_is_walked() {
        let mut message = reply("h0.example.com", RecordType::A, Rcode::NOERROR, true);
        for hop in 0..12 {
            message.answers.push(cname(
                &format!("h{hop}.example.com"),
                &format!("h{}.example.com", hop + 1),
            ));
        }
        message.answers.push(a("h12.example.com", [192, 0, 2, 1]));

        let step = read(&message, "h0.example.com", RecordType::A, "example.com");

        let Step::Answered { records, .. } = step else {
            panic!("not an answer: {step:?}");
        };
        assert_eq!(records.len(), 13);
    }

    /// A bare DNAME rewrites the name, and the reader makes the CNAME it implies. A recursive server
    /// synthesizes it for its clients (RFC 6672 section 3.4).
    #[test]
    fn a_bare_dname_is_followed_through_the_alias_it_implies() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        message.answers.push(dname("example.com", "example.net"));

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        assert_eq!(
            step,
            Step::Restart {
                effective: name("www.example.net"),
                evidence: Evidence::default(),
                records: vec![
                    dname("example.com", "example.net"),
                    cname("www.example.com", "www.example.net"),
                ],
            }
        );
    }

    /// The server's own CNAME is kept where it is the one the DNAME implies, and the DNAME stays
    /// beside it.
    #[test]
    fn a_dname_with_its_alias_keeps_both() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        message.answers.push(dname("example.com", "example.net"));
        message
            .answers
            .push(cname("www.example.com", "www.example.net"));

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        let Step::Restart {
            effective, records, ..
        } = step
        else {
            panic!("not a restart: {step:?}");
        };
        assert_eq!(effective, name("www.example.net"));
        assert_eq!(
            records,
            [
                dname("example.com", "example.net"),
                cname("www.example.com", "www.example.net"),
            ]
        );
    }

    /// A CNAME beside a DNAME that points somewhere else says two things about one name.
    #[test]
    fn a_cname_that_disagrees_with_its_dname_is_refused() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        message.answers.push(dname("example.com", "example.net"));
        message
            .answers
            .push(cname("www.example.com", "bank.example"));

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        assert_eq!(step, Step::Useless(Useless::BrokenChain));
    }

    /// A DNAME inside the zone asked is followed inside the same reply, like a CNAME.
    #[test]
    fn a_dname_inside_the_zone_is_followed_in_the_reply() {
        let mut message = reply("www.old.example.com", RecordType::A, Rcode::NOERROR, true);
        message
            .answers
            .push(dname("old.example.com", "new.example.com"));
        message
            .answers
            .push(a("www.new.example.com", [192, 0, 2, 1]));

        let step = read(
            &message,
            "www.old.example.com",
            RecordType::A,
            "example.com",
        );

        assert_eq!(
            step,
            Step::Answered {
                records: vec![
                    dname("old.example.com", "new.example.com"),
                    cname("www.old.example.com", "www.new.example.com"),
                    a("www.new.example.com", [192, 0, 2, 1]),
                ],
                evidence: Evidence::default(),
            }
        );
    }

    /// A DNAME does not rewrite its own owner, so a question for the owner reads as usual.
    #[test]
    fn a_dname_does_not_rewrite_its_owner() {
        let mut message = reply("example.com", RecordType::A, Rcode::NOERROR, true);
        message.answers.push(dname("example.com", "example.net"));
        message.answers.push(a("example.com", [192, 0, 2, 1]));

        let step = read(&message, "example.com", RecordType::A, "example.com");

        assert_eq!(
            step,
            Step::Answered {
                records: vec![a("example.com", [192, 0, 2, 1])],
                evidence: Evidence::default(),
            }
        );
    }

    /// A rewrite past 255 octets is YXDOMAIN, with the DNAME that caused it (RFC 6672 section 2.2).
    #[test]
    fn a_dname_rewrite_past_255_octets_is_too_long() {
        let label = "a".repeat(63);
        let long = format!("{label}.{label}.{label}.example.com");
        let target = format!("{label}.example.net");
        let mut message = reply(&long, RecordType::A, Rcode::NOERROR, true);
        message.answers.push(dname("example.com", &target));

        let step = read(&message, &long, RecordType::A, "example.com");

        assert_eq!(
            step,
            Step::TooLong {
                records: vec![dname("example.com", &target)]
            }
        );
    }

    /// A compliant server answers a rewrite past 255 octets with YXDOMAIN and the DNAME. That code
    /// is an answer only there. Found by review.
    #[test]
    fn a_yxdomain_is_an_answer_only_beside_a_dname_that_overflows() {
        let label = "a".repeat(63);
        let long = format!("{label}.{label}.{label}.example.com");
        let target = format!("{label}.example.net");
        let mut message = reply(&long, RecordType::A, Rcode::YXDOMAIN, true);
        message.answers.push(dname("example.com", &target));

        let step = read(&message, &long, RecordType::A, "example.com");
        assert_eq!(
            step,
            Step::TooLong {
                records: vec![dname("example.com", &target)]
            }
        );

        let bare = reply("www.example.com", RecordType::A, Rcode::YXDOMAIN, true);
        let step = read(&bare, "www.example.com", RecordType::A, "example.com");
        assert_eq!(step, Step::Useless(Useless::Failed(Rcode::YXDOMAIN)));

        let mut clear = reply(&long, RecordType::A, Rcode::YXDOMAIN, false);
        clear.answers.push(dname("example.com", &target));
        let step = read(&clear, &long, RecordType::A, "example.com");
        assert_eq!(step, Step::Useless(Useless::NotAuthoritative), "AA clear");
    }

    /// An overflowing DNAME beside an NXDOMAIN, or beside a CNAME the server could not have made,
    /// says two things at once. Found by review.
    #[test]
    fn an_overflowing_dname_holds_to_the_contradiction_checks() {
        let label = "a".repeat(63);
        let long = format!("{label}.{label}.{label}.example.com");
        let target = format!("{label}.example.net");

        let mut denied = reply(&long, RecordType::A, Rcode::NXDOMAIN, true);
        denied.answers.push(dname("example.com", &target));
        let step = read(&denied, &long, RecordType::A, "example.com");
        assert_eq!(step, Step::Useless(Useless::Contradicts));

        let mut aliased = reply(&long, RecordType::A, Rcode::NOERROR, true);
        aliased.answers.push(dname("example.com", &target));
        aliased.answers.push(cname(&long, "www.example.net"));
        let step = read(&aliased, &long, RecordType::A, "example.com");
        assert_eq!(step, Step::Useless(Useless::BrokenChain));
    }

    /// The type does not stop a DNAME, so an ANY question follows it. Found by review.
    #[test]
    fn an_any_question_follows_a_dname() {
        let mut message = reply("www.example.com", RecordType::ANY, Rcode::NOERROR, true);
        message.answers.push(dname("example.com", "example.net"));

        let step = read(&message, "www.example.com", RecordType::ANY, "example.com");

        assert!(
            matches!(&step, Step::Restart { effective, .. } if *effective == name("www.example.net")),
            "{step:?}"
        );
    }

    /// A chain that comes back to a DNAME's owner is not a loop, because the DNAME never rewrote
    /// that name. Found by review.
    #[test]
    fn a_chain_to_a_dnames_owner_is_not_a_loop() {
        let mut message = reply("www.a.example", RecordType::A, Rcode::NOERROR, true);
        message.answers.push(dname("a.example", "b.example"));
        message.answers.push(cname("www.b.example", "a.example"));
        message.answers.push(a("a.example", [192, 0, 2, 1]));

        let step = read(&message, "www.a.example", RecordType::A, "example");

        assert_eq!(
            step,
            Step::Answered {
                records: vec![
                    dname("a.example", "b.example"),
                    cname("www.a.example", "www.b.example"),
                    cname("www.b.example", "a.example"),
                    a("a.example", [192, 0, 2, 1]),
                ],
                evidence: Evidence::default(),
            }
        );
    }

    /// The reader says how many aliases it followed, and a DNAME with the CNAME it implies is one.
    /// An ANY question led through a DNAME counts it, and so does a rewrite that overflows.
    #[test]
    fn the_reader_counts_the_aliases_it_followed() {
        let (qname, zone) = (name("www.example.com"), name("example.com"));
        let asked = |qtype| Asked {
            name: &qname,
            qtype,
            zone: &zone,
            query: Query::Whole,
        };
        let mut through = reply("www.example.com", RecordType::ANY, Rcode::NOERROR, true);
        through.answers.push(dname("example.com", "example.net"));
        let reading = Step::read(&through, asked(RecordType::ANY), Instant::now());
        assert_eq!(reading.followed, 1, "{:?}", reading.step);

        let mut plain = reply("www.example.com", RecordType::ANY, Rcode::NOERROR, true);
        plain
            .answers
            .push(cname("www.example.com", "cdn.example.net"));
        let reading = Step::read(&plain, asked(RecordType::ANY), Instant::now());
        assert_eq!(reading.followed, 0, "a CNAME is the answer to ANY");

        // A name outside the DNAME's subtree aliases a name inside it, and that name overflows.
        let label = "a".repeat(63);
        let start = name("start.example.com");
        let inside = format!("{label}.{label}.{label}.sub.example.com");
        let target = format!("{label}.example.net");
        let mut overflow = reply("start.example.com", RecordType::A, Rcode::YXDOMAIN, true);
        overflow.answers.push(cname("start.example.com", &inside));
        overflow.answers.push(dname("sub.example.com", &target));
        let over = Asked {
            name: &start,
            qtype: RecordType::A,
            zone: &zone,
            query: Query::Whole,
        };
        let reading = Step::read(&overflow, over, Instant::now());
        assert!(
            matches!(reading.step, Step::TooLong { .. }),
            "{:?}",
            reading.step
        );
        assert_eq!(
            reading.followed, 2,
            "one CNAME and the rewrite that overflowed"
        );
    }

    /// A shortened query that meets an overflowing DNAME answers YXDOMAIN, because the client's
    /// longer name overflows too. And a more specific refusal survives the YXDOMAIN code. Found by
    /// review.
    #[test]
    fn an_overflow_answers_a_shortened_query_and_keeps_a_specific_refusal() {
        let label = "a".repeat(63);
        let long = format!("{label}.{label}.{label}.example.com");
        let target = format!("{label}.example.net");
        let mut message = reply(&long, RecordType::A, Rcode::YXDOMAIN, true);
        message.answers.push(dname("example.com", &target));

        let step = read_as(
            &message,
            &long,
            RecordType::A,
            "example.com",
            Query::Shortened,
        );
        assert!(matches!(step, Step::TooLong { .. }), "{step:?}");

        message.answers.push(cname(&long, "www.example.net"));
        let step = read(&message, &long, RecordType::A, "example.com");
        assert_eq!(step, Step::Useless(Useless::BrokenChain));
    }

    /// A shortened query below a DNAME says so with the DNAME alone. The rewrite of the client's
    /// name is the walk's, and a CNAME for the shortened name is nobody's answer. Found by review.
    #[test]
    fn a_shortened_query_below_a_dname_stops_with_the_dname_alone() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        message.answers.push(dname("example.com", "example.net"));

        let step = read_as(
            &message,
            "www.example.com",
            RecordType::A,
            "example.com",
            Query::Shortened,
        );

        assert_eq!(
            step,
            Step::StopShortening(Intermediate::Records(vec![dname(
                "example.com",
                "example.net"
            )]))
        );
    }

    /// A question for the alias under a DNAME is answered with the CNAME the DNAME implies, which
    /// the server did not have to send.
    #[test]
    fn a_cname_question_under_a_dname_is_answered_with_the_implied_alias() {
        let mut message = reply("www.example.com", RecordType::CNAME, Rcode::NOERROR, true);
        message.answers.push(dname("example.com", "example.net"));

        let step = read(
            &message,
            "www.example.com",
            RecordType::CNAME,
            "example.com",
        );

        assert_eq!(
            step,
            Step::Answered {
                records: vec![
                    dname("example.com", "example.net"),
                    cname("www.example.com", "www.example.net"),
                ],
                evidence: Evidence::default(),
            }
        );
    }

    /// A question for a DNAME below a DNAME follows it like a question for any other type, because
    /// a server substitutes the name before it looks for the type (RFC 6672 section 3.2). The
    /// DNAME above the name is a link of the chain, not the answer. Here the target is outside
    /// the zone and delegated, which is a referral of the target rather than an answer.
    #[test]
    fn a_dname_question_below_a_dname_follows_it() {
        let mut message = reply(
            "www.old.example.com",
            RecordType::DNAME,
            Rcode::NOERROR,
            true,
        );
        message
            .answers
            .push(dname("old.example.com", "sub.example.net"));
        message
            .answers
            .push(cname("www.old.example.com", "www.sub.example.net"));
        message
            .authorities
            .push(ns("sub.example.net", "ns1.sub.example.net"));

        let step = read(
            &message,
            "www.old.example.com",
            RecordType::DNAME,
            "example.com",
        );

        assert_eq!(
            step,
            Step::Restart {
                effective: name("www.sub.example.net"),
                records: vec![
                    dname("old.example.com", "sub.example.net"),
                    cname("www.old.example.com", "www.sub.example.net"),
                ],
                evidence: Evidence::default(),
            }
        );
    }

    /// The same with the target inside the zone asked, below a cut. The DNAME above the name still
    /// answers nothing, so the NS set is a delegation of the target.
    #[test]
    fn a_dname_question_below_a_dname_restarts_at_a_cut() {
        let mut message = reply(
            "www.old.example.com",
            RecordType::DNAME,
            Rcode::NOERROR,
            true,
        );
        message
            .answers
            .push(dname("old.example.com", "sub.example.com"));
        message
            .authorities
            .push(ns("sub.example.com", "ns1.sub.example.com"));

        let step = read(
            &message,
            "www.old.example.com",
            RecordType::DNAME,
            "example.com",
        );

        assert_eq!(
            step,
            Step::Restart {
                effective: name("www.sub.example.com"),
                records: vec![
                    dname("old.example.com", "sub.example.com"),
                    cname("www.old.example.com", "www.sub.example.com"),
                ],
                evidence: Evidence::default(),
            }
        );
    }

    /// A question for a DNAME at its owner is answered with it. A DNAME never rewrites its own
    /// owner (RFC 6672 section 2.3), so the type at the owner is the answer.
    #[test]
    fn a_dname_question_at_the_owner_is_answered_with_it() {
        let mut message = reply("old.example.com", RecordType::DNAME, Rcode::NOERROR, true);
        message
            .answers
            .push(dname("old.example.com", "sub.example.net"));
        message
            .authorities
            .push(ns("example.com", "ns1.example.com"));

        let step = read(
            &message,
            "old.example.com",
            RecordType::DNAME,
            "example.com",
        );

        assert_eq!(
            step,
            Step::Answered {
                records: vec![dname("old.example.com", "sub.example.net")],
                evidence: Evidence::default(),
            }
        );
    }

    /// A chain from a DNAME that reaches a name owning a DNAME answers the question there.
    #[test]
    fn a_dname_question_reaching_a_dname_is_answered_there() {
        let mut message = reply(
            "www.old.example.com",
            RecordType::DNAME,
            Rcode::NOERROR,
            true,
        );
        message
            .answers
            .push(dname("old.example.com", "new.example.com"));
        message
            .answers
            .push(dname("www.new.example.com", "elsewhere.example.net"));
        message
            .authorities
            .push(ns("example.com", "ns1.example.com"));

        let step = read(
            &message,
            "www.old.example.com",
            RecordType::DNAME,
            "example.com",
        );

        assert_eq!(
            step,
            Step::Answered {
                records: vec![
                    dname("old.example.com", "new.example.com"),
                    cname("www.old.example.com", "www.new.example.com"),
                    dname("www.new.example.com", "elsewhere.example.net"),
                ],
                evidence: Evidence::default(),
            }
        );
    }

    /// A DNAME owned above the zone asked is another zone's data, so it rewrites nothing.
    #[test]
    fn a_dname_above_the_zone_asked_is_not_read() {
        let mut message = reply("www.sub.example.com", RecordType::A, Rcode::NOERROR, true);
        message.answers.push(dname("example.com", "example.net"));
        message.authorities.push(soa("sub.example.com"));

        let step = read(
            &message,
            "www.sub.example.com",
            RecordType::A,
            "sub.example.com",
        );

        assert!(
            matches!(&step, Step::Denied { records, .. } if records.is_empty()),
            "{step:?}"
        );
    }

    /// A DNAME whose payload holds more than a name is a record this reader does not understand.
    #[test]
    fn a_dname_with_bytes_after_its_name_is_refused() {
        let mut wire = Vec::new();
        name("example.net").write(&mut wire);
        wire.push(0);
        // Only the parser makes an opaque DNAME, from a payload that is not one name, so the
        // test builds the record on the wire and reads it.
        let mut bytes = Vec::new();
        name("example.com").write(&mut bytes);
        bytes.extend_from_slice(&RecordType::DNAME.value().to_be_bytes());
        bytes.extend_from_slice(&[0, 1]);
        bytes.extend_from_slice(&300u32.to_be_bytes());
        let length = u16::try_from(wire.len()).expect("a payload this test wrote");
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&wire);
        let (odd, _) = Record::parse(&bytes, 0).expect("a record this test wrote");
        let odd = odd.into_owned();
        assert!(matches!(odd.rdata, RData::Unknown(_)), "{odd:?}");
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        message.answers.push(odd);

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        assert_eq!(step, Step::Useless(Useless::BrokenChain));
    }

    // The denial.

    #[test]
    fn nxdomain_is_a_denial_from_the_zone_of_its_soa() {
        let mut message = reply("gone.example.com", RecordType::A, Rcode::NXDOMAIN, true);
        message.authorities.push(soa("example.com"));

        let step = read(&message, "gone.example.com", RecordType::A, "example.com");

        let Step::Denied { denial, records } = step else {
            panic!("not a denial: {step:?}");
        };
        assert_eq!(denial.name, name("gone.example.com"));
        assert_eq!(denial.kind, DenialKind::NoName);
        assert_eq!(
            denial.soa.as_ref().map(|set| set.name().clone()),
            Some(name("example.com"))
        );
        assert!(records.is_empty());
    }

    #[test]
    fn nodata_is_a_denial() {
        let mut message = reply("www.example.com", RecordType::AAAA, Rcode::NOERROR, true);
        message.authorities.push(soa("example.com"));

        let step = read(&message, "www.example.com", RecordType::AAAA, "example.com");

        assert!(
            matches!(&step, Step::Denied { denial, .. } if denial.kind == DenialKind::NoData && denial.soa.is_some()),
            "{step:?}"
        );
    }

    /// A denial without AA is a server talking about a zone it does not hold.
    #[test]
    fn a_denial_without_aa_says_nothing() {
        for rcode in [Rcode::NXDOMAIN, Rcode::NOERROR] {
            let mut message = reply("gone.example.com", RecordType::A, rcode, false);
            message.authorities.push(soa("example.com"));

            let step = read(&message, "gone.example.com", RecordType::A, "example.com");

            assert_eq!(step, Step::Useless(Useless::NotAuthoritative), "{rcode}");
        }
    }

    /// A denial with no SOA is still true, and it carries no lifetime (RFC 2308 section 5).
    #[test]
    fn a_denial_without_an_soa_keeps_no_soa() {
        let message = reply("gone.example.com", RecordType::A, Rcode::NXDOMAIN, true);

        let step = read(&message, "gone.example.com", RecordType::A, "example.com");

        let Step::Denied { denial, .. } = step else {
            panic!("not a denial: {step:?}");
        };
        assert_eq!(denial.soa, None);
        assert_eq!(denial.name, name("gone.example.com"));
    }

    /// An SOA of another zone is not the lifetime of this denial. One owned by an unrelated name,
    /// and one owned above the zone asked, are both left out.
    #[test]
    fn an_soa_of_another_zone_is_not_the_denials() {
        for owner in ["other.test", "com", "."] {
            let mut message = reply("gone.example.com", RecordType::A, Rcode::NXDOMAIN, true);
            message.authorities.push(soa(owner));

            let step = read(&message, "gone.example.com", RecordType::A, "example.com");

            let Step::Denied { denial, .. } = step else {
                panic!("not a denial: {step:?}");
            };
            assert_eq!(denial.soa, None, "the SOA of {owner} was taken");
        }
    }

    /// An SOA at the denied name says that name is an apex, which is a name that exists. An
    /// NXDOMAIN that carries one contradicts itself, and a NODATA at an apex is ordinary.
    #[test]
    fn an_soa_at_the_denied_name_is_the_zone_only_for_nodata() {
        let mut nxdomain = reply("sub.example.com", RecordType::A, Rcode::NXDOMAIN, true);
        nxdomain.authorities.push(soa("sub.example.com"));
        assert_eq!(
            read(&nxdomain, "sub.example.com", RecordType::A, "example.com"),
            Step::Useless(Useless::Contradicts),
            "an NXDOMAIN denied the apex its own SOA names"
        );

        let mut nodata = reply("sub.example.com", RecordType::A, Rcode::NOERROR, true);
        nodata.authorities.push(soa("sub.example.com"));
        let Step::Denied { denial, .. } =
            read(&nodata, "sub.example.com", RecordType::A, "example.com")
        else {
            panic!("not a denial");
        };
        assert_eq!(
            denial.soa.as_ref().map(|set| set.name().clone()),
            Some(name("sub.example.com"))
        );
    }

    /// An NS set with no SOA is a referral whatever the AA bit says (RFC 2308 section 2.2). Reading
    /// it as NODATA denies a name that exists, so the referral rules decide.
    #[test]
    fn an_authoritative_reply_holding_only_an_ns_set_is_read_as_a_referral() {
        let mut deeper = reply("www.sub.example.com", RecordType::A, Rcode::NOERROR, true);
        deeper
            .authorities
            .push(ns("sub.example.com", "ns1.sub.example.com"));
        deeper
            .additionals
            .push(a("ns1.sub.example.com", [192, 0, 2, 53]));
        let delegation = referred(read(
            &deeper,
            "www.sub.example.com",
            RecordType::A,
            "example.com",
        ));
        assert_eq!(delegation.apex(), &name("sub.example.com"));

        // The zone naming its own servers is a referral to itself, which is a loop.
        let mut own = reply("www.example.com", RecordType::AAAA, Rcode::NOERROR, true);
        own.authorities.push(ns("example.com", "ns1.example.com"));
        assert_eq!(
            read(&own, "www.example.com", RecordType::AAAA, "example.com"),
            Step::Useless(Useless::NotDeeper)
        );
    }

    /// With the SOA beside it, the zone's own NS set is part of a NODATA (RFC 2308 section 2.2).
    #[test]
    fn an_ns_set_beside_an_soa_is_part_of_a_nodata() {
        let mut message = reply("www.example.com", RecordType::AAAA, Rcode::NOERROR, true);
        message.authorities.push(soa("example.com"));
        message
            .authorities
            .push(ns("example.com", "ns1.example.com"));

        let step = read(&message, "www.example.com", RecordType::AAAA, "example.com");

        assert!(
            matches!(&step, Step::Denied { denial, .. } if denial.kind == DenialKind::NoData),
            "{step:?}"
        );
    }

    /// An NS set after an alias is a delegation of the target, so the walk asks for the target from
    /// the closest delegation it knows.
    #[test]
    fn an_ns_set_after_an_alias_restarts_at_the_target() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        message
            .answers
            .push(cname("www.example.com", "cdn.sub.example.com"));
        message
            .authorities
            .push(ns("sub.example.com", "ns1.sub.example.com"));

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        assert_eq!(
            step,
            Step::Restart {
                effective: name("cdn.sub.example.com"),
                evidence: Evidence::default(),
                records: vec![cname("www.example.com", "cdn.sub.example.com")]
            }
        );
    }

    /// A server of the zone that stops at its own alias sends the alias alone: no record of the
    /// target, no SOA and no referral. That says nothing of the target, so the walk asks for it.
    /// The same holds where the server adds the zone's own NS set, which is no referral of the
    /// target. Read as a NODATA of the target, it gave SERVFAIL in a signed zone for want of a
    /// proof, and an alias with no address in an unsigned one. Break: drop the restart after an
    /// alias with no SOA in `authoritative`.
    #[test]
    fn an_in_zone_alias_with_nothing_after_it_restarts() {
        let restart = Step::Restart {
            effective: name("cdn.example.com"),
            evidence: Evidence::default(),
            records: vec![cname("www.example.com", "cdn.example.com")],
        };
        let mut alone = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        alone
            .answers
            .push(cname("www.example.com", "cdn.example.com"));
        assert_eq!(
            read(&alone, "www.example.com", RecordType::A, "example.com"),
            restart
        );

        let mut own_servers = alone.clone();
        own_servers
            .authorities
            .push(ns("example.com", "ns1.example.com"));
        assert_eq!(
            read(
                &own_servers,
                "www.example.com",
                RecordType::A,
                "example.com"
            ),
            restart
        );
        // With no alias, the zone's own NS set is a referral to the zone asked, which goes no
        // deeper.
        let mut no_alias = reply("cdn.example.com", RecordType::A, Rcode::NOERROR, true);
        no_alias
            .authorities
            .push(ns("example.com", "ns1.example.com"));
        assert_eq!(
            read(&no_alias, "cdn.example.com", RecordType::A, "example.com"),
            Step::Useless(Useless::NotDeeper)
        );
    }

    /// The shape a signed zone sends where its server stops at its own alias: the CNAME and its
    /// signature, and nothing else. The walk restarts with both, so the chase judges the alias as a
    /// link and never looks for a proof that the target holds nothing (`outlook.cloud.microsoft`).
    #[test]
    fn a_signed_in_zone_alias_with_nothing_after_it_restarts_with_its_signature() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        message
            .answers
            .push(cname("www.example.com", "cdn.example.com"));
        message
            .answers
            .push(rrsig("www.example.com", RecordType::CNAME, "example.com"));

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        assert_eq!(
            step,
            Step::Restart {
                effective: name("cdn.example.com"),
                evidence: Evidence::default(),
                records: vec![
                    cname("www.example.com", "cdn.example.com"),
                    rrsig("www.example.com", RecordType::CNAME, "example.com"),
                ],
            }
        );
    }

    /// A target inside the zone by name can sit below a cut that the reader cannot see. A server
    /// that stops at the alias sends no referral, and the walk asks the target from the closest
    /// delegation it knows, which refers it on.
    #[test]
    fn an_in_zone_alias_below_a_cut_with_nothing_after_it_restarts() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        message
            .answers
            .push(cname("www.example.com", "host.sub.example.com"));

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        assert!(
            matches!(&step, Step::Restart { effective, .. } if *effective == name("host.sub.example.com")),
            "{step:?}"
        );
    }

    /// An SOA after an alias makes the reply a NODATA of the target, as before, and a signed one
    /// keeps its proof for the chase.
    #[test]
    fn a_nodata_with_an_soa_after_an_alias_is_still_a_denial() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        message
            .answers
            .push(cname("www.example.com", "cdn.example.com"));
        message.authorities.push(soa("example.com"));
        let Step::Denied { denial, records } =
            read(&message, "www.example.com", RecordType::A, "example.com")
        else {
            panic!("a denial");
        };
        assert_eq!(denial.name, name("cdn.example.com"));
        assert_eq!(denial.kind, DenialKind::NoData);
        assert!(denial.soa.is_some());
        assert_eq!(records, vec![cname("www.example.com", "cdn.example.com")]);

        message
            .authorities
            .push(rrsig("example.com", RecordType::SOA, "example.com"));
        message
            .authorities
            .push(nsec("cdn.example.com", "z.example.com"));
        message
            .authorities
            .push(rrsig("cdn.example.com", RecordType::NSEC, "example.com"));
        let Step::Denied { denial, .. } =
            read(&message, "www.example.com", RecordType::A, "example.com")
        else {
            panic!("a denial");
        };
        assert_eq!(denial.name, name("cdn.example.com"));
        assert!(denial.soa.is_some());
        assert_eq!(denial.evidence.sets().len(), 1);
        assert_eq!(*denial.evidence.sets()[0].name(), name("cdn.example.com"));
    }

    /// An NSEC after an alias with no SOA is no NODATA of the target: an NSEC there can be the
    /// proof of a wildcard that made the alias, and its owner alone proves nothing. The walk asks
    /// for the target, and the restart keeps the NSEC for the alias. Break: read an NSEC as an SOA
    /// in `authoritative`.
    #[test]
    fn an_nsec_without_an_soa_after_an_alias_restarts_and_keeps_it() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        message
            .answers
            .push(cname("www.example.com", "cdn.example.com"));
        message
            .authorities
            .push(nsec("cdn.example.com", "z.example.com"));

        let Step::Restart {
            effective,
            evidence,
            ..
        } = read(&message, "www.example.com", RecordType::A, "example.com")
        else {
            panic!("a restart");
        };
        assert_eq!(effective, name("cdn.example.com"));
        assert_eq!(evidence.sets().len(), 1);
    }

    /// A DNAME inside the zone with nothing after it restarts at the rewritten name, with the
    /// DNAME and the CNAME it implies, as one outside the zone does.
    #[test]
    fn an_in_zone_dname_with_nothing_after_it_restarts() {
        let mut message = reply("www.old.example.com", RecordType::A, Rcode::NOERROR, true);
        message
            .answers
            .push(dname("old.example.com", "new.example.com"));

        let step = read(
            &message,
            "www.old.example.com",
            RecordType::A,
            "example.com",
        );

        assert_eq!(
            step,
            Step::Restart {
                effective: name("www.new.example.com"),
                evidence: Evidence::default(),
                records: vec![
                    dname("old.example.com", "new.example.com"),
                    cname("www.old.example.com", "www.new.example.com"),
                ],
            }
        );
    }

    /// A server that repeats the alias that sent the walk to the target answers the target with
    /// an alias that leads nowhere. That is no NODATA of the target, so the walk asks the next
    /// server. An empty NOERROR with no SOA is still the NODATA of type 3 of RFC 2308 section
    /// 2.2. Break: read an alias that leads nowhere as a NODATA in `authoritative`.
    #[test]
    fn an_alias_that_leads_nowhere_says_nothing() {
        let mut repeated = reply("cdn.example.com", RecordType::A, Rcode::NOERROR, true);
        repeated
            .answers
            .push(cname("www.example.com", "cdn.example.com"));
        assert_eq!(
            read(&repeated, "cdn.example.com", RecordType::A, "example.com"),
            Step::Useless(Useless::Unrelated)
        );
        assert!(!Useless::Unrelated.is_lame());

        let empty = reply("cdn.example.com", RecordType::A, Rcode::NOERROR, true);
        let Step::Denied { denial, .. } =
            read(&empty, "cdn.example.com", RecordType::A, "example.com")
        else {
            panic!("a denial");
        };
        assert_eq!(denial.kind, DenialKind::NoData);
        assert!(denial.is_bare());

        // A record of another type at the name leads nowhere either, but it is no alias, and the
        // reply stays a NODATA, as before.
        let mut other_type = reply("cdn.example.com", RecordType::MX, Rcode::NOERROR, true);
        other_type
            .answers
            .push(a("cdn.example.com", [192, 0, 2, 1]));
        assert!(matches!(
            read(
                &other_type,
                "cdn.example.com",
                RecordType::MX,
                "example.com"
            ),
            Step::Denied { .. }
        ));

        // A shortened query keeps the NODATA reading, which stops the shortening and asks the
        // whole name, rather than refusing a server of a zone that holds it. Break: refuse a stray
        // alias for a shortened query too.
        let mut shortened = reply("example.com", RecordType::A, Rcode::NOERROR, true);
        shortened
            .answers
            .push(cname("www.example.com", "cdn.example.com"));
        assert!(
            matches!(
                read_as(
                    &shortened,
                    "example.com",
                    RecordType::A,
                    "com",
                    Query::Shortened
                ),
                Step::StopShortening(Intermediate::NoData(_))
            ),
            "a shortened query"
        );

        // With an SOA, the alias beside it is a NODATA, as before.
        repeated.authorities.push(soa("example.com"));
        assert!(matches!(
            read(&repeated, "cdn.example.com", RecordType::A, "example.com"),
            Step::Denied { .. }
        ));
    }

    /// An SOA that bounds no denial of the target, of a parent zone or of another one, does not
    /// make the alias before it a NODATA of the target. The walk asks for the target, as with no
    /// SOA. Break: decide the restart on any SOA in the authority section.
    #[test]
    fn an_soa_of_another_zone_after_an_alias_restarts() {
        for owner in ["com", "other.test"] {
            let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
            message
                .answers
                .push(cname("www.example.com", "cdn.example.com"));
            message.authorities.push(soa(owner));
            let step = read(&message, "www.example.com", RecordType::A, "example.com");
            assert!(
                matches!(&step, Step::Restart { effective, .. } if *effective == name("cdn.example.com")),
                "{owner}: {step:?}"
            );
        }
    }

    #[test]
    fn nxdomain_beside_an_answer_contradicts_itself() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NXDOMAIN, true);
        message.answers.push(a("www.example.com", [192, 0, 2, 1]));

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        assert_eq!(step, Step::Useless(Useless::Contradicts));
    }

    /// A record of any type at the name proves the name exists, not only one of the type asked for.
    /// Found by review.
    #[test]
    fn nxdomain_beside_a_record_of_another_type_contradicts_itself() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NXDOMAIN, true);
        message.answers.push(aaaa("www.example.com"));

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        assert_eq!(step, Step::Useless(Useless::Contradicts));
    }

    /// A question for the alias itself is not followed, by this server or by the one that
    /// answered (RFC 1034 section 4.3.2 step 3a). So an NXDOMAIN beside the alias is about the
    /// alias, and the reply contradicts itself. Found by review.
    #[test]
    fn a_cname_question_answered_beside_an_nxdomain_contradicts_itself() {
        for qtype in [RecordType::CNAME, RecordType::ANY] {
            let mut message = reply("www.example.com", qtype, Rcode::NXDOMAIN, true);
            message
                .answers
                .push(cname("www.example.com", "gone.example.com"));

            let step = read(&message, "www.example.com", qtype, "example.com");

            assert_eq!(step, Step::Useless(Useless::Contradicts), "{qtype}");
        }
    }

    /// An NS set owned by the denied name says a zone is cut there, which is a name that exists.
    /// Found by review.
    #[test]
    fn nxdomain_beside_a_cut_at_the_name_contradicts_itself() {
        let mut message = reply("sub.example.com", RecordType::A, Rcode::NXDOMAIN, true);
        message
            .authorities
            .push(ns("sub.example.com", "ns1.sub.example.com"));
        message.authorities.push(soa("example.com"));

        let step = read(&message, "sub.example.com", RecordType::A, "example.com");

        assert_eq!(step, Step::Useless(Useless::Contradicts));
    }

    // The referral.

    #[test]
    fn a_referral_is_read_with_its_glue() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
        message
            .authorities
            .push(ns("example.com", "ns1.example.com"));
        message
            .authorities
            .push(ns("example.com", "ns2.example.com"));
        message
            .additionals
            .push(a("ns1.example.com", [192, 0, 2, 53]));
        message.additionals.push(aaaa("ns1.example.com"));
        message
            .additionals
            .push(a("ns2.example.com", [192, 0, 2, 54]));

        let delegation = referred(read(&message, "www.example.com", RecordType::A, "com"));

        assert_eq!(delegation.apex(), &name("example.com"));
        assert_eq!(delegation.servers().source(), Source::Parent);
        let servers: Vec<String> = delegation.server_names().map(ToString::to_string).collect();
        assert_eq!(servers, ["ns1.example.com.", "ns2.example.com."]);
        assert_eq!(
            glue_names(&delegation),
            [
                "ns1.example.com. A",
                "ns1.example.com. AAAA",
                "ns2.example.com. A"
            ]
        );
        assert!(
            delegation
                .addresses()
                .iter()
                .all(|known| known.source() == Source::Additional),
            "glue ranks as additional data"
        );
    }

    /// Each set dies on its own clock, and the NS set and a glue set arrive with different ones.
    #[test]
    fn each_set_of_a_referral_dies_on_its_own_clock() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
        message
            .authorities
            .push(ns("example.com", "ns1.example.com"));
        message
            .additionals
            .push(a("ns1.example.com", [192, 0, 2, 53]));
        let now = Instant::now();
        let (qname, zone) = (name("www.example.com"), name("com"));
        let asked = Asked {
            name: &qname,
            qtype: RecordType::A,
            zone: &zone,
            query: Query::Whole,
        };

        let delegation = referred(Step::read(&message, asked, now).step);

        assert_eq!(
            delegation.servers().expires_at(),
            now + Duration::from_secs(172_800)
        );
        assert_eq!(
            delegation.addresses()[0].expires_at(),
            now + Duration::from_secs(300)
        );
    }

    /// Records at two owners are two delegations in one message, which no zone produces.
    #[test]
    fn ns_records_at_two_owners_are_refused() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
        message
            .authorities
            .push(ns("example.com", "ns1.example.com"));
        message
            .authorities
            .push(ns("www.example.com", "ns1.attacker.test"));

        let step = read(&message, "www.example.com", RecordType::A, "com");

        assert_eq!(step, Step::Useless(Useless::TwoDelegations));
    }

    /// A referral to the zone just asked is a loop, and one to a zone above it is a step back.
    fn ds(owner: &str) -> Record<'static> {
        let ds = dns_proto::Ds::new(
            1234,
            dns_proto::Algorithm::ED25519,
            dns_proto::DigestType::SHA256,
            vec![7; 32],
        );
        record(owner, RData::Ds(ds))
    }

    fn rrsig(owner: &str, covered: RecordType, signer: &str) -> Record<'static> {
        let rrsig = dns_proto::Rrsig::new(
            covered,
            dns_proto::Algorithm::ED25519,
            2,
            300,
            9,
            1,
            7,
            name(signer),
            vec![1; 64],
        );
        record(owner, RData::Rrsig(rrsig))
    }

    fn nsec(owner: &str, next: &str) -> Record<'static> {
        let nsec = dns_proto::Nsec {
            next_domain_name: name(next),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[
                RecordType::NS,
                RecordType::RRSIG,
                RecordType::NSEC,
            ]),
        };
        record(owner, RData::Nsec(nsec))
    }

    /// A denial keeps its proof: the NSEC sets owned inside the zone asked, each with its
    /// signatures, and the signatures over the SOA inside the SOA set. An NSEC of another zone is
    /// not this server's to give.
    #[test]
    fn a_denial_keeps_its_proof() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NXDOMAIN, true);
        message.authorities.push(soa("example.com"));
        message
            .authorities
            .push(rrsig("example.com", RecordType::SOA, "example.com"));
        message
            .authorities
            .push(nsec("wiki.example.com", "xyz.example.com"));
        message
            .authorities
            .push(rrsig("wiki.example.com", RecordType::NSEC, "example.com"));
        message
            .authorities
            .push(nsec("a.example.org", "b.example.org"));
        let Step::Denied { denial, .. } =
            read(&message, "www.example.com", RecordType::A, "example.com")
        else {
            panic!("a denial");
        };
        assert_eq!(denial.soa.unwrap().signatures().len(), 1);
        let sets = denial.evidence.sets();
        assert_eq!(sets.len(), 1, "the NSEC of example.org stays out");
        assert_eq!(sets[0].name(), &name("wiki.example.com"));
        assert_eq!(sets[0].signatures().len(), 1);
    }

    /// The proof of a denial comes from the zone of its SOA. A server of `example.com` that also
    /// answers for `sub.example.com` gives that zone's proof, and not an NSEC of its own zone.
    #[test]
    fn a_denial_takes_its_proof_from_the_zone_of_its_soa() {
        let mut message = reply("www.sub.example.com", RecordType::A, Rcode::NXDOMAIN, true);
        message.authorities.push(soa("sub.example.com"));
        message
            .authorities
            .push(nsec("a.sub.example.com", "z.sub.example.com"));
        message
            .authorities
            .push(nsec("bank.example.com", "car.example.com"));
        let Step::Denied { denial, .. } = read(
            &message,
            "www.sub.example.com",
            RecordType::A,
            "example.com",
        ) else {
            panic!("a denial");
        };
        let owners: Vec<String> = denial
            .evidence
            .sets()
            .iter()
            .map(|set| set.name().to_string())
            .collect();
        assert_eq!(owners, ["a.sub.example.com."]);
    }

    /// An answer keeps the signatures over what it keeps, the alias included, and not the
    /// signatures over a record it leaves behind. The NSEC sets beside it are its evidence.
    #[test]
    fn an_answer_keeps_the_signatures_over_it() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        message
            .answers
            .push(cname("www.example.com", "web.example.com"));
        message
            .answers
            .push(rrsig("www.example.com", RecordType::CNAME, "example.com"));
        message.answers.push(a("web.example.com", [192, 0, 2, 1]));
        message
            .answers
            .push(rrsig("web.example.com", RecordType::A, "example.com"));
        message
            .answers
            .push(rrsig("web.example.com", RecordType::MX, "example.com"));
        message
            .authorities
            .push(nsec("a.example.com", "z.example.com"));
        let Step::Answered { records, evidence } =
            read(&message, "www.example.com", RecordType::A, "example.com")
        else {
            panic!("an answer");
        };
        let signatures: Vec<RecordType> = records
            .iter()
            .filter_map(|record| match &record.rdata {
                RData::Rrsig(rrsig) => Some(rrsig.type_covered()),
                _ => None,
            })
            .collect();
        assert_eq!(signatures, [RecordType::CNAME, RecordType::A]);
        assert_eq!(evidence.sets().len(), 1);
    }

    /// A referral from `com` to `example.com`, with `extra` in the authority section.
    fn referral_with(extra: Vec<Record<'static>>) -> Delegation {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
        message
            .authorities
            .push(ns("example.com", "ns1.example.net"));
        message.authorities.extend(extra);
        referred(read(&message, "www.example.com", RecordType::A, "com"))
    }

    /// A referral from a signed parent carries the child's DS set with its signature, and the
    /// delegation keeps both as `Signer::Signed`.
    #[test]
    fn a_referral_keeps_the_ds_set_of_the_child() {
        let delegation = referral_with(vec![
            ds("example.com"),
            rrsig("example.com", RecordType::DS, "com"),
        ]);
        let Signer::Signed { ds } = delegation.signer() else {
            panic!("the DS set: {:?}", delegation.signer());
        };
        assert_eq!(ds.value().name(), &name("example.com"));
        assert_eq!(ds.value().signatures().len(), 1);
        assert_eq!(ds.source(), Source::Parent);
    }

    /// With no DS set, the NSEC that can prove there is none is kept as evidence. One owned outside
    /// the zone asked is not the parent's to give.
    #[test]
    fn a_referral_keeps_the_proof_of_no_ds() {
        let delegation = referral_with(vec![
            nsec("example.com", "fox.com"),
            rrsig("example.com", RecordType::NSEC, "com"),
            nsec("example.org", "zzz.org"),
        ]);
        let Signer::Unsigned { evidence } = delegation.signer() else {
            panic!("the evidence: {:?}", delegation.signer());
        };
        let sets = evidence.value().sets();
        assert_eq!(sets.len(), 1, "the NSEC outside com stays out");
        assert_eq!(sets[0].signatures().len(), 1);
    }

    /// For a referral only the NSEC at the child's apex proves no DS, so another NSEC stays out.
    /// Past sixteen sets, the rest stay out too.
    #[test]
    fn a_referral_keeps_the_nsec_of_the_apex_alone() {
        let mut extra = vec![nsec("example.com", "fox.com"), nsec("a.com", "b.com")];
        let only_other = referral_with(vec![nsec("a.com", "b.com")]);
        assert_eq!(only_other.signer(), &Signer::Unknown, "no NSEC at the apex");
        extra.push(rrsig("example.com", RecordType::NSEC, "com"));
        let delegation = referral_with(extra);
        let Signer::Unsigned { evidence } = delegation.signer() else {
            panic!("the evidence: {:?}", delegation.signer());
        };
        assert_eq!(evidence.value().sets().len(), 1);
        assert_eq!(evidence.value().sets()[0].name(), &name("example.com"));

        let many: Vec<Record<'static>> = (0..20)
            .map(|n| {
                let nsec3 = dns_proto::Nsec3::new(
                    dns_proto::Nsec3Hash::SHA1,
                    0,
                    0,
                    vec![],
                    vec![n; 20],
                    dns_proto::TypeBitmap::from_types(&[RecordType::NS]),
                )
                .unwrap();
                record(&format!("h{n}.com"), RData::Nsec3(nsec3))
            })
            .collect();
        let capped = referral_with(many);
        let Signer::Unsigned { evidence } = capped.signer() else {
            panic!("the evidence: {:?}", capped.signer());
        };
        assert_eq!(evidence.value().sets().len(), 16);
    }

    /// The lifetime of kept evidence is capped by the original TTL of its signatures, which is
    /// signed, rather than by the wire TTL alone, which is not.
    #[test]
    fn evidence_lives_no_longer_than_its_original_ttl() {
        let mut ds_record = ds("example.com");
        ds_record.ttl = ttl(3600);
        let sig = {
            let rrsig = dns_proto::Rrsig::new(
                RecordType::DS,
                dns_proto::Algorithm::ED25519,
                2,
                60,
                9,
                1,
                7,
                name("com"),
                vec![1; 64],
            );
            let mut record = record("example.com", RData::Rrsig(rrsig));
            record.ttl = ttl(3600);
            record
        };
        let before = Instant::now();
        let delegation = referral_with(vec![ds_record, sig]);
        let Signer::Signed { ds } = delegation.signer() else {
            panic!("the DS set");
        };
        let lives = ds.expires_at().saturating_duration_since(before);
        assert!(lives <= Duration::from_secs(61), "{lives:?}");
    }

    /// A DS set at another owner is not the child's, and a referral with neither says nothing.
    #[test]
    fn a_referral_without_either_signer_says_nothing() {
        assert_eq!(referral_with(vec![]).signer(), &Signer::Unknown);
        let elsewhere = referral_with(vec![
            ds("other.com"),
            rrsig("other.com", RecordType::DS, "com"),
        ]);
        assert_eq!(elsewhere.signer(), &Signer::Unknown);
    }

    #[test]
    fn a_referral_that_goes_no_deeper_is_refused() {
        for apex in ["example.com", "com", "."] {
            let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
            message.authorities.push(ns(apex, "a.gtld-servers.net"));

            let step = read(&message, "www.example.com", RecordType::A, "example.com");

            assert_eq!(step, Step::Useless(Useless::NotDeeper), "{apex}");
        }
    }

    /// A referral to a zone the name is not inside is an answer about somebody else's namespace.
    #[test]
    fn a_sideways_referral_is_refused() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
        message
            .authorities
            .push(ns("bank.com", "ns1.attacker.test"));

        let step = read(&message, "www.example.com", RecordType::A, "com");

        assert_eq!(step, Step::Useless(Useless::Sideways));
    }

    /// The name itself counts as an ancestor of the name, so a referral to the zone the name is the
    /// apex of is read.
    #[test]
    fn a_referral_to_the_name_itself_is_read() {
        let mut message = reply("example.com", RecordType::A, Rcode::NOERROR, false);
        message
            .authorities
            .push(ns("example.com", "ns1.example.com"));

        let delegation = referred(read(&message, "example.com", RecordType::A, "com"));

        assert_eq!(delegation.apex(), &name("example.com"));
    }

    /// An address for a name nobody delegated to is not glue.
    #[test]
    fn an_address_for_a_name_nobody_delegated_to_is_dropped() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
        message
            .authorities
            .push(ns("example.com", "ns1.example.com"));
        message
            .additionals
            .push(a("ns1.example.com", [192, 0, 2, 53]));
        message.additionals.push(a("www.example.com", [6, 6, 6, 6]));

        let delegation = referred(read(&message, "www.example.com", RecordType::A, "com"));

        assert_eq!(glue_names(&delegation), ["ns1.example.com. A"]);
    }

    /// An address for a server outside the zone that sent the referral is another zone's data, so
    /// the server is used by name and its address is resolved on its own. That refuses the classic
    /// poisoning trick.
    #[test]
    fn an_address_outside_the_senders_zone_is_dropped() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
        message
            .authorities
            .push(ns("example.com", "ns1.example.com"));
        message
            .authorities
            .push(ns("example.com", "ns.provider.test"));
        message
            .additionals
            .push(a("ns1.example.com", [192, 0, 2, 53]));
        message
            .additionals
            .push(a("ns.provider.test", [6, 6, 6, 6]));

        let delegation = referred(read(&message, "www.example.com", RecordType::A, "com"));

        assert_eq!(glue_names(&delegation), ["ns1.example.com. A"]);
        assert_eq!(
            delegation.server_names().count(),
            2,
            "the out-of-zone server is still named"
        );
    }

    /// Sibling glue is kept: an address for a server outside the child zone and inside the zone that
    /// sent the referral. The root's referral to `com` is the case that needs it.
    #[test]
    fn sibling_glue_is_kept() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
        message.authorities.push(ns("com", "a.gtld-servers.net"));
        message
            .additionals
            .push(a("a.gtld-servers.net", [192, 5, 6, 30]));
        let delegation = referred(read(&message, "www.example.com", RecordType::A, "."));
        assert_eq!(glue_names(&delegation), ["a.gtld-servers.net. A"]);

        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
        message
            .authorities
            .push(ns("example.com", "ns.provider.com"));
        message
            .additionals
            .push(a("ns.provider.com", [192, 0, 2, 53]));
        let delegation = referred(read(&message, "www.example.com", RecordType::A, "com"));
        assert_eq!(glue_names(&delegation), ["ns.provider.com. A"]);
    }

    /// A server inside the child zone with no address is one server the walk cannot use, not a
    /// failure of the whole referral (RFC 9471 section 3).
    #[test]
    fn a_missing_address_leaves_one_server_unusable() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
        message
            .authorities
            .push(ns("example.com", "ns1.example.com"));
        message
            .authorities
            .push(ns("example.com", "ns2.example.com"));
        message
            .additionals
            .push(a("ns2.example.com", [192, 0, 2, 54]));

        let delegation = referred(read(&message, "www.example.com", RecordType::A, "com"));

        assert_eq!(delegation.server_names().count(), 2);
        assert_eq!(glue_names(&delegation), ["ns2.example.com. A"]);
    }

    /// A server whose own name the reply shows to be an alias is dropped (RFC 2181 section 10.3).
    #[test]
    fn a_server_that_is_an_alias_is_dropped() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
        message
            .authorities
            .push(ns("example.com", "ns1.example.com"));
        message
            .authorities
            .push(ns("example.com", "ns2.example.com"));
        message
            .additionals
            .push(cname("ns1.example.com", "ns.attacker.test"));
        message
            .additionals
            .push(a("ns2.example.com", [192, 0, 2, 54]));

        let delegation = referred(read(&message, "www.example.com", RecordType::A, "com"));

        let servers: Vec<String> = delegation.server_names().map(ToString::to_string).collect();
        assert_eq!(servers, ["ns2.example.com."]);
    }

    #[test]
    fn a_referral_whose_every_server_is_an_alias_says_nothing() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
        message
            .authorities
            .push(ns("example.com", "ns1.example.com"));
        message
            .additionals
            .push(cname("ns1.example.com", "ns.attacker.test"));

        let step = read(&message, "www.example.com", RecordType::A, "com");

        assert_eq!(step, Step::Useless(Useless::NoServers));
    }

    /// Every record the walk reads is class IN. An NS set of another class delegates nothing, and
    /// an address of another class is not glue.
    #[test]
    fn records_of_another_class_are_not_read_in_a_referral() {
        let mut chaos = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
        let mut record = ns("example.com", "ns1.example.com");
        record.class = Class::CH;
        chaos.authorities.push(record);
        assert_eq!(
            read(&chaos, "www.example.com", RecordType::A, "com"),
            Step::Useless(Useless::Empty)
        );

        let mut glue = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
        glue.authorities.push(ns("example.com", "ns1.example.com"));
        let mut address = a("ns1.example.com", [6, 6, 6, 6]);
        address.class = Class::CH;
        glue.additionals.push(address);
        let delegation = referred(read(&glue, "www.example.com", RecordType::A, "com"));
        assert!(delegation.addresses().is_empty());
    }

    /// The SOA separates a denial from a referral. A reply with both, and AA clear, is a denial
    /// from a server that does not hold the zone.
    #[test]
    fn a_referral_that_carries_an_soa_is_not_a_referral() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
        message
            .authorities
            .push(ns("example.com", "ns1.example.com"));
        message.authorities.push(soa("example.com"));

        let step = read(&message, "www.example.com", RecordType::A, "com");

        assert_eq!(step, Step::Useless(Useless::NotAuthoritative));
    }

    #[test]
    fn an_empty_reply_says_nothing() {
        let message = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);

        let step = read(&message, "www.example.com", RecordType::A, "com");

        assert_eq!(step, Step::Useless(Useless::Empty));
    }

    // Replies that say nothing at all.

    #[test]
    fn a_failure_code_says_nothing() {
        for rcode in [
            Rcode::SERVFAIL,
            Rcode::REFUSED,
            Rcode::FORMERR,
            Rcode::NOTIMP,
        ] {
            let mut message = reply("www.example.com", RecordType::A, rcode, true);
            message.answers.push(a("www.example.com", [192, 0, 2, 1]));

            let step = read(&message, "www.example.com", RecordType::A, "example.com");

            assert_eq!(step, Step::Useless(Useless::Failed(rcode)));
        }
    }

    #[test]
    fn a_reply_to_another_question_says_nothing() {
        let mut message = reply("bank.example.com", RecordType::A, Rcode::NOERROR, true);
        message.answers.push(a("bank.example.com", [6, 6, 6, 6]));

        let step = read(&message, "www.example.com", RecordType::A, "example.com");

        assert_eq!(step, Step::Useless(Useless::OtherQuestion));
    }

    // A shortened query.

    /// At a shortened name an alias says there is no zone cut there, so the walk stops shortening.
    /// Following it would restart the walk at an alias of a name the client never asked about.
    #[test]
    fn an_alias_at_a_shortened_name_stops_shortening() {
        let mut message = reply("example.com", RecordType::A, Rcode::NOERROR, true);
        message.answers.push(cname("example.com", "elsewhere.test"));

        let step = read_as(
            &message,
            "example.com",
            RecordType::A,
            "example.com",
            Query::Shortened,
        );

        assert_eq!(
            step,
            Step::StopShortening(Intermediate::Records(vec![cname(
                "example.com",
                "elsewhere.test"
            )]))
        );
    }

    #[test]
    fn an_answer_at_a_shortened_name_stops_shortening() {
        let mut message = reply("example.com", RecordType::A, Rcode::NOERROR, true);
        message.answers.push(a("example.com", [192, 0, 2, 1]));

        let step = read_as(
            &message,
            "example.com",
            RecordType::A,
            "example.com",
            Query::Shortened,
        );

        assert_eq!(
            step,
            Step::StopShortening(Intermediate::Records(vec![a(
                "example.com",
                [192, 0, 2, 1]
            )]))
        );
    }

    /// A NODATA at a shortened name proves the zone asked holds that name, so there is no cut there
    /// and the walk asks the real question (RFC 9156 section 3). Reading it as a denial ends the
    /// walk with an answer about a name the client never asked about. Found by review.
    #[test]
    fn a_nodata_at_a_shortened_name_stops_shortening() {
        let mut message = reply("example.com", RecordType::A, Rcode::NOERROR, true);
        message.authorities.push(soa("example.com"));

        let step = read_as(
            &message,
            "example.com",
            RecordType::A,
            "example.com",
            Query::Shortened,
        );

        let Step::StopShortening(Intermediate::NoData(denial)) = step else {
            panic!("not a reason to stop shortening: {step:?}");
        };
        assert_eq!(denial.name, name("example.com"));
        assert!(denial.soa.is_some(), "the lifetime the walk stores it for");
    }

    /// A denial at a shortened name is about the outbound name, not the client's.
    #[test]
    fn a_denial_at_a_shortened_name_names_the_outbound_name() {
        let mut message = reply("example.com", RecordType::A, Rcode::NXDOMAIN, true);
        message.authorities.push(soa("com"));

        let step = read_as(
            &message,
            "example.com",
            RecordType::A,
            "com",
            Query::Shortened,
        );

        assert!(
            matches!(&step, Step::Denied { denial, .. } if denial.name == name("example.com")),
            "{step:?}"
        );
    }

    /// A referral answers a shortened query the same way it answers a whole one.
    #[test]
    fn a_referral_answers_a_shortened_query() {
        let mut message = reply("example.com", RecordType::A, Rcode::NOERROR, false);
        message
            .authorities
            .push(ns("example.com", "ns1.example.com"));

        let step = read_as(
            &message,
            "example.com",
            RecordType::A,
            "com",
            Query::Shortened,
        );

        assert!(matches!(step, Step::Referred(_)), "{step:?}");
    }

    // The zone's own servers.

    /// An authoritative answer that carries the zone's NS set in its authority section gives the
    /// walk that set at the `Zone` rank, with its glue.
    #[test]
    fn an_authoritative_reply_gives_the_zones_own_servers() {
        let mut message = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        message.answers.push(a("www.example.com", [192, 0, 2, 1]));
        message
            .authorities
            .push(ns("example.com", "ns2.example.com"));
        message
            .additionals
            .push(a("ns2.example.com", [192, 0, 2, 8]));
        message
            .additionals
            .push(a("ns.elsewhere.test", [6, 6, 6, 6]));
        let (qname, zone) = (name("www.example.com"), name("example.com"));
        let asked = Asked {
            name: &qname,
            qtype: RecordType::A,
            zone: &zone,
            query: Query::Whole,
        };

        let own = own_servers(&message, asked, Instant::now()).expect("the zone's own set");

        assert_eq!(own.servers().source(), Source::Zone);
        assert_eq!(glue_names(&own), ["ns2.example.com. A"]);
    }

    /// A question for the zone's own NS records is answered from the answer section, which is the
    /// highest rank there is.
    #[test]
    fn the_zones_answer_about_its_servers_is_the_answer_rank() {
        let mut message = reply("example.com", RecordType::NS, Rcode::NOERROR, true);
        message.answers.push(ns("example.com", "ns2.example.com"));
        let zone = name("example.com");
        let asked = Asked {
            name: &zone,
            qtype: RecordType::NS,
            zone: &zone,
            query: Query::Whole,
        };

        let own = own_servers(&message, asked, Instant::now()).expect("the zone's own set");

        assert_eq!(own.servers().source(), Source::Answer);
    }

    /// Without AA, or owned by another zone than the one asked, an NS set is not the zone speaking
    /// about itself.
    #[test]
    fn only_the_zone_asked_speaks_about_its_own_servers() {
        let (qname, zone) = (name("www.example.com"), name("example.com"));
        let asked = Asked {
            name: &qname,
            qtype: RecordType::A,
            zone: &zone,
            query: Query::Whole,
        };

        let mut clear = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
        clear.authorities.push(ns("example.com", "ns2.example.com"));
        assert!(
            own_servers(&clear, asked, Instant::now()).is_none(),
            "AA clear"
        );

        let mut other = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        other
            .authorities
            .push(ns("www.example.com", "ns.www.example.com"));
        assert!(
            own_servers(&other, asked, Instant::now()).is_none(),
            "a zone below"
        );
    }

    /// A denial whose server sent no SOA is marked bare, and keeps the NSEC sets owned inside the
    /// zone asked, so a signed bare denial keeps its proof. A set of another zone stays out. Breaks:
    /// keep no evidence without an SOA (review BT-P-002), or never mark one bare.
    #[test]
    fn a_bare_denial_is_marked_and_keeps_the_proof_of_the_zone_asked() {
        let nsec = |owner: &str| {
            record(
                owner,
                RData::Nsec(dns_proto::Nsec {
                    next_domain_name: name("z.example.com"),
                    type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::A]),
                }),
            )
        };
        let mut bare = reply("gone.example.com", RecordType::A, Rcode::NXDOMAIN, true);
        bare.authorities.push(nsec("a.example.com"));
        bare.authorities.push(nsec("a.example.net"));
        let Step::Denied { denial, .. } =
            read(&bare, "gone.example.com", RecordType::A, "example.com")
        else {
            panic!("a denial");
        };
        assert!(denial.is_bare());
        assert!(denial.soa.is_none());
        assert_eq!(denial.evidence.sets().len(), 1);
        assert_eq!(*denial.evidence.sets()[0].name(), name("a.example.com"));

        let mut typed = reply("gone.example.com", RecordType::A, Rcode::NXDOMAIN, true);
        typed.authorities.push(ns("example.com", "ns1.example.com"));
        let Step::Denied { denial, .. } =
            read(&typed, "gone.example.com", RecordType::A, "example.com")
        else {
            panic!("a denial");
        };
        assert!(
            denial.is_bare(),
            "the answer of type 4 of RFC 2308 section 2.1"
        );
    }

    /// An NXDOMAIN of the walk with the NS set of a cut below the zone asked is not bare: those are
    /// the servers of a delegation, not of the zone that denied the name, which the answer of type
    /// 4 of RFC 2308 section 2.1 carries (review BT-A-004). The NS set of the zone asked is.
    /// Break: drop the bound of the zone asked in `cacheable::is_bare`.
    #[test]
    fn the_servers_of_a_cut_below_the_zone_asked_are_no_type_4_answer() {
        let mut below = reply("a.sub.example.com", RecordType::A, Rcode::NXDOMAIN, true);
        below
            .authorities
            .push(ns("sub.example.com", "ns1.sub.example.com"));
        match read(&below, "a.sub.example.com", RecordType::A, "example.com") {
            Step::Denied { denial, .. } => assert!(!denial.is_bare()),
            other => assert!(!matches!(other, Step::Denied { .. }), "{other:?}"),
        }
        let mut own = reply("a.sub.example.com", RecordType::A, Rcode::NXDOMAIN, true);
        own.authorities.push(ns("example.com", "ns1.example.com"));
        let Step::Denied { denial, .. } =
            read(&own, "a.sub.example.com", RecordType::A, "example.com")
        else {
            panic!("a denial");
        };
        assert!(denial.is_bare());
    }

    /// A denial whose reply held an SOA that the reader refused is not bare: its SOA is of another
    /// zone, or of another class, or the name's own for an NXDOMAIN. The reply of the walk drops
    /// that SOA, so this mark is what keeps it out of the cache (review BT-P-001). A denial with
    /// its SOA is not bare either. Break: mark each denial with no SOA bare.
    #[test]
    fn a_denial_with_a_refused_soa_is_not_bare() {
        let mut chaos = soa("example.com");
        chaos.class = Class::CH;
        for (row, record) in [
            ("another zone", soa("example.net")),
            ("another class", chaos),
            ("the name's own", soa("gone.example.com")),
        ] {
            let mut refused = reply("gone.example.com", RecordType::A, Rcode::NXDOMAIN, true);
            refused.authorities.push(record);
            match read(&refused, "gone.example.com", RecordType::A, "example.com") {
                Step::Denied { denial, .. } => {
                    assert!(denial.soa.is_none(), "{row}");
                    assert!(!denial.is_bare(), "{row}");
                }
                other => assert!(matches!(other, Step::Useless(_)), "{row}: {other:?}"),
            }
        }
        let mut kept = reply("gone.example.com", RecordType::A, Rcode::NXDOMAIN, true);
        kept.authorities.push(soa("example.com"));
        let Step::Denied { denial, .. } =
            read(&kept, "gone.example.com", RecordType::A, "example.com")
        else {
            panic!("a denial");
        };
        assert!(denial.soa.is_some() && !denial.is_bare());
    }

    /// Write the fuzz seeds for `step_read`, where somebody asks for them.
    ///
    /// The seeds are messages, so this test builds them with the same helpers as the tests above
    /// rather than by hand. A change to what the reader reads has one command to refresh them:
    /// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p resolver seeds`. Without the variable this writes
    /// nothing, so a plain test run changes no file.
    #[test]
    fn seeds_for_the_reader() {
        if std::env::var("TADORU_WRITE_FUZZ_SEEDS").is_err() {
            return;
        }
        let to = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/step_read");
        std::fs::create_dir_all(&to).expect("a place for the seeds");
        // The first byte is the target's own: bit 0 is the kind of query, bit 1 a fixed question
        // rather than the reply's, and the rest is how many labels above the name the zone asked
        // sits. Every seed here takes the reply's own question.
        let write = |file: &str, up: u8, query: Query, message: &Message<'_>| {
            let mut seed = vec![(up << 2) | u8::from(query == Query::Shortened)];
            message.write(&mut seed).expect("a message this test built");
            std::fs::write(to.join(file), seed).expect("a seed");
        };

        let mut referral = reply("www.example.com", RecordType::A, Rcode::NOERROR, false);
        referral
            .authorities
            .push(ns("example.com", "ns1.example.com"));
        referral
            .authorities
            .push(ns("example.com", "ns.example.net"));
        referral
            .additionals
            .push(a("ns1.example.com", [192, 0, 2, 53]));
        write("referral", 2, Query::Whole, &referral);

        let mut answer = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        answer
            .answers
            .push(cname("www.example.com", "web.example.com"));
        answer.answers.push(a("web.example.com", [192, 0, 2, 1]));
        write("answer", 1, Query::Whole, &answer);

        // A server that stops at its own alias inside the zone: the alias alone.
        let mut open = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        open.answers
            .push(cname("www.example.com", "cdn.example.com"));
        write("alias-left-open", 1, Query::Whole, &open);

        let mut nodata = reply("www.example.com", RecordType::AAAA, Rcode::NOERROR, true);
        nodata.authorities.push(soa("example.com"));
        write("nodata", 1, Query::Whole, &nodata);

        let mut denial = reply("gone.example.com", RecordType::A, Rcode::NXDOMAIN, true);
        denial.authorities.push(soa("example.com"));
        write("nxdomain", 1, Query::Whole, &denial);

        // A bare denial, with no SOA, and the answer of type 4 of RFC 2308 section 2.1, an NXDOMAIN
        // with the NS set of its zone. And a referral with AA set, which is no denial.
        let bare = reply("gone.example.com", RecordType::A, Rcode::NXDOMAIN, true);
        write("bare-nxdomain", 1, Query::Whole, &bare);
        let mut typed = reply("gone.example.com", RecordType::A, Rcode::NXDOMAIN, true);
        typed.authorities.push(ns("example.com", "ns1.example.com"));
        write("nxdomain-with-servers", 1, Query::Whole, &typed);
        let mut claimed = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        claimed
            .authorities
            .push(ns("example.com", "ns1.example.com"));
        write("referral-with-aa", 2, Query::Whole, &claimed);

        let mut rewritten = reply("www.example.com", RecordType::A, Rcode::NOERROR, true);
        rewritten.answers.push(dname("example.com", "example.net"));
        write("dname", 1, Query::Whole, &rewritten);

        // A question for a DNAME below a DNAME, whose target is delegated, and one at the owner.
        let mut below = reply(
            "www.old.example.com",
            RecordType::DNAME,
            Rcode::NOERROR,
            true,
        );
        below
            .answers
            .push(dname("old.example.com", "sub.example.net"));
        below
            .answers
            .push(cname("www.old.example.com", "www.sub.example.net"));
        below
            .authorities
            .push(ns("sub.example.net", "ns1.sub.example.net"));
        write("dname_question", 2, Query::Whole, &below);

        let mut owner = reply("old.example.com", RecordType::DNAME, Rcode::NOERROR, true);
        owner
            .answers
            .push(dname("old.example.com", "sub.example.net"));
        write("dname_owner", 1, Query::Whole, &owner);

        let mut shortened = reply("example.com", RecordType::A, Rcode::NOERROR, true);
        shortened.answers.push(cname("example.com", "example.net"));
        write("shortened", 1, Query::Shortened, &shortened);

        let label = "a".repeat(63);
        let long = format!("{label}.{label}.{label}.example.com");
        let mut overflow = reply(&long, RecordType::A, Rcode::YXDOMAIN, true);
        overflow
            .answers
            .push(dname("example.com", &format!("{label}.example.net")));
        write("overflow", 1, Query::Whole, &overflow);

        let mut chain = reply("h0.example.com", RecordType::A, Rcode::NOERROR, true);
        for hop in 0..MAX_ALIASES {
            chain.answers.push(cname(
                &format!("h{hop}.example.com"),
                &format!("h{}.example.com", hop + 1),
            ));
        }
        chain
            .answers
            .push(a(&format!("h{MAX_ALIASES}.example.com"), [192, 0, 2, 1]));
        write("chain", 1, Query::Whole, &chain);
    }
}
