//! Fuzz the reader of the walk: a reply from a server nobody here controls.
//!
//! `Step::read` is the one place every reply of the recursive walk passes, and it decides where
//! the walk goes next. So besides never panicking, it holds the bailiwick rules on its output:
//!
//! - A referral goes strictly below the zone asked, and the name is inside it. Every address it
//!   carries is owned by a server its NS set names, at or below the zone asked, in class IN. That
//!   is the parent, which sent it, so sibling glue passes. This target first held glue under the
//!   child's apex, and the reader has kept sibling glue since a live run found `com` unreachable
//!   without it.
//! - The evidence of a referral, a denial, an answer, a restart and an overflow is owned inside the
//!   zone asked, and holds 16 sets at most. A DS set is the apex's.
//! - An answer, a denial, an alias and an overflow carry records of class IN only, owned by names
//!   inside the zone asked. A server speaks for its own zone and for nothing else.
//! - The count of aliases followed stays inside the walk's own bound.
//! - An answer to a question of any type but CNAME and ANY holds a record of that type owned by
//!   the end of its chain: the target of its last CNAME, or the name asked where it has none. A
//!   DNAME above the name is a link of the chain whatever the type (RFC 6672 section 3.2), so a
//!   question for a DNAME is never answered by one owned above the name.
//!
//! - A restart goes to the target of the last alias it kept, where it kept a CNAME. A NOERROR
//!   denial whose reply holds an alias in class IN has an SOA in class IN beside it: an alias with
//!   nothing after it and no SOA is a restart, and one that leads nowhere says nothing. After an
//!   alias it followed, such a denial keeps its SOA: an SOA of another zone makes a restart.
//!
//! - A denial that the reader marks bare has no SOA, and its reply has an empty answer section and
//!   no SOA record of any kind.
//!
//! `cacheable` reads the same reply as a forward's. Where it gives a bare denial, a denial with no
//! SOA, the reply is a NOERROR or an NXDOMAIN that is not truncated, its answer section is empty,
//! its authority section holds no SOA, a NOERROR holds no NS record, and an NXDOMAIN holds NS
//! records of names strictly above the name asked alone. The denial is of the name asked, and it
//! denies every type exactly for an NXDOMAIN. `cacheable` does not read the question of the reply,
//! which its callers check, so these hold for a reply to another question too.
//!
//! Beside the reader, `AliasWalk` reads the same reply: it stays inside its bound, reads no name
//! twice, and reads the section the same in reverse. Read as the reader reads it, in the zone
//! asked, it reads no name past the first target outside the zone.
//!
//! Both read the reply again with the name of a `[[forward]]`: the target of the first CNAME of
//! the answer section, where there is one. Where the name asked is not that forward's, no record of
//! the step is owned at or below the name of the forward, and a restart into it holds only the
//! links before it. The walk of the aliases reads a beginning of the walk with no forward, and a
//! fault that it finds is the fault of that walk too. With no forward the reader reads as before.
//!
//! The first byte chooses what went out, and the rest is the reply. Bit 0 is the kind of query.
//! Bit 1 chooses the question: clear takes the reply's own question, so the reader's rules are
//! reached rather than stopped at the question check, and set asks a fixed one, so a reply to
//! another question, or to none, is read as well. The other bits say how many labels above the
//! name the zone asked sits, wrapped to the name's own labels.

#![no_main]

use std::time::Instant;

use dns_proto::{Class, Message, Name, RData, Rcode, RecordType};
use libfuzzer_sys::fuzz_target;
use resolver::{Asked, Intermediate, Query, Signer, Step};

/// The walk's bound on aliases. A DNAME that overflows counts as one, inside the same bound.
const MOST_FOLLOWED: usize = 12;

fuzz_target!(|data: &[u8]| {
    let Some((&control, bytes)) = data.split_first() else {
        return;
    };
    let Ok(reply) = Message::parse(bytes) else {
        return;
    };
    let fixed = Name::from_text("www.example.com").expect("a name this target wrote");
    let (name, qtype) = match (control & 2, reply.questions.first()) {
        (0, Some(question)) => (question.name.clone(), question.qtype),
        (0, None) => return,
        _ => (fixed, RecordType::A),
    };
    let query = match control & 1 {
        0 => Query::Whole,
        _ => Query::Shortened,
    };
    let up = usize::from(control >> 2) % (name.label_count() + 1);
    let mut zone: Name<'_> = name.clone();
    for _ in 0..up {
        match zone.parent() {
            Some(parent) => zone = parent.into_owned(),
            None => break,
        }
    }
    let asked = Asked {
        name: &name,
        qtype,
        zone: &zone,
        query,
    };

    // One moment for both reads, so a lifetime reads the same in each.
    let now = Instant::now();
    let reading = Step::read(&reply, asked, now);

    assert!(reading.followed <= MOST_FOLLOWED, "{}", reading.followed);
    let inside = |records: &[dns_proto::Record<'_>]| {
        for record in records {
            assert_eq!(record.class, Class::IN, "{record:?}");
            assert!(
                record.name.is_subdomain_of(&zone),
                "{record:?} outside {zone}"
            );
        }
    };
    // The evidence of a denial or an answer is the zone's too: each set is owned inside it, in
    // class IN, and carries no more than 16 sets.
    let evidence_inside = |evidence: &tadoru_core::Evidence| {
        assert!(
            evidence.sets().len() <= 16,
            "{} sets",
            evidence.sets().len()
        );
        for set in evidence.sets() {
            assert_eq!(set.class(), Class::IN);
            assert!(
                set.name().is_subdomain_of(&zone),
                "{} outside {zone}",
                set.name()
            );
        }
    };
    match &reading.step {
        Step::Referred(delegation) => {
            let apex = delegation.apex();
            assert!(
                *apex != zone && apex.is_subdomain_of(&zone),
                "{apex} from {zone}"
            );
            assert!(name.is_subdomain_of(apex), "{name} under {apex}");
            assert_eq!(delegation.servers().value().class(), Class::IN);
            match delegation.signer() {
                Signer::Unsigned { evidence } => evidence_inside(evidence.value()),
                Signer::Signed { ds } => assert_eq!(ds.value().name(), apex),
                Signer::Unknown => {}
            }
            for known in delegation.addresses() {
                let set = known.value();
                assert_eq!(set.class(), Class::IN);
                assert!(
                    set.name().is_subdomain_of(&zone),
                    "{} outside {zone}",
                    set.name()
                );
                assert!(
                    delegation.server_names().any(|server| server == set.name()),
                    "{} is not a server",
                    set.name()
                );
            }
        }
        Step::Answered { records, evidence } => {
            inside(records);
            evidence_inside(evidence);
            if qtype != RecordType::CNAME && qtype != RecordType::ANY {
                let end = records
                    .iter()
                    .rev()
                    .find_map(|record| match &record.rdata {
                        RData::Cname(target) => Some(target),
                        _ => None,
                    })
                    .unwrap_or(&name);
                assert!(
                    records
                        .iter()
                        .any(|record| record.name == *end && record.record_type() == qtype),
                    "no {qtype} at {end} in {records:?}"
                );
            }
        }
        Step::TooLong { records, evidence } => {
            inside(records);
            evidence_inside(evidence);
        }
        // A restart goes to the end of the chain it kept: the target of its last alias.
        Step::Restart {
            records,
            effective,
            evidence,
        } => {
            inside(records);
            evidence_inside(evidence);
            let end = records.iter().rev().find_map(|record| match &record.rdata {
                RData::Cname(target) => Some(target),
                _ => None,
            });
            assert!(
                end.is_none_or(|end| end == effective),
                "{effective} after {records:?}"
            );
        }
        Step::Denied { records, denial } => {
            inside(records);
            // A NOERROR denial beside an alias, followed or not, needs an SOA in the reply. Without
            // one, the reply does not settle the end of the chain.
            if reply.rcode() == Rcode::NOERROR
                && reply.answers.iter().any(|record| {
                    record.class == Class::IN
                        && matches!(record.record_type(), RecordType::CNAME | RecordType::DNAME)
                })
            {
                assert!(
                    reply.authorities.iter().any(|record| {
                        record.class == Class::IN && record.record_type() == RecordType::SOA
                    }),
                    "a NODATA beside an alias with no SOA"
                );
            }
            // After an alias it followed, the SOA is one the denial keeps: one of another zone
            // bounds no denial of the target.
            if reply.rcode() == Rcode::NOERROR && !records.is_empty() {
                assert!(
                    denial.soa.is_some(),
                    "a NODATA after an alias with no SOA of its own"
                );
            }
            if denial.is_bare() {
                assert!(denial.soa.is_none());
                assert!(reply.answers.is_empty());
                assert!(
                    reply
                        .authorities
                        .iter()
                        .all(|record| record.record_type() != RecordType::SOA)
                );
            }
            assert!(
                denial.name.is_subdomain_of(&zone),
                "{} outside {zone}",
                denial.name
            );
            if let Some(soa) = &denial.soa {
                assert!(
                    soa.name().is_subdomain_of(&zone),
                    "{} outside {zone}",
                    soa.name()
                );
                assert!(denial.name.is_subdomain_of(soa.name()));
            }
            evidence_inside(&denial.evidence);
        }
        // Only a shortened query stops shortening, and what it says is about the zone asked.
        Step::StopShortening(said) => {
            assert_eq!(query, Query::Shortened);
            assert_eq!(reading.followed, 0);
            match said {
                Intermediate::Records(records) => inside(records),
                Intermediate::NoData(denial) => {
                    assert!(
                        denial.name.is_subdomain_of(&zone),
                        "{} outside {zone}",
                        denial.name
                    );
                }
            }
        }
        Step::Useless(_) => {}
    }

    // The walk that the walk and the forwarder read every reply with before this reader, and that
    // the pipeline and the cache read. It stops inside its bound, reads no name twice, and says
    // the same of the section in reverse, because the order of the section decides nothing.
    let question = dns_proto::Question {
        name: name.clone(),
        qtype,
        qclass: Class::IN,
    };
    if let Some(denial) = resolver::cacheable(&reply, &question).denial
        && denial.denial.soa.is_none()
    {
        let nxdomain = reply.rcode() == Rcode::NXDOMAIN;
        assert!(nxdomain || reply.rcode() == Rcode::NOERROR, "{:?}", reply.rcode());
        assert!(!reply.flags.truncated());
        assert!(reply.answers.is_empty());
        for record in &reply.authorities {
            assert_ne!(record.record_type(), RecordType::SOA);
            if record.record_type() == RecordType::NS {
                assert!(nxdomain, "a referral read as a denial");
                assert!(
                    record.name != question.name && question.name.is_subdomain_of(&record.name),
                    "{} beside {}",
                    record.name,
                    question.name
                );
            }
        }
        assert_eq!(denial.name, question.name);
        assert_eq!(denial.rtype.is_none(), nxdomain);
    }

    let walk = resolver::AliasWalk::of(&reply.answers, &question);
    assert!(walk.targets.len() <= 16, "{} targets", walk.targets.len());
    for (at, target) in walk.targets.iter().enumerate() {
        assert!(*target != question.name && !walk.targets[..at].contains(target));
    }
    let mut reversed = reply.answers.clone();
    reversed.reverse();
    assert_eq!(resolver::AliasWalk::of(&reversed, &question), walk);

    // The same walk as the reader reads the reply of a server of the zone. Every target before the
    // last is inside the zone, because the first one outside it is the last name read.
    let zoned = resolver::AliasWalk::in_zone(&reply.answers, asked);
    assert!(zoned.targets.len() <= 16, "{} targets", zoned.targets.len());
    if let Some((_, before)) = zoned.targets.split_last() {
        for target in before {
            assert!(target.is_subdomain_of(&zone), "{target} outside {zone}");
        }
    }
    assert_eq!(resolver::AliasWalk::in_zone(&reversed, asked), zoned);

    // The same reply, read with the name of a forward.
    let forwarded: Vec<Name<'static>> = reply
        .answers
        .iter()
        .find_map(|record| match &record.rdata {
            RData::Cname(target) => Some(target.clone().into_owned()),
            _ => None,
        })
        .into_iter()
        .collect();
    let owned = |at: &Name<'_>| forwarded.iter().any(|suffix| at.is_subdomain_of(suffix));
    let cut = Step::read_with_forwarded(&reply, asked, now, &forwarded);
    assert!(cut.followed <= MOST_FOLLOWED, "{}", cut.followed);
    if forwarded.is_empty() {
        assert_eq!(cut.step, reading.step);
    }
    let kept: &[dns_proto::Record<'_>] = match &cut.step {
        Step::Answered { records, .. }
        | Step::Denied { records, .. }
        | Step::Restart { records, .. }
        | Step::TooLong { records, .. } => records,
        Step::Referred(_) | Step::StopShortening(_) | Step::Useless(_) => &[],
    };
    if !owned(&name) {
        for record in kept {
            assert!(!owned(&record.name), "{record:?} past {forwarded:?}");
        }
    }
    let cut_walk = resolver::AliasWalk::in_zone_with_forwarded(&reply.answers, asked, &forwarded);
    assert!(
        zoned.targets.starts_with(&cut_walk.targets),
        "{cut_walk:?} {zoned:?}"
    );
    if cut_walk.fault().is_some() {
        assert_eq!(cut_walk, zoned);
    }
});
