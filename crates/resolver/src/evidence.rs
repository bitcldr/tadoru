//! The records of a reply that can prove a denial, gathered once.
//!
//! The reader of the walk, the forwarder's `cacheable` and the referral reader all keep the NSEC and
//! NSEC3 sets of a reply with their signatures, and nothing here trusts them. The proof reader of
//! `07-dnssec-validation/03-denial-of-existence.md` says what they prove.

use std::collections::HashMap;

use ariadne_core::{Evidence, RecordSet};
use dns_proto::{Class, Message, Name, RData, Record, RecordType};

/// The most NSEC and NSEC3 sets one reply gives as evidence. A proof names three at most; the rest is
/// room for a zone with two chains during a change of salt. A reply past it keeps the first ones.
pub(crate) const MOST_DENIAL_SETS: usize = 16;

/// The records of an authority section in class IN, owned inside one zone, grouped once by owner
/// and type, with the signatures of each group beside it.
pub(crate) struct Found<'r> {
    groups: Vec<Group<'r>>,
}

pub(crate) struct Group<'r> {
    owner: &'r Name<'r>,
    rtype: RecordType,
    records: Vec<&'r Record<'r>>,
    signatures: Vec<&'r Record<'r>>,
}

impl<'r> Found<'r> {
    /// One pass over the section, keeping only the types a proof reads: NSEC, NSEC3, SOA and DS,
    /// and the RRSIG records over them. A map finds each group, so the pass is linear in the
    /// section. No NSEC or NSEC3 group opens past [`MOST_DENIAL_SETS`], so a reply of thousands of
    /// denial owners costs the first sixteen and a skip for the rest.
    pub(crate) fn of(reply: &'r Message<'r>, zone: &Name<'_>) -> Self {
        let mut groups: Vec<Group<'r>> = Vec::new();
        let mut index: HashMap<(&'r Name<'r>, RecordType), usize> = HashMap::new();
        let mut denials = 0;
        for record in &reply.authorities {
            if record.class != Class::IN || !record.name.is_subdomain_of(zone) {
                continue;
            }
            let (rtype, signature) = match &record.rdata {
                RData::Rrsig(rrsig) => (rrsig.type_covered(), true),
                _ => (record.record_type(), false),
            };
            let denial = matches!(rtype, RecordType::NSEC | RecordType::NSEC3);
            if !denial && !matches!(rtype, RecordType::SOA | RecordType::DS) {
                continue;
            }
            let at = match index.get(&(&record.name, rtype)) {
                Some(at) => *at,
                None => {
                    if denial && denials == MOST_DENIAL_SETS {
                        continue;
                    }
                    denials += usize::from(denial);
                    groups.push(Group {
                        owner: &record.name,
                        rtype,
                        records: Vec::new(),
                        signatures: Vec::new(),
                    });
                    index.insert((&record.name, rtype), groups.len() - 1);
                    groups.len() - 1
                }
            };
            match signature {
                true => groups[at].signatures.push(record),
                false => groups[at].records.push(record),
            }
        }
        Self { groups }
    }

    /// The set of `rtype` at `owner`, with its signatures.
    pub(crate) fn set(&self, owner: &Name<'_>, rtype: RecordType) -> Option<RecordSet> {
        let group = self
            .groups
            .iter()
            .find(|group| group.rtype == rtype && group.owner == owner)?;
        group.signed()
    }

    /// The NSEC and NSEC3 sets `wanted` picks, each with its signatures, the first
    /// [`MOST_DENIAL_SETS`] of them.
    pub(crate) fn denials(&self, wanted: impl Fn(&Name<'_>, RecordType) -> bool) -> Vec<RecordSet> {
        self.groups
            .iter()
            .filter(|group| matches!(group.rtype, RecordType::NSEC | RecordType::NSEC3))
            .filter(|group| wanted(group.owner, group.rtype))
            .filter_map(Group::signed)
            .take(MOST_DENIAL_SETS)
            .collect()
    }
}

impl Group<'_> {
    pub(crate) fn signed(&self) -> Option<RecordSet> {
        let owned = |records: &[&Record<'_>]| -> Vec<Record<'static>> {
            records
                .iter()
                .map(|record| (*record).clone().into_owned())
                .collect()
        };
        RecordSet::new(owned(&self.records))?.with_signatures(owned(&self.signatures))
    }
}

/// Every NSEC and NSEC3 set of the authority section owned inside `zone`, each with its signatures,
/// the first [`MOST_DENIAL_SETS`] of them, and the signatures over the SOA at `soa`, as
/// [`Evidence`]. `None` where the pieces do not make evidence, which a reply cannot meet.
pub(crate) fn denial_evidence(
    reply: &Message<'_>,
    zone: &Name<'_>,
    soa: Option<&Name<'_>>,
) -> Option<Evidence> {
    let found = Found::of(reply, zone);
    let sets = found.denials(|_, _| true);
    let soa_signatures = soa
        .and_then(|soa| {
            found
                .groups
                .iter()
                .find(|group| group.rtype == RecordType::SOA && group.owner == soa)
        })
        .map(|group| {
            group
                .signatures
                .iter()
                .map(|record| (*record).clone().into_owned())
                .collect()
        })
        .unwrap_or_default();
    Evidence::new(sets, soa_signatures)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Opcode, Question, Ttl};

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn reply(authorities: Vec<Record<'static>>) -> Message<'static> {
        let query = Message::query(
            1,
            Opcode::QUERY,
            Question {
                name: name("www.example.com"),
                qtype: RecordType::A,
                qclass: Class::IN,
            },
        );
        let mut reply = Message::response_to(&query, 4096).into_owned();
        reply.authorities = authorities;
        reply
    }

    fn nsec3(owner: &str) -> Record<'static> {
        let nsec3 = dns_proto::Nsec3::new(
            dns_proto::Nsec3Hash::SHA1,
            0,
            0,
            vec![],
            vec![1; 20],
            dns_proto::TypeBitmap::from_types(&[RecordType::A]),
        )
        .unwrap();
        Record::new(
            name(owner),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Nsec3(nsec3),
        )
    }

    /// Only the types a proof reads are grouped, and no denial group opens past sixteen.
    #[test]
    fn the_grouping_keeps_the_types_a_proof_reads() {
        let mut authorities: Vec<Record<'static>> = (0..20)
            .map(|n| nsec3(&format!("h{n}.example.com")))
            .collect();
        authorities.push(Record::new(
            name("x.example.com"),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A([192, 0, 2, 1].into()),
        ));
        let reply = reply(authorities);
        let found = Found::of(&reply, &name("example.com"));
        assert_eq!(
            found.groups.len(),
            MOST_DENIAL_SETS,
            "twenty denials and an address"
        );
        assert!(
            found
                .groups
                .iter()
                .all(|group| group.rtype == RecordType::NSEC3)
        );
        let evidence = denial_evidence(&reply, &name("example.com"), None).unwrap();
        assert_eq!(evidence.sets().len(), MOST_DENIAL_SETS);
    }

    /// A signature that arrives before its set joins the same group.
    #[test]
    fn a_signature_before_its_set_joins_it() {
        let rrsig = dns_proto::Rrsig::new(
            RecordType::NSEC3,
            dns_proto::Algorithm::ED25519,
            3,
            300,
            9,
            1,
            7,
            name("example.com"),
            vec![1; 64],
        );
        let signature = Record::new(
            name("h1.example.com"),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Rrsig(rrsig),
        );
        let reply = reply(vec![signature, nsec3("h1.example.com")]);
        let evidence = denial_evidence(&reply, &name("example.com"), None).unwrap();
        assert_eq!(evidence.sets().len(), 1);
        assert_eq!(evidence.sets()[0].signatures().len(), 1);
    }
}
