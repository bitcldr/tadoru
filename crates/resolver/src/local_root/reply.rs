//! The replies of a copy of the root: what a root server that holds the copy answers to one
//! question, to a query with DO set (RFC 1034 section 4.3.2, RFC 4035 section 3.1).
//!
//! The question N, T of class IN gets, in this order of the rules:
//!
//! 1. T a type that holds no data of a zone, other than ANY, such as AXFR, IXFR or OPT: REFUSED,
//!    with no records. A walk never asks these of the root. A class other than IN: REFUSED too.
//! 2. N the apex:
//!    - T is ANY: the SOA set alone, as RFC 8482 lets a server answer ANY with one set.
//!    - T is RRSIG: each RRSIG record there that covers a set there.
//!    - the apex holds T: that set. For T = NS, the additional section holds the A and AAAA sets
//!      that the copy holds for the root servers, as a root server answers a priming query.
//!    - else NODATA: the SOA, then the NSEC of the apex (RFC 4035 section 3.1.3.1).
//! 3. N a cut C:
//!    - T is DS: the DS set of C, or NODATA from the parent: the SOA and the NSEC of C (RFC 4035
//!      section 3.1.4.1).
//!    - T is NSEC, where C holds one: the NSEC of C, which is data of the parent.
//!    - T is RRSIG, where C holds one over its DS or NSEC set: those RRSIG records. The parent
//!      holds and signs these two sets of a cut alone.
//!    - else, ANY included, a referral, as for a name below C.
//! 4. N below a cut C, whatever T: a referral, AA clear. The authority section holds the NS set of
//!    C, with no RRSIG, because the parent does not sign it, then its DS set, or its NSEC that
//!    proves no DS set (RFC 4035 section 3.1.4). The additional section holds every A and AAAA set
//!    that the copy holds for a name of the NS set, sibling glue included, in the order of the NS
//!    set.
//! 5. N under no cut: NXDOMAIN. The authority section holds the SOA, the NSEC that covers N and the
//!    NSEC that covers the wildcard `*.` of the apex, that one once where it is the same NSEC (RFC
//!    4035 section 3.1.3.2).
//!
//! Every reply but a referral and a refusal has AA set. Each signed set goes with its RRSIG
//! records, right after it in the same section. The SOA of a denial, and its RRSIG records, take
//! the lesser of the lifetime of the set and the MINIMUM field of the SOA (RFC 2308 section 3).
//! Each NSEC record that a reply returns, in a denial, a referral or an answer, takes that
//! lifetime too, and so do the RRSIG records over it (RFC 9077 section 3). It takes the least of
//! three bounds: the lifetime of the SOA of a denial, the lifetime of its set as the index holds
//! it, and the least Original TTL of the signatures over it. So the clamp never lengthens an NSEC,
//! and never gives it more than its signer signed it for. Every other record
//! keeps the lifetime of its set: the least lifetime of its records and of the RRSIG records over
//! it, as the index holds it (RFC 2181 section 5.2).
//!
//! The copy has no bound of size, so a reply never sets TC, and it holds every glue record that
//! the copy holds for a referral.

use dns_proto::{
    Class, Edns, Flags, Message, MessageKind, Name, Opcode, Question, RData, Rcode, Record,
    RecordType, Ttl,
};
use tadoru_core::RecordSet;

use super::{Owner, Place, RootIndex};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

impl RootIndex {
    /// The reply of a root server that holds this copy to `question`, to a query with DO set (RFC
    /// 1034 section 4.3.2, RFC 4035 section 3.1), by the rules of the module documentation. The
    /// question is echoed as it was given, its case included.
    ///
    /// The reply never goes on the wire, so its ID is 0, and RD and RA are clear. It carries an
    /// OPT record with DO set, as the reply of a root server to such a query does, and no option.
    pub fn reply(&self, question: &Question<'_>) -> Message<'static> {
        let mut reply = Message::query(0, Opcode::QUERY, question.clone().into_owned());
        reply.flags = Flags::query(Opcode::QUERY).with_kind(MessageKind::Response);
        let mut edns = Edns::new(Edns::DEFAULT_PAYLOAD_SIZE);
        edns.dnssec_ok = true;
        reply.edns = Some(edns);
        let qtype = question.qtype;
        if question.qclass != Class::IN || !(qtype.is_data() || qtype == RecordType::ANY) {
            reply.set_rcode(Rcode::REFUSED);
            return reply;
        }
        let name = &question.name;
        let answer = match name.is_root() {
            true => self.at_apex(qtype),
            false => match self.cut_of(name) {
                Some(cut) if cut.name == *name => self.at_cut(cut, qtype),
                Some(cut) => self.referral(cut),
                None => self.no_name(name),
            },
        };
        reply.flags = reply.flags.with_authoritative(answer.authoritative);
        reply.set_rcode(answer.rcode);
        reply.answers = answer.answers;
        reply.authorities = answer.authorities;
        reply.additionals = answer.additionals;
        reply
    }

    /// The reply to a question for the apex, of `qtype`.
    fn at_apex(&self, qtype: RecordType) -> Sections {
        let apex = &self.apex;
        let mut sections = Sections::authoritative(Rcode::NOERROR);
        if qtype == RecordType::ANY {
            self.push(&mut sections.answers, &apex.soa);
            return sections;
        }
        let sets = || {
            [&apex.soa, &apex.ns, &apex.dnskey]
                .into_iter()
                .chain(&apex.other)
        };
        if qtype == RecordType::RRSIG {
            sections.answers = self.signatures(sets());
            return sections;
        }
        match sets().find(|set| set.rtype() == qtype) {
            Some(set) => {
                self.push(&mut sections.answers, set);
                if qtype == RecordType::NS {
                    for servers in &self.root_servers {
                        self.push(&mut sections.additionals, servers);
                    }
                }
            }
            None => self.no_data(&mut sections, apex.other(RecordType::NSEC)),
        }
        sections
    }

    /// The reply to a question for the cut `cut` itself, of `qtype`.
    fn at_cut(&self, cut: &Owner, qtype: RecordType) -> Sections {
        let mut sections = Sections::authoritative(Rcode::NOERROR);
        // The sets of a cut that the parent holds and signs. Its NS set is data of the child.
        let parent_sets = || {
            [RecordType::DS, RecordType::NSEC]
                .into_iter()
                .filter_map(|rtype| cut.set(rtype))
        };
        match (qtype, cut.set(qtype)) {
            (RecordType::DS, Some(ds)) => self.push(&mut sections.answers, ds),
            (RecordType::DS, None) => self.no_data(&mut sections, cut.set(RecordType::NSEC)),
            (RecordType::NSEC, Some(nsec)) => self.push(&mut sections.answers, nsec),
            (RecordType::RRSIG, _) if parent_sets().any(|set| !set.signatures().is_empty()) => {
                sections.answers = self.signatures(parent_sets());
            }
            _ => return self.referral(cut),
        }
        sections
    }

    /// The referral to `cut`, with AA clear.
    fn referral(&self, cut: &Owner) -> Sections {
        let mut sections = Sections {
            authoritative: false,
            ..Sections::authoritative(Rcode::NOERROR)
        };
        let Some(ns) = cut.set(RecordType::NS) else {
            return sections;
        };
        // The NS set of a cut is data of the child, which the parent does not sign, so a
        // signature over it that a copy holds is not sent.
        sections.authorities.extend(ns.to_records(ns.ttl()));
        if let Some(proof) = cut
            .set(RecordType::DS)
            .or_else(|| cut.set(RecordType::NSEC))
        {
            self.push(&mut sections.authorities, proof);
        }
        for rdata in ns.rdata() {
            let RData::Ns(server) = rdata else {
                continue;
            };
            let Some(owner) = self.owner(server) else {
                continue;
            };
            for rtype in [RecordType::A, RecordType::AAAA] {
                if let Some(addresses) = owner.set(rtype) {
                    self.push(&mut sections.additionals, addresses);
                }
            }
        }
        sections
    }

    /// The NXDOMAIN of `name`, which is under no cut of the root.
    fn no_name(&self, name: &Name<'_>) -> Sections {
        let mut sections = Sections::authoritative(Rcode::NXDOMAIN);
        self.push_soa(&mut sections.authorities);
        let covering = self.nsec_covering(name);
        let wildcard = Name::root()
            .wildcard_child()
            .and_then(|wildcard| self.nsec_covering(&wildcard));
        if let Some(nsec) = covering {
            self.push(&mut sections.authorities, nsec);
        }
        if let Some(nsec) = wildcard
            && covering.is_none_or(|covering| covering.name() != nsec.name())
        {
            self.push(&mut sections.authorities, nsec);
        }
        sections
    }

    /// A NODATA: the SOA of the denial, then `nsec`, the NSEC of the name, where there is one.
    fn no_data(&self, sections: &mut Sections, nsec: Option<&RecordSet>) {
        self.push_soa(&mut sections.authorities);
        if let Some(nsec) = nsec {
            self.push(&mut sections.authorities, nsec);
        }
    }

    /// The SOA of a denial and its RRSIG records, at [`Self::denial_ttl`].
    fn push_soa(&self, section: &mut Vec<Record<'static>>) {
        let soa = &self.apex.soa;
        let ttl = self.denial_ttl();
        section.extend(soa.to_records(ttl));
        section.extend(soa.signature_records(ttl));
    }

    /// The lifetime of the SOA of a denial: the lesser of the lifetime of the SOA set and its
    /// MINIMUM field (RFC 2308 section 3). A MINIMUM with the top bit set reads as 0, as such a
    /// lifetime does (RFC 2181 section 8).
    fn denial_ttl(&self) -> Ttl {
        let soa = &self.apex.soa;
        let minimum = match soa.rdata() {
            [RData::Soa(fields)] => Ttl::new(fields.minimum).unwrap_or(Ttl::ZERO),
            // `build` holds one SOA record at the apex, so this is a guard alone.
            _ => soa.ttl(),
        };
        soa.ttl().min(minimum)
    }

    /// The lifetime that a reply gives `set` and the RRSIG records over it. An NSEC set takes the
    /// least of three: its own lifetime, [`Self::denial_ttl`] (RFC 9077 section 3), and the least
    /// Original TTL of the signatures over it, so the clamp never gives the NSEC more than its
    /// signer signed it for. Any other set takes its own.
    fn ttl_of(&self, set: &RecordSet) -> Ttl {
        match set.rtype() {
            RecordType::NSEC => set
                .signatures()
                .iter()
                // An Original TTL with the top bit set reads as 0, as such a lifetime does (RFC
                // 2181 section 8).
                .map(|signature| Ttl::new(signature.original_ttl()).unwrap_or(Ttl::ZERO))
                .fold(set.ttl().min(self.denial_ttl()), Ttl::min),
            _ => set.ttl(),
        }
    }

    /// The records of `set`, then the RRSIG records over it, at [`Self::ttl_of`].
    fn push(&self, section: &mut Vec<Record<'static>>, set: &RecordSet) {
        let ttl = self.ttl_of(set);
        section.extend(set.to_records(ttl));
        section.extend(set.signature_records(ttl));
    }

    /// The RRSIG records over each of `sets`, each at [`Self::ttl_of`] its set. A signature that
    /// covers no set of its owner is not here: the index keeps it apart, for the digest alone.
    fn signatures<'s>(&self, sets: impl Iterator<Item = &'s RecordSet>) -> Vec<Record<'static>> {
        sets.flat_map(|set| set.signature_records(self.ttl_of(set)))
            .collect()
    }

    /// The cut that holds `name` or is above it, where the copy has one. Each owner one label below
    /// the apex is a cut, so the label of `name` next to the root decides.
    fn cut_of(&self, name: &Name<'_>) -> Option<&Owner> {
        let top = name.rightmost(1);
        self.owner(&top).filter(|owner| owner.place == Place::Cut)
    }

    /// The owner below the apex of the name `name`, in any case.
    fn owner(&self, name: &Name<'_>) -> Option<&Owner> {
        let at = self
            .below
            .binary_search_by(|owner| owner.name.canonical_cmp(name))
            .ok()?;
        self.below.get(at)
    }
}

/// The parts of a reply that depend on the question.
struct Sections {
    authoritative: bool,
    rcode: Rcode,
    answers: Vec<Record<'static>>,
    authorities: Vec<Record<'static>>,
    additionals: Vec<Record<'static>>,
}

impl Sections {
    /// Empty sections of a reply with AA set and `rcode`.
    fn authoritative(rcode: Rcode) -> Self {
        Self {
            authoritative: true,
            rcode,
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    }
}
