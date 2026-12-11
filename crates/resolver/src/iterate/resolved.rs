//! How one walk ended, and the reply that a name server would have sent for it.

use dns_proto::{Message, Name, Opcode, Rcode, Record};

use crate::request::Request;
use crate::step::{Denial, DenialKind};

/// How one walk ended.
pub(super) enum Resolved {
    /// The records the client reads: the aliases, then the records of the type asked for. `zone`
    /// is the apex of the zone whose server answered.
    Answer {
        records: Vec<Record<'static>>,
        zone: Name<'static>,
        /// The NSEC and NSEC3 sets of the reply that gave the answer, which prove a wildcard.
        evidence: tadoru_core::Evidence,
    },
    /// A denial of the end of the chain, with the aliases that led there.
    Denial {
        denial: Denial,
        records: Vec<Record<'static>>,
    },
    /// A DNAME made the name too long, which is YXDOMAIN, with the records that led there.
    TooLong(Vec<Record<'static>>),
    /// An alias led to `target`, a name that a `[[forward]]` owns, and the walk stopped there.
    /// `records` holds the aliases that led there. The forward answers for the target.
    Handed {
        records: Vec<Record<'static>>,
        target: Name<'static>,
    },
}

impl Resolved {
    /// Whether this is a denial that its server sent bare ([`Denial::bare`]).
    pub(super) fn is_bare(&self) -> bool {
        matches!(self, Self::Denial { denial, .. } if denial.is_bare())
    }

    /// The name of a forward where the walk stopped, for [`Resolved::Handed`].
    pub(super) fn handed(&self) -> Option<Name<'static>> {
        match self {
            Self::Handed { target, .. } => Some(target.clone()),
            _ => None,
        }
    }
}

/// The reply a name server would have sent for what the walk found. A walk that stopped at the
/// name of a forward gives NOERROR with the aliases that led there.
pub(super) fn reply_of(request: &Request<'_>, resolved: Resolved) -> Message<'static> {
    let query = Message::query(0, Opcode::QUERY, request.question.clone().into_owned());
    let mut reply = Message::response_to(&query, 0);
    match resolved {
        Resolved::Answer {
            records, evidence, ..
        } => {
            reply.answers = records;
            reply.authorities = evidence.to_records();
        }
        Resolved::Handed { records, .. } => reply.answers = records,
        Resolved::TooLong(records) => {
            reply.answers = records;
            reply.set_rcode(Rcode::YXDOMAIN);
        }
        Resolved::Denial { denial, records } => {
            reply.answers = records;
            reply.set_rcode(match denial.kind {
                DenialKind::NoName => Rcode::NXDOMAIN,
                DenialKind::NoData => Rcode::NOERROR,
            });
            if let Some(soa) = denial.soa {
                reply.authorities = soa.to_records(soa.ttl());
                reply.authorities.extend(soa.signature_records(soa.ttl()));
            }
            reply.authorities.extend(denial.evidence.to_records());
        }
    }
    reply
}
