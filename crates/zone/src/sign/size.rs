//! How large a zone gets with its signatures, worked out before any is made.

use dns_proto::{Record, RecordType};

use super::{Covered, KeysProblem, MAX_KEYS, MAX_SIGNERS, ZoneKey, nsec, nsec3, source_sets, uses};
use crate::Zone;
use crate::signed_file::Denial;

/// The octets of a record before its data: the type, the class, the lifetime and the length.
pub(super) const HEAD: usize = 10;

/// The keys of a zone, by count and size. Two RSA keys can have two sizes, so each size here is the
/// largest one, whichever key has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyShape {
    /// The keys of the DNSKEY set.
    pub keys: usize,
    /// How many of them sign the DNSKEY set.
    pub sign_keys: usize,
    /// How many of them sign every other set.
    pub sign_rest: usize,
    /// The octets of the longest signature, over the keys that sign.
    pub signature: usize,
    /// The octets of the longest public key, over all `keys`.
    pub public_key: usize,
}

impl KeyShape {
    /// The shape of `keys`. The octets of a signature are a bound for each algorithm that signs a
    /// zone here: one is no longer than the public key, or it has 64 octets.
    ///
    /// # Errors
    ///
    /// [`KeysProblem`] for keys that cannot sign a zone, as [`super::Draft::of`] refuses them.
    pub fn of<K: ZoneKey>(keys: &[K]) -> Result<Self, KeysProblem> {
        let uses = uses(keys)?;
        let signers = |covered| uses.iter().filter(|key| key.signs(covered)).count();
        let longest = uses
            .iter()
            .map(|key| key.dnskey.public_key().len())
            .max()
            .unwrap_or_default();
        Ok(Self {
            keys: uses.len(),
            sign_keys: signers(Covered::Keys),
            sign_rest: signers(Covered::Rest),
            signature: longest.max(64),
            public_key: longest,
        })
    }

    /// The largest shape of these keys in a rollover: two keys sign each set, and there is one key
    /// more.
    #[must_use]
    pub fn in_a_rollover(self) -> Self {
        Self {
            keys: self.keys.saturating_add(1).min(MAX_KEYS),
            sign_keys: MAX_SIGNERS,
            sign_rest: MAX_SIGNERS,
            ..self
        }
    }
}

/// What a signed zone serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedSize {
    pub signatures: usize,
    /// The records of the source, the DNSKEY records, those of the chain and the signatures.
    pub records: usize,
    /// The octets of those records on the wire, with every name in full. Where the keys have more
    /// than one size, this is an upper bound.
    pub octets: usize,
    /// [`Holding::parts`], all of the source.
    pub parts: usize,
}

/// What a version of a zone holds, for the memory of a comparison with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Holding {
    /// The records that it serves.
    pub records: usize,
    /// The heap of the parts of those with a list of them ([`RData::parts_bound`](dns_proto::RData::parts_bound)).
    pub parts: usize,
}

/// The memory of a run that signs a zone, in octets, as an estimate that does not undercount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunRoom {
    /// The new version with its source, which stays after the run.
    pub keeps: usize,
    /// What the run alone holds beside it: the draft, then the records of the difference to the
    /// version before with a copy of the octets of one side, which checks it, and then the octets of
    /// the file.
    pub works: usize,
}

impl SignedSize {
    /// The octets of a record of a version beside its wire form: the record itself, the blocks of
    /// its names and its data, and its place in a map.
    const KEPT: usize = 1_200;
    /// The same for a record of the draft and for the form of one in the file.
    const WORKED: usize = 650;

    /// A record in a difference beside its octets: its slot in a list, the slot of its identity in
    /// the set that finds a record twice, the owner of a cut and its slots, and the head of each
    /// block. Two versions can have no record in common, so each record of both counts.
    const COMPARED: usize = 550;

    /// The two buffers that a comparison writes the data of two records into, each of at most the
    /// longest data and with the room that its growth leaves.
    const BUFFERS: usize = 4 << 16;

    /// What a version of this size holds.
    pub fn holding(&self) -> Holding {
        Holding {
            records: self.records,
            parts: self.parts,
        }
    }

    /// The memory of a run that makes a version of this size, where one of `before` is served. The
    /// three parts of `works` come one after the other. The records of a difference have at most the
    /// octets of a whole answer, and so have their identities, which stand beside them. The parts of
    /// a list take far more than their octets, so they count apart, those of both versions in a
    /// difference. The lists of the source can have as much spare room again.
    pub fn room(&self, before: Holding) -> RunRoom {
        let records = |count: usize, each: usize| count.saturating_mul(each);
        let sum = |parts: [usize; 4]| parts.into_iter().fold(0, usize::saturating_add);
        let worked = sum([
            self.octets,
            records(self.records, Self::WORKED),
            self.parts,
            0,
        ]);
        let compared = sum([
            self.octets.saturating_mul(2),
            records(self.records.saturating_add(before.records), Self::COMPARED),
            self.parts.saturating_add(before.parts),
            Self::BUFFERS,
        ]);
        RunRoom {
            keeps: sum([
                self.octets,
                records(self.records, Self::KEPT),
                self.parts.saturating_mul(2),
                0,
            ]),
            works: worked.max(compared),
        }
    }
}

impl Zone {
    /// The size of this source with a chain of `denial` and the signatures of `keys`. It needs no
    /// key, and it signs and hashes nothing.
    pub fn signed_size(&self, keys: &KeyShape, denial: Denial) -> SignedSize {
        let apex = self.apex.wire_len();
        // The fields of an RRSIG before the name of the signer have 18 octets (RFC 4034 section
        // 3.1), and those of a DNSKEY before the key have 4 (section 2.1).
        let signature = |owner: usize| owner + HEAD + 18 + apex + keys.signature;
        let mut size = SignedSize {
            signatures: 0,
            records: keys.keys,
            octets: keys.keys * (apex + HEAD + 4 + keys.public_key),
            parts: self.holding().parts,
        };
        let mut sign = |owner: usize, signers: usize| {
            size.signatures += signers;
            size.octets += signers * signature(owner);
        };
        sign(apex, keys.sign_keys);
        // The SOA, which is no set of `source_sets`.
        sign(apex, keys.sign_rest);
        for set in source_sets(self) {
            debug_assert!(set.covered() == Covered::Rest && set.rtype != RecordType::SOA);
            sign(set.owner.wire_len(), keys.sign_rest);
        }
        let mut sign = |owner: usize| sign(owner, keys.sign_rest);
        let (chain, chain_octets) = match denial {
            Denial::Nsec => nsec::size(self, &mut sign),
            Denial::Nsec3 => nsec3::size(self, &mut sign),
        };
        size.octets += chain_octets;
        size.records += size.signatures + chain + self.records();
        size.octets += self.holds().map(Record::wire_len).sum::<usize>();
        size
    }
}
