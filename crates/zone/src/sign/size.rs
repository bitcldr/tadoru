//! How large a zone gets with its signatures, worked out before any is made.

use dns_proto::{Record, RecordType};

use super::{Covered, nsec, nsec3, source_sets};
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

/// What a signed zone serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedSize {
    pub signatures: usize,
    /// The records of the source, the DNSKEY records, those of the chain and the signatures.
    pub records: usize,
    /// The octets of those records on the wire, with every name in full. Where the keys have more
    /// than one size, this is an upper bound.
    pub octets: usize,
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
