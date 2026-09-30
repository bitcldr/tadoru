//! The NSEC3 half of a denial proof: the hash, the chain of one zone, and the closest encloser.
//!
//! RFC 5155 hashes each name of a zone and chains the hashes in order. A record matches a name where
//! the owner label is the hash of the name, and it covers the name where the hash sorts between the
//! owner and the next hash. See `docs/07-dnssec-validation/03-denial-of-existence.md`.

use std::collections::HashMap;

use ariadne_core::RecordSet;
use dns_proto::{DigestType, Name, Nsec3, Nsec3Hash, RData, RecordType};

use crate::crypto::digest;
use crate::denial::Unproven;
use crate::signature::CryptoBudget;

/// Past this many iterations a proof is `Iterations`: Insecure, with Extended DNS Error 27, and the
/// hash is never computed (ADR-050). Unbound's default, which breaks no zone that works elsewhere.
pub const MAX_ITERATIONS: u16 = 150;

/// The length of a SHA-1 hash, the only NSEC3 hash assigned.
const HASH_LEN: usize = 20;

/// How many names one resolution remembers the hash of. A proof of a real name hashes about a dozen,
/// so this holds several proofs of one zone. A memo of this many names remembers no more, and it
/// keeps what it has. The top-down search hashes the apex first and the name last, so the names it
/// keeps are the ones a later proof of the zone asks for again.
const MEMO_NAMES: usize = 64;

/// The NSEC3 hashes one resolution computed, for one set of parameters. [`CryptoBudget`] holds it, so
/// every proof of the resolution reads it, and a name that two proofs hash costs one charge.
///
/// RFC 5155 section 5 makes the hash a function of the name, the salt and the iteration count, so
/// those three are the key. The algorithm is a parameter of the hash too, and it is out of the key
/// because [`Chain::new`] drops every record whose algorithm is not SHA-1, the one assigned. A second
/// algorithm belongs in the key, and it changes `HASH_LEN` as well.
/// A zone has one salt and one count, and a resolution reads few zones, so
/// the memo holds one pair and empties itself for another. Two zones that chose the same pair share,
/// because the hash of a name is then the same value. A resolution that goes from zone to zone and
/// back empties the memo each time, which costs what no memo costs.
#[derive(Debug, Default)]
pub(crate) struct Memo {
    salt: Vec<u8>,
    iterations: u16,
    names: HashMap<Name<'static>, [u8; HASH_LEN]>,
}

impl Memo {
    /// The hash of `name` under `salt` and `iterations`, where this memo holds it.
    fn get(&self, name: &Name<'_>, salt: &[u8], iterations: u16) -> Option<[u8; HASH_LEN]> {
        if self.salt != salt || self.iterations != iterations {
            return None;
        }
        self.names.get(name).copied()
    }

    /// Remember the hash of `name`. Parameters other than the ones held replace them, and the names
    /// of the old parameters go. A memo of [`MEMO_NAMES`] names remembers nothing more.
    fn insert(&mut self, name: &Name<'_>, salt: &[u8], iterations: u16, hash: [u8; HASH_LEN]) {
        if self.salt != salt || self.iterations != iterations {
            self.salt = salt.to_vec();
            self.iterations = iterations;
            self.names.clear();
        }
        if self.names.len() < MEMO_NAMES {
            self.names.insert(name.clone().into_owned(), hash);
        }
    }
}

/// An NSEC3 record of the chain, with the hash its owner label decodes to.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Link<'e> {
    pub(crate) set: &'e RecordSet,
    pub(crate) record: &'e Nsec3<'static>,
    owner: [u8; HASH_LEN],
}

impl Link<'_> {
    pub(crate) fn has(&self, rtype: RecordType) -> bool {
        self.record.type_bit_maps().contains(rtype)
    }

    pub(crate) fn opt_out(&self) -> bool {
        self.record.opt_out()
    }

    /// Whether the hash sorts strictly after the owner and strictly before the next hash. The last
    /// record of the chain wraps to the first.
    fn covers(&self, hash: &[u8; HASH_LEN]) -> bool {
        let next = self.record.next_hashed_owner_name();
        let (owner, next) = (&self.owner[..], next);
        match owner < next {
            true => owner < &hash[..] && &hash[..] < next,
            false => (owner < &hash[..] || &hash[..] < next) && &hash[..] != owner,
        }
    }
}

/// The NSEC3 records of one zone that passed the filter, with their one set of parameters.
#[derive(Debug)]
pub(crate) struct Chain<'e> {
    links: Vec<Link<'e>>,
    zone: Name<'static>,
    salt: &'e [u8],
    pub(crate) iterations: u16,
}

/// The closest encloser proof of RFC 5155 section 8.3.
#[derive(Debug, Clone)]
pub(crate) struct Encloser<'e> {
    pub(crate) name: Name<'static>,
    pub(crate) matched: Link<'e>,
    pub(crate) cover: Link<'e>,
}

impl<'e> Chain<'e> {
    /// The chain of `sets` in `zone`, by the four steps of the filter:
    ///
    /// 1. An unknown algorithm, or flags other than 0 and 1, is dropped (RFC 5155 sections 8.1 and
    ///    8.2). Nothing left is `UnknownHash`.
    /// 2. An owner that is not one label of base32hex of 20 octets in front of the zone is dropped,
    ///    and so is a next hash that is not 20 octets.
    /// 3. Two sets of parameters left are `MixedParameters` (RFC 5155 section 8.2).
    /// 4. The iterations are read by the caller, which ends the plan past [`MAX_ITERATIONS`].
    pub(crate) fn new(sets: &[&'e RecordSet], zone: &Name<'_>) -> Result<Self, Unproven> {
        let known: Vec<(&'e RecordSet, &'e Nsec3<'static>)> = sets
            .iter()
            .filter_map(|set| match set.rdata().first() {
                Some(RData::Nsec3(record)) => Some((*set, record)),
                _ => None,
            })
            .filter(|(_, record)| record.hash_algorithm() == Nsec3Hash::SHA1 && record.flags() <= 1)
            .collect();
        if known.is_empty() {
            return Err(Unproven::UnknownHash);
        }
        let links: Vec<Link<'e>> = known
            .into_iter()
            .filter(|(_, record)| record.next_hashed_owner_name().len() == HASH_LEN)
            .filter_map(|(set, record)| {
                let owner = hashed_owner(set.name(), zone)?;
                Some(Link { set, record, owner })
            })
            .collect();
        let first = links.first().ok_or(Unproven::Missing)?;
        let (salt, iterations) = (first.record.salt(), first.record.iterations());
        let mixed = links
            .iter()
            .any(|link| link.record.salt() != salt || link.record.iterations() != iterations);
        if mixed {
            return Err(Unproven::MixedParameters);
        }
        Ok(Self {
            links,
            zone: zone.clone().into_owned(),
            salt,
            iterations,
        })
    }

    /// The first set of the chain, which carries the iteration count a plan past the bound names.
    pub(crate) fn first(&self) -> Option<&'e RecordSet> {
        self.links.first().map(|link| link.set)
    }

    /// The hash of `name`, from the resolution's memo or charged to the budget: one SHA-1 call per
    /// iteration and one more. `Budget` where the budget is spent.
    fn hash(&self, name: &Name<'_>, budget: &mut CryptoBudget) -> Result<[u8; HASH_LEN], Unproven> {
        if let Some(hash) = budget.memo().get(name, self.salt, self.iterations) {
            return Ok(hash);
        }
        budget
            .hash(u32::from(self.iterations) + 1)
            .map_err(Unproven::Budget)?;
        let hash = nsec3_hash(name, self.salt, self.iterations).ok_or(Unproven::Missing)?;
        budget.memo().insert(name, self.salt, self.iterations, hash);
        Ok(hash)
    }

    /// The link whose owner is the hash of `name`.
    pub(crate) fn matching(
        &self,
        name: &Name<'_>,
        budget: &mut CryptoBudget,
    ) -> Result<Option<Link<'e>>, Unproven> {
        let hash = self.hash(name, budget)?;
        Ok(self.matched_by(&hash))
    }

    /// The link that covers the hash of `name`.
    pub(crate) fn covering(
        &self,
        name: &Name<'_>,
        budget: &mut CryptoBudget,
    ) -> Result<Option<Link<'e>>, Unproven> {
        let hash = self.hash(name, budget)?;
        Ok(self.covered_by(&hash))
    }

    /// The link whose owner is `hash`.
    fn matched_by(&self, hash: &[u8; HASH_LEN]) -> Option<Link<'e>> {
        self.links.iter().copied().find(|link| link.owner == *hash)
    }

    /// The link that covers `hash`.
    fn covered_by(&self, hash: &[u8; HASH_LEN]) -> Option<Link<'e>> {
        self.links.iter().copied().find(|link| link.covers(hash))
    }

    /// The closest encloser of `name`, searched from the zone apex down (RFC 5155 section 8.3
    /// allows any method that proves the same thing).
    ///
    /// Each ancestor from the apex to the name is hashed once, and that one hash answers both
    /// searches. A match is a candidate and the search goes on. A cover stops it, and the name before
    /// the covered one is the closest encloser, which must be the last candidate. The name itself
    /// matched means no such proof exists, because the name exists: `Contradicted`. The encloser's
    /// NSEC3 has DNAME clear, and NS set only beside SOA (RFC 6840 section 4.1), or the answer is
    /// `AncestorDelegation`.
    ///
    /// Top-down costs less. A random name of forty labels costs a hash of the apex and the next
    /// label, and a stop, rather than forty-one hashes.
    pub(crate) fn closest_encloser(
        &self,
        name: &Name<'_>,
        budget: &mut CryptoBudget,
    ) -> Result<Encloser<'e>, Unproven> {
        if !name.is_subdomain_of(&self.zone) {
            return Err(Unproven::Missing);
        }
        let mut ancestors: Vec<Name<'static>> = Vec::new();
        let mut at = name.clone().into_owned();
        loop {
            let done = at == self.zone;
            ancestors.push(at.clone());
            if done {
                break;
            }
            at = at.parent().ok_or(Unproven::Missing)?.into_owned();
        }
        ancestors.reverse();
        let mut candidate: Option<(Name<'static>, Link<'e>)> = None;
        for ancestor in ancestors {
            // One hash answers the match and the cover, so the loop costs one hash per ancestor
            // whatever the memo holds.
            let hash = self.hash(&ancestor, budget)?;
            if let Some(link) = self.matched_by(&hash) {
                candidate = Some((ancestor, link));
                continue;
            }
            let Some(cover) = self.covered_by(&hash) else {
                continue;
            };
            let (encloser, matched) = candidate.ok_or(Unproven::Missing)?;
            if ancestor.parent().is_none_or(|parent| parent != encloser) {
                return Err(Unproven::Missing);
            }
            let delegation = matched.has(RecordType::NS) && !matched.has(RecordType::SOA);
            if matched.has(RecordType::DNAME) || delegation {
                return Err(Unproven::AncestorDelegation);
            }
            return Ok(Encloser {
                name: encloser,
                matched,
                cover,
            });
        }
        match candidate {
            Some((matched, _)) if matched == *name => Err(Unproven::Contradicted),
            _ => Err(Unproven::Missing),
        }
    }
}

/// The hash of an owner that is one label of base32hex in front of `zone`, or `None`.
fn hashed_owner(owner: &Name<'_>, zone: &Name<'_>) -> Option<[u8; HASH_LEN]> {
    if owner.parent().is_none_or(|parent| parent != *zone) {
        return None;
    }
    // Exactly 32 characters for 20 octets. A 33rd character of zero bits decodes to the same hash
    // and is not a canonical owner.
    let label = owner.labels().next()?;
    if label.len() != 32 {
        return None;
    }
    decode_base32hex(label)?.try_into().ok()
}

/// The hash of RFC 5155 section 5: `IH(salt, x, 0) = H(x || salt)`, then
/// `IH(salt, x, k) = H(IH(salt, x, k - 1) || salt)`. `x` is the name in canonical wire form.
/// SHA-1, by the one crypto file of the crate.
pub(crate) fn nsec3_hash(name: &Name<'_>, salt: &[u8], iterations: u16) -> Option<[u8; HASH_LEN]> {
    let mut input = Vec::with_capacity(Name::MAX_WIRE + salt.len());
    name.write_canonical(&mut input);
    input.extend_from_slice(salt);
    let mut hash: [u8; HASH_LEN] = digest(DigestType::SHA1, &input)?.as_ref().try_into().ok()?;
    for _ in 0..iterations {
        input.clear();
        input.extend_from_slice(&hash);
        input.extend_from_slice(salt);
        hash = digest(DigestType::SHA1, &input)?.as_ref().try_into().ok()?;
    }
    Some(hash)
}

/// Base32hex (RFC 4648 section 7) back to bytes, with the letters in either case and no padding.
/// `None` for a character outside the alphabet or bits left over that are not zero.
pub(crate) fn decode_base32hex(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for character in text {
        let value = match character.to_ascii_uppercase() {
            digit @ b'0'..=b'9' => digit - b'0',
            letter @ b'A'..=b'V' => letter - b'A' + 10,
            _ => return None,
        };
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    let leftover = buffer & ((1 << bits) - 1);
    (leftover == 0).then_some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn hex(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
        let mut out = String::new();
        let (mut buffer, mut bits) = (0u32, 0u32);
        for byte in bytes {
            buffer = (buffer << 8) | u32::from(*byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
            }
        }
        out
    }

    /// The hashes RFC 5155 appendix A lists for its example zone: salt AABBCCDD, 12 iterations.
    #[test]
    fn the_hashes_of_rfc_5155_appendix_a() {
        let salt = [0xAA, 0xBB, 0xCC, 0xDD];
        let cases = [
            ("example", "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"),
            ("a.example", "35mthgpgcu1qg68fab165klnsnk3dpvl"),
            ("ai.example", "gjeqe526plbf1g8mklp59enfd789njgi"),
            ("ns1.example", "2t7b4g4vsa5smi47k61mv5bv1a22bojr"),
            ("ns2.example", "q04jkcevqvmu85r014c7dkba38o0ji5r"),
            ("w.example", "k8udemvp1j2f7eg6jebps17vp3n8i58h"),
            ("*.w.example", "r53bq7cc2uvmubfu5ocmm6pers9tk9en"),
            ("x.w.example", "b4um86eghhds6nea196smvmlo4ors995"),
            ("y.w.example", "ji6neoaepv8b5o6k4ev33abha8ht9fgc"),
            ("x.y.w.example", "2vptu5timamqttgl4luu9kg21e0aor3s"),
            ("xx.example", "t644ebqk9bibcna874givr6joj62mlhv"),
            (
                "2t7b4g4vsa5smi47k61mv5bv1a22bojr.example",
                "kohar7mbb8dc2ce8a9qvl8hon4k53uhi",
            ),
            ("X.W.Example", "b4um86eghhds6nea196smvmlo4ors995"),
        ];
        for (text, expected) in cases {
            let hash = nsec3_hash(&name(text), &salt, 12).unwrap();
            assert_eq!(hex(&hash), expected, "{text}");
        }
    }

    /// The search of RFC 5155 section 8.3 read literally, from the name up: the longest ancestor
    /// that a record matches, whose next closer name a record covers, and whose record has DNAME
    /// clear and NS set only beside SOA.
    fn bottom_up<'e>(chain: &Chain<'e>, name: &Name<'_>) -> Option<(Name<'static>, bool)> {
        let mut budget = CryptoBudget::default();
        let mut next_closer = name.clone().into_owned();
        let mut at = name.parent()?.into_owned();
        loop {
            let matched = chain.matching(&at, &mut budget).ok()?;
            if let Some(matched) = matched
                && let Some(cover) = chain.covering(&next_closer, &mut budget).ok()?
            {
                let delegation = matched.has(RecordType::NS) && !matched.has(RecordType::SOA);
                if matched.has(RecordType::DNAME) || delegation {
                    return None;
                }
                return Some((at, cover.opt_out()));
            }
            next_closer = at.clone();
            at = at.parent()?.into_owned();
        }
    }

    /// Top-down finds the encloser bottom-up finds, over names of the example zone of RFC 5155
    /// appendix A, and so never gives Secure where the literal search gives Insecure.
    #[test]
    fn top_down_agrees_with_bottom_up() {
        let evidence = crate::denial::tests_zone(1, 12);
        let sets: Vec<&RecordSet> = evidence.sets().iter().collect();
        let zone = name("example");
        for asked in [
            "a.c.x.w.example",
            "q.example",
            "a.z.w.example",
            "b.a.example",
            "x.y.z.example",
            "deep.a.b.c.example",
        ] {
            let asked = name(asked);
            let chain = Chain::new(&sets, &zone).unwrap();
            let top = chain
                .closest_encloser(&asked, &mut CryptoBudget::default())
                .ok();
            let bottom = bottom_up(&chain, &asked);
            let top = top.map(|found| (found.name, found.cover.opt_out()));
            assert_eq!(top, bottom, "{asked}");
        }
    }

    /// The search hashes each ancestor once whatever the memo holds. A full memo makes every hash of
    /// this search a miss, and the count stays one hash per ancestor, because one local hash answers
    /// the match and the cover. Without that local, the ancestor that no record matches costs two.
    #[test]
    fn a_full_memo_leaves_the_search_at_one_hash_per_ancestor() {
        let evidence = crate::denial::tests_zone(1, 12);
        let sets: Vec<&RecordSet> = evidence.sets().iter().collect();
        let zone = name("example");
        let chain = Chain::new(&sets, &zone).unwrap();
        let mut budget = CryptoBudget::default();
        let salt = [0xAA, 0xBB, 0xCC, 0xDD];
        for index in 0..MEMO_NAMES {
            let filler = name(&format!("n{index}.example"));
            budget.memo().insert(&filler, &salt, 12, [0; HASH_LEN]);
        }
        let asked = name("a.c.x.w.example");
        let found = chain.closest_encloser(&asked, &mut budget).unwrap();
        assert_eq!(found.name, name("x.w.example"));
        // `example`, `w.example` and `x.w.example` match, and `c.x.w.example` is covered.
        assert_eq!(budget.hashes(), 4 * 13, "one hash per ancestor");
    }

    /// The memo answers for one salt and one iteration count. Other parameters empty it, and it
    /// stops at `MEMO_NAMES` names with the first ones it took.
    #[test]
    fn the_memo_holds_one_set_of_parameters_up_to_its_cap() {
        let mut memo = Memo::default();
        let asked = name("a.example");
        memo.insert(&asked, b"salt", 12, [1; HASH_LEN]);
        assert_eq!(memo.get(&asked, b"salt", 12), Some([1; HASH_LEN]));
        assert_eq!(memo.get(&asked, b"salt", 13), None, "other iterations");
        assert_eq!(memo.get(&asked, b"pepper", 12), None, "other salt");
        memo.insert(&asked, b"pepper", 12, [2; HASH_LEN]);
        assert_eq!(memo.get(&asked, b"salt", 12), None, "the old names went");
        for index in 0..MEMO_NAMES + 10 {
            let filler = name(&format!("n{index}.example"));
            memo.insert(&filler, b"pepper", 12, [3; HASH_LEN]);
        }
        assert_eq!(memo.names.len(), MEMO_NAMES, "the cap holds");
        assert_eq!(
            memo.get(&asked, b"pepper", 12),
            Some([2; HASH_LEN]),
            "the first name stays"
        );
    }

    /// A SHA-1 owner is 32 characters. A 33rd of zero bits decodes to the same hash, and it is not
    /// taken.
    #[test]
    fn an_owner_label_is_32_characters() {
        let zone = name("example");
        assert!(hashed_owner(&name("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example"), &zone).is_some());
        assert!(hashed_owner(&name("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom0.example"), &zone).is_none());
        assert!(hashed_owner(&name("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.other"), &zone).is_none());
    }

    #[test]
    fn base32hex_reads_either_case_and_refuses_the_rest() {
        let upper = decode_base32hex(b"0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM").unwrap();
        let lower = decode_base32hex(b"0p9mhaveqvm6t7vbl5lop2u3t2rp3tom").unwrap();
        assert_eq!(upper, lower);
        assert_eq!(upper.len(), 20);
        assert_eq!(hex(&upper), "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom");
        assert!(
            decode_base32hex(b"0p9w").is_none(),
            "w is past the alphabet"
        );
        assert!(decode_base32hex(b"0p9m-").is_none());
        assert!(
            decode_base32hex(b"01").is_none(),
            "bits left over that are not zero"
        );
    }
}
