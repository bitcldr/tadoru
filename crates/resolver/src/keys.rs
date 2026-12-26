//! The keys of one zone, and which algorithms this server supports.

use std::collections::HashMap;

use dns_proto::{Algorithm, Class, DigestType, Dnskey, Ds, Name, RData, RecordType};
use tadoru_core::RecordSet;

use crate::crypto::{Digest, PublicKey, digest};

/// What this server treats as supported. Built once per configuration generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Support {
    sha1: Sha1,
}

/// What a signature of algorithm 5 or 7, RSA with SHA-1, proves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Sha1 {
    /// RFC 9905: algorithms 5 and 7 are unsupported, so a zone signed only with them is insecure.
    #[default]
    Insecure,
    /// Validate algorithms 5 and 7 as RFC 4034 did.
    Validate,
}

impl Sha1 {
    /// The word `dnssec_sha1` spells it with.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Insecure => "insecure",
            Self::Validate => "validate",
        }
    }
}

impl Support {
    pub const fn new(sha1: Sha1) -> Self {
        Self { sha1 }
    }

    /// What a signature of algorithm 5 or 7 proves here.
    pub const fn sha1(self) -> Sha1 {
        self.sha1
    }

    /// Whether a key or a signature of this algorithm can prove anything here. One arm per row of
    /// the table that is supported.
    pub const fn algorithm(self, algorithm: Algorithm) -> bool {
        match algorithm.value() {
            5 | 7 => matches!(self.sha1, Sha1::Validate),
            8 | 10 | 13 | 14 | 15 => true,
            _ => false,
        }
    }

    /// Whether a DS of this digest type can name a key here. SHA-1 is not under `dnssec_sha1`: the
    /// registry still lists it as recommended, and some old delegations have no other digest.
    pub const fn digest(self, digest: DigestType) -> bool {
        matches!(digest.value(), 1 | 2 | 4)
    }

    /// Why no DS record of `ds` can name a key here, where none can: no record has an algorithm and
    /// a digest type that this server supports. The first record gives the reason, its algorithm
    /// where that is unsupported, and its digest type otherwise. Such a set leaves its zone
    /// Insecure, whatever the DNSKEY set holds (RFC 4035 section 5.2, RFC 6840 section 5.2). `None`
    /// where one record can name a key, and for a set that holds no DS record.
    pub fn unsupported_ds(self, ds: &RecordSet) -> Option<UnsupportedWhy> {
        let mut records = ds.rdata().iter().filter_map(|rdata| match rdata {
            RData::Ds(ds) => Some(ds),
            _ => None,
        });
        let first = records.clone().next()?;
        if records.any(|ds| self.algorithm(ds.algorithm()) && self.digest(ds.digest_type())) {
            return None;
        }
        Some(match self.algorithm(first.algorithm()) {
            false => UnsupportedWhy::Algorithm(first.algorithm()),
            true => UnsupportedWhy::Digest(first.digest_type()),
        })
    }
}

/// Why a key cannot verify anything. The key stays in its set with the reason, because the chain
/// of trust and the Extended DNS Error both read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unusable {
    /// The algorithm is not one this server supports: the table of `Support::algorithm`.
    Algorithm(Algorithm),
    /// Algorithm 5 or 7, and `dnssec_sha1` is `insecure`.
    Sha1,
    /// The Zone Key flag is clear (RFC 4034 section 2.1.1).
    NotZoneKey,
    /// The protocol byte is not 3 (RFC 4034 section 2.1.2).
    Protocol,
    /// An RSA modulus outside 1024 to 4096 bits. It holds the size in bits.
    KeySize(u32),
    /// The key does not read by the format of its algorithm.
    Malformed,
}

/// One key of a DNSKEY set, read once, however many signatures or DS records name it.
#[derive(Debug)]
#[cfg_attr(test, derive(Clone))]
pub(crate) struct Key {
    pub(crate) tag: u16,
    pub(crate) algorithm: Algorithm,
    /// The whole DNSKEY payload, for the DS digest. A DNSKEY holds no name, so the payload as it
    /// arrived is its canonical form.
    rdata: Box<[u8]>,
    /// The key ready for the crypto call, or why it is not usable.
    pub(crate) public: Result<PublicKey, Unusable>,
    pub(crate) revoked: bool,
}

impl Key {
    /// Whether the key can verify a set: readable, and not revoked.
    pub(crate) fn usable(&self) -> bool {
        self.public.is_ok() && !self.revoked
    }

    /// The public key as the record holds it: the payload after the flags, protocol and algorithm.
    fn public_key(&self) -> &[u8] {
        self.rdata.get(4..).unwrap_or_default()
    }

    /// Why a key a DS or an anchor matched still cannot enter the chain, or `None` where it can.
    fn barred(&self) -> Option<Unmatched> {
        match &self.public {
            Err(Unusable::NotZoneKey) => Some(Unmatched::NotZoneKey),
            Err(Unusable::KeySize(bits)) => Some(Unmatched::KeySize(*bits)),
            Err(Unusable::Algorithm(_) | Unusable::Sha1) => Some(Unmatched::Algorithm),
            Err(Unusable::Protocol | Unusable::Malformed) => Some(Unmatched::Malformed),
            Ok(_) if self.revoked => Some(Unmatched::Revoked),
            Ok(_) => None,
        }
    }
}

/// The keys of one DNSKEY set, before anything proved the set. A chain of trust checks only the
/// signatures of that set with these. A look at the servers of a zone also asks which of them signed
/// another set, and no answer to a client rests on that.
#[derive(Debug)]
#[cfg_attr(test, derive(Clone))]
pub struct CandidateKeys {
    zone: Name<'static>,
    class: Class,
    /// What the keys were read with. The matches read the same, so a key and a DS cannot be judged
    /// by two tables.
    support: Support,
    /// Sorted by the tag and then the algorithm, so a signature finds its keys with a binary search.
    /// A hostile set of hundreds of keys costs one sort, rather than one scan per signature.
    keys: Vec<Key>,
    /// The DNSKEY set the keys came from, with its signatures. `authenticate` checks this set and no
    /// other, so a caller cannot verify one set and take the keys of another.
    set: RecordSet,
}

impl CandidateKeys {
    /// Read each key of a DNSKEY set, or `None` for a set of another type.
    ///
    /// A key that cannot verify stays in the list with its reason, because the chain of trust and
    /// the Extended DNS Error both read it. The reasons are tested in this order: the protocol
    /// byte, the Zone Key flag, then the algorithm and the format of the key.
    pub fn new(set: &RecordSet, support: Support) -> Option<Self> {
        if set.rtype() != RecordType::DNSKEY {
            return None;
        }
        let mut keys: Vec<Key> = set
            .rdata()
            .iter()
            .filter_map(|rdata| {
                let RData::Dnskey(dnskey) = rdata else {
                    return None;
                };
                let mut payload = Vec::new();
                rdata.write(&mut payload);
                let public = if dnskey.protocol() != Dnskey::PROTOCOL {
                    Err(Unusable::Protocol)
                } else if !dnskey.flags().zone_key() {
                    Err(Unusable::NotZoneKey)
                } else {
                    PublicKey::read(dnskey.algorithm(), dnskey.public_key(), support)
                };
                Some(Key {
                    tag: dnskey.key_tag(),
                    algorithm: dnskey.algorithm(),
                    rdata: payload.into_boxed_slice(),
                    public,
                    revoked: dnskey.flags().revoke(),
                })
            })
            .collect();
        keys.sort_by_key(|key| (key.tag, key.algorithm.value(), !key.usable()));
        Some(Self {
            zone: set.name().clone(),
            class: set.class(),
            support,
            keys,
            set: set.clone(),
        })
    }

    /// The zone whose apex holds the set.
    pub fn zone(&self) -> &Name<'static> {
        &self.zone
    }

    /// The positions of the keys with this tag and algorithm. Several keys can share both.
    pub(crate) fn named(&self, tag: u16, algorithm: Algorithm) -> core::ops::Range<usize> {
        let wanted = (tag, algorithm.value());
        let start = self
            .keys
            .partition_point(|key| (key.tag, key.algorithm.value()) < wanted);
        let end = self
            .keys
            .partition_point(|key| (key.tag, key.algorithm.value()) <= wanted);
        start..end
    }

    /// Which keys of this set the DS set `ds` names, by RFC 4034 section 5.2 and RFC 6840 section
    /// 5.2. `ds` is authenticated already: the parent's keys verified it.
    ///
    /// A set that is not the DS set of this zone, by type, owner or class, names no key. That is a
    /// caller's mistake, and it fails closed as `Unmatched::NoKey` rather than open as insecure.
    ///
    /// A DS whose algorithm or digest type is unsupported is dropped, and where none is left the zone
    /// is insecure. Where a DS of SHA-256 or SHA-384 is left, every DS of SHA-1 is dropped too, which
    /// is RFC 4509 section 3. Each key's digest is computed once per digest type, so a hostile DS set
    /// cannot make one hash run twice. With no entry key, the answer is the nearest miss.
    pub fn match_ds(self, ds: &RecordSet) -> DsMatch {
        let support = self.support;
        if ds.rtype() != RecordType::DS || *ds.name() != self.zone || ds.class() != self.class {
            return DsMatch::Unmatched(Unmatched::NoKey);
        }
        if let Some(why) = support.unsupported_ds(ds) {
            return DsMatch::Unsupported(why);
        }
        let supported: Vec<&Ds<'static>> = ds
            .rdata()
            .iter()
            .filter_map(|rdata| match rdata {
                RData::Ds(ds) => Some(ds),
                _ => None,
            })
            .filter(|ds| support.algorithm(ds.algorithm()) && support.digest(ds.digest_type()))
            .collect();
        if supported.is_empty() {
            return DsMatch::Unmatched(Unmatched::NoKey);
        }
        let strong = supported
            .iter()
            .any(|ds| matches!(ds.digest_type(), DigestType::SHA256 | DigestType::SHA384));
        let kept = supported
            .into_iter()
            .filter(|ds| !(strong && ds.digest_type() == DigestType::SHA1));

        let mut digests: HashMap<(usize, u8), Option<Digest>> = HashMap::new();
        let mut owner = Vec::new();
        self.zone.write_canonical(&mut owner);
        let mut entry = Vec::new();
        let mut miss = Unmatched::NoKey;
        for ds in kept {
            for at in self.named(ds.key_tag(), ds.algorithm()) {
                let key = &self.keys[at];
                let computed = digests
                    .entry((at, ds.digest_type().value()))
                    .or_insert_with(|| {
                        digest(ds.digest_type(), &[&owner[..], &key.rdata].concat())
                    });
                if computed
                    .as_ref()
                    .is_none_or(|computed| computed.as_ref() != ds.digest())
                {
                    miss = miss.nearer(Unmatched::DigestMismatch);
                    continue;
                }
                match key.barred() {
                    Some(barred) => miss = miss.nearer(barred),
                    None if !entry.contains(&at) => entry.push(at),
                    None => {}
                }
            }
        }
        match entry.is_empty() {
            true => DsMatch::Unmatched(miss),
            false => DsMatch::Matched(EntryKeys {
                candidates: self,
                keys: entry,
            }),
        }
    }

    /// The same for trust anchors given as DNSKEY records at this zone, rather than as DS records.
    ///
    /// A key matches only where its algorithm and its whole public key equal an anchor's. Neither
    /// the tag nor the flags take part: the tag is a checksum of the flags, so the same key with or
    /// without the Secure Entry Point flag has another tag. Every key is compared, which costs a few
    /// byte comparisons for a set of a handful of keys.
    ///
    /// It never answers `Unsupported`. An operator named these anchors, so a set they cannot prove
    /// fails closed, whatever the reason. An anchor of an algorithm this
    /// server does not support matches as `Unmatched::Algorithm` at the most.
    pub fn match_anchor(self, anchors: &[Dnskey<'_>]) -> DsMatch {
        let mut entry = Vec::new();
        let mut miss = Unmatched::NoKey;
        for anchor in anchors {
            let same = |key: &&Key| {
                key.algorithm == anchor.algorithm() && key.public_key() == anchor.public_key()
            };
            for (at, key) in self.keys.iter().enumerate().filter(|(_, key)| same(key)) {
                match key.barred() {
                    Some(barred) => miss = miss.nearer(barred),
                    None if !entry.contains(&at) => entry.push(at),
                    None => {}
                }
            }
        }
        match entry.is_empty() {
            true => DsMatch::Unmatched(miss),
            false => DsMatch::Matched(EntryKeys {
                candidates: self,
                keys: entry,
            }),
        }
    }
}

impl CandidateKeys {
    /// The key at a position that [`CandidateKeys::named`] gave.
    pub(crate) fn key(&self, at: usize) -> &Key {
        &self.keys[at]
    }

    /// The record of the key at `at`, or `None` past the last key.
    pub(crate) fn record(&self, at: usize) -> Option<Dnskey<'static>> {
        let key = self.keys.get(at)?;
        self.set.rdata().iter().find_map(|rdata| {
            let RData::Dnskey(dnskey) = rdata else {
                return None;
            };
            let mut payload = Vec::new();
            rdata.write(&mut payload);
            (*payload == *key.rdata).then(|| dnskey.clone())
        })
    }

    /// The positions of the usable keys with this tag and algorithm. The usable keys of one tag and
    /// algorithm sort first, so this is a binary search however many unusable keys share the tag. A
    /// hostile set of hundreds of revoked keys of one tag costs each signature no scan.
    pub(crate) fn usable(&self, tag: u16, algorithm: Algorithm) -> core::ops::Range<usize> {
        let named = self.named(tag, algorithm);
        let usable = self.keys[named.clone()].partition_point(Key::usable);
        named.start..named.start + usable
    }

    /// The positions of the keys with the algorithm and the public key of `anchor` and the Revoke
    /// flag set. Usually one. Two can differ in their other flags, and so in their tags.
    pub(crate) fn revoked_twins(&self, anchor: &Dnskey<'_>) -> Vec<usize> {
        (0..self.keys.len())
            .filter(|at| {
                let key = &self.keys[*at];
                key.revoked
                    && key.algorithm == anchor.algorithm()
                    && key.public_key() == anchor.public_key()
            })
            .collect()
    }

    /// The DNSKEY set the keys came from.
    pub(crate) fn set(&self) -> &RecordSet {
        &self.set
    }

    /// The class of the set the keys came from.
    pub(crate) fn class(&self) -> Class {
        self.class
    }
}

/// The keys of a DNSKEY set that a DS or a trust anchor authenticated. Only these verify the other
/// sets of the zone, so a set is never verified with keys nobody authenticated.
#[derive(Debug)]
pub struct ZoneKeys(pub(crate) CandidateKeys);

impl ZoneKeys {
    /// Keys from a DNSKEY set that a store already holds as secure. Crate-private: only the chain
    /// store calls it, with a set it proved. A set that arrives on the wire becomes `ZoneKeys`
    /// through `CandidateKeys::authenticate` alone.
    pub(crate) fn from_secure(set: &RecordSet, support: Support) -> Option<Self> {
        CandidateKeys::new(set, support).map(Self)
    }

    /// The zone whose apex holds the keys.
    pub fn zone(&self) -> &Name<'static> {
        self.0.zone()
    }

    /// The DNSKEY set the keys came from, for the chain store.
    pub(crate) fn set(&self) -> &RecordSet {
        self.0.set()
    }
}

/// What a DS set or an anchor says about the keys of one DNSKEY set.
#[derive(Debug)]
#[cfg_attr(test, derive(PartialEq))]
pub enum DsMatch {
    /// At least one supported DS names a usable key of this set, and its digest matches.
    Matched(EntryKeys),
    /// No DS has an algorithm and a digest type this server supports. The zone is insecure (RFC 4035
    /// section 5.2).
    Unsupported(UnsupportedWhy),
    /// A supported DS exists and none matches. The zone is bogus.
    Unmatched(Unmatched),
}

/// Why no DS could name a key here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsupportedWhy {
    Algorithm(Algorithm),
    Digest(DigestType),
}

/// Why a supported DS set named no key of this set, the nearest miss first found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unmatched {
    /// No key has the tag and the algorithm of any DS.
    NoKey,
    /// A key has the tag and the algorithm, and its digest differs.
    DigestMismatch,
    /// The digest matched a key without the Zone Key flag (Extended DNS Error 11).
    NotZoneKey,
    /// The digest matched a key with the Revoke flag set (RFC 5011 section 2.1).
    Revoked,
    /// The digest matched an RSA key outside 1024 to 4096 bits. It holds the size in bits.
    KeySize(u32),
    /// The digest matched a key that does not read by the format of its algorithm.
    Malformed,
    /// An anchor matched a key of an algorithm this server does not support. A DS cannot meet this,
    /// because a DS of such an algorithm is dropped first.
    Algorithm,
}

impl Unmatched {
    /// The nearer of two misses. A matched digest is nearer than a mismatched one, which is nearer
    /// than no key at all. Among misses at one distance, the first found stays.
    fn nearer(self, other: Self) -> Self {
        let distance = |miss: Self| match miss {
            Self::NoKey => 0,
            Self::DigestMismatch => 1,
            Self::NotZoneKey
            | Self::Revoked
            | Self::KeySize(_)
            | Self::Malformed
            | Self::Algorithm => 2,
        };
        match distance(other) > distance(self) {
            true => other,
            false => self,
        }
    }
}

/// A candidate set with the keys a DS or an anchor matched in it. The matches consume the
/// candidates and give them back inside this, so the positions cannot be read against another set.
/// `EntryKeys::authenticate` is the next and only step.
#[derive(Debug)]
pub struct EntryKeys {
    pub(crate) candidates: CandidateKeys,
    keys: Vec<usize>,
}

/// For the tests alone: two matches are equal where they matched the same positions.
#[cfg(test)]
impl PartialEq for EntryKeys {
    fn eq(&self, other: &Self) -> bool {
        self.keys == other.keys
    }
}

impl EntryKeys {
    /// The positions of the keys that matched.
    pub(crate) fn positions(&self) -> &[usize] {
        &self.keys
    }

    /// How many keys matched.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every algorithm number, held to a table written out by hand, under both settings.
    #[test]
    fn every_algorithm_against_the_table() {
        for number in 0..=255u8 {
            let algorithm = Algorithm::new(number);
            let (strict, lenient) = (Support::default(), Support::new(Sha1::Validate));
            let expected = matches!(number, 8 | 10 | 13 | 14 | 15);
            let sha1 = matches!(number, 5 | 7);
            assert_eq!(strict.algorithm(algorithm), expected, "{number}");
            assert_eq!(lenient.algorithm(algorithm), expected || sha1, "{number}");
        }
    }

    /// Every digest type, held to the table: SHA-1, SHA-256 and SHA-384, whatever `dnssec_sha1`.
    #[test]
    fn every_digest_type_against_the_table() {
        for number in 0..=255u8 {
            let digest = DigestType::new(number);
            let expected = matches!(number, 1 | 2 | 4);
            assert_eq!(Support::default().digest(digest), expected, "{number}");
            assert_eq!(
                Support::new(Sha1::Validate).digest(digest),
                expected,
                "{number}"
            );
        }
    }

    #[test]
    fn sha1_is_insecure_by_default() {
        assert_eq!(Sha1::default(), Sha1::Insecure);
        assert!(!Support::default().algorithm(Algorithm::RSASHA1));
        assert!(!Support::default().algorithm(Algorithm::RSASHA1_NSEC3_SHA1));
    }

    /// `dnssec_sha1` takes the words `[[forward]] dnssec` takes, so one vocabulary covers both.
    #[test]
    fn the_sha1_words_are_the_forward_words() {
        for sha1 in [Sha1::Insecure, Sha1::Validate] {
            assert!(
                tadoru_core::Dnssec::WORDS.contains(&sha1.as_str()),
                "{sha1:?}"
            );
            assert_eq!(Support::new(sha1).sha1(), sha1);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod candidate_tests {
    use super::*;
    use dns_proto::{DnskeyFlags, Record, Ttl};

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn base64(text: &str) -> Vec<u8> {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let digits: Vec<u32> = text
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace() && *byte != b'=')
            .map(|byte| ALPHABET.iter().position(|a| *a == byte).unwrap() as u32)
            .collect();
        let mut out = Vec::new();
        for chunk in digits.chunks(4) {
            let word = chunk
                .iter()
                .enumerate()
                .fold(0u32, |word, (at, digit)| word | digit << (18 - 6 * at));
            for at in 0..chunk.len() - 1 {
                out.push((word >> (16 - 8 * at)) as u8);
            }
        }
        out
    }

    fn hex(text: &str) -> Vec<u8> {
        let text: String = text.chars().filter(char::is_ascii_hexdigit).collect();
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    fn dnskey(flags: u16, protocol: u8, algorithm: Algorithm, key: Vec<u8>) -> Dnskey<'static> {
        Dnskey::new(DnskeyFlags::new(flags), protocol, algorithm, key)
    }

    fn set(owner: &str, rdata: Vec<RData<'static>>) -> RecordSet {
        let ttl = Ttl::new(3600).unwrap();
        RecordSet::new(
            rdata
                .into_iter()
                .map(|rdata| Record::new(name(owner), Class::IN, ttl, rdata))
                .collect(),
        )
        .unwrap()
    }

    fn keys(owner: &str, keys: Vec<Dnskey<'static>>, support: Support) -> CandidateKeys {
        CandidateKeys::new(
            &set(owner, keys.into_iter().map(RData::Dnskey).collect()),
            support,
        )
        .unwrap()
    }

    fn ds_set(owner: &str, records: Vec<Ds<'static>>) -> RecordSet {
        set(owner, records.into_iter().map(RData::Ds).collect())
    }

    /// The key of RFC 4034 section 5.4 and RFC 4509 section 2.3: RSA/SHA-1, tag 60485.
    const DSKEY: &str = "AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZ
        DRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9Xzc
        nOf+EPbtG9DMBmADjFDc2w/rljwvFw==";

    fn ed25519(seed: u8) -> Vec<u8> {
        (0..32).map(|at| at ^ seed).collect()
    }

    #[test]
    fn a_set_of_another_type_is_not_a_key_set() {
        let addresses = set("example.com", vec![RData::A([192, 0, 2, 1].into())]);
        assert!(CandidateKeys::new(&addresses, Support::default()).is_none());
    }

    /// Each reason a key cannot verify, in the order the reader tests them.
    #[test]
    fn each_unusable_reason() {
        let support = Support::default();
        let cases = [
            (
                dnskey(257, 2, Algorithm::ED25519, ed25519(1)),
                Unusable::Protocol,
            ),
            (
                dnskey(0, 3, Algorithm::ED25519, ed25519(2)),
                Unusable::NotZoneKey,
            ),
            (
                dnskey(256, 3, Algorithm::ED448, vec![1; 57]),
                Unusable::Algorithm(Algorithm::ED448),
            ),
            (
                dnskey(256, 3, Algorithm::RSASHA1, base64(DSKEY)),
                Unusable::Sha1,
            ),
            (
                dnskey(
                    256,
                    3,
                    Algorithm::RSASHA256,
                    [&[1, 3][..], &[0xFF; 64]].concat(),
                ),
                Unusable::KeySize(512),
            ),
            (
                dnskey(256, 3, Algorithm::ED25519, vec![1; 31]),
                Unusable::Malformed,
            ),
        ];
        for (key, reason) in cases {
            let read = keys("example.com", vec![key], support);
            assert_eq!(read.keys[0].public.as_ref().err(), Some(&reason));
        }
        let good = keys(
            "example.com",
            vec![dnskey(257, 3, Algorithm::ED25519, ed25519(3))],
            support,
        );
        assert!(good.keys[0].public.is_ok());
        let revoked = keys(
            "example.com",
            vec![dnskey(257 | 0x80, 3, Algorithm::ED25519, ed25519(4))],
            support,
        );
        assert!(
            revoked.keys[0].public.is_ok() && revoked.keys[0].revoked,
            "revoked is a flag"
        );
    }

    /// The keys sort by tag and then algorithm, and a tag finds exactly its keys.
    #[test]
    fn the_keys_are_sorted_by_tag() {
        let read = keys(
            "example.com",
            (0..20)
                .map(|seed| dnskey(256, 3, Algorithm::ED25519, ed25519(seed)))
                .collect(),
            Support::default(),
        );
        assert!(read.keys.windows(2).all(|pair| pair[0].tag <= pair[1].tag));
        let tag = read.keys[7].tag;
        let named = read.named(tag, Algorithm::ED25519);
        assert!(named.clone().all(|at| read.keys[at].tag == tag));
        assert!(named.contains(&7));
        assert!(read.named(tag, Algorithm::ECDSAP256SHA256).is_empty());
    }

    /// The DS of RFC 4034 section 5.4, by SHA-1, and of RFC 4509 section 2.3, by SHA-256, each name
    /// the key. The key is RSA/SHA-1, so it matches where `dnssec_sha1` is `validate`.
    #[test]
    fn the_rfc_ds_records_match() {
        let lenient = Support::new(Sha1::Validate);
        let key = keys(
            "dskey.example.com",
            vec![dnskey(256, 3, Algorithm::RSASHA1, base64(DSKEY))],
            lenient,
        );
        assert_eq!(key.keys[0].tag, 60485);
        let sha1 = Ds::new(
            60485,
            Algorithm::RSASHA1,
            DigestType::SHA1,
            hex("2BB183AF5F22588179A53B0A98631FAD1A292118"),
        );
        let sha256 = Ds::new(
            60485,
            Algorithm::RSASHA1,
            DigestType::SHA256,
            hex("D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A"),
        );
        for ds in [sha1, sha256] {
            let found = key.clone().match_ds(&ds_set("dskey.example.com", vec![ds]));
            assert!(
                matches!(&found, DsMatch::Matched(entry) if entry.positions() == [0]),
                "{found:?}"
            );
        }
        let strict = keys(
            "dskey.example.com",
            vec![dnskey(256, 3, Algorithm::RSASHA1, base64(DSKEY))],
            Support::default(),
        );
        let strict = strict.clone().match_ds(&ds_set(
            "dskey.example.com",
            vec![Ds::new(
                60485,
                Algorithm::RSASHA1,
                DigestType::SHA1,
                vec![0; 20],
            )],
        ));
        assert_eq!(
            strict,
            DsMatch::Unsupported(UnsupportedWhy::Algorithm(Algorithm::RSASHA1))
        );
    }

    /// The SHA-384 DS of RFC 6605 section 6.2 names its P-384 key.
    #[test]
    fn the_rfc_6605_sha384_ds_matches() {
        let key = base64(
            "xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8
             /uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40",
        );
        let read = keys(
            "example.net",
            vec![dnskey(257, 3, Algorithm::ECDSAP384SHA384, key)],
            Support::default(),
        );
        let ds = Ds::new(
            10771,
            Algorithm::ECDSAP384SHA384,
            DigestType::SHA384,
            hex(
                "72d7b62976ce06438e9c0bf319013cf801f09ecc84b8d7e9495f27e305c6a9b0563a9b5f4d288405c3008a946df983d6",
            ),
        );
        let found = read.clone().match_ds(&ds_set("example.net", vec![ds]));
        assert!(matches!(found, DsMatch::Matched(_)));
    }

    /// Where a DS of SHA-256 is in the set, a DS of SHA-1 counts for nothing (RFC 4509 section 3).
    /// Here the SHA-1 DS names the key and the SHA-256 one is wrong, so the set does not match.
    #[test]
    fn a_sha256_ds_drops_the_sha1_ones() {
        let lenient = Support::new(Sha1::Validate);
        let key = keys(
            "dskey.example.com",
            vec![dnskey(256, 3, Algorithm::RSASHA1, base64(DSKEY))],
            lenient,
        );
        let sha1 = Ds::new(
            60485,
            Algorithm::RSASHA1,
            DigestType::SHA1,
            hex("2BB183AF5F22588179A53B0A98631FAD1A292118"),
        );
        let wrong = Ds::new(60485, Algorithm::RSASHA1, DigestType::SHA256, vec![0; 32]);
        let found = key
            .clone()
            .match_ds(&ds_set("dskey.example.com", vec![sha1.clone(), wrong]));
        assert_eq!(found, DsMatch::Unmatched(Unmatched::DigestMismatch));
        let alone = key
            .clone()
            .match_ds(&ds_set("dskey.example.com", vec![sha1]));
        assert!(
            matches!(alone, DsMatch::Matched(_)),
            "SHA-1 alone still counts"
        );
    }

    /// A DS of a digest type this server does not compute leaves the zone insecure.
    #[test]
    fn an_unsupported_digest_is_insecure() {
        let key = keys(
            "example.com",
            vec![dnskey(257, 3, Algorithm::ED25519, ed25519(1))],
            Support::default(),
        );
        let gost = Ds::new(
            key.keys[0].tag,
            Algorithm::ED25519,
            DigestType::GOST,
            vec![0; 32],
        );
        let found = key.clone().match_ds(&ds_set("example.com", vec![gost]));
        assert_eq!(
            found,
            DsMatch::Unsupported(UnsupportedWhy::Digest(DigestType::GOST))
        );
    }

    /// The DS digest of a key, computed as the parent would.
    fn ds_for(owner: &str, key: &Dnskey<'_>, digest_type: DigestType) -> Ds<'static> {
        let mut data = Vec::new();
        name(owner).write_canonical(&mut data);
        RData::Dnskey(key.clone().into_owned()).write(&mut data);
        let computed = digest(digest_type, &data).unwrap();
        Ds::new(
            key.key_tag(),
            key.algorithm(),
            digest_type,
            computed.as_ref().to_vec(),
        )
    }

    /// A DS that names a key without the Zone Key flag, a revoked key, or an RSA key of 768 bits
    /// names a key that cannot enter the chain. Each is its own reason.
    #[test]
    fn a_matched_key_that_cannot_enter_names_why() {
        let support = Support::default();
        let cases = [
            (
                dnskey(0, 3, Algorithm::ED25519, ed25519(9)),
                Unmatched::NotZoneKey,
            ),
            (
                dnskey(257 | 0x80, 3, Algorithm::ED25519, ed25519(8)),
                Unmatched::Revoked,
            ),
            (
                dnskey(
                    257,
                    3,
                    Algorithm::RSASHA256,
                    [&[3, 1, 0, 1][..], &[0xFF; 96]].concat(),
                ),
                Unmatched::KeySize(768),
            ),
        ];
        for (key, reason) in cases {
            let ds = ds_for("example.com", &key, DigestType::SHA256);
            let read = keys("example.com", vec![key], support);
            let found = read.clone().match_ds(&ds_set("example.com", vec![ds]));
            assert_eq!(found, DsMatch::Unmatched(reason));
        }
    }

    /// A DS whose tag no key has is `NoKey`, and a digest that names another owner is a mismatch:
    /// the owner is part of what the digest covers.
    #[test]
    fn a_ds_for_no_key_or_another_owner() {
        let support = Support::default();
        let key = dnskey(257, 3, Algorithm::ED25519, ed25519(5));
        let read = keys("example.com", vec![key.clone()], support);
        let stranger = Ds::new(
            key.key_tag().wrapping_add(1),
            Algorithm::ED25519,
            DigestType::SHA256,
            vec![0; 32],
        );
        assert_eq!(
            read.clone()
                .match_ds(&ds_set("example.com", vec![stranger])),
            DsMatch::Unmatched(Unmatched::NoKey)
        );
        let elsewhere = ds_for("example.org", &key, DigestType::SHA256);
        assert_eq!(
            read.clone()
                .match_ds(&ds_set("example.com", vec![elsewhere])),
            DsMatch::Unmatched(Unmatched::DigestMismatch)
        );
        assert!(matches!(
            read.clone().match_ds(&ds_set(
                "example.com",
                vec![ds_for("example.com", &key, DigestType::SHA256)]
            ),),
            DsMatch::Matched(_)
        ));
    }

    /// The DS rule over random DS sets, against a reading of the rule written apart from
    /// `Support::unsupported_ds`: a set is unsupported where no record has both an algorithm and a
    /// digest type that the table supports, and its first record gives the reason. `match_ds`
    /// answers `Unsupported` for those sets alone, with the same reason. The sets mix supported,
    /// SHA-1 and unknown algorithms with supported and unknown digest types, under both choices of
    /// `dnssec_sha1`.
    #[test]
    fn the_ds_support_rule_holds_over_random_sets() {
        use rand::{Rng, SeedableRng};
        const ALGORITHMS: [u8; 11] = [3, 5, 7, 8, 10, 13, 14, 15, 16, 17, 253];
        const DIGESTS: [u8; 6] = [0, 1, 2, 3, 4, 200];
        let mut draw = rand::rngs::StdRng::seed_from_u64(0x0d5_5e75);
        let key = dnskey(257, 3, Algorithm::ED25519, ed25519(7));
        let mut seen = [0usize; 2];
        for _ in 0..5_000 {
            let sha1 = match draw.random_bool(0.5) {
                true => Sha1::Validate,
                false => Sha1::Insecure,
            };
            let support = Support::new(sha1);
            let records: Vec<Ds<'static>> = (0..draw.random_range(1..=4))
                .map(|_| {
                    let algorithm = ALGORITHMS[draw.random_range(0..ALGORITHMS.len())];
                    let digest = DIGESTS[draw.random_range(0..DIGESTS.len())];
                    Ds::new(
                        key.key_tag(),
                        Algorithm::new(algorithm),
                        DigestType::new(digest),
                        vec![draw.random(); 32],
                    )
                })
                .collect();
            let set = ds_set("example.com", records);
            let algorithm_ok = |ds: &Ds<'_>| match ds.algorithm().value() {
                5 | 7 => sha1 == Sha1::Validate,
                value => [8, 10, 13, 14, 15].contains(&value),
            };
            let digest_ok = |ds: &Ds<'_>| [1, 2, 4].contains(&ds.digest_type().value());
            let all: Vec<&Ds<'_>> = set
                .rdata()
                .iter()
                .filter_map(|rdata| match rdata {
                    RData::Ds(ds) => Some(ds),
                    _ => None,
                })
                .collect();
            let expected = match all.iter().any(|ds| algorithm_ok(ds) && digest_ok(ds)) {
                true => None,
                false if algorithm_ok(all[0]) => Some(UnsupportedWhy::Digest(all[0].digest_type())),
                false => Some(UnsupportedWhy::Algorithm(all[0].algorithm())),
            };
            seen[usize::from(expected.is_some())] += 1;
            assert_eq!(support.unsupported_ds(&set), expected, "{sha1:?} {set:?}");
            let matched = keys("example.com", vec![key.clone()], support).match_ds(&set);
            match expected {
                Some(why) => assert_eq!(matched, DsMatch::Unsupported(why), "{set:?}"),
                None => assert!(
                    !matches!(matched, DsMatch::Unsupported(_)),
                    "{sha1:?} {set:?}: {matched:?}"
                ),
            }
        }
        assert!(
            seen.iter().all(|count| *count > 500),
            "both kinds drawn: {seen:?}"
        );
        let addresses = set("example.com", vec![RData::A([192, 0, 2, 1].into())]);
        assert_eq!(Support::default().unsupported_ds(&addresses), None);
    }

    /// A DS set of a supported and an unsupported algorithm, or digest, is judged by its supported
    /// DS alone. Where the DNSKEY set lacks the key that DS names, the match is `Unmatched`, which
    /// is Bogus, never `Unsupported`: the unsupported DS beside it cannot make the zone Insecure.
    #[test]
    fn a_mixed_ds_set_needs_its_supported_key() {
        let support = Support::default();
        let named = dnskey(257, 3, Algorithm::ED25519, ed25519(3));
        let other = dnskey(257, 3, Algorithm::ED25519, ed25519(4));
        let supported = ds_for("example.com", &named, DigestType::SHA256);
        let ed448 = Ds::new(
            named.key_tag(),
            Algorithm::ED448,
            DigestType::SHA256,
            vec![0; 32],
        );
        let gost = Ds::new(
            named.key_tag(),
            Algorithm::ED25519,
            DigestType::GOST,
            vec![0; 32],
        );
        for beside in [ed448.clone(), gost.clone()] {
            let mixed = ds_set("example.com", vec![beside.clone(), supported.clone()]);
            let without = keys("example.com", vec![other.clone()], support);
            assert_eq!(
                without.match_ds(&mixed),
                DsMatch::Unmatched(Unmatched::NoKey),
                "{beside:?}"
            );
            let with = keys("example.com", vec![named.clone()], support);
            assert!(matches!(with.match_ds(&mixed), DsMatch::Matched(_)));
        }
        let alone = keys("example.com", vec![named.clone()], support);
        assert_eq!(
            alone.match_ds(&ds_set("example.com", vec![ed448])),
            DsMatch::Unsupported(UnsupportedWhy::Algorithm(Algorithm::ED448)),
            "the control: the unsupported DS alone"
        );
    }

    /// Two keys of one tag and one algorithm, and an anchor equal to one of them: only that one is an
    /// entry key. The tag alone names both.
    #[test]
    fn an_anchor_matches_by_its_whole_key() {
        let support = Support::default();
        let first = dnskey(257, 3, Algorithm::ED25519, ed25519(1));
        let tag = first.key_tag();
        let twin = (0u32..)
            .map(|n| {
                let mut key = ed25519(1);
                key[..4].copy_from_slice(&n.to_be_bytes());
                dnskey(257, 3, Algorithm::ED25519, key)
            })
            .find(|key| key.key_tag() == tag && key.public_key() != first.public_key())
            .unwrap();
        let read = keys("example.com", vec![twin.clone(), first.clone()], support);
        assert_eq!(read.named(tag, Algorithm::ED25519).len(), 2);

        let DsMatch::Matched(entry) = read.clone().match_anchor(std::slice::from_ref(&first))
        else {
            panic!("the anchor names its key");
        };
        assert_eq!(entry.len(), 1);
        assert_eq!(
            read.keys[entry.positions()[0]].public_key(),
            first.public_key()
        );

        let other = dnskey(257, 3, Algorithm::ED25519, ed25519(77));
        assert_eq!(
            read.clone().match_anchor(&[other]),
            DsMatch::Unmatched(Unmatched::NoKey)
        );
    }

    /// The flags take no part in an anchor match. An anchor with the Secure Entry Point flag names
    /// the same key without it, although the tags of the two differ.
    #[test]
    fn an_anchor_matches_whatever_the_flags() {
        let zone_key = dnskey(256, 3, Algorithm::ED25519, ed25519(3));
        let anchor = dnskey(257, 3, Algorithm::ED25519, ed25519(3));
        assert_ne!(zone_key.key_tag(), anchor.key_tag());
        let read = keys("example.com", vec![zone_key], Support::default());
        assert!(matches!(
            read.clone().match_anchor(&[anchor]),
            DsMatch::Matched(_)
        ));
    }

    /// Anchors fail closed. An anchor of an algorithm this server does not support names no key it
    /// can use: `Algorithm` where the set holds that key, `NoKey` where it does not. Never
    /// `Unsupported`, which would make the zone insecure.
    #[test]
    fn an_anchor_of_an_unsupported_algorithm_fails_closed() {
        let ed448 = dnskey(257, 3, Algorithm::ED448, vec![1; 57]);
        let read = keys("example.com", vec![ed448.clone()], Support::default());
        assert_eq!(
            read.clone().match_anchor(&[ed448]),
            DsMatch::Unmatched(Unmatched::Algorithm)
        );
        let empty = keys(
            "example.com",
            vec![dnskey(257, 3, Algorithm::ED25519, ed25519(4))],
            Support::default(),
        );
        assert_eq!(
            empty.clone().match_anchor(&[]),
            DsMatch::Unmatched(Unmatched::NoKey)
        );
    }

    /// A set that is not this zone's DS set names no key: another owner, another type.
    #[test]
    fn a_set_that_is_not_the_ds_set_of_the_zone_fails_closed() {
        let key = dnskey(257, 3, Algorithm::ED25519, ed25519(6));
        let read = keys("example.com", vec![key.clone()], Support::default());
        let good = ds_for("example.com", &key, DigestType::SHA256);
        let elsewhere = ds_set("example.org", vec![good.clone()]);
        assert_eq!(
            read.clone().match_ds(&elsewhere),
            DsMatch::Unmatched(Unmatched::NoKey)
        );
        let addresses = set("example.com", vec![RData::A([192, 0, 2, 1].into())]);
        assert_eq!(
            read.clone().match_ds(&addresses),
            DsMatch::Unmatched(Unmatched::NoKey)
        );
        assert!(matches!(
            read.clone().match_ds(&ds_set("example.com", vec![good])),
            DsMatch::Matched(_)
        ));
    }

    /// Where the nearest miss is a matched digest, it wins over a mismatch found first.
    #[test]
    fn the_nearest_miss_wins() {
        assert_eq!(
            Unmatched::NoKey.nearer(Unmatched::DigestMismatch),
            Unmatched::DigestMismatch
        );
        assert_eq!(
            Unmatched::DigestMismatch.nearer(Unmatched::NotZoneKey),
            Unmatched::NotZoneKey
        );
        assert_eq!(
            Unmatched::NotZoneKey.nearer(Unmatched::DigestMismatch),
            Unmatched::NotZoneKey
        );
        assert_eq!(
            Unmatched::Revoked.nearer(Unmatched::KeySize(768)),
            Unmatched::Revoked,
            "the first found"
        );
    }
}
