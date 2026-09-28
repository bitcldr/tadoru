//! The keys the chain of trust starts from: the root's, built in, and what the server trusts now.
//!
//! See `docs/07-dnssec-validation/04-trust-anchors.md`.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use dns_proto::{Algorithm, Dnskey, DnskeyFlags};

/// One root key as IANA publishes it (RFC 9718).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltIn {
    /// The name IANA gives the key, such as `KSK-2024`, for a log line.
    pub label: &'static str,
    /// The DNSKEY flags, 257 for both keys: `zone_key` and `secure_entry_point` set.
    pub flags: DnskeyFlags,
    /// `Algorithm::RSASHA256`, which is 8, for both keys.
    pub algorithm: Algorithm,
    /// The public key in base64, as the file writes it, so a reviewer compares it by eye.
    pub public_key: &'static str,
    /// `validFrom`, in seconds since 1970.
    pub valid_from: u64,
    /// `validUntil` where the file gives one. Neither live key has one today.
    pub valid_until: Option<u64>,
}

/// The root's keys, from `https://data.iana.org/root-anchors/root-anchors.xml` of 2026-09-27.
///
/// KSK-2010 stays out: its `validUntil` is in 2019, and RFC 9718 recommends against using a key
/// outside its range. Refreshing this list is a task like refreshing the hints: fetch the file,
/// check its signature, copy the entries, and change the date above.
pub const ROOT_ANCHORS: [BuiltIn; 2] = [
    BuiltIn {
        label: "KSK-2017",
        flags: DnskeyFlags::new(257),
        algorithm: Algorithm::RSASHA256,
        public_key: "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=",
        valid_from: 1_485_993_600,
        valid_until: None,
    },
    BuiltIn {
        label: "KSK-2024",
        flags: DnskeyFlags::new(257),
        algorithm: Algorithm::RSASHA256,
        public_key: "AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc=",
        valid_from: 1_721_260_800,
        valid_until: None,
    },
];

impl BuiltIn {
    /// The key as an anchor, or `None` where the base64 does not read, which a test rules out.
    pub fn key(&self) -> Option<AnchorKey> {
        Some(AnchorKey::new(
            self.algorithm,
            decode_base64(self.public_key)?,
        ))
    }

    /// Whether `now` is inside the key's range (RFC 9718 section 2).
    pub fn valid_at(&self, now: SystemTime) -> bool {
        let seconds = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        // The range is closed at both ends: the key is valid at its `validUntil` itself.
        seconds >= self.valid_from && self.valid_until.is_none_or(|until| seconds <= until)
    }
}

/// One anchor: an algorithm and a public key.
///
/// A key matches a DNSKEY where the algorithm and the public key are equal. The flags and the key
/// tag play no part, because the REVOKE bit changes both, and a revoked key has to match the anchor
/// it was.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AnchorKey {
    algorithm: Algorithm,
    public_key: Box<[u8]>,
}

impl AnchorKey {
    pub fn new(algorithm: Algorithm, public_key: impl Into<Box<[u8]>>) -> Self {
        Self {
            algorithm,
            public_key: public_key.into(),
        }
    }

    /// The anchor a DNSKEY is, whatever its flags.
    pub fn of(key: &Dnskey<'_>) -> Self {
        Self::new(key.algorithm(), key.public_key())
    }

    /// Whether `key` is this anchor, whatever its flags.
    pub fn matches(&self, key: &Dnskey<'_>) -> bool {
        key.algorithm() == self.algorithm && key.public_key() == &*self.public_key
    }

    /// The anchor as a DNSKEY with ZONE and SEP set, the flags of a root key signing key.
    pub fn dnskey(&self) -> Dnskey<'static> {
        Dnskey::new(
            DnskeyFlags::new(257),
            Dnskey::PROTOCOL,
            self.algorithm,
            self.public_key.to_vec(),
        )
    }

    /// The key tag of [`AnchorKey::dnskey`], for the health endpoint and a log line.
    pub fn tag(&self) -> u16 {
        self.dnskey().key_tag()
    }
}

/// What the root's trust point is now.
///
/// Opaque, so only this crate builds one: the built-in keys at a first start, and otherwise the
/// tracker, which alone reaches `Deleted`, from one event. An empty list fails closed and `Deleted`
/// fails open, so no caller outside may make either by mistake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchors(Trust);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Trust {
    /// Every tracked key in Valid or Missing. Can be empty, and empty trusts nothing, so every
    /// answer is bogus.
    Keys(Vec<AnchorKey>),
    /// Every anchor was revoked by its own signature (RFC 5011 section 5).
    #[cfg_attr(not(test), allow(dead_code))]
    Deleted,
}

impl TrustAnchors {
    /// The built-in keys that are valid at `now`, for a first start with no state file.
    pub fn built_in(now: SystemTime) -> Self {
        Self::keys(
            ROOT_ANCHORS
                .iter()
                .filter(|built_in| built_in.valid_at(now))
                .filter_map(BuiltIn::key)
                .collect(),
        )
    }

    /// These keys, for the tracker and its state file.
    pub(crate) fn keys(keys: Vec<AnchorKey>) -> Self {
        Self(Trust::Keys(keys))
    }

    /// The trust point deleted, for the tracker, after the last trusted key revoked itself.
    // `Tracker` of `04-trust-anchors.md` is the first caller, and its commit removes this allowance.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn deleted() -> Self {
        Self(Trust::Deleted)
    }

    /// Whether every anchor was revoked by its own signature, which makes every answer Indeterminate.
    pub fn is_deleted(&self) -> bool {
        matches!(self.0, Trust::Deleted)
    }

    /// Whether this DNSKEY is one of the anchors, and so can sign the root's key set. Never for a key
    /// with REVOKE set (RFC 5011 section 2.1), and never under `Deleted`.
    pub fn trusts(&self, key: &Dnskey<'_>) -> bool {
        match &self.0 {
            Trust::Keys(keys) => {
                !key.flags().revoke() && keys.iter().any(|anchor| anchor.matches(key))
            }
            Trust::Deleted => false,
        }
    }

    /// The anchors as DNSKEY records, for the anchor match of the root's key set.
    pub fn dnskeys(&self) -> Vec<Dnskey<'static>> {
        match &self.0 {
            Trust::Keys(keys) => keys.iter().map(AnchorKey::dnskey).collect(),
            Trust::Deleted => Vec::new(),
        }
    }

    /// The key tags, for the health endpoint and a log line.
    pub fn tags(&self) -> Vec<u16> {
        match &self.0 {
            Trust::Keys(keys) => keys.iter().map(AnchorKey::tag).collect(),
            Trust::Deleted => Vec::new(),
        }
    }
}

/// The trust anchors of the running server, which the anchor task writes and the chain reads
/// lock-free, once per check of the root's key set.
#[derive(Debug)]
pub struct Anchors(ArcSwap<TrustAnchors>);

impl Anchors {
    pub fn new(anchors: TrustAnchors) -> Self {
        Self(ArcSwap::from_pointee(anchors))
    }

    /// The anchors now.
    pub fn load(&self) -> Arc<TrustAnchors> {
        self.0.load_full()
    }

    /// Put new anchors in place. The anchor task alone calls this, after it wrote the state file.
    pub fn store(&self, anchors: TrustAnchors) {
        self.0.store(Arc::new(anchors));
    }
}

/// Base64 back to bytes, for the keys this file writes as IANA does. Strict: whole groups of four,
/// padding at the end alone, and the bits it pads zero. `None` otherwise.
fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let padding = bytes.iter().rev().take_while(|byte| **byte == b'=').count();
    let body = &bytes[..bytes.len() - padding];
    if padding > 2 || body.contains(&b'=') {
        return None;
    }
    let value = |byte: u8| -> Option<u32> {
        let found = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        Some(u32::from(found))
    };
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    for chunk in body.chunks(4) {
        let digits: Vec<u32> = chunk
            .iter()
            .map(|byte| value(*byte))
            .collect::<Option<_>>()?;
        let word = digits
            .iter()
            .enumerate()
            .fold(0u32, |word, (at, digit)| word | digit << (18 - 6 * at));
        let whole = digits.len() - 1;
        // The bits below the last whole byte are padding, and they must be zero.
        let unused = 24 - 8 * whole as u32;
        if unused < 24 && word & ((1 << unused) - 1) != 0 {
            return None;
        }
        for at in 0..whole {
            out.push((word >> (16 - 8 * at)) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::crypto::digest;
    use dns_proto::{DigestType, RData};
    use std::time::Duration;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02X}")).collect()
    }

    /// Each built-in key has the key tag and the SHA-256 DS digest that `root-anchors.xml` gives it,
    /// written by hand from the table of `04-trust-anchors.md`. An error in copying the base64 fails
    /// the build.
    #[test]
    fn the_built_in_keys_have_ianas_numbers() {
        let expected = [
            (
                "KSK-2017",
                20326,
                "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
            ),
            (
                "KSK-2024",
                38696,
                "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
            ),
        ];
        for (built_in, (label, tag, ds)) in ROOT_ANCHORS.iter().zip(expected) {
            assert_eq!(built_in.label, label);
            let key = Dnskey::new(
                built_in.flags,
                3,
                built_in.algorithm,
                decode_base64(built_in.public_key).unwrap(),
            );
            assert_eq!(key.key_tag(), tag, "{label}");
            let mut data = vec![0];
            RData::Dnskey(key).write(&mut data);
            assert_eq!(
                hex(digest(DigestType::SHA256, &data).unwrap().as_ref()),
                ds,
                "{label}"
            );
        }
    }

    /// A key matches by its algorithm and public key: the same key revoked still matches, and it is
    /// never trusted.
    #[test]
    fn a_revoked_key_matches_and_is_not_trusted() {
        let anchors = TrustAnchors::built_in(SystemTime::now());
        let ksk = ROOT_ANCHORS[1].key().unwrap();
        let live = ksk.dnskey();
        assert!(anchors.trusts(&live));
        let revoked = Dnskey::new(
            DnskeyFlags::new(257 | 0x80),
            3,
            live.algorithm(),
            live.public_key().to_vec(),
        );
        assert!(ksk.matches(&revoked));
        assert!(!anchors.trusts(&revoked), "REVOKE set");
        let other = Dnskey::new(
            DnskeyFlags::new(257),
            3,
            Algorithm::RSASHA512,
            live.public_key().to_vec(),
        );
        assert!(!anchors.trusts(&other), "another algorithm");
        assert!(!TrustAnchors::deleted().trusts(&live));
        assert!(
            !TrustAnchors::keys(Vec::new()).trusts(&live),
            "an empty list trusts nothing"
        );
    }

    /// The built-in keys are those valid now: before its `validFrom` a key is left out.
    #[test]
    fn a_key_is_built_in_from_its_valid_from() {
        let before_2024 = UNIX_EPOCH + Duration::from_secs(1_721_260_800 - 1);
        assert_eq!(TrustAnchors::built_in(before_2024).tags(), [20326]);
        let now = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
        assert_eq!(TrustAnchors::built_in(now).tags(), [20326, 38696]);
        let revoked = BuiltIn {
            valid_until: Some(1_700_000_000),
            ..ROOT_ANCHORS[0]
        };
        assert!(!revoked.valid_at(now));
        assert!(
            revoked.valid_at(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            "valid at its end"
        );
    }

    /// The handle gives the anchors stored last.
    #[test]
    fn the_handle_gives_what_was_stored() {
        let anchors = Anchors::new(TrustAnchors::built_in(SystemTime::now()));
        assert_eq!(anchors.load().tags().len(), 2);
        anchors.store(TrustAnchors::deleted());
        assert!(anchors.load().is_deleted());
    }

    #[test]
    fn base64_reads_what_iana_writes_and_nothing_else() {
        assert_eq!(decode_base64("AwEAAQ==").unwrap(), [3, 1, 0, 1]);
        assert_eq!(decode_base64("AwEA").unwrap(), [3, 1, 0]);
        for broken in [
            "A-B=", "A", "AAAAA", "A=AA", "AB==", "A===", "AwEAAQ=", "=AAA",
        ] {
            assert!(decode_base64(broken).is_none(), "{broken}");
        }
    }
}
