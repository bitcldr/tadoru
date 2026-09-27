//! The keys of one zone, and which algorithms this server supports.
//!
//! See `docs/07-dnssec-validation/02-signature-validation.md`.

use dns_proto::{Algorithm, DigestType};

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

impl Support {
    pub const fn new(sha1: Sha1) -> Self {
        Self { sha1 }
    }

    /// Whether a key or a signature of this algorithm can prove anything here. The table of
    /// `02-signature-validation.md`, one arm per row that is supported.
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
    /// An RSA modulus outside 1024 to 4096 bits.
    KeySize,
    /// The key does not read by the format of its algorithm.
    Malformed,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every algorithm number, held to the table of the design, under both settings.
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
}
