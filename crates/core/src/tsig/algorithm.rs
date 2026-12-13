//! The algorithms of TSIG that this build carries (RFC 8945 section 6, RFC 4635).

use dns_proto::Name;

/// One algorithm of RFC 8945 section 6 that this build carries.
///
/// No `HMAC-MD5.SIG-ALG.REG.INT`, which RFC 8945 forbids to use, and no `gss-tsig`. A truncated
/// form is the HMAC of its hash with a shorter MAC: the first [`Self::mac_len`] octets of the
/// output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TsigAlgorithm {
    HmacSha1,
    /// `hmac-sha1` with a MAC of 12 octets, which RFC 8945 section 6 asks to carry. It has no name
    /// on the wire of its own: a record names it `hmac-sha1`.
    HmacSha1Trunc96,
    HmacSha224,
    HmacSha256,
    HmacSha256Trunc128,
    HmacSha384,
    HmacSha384Trunc192,
    HmacSha512,
    HmacSha512Trunc256,
}

/// The hash under an algorithm. A truncated form shares the hash of its full form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Hash {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl TsigAlgorithm {
    /// Every algorithm of this build, the full form of each hash before its truncation.
    pub const ALL: [Self; 9] = [
        Self::HmacSha1,
        Self::HmacSha1Trunc96,
        Self::HmacSha224,
        Self::HmacSha256,
        Self::HmacSha256Trunc128,
        Self::HmacSha384,
        Self::HmacSha384Trunc192,
        Self::HmacSha512,
        Self::HmacSha512Trunc256,
    ];

    /// The algorithm of a key where the request names none.
    pub const DEFAULT: Self = Self::HmacSha256;

    /// The name of the API and of the file, as RFC 8945 table 3 spells it: `hmac-sha256-128`.
    /// `hmac-sha1-96` is a name of this build alone, for the truncation that section 6 asks for.
    /// No record names this. A first signature of this server names [`Self::wire_name`], and an
    /// answer names the algorithm name of its request.
    pub const fn name(self) -> &'static str {
        match self {
            Self::HmacSha1 => "hmac-sha1",
            Self::HmacSha1Trunc96 => "hmac-sha1-96",
            Self::HmacSha224 => "hmac-sha224",
            Self::HmacSha256 => "hmac-sha256",
            Self::HmacSha256Trunc128 => "hmac-sha256-128",
            Self::HmacSha384 => "hmac-sha384",
            Self::HmacSha384Trunc192 => "hmac-sha384-192",
            Self::HmacSha512 => "hmac-sha512",
            Self::HmacSha512Trunc256 => "hmac-sha512-256",
        }
    }

    /// The algorithm of a name of the API or of the file, in any case. No trailing dot: this is a
    /// name of this build, not a domain name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|algorithm| algorithm.name().eq_ignore_ascii_case(name))
    }

    /// The octets of the hash output: 20, 28, 32, 48 or 64.
    pub const fn output_len(self) -> usize {
        match self.hash() {
            Hash::Sha1 => 20,
            Hash::Sha224 => 28,
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    /// The octets of the MAC that this key sends, and the fewest that it takes: the output, or 12,
    /// 16, 24 or 32 for a truncated form.
    ///
    /// The fewest that it takes is a policy of this server (RFC 8945 section 5.2.4), checked after
    /// the MAC. A MAC below it that the RFC still allows gets BADTRUNC, not BADSIG.
    pub const fn mac_len(self) -> usize {
        match self {
            Self::HmacSha1Trunc96 => 12,
            Self::HmacSha256Trunc128 => 16,
            Self::HmacSha384Trunc192 => 24,
            Self::HmacSha512Trunc256 => 32,
            Self::HmacSha1
            | Self::HmacSha224
            | Self::HmacSha256
            | Self::HmacSha384
            | Self::HmacSha512 => self.output_len(),
        }
    }

    /// The fewest octets of a MAC that RFC 8945 section 5.2.2.1 allows for this hash: the larger
    /// of 10 and half the output. A shorter MAC, and a longer one than the output, is FORMERR.
    pub const fn shortest_mac_len(self) -> usize {
        let half = self.output_len() / 2;
        if half > 10 { half } else { 10 }
    }

    /// Whether the algorithm name of a TSIG record names this algorithm, in any case.
    ///
    /// A name compares as a domain name, so case does not count (RFC 8945 section 9). A full form
    /// matches the name of its hash alone. A truncated form of RFC 8945 table 3 matches its own
    /// name and the name of its hash, because a record can carry `hmac-sha256` with a MAC of 16
    /// octets. `hmac-sha1-96` is no name on the wire, so that form matches `hmac-sha1` alone.
    pub fn matches(self, wire: &Name<'_>) -> bool {
        let truncation = match self {
            Self::HmacSha256Trunc128 | Self::HmacSha384Trunc192 | Self::HmacSha512Trunc256 => {
                Some(self.name())
            }
            Self::HmacSha1
            | Self::HmacSha1Trunc96
            | Self::HmacSha224
            | Self::HmacSha256
            | Self::HmacSha384
            | Self::HmacSha512 => None,
        };
        is_one_label(wire, self.wire_name())
            || truncation.is_some_and(|name| is_one_label(wire, name))
    }

    /// The hash under this algorithm.
    pub(super) const fn hash(self) -> Hash {
        match self {
            Self::HmacSha1 | Self::HmacSha1Trunc96 => Hash::Sha1,
            Self::HmacSha224 => Hash::Sha224,
            Self::HmacSha256 | Self::HmacSha256Trunc128 => Hash::Sha256,
            Self::HmacSha384 | Self::HmacSha384Trunc192 => Hash::Sha384,
            Self::HmacSha512 | Self::HmacSha512Trunc256 => Hash::Sha512,
        }
    }

    /// The algorithm name of a first signature of this key, such as a request that this server
    /// sends: the name of its hash, as RFC 8945 table 3 spells it, with the truncated MAC of
    /// [`Self::mac_len`] for a truncated form. So `hmac-sha1-96` signs as `hmac-sha1`, and
    /// `hmac-sha256-128` as `hmac-sha256`. An answer names the algorithm name of its request, in
    /// lower case, which a truncated form takes in two spellings.
    pub const fn wire_name(self) -> &'static str {
        match self.hash() {
            Hash::Sha1 => "hmac-sha1",
            Hash::Sha224 => "hmac-sha224",
            Hash::Sha256 => "hmac-sha256",
            Hash::Sha384 => "hmac-sha384",
            Hash::Sha512 => "hmac-sha512",
        }
    }
}

/// Whether `name` is the one label `label` under the root, in any case.
///
/// Each algorithm name is one label, so the wire form is its length, its octets and the root. A
/// length byte is 63 at most, so the case fold of the octets never meets it.
fn is_one_label(name: &Name<'_>, label: &str) -> bool {
    let wire = name.wire();
    let label = label.as_bytes();
    wire.len() == label.len() + 2
        && wire.first().copied() == u8::try_from(label.len()).ok()
        && wire.last() == Some(&0)
        && wire
            .get(1..=label.len())
            .is_some_and(|octets| octets.eq_ignore_ascii_case(label))
}
