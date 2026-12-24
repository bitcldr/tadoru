//! The HMAC of a TSIG key (RFC 2104), and the MAC that it gives.
//!
//! The HMAC comes from RustCrypto. This module only picks the hash, feeds the octets, and compares
//! a received MAC with the one computed here. The MAC is always computed in full, and a received
//! MAC is compared with its first octets in constant time.

use hmac::digest::{FixedOutputReset as _, Key, KeyInit};
use hmac::{Hmac, Mac as _};
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq as _;

use super::algorithm::{Hash, TsigAlgorithm};

/// The longest hash output of this build, SHA-512.
const OUTPUT_MAX: usize = 64;

/// The HMAC of one message, keyed by the secret of a key, which takes the octets in pieces.
///
/// It prints no part of its state. At its drop the states that it holds are overwritten in place
/// with the state of a key of zeros, and a `black_box` keeps that store from being removed as
/// dead. That is a best effort with no `unsafe`, because `hmac` keeps no wiping drop of its own.
/// These copies are not wiped:
///
/// - what `hmac` builds at each keying, one set for each message, which stays in dead frames of
///   the stack: the padded key; for a secret longer than the block, its hash and the hash state
///   that took its last octets; and the keyed inner and outer states, which it builds and moves
///   out;
/// - the `Result` and the `State` that [`Self::keyed`] holds for a moment before the state lands
///   in this value;
/// - the clone of the outer state that `hmac` makes on the stack when it finalizes;
/// - the octets that a move of this value leaves in the place that it left.
pub struct TsigHmac {
    algorithm: TsigAlgorithm,
    state: State,
}

/// The state of the HMAC, by hash.
enum State {
    Sha1(Hmac<Sha1>),
    Sha224(Hmac<Sha224>),
    Sha256(Hmac<Sha256>),
    Sha384(Hmac<Sha384>),
    Sha512(Hmac<Sha512>),
    /// `hmac` refused the secret. It takes a key of any length, so this never happens. Where it
    /// did, the MAC is empty: it matches nothing, and a record that carries it checks nowhere. A
    /// signer must never meet it, because it would send a MAC of no octets.
    Unkeyed,
}

impl TsigHmac {
    /// The HMAC of `algorithm` keyed by `secret`, of any length. A secret longer than the block of
    /// the hash is hashed first, as RFC 2104 says, inside `hmac`.
    ///
    /// The bounds of a secret are a rule of [`super::TsigKey`], which is the one way in from
    /// outside `tsig`. The vectors of RFC 2202 and RFC 4231 use shorter keys, so the tests reach
    /// this directly.
    pub(super) fn keyed(algorithm: TsigAlgorithm, secret: &[u8]) -> Self {
        let state = match algorithm.hash() {
            Hash::Sha1 => KeyInit::new_from_slice(secret).map(State::Sha1),
            Hash::Sha224 => KeyInit::new_from_slice(secret).map(State::Sha224),
            Hash::Sha256 => KeyInit::new_from_slice(secret).map(State::Sha256),
            Hash::Sha384 => KeyInit::new_from_slice(secret).map(State::Sha384),
            Hash::Sha512 => KeyInit::new_from_slice(secret).map(State::Sha512),
        };
        Self {
            algorithm,
            state: state.unwrap_or(State::Unkeyed),
        }
    }

    /// The HMAC that `hmac` never gives: one that it refused to key.
    #[cfg(test)]
    pub(super) fn unkeyed(algorithm: TsigAlgorithm) -> Self {
        Self {
            algorithm,
            state: State::Unkeyed,
        }
    }

    /// The algorithm of the key.
    pub fn algorithm(&self) -> TsigAlgorithm {
        self.algorithm
    }

    /// Feed the next octets of the input of the MAC.
    pub fn update(&mut self, octets: &[u8]) {
        match &mut self.state {
            State::Sha1(state) => state.update(octets),
            State::Sha224(state) => state.update(octets),
            State::Sha256(state) => state.update(octets),
            State::Sha384(state) => state.update(octets),
            State::Sha512(state) => state.update(octets),
            State::Unkeyed => {}
        }
    }

    /// The MAC of the octets fed, in full.
    ///
    /// The feature `reset` of `hmac` finalizes through `&mut`, so the state is not moved out to
    /// finish, and the drop overwrites the states that this value holds.
    pub fn finish(mut self) -> TsigMac {
        let mut octets = [0u8; OUTPUT_MAX];
        let len = match &mut self.state {
            State::Sha1(state) => put(&mut octets, &state.finalize_fixed_reset()),
            State::Sha224(state) => put(&mut octets, &state.finalize_fixed_reset()),
            State::Sha256(state) => put(&mut octets, &state.finalize_fixed_reset()),
            State::Sha384(state) => put(&mut octets, &state.finalize_fixed_reset()),
            State::Sha512(state) => put(&mut octets, &state.finalize_fixed_reset()),
            State::Unkeyed => 0,
        };
        TsigMac {
            algorithm: self.algorithm,
            octets,
            len,
        }
    }
}

/// Copy a full output into `octets`, and give its length. Every output of this build fits.
fn put(octets: &mut [u8; OUTPUT_MAX], output: &[u8]) -> usize {
    match octets.get_mut(..output.len()) {
        Some(place) => {
            place.copy_from_slice(output);
            output.len()
        }
        None => 0,
    }
}

impl State {
    /// The state of the same hash under a key of zeros, which holds nothing of a secret.
    fn blank(&self) -> Self {
        match self {
            Self::Sha1(_) => Self::Sha1(KeyInit::new(&Key::<Hmac<Sha1>>::default())),
            Self::Sha224(_) => Self::Sha224(KeyInit::new(&Key::<Hmac<Sha224>>::default())),
            Self::Sha256(_) => Self::Sha256(KeyInit::new(&Key::<Hmac<Sha256>>::default())),
            Self::Sha384(_) => Self::Sha384(KeyInit::new(&Key::<Hmac<Sha384>>::default())),
            Self::Sha512(_) => Self::Sha512(KeyInit::new(&Key::<Hmac<Sha512>>::default())),
            Self::Unkeyed => Self::Unkeyed,
        }
    }
}

/// The same variant goes back in, so the whole place of the old state is written, not only the tag
/// of the enum.
impl Drop for TsigHmac {
    fn drop(&mut self) {
        self.state = self.state.blank();
        std::hint::black_box(&self.state);
    }
}

impl std::fmt::Debug for TsigHmac {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TsigHmac")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// The MAC that a [`TsigHmac`] gave, in full.
///
/// It has no `PartialEq`, and its octets are open to this crate alone, so that no caller compares
/// a received MAC with `==`, which stops at the first octet that differs. [`Self::matches`] is the
/// compare. It prints its algorithm and its length, never its octets: a MAC computed over a
/// request that failed its check is the valid MAC of the message of a forger.
#[derive(Clone, Copy)]
pub struct TsigMac {
    algorithm: TsigAlgorithm,
    octets: [u8; OUTPUT_MAX],
    len: usize,
}

impl TsigMac {
    /// The algorithm of the key that made it.
    pub fn algorithm(&self) -> TsigAlgorithm {
        self.algorithm
    }

    /// The whole output of the HMAC.
    ///
    /// The output over input that no check passed yet must not reach a log or a reply, because it
    /// signs that input.
    pub(crate) fn full(&self) -> &[u8] {
        self.octets.get(..self.len).unwrap_or_default()
    }

    /// The first [`TsigAlgorithm::mac_len`] octets of the output, the MAC that a request of this
    /// key carries. [`super::TsigAsked::sign`] signs a request with it, and refuses a MAC shorter than
    /// `mac_len`, which an HMAC that `hmac` refused to key gives. The signer of an answer takes a
    /// prefix of [`Self::full`] as long as the longer of this and the request MAC instead.
    pub(crate) fn for_wire(&self) -> &[u8] {
        let len = self.algorithm.mac_len().min(self.len);
        self.octets.get(..len).unwrap_or_default()
    }

    /// Whether a received MAC is the first octets of this one, compared in constant time.
    ///
    /// False where the received MAC is shorter than the RFC allows
    /// ([`TsigAlgorithm::shortest_mac_len`]) or longer than the output, whatever its octets. Those
    /// sizes are FORMERR, and a caller that missed that check still takes nothing short. The policy
    /// of a key, its [`TsigAlgorithm::mac_len`], is a later step and not part of this compare.
    ///
    /// The time does not depend on the octets. It depends on the length, which the record states
    /// in the clear.
    pub fn matches(&self, received: &[u8]) -> bool {
        let full = self.full();
        if received.len() < self.algorithm.shortest_mac_len() || received.len() > full.len() {
            return false;
        }
        full.get(..received.len())
            .is_some_and(|ours| bool::from(ours.ct_eq(received)))
    }
}

/// The algorithm and the length alone, never the octets.
impl std::fmt::Debug for TsigMac {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TsigMac")
            .field("algorithm", &self.algorithm)
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}
