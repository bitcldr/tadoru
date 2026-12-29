//! What a key of a file signs in a zone, for the crate that lays out the signatures.

use dns_proto::Dnskey;
use zone::sign::{Covered, KeyShape, NoSignature, ZoneKey};

use crate::error::SignError;
use crate::key::KeyRole;
use crate::key_file::{KeyFile, RolloverState, StoredKey};

/// Whether a key of the role `role` in the state `state` signs `covered`.
pub const fn signs(role: KeyRole, state: RolloverState, covered: Covered) -> bool {
    match (role, state, covered) {
        (KeyRole::Csk, RolloverState::Incoming | RolloverState::Active, _)
        | (KeyRole::Ksk, RolloverState::Incoming | RolloverState::Active, Covered::Keys)
        | (KeyRole::Zsk, RolloverState::Active, Covered::Rest) => true,
        (KeyRole::Ksk, _, _) | (KeyRole::Zsk, _, _) | (_, RolloverState::Outgoing, _) => false,
    }
}

/// Every key of a file goes into the DNSKEY set. The role and the state say what it signs.
impl ZoneKey for StoredKey {
    fn dnskey(&self) -> &Dnskey<'static> {
        self.key().dnskey()
    }

    fn signs(&self, covered: Covered) -> bool {
        signs(self.key().role(), self.state(), covered)
    }

    fn sign(&self, octets: &[u8]) -> Result<Vec<u8>, NoSignature> {
        self.key()
            .sign(octets)
            .map_err(|SignError::NotSigned| NoSignature)
    }

    fn made(&self, octets: &[u8], signature: &[u8]) -> bool {
        self.key().made(octets, signature)
    }
}

impl KeyFile {
    /// The count and the size of these keys, for the size of a zone that they sign.
    pub fn shape(&self) -> KeyShape {
        let keys = self.keys();
        let signs = |covered| keys.iter().filter(|key| key.signs(covered)).count();
        let longest = |of: fn(&StoredKey) -> usize| keys.iter().map(of).max().unwrap_or_default();
        KeyShape {
            keys: keys.len(),
            sign_keys: signs(Covered::Keys),
            sign_rest: signs(Covered::Rest),
            signature: longest(|key| key.key().signature_len()),
            public_key: longest(|key| key.key().dnskey().public_key().len()),
        }
    }
}
