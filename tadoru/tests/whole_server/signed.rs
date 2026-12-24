//! A signed root with the signed zone `com.` under it.

use dns_proto::{Dnskey, Record};
use resolver::testing::Signed;

use crate::upstream::address;

/// The two zones, each with a key of its own. Every signature holds for a day.
pub struct Tree {
    root: Signed,
    com: Signed,
}

impl Tree {
    pub fn new() -> Self {
        Self {
            root: Signed::around_now("."),
            com: Signed::around_now("com."),
        }
    }

    /// The sets that a validator asks for to trust the key of `com.`: the keys of both zones, and
    /// the DS set between them.
    pub fn chain(&self) -> Vec<Record<'static>> {
        let link = self.root.sign(vec![self.com.ds()]);
        [self.root.key_set(), link, self.com.key_set()].concat()
    }

    /// The [`address`] `last` at `owner`, a name of `com.`, and its signature.
    pub fn signed(&self, owner: &str, last: u8) -> Vec<Record<'static>> {
        self.com.sign(vec![address(owner, last)])
    }

    /// [`Tree::signed`], with the signature of another address.
    pub fn broken(&self, owner: &str, last: u8) -> Vec<Record<'static>> {
        let mut records = self.signed(owner, last + 1);
        records[0] = address(owner, last);
        records
    }

    /// The text of a `trust-anchors.toml` that trusts the key of this root.
    pub fn anchor(&self) -> String {
        anchor_of(&self.root.dnskey)
    }
}

/// The text of a `trust-anchors.toml` that trusts `key`.
pub fn anchor_of(key: &Dnskey<'_>) -> String {
    format!(
        "original_ttl = 172800\n\n[[key]]\ntag = {}\ndnskey = \"{key}\"\nstate = \"valid\"\n",
        key.key_tag()
    )
}
