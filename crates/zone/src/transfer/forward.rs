//! Who can have a secondary forward a signed update to its primaries: the `[[update.forward]]`
//! rules of its `zone.toml`.
//!
//! A rule names `from`, `key` or both, and never a channel or a pin. Two kinds of signed update
//! meet the rules, and each has its own judge, which takes another type: a caller builds the
//! [`Requester`] of the first from a TSIG check that passed, and gives the second an address and
//! the name that the update claims.
//!
//! - An update signed by a key that this server holds, whose record passed every check. It goes on
//!   signed by the key of the primaries, so a rule must name the key.
//! - An update signed by a key that this server does not hold. It goes on as it came, and the
//!   primary checks the key. The name of such a key proves nothing, so a rule must have `from`,
//!   and that `from` decides.
//!
//! An unsigned update never forwards.

use std::net::IpAddr;

use dns_proto::Name;

use super::{Requester, TransferRule, TransferRules};
use crate::Overrides;

#[cfg(test)]
#[path = "forward_tests.rs"]
mod tests;

/// The `[[update.forward]]` rules of a secondary, in the order of the file. One rule that allows
/// an update is enough, and no rule forwards nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpdateForward {
    rules: TransferRules,
}

impl UpdateForward {
    /// The most rules that one `zone.toml` holds.
    pub const MAX_RULES: usize = 8;

    /// These rules, or `None` past [`UpdateForward::MAX_RULES`], or where a rule asks for an
    /// encrypted channel: an update has no channel that a rule of a forward judges, so such a rule
    /// would forward from a plain one.
    pub fn new(rules: Vec<TransferRule>) -> Option<Self> {
        if rules.len() > Self::MAX_RULES || rules.iter().any(TransferRule::encrypted_only) {
            return None;
        }
        TransferRules::new(rules).map(|rules| Self { rules })
    }

    pub fn rules(&self) -> &[TransferRule] {
        self.rules.rules()
    }

    /// Whether an update signed by `requester`, with a key that this server holds and whose record
    /// passed every check, forwards: a rule names that key, and its `from`, where it has one,
    /// holds the address. A rule without `key` forwards no such update, because the primaries see
    /// it signed by the key of this server. An unsigned requester never forwards.
    pub fn forwards_held(&self, requester: &Requester) -> bool {
        let Some(key) = requester.key() else {
            return false;
        };
        self.rules()
            .iter()
            .any(|rule| rule.names_key(key) && rule.reaches(requester.address()))
    }

    /// Whether an update from `address` that claims the key `claimed`, which this server does not
    /// hold, forwards as it came: a rule has `from` that holds the address, and no `key`, or a
    /// `key` that names `claimed`. A rule of `key` alone forwards no such update, because nothing
    /// here checked the claim.
    pub fn forwards_foreign(&self, address: IpAddr, claimed: &Name<'_>) -> bool {
        let address = address.to_canonical();
        self.rules().iter().any(|rule| {
            !rule.networks().is_empty()
                && rule.reaches(address)
                && (rule.keys().is_empty() || rule.names_key(claimed))
        })
    }

    /// The octets that the rules hold on the heap, for [`crate::Zone::footprint`].
    pub(crate) fn heap_bound(&self) -> usize {
        self.rules.heap_bound()
    }
}

impl Overrides {
    /// These values with the `[[update.forward]]` rules of a secondary, or with `None` where its
    /// `zone.toml` names none, so it forwards no update.
    #[must_use]
    pub fn with_update_forward(self, update_forward: Option<UpdateForward>) -> Self {
        Self {
            update_forward,
            ..self
        }
    }

    /// The `[[update.forward]]` rules of the zone: `Some` on a secondary whose `zone.toml` writes
    /// `forward`, an empty list included.
    pub fn update_forward(&self) -> Option<&UpdateForward> {
        self.update_forward.as_ref()
    }
}
