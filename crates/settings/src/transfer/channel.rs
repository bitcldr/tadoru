//! The channel of a transfer: the conditions `encrypted` and `client_certificate` of a rule, their
//! pins, and the warnings of a revision about them.
//!
//! A rule with `encrypted = true` matches a request over DNS over TLS on TLS 1.3, or over DNS over
//! QUIC. A rule with `client_certificate` matches such a request whose client showed a certificate
//! of one of its pins. The words of the warnings say what a rule needs.

use std::path::{Path, PathBuf};

use dns_proto::{IpNet, KeyPin};
use zone::{Origin, TransferRule, TransferRules, ZoneId, Zones};

use crate::error::ConfigError;
use crate::node::Node;
use crate::revision_warnings::WarningCode;
use crate::zone_defaults::ZoneDefaults;

/// The refusal of a pin that does not read, in words that repeat no part of its text.
pub(crate) const NOT_A_PIN: &str = "is not a pin. A pin is the SHA-256 of the SubjectPublicKeyInfo \
                                    of a certificate, in padded standard base64: 44 characters";

/// The refusal of a pin that an earlier entry of its list names too, in words that repeat no part
/// of it: a refusal goes to the ledger of the revisions and the health report too.
pub(crate) const TWICE_A_PIN: &str = "names a pin that an earlier entry of this list names too. \
                                      Name each pin once. This error repeats no part of the pin";

/// The pins of a list at `place`, such as `transfer.allow[0].client_certificate`, whose key in the
/// file is `key`: 1 to [`TransferRule::MAX_CLIENT_KEYS`], each read by [`KeyPin::from_text`], and
/// each once. A refusal of one pin names its place in the list, such as
/// `transfer.allow[0].client_certificate[1]`.
pub(crate) fn pins_of(
    file: &Path,
    place: &str,
    key: &str,
    texts: &[String],
) -> Result<Vec<KeyPin>, ConfigError> {
    const MOST: usize = TransferRule::MAX_CLIENT_KEYS;
    if texts.is_empty() {
        return Err(ConfigError::invalid(
            file,
            place,
            format!("names no pin. Write 1 to {MOST} pins, or take out `{key}`"),
        ));
    }
    if texts.len() > MOST {
        return Err(ConfigError::invalid(
            file,
            place,
            format!("holds {} pins, and it takes {MOST} at most", texts.len()),
        ));
    }
    let mut pins: Vec<KeyPin> = Vec::with_capacity(texts.len());
    for (at, text) in texts.iter().enumerate() {
        let here = format!("{place}[{at}]");
        let pin = KeyPin::from_text(text).ok_or_else(|| {
            ConfigError::invalid(
                file, &here,
                // The text can be a key pasted into the wrong field, so it is not repeated.
                NOT_A_PIN,
            )
        })?;
        if pins.contains(&pin) {
            return Err(ConfigError::invalid(file, &here, TWICE_A_PIN));
        }
        pins.push(pin);
    }
    Ok(pins)
}

/// The networks of the rules of `rules` with no `key` and no pin, each once, in the order of their
/// addresses: the clients that need neither a TSIG key nor a client certificate, which the warnings
/// of a family count. A rule of `encrypted` alone still counts: it lets in every client of its
/// networks that comes over TLS or QUIC.
pub(super) fn open_networks_of(rules: &TransferRules) -> Vec<IpNet> {
    super::sorted(
        rules
            .rules()
            .iter()
            .filter(|rule| rule.keys().is_empty() && rule.client_keys().is_empty()),
    )
}

/// Something about the channel of the transfers of a zone that a revision passes and an operator
/// wants to know. Nothing here refuses a revision.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChannelWarning {
    /// A rule that needs TLS or QUIC beside a rule that takes plain TCP: the migration of RFC 9103
    /// sections 12 and 13, allowed and shown.
    #[error(
        "zone {id} has a transfer rule that needs TLS or QUIC and a transfer rule that takes plain \
         TCP, which permits transfers in clear text, subject to the other transfer checks"
    )]
    Mixed { id: ZoneId },
    /// A rule of `encrypted` with no pin, and not both `from` and `key` (RFC 9103 section 7.5).
    #[error(
        "zone {id} has a transfer rule that needs TLS or QUIC and proves no client: RFC 9103 asks \
         for a client certificate, or an address and a key"
    )]
    Unproven { id: ZoneId },
    /// A secondary that takes its copy over TLS or QUIC and has a rule that takes plain TCP: the
    /// weak link of RFC 9103 section 11.
    #[error(
        "zone {id} is configured to take its copy over TLS or QUIC, and its transfer rules allow \
         plain TCP"
    )]
    PlainCopy { id: ZoneId },
    /// A rule that needs TLS or QUIC on a node with no listener of either.
    #[error(
        "zone {id} has a transfer rule that needs TLS or QUIC, and this node has no TLS or QUIC \
         listener"
    )]
    NoListener { id: ZoneId },
}

impl ChannelWarning {
    /// The code of this case.
    pub fn code(&self) -> WarningCode {
        match self {
            Self::Mixed { .. } => WarningCode::TransferMixedChannels,
            Self::Unproven { .. } => WarningCode::TransferUnprovenClient,
            Self::PlainCopy { .. } => WarningCode::TransferPlainCopy,
            Self::NoListener { .. } => WarningCode::TransferNoEncryptedListener,
        }
    }
}

/// The warnings about the channel of the transfers of the zones of `zones` on the node `node`, each
/// with the file it is about, in the order of the set: for each zone, the mix, then the rule that
/// proves no client, then a secondary of `copies`, whose copy comes over TLS or QUIC, with a rule that takes plain TCP, then the
/// listener. The zones are those of [`super::warnings`]: an operator's zone that is turned on and
/// has a rule. The file of the first three is the one of the rules: `zones/<id>/zone.toml`, the
/// `zone.toml` of the catalog of a member that takes the rules of a table, or `server.toml`. The
/// file of the last is `node.toml`.
pub fn channel_warnings(
    defaults: &ZoneDefaults,
    node: &Node,
    zones: &Zones,
    copies: &crate::zones::EncryptedSecondaries,
) -> Vec<(PathBuf, ChannelWarning)> {
    let listens = !node.tls_listen().is_empty() || !node.quic_listen().is_empty();
    let mut out = Vec::new();
    for zone in zones
        .iter()
        .filter(|zone| zone.origin() == Origin::Operator && zone.enabled())
    {
        let rules = zone
            .overrides()
            .transfer()
            .unwrap_or(defaults.transfer())
            .rules();
        if rules.is_empty() {
            continue;
        }
        let id = zone.id();
        let overrides = zone.overrides();
        // The file of the rules in force: the zone's own, the catalog's where a member takes them
        // from a table of its catalog, or `server.toml` for those of `[zones]`.
        let owner = match (overrides.transfer_written(), overrides.consumer()) {
            (None, Some(consumer)) => consumer.catalog(),
            _ => id,
        };
        let path = match overrides.transfer() {
            Some(_) => Path::new(crate::zones::DIR)
                .join(owner.as_str())
                .join(crate::zones::META),
            None => PathBuf::from(crate::server::FILE),
        };
        let encrypted = rules.iter().any(TransferRule::encrypted_only);
        if encrypted && !rules.iter().all(TransferRule::encrypted_only) {
            out.push((path.clone(), ChannelWarning::Mixed { id: id.clone() }));
        }
        let unproven = |rule: &TransferRule| {
            rule.encrypted()
                && rule.client_keys().is_empty()
                && (rule.networks().is_empty() || rule.keys().is_empty())
        };
        if rules.iter().any(unproven) {
            out.push((path.clone(), ChannelWarning::Unproven { id: id.clone() }));
        }
        if copies.contains(id) && !rules.iter().all(TransferRule::encrypted_only) {
            out.push((path, ChannelWarning::PlainCopy { id: id.clone() }));
        }
        if encrypted && !listens {
            out.push((
                PathBuf::from(crate::node::FILE),
                ChannelWarning::NoListener { id: id.clone() },
            ));
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "channel_tests.rs"]
mod tests;
