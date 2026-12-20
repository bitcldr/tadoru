//! `[[update.forward]]` of the `zone.toml` of a secondary: the clients whose signed updates the
//! zone forwards to its primaries. Its refusals on every other kind, its read, and the warning of a
//! rule that names a key that the set holds.
//!
//! A rule names `from`, `key` or both, and never a channel or a pin. The query path forwards a
//! signed update that a rule takes to plain primaries, and none to primaries that are encrypted.

use std::path::{Path, PathBuf};

use dns_proto::Name;
use zone::{Origin, TransferRule, UpdateForward, ZoneId, Zones};

use super::{CATALOG, KIND, LOCAL_ROOT, SECONDARY, SECONDARY_CATALOG, STUB};
use crate::error::ConfigError;
use crate::raw;

/// The setting of the rules, and the start of the place of each.
pub(crate) const SETTING: &str = "update.forward";

/// The refusal of `update.forward` on a zone of the kind `word`, which takes no forward: each kind
/// that this build reads but a secondary. A word that is no kind passes, so the refusal of `kind`
/// names the mistake.
pub(super) fn refuse_off_secondary(
    raw: &raw::Zone,
    meta: &Path,
    word: &str,
) -> Result<(), ConfigError> {
    if raw
        .update
        .as_ref()
        .is_none_or(|update| update.forward.is_none())
    {
        return Ok(());
    }
    let way_out = match word {
        KIND | STUB | CATALOG => format!("Delete it, or set kind = {SECONDARY:?}"),
        LOCAL_ROOT | SECONDARY_CATALOG => String::from("Delete it"),
        _ => return Ok(()),
    };
    Err(ConfigError::invalid(
        meta,
        SETTING,
        format!("is a key of a secondary zone, and this zone is {word:?}. {way_out}"),
    ))
}

/// The place of a key of a primary in `update`, the `[update]` table of a zone: `update` where it
/// holds no `forward`, an empty table too, else `update.allow` or `update.aging` where it holds
/// one of them beside `forward`, and `None` for a table of `forward` alone.
pub(super) fn primary_place(update: &raw::ZoneUpdate) -> Option<&'static str> {
    match update {
        raw::ZoneUpdate { forward: None, .. } => Some("update"),
        raw::ZoneUpdate { allow: Some(_), .. } => Some("update.allow"),
        raw::ZoneUpdate { aging: Some(_), .. } => Some("update.aging"),
        raw::ZoneUpdate { .. } => None,
    }
}

/// Whether `update` holds `forward` alone, the table of a secondary, which holds no update policy.
pub(super) fn forward_alone(update: &raw::ZoneUpdate) -> bool {
    primary_place(update).is_none()
}

/// The rules of `update`, the `[update]` table of the `zone.toml` at `meta`, checked, or `None`
/// where it writes no `forward`. `forward = []` holds no rule. A refusal names its place, such as
/// `update.forward[1].key[0]`.
pub(crate) fn rules_of(
    meta: &Path,
    update: Option<&raw::ZoneUpdate>,
) -> Result<Option<UpdateForward>, ConfigError> {
    let Some(written) = update.and_then(|update| update.forward.as_deref()) else {
        return Ok(None);
    };
    // Before any rule is read, so a long list costs one comparison.
    if written.len() > UpdateForward::MAX_RULES {
        return Err(ConfigError::invalid(
            meta,
            SETTING,
            format!(
                "holds {} rules, and a zone holds {} at most",
                written.len(),
                UpdateForward::MAX_RULES
            ),
        ));
    }
    let mut rules = Vec::with_capacity(written.len());
    for (at, rule) in written.iter().enumerate() {
        let place = format!("{SETTING}[{at}]");
        if rule.from.is_none() && rule.key.is_none() {
            return Err(ConfigError::invalid(
                meta,
                &place,
                "names no network and no key. A rule names the clients whose signed updates go \
                 to the primaries: the networks of `from`, the TSIG keys of `key`, or both",
            ));
        }
        let networks = match rule.from.as_deref() {
            None => Vec::new(),
            Some(entries) => networks_of(meta, &format!("{place}.from"), entries)?,
        };
        let keys = match rule.key.as_deref() {
            None => Vec::new(),
            Some(names) => crate::transfer::keys_of_rule(meta, &format!("{place}.key"), names)?,
        };
        // The checks above leave `with_keys` nothing to refuse. Its guard stays, so a rule of no
        // condition cannot be built anywhere else.
        let checked = TransferRule::with_keys(networks, keys).ok_or_else(|| {
            ConfigError::invalid(
                meta,
                &place,
                "is not a rule: a rule holds 1 to 64 networks, 1 to 8 keys, or both",
            )
        })?;
        rules.push(checked);
    }
    UpdateForward::new(rules)
        .map(Some)
        .ok_or_else(|| ConfigError::invalid(meta, SETTING, "holds more than 8 rules"))
}

/// The networks of the `from` of one rule, at `place`.
fn networks_of(
    meta: &Path,
    place: &str,
    entries: &[String],
) -> Result<Vec<dns_proto::IpNet>, ConfigError> {
    if entries.is_empty() {
        return Err(ConfigError::invalid(
            meta,
            place,
            "names no network. Write the networks of the clients whose updates go to the \
             primaries, one at least, or take out `from`",
        ));
    }
    if entries.len() > TransferRule::MAX_NETWORKS {
        return Err(ConfigError::invalid(
            meta,
            place,
            format!(
                "holds {} entries, and this file carries {}",
                entries.len(),
                TransferRule::MAX_NETWORKS
            ),
        ));
    }
    crate::node::client_ranges(meta, place, entries)
}

/// The keys of each rule of `rules` that has no `from`, for the warning of a key that the set does
/// not hold: such a rule forwards only the updates of a key that the set holds. A rule with `from`
/// also forwards the updates of a key that the server does not hold, so its names warn of nothing.
pub(crate) fn keys_alone(rules: &UpdateForward) -> impl Iterator<Item = &Name<'static>> {
    rules
        .rules()
        .iter()
        .filter(|rule| rule.networks().is_empty())
        .flat_map(TransferRule::keys)
}

/// Something about the forwarding of the updates of a secondary that a revision passes and an
/// operator wants to know. Nothing here refuses a revision.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ForwardWarning {
    /// A rule names a key that the set holds. The updates of that key go to the primaries signed by
    /// `primary_key`, so the primary sees every such client as one.
    #[error(
        "zone {id} forwards the updates of key {} under primary_key, and the primary sees them all \
         as one client",
        crate::transfer::shown_key(key)
    )]
    HeldKey { id: ZoneId, key: Name<'static> },
}

impl ForwardWarning {
    /// The code of the warning in the list of a revision.
    pub fn code(&self) -> crate::revision_warnings::WarningCode {
        match self {
            Self::HeldKey { .. } => crate::revision_warnings::WarningCode::ForwardHeldKey,
        }
    }
}

/// The warnings of each key that a rule of `[[update.forward]]` of a zone of `zones` names and
/// `keys` holds, with the `zone.toml` of the zone: the zones of an operator in the order of the set,
/// and each key once for each zone, in the order of its first rule.
pub fn warnings(zones: &Zones, keys: &tadoru_core::TsigKeys) -> Vec<(PathBuf, ForwardWarning)> {
    let mut out = Vec::new();
    for zone in zones
        .iter()
        .filter(|zone| zone.origin() == Origin::Operator)
    {
        let Some(rules) = zone.overrides().update_forward() else {
            continue;
        };
        let mut named: Vec<&Name<'static>> = Vec::new();
        for key in rules.rules().iter().flat_map(TransferRule::keys) {
            if keys.get(key).is_some() && !named.contains(&key) {
                named.push(key);
                let path = Path::new(super::DIR)
                    .join(zone.id().as_str())
                    .join(super::META);
                out.push((
                    path,
                    ForwardWarning::HeldKey {
                        id: zone.id().clone(),
                        key: key.clone(),
                    },
                ));
            }
        }
    }
    out
}
