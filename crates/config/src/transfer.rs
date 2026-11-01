//! `[[transfer.allow]]`: who can transfer a zone, read and checked
//! (`docs/12-zone-replication/02-axfr.md`, ADR-190).
//!
//! The rules stand in `[zones]` of `server.toml` as `[[zones.transfer.allow]]`, and in `zone.toml`
//! of a primary as `[[transfer.allow]]`, which replace the rules of `[zones]` whole. One reader
//! checks both, so the two files refuse the same rule with the same words.

use std::path::Path;

use zone::{TransferRule, TransferRules};

use crate::error::ConfigError;
use crate::raw;
use crate::rules::{Limit, Rule};

// The count of a rule is checked here before `client_ranges` reads the entries, so the bound that
// a client list of the file carries must not be below the bound of a rule (review AC-011).
const _: () = assert!(TransferRule::MAX_NETWORKS <= crate::node::MAX_ALLOW_RECURSION);

impl raw::ZoneTransfer {
    /// The rule of each key of a `[transfer]` table.
    pub const RULES: &'static [Rule] = &[Rule::of(
        "allow",
        &[Limit::Tables(TransferRules::MAX_RULES)],
    )];
}

impl raw::TransferAllow {
    /// The rule of each key of one `[[transfer.allow]]`.
    pub const RULES: &'static [Rule] = &[Rule::of(
        "from",
        &[
            Limit::LeastItems(1),
            Limit::MostItems(TransferRule::MAX_NETWORKS),
        ],
    )
    .required()];
}

/// The rules of one `[transfer]` table of `file`, checked, or `None` where the file writes no
/// table. `setting` is the dotted name of the rules: `zones.transfer.allow` in `server.toml`, and
/// `transfer.allow` in `zone.toml`. A refusal of one rule names it by its place, such as
/// `transfer.allow[1].from`.
///
/// A table that writes no `allow` holds no rule, as `allow = []` does. In `zone.toml` that closes
/// the zone, rather than letting the rules of `[zones]` decide: a table that is there says that
/// the zone names its own rules (review AC-003).
pub(crate) fn rules_of(
    file: &Path,
    setting: &str,
    table: Option<&raw::ZoneTransfer>,
) -> Result<Option<TransferRules>, ConfigError> {
    let Some(table) = table else {
        return Ok(None);
    };
    let written = table.allow.as_deref().unwrap_or_default();
    // Before any rule is read, so a long list costs one comparison.
    if written.len() > TransferRules::MAX_RULES {
        return Err(ConfigError::invalid(
            file,
            setting,
            format!(
                "holds {} rules, and a file holds {} at most",
                written.len(),
                TransferRules::MAX_RULES
            ),
        ));
    }
    let mut rules = Vec::with_capacity(written.len());
    for (at, rule) in written.iter().enumerate() {
        let place = format!("{setting}[{at}].from");
        let entries = rule.from.as_deref().unwrap_or_default();
        if entries.is_empty() {
            return Err(ConfigError::invalid(
                file,
                &place,
                "names no network. A rule names the networks that can transfer the zone, one at \
                 least",
            ));
        }
        // The bound of a rule, with the words that `client_ranges` uses for its own, so the two
        // bounds cannot drift apart (review AC-011).
        if entries.len() > TransferRule::MAX_NETWORKS {
            return Err(ConfigError::invalid(
                file,
                &place,
                format!(
                    "holds {} entries, and this file carries {}",
                    entries.len(),
                    TransferRule::MAX_NETWORKS
                ),
            ));
        }
        let networks = crate::node::client_ranges(file, &place, entries)?;
        // The checks above leave `TransferRule::new` nothing to refuse. Its guard stays, so a rule
        // that allows nobody cannot be built anywhere else either.
        let checked = TransferRule::new(networks).ok_or_else(|| {
            ConfigError::invalid(file, &place, "is not a rule: a rule holds 1 to 64 networks")
        })?;
        rules.push(checked);
    }
    TransferRules::new(rules)
        .map(Some)
        .ok_or_else(|| ConfigError::invalid(file, setting, "holds more than 16 rules"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
