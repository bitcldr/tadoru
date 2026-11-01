//! `[[transfer.allow]]`: who can transfer a zone, read and checked
//! (`docs/12-zone-replication/02-axfr.md`, ADR-190).
//!
//! The rules stand in `[zones]` of `server.toml` as `[[zones.transfer.allow]]`, and in `zone.toml`
//! of a primary as `[[transfer.allow]]`, which replace the rules of `[zones]` whole. One reader
//! checks both, so the two files refuse the same rule with the same words.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use dns_proto::IpNet;
use zone::{Origin, TransferRule, TransferRules, ZoneId, Zones};

use crate::error::ConfigError;
use crate::raw;
use crate::rules::{Limit, Rule};
use crate::zone_defaults::ZoneDefaults;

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

/// A family of addresses, as a warning names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    /// The family of `net`.
    fn of(net: &IpNet) -> Self {
        match net.address() {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }

    /// The shortest prefix that does not warn: a network wider than a `/8` of IPv4 or a `/16` of
    /// IPv6 reaches most of its family (`02-axfr.md`).
    pub const fn floor(self) -> u8 {
        match self {
            Self::V4 => 8,
            Self::V6 => 16,
        }
    }
}

impl std::fmt::Display for Family {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        })
    }
}

/// Something about the transfer of a zone that a revision passes and an operator wants to know
/// (`02-axfr.md`, "The warnings of a revision"). Nothing here refuses a revision (ADR-190 point 4).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransferWarning {
    /// The networks of the rules of the zone, together, hold every address of a family.
    #[error("zone {id} can be transferred by every address of {family}")]
    WholeFamily { id: ZoneId, family: Family },
    /// A network of a rule holds more than a `/8` of IPv4 or a `/16` of IPv6, and the rules do
    /// not hold the whole family.
    #[error(
        "zone {id} can be transferred by {network}, a network wider than a /{} of {family}",
        family.floor()
    )]
    WideNetwork {
        id: ZoneId,
        network: IpNet,
        family: Family,
    },
}

/// The warnings about the transfers of the zones of `zones`, each with the file it is about,
/// relative to the config root: `zones/<id>/zone.toml` where the zone names its own rules, and
/// `server.toml` where `[zones]` gives them.
///
/// A zone counts where an operator wrote it, it answers, and one rule reaches it. A zone turned
/// off transfers nothing, and a zone that this build serves itself transfers nothing either.
pub fn warnings(defaults: &ZoneDefaults, zones: &Zones) -> Vec<(PathBuf, TransferWarning)> {
    let mut out = Vec::new();
    for zone in zones
        .iter()
        .filter(|zone| zone.origin() == Origin::Operator && zone.enabled())
    {
        let rules = zone.overrides().transfer().unwrap_or(defaults.transfer());
        let networks = networks_of(rules);
        if networks.is_empty() {
            continue;
        }
        let id = zone.id();
        let path = match zone.overrides().transfer() {
            Some(_) => Path::new(crate::zones::DIR)
                .join(id.as_str())
                .join(crate::zones::META),
            None => PathBuf::from(crate::server::FILE),
        };
        for warning in family_warnings(id, &networks) {
            out.push((path.clone(), warning));
        }
    }
    out
}

/// The networks of every rule of `rules`, each once, in the order of their addresses.
fn networks_of(rules: &TransferRules) -> Vec<IpNet> {
    let mut networks: Vec<IpNet> = rules
        .rules()
        .iter()
        .flat_map(|rule| rule.networks().iter().copied())
        .collect();
    networks.sort_by_key(|net| {
        let (six, first, _) = bounds(net);
        (six, first, net.prefix())
    });
    networks.dedup();
    networks
}

/// The warnings of a family that the rules reach whole or nearly: the whole family where the
/// networks together hold it, and else the first network wider than the floor of its family. One
/// at most per family. The rules are OR'd, so their reach is the union of their networks
/// (`02-axfr.md`; `05-tsig.md` decides what a rule with a key reaches).
fn family_warnings(id: &ZoneId, networks: &[IpNet]) -> Vec<TransferWarning> {
    let reach = Coverage::of(networks);
    let mut out = Vec::new();
    for family in [Family::V4, Family::V6] {
        if reach.holds_family(family) {
            out.push(TransferWarning::WholeFamily {
                id: id.clone(),
                family,
            });
        } else if let Some(network) = networks
            .iter()
            .find(|net| Family::of(net) == family && net.prefix() < family.floor())
        {
            out.push(TransferWarning::WideNetwork {
                id: id.clone(),
                network: *network,
                family,
            });
        }
    }
    out
}

/// The addresses of a list of networks, as sorted intervals of numbers of each family, with the
/// ranges that overlap or touch merged (review AC-001). [`Coverage::holds`] answers the question of
/// [`IpNet::union_covers`] for one network, with one search and no allocation, and a property test
/// holds the two to each other. The warning of `query_from` makes each list into one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Coverage {
    four: Vec<(u128, u128)>,
    six: Vec<(u128, u128)>,
}

impl Coverage {
    pub(crate) fn of(list: &[IpNet]) -> Self {
        let mut four = Vec::new();
        let mut six = Vec::new();
        for net in list {
            let (is_six, first, last) = bounds(net);
            match is_six {
                false => four.push((first, last)),
                true => six.push((first, last)),
            }
        }
        Self {
            four: merged(four),
            six: merged(six),
        }
    }

    /// Whether the list holds every address of `family`.
    fn holds_family(&self, family: Family) -> bool {
        let unspecified = match family {
            Family::V4 => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            Family::V6 => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        };
        // The range of prefix 0 at the address with no bit set always reads.
        IpNet::new(unspecified, 0).is_some_and(|whole| self.holds(&whole))
    }

    /// Whether the list holds every address of `net`.
    pub(crate) fn holds(&self, net: &IpNet) -> bool {
        let (six, first, last) = bounds(net);
        let spans = match six {
            false => &self.four,
            true => &self.six,
        };
        // The last interval that starts at or before `first`. Merged intervals do not overlap or
        // touch, so it is the only one that can hold `first`.
        let at = spans.partition_point(|(low, _)| *low <= first);
        at.checked_sub(1)
            .and_then(|at| spans.get(at))
            .is_some_and(|(_, high)| *high >= last)
    }
}

/// `spans` sorted, with each pair that overlaps or touches made one.
fn merged(mut spans: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    spans.sort_unstable();
    let mut out: Vec<(u128, u128)> = Vec::with_capacity(spans.len());
    for (low, high) in spans {
        match out.last_mut() {
            // `high + 1` of the last address of a family has no number, and every later span
            // starts at or below it.
            Some((_, last)) if last.checked_add(1).is_none_or(|next| low <= next) => {
                *last = (*last).max(high);
            }
            _ => out.push((low, high)),
        }
    }
    out
}

/// Whether `net` is IPv6, and its first and last address as numbers of its family.
fn bounds(net: &IpNet) -> (bool, u128, u128) {
    let (six, first, width) = match net.address() {
        IpAddr::V4(four) => (false, u128::from(u32::from(four)), 32),
        IpAddr::V6(six) => (true, u128::from(six), 128),
    };
    let host = width - u32::from(net.prefix());
    let last = match host {
        128 => u128::MAX,
        bits => first | ((1u128 << bits) - 1),
    };
    (six, first, last)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
