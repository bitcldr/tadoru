//! The warnings of a revision about the catalog zones of this server and their members (RFC 9432).
//!
//! A consumer reads a catalog zone by zone transfer, and then transfers each member it lists. So a
//! catalog zone that no rule lets a consumer transfer, or a member that refuses a consumer that
//! can read the catalog, is a catalog that does not do what it says. A hand edit that gives a
//! catalog zone a new name leaves each consumer on the old one. Each is a warning, and not a
//! refusal: a consumer can transfer a member from another address than the one that reads the
//! catalog zone, and the operator can be in the middle of a change.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use dns_proto::{IpNet, Name};
use zone::{Origin, TransferRule, TransferRules, Zone, ZoneId};

use super::{Coverage, Family, Listed, RANGES_IN_A_WARNING, shown_key, unkeyed_networks_of};

/// Something about a catalog zone of this server, or about a member of one, that a revision
/// passes and an operator wants to know. Nothing here refuses a revision.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CatalogWarning {
    /// Ways that the transfer rules of the catalog zone allow, and the rules of a member that it
    /// lists do not take whole: a network with no key, a network with a key, or any address with
    /// a key. A consumer there reads the catalog zone and is refused the member.
    #[error(
        "zone {id} is a member of catalog {catalog}, and its transfer rules refuse {networks}, \
         which can read the catalog"
    )]
    Refuses {
        id: ZoneId,
        catalog: ZoneId,
        networks: Listed<Reach>,
    },
    /// A member holds an ANAME, and a transfer of it is refused. Only where the member has no
    /// rule: elsewhere the warning of its transfers says it already.
    #[error(
        "zone {id} is a member of catalog {catalog}, and it holds an ANAME, which no transfer \
         carries"
    )]
    Aname { id: ZoneId, catalog: ZoneId },
    /// The catalog zone has no transfer rule, its own or of `[zones]`.
    #[error("catalog {catalog} has no transfer rule, so no consumer can read it")]
    Unread { catalog: ZoneId },
    /// The catalog zone has another name than in the revision in force before.
    #[error(
        "catalog {catalog} changed its name from {old} to {new}, and each consumer reads {old} \
         and keeps its members until that copy expires"
    )]
    Renamed {
        catalog: ZoneId,
        old: Name<'static>,
        new: Name<'static>,
    },
    /// The secondary catalog zone names no `primary_key`, so it takes its members over a transfer
    /// that no key signs (RFC 9432 section 7).
    #[error(
        "catalog {catalog} takes its members over an unsigned transfer. Name a TSIG key in \
         primary_key, so that a forged copy cannot add or remove members"
    )]
    Unsigned { catalog: ZoneId },
    /// The secondary catalog zone names a `primary_key`, and its `[member]` names none.
    #[error(
        "catalog {catalog} takes its copy signed, and [member] gives its members no default key. \
         A member with no key of its own and none of its profile transfers unsigned. Name \
         primary_key in [member]"
    )]
    MembersUnsigned { catalog: ZoneId },
}

/// The warnings of each secondary catalog zone of `snapshot` that is on and whose transfers no key
/// signs: [`CatalogWarning::Unsigned`] where it names no `primary_key`, and else
/// [`CatalogWarning::MembersUnsigned`] where its `[member]` names none, in the order of the ids. A
/// key that the set does not hold warns as a missing key, not here.
pub fn unsigned_catalog_warnings(snapshot: &crate::Snapshot) -> Vec<(PathBuf, CatalogWarning)> {
    snapshot
        .secondary_catalogs
        .iter()
        .filter(|(id, _)| {
            snapshot
                .zones
                .iter()
                .any(|zone| zone.origin() == Origin::Operator && zone.id() == *id && zone.enabled())
        })
        .filter_map(|(id, catalog)| {
            let catalog_id = id.clone();
            let warning = match (catalog.primary_key(), catalog.member().primary_key()) {
                (None, _) => CatalogWarning::Unsigned {
                    catalog: catalog_id,
                },
                (Some(_), None) => CatalogWarning::MembersUnsigned {
                    catalog: catalog_id,
                },
                (Some(_), Some(_)) => return None,
            };
            Some((meta_of(id), warning))
        })
        .collect()
}

/// One way that the rules of a zone let a consumer in: a network with no key, a network with a
/// TSIG key, or any address with a key. The rules are compared like with like, so a consumer that
/// signs with one key is never taken for one that signs with another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reach {
    /// `None` for any address, which a rule of a key with no `from` reaches.
    pub network: Option<IpNet>,
    /// `None` for a consumer that does not sign.
    pub key: Option<Name<'static>>,
}

impl std::fmt::Display for Reach {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (&self.network, &self.key) {
            (Some(network), None) => write!(out, "{network}"),
            (Some(network), Some(key)) => write!(out, "{network} with the key {}", shown_key(key)),
            (None, Some(key)) => write!(out, "any address with the key {}", shown_key(key)),
            // No rule gives it: a rule with no `from` reaches any address with a key alone, and a
            // rule of pins alone gives no reach here.
            (None, None) => out.write_str("any address"),
        }
    }
}

/// The reach of `rules`: each network of a rule without `key`, with no key, in the order of the
/// addresses. Then for each rule with `key` and each of its keys, each of its networks with the
/// key, or any address with the key where it has no `from`. Each once.
fn reach_of(rules: &TransferRules) -> Vec<Reach> {
    let mut out: Vec<Reach> = unkeyed_networks_of(rules)
        .into_iter()
        .map(|network| Reach {
            network: Some(network),
            key: None,
        })
        .collect();
    for rule in rules.rules().iter().filter(|rule| !rule.keys().is_empty()) {
        let networks: Vec<Option<IpNet>> = match rule.networks() {
            [] => vec![None],
            networks => networks.iter().copied().map(Some).collect(),
        };
        for key in rule.keys() {
            for network in &networks {
                let entry = Reach {
                    network: *network,
                    key: Some(key.clone()),
                };
                if !out.contains(&entry) {
                    out.push(entry);
                }
            }
        }
    }
    out
}

/// Whether the rules of a member, `rules`, take the consumer of `entry`.
///
/// A consumer with no key needs the rules without `key`: their networks hold its network. A
/// consumer of the key `k` is taken by the rules without `key` and the rules that name `k`
/// together: by any address where one of those names `k` and has no `from`, and else where their
/// networks hold its network, or hold both whole families for an entry of any address.
fn takes(rules: &TransferRules, entry: &Reach) -> bool {
    let Some(key) = &entry.key else {
        let unkeyed = Coverage::of(&unkeyed_networks_of(rules));
        return entry.network.is_some_and(|network| unkeyed.holds(&network));
    };
    let taking: Vec<&TransferRule> = rules
        .rules()
        .iter()
        .filter(|rule| rule.keys().is_empty() || rule.names_key(key))
        .collect();
    if taking
        .iter()
        .any(|rule| !rule.keys().is_empty() && rule.networks().is_empty())
    {
        return true;
    }
    let networks: Vec<IpNet> = taking
        .iter()
        .flat_map(|rule| rule.networks().iter().copied())
        .collect();
    let coverage = Coverage::of(&networks);
    match entry.network {
        Some(network) => coverage.holds(&network),
        None => coverage.holds_family(Family::V4) && coverage.holds_family(Family::V6),
    }
}

/// The warnings about the catalog zones of `snapshot`, each with the file it is about, relative to
/// the config root. `before` is the revision in force before `snapshot`, where there is one: a
/// catalog zone of both with another name is [`CatalogWarning::Renamed`].
///
/// A catalog zone counts by the ids of [`crate::Snapshot::catalogs`], and its members are the
/// members that its build lists, read back from its records. A catalog zone or a member that is
/// turned off serves no transfer, so it gives no warning of its rules or its records.
pub fn catalog_warnings(
    snapshot: &crate::Snapshot,
    before: Option<&crate::Snapshot>,
) -> Vec<(PathBuf, CatalogWarning)> {
    let defaults = snapshot.server.zone_defaults();
    let operator = |zone: &&Zone| zone.origin() == Origin::Operator;
    let by_name: HashMap<&Name<'static>, &Zone> = snapshot
        .zones
        .iter()
        .filter(operator)
        .map(|zone| (zone.apex(), zone))
        .collect();
    let mut out = Vec::new();
    for catalog in snapshot
        .zones
        .iter()
        .filter(operator)
        .filter(|zone| snapshot.catalogs.contains(zone.id()))
    {
        let id = catalog.id();
        let meta = meta_of(id);
        let old = before.and_then(|before| {
            before
                .zones
                .iter()
                .filter(operator)
                .find(|zone| zone.id() == id && before.catalogs.contains(id))
        });
        if let Some(old) = old.filter(|old| old.apex() != catalog.apex()) {
            out.push((
                meta.clone(),
                CatalogWarning::Renamed {
                    catalog: id.clone(),
                    old: old.apex().clone(),
                    new: catalog.apex().clone(),
                },
            ));
        }
        if !catalog.enabled() {
            continue;
        }
        let catalog_rules = catalog
            .overrides()
            .transfer()
            .unwrap_or(defaults.transfer());
        // A rule of a key alone reaches no network, and still lets a consumer read the catalog.
        if catalog_rules.rules().is_empty() {
            out.push((
                meta,
                CatalogWarning::Unread {
                    catalog: id.clone(),
                },
            ));
        }
        let reach = reach_of(catalog_rules);
        // A build always reads back. A catalog zone that does not lists nothing to warn about.
        let Ok(read) = zone::catalog::Catalog::read(catalog) else {
            continue;
        };
        for listed in read.members() {
            let Some(member) = by_name.get(listed.zone()).filter(|member| member.enabled()) else {
                continue;
            };
            let own = member.overrides().transfer();
            let member_rules = own.unwrap_or(defaults.transfer());
            let refused: Vec<Reach> = reach
                .iter()
                .filter(|entry| !takes(member_rules, entry))
                .cloned()
                .collect();
            if !refused.is_empty() {
                let path = match own {
                    Some(_) => meta_of(member.id()),
                    None => PathBuf::from(crate::server::FILE),
                };
                out.push((
                    path,
                    CatalogWarning::Refuses {
                        id: member.id().clone(),
                        catalog: id.clone(),
                        networks: Listed::of(refused, RANGES_IN_A_WARNING),
                    },
                ));
            }
            // A member with a rule has the ANAME warning of its transfers.
            if member_rules.rules().is_empty() && !member.anames().is_empty() {
                let records = Path::new(crate::zones::DIR)
                    .join(member.id().as_str())
                    .join(crate::zones::RECORDS);
                out.push((
                    records,
                    CatalogWarning::Aname {
                        id: member.id().clone(),
                        catalog: id.clone(),
                    },
                ));
            }
        }
    }
    out
}

/// `zones/<id>/zone.toml`, relative to the config root.
fn meta_of(id: &ZoneId) -> PathBuf {
    Path::new(crate::zones::DIR)
        .join(id.as_str())
        .join(crate::zones::META)
}
