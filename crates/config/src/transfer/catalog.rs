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
use zone::{Origin, Zone, ZoneId};

use super::{Coverage, Listed, RANGES_IN_A_WARNING, networks_of};

/// Something about a catalog zone of this server, or about a member of one, that a revision
/// passes and an operator wants to know. Nothing here refuses a revision.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CatalogWarning {
    /// Networks that the transfer rules of the catalog zone allow, and the rules of a member that
    /// it lists do not hold whole. A consumer there reads the catalog zone and is refused the
    /// member.
    #[error(
        "zone {id} is a member of catalog {catalog}, and its transfer rules refuse {networks}, \
         which can read the catalog"
    )]
    Refuses {
        id: ZoneId,
        catalog: ZoneId,
        networks: Listed<IpNet>,
    },
    /// A member holds an ANAME, and a transfer of it is refused. Only where the rules of the member
    /// reach no network: elsewhere the warning of its transfers says it already.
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
        let reach = networks_of(
            catalog
                .overrides()
                .transfer()
                .unwrap_or(defaults.transfer()),
        );
        if reach.is_empty() {
            out.push((
                meta,
                CatalogWarning::Unread {
                    catalog: id.clone(),
                },
            ));
        }
        // A build always reads back. A catalog zone that does not lists nothing to warn about.
        let Ok(read) = zone::catalog::Catalog::read(catalog) else {
            continue;
        };
        for listed in read.members() {
            let Some(member) = by_name.get(listed.zone()).filter(|member| member.enabled()) else {
                continue;
            };
            let own = member.overrides().transfer();
            let networks = networks_of(own.unwrap_or(defaults.transfer()));
            let rules = Coverage::of(&networks);
            let refused: Vec<IpNet> = reach
                .iter()
                .filter(|net| !rules.holds(net))
                .copied()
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
            // A member whose rules reach a network has the ANAME warning of its transfers.
            if networks.is_empty() && !member.anames().is_empty() {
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
