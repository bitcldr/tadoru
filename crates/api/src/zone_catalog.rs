//! The catalog zones of this server in the zone routes (RFC 9432): the object `catalog` of the read
//! of a catalog zone, the zones that a deletion of one meets, the version of its records, and the
//! refusal of each route that changes the records of a zone.
//!
//! The server builds the records of a catalog zone from the zones that name it. The snapshot keeps
//! the members of each catalog zone as its build lists them, read before any stop, so a catalog
//! zone that the witness or a journal stops still lists its members here. The salt of each comes
//! from the members that the snapshot keeps beside its catalog zones.

use axum::http::StatusCode;
use serde::Serialize;

use crate::problem::Problem;

/// The members of a catalog zone of this server, as its build lists them. The object holds
/// `members` alone, so it never reads as the object of a secondary catalog zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CatalogRow {
    /// Each member, in the order of the labels. A member zone that is off is still listed:
    /// turning a zone off does not delete it at each consumer, and taking it out of the catalog
    /// does.
    pub members: Vec<CatalogMemberRow>,
}

/// The key `catalog` of the read of one zone, by the kind of the zone: an object that holds
/// `members` alone for a catalog zone, an object that holds `member_names` and `state` for a
/// secondary catalog zone, or a string, the id of the catalog zone that lists a primary or a
/// secondary zone. The three have no tag, so a reader tells them by their type and their keys:
/// each object refuses the keys of the other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(untagged)]
pub enum CatalogField {
    /// On a catalog zone: each member that it lists.
    Members(CatalogRow),
    /// On a secondary catalog zone: its scope, its settings, its members and its last plan.
    Consumer(Box<crate::zone_consumer::ConsumerRow>),
    /// On a primary or a secondary zone: the id of the catalog zone that lists it, the `catalog`
    /// of its `zone.toml`.
    Of(String),
}

/// One member of a catalog zone of this server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct CatalogMemberRow {
    /// The id of the member zone, whose `zone.toml` names the catalog zone in `catalog` or in
    /// `catalog_leaving`.
    pub zone: String,
    /// The name of the member zone, with its final dot, in lower case as the catalog writes it.
    pub name: String,
    /// The label of the member below `zones` of the catalog zone: 8 characters that come from the
    /// name, `catalog_epoch` and the salt. A new label resets the member at each consumer.
    pub label: String,
    /// The values of the `group` property of the member, from `catalog_groups`, in canonical
    /// order.
    pub groups: Vec<String>,
    /// The name of the catalog zone that the member moves to, which the `coo` property names. Set
    /// in the catalog zone of `catalog_leaving` alone, and `null` elsewhere.
    #[schema(required = true)]
    pub coo: Option<String>,
    /// The salt of the label: 0, unless the label of the member at the salt 0 meets the label of
    /// a member whose name comes first in canonical order. A new member can then move the label,
    /// and each consumer resets the member.
    pub salt: u8,
    /// The name of the member whose label the label of this member meets at the salt 0. Present
    /// where `salt` is above 0 alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub meets: Option<String>,
}

/// Whether `snapshot` holds `id` as a catalog zone.
pub(crate) fn is_catalog(snapshot: &settings::Snapshot, id: &zone::ZoneId) -> bool {
    snapshot.catalogs.contains(id)
}

/// The members of the catalog zone `catalog` of `snapshot`, as its build lists them. `None` where
/// the snapshot keeps no list of it, which no revision of this server gives.
pub(crate) fn catalog_row(
    snapshot: &settings::Snapshot,
    catalog: &zone::Zone,
) -> Option<CatalogRow> {
    let read = snapshot.catalog_members.get(catalog.id())?;
    let members = read
        .members()
        .iter()
        .filter_map(|member| {
            let zone = member_zone(snapshot, member.zone())?;
            let salted = snapshot.salted.iter().find(|salted| {
                salted.catalog() == catalog.id() && salted.member().zone() == member.zone()
            });
            Some(CatalogMemberRow {
                zone: zone.as_str().to_owned(),
                name: member.zone().to_string(),
                label: member.label().to_string(),
                groups: member
                    .groups()
                    .iter()
                    .map(|group| group.as_str().to_owned())
                    .collect(),
                coo: member.coo().map(ToString::to_string),
                salt: salted.map_or(0, |salted| salted.member().salt()),
                meets: salted.map(|salted| salted.member().meets().to_string()),
            })
        })
        .collect();
    Some(CatalogRow { members })
}

/// The ids of the zones that the catalog zone `id` of `snapshot` lists, sorted: the zones that
/// name it in `catalog` or in `catalog_leaving`. Empty where `id` is no catalog zone.
pub(crate) fn members_of(snapshot: &settings::Snapshot, id: &zone::ZoneId) -> Vec<String> {
    let Some(read) = snapshot
        .catalog_members
        .get(id)
        .filter(|_| is_catalog(snapshot, id))
    else {
        return Vec::new();
    };
    let mut ids: Vec<String> = read
        .members()
        .iter()
        .filter_map(|member| member_zone(snapshot, member.zone()))
        .map(|id| id.as_str().to_owned())
        .collect();
    ids.sort();
    ids
}

/// The id of the zone of an operator of `snapshot` at `name`, in any case.
fn member_zone<'s>(
    snapshot: &'s settings::Snapshot,
    name: &dns_proto::Name<'_>,
) -> Option<&'s zone::ZoneId> {
    snapshot
        .zones
        .iter()
        .find(|zone| zone.origin() == zone::Origin::Operator && zone.apex() == name)
        .map(zone::Zone::id)
}

/// The refusal of a deletion of the catalog zone `id` while the zones `members` name it.
pub(crate) fn in_use(id: &zone::ZoneId, members: Vec<String>) -> Problem {
    Problem {
        zones: Some(members.clone().into_boxed_slice()),
        ..Problem::new(
            StatusCode::CONFLICT,
            "catalog-in-use",
            "Zones name this catalog zone",
            format!(
                "zones name the catalog zone {id} in catalog or catalog_leaving: {}. Take the key \
                 out of each of them first, or name another catalog zone",
                members.join(", ")
            ),
        )
    }
}

/// [`in_use`] for a caller who cannot view each of those zones, so it names none.
pub(crate) fn in_use_unnamed(id: &zone::ZoneId) -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "catalog-in-use",
        "Zones name this catalog zone",
        format!(
            "zones name the catalog zone {id} in catalog or catalog_leaving, and this account cannot \
             view each of them. An account that can view every zone reads which ones"
        ),
    )
}

/// The words of a refusal of a route that changes the records of the catalog zone `id`.
pub(crate) fn kind_words(id: &zone::ZoneId) -> String {
    format!(
        "zone {id} is a catalog zone, which holds the records that the server builds from the \
         zones that name it, so no route changes them. Change the members in their zone.toml, \
         with catalog, catalog_groups, catalog_leaving and catalog_epoch"
    )
}

/// The context from which BLAKE3 derives the key of the version of the records of a catalog zone.
const VERSION_CONTEXT: &str = "tadoru 2026-12-03 catalog zone records version 1";

/// The version of the records of a catalog zone: `files`, the version of the files of its
/// directory, with the digest of its build. A change of a member changes the build and leaves the
/// directory of the catalog zone as it was, so the version covers both. 16 octets in hex, as every
/// version of records.
pub(crate) fn records_version(files: &str, catalog: &zone::Zone) -> String {
    let mut hasher = blake3::Hasher::new_derive_key(VERSION_CONTEXT);
    hasher.update(&(files.len() as u64).to_be_bytes());
    hasher.update(files.as_bytes());
    hasher.update(&catalog.digest().octets());
    hasher
        .finalize()
        .as_bytes()
        .iter()
        .take(16)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod door_tests;
#[cfg(test)]
mod keys_tests;
#[cfg(test)]
mod tests;
