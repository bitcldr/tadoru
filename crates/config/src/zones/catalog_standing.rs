//! What the plan of a secondary catalog zone reads of a set beside its catalog: each zone with its
//! role, the suffixes of the forwards, the DNAME owners of the zones, and the scope of each
//! secondary catalog zone. And the check that keeps a stub or a forward out of the names of a
//! member of a secondary catalog zone.
//!
//! A zone of the operator answers wherever it covers a name, ahead of a forward or a stub. So a
//! member that a catalog made answers inside itself, and a stub or a forward there is a second
//! answer. The check of a forward against the zones of a set holds a loaded zone. This one holds
//! every member, on, off or not loaded yet, by its `zone.toml`, so the refusal does not wait for
//! the first copy of the member.

use std::collections::BTreeMap;
use std::path::Path;

use dns_proto::Name;
use zone::ZoneId;
use zone::catalog::{InForce, Role, Scope, Standing};

use super::{DIR, META, Parts, ZoneKind, says_secondary, validate_meta};
use crate::error::ConfigError;
use crate::raw;

/// The zones of a set as the plans of its secondary catalog zones read them, and the scope of each
/// secondary catalog zone, in the order of the ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogStanding {
    standing: Standing,
    scopes: Vec<Scope>,
}

impl CatalogStanding {
    /// Each zone with its role, the forward suffixes and the DNAME owners.
    pub fn standing(&self) -> &Standing {
        &self.standing
    }

    /// The scope of each secondary catalog zone, in the order of the ids.
    pub fn scopes(&self) -> &[Scope] {
        &self.scopes
    }

    /// The scope of the secondary catalog zone `id`.
    pub fn scope(&self, id: &ZoneId) -> Option<&Scope> {
        self.scopes.iter().find(|scope| scope.id() == id)
    }
}

/// The standing of the zones of `parts`: each `zone.toml`, read with every check of its own, gives
/// its zone a role. The forwards are those of `server.toml`, and the DNAME owners are those of each
/// zone of `zones`, on or off. A `zone.toml` that does not read is refused with its words, as the
/// read of a set refuses it.
pub fn catalog_standing_in(
    root: &Path,
    parts: &BTreeMap<ZoneId, Parts<'_>>,
    forwards: &tadoru_core::Forwards,
    zones: &zone::Zones,
) -> Result<CatalogStanding, ConfigError> {
    let mut standing = Vec::new();
    let mut scopes = Vec::new();
    for (id, parts) in parts {
        let Some(meta) = parts.meta.as_deref() else {
            continue;
        };
        let meta_path = root.join(DIR).join(id.as_str()).join(META);
        let raw: raw::Zone = toml::from_str(meta)
            .map_err(|error| ConfigError::unparsable(&meta_path, &error, meta))?;
        let checked = validate_meta(&raw, &meta_path)?;
        let role = match checked.kind() {
            ZoneKind::Primary | ZoneKind::Catalog => Role::Zone,
            ZoneKind::Stub(_) => Role::Stub,
            ZoneKind::LocalRoot(_) => Role::LocalRoot,
            ZoneKind::Secondary(secondary) => match &secondary.member {
                Some(member) => Role::Member {
                    catalog: member.catalog().clone(),
                    label: member.label().clone(),
                    groups: member.groups().to_vec(),
                },
                None => Role::Zone,
            },
            ZoneKind::SecondaryCatalog(catalog) => {
                scopes.push(catalog.scope(id.clone(), checked.apex().clone()));
                Role::Zone
            }
        };
        standing.push(InForce::new(id.clone(), checked.apex().clone(), role));
    }
    let suffixes = forwards.iter().map(|forward| forward.suffix().clone());
    let mut standing = Standing::new(standing, suffixes.collect());
    standing.add_dnames_of(zones.iter());
    Ok(CatalogStanding { standing, scopes })
}

/// [`catalog_standing_in`] over the files of a set, as the applier holds them: each `zone.toml` of
/// the set. A file of a zone that is not text is refused, as the write path refuses it.
pub fn catalog_standing_in_set(
    root: &Path,
    files: &crate::generation::FileSet,
    forwards: &tadoru_core::Forwards,
    zones: &zone::Zones,
) -> Result<CatalogStanding, ConfigError> {
    catalog_standing_in(root, &super::metas_of_set(root, files)?, forwards, zones)
}

/// A member of a secondary catalog zone of a set, by its `zone.toml`.
pub(super) struct MemberName {
    id: ZoneId,
    apex: Name<'static>,
    catalog: ZoneId,
}

/// The members of the secondary catalog zones of `parts`, on or off, by the `member_of` of each
/// `zone.toml`. A `zone.toml` that does not read names no member here, and the read of its entry
/// refuses it.
pub(super) fn member_names(root: &Path, parts: &BTreeMap<ZoneId, Parts<'_>>) -> Vec<MemberName> {
    let mut members = Vec::new();
    for (id, parts) in parts {
        let Some(meta) = parts.meta.as_deref().filter(|meta| says_secondary(meta)) else {
            continue;
        };
        let meta_path = root.join(DIR).join(id.as_str()).join(META);
        let Some(checked) = toml::from_str::<raw::Zone>(meta)
            .ok()
            .and_then(|raw| validate_meta(&raw, &meta_path).ok())
        else {
            continue;
        };
        if let ZoneKind::Secondary(secondary) = checked.kind()
            && let Some(member) = &secondary.member
        {
            members.push(MemberName {
                id: id.clone(),
                apex: checked.apex().clone(),
                catalog: member.catalog().clone(),
            });
        }
    }
    members
}

/// The member of `members` whose name is `name` or above it.
fn member_over<'m>(members: &'m [MemberName], name: &Name<'_>) -> Option<&'m MemberName> {
    members
        .iter()
        .find(|member| name.is_subdomain_of(&member.apex))
}

/// The words of a refusal of a `what`, a stub or a forward, at `name`, inside `member`.
fn inside(name: &Name<'_>, member: &MemberName, what: &str) -> String {
    format!(
        "is {name}, at or below the name {} of the zone {}, a member of the secondary catalog zone \
         {}. The member answers that name itself, so a {what} for it is a second answer. Remove \
         the member at its producer, or delete its catalog, then add the {what}",
        member.apex, member.id, member.catalog
    )
}

/// Refuse the stub `id` at `apex` where it is at or below a member of `members`.
pub(super) fn no_stub_in_a_member(
    root: &Path,
    id: &ZoneId,
    apex: &Name<'_>,
    members: &[MemberName],
) -> Result<(), ConfigError> {
    match member_over(members, apex) {
        Some(member) => Err(ConfigError::invalid(
            &root.join(DIR).join(id.as_str()).join(META),
            "name",
            inside(apex, member, "stub"),
        )),
        None => Ok(()),
    }
}

/// Refuse the first forward of `forwards` whose suffix is at or below a member of `members`. The
/// refusal names `server.toml`, where the suffix is the line to edit.
pub(super) fn no_forward_in_a_member(
    root: &Path,
    forwards: &tadoru_core::Forwards,
    members: &[MemberName],
) -> Result<(), ConfigError> {
    for (at, forward) in forwards.iter().enumerate() {
        if let Some(member) = member_over(members, forward.suffix()) {
            return Err(ConfigError::invalid(
                &root.join(crate::server::FILE),
                &format!("forward[{at}].suffix"),
                inside(forward.suffix(), member, "forward"),
            ));
        }
    }
    Ok(())
}
