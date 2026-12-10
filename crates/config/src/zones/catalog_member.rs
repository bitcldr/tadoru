//! The keys of `zone.toml` that list a zone in a catalog zone of this server (RFC 9432):
//! `catalog`, `catalog_groups`, `catalog_leaving` and `catalog_epoch`.
//!
//! A zone names its catalog zone in its own `zone.toml`, by the id of the catalog zone. The keys of
//! one file are checked with the file ([`member_of`]). The checks across the zones of a set, that
//! each id names a catalog zone of the set and that no member is at or below the name of its
//! catalog zone, run where the set is read ([`members_of`]), and give each catalog zone its
//! listings.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use dns_proto::Name;
use zone::catalog::{BuildError, Epoch, GroupValue, Listing, MAX_GROUPS, Salted};
use zone::{MAX_ZONES, ZoneError, ZoneId};

use super::{CATALOG, DIR, META, ZoneKind};
use crate::error::ConfigError;
use crate::raw;

/// The member keys of one `zone.toml`, each checked alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogMember {
    catalog: ZoneId,
    groups: Vec<GroupValue>,
    leaving: Option<ZoneId>,
    epoch: Epoch,
    /// Which of `catalog_groups` and `catalog_epoch` the file writes, so a read can tell a key
    /// written as its default from a key left out.
    written: Written,
}

/// Which of the two keys with a default the file writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Written {
    groups: bool,
    epoch: bool,
}

impl CatalogMember {
    /// The checked keys as the zone keeps them for a read: each of `catalog_groups`,
    /// `catalog_leaving` and `catalog_epoch` where the file writes it.
    pub fn keys(&self) -> zone::Member {
        zone::Member::new(
            self.catalog.clone(),
            self.written.groups.then(|| {
                self.groups
                    .iter()
                    .map(|group| group.as_str().to_owned())
                    .collect()
            }),
            self.leaving.clone(),
            self.written.epoch.then(|| self.epoch.value()),
        )
    }

    /// The id of the catalog zone that lists the zone: `catalog`.
    pub fn catalog(&self) -> &ZoneId {
        &self.catalog
    }

    /// The `group` values of the zone in its catalog zones: `catalog_groups`, each once.
    pub fn groups(&self) -> &[GroupValue] {
        &self.groups
    }

    /// The id of the catalog zone that the zone leaves for the one of `catalog`:
    /// `catalog_leaving`. That catalog zone lists it too, with a `coo` to the other.
    pub fn leaving(&self) -> Option<&ZoneId> {
        self.leaving.as_ref()
    }

    /// The epoch that the label of the zone takes: `catalog_epoch`, 0 by default.
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }
}

/// The member keys of `raw` at `meta`, checked alone, for a zone of the kind `kind`, or `None`
/// where the file writes none of them. `catalog_groups`, `catalog_leaving` and `catalog_epoch`
/// each need `catalog`.
pub(super) fn member_of(
    raw: &raw::Zone,
    meta: &Path,
    kind: &ZoneKind,
) -> Result<Option<CatalogMember>, ConfigError> {
    let written = [
        ("catalog", raw.catalog.is_some()),
        ("catalog_groups", raw.catalog_groups.is_some()),
        ("catalog_leaving", raw.catalog_leaving.is_some()),
        ("catalog_epoch", raw.catalog_epoch.is_some()),
    ];
    let Some((first, _)) = written.iter().find(|(_, set)| *set) else {
        return Ok(None);
    };
    let word = match kind {
        ZoneKind::Primary => None,
        ZoneKind::Stub(_) => Some(super::STUB),
        ZoneKind::Secondary(_) => Some(super::SECONDARY),
        ZoneKind::Catalog => Some(CATALOG),
        ZoneKind::LocalRoot(_) => Some(super::LOCAL_ROOT),
        ZoneKind::SecondaryCatalog(_) => Some(super::SECONDARY_CATALOG),
    };
    if let Some(word) = word {
        let why = match kind {
            ZoneKind::Secondary(_) => String::from(
                "This build lists a primary alone in a catalog zone, and a secondary not yet. \
                 Delete it",
            ),
            ZoneKind::LocalRoot(_) => String::from(
                "A local root answers no client. It serves the walk of this server alone, so no \
                 catalog lists it. Delete it",
            ),
            ZoneKind::SecondaryCatalog(_) => String::from(
                "A catalog lists a primary or a secondary, and a secondary catalog zone is the \
                 list of another server, which each consumer reads from that server. Delete it",
            ),
            _ => format!(
                "A catalog lists a primary or a secondary: each consumer makes a secondary of \
                 each member, and a {word} holds no zone to transfer. Delete it"
            ),
        };
        return Err(ConfigError::invalid(
            meta,
            first,
            format!("is a key of a member of a catalog zone, and this zone is {word:?}. {why}"),
        ));
    }
    let epoch = epoch_of(raw.catalog_epoch, meta)?;
    let Some(catalog) = raw.catalog.as_deref() else {
        for (key, set) in [
            ("catalog_groups", raw.catalog_groups.is_some()),
            ("catalog_leaving", raw.catalog_leaving.is_some()),
            ("catalog_epoch", raw.catalog_epoch.is_some()),
        ] {
            if set {
                return Err(ConfigError::invalid(
                    meta,
                    key,
                    "is here without catalog, and it is a key of a member of a catalog zone. \
                     Write catalog with the id of the catalog zone that lists this zone, or \
                     delete it",
                ));
            }
        }
        return Ok(None);
    };
    let catalog = id_of(catalog, meta, "catalog")?;
    let leaving = raw
        .catalog_leaving
        .as_deref()
        .map(|text| id_of(text, meta, "catalog_leaving"))
        .transpose()?;
    if leaving.as_ref() == Some(&catalog) {
        return Err(ConfigError::invalid(
            meta,
            "catalog_leaving",
            format!(
                "names \"{catalog}\", the catalog zone of catalog too. A zone leaves one catalog \
                 zone for another, so name the catalog zone that it leaves, or delete \
                 catalog_leaving"
            ),
        ));
    }
    let groups = groups_of(raw.catalog_groups.as_deref().unwrap_or_default(), meta)?;
    Ok(Some(CatalogMember {
        catalog,
        groups,
        leaving,
        epoch,
        written: Written {
            groups: raw.catalog_groups.is_some(),
            epoch: raw.catalog_epoch.is_some(),
        },
    }))
}

/// The id of a zone that `key` writes as `text`.
fn id_of(text: &str, meta: &Path, key: &str) -> Result<ZoneId, ConfigError> {
    ZoneId::new(text).map_err(|problem| {
        ConfigError::invalid(
            meta,
            key,
            format!("{text:?} is not the id of a zone: {problem}"),
        )
    })
}

/// `catalog_epoch`: 0 to 65,535, and 0 where the file writes none.
fn epoch_of(written: Option<u32>, meta: &Path) -> Result<Epoch, ConfigError> {
    let value = written.unwrap_or_default();
    u16::try_from(value).map(Epoch::new).map_err(|_| {
        ConfigError::invalid(
            meta,
            "catalog_epoch",
            format!("is {value}, and an epoch is 0 to {}", u16::MAX),
        )
    })
}

/// `catalog_groups`: at most [`MAX_GROUPS`] values, each 1 to 255 characters of printable ASCII,
/// and each once.
fn groups_of(written: &[String], meta: &Path) -> Result<Vec<GroupValue>, ConfigError> {
    let refused = |problem: String| ConfigError::invalid(meta, "catalog_groups", problem);
    if written.len() > MAX_GROUPS {
        return Err(refused(format!(
            "holds {} values, and a member has at most {MAX_GROUPS} groups",
            written.len()
        )));
    }
    let mut groups: Vec<GroupValue> = Vec::with_capacity(written.len());
    for text in written {
        let value = GroupValue::new(text.as_bytes()).ok_or_else(|| {
            refused(format!(
                "holds {text:?}, and a group is 1 to 255 characters of printable ASCII, from the \
                 space to ~"
            ))
        })?;
        if groups.contains(&value) {
            return Err(refused(format!(
                "holds {text:?} twice, and a member names each group once"
            )));
        }
        groups.push(value);
    }
    Ok(groups)
}

/// A zone of a set that names a catalog zone: its id, its name, and its member keys.
#[derive(Debug)]
pub(super) struct Named {
    pub(super) id: ZoneId,
    pub(super) apex: Name<'static>,
    pub(super) member: CatalogMember,
}

/// One listing of a catalog zone, with the member and the key of its `zone.toml` that a refusal of
/// the build names.
#[derive(Debug)]
pub(super) struct Placed {
    listing: Listing,
    member: ZoneId,
    key: &'static str,
}

/// The listings of each catalog zone of a set, by its id.
#[derive(Debug, Default)]
pub(super) struct Members(BTreeMap<ZoneId, Vec<Placed>>);

impl Members {
    /// The listings of the catalog zone `catalog`, none where no zone names it.
    pub(super) fn of(&self, catalog: &ZoneId) -> &[Placed] {
        self.0.get(catalog).map_or(&[], Vec::as_slice)
    }
}

/// The listings of the catalog zones `catalogs` of a set, by id and name, from the zones `named`
/// that name one, in the order of their ids. `ids` are the ids of every zone of the set. A refusal
/// names the `zone.toml` of the member under `root`, and the key:
///
/// - `catalog` and `catalog_leaving` each name a catalog zone of the set;
/// - a member is neither at nor below the name of a catalog zone that lists it, because a consumer
///   cannot tell such a member from a property of the catalog zone.
///
/// The catalog zone of `catalog` lists the member with its groups, and the one of
/// `catalog_leaving` lists it with its groups and a `coo` to the name of the other.
pub(super) fn members_of(
    root: &Path,
    ids: &BTreeSet<ZoneId>,
    catalogs: &BTreeMap<ZoneId, Name<'static>>,
    named: Vec<Named>,
) -> Result<Members, ConfigError> {
    let mut members = Members::default();
    for Named { id, apex, member } in named {
        let meta = meta_of(root, &id);
        let catalog_apex = apex_of(&meta, "catalog", member.catalog(), ids, catalogs)?;
        not_inside(&meta, "catalog", &apex, member.catalog(), catalog_apex)?;
        let listing = Listing::new(apex.clone(), member.epoch()).with_groups(member.groups.clone());
        if let Some(leaving) = member.leaving() {
            let leaving_apex = apex_of(&meta, "catalog_leaving", leaving, ids, catalogs)?;
            not_inside(&meta, "catalog_leaving", &apex, leaving, leaving_apex)?;
            members.0.entry(leaving.clone()).or_default().push(Placed {
                listing: listing.clone().with_coo(Some(catalog_apex.clone())),
                member: id.clone(),
                key: "catalog_leaving",
            });
        }
        members.0.entry(member.catalog).or_default().push(Placed {
            listing,
            member: id,
            key: "catalog",
        });
    }
    Ok(members)
}

/// The name of the catalog zone `catalog` that `key` of `meta` names, or the refusal of an id that
/// names no catalog zone of the set.
fn apex_of<'c>(
    meta: &Path,
    key: &str,
    catalog: &ZoneId,
    ids: &BTreeSet<ZoneId>,
    catalogs: &'c BTreeMap<ZoneId, Name<'static>>,
) -> Result<&'c Name<'static>, ConfigError> {
    if let Some(apex) = catalogs.get(catalog) {
        return Ok(apex);
    }
    let problem = if ids.contains(catalog) {
        format!(
            "names \"{catalog}\", a zone that is not a catalog zone. Name the id of a zone of kind \
             = {CATALOG:?}, or delete {key}"
        )
    } else {
        format!(
            "names \"{catalog}\", and this configuration holds no zone of that id. Name the id of \
             a zone of kind = {CATALOG:?}, or delete {key}"
        )
    };
    Err(ConfigError::invalid(meta, key, problem))
}

/// The refusal of a member `apex` at or below the name of its catalog zone `catalog`.
fn not_inside(
    meta: &Path,
    key: &str,
    apex: &Name<'static>,
    catalog: &ZoneId,
    catalog_apex: &Name<'static>,
) -> Result<(), ConfigError> {
    if !apex.is_subdomain_of(catalog_apex) {
        return Ok(());
    }
    Err(ConfigError::invalid(
        meta,
        key,
        format!(
            "names \"{catalog}\", the catalog zone {catalog_apex}, and this zone is {apex}, at or \
             below its name. A consumer cannot tell such a member from a property of the catalog \
             zone. Give the catalog zone a name outside the zones that it lists, such as \
             catalog.invalid"
        ),
    ))
}

/// The refusal of a build of the catalog zone at `catalog` with the listings `placed`: at the
/// `zone.toml` of the member that the refusal names, with its key, and else at the `zone.toml` of
/// the catalog zone, with `name`.
pub(super) fn refused_build(
    root: &Path,
    catalog: &ZoneId,
    placed: &[Placed],
    error: &BuildError,
) -> ConfigError {
    let zone = match error {
        BuildError::SameZone { zone, .. }
        | BuildError::Inside { zone, .. }
        | BuildError::OwnSelf { zone, .. }
        | BuildError::Groups { zone, .. }
        | BuildError::Labels { zone, .. } => Some(zone),
        BuildError::Apex { .. } | BuildError::Members { .. } | BuildError::Zone(_) => None,
    };
    // Of two members at one name, the later in the order of the ids.
    let member = zone.and_then(|zone| {
        placed
            .iter()
            .rev()
            .find(|placed| placed.listing.zone() == zone)
    });
    match member {
        Some(placed) => ConfigError::invalid(
            &meta_of(root, &placed.member),
            placed.key,
            error.to_string(),
        ),
        None => ConfigError::invalid(&meta_of(root, catalog), "name", error.to_string()),
    }
}

/// A member of the catalog zone `catalog` that its build gave a salt above 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaltedMember {
    catalog: ZoneId,
    member: Salted,
}

impl SaltedMember {
    pub(super) fn new(catalog: ZoneId, member: Salted) -> Self {
        Self { catalog, member }
    }

    /// The catalog zone that lists the member.
    pub fn catalog(&self) -> &ZoneId {
        &self.catalog
    }

    /// The member, its salt and the member whose label it meets.
    pub fn member(&self) -> &Salted {
        &self.member
    }

    /// Log the member at `warn`, once its generation is active. A label that a new member can move
    /// resets the member at each consumer, so the operator learns of it.
    pub fn log(&self) {
        tracing::warn!(
            catalog = %self.catalog,
            name = %self.member.zone(),
            salt = self.member.salt(),
            meets = %self.member.meets(),
            "a catalog zone gave a member a salt"
        );
    }
}

/// The rules of the names of a set, over the id and the name of each zone of an operator in the order
/// of the ids, as the set runs them later: no more than [`MAX_ZONES`] zones, and no two at one name.
/// So such a set is refused with the words of the set, before a build of a catalog zone meets the
/// same mistake as a member twice or a `coo` to itself.
pub(super) fn names_hold(zones: &[(&ZoneId, &Name<'static>)]) -> Result<(), ZoneError> {
    if zones.len() > MAX_ZONES {
        return Err(ZoneError::TooManyZones {
            zones: zones.len(),
            limit: MAX_ZONES,
        });
    }
    for (at, (id, apex)) in zones.iter().enumerate() {
        if let Some((twin, name)) = zones
            .get(at + 1..)
            .unwrap_or_default()
            .iter()
            .find(|(_, other)| other == apex)
        {
            return Err(ZoneError::TwoZones {
                id: (*id).clone(),
                twin: (*twin).clone(),
                name: (*name).clone(),
            });
        }
    }
    Ok(())
}

/// The listings of `placed`, as the build takes them.
pub(super) fn listings(placed: &[Placed]) -> Vec<Listing> {
    placed.iter().map(|placed| placed.listing.clone()).collect()
}

/// `zone.toml` of the zone `id` under `root`.
fn meta_of(root: &Path, id: &ZoneId) -> PathBuf {
    root.join(DIR).join(id.as_str()).join(META)
}
