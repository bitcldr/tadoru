//! `zones/<zone-id>/`: the names this server answers for itself.
//!
//! Two files per zone, and both are configuration. `zone.toml` says what the zone is called
//! and what kind it is. `records.zone` holds the records, as an RFC 1035 master file. Beside them,
//! a zone can hold more `*.zone` files, which an `$INCLUDE` line reads in place. A zone
//! edit is a revision with an audit row, a validation pass and a rollback, the same as any
//! other file.
//!
//! Shared. In a cluster every node answers the same names, because a zone is data rather than
//! a fact about one machine.
//!
//! The directory name is the zone's identity, and the zone's own name is a field inside it. So
//! `zones/home-arpa/` holds a zone called `home.arpa`, and the two are not the same string. The
//! reason is that an identity stays while the content changes, so a zone renamed from `home.arpa`
//! to `house.arpa` keeps its history and its rollbacks.
//!
//! The files of a zone are validated together, because none means anything alone. The records are
//! read against the apex that `zone.toml` names, so a file without its partner is a refused
//! revision rather than half a zone.
//!
//! This module is the files: the names, the pairing and the refusals. The `zone` crate is the
//! format and the lookup, and it opens nothing.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::{Component, Path};

use dns_proto::Name;
use dns_proto::{IpNet, RecordType};
use zone::{
    Aging, Files, NamePattern, Served, UpdatePolicy, UpdateRule, UpdateTypes, Zone, ZoneError,
    ZoneId, Zones,
};

use crate::error::{ConfigError, Rule};
use crate::raw;

pub(crate) use tadoru_core::zone_folder::DIR;

mod catalog_member;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod catalog_member_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod catalog_tests;
mod catalog_zone;
mod local_root;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod local_root_tests;
mod secondary_catalog;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod secondary_catalog_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod secondary_tests;
mod zonemd;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod zonemd_tests;

pub use catalog_member::{CatalogMember, SaltedMember};
pub use catalog_zone::{Catalogs, MAX_APEX, QUERY_FROM, Rows, no_row, serial_without_row};
pub(crate) use local_root::local_roots_in_set;
pub use local_root::{
    LocalRoot, LocalRootZone, MAX_SOURCES, RootSources, local_root_ids, local_root_in,
};
pub use secondary_catalog::{
    DEFAULT_MAX_MEMBERS, MAX_MEMBER_NAMES, MAX_MEMBERS, MAX_PROFILES, MemberSettings, Profile,
    SecondaryCatalog,
};
pub(crate) use secondary_catalog::{secondary_catalog_ids, secondary_catalogs_in_set};
pub use zonemd::ZonemdPolicy;
pub(crate) use zonemd::policy_of as zonemd_of;

/// What one zone is, inside its own directory.
pub const META: &str = "zone.toml";

/// The records of one zone, inside its own directory.
pub const RECORDS: &str = "records.zone";

/// The kind of a zone whose `zone.toml` names none, and the kind of a zone made by the command line.
///
/// A primary zone is one whose records are here. A stub zone is somewhere else, and this server
/// knows its name servers. Zone replication adds a
/// secondary, whose records come from another server. A file states its kind, because a file that
/// says what it is does not change meaning when another kind arrives.
pub const KIND: &str = "primary";

/// The word of a stub zone in `kind`.
pub const STUB: &str = "stub";

/// The word of a secondary zone in `kind`.
pub const SECONDARY: &str = "secondary";

/// The word of a catalog zone in `kind`: a zone that this server builds from the zones that name
/// it (RFC 9432).
pub const CATALOG: &str = "catalog";

/// The word of a local root in `kind`: a copy of the root zone for the walk of this server alone
/// (RFC 8806), the one zone at the name `.`.
pub const LOCAL_ROOT: &str = "local_root";

/// The word of a secondary catalog zone in `kind`: a secondary whose records are a catalog zone of
/// another server (RFC 9432), from which this server makes its members.
pub const SECONDARY_CATALOG: &str = "secondary_catalog";

/// The keys of `zone.toml` that a primary alone takes, which every other kind refuses.
const PRIMARY_KEYS: [&str; 5] = ["update", "default_ttl", "ns_ttl", "serial", "record_expiry"];

/// The bounds of the timers of a secondary in `zone.toml`, keys that a secondary alone takes, which
/// every other kind refuses. `zonemd` is the one other key of that kind.
const SECONDARY_KEYS: [&str; 4] = ["min_refresh", "max_refresh", "min_retry", "max_retry"];

/// What `zone.toml` says a zone is, checked.
///
/// Only [`validate_meta`] makes one, so every value holds what the checks let through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneMeta {
    apex: Name<'static>,
    kind: ZoneKind,
    enabled: bool,
    member: Option<CatalogMember>,
}

impl ZoneMeta {
    /// The name the zone answers for.
    pub fn apex(&self) -> &Name<'static> {
        &self.apex
    }

    pub fn kind(&self) -> &ZoneKind {
        &self.kind
    }

    /// `false` for a zone that is checked and not served.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// The member keys of the zone, where it names a catalog zone of this server.
    pub fn member(&self) -> Option<&CatalogMember> {
        self.member.as_ref()
    }

    /// Whether the zone keeps its records in `records.zone`: a primary and a static stub do, and a
    /// stub that learns its servers, a secondary, a catalog zone, a local root and a secondary
    /// catalog zone do not.
    pub fn has_records(&self) -> bool {
        !matches!(
            self.kind,
            ZoneKind::Stub(Stub {
                source: StubSource::Learned(_),
                ..
            }) | ZoneKind::Secondary(_)
                | ZoneKind::Catalog
                | ZoneKind::LocalRoot(_)
                | ZoneKind::SecondaryCatalog(_)
        )
    }
}

/// What kind of zone it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneKind {
    /// The records are here, in `records.zone`.
    Primary,
    /// The zone is somewhere else, and this server knows its name servers.
    Stub(Stub),
    /// The records are copied from the primaries of the zone by zone transfer.
    Secondary(Secondary),
    /// A catalog zone: this server builds the records from the zones that name it.
    Catalog,
    /// A copy of the root zone for the walk of this server, which answers no client and has no
    /// place in the set of zones.
    LocalRoot(LocalRoot),
    /// A secondary whose records are a catalog zone of another server, from which this server
    /// makes its members.
    SecondaryCatalog(Box<SecondaryCatalog>),
}

/// What a secondary zone says about where it copies its records from, and the bounds of its
/// timers and the value of `zonemd` that its `zone.toml` writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secondary {
    primaries: Primaries,
    bounds: WrittenBounds,
    zonemd: Option<ZonemdPolicy>,
    notifiers: zone::Notifiers,
}

impl Secondary {
    /// The servers that the zone copies its records from, in the order of the file.
    pub fn primaries(&self) -> &Primaries {
        &self.primaries
    }

    /// The `zonemd` that `zone.toml` writes, or `None` where the zone takes the one of `[zones]`.
    pub fn written_zonemd(&self) -> Option<ZonemdPolicy> {
        self.zonemd
    }

    /// Who can notify the zone: its primaries, and the `notify_from` that `zone.toml` writes, or
    /// `None` where the zone takes the one of `[zones]`, which the query path reads.
    pub fn notifiers(&self) -> &zone::Notifiers {
        &self.notifiers
    }
}

/// The four bounds of the timers of a secondary that its `zone.toml` writes, `min_refresh`,
/// `max_refresh`, `min_retry` and `max_retry`, each `None` where the file writes none, and each
/// within its range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WrittenBounds([Option<u32>; 4]);

/// What a stub zone says about the route to its servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stub {
    source: StubSource,
    dnssec: tadoru_core::Dnssec,
    rebind_protection: bool,
}

impl Stub {
    pub fn source(&self) -> &StubSource {
        &self.source
    }

    /// Whether the answers under the stub are validated, as in `[[forward]]`.
    pub fn dnssec(&self) -> &tadoru_core::Dnssec {
        &self.dnssec
    }

    /// Whether an answer under the stub that points at a private address is refused, as in
    /// `[[forward]]`.
    pub fn rebind_protection(&self) -> bool {
        self.rebind_protection
    }
}

/// Where a stub zone takes its name servers from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StubSource {
    /// Learned from these primaries of the zone, with no `records.zone`.
    Learned(Primaries),
    /// Written by the operator in `records.zone`: the NS set of the apex and the addresses.
    Static,
}

/// The primaries of a stub zone or a secondary zone, one at least, and
/// [`crate::server::Server::MAX_DESTINATIONS`] at most, or the sources that a local root lists,
/// [`MAX_SOURCES`] at most, in the order the file writes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Primaries {
    first: std::net::SocketAddr,
    rest: Vec<std::net::SocketAddr>,
}

impl Primaries {
    /// Each primary, in the order of the file.
    pub fn iter(&self) -> impl Iterator<Item = &std::net::SocketAddr> {
        std::iter::once(&self.first).chain(&self.rest)
    }
}

/// Which file of a zone a path is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// `zone.toml`.
    Meta,
    /// `records.zone`, the master file the reader starts from.
    Records,
    /// Another master file, by its name in the zone's directory, which an `$INCLUDE` line reads.
    Included(String),
}

impl Part {
    /// How large the file of this part may be. A master file holds
    /// [`crate::MAX_ZONE_FILE_BYTES`], because a zone from another server arrives as one file, and
    /// `zone.toml` is a configuration file like any other.
    pub fn max_bytes(&self) -> u64 {
        match self {
            Self::Meta => crate::MAX_FILE_BYTES,
            Self::Records | Self::Included(_) => crate::MAX_ZONE_FILE_BYTES,
        }
    }
}

/// Where a path inside the config root sits, as far as zones are concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Placement {
    /// Not under `zones/`, so not this module's business.
    Elsewhere,
    /// One file of one zone.
    Part(ZoneId, Part),
}

/// Which zone a path inside the config root belongs to, if any.
///
/// Three answers rather than two. A path outside `zones/` is somebody else's, and a path inside
/// it that is not a file of a zone is a **refusal**: a file there that nothing reads looks
/// like a zone the server answers for, and it does not. The top level of the config root is
/// laxer on purpose, because a note beside `server.toml` costs nobody an answer.
///
/// The id is checked here, so a directory called `Home_Arpa` is refused rather than quietly
/// unserved. The id also decides a path, and a zone called `../../etc` would decide where a
/// file is read.
pub fn placement_of(relative: &Path) -> Result<Placement, ConfigError> {
    let mut parts = relative.components();
    match parts.next() {
        Some(Component::Normal(first)) if first == DIR => {}
        Some(Component::Normal(first)) if spelled_like_dir(first) => {
            return Err(another_spelling(relative));
        }
        _ => return Ok(Placement::Elsewhere),
    }

    let refuse = |problem: &str| {
        ConfigError::invalid(
            &Path::new(DIR).join(relative.strip_prefix(DIR).unwrap_or(relative)),
            "zones",
            String::from(problem),
        )
    };

    let Some(Component::Normal(directory)) = parts.next() else {
        return Err(refuse(
            "sits directly in the zones directory, and a zone is a directory holding \
             zone.toml and records.zone",
        ));
    };
    let Some(directory) = directory.to_str() else {
        return Err(refuse("has a name that is not text"));
    };
    let id = ZoneId::new(directory)
        .map_err(|problem| refuse(&format!("is not a zone id, because {problem}")))?;

    let Some(Component::Normal(file)) = parts.next() else {
        return Err(refuse(
            "names a zone directory and no file in it, and a zone is zone.toml \
             with records.zone",
        ));
    };
    if parts.next().is_some() {
        return Err(refuse(
            "is below a zone directory, and a zone holds zone.toml and *.zone files \
             and no directory",
        ));
    }
    part_of(&Path::new(DIR).join(directory), file).map(|part| Placement::Part(id, part))
}

/// Whether a directory can sit at this path inside the config root.
///
/// For the walk that builds a file set, which meets a directory before it meets the files in it.
/// `zones/` holds zone directories, a zone directory holds files, and nothing else is a
/// directory. A file set cannot answer this: an empty directory carries no file, so it was
/// invisible to the rule that refuses a stray name, and `zones/home-arpa/junk/` committed as a
/// revision that the next start then refused to read. Review found it.
pub fn directory_allowed(relative: &Path) -> Result<(), ConfigError> {
    let mut parts = relative.components();
    match parts.next() {
        Some(Component::Normal(first)) if first == DIR => {}
        Some(Component::Normal(first)) if spelled_like_dir(first) => {
            return Err(another_spelling(relative));
        }
        _ => return Ok(()),
    }
    // `zones/` itself.
    let Some(Component::Normal(directory)) = parts.next() else {
        return Ok(());
    };
    let refuse = |problem: String| ConfigError::invalid(relative, "zones", problem);
    let Some(name) = directory.to_str() else {
        return Err(refuse(String::from("has a name that is not text")));
    };
    ZoneId::new(name).map_err(|problem| refuse(format!("is not a zone id, because {problem}")))?;
    if parts.next().is_some() {
        return Err(refuse(format!(
            "is a directory inside a zone, and a zone holds {META} and *.zone files and \
             no directory"
        )));
    }
    Ok(())
}

/// Whether a name is the zones directory spelled another way.
///
/// `Zones` is not `zones`, and on a case-insensitive filesystem the two are one directory. So the
/// write path called `Zones/home-arpa/zone.toml` an ordinary file, wrote it, and the filesystem
/// put it in the real zone. Review found it. Every path that names it must refuse it, so a
/// generation cannot hold two names for one file.
fn spelled_like_dir(first: &std::ffi::OsStr) -> bool {
    first != std::ffi::OsStr::new(DIR)
        && first
            .to_str()
            .is_some_and(|name| name.eq_ignore_ascii_case(DIR))
}

/// What every path says about the zones directory spelled another way.
fn another_spelling(relative: &Path) -> ConfigError {
    ConfigError::invalid(
        relative,
        "zones",
        format!(
            "is the {DIR} directory spelled another way, and one filesystem holds both \
             spellings as one directory. Write it as {DIR}"
        ),
    )
}

/// Whether `relative`, a path inside the config root, is a master file of a zone.
pub fn is_zone_file(relative: &Path) -> bool {
    matches!(
        placement_of(relative),
        Ok(Placement::Part(_, Part::Records | Part::Included(_)))
    )
}

/// Which file of a zone one name inside a zone directory is.
///
/// [`placement_of`] answers that for a path inside the config root, and this answers it for one entry
/// of a directory. Both go through here, so the set and the directory accept the same names
/// and refuse another with the same words. Review found the two paths disagreeing. A master file
/// beside `records.zone` is any name an `$INCLUDE` line can give ([`Files::is_file_name`]), so a
/// file the zone holds is a file an include can read.
fn part_of(path: &Path, name: &std::ffi::OsStr) -> Result<Part, ConfigError> {
    match name.to_str() {
        Some(META) => Ok(Part::Meta),
        Some(RECORDS) => Ok(Part::Records),
        Some(name) if Files::is_file_name(name) => Ok(Part::Included(name.to_owned())),
        _ => Err(ConfigError::invalid(
            &path.join(name),
            "zones",
            format!(
                "is not a file of a zone, and a zone holds {META}, {RECORDS} and the *.zone \
                 files that $INCLUDE lines read"
            ),
        )),
    }
}

/// The files of one zone, as a file set holds them.
///
/// The two halves are each an `Option` because a set is read one file at a time, and the missing
/// half is the refusal this type exists to make possible. The text is borrowed from a file set
/// where one holds it, so a check of a generation does not copy every zone of it, and owned where
/// a start reads it from disk.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Parts<'a> {
    pub meta: Option<Cow<'a, str>>,
    pub records: Option<Cow<'a, str>>,
    /// The other master files, by name, which `$INCLUDE` lines read.
    pub included: BTreeMap<String, Cow<'a, str>>,
}

/// Put one file's text where its zone will read it.
///
/// Call it for every file of a set. A file outside `zones/` is left alone, and a file inside it
/// that is not a file of a zone is refused (see [`placement_of`]).
pub fn collect<'a>(
    relative: &Path,
    text: &'a str,
    into: &mut BTreeMap<ZoneId, Parts<'a>>,
) -> Result<(), ConfigError> {
    put(&placement_of(relative)?, text, into);
    Ok(())
}

/// Put one file's text where its zone will read it, for a caller that already classified it.
///
/// The write path classifies every path before it reads the bytes, because a path under
/// `zones/` that is not a file of a zone is refused whatever is in it.
pub fn put<'a>(placement: &Placement, text: &'a str, into: &mut BTreeMap<ZoneId, Parts<'a>>) {
    let Placement::Part(id, part) = placement else {
        return;
    };
    let parts = into.entry(id.clone()).or_default();
    match part {
        Part::Meta => parts.meta = Some(Cow::Borrowed(text)),
        Part::Records => parts.records = Some(Cow::Borrowed(text)),
        Part::Included(name) => {
            parts.included.insert(name.clone(), Cow::Borrowed(text));
        }
    }
}

/// Turn the collected files into the zones of one revision.
///
/// `root` is only what a refusal names. The order is the order of the ids, so two revisions of
/// one file set produce the same zones and a refusal about the set names the same zone twice
/// running.
///
/// `served` is `local_zones` from `server.toml`. A set with no zone in it still goes through
/// here, because the zones this server answers itself are added on this path and a revision
/// without an operator's zone still holds them.
///
/// Every rule of a set runs on the files here, those of the records included
/// ([`assemble_unchecked`], then [`zone::UncheckedZones::check`]). A check of files that a
/// journal never changes takes this: `check_set` and `load`. `catalogs` gives each catalog zone
/// of the set the timers and the serial of its build.
pub fn assemble(
    root: &Path,
    parts: BTreeMap<ZoneId, Parts<'_>>,
    served: Served,
    catalogs: &Catalogs<'_>,
) -> Result<Zones, ConfigError> {
    assemble_unchecked(root, parts, served, catalogs)?
        .check()
        .map_err(|error| refused(root, &error))
}

/// Run the rules of the records on `zones`, with a refusal that names `root` as [`assemble`] does.
pub(crate) fn check(root: &Path, zones: zone::UncheckedZones) -> Result<Zones, ConfigError> {
    zones.check().map_err(|error| refused(root, &error))
}

/// The zones of one revision at their files, after the budget and the rules of their names alone
/// ([`Zones::unchecked`]).
///
/// The budget is spent on the files as each zone compiles, so a set past it stops at the zone that
/// passes it, rather than with every zone in memory. The rules of the records, such as an MX at a
/// name that is an alias, wait for the set as a generation or the start serves it, with the
/// journals replayed. The files alone can break
/// such a rule where a journal mends it.
///
/// A local root is read and checked here, and refused where the set holds a second one. It counts
/// toward [`zone::MAX_ZONES`], and has no place in the set.
///
/// A catalog zone is built here, at the level of the set, with the timers and the serial that
/// `catalogs` gives, as no file of it holds its records. Its members are the zones of the set that
/// name it, so it is built after every other zone is read, and the checks across the zones of the
/// member keys run first ([`catalog_member::members_of`]). The budget counts it then, and the set
/// keeps the order of the ids. [`assemble_salted`] gives also each member that a build gives a
/// salt.
pub fn assemble_unchecked(
    root: &Path,
    parts: BTreeMap<ZoneId, Parts<'_>>,
    served: Served,
    catalogs: &Catalogs<'_>,
) -> Result<zone::UncheckedZones, ConfigError> {
    assemble_salted(root, parts, served, catalogs).map(|(zones, _)| zones)
}

/// [`assemble_unchecked`], with each member of a catalog zone that its build gave a salt, in the
/// order of the ids of the catalog zones. Nothing is logged here: the save of a change logs them
/// once its generation is active ([`SaltedMember::log`]).
pub fn assemble_salted(
    root: &Path,
    parts: BTreeMap<ZoneId, Parts<'_>>,
    served: Served,
    catalogs: &Catalogs<'_>,
) -> Result<(zone::UncheckedZones, Vec<SaltedMember>), ConfigError> {
    let ids: std::collections::BTreeSet<ZoneId> = parts.keys().cloned().collect();
    // Each zone in the order of the ids, and a catalog zone as `None` until it is built.
    let mut slots: Vec<Option<Zone>> = Vec::with_capacity(parts.len());
    let mut unbuilt = Vec::new();
    let mut named = Vec::new();
    let mut budget = zone::Budget::default();
    // The local root of the set, which counts toward the zones of an operator and has no place in
    // the set.
    let mut local_root: Option<ZoneId> = None;
    for (id, parts) in parts {
        // A stub zone holds no records here, and [`stubs_in`] reads it, once, so its warnings are
        // logged once. Review found each stub read twice.
        if is_a_stub(root, &id, &parts)? {
            continue;
        }
        match read_entry(root, &id, &parts, false, Logging::Warn, Key::Written)? {
            Entry::Zone(read, member) => {
                let zone = read.0;
                budget.add(&zone).map_err(|error| refused(root, &error))?;
                if let Some(member) = member {
                    let apex = zone.apex().clone();
                    named.push(catalog_member::Named { id, apex, member });
                }
                slots.push(Some(zone));
            }
            Entry::Catalog(catalog) => {
                unbuilt.push((slots.len(), catalog));
                slots.push(None);
            }
            Entry::LocalRoot(id) => {
                if let Some(first) = &local_root {
                    return Err(local_root::second_local_root(root, first, &id));
                }
                local_root = Some(id);
            }
            Entry::Stub(..) => {}
        }
    }
    // The rules of the names of the set first, so two zones at one name, or too many zones, are
    // refused in the words of the set and not in those of a build that the same mistake breaks.
    let mut held: Vec<(&ZoneId, &Name<'static>)> = slots
        .iter()
        .flatten()
        .map(|zone| (zone.id(), zone.apex()))
        .collect();
    for (at, catalog) in &unbuilt {
        held.insert((*at).min(held.len()), (&catalog.id, &catalog.apex));
    }
    // Last, as no other zone of an operator is at the root, so it is never one of two at one name.
    let root_name = Name::root();
    if let Some(id) = &local_root {
        held.push((id, &root_name));
    }
    catalog_member::names_hold(&held).map_err(|error| refused(root, &error))?;
    let names = unbuilt
        .iter()
        .map(|(_, catalog)| (catalog.id.clone(), catalog.apex.clone()))
        .collect();
    let members = catalog_member::members_of(root, &ids, &names, named)?;
    let mut salts = Vec::new();
    for (at, catalog) in unbuilt {
        let id = catalog.id.clone();
        let (zone, salted) = catalog.build(catalogs, members.of(&id), root)?;
        salts.extend(
            salted
                .into_iter()
                .map(|member| SaltedMember::new(id.clone(), member)),
        );
        budget.add(&zone).map_err(|error| refused(root, &error))?;
        if let Some(slot) = slots.get_mut(at) {
            *slot = Some(zone);
        }
    }
    let zones = Zones::unchecked(slots.into_iter().flatten().collect(), served)
        .map_err(|error| refused(root, &error))?;
    Ok((zones, salts))
}

/// One zone of a file set, compiled alone, or `None` where the set holds no file of it.
///
/// For the update path, which builds each zone that an update holds from the files that the record
/// of the running revision gives it (`command::journal::updates`). Alone, because the checks across zones
/// ran when the generation was made. `root` is only what a refusal names. A file of the zone that
/// is not text is refused, as the write path refuses it.
pub fn zone_of(
    root: &Path,
    files: &crate::file_set::FileSet,
    id: &ZoneId,
) -> Result<Option<Zone>, ConfigError> {
    let parts = parts_in_set(root, files, id)?;
    if parts == Parts::default() {
        return Ok(None);
    }
    one(root, id, &parts).map(Some)
}

/// The catalog zone `id` of a file set, built with `catalogs` and with no member, or `None` where
/// the set holds no catalog zone at `id`. For the held zones of an update, whose set holds the
/// files of that zone alone, so it reads none of the zones that name it. `root` is only what a
/// refusal names.
pub(crate) fn catalog_in_set(
    root: &Path,
    files: &crate::file_set::FileSet,
    id: &ZoneId,
    catalogs: &Catalogs<'_>,
) -> Result<Option<Zone>, ConfigError> {
    let parts = parts_in_set(root, files, id)?;
    if !parts.meta.as_deref().is_some_and(says_catalog) {
        return Ok(None);
    }
    match read_entry(root, id, &parts, false, Logging::Quiet, Key::Written)? {
        Entry::Catalog(unbuilt) => unbuilt
            .build(catalogs, &[], root)
            .map(|(zone, _)| Some(zone)),
        Entry::Zone(..) | Entry::Stub(..) | Entry::LocalRoot(_) => Ok(None),
    }
}

/// The files of zone `id` in a file set, or no files where the set holds none of it.
///
/// `root` is only what a refusal names. A file of the zone that is not text is refused, as the
/// write path refuses it.
pub fn parts_in_set<'a>(
    root: &Path,
    files: &'a crate::file_set::FileSet,
    id: &ZoneId,
) -> Result<Parts<'a>, ConfigError> {
    let mut parts: BTreeMap<ZoneId, Parts<'a>> = BTreeMap::new();
    for (path, (contents, _)) in files {
        let placement = placement_of(path)?;
        if !matches!(&placement, Placement::Part(owner, _) if owner == id) {
            continue;
        }
        let text = std::str::from_utf8(contents).map_err(|_| {
            ConfigError::invalid(
                &root.join(path),
                "content",
                "is not text, so it cannot be a configuration file",
            )
        })?;
        put(&placement, text, &mut parts);
    }
    Ok(parts.remove(id).unwrap_or_default())
}

/// The files of zone `id` in a config root, read from its directory alone, or no files where the
/// root holds no directory for it.
///
/// For a command that compares one zone of the config root with a generation. A file of another
/// zone, or outside `zones/`, does not stop it. The directory is read as the start reads it: no
/// link, no file that is not a zone's, and the bound of each part. `zones/` itself is no link
/// either, as [`read`] holds it, or the comparison reads a tree that the projection then refuses to
/// write into. Review found that. Both directories are found among the entries of their parent by
/// their exact names, as [`read`] finds `zones/`, so `Zones/` or `Home-Arpa/` on a filesystem that
/// folds case is refused here as the start refuses it. Review found that too.
pub fn parts_in_root(root: &Path, id: &ZoneId) -> Result<Parts<'static>, ConfigError> {
    // Each directory opens relative to the one before it with no link followed, so a directory
    // swapped for a link between a look and the reads leads nowhere outside the root. The reads by
    // path that came before followed one, and the comparison then missed an edit that the import
    // wrote over. The plan pass of the walk through held directories found it.
    let top = match crate::walk::Directory::root(root) {
        Ok(top) => top,
        Err(crate::walk::Refused::Missing(_)) => return Ok(Parts::default()),
        Err(refused) => return Err(refused.into_config("zones")),
    };
    let Some(zones) = step(&top, DIR)? else {
        return Ok(Parts::default());
    };
    let Some(directory) = step(&zones, id.as_str())? else {
        return Ok(Parts::default());
    };
    let parts = parts_in(&directory, &mut 0)?;
    held_still(&directory, &zones, id.as_str())?;
    held_still(&zones, &top, DIR)?;
    Ok(parts)
}

/// The directory `name` in `parent`, found among its entries by its exact name and opened relative
/// to it, or `None` where it is not there. A link or anything that is not a directory is refused.
fn step(
    parent: &crate::walk::Directory,
    name: &str,
) -> Result<Option<crate::walk::Directory>, ConfigError> {
    if !spelled_exactly(parent, name)? {
        return Ok(None);
    }
    let each = parent.path().join(name);
    match parent.kind(std::ffi::OsStr::new(name)) {
        Ok(crate::walk::Kind::Directory) => {}
        Ok(crate::walk::Kind::Link) => {
            return Err(crate::walk::Refused::Link(each).into_config("zones"));
        }
        Ok(_) => {
            let problem = match name {
                DIR => format!("is not a directory, and it is where a zone holding {META} sits"),
                _ => format!(
                    "is not a directory, and a zone is a directory holding {META} and {RECORDS}"
                ),
            };
            return Err(ConfigError::invalid(&each, "zones", problem));
        }
        Err(crate::walk::Refused::Missing(_)) => return Ok(None),
        Err(refused) => return Err(refused.into_config("zones")),
    }
    parent
        .open(std::ffi::OsStr::new(name))
        .map(Some)
        .map_err(|refused| refused.into_config("zones"))
}

/// That `name` in `parent` still names `held`, once the files under it were read.
fn held_still(
    held: &crate::walk::Directory,
    parent: &crate::walk::Directory,
    name: &str,
) -> Result<(), ConfigError> {
    held.still_named(parent, std::ffi::OsStr::new(name))
        .map_err(|refused| refused.into_config("zones"))
}

/// Whether `parent` holds an entry called `name`, letter for letter. An entry that is `name` in
/// another case is refused: the start refuses it, as `zones` spelled another way or as a name
/// that is not a zone id. No entry at all, or no `parent`, is `false`.
fn spelled_exactly(parent: &crate::walk::Directory, name: &str) -> Result<bool, ConfigError> {
    let names = match parent.names() {
        Err(crate::walk::Refused::Missing(_)) => return Ok(false),
        Err(refused) => return Err(refused.into_config("zones")),
        Ok(names) => names,
    };
    for found in names {
        let found = found.map_err(|refused| refused.into_config("zones"))?;
        if found == std::ffi::OsStr::new(name) {
            return Ok(true);
        }
        if found
            .to_str()
            .is_some_and(|text| text.eq_ignore_ascii_case(name))
        {
            return Err(match name {
                DIR => another_spelling(Path::new(&found)),
                _ => ConfigError::invalid(
                    &parent.path().join(&found),
                    "zones",
                    format!("is the zone directory {name} spelled another way. Write it as {name}"),
                ),
            });
        }
    }
    Ok(false)
}

/// One zone, from the text of its files.
pub(crate) fn one(root: &Path, id: &ZoneId, parts: &Parts<'_>) -> Result<Zone, ConfigError> {
    one_read(root, id, parts, false, Logging::Warn, Key::Written).map(|(zone, _)| zone)
}

/// [`one`], with the key `record_expiry` on whatever `zone.toml` writes, and no warning in the log:
/// for the check of a revision that turns the key off, which judges each `;expires=` mark of the
/// files as the zone read it with the key. Files whose marks do not read with
/// the key are refused.
pub(crate) fn one_with_expiry(
    root: &Path,
    id: &ZoneId,
    parts: &Parts<'_>,
) -> Result<Zone, ConfigError> {
    one_read(root, id, parts, false, Logging::Quiet, Key::On).map(|(zone, _)| zone)
}

/// [`one`], with no warning in the log: for a comparison with the zone of the running generation,
/// whose reading logged its warnings when it ran. Review found an edit that logged each old warning
/// again.
pub(crate) fn one_quietly(
    root: &Path,
    id: &ZoneId,
    parts: &Parts<'_>,
) -> Result<Zone, ConfigError> {
    one_read(root, id, parts, false, Logging::Quiet, Key::Written).map(|(zone, _)| zone)
}

/// Whether `parts` read as a stub zone, with every check of a stub, and no warning in the log: for a
/// look at what kind the files of a generation hold, whose reading for the server logged its
/// warnings. Files that do not read say no.
pub(crate) fn reads_as_stub(root: &Path, id: &ZoneId, parts: &Parts<'_>) -> bool {
    // The kind of `zone.toml` first, so a primary is not read with its records for this.
    let stub = parts
        .meta
        .as_deref()
        .and_then(|meta| toml::from_str::<raw::Zone>(meta).ok())
        .is_some_and(|raw| raw.kind.as_deref() == Some("stub"));
    stub && matches!(
        read_entry(root, id, parts, false, Logging::Quiet, Key::Written),
        Ok(Entry::Stub(..))
    )
}

/// Whether `parts` read as a catalog zone, with every check of its `zone.toml`, and no warning in
/// the log: for a look at what kind the files of a generation hold. Files that do not read say no.
pub(crate) fn reads_as_catalog(root: &Path, id: &ZoneId, parts: &Parts<'_>) -> bool {
    parts
        .meta
        .as_deref()
        .is_some_and(|meta| says_kind(meta, CATALOG))
        && matches!(
            read_entry(root, id, parts, false, Logging::Quiet, Key::Written),
            Ok(Entry::Catalog(_))
        )
}

/// Whether a read of a zone logs its warnings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Logging {
    /// The read is for the server, so the operator learns what the zone does not do.
    Warn,
    /// The read compares, and another read logged the warnings already.
    Quiet,
}

/// Which key `record_expiry` a read of a zone takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    /// The key that `zone.toml` writes, off where it writes none.
    Written,
    /// The key on, so each `;expires=` mark of the files reads as an expiry time.
    On,
}

/// [`one`], with the [`zone::Document`] of its `records.zone` beside it, for the checkpoint of a
/// zone, which writes a change back into that text.
pub(crate) fn document_of(
    root: &Path,
    id: &ZoneId,
    parts: &Parts<'_>,
) -> Result<(Zone, zone::Document), ConfigError> {
    let (zone, document) = one_read(root, id, parts, true, Logging::Warn, Key::Written)?;
    let records_path = root.join(DIR).join(id.as_str()).join(RECORDS);
    let document = document.ok_or_else(|| {
        ConfigError::invalid(&records_path, "zones", "gave no document of its text")
    })?;
    Ok((zone, document))
}

/// [`document_of`], with no warning in the log: for a text that the serve gate of a generation
/// moves, whose reading by the generation logged its warnings already.
pub(crate) fn document_quietly(
    root: &Path,
    id: &ZoneId,
    parts: &Parts<'_>,
) -> Result<(Zone, zone::Document), ConfigError> {
    let (zone, document) = one_read(root, id, parts, true, Logging::Quiet, Key::Written)?;
    let records_path = root.join(DIR).join(id.as_str()).join(RECORDS);
    let document = document.ok_or_else(|| {
        ConfigError::invalid(&records_path, "zones", "gave no document of its text")
    })?;
    Ok((zone, document))
}

/// [`one`], and the document of `records.zone` where `document` asks for it. A stub zone, a
/// catalog zone and a local root are refused, because no file of this server holds records of
/// theirs for a command to read.
fn one_read(
    root: &Path,
    id: &ZoneId,
    parts: &Parts<'_>,
    document: bool,
    logging: Logging,
    key: Key,
) -> Result<(Zone, Option<zone::Document>), ConfigError> {
    let meta = root.join(DIR).join(id.as_str()).join(META);
    match read_entry(root, id, parts, document, logging, key)? {
        Entry::Zone(read, _) => Ok(*read),
        Entry::Stub(..) => Err(stub_refusal(&meta)),
        Entry::Catalog(_) => Err(catalog_refusal(&meta)),
        Entry::LocalRoot(_) => Err(local_root_refusal(&meta)),
    }
}

/// One entry of the zones directory, read and checked: a zone with its records, a stub zone with
/// the rule of its route, a catalog zone whose records the set builds, or the local root by its
/// id, which has no place in the set.
enum Entry {
    Zone(Box<(Zone, Option<zone::Document>)>, Option<CatalogMember>),
    Stub(zone::StubZone, tadoru_core::StubRule),
    Catalog(Box<catalog_zone::Unbuilt>),
    LocalRoot(ZoneId),
}

/// Read one entry of the zones directory from the text of its files, with every check of its kind.
fn read_entry(
    root: &Path,
    id: &ZoneId,
    parts: &Parts<'_>,
    document: bool,
    logging: Logging,
    key: Key,
) -> Result<Entry, ConfigError> {
    let directory = root.join(DIR).join(id.as_str());
    let meta_path = directory.join(META);
    let records_path = directory.join(RECORDS);

    // A missing half is a refusal rather than a default. Records with no apex cannot be read at
    // all, and a `zone.toml` with no records is a zone that answers NXDOMAIN for every name of
    // itself, which is worse than not serving the zone.
    let Some(meta) = parts.meta.as_deref() else {
        return Err(ConfigError::invalid(
            &meta_path,
            "zones",
            format!("is missing, and a zone is {META} with {RECORDS}"),
        ));
    };
    let raw: raw::Zone =
        toml::from_str(meta).map_err(|error| ConfigError::unparsable(&meta_path, &error, meta))?;
    let checked = validate_meta(&raw, &meta_path)?;
    let policy = policy_of(&raw, &meta_path, checked.apex())?;
    let overrides = overrides_of(&raw, &checked, &meta_path)?;
    // The kind decides the pair. A stub that learns its servers holds no records, because the
    // server reads only one of the two.
    let records = match (checked.has_records(), parts.records.as_deref()) {
        (true, Some(records)) => Some(records),
        (true, None) => {
            let because = match checked.kind() {
                ZoneKind::Stub(_) => format!(
                    "is missing, and a stub with no primaries keeps the NS set of its apex and \
                     the addresses of its servers in {RECORDS}. Write {RECORDS}, or write \
                     primaries in {META} to learn them"
                ),
                ZoneKind::Primary
                | ZoneKind::Secondary(_)
                | ZoneKind::Catalog
                | ZoneKind::LocalRoot(_)
                | ZoneKind::SecondaryCatalog(_) => {
                    format!("is missing, and a zone is {META} with {RECORDS}")
                }
            };
            return Err(ConfigError::invalid(&records_path, "zones", because));
        }
        (false, Some(_)) if matches!(checked.kind(), ZoneKind::Catalog) => {
            return Err(ConfigError::invalid(
                &records_path,
                "zones",
                format!(
                    "is here beside kind = {CATALOG:?} in {META}, and the server builds the \
                     records of a catalog zone from the zones that name it, so it holds no \
                     {RECORDS}. Delete {RECORDS}, or set kind = {KIND:?} to serve the records of \
                     this file"
                ),
            ));
        }
        (false, Some(_)) if matches!(checked.kind(), ZoneKind::LocalRoot(_)) => {
            return Err(ConfigError::invalid(
                &records_path,
                "zones",
                format!(
                    "is here beside kind = {LOCAL_ROOT:?} in {META}, and a local root copies the \
                     root zone from its sources and holds no {RECORDS}. Delete {RECORDS}"
                ),
            ));
        }
        (false, Some(_)) if checked.kind().copies() => {
            let word = copy_word(checked.kind());
            return Err(ConfigError::invalid(
                &records_path,
                "zones",
                format!(
                    "is here beside kind = {word:?} in {META}, and a secondary zone copies its \
                     records from its primaries and holds no {RECORDS}. Delete {RECORDS}, or set \
                     kind = {KIND:?} to serve the records of this file"
                ),
            ));
        }
        (false, Some(_)) => {
            return Err(ConfigError::invalid(
                &records_path,
                "zones",
                format!(
                    "is here beside primaries in {META}, and a stub that learns its servers \
                     from primaries holds no {RECORDS}. Delete {RECORDS}, or delete primaries \
                     to keep the servers in {RECORDS}"
                ),
            ));
        }
        (false, None) => None,
    };
    if let ZoneKind::Catalog = checked.kind() {
        if let Some(name) = parts.included.keys().next() {
            return Err(ConfigError::invalid(
                &directory.join(name),
                "zones",
                format!(
                    "is a master file, and the server builds the records of a catalog zone from \
                     the zones that name it, so it holds none. Delete it, or set kind = {KIND:?} \
                     to serve the records of its files"
                ),
            ));
        }
        return Ok(Entry::Catalog(Box::new(catalog_zone::Unbuilt {
            id: id.clone(),
            apex: checked.apex().clone(),
            enabled: checked.enabled(),
            overrides,
        })));
    }
    if let ZoneKind::LocalRoot(_) = checked.kind() {
        if let Some(name) = parts.included.keys().next() {
            return Err(ConfigError::invalid(
                &directory.join(name),
                "zones",
                "is a master file, and a local root copies the root zone from its sources and \
                 holds none. Delete it",
            ));
        }
        return Ok(Entry::LocalRoot(id.clone()));
    }
    if checked.kind().copies()
        && let Some(name) = parts.included.keys().next()
    {
        return Err(ConfigError::invalid(
            &directory.join(name),
            "zones",
            format!(
                "is a master file, and a secondary zone copies its records from its primaries \
                 and holds none. Delete it, or set kind = {KIND:?} to serve the records of its \
                 files"
            ),
        ));
    }
    if !checked.has_records()
        && let Some(name) = parts.included.keys().next()
    {
        return Err(ConfigError::invalid(
            &directory.join(name),
            "zones",
            format!(
                "is a master file, and a stub that learns its servers from primaries holds \
                 none. Delete it, or delete primaries to keep the servers in {RECORDS}"
            ),
        ));
    }
    // A static stub holds its servers in `records.zone` alone, so a master file beside it is a
    // mistake, as for a learned stub.
    if let ZoneKind::Stub(_) = checked.kind()
        && let Some(name) = parts.included.keys().next()
    {
        return Err(ConfigError::invalid(
            &directory.join(name),
            "zones",
            format!(
                "is a master file, and a static stub holds the NS set of its apex and the \
                 addresses of its servers in {RECORDS} alone. Write its records in {RECORDS}, \
                 and delete it"
            ),
        ));
    }
    // The records of a static stub are read and checked first, so a mistake in them shows before
    // the refusal of a kind that this build reads and does not serve.
    if let ZoneKind::Stub(stub) = checked.kind() {
        let source = match (stub.source(), records) {
            (StubSource::Static, Some(records)) => {
                let read = zone::StubServers::read(checked.apex(), records)
                    .map_err(|error| stub_refused(&records_path, &error))?;
                for warning in read.warnings().iter().filter(|_| logging == Logging::Warn) {
                    tracing::warn!(path = %records_path.display(), "{warning}");
                }
                zone::StubSource::Static(read)
            }
            // The refresh task of the binary learns its servers from the primaries, and keeps them
            // in `stub.zone` of the state root.
            (StubSource::Learned(primaries), _) => zone::StubSource::Learned {
                primaries: primaries.iter().copied().collect(),
            },
            (StubSource::Static, None) => {
                return Err(ConfigError::invalid(
                    &records_path,
                    "zones",
                    "is not read for a static stub, which the check above refuses",
                ));
            }
        };
        let apex = checked.apex().clone();
        let zone = zone::StubZone::new(id.clone(), apex.clone(), checked.enabled(), source)
            .map_err(|error| ConfigError::invalid(&meta_path, "name", error.to_string()))?;
        let rule =
            tadoru_core::StubRule::new(apex, stub.dnssec().clone(), stub.rebind_protection());
        return Ok(Entry::Stub(zone, rule));
    }
    // A secondary is in the set before it holds a copy, so it answers SERVFAIL for its names, and
    // counts toward the zones of an operator. Its copy comes from its primaries, never from the
    // configuration.
    if checked.kind().copies() {
        if let ZoneKind::SecondaryCatalog(catalog) = checked.kind()
            && catalog.covers_every_name()
            && logging == Logging::Warn
        {
            let warning = secondary_catalog::every_name_warning();
            tracing::warn!(path = %meta_path.display(), "{warning}");
        }
        // Who can notify it rides with the zone, so the query path reads its primaries and its
        // `notify_from` from the zone that it finds at the apex, and a copy keeps them.
        let notifiers = checked.kind().copy().map(|copy| copy.notifiers.clone());
        let overrides = overrides.with_notifiers(notifiers);
        let zone = Zone::unloaded(id.clone(), checked.apex().clone())
            .with_policy(policy)
            .with_enabled(checked.enabled())
            .with_overrides(overrides);
        return Ok(Entry::Zone(Box::new((zone, None)), None));
    }
    let Some(records) = records else {
        return Err(ConfigError::invalid(
            &records_path,
            "zones",
            "is not read for a stub that learns its servers, which the check above refuses",
        ));
    };
    let apex = checked.apex().clone();
    // Only a zone with `record_expiry` reads the mark `;expires=`. In any other zone it is the
    // text of a comment, so a file of a build before the key deletes no record.
    let expiry = match key {
        Key::Written => raw.record_expiry.unwrap_or(false),
        Key::On => true,
    };
    let mut files = Files::one(records).with_record_expiry(expiry);
    for (name, text) in &parts.included {
        files.insert(name, text);
    }
    let (zone, document) = if document {
        Zone::read_document(id.clone(), apex, &files).map(|(zone, document)| (zone, Some(document)))
    } else {
        Zone::read_files(id.clone(), apex, &files).map(|zone| (zone, None))
    }
    .map_err(|error| refused(&records_path, &error))?;
    // The expiry sweep writes its removals into the journal, and the server writes no change into
    // a zone that an `$INCLUDE` splits over several files, so such a zone takes no expiry time.
    if raw.record_expiry == Some(true) && zone.split() {
        return Err(ConfigError::invalid(
            &meta_path,
            "record_expiry",
            format!(
                "is on, and an $INCLUDE line splits the records of this zone over more than one \
                 file. The server removes a record at its expiry time as a change of the zone, \
                 and it writes no change into a zone of several files. Delete record_expiry, or \
                 move the included records into {RECORDS}"
            ),
        ));
    }
    // A zone turned off is read and checked as any zone, so a line of it that does not read is
    // refused, and it stays in the set, out of the answers.
    let zone = zone
        .with_policy(policy)
        .with_enabled(checked.enabled())
        .with_overrides(overrides.with_member(checked.member().map(CatalogMember::keys)));
    // The zone is served, and the operator learns what it does not do.
    for warning in zone.warnings().iter().filter(|_| logging == Logging::Warn) {
        tracing::warn!(path = %records_path.display(), "{warning}");
    }
    Ok(Entry::Zone(
        Box::new((zone, document)),
        checked.member().cloned(),
    ))
}

/// The stub zones of a set, each with the rule of its route, read from the files that [`collect`]
/// gathered, in the order of the ids: each entry whose `zone.toml` says `kind = "stub"`, with every
/// check of its files. A primary is left to
/// [`assemble`], and a refusal of one shows there.
pub fn stubs_in(
    root: &Path,
    parts: &BTreeMap<ZoneId, Parts<'_>>,
) -> Result<(Vec<zone::StubZone>, Vec<tadoru_core::StubRule>), ConfigError> {
    let mut stubs = Vec::new();
    let mut rules = Vec::new();
    for (id, parts) in parts {
        if !is_a_stub(root, id, parts)? {
            continue;
        }
        if let Entry::Stub(stub, rule) =
            read_entry(root, id, parts, false, Logging::Warn, Key::Written)?
        {
            stubs.push(stub);
            rules.push(rule);
        }
    }
    Ok((stubs, rules))
}

/// A secondary zone of a set: its id, its name, its primaries, and the bounds of its timers and its
/// `zonemd` in force, from its `zone.toml` and else from `[zones]`, beside the `zonemd` that its
/// `zone.toml` writes. Only [`secondaries_in`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecondaryZone {
    id: ZoneId,
    apex: Name<'static>,
    primaries: Primaries,
    bounds: zone::copy::CopyBounds,
    zonemd: ZonemdPolicy,
    written_zonemd: Option<ZonemdPolicy>,
}

impl SecondaryZone {
    pub fn id(&self) -> &ZoneId {
        &self.id
    }

    /// The name the zone answers for.
    pub fn apex(&self) -> &Name<'static> {
        &self.apex
    }

    /// The servers that the zone copies its records from, in the order of the file.
    pub fn primaries(&self) -> &Primaries {
        &self.primaries
    }

    /// The bounds of the timers of its copy in force.
    pub fn bounds(&self) -> zone::copy::CopyBounds {
        self.bounds
    }

    /// What a copy needs of its ZONEMD record to load, in force.
    pub fn zonemd(&self) -> ZonemdPolicy {
        self.zonemd
    }

    /// The `zonemd` that `zone.toml` writes, or `None` where the zone takes the one of `[zones]`.
    pub fn written_zonemd(&self) -> Option<ZonemdPolicy> {
        self.written_zonemd
    }
}

/// The secondary zones of a set, in the order of the ids: each entry whose `zone.toml` says
/// `kind = "secondary"` or `kind = "secondary_catalog"`, with the bounds of its timers and its
/// `zonemd` taken from it and else from `defaults`, the `[zones]` of the `server.toml` of the set.
/// A pair of bounds out of order, such as a `min_refresh` of the zone above the `max_refresh` of
/// `[zones]`, is refused, naming the key of the `zone.toml`. The rest of the zone, the refusal of a
/// `records.zone` beside it too, is [`assemble`]'s.
pub fn secondaries_in(
    root: &Path,
    parts: &BTreeMap<ZoneId, Parts<'_>>,
    defaults: &crate::zone_defaults::ZoneDefaults,
) -> Result<Vec<SecondaryZone>, ConfigError> {
    let mut secondaries = Vec::new();
    for (id, parts) in parts {
        let Some(meta) = parts.meta.as_deref() else {
            continue;
        };
        let meta_path = root.join(DIR).join(id.as_str()).join(META);
        let raw: raw::Zone = toml::from_str(meta)
            .map_err(|error| ConfigError::unparsable(&meta_path, &error, meta))?;
        let checked = validate_meta(&raw, &meta_path)?;
        let Some(copy) = checked.kind().copy() else {
            continue;
        };
        secondaries.push(SecondaryZone {
            id: id.clone(),
            apex: checked.apex().clone(),
            primaries: copy.primaries.clone(),
            bounds: copy.bounds(defaults, &meta_path)?,
            zonemd: copy.zonemd(defaults),
            written_zonemd: copy.written_zonemd,
        });
    }
    Ok(secondaries)
}

/// [`secondaries_in`] over the files of a set, as the applier holds them: each `zone.toml` of the
/// set. A file of a zone that is not text is refused, as the write path refuses it.
pub(crate) fn secondaries_in_set(
    root: &Path,
    files: &crate::file_set::FileSet,
    defaults: &crate::zone_defaults::ZoneDefaults,
) -> Result<Vec<SecondaryZone>, ConfigError> {
    secondaries_in(root, &metas_of_set(root, files)?, defaults)
}

/// The `zone.toml` of each zone of the files of a set, as the parts of its zone. A file of a zone
/// that is not text is refused, as the write path refuses it.
fn metas_of_set<'a>(
    root: &Path,
    files: &'a crate::file_set::FileSet,
) -> Result<BTreeMap<ZoneId, Parts<'a>>, ConfigError> {
    let mut parts: BTreeMap<ZoneId, Parts<'_>> = BTreeMap::new();
    for (path, (contents, _)) in files {
        let placement = placement_of(path)?;
        if !matches!(placement, Placement::Part(_, Part::Meta)) {
            continue;
        }
        let text = std::str::from_utf8(contents).map_err(|_| {
            ConfigError::invalid(
                &root.join(path),
                "content",
                "is not text, so it cannot be a configuration file",
            )
        })?;
        put(&placement, text, &mut parts);
    }
    Ok(parts)
}

/// The ids of the secondary zones of `parts`, by the `kind` of each `zone.toml`, with no other
/// check: what a revision keeps beside its zones, so each journal command onto a secondary is
/// refused in one step. A `zone.toml` that does not read is no secondary here, and the read of
/// its entry refuses it.
pub(crate) fn secondary_ids(
    parts: &BTreeMap<ZoneId, Parts<'_>>,
) -> std::collections::HashSet<ZoneId> {
    parts
        .iter()
        .filter(|(_, parts)| parts.meta.as_deref().is_some_and(says_secondary))
        .map(|(id, _)| id.clone())
        .collect()
}

/// Whether the text of a `zone.toml` says `kind = "secondary"` or `kind = "secondary_catalog"`,
/// a kind whose records come from its primaries. A text that does not read says no kind.
pub(crate) fn says_secondary(meta: &str) -> bool {
    says_kind(meta, SECONDARY) || says_kind(meta, SECONDARY_CATALOG)
}

/// The word of the kind of a zone whose kind copies its records from its primaries.
fn copy_word(kind: &ZoneKind) -> &'static str {
    match kind {
        ZoneKind::SecondaryCatalog(_) => SECONDARY_CATALOG,
        _ => SECONDARY,
    }
}

/// Whether the text of a `zone.toml` says `kind = "catalog"`. A text that does not read says no
/// kind.
pub(crate) fn says_catalog(meta: &str) -> bool {
    says_kind(meta, CATALOG)
}

/// Whether the text of a `zone.toml` says the kind `kind`. A text that does not read says no kind.
fn says_kind(meta: &str, kind: &str) -> bool {
    meta.parse::<toml::Table>()
        .ok()
        .is_some_and(|table| table.get("kind").and_then(toml::Value::as_str) == Some(kind))
}

/// The ids of the catalog zones of `parts`, in the order of the ids, by the `kind` of each
/// `zone.toml`, with no other check: the read of each entry checks the rest.
pub fn catalog_ids(parts: &BTreeMap<ZoneId, Parts<'_>>) -> Vec<ZoneId> {
    parts
        .iter()
        .filter(|(_, parts)| {
            parts
                .meta
                .as_deref()
                .is_some_and(|meta| says_kind(meta, CATALOG))
        })
        .map(|(id, _)| id.clone())
        .collect()
}

/// [`catalog_ids`] over the files of a set, as the applier holds them. A file of a zone that is
/// not text is refused, as the write path refuses it.
pub(crate) fn catalogs_in_set(
    root: &Path,
    files: &crate::file_set::FileSet,
) -> Result<Vec<ZoneId>, ConfigError> {
    Ok(catalog_ids(&metas_of_set(root, files)?))
}

/// The refusal of a set that holds the zones `ids` of the kind `kind`, the word of a kind of zone
/// that this build reads and does not serve yet, naming `kind` of the `zone.toml` of the first
/// under `root`: a local root or a secondary catalog zone. A manager that keeps the kind refused,
/// a restore before it replaces anything, and `tadoru config validate` of a zone each refuse with
/// it. A start does not judge the kind: a start that refused would take every answer down.
///
/// # Errors
///
/// Where `ids` holds an id.
pub fn refuse_unserved_kind(root: &Path, kind: &str, ids: &[&ZoneId]) -> Result<(), ConfigError> {
    let Some(first) = ids.first() else {
        return Ok(());
    };
    // A primary at the root is refused, so a local root has one way out.
    let way_out = match kind {
        LOCAL_ROOT => "Delete the zone, and the walk asks the root servers",
        SECONDARY_CATALOG => "Delete the zone, or make it again as a secondary",
        _ => "Delete the zone, or make it again as a primary",
    };
    Err(ConfigError::invalid(
        &root.join(DIR).join(first.as_str()).join(META),
        "kind",
        format!(
            "is {kind:?}, a kind of zone that this build reads and does not serve yet. {way_out}"
        ),
    ))
}

/// Whether the `zone.toml` of `parts` says `kind = "stub"`. A file that does not read is not
/// judged here: the read of the entry refuses it.
fn is_a_stub(root: &Path, id: &ZoneId, parts: &Parts<'_>) -> Result<bool, ConfigError> {
    let Some(meta) = parts.meta.as_deref() else {
        return Ok(false);
    };
    let meta_path = root.join(DIR).join(id.as_str()).join(META);
    let Ok(raw) = toml::from_str::<raw::Zone>(meta) else {
        return Ok(false);
    };
    Ok(matches!(
        validate_meta(&raw, &meta_path).map(|checked| checked.kind().clone()),
        Ok(ZoneKind::Stub(_))
    ))
}

/// The refusal of a set of stubs, `error`, naming the `zone.toml` of the stub it is about, or the
/// zones directory where it is about the set.
pub fn stub_set_refused(root: &Path, error: &zone::StubSetError) -> ConfigError {
    let path = match error.id() {
        Some(id) => root.join(DIR).join(id.as_str()).join(META),
        None => root.join(DIR),
    };
    ConfigError::invalid(&path, "name", error.to_string())
}

/// The values of `zone.toml` that win over `[zones]` of `server.toml`, each checked as the table
/// checks it. A key that the file does not write
/// leaves the table to decide. A stub takes none of them: it holds no records to add or to remove at
/// an expiry time, moves no serial, the recursion list already decides who resolves through it,
/// and it has nothing to transfer. A secondary and a catalog zone take `query_from`, `notify` and
/// `transfer`, and [`validate_meta`] refuses the keys of a primary on them. The rules of
/// `[[transfer.allow]]` replace those of `[zones]` whole, and so does the list of `notify`. A
/// catalog zone and a secondary catalog zone whose file writes no `query_from` answer loopback
/// alone ([`QUERY_FROM`]), not the `query_from` of `[zones]`.
pub fn overrides_of(
    raw: &raw::Zone,
    checked: &ZoneMeta,
    meta: &Path,
) -> Result<zone::Overrides, ConfigError> {
    let stub = matches!(checked.kind(), ZoneKind::Stub(_));
    for (key, set) in [
        ("default_ttl", raw.default_ttl.is_some()),
        ("ns_ttl", raw.ns_ttl.is_some()),
        ("record_expiry", raw.record_expiry.is_some()),
        ("serial", raw.serial.is_some()),
        ("query_from", raw.query_from.is_some()),
        ("notify", raw.notify.is_some()),
        ("transfer", raw.transfer.is_some()),
    ] {
        if stub && set {
            return Err(ConfigError::invalid(
                meta,
                key,
                format!(
                    "is a key of a primary zone, and this zone is {STUB:?}. Delete it, or set \
                     kind = {KIND:?}"
                ),
            ));
        }
    }
    let lifetime = |setting: &str, ttl: Option<u32>| {
        ttl.map(|ttl| {
            crate::check::in_range(
                meta,
                setting,
                ttl,
                crate::zone_defaults::LIFETIME,
                " seconds",
            )
        })
        .transpose()
    };
    let default_ttl = lifetime("default_ttl", raw.default_ttl)?;
    let ns_ttl = lifetime("ns_ttl", raw.ns_ttl)?;
    let serial = raw
        .serial
        .as_deref()
        .map(|word| crate::zone_defaults::serial_of(meta, "serial", word))
        .transpose()?;
    let query_from = match raw.query_from.as_deref() {
        Some(entries) => Some(crate::node::client_ranges(meta, "query_from", entries)?),
        None if matches!(
            checked.kind(),
            ZoneKind::Catalog | ZoneKind::SecondaryCatalog(_)
        ) =>
        {
            Some(catalog_zone::loopback())
        }
        None => None,
    };
    let default_query_from = raw.query_from.is_none() && query_from.is_some();
    let notify = raw
        .notify
        .as_deref()
        .map(|entries| crate::notify::list_of(meta, "notify", entries))
        .transpose()?;
    let transfer = crate::transfer::rules_of(meta, "transfer.allow", raw.transfer.as_ref())?;
    let overrides = zone::Overrides::new(default_ttl, serial, query_from)
        .with_ns_ttl(ns_ttl)
        .with_transfer(transfer)
        .with_notify(notify);
    Ok(match default_query_from {
        true => overrides.with_default_query_from(),
        false => overrides,
    })
}

/// Check `zone.toml` on its own, and answer with what it says the zone is.
///
/// Everything about the zone that does not need the records: the name is a name, the name is
/// neither the root, except for a local root, which is the root alone, nor `localhost`, the kind
/// is one this build reads, and each key belongs to that kind and holds a value it takes.
/// [`crate::check_file`] calls it for a path called `zone.toml`, and [`one`] calls it before it
/// reads the records.
pub fn validate_meta(raw: &raw::Zone, meta: &Path) -> Result<ZoneMeta, ConfigError> {
    let Some(name) = raw.name.as_deref() else {
        return Err(ConfigError::invalid(
            meta,
            "name",
            "is missing, and a zone says what it is called",
        ));
    };
    let apex = Name::from_text(name)
        .ok_or_else(|| ConfigError::invalid(meta, "name", format!("{name:?} is not a name")))?;
    // The root is refused. A zone for the root is authoritative for every name, so nothing is
    // forwarded and nothing outside resolves. That is a dead server rather than a mistake
    // anybody would see in a log. A local root is the one exception: its copy serves the walk of
    // this server and never enters the set that answers clients.
    if apex.is_root() && raw.kind.as_deref() != Some(LOCAL_ROOT) {
        return Err(ConfigError::invalid(
            meta,
            "name",
            "is the root. A zone for the root answers every name, so nothing would be \
             resolved. Name the zone you serve, such as home.arpa",
        ));
    }
    // A reserved name is refused here as well as in `Zones::new`, because this is where the name is
    // read. Review found `tadoru config validate zones/localhost` passing a zone that the write
    // path then refused, and a refusal an operator meets twice must come from the earlier place.
    // The message names `zone.toml`, which is the file that holds the mistake.
    if let Some(reserved) = zone::reserved_apex(&apex) {
        let because = match reserved {
            // Every name under it has to answer the loopback address, so the whole subtree stays
            // here and a file cannot promise half of it.
            "localhost" => {
                "Every name under it answers the loopback address, so the whole subtree stays \
                 here. Use another name for the machine"
            }
            // RFC 9462 section 6.4: the answer under this name describes this server, and every
            // other name under it answers NODATA.
            "resolver.arpa" => {
                "A client asks there for the encrypted endpoints of this server, and the server \
                 builds that answer from its own listeners"
            }
            // RFC 7686 section 2 item 6: an operator must not configure a server as authoritative
            // for this name, and item 5 says such a server answers that the name does not exist.
            _ => {
                "A name there belongs to Tor, and this server answers that it does not exist. A \
                 [[forward]] for the suffix is how to reach a resolver that speaks Tor"
            }
        };
        return Err(ConfigError::invalid(
            meta,
            "name",
            format!(
                "is {reserved} or a name under it, and this server answers those itself. {because}"
            ),
        ));
    }

    let word = raw.kind.as_deref().unwrap_or(KIND);
    let kind = match word {
        KIND => {
            // The keys of a stub on a primary say something that nothing reads.
            for (key, set) in [
                ("primaries", raw.primaries.is_some()),
                ("dnssec", raw.dnssec.is_some()),
                ("rebind_protection", raw.rebind_protection.is_some()),
            ] {
                if set {
                    return Err(ConfigError::invalid(
                        meta,
                        key,
                        format!(
                            "is a key of a stub zone, and this zone is {KIND:?}. Delete it, or \
                             set kind = {STUB:?}"
                        ),
                    ));
                }
            }
            refuse_secondary_keys(raw, meta, KIND)?;
            ZoneKind::Primary
        }
        STUB => {
            refuse_secondary_keys(raw, meta, STUB)?;
            ZoneKind::Stub(stub_of(raw, meta)?)
        }
        SECONDARY => ZoneKind::Secondary(secondary_of(raw, meta, SECONDARY, "a secondary")?),
        SECONDARY_CATALOG => ZoneKind::SecondaryCatalog(Box::new(
            secondary_catalog::secondary_catalog_of(raw, meta)?,
        )),
        CATALOG => {
            catalog_zone::check_apex(&apex, meta)?;
            catalog_of(raw, meta)?;
            ZoneKind::Catalog
        }
        LOCAL_ROOT => ZoneKind::LocalRoot(local_root::local_root_of(raw, meta, &apex)?),
        other => {
            return Err(ConfigError::invalid(
                meta,
                "kind",
                format!(
                    "{other:?} is not a kind of zone. The kinds are {KIND:?}, {STUB:?}, \
                     {SECONDARY:?}, {CATALOG:?}, {LOCAL_ROOT:?} and {SECONDARY_CATALOG:?}"
                ),
            ));
        }
    };
    if word != SECONDARY_CATALOG {
        secondary_catalog::refuse_keys(raw, meta, word)?;
    }
    let member = catalog_member::member_of(raw, meta, &kind)?;
    Ok(ZoneMeta {
        apex,
        kind,
        enabled: raw.enabled.unwrap_or(true),
        member,
    })
}

/// The refusal of a key of a secondary on a zone of the kind `kind`, which reads none of them: the
/// four bounds of its timers, `zonemd`, because such a zone takes no copy to verify, and
/// `notify_from`, because such a zone takes no NOTIFY.
fn refuse_secondary_keys(raw: &raw::Zone, meta: &Path, kind: &str) -> Result<(), ConfigError> {
    let written = written_bounds(raw).0.map(|value| value.is_some());
    let keys = SECONDARY_KEYS.iter().zip(written).chain([
        (&"zonemd", raw.zonemd.is_some()),
        (&"notify_from", raw.notify_from.is_some()),
    ]);
    for (key, set) in keys {
        if set {
            return Err(ConfigError::invalid(
                meta,
                key,
                format!(
                    "is a key of a secondary zone, and this zone is {kind:?}. Delete it, or set \
                     kind = {SECONDARY:?}"
                ),
            ));
        }
    }
    Ok(())
}

/// The four bounds of a secondary as `zone.toml` writes them, in the order of
/// [`SECONDARY_KEYS`].
fn written_bounds(raw: &raw::Zone) -> WrittenBounds {
    WrittenBounds([
        raw.min_refresh,
        raw.max_refresh,
        raw.min_retry,
        raw.max_retry,
    ])
}

/// The refusal of a key of a primary on a zone of the kind `kind`, which takes none of them
/// because `why`. `way_out` ends the words, and `None` gives "Delete it, or set kind = primary".
/// A kind whose name no primary can take passes its own.
fn refuse_primary_keys(
    raw: &raw::Zone,
    meta: &Path,
    kind: &str,
    why: &str,
    way_out: Option<&str>,
) -> Result<(), ConfigError> {
    let way_out = way_out.map_or_else(
        || format!("Delete it, or set kind = {KIND:?}"),
        String::from,
    );
    let primary_keys = [
        raw.update.is_some(),
        raw.default_ttl.is_some(),
        raw.ns_ttl.is_some(),
        raw.serial.is_some(),
        raw.record_expiry.is_some(),
    ];
    for (key, set) in PRIMARY_KEYS.iter().zip(primary_keys) {
        if set {
            return Err(ConfigError::invalid(
                meta,
                key,
                format!("is a key of a primary zone, and this zone is {kind:?}. {why}. {way_out}"),
            ));
        }
    }
    Ok(())
}

/// The refusal of `dnssec` and `rebind_protection`, the keys of a stub alone, on a zone of the
/// kind `kind`. `way_out` ends the words, and `None` gives "Delete it, or set kind = stub". A kind
/// whose name no stub can take passes its own.
fn refuse_stub_keys(
    raw: &raw::Zone,
    meta: &Path,
    kind: &str,
    way_out: Option<&str>,
) -> Result<(), ConfigError> {
    let way_out = way_out.map_or_else(
        || format!("Delete it, or set kind = {STUB:?}"),
        String::from,
    );
    for (key, set) in [
        ("dnssec", raw.dnssec.is_some()),
        ("rebind_protection", raw.rebind_protection.is_some()),
    ] {
        if set {
            return Err(ConfigError::invalid(
                meta,
                key,
                format!("is a key of a stub zone, and this zone is {kind:?}. {way_out}"),
            ));
        }
    }
    Ok(())
}

/// The keys of a catalog zone, checked: it takes `enabled`, `query_from`, `notify` and
/// `[[transfer.allow]]`, and refuses the keys of a primary, of a stub and of a secondary, each
/// with the words of its kind. The server builds its records and its serial, and it copies
/// nothing.
fn catalog_of(raw: &raw::Zone, meta: &Path) -> Result<(), ConfigError> {
    refuse_primary_keys(
        raw,
        meta,
        CATALOG,
        "The server builds the records and the serial of a catalog zone from the zones that \
         name it",
        None,
    )?;
    if raw.primaries.is_some() {
        return Err(ConfigError::invalid(
            meta,
            "primaries",
            format!(
                "is a key of a stub or a secondary zone, and this zone is {CATALOG:?}. A catalog \
                 zone asks no primary: the server builds it. Delete it, or set kind = \
                 {SECONDARY:?}"
            ),
        ));
    }
    refuse_stub_keys(raw, meta, CATALOG, None)?;
    refuse_secondary_keys(raw, meta, CATALOG)
}

/// The keys of a secondary zone, checked: `primaries`, one at least, the four bounds of its timers,
/// each within its range, and each pair in order where the file writes both, `zonemd`, one of
/// its words, and `notify_from`, 64 networks at most. The keys of a primary and of a stub are refused, each with the words of its kind.
/// `word` is the kind of the zone, a secondary or a secondary catalog zone, and `kind` the same
/// in the words of a refusal, such as "a secondary".
fn secondary_of(
    raw: &raw::Zone,
    meta: &Path,
    word: &str,
    kind: &str,
) -> Result<Secondary, ConfigError> {
    refuse_primary_keys(
        raw,
        meta,
        word,
        "A secondary copies its records and its serial from its primaries",
        None,
    )?;
    refuse_stub_keys(raw, meta, word, None)?;
    let Some(written) = raw.primaries.as_deref() else {
        return Err(ConfigError::invalid(
            meta,
            "primaries",
            "is missing, and a secondary zone copies its records from the servers it names. \
             Write the addresses of its primaries",
        ));
    };
    if written.is_empty() {
        return Err(ConfigError::invalid(
            meta,
            "primaries",
            "holds no address, and a secondary zone copies its records from the servers it \
             names. Write the addresses of its primaries",
        ));
    }
    let primaries = primaries_of(
        written,
        meta,
        "primaries",
        kind,
        crate::server::Server::MAX_DESTINATIONS,
    )?;
    let bounds = written_bounds(raw);
    // A key that the file leaves out takes the key of `[zones]`, so such a pair is judged beside
    // `server.toml` (the bounds of [`ZoneKind::copy`]).
    check_bounds(meta, "", bounds)?;
    let zonemd = raw
        .zonemd
        .as_deref()
        .map(|word| zonemd_of(meta, "zonemd", word))
        .transpose()?;
    let notify_from = raw
        .notify_from
        .as_deref()
        .map(|entries| crate::notify::networks_of(meta, "notify_from", entries))
        .transpose()?;
    // `primaries_of` refused a list with no address, and `networks_of` one past 64 networks, so
    // `new` refuses nothing that reaches it.
    let notifiers = zone::Notifiers::new(primaries.iter().copied().collect(), notify_from)
        .ok_or_else(|| {
            ConfigError::invalid(
                meta,
                "notify_from",
                format!(
                    "names more than {} networks, or the zone names no primary",
                    zone::Notifiers::MAX_FROM
                ),
            )
        })?;
    Ok(Secondary {
        primaries,
        bounds,
        zonemd,
        notifiers,
    })
}

/// Each bound of `bounds` in its range, and each pair that one table writes whole in order. Each
/// refusal names the key with `prefix` before it, such as `member.`, and a pair out of order names
/// its upper key.
fn check_bounds(meta: &Path, prefix: &str, bounds: WrittenBounds) -> Result<(), ConfigError> {
    let ranges = [
        crate::zone_defaults::COPY_REFRESH,
        crate::zone_defaults::COPY_REFRESH,
        crate::zone_defaults::COPY_RETRY,
        crate::zone_defaults::COPY_RETRY,
    ];
    for ((key, value), range) in SECONDARY_KEYS.iter().zip(bounds.0).zip(ranges) {
        if let Some(value) = value {
            crate::check::in_range(meta, &format!("{prefix}{key}"), value, range, " seconds")?;
        }
    }
    let [min_refresh, max_refresh, min_retry, max_retry] = bounds.0;
    for (what, low, high) in [
        (
            "refresh",
            ("min_refresh", min_refresh),
            ("max_refresh", max_refresh),
        ),
        ("retry", ("min_retry", min_retry), ("max_retry", max_retry)),
    ] {
        if let ((low_key, Some(low)), (high_key, Some(high))) = (low, high)
            && high < low
        {
            return Err(ConfigError::invalid(
                meta,
                &format!("{prefix}{high_key}"),
                format!(
                    "is {high} seconds, below the {prefix}{low_key} of {low} seconds, and the \
                     {what} of a secondary is held between the two"
                ),
            ));
        }
    }
    Ok(())
}

/// The keys of a stub zone, checked: `primaries`, `dnssec` and `rebind_protection`.
///
/// `primaries` takes the addresses that a `[[forward]]` takes: a plain address with a port after it,
/// or without one for 53, eight at most. A stub takes no `[update]`, because its records are on
/// another server.
fn stub_of(raw: &raw::Zone, meta: &Path) -> Result<Stub, ConfigError> {
    if raw.update.is_some() {
        return Err(ConfigError::invalid(
            meta,
            "update",
            format!(
                "names who can update this zone, and a stub zone takes no update: its records \
                 are on its own servers. Delete [update], or set kind = {KIND:?}"
            ),
        ));
    }
    let source = match raw.primaries.as_deref() {
        None => StubSource::Static,
        Some([]) => {
            return Err(ConfigError::invalid(
                meta,
                "primaries",
                format!(
                    "holds no address. Write the servers to learn the zone from, or delete \
                     primaries to keep the servers in {RECORDS}"
                ),
            ));
        }
        Some(written) => StubSource::Learned(primaries_of(
            written,
            meta,
            "primaries",
            "a stub",
            crate::server::Server::MAX_DESTINATIONS,
        )?),
    };
    let dnssec = match raw.dnssec.as_deref() {
        None => tadoru_core::Dnssec::default(),
        Some(word) => tadoru_core::Dnssec::parse(word).ok_or_else(|| {
            ConfigError::invalid(
                meta,
                "dnssec",
                format!(
                    "is {word:?}, and the words are {}",
                    tadoru_core::Dnssec::WORDS.join(" or ")
                ),
            )
        })?,
    };
    Ok(Stub {
        source,
        dnssec,
        // On unless the file says otherwise, as for a `[[forward]]`.
        rebind_protection: raw.rebind_protection.unwrap_or(true),
    })
}

/// The primaries of a stub, a secondary, a local root or a member of a secondary catalog zone,
/// written at the setting `setting`, such as `primaries` or `member.primaries`, and `kind` in the
/// words of a refusal, such as "a stub": one address at least and `most` at most, each a plain
/// address with a port after it, or without one for 53, as the destination of a `[[forward]]`
/// takes. A caller refuses an empty list with its own words first.
fn primaries_of(
    written: &[String],
    meta: &Path,
    setting: &str,
    kind: &str,
    most: usize,
) -> Result<Primaries, ConfigError> {
    let list = setting;
    if written.len() > most {
        return Err(ConfigError::invalid(
            meta,
            list,
            format!("holds {} addresses, and {kind} holds {most}", written.len()),
        ));
    }
    let mut primaries: Vec<std::net::SocketAddr> = Vec::with_capacity(written.len());
    for (at, text) in written.iter().enumerate() {
        let setting = format!("{list}[{at}]");
        // A primary answers the plain questions of a refresh, as the destination of a
        // `[[forward]]` does. Any text with a scheme is a URL, which can carry a credential, so it
        // is shown by its scheme and host alone, whatever the scheme and its case.
        if text.contains("://") {
            return Err(ConfigError::invalid(
                meta,
                &setting,
                format!(
                    "{} is a URL, and {kind} asks its primaries over plain DNS. Write the address \
                     of the server",
                    tadoru_core::redact::shown(text)
                ),
            ));
        }
        let primary = crate::check::destination(meta, &setting, text, 53)?;
        // A link-local address is one address on each link, so it names a primary only with the
        // number of its link, as a target of `notify` does.
        if let std::net::SocketAddr::V6(six) = primary
            && six.ip().is_unicast_link_local()
            && six.scope_id() == 0
        {
            return Err(ConfigError::invalid(
                meta,
                &setting,
                format!(
                    "{text} is a link-local address with no link, and it names a primary only on \
                     one link. Write the number of the link after a %, such as [fe80::53%2]:53"
                ),
            ));
        }
        primaries.push(primary);
    }
    let mut primaries = primaries.into_iter();
    let Some(first) = primaries.next() else {
        return Err(ConfigError::invalid(
            meta,
            list,
            "holds no address, which the caller refuses first",
        ));
    };
    Ok(Primaries {
        first,
        rest: primaries.collect(),
    })
}

/// The refusal of a command that reads the files of one zone, for a catalog zone, whose records
/// the set builds and no file holds.
fn catalog_refusal(meta: &Path) -> ConfigError {
    ConfigError::invalid(
        meta,
        "kind",
        format!(
            "is {CATALOG:?}. The server builds the records of a catalog zone from the zones that \
             name it, and no file holds them, so this command has nothing to read"
        ),
    )
}

/// The refusal of a command that reads the files of one zone, for a local root, whose copy comes
/// from its sources and no file of the configuration holds.
fn local_root_refusal(meta: &Path) -> ConfigError {
    ConfigError::invalid(
        meta,
        "kind",
        format!(
            "is {LOCAL_ROOT:?}. A local root holds a copy of the root zone for the walk of this \
             server, and no file holds its records, so this command has nothing to read"
        ),
    )
}

/// The refusal of a command that reads the records of a zone, for a stub zone, which holds none.
fn stub_refusal(meta: &Path) -> ConfigError {
    ConfigError::invalid(
        meta,
        "kind",
        format!(
            "is {STUB:?}. A stub zone holds the servers of the zone and no records of this \
             server, so this command has nothing to read"
        ),
    )
}

/// The update policy that `[[update.allow]]` of `zone.toml` writes, checked, or `None` where the
/// file writes no rule and the zone takes no update.
///
/// Each rule names at least one network and one name. A network is an address or a canonical
/// range, and an IPv4 address or range written in IPv6 form is refused, because a sender
/// of it arrives as an IPv4 address. A name is the name itself or `*.` and a name, at or
/// below the apex. A type is a name of a type that a record can have, or `*` alone for every type.
pub fn policy_of(
    raw: &raw::Zone,
    meta: &Path,
    apex: &Name<'static>,
) -> Result<Option<UpdatePolicy>, ConfigError> {
    let Some(update) = &raw.update else {
        return Ok(None);
    };
    let rules = update.allow.as_deref().unwrap_or_default();
    if rules.is_empty() {
        return Err(ConfigError::invalid(
            meta,
            "update.allow",
            "holds no rule. Write a rule, or leave out [update] to take no update",
        ));
    }
    let mut checked = Vec::with_capacity(rules.len());
    for rule in rules {
        let mut networks = Vec::new();
        for written in rule.from.as_deref().unwrap_or_default() {
            let net = IpNet::parse(written).ok_or_else(|| {
                ConfigError::invalid(
                    meta,
                    "from",
                    format!("{written} is not an address or a range"),
                )
            })?;
            crate::check::not_a_mapped_range(meta, "from", written, net)?;
            crate::check::refuse_a_link_local(net.address(), written, meta, "from")?;
            // Every address of a family, which no network of trust is. Before the check
            // of the link-local range, which `::/0` holds too. Review found it under that message.
            if net.prefix() == 0 {
                return Err(ConfigError::invalid(
                    meta,
                    "from",
                    format!(
                        "{written} holds every address of its family, and a rule names the \
                         networks it trusts"
                    ),
                ));
            }
            // A range wider than `fe80::/10` holds every link-local address without being one.
            if net.contains(std::net::IpAddr::V6(crate::check::LINK_LOCAL)) {
                return Err(ConfigError::invalid(
                    meta,
                    "from",
                    format!(
                        "{written} holds the whole of fe80::/10. A link-local address names a \
                         different machine on every link, so no rule is about one"
                    ),
                ));
            }
            networks.push(net);
        }
        let mut names = Vec::new();
        for written in rule.names.as_deref().unwrap_or_default() {
            let pattern = NamePattern::parse(written).ok_or_else(|| {
                ConfigError::invalid(
                    meta,
                    "names",
                    format!("{written:?} is not a name or `*.` and a name"),
                )
            })?;
            if !pattern.name().is_subdomain_of(apex) {
                return Err(ConfigError::invalid(
                    meta,
                    "names",
                    format!("{written:?} is outside the zone {apex}"),
                ));
            }
            names.push(pattern);
        }
        if networks.is_empty() {
            return Err(ConfigError::invalid(
                meta,
                "from",
                "names no network, and a rule covers the networks it names",
            ));
        }
        if names.is_empty() {
            return Err(ConfigError::invalid(
                meta,
                "names",
                "names no name, and a rule covers the names it names",
            ));
        }
        let types = types_of(rule.types.as_deref().unwrap_or_default(), meta)?;
        // The two checks above leave `UpdateRule::new` nothing to refuse. Its guard stays, so a
        // rule that covers nothing cannot be built anywhere else either.
        let checked_rule = UpdateRule::new(networks, names, types, rule.udp.unwrap_or(false))
            .ok_or_else(|| {
                ConfigError::invalid(meta, "update.allow", "covers no network or no name")
            })?;
        checked.push(checked_rule);
    }
    let aging = update
        .aging
        .as_ref()
        .map(|aging| aging_of(aging, meta))
        .transpose()?;
    Ok(UpdatePolicy::new(checked).map(|policy| policy.with_aging(aging)))
}

/// The aging of `[update.aging]`, checked. Each interval is a time with the units of a
/// lifetime in a zone file, from 1 hour to 365 days, and [`Aging::DEFAULT_INTERVAL`] where the
/// table names none.
pub fn aging_of(raw: &raw::UpdateAging, meta: &Path) -> Result<Aging, ConfigError> {
    let interval = |written: Option<&str>, setting: &str| {
        let Some(written) = written else {
            return Ok(Aging::DEFAULT_INTERVAL);
        };
        dns_proto::text::seconds_of(&dns_proto::text::Word::new(written, false))
            .ok()
            .map(|seconds| std::time::Duration::from_secs(u64::from(seconds)))
            .filter(|interval| (Aging::MIN_INTERVAL..=Aging::MAX_INTERVAL).contains(interval))
            .ok_or_else(|| {
                ConfigError::invalid(
                    meta,
                    setting,
                    format!(
                        "is {written:?}, and an interval of aging is a time from 1 hour to 365 \
                         days, such as \"7d\" or \"36h\""
                    ),
                )
            })
    };
    let no_refresh = interval(
        raw.no_refresh_interval.as_deref(),
        "update.aging.no_refresh_interval",
    )?;
    let refresh = interval(
        raw.refresh_interval.as_deref(),
        "update.aging.refresh_interval",
    )?;
    Aging::new(no_refresh, refresh).ok_or_else(|| {
        ConfigError::invalid(
            meta,
            "update.aging",
            "holds an interval outside 1 hour to 365 days, which the checks above refuse",
        )
    })
}

/// The types of a rule: `*` alone for every type, or names of types that a record can have.
fn types_of(written: &[String], meta: &Path) -> Result<UpdateTypes, ConfigError> {
    if written.is_empty() {
        return Err(ConfigError::invalid(
            meta,
            "types",
            "names no type. Write `*` for every type",
        ));
    }
    if written.iter().any(|text| text == "*") {
        return match written {
            [_] => Ok(UpdateTypes::Every),
            _ => Err(ConfigError::invalid(
                meta,
                "types",
                "writes `*` with another entry, and `*` already covers every type",
            )),
        };
    }
    let mut types = Vec::with_capacity(written.len());
    for text in written {
        let rtype = RecordType::parse(text)
            .filter(|rtype| {
                // A question type, OPT, and the metadata of a message, such as TSIG, name no
                // record (RFC 6895 section 3.1).
                let value = rtype.value();
                !rtype.is_query_only()
                    && !rtype.is_pseudo()
                    && value != 0
                    && value != 65_535
                    && !(128..=255).contains(&value)
            })
            .ok_or_else(|| {
                ConfigError::invalid(
                    meta,
                    "types",
                    format!("{text:?} is not a type that a record has"),
                )
            })?;
        if zone::made_by_a_signer(rtype) {
            return Err(ConfigError::invalid(
                meta,
                "types",
                format!("{text:?} records come from signing a zone, and an update cannot add one"),
            ));
        }
        types.push(rtype);
    }
    Ok(UpdateTypes::Only(types))
}

/// A zone refusal as a configuration refusal, with the line when there is one.
///
/// The line is what a hand-written file needs, and `ConfigError` already carries it for a TOML
/// file. A master file gets the same treatment rather than the number buried in a sentence. The
/// line is in the master file the refusal names, so `file` is `records.zone` and the refusal
/// names its neighbor where an `$INCLUDE` reached one.
pub(crate) fn refused(file: &Path, error: &ZoneError) -> ConfigError {
    match error {
        ZoneError::Line {
            file: name,
            line,
            problem,
            ..
        } => ConfigError {
            file: file.with_file_name(name),
            setting: None,
            line: Some(*line),
            problem: problem.to_string(),
            rule: None,
        },
        // A rule with a name of its own, so a client tells it from the other rules of a zone.
        ZoneError::ApexNsExpiry { .. } => {
            ConfigError::invalid(file, "zones", error.to_string()).with_rule(Rule::ApexNsExpiry)
        }
        other => ConfigError::invalid(file, "zones", other.to_string()),
    }
}

/// The refusal of the records of a static stub, with the line where the refusal is about one.
fn stub_refused(file: &Path, error: &zone::StubError) -> ConfigError {
    match error.line() {
        Some(line) => ConfigError {
            file: file.to_path_buf(),
            setting: None,
            line: Some(line),
            problem: error.without_line(),
            rule: None,
        },
        None => ConfigError::invalid(file, "zones", error.to_string()),
    }
}

/// Read every zone under a config root.
///
/// For a start that reads the config root rather than a generation ([`crate::load`]). Each
/// directory under `zones/` is one zone, and every entry in it goes through [`part_of`], which
/// is what a file set goes through. So the root and the set accept the same trees: a third file,
/// a directory inside a zone and a name that is not a zone id are refused on both paths. The
/// first version of this read the two files by name and looked at nothing else, which accepted
/// on the start what the write path refuses. Review found that.
///
/// A catalog zone takes the timers of the `[zones]` that a `server.toml` with no such table gives,
/// and no row of the serial witness, as this reads no `server.toml`.
pub fn read(root: &Path, served: Served) -> Result<Zones, ConfigError> {
    assemble(root, parts_under(root)?, served, &Catalogs::default())
}

/// The files of every zone under a config root, by zone, as [`read`] reads them.
pub fn parts_under(root: &Path) -> Result<BTreeMap<ZoneId, Parts<'static>>, ConfigError> {
    // The name has to be `zones` letter for letter. `root.join(DIR)` opens `Zones/` on a
    // case-insensitive filesystem, which macOS has by default, while the write path keeps the
    // name it read and calls `Zones/home-arpa/zone.toml` an ordinary file. So one path served a
    // zone the other never validated. Review found it. Looking the name up in the root's own
    // entries makes both paths use the same string comparison, on every filesystem.
    // Each directory opens relative to the one before it with no link followed, so a directory
    // swapped for a link between the look at it and the reads under it leads nowhere outside the
    // root.
    let directory = root.join(DIR);
    let top = match crate::walk::Directory::root(root) {
        // No config root here is no zones. `crate::load` reads the files it needs by name and
        // says what is missing, so this is not the place to refuse it.
        Err(crate::walk::Refused::Missing(_)) => return Ok(BTreeMap::new()),
        Err(refused) => return Err(refused.into_config("zones")),
        Ok(top) => top,
    };
    let mut named = false;
    for name in top
        .names()
        .map_err(|refused| refused.into_config("zones"))?
    {
        let name = name.map_err(|refused| refused.into_config("zones"))?;
        if name == std::ffi::OsStr::new(DIR) {
            named = true;
            break;
        }
        // And the same name spelled another way is refused rather than ignored, which is what
        // the write path does with it. Ignoring it left the start silent about a directory that
        // holds the zones on this filesystem. Found by review.
        if spelled_like_dir(&name) {
            return Err(another_spelling(Path::new(&name)));
        }
    }
    // No zones directory is no zones. A config root written before this build has none, and a
    // server with no local zone is the ordinary case.
    if !named {
        return Ok(BTreeMap::new());
    }
    // The zones directory itself, before anything in it is read, and not a link to one. Without
    // this a `zones` symbolic link read a tree from anywhere on the machine while the write path
    // refused the same config root. Review found it.
    let Some(zones) = step(&top, DIR)? else {
        return Ok(BTreeMap::new());
    };

    // What every zone's files come to, against the bound a file set carries. A per-file bound
    // alone let fifty zones of four megabytes each pass a start that no revision could hold,
    // which review found. A config root over the bound is refused either way, because the zones
    // are part of it.
    let mut total = 0u64;
    let mut parts: BTreeMap<ZoneId, Parts<'static>> = BTreeMap::new();
    for name in zones
        .names()
        .map_err(|refused| refused.into_config("zones"))?
    {
        let name = name.map_err(|refused| refused.into_config("zones"))?;
        let path = directory.join(&name);
        // An editor's leavings are skipped, the same as everywhere else this walks a directory a
        // person writes into (`crate::skipped::skipped_name`). The name rather than the path,
        // because the path rule holds one file at the top of the config root.
        if crate::skipped::skipped_name(&name).is_some() {
            continue;
        }
        match zones
            .kind(&name)
            .map_err(|refused| refused.into_config("zones"))?
        {
            crate::walk::Kind::Directory => {}
            crate::walk::Kind::Link => {
                return Err(crate::walk::Refused::Link(path).into_config("zones"));
            }
            // The words `placement_of` uses for the same path in a file set. A zone is a
            // directory, so a file here is a zone that answers nothing.
            _ => {
                return Err(ConfigError::invalid(
                    &path,
                    "zones",
                    format!(
                        "sits directly in the zones directory, and a zone is a directory holding \
                         {META} and {RECORDS}"
                    ),
                ));
            }
        }
        let id = id_of(&path)?;
        let held = zones
            .open(&name)
            .map_err(|refused| refused.into_config("zones"))?;
        let found = parts_in(&held, &mut total)?;
        held.still_named(&zones, &name)
            .map_err(|refused| refused.into_config("zones"))?;
        // An empty zone directory is not a zone here, because it is not one on the write path
        // either: a file set holds files, so `mkdir zones/home-arpa` reaches no revision and
        // nothing refuses it. A version of this refused the start instead, which stopped a
        // server over a directory an operator made and had not filled in. Review found it. One
        // of the two files is still half a zone, and still a refusal.
        if found.meta.is_none() && found.records.is_none() && found.included.is_empty() {
            continue;
        }
        parts.insert(id, found);
    }
    held_still(&zones, &top, DIR)?;
    Ok(parts)
}

/// The zone id a directory's name is, or a refusal naming the directory.
fn id_of(directory: &Path) -> Result<ZoneId, ConfigError> {
    let name = directory
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or_default();
    ZoneId::new(name).map_err(|problem| {
        ConfigError::invalid(
            directory,
            "zones",
            format!("is not a zone id, because {problem}"),
        )
    })
}

/// The files of one zone, read from the directory that holds them.
///
/// Every entry is judged, rather than the two known names being opened and the rest ignored. A
/// third file in a zone directory is a refused revision on the write path, so it must be a
/// refused start here as well.
///
/// `total` is what every zone read so far came to, because the bound is on the set and not on
/// one file.
fn parts_of(directory: &Path, total: &mut u64) -> Result<Parts<'static>, ConfigError> {
    // A directory, and not a link to one. `check_one` reaches here with whatever path an operator
    // typed. The write path refuses a linked zone directory, so a zone behind one cannot be
    // committed and must not read as valid. Review found it. The open refuses a link as well, so a
    // swap after this look is refused too, and this look gives the message.
    if !kind_of(directory)?.is_dir() {
        return Err(ConfigError::invalid(
            directory,
            "zones",
            format!("is not a directory, and a zone is a directory holding {META} and {RECORDS}"),
        ));
    }
    let held =
        crate::walk::Directory::root(directory).map_err(|refused| refused.into_config("zones"))?;
    parts_in(&held, total)
}

/// The files of one zone, read from the held directory that holds them, each relative to it.
fn parts_in(
    directory: &crate::walk::Directory,
    total: &mut u64,
) -> Result<Parts<'static>, ConfigError> {
    let mut parts = Parts::default();
    for name in directory
        .names()
        .map_err(|refused| refused.into_config("zones"))?
    {
        let name = name.map_err(|refused| refused.into_config("zones"))?;
        if crate::skipped::skipped_name(&name).is_some() {
            continue;
        }
        // Judged before it is read, the same order the write path uses: a file that is not one
        // of a zone's two is refused whatever is in it.
        let part = part_of(directory.path(), &name)?;
        let text = text_in(directory, &name, &part, total)?;
        match part {
            Part::Meta => parts.meta = Some(Cow::Owned(text)),
            Part::Records => parts.records = Some(Cow::Owned(text)),
            Part::Included(name) => {
                parts.included.insert(name, Cow::Owned(text));
            }
        }
    }
    Ok(parts)
}

/// What a path is, without following a link.
///
/// A symbolic link is refused rather than followed, and the config root's own walk refuses one
/// for the same reason: what it leads to is outside what this server manages, and a generation
/// refuses one anyway. Following one here would
/// let a zone directory read a file from anywhere on the machine.
fn kind_of(path: &Path) -> Result<std::fs::FileType, ConfigError> {
    let metadata =
        std::fs::symlink_metadata(path).map_err(|error| ConfigError::unreadable(path, &error))?;
    let kind = metadata.file_type();
    if kind.is_symlink() {
        return Err(ConfigError::invalid(
            path,
            "zones",
            "is a symbolic link. A configuration file is one this server wrote or a person \
             edited in place, not a pointer somewhere else",
        ));
    }
    Ok(kind)
}

/// One file's text, read under the bound the write path applies.
///
/// The same two bounds, so a master file that passes the command line passes the write path. An
/// unbounded read here accepted a file the next revision would refuse, which review found.
/// Not a pipe and not a socket either: reading one can block for as long as nobody writes to
/// it, and this runs while the server starts.
fn text_in(
    directory: &crate::walk::Directory,
    name: &std::ffi::OsStr,
    part: &Part,
    total: &mut u64,
) -> Result<String, ConfigError> {
    let path = &directory.path().join(name);
    match directory
        .kind(name)
        .map_err(|refused| refused.into_config("zones"))?
    {
        crate::walk::Kind::File(_) => {}
        crate::walk::Kind::Link => {
            return Err(crate::walk::Refused::Link(path.clone()).into_config("zones"));
        }
        _ => return Err(ConfigError::invalid(path, "zones", "is not a regular file")),
    }
    // The bound of the part, the one `crate::max_bytes_of` gives on the write path. The look above
    // gives the message about a link, and this read opens relative to the held directory without
    // following one, so a swap between the two reads nothing from outside the directory.
    let bytes = directory
        .read_file(name, part.max_bytes())
        .map_err(|refused| match refused {
            crate::walk::Refused::NotRegular(path) => {
                ConfigError::invalid(&path, "zones", "is not a regular file")
            }
            other => other.into_config("configuration"),
        })?;
    *total = total.saturating_add(bytes.len() as u64);
    if *total > crate::command::MAX_TOTAL_BYTES {
        return Err(ConfigError::invalid(
            path,
            "zones",
            format!(
                "brings the zones past {} bytes, which is what a whole configuration holds",
                crate::command::MAX_TOTAL_BYTES
            ),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        ConfigError::invalid(
            path,
            "content",
            "is not text, so it cannot be a configuration file",
        )
    })
}

/// Check the files of one zone, from the directory that holds them.
///
/// What `tadoru config validate` calls for a path that is a directory. One file of a zone
/// cannot be checked alone: the records are read against the apex that `zone.toml` names, so a
/// pass over the records without it would report nothing about the rule that matters.
///
/// The set is not checked, because one directory is not the set. Two zones with one name, and
/// more zones than this build holds, are refusals the write path makes. A target that is an alias
/// inside the zone is checked here, against the zone alone. The bounds of a secondary are checked
/// against each other where the file writes both, and against `[zones]` only by the write path,
/// with the `server.toml` of the set.
///
/// An empty directory is half a zone here and no zone to [`read`]. The two answers are both right
/// for who asks: a sweep over the config root passes a directory an operator made and has not
/// filled in, and an operator who names that directory asked about it and gets the missing file.
/// Review read the difference as a disagreement, so it is written down.
pub fn check_one(directory: &Path) -> Result<(), ConfigError> {
    let id = id_of(directory)?;
    let mut total = 0u64;
    let parts = parts_of(directory, &mut total)?;
    // The parent of the directory stands in for the config root, so a refusal names the path the
    // operator typed rather than a path built from a root this call does not know.
    let root = directory
        .parent()
        .and_then(Path::parent)
        .unwrap_or(Path::new(""));
    // Each `.zone` file of the directory is a text that the operator asks about before a command
    // brings it, read by the zone or not yet, so it meets the check of a new text: a backslash
    // before a line end, a CRLF or an LF, and one at the very end. A stub holds `records.zone`
    // alone. The check comes before the reader, which takes a CRLF case of an earlier line with a
    // warning and refuses an LF case of a later one, so the first such line is the one named.
    let directory_of = root.join(DIR).join(id.as_str());
    let texts = parts.records.iter().map(|text| (RECORDS, text)).chain(
        parts
            .included
            .iter()
            .map(|(name, text)| (name.as_str(), text)),
    );
    for (file, text) in texts {
        Zone::check_new_text(&id, file, text)
            .map_err(|error| refused(&directory_of.join(file), &error))?;
    }
    let entry = read_entry(root, &id, &parts, false, Logging::Warn, Key::Written)?;
    // A secondary catalog zone that reads is still refused, as the write path of this build
    // refuses it.
    if parts
        .meta
        .as_deref()
        .is_some_and(|meta| says_kind(meta, SECONDARY_CATALOG))
    {
        return refuse_unserved_kind(root, SECONDARY_CATALOG, &[&id]);
    }
    let read = match entry {
        Entry::Zone(read, _) => read,
        // A stub zone, read and checked with its servers. It holds no records to check.
        Entry::Stub(..) => return Ok(()),
        // A catalog zone, built with the `[zones]` that a `server.toml` with no such table
        // gives, as this call reads no `server.toml`, and with no member, as it reads no other
        // zone. It holds no records of the operator to check further.
        Entry::Catalog(unbuilt) => {
            unbuilt.build(&Catalogs::default(), &[], root)?;
            return Ok(());
        }
        // A local root that reads is still refused, as the write path of this build refuses it.
        Entry::LocalRoot(_) => return refuse_unserved_kind(root, LOCAL_ROOT, &[&id]),
    };
    let (zone, _) = *read;
    // A target inside the zone is checked against the zone alone. The set checks it again, where
    // a deeper zone can hold the target instead.
    let records_path = root.join(DIR).join(id.as_str()).join(RECORDS);
    zone.check_targets()
        .map_err(|error| refused(&records_path, &error))
}

/// The text of a `records.zone` that holds a checkpoint.
#[derive(Debug, PartialEq, Eq)]
pub enum Rewritten {
    /// The text of the file with the change written into it, every other line kept.
    Kept(String),
    /// The export of the zone, where the change does not map onto the text.
    Whole(String),
}

/// The text of the `records.zone` of zone `id` that holds `at_head`, from the files `parts` of the
/// zone, for its checkpoint, with the bound of the text of the zone that it reads back as
/// ([`zone::Zone::text_bound`]).
///
/// The change from the zone that `parts` hold to `at_head` goes into the text through
/// [`zone::Document::apply`]. Where that gives [`zone::Rewrite::Canonical`], a text longer than
/// `room` octets, or a text that does not read as `at_head` with the other files of the zone, the
/// text is the export of `at_head`. `None` where the export does not read as `at_head` either.
/// Reading as `at_head` takes its times too ([`same_checkpoint_state`]), so the text writes the time
/// of each record.
/// `root` is only what a refusal names. The room is what the writers of the zone counted for its
/// checkpoint.
pub fn checkpoint_text(
    root: &Path,
    id: &ZoneId,
    parts: &Parts<'_>,
    at_head: &Zone,
    room: u64,
) -> Result<Option<(Rewritten, u64)>, ConfigError> {
    let (at_files, document) = document_of(root, id, parts)?;
    let read_bound = |text: &str| checkpoint_reads_as(root, id, parts, text, at_head);
    let kept = document
        .apply(&change_between(&at_files, at_head))
        .ok()
        .filter(|text| u64::try_from(text.len()).is_ok_and(|length| length <= room))
        .and_then(|text| Some((read_bound(&text)?, text)));
    if let Some((bound, text)) = kept {
        return Ok(Some((Rewritten::Kept(text), bound)));
    }
    let export = at_head.export();
    let Some(bound) = read_bound(&export) else {
        return Ok(None);
    };
    // The export writes such a comment otherwise than the zone holds it, once: the file then holds
    // the new text.
    for record in at_head.respaced() {
        let (marks, spaced) = respaced_words(at_head, record);
        tracing::warn!(
            zone = %id,
            // The owner and the type, and not the data of the record, which is text of the
            // file that no check bounds, as in a TXT record.
            owner = %record.name,
            rtype = %record.record_type(),
            "the comment of the record holds a word that starts {marks}, which would read as a \
             second mark after the marks of the record, so the checkpoint writes the word as \
             {spaced} and keeps the rest of the comment"
        );
    }
    Ok(Some((Rewritten::Whole(export), bound)))
}

/// The marks whose words the comment of `record` holds and the export of `zone` writes with a
/// space after the `;`, as `;refreshed=` and `; refreshed=`: `;refreshed=` in any zone, and
/// `;expires=` in a zone with `record_expiry`. Each list joins its words
/// with ` and `.
fn respaced_words(zone: &Zone, record: &dns_proto::Record<'_>) -> (String, String) {
    let text = zone
        .comment_of(record)
        .map_or("", zone::RecordComment::as_str);
    let holds = |mark: &str| {
        text.split([' ', '\t', '\r'])
            .any(|word| word.starts_with(mark))
    };
    let mut marks = Vec::new();
    let mut spaced = Vec::new();
    for (mark, written, on) in [
        (";refreshed=", "; refreshed=", true),
        (";expires=", "; expires=", zone.record_expiry()),
    ] {
        if on && holds(mark) {
            marks.push(mark);
            spaced.push(written);
        }
    }
    (marks.join(" and "), spaced.join(" and "))
}

/// The bound of the text of `text`, as the `records.zone` of zone `id` beside the other files
/// `parts`, where it reads as `at_head` for a checkpoint: the same records, the same time of each
/// one and the same notes ([`same_checkpoint_state`]). `None` where it does not, such as a text
/// that keeps a mark whose time the head dropped.
fn checkpoint_reads_as(
    root: &Path,
    id: &ZoneId,
    parts: &Parts<'_>,
    text: &str,
    at_head: &Zone,
) -> Option<u64> {
    let mut changed = parts.clone();
    changed.records = Some(text.to_string().into());
    one(root, id, &changed)
        .ok()
        .filter(|read| same_checkpoint_state(read, at_head))
        .map(|read| read.text_bound())
}

/// A record as [`zone::Change`] counts it: its owner as written, its type, its data and its
/// lifetime.
fn identity(record: &dns_proto::Record<'_>) -> (Vec<u8>, u16, Vec<u8>, u32) {
    let mut data = Vec::new();
    record.rdata.write(&mut data);
    (
        record.name.wire().to_vec(),
        record.record_type().value(),
        data,
        record.ttl.seconds(),
    )
}

/// The change from the records of `before` to those of `after`: `removed` in the order of
/// `before`, and `added` in the order of `after`, then the adds alone of the records whose time
/// moved, in the order of `after`. Nothing reads that order: `zone::Times::new` sorts the times,
/// and rule 5 of the document writes a mark in its own line. The records
/// turned off go the same way, so a record turned off or on between the two is in both lists, and
/// the text keeps it in its place.
///
/// The times go with it, in the forms of the frames: each added record, a new one, one of a new
/// lifetime or one turned on, with its time in `after` where it has one; and each record that both
/// serve as written whose time differs, as an add alone with its time in `after`, or none for a
/// clear. So the text of a checkpoint writes the time of each record of `after`. The notes go with
/// it too, a note for each record of `after` whose notes differ by its identity
/// ([`zone::Zone::noted_to`]), so the text keeps the notes of `after` in place (rule 11).
fn change_between(before: &Zone, after: &Zone) -> zone::Change {
    let ids = |records: &mut dyn Iterator<Item = &dns_proto::Record<'static>>| {
        records
            .map(identity)
            .collect::<std::collections::HashSet<_>>()
    };
    let gone = |from: &[dns_proto::Record<'static>], kept: &std::collections::HashSet<_>| {
        from.iter()
            .filter(|record| !kept.contains(&identity(record)))
            .cloned()
            .collect()
    };
    let (had, has) = (ids(&mut before.holds()), ids(&mut after.holds()));
    let (had_off, has_off) = (
        ids(&mut before.turned_off().iter()),
        ids(&mut after.turned_off().iter()),
    );
    let (served_before, served_after): (Vec<_>, Vec<_>) = (
        before.holds().cloned().collect(),
        after.holds().cloned().collect(),
    );
    let mut change = zone::Change::default();
    change.removed = gone(&served_before, &has);
    change.added = gone(&served_after, &had);
    change.off_removed = gone(before.turned_off(), &has_off);
    change.off_added = gone(after.turned_off(), &had_off);
    // A record that both serve as written and whose time moved: the add alone of a frame.
    let retimed: Vec<dns_proto::Record<'static>> = served_after
        .iter()
        .filter(|record| had.contains(&identity(record)))
        .filter(|record| before.time_of(record) != after.time_of(record))
        .cloned()
        .collect();
    change.added.extend(retimed);
    let times: Vec<(dns_proto::Record<'static>, zone::Refreshed)> = change
        .added
        .iter()
        .filter_map(|record| Some((record.clone(), after.time_of(record)?)))
        .collect();
    // Each added record is once in `added`, and `after` holds no time on its SOA, so the times
    // hold to the rules of `with_times`. A change that they did not fit would write no time, and
    // the text would then not read as `after`, so the checkpoint takes the export.
    let change = match zone::Times::new(times).and_then(|times| change.clone().with_times(times)) {
        Ok(timed) => timed,
        Err(_) => change,
    };
    // The notes of each record whose notes `after` changed, or cleared. The zone
    // holds no note of its SOA and one note per identity, so they hold to the rules of
    // `with_notes`. Notes that they did not fit would be written by no line, and the text would
    // then not read as `after`, so the checkpoint takes the export.
    let noted = before.noted_to(after);
    match noted.is_empty() {
        true => change,
        false => change.clone().with_notes(noted).unwrap_or(change),
    }
}

/// Whether the text of a checkpoint holds `at_head`: the same records ([`same_records`]), the same
/// time of each served record, by its key, and the same notes of each record, its comment and its
/// expiry time, and the same comment of the SOA. A kept line keeps an `;expires=` mark that a note
/// of the journal cleared, and the record would go at a time that was removed, so that text gives
/// way too. A kept text can hold a comment that the head dropped, or lose one that the head keeps,
/// where the change of the checkpoint does not carry the notes that the head changed. Either gives
/// way to the export. Since rule 11, the change carries them, and `Document::apply` writes them in
/// place. Each comment compares as the export writes it ([`zone::Zone::comment_as_written`]), so a
/// word `;refreshed=` that the export writes as `; refreshed=` after a mark reads back as the same
/// comment. For the checkpoint alone: a thaw, a rollback and the warning of a serial that stays
/// compare records, and a change of times alone is no change of records for them.
pub(crate) fn same_checkpoint_state(one: &Zone, other: &Zone) -> bool {
    let (ones, others) = (one.times(), other.times());
    let (one_notes, other_notes) = (one.notes(), other.notes());
    same_records(one, other)
        && ones.len() == others.len()
        && ones
            .iter()
            .all(|(record, time)| other.time_of(record) == Some(*time))
        && one.soa_comment() == other.soa_comment()
        && one_notes.len() == other_notes.len()
        && one_notes.iter().all(|(record, _)| {
            other.notes_of(record).is_some()
                && one.comment_as_written(record) == other.comment_as_written(record)
                && one.expiry_of(record) == other.expiry_of(record)
        })
}

/// Whether two zones hold the same records and the same ANAME sets.
pub(crate) fn same_records(one: &Zone, other: &Zone) -> bool {
    let ids = |zone: &Zone| {
        zone.holds()
            .map(identity)
            .collect::<std::collections::HashSet<_>>()
    };
    // The records turned off too: a text that lost one, or kept one that the zone no
    // longer holds, is no checkpoint of the zone.
    let off = |zone: &Zone| {
        zone.turned_off()
            .iter()
            .map(identity)
            .collect::<std::collections::HashSet<_>>()
    };
    ids(one) == ids(other) && one.anames() == other.anames() && off(one) == off(other)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use std::path::PathBuf;

    use dns_proto::Serial;

    use super::*;

    const META_TEXT: &str = "name = \"home.arpa\"\nkind = \"primary\"\n";
    const RECORDS_TEXT: &str = "$TTL 300\n\
         @   IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
         @   IN NS  ns.home.arpa.\n\
         ns  IN A   192.168.1.2\n\
         nas IN A   192.168.1.10\n";

    fn set(files: &[(&str, &str)]) -> Result<Zones, ConfigError> {
        let mut parts = BTreeMap::new();
        for (path, text) in files {
            collect(Path::new(path), text, &mut parts)?;
        }
        // The stubs first, as every reader of a set takes them.
        stubs_in(Path::new(""), &parts)?;
        assemble(Path::new(""), parts, Served::Upstream, &Catalogs::default())
    }

    /// How many zones a set holds that no operator wrote, so a count test says what it counts.
    ///
    /// Every set holds the special names of RFC 6761, and `Served::Locally` adds the private
    /// reverse zones. The zone crate owns both lists, so this asks it rather than repeating them.
    fn built_in(served: Served) -> usize {
        Zones::new(Vec::new(), served)
            .expect("the built-in zones alone")
            .len()
    }

    /// The size of a set holding the one zone these tests write, which is at `home.arpa`.
    ///
    /// The same as the built-in count, because this build serves `home.arpa` itself and an
    /// operator's zone at that name replaces the built-in one rather than joining it.
    fn with_one_zone(served: Served) -> usize {
        built_in(served)
    }

    fn pair(id: &str) -> [(String, &'static str); 2] {
        [
            (format!("{DIR}/{id}/{META}"), META_TEXT),
            (format!("{DIR}/{id}/{RECORDS}"), RECORDS_TEXT),
        ]
    }

    /// `zone.toml` with `name = "corp.example"` and these lines after it.
    fn meta_of(lines: &str) -> raw::Zone {
        let text = format!("name = \"corp.example\"\n{lines}");
        toml::from_str(&text).expect("a zone.toml that parses")
    }

    /// The setting and the text of the refusal of `lines` by [`validate_meta`].
    fn refusal_of(lines: &str) -> (Option<String>, String) {
        let refused = validate_meta(&meta_of(lines), Path::new(META)).expect_err("a refusal");
        (refused.setting.clone(), refused.to_string())
    }

    /// The stub zones of a set are read with the rules of their routes, a static stub from its
    /// `records.zone` and one that learns its servers with its primaries, and the primaries of the
    /// set are left to the zones.
    #[test]
    fn the_stubs_of_a_set_are_read_with_their_rules() {
        let files = [
            (
                format!("{DIR}/corp-example/{META}"),
                "name = \"corp.example\"\nkind = \"stub\"\ndnssec = \"insecure\"\n",
            ),
            (
                format!("{DIR}/corp-example/{RECORDS}"),
                "corp.example. 300 IN NS ns.corp.example.\nns.corp.example. 300 IN A 192.0.2.53\n",
            ),
            (
                format!("{DIR}/lab-example/{META}"),
                "name = \"lab.example\"\nkind = \"stub\"\nrebind_protection = false\n",
            ),
            (
                format!("{DIR}/lab-example/{RECORDS}"),
                "lab.example. 300 IN NS ns.lab.example.\nns.lab.example. 300 IN A 192.0.2.9\n",
            ),
            (format!("{DIR}/home-arpa/{META}"), META_TEXT),
            (format!("{DIR}/home-arpa/{RECORDS}"), RECORDS_TEXT),
        ];
        let mut parts = BTreeMap::new();
        for (path, text) in &files {
            collect(Path::new(path), text, &mut parts).expect("a file of a zone");
        }
        let (stubs, rules) = stubs_in(Path::new(""), &parts).expect("two stubs");
        let apexes: Vec<String> = stubs.iter().map(|stub| stub.apex().to_string()).collect();
        assert_eq!(apexes, ["corp.example.", "lab.example."]);
        assert!(matches!(stubs[0].source(), zone::StubSource::Static(_)));
        assert!(matches!(stubs[1].source(), zone::StubSource::Static(_)));
        assert_eq!(
            rules[0].dnssec(),
            &tadoru_core::Dnssec::Insecure { note: None }
        );
        assert!(rules[0].rebind_protection());
        assert_eq!(rules[1].dnssec(), &tadoru_core::Dnssec::Validate);
        assert!(!rules[1].rebind_protection());
        let learned = format!("{DIR}/lab-example/{META}");
        let mut parts = BTreeMap::new();
        let text = "name = \"lab.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n";
        collect(Path::new(&learned), text, &mut parts).expect("a file of a zone");
        let (stubs, _) = stubs_in(Path::new(""), &parts).expect("a learned stub");
        let primaries: &[std::net::SocketAddr] = match stubs[0].source() {
            zone::StubSource::Learned { primaries } => primaries,
            zone::StubSource::Static(_) => panic!("a static stub"),
        };
        assert_eq!(primaries, ["192.0.2.9:53".parse().unwrap()]);
    }

    /// A refusal of the set of stubs names the `zone.toml` of the stub it is about.
    #[test]
    fn a_refusal_of_the_stubs_names_the_stub() {
        let zones = set(&[
            (&format!("{DIR}/home-arpa/{META}"), META_TEXT),
            (&format!("{DIR}/home-arpa/{RECORDS}"), RECORDS_TEXT),
        ])
        .expect("a zone");
        let text = "home.arpa. 300 IN NS ns.home.arpa.\nns.home.arpa. 300 IN A 192.0.2.53\n";
        let servers =
            zone::StubServers::read(&Name::from_text("home.arpa").unwrap(), text).expect("a stub");
        let stub = zone::StubZone::new(
            ZoneId::new("home-stub").expect("an id"),
            Name::from_text("home.arpa").unwrap(),
            true,
            zone::StubSource::Static(servers),
        )
        .expect("a stub zone");
        let error = zone::Stubs::new(vec![stub], &zones).expect_err("a stub at a zone");
        let refused = stub_set_refused(Path::new("/config"), &error);
        assert_eq!(
            refused.file,
            Path::new("/config").join(DIR).join("home-stub").join(META)
        );
    }

    /// `kind` reads as a primary where it is left out or says so, and as a stub where it says so.
    /// Another word is refused with the words there are, `secondary` among them. The tests of a
    /// secondary are in `secondary_tests.rs`.
    #[test]
    fn the_kind_of_a_zone_is_read() {
        let kind = |lines: &str| {
            validate_meta(&meta_of(lines), Path::new(META))
                .expect("a kind that reads")
                .kind()
                .clone()
        };
        assert_eq!(kind(""), ZoneKind::Primary);
        assert_eq!(kind("kind = \"primary\"\n"), ZoneKind::Primary);
        assert_eq!(
            kind("kind = \"stub\"\n"),
            ZoneKind::Stub(Stub {
                source: StubSource::Static,
                dnssec: tadoru_core::Dnssec::Validate,
                rebind_protection: true,
            })
        );
        let (setting, said) = refusal_of("kind = \"master\"\n");
        assert_eq!(setting.as_deref(), Some("kind"));
        assert!(
            said.contains("\"local_root\" and \"secondary_catalog\""),
            "{said}"
        );
    }

    /// The keys of a stub: `primaries` as the addresses of a `[[forward]]`, eight at most,
    /// `dnssec` with its two words, and `rebind_protection`. Each mistake names its key.
    #[test]
    fn the_keys_of_a_stub_are_checked() {
        let stub = |lines: &str| {
            let checked = validate_meta(
                &meta_of(&format!("kind = \"stub\"\n{lines}")),
                Path::new(META),
            )
            .expect("a stub that reads");
            match checked.kind() {
                ZoneKind::Stub(stub) => stub.clone(),
                other => panic!("a stub read as {other:?}"),
            }
        };
        let primaries = |stub: &Stub| -> Vec<std::net::SocketAddr> {
            match stub.source() {
                StubSource::Learned(primaries) => primaries.iter().copied().collect(),
                StubSource::Static => Vec::new(),
            }
        };
        let learned = stub("primaries = [\"10.0.0.53\", \"[2001:db8::53]:5353\"]\n");
        assert_eq!(
            primaries(&learned),
            [
                "10.0.0.53:53".parse::<std::net::SocketAddr>().unwrap(),
                "[2001:db8::53]:5353".parse().unwrap(),
            ]
        );
        let list = |count: u8| {
            (1..=count)
                .map(|n| format!("\"10.0.0.{n}\""))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let eight = stub(&format!("primaries = [{}]\n", list(8)));
        assert_eq!(
            primaries(&eight).len(),
            8,
            "eight is the most, and it reads"
        );
        assert_eq!(
            stub("dnssec = \"insecure\"\nrebind_protection = false\n"),
            Stub {
                source: StubSource::Static,
                dnssec: tadoru_core::Dnssec::Insecure { note: None },
                rebind_protection: false,
            }
        );

        for (lines, key, words) in [
            ("primaries = []\n", "primaries", "holds no address"),
            (
                &format!("primaries = [{}]\n", list(9)) as &str,
                "primaries",
                "holds 9 addresses",
            ),
            (
                "primaries = [\"tls://10.0.0.53\"]\n",
                "primaries[0]",
                "plain DNS",
            ),
            (
                "primaries = [\"10.0.0.53\", \"0.0.0.0\"]\n",
                "primaries[1]",
                "every address",
            ),
            (
                "primaries = [\"10.0.0.53:0\"]\n",
                "primaries[0]",
                "port zero",
            ),
            (
                "primaries = [\"ns.corp.example\"]\n",
                "primaries[0]",
                "is not an address",
            ),
            ("dnssec = \"off\"\n", "dnssec", "validate or insecure"),
            (
                "[update]\n[[update.allow]]\nfrom = [\"192.0.2.1\"]\nnames = [\"corp.example\"]\n",
                "update",
                "takes no update",
            ),
        ] {
            let (setting, said) = refusal_of(&format!("kind = \"stub\"\n{lines}"));
            assert_eq!(setting.as_deref(), Some(key), "{lines}: {said}");
            assert!(said.contains(words), "{lines}: {said}");
        }
    }

    /// A primary of a stub written as a URL is refused with its scheme and host alone, never a
    /// user, a password, a path or a query, whatever its scheme and the case of it. A plain address
    /// that does not read keeps its text, which is no URL. Break: a URL of another scheme than tls,
    /// https and quic left to the check of an address, which quotes it whole.
    #[test]
    fn a_stub_primary_url_shows_its_scheme_and_host_alone() {
        for (url, shown) in [
            (
                "tls://user:hunter2@192.0.2.1/hunter2?k=hunter2",
                "tls://192.0.2.1",
            ),
            ("TLS://user:hunter2@192.0.2.1/x", "tls://192.0.2.1"),
            (
                "HTTPS://user:hunter2@ns.example/hunter2",
                "https://ns.example",
            ),
            (
                "http://user:hunter2@example.test/private?token=hunter2",
                "http://example.test",
            ),
            ("ftp://example.test/hunter2", "ftp://example.test"),
            (
                "quic://[2001:db8::53]:853/%68unter2",
                "quic://[2001:db8::53]:853",
            ),
            (
                "gopher://exa%6Dple.test/hunter2",
                "a URL that does not read",
            ),
        ] {
            let (setting, said) =
                refusal_of(&format!("kind = \"stub\"\nprimaries = [\"{url}\"]\n"));
            assert_eq!(setting.as_deref(), Some("primaries[0]"), "{said}");
            assert!(said.contains(&format!("{shown} is a URL")), "{url}: {said}");
            assert!(!said.contains("hunter2"), "{url}: {said}");
        }
        let (_, said) = refusal_of("kind = \"stub\"\nprimaries = [\"192.0.2.999\"]\n");
        assert!(said.contains("192.0.2.999"), "{said}");
    }

    /// A key of a stub on a primary is refused, because nothing reads it there.
    #[test]
    fn a_key_of_a_stub_on_a_primary_is_refused() {
        for (lines, key) in [
            ("primaries = [\"10.0.0.53\"]\n", "primaries"),
            ("dnssec = \"insecure\"\n", "dnssec"),
            ("rebind_protection = false\n", "rebind_protection"),
        ] {
            for kind in ["", "kind = \"primary\"\n"] {
                let (setting, said) = refusal_of(&format!("{kind}{lines}"));
                assert_eq!(setting.as_deref(), Some(key), "{lines}: {said}");
                assert!(said.contains("a key of a stub zone"), "{said}");
            }
        }
    }

    /// `enabled` is read, on unless set.
    #[test]
    fn enabled_reads() {
        let checked = |lines: &str| {
            validate_meta(&meta_of(lines), Path::new(META)).expect("a zone.toml that reads")
        };
        assert!(checked("").enabled());
        assert!(checked("enabled = true\n").enabled());
        assert!(!checked("enabled = false\n").enabled());
    }

    /// The kind decides the files of a zone. A stub that learns its servers holds no `records.zone`
    /// and no other master file, and a primary or a static stub holds a `records.zone`. A learned
    /// stub with `zone.toml` alone reads, from the set as from `check_file`.
    #[test]
    fn the_kind_decides_the_files_of_a_zone() {
        let meta = format!("{DIR}/corp/{META}");
        let records = format!("{DIR}/corp/{RECORDS}");
        let included = format!("{DIR}/corp/hosts.zone");
        let refused = |files: &[(&str, &str)]| set(files).expect_err("a refusal");
        let learned = "name = \"corp.example\"\nkind = \"stub\"\nprimaries = [\"10.0.0.53\"]\n";
        let with_records = refused(&[(&meta, learned), (&records, RECORDS_TEXT)]);
        assert_eq!(with_records.file, Path::new(&records));
        assert!(
            with_records.to_string().contains("beside primaries"),
            "{with_records}"
        );
        let with_another = refused(&[(&meta, learned), (&included, "@ IN NS ns\n")]);
        assert_eq!(with_another.file, Path::new(&included), "{with_another}");
        assert!(
            with_another.to_string().contains("is a master file"),
            "{with_another}"
        );
        set(&[(&meta, learned)]).expect("a learned stub with zone.toml alone");
        let missing = refused(&[(&meta, "name = \"corp.example\"\nkind = \"stub\"\n")]);
        assert_eq!(missing.file, Path::new(&records), "{missing}");
        assert!(
            missing
                .to_string()
                .contains("a stub with no primaries keeps"),
            "{missing}"
        );
        let missing = refused(&[(&meta, "name = \"corp.example\"\n")]);
        assert!(
            missing
                .to_string()
                .contains("a zone is zone.toml with records.zone"),
            "{missing}"
        );
        crate::check_file(Path::new(&meta), learned).expect("a learned stub");
    }

    /// A static stub reads and checks its `records.zone`, and a mistake in it is refused with its
    /// line. A master file beside it is refused, as an `$INCLUDE` in it is. A file that reads is a
    /// stub of the set, served apart from the zones.
    #[test]
    fn a_static_stub_is_read_and_checked() {
        let meta = format!("{DIR}/corp/{META}");
        let records = format!("{DIR}/corp/{RECORDS}");
        let stub = "name = \"corp.example\"\nkind = \"stub\"\n";
        let servers = "$TTL 300\n@ IN NS dc1\ndc1 IN A 10.0.0.53\n";
        let refused = |text: &str| set(&[(&meta, stub), (&records, text)]).expect_err("a refusal");

        // Each refusal of a record names the file and the line where the record starts.
        let of_no_server = refused(&format!("{servers}www IN A 10.0.0.80\n"));
        assert_eq!(
            (of_no_server.file.as_path(), of_no_server.line),
            (Path::new(&records), Some(4))
        );
        assert_eq!(
            of_no_server.problem,
            "the stub holds an address of www.corp.example., and no NS record of corp.example. \
             names it. Name it in an NS record, or delete the address"
        );
        let other = refused(&format!("{servers}www IN TXT x\n"));
        assert_eq!(
            (other.file.as_path(), other.line),
            (Path::new(&records), Some(4))
        );
        assert_eq!(
            other.problem,
            "the stub holds a TXT record at www.corp.example., and a stub holds the NS set of its \
             apex and the A and AAAA records of its servers alone"
        );
        let outside = refused(&format!("{servers}ns.elsewhere.example. IN A 192.0.2.1\n"));
        assert_eq!(outside.line, Some(4), "{outside}");
        assert!(outside.problem.contains("outside the zone"), "{outside}");
        let line = refused(&format!("{servers}dc1 IN A 300.0.0.1\n"));
        assert_eq!(
            (line.file.as_path(), line.line),
            (Path::new(&records), Some(4))
        );
        let include = refused(&format!("{servers}$INCLUDE more.zone\n"));
        assert_eq!(include.line, Some(4), "{include}");
        assert!(include.problem.starts_with("a stub holds"), "{include}");
        let beside = set(&[
            (&meta, stub),
            (&records, servers),
            (&format!("{DIR}/corp/more.zone"), servers),
        ])
        .expect_err("a master file beside");
        assert!(beside.to_string().contains("static stub holds"), "{beside}");

        let zones = set(&[(&meta, stub), (&records, servers)]).expect("a static stub is served");
        assert_eq!(
            zones.len(),
            built_in(Served::Upstream),
            "a stub is no zone of the set"
        );
    }

    /// A zone turned off is read and checked as any zone, and stays in the set turned off: its
    /// records are there, and a record that does not read is refused.
    #[test]
    fn a_zone_turned_off_is_read_and_kept_turned_off() {
        let off = "name = \"home.arpa\"\nenabled = false\n";
        let meta = format!("{DIR}/home/{META}");
        let records = format!("{DIR}/home/{RECORDS}");
        let zones = set(&[(&meta, off), (&records, RECORDS_TEXT)]).expect("a zone turned off");
        let home = zones
            .iter()
            .find(|zone| zone.id().as_str() == "home")
            .expect("the zone stays in the set");
        assert!(!home.enabled());
        assert_eq!(home.records(), 4, "with its records");
        let nas = dns_proto::Name::from_text("nas.home.arpa").expect("a name");
        assert_eq!(
            zones.covering(&nas).map(Zone::origin),
            Some(zone::Origin::BuiltIn),
            "the built-in home.arpa answers"
        );
        let broken = format!("{RECORDS_TEXT}printer IN A 300.1.1.1\n");
        let refused = set(&[(&meta, off), (&records, &broken)]).expect_err("a refusal");
        assert_eq!(refused.file, Path::new(&records), "{refused}");
        assert!(crate::check_file(Path::new(&meta), off).is_ok());
    }

    /// What `run` logs at the level of a warning and above.
    pub(crate) fn logged(run: impl FnOnce()) -> String {
        let (dispatch, read) = capture();
        tracing::dispatcher::with_default(&dispatch, run);
        read()
    }

    /// A dispatcher that keeps what is logged at the level of a warning and above, for a test that
    /// logs from more than one thread, and a reader of what it kept so far.
    pub(crate) fn capture() -> (tracing::Dispatch, impl Fn() -> String) {
        use std::sync::{Arc, Mutex};

        /// Somewhere to keep what was logged, so the test can read it.
        #[derive(Clone, Default)]
        struct Kept(Arc<Mutex<Vec<u8>>>);

        impl std::io::Write for Kept {
            fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend_from_slice(buffer);
                Ok(buffer.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
            type Writer = Self;

            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        // A second dispatcher alive for the whole test binary. With one dispatcher registered,
        // `tracing` reads the interest of a callsite that it meets for the first time from the
        // default of the thread that meets it. Another test thread, with no subscriber, can meet a
        // callsite of this test first while it logs, and the callsite then reads as never wanted.
        // With two, the interest comes from every dispatcher alive, this one included
        // (`Kept::subscriber` of `crates/tasks/src/aname.rs` holds it the same way).
        static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
            tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
        });
        std::sync::LazyLock::force(&SECOND);
        let kept = Kept::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(kept.clone())
            .with_max_level(tracing::Level::WARN)
            .finish();
        let read = move || {
            String::from_utf8_lossy(
                &kept
                    .0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone(),
            )
            .into_owned()
        };
        (tracing::Dispatch::new(subscriber), read)
    }

    /// A warning of a zone goes to the log of the read, with the file it is about. The zone is
    /// served, so the log is the one place an operator learns of it.
    #[test]
    fn a_zone_warning_is_logged() {
        // `ns.lab` sits inside the cut with no address, beside a server that a resolver reaches.
        let records = format!("{RECORDS_TEXT}lab IN NS ns.lab\nlab IN NS ns.elsewhere.example.\n");
        let logged = logged(|| {
            set(&[
                (&format!("{DIR}/home-arpa/{META}"), META_TEXT),
                (&format!("{DIR}/home-arpa/{RECORDS}"), &records),
            ])
            .expect("a cut that a resolver can follow");
        });
        assert!(logged.contains("WARN"), "{logged}");
        assert!(logged.contains("ns.lab.home.arpa."), "{logged}");
        assert!(logged.contains(RECORDS), "{logged} names the file");
    }

    /// The quiet read of a zone gives the zone with its warnings and logs none of them, where the
    /// read for the server logs each.
    #[test]
    fn a_quiet_read_logs_no_warning() {
        let records = format!("{RECORDS_TEXT}note IN TXT a\\");
        let mut parts = BTreeMap::new();
        for (path, text) in [
            (format!("{DIR}/home-arpa/{META}"), META_TEXT),
            (format!("{DIR}/home-arpa/{RECORDS}"), records.as_str()),
        ] {
            collect(Path::new(&path), text, &mut parts).expect("a file of a zone");
        }
        let id = ZoneId::new("home-arpa").expect("an id");
        let parts = &parts[&id];
        let mut quiet = None;
        let logged_quietly = logged(|| quiet = Some(one_quietly(Path::new(""), &id, parts)));
        let warnings = quiet.expect("a read").expect("a zone").warnings().len();
        assert_eq!(warnings, 1);
        assert!(!logged_quietly.contains("WARN"), "{logged_quietly}");
        let logged_aloud = logged(|| {
            one(Path::new(""), &id, parts).expect("a zone");
        });
        assert!(logged_aloud.contains("ends on line 6"), "{logged_aloud}");
    }

    /// A stub is read once where a set is read, so a warning of its servers is logged once.
    #[test]
    fn a_warning_of_a_stub_is_logged_once() {
        let logged = logged(|| {
            set(&[
                (
                    &format!("{DIR}/corp/{META}"),
                    "name = \"corp.example\"\nkind = \"stub\"\n",
                ),
                (
                    &format!("{DIR}/corp/{RECORDS}"),
                    "$TTL 300\n@ IN NS dc1\n@ IN NS dc2\ndc1 IN A 10.0.0.53\n",
                ),
            ])
            .expect("a static stub");
        });
        assert_eq!(logged.matches("dc2.corp.example.").count(), 1, "{logged}");
    }

    #[test]
    fn the_two_files_of_one_zone_become_one_zone() {
        let zones = set(&[
            (&format!("{DIR}/home-arpa/{META}"), META_TEXT),
            (&format!("{DIR}/home-arpa/{RECORDS}"), RECORDS_TEXT),
        ])
        .expect("a zone of two files");
        assert_eq!(zones.len(), with_one_zone(Served::Upstream));
        let zone = zones.iter().next().expect("the one zone");
        assert_eq!(zone.id().as_str(), "home-arpa");
        assert_eq!(zone.apex().to_string(), "home.arpa.");
        assert_eq!(zone.records(), 4);
    }

    /// The directory is the identity and the field is the name, so the two differ on purpose.
    #[test]
    fn the_directory_names_the_zone_and_the_field_names_what_it_answers_for() {
        let zones = set(&[
            (&format!("{DIR}/anything/{META}"), "name = \"home.arpa\"\n"),
            (&format!("{DIR}/anything/{RECORDS}"), RECORDS_TEXT),
        ])
        .expect("an id that is not the name");
        let zone = zones.iter().next().expect("the one zone");
        assert_eq!(zone.id().as_str(), "anything");
        assert_eq!(zone.apex().to_string(), "home.arpa.");
    }

    #[test]
    fn a_zone_with_one_of_its_two_files_is_refused() {
        let missing_records = set(&[(&format!("{DIR}/home-arpa/{META}"), META_TEXT)])
            .expect_err("a zone with no records");
        assert!(
            missing_records.to_string().contains(RECORDS),
            "{missing_records}"
        );

        let missing_meta = set(&[(&format!("{DIR}/home-arpa/{RECORDS}"), RECORDS_TEXT)])
            .expect_err("records with no zone");
        assert!(missing_meta.to_string().contains(META), "{missing_meta}");
    }

    #[test]
    fn two_zones_with_one_name_are_refused_and_the_message_names_both() {
        let mut files: Vec<(String, &str)> = Vec::new();
        files.extend(pair("home-arpa"));
        files.extend(pair("home-arpa-again"));
        let borrowed: Vec<(&str, &str)> = files
            .iter()
            .map(|(path, text)| (path.as_str(), *text))
            .collect();
        let refused = set(&borrowed).expect_err("one name in two directories");
        let text = refused.to_string();
        assert!(text.contains("home-arpa"), "{text}");
        assert!(text.contains("home-arpa-again"), "{text}");
    }

    #[test]
    fn a_zone_that_is_not_a_name_names_the_setting() {
        let refused = set(&[
            (&format!("{DIR}/home-arpa/{META}"), "name = \"..\"\n"),
            (&format!("{DIR}/home-arpa/{RECORDS}"), RECORDS_TEXT),
        ])
        .expect_err("a name that is not one");
        assert_eq!(refused.setting.as_deref(), Some("name"));
    }

    #[test]
    fn a_zone_for_the_root_is_refused() {
        let refused = set(&[
            (&format!("{DIR}/root/{META}"), "name = \".\"\n"),
            (&format!("{DIR}/root/{RECORDS}"), RECORDS_TEXT),
        ])
        .expect_err("a zone for the root");
        assert_eq!(refused.setting.as_deref(), Some("name"));
        assert!(refused.to_string().contains("every name"), "{refused}");
    }

    /// A zone at `localhost`, or under it, is refused while `zone.toml` is read.
    ///
    /// `Zones::new` refuses it as well, and that refusal names the config root because it is
    /// about the set. Review found `tadoru config validate` on the directory passing, because
    /// that call checks one zone and never builds the set. The message an operator meets now
    /// names the file that holds the mistake, whichever call finds it.
    #[test]
    fn a_zone_at_localhost_is_refused_by_the_file_it_is_in() {
        for apex in ["localhost", "db.localhost", "LocalHost"] {
            let meta = format!("name = {apex:?}\n");
            let refused = set(&[
                (&format!("{DIR}/mine/{META}"), &meta),
                (&format!("{DIR}/mine/{RECORDS}"), RECORDS_TEXT),
            ])
            .expect_err("a zone at localhost");
            assert_eq!(refused.setting.as_deref(), Some("name"), "{apex}");
            assert!(refused.file.ends_with(META), "{refused}");
            assert!(refused.to_string().contains("loopback"), "{refused}");
        }
    }

    /// The same refusal reaches `tadoru config validate <directory>`, which builds no set.
    /// A zone at `onion` is refused, and the message says where a Tor resolver goes instead.
    ///
    /// RFC 7686 section 2 item 6 says an operator must not configure a server as authoritative for
    /// that name. A `[[forward]]` is the way to reach a resolver that speaks Tor, which is what item
    /// 4 calls being adapted to it, so the refusal names that instead of leaving the operator stuck.
    #[test]
    fn a_zone_at_onion_is_refused_and_names_the_forward() {
        for text in ["onion", "shop.onion", "ONION"] {
            let raw = raw::Zone {
                name: Some(String::from(text)),
                ..raw::Zone::default()
            };
            let refused = validate_meta(&raw, Path::new(META)).expect_err("onion is not a zone");
            assert_eq!(refused.setting.as_deref(), Some("name"), "{text}");
            let said = refused.to_string();
            assert!(said.contains("onion"), "{said}");
            assert!(said.contains("[[forward]]"), "{said}");
        }
        // `local` is not refused, because RFC 6762 offers the override a zone there is.
        let raw = raw::Zone {
            name: Some(String::from("printer.local")),
            ..raw::Zone::default()
        };
        assert!(validate_meta(&raw, Path::new(META)).is_ok());
    }

    /// A zone at `resolver.arpa` or under it is refused, in any case.
    #[test]
    fn a_zone_at_resolver_arpa_is_refused() {
        for text in ["resolver.arpa", "_dns.resolver.arpa", "Resolver.ARPA"] {
            let raw = raw::Zone {
                name: Some(String::from(text)),
                ..raw::Zone::default()
            };
            let refused =
                validate_meta(&raw, Path::new(META)).expect_err("resolver.arpa is not a zone");
            assert_eq!(refused.setting.as_deref(), Some("name"), "{text}");
            let said = refused.to_string();
            assert!(said.contains("resolver.arpa"), "{said}");
            assert!(said.contains("encrypted endpoints"), "{said}");
        }
        // The rest of `arpa` is not reserved.
        let raw = raw::Zone {
            name: Some(String::from("other.arpa")),
            ..raw::Zone::default()
        };
        assert!(validate_meta(&raw, Path::new(META)).is_ok());
    }

    /// The rules of the records of a set wait for its check. An MX of `lab.test` at
    /// `files.home.arpa`, which `home.arpa` holds as an alias, passes `assemble_unchecked`, and
    /// the check refuses it, as `assemble` does. The rules of the names run at once: two zones at
    /// one apex are refused by `assemble_unchecked` itself.
    #[test]
    fn an_unchecked_set_leaves_the_rules_of_the_records_to_its_check() {
        fn parts_of(files: &[(String, String)]) -> BTreeMap<ZoneId, Parts<'_>> {
            let mut parts = BTreeMap::new();
            for (path, text) in files {
                collect(Path::new(path), text, &mut parts).unwrap();
            }
            parts
        }
        let lab_meta = "name = \"lab.test\"\nkind = \"primary\"\n";
        let lab = "$TTL 300\n@ IN SOA ns.lab.test. admin.lab.test. ( 1 3600 600 604800 300 )\n\
                   @ IN NS ns.lab.test.\nns IN A 192.168.1.3\n@ IN MX 10 files.home.arpa.\n";
        let files = vec![
            (format!("{DIR}/home-arpa/{META}"), META_TEXT.to_string()),
            (
                format!("{DIR}/home-arpa/{RECORDS}"),
                format!("{RECORDS_TEXT}files IN CNAME nas\n"),
            ),
            (format!("{DIR}/lab-test/{META}"), lab_meta.to_string()),
            (format!("{DIR}/lab-test/{RECORDS}"), lab.to_string()),
        ];
        let (root, built) = (Path::new(""), Catalogs::default());
        let unchecked = assemble_unchecked(root, parts_of(&files), Served::Upstream, &built)
            .expect("the rules of the names pass");
        let refused = unchecked.check().expect_err("an MX at an alias");
        assert!(refused.to_string().contains("is an alias"), "{refused}");
        let whole =
            assemble(root, parts_of(&files), Served::Upstream, &built).expect_err("the same MX");
        assert!(whole.to_string().contains("is an alias"), "{whole}");
        let twin = vec![
            files[0].clone(),
            files[1].clone(),
            (format!("{DIR}/twin/{META}"), META_TEXT.to_string()),
            (format!("{DIR}/twin/{RECORDS}"), RECORDS_TEXT.to_string()),
        ];
        let error = assemble_unchecked(root, parts_of(&twin), Served::Upstream, &built)
            .expect_err("two zones at one apex");
        assert!(error.to_string().contains("home.arpa"), "{error}");
    }

    #[test]
    fn check_one_refuses_a_target_that_is_an_alias_inside_the_zone() {
        let dir = tempfile::tempdir().unwrap();
        let directory = dir.path().join(DIR).join("home");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(META), META_TEXT).unwrap();
        std::fs::write(
            directory.join(RECORDS),
            format!("{RECORDS_TEXT}files IN CNAME nas\n@ IN MX 10 files\n"),
        )
        .unwrap();
        let refused = check_one(&directory).expect_err("an MX target that is an alias");
        assert!(refused.to_string().contains("is an alias"), "{refused}");
        std::fs::write(
            directory.join(RECORDS),
            format!("{RECORDS_TEXT}@ IN MX 10 nas\n"),
        )
        .unwrap();
        check_one(&directory).expect("an MX target that is a host");
    }

    #[test]
    fn check_one_refuses_a_zone_at_localhost() {
        let dir = tempfile::tempdir().unwrap();
        let directory = dir.path().join(DIR).join("mine");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(META), "name = \"localhost\"\n").unwrap();
        // Every address in it is loopback, so the records alone hold no mistake.
        std::fs::write(
            directory.join(RECORDS),
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n@ IN A 127.0.0.1\n",
        )
        .unwrap();
        let refused = check_one(&directory).expect_err("a zone at localhost");
        assert_eq!(refused.setting.as_deref(), Some("name"), "{refused}");
    }

    /// `tadoru config validate` of a zone directory refuses a backslash at the very end of any
    /// `.zone` file in it, read by the zone or not yet, with the file and the line, though the zone
    /// loads it. Two backslashes pass.
    #[test]
    fn check_one_refuses_a_backslash_at_the_end_of_a_zone_file() {
        let dir = tempfile::tempdir().unwrap();
        let directory = dir.path().join(DIR).join("home");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(META), META_TEXT).unwrap();
        let ended = format!("{RECORDS_TEXT}note IN TXT a\\");
        std::fs::write(directory.join(RECORDS), &ended).unwrap();
        let refused = check_one(&directory).expect_err("a backslash at the end");
        assert_eq!(refused.file, directory.join(RECORDS));
        assert_eq!(refused.line, Some(6));
        assert!(
            refused
                .problem
                .starts_with("the file ends in a backslash that escapes nothing"),
            "{refused}"
        );
        std::fs::write(directory.join(RECORDS), format!("{ended}\\")).unwrap();
        check_one(&directory).expect("an escaped backslash");
        std::fs::write(directory.join("spare.zone"), "spare IN A 192.0.2.8\\").unwrap();
        let refused = check_one(&directory).expect_err("a file that no line reads");
        assert_eq!(
            (refused.file, refused.line),
            (directory.join("spare.zone"), Some(1))
        );
        // An error before the end hides nothing.
        let earlier = "bad IN TXT \"open\nspare IN A 192.0.2.8\\";
        std::fs::write(directory.join("spare.zone"), earlier).unwrap();
        let refused = check_one(&directory).expect_err("an earlier error");
        assert_eq!(
            (refused.file, refused.line),
            (directory.join("spare.zone"), Some(2))
        );
    }

    /// `tadoru config validate` of a zone directory refuses a backslash right before a CRLF line end
    /// in any of its `.zone` files, read by the zone or not, as the text that a command brings.
    /// The same file with `\013` passes.
    #[test]
    fn check_one_refuses_a_backslash_before_a_crlf_line_end() {
        let dir = tempfile::tempdir().unwrap();
        let directory = dir.path().join(DIR).join("home");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(META), META_TEXT).unwrap();
        std::fs::write(directory.join(RECORDS), RECORDS_TEXT).unwrap();
        std::fs::write(directory.join("spare.zone"), "spare IN TXT a\\\r\n").unwrap();
        let refused = check_one(&directory).expect_err("a file that no line reads");
        assert_eq!(
            (refused.file, refused.line, refused.problem.as_str()),
            (
                directory.join("spare.zone"),
                Some(1),
                "a backslash escapes the end of the line"
            )
        );
        std::fs::write(directory.join("spare.zone"), "spare IN TXT a\\013\r\n").unwrap();
        check_one(&directory).expect("a decimal escape");
        // A backslash before an LF too, at the first line of either line end.
        let both = "ok IN A 192.0.2.8\nspare IN TXT a\\\nmore IN TXT b\\\r\n";
        std::fs::write(directory.join("spare.zone"), both).unwrap();
        let refused = check_one(&directory).expect_err("both line ends");
        assert_eq!(
            (refused.file, refused.line),
            (directory.join("spare.zone"), Some(2))
        );
        // A `records.zone` that the zone reads, with the CRLF case on line 6 and an LF case on line
        // 7: the reader would refuse line 7, so the check comes first and names line 6.
        std::fs::remove_file(directory.join("spare.zone")).unwrap();
        let read = format!("{RECORDS_TEXT}note IN TXT a\\\r\nmore IN TXT b\\\n");
        std::fs::write(directory.join(RECORDS), read).unwrap();
        let refused = check_one(&directory).expect_err("both line ends in the read file");
        assert_eq!(
            (refused.file, refused.line, refused.problem.as_str()),
            (
                directory.join(RECORDS),
                Some(6),
                "a backslash escapes the end of the line"
            )
        );
    }

    #[test]
    fn a_zone_with_no_name_is_refused() {
        let refused = set(&[
            (&format!("{DIR}/home-arpa/{META}"), "kind = \"primary\"\n"),
            (&format!("{DIR}/home-arpa/{RECORDS}"), RECORDS_TEXT),
        ])
        .expect_err("a zone that does not say what it is called");
        assert_eq!(refused.setting.as_deref(), Some("name"));
    }

    #[test]
    fn a_kind_this_build_does_not_hold_is_refused() {
        let refused = set(&[
            (
                &format!("{DIR}/home-arpa/{META}"),
                "name = \"home.arpa\"\nkind = \"tertiary\"\n",
            ),
            (&format!("{DIR}/home-arpa/{RECORDS}"), RECORDS_TEXT),
        ])
        .expect_err("a kind that is refused");
        assert_eq!(refused.setting.as_deref(), Some("kind"));
        assert!(refused.to_string().contains("secondary"), "{refused}");
    }

    /// A key the build does not know is a typo in one it does, which `deny_unknown_fields` says.
    #[test]
    fn an_unknown_key_in_the_metadata_is_refused() {
        let refused = set(&[
            (
                &format!("{DIR}/home-arpa/{META}"),
                "name = \"home.arpa\"\nprimary = true\n",
            ),
            (&format!("{DIR}/home-arpa/{RECORDS}"), RECORDS_TEXT),
        ])
        .expect_err("a key this build does not read");
        assert!(refused.to_string().contains("primary"), "{refused}");
    }

    /// Each of the three limits refuses a set here, with its number in the message.
    ///
    /// The numbers are `zone`'s and the refusals are its own. What this holds is that the
    /// validation pass reaches all three, so a set past one of them stops a revision rather
    /// than the start that follows it.
    #[test]
    fn each_of_the_three_limits_refuses_a_set() {
        // More zones than this build holds. Each one is its own name, or the pair refusal
        // would fire first.
        // The texts first, because the parts borrow them.
        let texts: Vec<(String, String, String)> = (0..=zone::MAX_ZONES)
            .map(|number| {
                let name = format!("z{number}.test");
                (
                    format!("zone-{number}"),
                    format!("name = {name:?}\n"),
                    format!(
                        "$TTL 300\n\
                         @ IN SOA ns.{name}. admin.{name}. ( 1 3600 600 604800 300 )\n\
                         @ IN NS  ns.{name}.\n"
                    ),
                )
            })
            .collect();
        let mut parts = BTreeMap::new();
        for (id, meta, records) in &texts {
            collect(Path::new(&format!("{DIR}/{id}/{META}")), meta, &mut parts)
                .expect("a zone file");
            collect(
                Path::new(&format!("{DIR}/{id}/{RECORDS}")),
                records,
                &mut parts,
            )
            .expect("a records file");
        }
        let refused = assemble(Path::new(""), parts, Served::Upstream, &Catalogs::default())
            .expect_err("one zone past the limit");
        assert!(
            refused.to_string().contains(&zone::MAX_ZONES.to_string()),
            "{refused}"
        );

        // More records in one zone than the limit, and more names than the limit. Both are
        // the master file's own count, so one long file reaches whichever comes first.
        let mut records = String::from(RECORDS_TEXT);
        for number in 0..=zone::MAX_RECORDS {
            records.push_str(&format!("h{number} IN A 192.168.1.1\n"));
        }
        let refused = set(&[
            (&format!("{DIR}/home-arpa/{META}"), META_TEXT),
            (&format!("{DIR}/home-arpa/{RECORDS}"), &records),
        ])
        .expect_err("a zone past the record limit");
        assert!(
            refused.to_string().contains(&zone::MAX_RECORDS.to_string()),
            "{refused}"
        );

        // More names than the limit, from a legal number of records. Every label above an
        // owner is a name of the zone, so a deep file names far more than it writes. Each line
        // below names ten.
        let mut deep = String::from(RECORDS_TEXT);
        for number in 0..=zone::MAX_NAMES / 10 {
            deep.push_str(&format!("a.b.c.d.e.f.g.h.i.j{number} IN A 192.168.1.1\n"));
        }
        let refused = set(&[
            (&format!("{DIR}/home-arpa/{META}"), META_TEXT),
            (&format!("{DIR}/home-arpa/{RECORDS}"), &deep),
        ])
        .expect_err("a zone past the name limit");
        assert!(
            refused.to_string().contains(&zone::MAX_NAMES.to_string()),
            "{refused}"
        );
    }

    /// The line is what somebody needs to fix the file, so it is a field rather than prose.
    #[test]
    fn a_refused_line_of_the_master_file_carries_its_line_number() {
        let records = format!("{RECORDS_TEXT}printer IN A not-an-address\n");
        let refused = set(&[
            (&format!("{DIR}/home-arpa/{META}"), META_TEXT),
            (&format!("{DIR}/home-arpa/{RECORDS}"), &records),
        ])
        .expect_err("an address that is not one");
        assert_eq!(refused.line, Some(6));
        assert!(refused.file.ends_with(RECORDS), "{:?}", refused.file);
    }

    /// A zone of several files, on the path of a file set: `records.zone` includes `iot.zone`, and
    /// a refusal in the included file names that file and its own line.
    #[test]
    fn an_included_file_reads_and_a_refusal_names_it() {
        let records = format!("{RECORDS_TEXT}$INCLUDE iot.zone iot\n");
        let iot = "plug IN A 192.168.2.1\n";
        let zones = set(&[
            (&format!("{DIR}/home-arpa/{META}"), META_TEXT),
            (&format!("{DIR}/home-arpa/{RECORDS}"), &records),
            (&format!("{DIR}/home-arpa/iot.zone"), iot),
        ])
        .expect("a zone of three files");
        let zone = zones.iter().next().expect("the one zone");
        assert_eq!(zone.records(), 5, "the record of iot.zone counts");
        assert!(zone.warnings().is_empty(), "{:?}", zone.warnings());

        let iot = "plug IN A 192.168.2.1\nlamp IN A not-an-address\n";
        let refused = set(&[
            (&format!("{DIR}/home-arpa/{META}"), META_TEXT),
            (&format!("{DIR}/home-arpa/{RECORDS}"), &records),
            (&format!("{DIR}/home-arpa/iot.zone"), iot),
        ])
        .expect_err("an address that is not one");
        assert_eq!(refused.line, Some(2));
        assert!(
            refused.file.ends_with("home-arpa/iot.zone"),
            "{:?}",
            refused.file
        );
    }

    /// Only a zone with `record_expiry` reads the mark `;expires=` as the expiry time of its
    /// record. Without the key, or with the key off, the same text is a comment, with a time that
    /// has passed too, so a file of today deletes nothing. Break: read every zone
    /// without the key in `read_entry`.
    #[test]
    fn the_key_decides_whether_the_mark_of_an_expiry_time_reads() {
        let records = format!(
            "{RECORDS_TEXT}tv IN A 192.168.1.20 ;expires=2026-01-01T00:00:00Z the old tv\n"
        );
        let tv = |meta: &str| {
            let zones = set(&[
                (&format!("{DIR}/home-arpa/{META}"), meta),
                (&format!("{DIR}/home-arpa/{RECORDS}"), &records),
            ])
            .unwrap();
            let zone = zones.iter().next().expect("the one zone").clone();
            let record = zone
                .holds()
                .find(|record| record.name == Name::from_text("tv.home.arpa").unwrap())
                .expect("the record")
                .clone();
            (
                zone.record_expiry(),
                zone.expiry_of(&record).map(zone::Expiry::get),
                zone.comment_of(&record)
                    .map(|comment| comment.as_str().to_owned()),
            )
        };
        assert_eq!(
            tv(&format!("{META_TEXT}record_expiry = true\n")),
            (true, Some(1_767_225_600), Some(String::from("the old tv")))
        );
        let text = Some(String::from("expires=2026-01-01T00:00:00Z the old tv"));
        assert_eq!(tv(META_TEXT), (false, None, text.clone()));
        assert_eq!(
            tv(&format!("{META_TEXT}record_expiry = false\n")),
            (false, None, text)
        );
    }

    /// `record_expiry` on a primary that an `$INCLUDE` splits is refused, and names the key: the
    /// server writes no change into a zone of several files. The controls: the key off over the
    /// same files, and the key on over one file. Break: take the check of `zone.split()` out of
    /// `read_entry`.
    #[test]
    fn the_key_of_expiry_times_on_a_zone_that_include_splits_is_refused() {
        let split = format!("{RECORDS_TEXT}$INCLUDE iot.zone iot\n");
        let read = |meta: &str, records: &str| {
            set(&[
                (&format!("{DIR}/home-arpa/{META}"), meta),
                (&format!("{DIR}/home-arpa/{RECORDS}"), records),
                (
                    &format!("{DIR}/home-arpa/iot.zone"),
                    "plug IN A 192.168.2.1\n",
                ),
            ])
        };
        let on = format!("{META_TEXT}record_expiry = true\n");
        let refused = read(&on, &split).expect_err("a split zone with the key");
        assert_eq!(
            refused.setting.as_deref(),
            Some("record_expiry"),
            "{refused}"
        );
        assert!(refused.file.ends_with("home-arpa/zone.toml"), "{refused}");
        assert!(refused.to_string().contains("$INCLUDE"), "{refused}");
        read(&format!("{META_TEXT}record_expiry = false\n"), &split).unwrap();
        read(&on, RECORDS_TEXT).unwrap();
    }

    /// A master file that no `$INCLUDE` reads is served by nobody, and the zone says so.
    #[test]
    fn a_master_file_no_include_reads_is_a_warning() {
        let zones = set(&[
            (&format!("{DIR}/home-arpa/{META}"), META_TEXT),
            (&format!("{DIR}/home-arpa/{RECORDS}"), RECORDS_TEXT),
            (
                &format!("{DIR}/home-arpa/old.zone"),
                "nas IN A 192.168.1.99\n",
            ),
        ])
        .expect("an unread file is no refusal");
        let zone = zones.iter().next().expect("the one zone");
        assert_eq!(zone.records(), 4, "the record of old.zone is not served");
        let warnings: Vec<String> = zone.warnings().iter().map(ToString::to_string).collect();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("old.zone"), "{warnings:?}");
    }

    /// The start reads the included files from the directory as the write path reads them from a
    /// file set, and refuses a link in place of one.
    #[test]
    fn an_included_file_reads_on_both_paths_and_a_link_is_refused() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let directory = good_zone(root.path());
        std::fs::write(
            directory.join(RECORDS),
            format!("{RECORDS_TEXT}$INCLUDE iot.zone iot\n"),
        )
        .expect("the records");
        std::fs::write(directory.join("iot.zone"), "plug IN A 192.168.2.1\n").expect("iot.zone");
        let zones = read(root.path(), Served::Upstream).expect("a zone of three files");
        let zone = zones.iter().find(|zone| zone.id().as_str() == "home-arpa");
        assert_eq!(zone.expect("the zone").records(), 5);
        written(root.path()).expect("the write path reads it too");
        check_one(&directory).expect("and the check of one directory");

        #[cfg(unix)]
        {
            let elsewhere = tempfile::tempdir().expect("another temporary directory");
            let target = elsewhere.path().join("iot.zone");
            std::fs::write(&target, "plug IN A 192.168.2.1\n").expect("the target");
            std::fs::remove_file(directory.join("iot.zone")).expect("the file goes");
            std::os::unix::fs::symlink(&target, directory.join("iot.zone")).expect("a link");
            let refused = read(root.path(), Served::Upstream).expect_err("a linked file");
            assert!(refused.to_string().contains("symbolic link"), "{refused}");
            let refused = check_one(&directory).expect_err("a linked file");
            assert!(refused.to_string().contains("symbolic link"), "{refused}");
        }
    }

    #[test]
    fn a_file_outside_the_zones_directory_is_not_a_zone_file() {
        assert_eq!(
            placement_of(Path::new("server.toml")).expect("a top level file"),
            Placement::Elsewhere
        );
        assert_eq!(
            placement_of(Path::new("elsewhere/zone.toml")).expect("another directory"),
            Placement::Elsewhere
        );
    }

    #[test]
    fn the_two_names_of_a_zone_are_the_two_parts() {
        let meta = placement_of(Path::new("zones/home-arpa/zone.toml")).expect("the metadata");
        assert_eq!(
            meta,
            Placement::Part(ZoneId::new("home-arpa").unwrap(), Part::Meta)
        );
        let records = placement_of(Path::new("zones/home-arpa/records.zone")).expect("the records");
        assert_eq!(
            records,
            Placement::Part(ZoneId::new("home-arpa").unwrap(), Part::Records)
        );
    }

    /// A master file beside `records.zone` is a part of the zone, with the bound of a master file.
    #[test]
    fn another_master_file_is_a_part_of_the_zone() {
        let path = Path::new("zones/home-arpa/iot.zone");
        assert_eq!(
            placement_of(path).expect("a file an include reads"),
            Placement::Part(
                ZoneId::new("home-arpa").unwrap(),
                Part::Included(String::from("iot.zone"))
            )
        );
        assert!(is_zone_file(path));
        assert_eq!(crate::max_bytes_of(path), crate::MAX_ZONE_FILE_BYTES);
    }

    /// Strict here and lax at the top level, because a file under `zones/` that nothing reads
    /// looks like a zone that answers.
    #[test]
    fn anything_else_under_the_zones_directory_is_refused() {
        for path in [
            "zones/notes.txt",
            "zones/home-arpa",
            "zones/home-arpa/notes.txt",
            "zones/home-arpa/deeper/records.zone",
            "zones/Home_Arpa/zone.toml",
            "zones/home-arpa/.zone",
            "zones/home-arpa/iot.zone.bak",
            "zones/home-arpa/back\\slash.zone",
            "zones/home-arpa/my hosts.zone",
        ] {
            assert!(
                placement_of(Path::new(path)).is_err(),
                "{path} was taken as a zone"
            );
        }
    }

    /// No `zones/` directory is not an error, and the set is the built-in zones alone.
    #[test]
    fn a_config_root_with_no_zones_directory_has_only_the_built_in_ones() {
        let root = tempfile::tempdir().expect("a temporary directory");
        for served in [Served::Upstream, Served::Locally] {
            let zones = read(root.path(), served).expect("no zones is not an error");
            assert_eq!(zones.len(), built_in(served));
        }
    }

    #[test]
    fn a_config_root_is_read_the_way_a_file_set_is() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let directory = root.path().join(DIR).join("home-arpa");
        std::fs::create_dir_all(&directory).expect("the zone directory");
        std::fs::write(directory.join(META), META_TEXT).expect("the metadata");
        std::fs::write(directory.join(RECORDS), RECORDS_TEXT).expect("the records");

        let zones = read(root.path(), Served::Upstream).expect("one zone on disk");
        assert_eq!(zones.len(), with_one_zone(Served::Upstream));
        assert_eq!(
            zones
                .iter()
                .next()
                .expect("the one zone")
                .apex()
                .to_string(),
            "home.arpa."
        );
    }

    /// The start and the write path accept the same trees.
    ///
    /// A third file in a zone directory, a directory inside one, a file directly in `zones/` and
    /// a symbolic link are each a refused revision. So each must be a refused start, or a config
    /// root somebody hand-edited runs until the next revision, which is then refused for a file
    /// the start said nothing about.
    #[test]
    fn the_start_refuses_the_trees_a_file_set_refuses() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let directory = root.path().join(DIR).join("home-arpa");
        std::fs::create_dir_all(&directory).expect("the zone directory");
        std::fs::write(directory.join(META), META_TEXT).expect("the metadata");
        std::fs::write(directory.join(RECORDS), RECORDS_TEXT).expect("the records");
        read(root.path(), Served::Upstream).expect("a zone of two files");

        // A third file in the zone directory. The write path refuses it, so this does.
        let third = directory.join("notes.txt");
        std::fs::write(&third, "mine\n").expect("a third file");
        let refused =
            read(root.path(), Served::Upstream).expect_err("a third file in a zone directory");
        assert!(refused.to_string().contains("notes.txt"), "{refused}");
        assert!(refused.to_string().contains(RECORDS), "{refused}");
        // And the command line's own pass over the directory refuses it too.
        let refused = check_one(&directory).expect_err("a third file in a zone directory");
        assert!(refused.to_string().contains("notes.txt"), "{refused}");
        std::fs::remove_file(&third).expect("the third file goes");

        // A directory inside the zone directory.
        std::fs::create_dir(directory.join("sub")).expect("a directory inside it");
        let refused =
            read(root.path(), Served::Upstream).expect_err("a directory inside a zone directory");
        assert!(refused.to_string().contains("sub"), "{refused}");
        std::fs::remove_dir(directory.join("sub")).expect("it goes");

        // A file directly in `zones/`, which is not a zone because a zone is a directory.
        let loose = root.path().join(DIR).join("home.arpa");
        std::fs::write(&loose, META_TEXT).expect("a loose file");
        let refused = read(root.path(), Served::Upstream)
            .expect_err("a file directly in the zones directory");
        assert!(
            refused.to_string().contains("sits directly in the zones"),
            "{refused}"
        );
        std::fs::remove_file(&loose).expect("it goes");

        // A symbolic link, which would read a file from anywhere on the machine.
        let elsewhere = root.path().join("elsewhere.zone");
        std::fs::write(&elsewhere, RECORDS_TEXT).expect("a file outside the zone");
        std::fs::remove_file(directory.join(RECORDS)).expect("the records go");
        std::os::unix::fs::symlink(&elsewhere, directory.join(RECORDS)).expect("the link");
        let refused = read(root.path(), Served::Upstream).expect_err("a linked records file");
        assert!(
            refused.to_string().contains("is a symbolic link"),
            "{refused}"
        );
    }

    /// One file of a zone is read under the bound the write path applies.
    ///
    /// A master file over the bound passed the command line and was then refused by the write
    /// path, which is the worst order: the operator is told the zone is good and the revision
    /// carrying it is refused.
    #[test]
    fn a_zone_file_past_the_size_bound_is_refused_on_both_paths() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let directory = root.path().join(DIR).join("home-arpa");
        std::fs::create_dir_all(&directory).expect("the zone directory");
        std::fs::write(directory.join(META), META_TEXT).expect("the metadata");
        let mut records = String::from(RECORDS_TEXT);
        while records.len() as u64 <= crate::MAX_ZONE_FILE_BYTES {
            records.push_str("; a comment nobody reads\n");
        }
        std::fs::write(directory.join(RECORDS), &records).expect("a large records file");

        let refused =
            read(root.path(), Served::Upstream).expect_err("a records file past the bound");
        assert!(
            refused
                .to_string()
                .contains(&crate::MAX_ZONE_FILE_BYTES.to_string()),
            "{refused}"
        );
        let refused = check_one(&directory).expect_err("a records file past the bound");
        assert!(
            refused
                .to_string()
                .contains(&crate::MAX_ZONE_FILE_BYTES.to_string()),
            "{refused}"
        );
    }

    /// `zone.toml` keeps the bound of every configuration file, on both paths: the master file
    /// beside it holds more, and the metadata does not.
    #[test]
    fn a_zone_toml_keeps_the_bound_of_a_configuration_file() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let directory = root.path().join(DIR).join("home-arpa");
        std::fs::create_dir_all(&directory).expect("the zone directory");
        let mut meta = String::from(META_TEXT);
        while meta.len() as u64 <= crate::MAX_FILE_BYTES {
            meta.push_str("# a comment nobody reads\n");
        }
        std::fs::write(directory.join(META), &meta).expect("a large metadata file");
        std::fs::write(directory.join(RECORDS), RECORDS_TEXT).expect("the records");
        let limit = crate::MAX_FILE_BYTES.to_string();
        let refused = check_one(&directory).expect_err("a zone.toml past its bound");
        assert!(refused.to_string().contains(&limit), "{refused}");
        let refused = read(root.path(), Served::Upstream).expect_err("a zone.toml past its bound");
        assert!(refused.to_string().contains(&limit), "{refused}");
        let meta_path = Path::new("zones/home-arpa/zone.toml");
        assert_eq!(crate::max_bytes_of(meta_path), crate::MAX_FILE_BYTES);
        let records_path = Path::new("zones/home-arpa/records.zone");
        assert_eq!(
            crate::max_bytes_of(records_path),
            crate::MAX_ZONE_FILE_BYTES
        );
    }

    #[test]
    fn one_zone_directory_is_checked_on_its_own() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let directory: PathBuf = root.path().join(DIR).join("home-arpa");
        std::fs::create_dir_all(&directory).expect("the zone directory");
        std::fs::write(directory.join(META), META_TEXT).expect("the metadata");
        std::fs::write(directory.join(RECORDS), RECORDS_TEXT).expect("the records");
        check_one(&directory).expect("a zone of two good files");

        // And the same directory with one file gone.
        std::fs::remove_file(directory.join(RECORDS)).expect("the records go");
        let refused = check_one(&directory).expect_err("half a zone");
        assert!(refused.to_string().contains(RECORDS), "{refused}");
    }

    /// What the write path says about a whole config root: the walk, then the set.
    ///
    /// The start reads the root with [`read`], and a revision reads it with this. A tree one
    /// accepts and the other refuses is the bug the three tests below exist to catch, because
    /// the server then either refuses every change or refuses to start.
    fn written(root: &Path) -> Result<(), ConfigError> {
        let files = crate::command::read_set(root)?;
        let pairs: Vec<(String, String)> = files
            .iter()
            .filter_map(|(path, (bytes, _))| {
                let name = path.to_str()?;
                let text = std::str::from_utf8(bytes).ok()?;
                Some((String::from(name), String::from(text)))
            })
            .collect();
        let pairs: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(name, text)| (name.as_str(), text.as_str()))
            .collect();
        crate::check_set(root, &pairs)
    }

    /// A zone directory this build writes, for a test that then breaks the tree around it.
    fn good_zone(root: &Path) -> PathBuf {
        let directory = root.join(DIR).join("home-arpa");
        std::fs::create_dir_all(&directory).expect("the zone directory");
        std::fs::write(directory.join(META), META_TEXT).expect("the metadata");
        std::fs::write(directory.join(RECORDS), RECORDS_TEXT).expect("the records");
        directory
    }

    #[test]
    fn a_zones_directory_that_is_a_link_is_refused_on_both_paths() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let elsewhere = tempfile::tempdir().expect("another temporary directory");
        good_zone(elsewhere.path());
        std::os::unix::fs::symlink(elsewhere.path().join(DIR), root.path().join(DIR))
            .expect("the link");

        let refused = read(root.path(), Served::Upstream).expect_err("a linked zones directory");
        assert!(refused.to_string().contains("symbolic link"), "{refused}");
        let refused = written(root.path()).expect_err("a linked zones directory");
        assert!(refused.to_string().contains("symbolic link"), "{refused}");
    }

    #[test]
    fn a_directory_inside_a_zone_is_refused_on_both_paths() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let directory = good_zone(root.path());
        // Empty, which is the case a file set cannot see.
        std::fs::create_dir(directory.join("junk")).expect("a directory inside the zone");

        let refused = read(root.path(), Served::Upstream).expect_err("a directory inside a zone");
        assert!(refused.to_string().contains("junk"), "{refused}");
        let refused = written(root.path()).expect_err("a directory inside a zone");
        assert!(refused.to_string().contains("junk"), "{refused}");
    }

    #[test]
    fn an_empty_zone_directory_is_no_zone_on_both_paths() {
        let root = tempfile::tempdir().expect("a temporary directory");
        good_zone(root.path());
        // `mkdir zones/later` and nothing else, which is where an operator starts.
        std::fs::create_dir(root.path().join(DIR).join("later")).expect("an empty zone directory");

        let zones = read(root.path(), Served::Upstream).expect("an empty directory is not a zone");
        assert_eq!(
            zones.len(),
            with_one_zone(Served::Upstream),
            "only the zone with files in it"
        );
        // The count alone passes if the zone with files in it disappeared too, because this build
        // serves `home.arpa` and the two counts are the same. Review asked for the zone itself.
        let mine = zones
            .iter()
            .find(|zone| zone.origin() == zone::Origin::Operator)
            .expect("the zone with files in it");
        assert_eq!(mine.id().as_str(), "home-arpa");
        assert!(mine.records() > 0, "and it holds what its file holds");
        written(root.path()).expect("an empty directory is not a zone");

        // And one file in it is still half a zone, on both paths.
        std::fs::write(root.path().join(DIR).join("later").join(META), META_TEXT)
            .expect("half a zone");
        let refused = read(root.path(), Served::Upstream).expect_err("half a zone");
        assert!(refused.to_string().contains(RECORDS), "{refused}");
        let refused = written(root.path()).expect_err("half a zone");
        assert!(refused.to_string().contains(RECORDS), "{refused}");
    }

    /// The zones directory spelled another way is refused on every path.
    ///
    /// A capital Z. On a case-insensitive filesystem, which macOS has by default, `root/zones`
    /// opens this directory. So a read path that joined the name served a zone that the write path
    /// called an ordinary file and never checked. Ignoring the name was the first fix, and review
    /// showed it leaves the write path writing `Zones/home-arpa/zone.toml` into the real zone.
    #[test]
    fn a_zones_directory_spelled_another_way_is_refused_on_both_paths() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let directory = root.path().join("Zones").join("home-arpa");
        std::fs::create_dir_all(&directory).expect("the zone directory");
        std::fs::write(directory.join(META), META_TEXT).expect("the metadata");
        std::fs::write(directory.join(RECORDS), RECORDS_TEXT).expect("the records");

        let refused = read(root.path(), Served::Upstream)
            .expect_err("another spelling of the zones directory");
        assert!(refused.to_string().contains("another way"), "{refused}");
        let refused = written(root.path()).expect_err("another spelling of the zones directory");
        assert!(refused.to_string().contains("another way"), "{refused}");

        // And the path rules say the same about one path, which is what a command carries.
        let inside = Path::new("Zones").join("home-arpa").join(META);
        let refused = placement_of(&inside).expect_err("another spelling in a command");
        assert!(refused.to_string().contains("another way"), "{refused}");
        let refused =
            directory_allowed(Path::new("Zones/home-arpa")).expect_err("another spelling walked");
        assert!(refused.to_string().contains("another way"), "{refused}");
    }

    #[test]
    fn a_stray_file_in_a_zone_is_refused_on_both_paths() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let directory = good_zone(root.path());
        // `bootstrap.toml` on purpose: it is the one name the config root itself skips, and a
        // rule written for the root and reused inside a zone skipped it here as well.
        std::fs::write(directory.join(crate::Bootstrap::FILE), "roots = {}\n")
            .expect("a stray file in the zone");

        let refused = read(root.path(), Served::Upstream).expect_err("a stray file in a zone");
        assert!(
            refused.to_string().contains(crate::Bootstrap::FILE),
            "{refused}"
        );
        let refused = written(root.path()).expect_err("a stray file in a zone");
        assert!(
            refused.to_string().contains(crate::Bootstrap::FILE),
            "{refused}"
        );
    }

    /// The whole manual page for zones.
    fn manual() -> String {
        let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("the workspace root is two directories up")
            .join("manual/server/zones.md");
        std::fs::read_to_string(&page).expect("manual/server/zones.md is there")
    }

    /// The manual page names the size a `records.zone` file holds, which this crate sets.
    ///
    /// The lists about a record live in the `zone` crate, and the tests for them live beside them.
    /// This one is here because the limit is here.
    #[test]
    fn the_manual_names_the_file_limit() {
        let said = format!(
            "holds {} MiB at most",
            crate::MAX_ZONE_FILE_BYTES / (1024 * 1024)
        );
        assert!(
            flowed().contains(&said),
            "manual/server/zones.md does not say {said:?}"
        );
    }

    /// The prose of the page as one line, with every run of spaces and line breaks as one space.
    ///
    /// A sentence of the page wraps where the line ends, so a phrase read from the page as it is
    /// written breaks on that wrap. The fenced examples are dropped, because a line inside one is
    /// not a claim about the server. Review put the skip rule in a shell comment, changed the
    /// prose, and the test passed.
    ///
    /// The `zone` crate reads the same page and does the same two things to it. The two readers
    /// stay apart because both are test code, and test code of one crate is not visible from
    /// another. A change to the rules here belongs in `crates/zone/src/lib.rs` as well.
    fn flowed() -> String {
        let page = manual();
        for shape in ["~~~", "<!--"] {
            assert!(
                !page.contains(shape),
                "manual/server/zones.md holds {shape:?}, which this test cannot read"
            );
        }
        let mut prose = Vec::new();
        let mut fenced = false;
        for line in page.lines() {
            if line.starts_with("```") {
                fenced = !fenced;
                continue;
            }
            if fenced {
                continue;
            }
            // A link reference definition renders as nothing, so a claim written as one is a claim
            // no reader sees. Refused rather than read, the same as the shapes above. Found by
            // review.
            assert!(
                !(line.starts_with('[') && line.contains("]: ")),
                "manual/server/zones.md hides {line:?} from the reader, so this test refuses to read it"
            );
            prose.push(line);
        }
        assert!(!fenced, "manual/server/zones.md leaves a fence open");
        prose
            .join(" ")
            .split_whitespace()
            .collect::<Vec<&str>>()
            .join(" ")
    }

    /// Each fenced example of the page, without its fence lines.
    ///
    /// The examples are what an operator copies. A name that appears in the prose alone is not an
    /// instruction, so the layout test below reads the examples instead of the whole page. Review
    /// found that a page-wide search passes an example which contradicts it.
    fn examples() -> Vec<String> {
        let mut out = Vec::new();
        let mut open: Option<String> = None;
        for line in manual().lines() {
            if line.starts_with("```") {
                match open.take() {
                    Some(body) => out.push(body),
                    None => open = Some(String::new()),
                }
                continue;
            }
            if let Some(body) = open.as_mut() {
                body.push_str(line);
                body.push('\n');
            }
        }
        assert!(open.is_none(), "manual/server/zones.md leaves a fence open");
        assert!(!out.is_empty(), "manual/server/zones.md has no example");
        out
    }

    /// The backtick spans of one piece of the page, in the order they are written.
    fn spans(text: &str) -> Vec<String> {
        assert!(
            !text.contains("``") && !text.contains("\\`"),
            "manual/server/zones.md holds a backtick span this test cannot read: {text:?}"
        );
        let parts = text.split('`').collect::<Vec<&str>>();
        assert!(
            parts.len() % 2 == 1,
            "manual/server/zones.md leaves a backtick span open: {text:?}"
        );
        parts
            .iter()
            .skip(1)
            .step_by(2)
            .map(|span| String::from(*span))
            .collect()
    }

    /// The example an operator copies draws the directory, both file names, and the one kind, as
    /// this crate spells them.
    ///
    /// Renaming one of the four would leave the page telling an operator to write a file the
    /// server ignores. Review found this list unheld, then found the first test for it too loose:
    /// it read the whole page, so an example saying something else still passed.
    #[test]
    fn the_manual_names_the_layout() {
        let examples = examples();
        let tree = examples
            .iter()
            .find(|body| body.contains(DIR))
            .unwrap_or_else(|| panic!("no example of manual/server/zones.md draws {DIR:?}"));
        for name in [META, RECORDS] {
            assert!(
                tree.contains(name),
                "the layout example of manual/server/zones.md does not name {name:?}"
            );
        }
        // Every line that sets the kind, in every example, and a commented-out line is not one. An
        // example that sets a second kind and names the right one in a comment reads as correct to
        // this test and wrong to whoever copies it. Review wrote that example.
        // The key is `kind` as it is written here, because serde takes it from the field name of
        // `raw::Zone`. `the_manual_names_every_setting` holds the key itself to the page that lists
        // the settings, so this test holds the value the one kind takes.
        let set: Vec<&str> = examples
            .iter()
            .flat_map(|body| body.lines())
            .map(str::trim)
            .filter(|line| line.starts_with("kind"))
            .collect();
        assert_eq!(
            set,
            [format!("kind = \"{KIND}\"")],
            "the examples of manual/server/zones.md set the kind wrong"
        );
    }

    /// The manual page names every name shape the server skips, and which end each one matches.
    ///
    /// The page tells an operator that the leftovers of their editor are safe to leave in place. A
    /// rule that grew a shape, or lost one, makes that promise wrong in the direction that costs
    /// them a refused revision. Review asked for this twice.
    #[test]
    fn the_manual_names_what_is_skipped() {
        let page = flowed();
        let end = page
            .find("is skipped")
            .expect("manual/server/zones.md does not say that a name is skipped");
        let claim = &page[..end];
        let at = claim
            .rfind("starting with")
            .expect("manual/server/zones.md does not say which name start is skipped");
        let (starts, ends) = claim[at..]
            .split_once("ending with")
            .expect("manual/server/zones.md does not say which name ending is skipped");
        assert_eq!(
            spans(starts),
            crate::skipped::SKIPPED_STARTS,
            "manual/server/zones.md names the wrong name starts"
        );
        assert_eq!(
            spans(ends),
            crate::skipped::SKIPPED_ENDS,
            "manual/server/zones.md names the wrong name endings"
        );
    }

    /// The rules of `[[update.allow]]` read into the policy of the zone, and each refusal names its
    /// key: an empty list of rules, a rule with no network or no name, a network that is no range, an
    /// IPv4 range in IPv6 form, a link-local address or range, a range of every address, a name
    /// outside the zone, a `*` in a name but as the whole first label, `*` with another type, a
    /// type that no record has, and a type that a signer makes.
    #[test]
    fn the_update_policy_reads_and_refuses_by_key() {
        let apex = Name::from_text("home.arpa").unwrap();
        let read = |toml: &str| {
            let raw: raw::Zone = toml::from_str(&format!("name = \"home.arpa\"\n{toml}")).unwrap();
            policy_of(&raw, Path::new(META), &apex)
        };
        assert_eq!(read("").unwrap(), None, "no [update], no policy");
        let policy = read(
            "[[update.allow]]\nfrom = [\"192.168.1.2/32\"]\nnames = [\"*.dhcp.home.arpa\"]\n\
             types = [\"A\", \"AAAA\", \"TXT\", \"DHCID\"]\nudp = true\n\
             [[update.allow]]\nfrom = [\"192.168.1.0/24\"]\nnames = [\"printer.home.arpa\"]\n\
             types = [\"*\"]\n",
        )
        .unwrap()
        .expect("a policy");
        assert_eq!(policy.rules().len(), 2);
        assert!(policy.rules()[0].udp());
        assert!(!policy.rules()[1].udp(), "udp is off unless set");
        assert_eq!(
            policy.rules()[0].types(),
            &UpdateTypes::Only(vec![
                RecordType::A,
                RecordType::AAAA,
                RecordType::TXT,
                RecordType::DHCID
            ])
        );
        assert_eq!(policy.rules()[1].types(), &UpdateTypes::Every);

        let refused = |toml: &str| read(toml).unwrap_err().setting;
        let rule = |from: &str, names: &str, types: &str| {
            format!("[[update.allow]]\nfrom = [{from}]\nnames = [{names}]\ntypes = [{types}]\n")
        };
        let (net, name, a) = ("\"192.168.1.2\"", "\"x.home.arpa\"", "\"A\"");
        assert_eq!(
            refused("[update]\nallow = []\n").as_deref(),
            Some("update.allow")
        );
        assert_eq!(
            refused(&rule("\"192.168.1.2/16\"", name, a)).as_deref(),
            Some("from")
        );
        assert_eq!(
            refused(&rule("\"::ffff:192.168.1.0/120\"", name, a)).as_deref(),
            Some("from")
        );
        assert_eq!(
            refused(&rule(net, "\"x.example.net\"", a)).as_deref(),
            Some("names")
        );
        assert_eq!(
            refused(&rule(net, "\"a.*.home.arpa\"", a)).as_deref(),
            Some("names")
        );
        assert_eq!(
            refused(&rule(net, name, "\"*\", \"A\"")).as_deref(),
            Some("types")
        );
        assert_eq!(
            refused(&rule(net, name, "\"AXFR\"")).as_deref(),
            Some("types")
        );
        assert_eq!(
            refused(&rule(net, name, "\"TSIG\"")).as_deref(),
            Some("types")
        );
        assert_eq!(refused(&rule(net, name, "")).as_deref(), Some("types"));
        let message = |toml: &str| read(toml).unwrap_err().problem;
        assert!(message(&rule(net, name, "\"RRSIG\"")).contains("signing a zone"));
        assert!(message(&rule("\"0.0.0.0/0\"", name, a)).contains("every address"));
        assert!(message(&rule("\"::/0\"", name, a)).contains("every address"));
        assert!(
            message(&rule("\"::192.168.1.0/120\"", name, a))
                .contains("IPv4 address as an IPv6 one")
        );
        for compatible in ["\"::0.0.0.0/96\"", "\"::/120\"", "\"::/126\""] {
            assert!(
                message(&rule(compatible, name, a)).contains("::/96 or a range inside it"),
                "{compatible}"
            );
        }
        for itself in [
            "\"::\"",
            "\"::1\"",
            "\"::/127\"",
            "\"::/64\"",
            "\"64:ff9b::192.168.1.0/120\"",
        ] {
            assert!(read(&rule(itself, name, a)).is_ok(), "{itself}");
        }
        assert!(message(&rule(net, name, "\"AXFR\"")).contains("not a type that a record has"));
        assert_eq!(
            refused(&rule("\"fe80::1\"", name, a)).as_deref(),
            Some("from")
        );
        assert_eq!(
            refused(&rule("\"fe80::/64\"", name, a)).as_deref(),
            Some("from")
        );
        assert_eq!(
            refused(&rule("\"fe00::/8\"", name, a)).as_deref(),
            Some("from")
        );
        assert_eq!(refused(&rule("", name, a)).as_deref(), Some("from"));
        assert_eq!(refused(&rule(net, "", a)).as_deref(), Some("names"));
        assert_eq!(
            refused(&rule(net, "\"host*.home.arpa\"", a)).as_deref(),
            Some("names")
        );
        let missing = "[[update.allow]]\nnames = [\"x.home.arpa\"]\ntypes = [\"A\"]\n";
        assert_eq!(refused(missing).as_deref(), Some("from"));
    }

    /// `[update.aging]` reads into the aging of the policy. Each interval is 7 days unless
    /// set, and takes the units of a lifetime of a zone file, from 1 hour to 365 days, both ends
    /// taken. A time outside them, or a text that is no time, is refused by its key.
    #[test]
    fn the_aging_of_a_zone_reads_and_refuses_each_bound() {
        let apex = Name::from_text("home.arpa").unwrap();
        let rules = "[[update.allow]]\nfrom = [\"192.168.1.2\"]\nnames = [\"*.dhcp.home.arpa\"]\ntypes = [\"A\"]\n";
        let read = |aging: &str| {
            let raw: raw::Zone =
                toml::from_str(&format!("name = \"home.arpa\"\n{rules}{aging}")).unwrap();
            policy_of(&raw, Path::new(META), &apex)
        };
        let aging_of = |aging: &str| read(aging).unwrap().expect("a policy").aging().copied();
        let hours = |count: u64| std::time::Duration::from_secs(count * 3_600);
        assert_eq!(aging_of(""), None, "no table, no aging");
        let week = Aging::DEFAULT_INTERVAL;
        assert_eq!(aging_of("[update.aging]\n"), Aging::new(week, week));
        for (written, interval) in [
            ("1h", hours(1)),
            ("3600", hours(1)),
            ("36h", hours(36)),
            ("1w", hours(168)),
            ("2d12h", hours(60)),
            ("365d", hours(365 * 24)),
            ("8760H", hours(365 * 24)),
        ] {
            assert_eq!(
                aging_of(&format!(
                    "[update.aging]\nno_refresh_interval = \"{written}\"\n"
                )),
                Aging::new(interval, week),
                "{written}"
            );
            assert_eq!(
                aging_of(&format!(
                    "[update.aging]\nrefresh_interval = \"{written}\"\n"
                )),
                Aging::new(week, interval),
                "{written}"
            );
        }
        for written in [
            "59m", "3599", "0", "366d", "365d1s", "", "7x", "d7", "7 d", "-1h",
        ] {
            for key in ["no_refresh_interval", "refresh_interval"] {
                let refused =
                    read(&format!("[update.aging]\n{key} = \"{written}\"\n")).expect_err(written);
                assert_eq!(
                    refused.setting.as_deref(),
                    Some(format!("update.aging.{key}").as_str()),
                    "{written}"
                );
                assert!(
                    refused.to_string().contains("1 hour to 365 days"),
                    "{refused}"
                );
            }
        }
        let raw: Result<raw::Zone, _> = toml::from_str(&format!(
            "name = \"home.arpa\"\n{rules}[update.aging]\nlifetime = \"7d\"\n"
        ));
        assert!(raw.is_err(), "a key that aging does not take");
    }

    /// A stub takes no `[update]`, so no `[update.aging]` either, and a `;refreshed=` mark in the
    /// `records.zone` of a static stub is refused at its line: a stub is no primary, and its records
    /// never age.
    #[test]
    fn a_stub_refuses_aging_and_a_mark() {
        let stub = "name = \"corp.example\"\nkind = \"stub\"\n";
        let raw: raw::Zone = toml::from_str(&format!("{stub}[update.aging]\n")).unwrap();
        let refused = validate_meta(&raw, Path::new(META)).unwrap_err();
        assert_eq!(refused.setting.as_deref(), Some("update"), "{refused}");
        let refused = zone::StubServers::read(
            &Name::from_text("corp.example").unwrap(),
            "$TTL 300\n@ IN NS dc1\ndc1 IN A 10.0.0.53 ;refreshed=2026-10-21T12:00:00Z\n",
        )
        .unwrap_err();
        assert_eq!(refused.line(), Some(3));
        assert!(refused.to_string().contains("never age"), "{refused}");
    }

    /// A zone read through the configuration carries the policy of its `zone.toml`, and a check of
    /// `zone.toml` alone refuses what the read refuses.
    #[test]
    fn a_zone_read_carries_its_policy() {
        let dir = tempfile::tempdir().unwrap();
        let directory = dir.path().join(DIR).join("home");
        std::fs::create_dir_all(&directory).unwrap();
        let rules = "[[update.allow]]\nfrom = [\"192.168.1.2\"]\nnames = [\"*.dhcp.home.arpa\"]\n\
                     types = [\"A\"]\n";
        std::fs::write(directory.join(META), format!("{META_TEXT}{rules}")).unwrap();
        std::fs::write(directory.join(RECORDS), RECORDS_TEXT).unwrap();
        let zones = read(dir.path(), Served::Upstream).unwrap();
        let held = zones
            .covering(&Name::from_text("home.arpa").unwrap())
            .expect("the zone");
        assert_eq!(held.policy().map(|policy| policy.rules().len()), Some(1));

        let empty = format!("{META_TEXT}[update]\nallow = []\n");
        let refused = crate::check_file(&directory.join(META), &empty).unwrap_err();
        assert_eq!(refused.setting.as_deref(), Some("update.allow"));
    }

    /// The three keys of `[zones]` that a zone can set are read into its overrides, each `None`
    /// where the file writes none, and an empty `query_from` reads as a list of no network. A zone
    /// read through the configuration carries them.
    #[test]
    fn the_keys_of_the_zone_defaults_are_read() {
        let read_meta = |lines: &str| {
            let raw = meta_of(lines);
            let checked = validate_meta(&raw, Path::new(META)).unwrap();
            overrides_of(&raw, &checked, Path::new(META)).unwrap()
        };
        assert_eq!(read_meta(""), zone::Overrides::default());
        let all = read_meta(
            "default_ttl = 600\nns_ttl = 86400\nserial = \"date\"\n\
             query_from = [\"192.168.1.0/24\", \"fd00::/8\"]\n",
        );
        assert_eq!(all.default_ttl(), Some(600));
        assert_eq!(all.ns_ttl(), Some(86400));
        assert_eq!(read_meta("default_ttl = 600\n").ns_ttl(), None);
        assert_eq!(all.serial(), Some(zone::SerialScheme::Date));
        assert_eq!(all.query_from().map(<[_]>::len), Some(2));
        assert_eq!(read_meta("query_from = []\n").query_from(), Some(&[][..]));
        // No table lets `[zones]` decide. A table, with rules or with none, names the rules of the
        // zone, so `[transfer]` alone closes it as `allow = []` does.
        assert_eq!(read_meta("").transfer(), None);
        let one = read_meta("[[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n");
        assert_eq!(one.transfer().map(|rules| rules.rules().len()), Some(1));
        for closed in ["[transfer]\nallow = []\n", "[transfer]\n"] {
            assert_eq!(
                read_meta(closed).transfer(),
                Some(&zone::TransferRules::default()),
                "{closed:?}"
            );
        }
        // No key lets `[zones]` decide, and `notify = []` names a list of nobody.
        assert_eq!(read_meta("").notify(), None);
        assert_eq!(
            read_meta("notify = []\n").notify(),
            Some(&zone::NotifyTargets::default())
        );
        // A link-local target keeps its link here too, so one address on two links is two.
        let linked = read_meta("notify = [\"[fe80::53%2]:53\", \"fe80::53%3\"]\n");
        assert_eq!(
            linked
                .notify()
                .map(|list| list.targets().iter().map(ToString::to_string).collect()),
            Some(vec![
                String::from("[fe80::53%2]:53"),
                String::from("[fe80::53%3]:53")
            ])
        );
        let two = read_meta("notify = [\"192.0.2.53\", \"[2001:db8::53]:5300\"]\n");
        assert_eq!(
            two.notify().map(zone::NotifyTargets::targets),
            Some(
                &[
                    "192.0.2.53:53".parse().unwrap(),
                    "[2001:db8::53]:5300".parse().unwrap()
                ][..]
            )
        );

        let dir = tempfile::tempdir().unwrap();
        let directory = dir.path().join(DIR).join("home");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join(META),
            format!("{META_TEXT}serial = \"unixtime\"\n"),
        )
        .unwrap();
        std::fs::write(directory.join(RECORDS), RECORDS_TEXT).unwrap();
        let zones = read(dir.path(), Served::Upstream).unwrap();
        let held = zones
            .covering(&Name::from_text("home.arpa").unwrap())
            .expect("the zone");
        assert_eq!(
            held.overrides().serial(),
            Some(zone::SerialScheme::UnixTime)
        );
        assert_eq!(held.overrides().query_from(), None, "the table decides");
    }

    /// Each key is held to the bound of the table, and a stub takes none of them. A check of
    /// `zone.toml` alone refuses what the read refuses.
    #[test]
    fn a_wrong_key_of_the_zone_defaults_is_refused() {
        for (lines, key, said) in [
            ("default_ttl = 2147483648\n", "default_ttl", "2147483647"),
            ("ns_ttl = 2147483648\n", "ns_ttl", "2147483647"),
            (
                "kind = \"stub\"\nns_ttl = 86400\n",
                "ns_ttl",
                "a key of a primary zone",
            ),
            (
                "serial = \"weekly\"\n",
                "serial",
                "increment, unixtime, date",
            ),
            (
                "query_from = [\"10.0.0.0/33\"]\n",
                "query_from",
                "10.0.0.0/33",
            ),
            (
                "kind = \"stub\"\nserial = \"date\"\n",
                "serial",
                "set kind = \"primary\"",
            ),
            (
                "kind = \"stub\"\nquery_from = []\n",
                "query_from",
                "a key of a primary zone",
            ),
            (
                "kind = \"stub\"\ndefault_ttl = 60\n",
                "default_ttl",
                "a key of a primary zone",
            ),
            // A stub holds no records of this server, so none of them leaves at a time, with the
            // key off too.
            (
                "kind = \"stub\"\nrecord_expiry = false\n",
                "record_expiry",
                "a key of a primary zone",
            ),
            (
                "kind = \"stub\"\n[[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n",
                "transfer",
                "set kind = \"primary\"",
            ),
            (
                "kind = \"stub\"\n[transfer]\nallow = []\n",
                "transfer",
                "a key of a primary zone",
            ),
            (
                "[[transfer.allow]]\nfrom = [\"10.0.0.0/33\"]\n",
                "transfer.allow[0].from",
                "10.0.0.0/33",
            ),
            // A stub has no serial to notify of, with `[]` too. The control is the same key on a
            // primary, which `the_keys_of_the_zone_defaults_are_read` reads.
            (
                "kind = \"stub\"\nnotify = []\n",
                "notify",
                "is a key of a primary zone, and this zone is \"stub\"",
            ),
            (
                "kind = \"stub\"\nnotify = [\"192.0.2.53\"]\n",
                "notify",
                "set kind = \"primary\"",
            ),
            // The reader of `[zones]` refuses an entry here with the same words, at its place in
            // this file.
            (
                "notify = [\"192.0.2.53\", \"224.0.0.1\"]\n",
                "notify[1]",
                "is a multicast address, and a NOTIFY goes to one secondary",
            ),
            (
                "notify = [\"fe80::53\"]\n",
                "notify[0]",
                "is a link-local address with no link",
            ),
        ] {
            let raw = meta_of(lines);
            let checked = validate_meta(&raw, Path::new(META)).unwrap();
            let refused = overrides_of(&raw, &checked, Path::new(META)).expect_err(lines);
            assert_eq!(refused.setting.as_deref(), Some(key), "{lines}");
            assert!(refused.to_string().contains(said), "{lines}: {refused}");
        }
        let checked = crate::check_file(
            Path::new(META),
            &format!("{META_TEXT}serial = \"weekly\"\n"),
        )
        .unwrap_err();
        assert_eq!(checked.setting.as_deref(), Some("serial"));
    }

    const CHECKPOINT_META: &str = "name = \"example.test\"\nkind = \"primary\"\n";

    fn checkpoint_parts<'a>(records: &'a str, included: &[(&str, &'a str)]) -> Parts<'a> {
        Parts {
            meta: Some(Cow::Borrowed(CHECKPOINT_META)),
            records: Some(Cow::Borrowed(records)),
            included: included
                .iter()
                .map(|(name, text)| (name.to_string(), Cow::Borrowed(*text)))
                .collect(),
        }
    }

    fn checkpoint_id() -> ZoneId {
        ZoneId::new("example-test").unwrap()
    }

    /// The text of a checkpoint over `files`, where the zone at the head reads from `head`. The
    /// zone at the head is the zone of the files with the change to `head` replayed, as the server
    /// holds it, so it keeps the notes of the records that stay. Where no frame
    /// gives it, it is `head` as it reads.
    fn rewrite(files: &Parts<'_>, head: &str) -> (Option<Rewritten>, zone::Zone) {
        let root = Path::new("");
        let mut at_head = files.clone();
        at_head.records = Some(Cow::Owned(head.to_string()));
        at_head.included.clear();
        let read = one(root, &checkpoint_id(), &at_head).unwrap();
        let at_head = replayed(&one(root, &checkpoint_id(), files).unwrap(), &read);
        let text = checkpoint_text(root, &checkpoint_id(), files, &at_head, u64::MAX)
            .unwrap()
            .map(|(text, _)| text);
        (text, at_head)
    }

    /// `head` as the zone `at_files` with the change between the two replayed, or `head` where the
    /// replay does not give its records. The change carries no note, so the records that stay keep
    /// the notes of the files, as a change of records keeps them.
    fn replayed(at_files: &zone::Zone, head: &zone::Zone) -> zone::Zone {
        let change = change_between(at_files, head)
            .with_notes(Vec::new())
            .unwrap();
        let serials = (at_files.soa().serial, head.soa().serial);
        zone::journal::Transaction::change(1, serials, 1, [0; 16], &change)
            .ok()
            .and_then(|frame| at_files.replay(&frame).ok())
            .filter(|zone| same_records(zone, head) && zone.times() == head.times())
            .unwrap_or_else(|| head.clone())
    }

    fn reads_as(files: &Parts<'_>, text: &str, zone: &zone::Zone) -> bool {
        let mut written = files.clone();
        written.records = Some(Cow::Owned(text.to_string()));
        same_records(
            &one(Path::new(""), &checkpoint_id(), &written).unwrap(),
            zone,
        )
    }

    const FILES: &str = "$TTL 300\n; the house\n\
        @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
        @   IN NS  ns.example.test.\n\
        ns  IN A   192.0.2.1 ; the server\n\
        old IN A   192.0.2.9\n";
    const HEAD: &str = "$TTL 300\n\
        @   IN SOA ns.example.test. admin.example.test. ( 3 3600 600 604800 300 )\n\
        @   IN NS  ns.example.test.\n\
        ns  IN A   192.0.2.1\n\
        a   IN A   192.0.2.5\n";

    /// A checkpoint writes the change of the zone into its text: the serial in place, a removed
    /// record gone, an added one in, and every comment kept. The text reads as the zone at the head.
    #[test]
    fn a_checkpoint_writes_the_change_into_the_text_and_keeps_its_comments() {
        let files = checkpoint_parts(FILES, &[]);
        let (text, at_head) = rewrite(&files, HEAD);
        let Some(Rewritten::Kept(text)) = text else {
            panic!("the layout is kept: {text:?}");
        };
        assert!(
            text.contains("; the house") && text.contains("; the server"),
            "{text}"
        );
        assert!(
            text.contains("( 3 3600") && !text.contains("192.0.2.9"),
            "{text}"
        );
        assert!(reads_as(&files, &text, &at_head), "{text}");
    }

    /// A checkpoint of a text with a backslash right before a CRLF line end keeps the text and its
    /// comments, and writes the backslash as `\013` in place, so the word keeps the CR. The text
    /// reads as the zone at the head, and warns no more.
    #[test]
    fn a_checkpoint_writes_a_backslash_before_a_crlf_line_end_as_a_decimal_escape() {
        let files_text = format!("{FILES}note IN TXT a\\\r\n");
        let files = checkpoint_parts(&files_text, &[]);
        let (text, at_head) = rewrite(&files, &format!("{HEAD}note IN TXT a\\013\n"));
        let Some(Rewritten::Kept(text)) = text else {
            panic!("the layout is kept: {text:?}");
        };
        assert!(
            text.contains("; the house") && text.contains("; the server"),
            "{text}"
        );
        assert!(text.contains("\nnote IN TXT a\\013\r\n"), "{text:?}");
        assert!(!text.contains("\\\r"), "{text:?}");
        assert!(reads_as(&files, &text, &at_head), "{text}");
        let mut written = files.clone();
        written.records = Some(Cow::Owned(text.clone()));
        let read = one(Path::new(""), &checkpoint_id(), &written).unwrap();
        assert!(read.warnings().is_empty(), "{:?}", read.warnings());
    }

    /// A kept text longer than the room that the writers counted gives way to the export, which
    /// the room holds, and a room as long as the kept text keeps it.
    #[test]
    fn a_kept_text_past_its_room_gives_way_to_the_export() {
        let files = checkpoint_parts(FILES, &[]);
        let (Some(Rewritten::Kept(kept)), at_head) = rewrite(&files, HEAD) else {
            panic!("the layout is kept");
        };
        let room = u64::try_from(kept.len()).unwrap();
        let text = checkpoint_text(Path::new(""), &checkpoint_id(), &files, &at_head, room - 1);
        let Some((Rewritten::Whole(text), _)) = text.unwrap() else {
            panic!("a kept text past its room is written whole");
        };
        assert_eq!(text, at_head.export());
        let text = checkpoint_text(Path::new(""), &checkpoint_id(), &files, &at_head, room);
        assert_eq!(
            text.unwrap().map(|(text, _)| text),
            Some(Rewritten::Kept(kept))
        );
    }

    /// A checkpoint keeps the `;off` lines of the text, and the records turned off count toward
    /// the zone it must read as: a text that keeps a record turned off that the zone at the head
    /// does not hold is written whole instead.
    #[test]
    fn a_checkpoint_keeps_the_records_turned_off() {
        let off = ";off www IN A 192.0.2.7\n";
        let files_text = format!("{FILES}{off}");
        let files = checkpoint_parts(&files_text, &[]);
        let (text, at_head) = rewrite(&files, &format!("{HEAD}{off}"));
        let Some(Rewritten::Kept(text)) = text else {
            panic!("the layout is kept: {text:?}");
        };
        assert!(text.contains(off), "{text}");
        assert_eq!(at_head.turned_off().len(), 1);
        assert!(reads_as(&files, &text, &at_head), "{text}");

        // A record turned off that the zone at the head no longer holds loses its line.
        let (text, at_head) = rewrite(&files, HEAD);
        let Some(Rewritten::Kept(text)) = text else {
            panic!("the record turned off is gone at the head: {text:?}");
        };
        assert!(!text.contains(";off"), "{text}");
        assert!(reads_as(&files, &text, &at_head), "{text}");
    }

    /// A record that the zone at the head holds turned off takes the mark `;off ` in its line, and
    /// a record turned on loses it, each with its comment and its lifetime as written. Review found
    /// the line written anew and its comment gone.
    #[test]
    fn a_checkpoint_turns_a_record_off_and_on_in_its_place() {
        let files_text = format!("{FILES};off www 60 IN A 192.0.2.7 ; the old one\n");
        let files = checkpoint_parts(&files_text, &[]);
        let head = "$TTL 300\n\
            @   IN SOA ns.example.test. admin.example.test. ( 3 3600 600 604800 300 )\n\
            @   IN NS  ns.example.test.\n\
            ns  IN A   192.0.2.1\n\
            ;off old IN A 192.0.2.9\n\
            www 60 IN A 192.0.2.7\n";
        let (text, at_head) = rewrite(&files, head);
        let Some(Rewritten::Kept(text)) = text else {
            panic!("the layout is kept: {text:?}");
        };
        assert!(
            text.contains("; the house") && text.contains("; the server"),
            "{text}"
        );
        assert!(
            text.contains("ns  IN A   192.0.2.1 ; the server\n;off old IN A   192.0.2.9\n"),
            "{text}"
        );
        assert!(
            text.ends_with("\nwww 60 IN A 192.0.2.7 ; the old one\n"),
            "{text}"
        );
        assert!(reads_as(&files, &text, &at_head), "{text}");
    }

    /// A record turned on in another case, with another lifetime, or with a name of its data in
    /// another case is the record of its `;off` line by the identity of a record of a set. The
    /// change between the files and the head names it, and its transaction turns it on. The record
    /// keeps the comment of its `;off` line, and `Document::apply` writes its line anew with it, as
    /// the replay keeps the notes of its identity (rule 11), so the checkpoint keeps the layout.
    /// Break: carry no notes in `Document::carried`, and the line comes without its comment, so the
    /// export comes.
    #[test]
    fn a_checkpoint_turns_on_a_record_by_its_identity() {
        let files_text = format!(
            "{FILES};off www 60 IN A 192.0.2.7 ; the old one\n;off mx IN MX 10 Mail.example.test.\n"
        );
        let files = checkpoint_parts(&files_text, &[]);
        let head = "$TTL 300\n\
            @   IN SOA ns.example.test. admin.example.test. ( 3 3600 600 604800 300 )\n\
            @   IN NS  ns.example.test.\n\
            ns  IN A   192.0.2.1\n\
            old IN A   192.0.2.9\n\
            WWW 61 IN A 192.0.2.7\n\
            mx IN MX 10 mail.example.test.\n";
        let (text, at_head) = rewrite(&files, head);
        let Some(Rewritten::Kept(text)) = text else {
            panic!("the kept text loses the comment of the record turned on: {text:?}");
        };
        assert_eq!(
            text,
            format!(
                "{}WWW 61 IN A 192.0.2.7 ; the old one\nmx 300 IN MX 10 mail.example.test.\n",
                FILES.replace("( 1 ", "( 3 ")
            )
        );
        assert!(reads_as(&files, &text, &at_head), "{text}");

        let (at_files, _) = document_of(Path::new(""), &checkpoint_id(), &files).unwrap();
        let change = change_between(&at_files, &at_head);
        let transaction = zone::journal::Transaction::change(
            1,
            (Serial::new(1), Serial::new(3)),
            1,
            [0; 16],
            &change,
        )
        .unwrap();
        let turned_on = transaction
            .added
            .iter()
            .filter(|added| added.how == zone::journal::Addition::TurnedOn)
            .count();
        assert_eq!(turned_on, 2, "{transaction:?}");
        assert!(
            transaction
                .removed
                .iter()
                .all(|removed| removed.how != zone::journal::Removal::DeletedWhileOff),
            "{transaction:?}"
        );
    }

    /// A zone written whole keeps its records turned off, as the `;off` lines of its export.
    #[test]
    fn a_checkpoint_written_whole_keeps_the_records_turned_off() {
        let records = "$TTL 300\n\
            @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
            @   IN NS  ns.example.test.\n\
            ns  IN A   192.0.2.1\n\
            $INCLUDE hosts.zone\n";
        let files = checkpoint_parts(records, &[("hosts.zone", ";off www IN A 192.0.2.7\n")]);
        let (text, at_head) = rewrite(&files, &format!("{HEAD};off www IN A 192.0.2.7\n"));
        let Some(Rewritten::Whole(text)) = text else {
            panic!("the zone is written whole: {text:?}");
        };
        assert!(text.contains(";off www IN A 192.0.2.7\n"), "{text}");
        assert!(reads_as(&files, &text, &at_head), "{text}");
    }

    /// A zone that `$INCLUDE` splits is written whole, as its export, which reads as the zone at
    /// the head with the included file still beside it.
    #[test]
    fn a_checkpoint_of_a_zone_with_an_include_writes_the_zone_whole() {
        let records = "$TTL 300\n\
            @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
            @   IN NS  ns.example.test.\n\
            ns  IN A   192.0.2.1\n\
            $INCLUDE hosts.zone\n";
        let files = checkpoint_parts(records, &[("hosts.zone", "old IN A 192.0.2.9\n")]);
        let (text, at_head) = rewrite(&files, HEAD);
        let Some(Rewritten::Whole(text)) = text else {
            panic!("the zone is written whole: {text:?}");
        };
        assert!(!text.contains("$INCLUDE"), "{text}");
        assert!(reads_as(&files, &text, &at_head), "{text}");
    }

    /// A zone of `example.test` read from `text`, for the tests of the times of a checkpoint.
    fn timed(text: &str) -> zone::Zone {
        let files = checkpoint_parts(text, &[]);
        one(Path::new(""), &checkpoint_id(), &files).unwrap()
    }

    /// Each record of `records`, as `owner type data ttl`.
    fn lines_of(records: &[dns_proto::Record<'static>]) -> Vec<String> {
        records
            .iter()
            .map(|record| {
                format!(
                    "{} {} {} {}",
                    record.name,
                    record.record_type(),
                    record.rdata,
                    record.ttl.seconds()
                )
            })
            .collect()
    }

    /// Each time of `change`, as `owner type data ttl seconds`.
    fn times_of_change(change: &zone::Change) -> Vec<String> {
        change
            .times()
            .iter()
            .map(|(record, time)| {
                format!(
                    "{} {} {} {} {}",
                    record.name,
                    record.record_type(),
                    record.rdata,
                    record.ttl.seconds(),
                    time.get()
                )
            })
            .collect()
    }

    const TIMED_HEAD: &str = "$TTL 300\n\
        @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
        @   IN NS  ns.example.test.\n\
        ns  IN A   192.0.2.1\n";

    /// `change_between` writes the times in the forms of the frames, each case with its lists
    /// written out: a time set and one changed on a record that both serve are an add alone with
    /// the time of the head; a clear is an add alone with no time; a new lifetime with a time is
    /// the removal and the add with the time; a turn on with a time at the head is in `off_removed`
    /// and `added` with the time; a record that both hold with one time adds nothing. Break:
    /// `times` left empty, or the add alone of a record whose time moved left out.
    #[test]
    fn the_change_of_a_checkpoint_carries_the_times_of_the_head() {
        let t1 = "2026-10-01T00:00:00Z";
        let t2 = "2026-10-02T00:00:00Z";
        let (one_day, two_days) = (1_790_812_800u64, 1_790_899_200u64);
        let before = timed(&format!(
            "{TIMED_HEAD}set IN A 192.0.2.10\nmoved IN A 192.0.2.11 ;refreshed={t1}\n\
             gone IN A 192.0.2.12 ;refreshed={t1}\nlife 60 IN A 192.0.2.13\n\
             same IN A 192.0.2.15 ;refreshed={t1}\n;off on IN A 192.0.2.14\n"
        ));
        let after = timed(&format!(
            "{TIMED_HEAD}set IN A 192.0.2.10 ;refreshed={t1}\n\
             moved IN A 192.0.2.11 ;refreshed={t2}\ngone IN A 192.0.2.12\n\
             life 90 IN A 192.0.2.13 ;refreshed={t2}\nsame IN A 192.0.2.15 ;refreshed={t1}\n\
             on IN A 192.0.2.14 ;refreshed={t1}\n"
        ));
        let change = change_between(&before, &after);
        assert_eq!(
            lines_of(&change.removed),
            ["life.example.test. A 192.0.2.13 60"]
        );
        let mut added = lines_of(&change.added);
        added.sort();
        assert_eq!(
            added,
            [
                "gone.example.test. A 192.0.2.12 300",
                "life.example.test. A 192.0.2.13 90",
                "moved.example.test. A 192.0.2.11 300",
                "on.example.test. A 192.0.2.14 300",
                "set.example.test. A 192.0.2.10 300",
            ]
        );
        assert_eq!(
            lines_of(&change.off_removed),
            ["on.example.test. A 192.0.2.14 300"]
        );
        assert!(change.off_added.is_empty());
        assert_eq!(
            times_of_change(&change),
            [
                format!("life.example.test. A 192.0.2.13 90 {two_days}"),
                format!("moved.example.test. A 192.0.2.11 300 {two_days}"),
                format!("on.example.test. A 192.0.2.14 300 {one_day}"),
                format!("set.example.test. A 192.0.2.10 300 {one_day}"),
            ]
        );
    }

    /// A text that keeps a mark whose time the head dropped is no checkpoint of the head, while it
    /// holds the same records: so `checkpoint_text` takes the export there, never that text. Break:
    /// `same_records` in `checkpoint_reads_as`.
    #[test]
    fn a_text_with_a_stale_mark_is_no_checkpoint_of_the_head() {
        let stale = format!("{TIMED_HEAD}www IN A 192.0.2.80 ;refreshed=2026-10-01T00:00:00Z\n");
        let files = checkpoint_parts(&stale, &[]);
        let head = timed(&format!("{TIMED_HEAD}www IN A 192.0.2.80\n"));
        assert!(
            checkpoint_reads_as(Path::new(""), &checkpoint_id(), &files, &stale, &head).is_none()
        );
        assert!(same_records(&timed(&stale), &head));
        let fresh = format!("{TIMED_HEAD}www IN A 192.0.2.80\n");
        assert!(
            checkpoint_reads_as(Path::new(""), &checkpoint_id(), &files, &fresh, &head).is_some()
        );
    }

    /// Two zones of the same records with one time apart are not the same state of a checkpoint,
    /// and they still hold the same records for the thaw, the rollback and the warning of a serial,
    /// which compare records alone. Break: the times compared in `same_records`.
    #[test]
    fn a_time_apart_is_another_checkpoint_and_the_same_records() {
        let one = timed(&format!(
            "{TIMED_HEAD}www IN A 192.0.2.80 ;refreshed=2026-10-01T00:00:00Z\n"
        ));
        let other = timed(&format!(
            "{TIMED_HEAD}www IN A 192.0.2.80 ;refreshed=2026-10-02T00:00:00Z\n"
        ));
        let none = timed(&format!("{TIMED_HEAD}www IN A 192.0.2.80\n"));
        assert!(same_records(&one, &other) && same_records(&one, &none));
        assert!(!same_checkpoint_state(&one, &other));
        assert!(!same_checkpoint_state(&one, &none));
        assert!(!same_checkpoint_state(&none, &one));
        assert!(same_checkpoint_state(&one, &one));
    }

    /// A checkpoint of a change of times alone keeps the layout: each line whose time moved takes
    /// its mark in place, a cleared one loses it, and every other byte of the file stays, comments
    /// and spacing included. Break: rule 5 giving `Canonical` for every edit, which writes the
    /// export.
    #[test]
    fn a_checkpoint_of_times_keeps_every_other_byte() {
        let files_text = String::from(
            "$TTL 300\n; the house\n\
             @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
             @   IN NS  ns.example.test.\n\
             ns  IN A   192.0.2.1 ; the server\n\
             nas IN A   192.0.2.10 ;refreshed=2026-10-01T00:00:00Z lease\n\
             tv  IN A   192.0.2.11\n\
             pc  IN A   192.0.2.12 ;refreshed=2026-10-01T00:00:00Z\n",
        );
        let head = "$TTL 300\n\
             @   IN SOA ns.example.test. admin.example.test. ( 2 3600 600 604800 300 )\n\
             @   IN NS  ns.example.test.\n\
             ns  IN A   192.0.2.1\n\
             nas IN A   192.0.2.10 ;refreshed=2026-10-05T00:00:00Z\n\
             tv  IN A   192.0.2.11 ;refreshed=2026-10-06T00:00:00Z\n\
             pc  IN A   192.0.2.12\n";
        let files = checkpoint_parts(&files_text, &[]);
        let (text, at_head) = rewrite(&files, head);
        let Some(Rewritten::Kept(text)) = text else {
            panic!("the layout is kept: {text:?}");
        };
        let want = files_text
            .replace("( 1 3600", "( 2 3600")
            .replace(
                "192.0.2.10 ;refreshed=2026-10-01T00:00:00Z lease",
                "192.0.2.10 ;refreshed=2026-10-05T00:00:00Z lease",
            )
            .replace(
                "tv  IN A   192.0.2.11\n",
                "tv  IN A   192.0.2.11 ;refreshed=2026-10-06T00:00:00Z\n",
            )
            .replace(
                "192.0.2.12 ;refreshed=2026-10-01T00:00:00Z\n",
                "192.0.2.12\n",
            );
        assert_eq!(text, want);
        let mut written = files.clone();
        written.records = Some(Cow::Owned(text));
        let read = one(Path::new(""), &checkpoint_id(), &written).unwrap();
        assert!(same_checkpoint_state(&read, &at_head));
    }

    /// The zone `at` after a frame that moves its serial by one and makes `change`.
    fn moved(at: &zone::Zone, mut change: zone::Change) -> zone::Zone {
        let before = at
            .holds()
            .find(|record| record.record_type() == dns_proto::RecordType::SOA)
            .unwrap()
            .clone();
        let mut after = before.clone();
        if let dns_proto::RData::Soa(soa) = &mut after.rdata {
            soa.serial = soa.serial.plus(1);
        }
        let serial = at.soa().serial;
        change.removed.insert(0, before);
        change.added.insert(0, after);
        let frame =
            zone::journal::Transaction::change(1, (serial, serial.plus(1)), 1, [0; 16], &change)
                .unwrap();
        at.replay(&frame).unwrap()
    }

    /// A change that removes `removed`, adds `added` and adds `off_added` turned off.
    fn change(
        removed: Vec<dns_proto::Record<'static>>,
        added: Vec<dns_proto::Record<'static>>,
        off_added: Vec<dns_proto::Record<'static>>,
    ) -> zone::Change {
        let mut change = zone::Change::default();
        change.removed = removed;
        change.added = added;
        change.off_added = off_added;
        change
    }

    /// The record of `zone`, served or turned off, at `owner` below `example.test`.
    fn named<'z>(zone: &'z zone::Zone, owner: &str) -> &'z dns_proto::Record<'static> {
        let name = dns_proto::Name::from_text(&format!("{owner}.example.test")).unwrap();
        zone.holds()
            .chain(zone.turned_off())
            .find(|record| record.name == name)
            .unwrap()
    }

    /// The zone that `text` reads as, in place of the `records.zone` of `files`.
    fn read_back(files: &Parts<'_>, text: &str) -> zone::Zone {
        let mut written = files.clone();
        written.records = Some(Cow::Owned(text.to_string()));
        one(Path::new(""), &checkpoint_id(), &written).unwrap()
    }

    /// A note of the journal that clears the expiry time of a record and keeps its comment leaves
    /// the same records and the same comments as the files that hold its `;expires=` mark. Those
    /// files are no checkpoint of the head: a kept line would keep the mark, and the record would
    /// go at a time that was removed. A note that moves the time is no
    /// checkpoint of them either. The control: a note of the same notes is. Break: compare no
    /// expiry time in `same_checkpoint_state`.
    #[test]
    fn an_expiry_time_that_the_journal_cleared_is_no_checkpoint_of_the_files() {
        let text = format!("{FILES}www IN A 192.0.2.80 ;expires=2027-01-15T08:00:00Z the web\n");
        let at_files = zone::Zone::read_files(
            checkpoint_id(),
            dns_proto::Name::from_text("example.test").unwrap(),
            &zone::Files::one(&text).with_record_expiry(true),
        )
        .unwrap();
        let www = named(&at_files, "www").clone();
        assert_eq!(
            at_files.expiry_of(&www).map(zone::Expiry::get),
            Some(1_800_000_000)
        );
        let noted = |expiry: Option<u64>| {
            let serial = at_files.soa().serial;
            let frame = zone::journal::Transaction {
                kind: zone::journal::Kind::Change,
                sequence: 1,
                serial_before: serial,
                serial_after: serial,
                time: 1,
                command: [0; 16],
                removed: Vec::new(),
                added: Vec::new(),
                noted: vec![zone::journal::Noted {
                    record: www.clone(),
                    notes: zone::Notes::new(
                        zone::RecordComment::new("the web"),
                        expiry.and_then(zone::Expiry::new),
                    ),
                }],
            };
            at_files.replay(&frame).unwrap()
        };
        let cleared = noted(None);
        assert_eq!(cleared.expiry_of(&www), None);
        assert_eq!(
            cleared.comment_of(&www).map(|c| c.as_str()),
            Some("the web")
        );
        assert!(same_records(&at_files, &cleared));
        assert!(!same_checkpoint_state(&at_files, &cleared));
        assert!(!same_checkpoint_state(&cleared, &at_files));
        assert!(!same_checkpoint_state(
            &at_files,
            &noted(Some(1_900_000_000))
        ));
        assert!(same_checkpoint_state(
            &at_files,
            &noted(Some(1_800_000_000))
        ));
        // The checkpoint reads its text back with the key of the zone, so a head with a
        // moved time takes the kept text, with the new mark in place of the old one. Without the
        // key, a head with an expiry time finds no text that reads as it, and the checkpoint gives
        // none rather than lose the time. The head with the time cleared takes a text either way.
        // Break: read the text back without the key in `read_entry`.
        let keyed = Parts {
            meta: Some(Cow::Borrowed(
                "name = \"example.test\"\nkind = \"primary\"\nrecord_expiry = true\n",
            )),
            ..checkpoint_parts(&text, &[])
        };
        let plain = checkpoint_parts(&text, &[]);
        let checkpoint = |files: &Parts<'_>, at_head: &zone::Zone| {
            checkpoint_text(Path::new(""), &checkpoint_id(), files, at_head, u64::MAX).unwrap()
        };
        let moved = checkpoint(&keyed, &noted(Some(1_900_000_000)));
        let Some((Rewritten::Kept(kept), _)) = moved else {
            panic!("a kept text: {moved:?}");
        };
        assert_eq!(
            kept,
            format!("{FILES}www IN A 192.0.2.80 ;expires=2030-03-17T17:46:40Z the web\n")
        );
        assert_eq!(checkpoint(&plain, &noted(Some(1_900_000_000))), None);
        assert!(checkpoint(&keyed, &cleared).is_some());
        assert!(checkpoint(&plain, &cleared).is_some());
    }

    /// A record that one frame removes and a later one adds again has lost its comment, as the
    /// replay one by one gives it, though the file still holds its old line. The change of the
    /// checkpoint clears its notes, so the kept text takes the comment away in place (rule 11). It
    /// reads back with no comment on the record, and keeps the comments of the others. The bound
    /// that it gives holds the zone that the text reads back as. Break: give the change no notes in
    /// `change_between`, and the kept text brings the comment back, so the export comes.
    #[test]
    fn a_comment_that_the_journal_dropped_does_not_come_back_at_the_checkpoint() {
        let files_text = format!("{FILES}www IN A 192.0.2.80 ; the web\n");
        let files = checkpoint_parts(&files_text, &[]);
        let at_files = one(Path::new(""), &checkpoint_id(), &files).unwrap();
        let www = named(&at_files, "www").clone();
        let gone = moved(&at_files, change(vec![www.clone()], Vec::new(), Vec::new()));
        let at_head = moved(&gone, change(Vec::new(), vec![www.clone()], Vec::new()));
        assert_eq!(at_head.comment_of(&www), None);
        let (text, bound) =
            checkpoint_text(Path::new(""), &checkpoint_id(), &files, &at_head, u64::MAX)
                .unwrap()
                .unwrap();
        let Rewritten::Kept(text) = text else {
            panic!("the comment does not go in place: {text:?}");
        };
        assert_eq!(
            text,
            format!("{}www IN A 192.0.2.80\n", FILES.replace("( 1 ", "( 3 "))
        );
        let read = read_back(&files, &text);
        assert_eq!(read.comment_of(&www), None, "{text}");
        assert_eq!(
            read.comment_of(named(&read, "ns")).map(|c| c.as_str()),
            Some("the server")
        );
        assert!(bound >= read.text_bound() && bound >= at_head.text_bound());
    }

    /// A file gives a record a comment with a word that starts `;refreshed=`, with no mark, and an
    /// update then gives the record a time. The kept text cannot put the mark before that word, so
    /// the checkpoint writes the export, with the word as `; refreshed=`. The text reads back as the
    /// zone at the head, with the time and the comment on the record, so the checkpoint passes, and
    /// it logs one warning that names the record. Breaks: compare each comment as
    /// the zone holds it in `same_checkpoint_state`, and no text reads back; log nothing for
    /// `Zone::respaced`, and the warning is gone.
    #[test]
    fn a_checkpoint_of_a_comment_with_the_word_of_a_mark_keeps_the_comment() {
        let files_text =
            format!("{FILES}www IN A 192.0.2.80 ; see ;refreshed=2020-01-01T00:00:00Z\n");
        let files = checkpoint_parts(&files_text, &[]);
        let at_files = one(Path::new(""), &checkpoint_id(), &files).unwrap();
        let www = named(&at_files, "www").clone();
        let time = zone::Refreshed::new(1_790_812_800).unwrap();
        let timed = change(Vec::new(), vec![www.clone()], Vec::new())
            .with_times(zone::Times::new(vec![(www.clone(), time)]).unwrap())
            .unwrap();
        let at_head = moved(&at_files, timed);
        assert_eq!(at_head.time_of(&www), Some(time));
        let mut result = None;
        let log = logged(|| {
            result = Some(checkpoint_text(
                Path::new(""),
                &checkpoint_id(),
                &files,
                &at_head,
                u64::MAX,
            ));
        });
        let (text, _) = result.unwrap().unwrap().expect("the export reads back");
        let Rewritten::Whole(text) = text else {
            panic!("the kept text takes no mark: {text:?}");
        };
        assert!(
            text.lines().any(|line| line.starts_with("www ")
                && line.ends_with(
                    " ;refreshed=2026-10-01T00:00:00Z see ; refreshed=2020-01-01T00:00:00Z"
                )),
            "{text}"
        );
        let read = read_back(&files, &text);
        assert_eq!(read.time_of(&www), Some(time));
        assert_eq!(
            read.comment_of(&www).map(|c| c.as_str()),
            Some("see ; refreshed=2020-01-01T00:00:00Z")
        );
        assert_eq!(
            log.matches("so the checkpoint writes the word as").count(),
            1,
            "{log}"
        );
        assert!(log.contains("www.example.test."), "{log}");
        // The line names the owner and the type, and no data of the record. Break: the
        // whole line of the record logged, as it was.
        assert!(log.contains("rtype"), "{log}");
        assert!(!log.contains("192.0.2.80"), "{log}");
    }

    /// The same case in a zone with `record_expiry`, with a word that starts `;expires=` alone: the
    /// export writes it as `; expires=` after the new `;refreshed=` mark, and the warning names
    /// `;expires=` and not `;refreshed=`. The control: without the key the word is no
    /// mark, the kept text takes the time in place, and nothing is logged. Break: the warning of
    /// before, which named `;refreshed=` alone.
    #[test]
    fn a_checkpoint_names_the_expires_word_that_it_respaced() {
        let files_text =
            format!("{FILES}www IN A 192.0.2.80 ; see ;expires=2031-01-01T00:00:00Z\n");
        let time = zone::Refreshed::new(1_790_812_800).unwrap();
        let run = |meta: &'static str| {
            let files = Parts {
                meta: Some(Cow::Borrowed(meta)),
                ..checkpoint_parts(&files_text, &[])
            };
            let at_files = one(Path::new(""), &checkpoint_id(), &files).unwrap();
            let www = named(&at_files, "www").clone();
            let timed = change(Vec::new(), vec![www.clone()], Vec::new())
                .with_times(zone::Times::new(vec![(www.clone(), time)]).unwrap())
                .unwrap();
            let at_head = moved(&at_files, timed);
            let mut result = None;
            let log = logged(|| {
                result = Some(checkpoint_text(
                    Path::new(""),
                    &checkpoint_id(),
                    &files,
                    &at_head,
                    u64::MAX,
                ));
            });
            let (text, _) = result.unwrap().unwrap().expect("a text that reads back");
            (text, log)
        };
        let (text, log) =
            run("name = \"example.test\"\nkind = \"primary\"\nrecord_expiry = true\n");
        let Rewritten::Whole(text) = text else {
            panic!("the kept text takes no mark before the word: {text:?}");
        };
        assert!(
            text.lines().any(|line| line.starts_with("www ")
                && line.ends_with(
                    " ;refreshed=2026-10-01T00:00:00Z see ; expires=2031-01-01T00:00:00Z"
                )),
            "{text}"
        );
        assert!(
            log.contains("holds a word that starts ;expires=, which would read")
                && log.contains("writes the word as ; expires= and keeps"),
            "{log}"
        );
        assert!(!log.contains(";refreshed="), "{log}");

        let (text, log) = run(CHECKPOINT_META);
        assert_eq!(
            text,
            Rewritten::Kept(format!(
                "{}www IN A 192.0.2.80 ;refreshed=2026-10-01T00:00:00Z see \
                 ;expires=2031-01-01T00:00:00Z\n",
                FILES.replace("( 1 ", "( 2 ")
            ))
        );
        assert!(log.is_empty(), "{log}");
    }

    /// The note of `record` to `comment`, or none for a clear.
    fn note(record: &dns_proto::Record<'static>, comment: Option<&str>) -> zone::journal::Noted {
        zone::journal::Noted {
            record: record.clone(),
            notes: zone::Notes::new(comment.and_then(zone::RecordComment::new), None),
        }
    }

    /// A checkpoint after a frame of notes writes them into the lines of their records, and keeps
    /// every other byte: a comment changed, a comment set on an `;off` line, a comment set on a
    /// line with none, and a comment cleared. The text reads back as the head. Break: give the
    /// change no notes in `change_between`, and the kept text keeps the comments of the files, so
    /// the export comes.
    #[test]
    fn a_checkpoint_writes_the_notes_of_the_head_in_place() {
        let files_text = format!(
            "{FILES};off tv IN A 192.0.2.11\nwww IN A 192.0.2.80\nnas IN A 192.0.2.10   ; lease\n"
        );
        let files = checkpoint_parts(&files_text, &[]);
        let at_files = one(Path::new(""), &checkpoint_id(), &files).unwrap();
        let notes = vec![
            note(named(&at_files, "ns"), Some("the name server")),
            note(named(&at_files, "tv"), Some("off for now")),
            note(named(&at_files, "www"), Some("the web")),
            note(named(&at_files, "nas"), None),
        ];
        let at_head = moved(
            &at_files,
            change(Vec::new(), Vec::new(), Vec::new())
                .with_notes(notes)
                .unwrap(),
        );
        let (text, _) =
            checkpoint_text(Path::new(""), &checkpoint_id(), &files, &at_head, u64::MAX)
                .unwrap()
                .unwrap();
        let want = "$TTL 300\n; the house\n\
            @   IN SOA ns.example.test. admin.example.test. ( 2 3600 600 604800 300 )\n\
            @   IN NS  ns.example.test.\n\
            ns  IN A   192.0.2.1 ; the name server\n\
            old IN A   192.0.2.9\n\
            ;off tv IN A 192.0.2.11 ; off for now\n\
            www IN A 192.0.2.80 ; the web\n\
            nas IN A 192.0.2.10\n";
        assert_eq!(text, Rewritten::Kept(want.to_string()));
        assert!(same_checkpoint_state(&read_back(&files, want), &at_head));
    }

    /// A checkpoint whose kept text cannot hold a note falls back to the export, and the export
    /// keeps every comment of a record: of the SOA, of a served record, of an `;off` line, and the
    /// new comment, which has a word of a mark after the time of its record and goes out as
    /// `; refreshed=` with its warning. The text reads back as the head. Break: let
    /// `Document::as_written` give the comment as `after_a_mark` writes it, and the kept text holds
    /// it with no warning.
    #[test]
    fn a_checkpoint_that_falls_back_to_the_export_keeps_every_comment() {
        let files_text = format!(
            "{};off old IN A 192.0.2.9 ; the old one\nwww IN A 192.0.2.80 ;refreshed=2026-10-01T00:00:00Z\n",
            FILES
                .replace(
                    "( 1 3600 600 604800 300 )",
                    "( 1 3600 600 604800 300 ) ; authority"
                )
                .replace("old IN A   192.0.2.9\n", "")
        );
        let files = checkpoint_parts(&files_text, &[]);
        let at_files = one(Path::new(""), &checkpoint_id(), &files).unwrap();
        let www = named(&at_files, "www").clone();
        let at_head = moved(
            &at_files,
            change(Vec::new(), Vec::new(), Vec::new())
                .with_notes(vec![note(&www, Some("see ;refreshed=x"))])
                .unwrap(),
        );
        let mut result = None;
        let log = logged(|| {
            result = Some(checkpoint_text(
                Path::new(""),
                &checkpoint_id(),
                &files,
                &at_head,
                u64::MAX,
            ));
        });
        let (text, _) = result.unwrap().unwrap().expect("the export reads back");
        let Rewritten::Whole(text) = text else {
            panic!("a kept text holds the comment after the mark: {text:?}");
        };
        let read = read_back(&files, &text);
        let comment = |zone: &zone::Zone, owner: &str| {
            zone.comment_of(named(zone, owner))
                .map(|c| c.as_str().to_owned())
        };
        assert_eq!(
            comment(&read, "ns").as_deref(),
            Some("the server"),
            "{text}"
        );
        assert_eq!(
            comment(&read, "old").as_deref(),
            Some("the old one"),
            "{text}"
        );
        assert_eq!(
            comment(&read, "www").as_deref(),
            Some("see ; refreshed=x"),
            "{text}"
        );
        assert_eq!(read.soa_comment().map(|c| c.as_str()), Some("authority"));
        assert!(same_checkpoint_state(&read, &at_head));
        assert_eq!(
            log.matches("so the checkpoint writes the word as").count(),
            1,
            "{log}"
        );
    }

    /// A record of several lines with its comment after the `)`, turned off. The head keeps the
    /// comment of the record turned off, and the kept text writes its `;off` line anew with that
    /// comment, carried from the line that went (rule 11). Break: carry no notes in
    /// `Document::carried`, and the export comes.
    #[test]
    fn a_record_of_several_lines_turned_off_keeps_its_comment_at_the_checkpoint() {
        let files_text = format!("{FILES}txt IN TXT ( \"one\"\n\t\"two\" ) ; the set\n");
        let files = checkpoint_parts(&files_text, &[]);
        let at_files = one(Path::new(""), &checkpoint_id(), &files).unwrap();
        let txt = named(&at_files, "txt").clone();
        let at_head = moved(
            &at_files,
            change(vec![txt.clone()], Vec::new(), vec![txt.clone()]),
        );
        assert_eq!(
            at_head.comment_of(&txt).map(|c| c.as_str()),
            Some("the set")
        );
        let (text, _) =
            checkpoint_text(Path::new(""), &checkpoint_id(), &files, &at_head, u64::MAX)
                .unwrap()
                .unwrap();
        let Rewritten::Kept(text) = text else {
            panic!("the kept text loses the comment of the record turned off: {text:?}");
        };
        assert_eq!(
            text,
            format!(
                "{};off txt 300 IN TXT \"one\" \"two\" ; the set\n",
                FILES.replace("( 1 ", "( 2 ")
            )
        );
        let read = read_back(&files, &text);
        assert_eq!(read.turned_off().len(), 1, "{text}");
        assert_eq!(
            read.comment_of(&txt).map(|c| c.as_str()),
            Some("the set"),
            "{text}"
        );
    }
}

/// The readers of the zones of a config root, through held directories. A hook makes
/// each change between two steps of the read.
#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod held_tests {
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};

    use super::{ZoneId, parts_in_root, parts_under};
    use crate::walk::{Point, hook};

    const RECORDS: &str = "$TTL 300\n@ IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 \
                           604800 300 )\n@ IN NS ns.home.arpa.\nns IN A 192.168.1.2\n";

    /// A config root with the zone `home-arpa`, and beside it a directory outside the root with
    /// the files of a zone of the same names and other text.
    fn tree() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("config");
        let zone = root.join("zones/home-arpa");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join("zone.toml"), "name = \"home.arpa\"\n").unwrap();
        std::fs::write(zone.join("records.zone"), RECORDS).unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("zone.toml"), "name = \"home.arpa\"\n").unwrap();
        std::fs::write(
            outside.join("records.zone"),
            format!("; outside\n{RECORDS}"),
        )
        .unwrap();
        (dir, root, outside)
    }

    /// Swap the zone directory for a link to `outside` once, at `point` of the step `at`.
    fn swap_at(
        dir: &Path,
        root: &Path,
        outside: &Path,
        at: PathBuf,
        point: Point,
    ) -> crate::walk::Hooked {
        let zone = root.join("zones/home-arpa");
        let moved = dir.join("moved");
        let outside = outside.to_path_buf();
        let mut once = true;
        hook(move |path, reached| {
            if once && reached == point && path == at {
                once = false;
                std::fs::rename(&zone, &moved).unwrap();
                symlink(&outside, &zone).unwrap();
            }
        })
    }

    /// The reader of the import refuses a zone directory swapped for a link, before its open or
    /// after its listing, and the same tree with no swap reads the zone. The reads by path read the
    /// zone outside the root, so the import compared a text nobody wrote there.
    #[test]
    fn the_reader_of_one_zone_refuses_a_directory_swapped_for_a_link() {
        let id = ZoneId::new("home-arpa").unwrap();
        let (_dir, root, _) = tree();
        let parts = parts_in_root(&root, &id).unwrap();
        assert_eq!(parts.records.as_deref(), Some(RECORDS));

        let zone = PathBuf::from("zones/home-arpa");
        for (at, point) in [
            (zone.clone(), Point::Directory),
            (zone.join("records.zone"), Point::File),
        ] {
            let (dir, root, outside) = tree();
            let _hooked = swap_at(dir.path(), &root, &outside, root.join(&at), point);
            let error = parts_in_root(&root, &id)
                .expect_err("the link was followed")
                .to_string();
            assert!(
                error.contains("zones/home-arpa") && error.contains("symbolic link"),
                "{point:?}: {error}"
            );
        }
    }

    /// The reader of every zone refuses a zone directory swapped for a link after its listing.
    #[test]
    fn the_reader_of_every_zone_refuses_a_directory_swapped_for_a_link() {
        let (_dir, root, _) = tree();
        assert_eq!(parts_under(&root).unwrap().len(), 1);

        let (dir, root, outside) = tree();
        let at = root.join("zones/home-arpa/records.zone");
        let _hooked = swap_at(dir.path(), &root, &outside, at, Point::File);
        let error = parts_under(&root)
            .expect_err("the link was followed")
            .to_string();
        assert!(
            error.contains("zones/home-arpa") && error.contains("symbolic link"),
            "{error}"
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod reads_as_stub_tests {
    use super::*;

    /// `reads_as_stub` reads a stub with every check of a stub. A learned stub with a
    /// `records.zone`, a static stub with another master file beside it, and a static stub with a
    /// record that is neither its NS set nor the address of a server inside it each say no, as a
    /// primary does. A valid stub of each kind says yes. Break: the kind read from `zone.toml`
    /// alone, which takes the three as stubs.
    #[test]
    fn a_stub_reads_as_a_stub_with_every_check_of_a_stub() {
        let root = Path::new("/config");
        let id = ZoneId::new("lab").unwrap();
        let learned = "name = \"lab.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n";
        let fixed = "name = \"lab.example\"\nkind = \"stub\"\n";
        let servers =
            "lab.example. 300 IN NS ns.lab.example.\nns.lab.example. 300 IN A 192.0.2.9\n";
        let parts = |meta: &'static str,
                     records: Option<&'static str>,
                     included: &[(&str, &'static str)]| Parts {
            meta: Some(Cow::Borrowed(meta)),
            records: records.map(Cow::Borrowed),
            included: included
                .iter()
                .map(|(name, text)| (name.to_string(), Cow::Borrowed(*text)))
                .collect(),
        };
        let www = "lab.example. 300 IN NS ns.lab.example.\nns.lab.example. 300 IN A 192.0.2.9\n\
                   www.lab.example. 300 IN A 192.0.2.80\n";
        let primary = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                       ns IN A 192.0.2.9\n";
        for (case, read) in [
            (
                "a learned stub with records",
                parts(learned, Some(servers), &[]),
            ),
            (
                "a static stub with a master file",
                parts(fixed, Some(servers), &[("more.zone", servers)]),
            ),
            (
                "a static stub with a record past its servers",
                parts(fixed, Some(www), &[]),
            ),
            (
                "a primary",
                parts("name = \"lab.example\"\n", Some(primary), &[]),
            ),
        ] {
            assert!(!reads_as_stub(root, &id, &read), "{case}");
        }
        for read in [parts(learned, None, &[]), parts(fixed, Some(servers), &[])] {
            assert!(reads_as_stub(root, &id, &read));
        }
    }
}
