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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod catalog_key_tests;
mod catalog_member;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod catalog_member_tests;
mod catalog_standing;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod catalog_standing_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod catalog_tests;
mod catalog_zone;
mod consumer_member;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod consumer_member_tests;
mod encrypted_primaries;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod encrypted_primaries_tests;
mod local_root;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod local_root_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod primary_key_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod revision_answer_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod revision_log_tests;
mod secondary_catalog;
pub(crate) use secondary_catalog::NO_CHANNEL_OF_A_MEMBER;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod secondary_catalog_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod secondary_key_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod secondary_tests;
pub(crate) mod signing;
pub use signing::{
    Declared, SigningKind, declared_signed, signing_in, signing_is_open, signing_values_in,
    zsk_days_in,
};
pub mod update_forward;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod update_forward_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod update_key_tests;
mod zonemd;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod zonemd_tests;

pub use catalog_member::{CatalogMember, SaltedMember};
pub use catalog_standing::{CatalogStanding, catalog_standing_in, catalog_standing_in_set};
pub use catalog_zone::{Catalogs, MAX_APEX, QUERY_FROM, Rows, no_row, serial_without_row};
use consumer_member::{ConsumerMember, Consumers};
pub use consumer_member::{Inherited, inherited_of, secondary_catalogs_in};
pub use encrypted_primaries::encrypted_secondaries_in;
pub use encrypted_primaries::{EncryptedPrimaries, EncryptedSecondaries, PrimaryChannel};
pub use local_root::{
    LocalRoot, LocalRootZone, MAX_SOURCES, RootSources, local_root_ids, local_root_in,
};
pub use secondary_catalog::{
    DEFAULT_MAX_MEMBERS, MAX_MEMBER_NAMES, MAX_MEMBERS, MAX_PROFILE_KEYS, MAX_PROFILES,
    MemberSettings, Profile, SecondaryCatalog,
};
pub use secondary_catalog::{profile_keys, secondary_catalogs_in_set};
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
    /// The records are copied from the primaries of the zone by zone transfer. Boxed, as its keys
    /// make it the largest kind.
    Secondary(Box<Secondary>),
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
/// timers and the value of `zonemd` that its `zone.toml` writes. A member of a secondary catalog
/// zone takes each setting that its file leaves out from its catalog, in the read of a set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secondary {
    primaries: Option<Primaries>,
    bounds: WrittenBounds,
    zonemd: Option<ZonemdPolicy>,
    notify_from: Option<Vec<IpNet>>,
    notifiers: Option<zone::Notifiers>,
    /// The TSIG key of the primaries, in lower case, from the file alone: a member whose file
    /// writes no `primaries` keeps it here, and never takes one of its catalog.
    primary_key: Option<dns_proto::Name<'static>>,
    /// How the zone asks its primaries: over plain DNS, or over TLS or QUIC alone.
    channel: PrimaryChannel,
    member: Option<ConsumerMember>,
}

impl Secondary {
    /// The servers that the zone copies its records from, in the order of the file, or `None` for
    /// a member of a secondary catalog zone whose file writes none.
    pub fn primaries(&self) -> Option<&Primaries> {
        self.primaries.as_ref()
    }

    /// The `zonemd` that `zone.toml` writes, or `None` where the zone takes the one of `[zones]`.
    pub fn written_zonemd(&self) -> Option<ZonemdPolicy> {
        self.zonemd
    }

    /// Who can notify the zone, by its file alone: its primaries, and the `notify_from` that
    /// `zone.toml` writes, or `None` where the zone takes the one of `[zones]`, which the query
    /// path reads. `None` for a member whose file writes no `primaries`.
    pub fn notifiers(&self) -> Option<&zone::Notifiers> {
        self.notifiers.as_ref()
    }

    /// The TSIG key of the primaries that `zone.toml` names, in lower case, or `None` where it
    /// names none.
    pub fn primary_key(&self) -> Option<&dns_proto::Name<'static>> {
        self.primary_key.as_ref()
    }

    /// How the zone asks its primaries, by its file alone: plain, or over TLS or QUIC with the
    /// pins and the client certificate of its file.
    pub fn channel(&self) -> &PrimaryChannel {
        &self.channel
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
pub fn spelled_like_dir(first: &std::ffi::OsStr) -> bool {
    first != std::ffi::OsStr::new(DIR)
        && first
            .to_str()
            .is_some_and(|name| name.eq_ignore_ascii_case(DIR))
}

/// What every path says about the zones directory spelled another way.
pub fn another_spelling(relative: &Path) -> ConfigError {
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
pub fn part_of(path: &Path, name: &std::ffi::OsStr) -> Result<Part, ConfigError> {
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
pub fn check(root: &Path, zones: zone::UncheckedZones) -> Result<Zones, ConfigError> {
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
    // Each member takes the settings that its file leaves out from its secondary catalog zone.
    let consumers = Consumers::of(root, &parts)?;
    for (id, parts) in parts {
        // A stub zone holds no records here, and [`stubs_in`] reads it, once, so its warnings are
        // logged once. Review found each stub read twice.
        if is_a_stub(root, &id, &parts)? {
            continue;
        }
        let read = (false, Logging::Warn, Key::Written);
        match read_entry_with(root, &id, &parts, read, &consumers)? {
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
pub fn catalog_in_set(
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

/// One zone, from the text of its files.
pub fn one(root: &Path, id: &ZoneId, parts: &Parts<'_>) -> Result<Zone, ConfigError> {
    one_read(root, id, parts, false, Logging::Warn, Key::Written).map(|(zone, _)| zone)
}

/// [`one`], with the key `record_expiry` on whatever `zone.toml` writes, and no warning in the log:
/// for the check of a revision that turns the key off, which judges each `;expires=` mark of the
/// files as the zone read it with the key. Files whose marks do not read with
/// the key are refused.
pub fn one_with_expiry(root: &Path, id: &ZoneId, parts: &Parts<'_>) -> Result<Zone, ConfigError> {
    one_read(root, id, parts, false, Logging::Quiet, Key::On).map(|(zone, _)| zone)
}

/// [`one`], with no warning in the log: for a comparison with the zone of the running generation,
/// whose reading logged its warnings when it ran. Review found an edit that logged each old warning
/// again.
pub fn one_quietly(root: &Path, id: &ZoneId, parts: &Parts<'_>) -> Result<Zone, ConfigError> {
    one_read(root, id, parts, false, Logging::Quiet, Key::Written).map(|(zone, _)| zone)
}

/// Whether `parts` read as a stub zone, with every check of a stub, and no warning in the log: for a
/// look at what kind the files of a generation hold, whose reading for the server logged its
/// warnings. Files that do not read say no.
pub fn reads_as_stub(root: &Path, id: &ZoneId, parts: &Parts<'_>) -> bool {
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
pub fn reads_as_catalog(root: &Path, id: &ZoneId, parts: &Parts<'_>) -> bool {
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
pub fn document_of(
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
pub fn document_quietly(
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

/// Read one entry of the zones directory from the text of its files, with every check of its kind,
/// alone: a member of a secondary catalog zone reads with the settings of its own file.
fn read_entry(
    root: &Path,
    id: &ZoneId,
    parts: &Parts<'_>,
    document: bool,
    logging: Logging,
    key: Key,
) -> Result<Entry, ConfigError> {
    let read = (document, logging, key);
    read_entry_with(root, id, parts, read, &Consumers::Alone)
}

/// [`read_entry_unmarked`], where a refusal says that it reads the zone alone, unless the zone is a
/// member of a secondary catalog zone: the settings of a member come from its catalog too.
fn read_entry_with(
    root: &Path,
    id: &ZoneId,
    parts: &Parts<'_>,
    how: (bool, Logging, Key),
    consumers: &Consumers,
) -> Result<Entry, ConfigError> {
    read_entry_unmarked(root, id, parts, how, consumers).map_err(|error| {
        let meta = parts.meta.as_deref().map(toml::from_str::<raw::Zone>);
        let member = matches!(meta, Some(Ok(raw)) if raw.member_of.is_some());
        match member {
            true => error,
            false => error.from_its_file(),
        }
    })
}

/// [`read_entry`], where a member takes the settings that its file leaves out from its secondary
/// catalog zone of `consumers`.
fn read_entry_unmarked(
    root: &Path,
    id: &ZoneId,
    parts: &Parts<'_>,
    (document, logging, key): (bool, Logging, Key),
    consumers: &Consumers,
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
    let taken = consumers.taken(root, &meta_path, checked.kind())?;
    let policy = policy_of(&raw, &meta_path, checked.apex())?;
    let overrides = overrides_with(&raw, &checked, &meta_path, taken.as_ref())?;
    // A member keeps what it is to its catalog, and which of `notify` and `transfer` its own file
    // writes, so a read of the zone shows the keys of the file alone as its own.
    let overrides = match &taken {
        Some(taken) => overrides
            .with_consumer(
                Some(taken.consumer(&raw)),
                raw.notify.is_none() && taken.notify().is_some(),
                raw.transfer.is_none() && taken.transfer().is_some(),
            )
            .with_taken_keys(
                raw.notify_key.is_none() && taken.notify_key().is_some(),
                raw.primary_key.is_none() && taken.primary_key().is_some(),
            ),
        None => overrides,
    };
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
    // the checks of the kind.
    if let ZoneKind::Stub(stub) = checked.kind() {
        let source = match (stub.source(), records) {
            (StubSource::Static, Some(records)) => {
                let read = zone::StubServers::read(checked.apex(), records)
                    .map_err(|error| stub_refused(&records_path, &error))?;
                for warning in read.warnings().iter().filter(|_| logging == Logging::Warn) {
                    tracing::warn!(
                        target: "config::zones",
                        path = %records_path.display(),
                        "{warning}"
                    );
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
            tracing::warn!(target: "config::zones", path = %meta_path.display(), "{warning}");
        }
        // Who can notify it rides with the zone, so the query path reads its primaries, its
        // `notify_from` and its key in force from the zone that it finds at the apex, and a copy
        // keeps them. The key of a member is its own, else that of its first profile or of
        // `[member]` (`Taken::primary_key`), as `secondaries_in` gives it to the tries. A read of
        // one zone alone knows no catalog, so a member there keeps the key of its own file: such a
        // read feeds the checks of one zone, and never a reader of its key.
        // A member takes the mark of its channel in force, its own or that of the table of its
        // primaries, so no update of a zone with encrypted primaries goes to them over plain DNS.
        let notifiers = match (&taken, checked.kind()) {
            (Some(taken), ZoneKind::Secondary(_)) => Some(
                taken
                    .notifiers(&meta_path)?
                    .with_key(taken.primary_key().cloned())
                    .with_encrypted(taken.channel().encrypted().is_some()),
            ),
            (Some(taken), _) => Some(taken.notifiers(&meta_path)?),
            (None, _) => checked
                .kind()
                .copy()
                .and_then(|copy| copy.notifiers.cloned()),
        };
        let overrides = overrides
            .with_notifiers(notifiers)
            .with_member(checked.member().map(CatalogMember::keys));
        let zone = Zone::unloaded(id.clone(), checked.apex().clone())
            .with_policy(policy)
            .with_enabled(checked.enabled())
            .with_overrides(overrides);
        return Ok(Entry::Zone(
            Box::new((zone, None)),
            checked.member().cloned(),
        ));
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
        tracing::warn!(target: "config::zones", path = %records_path.display(), "{warning}");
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
///
/// With `forwards`, the forwards of `server.toml`, a stub or a forward at or below a member of a
/// secondary catalog zone is refused. A generation of the history passes `None`: a build from
/// before the refusal took such a set, and a rollback to it refuses it.
pub fn stubs_in(
    root: &Path,
    parts: &BTreeMap<ZoneId, Parts<'_>>,
    forwards: Option<&tadoru_core::Forwards>,
) -> Result<(Vec<zone::StubZone>, Vec<tadoru_core::StubRule>), ConfigError> {
    let members = match forwards {
        Some(forwards) => {
            let members = catalog_standing::member_names(root, parts);
            catalog_standing::no_forward_in_a_member(root, forwards, &members)?;
            members
        }
        None => Vec::new(),
    };
    let mut stubs = Vec::new();
    let mut rules = Vec::new();
    for (id, parts) in parts {
        if !is_a_stub(root, id, parts)? {
            continue;
        }
        if let Entry::Stub(stub, rule) =
            read_entry(root, id, parts, false, Logging::Warn, Key::Written)?
        {
            catalog_standing::no_stub_in_a_member(root, id, stub.apex(), &members)?;
            stubs.push(stub);
            rules.push(rule);
        }
    }
    Ok((stubs, rules))
}

/// A secondary zone of a set: its id, its name, its primaries, and the bounds of its timers and its
/// `zonemd` in force, from its `zone.toml` and else from `[zones]`, beside the `zonemd` that its
/// `zone.toml` writes, and whether it is a secondary catalog zone. Only [`secondaries_in`] makes
/// one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecondaryZone {
    id: ZoneId,
    apex: Name<'static>,
    primaries: Primaries,
    bounds: zone::copy::CopyBounds,
    zonemd: ZonemdPolicy,
    written_zonemd: Option<ZonemdPolicy>,
    catalog: bool,
    primary_key: Option<Name<'static>>,
    channel: PrimaryChannel,
}

/// Whether the copy of a secondary can hold the records of a signer, where `catalog` says that the
/// secondary is a catalog zone. A catalog zone answers nobody, so it takes none.
pub fn signer_of(catalog: bool) -> zone::copy::Signer {
    match catalog {
        true => zone::copy::Signer::Refused,
        false => zone::copy::Signer::Taken,
    }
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

    /// Whether the zone is a secondary catalog zone: its copy lists the members that its sync
    /// makes.
    pub fn is_catalog(&self) -> bool {
        self.catalog
    }

    /// Whether the copy of the zone can hold the records of a signer.
    pub fn signer(&self) -> zone::copy::Signer {
        signer_of(self.catalog)
    }

    /// The TSIG key that signs each check and each transfer of the zone, in lower case: its own
    /// `zone.toml`, and for a member that names none, its first profile, then `[member]` of its
    /// catalog. A member never takes the catalog's own key. `None` where no place names one.
    pub fn primary_key(&self) -> Option<&Name<'static>> {
        self.primary_key.as_ref()
    }

    /// How the zone asks its primaries in force: from its own `zone.toml`, and for a member that
    /// takes the primaries of its catalog, by the channel of the table that gives them.
    pub fn channel(&self) -> &PrimaryChannel {
        &self.channel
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
    let consumers = Consumers::of(root, parts)?;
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
        // A member takes its primaries, their channel and its bounds in force from its catalog
        // too.
        let taken = consumers.taken(root, &meta_path, checked.kind())?;
        let channel = match (&taken, checked.kind()) {
            (Some(taken), _) => taken.channel(),
            (None, ZoneKind::Secondary(secondary)) => secondary.channel.clone(),
            (None, ZoneKind::SecondaryCatalog(catalog)) => catalog.channel().clone(),
            (None, _) => PrimaryChannel::Plain,
        };
        let (primaries, bounds, primary_key) = match taken {
            Some(taken) => (
                taken.primaries().clone(),
                taken.bounds(&meta_path, defaults.copy_bounds())?,
                taken.primary_key().cloned(),
            ),
            None => (
                copy.primaries.cloned().ok_or_else(|| {
                    ConfigError::invalid(
                        &meta_path,
                        "primaries",
                        "is missing, which the read of a set refuses first",
                    )
                })?,
                copy.bounds(defaults, &meta_path)?,
                copy.primary_key.cloned(),
            ),
        };
        secondaries.push(SecondaryZone {
            id: id.clone(),
            apex: checked.apex().clone(),
            primaries,
            bounds,
            zonemd: copy.zonemd(defaults),
            written_zonemd: copy.written_zonemd,
            catalog: matches!(checked.kind(), ZoneKind::SecondaryCatalog(_)),
            primary_key,
            channel,
        });
    }
    Ok(secondaries)
}

/// [`secondaries_in`] over the files of a set, as the applier holds them: each `zone.toml` of the
/// set. A file of a zone that is not text is refused, as the write path refuses it.
pub fn secondaries_in_set(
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
pub fn secondary_ids(parts: &BTreeMap<ZoneId, Parts<'_>>) -> std::collections::HashSet<ZoneId> {
    parts
        .iter()
        .filter(|(_, parts)| parts.meta.as_deref().is_some_and(says_secondary))
        .map(|(id, _)| id.clone())
        .collect()
}

/// Whether the text of a `zone.toml` says `kind = "secondary"` or `kind = "secondary_catalog"`,
/// a kind whose records come from its primaries. A text that does not read says no kind.
pub fn says_secondary(meta: &str) -> bool {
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
pub fn says_catalog(meta: &str) -> bool {
    says_kind(meta, CATALOG)
}

/// Whether the text of a `zone.toml` says the kind `kind`. A text that does not read says no kind.
pub fn says_kind(meta: &str, kind: &str) -> bool {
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
pub fn catalogs_in_set(
    root: &Path,
    files: &crate::file_set::FileSet,
) -> Result<Vec<ZoneId>, ConfigError> {
    Ok(catalog_ids(&metas_of_set(root, files)?))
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
    overrides_with(raw, checked, meta, None)
}

/// [`overrides_of`], where a member of a secondary catalog zone takes each of `query_from`,
/// `notify` and `transfer` that its file leaves out from `taken`, the tables of its catalog. A
/// `query_from` of the catalog is not one that the member's file writes.
fn overrides_with(
    raw: &raw::Zone,
    checked: &ZoneMeta,
    meta: &Path,
    taken: Option<&consumer_member::Taken<'_>>,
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
    // A stub sends no NOTIFY. The key signs the NOTIFY of a primary and of a secondary alike.
    if stub && raw.notify_key.is_some() {
        return Err(ConfigError::invalid(
            meta,
            "notify_key",
            format!(
                "is a key of a primary or a secondary zone, and this zone is {STUB:?}. Delete it, \
                 or set kind = {KIND:?}"
            ),
        ));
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
        None => taken
            .and_then(|taken| taken.query_from())
            .map(<[IpNet]>::to_vec),
    };
    let default_query_from = raw.query_from.is_none() && query_from.is_some();
    let notify = raw
        .notify
        .as_deref()
        .map(|entries| crate::notify::list_of(meta, "notify", entries))
        .transpose()?
        .or_else(|| taken.and_then(|taken| taken.notify()).cloned());
    let transfer = crate::transfer::rules_of(meta, "transfer.allow", raw.transfer.as_ref())?
        .or_else(|| taken.and_then(|taken| taken.transfer()).cloned());
    // A member that names no key takes that of its first profile or of `[member]`, and else the
    // key of `[zones]` decides, as for any zone.
    let notify_key = raw
        .notify_key
        .as_deref()
        .map(|text| crate::notify::key_of_text(meta, "notify_key", text))
        .transpose()?
        .or_else(|| taken.and_then(|taken| taken.notify_key()).cloned());
    // `validate_meta` refused the rules on every kind but a secondary.
    let update_forward = update_forward::rules_of(meta, raw.update.as_ref())?;
    let overrides = zone::Overrides::new(default_ttl, serial, query_from)
        .with_ns_ttl(ns_ttl)
        .with_transfer(transfer)
        .with_notify(notify)
        .with_notify_key(notify_key)
        .with_update_forward(update_forward)
        .with_signing(signing::policy_of(raw.signing.as_ref(), meta)?);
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
    update_forward::refuse_off_secondary(raw, meta, word)?;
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
        SECONDARY => {
            ZoneKind::Secondary(Box::new(secondary_of(raw, meta, SECONDARY, "a secondary")?))
        }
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
    if word != SECONDARY {
        consumer_member::refuse_keys(raw, meta, word)?;
    }
    signing::refuse_off_primary(raw, meta, word)?;
    signing::policy_of(raw.signing.as_ref(), meta)?;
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
/// `notify_from` and `primary_key`, because such a zone takes no NOTIFY and asks no primary.
fn refuse_secondary_keys(raw: &raw::Zone, meta: &Path, kind: &str) -> Result<(), ConfigError> {
    let written = written_bounds(raw).0.map(|value| value.is_some());
    let keys = SECONDARY_KEYS.iter().zip(written).chain([
        (&"zonemd", raw.zonemd.is_some()),
        (&"notify_from", raw.notify_from.is_some()),
        (&"primary_key", raw.primary_key.is_some()),
        (&"primary_pins", raw.primary_pins.is_some()),
        (
            &"primary_client_certificate",
            raw.primary_client_certificate.is_some(),
        ),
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
    // A secondary takes `[update]` with `forward` alone, so `allow` or `aging` beside it is named.
    let update = raw.update.as_ref().and_then(update_forward::primary_place);
    let primary_keys = [
        update.is_some(),
        raw.default_ttl.is_some(),
        raw.ns_ttl.is_some(),
        raw.serial.is_some(),
        raw.record_expiry.is_some(),
    ];
    for (key, set) in PRIMARY_KEYS.iter().zip(primary_keys) {
        if set {
            let key: &str = match *key {
                "update" => update.unwrap_or("update"),
                other => other,
            };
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
/// A secondary takes the member keys of a secondary catalog zone, and with `member_of` it can
/// leave `primaries` out, which its catalog gives in the read of a set.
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
    // A member of a secondary catalog zone takes the primaries of its catalog where it writes none.
    let member = match word {
        SECONDARY => consumer_member::member_of(raw, meta)?,
        _ => None,
    };
    let holder = match member {
        Some(_) => encrypted_primaries::Holder::Member,
        None => encrypted_primaries::Holder::Zone,
    };
    let place = encrypted_primaries::Place {
        holder,
        prefix: "",
        kind,
    };
    let (primaries, entries) = match raw.primaries.as_deref() {
        None if member.is_some() => (None, Vec::new()),
        None => {
            return Err(ConfigError::invalid(
                meta,
                "primaries",
                "is missing, and a secondary zone copies its records from the servers it names. \
                 Write the addresses of its primaries",
            ));
        }
        Some([]) => {
            return Err(ConfigError::invalid(
                meta,
                "primaries",
                "holds no address, and a secondary zone copies its records from the servers it \
                 names. Write the addresses of its primaries",
            ));
        }
        Some(written) => {
            let (primaries, entries) = encrypted_primaries::primaries_of(written, meta, &place)?;
            (Some(primaries), entries)
        }
    };
    let keys = encrypted_primaries::Keys::of_zone(raw);
    let channel = encrypted_primaries::channel_of(keys, meta, &place, entries)?;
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
    let primary_key = raw
        .primary_key
        .as_deref()
        .map(|text| crate::notify::key_of_text(meta, "primary_key", text))
        .transpose()?;
    // `primaries_of` refused a list with no address, and `networks_of` one past 64 networks, so
    // `new` refuses nothing that reaches it.
    let notifiers = primaries
        .as_ref()
        .map(|primaries| {
            zone::Notifiers::new(primaries.iter().copied().collect(), notify_from.clone())
                .map(|notifiers| {
                    notifiers
                        .with_key(primary_key.clone())
                        .with_encrypted(channel.encrypted().is_some())
                })
                .ok_or_else(|| {
                    ConfigError::invalid(
                        meta,
                        "notify_from",
                        format!(
                            "names more than {} networks, or the zone names no primary",
                            zone::Notifiers::MAX_FROM
                        ),
                    )
                })
        })
        .transpose()?;
    Ok(Secondary {
        primaries,
        bounds,
        zonemd,
        notify_from,
        notifiers,
        primary_key,
        channel,
        member,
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
                    crate::server::shown_forwarder(text)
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

impl raw::UpdateAllow {
    /// The rule of each key of one `[[update.allow]]`, in the order that a `PATCH` writes them.
    /// Neither `from` nor `key` is required alone: a rule names one or both, which [`policy_of`]
    /// checks. `udp` has no default of its own, because it follows `key`.
    pub const RULES: &'static [crate::rules::Rule] = &[
        crate::rules::Rule::of("from", &[crate::rules::Limit::LeastItems(1)]),
        crate::rules::Rule::of(
            "key",
            &[
                crate::rules::Limit::LeastItems(1),
                crate::rules::Limit::MostItems(zone::UpdateRule::MAX_KEYS),
            ],
        ),
        crate::rules::Rule::of("names", &[crate::rules::Limit::LeastItems(1)]),
        crate::rules::Rule::of("types", &[crate::rules::Limit::LeastItems(1)]),
        crate::rules::Rule::of("udp", &[]),
    ];
}

/// The update policy that `[[update.allow]]` of `zone.toml` writes, checked, or `None` where the
/// file writes no rule and the zone takes no update. A refusal of one rule names it by its place,
/// such as `update.allow[1].from`.
///
/// Each rule names `from`, `key` or both, and at least one name. A network is an address or a
/// canonical range, and an IPv4 address or range written in IPv6 form is refused, because a sender
/// of it arrives as an IPv4 address. A key is read by the rules of a key of the set, and a zone
/// holds [`UpdatePolicy::MAX_KEYED_RULES`] rules with `key` at most. A name is the name itself or
/// `*.` and a name, at or below the apex. A type is a name of a type that a record can have, or
/// `*` alone for every type. `udp` is off unless set for a rule without `key`, and on unless set
/// for a rule with `key`.
pub fn policy_of(
    raw: &raw::Zone,
    meta: &Path,
    apex: &Name<'static>,
) -> Result<Option<UpdatePolicy>, ConfigError> {
    // A table of `forward` alone is the table of a secondary, which `validate_meta` judged.
    let Some(update) = raw
        .update
        .as_ref()
        .filter(|update| !update_forward::forward_alone(update))
    else {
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
    let mut keyed = 0;
    for (at, rule) in rules.iter().enumerate() {
        let place = format!("update.allow[{at}]");
        if rule.from.is_none() && rule.key.is_none() {
            return Err(ConfigError::invalid(
                meta,
                &place,
                "names no network and no key. A rule names who can update the zone: the \
                 networks of `from`, the TSIG keys of `key`, or both",
            ));
        }
        let keys = match rule.key.as_deref() {
            None => Vec::new(),
            Some(names) => crate::transfer::keys_of_rule(meta, &format!("{place}.key"), names)?,
        };
        keyed += usize::from(!keys.is_empty());
        if keyed > UpdatePolicy::MAX_KEYED_RULES {
            return Err(ConfigError::invalid(
                meta,
                &place,
                format!(
                    "is a rule with `key` past the {} that a zone holds",
                    UpdatePolicy::MAX_KEYED_RULES
                ),
            ));
        }
        // Each refusal of a key names the rule by its place, as the check of a transfer rule does.
        let from_at = format!("{place}.from");
        let names_at = format!("{place}.names");
        let mut networks = Vec::new();
        for written in rule.from.as_deref().unwrap_or_default() {
            let net = IpNet::parse(written).ok_or_else(|| {
                ConfigError::invalid(
                    meta,
                    &from_at,
                    format!("{written} is not an address or a range"),
                )
            })?;
            crate::check::not_a_mapped_range(meta, &from_at, written, net)?;
            crate::check::refuse_a_link_local(net.address(), written, meta, &from_at)?;
            // Every address of a family, which no network of trust is. Before the check
            // of the link-local range, which `::/0` holds too. Review found it under that message.
            if net.prefix() == 0 {
                return Err(ConfigError::invalid(
                    meta,
                    &from_at,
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
                    &from_at,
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
                    &names_at,
                    format!("{written:?} is not a name or `*.` and a name"),
                )
            })?;
            if !pattern.name().is_subdomain_of(apex) {
                return Err(ConfigError::invalid(
                    meta,
                    &names_at,
                    format!("{written:?} is outside the zone {apex}"),
                ));
            }
            names.push(pattern);
        }
        if rule.from.is_some() && networks.is_empty() {
            return Err(ConfigError::invalid(
                meta,
                &from_at,
                "names no network, and a rule covers the networks it names",
            ));
        }
        if names.is_empty() {
            return Err(ConfigError::invalid(
                meta,
                &names_at,
                "names no name, and a rule covers the names it names",
            ));
        }
        let types = types_of(
            rule.types.as_deref().unwrap_or_default(),
            meta,
            &format!("{place}.types"),
        )?;
        // A signature proves the sender, so a rule of a key takes UDP unless it says not to.
        let udp = rule.udp.unwrap_or(!keys.is_empty());
        // The checks above leave `UpdateRule::with_keys` nothing to refuse. Its guard stays, so a
        // rule that covers nothing cannot be built anywhere else either.
        let checked_rule = UpdateRule::with_keys(networks, keys, names, types, udp)
            .ok_or_else(|| ConfigError::invalid(meta, &place, "covers no sender or no name"))?;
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

/// The types of a rule: `*` alone for every type, or names of types that a record can have. A
/// refusal names `setting`, the place of the types of the rule.
fn types_of(written: &[String], meta: &Path, setting: &str) -> Result<UpdateTypes, ConfigError> {
    if written.is_empty() {
        return Err(ConfigError::invalid(
            meta,
            setting,
            "names no type. Write `*` for every type",
        ));
    }
    if written.iter().any(|text| text == "*") {
        return match written {
            [_] => Ok(UpdateTypes::Every),
            _ => Err(ConfigError::invalid(
                meta,
                setting,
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
                    setting,
                    format!("{text:?} is not a type that a record has"),
                )
            })?;
        if zone::made_by_a_signer(rtype) {
            return Err(ConfigError::invalid(
                meta,
                setting,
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
pub fn refused(file: &Path, error: &ZoneError) -> ConfigError {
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
            reads: crate::error::Reads::Unknown,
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
            reads: crate::error::Reads::Unknown,
        },
        None => ConfigError::invalid(file, "zones", error.to_string()),
    }
}

/// The checks of one zone that `tadoru config validate` reads from its directory, with `root`
/// in place of the config root: the text of each master file, the read with every check of its
/// kind, and each target inside the zone.
pub fn check_without_set(root: &Path, id: &ZoneId, parts: &Parts<'_>) -> Result<(), ConfigError> {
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
        Zone::check_new_text(id, file, text)
            .map_err(|error| refused(&directory_of.join(file), &error))?;
    }
    let entry = read_entry(root, id, parts, false, Logging::Warn, Key::Written)?;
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
        // A local root, read and checked with its keys. It holds no records to check.
        Entry::LocalRoot(_) => return Ok(()),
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
        tracing::warn!(target: "config::zones",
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
pub fn same_records(one: &Zone, other: &Zone) -> bool {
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
pub(crate) mod tests;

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
