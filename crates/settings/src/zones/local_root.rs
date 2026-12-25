//! The kind `local_root` in `zone.toml`: a copy of the root zone for the walk of this server alone.
//!
//! A local root is the one zone at the name `.`. Its copy never enters the set of zones that
//! answers clients, so the refusal of the root as the name of a zone stays for every other kind.
//! It takes `enabled` and `primaries`, and refuses every other key: it answers no client, takes
//! the clamps of `[zones]`, and always verifies ZONEMD. A set holds one local root at most, and it
//! counts toward the zones of an operator.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;

use dns_proto::Name;
use zone::ZoneId;

use super::{DIR, LOCAL_ROOT, META, Parts, Primaries, ZoneKind, validate_meta};
use crate::error::ConfigError;
use crate::raw;

/// The most addresses that `primaries` of a local root holds: as many as the built-in list, so an
/// operator can write each of them.
pub const MAX_SOURCES: usize = zone::copy::ROOT_SOURCES.len();

/// The built-in list of sources, for a local root that writes no `primaries`.
static BUILT_IN: &[SocketAddr] = &zone::copy::ROOT_SOURCES;

/// What a local root says about where it copies the root zone from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRoot {
    sources: RootSources,
}

impl LocalRoot {
    /// The servers that the copy comes from.
    pub fn sources(&self) -> &RootSources {
        &self.sources
    }
}

/// The servers that a local root copies the root zone from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootSources {
    /// `zone.toml` writes no `primaries`, so the copy comes from the built-in list,
    /// [`zone::copy::ROOT_SOURCES`].
    BuiltIn,
    /// The addresses that `primaries` writes, 1 to [`MAX_SOURCES`], in the order of the file.
    Listed(Primaries),
}

impl RootSources {
    /// Each source: the built-in list in its order, or the addresses of the file in theirs.
    pub fn iter(&self) -> impl Iterator<Item = &SocketAddr> {
        let (built_in, listed) = match self {
            Self::BuiltIn => (Some(BUILT_IN.iter()), None),
            Self::Listed(primaries) => (None, Some(primaries.iter())),
        };
        built_in
            .into_iter()
            .flatten()
            .chain(listed.into_iter().flatten())
    }
}

/// The local root of a set: its id, whether it is on, its sources, and the bounds of its timers in
/// force, which are those of `[zones]`. Only [`local_root_in`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRootZone {
    id: ZoneId,
    enabled: bool,
    sources: RootSources,
    bounds: zone::copy::CopyBounds,
}

impl LocalRootZone {
    pub fn id(&self) -> &ZoneId {
        &self.id
    }

    /// `false` where `zone.toml` turns the zone off.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// The servers that the copy comes from.
    pub fn sources(&self) -> &RootSources {
        &self.sources
    }

    /// The bounds of the timers of the copy: the clamps of `[zones]`.
    pub fn bounds(&self) -> zone::copy::CopyBounds {
        self.bounds
    }
}

/// The local root of a set, or `None` where it holds none: the entry whose `zone.toml` says
/// `kind = "local_root"`, with the bounds of its timers from `defaults`, the `[zones]` of the
/// `server.toml` of the set. A second local root is refused, naming both ids. The rest of the zone,
/// the refusal of a `records.zone` beside it too, is [`super::assemble`]'s.
pub fn local_root_in(
    root: &Path,
    parts: &BTreeMap<ZoneId, Parts<'_>>,
    defaults: &crate::zone_defaults::ZoneDefaults,
) -> Result<Option<LocalRootZone>, ConfigError> {
    let mut found: Option<LocalRootZone> = None;
    for (id, parts) in parts {
        let Some(meta) = parts.meta.as_deref() else {
            continue;
        };
        let meta_path = root.join(DIR).join(id.as_str()).join(META);
        let raw: raw::Zone = toml::from_str(meta)
            .map_err(|error| ConfigError::unparsable(&meta_path, &error, meta))?;
        let checked = validate_meta(&raw, &meta_path)?;
        let ZoneKind::LocalRoot(local) = checked.kind() else {
            continue;
        };
        if let Some(first) = &found {
            return Err(second_local_root(root, first.id(), id));
        }
        found = Some(LocalRootZone {
            id: id.clone(),
            enabled: checked.enabled(),
            sources: local.sources().clone(),
            bounds: defaults.copy_bounds(),
        });
    }
    Ok(found)
}

/// The ids of the local roots of `parts`, by the `kind` of each `zone.toml`, in the order of the
/// ids, with no other check. A text that does not read says no kind.
pub fn local_root_ids(parts: &BTreeMap<ZoneId, Parts<'_>>) -> Vec<ZoneId> {
    parts
        .iter()
        .filter(|(_, parts)| {
            parts
                .meta
                .as_deref()
                .is_some_and(|meta| super::says_kind(meta, LOCAL_ROOT))
        })
        .map(|(id, _)| id.clone())
        .collect()
}

/// The refusal of the local root `second` of a set whose local root `first` comes before it in the
/// order of the ids, naming `kind` of the `zone.toml` of `second` under `root`.
pub(super) fn second_local_root(root: &Path, first: &ZoneId, second: &ZoneId) -> ConfigError {
    ConfigError::invalid(
        &root.join(DIR).join(second.as_str()).join(META),
        "kind",
        format!(
            "is {LOCAL_ROOT:?} in zone {second}, and zone {first} is a local root too. A server \
             keeps one copy of the root zone. Delete one of the two"
        ),
    )
}

/// The keys of a local root, checked: the name `.`, and `primaries`, 1 to [`MAX_SOURCES`]
/// addresses or none for the built-in list. Each other key is refused with the words of why a
/// local root takes none of it. `enabled`, the member keys of a catalog zone and the keys of a
/// secondary catalog zone are checked by the caller, as for every kind.
///
/// Every field of `raw::Zone` is named here, so a key that a later build adds does not compile
/// until it is decided for a local root.
pub(super) fn local_root_of(
    raw: &raw::Zone,
    meta: &Path,
    apex: &Name<'static>,
) -> Result<LocalRoot, ConfigError> {
    let raw::Zone {
        // Read by the caller: the name into `apex`, the kind into this call, and `enabled`.
        name: _,
        kind: _,
        enabled: _,
        primaries,
        // The keys of a stub, refused by `refuse_stub_keys`.
        dnssec: _,
        rebind_protection: _,
        // The keys of a primary, refused by `refuse_primary_keys`.
        update: _,
        default_ttl: _,
        ns_ttl: _,
        record_expiry: _,
        serial: _,
        query_from,
        notify,
        notify_key,
        notify_from,
        primary_key,
        primary_pins,
        primary_client_certificate,
        // The clamps of a secondary, refused through `written_bounds`.
        min_refresh: _,
        max_refresh: _,
        min_retry: _,
        max_retry: _,
        zonemd,
        // The member keys of a catalog zone, refused by the caller through `member_of`.
        catalog: _,
        catalog_groups: _,
        catalog_leaving: _,
        catalog_epoch: _,
        // The keys of a secondary catalog zone, refused by the caller through
        // `secondary_catalog::refuse_keys`.
        member_names: _,
        max_members: _,
        member: _,
        group: _,
        // The member keys of a secondary catalog zone, refused by the caller through
        // `consumer_member::refuse_keys`.
        member_of: _,
        member_label: _,
        member_groups: _,
        // The table of a signed primary, refused by the caller through `signing::refuse_off_primary`.
        signing: _,
        transfer,
    } = raw;
    if !apex.is_root() {
        return Err(ConfigError::invalid(
            meta,
            "name",
            format!(
                "is {apex}, and a local root is a copy of the root zone, so its name is \".\". \
                 Write name = \".\""
            ),
        ));
    }
    // A primary and a stub at the root are refused, so the one way out is to delete the key.
    super::refuse_primary_keys(
        raw,
        meta,
        LOCAL_ROOT,
        "A local root copies the root zone and its serial from its sources",
        Some("Delete it"),
    )?;
    super::refuse_stub_keys(raw, meta, LOCAL_ROOT, Some("Delete it"))?;
    let clamps = super::written_bounds(raw).0.map(|value| value.is_some());
    for (key, set) in super::SECONDARY_KEYS.iter().zip(clamps) {
        if set {
            return Err(ConfigError::invalid(
                meta,
                key,
                "is a key of a secondary zone, and a local root takes the clamps of [zones] in \
                 server.toml. Delete it, or set it in [zones]",
            ));
        }
    }
    if notify_from.is_some() {
        return Err(ConfigError::invalid(
            meta,
            "notify_from",
            "is a key of a secondary zone, and a local root takes no NOTIFY: it reads the root \
             zone from its sources on its own timers. Delete it",
        ));
    }
    if primary_key.is_some() {
        return Err(ConfigError::invalid(
            meta,
            "primary_key",
            "is a key of a secondary zone, and a local root takes no NOTIFY and asks its sources \
             with no key. Delete it",
        ));
    }
    for (key, set) in [
        ("primary_pins", primary_pins.is_some()),
        (
            "primary_client_certificate",
            primary_client_certificate.is_some(),
        ),
    ] {
        if set {
            return Err(ConfigError::invalid(
                meta,
                key,
                "is a key of a secondary zone, and a local root asks its sources over plain DNS. \
                 Delete it",
            ));
        }
    }
    if zonemd.is_some() {
        return Err(ConfigError::invalid(
            meta,
            "zonemd",
            "is a key of a secondary zone, and a local root always verifies ZONEMD: a copy of \
             the root loads only where its digest matches. Delete it",
        ));
    }
    for (key, set) in [
        ("query_from", query_from.is_some()),
        ("notify", notify.is_some()),
        ("notify_key", notify_key.is_some()),
        ("transfer", transfer.is_some()),
    ] {
        if set {
            return Err(ConfigError::invalid(
                meta,
                key,
                "is a key of a zone that answers clients, and a local root answers no client. It \
                 serves the walk of this server alone. Delete it",
            ));
        }
    }
    let sources = match primaries.as_deref() {
        None => RootSources::BuiltIn,
        Some([]) => {
            return Err(ConfigError::invalid(
                meta,
                "primaries",
                "holds no address. Write the servers to copy the root zone from, or delete \
                 primaries to take the built-in list",
            ));
        }
        Some(written) => RootSources::Listed(super::primaries_of(
            written,
            meta,
            "primaries",
            "a local root",
            MAX_SOURCES,
        )?),
    };
    Ok(LocalRoot { sources })
}
