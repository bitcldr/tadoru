//! The encrypted primaries of a secondary zone: `tls://` and `quic://` entries of `primaries`, the
//! pins of their keys in `primary_pins`, and `primary_client_certificate`, which shows the client
//! identity of this node to them.
//!
//! A secondary takes its copy over TLS or QUIC from every primary or from none: a plain primary in
//! the list turns every failure of the others into a plain transfer. So a list that mixes the two is
//! refused, and the pins and the client certificate need encrypted primaries. A secondary catalog
//! zone and its members take plain primaries alone in this build.

use std::collections::BTreeMap;
use std::path::Path;

use dns_proto::KeyPin;
use tadoru_core::EncryptedPrimary;
use zone::ZoneId;

use super::{META, Parts, Primaries, SECONDARY_CATALOG, ZoneKind};
use crate::error::ConfigError;
use crate::raw;

/// How a secondary zone asks its primaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrimaryChannel {
    /// Over plain DNS, as the addresses of `primaries` say, or as the catalog of a member gives.
    Plain,
    /// Over TLS or QUIC alone. Boxed, so a plain secondary stays small.
    Encrypted(Box<EncryptedPrimaries>),
}

impl PrimaryChannel {
    /// The encrypted primaries, where the zone has them.
    pub fn encrypted(&self) -> Option<&EncryptedPrimaries> {
        match self {
            Self::Plain => None,
            Self::Encrypted(encrypted) => Some(encrypted),
        }
    }
}

/// The encrypted primaries of a secondary zone, with the pins and the client certificate that
/// apply to each of them. Only the read of a `zone.toml` makes one, so it always holds 1 to 8
/// entries, in the order of the file, and 0 to 8 pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedPrimaries {
    entries: Vec<EncryptedPrimary>,
    pins: Vec<KeyPin>,
    client_certificate: bool,
}

impl EncryptedPrimaries {
    /// Each primary, in the order of the file.
    pub fn entries(&self) -> &[EncryptedPrimary] {
        &self.entries
    }

    /// The pins of `primary_pins`, or none where the certificate of a primary is checked by its
    /// chain to the trust store of the machine.
    pub fn pins(&self) -> &[KeyPin] {
        &self.pins
    }

    /// Whether the zone shows the client identity of this node: `primary_client_certificate`.
    pub fn shows_client_certificate(&self) -> bool {
        self.client_certificate
    }
}

/// The encrypted secondaries of a revision, by id: what the preflight of the binary and the
/// warnings of a revision read, since a snapshot holds no `zone.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EncryptedSecondaries(BTreeMap<ZoneId, EncryptedPrimaries>);

impl EncryptedSecondaries {
    /// The encrypted primaries of the zone `id`, where it has them.
    pub fn get(&self, id: &ZoneId) -> Option<&EncryptedPrimaries> {
        self.0.get(id)
    }

    /// Whether the zone `id` takes its copy over TLS or QUIC.
    pub fn contains(&self, id: &ZoneId) -> bool {
        self.0.contains_key(id)
    }

    /// Each encrypted secondary, in the order of the ids.
    pub fn iter(&self) -> impl Iterator<Item = (&ZoneId, &EncryptedPrimaries)> {
        self.0.iter()
    }

    /// The first zone, by id, that shows the client identity of this node.
    pub fn showing_client_certificate(&self) -> Option<&ZoneId> {
        self.0
            .iter()
            .find(|(_, encrypted)| encrypted.client_certificate)
            .map(|(id, _)| id)
    }

    /// The first zone, by id, whose primaries are checked by their chain because it names no pin,
    /// with the place of its first entry.
    pub fn unpinned(&self) -> Option<(&ZoneId, usize)> {
        self.0
            .iter()
            .find(|(_, encrypted)| encrypted.pins.is_empty())
            .map(|(id, _)| (id, 0))
    }
}

impl FromIterator<(ZoneId, EncryptedPrimaries)> for EncryptedSecondaries {
    fn from_iter<T: IntoIterator<Item = (ZoneId, EncryptedPrimaries)>>(iter: T) -> Self {
        Self(iter.into_iter().collect())
    }
}

/// How a member of a secondary catalog zone takes its primaries in this build, in the words of a
/// refusal.
const MEMBER_TAKES: &str = "takes plain primaries in this build, as its catalog does";

/// The way out of an encrypted entry of a member, in the words of its refusal.
const MEMBER_PLAIN: &str = "a member of a secondary catalog zone takes plain primaries in this \
                            build, as its catalog does. Delete primaries to take those of the \
                            catalog, or write plain addresses";

/// The scheme of an entry with `://`, where it is one of the encrypted primaries.
fn is_encrypted(text: &str) -> bool {
    matches!(text.split_once("://"), Some(("tls" | "quic", _)))
}

/// The primaries of a secondary or a secondary catalog zone of the kind `word`, written as
/// `written`, and its encrypted entries. A list of plain entries reads as the primaries of a stub
/// do, and gives no entry. Each entry with `://` and another scheme is refused at its place, by a
/// secondary also in a list with no encrypted entry. A list that mixes plain and encrypted entries
/// is refused at `primaries`. A secondary catalog zone refuses each encrypted entry before any
/// other, and reads a list with no encrypted entry as before. So does a `member`, a member of a
/// secondary catalog zone, which takes the plain transport of its catalog in this build: a catalog
/// that gave it a new label, or removed it and listed it again, would make it again with the plain
/// primaries of the catalog, and its records would then travel in clear text. Each refusal shows an
/// entry by its scheme and host alone.
pub(super) fn primaries_of(
    written: &[String],
    meta: &Path,
    word: &str,
    kind: &str,
    member: bool,
) -> Result<(Primaries, Vec<EncryptedPrimary>), ConfigError> {
    let most = crate::server::Server::MAX_DESTINATIONS;
    let place = |at: usize| format!("primaries[{at}]");
    let shown = crate::server::shown_forwarder;
    // A secondary catalog zone and a member refuse each encrypted entry first, so neither gets the
    // advice to write TLS or QUIC, which both refuse too.
    let plain_only = word == SECONDARY_CATALOG || member;
    if plain_only
        && let Some((at, text)) = written
            .iter()
            .enumerate()
            .find(|(_, text)| is_encrypted(text))
    {
        let why = match member {
            true => MEMBER_PLAIN,
            false => {
                "a secondary catalog zone takes its copy over plain DNS in this build. Write the \
                 address of the primary"
            }
        };
        return Err(ConfigError::invalid(
            meta,
            &place(at),
            format!("{} is encrypted, and {why}", shown(text)),
        ));
    }
    // A text of another scheme is no entry of either kind, so a secondary refuses it at its place
    // first, with the schemes that it takes, also where no entry is encrypted.
    let encrypted = written.iter().any(|text| is_encrypted(text));
    if !plain_only
        && let Some((at, text)) = written
            .iter()
            .enumerate()
            .find(|(_, text)| text.contains("://") && !is_encrypted(text))
    {
        return Err(ConfigError::invalid(
            meta,
            &place(at),
            format!("{} {}", shown(text), tadoru_core::PrimaryError::Scheme),
        ));
    }
    if !encrypted {
        let primaries = super::primaries_of(written, meta, "primaries", kind, most)?;
        return Ok((primaries, Vec::new()));
    }
    if !written.iter().all(|text| is_encrypted(text)) {
        return Err(ConfigError::invalid(
            meta,
            "primaries",
            "mixes plain and encrypted primaries. A secondary zone takes its copy over TLS or QUIC \
             from every primary or from none, because a plain primary in the list turns every \
             failure of the others into a plain transfer. Make every entry encrypted, or every \
             entry plain",
        ));
    }
    if written.len() > most {
        return Err(ConfigError::invalid(
            meta,
            "primaries",
            format!("holds {} addresses, and {kind} holds {most}", written.len()),
        ));
    }
    let mut entries = Vec::with_capacity(written.len());
    for (at, text) in written.iter().enumerate() {
        let entry = EncryptedPrimary::parse(text).map_err(|error| {
            ConfigError::invalid(meta, &place(at), format!("{} {error}", shown(text)))
        })?;
        entries.push(entry);
    }
    let mut addresses = entries.iter().map(|entry| *entry.address());
    let Some(first) = addresses.next() else {
        return Err(ConfigError::invalid(
            meta,
            "primaries",
            "holds no address, which the caller refuses first",
        ));
    };
    let primaries = Primaries {
        first,
        rest: addresses.collect(),
    };
    Ok((primaries, entries))
}

/// The channel of a secondary zone of the kind `word`, with the encrypted `entries` of its
/// `primaries`, which are none for plain primaries or none written. A zone that writes no
/// `primaries` is a member that takes those of its catalog, which are plain in this build.
/// `primary_pins` reads through [`crate::transfer::pins_of`]. Both keys are refused on plain
/// primaries, and `primary_client_certificate` whatever it says.
///
/// A member writes no encrypted primaries of its own in this build ([`primaries_of`]), so it is
/// plain here, and its words for the two keys give it no advice to write TLS.
pub(super) fn channel_of(
    raw: &raw::Zone,
    meta: &Path,
    word: &str,
    entries: Vec<EncryptedPrimary>,
) -> Result<PrimaryChannel, ConfigError> {
    let listless = raw.primaries.is_none();
    let written = [
        ("primary_pins", raw.primary_pins.is_some()),
        (
            "primary_client_certificate",
            raw.primary_client_certificate.is_some(),
        ),
    ];
    if word == SECONDARY_CATALOG {
        if let Some((key, _)) = written.iter().find(|(_, set)| *set) {
            return Err(ConfigError::invalid(
                meta,
                key,
                "is a key of a secondary zone, and a secondary catalog zone takes its copy over \
                 plain DNS in this build. Delete it",
            ));
        }
        return Ok(PrimaryChannel::Plain);
    }
    if entries.is_empty() {
        // A member takes plain primaries alone in this build, so it gets no advice to write TLS.
        let way_out = match (raw.member_of.is_some(), listless) {
            (true, true) => String::from(
                ". A member takes the plain primaries of its catalog in this build. Delete it",
            ),
            (true, false) => format!(". A member {MEMBER_TAKES}. Delete it"),
            (false, _) => {
                String::from(". Write tls:// or quic:// entries in primaries, or delete it")
            }
        };
        for (key, set) in written {
            if !set {
                continue;
            }
            let why = match key {
                "primary_pins" => "a pin checks the certificate of a primary over TLS or QUIC",
                _ => "the client identity of this node shows only over TLS or QUIC",
            };
            return Err(ConfigError::invalid(
                meta,
                key,
                format!(
                    "needs encrypted primaries, because {why}, and the primaries of this zone are \
                     plain{way_out}"
                ),
            ));
        }
        return Ok(PrimaryChannel::Plain);
    }
    let pins = raw
        .primary_pins
        .as_deref()
        .map(|texts| crate::transfer::pins_of(meta, "primary_pins", "primary_pins", texts))
        .transpose()?
        .unwrap_or_default();
    Ok(PrimaryChannel::Encrypted(Box::new(EncryptedPrimaries {
        entries,
        pins,
        client_certificate: raw.primary_client_certificate.unwrap_or(false),
    })))
}

/// The encrypted secondaries of `parts`, the zones of a revision: each `zone.toml` that says
/// `kind = "secondary"` and names encrypted primaries. The read of the set refuses a file that does
/// not read, so this refuses it in the same words.
pub(crate) fn encrypted_secondaries_in(
    root: &Path,
    parts: &BTreeMap<ZoneId, Parts<'_>>,
) -> Result<EncryptedSecondaries, ConfigError> {
    let mut found = BTreeMap::new();
    for (id, parts) in parts {
        let Some(meta) = parts
            .meta
            .as_deref()
            .filter(|meta| super::says_kind(meta, super::SECONDARY))
        else {
            continue;
        };
        let meta_path = root.join(super::DIR).join(id.as_str()).join(META);
        let raw: raw::Zone = toml::from_str(meta)
            .map_err(|error| ConfigError::unparsable(&meta_path, &error, meta))?;
        if let ZoneKind::Secondary(secondary) = super::validate_meta(&raw, &meta_path)?.kind
            && let PrimaryChannel::Encrypted(encrypted) = secondary.channel
        {
            found.insert(id.clone(), *encrypted);
        }
    }
    Ok(EncryptedSecondaries(found))
}

/// Whether the revision in force of `generations` names `primary_client_certificate = true` on a
/// secondary with encrypted primaries. Where `published`, the snapshot in force, is that revision,
/// its encrypted secondaries answer, and no file is read. Else, at the start, the `zone.toml` of each zone of
/// its directory answers. Each zone opens through held directories with no link followed. `false`
/// where no revision is in force, and where the pointer or the directory does not read: a caller
/// then takes the need of the identity as new. A `zone.toml` that does not read names nothing.
///
/// The binary reads it under the lock of the applier, which alone moves the pointer, so the
/// answer is the revision in force at that moment.
pub fn in_force_shows_client_identity(
    generations: &crate::Generations,
    published: Option<&crate::live::Snapshot>,
) -> bool {
    let Ok(Some(revision)) = generations.current() else {
        return false;
    };
    if let Some(published) = published.filter(|published| published.revision == revision) {
        return published
            .encrypted_secondaries
            .showing_client_certificate()
            .is_some();
    }
    let Ok(top) = crate::walk::Directory::root(&generations.directory(revision)) else {
        return false;
    };
    let Ok(zones) = top.open(std::ffi::OsStr::new(super::DIR)) else {
        return false;
    };
    let Ok(names) = zones.names() else {
        return false;
    };
    for name in names {
        let Some(id) = name
            .ok()
            .and_then(|name| name.to_str().and_then(|name| ZoneId::new(name).ok()))
        else {
            continue;
        };
        let meta = Path::new(super::DIR).join(id.as_str()).join(META);
        let Ok(bytes) = zones
            .open(std::ffi::OsStr::new(id.as_str()))
            .and_then(|zone| {
                zone.read_file(std::ffi::OsStr::new(META), crate::max_bytes_of(&meta))
            })
        else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        if !super::says_kind(text, super::SECONDARY) {
            continue;
        }
        let Ok(raw) = toml::from_str::<raw::Zone>(text) else {
            continue;
        };
        if let Ok(checked) = super::validate_meta(&raw, &meta)
            && let ZoneKind::Secondary(secondary) = checked.kind
            && secondary
                .channel
                .encrypted()
                .is_some_and(EncryptedPrimaries::shows_client_certificate)
        {
            return true;
        }
    }
    false
}
