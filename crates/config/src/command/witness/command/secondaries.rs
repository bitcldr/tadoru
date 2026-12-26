//! The copy of each secondary zone of the running revision, as the commands of the witness read
//! it with the server stopped.
//!
//! A command reads `secondary.zone` as the next start reads it: by the rules of a copy, with the
//! ZONEMD verdict of the start, and with the values of its `zone.toml`. It moves no file aside and
//! deletes none, so the start still finds what it finds today. A copy that the start would not
//! serve, such as one that does not read or one that its verification shows damaged, is no copy
//! for a command either. The expire of a copy is the one that the load and the start count: the
//! EXPIRE of its SOA after the clamps, or the time from its transfer to the deadline that its load
//! set, where that is longer.

use crate::command::witness::way_out::PrintedCommand;
use std::net::SocketAddr;
use std::path::Path;

use dns_proto::{Name, Serial};
use zone::copy::{Copy, CopyTimers, Signer};
use zone::zonemd::ZonemdOutcome;
use zone::{ContentDigest, ZoneId};

use crate::command::ConfigManager;
use crate::command::copies::start::{Verdict, verdict};
use crate::command::copies::{expire_of, seconds_until, served_zone};
use settings::live::Snapshot;
use settings::zonemd_check::{Verification, judged};
use settings::zones::{LocalRootZone, SecondaryZone, ZonemdPolicy};

/// A secondary zone of the running revision, with its copy on the disk as the next start reads it.
#[derive(Debug)]
pub(in crate::command) struct SecondaryAtHead {
    pub id: ZoneId,
    pub apex: Name<'static>,
    /// Whether `zone.toml` turns the zone on.
    pub enabled: bool,
    /// How to read the serial of its first primary, for the words of a way out.
    pub primary: PrimaryRead,
    /// Its copy, or why it has none that the start would serve, as words that follow "secondary
    /// zone <id>".
    pub copy: Result<CopyAtHead, String>,
}

/// The copy of a secondary as a command reads it.
#[derive(Debug)]
pub(in crate::command) struct CopyAtHead {
    /// The zone of the copy, with the values of its `zone.toml`, or the copy of the local root.
    pub zone: AtHead,
    /// E, the expire that the load and the start count for the copy, in seconds.
    pub expire: u32,
}

/// What a command of the witness reads at an apex: a zone at its head, or the copy of the local
/// root, which is in no set of zones. The zone is boxed, as it is far larger than the copy.
#[derive(Debug)]
pub(in crate::command) enum AtHead {
    Zone(Box<zone::Zone>),
    Root(RootAtHead),
}

/// The copy of the local root as a command reads it.
#[derive(Debug)]
pub(in crate::command) struct RootAtHead {
    id: ZoneId,
    apex: Name<'static>,
    serial: Serial,
    /// The EXPIRE of the SOA of the copy.
    expire: u32,
    /// The witness digest of the records of the copy.
    digest: ContentDigest,
    /// Whether `zone.toml` turns the local root on.
    enabled: bool,
}

impl AtHead {
    pub(in crate::command) fn id(&self) -> &ZoneId {
        match self {
            Self::Zone(zone) => zone.id(),
            Self::Root(root) => &root.id,
        }
    }

    pub(in crate::command) fn apex(&self) -> &Name<'static> {
        match self {
            Self::Zone(zone) => zone.apex(),
            Self::Root(root) => &root.apex,
        }
    }

    /// The apex as the witness keys it.
    pub(in crate::command) fn wire(&self) -> Vec<u8> {
        self.apex().wire().to_ascii_lowercase()
    }

    pub(in crate::command) fn serial(&self) -> Serial {
        match self {
            Self::Zone(zone) => zone.soa().serial,
            Self::Root(root) => root.serial,
        }
    }

    /// The EXPIRE of the SOA.
    pub(in crate::command) fn soa_expire(&self) -> u32 {
        match self {
            Self::Zone(zone) => zone.soa().expire,
            Self::Root(root) => root.expire,
        }
    }

    pub(in crate::command) fn digest(&self) -> ContentDigest {
        match self {
            Self::Zone(zone) => zone.digest(),
            Self::Root(root) => root.digest,
        }
    }

    /// Whether the witness keeps a row for it: a zone of an operator that is on and serves a
    /// serial, or a local root that is on.
    pub(in crate::command) fn witnessed(&self) -> bool {
        match self {
            Self::Zone(zone) => super::super::witnessed(zone),
            Self::Root(root) => root.enabled,
        }
    }

    /// The zone, and `None` for the copy of the local root.
    pub(in crate::command) fn into_zone(self) -> Option<zone::Zone> {
        match self {
            Self::Zone(zone) => Some(*zone),
            Self::Root(_) => None,
        }
    }
}

impl ConfigManager {
    /// Each secondary zone of the revision of `snapshot` whose apex is `only`, or every one where
    /// `only` is `None`, in the order of the ids, with its copy read from the state root and judged
    /// at `now` as the start judges it. It writes nothing.
    pub(in crate::command) fn secondaries_at_head(
        &self,
        snapshot: &Snapshot,
        only: Option<&[u8]>,
        now: i64,
    ) -> Vec<SecondaryAtHead> {
        let mut ids: Vec<&ZoneId> = snapshot.secondaries.iter().collect();
        ids.sort();
        let mut found = Vec::new();
        for id in ids {
            let Some(served) = served_zone(snapshot, id) else {
                continue;
            };
            if only.is_some_and(|only| super::super::apex_of(served) != only) {
                continue;
            }
            let settings = match self.secondary_of(snapshot, id) {
                Ok(Some(secondary)) => Ok(secondary),
                Ok(None) => Err(String::from("has no definition in the running revision")),
                Err(error) => Err(format!("has settings that do not read: {error}")),
            };
            // The transport from the revision, which read whole, also where the settings did not.
            let primary = PrimaryRead::of(
                snapshot.encrypted_secondaries.get(id),
                settings.as_ref().ok(),
            );
            let copy = settings.and_then(|secondary| {
                copy_at_head(&self.roots.state.path, &secondary, served, now)
            });
            found.push(SecondaryAtHead {
                id: id.clone(),
                apex: served.apex().clone(),
                enabled: served.enabled(),
                primary,
                copy,
            });
        }
        if let Some(root) = snapshot.local_root.as_ref() {
            let apex = Name::root();
            if only.is_none_or(|only| apex.wire().eq_ignore_ascii_case(only)) {
                found.push(SecondaryAtHead {
                    id: root.id().clone(),
                    apex,
                    enabled: root.enabled(),
                    primary: PrimaryRead::Plain(root.sources().iter().next().copied()),
                    copy: root_at_head(&self.roots.state.path, root),
                });
            }
        }
        found
    }
}

/// The copy of the local root `root` read from `state_root` by the rules of a root and verified
/// as the start verifies it, with E from the clamps of `[zones]`, or why the start takes none. A
/// copy whose verification is not `Verified` is no copy for a command, whatever its mark.
fn root_at_head(state_root: &Path, root: &LocalRootZone) -> Result<CopyAtHead, String> {
    let stored = match zone_store::secondary_copies::read_root_at_start(state_root, root.id()) {
        Ok(Some(stored)) => stored,
        Ok(None) => return Err(String::from("holds no copy on the disk")),
        Err(unread) => return Err(format!("holds a copy that does not read: {unread}")),
    };
    let copy = stored.copy();
    let serial = copy.serial();
    let verification = Verification::of_root(copy);
    if !matches!(verification.outcome, ZonemdOutcome::Verified { .. }) {
        return Err(format!(
            "holds a copy at serial {serial} that fails its ZONEMD verification, so the next start \
             moves it aside to {}",
            zone_store::secondary_copies::DAMAGED
        ));
    }
    let header = stored.header();
    let timers = CopyTimers::of(copy.soa(), root.bounds());
    let clamped = u32::try_from(timers.expire().as_secs()).unwrap_or(u32::MAX);
    let expire = clamped.max(seconds_until(header.transferred(), header.expires()));
    Ok(CopyAtHead {
        zone: AtHead::Root(RootAtHead {
            id: root.id().clone(),
            apex: Name::root(),
            serial,
            expire: copy.soa().expire,
            digest: copy.digest(),
            enabled: root.enabled(),
        }),
        expire,
    })
}

/// The copy of `secondary`, whose zone the revision serves as `served`, read from `state_root` and
/// judged at `now` by the ZONEMD verdict of the start, or why the start would serve none.
fn copy_at_head(
    state_root: &Path,
    secondary: &SecondaryZone,
    served: &zone::Zone,
    now: i64,
) -> Result<CopyAtHead, String> {
    let read = zone_store::secondary_copies::read_at_start(
        state_root,
        secondary.id(),
        served.apex(),
        secondary.signer(),
    );
    let stored = match read {
        Ok(Some(stored)) => stored,
        Ok(None) => return Err(String::from("holds no copy on the disk")),
        Err(unread) => return Err(format!("holds a copy that does not read: {unread}")),
    };
    let header = stored.header();
    let (transferred, expires, mark) = (header.transferred(), header.expires(), header.mark());
    let policy = secondary.zonemd();
    if policy != ZonemdPolicy::Off {
        let copy = stored.copy();
        let serial = copy.zone().soa().serial;
        let checked = judged(
            policy,
            Verification::of(copy),
            serial,
            super::super::system_time(now),
        );
        if verdict(mark, &checked.verification.outcome, checked.judged) == Verdict::Damaged {
            return Err(format!(
                "holds a copy at serial {serial} that fails its ZONEMD verification, though its \
                 load verified it, so the disk changed it, and the next start moves it aside to {}",
                zone_store::secondary_copies::DAMAGED
            ));
        }
    }
    let copy: Copy = stored.into_copy().with_values_of(served);
    let expire = expire_of(secondary, copy.zone()).max(seconds_until(transferred, expires));
    Ok(CopyAtHead {
        zone: AtHead::Zone(Box::new(copy.into_zone())),
        expire,
    })
}

/// How the way out of a secondary reads the serial of its first primary: over plain DNS, at its
/// address where the settings of the zone read, or over the encrypted transport that the zone
/// names. The transport comes from the revision, never from the settings alone, so a zone whose
/// settings do not read never gets the words of a plain query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrimaryRead {
    /// Plain DNS, at the address of the first primary where it is known.
    Plain(Option<SocketAddr>),
    /// TLS or QUIC alone, with the first primary, and whether the zone checks it by a pin.
    Encrypted {
        entry: tadoru_core::EncryptedPrimary,
        pinned: bool,
    },
}

impl PrimaryRead {
    /// The read of a secondary with `encrypted`, its encrypted primaries in the revision, and
    /// `settings`, its settings where they read.
    pub(in crate::command) fn of(
        encrypted: Option<&settings::zones::EncryptedPrimaries>,
        settings: Option<&SecondaryZone>,
    ) -> Self {
        if let Some(encrypted) = encrypted
            && let Some(entry) = encrypted.entries().first()
        {
            return Self::Encrypted {
                entry: entry.clone(),
                pinned: !encrypted.pins().is_empty(),
            };
        }
        Self::Plain(settings.and_then(|settings| settings.primaries().iter().next().copied()))
    }
}

/// The entry of `entry` as `tadoru dig --server` takes it: a name with its address, or an
/// address with itself as its list.
fn dig_server(entry: &tadoru_core::EncryptedPrimary) -> String {
    match entry.name() {
        tadoru_core::PeerName::Host(_) => entry.to_string(),
        tadoru_core::PeerName::Address(_) => {
            let address = entry.address();
            let host = match address {
                SocketAddr::V6(six) => format!("[{}]", six.ip()),
                SocketAddr::V4(four) => four.ip().to_string(),
            };
            let port = match address.port() {
                853 => String::new(),
                port => format!(":{port}"),
            };
            format!(
                "{}://{host}{port} ({})",
                entry.protocol().scheme(),
                address.ip()
            )
        }
    }
}

/// The words of the way out of a secondary with no copy at the apex `apex`, whose first primary
/// reads as `primary`: a `raise` to the serial that its primary serves, with the largest EXPIRE.
pub(in crate::command) fn raise_way(apex: &str, primary: &PrimaryRead) -> String {
    let (read, after) = match primary {
        PrimaryRead::Plain(Some(primary)) => (
            format!("with `dig soa @{} {apex}`", primary.ip()),
            String::new(),
        ),
        PrimaryRead::Plain(None) => (format!("with `dig soa @<primary> {apex}`"), String::new()),
        PrimaryRead::Encrypted { entry, pinned } => {
            let word = entry.protocol().word();
            let pins = match pinned {
                true => {
                    " Use a client that checks a pin of primary_pins: tadoru dig checks the \
                     certificate against the trust store of this machine."
                }
                false => "",
            };
            (
                format!(
                    "over DNS over {word} from {entry}, as the zone takes its copy, such as with \
                     `tadoru dig --server '{}' {apex} SOA`",
                    dig_server(entry)
                ),
                format!(
                    " The zone takes its copy over TLS or QUIC alone, so ask no primary of it over \
                     plain DNS.{pins}"
                ),
            )
        }
    };
    let raise = PrintedCommand::Raise {
        apex,
        serial: None,
        max_expire: true,
    };
    format!(
        "Run `{raise}` with the serial that \
         its primary serves now, read {read}.{after} As <seconds>, give the largest SOA EXPIRE that \
         a secondary of this node can hold for {apex}: the EXPIRE of that SOA, or the refresh plus \
         the retry of this node where that is longer"
    )
}

/// The secondary zones of the generation in `generation`, the directory of a revision, by the
/// `zone.toml` of each zone that says `kind = "secondary"`, `kind = "secondary_catalog"` or
/// `kind = "local_root"`, each with its apex and whether its copy can hold the records of a signer.
/// Each zone opens through held directories with no link followed, and a `zone.toml` that does not
/// read is no secondary. `None` where the directory of the generation or of its zones does not read.
pub(in crate::command) fn secondaries_in_generation(
    generation: &Path,
) -> Option<Vec<(ZoneId, Name<'static>, Signer)>> {
    let mut found = Vec::new();
    each_meta(generation, &mut |id, meta| {
        if let Some((apex, signer)) = secondary_apex(meta) {
            found.push((id, apex, signer));
        }
    })?;
    Some(found)
}

/// Call `visit` with the id and the `zone.toml` of each zone of the generation in `generation`, as
/// [`secondaries_in_generation`] opens them. A `zone.toml` that cannot be read is passed over.
pub(in crate::command) fn each_meta(
    generation: &Path,
    visit: &mut dyn FnMut(ZoneId, &[u8]),
) -> Option<()> {
    let top = crate::walk::Directory::root(generation).ok()?;
    let zones = match top.open(std::ffi::OsStr::new(crate::ZONES_DIR)) {
        Ok(zones) => zones,
        Err(crate::walk::Refused::Missing(_)) => return Some(()),
        Err(_) => return None,
    };
    for name in zones.names().ok()? {
        let Some(id) = name
            .ok()
            .and_then(|name| name.to_str().and_then(|name| ZoneId::new(name).ok()))
        else {
            continue;
        };
        let meta = Path::new(crate::ZONES_DIR)
            .join(id.as_str())
            .join(settings::zones::META);
        let Some(bytes) = zones
            .open(std::ffi::OsStr::new(id.as_str()))
            .and_then(|zone| {
                zone.read_file(
                    std::ffi::OsStr::new(settings::zones::META),
                    settings::max_bytes_of(&meta),
                )
            })
            .ok()
        else {
            continue;
        };
        visit(id, &bytes);
    }
    Some(())
}

/// The apex of the `zone.toml` with the bytes `meta`, where it says `kind = "secondary"`,
/// `kind = "secondary_catalog"` or `kind = "local_root"`, a kind whose copy comes from its
/// primaries, and names a zone. With it, whether that copy can hold the records of a signer.
fn secondary_apex(meta: &[u8]) -> Option<(Name<'static>, Signer)> {
    let table = std::str::from_utf8(meta)
        .ok()?
        .parse::<toml::Table>()
        .ok()?;
    let kind = table.get("kind")?.as_str()?;
    if !matches!(
        kind,
        settings::zones::SECONDARY
            | settings::zones::SECONDARY_CATALOG
            | settings::zones::LOCAL_ROOT
    ) {
        return None;
    }
    let signer = settings::zones::signer_of(kind == settings::zones::SECONDARY_CATALOG);
    Some((Name::from_text(table.get("name")?.as_str()?)?, signer))
}
