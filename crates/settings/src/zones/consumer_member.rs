//! The member keys of the `zone.toml` of a secondary, which a secondary catalog zone writes in each
//! member that it makes: `member_of`, `member_label` and `member_groups`, and the order in which a
//! member takes each of its settings.
//!
//! A member takes each setting from the first place that writes it: its own `zone.toml`, then the
//! first `[[group]]` of its catalog, in the order of the file, whose `name` is one of its groups,
//! then `[member]` of its catalog, then, for `primaries` alone, the `primaries` of its catalog, and
//! last `[zones]` of `server.toml`. A key replaces the key of a later place whole. The member and
//! its catalog are two files, so the settings in force are a fact of the set: the read of a set
//! takes them ([`Consumers::of`]), and a read of one zone alone knows no catalog
//! ([`Consumers::Alone`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use dns_proto::{IpNet, Name};
use zone::catalog::{GroupValue, Label};
use zone::copy::{CopyBounds, CopyBoundsError};
use zone::{NotifyTargets, TransferRules, ZoneId};

use super::{
    DIR, EncryptedPrimaries, META, MemberSettings, Parts, Primaries, PrimaryChannel, SECONDARY,
    SECONDARY_CATALOG, Secondary, SecondaryCatalog, ZoneKind,
};
use crate::error::ConfigError;
use crate::raw;

/// The member keys of the `zone.toml` of a secondary, each checked alone: the zone is a member
/// that a secondary catalog zone made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumerMember {
    catalog: ZoneId,
    label: Label,
    groups: Vec<GroupValue>,
}

impl ConsumerMember {
    /// `member_of`: the id of the secondary catalog zone that made the zone.
    pub fn catalog(&self) -> &ZoneId {
        &self.catalog
    }

    /// `member_label`: the label of the member node of the zone in its catalog, in lower case.
    pub fn label(&self) -> &Label {
        &self.label
    }

    /// `member_groups`: the groups of the zone in its catalog, each once, in the order of the file.
    pub fn groups(&self) -> &[GroupValue] {
        &self.groups
    }
}

/// The member keys of a secondary at `meta`, checked alone, or `None` where the file writes none
/// of them. `member_label` is required with `member_of`, and `member_groups` needs it.
pub(super) fn member_of(
    raw: &raw::Zone,
    meta: &Path,
) -> Result<Option<ConsumerMember>, ConfigError> {
    let Some(text) = raw.member_of.as_deref() else {
        for (key, set) in [
            ("member_label", raw.member_label.is_some()),
            ("member_groups", raw.member_groups.is_some()),
        ] {
            if set {
                return Err(ConfigError::invalid(
                    meta,
                    key,
                    "is here without member_of, and it is a key of a member of a secondary \
                     catalog zone, which the catalog writes beside member_of. Delete it",
                ));
            }
        }
        return Ok(None);
    };
    let catalog = super::catalog_member::id_of(text, meta, "member_of")?;
    let Some(label) = raw.member_label.as_deref() else {
        return Err(ConfigError::invalid(
            meta,
            "member_label",
            "is missing, and a member of a secondary catalog zone names its label in the catalog \
             beside member_of. Write the label, or delete member_of",
        ));
    };
    // A label of a name holds 1 to 63 octets, so the check of the text gives one.
    let label = Label::new(&label_of(label, meta)?).ok_or_else(|| {
        ConfigError::invalid(meta, "member_label", "is not one label of 1 to 63 octets")
    })?;
    let groups = super::catalog_member::groups_of(
        raw.member_groups.as_deref().unwrap_or_default(),
        meta,
        "member_groups",
    )?;
    Ok(Some(ConsumerMember {
        catalog,
        label,
        groups,
    }))
}

/// `member_label`: the octets of one label in the text form of a master file, as written, in lower
/// case. A dot
/// at the end that no backslash escapes makes the text a name, so it is refused, and `\.` is a dot
/// inside the label.
pub(super) fn label_of(text: &str, meta: &Path) -> Result<Vec<u8>, ConfigError> {
    let refused = || {
        ConfigError::invalid(
            meta,
            "member_label",
            format!(
                "is {text:?}, and a label is one label of a name, 1 to 63 octets, in the text form \
                 of a master file, with \\. for a dot inside it"
            ),
        )
    };
    // An even count of backslashes before the last dot leaves that dot unescaped.
    let named = text
        .strip_suffix('.')
        .is_some_and(|rest| rest.bytes().rev().take_while(|byte| *byte == b'\\').count() % 2 == 0);
    if named {
        return Err(refused());
    }
    let name = Name::from_text(text)
        .filter(|name| name.label_count() == 1)
        .ok_or_else(refused)?;
    let label = name.labels().next().ok_or_else(refused)?;
    Ok(label.to_ascii_lowercase())
}

/// The refusal of a member key of a secondary, `member_of`, `member_label` or `member_groups`, on a
/// zone of the kind `kind`, which reads none of them.
pub(super) fn refuse_keys(raw: &raw::Zone, meta: &Path, kind: &str) -> Result<(), ConfigError> {
    for (key, set) in [
        ("member_of", raw.member_of.is_some()),
        ("member_label", raw.member_label.is_some()),
        ("member_groups", raw.member_groups.is_some()),
    ] {
        if set {
            return Err(ConfigError::invalid(
                meta,
                key,
                format!(
                    "is a key that a secondary catalog zone writes in each member that it makes, \
                     a zone of kind {SECONDARY:?}, and this zone is {kind:?}. Delete it"
                ),
            ));
        }
    }
    Ok(())
}

/// The secondary catalog zones that the members of a read take their settings from.
#[derive(Debug)]
pub(super) enum Consumers {
    /// A read of one zone alone, which knows no catalog: a member reads with the settings of its
    /// own `zone.toml` alone, and with no notifiers where it writes no `primaries`. No reader of
    /// one zone serves it.
    Alone,
    /// A read of a set: each secondary catalog zone of the set by its id, and the id of every zone
    /// of the set.
    Set {
        catalogs: BTreeMap<ZoneId, SecondaryCatalog>,
        ids: BTreeSet<ZoneId>,
    },
}

/// Each secondary catalog zone of `parts`, read and checked, by its id: what a snapshot keeps of
/// them for its readers.
pub fn secondary_catalogs_in(
    root: &Path,
    parts: &BTreeMap<ZoneId, Parts<'_>>,
) -> Result<BTreeMap<ZoneId, SecondaryCatalog>, ConfigError> {
    match Consumers::of(root, parts)? {
        Consumers::Set { catalogs, .. } => Ok(catalogs),
        Consumers::Alone => Ok(BTreeMap::new()),
    }
}

/// What a member of a set takes from its catalog where its own `zone.toml` writes no `primaries`:
/// the primaries in force and their channel, with the pins of the table that gives them. A `PATCH`
/// that sends the row of such a member back sends them again, and that changes nothing
/// ([`inherited_of`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inherited {
    primaries: Primaries,
    channel: PrimaryChannel,
}

/// The list of strings of `value`, the TOML text of a list, or `None` where it is not one.
fn strings_of(value: &str) -> Option<Vec<String>> {
    let table = toml::from_str::<toml::Table>(&format!("value = {value}")).ok()?;
    table
        .get("value")?
        .as_array()?
        .iter()
        .map(|entry| entry.as_str().map(str::to_owned))
        .collect()
}

impl Inherited {
    /// Whether `value`, the TOML text of a `primaries` that a change sends, names the primaries in
    /// force, read as the check of the file reads them: the same addresses, or the same entries
    /// over TLS or QUIC. A text that does not read is no list of them: the change goes on as it
    /// was sent, and the check refuses it.
    pub fn sends_primaries(&self, value: &str) -> bool {
        let Some(written) = strings_of(value).filter(|written| !written.is_empty()) else {
            return false;
        };
        let at = super::encrypted_primaries::Place {
            holder: super::encrypted_primaries::Holder::Member,
            prefix: "",
            kind: "a secondary",
        };
        let Ok((primaries, entries)) =
            super::encrypted_primaries::primaries_of(&written, Path::new(META), &at)
        else {
            return false;
        };
        match self.channel.encrypted() {
            Some(encrypted) => entries == encrypted.entries(),
            None => entries.is_empty() && primaries == self.primaries,
        }
    }

    /// Whether `value`, the TOML text of a `primary_pins` that a change sends, or `None` where it
    /// sends none or `null`, names the pins in force. The member's own file holds none, and `null`
    /// takes out nothing, so no value counts as the same. A list that the change sends names 1 to 8
    /// pins: an empty list is no list of pins in force, also where the table names none, and the
    /// check of the file refuses it.
    pub fn sends_pins(&self, value: Option<&str>) -> bool {
        let in_force = self
            .channel
            .encrypted()
            .map_or(&[][..], |encrypted| encrypted.pins());
        let Some(value) = value else {
            return true;
        };
        let Some(written) = strings_of(value).filter(|written| !written.is_empty()) else {
            return false;
        };
        let sent: Option<Vec<dns_proto::KeyPin>> = written
            .iter()
            .map(|text| dns_proto::KeyPin::from_text(text))
            .collect();
        sent.is_some_and(|sent| sent == in_force)
    }

    /// Whether `value`, the TOML text of a `primary_client_certificate` that a change sends, or
    /// `None` where it sends none or `null`, names the flag in force.
    pub fn sends_flag(&self, value: Option<&str>) -> bool {
        let in_force = self
            .channel
            .encrypted()
            .is_some_and(EncryptedPrimaries::shows_client_certificate);
        match value.map(str::trim) {
            None => true,
            Some("true") => in_force,
            Some("false") => !in_force,
            Some(_) => false,
        }
    }

    /// Whether pins check the primaries in force, so a member that leaves them for a list of its
    /// own names pins of its own.
    pub fn pinned(&self) -> bool {
        self.channel
            .encrypted()
            .is_some_and(|encrypted| !encrypted.pins().is_empty())
    }
}

/// What the zone `id` of `files`, the files of a set as the applier holds them, takes from its
/// secondary catalog zone, where it is a member whose own `zone.toml` writes no `primaries`. `None`
/// where it is no such member, or where the set does not read: a change then goes on as it was
/// sent, and the read of the set refuses what it refuses.
pub fn inherited_of(
    root: &Path,
    files: &crate::file_set::FileSet,
    id: &ZoneId,
) -> Option<Inherited> {
    let parts = super::metas_of_set(root, files).ok()?;
    let meta = parts.get(id)?.meta.as_deref()?;
    let meta_path = meta_of(root, id);
    let raw: raw::Zone = toml::from_str(meta).ok()?;
    if raw.primaries.is_some() {
        return None;
    }
    let checked = super::validate_meta(&raw, &meta_path).ok()?;
    let consumers = Consumers::of(root, &parts).ok()?;
    let taken = consumers
        .taken(root, &meta_path, checked.kind())
        .ok()
        .flatten()?;
    Some(Inherited {
        primaries: taken.primaries().clone(),
        channel: taken.channel(),
    })
}

impl Consumers {
    /// The secondary catalog zones of `parts`, each read and checked, so a mistake in one is
    /// refused in its own words before a member of it is read.
    pub(super) fn of(
        root: &Path,
        parts: &BTreeMap<ZoneId, Parts<'_>>,
    ) -> Result<Self, ConfigError> {
        let mut catalogs = BTreeMap::new();
        for (id, parts) in parts {
            let Some(meta) = parts
                .meta
                .as_deref()
                .filter(|meta| super::says_kind(meta, SECONDARY_CATALOG))
            else {
                continue;
            };
            let meta_path = meta_of(root, id);
            let raw: raw::Zone = toml::from_str(meta).map_err(|error| {
                ConfigError::unparsable(&meta_path, &error, meta).from_its_file()
            })?;
            let checked =
                super::validate_meta(&raw, &meta_path).map_err(ConfigError::from_its_file)?;
            if let ZoneKind::SecondaryCatalog(catalog) = checked.kind {
                catalogs.insert(id.clone(), *catalog);
            }
        }
        one_member_transport(root, &catalogs)?;
        Ok(Self::Set {
            catalogs,
            ids: parts.keys().cloned().collect(),
        })
    }

    /// Each secondary catalog zone of the read, by id, where it is the read of a set.
    pub(super) fn catalogs(&self) -> impl Iterator<Item = (&ZoneId, &SecondaryCatalog)> {
        let catalogs = match self {
            Self::Set { catalogs, .. } => Some(catalogs.iter()),
            Self::Alone => None,
        };
        catalogs.into_iter().flatten()
    }

    /// What the zone of `kind` at `meta` takes from its secondary catalog zone, where it is a
    /// member and the read is of a set, or `None`. `member_of` names a secondary catalog zone of
    /// the set, or the member is refused at its `member_of`, whether it is on or off.
    pub(super) fn taken<'a>(
        &'a self,
        root: &Path,
        meta: &Path,
        kind: &'a ZoneKind,
    ) -> Result<Option<Taken<'a>>, ConfigError> {
        let Self::Set { catalogs, ids } = self else {
            return Ok(None);
        };
        let ZoneKind::Secondary(own) = kind else {
            return Ok(None);
        };
        let Some(member) = own.member.as_ref() else {
            return Ok(None);
        };
        let id = member.catalog();
        let Some(catalog) = catalogs.get(id) else {
            let found = match ids.contains(id) {
                true => "a zone that is not a secondary catalog zone",
                false => "and this configuration holds no zone of that id",
            };
            return Err(ConfigError::invalid(
                meta,
                "member_of",
                format!(
                    "names \"{id}\", {found}. A member is made and deleted with its catalog, so \
                     name the id of a zone of kind = {SECONDARY_CATALOG:?}, or delete this zone"
                ),
            ));
        };
        // A member's own list takes the transport of its catalog, so no sync of the catalog
        // gives it another: a new label, a removal and a later add, or a move to another catalog
        // of the node, whose members take the same transport.
        if own.primaries.is_some() {
            let own_encrypted = own.channel().encrypted().is_some();
            if own_encrypted != catalog.gives_encrypted() {
                let (this, its, way_out) = match own_encrypted {
                    true => ("encrypted", "plain DNS", "write plain addresses"),
                    false => ("plain", "TLS or QUIC", "write tls:// or quic:// entries"),
                };
                return Err(ConfigError::invalid(
                    meta,
                    "primaries",
                    format!(
                        "is {this}, and the secondary catalog zone {id} gives its members {its}. \
                         A member takes the transport of its catalog. Delete primaries to take \
                         those of the catalog, or {way_out}"
                    ),
                ));
            }
        }
        // The order of the profiles in the file decides, not the order of `member_groups`.
        let profile = catalog
            .groups()
            .iter()
            .enumerate()
            .find(|(_, profile)| member.groups().contains(profile.name()))
            .map(|(at, profile)| (at, profile.name(), profile.settings()));
        Ok(Some(Taken {
            own,
            catalog: id,
            catalog_meta: meta_of(root, id),
            profile,
            member: catalog.member(),
            primaries: catalog.primaries(),
            channel: catalog.channel(),
        }))
    }
}

/// The refusal of two secondary catalog zones of `catalogs` that give their members two
/// transports: every member of a node takes one. It names the `zone.toml` of the later id, at
/// `primaries` where that catalog gives plain DNS, and else at its first table with an encrypted
/// list. A catalog that is off counts, and a secondary that no catalog made does not.
fn one_member_transport(
    root: &Path,
    catalogs: &BTreeMap<ZoneId, SecondaryCatalog>,
) -> Result<(), ConfigError> {
    let mut catalogs = catalogs.iter();
    let Some((first, kind)) = catalogs
        .next()
        .map(|(id, catalog)| (id, catalog.gives_encrypted()))
    else {
        return Ok(());
    };
    for (id, catalog) in catalogs {
        if catalog.gives_encrypted() == kind {
            continue;
        }
        let (setting, this, other) = match catalog.cause() {
            Some(cause) => (cause, "TLS or QUIC", "plain DNS"),
            None => ("primaries", "plain DNS", "TLS or QUIC"),
        };
        return Err(ConfigError::invalid(
            &meta_of(root, id),
            setting,
            format!(
                "gives the members of this secondary catalog zone {this}, and the secondary \
                 catalog zone {first} gives its members {other}. The members of every secondary \
                 catalog zone of a node take one transport: give them all one, or keep one \
                 catalog on another node"
            ),
        ));
    }
    Ok(())
}

/// The places that a member takes its settings from, after its own `zone.toml`: its first profile
/// and `[member]` of its catalog, and the `primaries` of its catalog.
#[derive(Debug)]
pub(super) struct Taken<'a> {
    own: &'a Secondary,
    catalog: &'a ZoneId,
    catalog_meta: PathBuf,
    profile: Option<(usize, &'a GroupValue, &'a MemberSettings)>,
    member: &'a MemberSettings,
    primaries: &'a Primaries,
    /// The channel of the catalog's own list, which a member with no list of its tables takes.
    channel: &'a PrimaryChannel,
}

/// The place of a bound in force.
#[derive(Debug, Clone)]
enum Place {
    /// The member's own `zone.toml`.
    Own,
    /// A table of its catalog, `group[i]` or `member`.
    Catalog(String),
    /// `[zones]` of `server.toml`.
    Zones,
}

impl<'a> Taken<'a> {
    /// The tables of the catalog that the member takes a setting from, in their order, each with
    /// its place in the catalog's `zone.toml`.
    fn tables(&self) -> impl Iterator<Item = (String, &'a MemberSettings)> {
        self.profile
            .map(|(at, _, settings)| (format!("group[{at}]"), settings))
            .into_iter()
            .chain([(String::from("member"), self.member)])
    }

    /// The first value of the tables of the catalog that `pick` finds.
    fn first<T>(&self, pick: impl Fn(&'a MemberSettings) -> Option<T>) -> Option<T> {
        self.tables().find_map(|(_, settings)| pick(settings))
    }

    /// What the member is to its catalog, for the read of the zone: the keys that the sync writes,
    /// the `name` of its profile, and the member settings that `raw`, its own `zone.toml`, writes.
    pub(super) fn consumer(&self, raw: &raw::Zone) -> zone::Consumer {
        let member = self.own.member.as_ref();
        let set_here = [
            ("primaries", raw.primaries.is_some()),
            ("query_from", raw.query_from.is_some()),
            ("notify", raw.notify.is_some()),
            ("transfer", raw.transfer.is_some()),
            ("notify_key", raw.notify_key.is_some()),
            ("notify_from", raw.notify_from.is_some()),
            ("primary_key", raw.primary_key.is_some()),
            ("min_refresh", raw.min_refresh.is_some()),
            ("max_refresh", raw.max_refresh.is_some()),
            ("min_retry", raw.min_retry.is_some()),
            ("max_retry", raw.max_retry.is_some()),
        ]
        .into_iter()
        .filter_map(|(key, set)| set.then_some(key))
        .collect();
        zone::Consumer::new(
            self.catalog.clone(),
            member
                .map(|member| member.label().to_string())
                .unwrap_or_default(),
            member
                .map(|member| {
                    member
                        .groups()
                        .iter()
                        .map(|group| group.as_str().to_owned())
                        .collect()
                })
                .unwrap_or_default(),
            self.profile.map(|(_, name, _)| name.as_str().to_owned()),
            set_here,
        )
    }

    /// The `query_from` of the catalog for a member whose own file writes none.
    pub(super) fn query_from(&self) -> Option<&'a [IpNet]> {
        self.first(MemberSettings::query_from)
    }

    /// The `notify` of the catalog for a member whose own file writes none.
    pub(super) fn notify(&self) -> Option<&'a NotifyTargets> {
        self.first(MemberSettings::notify)
    }

    /// The `transfer` of the catalog for a member whose own file writes none.
    pub(super) fn transfer(&self) -> Option<&'a TransferRules> {
        self.first(MemberSettings::transfer)
    }

    /// The TSIG key of the primaries in force: the member's own, else that of its first profile,
    /// else that of `[member]`. Never the catalog's own key, and `None` where no place names one.
    pub(super) fn primary_key(&self) -> Option<&'a Name<'static>> {
        self.own
            .primary_key
            .as_ref()
            .or_else(|| self.first(MemberSettings::primary_key))
    }

    /// The `notify_key` of the catalog for a member whose own file names none: that of its first
    /// profile, else that of `[member]`.
    pub(super) fn notify_key(&self) -> Option<&'a Name<'static>> {
        self.first(MemberSettings::notify_key)
    }

    /// The primaries in force: the member's own, else those of its tables, else those of its
    /// catalog. So a member always has primaries.
    pub(super) fn primaries(&self) -> &'a Primaries {
        self.own
            .primaries
            .as_ref()
            .or_else(|| self.first(MemberSettings::primaries))
            .unwrap_or(self.primaries)
    }

    /// How the member asks its primaries in force: by the channel of the place of
    /// [`Taken::primaries`], with the pins of that place. Its own file, else its first table that
    /// writes `primaries`, else the catalog's own list.
    pub(super) fn channel(&self) -> PrimaryChannel {
        if self.own.primaries.is_some() {
            return self.own.channel().clone();
        }
        self.first(|settings| settings.primaries().map(|_| settings.channel().clone()))
            .unwrap_or_else(|| self.channel.clone())
    }

    /// Who can notify the member: its primaries in force, and the `notify_from` in force, or none
    /// where only `[zones]` writes one.
    pub(super) fn notifiers(&self, meta: &Path) -> Result<zone::Notifiers, ConfigError> {
        let from = self
            .own
            .notify_from
            .as_deref()
            .or_else(|| self.first(MemberSettings::notify_from));
        // Each place refused a list past 64 networks, and the primaries hold one at least.
        zone::Notifiers::new(
            self.primaries().iter().copied().collect(),
            from.map(<[IpNet]>::to_vec),
        )
        .ok_or_else(|| {
            ConfigError::invalid(
                meta,
                "notify_from",
                format!(
                    "names more than {} networks, which the check of each place refuses first",
                    zone::Notifiers::MAX_FROM
                ),
            )
        })
    }

    /// The bounds of the timers of the member's copy in force: each key from the first place that
    /// writes it, `[zones]` of `under` last, and the pair judged once on the values in force. A
    /// pair out of order names the member's own `zone.toml` at `meta` where it writes a key of the
    /// pair, the upper first, and else the catalog's at the table of the upper key, or else of the
    /// lower. `[zones]` holds its pairs in order, so it is never the place named.
    pub(super) fn bounds(&self, meta: &Path, under: CopyBounds) -> Result<CopyBounds, ConfigError> {
        let under = [
            under.min_refresh(),
            under.max_refresh(),
            under.min_retry(),
            under.max_retry(),
        ];
        let own = self.own.bounds.0;
        let found: [(Duration, Place); 4] = std::array::from_fn(|at| match own[at] {
            Some(value) => (secs(value), Place::Own),
            None => self
                .tables()
                .find_map(|(place, settings)| {
                    let value = settings.bounds()[at]?;
                    Some((secs(value), Place::Catalog(place)))
                })
                .unwrap_or((under[at], Place::Zones)),
        });
        let [min_refresh, max_refresh, min_retry, max_retry] = &found;
        CopyBounds::new(min_refresh.0, max_refresh.0, min_retry.0, max_retry.0).map_err(|error| {
            match error {
                CopyBoundsError::RetryOrder => {
                    let (low, high) = ((min_retry, "min_retry"), (max_retry, "max_retry"));
                    self.out_of_order(meta, low, high, "retry")
                }
                // A pair out of order is the one refusal that a place in range can meet.
                _ => {
                    let (low, high) = ((min_refresh, "min_refresh"), (max_refresh, "max_refresh"));
                    self.out_of_order(meta, low, high, "refresh")
                }
            }
        })
    }

    /// The refusal of the pair of bounds `low` and `high` out of order, each with its key, by the
    /// rule of [`Taken::bounds`].
    fn out_of_order(
        &self,
        meta: &Path,
        (low, low_key): (&(Duration, Place), &str),
        (high, high_key): (&(Duration, Place), &str),
        what: &str,
    ) -> ConfigError {
        // The member's own file first, the upper key before the lower, then the catalog's.
        let upper = match (&low.1, &high.1) {
            (_, Place::Own) => true,
            (Place::Own, _) => false,
            (_, Place::Catalog(_)) => true,
            (Place::Catalog(_), _) => false,
            (Place::Zones, Place::Zones) => true,
        };
        let ((named, named_key), side, (other, other_key)) = match upper {
            true => ((high, high_key), "below", (low, low_key)),
            false => ((low, low_key), "above", (high, high_key)),
        };
        let problem = format!(
            "is {} seconds, {side} the {other_key} of {} seconds in force{}, and the {what} of a \
             secondary is held between the two",
            named.0.as_secs(),
            other.0.as_secs(),
            self.source(&other.1, other_key),
        );
        match &named.1 {
            Place::Catalog(place) => {
                ConfigError::invalid(&self.catalog_meta, &format!("{place}.{named_key}"), problem)
            }
            Place::Own | Place::Zones => ConfigError::invalid(meta, named_key, problem),
        }
    }

    /// Where the other key of a pair out of order comes from, in the words of a refusal.
    fn source(&self, place: &Place, key: &str) -> String {
        match place {
            Place::Own => String::from(" from this zone.toml"),
            Place::Catalog(place) => format!(
                " from {place}.{key} of the secondary catalog zone {}",
                self.catalog
            ),
            Place::Zones => format!(" from [zones] of {}", crate::server::FILE),
        }
    }
}

/// `value` seconds.
fn secs(value: u32) -> Duration {
    Duration::from_secs(u64::from(value))
}

/// `zone.toml` of the zone `id` under `root`.
fn meta_of(root: &Path, id: &ZoneId) -> PathBuf {
    root.join(DIR).join(id.as_str()).join(META)
}
