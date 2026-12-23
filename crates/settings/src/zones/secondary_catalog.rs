//! The kind `secondary_catalog` in `zone.toml`: a secondary whose records are a catalog zone of
//! another server (RFC 9432), from which this server makes its members.
//!
//! It takes the keys of a secondary, with the same checks, and four more: `member_names`,
//! `max_members`, `[member]` and `[[group]]`. Its copy is the copy of a secondary: the read of a
//! set compiles it and lists it as one ([`ZoneKind::copies`], [`ZoneKind::copy`]), and each barrier
//! of a journal refuses a write onto it by its word (`says_secondary`). Each of the four keys is
//! refused on every other kind. The refresh task copies it as a secondary, and its sync makes and
//! deletes the members that its copy lists.

use std::collections::BTreeMap;
use std::path::Path;

use dns_proto::{IpNet, Name};
use zone::catalog::GroupValue;
use zone::{NotifyTargets, TransferRules, ZoneId};

use super::{
    LOCAL_ROOT, META, Parts, Primaries, PrimaryChannel, SECONDARY_CATALOG, Secondary,
    WrittenBounds, ZoneKind, ZonemdPolicy,
};
use crate::error::ConfigError;
use crate::raw;

/// The most names that `member_names` holds.
pub const MAX_MEMBER_NAMES: usize = 64;

/// The most members that `max_members` allows: the zones of an operator.
pub const MAX_MEMBERS: u32 = 200;
const _: () = assert!(MAX_MEMBERS as usize == zone::MAX_ZONES);

/// The members that a secondary catalog zone makes where `max_members` is left out.
pub const DEFAULT_MAX_MEMBERS: u32 = 50;

/// The most `[[group]]` profiles of one secondary catalog zone.
pub const MAX_PROFILES: usize = 16;

/// The most names of TSIG keys that the transfer rules of `[member]` and of every `[[group]]` of
/// one secondary catalog zone name together, each name of each rule counted, a name that another
/// rule names too included. It bounds the places of a key that one revision holds.
pub const MAX_PROFILE_KEYS: usize = 32;

/// What a secondary catalog zone says: the keys of the copy of its own records, as a secondary
/// holds them, and the keys that say which members it makes and with which settings. Only
/// [`super::validate_meta`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecondaryCatalog {
    primaries: Primaries,
    /// How the catalog asks its primaries for its own copy: plain, or over TLS or QUIC with the
    /// pins and the client certificate of its own keys.
    channel: PrimaryChannel,
    notifiers: zone::Notifiers,
    bounds: WrittenBounds,
    zonemd: Option<ZonemdPolicy>,
    /// The TSIG key of the primaries of the catalog's own copy, in lower case.
    primary_key: Option<Name<'static>>,
    member_names: Vec<Name<'static>>,
    max_members: u32,
    member: MemberSettings,
    groups: Vec<Profile>,
    /// The setting of the first list that makes the members TLS or QUIC: the catalog's own
    /// `primaries`, then `member.primaries`, then `group[i].primaries`. `None` where the catalog
    /// gives its members plain DNS.
    cause: Option<String>,
}

impl SecondaryCatalog {
    /// Whether the catalog gives its members TLS or QUIC: its own list or a table of it is
    /// encrypted.
    /// Each member of it then takes TLS or QUIC, and so does each member of every other secondary
    /// catalog zone of the node.
    pub fn gives_encrypted(&self) -> bool {
        self.cause.is_some()
    }

    /// The setting of the first encrypted list, where the catalog gives its members TLS or QUIC.
    pub(super) fn cause(&self) -> Option<&str> {
        self.cause.as_deref()
    }

    /// How the catalog asks its primaries for its own copy, with the pins and the client
    /// certificate of its own keys. A member of `[member]` with no list takes it too.
    pub fn channel(&self) -> &PrimaryChannel {
        &self.channel
    }

    /// The servers that the catalog copies its own records from, in the order of the file.
    pub fn primaries(&self) -> &Primaries {
        &self.primaries
    }

    /// Who can notify the catalog: its primaries, and the `notify_from` of its `zone.toml`.
    pub fn notifiers(&self) -> &zone::Notifiers {
        &self.notifiers
    }

    /// The `zonemd` that `zone.toml` writes for the copy of the catalog, or `None` where it takes
    /// the one of `[zones]`.
    pub fn written_zonemd(&self) -> Option<ZonemdPolicy> {
        self.zonemd
    }

    /// The TSIG key that signs each check and each transfer of the catalog's own copy, in lower
    /// case, or `None` where `zone.toml` names none. No member takes it.
    pub fn primary_key(&self) -> Option<&Name<'static>> {
        self.primary_key.as_ref()
    }

    /// The names under which the catalog makes its members, each once, in the order of the file.
    pub fn member_names(&self) -> &[Name<'static>] {
        &self.member_names
    }

    /// The most members that the catalog makes.
    pub fn max_members(&self) -> u32 {
        self.max_members
    }

    /// `[member]`: the settings of each member, where its own file and its profile write none.
    pub fn member(&self) -> &MemberSettings {
        &self.member
    }

    /// The `[[group]]` profiles, in the order of the file.
    pub fn groups(&self) -> &[Profile] {
        &self.groups
    }

    /// The scope of the plan of the catalog `id` at `apex`: `member_names`, `max_members`, and
    /// each profile with its `take`, in the order of the file.
    pub fn scope(&self, id: ZoneId, apex: Name<'static>) -> zone::catalog::Scope {
        let profiles = self
            .groups
            .iter()
            .map(|profile| zone::catalog::Profile::new(profile.name.clone(), profile.take))
            .collect();
        // `max_members` is at most `MAX_MEMBERS`, so it fits.
        let max_members = usize::try_from(self.max_members).unwrap_or(zone::MAX_ZONES);
        zone::catalog::Scope::new(id, apex, self.member_names.clone(), max_members, profiles)
    }

    /// Whether `member_names` holds the root, so the catalog can make a member of any name.
    pub(super) fn covers_every_name(&self) -> bool {
        self.member_names.iter().any(Name::is_root)
    }
}

/// The settings of `[member]` or of one `[[group]]`, each checked as the key of the same name of
/// `zone.toml` is, and each `None` where the table writes none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemberSettings {
    primaries: Option<Primaries>,
    /// How a member that takes the list of this table asks it: plain where the table writes no
    /// list or a plain one.
    channel: PrimaryChannel,
    query_from: Option<Vec<IpNet>>,
    notify: Option<NotifyTargets>,
    transfer: Option<TransferRules>,
    notify_from: Option<Vec<IpNet>>,
    bounds: [Option<u32>; 4],
    primary_key: Option<Name<'static>>,
    notify_key: Option<Name<'static>>,
}

impl MemberSettings {
    pub fn primaries(&self) -> Option<&Primaries> {
        self.primaries.as_ref()
    }

    /// How a member that takes the `primaries` of this table asks them, with the pins of the
    /// table: plain where the table writes no list or a plain one.
    pub fn channel(&self) -> &PrimaryChannel {
        &self.channel
    }

    pub fn query_from(&self) -> Option<&[IpNet]> {
        self.query_from.as_deref()
    }

    pub fn notify(&self) -> Option<&NotifyTargets> {
        self.notify.as_ref()
    }

    /// The rules of `[[member.transfer.allow]]` or `[[group.transfer.allow]]`, where the table
    /// writes `transfer`.
    pub fn transfer(&self) -> Option<&TransferRules> {
        self.transfer.as_ref()
    }

    pub fn notify_from(&self) -> Option<&[IpNet]> {
        self.notify_from.as_deref()
    }

    /// `min_refresh`, `max_refresh`, `min_retry` and `max_retry`, in that order, each `None` where
    /// the table writes none.
    pub fn bounds(&self) -> [Option<u32>; 4] {
        self.bounds
    }

    /// The TSIG key of the primaries of a member that takes this table, in lower case.
    pub fn primary_key(&self) -> Option<&Name<'static>> {
        self.primary_key.as_ref()
    }

    /// The TSIG key that signs the NOTIFY of a member that takes this table, in lower case.
    pub fn notify_key(&self) -> Option<&Name<'static>> {
        self.notify_key.as_ref()
    }
}

/// One `[[group]]` profile: the group that it is for, whether a member of that group is made, and
/// its settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    name: GroupValue,
    take: bool,
    settings: MemberSettings,
}

impl Profile {
    /// The value of `group` that the profile is for.
    pub fn name(&self) -> &GroupValue {
        &self.name
    }

    /// Whether a member of the group is made.
    pub fn take(&self) -> bool {
        self.take
    }

    pub fn settings(&self) -> &MemberSettings {
        &self.settings
    }
}

/// The keys of a secondary catalog zone, checked: those of a secondary, as a secondary checks
/// them, then `member_names`, `max_members`, `[member]` and each `[[group]]`.
pub(super) fn secondary_catalog_of(
    raw: &raw::Zone,
    meta: &Path,
) -> Result<SecondaryCatalog, ConfigError> {
    // A secondary catalog zone is no member, so its primaries and its notifiers are its own.
    let Secondary {
        primaries: Some(primaries),
        bounds,
        zonemd,
        notifiers: Some(notifiers),
        primary_key,
        channel,
        ..
    } = super::secondary_of(raw, meta, SECONDARY_CATALOG, "a secondary catalog zone")?
    else {
        return Err(ConfigError::invalid(
            meta,
            "primaries",
            "is missing, which the check of a secondary refuses first",
        ));
    };
    let member_names = member_names_of(raw.member_names.as_deref(), meta)?;
    let max_members = raw
        .max_members
        .map(|value| crate::check::in_range(meta, "max_members", value, (1, MAX_MEMBERS), ""))
        .transpose()?
        .unwrap_or(DEFAULT_MAX_MEMBERS);
    let member = match raw.member.as_ref() {
        Some(table) => settings_of(table, meta, "member", false)?,
        None => MemberSettings::default(),
    };
    let groups = groups_of(raw.group.as_deref().unwrap_or_default(), meta)?;
    profile_keys_within_cap(&member, &groups, meta)?;
    let cause = match channel.encrypted() {
        Some(_) => Some(String::from("primaries")),
        None => encrypted_cause(&member, &groups),
    };
    if let Some(cause) = &cause {
        refuse_plain_tables(
            &member,
            &groups,
            (cause, channel.encrypted().is_some()),
            meta,
        )?;
    }
    Ok(SecondaryCatalog {
        primaries,
        channel,
        notifiers,
        bounds,
        zonemd,
        primary_key,
        member_names,
        max_members,
        member,
        groups,
        cause,
    })
}

/// The setting of the first table of `member` and `groups`, in the order of the file, that writes
/// an encrypted list, or `None` where no table does.
fn encrypted_cause(member: &MemberSettings, groups: &[Profile]) -> Option<String> {
    std::iter::once((String::from("member"), member))
        .chain(
            groups
                .iter()
                .enumerate()
                .map(|(at, profile)| (format!("group[{at}]"), &profile.settings)),
        )
        .find(|(_, settings)| settings.channel.encrypted().is_some())
        .map(|(place, _)| format!("{place}.primaries"))
}

/// The refusal of a plain list of a catalog whose members take TLS or QUIC because of `cause`, and
/// whether its own list is encrypted: one transport for every member of a catalog. `[member]` that
/// writes no list gives each member of no profile the primaries of the catalog, so where those are
/// plain it is refused at `primaries`.
fn refuse_plain_tables(
    member: &MemberSettings,
    groups: &[Profile],
    (cause, own_encrypted): (&str, bool),
    meta: &Path,
) -> Result<(), ConfigError> {
    let cause = match cause {
        "primaries" => String::from("the primaries of the catalog are"),
        table => format!("{table} is"),
    };
    let because = format!(
        "and the members of this secondary catalog zone take TLS or QUIC, because {cause} \
         encrypted. The members of one catalog take one transport"
    );
    if member.primaries.is_none() && !own_encrypted {
        return Err(ConfigError::invalid(
            meta,
            "primaries",
            format!(
                "is plain, and each member of no profile takes it, {because}: write encrypted \
                 primaries in [member], or make every list of the tables plain"
            ),
        ));
    }
    let tables = std::iter::once((String::from("member"), member)).chain(
        groups
            .iter()
            .enumerate()
            .map(|(at, profile)| (format!("group[{at}]"), &profile.settings)),
    );
    for (place, settings) in tables {
        if settings.primaries.is_some() && settings.channel.encrypted().is_none() {
            return Err(ConfigError::invalid(
                meta,
                &format!("{place}.primaries"),
                format!(
                    "is plain, {because}: make every list of the tables encrypted, or every list \
                     plain"
                ),
            ));
        }
    }
    Ok(())
}

/// The refusal of the name of a key past [`MAX_PROFILE_KEYS`] in the transfer rules of `member`
/// and `groups`, in the order of the file, at its place, such as `group[2].transfer.allow[0].key[1]`.
fn profile_keys_within_cap(
    member: &MemberSettings,
    groups: &[Profile],
    meta: &Path,
) -> Result<(), ConfigError> {
    let tables = std::iter::once((String::from("member"), member)).chain(
        groups
            .iter()
            .enumerate()
            .map(|(at, profile)| (format!("group[{at}]"), &profile.settings)),
    );
    let mut count = 0;
    for (place, settings) in tables {
        let rules = settings
            .transfer
            .as_ref()
            .map_or(&[][..], TransferRules::rules);
        for (rule_at, rule) in rules.iter().enumerate() {
            for key_at in 0..rule.keys().len() {
                count += 1;
                if count > MAX_PROFILE_KEYS {
                    return Err(ConfigError::invalid(
                        meta,
                        &format!("{place}.transfer.allow[{rule_at}].key[{key_at}]"),
                        format!(
                            "is past the {MAX_PROFILE_KEYS} names of TSIG keys that the transfer \
                             rules of [member] and of every [[group]] name together"
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// `member_names`: required, 1 to [`MAX_MEMBER_NAMES`] names, each a name, and each once in any
/// case. The root is a name here: it covers every name, and the read of the zone warns of it.
fn member_names_of(
    written: Option<&[String]>,
    meta: &Path,
) -> Result<Vec<Name<'static>>, ConfigError> {
    let refused = |setting: &str, problem: String| ConfigError::invalid(meta, setting, problem);
    let why = "a secondary catalog zone makes members only at or below the names that it lists";
    let written = match written {
        None => {
            return Err(refused(
                "member_names",
                format!("is missing, and {why}. Write the names, such as [\"example.com\"]"),
            ));
        }
        Some([]) => return Err(refused("member_names", format!("holds no name, and {why}"))),
        Some(written) => written,
    };
    if written.len() > MAX_MEMBER_NAMES {
        return Err(refused(
            "member_names",
            format!(
                "holds {} names, and a secondary catalog zone holds {MAX_MEMBER_NAMES} at most",
                written.len()
            ),
        ));
    }
    let mut names: Vec<Name<'static>> = Vec::with_capacity(written.len());
    for (at, text) in written.iter().enumerate() {
        let setting = format!("member_names[{at}]");
        let name = Name::from_text(text)
            .ok_or_else(|| refused(&setting, format!("{text:?} is not a name")))?;
        // Two names that differ in case alone are one name in the DNS.
        if names.contains(&name) {
            return Err(refused(
                &setting,
                format!("names {name} twice, in any case, and the list names each name once"),
            ));
        }
        names.push(name);
    }
    Ok(names)
}

/// The `[[group]]` profiles: at most [`MAX_PROFILES`], each with a `name` of its own.
fn groups_of(written: &[raw::MemberSettings], meta: &Path) -> Result<Vec<Profile>, ConfigError> {
    if written.len() > MAX_PROFILES {
        return Err(ConfigError::invalid(
            meta,
            "group",
            format!(
                "holds {} profiles, and a secondary catalog zone holds {MAX_PROFILES} at most",
                written.len()
            ),
        ));
    }
    let mut groups: Vec<Profile> = Vec::with_capacity(written.len());
    for (at, table) in written.iter().enumerate() {
        let place = format!("group[{at}]");
        let setting = format!("{place}.name");
        let Some(text) = table.name.as_deref() else {
            return Err(ConfigError::invalid(
                meta,
                &setting,
                "is missing, and a profile names the group of the members that take it",
            ));
        };
        let name = GroupValue::new(text.as_bytes()).ok_or_else(|| {
            ConfigError::invalid(
                meta,
                &setting,
                format!(
                    "holds {text:?}, and a group is 1 to 255 characters of printable ASCII, from \
                     the space to ~"
                ),
            )
        })?;
        // A value of `group` is compared octet by octet, so two cases are two groups.
        if let Some(first) = groups.iter().position(|profile| profile.name == name) {
            return Err(ConfigError::invalid(
                meta,
                &setting,
                format!(
                    "holds {text:?}, the name of group[{first}] too, and a file names each group \
                     once"
                ),
            ));
        }
        let settings = settings_of(table, meta, &place, true)?;
        groups.push(Profile {
            name,
            take: table.take.unwrap_or(true),
            settings,
        });
    }
    Ok(groups)
}

/// The settings of the table `place` of `meta`, `member` or `group[i]`, each checked by the check
/// of the key of the same name of `zone.toml`, with its setting named under `place`. A key that a
/// member takes from no such table is refused with the words of its kind. `name` and `take` are
/// read by the caller where `profile` is true, and refused in `[member]`.
fn settings_of(
    table: &raw::MemberSettings,
    meta: &Path,
    place: &str,
    profile: bool,
) -> Result<MemberSettings, ConfigError> {
    let primary = "is a key of a primary zone, and each member of a secondary catalog zone is a \
                   secondary. Delete it";
    let stub = "is a key of a stub zone, and each member of a secondary catalog zone is a \
                secondary. Delete it";
    let group = "is a key of a [[group]] profile, and [member] holds the settings of every member. \
                 Delete it, or move it into a [[group]]";
    // A member is a secondary, so `[[update.forward]]` is no key of a primary here.
    let forwards = table
        .update
        .as_ref()
        .and_then(toml::Value::as_table)
        .is_some_and(|update| update.contains_key("forward"));
    if forwards {
        return Err(ConfigError::invalid(
            meta,
            &format!("{place}.update.forward"),
            "names who forwards updates, and a member names no rule from its catalog in this \
             build. Write [[update.forward]] in the zone.toml of the member",
        ));
    }
    let refused = [
        ("update", table.update.is_some(), primary),
        ("default_ttl", table.default_ttl.is_some(), primary),
        ("ns_ttl", table.ns_ttl.is_some(), primary),
        ("serial", table.serial.is_some(), primary),
        ("record_expiry", table.record_expiry.is_some(), primary),
        ("dnssec", table.dnssec.is_some(), stub),
        ("rebind_protection", table.rebind_protection.is_some(), stub),
        (
            "enabled",
            table.enabled.is_some(),
            "is a key of a zone, and a member turns off in its own zone.toml. Delete it",
        ),
        (
            "zonemd",
            table.zonemd.is_some(),
            "is a key of a secondary zone, and a member takes zonemd from its own zone.toml or \
             from [zones] of server.toml. Delete it",
        ),
        ("name", !profile && table.name.is_some(), group),
        ("take", !profile && table.take.is_some(), group),
    ];
    if let Some((key, _, why)) = refused.iter().find(|(_, set, _)| *set) {
        return Err(ConfigError::invalid(meta, &format!("{place}.{key}"), *why));
    }
    let setting = |key: &str| format!("{place}.{key}");
    let prefix = format!("{place}.");
    let at = super::encrypted_primaries::Place::table(&prefix);
    let keys = super::encrypted_primaries::Keys::of_table(table);
    let (primaries, channel) = match table.primaries.as_deref() {
        None => (
            None,
            super::encrypted_primaries::channel_of(keys, meta, &at, Vec::new())?,
        ),
        Some([]) => {
            return Err(ConfigError::invalid(
                meta,
                &setting("primaries"),
                "holds no address. Write the addresses of the primaries of the members, or \
                 delete it to take the primaries of the catalog",
            ));
        }
        Some(written) => {
            let (primaries, entries) =
                super::encrypted_primaries::primaries_of(written, meta, &at)?;
            let channel = super::encrypted_primaries::channel_of(keys, meta, &at, entries)?;
            (Some(primaries), channel)
        }
    };
    let query_from = table
        .query_from
        .as_deref()
        .map(|entries| crate::node::client_ranges(meta, &setting("query_from"), entries))
        .transpose()?;
    let notify = table
        .notify
        .as_deref()
        .map(|entries| crate::notify::list_of(meta, &setting("notify"), entries))
        .transpose()?;
    let written = table
        .transfer
        .as_ref()
        .and_then(|table| table.allow.as_deref());
    // The channel of a rule of a profile waits for the catalogs over TLS, so `encrypted` and
    // `client_certificate` are refused there, `encrypted = false` included. The `zone.toml` of
    // the member takes both.
    for (at, rule) in written.unwrap_or_default().iter().enumerate() {
        let channel = [
            ("encrypted", rule.encrypted.is_some()),
            ("client_certificate", rule.client_certificate.is_some()),
        ];
        if let Some((key, _)) = channel.iter().find(|(_, written)| *written) {
            return Err(ConfigError::invalid(
                meta,
                &setting(&format!("transfer.allow[{at}].{key}")),
                NO_CHANNEL_OF_A_MEMBER,
            ));
        }
    }
    let transfer =
        crate::transfer::rules_of(meta, &setting("transfer.allow"), table.transfer.as_ref())?;
    let notify_from = table
        .notify_from
        .as_deref()
        .map(|entries| crate::notify::networks_of(meta, &setting("notify_from"), entries))
        .transpose()?;
    let bounds = WrittenBounds([
        table.min_refresh,
        table.max_refresh,
        table.min_retry,
        table.max_retry,
    ]);
    super::check_bounds(meta, &format!("{place}."), bounds)?;
    let key = |key: &str, text: Option<&str>| {
        text.map(|text| crate::notify::key_of_text(meta, &setting(key), text))
            .transpose()
    };
    let primary_key = key("primary_key", table.primary_key.as_deref())?;
    let notify_key = key("notify_key", table.notify_key.as_deref())?;
    Ok(MemberSettings {
        primaries,
        channel,
        query_from,
        notify,
        transfer,
        notify_from,
        bounds: bounds.0,
        primary_key,
        notify_key,
    })
}

/// One place of `[member]` or of a `[[group]]` of a secondary catalog zone that names a TSIG key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileKey<'a> {
    /// The table, `member` or `group[i]`.
    pub(crate) table: String,
    /// The setting as its file spells it, such as `member.primary_key` or
    /// `group[1].transfer.allow[0].key`.
    pub(crate) setting: String,
    /// Whether the setting is the `key` of a rule.
    pub(crate) rule: bool,
    pub(crate) key: &'a Name<'static>,
}

impl<'a> ProfileKey<'a> {
    /// The setting as its file spells it, taken out of the place, so that its one caller keeps the
    /// string without a copy.
    pub fn into_setting(self) -> String {
        self.setting
    }

    /// The key that the setting names.
    pub fn key(&self) -> &'a Name<'static> {
        self.key
    }
}

/// Every place of `[member]` and of each `[[group]]` of `catalog` that names a TSIG key, in the
/// order of the file: in each table, the keys of its rules in their order, then `notify_key`, then
/// `primary_key`. A profile that makes no member counts: it names the key where it is written.
pub fn profile_keys(catalog: &SecondaryCatalog) -> Vec<ProfileKey<'_>> {
    let tables = std::iter::once((String::from("member"), &catalog.member)).chain(
        catalog
            .groups
            .iter()
            .enumerate()
            .map(|(at, profile)| (format!("group[{at}]"), &profile.settings)),
    );
    let mut out = Vec::new();
    for (table, settings) in tables {
        let rules = settings
            .transfer
            .as_ref()
            .map_or(&[][..], TransferRules::rules);
        for (at, rule) in rules.iter().enumerate() {
            for key in rule.keys() {
                out.push(ProfileKey {
                    table: table.clone(),
                    setting: format!("{table}.transfer.allow[{at}].key"),
                    rule: true,
                    key,
                });
            }
        }
        for (name, key) in [
            ("notify_key", settings.notify_key.as_ref()),
            ("primary_key", settings.primary_key.as_ref()),
        ] {
            if let Some(key) = key {
                out.push(ProfileKey {
                    table: table.clone(),
                    setting: format!("{table}.{name}"),
                    rule: false,
                    key,
                });
            }
        }
    }
    out
}

/// The refusal of a key of a secondary catalog zone, `member_names`, `max_members`, `[member]`
/// or `[[group]]`, on a zone of the kind `kind`, which reads none of them.
pub(super) fn refuse_keys(raw: &raw::Zone, meta: &Path, kind: &str) -> Result<(), ConfigError> {
    let way_out = match kind {
        // No secondary catalog zone is at the root, so a local root has one way out.
        LOCAL_ROOT => String::from("Delete it"),
        _ => format!("Delete it, or set kind = {SECONDARY_CATALOG:?}"),
    };
    for (key, set) in [
        ("member_names", raw.member_names.is_some()),
        ("max_members", raw.max_members.is_some()),
        ("member", raw.member.is_some()),
        ("group", raw.group.is_some()),
    ] {
        if set {
            return Err(ConfigError::invalid(
                meta,
                key,
                format!(
                    "is a key of a secondary catalog zone, and this zone is {kind:?}. {way_out}"
                ),
            ));
        }
    }
    Ok(())
}

/// The ids of the secondary catalog zones of the files of a set, as the applier holds them, by the
/// `kind` of each `zone.toml`, in the order of the ids, with no other check: the catalogs whose
/// syncs the record of a revision keeps. A file of a zone that is not text is refused, as the write path refuses it.
pub fn secondary_catalogs_in_set(
    root: &Path,
    files: &crate::file_set::FileSet,
) -> Result<Vec<ZoneId>, ConfigError> {
    Ok(secondary_catalog_ids(&super::metas_of_set(root, files)?))
}

/// The ids of the secondary catalog zones of `parts`, by the `kind` of each `zone.toml`, in the
/// order of the ids, with no other check. A text that does not read says no kind.
pub(super) fn secondary_catalog_ids(parts: &BTreeMap<ZoneId, Parts<'_>>) -> Vec<ZoneId> {
    parts
        .iter()
        .filter(|(_, parts)| {
            parts
                .meta
                .as_deref()
                .is_some_and(|meta| super::says_kind(meta, SECONDARY_CATALOG))
        })
        .map(|(id, _)| id.clone())
        .collect()
}

/// The keys of the copy of a zone that copies its records from its primaries, as its `zone.toml`
/// writes them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CopyKeys<'a> {
    /// `None` for a member of a secondary catalog zone that writes none, which its catalog gives.
    pub(crate) primaries: Option<&'a Primaries>,
    /// `None` where `primaries` is.
    pub(crate) notifiers: Option<&'a zone::Notifiers>,
    bounds: WrittenBounds,
    /// The `zonemd` that `zone.toml` writes, or `None` where the zone takes the one of `[zones]`.
    pub(crate) written_zonemd: Option<ZonemdPolicy>,
    /// The TSIG key of the primaries that `zone.toml` names. A member that names none can take
    /// one of its catalog's tables, which [`super::secondaries_in`] reads.
    pub(crate) primary_key: Option<&'a dns_proto::Name<'static>>,
}

impl CopyKeys<'_> {
    /// What a copy needs of its ZONEMD record to load: the `zonemd` of `zone.toml`, in place of
    /// the `zonemd` of `[zones]` in `defaults`, which gives it where the file writes none.
    pub(crate) fn zonemd(&self, defaults: &crate::zone_defaults::ZoneDefaults) -> ZonemdPolicy {
        self.written_zonemd.unwrap_or(defaults.zonemd())
    }

    /// The bounds of the timers of the copy: each key that `zone.toml` writes, in place of the key
    /// of `[zones]` in `defaults`. A pair out of order is refused, naming the key of `meta`.
    pub(crate) fn bounds(
        &self,
        defaults: &crate::zone_defaults::ZoneDefaults,
        meta: &Path,
    ) -> Result<zone::copy::CopyBounds, ConfigError> {
        crate::zone_defaults::copy_bounds_of(meta, "", self.bounds.0, defaults.copy_bounds())
    }
}

impl ZoneKind {
    /// Whether the kind copies its records from its primaries: a secondary and a secondary catalog
    /// zone. It reads the kind alone, whatever keys the zone writes.
    pub(crate) fn copies(&self) -> bool {
        matches!(self, Self::Secondary(_) | Self::SecondaryCatalog(_))
    }

    /// The keys of the copy of the zone, where its kind copies its records from its primaries: a
    /// secondary and a secondary catalog zone. `None` for every other kind.
    pub(crate) fn copy(&self) -> Option<CopyKeys<'_>> {
        match self {
            Self::Secondary(secondary) => Some(CopyKeys {
                primaries: secondary.primaries.as_ref(),
                notifiers: secondary.notifiers.as_ref(),
                bounds: secondary.bounds,
                written_zonemd: secondary.zonemd,
                primary_key: secondary.primary_key.as_ref(),
            }),
            Self::SecondaryCatalog(catalog) => Some(CopyKeys {
                primaries: Some(&catalog.primaries),
                notifiers: Some(&catalog.notifiers),
                bounds: catalog.bounds,
                written_zonemd: catalog.zonemd,
                primary_key: catalog.primary_key.as_ref(),
            }),
            Self::Primary | Self::Stub(_) | Self::Catalog | Self::LocalRoot(_) => None,
        }
    }
}

/// The words of the warning of a secondary catalog zone whose `member_names` holds the root.
pub(super) fn every_name_warning() -> String {
    format!(
        "member_names holds \".\", so the catalog can make a member of every name that no zone \
         and no forward of this server covers. Name the domains of its members in {META} where \
         that is not meant"
    )
}

/// The refusal of `encrypted` or `client_certificate` in a rule of a table of a secondary catalog
/// zone, in words of its own.
pub(crate) const NO_CHANNEL_OF_A_MEMBER: &str = "a rule of a member names no channel and no client \
                                                 certificate in this build. Write the rule in the \
                                                 zone.toml of the member";
