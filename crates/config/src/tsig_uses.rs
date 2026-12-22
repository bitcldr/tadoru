//! The places of a revision that name a TSIG key: what `used_by` of the list of the keys answers,
//! and what refuses the remove of a key in use.
//!
//! One walk of the rules gives the places of every key at once, so a list of 256 keys reads one
//! revision, once. The walk reads the rules of a snapshot in force, or, for a stopped server, the
//! files of its active generation through the same reader of rules, so the two give the same
//! places.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use dns_proto::{LowercaseName, Name};
use zone::{Origin, TransferRule, TransferRules, ZoneId};

use crate::command::{CommandError, ConfigManager};
use settings::error::ConfigError;
use settings::raw;

/// One setting that names a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyUse {
    /// The zone whose `zone.toml` names the key, or `None` for `server.toml`.
    pub zone: Option<ZoneId>,
    /// The setting, as it is spelled in its file: the rule that names the key, such as
    /// `transfer.allow[0].key`, `update.allow[0].key` or `update.forward[0].key`, or
    /// `zones.transfer.allow[0].key` in `server.toml`, the key of a NOTIFY, `notify_key` or
    /// `zones.notify_key`, or the key of the primaries of a secondary, `primary_key`. A secondary
    /// catalog zone names the keys of its tables too, such as `member.primary_key`,
    /// `group[1].notify_key` or `group[0].transfer.allow[2].key`.
    pub setting: String,
}

/// What a setting that names a key does with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRole {
    /// A rule of transfers or of updates: the key lets its holders in.
    Rule,
    /// A rule of `[[update.forward]]`, such as `update.forward[0].key`: the key of the updates that
    /// a secondary forwards. `from` where the rule has `from` too: without the key in the set, such
    /// a rule still forwards the updates that claim the name from inside `from`, as those of a key
    /// that the server does not hold. A rule of `key` alone then forwards nobody.
    Forward { from: bool },
    /// `notify_key` or `zones.notify_key`: the key signs the NOTIFY of the zones.
    Notify,
    /// `primary_key`: the key of the primaries of a secondary, which signs its NOTIFY in, its
    /// checks and its transfers.
    Primaries,
}

impl KeyUse {
    /// What the setting does with the key, in `snapshot`, which says whether a rule of
    /// `[[update.forward]]` has `from`.
    pub fn role(&self, snapshot: &settings::Snapshot) -> KeyRole {
        if let Some(at) = self.forward_rule() {
            return KeyRole::Forward {
                from: self.forward_from(at, snapshot),
            };
        }
        // A setting of a table of a secondary catalog zone ends as the setting of a zone does.
        match self.setting.rsplit('.').next() {
            Some(ZONE_NOTIFY) => KeyRole::Notify,
            Some(ZONE_PRIMARIES) => KeyRole::Primaries,
            _ => KeyRole::Rule,
        }
    }

    /// Whether the setting is of `[member]` or of a `[[group]]` of a secondary catalog zone, which
    /// a member takes where it names none of its own.
    pub fn profile(&self) -> bool {
        self.zone.is_some()
            && (self.setting.starts_with("member.") || self.setting.starts_with("group["))
    }

    /// Whether the rule `at` of `[[update.forward]]` of the zone of the setting has `from` in
    /// `snapshot`.
    fn forward_from(&self, at: usize, snapshot: &settings::Snapshot) -> bool {
        let Some(id) = self.zone.as_ref() else {
            return false;
        };
        snapshot
            .zones
            .iter()
            .filter(|zone| zone.origin() == Origin::Operator)
            .find(|zone| zone.id() == id)
            .and_then(|zone| zone.overrides().update_forward())
            .and_then(|rules| rules.rules().get(at))
            .is_some_and(|rule| !rule.networks().is_empty())
    }

    /// The index of the rule of `[[update.forward]]` that the setting names, such as 0 for
    /// `update.forward[0].key`.
    fn forward_rule(&self) -> Option<usize> {
        let rest = self
            .setting
            .strip_prefix(FORWARD_RULES)?
            .strip_prefix('[')?;
        let (at, rest) = rest.split_once(']')?;
        (rest == ".key").then_some(())?;
        at.parse().ok()
    }
}

/// Every place of one revision that names a key, by the lower case wire octets of the key name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyUses {
    by_key: BTreeMap<Box<[u8]>, Vec<KeyUse>>,
}

/// The setting of the rules of `server.toml`, and of a `zone.toml`.
const SERVER_RULES: &str = "zones.transfer.allow";
const ZONE_RULES: &str = "transfer.allow";
/// The setting of the rules of updates of a `zone.toml`.
const UPDATE_RULES: &str = "update.allow";
/// The setting of the rules of the forwarding of updates of the `zone.toml` of a secondary.
const FORWARD_RULES: &str = settings::zones::update_forward::SETTING;
/// The setting of the key of the NOTIFY of `server.toml`, and of a `zone.toml`.
const SERVER_NOTIFY: &str = "zones.notify_key";
const ZONE_NOTIFY: &str = "notify_key";
/// The setting of the key of the primaries of a secondary, in its `zone.toml`.
const ZONE_PRIMARIES: &str = "primary_key";

impl KeyUses {
    /// The places of `snapshot`: `server.toml` first, then the zones of an operator in the order of
    /// their ids, a zone turned off too. Inside a file come the rules of transfers in their order,
    /// then the rules of updates in theirs, then those of `[[update.forward]]`, then the key of the
    /// NOTIFY, then the key of the primaries.
    pub fn of(snapshot: &settings::Snapshot) -> Self {
        let mut uses = Self::default();
        let defaults = snapshot.server.zone_defaults();
        uses.add(None, SERVER_RULES, defaults.transfer());
        uses.add_notify(None, SERVER_NOTIFY, defaults.notify_key());
        let mut zones: Vec<&zone::Zone> = snapshot
            .zones
            .iter()
            .filter(|zone| zone.origin() == Origin::Operator)
            .collect();
        zones.sort_by(|left, right| left.id().as_str().cmp(right.id().as_str()));
        for zone in zones {
            // A member names the rules and the keys of its own file, and its catalog names those
            // of its tables.
            if let Some(rules) = zone.overrides().transfer_written() {
                uses.add(Some(zone.id()), ZONE_RULES, rules);
            }
            if let Some(policy) = zone.policy() {
                let keys = policy.rules().iter().map(zone::UpdateRule::keys);
                uses.add_keys(Some(zone.id()), UPDATE_RULES, keys);
            }
            if let Some(rules) = zone.overrides().update_forward() {
                let keys = rules.rules().iter().map(TransferRule::keys);
                uses.add_keys(Some(zone.id()), FORWARD_RULES, keys);
            }
            let notify = zone.overrides().notify_key_written();
            uses.add_notify(Some(zone.id()), ZONE_NOTIFY, notify);
            let primaries = zone.overrides().primary_key_written();
            uses.add_notify(Some(zone.id()), ZONE_PRIMARIES, primaries);
            if let Some(catalog) = snapshot.secondary_catalogs.get(zone.id()) {
                for place in settings::zones::profile_keys(catalog) {
                    let key = place.key();
                    uses.add_place(Some(zone.id()), place.into_setting(), key);
                }
            }
        }
        uses
    }

    /// The places of the active generation `revision` of a stopped server, read from its
    /// `server.toml` and each `zones/<id>/zone.toml` that its record names, in the order of
    /// [`KeyUses::of`]. Each file is held to its record, and its rules go through the reader of the
    /// file. A file that does not read is an error, so a caller never takes it for no use.
    pub fn of_generation(
        manager: &ConfigManager,
        revision: tadoru_core::Revision,
    ) -> Result<Self, CommandError> {
        let mut uses = Self::default();
        let server = Path::new(settings::server::FILE);
        if let Some(bytes) = manager.file_of(revision, server)? {
            let table = table_of(server, &bytes)?;
            let zones = table.get("zones").and_then(toml::Value::as_table);
            let transfer = zones.and_then(|zones| zones.get("transfer"));
            if let Some(rules) = rules_in(server, SERVER_RULES, transfer)? {
                uses.add(None, SERVER_RULES, &rules);
            }
            let key = notify_key_in(
                server,
                SERVER_NOTIFY,
                zones.and_then(|zones| zones.get("notify_key")),
            )?;
            uses.add_notify(None, SERVER_NOTIFY, key.as_ref());
        }
        let mut metas: Vec<(ZoneId, PathBuf)> = manager
            .recorded_digests(revision)?
            .into_keys()
            .filter_map(|path| zone_of(&path).map(|id| (id, path)))
            .collect();
        metas.sort_by(|left, right| left.0.as_str().cmp(right.0.as_str()));
        for (id, path) in metas {
            let Some(bytes) = manager.file_of(revision, &path)? else {
                continue;
            };
            let table = table_of(&path, &bytes)?;
            if let Some(rules) = rules_in(&path, ZONE_RULES, table.get("transfer"))? {
                uses.add(Some(&id), ZONE_RULES, &rules);
            }
            let keys = update_keys_in(&path, table.get("update"))?;
            uses.add_keys(Some(&id), UPDATE_RULES, keys.iter().map(Vec::as_slice));
            if let Some(rules) = forward_rules_in(&path, table.get("update"))? {
                let keys = rules.rules().iter().map(TransferRule::keys);
                uses.add_keys(Some(&id), FORWARD_RULES, keys);
            }
            let key = notify_key_in(&path, ZONE_NOTIFY, table.get("notify_key"))?;
            uses.add_notify(Some(&id), ZONE_NOTIFY, key.as_ref());
            let key = notify_key_in(&path, ZONE_PRIMARIES, table.get(ZONE_PRIMARIES))?;
            uses.add_notify(Some(&id), ZONE_PRIMARIES, key.as_ref());
            for (place, settings) in profiles_in(&path, &table)? {
                uses.add_profile(&id, &path, &place, &settings)?;
            }
        }
        Ok(uses)
    }

    /// The places of `settings`, the table `place` (`member` or `group[i]`) of the `zone.toml` at
    /// `path` of the zone `id`, through the readers of the file, in the order of
    /// [`settings::zones::profile_keys`]: its rules, then `notify_key`, then `primary_key`.
    fn add_profile(
        &mut self,
        id: &ZoneId,
        path: &Path,
        place: &str,
        settings: &raw::MemberSettings,
    ) -> Result<(), ConfigError> {
        let rules = format!("{place}.{ZONE_RULES}");
        if let Some(read) = settings::transfer::rules_of(path, &rules, settings.transfer.as_ref())?
        {
            self.add(Some(id), &rules, &read);
        }
        for (key, text) in [
            (ZONE_NOTIFY, settings.notify_key.as_deref()),
            (ZONE_PRIMARIES, settings.primary_key.as_deref()),
        ] {
            let setting = format!("{place}.{key}");
            if let Some(text) = text {
                let name = settings::notify::key_of_text(path, &setting, text)?;
                self.add_place(Some(id), setting, &name);
            }
        }
        Ok(())
    }

    /// The place `setting` of the file of `zone`, which names `key`.
    fn add_place(&mut self, zone: Option<&ZoneId>, setting: String, key: &Name<'static>) {
        self.by_key.entry(folded(key)).or_default().push(KeyUse {
            zone: zone.cloned(),
            setting,
        });
    }

    /// The places that name `name`, in any case. Empty where no rule names it.
    pub fn of_key(&self, name: &Name<'_>) -> &[KeyUse] {
        self.by_key
            .get(folded(name).as_ref())
            .map_or(&[], Vec::as_slice)
    }

    /// Each place of `rules`, the rules of `setting` in the file of `zone`.
    fn add(&mut self, zone: Option<&ZoneId>, setting: &str, rules: &TransferRules) {
        self.add_keys(zone, setting, rules.rules().iter().map(TransferRule::keys));
    }

    /// The place of the key `key` of one setting, `setting` of the file of `zone`: the key of a
    /// NOTIFY or of the primaries.
    fn add_notify(&mut self, zone: Option<&ZoneId>, setting: &str, key: Option<&Name<'static>>) {
        if let Some(key) = key {
            self.by_key.entry(folded(key)).or_default().push(KeyUse {
                zone: zone.cloned(),
                setting: String::from(setting),
            });
        }
    }

    /// Each place of the keys of each rule of `setting` in the file of `zone`, in order.
    fn add_keys<'k>(
        &mut self,
        zone: Option<&ZoneId>,
        setting: &str,
        rules: impl Iterator<Item = &'k [Name<'static>]>,
    ) {
        for (at, keys) in rules.enumerate() {
            for key in keys {
                self.by_key.entry(folded(key)).or_default().push(KeyUse {
                    zone: zone.cloned(),
                    setting: format!("{setting}[{at}].key"),
                });
            }
        }
    }
}

/// The tables `[member]` and each `[[group]]` of the `zone.toml` `table` at `path`, each read as
/// `raw::MemberSettings` and named by its place, in the order of the file. Only the tables are
/// read.
fn profiles_in(
    path: &Path,
    table: &toml::Table,
) -> Result<Vec<(String, raw::MemberSettings)>, ConfigError> {
    // A table with a setting of transfers over TLS gets fixed words, which repeat no value.
    let read = |place: &str, value: &toml::Value| -> Result<raw::MemberSettings, ConfigError> {
        value.clone().try_into().map_err(|error: toml::de::Error| {
            let problem = match settings::xot_input::in_toml(value) {
                true => String::from(settings::xot_input::WORDS),
                false => error.to_string(),
            };
            ConfigError::invalid(path, place, problem)
        })
    };
    let mut out = Vec::new();
    if let Some(member) = table.get("member") {
        out.push((String::from("member"), read("member", member)?));
    }
    if let Some(groups) = table.get("group") {
        let groups = groups
            .as_array()
            .ok_or_else(|| ConfigError::invalid(path, "group", "is not a list of tables"))?;
        for (at, group) in groups.iter().enumerate() {
            let place = format!("group[{at}]");
            out.push((place.clone(), read(&place, group)?));
        }
    }
    Ok(out)
}

/// The wire octets of `name` in lower case, the key of the map.
fn folded(name: &Name<'_>) -> Box<[u8]> {
    let lower = LowercaseName::of(name);
    lower
        .suffixes()
        .next()
        .map(|whole| Box::from(whole.bytes()))
        .unwrap_or_default()
}

/// The id of the zone of `path` where it is `zones/<id>/zone.toml`.
fn zone_of(path: &Path) -> Option<ZoneId> {
    let mut parts = path.components();
    let (Some(dir), Some(id), Some(meta), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let named = |part: std::path::Component<'_>, text: &str| part.as_os_str() == text;
    if !named(dir, crate::ZONES_DIR) || !named(meta, settings::zones::META) {
        return None;
    }
    ZoneId::new(id.as_os_str().to_str()?).ok()
}

/// The TOML table of the file at `path`.
fn table_of(path: &Path, bytes: &[u8]) -> Result<toml::Table, ConfigError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| ConfigError::invalid(path, "content", "is not UTF-8"))?;
    toml::from_str(text).map_err(|error| ConfigError::invalid(path, "content", error.to_string()))
}

/// The key `value` of one setting of the file at `path`, `setting`, the key of a NOTIFY or of the
/// primaries, read by the reader of the file, or `None` where the file writes none.
fn notify_key_in(
    path: &Path,
    setting: &str,
    value: Option<&toml::Value>,
) -> Result<Option<Name<'static>>, ConfigError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let text = value.as_str().ok_or_else(|| {
        ConfigError::invalid(
            path,
            setting,
            "is not a string. Write the name of a TSIG key",
        )
    })?;
    settings::notify::key_of_text(path, setting, text).map(Some)
}

/// The checked rules of the `[transfer]` table `transfer` of the file at `path`, whose rules are
/// named `setting`, or `None` where the file writes no table. Only the table is read, so a key of
/// the file that another part checks never stops the read of the rules.
fn rules_in(
    path: &Path,
    setting: &str,
    transfer: Option<&toml::Value>,
) -> Result<Option<TransferRules>, ConfigError> {
    let Some(transfer) = transfer else {
        return Ok(None);
    };
    // The table is a setting of transfers over TLS, so its refusal repeats no value.
    let table: raw::ZoneTransfer = transfer
        .clone()
        .try_into()
        .map_err(|_| ConfigError::invalid(path, setting, settings::xot_input::WORDS))?;
    settings::transfer::rules_of(path, setting, Some(&table))
}

/// The keys of each rule of the `[update]` table `update` of the `zone.toml` at `path`, in order,
/// empty for a rule without `key`. Each `key` goes through the reader of the keys of the policy,
/// and the count of the rules with `key` meets its cap, so a file that the check of a revision
/// refuses for its keys is an error here too. Only the table is read.
fn update_keys_in(
    path: &Path,
    update: Option<&toml::Value>,
) -> Result<Vec<Vec<Name<'static>>>, ConfigError> {
    let Some(update) = update else {
        return Ok(Vec::new());
    };
    let table: raw::ZoneUpdate = update
        .clone()
        .try_into()
        .map_err(|error: toml::de::Error| {
            ConfigError::invalid(path, UPDATE_RULES, error.to_string())
        })?;
    let mut keyed = 0;
    let mut out = Vec::new();
    for (at, rule) in table.allow.iter().flatten().enumerate() {
        let keys = match rule.key.as_deref() {
            None => Vec::new(),
            Some(names) => {
                let place = format!("{UPDATE_RULES}[{at}].key");
                settings::transfer::keys_of_rule(path, &place, names)?
            }
        };
        keyed += usize::from(!keys.is_empty());
        if keyed > zone::UpdatePolicy::MAX_KEYED_RULES {
            let place = format!("{UPDATE_RULES}[{at}]");
            return Err(ConfigError::invalid(
                path,
                &place,
                "is past the cap of rules with `key`",
            ));
        }
        out.push(keys);
    }
    Ok(out)
}

/// The checked rules of `[[update.forward]]` of the `[update]` table `update` of the `zone.toml` at
/// `path`, by the reader of the file, or `None` where it writes no `forward`. Only the table is
/// read.
fn forward_rules_in(
    path: &Path,
    update: Option<&toml::Value>,
) -> Result<Option<zone::UpdateForward>, ConfigError> {
    let Some(update) = update else {
        return Ok(None);
    };
    let table: raw::ZoneUpdate = update
        .clone()
        .try_into()
        .map_err(|error: toml::de::Error| {
            ConfigError::invalid(path, FORWARD_RULES, error.to_string())
        })?;
    settings::zones::update_forward::rules_of(path, Some(&table))
}

/// The readers of the tables of a `zone.toml` for the tests of a table that does not read.
#[cfg(test)]
pub(crate) mod testing {
    use std::path::Path;

    use dns_proto::Name;
    use settings::error::ConfigError;
    use zone::TransferRules;

    use super::{ZONE_RULES, forward_rules_in, profiles_in, rules_in, update_keys_in};

    /// [`super::forward_rules_in`] of a `zone.toml`, for a test of a table that does not read.
    pub(crate) fn forward_rules_for_tests(
        update: Option<&toml::Value>,
    ) -> Result<Option<zone::UpdateForward>, ConfigError> {
        forward_rules_in(Path::new("zones/home/zone.toml"), update)
    }

    /// [`super::update_keys_in`] of a `zone.toml`, for a test of a table that does not read.
    pub(crate) fn update_keys_for_tests(
        update: Option<&toml::Value>,
    ) -> Result<Vec<Vec<Name<'static>>>, ConfigError> {
        update_keys_in(Path::new("zones/home/zone.toml"), update)
    }

    /// [`super::rules_in`] of a `zone.toml`, for a test of a file whose rules do not read.
    pub(crate) fn rules_for_tests(
        transfer: Option<&toml::Value>,
    ) -> Result<Option<TransferRules>, ConfigError> {
        rules_in(Path::new("zones/home/zone.toml"), ZONE_RULES, transfer)
    }

    /// The places of [`super::profiles_in`] of a `zone.toml`, for a test of a table that does not
    /// read.
    pub(crate) fn profiles_for_tests(table: &toml::Table) -> Result<Vec<String>, ConfigError> {
        profiles_in(Path::new("zones/home/zone.toml"), table)
            .map(|profiles| profiles.into_iter().map(|(place, _)| place).collect())
    }
}
