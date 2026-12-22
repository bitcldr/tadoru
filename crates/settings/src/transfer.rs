//! `[[transfer.allow]]`: who can transfer a zone, read and checked.
//!
//! The rules stand in `[zones]` of `server.toml` as `[[zones.transfer.allow]]`, and in `zone.toml`
//! of a primary as `[[transfer.allow]]`, which replace the rules of `[zones]` whole. One reader
//! checks both, so the two files refuse the same rule with the same words.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use dns_proto::transfer::{Pack, TRANSFER_MESSAGE};
use dns_proto::{Class, Edns, Header, IpNet, Name, Question, RecordType};
use zone::{Origin, TransferRule, TransferRules, Zone, ZoneId, Zones};

use crate::error::ConfigError;
use crate::raw;
use crate::rules::{Limit, Rule};
use crate::zone_defaults::ZoneDefaults;

mod catalog;
mod channel;

pub use catalog::{CatalogWarning, catalog_warnings, unsigned_catalog_warnings};
pub(crate) use channel::pins_of;
pub use channel::{ChannelWarning, channel_warnings};

// The count of a rule is checked here before `client_ranges` reads the entries, so the bound that a
// client list of the file carries must not be below the bound of a rule.
const _: () = assert!(TransferRule::MAX_NETWORKS <= crate::node::MAX_ALLOW_RECURSION);

// The rules of updates read their keys with [`keys_of_rule`], whose words name the bound of a rule
// of transfers.
const _: () = assert!(zone::UpdateRule::MAX_KEYS == TransferRule::MAX_KEYS);

impl raw::ZoneTransfer {
    /// The rule of each key of a `[transfer]` table.
    pub const RULES: &'static [Rule] = &[Rule::of(
        "allow",
        &[Limit::Tables(TransferRules::MAX_RULES)],
    )];
}

impl raw::TransferAllow {
    /// The rule of each key of one `[[transfer.allow]]`. None is required alone: a rule names
    /// `from`, `key`, `client_certificate`, or more than one, which [`rules_of`] checks.
    pub const RULES: &'static [Rule] = &[
        Rule::of(
            "from",
            &[
                Limit::LeastItems(1),
                Limit::MostItems(TransferRule::MAX_NETWORKS),
            ],
        ),
        Rule::of(
            "key",
            &[
                Limit::LeastItems(1),
                Limit::MostItems(TransferRule::MAX_KEYS),
            ],
        ),
        // Left out at `false` even where the file wrote it, as `private` of a `[[source]]`, so a
        // file that a route writes back keeps no key that an older build refuses.
        Rule::of("encrypted", &[])
            .with_default("false")
            .left_out_at_default(),
        Rule::of(
            "client_certificate",
            &[
                Limit::LeastItems(1),
                Limit::MostItems(TransferRule::MAX_CLIENT_KEYS),
            ],
        ),
    ];
}

/// The rules of one `[transfer]` table of `file`, checked, or `None` where the file writes no
/// table. `setting` is the dotted name of the rules: `zones.transfer.allow` in `server.toml`, and
/// `transfer.allow` in `zone.toml`. A refusal of one rule names it by its place, such as
/// `transfer.allow[1].from`.
///
/// A table that writes no `allow` holds no rule, as `allow = []` does. In `zone.toml` that closes
/// the zone, rather than letting the rules of `[zones]` decide: a table that is there says that the
/// zone names its own rules.
pub fn rules_of(
    file: &Path,
    setting: &str,
    table: Option<&raw::ZoneTransfer>,
) -> Result<Option<TransferRules>, ConfigError> {
    let Some(table) = table else {
        return Ok(None);
    };
    let written = table.allow.as_deref().unwrap_or_default();
    // Before any rule is read, so a long list costs one comparison.
    if written.len() > TransferRules::MAX_RULES {
        return Err(ConfigError::invalid(
            file,
            setting,
            format!(
                "holds {} rules, and a file holds {} at most",
                written.len(),
                TransferRules::MAX_RULES
            ),
        ));
    }
    let mut rules = Vec::with_capacity(written.len());
    for (at, rule) in written.iter().enumerate() {
        if rule.from.is_none() && rule.key.is_none() && rule.client_certificate.is_none() {
            // `encrypted` alone would allow every client of an encrypted channel.
            let words = match rule.encrypted {
                Some(true) => ENCRYPTED_ALONE,
                _ => NO_CONDITION,
            };
            return Err(ConfigError::invalid(
                file,
                &format!("{setting}[{at}]"),
                words,
            ));
        }
        let networks = match rule.from.as_deref() {
            None => Vec::new(),
            Some(entries) => networks_of_rule(file, &format!("{setting}[{at}].from"), entries)?,
        };
        let keys = match rule.key.as_deref() {
            None => Vec::new(),
            Some(names) => keys_in(file, &format!("{setting}[{at}].key"), names, Shown::Fixed)?,
        };
        let pins = match rule.client_certificate.as_deref() {
            None => Vec::new(),
            Some(texts) => pins_of(
                file,
                &format!("{setting}[{at}].client_certificate"),
                "client_certificate",
                texts,
            )?,
        };
        // The checks above leave `TransferRule::with_client_keys` nothing to refuse. Its guard
        // stays, so a rule of no condition, which would allow every client, cannot be built
        // anywhere else.
        let checked = TransferRule::with_client_keys(networks, keys, pins)
            .ok_or_else(|| ConfigError::invalid(file, &format!("{setting}[{at}]"), NOT_A_RULE))?;
        rules.push(checked.with_encrypted(rule.encrypted.unwrap_or(false)));
    }
    TransferRules::new(rules)
        .map(Some)
        .ok_or_else(|| ConfigError::invalid(file, setting, TOO_MANY_RULES))
}

/// The networks of the `from` of one rule, at `place`.
fn networks_of_rule(
    file: &Path,
    place: &str,
    entries: &[String],
) -> Result<Vec<IpNet>, ConfigError> {
    if entries.is_empty() {
        return Err(ConfigError::invalid(file, place, NO_NETWORK));
    }
    // The bound of a rule, with the words that `client_ranges` uses for its own, so the two
    // bounds cannot drift apart.
    if entries.len() > TransferRule::MAX_NETWORKS {
        return Err(ConfigError::invalid(
            file,
            place,
            format!(
                "holds {} entries, and this file carries {}",
                entries.len(),
                TransferRule::MAX_NETWORKS
            ),
        ));
    }
    // A rule of transfers is a setting of transfers over TLS, and its value can be a key pasted
    // into the wrong field. So each entry is judged here first, in words that repeat no part of
    // it, and the reader of every client list stays the one that decides.
    let mut ranges: Vec<IpNet> = Vec::with_capacity(entries.len());
    for (at, entry) in entries.iter().enumerate() {
        let here = format!("{place}[{at}]");
        let words = match IpNet::parse(entry) {
            None => "is not an address or a subnet",
            Some(range) if crate::check::not_a_mapped_range(file, &here, "", range).is_err() => {
                match dns_proto::ip_net::embeds_ipv4_address(range.address()) {
                    true => {
                        "writes an IPv4 address as an IPv6 one, so it matches no client. Write \
                         the entry in the IPv4 form"
                    }
                    false => {
                        "is ::/96 or a range inside it, which writes IPv4 addresses in IPv6 \
                         form, so it matches no IPv4 client. Write each IPv4 range in the IPv4 \
                         form"
                    }
                }
            }
            Some(range) if ranges.contains(&range) => {
                "is named twice in this rule, and one range holds a client once"
            }
            Some(range) => {
                ranges.push(range);
                continue;
            }
        };
        return Err(ConfigError::invalid(file, &here, fixed_words(words)));
    }
    crate::node::client_ranges(file, place, entries).map_err(|refused| {
        let setting = refused.setting.unwrap_or_else(|| place.to_owned());
        ConfigError::invalid(
            file,
            &setting,
            fixed_words("is not an entry that a rule holds"),
        )
    })
}

/// The refusal of a rule of no condition.
const NO_CONDITION: &str = "names no network, no key and no pin. A rule names who can transfer the \
                            zone: the networks of `from`, the TSIG keys of `key`, the pins of \
                            `client_certificate`, or more than one";
/// The refusal of a rule of `encrypted` alone, which would allow every client of an encrypted
/// channel.
const ENCRYPTED_ALONE: &str = "names `encrypted` and no network, no key and no pin, so it would \
                               allow every client over TLS or QUIC. A rule names who can transfer \
                               the zone: the networks of `from`, the TSIG keys of `key`, the pins \
                               of `client_certificate`, or more than one";
/// The refusal of an empty `from`.
const NO_NETWORK: &str = "names no network. A rule names the networks that can transfer the zone, \
                          one at least";
/// The refusal of an empty `key`.
const NO_KEY: &str = "names no key. Write the names of 1 to 8 TSIG keys, or take out `key`";
/// The refusal of a rule that the type of a rule does not build.
const NOT_A_RULE: &str = "is not a rule: a rule holds 1 to 64 networks, 1 to 8 keys, 1 to 8 pins, \
                          or more than one of them";
/// The refusal of more rules than a list holds.
const TOO_MANY_RULES: &str = "holds more than 16 rules";

/// The refusal of the root as the name of a key.
const ROOT_KEY: &str = "a key name cannot be the root";

/// The refusals of a rule of transfers whose words are fixed, so they repeat no part of a request:
/// those of a rule, of a key name, of a pin and of a rule of a table of a secondary catalog zone.
/// [`crate::xot_input::is_fixed`] knows them.
pub(crate) const RULE_WORDS: [&str; 9] = [
    NO_CONDITION,
    ENCRYPTED_ALONE,
    NO_NETWORK,
    NO_KEY,
    NOT_A_RULE,
    TOO_MANY_RULES,
    ROOT_KEY,
    channel::NOT_A_PIN,
    crate::zones::NO_CHANNEL_OF_A_MEMBER,
];

/// `words`, the refusal of one entry of a rule of transfers, one of [`ENTRY_WORDS`], with the
/// sentence that says it repeats no part of the entry ([`crate::xot_input::NO_PART`]).
fn fixed_words(words: &str) -> String {
    debug_assert!(ENTRY_WORDS.contains(&words), "{words}");
    format!("{words}. {}", crate::xot_input::NO_PART)
}

/// The refusals of one entry of a rule of transfers, each in words of its own that repeat no
/// part of the entry. [`crate::xot_input::is_fixed`] knows them.
pub(crate) const ENTRY_WORDS: [&str; 7] = [
    "is not an address or a subnet",
    "writes an IPv4 address as an IPv6 one, so it matches no client. Write the entry in the IPv4 \
     form",
    "is ::/96 or a range inside it, which writes IPv4 addresses in IPv6 form, so it matches no \
     IPv4 client. Write each IPv4 range in the IPv4 form",
    "is named twice in this rule, and one range holds a client once",
    "is not an entry that a rule holds",
    "is not a domain name. Write it as labels joined by dots",
    "is named twice in this rule, in some case",
];

/// How a refusal of one name of a list of keys reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shown {
    /// With the name, as the rules of updates show it.
    Named,
    /// In fixed words, as a rule of transfers, a setting of transfers over TLS, shows it.
    Fixed,
}

/// The names of the `key` of one rule, at `place`, each in lower case. The rules of a name are
/// those of a key of the set, so a rule never names a key that the set cannot hold. A refusal of
/// one name names its place in the list, such as `update.allow[0].key[1]`.
pub fn keys_of_rule(
    file: &Path,
    place: &str,
    names: &[String],
) -> Result<Vec<Name<'static>>, ConfigError> {
    keys_in(file, place, names, Shown::Named)
}

/// [`keys_of_rule`], whose refusal of one name reads as `shown` says.
fn keys_in(
    file: &Path,
    place: &str,
    names: &[String],
    shown: Shown,
) -> Result<Vec<Name<'static>>, ConfigError> {
    if names.is_empty() {
        return Err(ConfigError::invalid(file, place, NO_KEY));
    }
    if names.len() > TransferRule::MAX_KEYS {
        return Err(ConfigError::invalid(
            file,
            place,
            format!(
                "holds {} names, and a rule names {} keys at most",
                names.len(),
                TransferRule::MAX_KEYS
            ),
        ));
    }
    let mut keys: Vec<Name<'static>> = Vec::with_capacity(names.len());
    for (at, text) in names.iter().enumerate() {
        let here = format!("{place}[{at}]");
        let name = key_name(text).map_err(|why| {
            let words = match (shown, Name::from_text(text)) {
                (Shown::Named, _) | (Shown::Fixed, Some(_)) => why,
                (Shown::Fixed, None) => {
                    fixed_words("is not a domain name. Write it as labels joined by dots")
                }
            };
            ConfigError::invalid(file, &here, words)
        })?;
        if keys.contains(&name) {
            let words = match shown {
                Shown::Named => format!(
                    "{} is named twice in this rule, in some case",
                    shown_key(&name)
                ),
                Shown::Fixed => fixed_words("is named twice in this rule, in some case"),
            };
            return Err(ConfigError::invalid(file, &here, words));
        }
        keys.push(name);
    }
    Ok(keys)
}

/// The name of a TSIG key, read by the rules of a key of the set, in lower case.
pub(crate) fn key_name(text: &str) -> Result<Name<'static>, String> {
    let name = Name::from_text(text).ok_or_else(|| {
        format!("{text:?} is not a domain name. Write it as labels joined by dots")
    })?;
    if name.is_root() {
        return Err(String::from(ROOT_KEY));
    }
    if name.wire_len() > tadoru_core::TsigKey::NAME_MAX {
        return Err(format!(
            "a key name takes at most {} octets in wire format, and this one has {}",
            tadoru_core::TsigKey::NAME_MAX,
            name.wire_len()
        ));
    }
    Ok(lower_case(&name))
}

/// `name` in ASCII lower case, as the key set keeps its names.
fn lower_case(name: &Name<'_>) -> Name<'static> {
    let folded = dns_proto::LowercaseName::of(name);
    folded
        .suffixes()
        .next()
        .and_then(|whole| Name::parse(whole.bytes(), 0).ok())
        .map_or_else(
            || name.clone().into_owned(),
            |(lower, _)| lower.into_owned(),
        )
}

/// A key name as the list of the keys and the warnings show it: in presentation form, without its
/// last dot.
pub fn shown_key(name: &Name<'_>) -> String {
    let mut text = name.to_string();
    if text.len() > 1 {
        text.pop();
    }
    text
}

/// The most ranges that one warning names, before it counts the rest.
pub const RANGES_IN_A_WARNING: usize = 8;

/// The most zones below a zone that its warning names, before it counts the rest, and the most
/// ranges it names for each.
pub const ZONES_IN_A_WARNING: usize = 8;
pub const RANGES_OF_A_ZONE_IN_A_WARNING: usize = 4;

/// A family of addresses, as a warning names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    /// The family of `net`.
    fn of(net: &IpNet) -> Self {
        Self::of_address(net.address())
    }

    /// The family of `address`.
    pub(crate) fn of_address(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }

    /// The shortest prefix that does not warn: a network wider than a `/8` of IPv4 or a `/16` of
    /// IPv6 reaches most of its family.
    pub const fn floor(self) -> u8 {
        match self {
            Self::V4 => 8,
            Self::V6 => 16,
        }
    }
}

impl std::fmt::Display for Family {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        })
    }
}

/// The first items of a list, and how many more it holds, as a warning names them: `a`, `a and
/// b`, `a, b and c`, and past the cap `a, b, ... and 3 more`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed<T> {
    pub shown: Vec<T>,
    pub more: usize,
}

impl<T> Listed<T> {
    /// The first `cap` of `items`, and the count of the rest.
    pub(crate) fn of(items: Vec<T>, cap: usize) -> Self {
        let mut shown = items;
        let more = shown.len().saturating_sub(cap);
        shown.truncate(cap);
        Self { shown, more }
    }

    /// How many items the list holds.
    pub fn len(&self) -> usize {
        self.shown.len() + self.more
    }

    pub fn is_empty(&self) -> bool {
        self.shown.is_empty()
    }

    /// `it` for one item, `each` for more.
    fn each(&self) -> &'static str {
        match self.len() {
            1 => "it",
            _ => "each",
        }
    }

    /// `it` for one item, `them` for more.
    pub(crate) fn them(&self) -> &'static str {
        match self.len() {
            1 => "it",
            _ => "them",
        }
    }
}

impl<T: std::fmt::Display> std::fmt::Display for Listed<T> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.shown.len();
        for (at, item) in self.shown.iter().enumerate() {
            let before = match (at, self.more) {
                (0, _) => "",
                (at, 0) if at + 1 == count => " and ",
                _ => ", ",
            };
            write!(out, "{before}{item}")?;
        }
        if self.more > 0 {
            write!(out, " and {} more", self.more)?;
        }
        Ok(())
    }
}

/// A zone below another, and the ranges of the rules of the other that it refuses in part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusing {
    pub id: ZoneId,
    pub networks: Listed<IpNet>,
}

impl std::fmt::Display for Refusing {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{} ({})", self.id, self.networks)
    }
}

/// Something about the transfer of a zone that a revision passes and an operator wants to know.
/// Nothing here refuses a revision.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransferWarning {
    /// The networks of the rules of the zone, together, hold every address of a family.
    #[error("zone {id} can be transferred by every address of {family}")]
    WholeFamily { id: ZoneId, family: Family },
    /// A network of a rule holds more than a `/8` of IPv4 or a `/16` of IPv6, and the rules do
    /// not hold the whole family.
    #[error(
        "zone {id} can be transferred by {network}, a network wider than a /{} of {family}",
        family.floor()
    )]
    WideNetwork {
        id: ZoneId,
        network: IpNet,
        family: Family,
    },
    /// Networks of the rules that the `query_from` of the zone does not hold whole. A client
    /// there is refused the transfer at run time.
    #[error(
        "zone {id} transfers to {networks}, and query_from refuses part of {}",
        networks.each()
    )]
    PastQueryFrom { id: ZoneId, networks: Listed<IpNet> },
    /// Zones of this server below the zone whose `query_from` does not hold networks of its
    /// rules whole. A client there is refused the transfer of the whole zone.
    #[error(
        "zone {id} transfers to ranges that zones below it refuse in part, so the transfer is \
         refused there: {below}"
    )]
    PastDescendants { id: ZoneId, below: Listed<Refusing> },
    /// The zone holds an ANAME, and a transfer of it is refused.
    #[error("zone {id} holds an ANAME, and no transfer carries it")]
    Aname { id: ZoneId },
    /// A record that no message of a transfer holds, even alone. The transfer of the zone ends
    /// with SERVFAIL at it.
    #[error(
        "zone {id} holds a {rtype} record at {owner} too large for a transfer{}",
        more_records(*more)
    )]
    Oversized {
        id: ZoneId,
        owner: Name<'static>,
        rtype: RecordType,
        more: usize,
    },
    /// A rule names a TSIG key that the key set does not hold, so the name allows nobody. `id` is
    /// the zone whose `zone.toml` names it, and `None` for `[[zones.transfer.allow]]` of
    /// `server.toml`.
    #[error("{}", unheld(id.as_ref(), key))]
    UnheldKey {
        id: Option<ZoneId>,
        key: Name<'static>,
    },
    /// A rule of transfers names, at `place`, a TSIG key that the key set does not hold, so the
    /// rule allows nobody by it. `place` is the key in its file, such as
    /// `transfer.allow[0].key[1]`, or `zones.transfer.allow[0].key[1]` where `id` is `None`. The
    /// name stays out of the words: a rule of transfers is a setting of transfers over TLS, and a
    /// key pasted into its `key` can read as a name. The rules of updates warn with
    /// [`TransferWarning::UnheldKey`].
    #[error("{}", unheld_rule(id.as_ref(), place))]
    UnheldRuleKey { id: Option<ZoneId>, place: String },
    /// The `notify_key` of a zone, or of `[zones]` where `id` is `None`, names a TSIG key that the
    /// key set does not hold, so the zones that take it send no NOTIFY.
    #[error("{}", unheld_notify(id.as_ref(), key))]
    UnheldNotifyKey {
        id: Option<ZoneId>,
        key: Name<'static>,
    },
    /// The `primary_key` of the secondary `id` names a TSIG key that the key set does not hold, so
    /// the zone takes no NOTIFY, and checks and transfers nothing.
    #[error("{}", unheld_primary(id, key))]
    UnheldPrimaryKey { id: ZoneId, key: Name<'static> },
    /// `[member]` or a `[[group]]` of the secondary catalog zone `catalog` names, at `setting`, a
    /// TSIG key that the key set does not hold, so each member that takes it fails closed:
    /// `setting` is `member.primary_key`, `group[1].notify_key` or the key of a rule of a table, such
    /// as `member.transfer.allow[0].key`.
    #[error("{}", unheld_member_shown(catalog, setting, key))]
    UnheldMemberKey {
        catalog: ZoneId,
        setting: String,
        key: Name<'static>,
    },
}

/// The words of a key that the set does not hold, named by the rules of `id`, or of `[zones]`.
pub fn unheld(id: Option<&ZoneId>, key: &Name<'_>) -> String {
    let named = match id {
        Some(id) => format!("zone {id}"),
        None => String::from("[[zones.transfer.allow]]"),
    };
    format!(
        "{named} names the key {}, which this server does not hold",
        shown_key(key)
    )
}

/// The words of a key of a rule of transfers that the set does not hold, at `place` of the rules
/// of `id`, or of `[zones]`. They name the place and leave out the name.
pub fn unheld_rule(id: Option<&ZoneId>, place: &str) -> String {
    let named = match id {
        Some(id) => format!("zone {id}"),
        None => String::from("[[zones.transfer.allow]]"),
    };
    format!(
        "{named} names a TSIG key at {place} that this server does not hold, so the rule allows \
         nobody by it. {LEFT_OUT}"
    )
}

/// The last sentence of the warning of a key of a rule of transfers.
const LEFT_OUT: &str = "This warning repeats no part of the name";

/// The words of [`TransferWarning::UnheldMemberKey`]: a key of a rule of transfers of a table
/// names its place and leaves out the name, as [`unheld_rule`] does, and every other key reads as
/// [`unheld_member`] says.
fn unheld_member_shown(catalog: &ZoneId, setting: &str, key: &Name<'_>) -> String {
    match crate::xot_input::at_place(setting) {
        true => format!(
            "catalog {catalog} names a TSIG key at {setting} that this server does not hold, so \
             the rule allows nobody by it. {LEFT_OUT}"
        ),
        false => unheld_member(catalog, setting, key),
    }
}

/// The words of a `notify_key` that the set does not hold, of the zone `id`, or of `[zones]`.
pub fn unheld_notify(id: Option<&ZoneId>, key: &Name<'_>) -> String {
    let key = shown_key(key);
    match id {
        Some(id) => format!(
            "zone {id} names the key {key} for its NOTIFY, which this server does not hold, so it \
             sends no NOTIFY"
        ),
        None => format!(
            "[zones] names the key {key} for the NOTIFY of its zones, which this server does not \
             hold, so they send no NOTIFY"
        ),
    }
}

/// The words of a `primary_key` that the set does not hold, of the secondary `id`.
pub fn unheld_primary(id: &ZoneId, key: &Name<'_>) -> String {
    format!(
        "Zone {id} names TSIG key {} in primary_key. This server does not hold that key, so it \
         rejects NOTIFY and cannot check or transfer the zone.",
        shown_key(key)
    )
}

/// The words of a key that `[member]` or a `[[group]]` of the secondary catalog zone `catalog` names
/// at `setting`, and the set does not hold, with what stops for a member that takes it.
pub fn unheld_member(catalog: &ZoneId, setting: &str, key: &Name<'_>) -> String {
    let stops = match setting.rsplit('.').next() {
        Some("primary_key") => {
            "each member that takes it rejects NOTIFY and checks and transfers nothing"
        }
        Some("notify_key") => "each member that takes it sends no NOTIFY",
        _ => "the rule allows nobody by it",
    };
    format!(
        "catalog {catalog} names the key {} in {setting}, which this server does not hold, so \
         {stops}",
        shown_key(key)
    )
}

/// The warnings of each key that a rule of `defaults` or of a zone of `zones` names and `keys` does
/// not hold: those of `server.toml` first, then each zone of an operator in the order of the set,
/// a zone turned off included. Each name once for each file, in the order of its first rule: the
/// rules of transfers, then those of updates, then the rules of `[[update.forward]]` of `key`
/// alone, which forward nobody without the key. The `notify_key` of a file comes after its rules,
/// with words of its own, also where a rule of the file names the same key: the NOTIFY stops. The
/// `primary_key` of a secondary comes last, with words of its own too: the NOTIFY in, the checks
/// and the transfers stop. A member warns of the keys of its own file alone. A secondary catalog
/// zone of `catalogs` then warns of the keys of `[member]` and of each `[[group]]`, in the order of
/// its file, once for each place and key, a rule at its index ([`TransferWarning::UnheldMemberKey`]).
pub fn key_warnings(
    defaults: &ZoneDefaults,
    zones: &Zones,
    catalogs: &crate::live::SecondaryCatalogs,
    keys: &tadoru_core::TsigKeys,
) -> Vec<(PathBuf, TransferWarning)> {
    let mut out = Vec::new();
    let of = |out: &mut Vec<(PathBuf, TransferWarning)>,
              id: Option<&ZoneId>,
              named_keys: Vec<(&Name<'static>, Option<String>)>,
              notify_key: Option<&Name<'static>>,
              primary_key: Option<&Name<'static>>,
              path: PathBuf| {
        let mut named: Vec<&Name<'static>> = Vec::new();
        for (key, place) in named_keys {
            if keys.get(key).is_none() && !named.contains(&key) {
                named.push(key);
                let warning = match place {
                    // A key of a rule of transfers, by its place alone.
                    Some(place) => TransferWarning::UnheldRuleKey {
                        id: id.cloned(),
                        place,
                    },
                    None => TransferWarning::UnheldKey {
                        id: id.cloned(),
                        key: key.clone(),
                    },
                };
                out.push((path.clone(), warning));
            }
        }
        if let Some(key) = notify_key.filter(|key| keys.get(key).is_none()) {
            out.push((
                path.clone(),
                TransferWarning::UnheldNotifyKey {
                    id: id.cloned(),
                    key: key.clone(),
                },
            ));
        }
        if let (Some(id), Some(key)) = (id, primary_key.filter(|key| keys.get(key).is_none())) {
            out.push((
                path,
                TransferWarning::UnheldPrimaryKey {
                    id: id.clone(),
                    key: key.clone(),
                },
            ));
        }
    };
    // Each key of a rule of transfers with its place: the rules keep the order of the file, and
    // the keys of a rule too, each once.
    fn transfer_keys<'a>(
        rules: &'a TransferRules,
        table: &str,
    ) -> Vec<(&'a Name<'static>, Option<String>)> {
        rules
            .rules()
            .iter()
            .enumerate()
            .flat_map(|(rule, one)| {
                one.keys()
                    .iter()
                    .enumerate()
                    .map(move |(at, key)| (key, Some(format!("{table}.allow[{rule}].key[{at}]"))))
            })
            .collect()
    }
    of(
        &mut out,
        None,
        transfer_keys(defaults.transfer(), "zones.transfer"),
        defaults.notify_key(),
        None,
        PathBuf::from(crate::server::FILE),
    );
    for zone in zones
        .iter()
        .filter(|zone| zone.origin() == Origin::Operator)
    {
        // A member names the rules and the keys of its own file. Those that it takes from its
        // catalog warn at the catalog, once.
        let mut named = zone
            .overrides()
            .transfer_written()
            .map(|rules| transfer_keys(rules, "transfer"))
            .unwrap_or_default();
        if let Some(policy) = zone.policy() {
            named.extend(
                policy
                    .rules()
                    .iter()
                    .flat_map(zone::UpdateRule::keys)
                    .map(|key| (key, None)),
            );
        }
        if let Some(rules) = zone.overrides().update_forward() {
            named.extend(crate::zones::update_forward::keys_alone(rules).map(|key| (key, None)));
        }
        let notify_key = zone.overrides().notify_key_written();
        let primary_key = zone.overrides().primary_key_written();
        let path = Path::new(crate::zones::DIR)
            .join(zone.id().as_str())
            .join(crate::zones::META);
        if !named.is_empty() || notify_key.is_some() || primary_key.is_some() {
            of(
                &mut out,
                Some(zone.id()),
                named,
                notify_key,
                primary_key,
                path.clone(),
            );
        }
        let Some(catalog) = catalogs.get(zone.id()) else {
            continue;
        };
        // Once for each key of each place, each rule at its own index, as the uses name it.
        let mut seen: Vec<(String, &Name<'static>)> = Vec::new();
        for place in crate::zones::profile_keys(catalog) {
            let setting = place.setting;
            if keys.get(place.key).is_some()
                || seen
                    .iter()
                    .any(|(at, key)| *at == setting && *key == place.key)
            {
                continue;
            }
            out.push((
                path.clone(),
                TransferWarning::UnheldMemberKey {
                    catalog: zone.id().clone(),
                    setting: setting.clone(),
                    key: place.key.clone(),
                },
            ));
            seen.push((setting, place.key));
        }
    }
    out
}

/// The words after an oversized record for `more` such records beside it.
fn more_records(more: usize) -> String {
    match more {
        0 => String::new(),
        1 => String::from(", and 1 more such record"),
        more => format!(", and {more} more such records"),
    }
}

/// The most warnings about transfers and NOTIFY that the log of one revision writes one by one.
pub const LOGGED_WARNINGS: usize = 64;

/// Log the warnings about the transfers of `snapshot`, then those about its catalog zones
/// ([`catalog_warnings`]), and then those about its NOTIFY ([`crate::notify::warnings`]), at the
/// level `warn`, each with its file. At most [`LOGGED_WARNINGS`] of the three together, then one
/// line that counts the rest, so a large set cannot fill the log at each revision. No revision is in
/// force before it, so no catalog zone has changed its name. With no key set, no warning names a
/// key.
pub fn log_warnings(snapshot: &crate::Snapshot) {
    log_revision_warnings(None, snapshot, None);
}

/// [`log_warnings`] of `snapshot` after `before`, the revision in force before it, where there is
/// one. [`crate::Live::publish_after`] logs the same list once for each new revision, after the
/// revision runs, with the key set of that moment, and keeps the part with no key.
///
/// The warnings of a key that `keys` does not hold come first ([`key_warnings`]): a missing key
/// fails closed with no other sign, so the cap never drops its line for the sake of another. The
/// warnings of a key that a rule of `[[update.forward]]` names and `keys` holds come last. The
/// list is [`crate::revision_warnings::revision_warnings`], which the answers of the API read too.
pub fn log_revision_warnings(
    before: Option<&crate::Snapshot>,
    snapshot: &crate::Snapshot,
    keys: Option<&tadoru_core::TsigKeys>,
) {
    log_capped(&crate::revision_warnings::CappedWarnings::of(
        crate::revision_warnings::revision_warnings(before, snapshot, keys),
    ));
}

/// Log the warnings of `capped` that it shows, at the level `warn`, each with its file, then one
/// line that counts the rest, where some are left.
pub(crate) fn log_capped(capped: &crate::revision_warnings::CappedWarnings) {
    for warning in capped.shown() {
        tracing::warn!(
            target: "config::transfer",
            path = %warning.file.display(),
            "{}",
            warning.detail
        );
    }
    let rest = capped.rest();
    if rest > 0 {
        tracing::warn!(target: "config::transfer",
            path = crate::server::FILE,
            "{}",
            crate::revision_warnings::rest_words(rest, "logged")
        );
    }
}

/// The work that [`warnings`] did, for the test that bounds it: each list of `query_from` made
/// into intervals, and each search of a network in such a list.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Work {
    pub(crate) builds: usize,
    pub(crate) probes: usize,
}

/// The warnings about the transfers of the zones of `zones`, each with the file it is about,
/// relative to the config root: `zones/<id>/zone.toml` where the zone names its own rules, and
/// `server.toml` where `[zones]` gives them.
///
/// A zone counts where an operator wrote it, it answers, and one rule reaches it. A zone turned
/// off transfers nothing, and a zone that this build serves itself transfers nothing either.
pub fn warnings(defaults: &ZoneDefaults, zones: &Zones) -> Vec<(PathBuf, TransferWarning)> {
    warnings_with(defaults, zones, &mut Work::default())
}

/// [`warnings`], counting its work in `work`.
pub(crate) fn warnings_with(
    defaults: &ZoneDefaults,
    zones: &Zones,
    work: &mut Work,
) -> Vec<(PathBuf, TransferWarning)> {
    // Each list of `query_from` becomes intervals once: the list of `[zones]`, built where a zone
    // takes it, and the own list of each zone.
    let mut lists = Lists::new(defaults.query_from());
    let mut out = Vec::new();
    for zone in zones
        .iter()
        .filter(|zone| zone.origin() == Origin::Operator && zone.enabled())
    {
        let rules = zone.overrides().transfer().unwrap_or(defaults.transfer());
        // A zone with no rule transfers to nobody, so nothing below is about it. A rule of a key
        // alone reaches no network and still transfers, so its zone keeps its warnings.
        if rules.rules().is_empty() {
            continue;
        }
        // The networks of every rule with `from`, keyed or not, which `query_from` and the zones
        // below judge. A rule of a key alone names no network, so these leave it out.
        let networks = networks_of(rules);
        let id = zone.id();
        let path = match zone.overrides().transfer() {
            Some(_) => Path::new(crate::zones::DIR)
                .join(id.as_str())
                .join(crate::zones::META),
            None => PathBuf::from(crate::server::FILE),
        };
        // A rule with `key` reaches the holders of a key alone, whatever its `from`, and a rule
        // with a pin the holders of a client key alone, so the reach of a family counts the rules
        // with neither.
        for warning in family_warnings(id, &channel::open_networks_of(rules)) {
            out.push((path.clone(), warning));
        }
        // The networks that each list refuses in part, by the list, for the zone and the zones
        // below it. A list that two of them share is searched once.
        let mut refused: Vec<(usize, Vec<IpNet>)> = Vec::new();
        let mut refused_by = |list: usize, lists: &mut Lists<'_>, work: &mut Work| -> Vec<IpNet> {
            if let Some((_, found)) = refused.iter().find(|(seen, _)| *seen == list) {
                return found.clone();
            }
            let mut probes = 0;
            let found: Vec<IpNet> = match lists.coverage(list, work) {
                Some(coverage) => networks
                    .iter()
                    .filter(|net| {
                        probes += 1;
                        !coverage.holds(net)
                    })
                    .copied()
                    .collect(),
                // No list holds nothing, so every network is refused in part.
                None => networks.clone(),
            };
            work.probes += probes;
            refused.push((list, found.clone()));
            found
        };
        let own = lists.of(zone);
        let past = refused_by(own, &mut lists, work);
        if !past.is_empty() {
            out.push((
                path.clone(),
                TransferWarning::PastQueryFrom {
                    id: id.clone(),
                    networks: Listed::of(past, RANGES_IN_A_WARNING),
                },
            ));
        }
        let mut below = Vec::new();
        for descendant in zones.descendants(zone) {
            let list = lists.of(descendant);
            let past = refused_by(list, &mut lists, work);
            if !past.is_empty() {
                below.push(Refusing {
                    id: descendant.id().clone(),
                    networks: Listed::of(past, RANGES_OF_A_ZONE_IN_A_WARNING),
                });
            }
        }
        if !below.is_empty() {
            out.push((
                path,
                TransferWarning::PastDescendants {
                    id: id.clone(),
                    below: Listed::of(below, ZONES_IN_A_WARNING),
                },
            ));
        }
        // The records name `records.zone`, also where a file that it includes holds them: a zone
        // keeps no file of a record.
        let records = Path::new(crate::zones::DIR)
            .join(id.as_str())
            .join(crate::zones::RECORDS);
        if !zone.anames().is_empty() {
            out.push((records.clone(), TransferWarning::Aname { id: id.clone() }));
        }
        let mut oversized = oversized_in(zone);
        if let Some((owner, rtype)) = oversized.next() {
            out.push((
                records,
                TransferWarning::Oversized {
                    id: id.clone(),
                    owner,
                    rtype,
                    more: oversized.count(),
                },
            ));
        }
    }
    out
}

/// The owner and the type of each record of `zone` that no message of a transfer holds, even
/// alone, in the order of a transfer. The verdict is the one of [`Pack`]: the record alone in a
/// first message, after the question at the apex and an OPT record, which is where it is largest.
/// The message keeps the room of the longest TSIG record that this server signs, since any
/// transfer can be signed by any key. A record within the aim of a message fits whatever the apex,
/// so only a longer one is packed.
fn oversized_in(zone: &Zone) -> impl Iterator<Item = (Name<'static>, RecordType)> + '_ {
    let question = Question {
        name: zone.apex().clone(),
        qtype: RecordType::AXFR,
        qclass: Class::IN,
    };
    let edns = Edns::new(Edns::DEFAULT_PAYLOAD_SIZE);
    zone.transfer_order()
        .filter(|record| Header::LEN + record.wire_len() > TRANSFER_MESSAGE)
        // The SOA ends a transfer as it starts it, and is one record.
        .filter(|record| record.record_type() != RecordType::SOA)
        .filter(move |record| {
            let mut alone = Pack::new(
                0,
                question.clone(),
                false,
                Some(&edns),
                Edns::DEFAULT_PAYLOAD_SIZE,
                tadoru_core::TsigKey::TRAILER_MAX,
                std::iter::once(*record),
            );
            matches!(alone.next(), Some(Err(_)))
        })
        .map(|record| (record.name.clone(), record.record_type()))
}

/// The networks of every rule of `rules`, keyed or not, each once, in the order of their
/// addresses.
fn networks_of(rules: &TransferRules) -> Vec<IpNet> {
    sorted(rules.rules().iter())
}

/// The networks of the rules of `rules` without `key`, each once, in the order of their
/// addresses: the clients that need no key.
pub(crate) fn unkeyed_networks_of(rules: &TransferRules) -> Vec<IpNet> {
    sorted(rules.rules().iter().filter(|rule| rule.keys().is_empty()))
}

/// The networks of `rules`, each once, in the order of their addresses.
fn sorted<'r>(rules: impl Iterator<Item = &'r TransferRule>) -> Vec<IpNet> {
    let mut networks: Vec<IpNet> = rules
        .flat_map(|rule| rule.networks().iter().copied())
        .collect();
    networks.sort_by_key(|net| {
        let (six, first, _) = bounds(net);
        (six, first, net.prefix())
    });
    networks.dedup();
    networks
}

/// The warnings of a family that the rules reach whole or nearly: the whole family where the
/// networks together hold it, and else the first network wider than the floor of its family. One at
/// most per family. The rules are OR'd, so their reach is the union of their networks. The caller
/// gives the networks of the rules without `key` and without a pin.
fn family_warnings(id: &ZoneId, networks: &[IpNet]) -> Vec<TransferWarning> {
    let reach = Coverage::of(networks);
    let mut out = Vec::new();
    for family in [Family::V4, Family::V6] {
        if reach.holds_family(family) {
            out.push(TransferWarning::WholeFamily {
                id: id.clone(),
                family,
            });
        } else if let Some(network) = networks
            .iter()
            .find(|net| Family::of(net) == family && net.prefix() < family.floor())
        {
            out.push(TransferWarning::WideNetwork {
                id: id.clone(),
                network: *network,
                family,
            });
        }
    }
    out
}

/// The lists of `query_from` of a set, each made into a [`Coverage`] once, the first time a zone
/// asks for it. Slot 0 is the list of `[zones]`. A zone with a list of its own has a slot of its
/// own, by its id, so the count of builds is at most one more than the count of zones.
struct Lists<'z> {
    slots: Vec<Slot<'z>>,
}

/// One list of `query_from`: the zone that names it, or none for `[zones]`, the list, and its
/// coverage once built.
struct Slot<'z> {
    owner: Option<&'z ZoneId>,
    list: &'z [IpNet],
    coverage: Option<Coverage>,
}

impl<'z> Lists<'z> {
    fn new(defaults: &'z [IpNet]) -> Self {
        Self {
            slots: vec![Slot {
                owner: None,
                list: defaults,
                coverage: None,
            }],
        }
    }

    /// The slot of the list that `zone` answers under: its own, or that of `[zones]`.
    fn of(&mut self, zone: &'z Zone) -> usize {
        let Some(list) = zone.overrides().query_from() else {
            return 0;
        };
        let id = zone.id();
        match self.slots.iter().position(|slot| slot.owner == Some(id)) {
            Some(at) => at,
            None => {
                self.slots.push(Slot {
                    owner: Some(id),
                    list,
                    coverage: None,
                });
                self.slots.len() - 1
            }
        }
    }

    /// The coverage of the list in `slot`, built the first time. A slot comes from [`Lists::of`],
    /// and `None` stands for one that does not.
    fn coverage(&mut self, slot: usize, work: &mut Work) -> Option<&Coverage> {
        let slot = self.slots.get_mut(slot)?;
        let list = slot.list;
        Some(slot.coverage.get_or_insert_with(|| {
            work.builds += 1;
            Coverage::of(list)
        }))
    }
}

/// The addresses of a list of networks, as sorted intervals of numbers of each family, with the
/// ranges that overlap or touch merged. [`Coverage::holds`] answers the question of
/// [`IpNet::union_covers`] for one network, with one search and no allocation, and a property test
/// holds the two to each other.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Coverage {
    four: Vec<(u128, u128)>,
    six: Vec<(u128, u128)>,
}

impl Coverage {
    pub(crate) fn of(list: &[IpNet]) -> Self {
        let mut four = Vec::new();
        let mut six = Vec::new();
        for net in list {
            let (is_six, first, last) = bounds(net);
            match is_six {
                false => four.push((first, last)),
                true => six.push((first, last)),
            }
        }
        Self {
            four: merged(four),
            six: merged(six),
        }
    }

    /// Whether the list holds every address of `family`.
    fn holds_family(&self, family: Family) -> bool {
        let unspecified = match family {
            Family::V4 => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            Family::V6 => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        };
        // The range of prefix 0 at the address with no bit set always reads.
        IpNet::new(unspecified, 0).is_some_and(|whole| self.holds(&whole))
    }

    /// Whether the list holds every address of `net`.
    pub(crate) fn holds(&self, net: &IpNet) -> bool {
        let (six, first, last) = bounds(net);
        let spans = match six {
            false => &self.four,
            true => &self.six,
        };
        // The last interval that starts at or before `first`. Merged intervals do not overlap or
        // touch, so it is the only one that can hold `first`.
        let at = spans.partition_point(|(low, _)| *low <= first);
        at.checked_sub(1)
            .and_then(|at| spans.get(at))
            .is_some_and(|(_, high)| *high >= last)
    }
}

/// `spans` sorted, with each pair that overlaps or touches made one.
fn merged(mut spans: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    spans.sort_unstable();
    let mut out: Vec<(u128, u128)> = Vec::with_capacity(spans.len());
    for (low, high) in spans {
        match out.last_mut() {
            // `high + 1` of the last address of a family has no number, and every later span
            // starts at or below it.
            Some((_, last)) if last.checked_add(1).is_none_or(|next| low <= next) => {
                *last = (*last).max(high);
            }
            _ => out.push((low, high)),
        }
    }
    out
}

/// Whether `net` is IPv6, and its first and last address as numbers of its family.
fn bounds(net: &IpNet) -> (bool, u128, u128) {
    let (six, first, width) = match net.address() {
        IpAddr::V4(four) => (false, u128::from(u32::from(four)), 32),
        IpAddr::V6(six) => (true, u128::from(six), 128),
    };
    let host = width - u32::from(net.prefix());
    let last = match host {
        128 => u128::MAX,
        bits => first | ((1u128 << bits) - 1),
    };
    (six, first, last)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod key_tests;
