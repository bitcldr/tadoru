mod arrays;
mod selectors;

use std::collections::BTreeSet;
use std::path::Path;

use super::*;
use crate::error::ConfigError;
use crate::{Blocking, Node, Server, raw, zone_defaults};

/// A table of rules, and the file or the table where its keys sit.
#[derive(Clone, Copy, Debug)]
enum Table {
    File,
    Zones,
    Audit,
    SignIn,
    Oidc,
    Forward,
    Anchor,
    Node,
    Blocking,
    Source,
    Entry,
    Regex,
    Clients,
    Client,
    Group,
    ZoneTransfer,
    TransferAllow,
    UpdateAllow,
}

impl Table {
    const ALL: [Self; 18] = [
        Self::File,
        Self::Zones,
        Self::Audit,
        Self::SignIn,
        Self::Oidc,
        Self::Forward,
        Self::Anchor,
        Self::Node,
        Self::Blocking,
        Self::Source,
        Self::Entry,
        Self::Regex,
        Self::Clients,
        Self::Client,
        Self::Group,
        Self::ZoneTransfer,
        Self::TransferAllow,
        Self::UpdateAllow,
    ];

    fn rules(self) -> &'static [Rule] {
        match self {
            Self::File => Server::RULES,
            Self::Zones => zone_defaults::RULES,
            Self::Audit => crate::audit::RULES,
            Self::SignIn => crate::sign_in::RULES,
            Self::Oidc => crate::sign_in::OIDC_RULES,
            Self::Forward => raw::Forward::RULES,
            Self::Anchor => raw::NegativeTrustAnchor::RULES,
            Self::Node => Node::RULES,
            Self::Blocking => Blocking::RULES,
            Self::Source => raw::Source::RULES,
            Self::Entry => raw::Entry::RULES,
            Self::Regex => raw::Regex::RULES,
            Self::Clients => crate::clients::RULES,
            Self::Client => raw::Client::RULES,
            Self::Group => raw::Group::RULES,
            Self::ZoneTransfer => raw::ZoneTransfer::RULES,
            Self::TransferAllow => raw::TransferAllow::RULES,
            Self::UpdateAllow => raw::UpdateAllow::RULES,
        }
    }

    /// Whether the keys of this table sit at the top of their file, where `CONTEXT` writes.
    fn is_file(self) -> bool {
        matches!(
            self,
            Self::File | Self::Node | Self::Blocking | Self::SignIn
        )
    }

    /// Whether a refusal of the text names a setting, or the type refused it, which names
    /// none.
    fn refusal(self, text: &str) -> Result<(), Option<ConfigError>> {
        match self {
            Self::Node => {
                let raw: raw::Node = toml::from_str(text).map_err(|_| None)?;
                Node::validate(raw, Path::new("node.toml"))
                    .map(drop)
                    .map_err(Some)
            }
            Self::Blocking | Self::Source | Self::Entry | Self::Regex => blocking(text).map(drop),
            Self::Clients | Self::Client | Self::Group => clients(text).map(drop),
            Self::UpdateAllow => zone_file(text).map(drop),
            Self::SignIn | Self::Oidc => {
                let raw: raw::SignIn = toml::from_str(text).map_err(|_| None)?;
                crate::sign_in::SignIn::validate(raw, Path::new("sign-in.toml"))
                    .map(drop)
                    .map_err(Some)
            }
            Self::File
            | Self::Zones
            | Self::Audit
            | Self::Forward
            | Self::Anchor
            | Self::ZoneTransfer
            | Self::TransferAllow => outcome(text).map(drop),
        }
    }

    /// The key of `setting` as the text writes it inside its table. A key of `[zones]` goes by
    /// its dotted name in the rules, and by the part after `zones.` in the table.
    fn key(self, setting: &str) -> &str {
        match self {
            Self::Zones => setting.strip_prefix("zones.").unwrap_or(setting),
            Self::Audit => setting.strip_prefix("audit.").unwrap_or(setting),
            Self::Oidc => setting.strip_prefix("oidc.").unwrap_or(setting),
            Self::File
            | Self::SignIn
            | Self::Forward
            | Self::Anchor
            | Self::Node
            | Self::Blocking
            | Self::Source
            | Self::Entry
            | Self::Regex
            | Self::Clients
            | Self::Client
            | Self::Group
            | Self::ZoneTransfer
            | Self::TransferAllow
            | Self::UpdateAllow => setting,
        }
    }

    /// The setting that a refusal of `setting` names. A refusal of a source names its key
    /// and the id in its message, and one of an entry names the array. The count of the
    /// selectors of a client is the client's, so a refusal of a long list names `client[0]`. A
    /// group names itself in a refusal of a key, apart from its name and its two lists.
    fn named(self, setting: &str) -> String {
        match (self, setting) {
            (Self::Client, "addresses" | "subnets" | "arrived_on") => "client[0]".to_string(),
            (Self::Group, "name" | "allow" | "block") => setting.to_string(),
            (Self::Group, _) => format!("group.kids.{setting}"),
            _ => self.named_in_place(setting),
        }
    }

    /// The setting that a refusal names, by the place of the table alone.
    fn named_in_place(self, setting: &str) -> String {
        match self {
            Self::File
            | Self::Zones
            | Self::Audit
            | Self::SignIn
            | Self::Oidc
            | Self::Node
            | Self::Blocking
            | Self::Clients
            | Self::Group => setting.to_string(),
            Self::Source => format!("source[0].{setting}"),
            Self::Client => format!("client[0].{setting}"),
            Self::Entry => "block".to_string(),
            Self::Forward => format!("forward[0].{setting}"),
            Self::Anchor => format!("negative_trust_anchor[0].{setting}"),
            Self::Regex => format!("regex[0].{setting}"),
            Self::ZoneTransfer => format!("zones.transfer.{setting}"),
            Self::TransferAllow => format!("zones.transfer.allow[0].{setting}"),
            Self::UpdateAllow => format!("update.allow[0].{setting}"),
        }
    }

    /// A file with `lines` in the table, after the keys that an entry needs.
    fn file(self, lines: &str) -> String {
        self.file_with(None, lines)
    }

    /// The same, with `to` as the list of destinations of a forward, in place of one address.
    /// An entry names `to` once.
    fn file_with(self, to: Option<&str>, lines: &str) -> String {
        match self {
            Self::File | Self::Node | Self::Blocking | Self::Clients | Self::SignIn => {
                lines.to_string()
            }
            Self::Zones => format!("[zones]\n{lines}"),
            Self::Audit => format!("[audit]\n{lines}"),
            Self::Oidc => format!("[oidc]\n{lines}"),
            Self::Forward => {
                let to = to.unwrap_or("[\"192.0.2.1\"]");
                format!("[[forward]]\nsuffix = \"home.lan\"\nto = {to}\n{lines}")
            }
            Self::Anchor => format!(
                "[[negative_trust_anchor]]\nsuffix = \"broken.example\"\n\
                 until = 2026-10-01T18:00:00Z\n{lines}"
            ),
            Self::Source => entry_of(
                "source",
                &[
                    (&["id"], "id = \"ads\""),
                    (&["url", "path"], "url = \"https://lists.example/ads.txt\""),
                ],
                lines,
            ),
            Self::Entry => entry_of("block", &[(&["name"], "name = \"ads.example\"")], lines),
            Self::Regex => entry_of("regex", &[(&["pattern"], "pattern = \"ads\"")], lines),
            Self::Client => entry_of(
                "client",
                &[
                    (&["name"], "name = \"tv\""),
                    (
                        &["addresses", "subnets", "arrived_on"],
                        "addresses = [\"192.0.2.200\"]",
                    ),
                ],
                lines,
            ),
            Self::ZoneTransfer => format!("[zones.transfer]\n{lines}"),
            Self::TransferAllow => entry_of(
                "zones.transfer.allow",
                &[(&["from"], "from = [\"192.0.2.53\"]")],
                lines,
            ),
            Self::UpdateAllow => format!(
                "name = \"home.arpa\"\n{}",
                entry_of(
                    "update.allow",
                    &[
                        (&["from", "key"], "from = [\"192.0.2.1\"]"),
                        (&["names"], "names = [\"home.arpa\"]"),
                        (&["types"], "types = [\"*\"]"),
                    ],
                    lines,
                )
            ),
            Self::Group => entry_of(
                "group",
                &[
                    (&["name"], "name = \"kids\""),
                    (&["sources"], "sources = \"all\""),
                ],
                lines,
            ),
        }
    }
}

/// One `[[header]]` with `lines`, after each key that an entry needs where `lines` writes
/// none of the keys that stand for it: `url` or `path` of a source.
fn entry_of(header: &str, needs: &[(&[&str], &str)], lines: &str) -> String {
    let writes = |key: &str| {
        lines
            .lines()
            .any(|line| line.starts_with(&format!("{key} =")))
    };
    let mut text = format!("[[{header}]]\n");
    for (keys, line) in needs {
        if !keys.iter().any(|key| writes(key)) {
            text.push_str(line);
            text.push('\n');
        }
    }
    text.push_str(lines);
    text
}

/// What a text of `blocking.toml` comes to.
fn blocking(text: &str) -> Result<Blocking, Option<ConfigError>> {
    let raw: raw::Blocking = toml::from_str(text).map_err(|_| None)?;
    Blocking::validate(raw, Path::new("blocking.toml")).map_err(Some)
}

/// What a text of `zone.toml` comes to, by the checks of `check_file`: its update policy.
fn zone_file(text: &str) -> Result<Option<zone::UpdatePolicy>, Option<ConfigError>> {
    let raw: raw::Zone = toml::from_str(text).map_err(|_| None)?;
    let path = Path::new("zone.toml");
    let meta = crate::zones::validate_meta(&raw, path).map_err(Some)?;
    let policy = crate::zones::policy_of(&raw, path, meta.apex()).map_err(Some)?;
    crate::zones::overrides_of(&raw, &meta, path).map_err(Some)?;
    Ok(policy)
}

/// What a text of `clients.toml` comes to.
fn clients(text: &str) -> Result<crate::clients::Checked, Option<ConfigError>> {
    let raw: raw::Clients = toml::from_str(text).map_err(|_| None)?;
    crate::clients::validate(raw, Path::new("clients.toml")).map_err(Some)
}

/// What a file text comes to. A refusal of the TOML type, such as `-1` for an unsigned
/// number, or a second `to` in one entry, has no `ConfigError`.
fn outcome(text: &str) -> Result<Server, Option<ConfigError>> {
    let raw: raw::Server = toml::from_str(text).map_err(|_| None)?;
    Server::validate(raw, Path::new("server.toml")).map_err(Some)
}

/// Asserts that the text passes, and that `refused` is refused with the setting named.
fn holds(table: Table, setting: &str, text: &str, refused: &str) {
    if let Err(error) = table.refusal(text) {
        panic!("{setting}: {text:?} is refused with {error:?}, and its rule allows it");
    }
    let key = table.key(setting);
    match table.refusal(refused) {
        Ok(_) => panic!("{setting}: {refused:?} passes, and its rule refuses it"),
        // The type of the setting refuses a negative number before the check reads it.
        Err(None) if refused.contains(&format!("{key} = -")) => {}
        Err(error) => assert_eq!(
            error.and_then(|error| error.setting),
            Some(table.named(setting)),
            "{setting}: {refused:?} is refused for another setting"
        ),
    }
}

/// The end of a range that a setting beside another is written at.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum End {
    Least,
    Most,
}

/// The settings whose ends meet a rule between two settings, and the others that the text
/// writes with each, at the end of their own range that lets every end of the first pass. So the
/// test reads no default: `upstream_timeout_ms` and `forwarder_timeout_ms` are at most
/// `resolution_deadline_ms`, `minimum_ttl` and `prefetch_minimum_ttl` are at most
/// `maximum_ttl`, `zones.expire` is at least `zones.refresh` plus `zones.retry`, and each upper
/// bound of the timers of a secondary is at least its lower bound.
const BESIDE: &[(&str, &[(&str, End)])] = &[
    (
        "upstream_timeout_ms",
        &[("resolution_deadline_ms", End::Most)],
    ),
    (
        "forwarder_timeout_ms",
        &[("resolution_deadline_ms", End::Most)],
    ),
    (
        "resolution_deadline_ms",
        &[("upstream_timeout_ms", End::Least)],
    ),
    ("minimum_ttl", &[("maximum_ttl", End::Most)]),
    ("prefetch_minimum_ttl", &[("maximum_ttl", End::Most)]),
    (
        "maximum_ttl",
        &[
            ("minimum_ttl", End::Least),
            ("prefetch_minimum_ttl", End::Least),
        ],
    ),
    (
        "zones.refresh",
        &[("zones.retry", End::Least), ("zones.expire", End::Most)],
    ),
    (
        "zones.retry",
        &[("zones.refresh", End::Least), ("zones.expire", End::Most)],
    ),
    (
        "zones.expire",
        &[("zones.refresh", End::Least), ("zones.retry", End::Least)],
    ),
    ("zones.min_refresh", &[("zones.max_refresh", End::Most)]),
    ("zones.max_refresh", &[("zones.min_refresh", End::Least)]),
    ("zones.min_retry", &[("zones.max_retry", End::Most)]),
    ("zones.max_retry", &[("zones.min_retry", End::Least)]),
];

/// The ends that the rule of `zones.expire` takes from every file, with the companions above
/// at their friendliest: a `retry` of the top plus a `refresh` of 60 passes the top of
/// `expire`, and an `expire` of 0 is below a `refresh` of 60. Such an end is refused for
/// `zones.expire` by that rule, and not by a range.
const CUT: &[(&str, End)] = &[("zones.retry", End::Most), ("zones.expire", End::Least)];

/// The settings that the check reads only beside others, and the lines a text writes before
/// each. A name of a certificate is checked with an order of one, which needs the terms, a TLS
/// listener and the place of its challenge. A skip of dns-01 needs that challenge. The shortest
/// interval of a source is at most `refresh_hours`. A declared network needs `ecs_send` on.
const CONTEXT: &[(&str, &str)] = &[
    (
        "acme_names",
        "acme_terms_agreed = true\ntls_listen = [\"127.0.0.1:853\"]\n\
         acme_http_listen = [\"127.0.0.1:80\"]\n",
    ),
    ("acme_dns01_skip", "acme_challenge = \"dns-01\"\n"),
    ("refresh_hours", "min_refresh_minutes = 1\n"),
    ("ecs_network", "ecs_send = \"24/56\"\n"),
];

/// The lines of `CONTEXT` for a setting at the top of its file. An entry of an array of
/// tables has none.
fn context(table: Table, setting: &str) -> &'static str {
    CONTEXT
        .iter()
        .filter(|_| table.is_file())
        .find(|(one, _)| *one == setting)
        .map_or("", |(_, lines)| lines)
}

/// The words of a setting that the check takes only beside another key, and the lines a
/// text writes before each: `mode = "address"` needs the address, and the other words of
/// `mode` refuse one.
const WORDS: &[(&str, &str, &str)] = &[("mode", "address", "block_v4 = \"192.0.2.1\"\n")];

fn word_context(setting: &str, word: &str) -> &'static str {
    WORDS
        .iter()
        .find(|(one, said, _)| *one == setting && *said == word)
        .map_or("", |(_, _, lines)| lines)
}

fn end_of(table: Table, setting: &str, end: End) -> i64 {
    let rule = table.rules().iter().find(|rule| rule.setting == setting);
    match (rule.map(|rule| rule.limits), end) {
        (Some([Limit::Range { least, .. }]), End::Least) => *least,
        (Some([Limit::Range { most, .. }]), End::Most) => *most,
        (other, _) => panic!("{setting} has no range to write beside another: {other:?}"),
    }
}

/// The setting at `value`, with the settings beside it where `BESIDE` names them.
fn number(table: Table, setting: &str, value: i64) -> String {
    let mut lines = context(table, setting).to_string();
    for (_, others) in BESIDE.iter().filter(|(one, _)| *one == setting) {
        for &(other, end) in *others {
            let key = table.key(other);
            lines.push_str(&format!("{key} = {}\n", end_of(table, other, end)));
        }
    }
    lines.push_str(&format!("{} = {value}\n", table.key(setting)));
    table.file(&lines)
}

/// Asserts both ends of a range, or that an end in `CUT` is refused by the rule of `expire`.
fn holds_end(table: Table, setting: &str, end: End, at: i64, past: i64) {
    if CUT.contains(&(setting, end)) {
        let Err(Some(error)) = table.refusal(&number(table, setting, at)) else {
            panic!("{setting}: {at} passes, and no file reaches that end");
        };
        assert_eq!(error.setting.as_deref(), Some("zones.expire"), "{error}");
        assert!(
            error.to_string().contains("below refresh plus retry"),
            "{error}"
        );
        // One past the end is refused by the range, and not by the rule of `expire`, unless
        // the type refuses it first. So an end that moves inside what that rule refuses fails.
        if past >= 0 {
            let Err(Some(error)) = table.refusal(&number(table, setting, past)) else {
                panic!("{setting}: {past} passes");
            };
            assert_eq!(error.setting.as_deref(), Some(setting), "{error}");
            assert!(
                !error.to_string().contains("below refresh plus retry"),
                "{setting}: {past} is refused by the rule of expire, not by its range: {error}"
            );
        }
        return;
    }
    holds(
        table,
        setting,
        &number(table, setting, at),
        &number(table, setting, past),
    );
}

/// The `at`-th of a run of distinct entries that the check of `setting` takes, as TOML. A
/// setting that gains a count limit gains its sample here, or the test below names it.
fn entry(setting: &str, at: usize) -> String {
    match setting {
        "root_hints" | "forwarders" | "to" | "acme_dns01_skip" | "outbound_addresses"
        | "zones.notify" => {
            format!("\"192.0.2.{}\"", at + 1)
        }
        "listen" => format!("\"127.0.0.{}:5300\"", at + 1),
        "ecs_exclude" | "rebind_allow" | "clock_grace_names" => format!("\"n{at}.example\""),
        "acme_names" => format!("\"n{at}.example.com\""),
        "rebind_inside"
        | "zones.query_from"
        | "zones.notify_from"
        | "http_trust"
        | "allow_recursion"
        | "encrypted_allow_recursion"
        | "rate_bypass"
        | "ecs_trust"
        | "proxy_protocol_from"
        | "api_trust"
        | "bypass"
        | "outbound_proxy_bypass"
        | "subnets"
        | "from" => format!("\"10.{at}.0.0/16\""),
        "key" => format!("\"k{at}.example\""),
        "client_certificate" => format!(
            "\"{}\"",
            dns_proto::KeyPin::new([u8::try_from(at).unwrap(); 32])
        ),
        "names" => format!("\"n{at}.home.arpa\""),
        "types" => format!("\"{}\"", TYPES[at]),
        "addresses" => format!("\"192.0.2.{}\"", at + 1),
        "arrived_on" => format!("\"198.51.100.{}\"", at + 1),
        "client" => format!(
            "[[client]]\nname = \"c{at}\"\naddresses = [\"10.1.{}.{}\"]\n",
            at / 250,
            at % 250 + 1
        ),
        // `default` first, because the count of groups holds it whether a file writes it.
        "group" => {
            let name = match at {
                0 => "default".to_string(),
                _ => format!("g{at}"),
            };
            format!("[[group]]\nname = \"{name}\"\nsources = \"all\"\n")
        }
        "qtype" => format!("\"{}\"", TYPES[at]),
        // Past the fourth word, the first again, which is named twice.
        "outbound_proxy_for" => format!(
            "\"{}\"",
            tadoru_core::RequestKind::WORDS[at % tadoru_core::RequestKind::WORDS.len()]
        ),
        "groups" => format!("\"g{at}\""),
        "oidc.scopes" => match at {
            0 => "\"openid\"".to_string(),
            _ => format!("\"s{at}\""),
        },
        "source" => {
            format!("[[source]]\nid = \"s{at}\"\nurl = \"https://lists.example/{at}\"\n")
        }
        "block" | "allow" => format!("[[{setting}]]\nname = \"n{at}.example\"\n"),
        "regex" => format!("[[regex]]\npattern = \"p{at}\"\n"),
        "rebind_nat64" => format!("\"64:ff9b:1:{at:x}::/64\""),
        // One network of each family, so a third is the second of its family.
        "ecs_network" => match at % 2 {
            0 => format!("\"93.184.{}.0/24\"", 216 + at),
            _ => format!("\"2a00:1450:{at:x}::/48\""),
        },
        "forward" => format!("[[forward]]\nsuffix = \"s{at}.lan\"\nto = [\"192.0.2.1\"]\n"),
        "negative_trust_anchor" => format!(
            "[[negative_trust_anchor]]\nsuffix = \"s{at}.example\"\n\
             until = 2026-10-01T18:00:00Z\n"
        ),
        other => panic!("{other} has a count limit and no sample of an entry"),
    }
}

/// Distinct query types, one more than a `[[regex]]` takes.
const TYPES: [&str; 17] = [
    "A", "NS", "CNAME", "SOA", "PTR", "MX", "TXT", "AAAA", "SRV", "NAPTR", "DS", "DNSKEY", "HTTPS",
    "SVCB", "CAA", "TLSA", "SSHFP",
];

fn list(table: Table, setting: &str, count: usize) -> String {
    // The names of a group are a list of strings, where `allow` and `block` of
    // `blocking.toml` are arrays of tables.
    let entries: Vec<String> = (0..count)
        .map(|at| match (table, setting) {
            (Table::Group, "allow" | "block") => format!("\"n{at}.example\""),
            _ => entry(setting, at),
        })
        .collect();
    let entries = format!("[{}]", entries.join(", "));
    match (table, setting) {
        (Table::Forward, "to") => table.file_with(Some(&entries), ""),
        _ => table.file(&format!(
            "{}{} = {entries}\n",
            context(table, setting),
            table.key(setting)
        )),
    }
}

/// `count` entries of the array of tables `setting` of `table`. The rules of a transfer are
/// `allow` of `[zones.transfer]`, which is not the `allow` of `blocking.toml`.
fn tables(table: Table, setting: &str, count: usize) -> String {
    (0..count)
        .map(|at| match (table, setting) {
            (Table::ZoneTransfer, "allow") => {
                format!("[[zones.transfer.allow]]\nfrom = [\"10.{at}.0.0/16\"]\n")
            }
            _ => entry(setting, at),
        })
        .collect()
}

/// The start of every URL that the test writes, and so the shortest one.
const URL: &str = "https://lists.example/";

/// A string of `count` bytes that the check of `setting` takes for its shape, in ASCII, or
/// `None` for a setting with no shape of its own. A URL and a path are ASCII, which their
/// checks require. A path goes in parts of 64 bytes: it holds 8 of them at most, and a part
/// past what a file system names is refused for that. A name of an entry goes in labels of
/// 63 bytes, the longest label.
fn shaped(table: Table, setting: &str, count: usize) -> Option<String> {
    let every = |part: usize, between: char| -> String {
        (0..count)
            .map(|at| {
                if at % (part + 1) == part {
                    between
                } else {
                    'a'
                }
            })
            .collect()
    };
    match (table, setting) {
        // Shorter than any URL, so the check refuses it, for a floor below `URL`.
        (Table::Source, "url") if count < URL.len() => Some("a".repeat(count)),
        (Table::Source, "url") => Some(format!("{URL}{}", "a".repeat(count - URL.len()))),
        (Table::Source, "path") => Some(every(64, '/')),
        (Table::Entry, "name") => Some(every(63, '.')),
        (Table::Oidc, "oidc.issuer" | "oidc.metadata_url") => {
            Some(format!("{URL}{}", "a".repeat(count - URL.len())))
        }
        (Table::Oidc, "oidc.client_id") => Some("a".repeat(count)),
        _ => None,
    }
}

/// The shortest string that the check of `setting` takes, where it is longer than one
/// byte. The floor of such a setting is held by the refusal of the empty string, and its
/// least end by this.
fn shortest(setting: &str) -> usize {
    match setting {
        "url" => URL.len(),
        _ => 1,
    }
}

/// A string of `bytes` bytes, in fewer characters: two-byte letters and an `a` for an odd
/// count. So a check that counts characters lets one too long through. A setting with a
/// shape of its own gets the ASCII of `shaped`.
fn note(table: Table, setting: &str, bytes: usize) -> String {
    let text = shaped(table, setting, bytes)
        .unwrap_or_else(|| format!("{}{}", "é".repeat(bytes / 2), "a".repeat(bytes % 2)));
    // A note of a forward says why it does not validate, so the entry is `insecure`.
    let insecure = match table {
        Table::Forward => "dnssec = \"insecure\"\n",
        _ => "",
    };
    table.file(&format!("{insecure}{} = \"{text}\"\n", table.key(setting)))
}

/// The setting as the string `value`, beside what `CONTEXT` names.
fn text(table: Table, setting: &str, value: &str) -> String {
    let key = table.key(setting);
    let before = format!(
        "{}{}",
        context(table, setting),
        word_context(setting, value)
    );
    table.file(&format!("{before}{key} = \"{value}\"\n"))
}

/// The strings written by hand for each pattern, and whether the pattern takes each. No crate
/// here reads a regular expression, so the test holds the check to these, and holds the
/// pattern to the one they were written for. A changed pattern needs its strings again.
const MATCHES: &[Written] = &[
    Written {
        setting: "name",
        pattern: "^[A-Za-z0-9_.-]+$",
        cases: &[
            ("dns1", true),
            ("Node_2.lan-a", true),
            ("dns 1", false),
            ("dns/1", false),
            ("dns:1", false),
            ("dnsé", false),
        ],
    },
    Written {
        setting: "name",
        pattern: "^[a-z0-9-]+$",
        cases: &[
            ("tv", true),
            ("kids-room-2", true),
            ("TV", false),
            ("kids_room", false),
            ("kids.room", false),
            ("kids room", false),
            ("tvé", false),
        ],
    },
    Written {
        setting: "id",
        pattern: "^[a-z0-9-]+$",
        cases: &[
            ("ads", true),
            ("easy-list-2", true),
            ("Ads", false),
            ("ads_list", false),
            ("ads.list", false),
            ("ads list", false),
            ("adsé", false),
        ],
    },
    // The form of `rate_prefix`. The pattern takes "7/56" too, and the read refuses its range,
    // so the cases that the pattern takes are all in range.
    Written {
        setting: "rate_prefix",
        pattern: "^[0-9]{1,3}/[0-9]{1,3}$",
        cases: &[
            ("24/56", true),
            ("8/32", true),
            ("032/128", true),
            ("24", false),
            ("24/56/1", false),
            ("+24/56", false),
            (" 24/56", false),
            ("0024/56", false),
            ("２4/56", false),
        ],
    },
];

/// The strings of one pattern, each with whether the pattern takes it.
struct Written {
    setting: &'static str,
    pattern: &'static str,
    cases: &'static [(&'static str, bool)],
}

/// Asserts that the check of `setting` takes each string of `MATCHES` that its pattern takes,
/// and refuses the rest with the setting named.
fn matches_by_hand(table: Table, setting: &str, pattern: &str) {
    let Some(written) = MATCHES
        .iter()
        .find(|written| written.setting == setting && written.pattern == pattern)
    else {
        panic!("{setting} has the pattern {pattern} and no strings written for it");
    };
    let cases = written.cases;
    let refused = cases
        .iter()
        .find(|(_, takes)| !*takes)
        .expect("a refused case");
    let taken = cases
        .iter()
        .find(|(_, takes)| *takes)
        .expect("a taken case");
    for (case, takes) in cases {
        match takes {
            true => holds(
                table,
                setting,
                &text(table, setting, case),
                &text(table, setting, refused.0),
            ),
            false => holds(
                table,
                setting,
                &text(table, setting, taken.0),
                &text(table, setting, case),
            ),
        }
    }
}

/// Each limit of each table is the one its check enforces: each end passes, and one past it is
/// refused with the setting named.
#[test]
fn each_rule_is_the_check_of_its_setting() {
    for table in Table::ALL {
        for rule in table.rules() {
            let setting = rule.setting;
            for limit in rule.limits {
                match *limit {
                    Limit::Range { least, most } => {
                        holds_end(table, setting, End::Least, least, least - 1);
                        holds_end(table, setting, End::Most, most, most + 1);
                    }
                    Limit::AtLeast(least) => {
                        holds_end(table, setting, End::Least, least, least - 1);
                    }
                    Limit::Choices(words) => {
                        let refused = text(table, setting, "no-such-word");
                        for word in words {
                            let text = text(table, setting, word);
                            holds(table, setting, &text, &refused);
                        }
                    }
                    Limit::LeastItems(least) => holds(
                        table,
                        setting,
                        &list(table, setting, least),
                        &list(table, setting, least - 1),
                    ),
                    Limit::MostItems(most) => holds(
                        table,
                        setting,
                        &list(table, setting, most),
                        &list(table, setting, most + 1),
                    ),
                    Limit::Tables(most) => holds(
                        table,
                        setting,
                        &tables(table, setting, most),
                        &tables(table, setting, most + 1),
                    ),
                    Limit::Bytes(most) => holds(
                        table,
                        setting,
                        &note(table, setting, most),
                        &note(table, setting, most + 1),
                    ),
                    Limit::Length { least, most } => {
                        let of = |count: usize| {
                            let value =
                                shaped(table, setting, count).unwrap_or_else(|| "a".repeat(count));
                            text(table, setting, &value)
                        };
                        let least_taken = least.max(shortest(setting));
                        if let Some(short) = least.checked_sub(1) {
                            holds(table, setting, &of(least_taken), &of(short));
                        }
                        holds(table, setting, &of(most), &of(most + 1));
                    }
                    Limit::Pattern(pattern) => matches_by_hand(table, setting, pattern),
                    Limit::ItemChoices(words) => {
                        let of = |entries: &[&str]| {
                            let entries: Vec<String> =
                                entries.iter().map(|word| format!("{word:?}")).collect();
                            table.file(&format!(
                                "{} = [{}]\n",
                                table.key(setting),
                                entries.join(", ")
                            ))
                        };
                        holds(table, setting, &of(words), &of(&["no-such-word"]));
                        for word in words {
                            holds(table, setting, &of(&[word]), &of(&[word, word]));
                        }
                    }
                }
            }
        }
    }
}

/// A `[[regex]]` takes 16 distinct query types, and a type named twice counts once. So 17
/// entries with one twice pass the check, and the rule of `qtype` has no count of entries
/// that would refuse them. 17 distinct types are refused by the check.
#[test]
fn a_type_named_twice_counts_once() {
    let types = |names: &[&str]| {
        let names: Vec<String> = names.iter().map(|name| format!("\"{name}\"")).collect();
        Table::Regex.file(&format!("qtype = [{}]\n", names.join(", ")))
    };
    let mut twice = TYPES[..16].to_vec();
    twice.push("A");
    blocking(&types(&twice)).expect("17 entries of 16 types");
    let rule = raw::Regex::RULES
        .iter()
        .find(|rule| rule.setting == "qtype");
    let counts = rule
        .into_iter()
        .flat_map(|rule| rule.limits)
        .any(|limit| matches!(limit, Limit::MostItems(most) if *most < twice.len()));
    assert!(!counts, "the rule of qtype refuses what the check takes");
    let Err(Some(error)) = blocking(&types(&TYPES)) else {
        panic!("17 distinct types pass");
    };
    assert_eq!(error.setting.as_deref(), Some("regex[0].qtype"), "{error}");
}

/// A setting of the file takes its default from the code. A key of an entry with a `default`
/// checks to the same entry as one without the key.
#[test]
fn each_default_of_an_entry_is_the_default_of_its_check() {
    for table in [
        Table::File,
        Table::Zones,
        Table::Audit,
        Table::SignIn,
        Table::Oidc,
        Table::Node,
        Table::Blocking,
        Table::Entry,
        Table::Clients,
        Table::Client,
        Table::ZoneTransfer,
    ] {
        for rule in table.rules() {
            assert_eq!(
                rule.default, None,
                "{} takes its default from the code",
                rule.setting
            );
        }
    }
    // The checked file, as text, so a `Server` and a `Blocking` compare alike.
    let checked = |table: Table, text: &str| match table {
        Table::Source | Table::Regex => blocking(text).map(|checked| format!("{checked:?}")),
        Table::Group => clients(text).map(|checked| format!("{checked:?}")),
        _ => outcome(text).map(|checked| format!("{checked:?}")),
    };
    let mut defaults = 0;
    for table in [
        Table::Forward,
        Table::Anchor,
        Table::Source,
        Table::Regex,
        Table::Group,
        Table::TransferAllow,
    ] {
        let without = checked(table, &table.file("")).expect("the entry needs no more keys");
        for rule in table.rules() {
            let Some(default) = rule.default else {
                continue;
            };
            let text = table.file(&format!("{} = {default}\n", rule.setting));
            let with = checked(table, &text)
                .unwrap_or_else(|error| panic!("{}: {text:?}: {error:?}", rule.setting));
            assert_eq!(
                with, without,
                "{}: the default is not {default}",
                rule.setting
            );
            defaults += 1;
        }
    }
    assert_eq!(
        defaults, 12,
        "dnssec, rebind_protection, probe, private, action and subtree, exceptions and format \
         of a source, action and invert of a pattern, blocking, and encrypted of a rule of \
         transfers have defaults"
    );
}

/// The property names of the schema of a raw type.
fn properties<T: utoipa::PartialSchema>() -> BTreeSet<String> {
    let schema = serde_json::to_value(T::schema()).expect("a schema is JSON");
    let properties = schema["properties"]
        .as_object()
        .expect("the schema of a file is an object with properties");
    properties.keys().cloned().collect()
}

/// Asserts that `rules` give one rule to each of `properties`, and none to anything else.
fn covers(table: Table, mut properties: BTreeSet<String>) {
    let mut settings: Vec<&str> = table
        .rules()
        .iter()
        .map(|rule| table.key(rule.setting))
        .collect();
    settings.sort_unstable();
    let before = settings.len();
    settings.dedup();
    assert_eq!(settings.len(), before, "{table:?}: a setting has two rules");

    let ruled: BTreeSet<String> = settings.iter().map(|s| (*s).to_string()).collect();
    let unruled: Vec<String> = properties.difference(&ruled).cloned().collect();
    assert_eq!(
        unruled,
        Vec::<String>::new(),
        "{table:?}: settings with no rule"
    );
    properties.retain(|property| ruled.contains(property));
    assert_eq!(properties, ruled, "{table:?}: rules of no setting");
}

/// The count of groups holds `default` whether the file writes it. So 63 groups of other
/// names pass and 64 are refused, and 64 pass where one of them is `default`. The rule of
/// `group` is the 64 that a file can write, and its description says the rest.
#[test]
fn the_count_of_groups_holds_default() {
    let groups = |count: usize, from: usize| -> String {
        (from..from + count).map(|at| entry("group", at)).collect()
    };
    clients(&groups(63, 1)).expect("63 groups and default");
    let Err(Some(error)) = clients(&groups(64, 1)) else {
        panic!("64 groups and default pass");
    };
    assert_eq!(error.setting.as_deref(), Some("group"), "{error}");
    clients(&groups(64, 0)).expect("64 groups, default among them");
    assert!(
        crate::clients::RULES
            .iter()
            .any(|rule| rule.setting == "group"
                && rule.limits == [Limit::Tables(crate::clients::MAX_GROUPS)]),
        "the rule of group is the count a file can write"
    );
}

/// Every property of `raw::Server`, of `[zones]`, of a `[[forward]]`, of a
/// `[[negative_trust_anchor]]`, of `raw::Node`, of `raw::Blocking`, of `raw::Clients` and of
/// an entry of each of their arrays has one rule, and every rule a property.
/// `zones` of `raw::Server` is a table, and its keys have the rules of `zone_defaults::RULES`.
#[test]
fn each_setting_has_one_rule() {
    let mut file = properties::<raw::Server>();
    assert!(file.remove("zones"), "raw::Server has no [zones]");
    assert!(file.remove("audit"), "raw::Server has no [audit]");
    covers(Table::Audit, properties::<raw::Audit>());
    let mut sign_in = properties::<raw::SignIn>();
    assert!(sign_in.remove("oidc"), "raw::SignIn has no [oidc]");
    covers(Table::SignIn, sign_in);
    covers(Table::Oidc, properties::<raw::Oidc>());
    covers(Table::File, file);
    covers(Table::Zones, properties::<raw::ZoneDefaults>());
    covers(Table::Forward, properties::<raw::Forward>());
    covers(Table::Anchor, properties::<raw::NegativeTrustAnchor>());
    covers(Table::Node, properties::<raw::Node>());
    covers(Table::Blocking, properties::<raw::Blocking>());
    covers(Table::Source, properties::<raw::Source>());
    covers(Table::Entry, properties::<raw::Entry>());
    covers(Table::Regex, properties::<raw::Regex>());
    covers(Table::Clients, properties::<raw::Clients>());
    covers(Table::Client, properties::<raw::Client>());
    covers(Table::Group, properties::<raw::Group>());
    covers(Table::ZoneTransfer, properties::<raw::ZoneTransfer>());
    covers(Table::TransferAllow, properties::<raw::TransferAllow>());
    covers(Table::UpdateAllow, properties::<raw::UpdateAllow>());
    assert!(
        zone_defaults::RULES
            .iter()
            .all(|rule| rule.setting.starts_with("zones.")),
        "a key of [zones] goes by its dotted name"
    );
}
