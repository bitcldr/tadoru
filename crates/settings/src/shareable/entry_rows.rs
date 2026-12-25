//! The rows of `blocking.toml`, `clients.toml` and `zone.toml`.

use super::rows::{Row, Rule, ZONE_TRANSFER, row};
use super::stand_ins::Kind;

const MODES: Rule = Rule::Word(&["zero", "nodata", "nxdomain", "address"]);
const RELAY: Rule = Rule::Word(&["allow", "block"]);

/// `blocking.toml`. The names and the patterns of an operator say what the house blocks, so only
/// their counts go out.
pub(super) const BLOCKING: &[Row] = &[
    row("enabled", Rule::Value),
    row("refresh_hours", Rule::Value),
    row("min_refresh_minutes", Rule::Value),
    row("mode", MODES),
    row("block_v4", Rule::Address),
    row("block_v6", Rule::Address),
    row("answer_ttl_seconds", Rule::Value),
    row("block_report", Rule::Value),
    row("cname_blocking", Rule::Value),
    row("canary", Rule::Value),
    row("private_relay", RELAY),
    row("bypass", Rule::Address),
    row("max_source_bytes", Rule::Value),
    row("max_invalid_percent", Rule::Value),
    row("min_rules", Rule::Value),
    row("min_share_percent", Rule::Value),
    row("max_compiled_bytes", Rule::Value),
    row("max_count_drift_percent", Rule::Value),
    row("source", Rule::Table(SOURCE)),
    row("block", Rule::Count),
    row("allow", Rule::Count),
    row("regex", Rule::Count),
];

/// One `[[source]]`.
const SOURCE: &[Row] = &[
    row("id", Rule::Name(Kind::List)),
    row("url", Rule::Place),
    row("path", Rule::Set),
    row("private", Rule::Value),
    row("action", Rule::Word(&["block", "allow"])),
    row("subtree", Rule::Value),
    row("exceptions", Rule::Word(&["source", "global"])),
    row("format", Rule::Word(&["auto", "abp"])),
    row("refresh_hours", Rule::Value),
    row("max_source_bytes", Rule::Value),
    row("max_invalid_percent", Rule::Value),
    row("min_rules", Rule::Value),
    row("min_share_percent", Rule::Value),
    row("max_compiled_bytes", Rule::Value),
    row("max_count_drift_percent", Rule::Value),
];

/// `clients.toml`.
pub(super) const CLIENTS: &[Row] = &[
    row("client", Rule::Table(CLIENT)),
    row("group", Rule::Table(GROUP)),
];

/// The name of a group. Every server has the group `default`.
const GROUP_NAME: Rule = Rule::WordOrName("default", Kind::Group);

/// One `[[client]]`.
const CLIENT: &[Row] = &[
    row("name", Rule::Name(Kind::Client)),
    row("addresses", Rule::Address),
    row("subnets", Rule::Address),
    row("arrived_on", Rule::Address),
    row("group", GROUP_NAME),
];

/// One `[[group]]` of `clients.toml`.
const GROUP: &[Row] = &[
    row("name", GROUP_NAME),
    row("sources", Rule::WordOrNames("all", Kind::List)),
    row("blocking", Rule::Value),
    row("allow", Rule::Count),
    row("block", Rule::Count),
    row("mode", MODES),
    row("block_v4", Rule::Address),
    row("block_v6", Rule::Address),
    row("cname_blocking", Rule::Value),
    row("canary", Rule::Value),
    row("private_relay", RELAY),
];

/// The name of a zone. The root names nobody.
const ZONE_NAME: Rule = Rule::WordOrName(".", Kind::Zone);
const SERIAL: Rule = Rule::Word(&["increment", "unixtime", "date"]);
const ZONEMD: Rule = Rule::Word(&["off", "verify", "require"]);
const DNSSEC: Rule = Rule::Word(&["validate", "insecure"]);

/// `zone.toml`. A pin finds a server on the internet, so the count goes out.
pub(super) const ZONE: &[Row] = &[
    row("name", ZONE_NAME),
    row(
        "kind",
        Rule::Word(&[
            "primary",
            "stub",
            "secondary",
            "catalog",
            "local_root",
            "secondary_catalog",
        ]),
    ),
    row("enabled", Rule::Value),
    row("primaries", Rule::Forwarder),
    row("dnssec", DNSSEC),
    row("rebind_protection", Rule::Value),
    row("update", Rule::Table(UPDATE)),
    row("signing", Rule::Table(SIGNING)),
    row("default_ttl", Rule::Value),
    row("ns_ttl", Rule::Value),
    row("record_expiry", Rule::Value),
    row("serial", SERIAL),
    row("query_from", Rule::Address),
    row("notify", Rule::Address),
    row("notify_key", Rule::Name(Kind::Key)),
    row("notify_from", Rule::Address),
    row("primary_key", Rule::Name(Kind::Key)),
    row("primary_pins", Rule::Count),
    row("primary_client_certificate", Rule::Value),
    row("min_refresh", Rule::Value),
    row("max_refresh", Rule::Value),
    row("min_retry", Rule::Value),
    row("max_retry", Rule::Value),
    row("zonemd", ZONEMD),
    row("catalog", Rule::Name(Kind::ZoneId)),
    row("catalog_groups", Rule::Name(Kind::MemberGroup)),
    row("catalog_leaving", Rule::Name(Kind::ZoneId)),
    row("catalog_epoch", Rule::Value),
    row("member_names", ZONE_NAME),
    row("max_members", Rule::Value),
    row("transfer", Rule::Table(ZONE_TRANSFER)),
    row("member", Rule::Table(MEMBER)),
    row("group", Rule::Table(MEMBER)),
    row("member_of", Rule::Name(Kind::ZoneId)),
    row("member_label", Rule::Out),
    row("member_groups", Rule::Name(Kind::MemberGroup)),
];

/// `[member]` and one `[[group]]` of `zone.toml`. The check refuses `update` there, so it has no
/// form to go out in.
const MEMBER: &[Row] = &[
    row("name", Rule::Name(Kind::MemberGroup)),
    row("take", Rule::Value),
    row("primaries", Rule::Forwarder),
    row("query_from", Rule::Address),
    row("notify", Rule::Address),
    row("notify_key", Rule::Name(Kind::Key)),
    row("notify_from", Rule::Address),
    row("primary_key", Rule::Name(Kind::Key)),
    row("primary_pins", Rule::Count),
    row("primary_client_certificate", Rule::Value),
    row("min_refresh", Rule::Value),
    row("max_refresh", Rule::Value),
    row("min_retry", Rule::Value),
    row("max_retry", Rule::Value),
    row("enabled", Rule::Value),
    row("zonemd", ZONEMD),
    row("dnssec", DNSSEC),
    row("rebind_protection", Rule::Value),
    row("update", Rule::Out),
    row("default_ttl", Rule::Value),
    row("ns_ttl", Rule::Value),
    row("record_expiry", Rule::Value),
    row("serial", SERIAL),
    row("transfer", Rule::Table(ZONE_TRANSFER)),
];

/// `[signing]` of `zone.toml`.
const SIGNING: &[Row] = &[
    row("enabled", Rule::Value),
    row(
        "algorithm",
        Rule::Word(&["ecdsap256sha256", "ed25519", "rsasha256"]),
    ),
    row("split_keys", Rule::Value),
    row("denial", Rule::Word(&["nsec", "nsec3"])),
    row("signature_days", Rule::Value),
    row("zsk_days", Rule::Value),
];

/// `[update]` of `zone.toml`.
const UPDATE: &[Row] = &[
    row("allow", Rule::Table(UPDATE_ALLOW)),
    row("aging", Rule::Table(UPDATE_AGING)),
    row("forward", Rule::Table(UPDATE_FORWARD)),
];

/// One `[[update.allow]]`.
const UPDATE_ALLOW: &[Row] = &[
    row("from", Rule::Address),
    row("key", Rule::Name(Kind::Key)),
    row("names", Rule::Count),
    row("types", Rule::RecordType),
    row("udp", Rule::Value),
];

/// `[update.aging]`.
const UPDATE_AGING: &[Row] = &[
    row("no_refresh_interval", Rule::Interval),
    row("refresh_interval", Rule::Interval),
];

/// One `[[update.forward]]`.
const UPDATE_FORWARD: &[Row] = &[
    row("from", Rule::Address),
    row("key", Rule::Name(Kind::Key)),
];
