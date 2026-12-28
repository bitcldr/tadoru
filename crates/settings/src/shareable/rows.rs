//! The rows of the allowlist: each setting, and how its value goes out.

use super::stand_ins::Kind;

/// One setting, by its key in its table.
#[derive(Debug, Clone, Copy)]
pub(super) struct Row {
    pub(super) key: &'static str,
    pub(super) rule: Rule,
}

/// How the value of a setting goes out. A list goes out entry by entry, except under
/// [`Rule::Count`] and [`Rule::Set`].
#[derive(Debug, Clone, Copy)]
pub(super) enum Rule {
    /// A number or a boolean, as it is.
    Value,
    /// One of these words. Another text is `other`.
    Word(&'static [&'static str]),
    /// Two prefix lengths, or `off`.
    Pair,
    /// An address or a range, by a stand-in, with its port, its prefix length and its device.
    Address,
    /// An address, a range or the name of a host.
    AddressOrHost,
    /// The scheme, the host and the port of a URL.
    Place,
    /// An address, or a URL as for [`Rule::Place`] with the addresses that it names after it.
    Forwarder,
    /// A name, by a stand-in of this kind.
    Name(Kind),
    /// This word, which every server knows, or a name by a stand-in.
    WordOrName(&'static str, Kind),
    /// This word alone, or a list of names by stand-ins. An entry of the list that spells the word is
    /// a name.
    WordOrNames(&'static str, Kind),
    /// A record type, by its number, or `*` for every type.
    RecordType,
    /// A time with the units of a zone file, such as `7d`, in seconds.
    Interval,
    /// How many entries the list has.
    Count,
    /// Whether the file sets it.
    Set,
    /// A table, or a list of tables, by rows of its own.
    Table(&'static [Row]),
    /// Nothing at all: free text.
    Out,
}

pub(super) const fn row(key: &'static str, rule: Rule) -> Row {
    Row { key, rule }
}

/// `node.toml`. The paths of the keys and the user of the proxy say only whether they are set.
pub(super) const NODE: &[Row] = &[
    row("name", Rule::Set),
    row("listen", Rule::Address),
    row("tls_listen", Rule::Address),
    row("tls_certificate_file", Rule::Set),
    row("tls_private_key_file", Rule::Set),
    row("tls_pkcs12_file", Rule::Set),
    row("tls_self_signed", Rule::Value),
    row("acme_names", Rule::Name(Kind::Host)),
    row(
        "acme_directory",
        Rule::Word(&["letsencrypt", "letsencrypt-staging"]),
    ),
    row("acme_terms_agreed", Rule::Value),
    row("acme_contact", Rule::Count),
    row(
        "acme_challenge",
        Rule::Word(&["http-01", "tls-alpn-01", "dns-01"]),
    ),
    row("acme_http_listen", Rule::Address),
    row("acme_dns01_skip", Rule::Address),
    row("https_listen", Rule::Address),
    row("http_listen", Rule::Address),
    row("http_socket", Rule::Value),
    row("http_path", Rule::Word(&["/dns-query"])),
    row("http_trust", Rule::Address),
    row("http_client_header", Rule::Word(&["X-Forwarded-For"])),
    row("http_help_page", Rule::Value),
    row("quic_listen", Rule::Address),
    row("http3_listen", Rule::Address),
    row("quic_idle_timeout_seconds", Rule::Value),
    row("quic_max_streams", Rule::Value),
    row("quic_backlog", Rule::Value),
    row("tcp_idle_timeout_seconds", Rule::Value),
    row("tcp_read_timeout_seconds", Rule::Value),
    row("tcp_write_timeout_seconds", Rule::Value),
    row("tcp_backlog", Rule::Value),
    row("udp_receive_buffer_kib", Rule::Value),
    row("udp_send_buffer_kib", Rule::Value),
    row("tls_server_name", Rule::Name(Kind::Host)),
    row("advertise_encrypted", Rule::Value),
    row("allow_recursion", Rule::Address),
    row("recursion_private_on_global", Rule::Value),
    row("encrypted_allow_recursion", Rule::Address),
    row("rate_bypass", Rule::Address),
    row("ecs_trust", Rule::Address),
    row("proxy_protocol_from", Rule::Address),
    row("metrics_listen", Rule::Address),
    row("console_listen", Rule::Address),
    row("console_http3", Rule::Value),
    row("console_url", Rule::Place),
    row("api_listen", Rule::Address),
    row("api_trust", Rule::Address),
    row("api_client_header", Rule::Word(&["X-Forwarded-For"])),
    row("udp_workers", Rule::Value),
    row("exclude_ports", Rule::Count),
    row("outbound_addresses", Rule::Address),
    row("outbound_proxy", Rule::Place),
    row(
        "outbound_proxy_for",
        Rule::Word(&["blocklists", "acme", "updates", "forwarders", "sign-in"]),
    ),
    row("outbound_proxy_bypass", Rule::AddressOrHost),
    row("outbound_proxy_user", Rule::Set),
    row("update_check", Rule::Value),
    row("update_prereleases", Rule::Value),
    row("cache_snapshot_minutes", Rule::Value),
    row("clock_grace_names", Rule::Count),
    row("clock_grace_minutes", Rule::Value),
    row(
        "clock_synchronized_file",
        Rule::Word(&["", "/run/systemd/timesync/synchronized"]),
    ),
    row(
        "log_level",
        Rule::Word(&["error", "warn", "info", "debug", "trace"]),
    ),
    row("log_format", Rule::Word(&["text", "json"])),
    row("log_file_days", Rule::Value),
    row("log_file_mib", Rule::Value),
    row("log_local_time", Rule::Value),
    row("log_resolution_errors", Rule::Value),
    row("telemetry_storage", Rule::Word(&["disk", "memory"])),
    row("telemetry_memory_mib", Rule::Value),
];

/// `sign-in.toml`. The host of an address goes out by a stand-in, and the texts say only whether they
/// are set.
pub(super) const SIGN_IN: &[Row] = &[
    row("outside_login_days", Rule::Value),
    row("oidc", Rule::Table(OIDC)),
];

/// `[oidc]`.
const OIDC: &[Row] = &[
    row("enabled", Rule::Value),
    row("name", Rule::Set),
    row("issuer", Rule::Place),
    row("metadata_url", Rule::Place),
    row("client_id", Rule::Set),
    row("client_auth", Rule::Word(&["basic", "post"])),
    row("scopes", Rule::Word(crate::sign_in::KNOWN_SCOPES)),
    row("groups_claim", Rule::Word(&["groups", "roles"])),
    row("sign_up", Rule::Word(&["mapped", "off", "all"])),
];

/// `server.toml`.
pub(super) const SERVER: &[Row] = &[
    row("forwarders", Rule::Forwarder),
    row("resolution", Rule::Word(&["forward", "recurse"])),
    row("root_hints", Rule::Address),
    row("dnssec_validation", Rule::Value),
    row("dnssec_sha1", Rule::Word(&["validate", "insecure"])),
    row("aggressive_nsec", Rule::Value),
    row("case_randomization", Rule::Value),
    row("lame_interval_minutes", Rule::Value),
    row("rate_queries_per_minute", Rule::Value),
    row("rate_udp_queries_per_minute", Rule::Value),
    row("rate_stranger_answers_per_minute", Rule::Value),
    row("rate_stranger_answers_per_second", Rule::Value),
    row("rate_resolutions_per_minute", Rule::Value),
    row("rate_resolutions_in_flight", Rule::Value),
    row("rate_connections", Rule::Value),
    row("rate_window_minutes", Rule::Value),
    row("rate_prefix", Rule::Pair),
    row("edns_answer_payload", Rule::Value),
    row("edns_upstream_payload", Rule::Value),
    row("ecs_send", Rule::Pair),
    row("ecs_accept", Rule::Word(&["off", "trusted"])),
    row("ecs_exclude", Rule::Name(Kind::Zone)),
    row("ecs_network", Rule::Address),
    row("max_concurrent_resolutions", Rule::Value),
    row("ipv6", Rule::Word(&["enabled", "disabled", "preferred"])),
    row("hedge", Rule::Value),
    row("recursion_parallel", Rule::Value),
    row(
        "qname_minimization",
        Rule::Word(&["relaxed", "strict", "off"]),
    ),
    row("delegation_bytes", Rule::Value),
    row("resolution_deadline_ms", Rule::Value),
    row("upstream_timeout_ms", Rule::Value),
    row("max_retries", Rule::Value),
    row("forwarder_timeout_ms", Rule::Value),
    row("forwarder_retries", Rule::Value),
    row("forwarder_concurrency", Rule::Value),
    row("latency_alpha", Rule::Value),
    row("cache_bytes", Rule::Value),
    row("minimum_ttl", Rule::Value),
    row("maximum_ttl", Rule::Value),
    row("failure_ttl", Rule::Value),
    row("denial_without_soa_ttl", Rule::Value),
    row("stale_ttl", Rule::Value),
    row("stale_answer_ttl", Rule::Value),
    row("stale_reset_ttl", Rule::Value),
    row("stale_max_wait_ms", Rule::Value),
    row("prefetch_trigger_percent", Rule::Value),
    row("prefetch_minimum_ttl", Rule::Value),
    row("rebind_protection", Rule::Value),
    row("rebind_allow", Rule::Name(Kind::Host)),
    row("rebind_inside", Rule::Address),
    row("rebind_nat64", Rule::Address),
    row("local_zones", Rule::Value),
    row("store_names", Rule::Value),
    row("store_clients", Rule::Value),
    row("retention_days", Rule::Value),
    row("retention_mib", Rule::Value),
    row("stats_retention_days", Rule::Value),
    row("keep_one_row_in", Rule::Value),
    row("forward", Rule::Table(FORWARD)),
    row("negative_trust_anchor", Rule::Table(NEGATIVE_TRUST_ANCHOR)),
    row("zones", Rule::Table(ZONE_DEFAULTS)),
    row("audit", Rule::Table(AUDIT)),
];

/// `[audit]`.
const AUDIT: &[Row] = &[row("keep_days", Rule::Value)];

/// One `[[forward]]`.
const FORWARD: &[Row] = &[
    row("suffix", Rule::Name(Kind::Zone)),
    row("to", Rule::Forwarder),
    row("dnssec", Rule::Word(&["validate", "insecure"])),
    row("note", Rule::Out),
    row("rebind_protection", Rule::Value),
];

/// One `[[negative_trust_anchor]]`.
const NEGATIVE_TRUST_ANCHOR: &[Row] = &[
    row("suffix", Rule::Name(Kind::Zone)),
    row("until", Rule::Set),
    row("note", Rule::Out),
    row("probe", Rule::Value),
];

/// `[zones]`.
const ZONE_DEFAULTS: &[Row] = &[
    row("default_ttl", Rule::Value),
    row("ns_ttl", Rule::Value),
    row("serial", Rule::Word(&["increment", "unixtime", "date"])),
    row("name_server", Rule::Name(Kind::Host)),
    row("responsible", Rule::Word(&["hostmaster"])),
    row("soa_ttl", Rule::Value),
    row("refresh", Rule::Value),
    row("retry", Rule::Value),
    row("expire", Rule::Value),
    row("minimum", Rule::Value),
    row("query_from", Rule::Address),
    row("notify", Rule::Address),
    row("notify_key", Rule::Name(Kind::Key)),
    row("notify_from", Rule::Address),
    row("min_refresh", Rule::Value),
    row("max_refresh", Rule::Value),
    row("min_retry", Rule::Value),
    row("max_retry", Rule::Value),
    row("zonemd", Rule::Word(&["off", "verify", "require"])),
    row("transfer", Rule::Table(ZONE_TRANSFER)),
];

/// `[zones.transfer]`.
pub(super) const ZONE_TRANSFER: &[Row] = &[row("allow", Rule::Table(TRANSFER_ALLOW))];

/// One `[[zones.transfer.allow]]`. A pin names a client on the internet, so the count goes out.
const TRANSFER_ALLOW: &[Row] = &[
    row("from", Rule::Address),
    row("key", Rule::Name(Kind::Key)),
    row("encrypted", Rule::Value),
    row("client_certificate", Rule::Count),
];
