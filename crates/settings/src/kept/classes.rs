//! What the audit keeps of each setting, by its place in its file.
//!
//! A key that is not here is not kept and not named, so a new setting shows nothing until somebody
//! decides. A test holds the tables to the types of the files.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::Path;

/// What the audit keeps of the value of a setting. A list has the class of its items.
#[derive(Debug, Clone, Copy)]
pub(super) enum Class {
    /// The value: a number, a switch, a word of a closed list, an address, a name of the DNS, an id.
    Plain,
    /// What the function gives of the text, or nothing.
    Shown(fn(&str) -> Option<String>),
    /// That it changed: a free text, a path, a name of a key, and each setting of transfers over TLS.
    Hidden,
    /// A table, or a list of tables, with the class of each key.
    Table(&'static [(&'static str, Class)]),
}

use tadoru_core::login_provider::HttpsUrl;

use crate::raw;
use crate::sign_in::KNOWN_SCOPES;
use Class::{Hidden, Plain, Shown, Table};

impl Class {
    /// The keys of the file at `path`, or `None` for a file that is not settings.
    pub(super) fn of_file(path: &Path) -> Option<&'static [(&'static str, Self)]> {
        if !crate::changes::reads_settings(path) {
            return None;
        }
        match path.file_name()?.to_str()? {
            "node.toml" => Some(NODE),
            "server.toml" => Some(SERVER),
            "blocking.toml" => Some(BLOCKING),
            "clients.toml" => Some(CLIENTS),
            "sign-in.toml" => Some(SIGN_IN),
            "zone.toml" => Some(ZONE),
            _ => None,
        }
    }

    /// Whether `text` reads as the type of the file at `path`. A path compares equal to itself with a
    /// slash at its end, which is a name that no check of the settings knows, so such a name is no
    /// file of settings here.
    pub(super) fn reads(path: &Path, text: &str) -> bool {
        fn as_type<T: serde::de::DeserializeOwned>(text: &str) -> bool {
            toml::from_str::<T>(text).is_ok()
        }
        let name = path.to_str().unwrap_or_default();
        match name.rsplit('/').next().unwrap_or_default() {
            "node.toml" => as_type::<raw::Node>(text),
            "server.toml" => as_type::<raw::Server>(text),
            "blocking.toml" => as_type::<raw::Blocking>(text),
            "clients.toml" => as_type::<raw::Clients>(text),
            // The whole check, because a file of before it had a meaning can hold any text where a closed word
            // belongs.
            "sign-in.toml" => crate::sign_in::from_text(text, path).is_ok(),
            "zone.toml" => as_type::<raw::Zone>(text),
            _ => false,
        }
    }
}

/// The class of `key` among `keys`.
pub(super) fn below(keys: &[(&str, Class)], key: &str) -> Option<Class> {
    keys.iter()
        .find(|(name, _)| *name == key)
        .map(|(_, class)| *class)
}

/// The scheme, the host and the port of a URL, where the scheme is one of `schemes`. The rest can hold
/// a key. Each part is read before it is kept, so a text in the place of a port hides the whole.
fn origin(text: &str, schemes: &[&'static str]) -> Option<String> {
    let (scheme, rest) = text.split_once("://")?;
    let scheme = schemes
        .iter()
        .find(|known| known.eq_ignore_ascii_case(scheme))?;
    // A user part ends at an `@`, and what stands before it can be a password.
    if rest.contains('@') {
        return None;
    }
    let end = rest.find(['/', '?', '#', ' ']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => (host, Some(port)),
        _ => (authority, None),
    };
    let named = match host.strip_prefix('[') {
        Some(inside) => inside
            .strip_suffix(']')
            .is_some_and(|inside| inside.parse::<Ipv6Addr>().is_ok()),
        None => {
            let letter = |c: char| c.is_ascii_alphanumeric() || "-._".contains(c);
            !host.is_empty() && host.chars().all(letter)
        }
    };
    let numbered = port.is_none_or(|port| {
        port.bytes().all(|byte| byte.is_ascii_digit()) && port.parse::<u16>().is_ok()
    });
    (named && numbered).then(|| format!("{scheme}://{authority}"))
}

/// An address, with a port or without.
fn address(text: &str) -> Option<String> {
    let reads = text.parse::<IpAddr>().is_ok() || text.parse::<SocketAddr>().is_ok();
    reads.then(|| text.to_owned())
}

/// A forwarder: a plain address, or the scheme and the host of a URL.
fn forwarder(text: &str) -> Option<String> {
    address(text).or_else(|| origin(text, &["tcp", "tls", "https", "quic", "h3"]))
}

/// An ACME directory: a name that the server knows, or the scheme and the host of a URL.
fn directory(text: &str) -> Option<String> {
    match text {
        "letsencrypt" | "letsencrypt-staging" => Some(text.to_owned()),
        text => origin(text, &["https"]),
    }
}

fn proxy(text: &str) -> Option<String> {
    match text {
        "" => Some(String::new()),
        text => origin(text, &["http", "socks5"]),
    }
}

fn page(text: &str) -> Option<String> {
    origin(text, &["https"])
}

/// The address of a provider where it is a host and a port alone, or none. A path and a query can hold a
/// key, so an address with one says that it changed.
fn host_alone(text: &str) -> Option<String> {
    if text.is_empty() {
        return Some(String::new());
    }
    let url = HttpsUrl::parse(text).ok()?;
    (url.target() == "/").then(|| text.to_owned())
}

/// A scope that a provider of OpenID Connect knows. Another one can be any text.
fn scope(text: &str) -> Option<String> {
    KNOWN_SCOPES.contains(&text).then(|| text.to_owned())
}

const NODE: &[(&str, Class)] = &[
    ("name", Plain),
    ("listen", Plain),
    ("tls_listen", Plain),
    ("tls_certificate_file", Hidden),
    ("tls_private_key_file", Hidden),
    ("tls_pkcs12_file", Hidden),
    ("tls_self_signed", Plain),
    ("acme_names", Plain),
    ("acme_directory", Shown(directory)),
    ("acme_terms_agreed", Plain),
    ("acme_contact", Hidden),
    ("acme_challenge", Plain),
    ("acme_http_listen", Plain),
    ("acme_dns01_skip", Plain),
    ("https_listen", Plain),
    ("http_listen", Plain),
    ("http_socket", Plain),
    ("http_path", Hidden),
    ("http_trust", Plain),
    ("http_client_header", Hidden),
    ("http_help_page", Plain),
    ("quic_listen", Plain),
    ("http3_listen", Plain),
    ("quic_idle_timeout_seconds", Plain),
    ("quic_max_streams", Plain),
    ("quic_backlog", Plain),
    ("tcp_idle_timeout_seconds", Plain),
    ("tcp_read_timeout_seconds", Plain),
    ("tcp_write_timeout_seconds", Plain),
    ("tcp_backlog", Plain),
    ("udp_receive_buffer_kib", Plain),
    ("udp_send_buffer_kib", Plain),
    ("tls_server_name", Plain),
    ("advertise_encrypted", Plain),
    ("allow_recursion", Plain),
    ("recursion_private_on_global", Plain),
    ("encrypted_allow_recursion", Plain),
    ("rate_bypass", Plain),
    ("ecs_trust", Plain),
    ("proxy_protocol_from", Plain),
    ("metrics_listen", Plain),
    ("console_listen", Plain),
    ("console_http3", Plain),
    ("console_url", Shown(page)),
    ("api_listen", Plain),
    ("api_trust", Plain),
    ("api_client_header", Hidden),
    ("udp_workers", Plain),
    ("exclude_ports", Plain),
    ("outbound_addresses", Plain),
    ("outbound_proxy", Shown(proxy)),
    ("outbound_proxy_for", Plain),
    ("outbound_proxy_bypass", Plain),
    ("outbound_proxy_user", Hidden),
    ("update_check", Plain),
    ("update_prereleases", Plain),
    ("cache_snapshot_minutes", Plain),
    ("clock_grace_names", Plain),
    ("clock_grace_minutes", Plain),
    ("clock_synchronized_file", Hidden),
    ("log_level", Plain),
    ("log_format", Plain),
    ("log_file_days", Plain),
    ("log_file_mib", Plain),
    ("log_local_time", Plain),
    ("log_resolution_errors", Plain),
    ("telemetry_storage", Plain),
    ("telemetry_memory_mib", Plain),
];

const SERVER: &[(&str, Class)] = &[
    ("forwarders", Shown(forwarder)),
    ("resolution", Plain),
    ("root_hints", Plain),
    ("dnssec_validation", Plain),
    ("dnssec_sha1", Plain),
    ("aggressive_nsec", Plain),
    ("case_randomization", Plain),
    ("lame_interval_minutes", Plain),
    ("rate_queries_per_minute", Plain),
    ("rate_udp_queries_per_minute", Plain),
    ("rate_stranger_answers_per_minute", Plain),
    ("rate_stranger_answers_per_second", Plain),
    ("rate_resolutions_per_minute", Plain),
    ("rate_resolutions_in_flight", Plain),
    ("rate_connections", Plain),
    ("rate_window_minutes", Plain),
    ("rate_prefix", Plain),
    ("edns_answer_payload", Plain),
    ("edns_upstream_payload", Plain),
    ("ecs_send", Plain),
    ("ecs_accept", Plain),
    ("ecs_exclude", Plain),
    ("ecs_network", Plain),
    ("max_concurrent_resolutions", Plain),
    ("ipv6", Plain),
    ("hedge", Plain),
    ("recursion_parallel", Plain),
    ("qname_minimization", Plain),
    ("delegation_bytes", Plain),
    ("resolution_deadline_ms", Plain),
    ("upstream_timeout_ms", Plain),
    ("max_retries", Plain),
    ("forwarder_timeout_ms", Plain),
    ("forwarder_retries", Plain),
    ("forwarder_concurrency", Plain),
    ("latency_alpha", Plain),
    ("cache_bytes", Plain),
    ("minimum_ttl", Plain),
    ("maximum_ttl", Plain),
    ("failure_ttl", Plain),
    ("denial_without_soa_ttl", Plain),
    ("stale_ttl", Plain),
    ("stale_answer_ttl", Plain),
    ("stale_reset_ttl", Plain),
    ("stale_max_wait_ms", Plain),
    ("prefetch_trigger_percent", Plain),
    ("prefetch_minimum_ttl", Plain),
    ("rebind_protection", Plain),
    ("rebind_allow", Plain),
    ("rebind_inside", Plain),
    ("rebind_nat64", Plain),
    ("local_zones", Plain),
    ("store_names", Plain),
    ("store_clients", Plain),
    ("retention_days", Plain),
    ("retention_mib", Plain),
    ("stats_retention_days", Plain),
    ("keep_one_row_in", Plain),
    ("forward", Table(FORWARD)),
    ("negative_trust_anchor", Table(ANCHOR)),
    ("zones", Table(ZONE_DEFAULTS)),
    ("audit", Table(AUDIT)),
];

const AUDIT: &[(&str, Class)] = &[("keep_days", Plain)];

const FORWARD: &[(&str, Class)] = &[
    ("suffix", Plain),
    ("to", Shown(forwarder)),
    ("dnssec", Plain),
    ("note", Hidden),
    ("rebind_protection", Plain),
];

const ANCHOR: &[(&str, Class)] = &[
    ("suffix", Plain),
    ("until", Plain),
    ("note", Hidden),
    ("probe", Plain),
];

const ZONE_DEFAULTS: &[(&str, Class)] = &[
    ("default_ttl", Plain),
    ("ns_ttl", Plain),
    ("serial", Plain),
    ("name_server", Plain),
    ("responsible", Hidden),
    ("soa_ttl", Plain),
    ("refresh", Plain),
    ("retry", Plain),
    ("expire", Plain),
    ("minimum", Plain),
    ("query_from", Plain),
    ("notify", Plain),
    ("notify_key", Hidden),
    ("notify_from", Plain),
    ("min_refresh", Plain),
    ("max_refresh", Plain),
    ("min_retry", Plain),
    ("max_retry", Plain),
    ("zonemd", Plain),
    ("transfer", Hidden),
];

const SIGN_IN: &[(&str, Class)] = &[("outside_login_days", Plain), ("oidc", Table(OIDC))];

/// The id of a client and the claim of the groups are texts where somebody can paste a secret.
const OIDC: &[(&str, Class)] = &[
    ("enabled", Plain),
    ("name", Hidden),
    ("issuer", Shown(host_alone)),
    ("metadata_url", Shown(host_alone)),
    ("client_id", Hidden),
    ("client_auth", Plain),
    ("scopes", Shown(scope)),
    ("groups_claim", Hidden),
    ("sign_up", Plain),
];

const BLOCKING: &[(&str, Class)] = &[
    ("enabled", Plain),
    ("refresh_hours", Plain),
    ("min_refresh_minutes", Plain),
    ("mode", Plain),
    ("block_v4", Plain),
    ("block_v6", Plain),
    ("answer_ttl_seconds", Plain),
    ("block_report", Plain),
    ("cname_blocking", Plain),
    ("canary", Plain),
    ("private_relay", Plain),
    ("bypass", Plain),
    ("max_source_bytes", Plain),
    ("max_invalid_percent", Plain),
    ("min_rules", Plain),
    ("min_share_percent", Plain),
    ("max_compiled_bytes", Plain),
    ("max_count_drift_percent", Plain),
    ("source", Table(SOURCE)),
    ("block", Table(ENTRY)),
    ("allow", Table(ENTRY)),
    ("regex", Table(REGEX)),
];

const SOURCE: &[(&str, Class)] = &[
    ("id", Plain),
    ("url", Shown(page)),
    ("path", Hidden),
    ("private", Plain),
    ("action", Plain),
    ("subtree", Plain),
    ("exceptions", Plain),
    ("format", Plain),
    ("refresh_hours", Plain),
    ("max_source_bytes", Plain),
    ("max_invalid_percent", Plain),
    ("min_rules", Plain),
    ("min_share_percent", Plain),
    ("max_compiled_bytes", Plain),
    ("max_count_drift_percent", Plain),
];

const ENTRY: &[(&str, Class)] = &[("name", Plain), ("note", Hidden)];

const REGEX: &[(&str, Class)] = &[
    ("pattern", Hidden),
    ("action", Plain),
    ("qtype", Plain),
    ("invert", Plain),
    ("mode", Plain),
    ("block_v4", Plain),
    ("block_v6", Plain),
    ("groups", Plain),
    ("note", Hidden),
];

const CLIENTS: &[(&str, Class)] = &[("client", Table(CLIENT)), ("group", Table(GROUP))];

const CLIENT: &[(&str, Class)] = &[
    ("name", Plain),
    ("addresses", Plain),
    ("subnets", Plain),
    ("arrived_on", Plain),
    ("group", Plain),
];

const GROUP: &[(&str, Class)] = &[
    ("name", Plain),
    ("sources", Plain),
    ("blocking", Plain),
    ("allow", Plain),
    ("block", Plain),
    ("mode", Plain),
    ("block_v4", Plain),
    ("block_v6", Plain),
    ("cname_blocking", Plain),
    ("canary", Plain),
    ("private_relay", Plain),
];

const ZONE: &[(&str, Class)] = &[
    ("name", Plain),
    ("kind", Plain),
    ("enabled", Plain),
    // An encrypted primary holds a name and a pin, so only a plain address stays.
    ("primaries", Shown(address)),
    ("dnssec", Plain),
    ("rebind_protection", Plain),
    ("update", Table(UPDATE)),
    ("default_ttl", Plain),
    ("ns_ttl", Plain),
    ("record_expiry", Plain),
    ("serial", Plain),
    ("query_from", Plain),
    ("notify", Plain),
    ("notify_key", Hidden),
    ("notify_from", Plain),
    ("primary_key", Hidden),
    ("primary_pins", Hidden),
    ("primary_client_certificate", Hidden),
    ("min_refresh", Plain),
    ("max_refresh", Plain),
    ("min_retry", Plain),
    ("max_retry", Plain),
    ("zonemd", Plain),
    ("catalog", Plain),
    // The names of the groups of a catalog are free text, and a catalog of somebody else gives them.
    ("catalog_groups", Hidden),
    ("catalog_leaving", Plain),
    ("catalog_epoch", Plain),
    ("member_names", Plain),
    ("max_members", Plain),
    ("transfer", Hidden),
    ("signing", Table(SIGNING)),
    ("member", Table(MEMBER)),
    ("group", Table(MEMBER)),
    ("member_of", Plain),
    ("member_label", Hidden),
    ("member_groups", Hidden),
];

const MEMBER: &[(&str, Class)] = &[
    ("name", Hidden),
    ("take", Plain),
    ("primaries", Shown(address)),
    ("query_from", Plain),
    ("notify", Plain),
    ("notify_key", Hidden),
    ("notify_from", Plain),
    ("primary_key", Hidden),
    ("primary_pins", Hidden),
    ("primary_client_certificate", Hidden),
    ("min_refresh", Plain),
    ("max_refresh", Plain),
    ("min_retry", Plain),
    ("max_retry", Plain),
    ("enabled", Plain),
    ("zonemd", Plain),
    ("dnssec", Plain),
    ("rebind_protection", Plain),
    // The type takes any table here, and a check refuses it later.
    ("update", Hidden),
    ("default_ttl", Plain),
    ("ns_ttl", Plain),
    ("record_expiry", Plain),
    ("serial", Plain),
    ("transfer", Hidden),
];

const SIGNING: &[(&str, Class)] = &[
    ("enabled", Plain),
    ("algorithm", Plain),
    ("split_keys", Plain),
    ("denial", Plain),
    ("signature_days", Plain),
    ("zsk_days", Plain),
];

const UPDATE: &[(&str, Class)] = &[
    ("allow", Table(UPDATE_ALLOW)),
    ("aging", Table(AGING)),
    ("forward", Table(UPDATE_FORWARD)),
];

const UPDATE_ALLOW: &[(&str, Class)] = &[
    ("from", Plain),
    ("key", Hidden),
    ("names", Plain),
    ("types", Plain),
    ("udp", Plain),
];

const UPDATE_FORWARD: &[(&str, Class)] = &[("from", Plain), ("key", Hidden)];

const AGING: &[(&str, Class)] = &[("no_refresh_interval", Plain), ("refresh_interval", Plain)];
