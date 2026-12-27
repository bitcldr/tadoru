//! The input of the fuzz target `debug_bundle_config`, and what it holds the settings of a bug
//! report to. The target and `tests/regressions.rs` share this file, so a replay under `cargo test`
//! checks what the fuzzer checks.
//!
//! An input is a first byte that picks the file, modulo 6: `node.toml`, `server.toml`,
//! `blocking.toml`, `clients.toml`, the `zone.toml` of one zone or `sign-in.toml`. The rest is the text
//! of the file.
//! Bytes that are not UTF-8 are no input. The seeds come from
//! `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p settings seeds`.
//!
//! What the settings must hold:
//!
//! - `settings::shareable` never panics on the text.
//! - Each text of its two answers is made of the words of a list here, of stand-ins, of addresses
//!   that are the same on every network, and of numbers. The list is written by hand and does not
//!   come from the rows, so a rule that copies a text of the file meets it.
//! - Each key of an answer, and of the place of a refusal, is one of a list here.
//! - The answer says that the file is refused exactly where the server refuses it, at the same line,
//!   and that it has no settings there alone: `settings::check_file` for a change, and
//!   `settings::check_file_of_running` for the configuration that runs.
//!
//! It does not hold the rule of each setting: a stand-in passes in the place of a count. The tests of
//! each row do that.

use std::path::Path;

use settings::error::ConfigError;
use settings::shareable::{Judged, StandIns, shared_check, shared_settings};

/// The config root of each input. It is not there, so the path of a list finds nothing.
const ROOT: &str = "/tadoru-fuzz-no-such-root";

/// The files, by the first byte of an input. The folder of the zone is a word that no answer holds.
pub const FILES: [&str; 6] = [
    "node.toml",
    "server.toml",
    "blocking.toml",
    "clients.toml",
    "zones/sentinel-id/zone.toml",
    "sign-in.toml",
];

/// Every word that an answer can hold.
const WORDS: &[&str] = &[
    "*",
    ".",
    "/dns-query",
    "/run/systemd/timesync/synchronized",
    "X-Forwarded-For",
    "abp",
    "accounts",
    "acme",
    "address",
    "all",
    "allow",
    "auto",
    "block",
    "blocklists",
    "catalog",
    "date",
    "debug",
    "default",
    "disabled",
    "disk",
    "dns-01",
    "ecdsap256sha256",
    "ed25519",
    "enabled",
    "error",
    "forward",
    "forwarders",
    "global",
    "hostmaster",
    "http-01",
    "increment",
    "info",
    "insecure",
    "json",
    "letsencrypt",
    "letsencrypt-staging",
    "local_root",
    "memory",
    "nodata",
    "not set",
    "nsec",
    "nsec3",
    "nxdomain",
    "off",
    "other",
    "preferred",
    "primary",
    "recurse",
    "relaxed",
    "require",
    "rsasha256",
    "secondary",
    "secondary_catalog",
    "set",
    "source",
    "strict",
    "stub",
    "text",
    "tls-alpn-01",
    "trace",
    "trusted",
    "unixtime",
    "updates",
    "validate",
    "verify",
    "warn",
    "zero",
    "blocking.toml",
    "clients.toml",
    "node.toml",
    "server.toml",
    "sign-in.toml",
    "zone.toml",
    "basic",
    "email",
    "groups",
    "mapped",
    "offline_access",
    "openid",
    "phone",
    "post",
    "profile",
    "roles",
    "",
];

const LABELS: [&str; 16] = [
    "client",
    "device",
    "group",
    "host",
    "key",
    "linklocal4",
    "linklocal6",
    "list",
    "loopback4",
    "member-group",
    "private4",
    "private6",
    "public4",
    "public6",
    "shared4",
    "zone",
];

/// The addresses that go out as they are. A range has its length in the text.
const KNOWN: [&str; 16] = [
    "0.0.0.0",
    "::",
    "127.0.0.1",
    "::1",
    "0.0.0.0/0",
    "::/0",
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "fe80::/10",
    "fc00::/7",
    "2000::/3",
    "64:ff9b::/96",
];

/// Every key that an answer can hold: those of the raw types and those of the answers themselves.
const KEYS: &str = "\
    acme_challenge acme_contact acme_directory acme_dns01_skip acme_http_listen acme_names \
    acme_terms_agreed action addresses advertise_encrypted aggressive_nsec aging algorithm allow \
    allow_recursion answer_ttl_seconds api_client_header api_listen api_trust arrived_on audit \
    block block_report block_v4 block_v6 blocking bypass cache_bytes cache_snapshot_minutes canary \
    case_randomization catalog catalog_epoch catalog_groups catalog_leaving client client_auth \
    client_certificate client_id clock_grace_minutes clock_grace_names clock_synchronized_file \
    cname_blocking console_http3 console_listen console_url default_ttl delegation_bytes denial \
    denial_without_soa_ttl dnssec dnssec_sha1 dnssec_validation ecs_accept ecs_exclude ecs_network \
    ecs_send ecs_trust edns_answer_payload edns_upstream_payload enabled encrypted \
    encrypted_allow_recursion exceptions exclude_ports expire failure_ttl file format forward \
    forwarder_concurrency forwarder_retries forwarder_timeout_ms forwarders from group groups \
    groups_claim hedge http3_listen http_client_header http_help_page http_listen http_path \
    http_socket http_trust https_listen id invert ipv6 issuer keep_days keep_one_row_in key kind \
    lame_interval_minutes latency_alpha left_out line listen local_zones log_file_days \
    log_file_mib log_format log_level log_local_time log_resolution_errors max_compiled_bytes \
    max_concurrent_resolutions max_count_drift_percent max_invalid_percent max_members max_refresh \
    max_retries max_retry max_source_bytes maximum_ttl member member_groups member_label \
    member_names member_of metadata_url metrics_listen min_refresh min_refresh_minutes min_retry \
    min_rules min_share_percent minimum minimum_ttl mode name name_server names \
    negative_trust_anchor no_refresh_interval note notify notify_from notify_key ns_ttl oidc \
    outbound_addresses outbound_proxy outbound_proxy_bypass outbound_proxy_for outbound_proxy_user \
    outside_login_days path pattern prefetch_minimum_ttl prefetch_trigger_percent primaries \
    primary_client_certificate primary_key primary_pins private private_relay probe \
    proxy_protocol_from qname_minimization qtype query_from quic_backlog quic_idle_timeout_seconds \
    quic_listen quic_max_streams rate_bypass rate_connections rate_prefix rate_queries_per_minute \
    rate_resolutions_in_flight rate_resolutions_per_minute rate_stranger_answers_per_minute \
    rate_stranger_answers_per_second rate_udp_queries_per_minute rate_window_minutes rebind_allow \
    rebind_inside rebind_nat64 rebind_protection record_expiry recursion_parallel \
    recursion_private_on_global refresh refresh_hours refresh_interval refused regex resolution \
    resolution_deadline_ms responsible retention_days retention_mib retry root_hints rule scopes \
    serial setting settings sign_up signature_days signing soa_ttl source sources split_keys \
    stale_answer_ttl stale_max_wait_ms stale_reset_ttl stale_ttl stats_retention_days \
    store_clients store_names subnets subtree suffix take tcp_backlog tcp_idle_timeout_seconds \
    tcp_read_timeout_seconds tcp_write_timeout_seconds telemetry_memory_mib telemetry_storage \
    tls_certificate_file tls_listen tls_pkcs12_file tls_private_key_file tls_self_signed \
    tls_server_name to transfer types udp udp_receive_buffer_kib udp_send_buffer_kib udp_workers \
    unlisted until update update_check update_prereleases upstream_timeout_ms url zone zonemd \
    zones zsk_days";

const SCHEMES: [&str; 8] = [
    "tcp", "tls", "https", "quic", "h3", "http", "socks5", "other",
];

/// The file and the text that `data` holds, or `None` where it is no input.
pub fn decode(data: &[u8]) -> Option<(&'static str, &str)> {
    let (file, text) = data.split_first()?;
    let file = FILES[usize::from(*file) % FILES.len()];
    Some((file, std::str::from_utf8(text).ok()?))
}

fn number(text: &str) -> bool {
    text.len() <= 10 && !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

fn stand_in(text: &str) -> bool {
    text.rsplit_once('-')
        .is_some_and(|(label, at)| LABELS.contains(&label) && number(at))
}

/// An address or a host: a stand-in or a known address, with the link, the port, the length of the
/// range and the device that it can have.
fn address(text: &str) -> bool {
    let text = text.strip_prefix('!').unwrap_or(text);
    let text = match text.split_once('@') {
        Some((text, device)) if stand_in(device) => text,
        Some(_) => return false,
        None => text,
    };
    let whole = |text: &str| {
        let text = match text.split_once('%') {
            Some((text, scope)) if stand_in(scope) => text,
            Some(_) => return false,
            None => text,
        };
        stand_in(text) || KNOWN.contains(&text)
    };
    // A known address in brackets has the number of its link and its port after them.
    let bracketed = |text: &str| {
        let Some((known, rest)) = text.strip_prefix('[').and_then(|text| text.split_once(']'))
        else {
            return false;
        };
        let (scope, port) = rest.split_once(':').unwrap_or((rest, "0"));
        KNOWN.contains(&known)
            && (scope.is_empty() || scope.strip_prefix('%').is_some_and(stand_in))
            && number(port)
    };
    bracketed(text)
        || whole(text)
        || text
            .rsplit_once([':', '/'])
            .is_some_and(|(text, at)| whole(text) && number(at))
}

fn place(text: &str) -> bool {
    let Some((scheme, rest)) = text.split_once("://") else {
        return false;
    };
    let (host, listed) = match rest.split_once(" (") {
        Some((host, listed)) => (host, listed.strip_suffix(')')),
        None => (rest, Some("::")),
    };
    SCHEMES.contains(&scheme)
        && address(host)
        && listed.is_some_and(|listed| listed.split(", ").all(address))
}

/// Two lengths of prefixes.
fn pair(text: &str) -> bool {
    text.split_once('/')
        .is_some_and(|(four, six)| number(four) && number(six))
}

/// A record type by its mnemonic or its number. No name of a file reads as one: the list of the
/// mnemonics is closed.
fn record_type(text: &str) -> bool {
    dns_proto::RecordType::parse(text).is_some_and(|known| known.to_string() == text)
}

/// The place of a refusal: keys, each with the number of an entry.
fn setting(text: &str) -> bool {
    text.split('.').all(|part| {
        let key = match part.strip_suffix(']').and_then(|part| part.split_once('[')) {
            Some((key, at)) if !at.is_empty() && at.bytes().all(|byte| byte.is_ascii_digit()) => {
                key
            }
            Some(_) => return false,
            None => part,
        };
        known_key(key)
    })
}

fn known_key(key: &str) -> bool {
    KEYS.split(' ').any(|known| known == key)
}

/// Each key and each text of `value` is one that an answer can hold.
fn hold(value: &serde_json::Value) {
    match value {
        serde_json::Value::String(text) => assert!(
            WORDS.contains(&text.as_str())
                || pair(text)
                || address(text)
                || place(text)
                || record_type(text),
            "{text:?} went out"
        ),
        serde_json::Value::Array(entries) => entries.iter().for_each(hold),
        serde_json::Value::Object(fields) => {
            for (key, value) in fields {
                assert!(known_key(key), "the key {key:?} went out");
                match (key.as_str(), value) {
                    ("setting", serde_json::Value::String(text)) => {
                        assert!(text == "other" || setting(text), "{text:?} went out");
                    }
                    // The rules of a refusal are names that the program holds.
                    ("rule", serde_json::Value::String(rule)) => assert!(
                        ["expiry-past-on", "expiry-held", "apex-ns-expiry"]
                            .contains(&rule.as_str()),
                        "{rule:?} went out"
                    ),
                    (_, value) => hold(value),
                }
            }
        }
        _ => {}
    }
}

/// Whether the file `file` with the text `text` shows its settings as a change, after holding the
/// rules above for both judges. A broken rule panics.
pub fn check(file: &str, text: &str) -> bool {
    let path = Path::new(ROOT).join(file);
    let running = settings::check_file_of_running(&path, text);
    judged(file, text, Judged::Running, running);
    judged(
        file,
        text,
        Judged::Change,
        settings::check_file(&path, text),
    )
}

/// Hold both answers for `judged` to `alone`, what the server says of the file.
fn judged(file: &str, text: &str, judged: Judged, alone: Result<(), ConfigError>) -> bool {
    let files = [(file, text)];
    let mut stand_ins = StandIns::default();
    let root = Path::new(ROOT);
    let settings = shared_settings(root, &files, judged, &mut stand_ins);
    let checks = shared_check(root, &files, judged, &mut stand_ins);
    hold(&serde_json::to_value(&settings).expect("settings as JSON"));
    hold(&serde_json::to_value(&checks).expect("checks as JSON"));

    let [checked] = checks.as_slice() else {
        panic!("one file has {} checks", checks.len());
    };
    assert_eq!(checked.refused.is_some(), alone.is_err(), "{alone:?}");
    if let (Some(refused), Err(alone)) = (&checked.refused, &alone) {
        assert_eq!(refused.line, alone.line, "{alone:?}");
    }
    let shown = settings
        .iter()
        .find(|shown| shown.file == checked.file)
        .is_some_and(|shown| shown.settings.is_some());
    assert_eq!(shown, alone.is_ok(), "{alone:?}");
    shown
}
