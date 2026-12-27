//! The checks of `Node::validate_held`, one for each rule, each a named step. The function calls
//! them in the order in which they refuse, so of two faults in one file the first of them is the
//! one that is reported.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use tadoru_core::ListenEntry;
use tadoru_core::login_provider::HttpsUrl;

use crate::check;
use crate::error::ConfigError;
use crate::node::{
    API_PORT, CONSOLE_PORT, DEVELOPMENT_PORT, HTTP_PORT, HTTP3_PORT, HTTPS_PORT, METRICS_PORT,
    Node, QUIC_PORT, TlsFiles, Workers, absolute_path, client_ranges, excluded_ports, grace_names,
    header_name, http_proxies, listen_entries, listener_addresses, node_name, not_on_plain_port,
    overlaps, proxy_sources, recursion_list, self_signed_beside, server_name, source_addresses,
    tls_addresses, trusted_proxies, url_path, witness_file,
};
use crate::raw;

/// A number with a range and a default: the default where the file says nothing, and the range
/// where it does.
fn ranged(
    file: &Path,
    setting: &str,
    value: Option<u32>,
    default: u32,
    range: (u32, u32),
    unit: &str,
) -> Result<u32, ConfigError> {
    match value {
        None => Ok(default),
        Some(value) => check::in_range(file, setting, value, range, unit),
    }
}

/// A list of ranges of clients, or the default where the file writes none.
fn listed<T>(
    raw: Option<Vec<String>>,
    default: T,
    read: impl FnOnce(&[String]) -> Result<T, ConfigError>,
) -> Result<T, ConfigError> {
    match raw {
        None => Ok(default),
        Some(entries) => read(&entries),
    }
}

pub(super) fn name(
    raw: Option<String>,
    file: &Path,
    defaults: &Node,
) -> Result<Option<String>, ConfigError> {
    match raw {
        None => Ok(defaults.name.clone()),
        Some(text) => Ok(Some(node_name(file, text)?)),
    }
}

pub(super) fn listen(
    raw: Option<Vec<String>>,
    file: &Path,
    defaults: &Node,
) -> Result<Vec<ListenEntry>, ConfigError> {
    match raw {
        None => Ok(defaults.listen.clone()),
        Some(entries) => {
            // No other list is read before it, so it meets none.
            let listen = listen_entries(file, "listen", &entries, DEVELOPMENT_PORT, &[], "UDP")?;
            check::not_empty(
                file,
                "listen",
                &listen,
                "A server that listens nowhere answers nobody. Remove the \
                 setting to use the default, or name an address",
            )?;
            Ok(listen)
        }
    }
}

pub(super) fn tls_listen(
    raw: Option<Vec<String>>,
    file: &Path,
    defaults: &Node,
    listen_at: &[SocketAddr],
) -> Result<Vec<ListenEntry>, ConfigError> {
    match raw {
        None => Ok(defaults.tls_listen.clone()),
        Some(entries) => tls_addresses(file, &entries, listen_at),
    }
}

/// One TCP port serves one protocol, so each list is checked against the lists read
/// before it, and the refusal names the one it collides with.
pub(super) fn https_listen(
    raw: Option<Vec<String>>,
    file: &Path,
    defaults: &Node,
    listen_at: &[SocketAddr],
    tls_at: &[SocketAddr],
) -> Result<Vec<ListenEntry>, ConfigError> {
    match raw {
        None => Ok(defaults.https_listen.clone()),
        Some(entries) => listen_entries(
            file,
            "https_listen",
            &entries,
            HTTPS_PORT,
            &[("listen", listen_at), ("tls_listen", tls_at)],
            "TCP",
        ),
    }
}

pub(super) fn http_listen(
    raw: Option<Vec<String>>,
    file: &Path,
    defaults: &Node,
    listen_at: &[SocketAddr],
    tls_at: &[SocketAddr],
    https_at: &[SocketAddr],
) -> Result<Vec<ListenEntry>, ConfigError> {
    match raw {
        None => Ok(defaults.http_listen.clone()),
        Some(entries) => listen_entries(
            file,
            "http_listen",
            &entries,
            HTTP_PORT,
            &[
                ("listen", listen_at),
                ("tls_listen", tls_at),
                ("https_listen", https_at),
            ],
            "TCP",
        ),
    }
}

/// The addresses of the four TCP lists of DNS, as read.
pub(super) struct Tcp<'a> {
    pub listen: &'a [SocketAddr],
    pub tls: &'a [SocketAddr],
    pub https: &'a [SocketAddr],
    pub http: &'a [SocketAddr],
}

/// The two doors of the API are TCP, and one port serves one of them. So a door meets every
/// TCP list of DNS, and the other door.
pub(super) fn console_listen(
    raw: Option<Vec<String>>,
    file: &Path,
    defaults: &Node,
    tcp: &Tcp<'_>,
) -> Result<Vec<SocketAddr>, ConfigError> {
    match raw {
        None => Ok(defaults.console_listen.clone()),
        Some(entries) => listener_addresses(
            file,
            "console_listen",
            &entries,
            CONSOLE_PORT,
            &[
                ("listen", tcp.listen),
                ("tls_listen", tcp.tls),
                ("https_listen", tcp.https),
                ("http_listen", tcp.http),
            ],
            "TCP",
        ),
    }
}

pub(super) fn api_listen(
    raw: Option<raw::AddressList>,
    file: &Path,
    defaults: &Node,
    tcp: &Tcp<'_>,
    console_listen: &[SocketAddr],
) -> Result<Vec<SocketAddr>, ConfigError> {
    match raw {
        None => Ok(defaults.api_listen.clone()),
        Some(raw::AddressList(entries)) => listener_addresses(
            file,
            "api_listen",
            &entries,
            API_PORT,
            &[
                ("listen", tcp.listen),
                ("tls_listen", tcp.tls),
                ("https_listen", tcp.https),
                ("http_listen", tcp.http),
                ("console_listen", console_listen),
            ],
            "TCP",
        ),
    }
}

pub(super) fn api_trust(
    raw: Option<Vec<String>>,
    file: &Path,
    defaults: &Node,
    held: crate::Held,
) -> Result<tadoru_core::AccessList, ConfigError> {
    match raw {
        None => Ok(defaults.api_trust.clone()),
        Some(entries) => trusted_proxies(file, &entries, held),
    }
}

pub(super) fn api_client_header(
    raw: Option<String>,
    file: &Path,
    defaults: &Node,
) -> Result<String, ConfigError> {
    match raw {
        None => Ok(defaults.api_client_header.clone()),
        Some(name) => header_name(file, "api_client_header", name),
    }
}

/// One UDP port serves one protocol as well. `listen` holds UDP on every entry, and the two
/// QUIC lists hold UDP alone, so they meet `listen` and each other, never `tls_listen`.
pub(super) fn quic_listen(
    raw: Option<Vec<String>>,
    file: &Path,
    defaults: &Node,
    listen_at: &[SocketAddr],
) -> Result<Vec<ListenEntry>, ConfigError> {
    match raw {
        None => Ok(defaults.quic_listen.clone()),
        Some(entries) => {
            let quic = listen_entries(
                file,
                "quic_listen",
                &entries,
                QUIC_PORT,
                &[("listen", listen_at)],
                "UDP",
            )?;
            not_on_plain_port(file, "quic_listen", &quic, "DNS over QUIC", QUIC_PORT)?;
            Ok(quic)
        }
    }
}

pub(super) fn http3_listen(
    raw: Option<Vec<String>>,
    file: &Path,
    defaults: &Node,
    listen_at: &[SocketAddr],
    quic_at: &[SocketAddr],
) -> Result<Vec<ListenEntry>, ConfigError> {
    match raw {
        None => Ok(defaults.http3_listen.clone()),
        Some(entries) => listen_entries(
            file,
            "http3_listen",
            &entries,
            HTTP3_PORT,
            &[("listen", listen_at), ("quic_listen", quic_at)],
            "UDP",
        ),
    }
}

pub(super) fn quic_idle_timeout_seconds(
    raw: Option<u32>,
    file: &Path,
    defaults: &Node,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "quic_idle_timeout_seconds",
        raw,
        defaults.quic_idle_timeout_seconds,
        Node::QUIC_IDLE_SECONDS,
        " seconds",
    )
}

pub(super) fn quic_max_streams(
    raw: Option<u32>,
    file: &Path,
    defaults: &Node,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "quic_max_streams",
        raw,
        defaults.quic_max_streams,
        Node::QUIC_STREAMS,
        "",
    )
}

pub(super) fn quic_backlog(
    raw: Option<u32>,
    file: &Path,
    defaults: &Node,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "quic_backlog",
        raw,
        defaults.quic_backlog,
        Node::QUIC_BACKLOG,
        "",
    )
}

pub(super) fn tcp_idle_timeout_seconds(
    raw: Option<u32>,
    file: &Path,
    defaults: &Node,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "tcp_idle_timeout_seconds",
        raw,
        defaults.tcp_idle_timeout_seconds,
        Node::TCP_IDLE_SECONDS,
        " seconds",
    )
}

pub(super) fn tcp_read_timeout_seconds(
    raw: Option<u32>,
    file: &Path,
    defaults: &Node,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "tcp_read_timeout_seconds",
        raw,
        defaults.tcp_read_timeout_seconds,
        Node::TCP_STEP_SECONDS,
        " seconds",
    )
}

pub(super) fn tcp_write_timeout_seconds(
    raw: Option<u32>,
    file: &Path,
    defaults: &Node,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "tcp_write_timeout_seconds",
        raw,
        defaults.tcp_write_timeout_seconds,
        Node::TCP_STEP_SECONDS,
        " seconds",
    )
}

pub(super) fn tcp_backlog(
    raw: Option<u32>,
    file: &Path,
    defaults: &Node,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "tcp_backlog",
        raw,
        defaults.tcp_backlog,
        Node::TCP_BACKLOG,
        "",
    )
}

/// The size of a buffer of UDP, or none where the file names none.
pub(super) fn udp_buffer_kib(
    setting: &str,
    raw: Option<u32>,
    file: &Path,
) -> Result<Option<u32>, ConfigError> {
    raw.map(|kib| check::in_range(file, setting, kib, Node::UDP_BUFFER_KIB, " KiB"))
        .transpose()
}

pub(super) fn tls_server_name(
    raw: Option<String>,
    file: &Path,
    defaults: &Node,
) -> Result<Option<dns_proto::Name<'static>>, ConfigError> {
    match raw {
        None => Ok(defaults.tls_server_name.clone()),
        Some(text) => Ok(Some(server_name(file, &text)?)),
    }
}

pub(super) fn http_path(
    raw: Option<String>,
    file: &Path,
    defaults: &Node,
) -> Result<String, ConfigError> {
    match raw {
        None => Ok(defaults.http_path.clone()),
        Some(path) => url_path(file, path),
    }
}

pub(super) fn http_trust(
    raw: Option<Vec<String>>,
    file: &Path,
    defaults: &Node,
    held: crate::Held,
) -> Result<tadoru_core::AccessList, ConfigError> {
    match raw {
        None => Ok(defaults.http_trust.clone()),
        Some(entries) => http_proxies(file, &entries, held),
    }
}

pub(super) fn http_client_header(
    raw: Option<String>,
    file: &Path,
    defaults: &Node,
) -> Result<String, ConfigError> {
    match raw {
        None => Ok(defaults.http_client_header.clone()),
        Some(name) => header_name(file, "http_client_header", name),
    }
}

/// The setting of each refusal of a certificate that the server makes is tls_self_signed,
/// so the console puts the words under that input. Before the checks of
/// the PEM pair, so one PEM file alone beside it reads as two sources.
pub(super) fn tls_self_signed(
    raw: Option<bool>,
    file: &Path,
    default: bool,
    pem_named: bool,
    pkcs12_named: bool,
) -> Result<bool, ConfigError> {
    let tls_self_signed = raw.unwrap_or(default);
    if tls_self_signed && pem_named {
        return Err(self_signed_beside(
            file,
            "tls_certificate_file or tls_private_key_file names a PEM file",
        ));
    }
    if tls_self_signed && pkcs12_named {
        return Err(self_signed_beside(
            file,
            "tls_pkcs12_file names a PKCS #12 file",
        ));
    }
    Ok(tls_self_signed)
}

pub(super) fn tls_pkcs12_file(
    raw: Option<String>,
    file: &Path,
    pem_named: bool,
) -> Result<Option<PathBuf>, ConfigError> {
    match raw {
        None => Ok(None),
        Some(_) if pem_named => Err(ConfigError::invalid(
            file,
            "tls_pkcs12_file",
            "names a PKCS #12 file, and tls_certificate_file or tls_private_key_file \
             names a PEM file. One certificate serves every name, so name the PEM files \
             or tls_pkcs12_file, not both",
        )),
        Some(path) => Ok(Some(absolute_path(file, "tls_pkcs12_file", &path)?)),
    }
}

pub(super) fn tls_files(
    certificate: Option<String>,
    private_key: Option<String>,
    file: &Path,
) -> Result<Option<TlsFiles>, ConfigError> {
    match (certificate, private_key) {
        (None, None) => Ok(None),
        (Some(certificate), Some(private_key)) => Ok(Some(TlsFiles {
            certificate: absolute_path(file, "tls_certificate_file", &certificate)?,
            private_key: absolute_path(file, "tls_private_key_file", &private_key)?,
        })),
        (Some(_), None) => Err(ConfigError::invalid(
            file,
            "tls_private_key_file",
            "is missing, and tls_certificate_file names a certificate. A certificate \
             serves only with its key, so name both or neither",
        )),
        (None, Some(_)) => Err(ConfigError::invalid(
            file,
            "tls_certificate_file",
            "is missing, and tls_private_key_file names a key. A key serves only with \
             its certificate, so name both or neither",
        )),
    }
}

pub(super) fn self_signed_beside_acme(
    file: &Path,
    tls_self_signed: bool,
    acme: &crate::certificate::AcmeSettings,
) -> Result<(), ConfigError> {
    if tls_self_signed && !acme.names.is_empty() {
        return Err(self_signed_beside(
            file,
            "acme_names names a certificate to order",
        ));
    }
    Ok(())
}

/// The setting of the refusal is tls_pkcs12_file, as beside a PEM file, so the console puts
/// the words under that input.
pub(super) fn pkcs12_beside_acme(
    file: &Path,
    tls_pkcs12_file: Option<&PathBuf>,
    acme: &crate::certificate::AcmeSettings,
) -> Result<(), ConfigError> {
    if tls_pkcs12_file.is_some() && !acme.names.is_empty() {
        return Err(ConfigError::invalid(
            file,
            "tls_pkcs12_file",
            "names a PKCS #12 file, and acme_names names a certificate to order. One \
             certificate serves every name, so name tls_pkcs12_file or acme_names, not both",
        ));
    }
    Ok(())
}

/// Which of the lists name an address: the answer of ACME to the listeners of this node.
pub(super) struct Reach<'a> {
    pub tls: &'a [ListenEntry],
    pub https: &'a [ListenEntry],
    pub quic: &'a [ListenEntry],
    pub http3: &'a [ListenEntry],
    pub console: &'a [SocketAddr],
    pub api: &'a [SocketAddr],
}

pub(super) fn acme(
    file: &Path,
    settings: &crate::certificate::AcmeSettings,
    files: Option<&'static str>,
    reach: &Reach<'_>,
) -> Result<Option<crate::certificate::Acme>, ConfigError> {
    crate::certificate::active(
        file,
        settings,
        files,
        &crate::certificate::Listeners {
            tls_over_tcp: !reach.tls.is_empty() || !reach.https.is_empty(),
            any_tls: !reach.tls.is_empty()
                || !reach.https.is_empty()
                || !reach.quic.is_empty()
                || !reach.http3.is_empty()
                || !reach.console.is_empty()
                || !reach.api.is_empty(),
            door_on_443: reach
                .console
                .iter()
                .chain(reach.api)
                .copied()
                .find(|door| door.port() == HTTPS_PORT),
        },
    )
}

/// An encrypted listener needs a certificate, and the refusal names the first that has none.
pub(super) fn certificate_for_listeners(
    file: &Path,
    certified: bool,
    lists: [(&str, &[SocketAddr], &str); 6],
) -> Result<(), ConfigError> {
    for (setting, addresses, protocol) in lists {
        if !addresses.is_empty() && !certified {
            return Err(ConfigError::invalid(
                file,
                setting,
                format!(
                    "names an address, and {protocol} needs a certificate. Name \
                     tls_certificate_file and tls_private_key_file, tls_pkcs12_file, \
                     acme_names, or tls_self_signed = true"
                ),
            ));
        }
    }
    Ok(())
}

/// A host name with no encrypted listener names nothing a client can reach, so the entry
/// would do nothing. The doors of the console and of the API count, because the name is the
/// name of the certificate that the server makes for those doors. Discovery reads the four
/// DNS lists alone, so a node with only those doors advertises nothing.
pub(super) fn tls_server_name_is_reachable(
    file: &Path,
    tls_server_name: Option<&dns_proto::Name<'static>>,
    reach: &Reach<'_>,
) -> Result<(), ConfigError> {
    if tls_server_name.is_some()
        && reach.tls.is_empty()
        && reach.https.is_empty()
        && reach.quic.is_empty()
        && reach.http3.is_empty()
        && reach.console.is_empty()
        && reach.api.is_empty()
    {
        return Err(ConfigError::invalid(
            file,
            "tls_server_name",
            "names a host, and this node has no encrypted listener for a client to reach by \
             it. Add an address to tls_listen, https_listen, quic_listen, http3_listen, \
             console_listen or api_listen, or delete the entry",
        ));
    }
    Ok(())
}

/// An empty list is a decision and a missing line is not, the same rule the two
/// endpoints below follow. `allow_recursion = []` resolves for nobody, which is a server
/// an operator still uses for its own zones.
pub(super) fn allow_recursion(
    raw: Option<Vec<String>>,
    file: &Path,
    defaults: &Node,
) -> Result<tadoru_core::Recursion, ConfigError> {
    listed(raw, defaults.recursion.clone(), |entries| {
        recursion_list(file, "allow_recursion", entries)
    })
}

pub(super) fn encrypted_allow_recursion(
    raw: Option<Vec<String>>,
    file: &Path,
    defaults: &Node,
) -> Result<tadoru_core::Recursion, ConfigError> {
    listed(raw, defaults.encrypted_recursion.clone(), |entries| {
        recursion_list(file, "encrypted_allow_recursion", entries)
    })
}

pub(super) fn rate_bypass(
    raw: Option<Vec<String>>,
    file: &Path,
    defaults: &Node,
) -> Result<Vec<dns_proto::IpNet>, ConfigError> {
    listed(raw, defaults.rate_bypass.clone(), |entries| {
        client_ranges(file, "rate_bypass", entries)
    })
}

pub(super) fn ecs_trust(
    raw: Option<Vec<String>>,
    file: &Path,
    defaults: &Node,
) -> Result<Vec<dns_proto::IpNet>, ConfigError> {
    listed(raw, defaults.ecs_trust.clone(), |entries| {
        client_ranges(file, "ecs_trust", entries)
    })
}

pub(super) fn proxy_protocol_from(
    raw: Option<Vec<String>>,
    file: &Path,
    defaults: &Node,
    held: crate::Held,
) -> Result<Vec<dns_proto::IpNet>, ConfigError> {
    listed(raw, defaults.proxy_protocol_from.clone(), |entries| {
        proxy_sources(file, entries, held)
    })
}

/// An empty string turns the endpoint off. That is a value rather than a
/// missing setting: leaving the line out means "the default", and writing
/// an empty string means "I decided: none".
pub(super) fn metrics_listen(
    raw: Option<&str>,
    file: &Path,
    defaults: &Node,
) -> Result<Option<SocketAddr>, ConfigError> {
    match raw {
        None => Ok(defaults.metrics_listen),
        Some("") => Ok(None),
        Some(text) => {
            let address = check::address(file, "metrics_listen", text, METRICS_PORT)?;
            check::not_port_zero(file, "metrics_listen", address)?;
            Ok(Some(address))
        }
    }
}

/// Metrics and DNS on one address is two servers wanting one socket. It
/// fails at startup, and whichever loses the race is the one blamed.
pub(super) fn metrics_not_a_dns_listener(
    file: &Path,
    metrics_listen: Option<SocketAddr>,
    tcp: &Tcp<'_>,
) -> Result<(), ConfigError> {
    if let Some(metrics) = metrics_listen
        && [tcp.listen, tcp.tls, tcp.https, tcp.http]
            .into_iter()
            .flatten()
            .any(|dns| overlaps(*dns, metrics))
    {
        return Err(ConfigError::invalid(
            file,
            "metrics_listen",
            format!("{metrics} is also a DNS listener, and one address serves one of them"),
        ));
    }
    Ok(())
}

/// The metrics endpoint is TCP too, and it can be a wildcard, which holds the port on every
/// address.
pub(super) fn metrics_not_a_door(
    file: &Path,
    metrics_listen: Option<SocketAddr>,
    console_listen: &[SocketAddr],
    api_listen: &[SocketAddr],
) -> Result<(), ConfigError> {
    if let Some(metrics) = metrics_listen
        && let Some((setting, door)) = [
            ("console_listen", console_listen),
            ("api_listen", api_listen),
        ]
        .into_iter()
        .find_map(|(setting, doors)| {
            doors
                .iter()
                .find(|door| overlaps(**door, metrics))
                .map(|door| (setting, *door))
        })
    {
        return Err(ConfigError::invalid(
            file,
            "metrics_listen",
            format!("{metrics} is also in {setting} as {door}, and one address serves one of them"),
        ));
    }
    Ok(())
}

/// The HTTP-01 listener is TCP too, and one port serves one of them. The doors meet it in
/// the check of `acme_http_listen`.
pub(super) fn metrics_not_the_challenge_listener(
    file: &Path,
    metrics_listen: Option<SocketAddr>,
    acme: &crate::certificate::AcmeSettings,
) -> Result<(), ConfigError> {
    if let Some(endpoint) = metrics_listen
        && let Some(taken) = acme
            .http_listen
            .iter()
            .find(|http| overlaps(**http, endpoint))
    {
        return Err(ConfigError::invalid(
            file,
            "metrics_listen",
            format!(
                "{endpoint} is also in acme_http_listen as {taken}, and one address serves one of them"
            ),
        ));
    }
    Ok(())
}

pub(super) fn udp_workers(
    raw: Option<u32>,
    file: &Path,
    defaults: &Node,
) -> Result<Workers, ConfigError> {
    match raw {
        None => Ok(defaults.udp_workers),
        Some(n) => {
            let n = check::in_range(file, "udp_workers", n, Node::WORKERS, "")?;
            Ok(std::num::NonZeroUsize::new(n as usize).map_or(Workers::PerCore, Workers::Fixed))
        }
    }
}

pub(super) fn exclude_ports(
    raw: Option<Vec<raw::PortEntry>>,
    file: &Path,
) -> Result<Vec<std::ops::RangeInclusive<u16>>, ConfigError> {
    match raw {
        None => Ok(Vec::new()),
        Some(entries) => excluded_ports(file, &entries),
    }
}

pub(super) fn outbound_addresses(
    raw: Option<Vec<String>>,
    file: &Path,
    defaults: &Node,
) -> Result<Vec<std::net::IpAddr>, ConfigError> {
    listed(raw, defaults.outbound_addresses.clone(), |entries| {
        source_addresses(file, entries)
    })
}

pub(super) fn cache_snapshot_minutes(
    raw: Option<u32>,
    file: &Path,
    defaults: &Node,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "cache_snapshot_minutes",
        raw,
        defaults.cache_snapshot_minutes,
        Node::SNAPSHOT_MINUTES,
        " minutes",
    )
}

pub(super) fn clock_grace_names(
    raw: Option<Vec<String>>,
    file: &Path,
    defaults: &Node,
) -> Result<Vec<dns_proto::Name<'static>>, ConfigError> {
    listed(raw, defaults.clock_grace_names.clone(), |entries| {
        grace_names(file, entries)
    })
}

pub(super) fn clock_grace_minutes(
    raw: Option<u32>,
    file: &Path,
    defaults: &Node,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "clock_grace_minutes",
        raw,
        defaults.clock_grace_minutes,
        Node::GRACE_MINUTES,
        " minutes",
    )
}

pub(super) fn clock_synchronized_file(
    raw: Option<String>,
    file: &Path,
    defaults: &Node,
) -> Result<Option<PathBuf>, ConfigError> {
    match raw {
        None => Ok(defaults.clock_synchronized_file.clone()),
        Some(text) => witness_file(file, &text),
    }
}

pub(super) fn log_level(
    raw: Option<&str>,
    file: &Path,
    defaults: &Node,
) -> Result<crate::LogLevel, ConfigError> {
    match raw {
        None => Ok(defaults.log_level),
        Some(word) => crate::LogLevel::from_word(word).ok_or_else(|| {
            ConfigError::invalid(
                file,
                "log_level",
                format!(
                    "{word:?} is not a level. Write \"error\", \"warn\", \"info\", \"debug\" or \"trace\". \
                     A level for each part of the server is a value of TADORU_LOG alone"
                ),
            )
        }),
    }
}

pub(super) fn log_format(
    raw: Option<&str>,
    file: &Path,
    defaults: &Node,
) -> Result<crate::LogFormat, ConfigError> {
    match raw {
        None => Ok(defaults.log_format),
        Some(word) => crate::LogFormat::from_word(word).ok_or_else(|| {
            ConfigError::invalid(
                file,
                "log_format",
                format!("{word:?} is not a format. Write \"text\" or \"json\""),
            )
        }),
    }
}

pub(super) fn log_file_days(
    raw: Option<u32>,
    file: &Path,
    defaults: &Node,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "log_file_days",
        raw,
        defaults.log_file_days,
        Node::LOG_FILE_DAYS,
        " days",
    )
}

pub(super) fn log_file_mib(
    raw: Option<u32>,
    file: &Path,
    defaults: &Node,
) -> Result<u32, ConfigError> {
    ranged(
        file,
        "log_file_mib",
        raw,
        defaults.log_file_mib,
        Node::LOG_FILE_MIB,
        " MiB",
    )
}

#[cfg(test)]
mod tests;

/// `console_url`, checked. A provider compares the address that a login comes back to by its text, so
/// this server takes the spelling of a browser alone. The refusal repeats no part of the text.
pub(super) fn console_url(raw: Option<&str>, file: &Path) -> Result<Option<HttpsUrl>, ConfigError> {
    let Some(text) = raw else {
        return Ok(None);
    };
    let refuse = |why: String| ConfigError::invalid(file, "console_url", why);
    let url = HttpsUrl::parse(text).map_err(|problem| {
        refuse(format!(
            "is not the address of a console: {problem}. Write the scheme, the host and the port, such \
             as \"https://dns1.lan:5343\""
        ))
    })?;
    if url.origin() != text {
        return Err(refuse(
            "is not written as a browser writes it: https://, the host in lower case and the port alone, \
             with no / at the end and no :443, such as \"https://dns1.lan:5343\". An IPv6 address is in \
             its short form with no part in dots, such as \"https://[::ffff:c000:201]\""
                .to_owned(),
        ));
    }
    Ok(Some(url))
}
