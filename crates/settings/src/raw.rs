//! The shape of the file, before anything is checked.
//!
//! One struct per config file. Every field is `Option`, and every field takes
//! the most permissive type the value can be written as: an address is a
//! `String` here, not a `SocketAddr`.
//!
//! Both choices are the same choice. A missing value and a written-out default
//! must take one path, so defaults are applied in the conversion rather than by
//! `serde`. A bad address must produce a message naming the setting and the
//! entry, and `serde` produces one naming a type. Neither can happen if the raw
//! type already knows what a good value is.
//!
//! `deny_unknown_fields` on each, because a key the server does not know is
//! almost always a typo in a key it does know. Ignoring it means the setting
//! silently does nothing, which is the failure this crate exists to prevent.
//!
//! These types also serialize. The write path of this crate writes a file, not these types, but
//! turning a domain value back into the shape of the file is their job: it is how the test proves
//! the default file names every setting the code has, and it is what the write path needs.

use serde::{Deserialize, Serialize};

// These two types are also what the management API answers with for `GET /api/server`
// and `GET /api/node`, so they carry `ToSchema` and every field carries its range in a
// doc comment. The schema document is generated from the handlers' own types,
// and a reader of it needs the same table the default file has. The
// alternative was a second pair of types in the `api` crate, which is one shape written
// twice and two shapes as soon as somebody adds a setting to one.

/// `node.toml`: what this machine does.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Node {
    /// The name of this node, as a person reads it, such as `dns1`: a label for the console and a
    /// list of nodes, and not an identity. 1 to 63 characters, of ASCII letters, digits, `-`, `_`
    /// and `.`. None by default, and then `GET /api/info` names the host name of the machine.
    pub name: Option<String>,
    /// Where to answer DNS, on UDP and TCP for every entry. An address with a port
    /// after it, or without one to default to 5300. A name, a wildcard address and
    /// port zero are all refused. The default is `["127.0.0.1:5300"]`. On Linux, an
    /// entry can end with `@` and the name of a device or a VRF, such as
    /// `"192.168.1.2:53@eth0"`: its sockets then take only the queries that arrive on
    /// that device, and answer by the routing table of its VRF. A change of the device of
    /// an address that is served, from none, to none or to another, waits for a restart.
    pub listen: Option<Vec<String>>,
    /// Where to answer DNS over TLS, on TCP for every entry. An address with a port after it, or
    /// without one to default to 853. The rules of `listen` apply, the device included, and port
    /// 53 is refused as well. An address and port in `listen` cannot also be here. Empty by
    /// default. A non-empty list needs a certificate: `tls_certificate_file` and
    /// `tls_private_key_file`, or `tls_pkcs12_file`.
    pub tls_listen: Option<Vec<String>>,
    /// The certificate that DNS over TLS presents: a PEM file with the chain, the leaf first. An
    /// absolute path. None by default. It goes with `tls_private_key_file`, and one without the
    /// other is refused.
    pub tls_certificate_file: Option<String>,
    /// The private key of the leaf in `tls_certificate_file`, as a PEM file. An absolute path. None
    /// by default. The server reads the key where it is. Keep the file outside the config root and
    /// the state root: a key file in the config root goes into each revision and into each archive
    /// of a backup, and no passphrase encrypts it there.
    pub tls_private_key_file: Option<String>,
    /// A PKCS #12 file that holds the certificate chain and its key, in place of the two PEM
    /// files: an absolute path. None by default. It cannot go with `tls_certificate_file`,
    /// `tls_private_key_file` or `acme_names`. The server reads it in place, as it reads a key
    /// file: owned by root or the user that runs the server, with no bit for other users and no
    /// group write, and at most 64 KiB. Its password is the secret `tls_pkcs12_password` of the
    /// node, which `PUT /api/node/secrets/tls_pkcs12_password` sets, never this file. Keep the
    /// PKCS #12 file outside the config root and the state root: one that is in the config root
    /// at the first start goes into the revisions and into each archive of a backup, and the
    /// passphrase of the backup does not encrypt it there. Only the password of the file protects the key in it. Where no
    /// password is set, the server tries the empty one.
    pub tls_pkcs12_file: Option<String>,
    /// Whether the server makes a certificate of its own and keeps it in `pki/self-signed/` of
    /// the state root, for a node with no other source, such as one on a private network with no
    /// name in public DNS. `false` by default. It cannot go with `tls_certificate_file`,
    /// `tls_private_key_file`, `tls_pkcs12_file` or `acme_names`. The certificate names
    /// `tls_server_name`, `localhost` and each address of the encrypted listeners and of the doors,
    /// lasts 397 days, and is made again with the same key 30 days before its end, at a change of
    /// those names, and once the clock is trusted. A browser warns at the first visit, and the
    /// health gives its fingerprints to compare.
    pub tls_self_signed: Option<bool>,
    /// The names on the certificate that the server gets and renews from an ACME authority, such
    /// as Let's Encrypt. A host name per entry, up to 100. An IP address and a name written twice
    /// are refused. A wildcard, one `*.` label before a host name, needs `acme_challenge` to be
    /// `"dns-01"`. Empty by default, which turns ACME off. A non-empty list cannot go with
    /// `tls_certificate_file` or `tls_pkcs12_file`, and it needs `acme_terms_agreed` and a TLS
    /// listener.
    pub acme_names: Option<Vec<String>>,
    /// The ACME authority: `"letsencrypt"`, `"letsencrypt-staging"`, or the `https://` URL of a
    /// directory. The default is `"letsencrypt"`.
    pub acme_directory: Option<String>,
    /// Whether you read the terms of the authority and agree to them. `false` by default, and a
    /// non-empty `acme_names` needs `true`.
    pub acme_terms_agreed: Option<bool>,
    /// The `mailto:` addresses of the account at the authority. Empty by default.
    pub acme_contact: Option<Vec<String>>,
    /// How the authority checks that the names are yours. `"http-01"` asks on port 80 of
    /// `acme_http_listen`, and `"tls-alpn-01"` asks on the TLS listeners. `"dns-01"` asks for a TXT
    /// record in a zone of this server, which the server writes and removes. The default is
    /// `"http-01"`.
    pub acme_challenge: Option<String>,
    /// Where to answer the HTTP-01 challenge, on TCP for every entry. An address with a port after
    /// it, or without one to default to 80. The rules of `tls_listen` apply, but an entry takes no
    /// device, and an address and port of another TCP listener cannot also be here. One of
    /// `http_listen` can, and then answers both. Empty by default, and `"http-01"` needs one.
    pub acme_http_listen: Option<Vec<String>>,
    /// The addresses that the wait of dns-01 does not ask, such as the public address of a router
    /// with no NAT loopback, which drops a query from inside to its own public address. IP
    /// addresses with no port, up to 16. Empty by default, and a non-empty list needs
    /// `acme_challenge` to be `"dns-01"`.
    pub acme_dns01_skip: Option<Vec<String>>,
    /// Where to answer DNS over HTTPS, on TCP for every entry, with the certificate of DNS over
    /// TLS. An address with a port after it, or without one to default to 443. The rules of
    /// `listen` apply, the device included. An address and port in `listen`, `tls_listen` or
    /// `http_listen` cannot also be here. Empty by default. A non-empty list needs a certificate:
    /// `tls_certificate_file` and `tls_private_key_file`, or `tls_pkcs12_file`.
    pub https_listen: Option<Vec<String>>,
    /// Where to answer plain HTTP from a reverse proxy that holds the TLS session with the client.
    /// An address with a port after it, or without one to default to 8053. The rules of `listen`
    /// apply, the device included, and an address and port of another listener cannot also be
    /// here, except one of `acme_http_listen`. It answers only the proxies in `http_trust`, and
    /// 403 to anybody else. An address that `acme_http_listen` names too also answers the HTTP-01
    /// challenge, to anybody. Empty by default.
    pub http_listen: Option<Vec<String>>,
    /// Whether to answer plain HTTP from a reverse proxy on `doh.sock`, a Unix socket in the
    /// runtime directory. The file mode of the socket, 0660, decides who connects. `false` by
    /// default.
    pub http_socket: Option<bool>,
    /// The URL path of every HTTP listener. It starts with `/`, holds no `?`, `#` or space, and is
    /// not under `/.well-known/acme-challenge/`, the path of the HTTP-01 challenge. The default is
    /// `"/dns-query"`.
    pub http_path: Option<String>,
    /// The reverse proxies whose client header this server believes, on `https_listen` and
    /// `http_listen`. An address or a subnet per entry, up to 64, and empty by default. An entry
    /// that starts with `!`, such as `!192.168.1.66`, denies its range inside a wider entry, and
    /// the entry with the longest prefix that holds a sender decides. Allow entries that together
    /// hold every public IPv4 address or all of `2000::/4`, such as `0.0.0.0/0` or `2000::/4`, are
    /// refused, whatever the deny entries beside them.
    pub http_trust: Option<Vec<String>>,
    /// The header a trusted proxy names the client in. The server reads the last address of the
    /// last such header. The default is `"X-Forwarded-For"`.
    pub http_client_header: Option<String>,
    /// Whether a browser that opens the path of DNS over HTTPS gets a page that says how to use the
    /// address, rather than an error. A `GET` with no variable `dns`, whose `Accept` prefers
    /// `text/html`, gets it. `true` by default.
    pub http_help_page: Option<bool>,
    /// Where to answer DNS over QUIC, on UDP for every entry, with the certificate of DNS over TLS.
    /// An address with a port after it, or without one to default to 853. The rules of `listen`
    /// apply, the device included, and port 53 is refused as well. An address and port in
    /// `listen` cannot also be here, and one in `tls_listen` can, because that one is TCP. Empty by default. A non-empty list
    /// needs a certificate: `tls_certificate_file` and `tls_private_key_file`, or `tls_pkcs12_file`.
    pub quic_listen: Option<Vec<String>>,
    /// Where to answer DNS over HTTPS on HTTP/3, on UDP for every entry, with the certificate of
    /// DNS over TLS. An address with a port after it, or without one to default to 443. The rules
    /// of `listen` apply, the device included. An address and port in `listen` or `quic_listen`
    /// cannot also be here, and one in `https_listen` can, because that one is TCP. Empty by
    /// default. A non-empty list needs a certificate: `tls_certificate_file` and
    /// `tls_private_key_file`, or `tls_pkcs12_file`.
    pub http3_listen: Option<Vec<String>>,
    /// The idle timeout every QUIC listener announces, in seconds. A connection with no traffic
    /// for this long closes, or sooner where the client announces less. 5 to 300, and 30 by
    /// default.
    pub quic_idle_timeout_seconds: Option<u32>,
    /// How many queries or requests one QUIC connection can have open at once. A client that
    /// wants more waits for one to finish. 1 to 1000, and 100 by default.
    pub quic_max_streams: Option<u32>,
    /// How many connection attempts wait for a QUIC listener to take them. Past it, a new attempt
    /// is dropped with no answer, and the client sends it again. 16 to 4096, and 256 by default.
    pub quic_backlog: Option<u32>,
    /// How long a plain TCP connection can wait for a query, in seconds, before its first one
    /// too. A connection that sends nothing for this long closes. 1 to 300, and 10 by default.
    /// DNS over TLS keeps its own idle wait of 30 seconds.
    pub tcp_idle_timeout_seconds: Option<u32>,
    /// How long the rest of a message over TCP or TLS can take once its length arrived, in
    /// seconds. It closes a client that sends one octet a second to hold a place. 1 to 60, and 10
    /// by default. A long value lets one client hold a place for longer.
    pub tcp_read_timeout_seconds: Option<u32>,
    /// How long one answer over TCP or TLS can take to reach the client, in seconds. A client
    /// that stops reading is closed after it. 1 to 60, and 10 by default.
    pub tcp_write_timeout_seconds: Option<u32>,
    /// How many connections wait for the accept of each TCP listener of DNS: plain TCP, DNS over
    /// TLS, DNS over HTTPS and `http_listen`. Past it the kernel drops a new handshake, and the
    /// client tries again. The kernel cuts it at `net.core.somaxconn` with no word. 16 to 4096,
    /// and 128 by default. A revision applies it to the listeners that run.
    pub tcp_backlog: Option<u32>,
    /// The receive buffer of each UDP socket of a DNS listener, in KiB: each worker of `listen`,
    /// and the sockets of `quic_listen` and `http3_listen`. A burst larger than it is dropped by
    /// the kernel. The kernel caps it at `net.core.rmem_max`. 64 to 65536. None by default, which
    /// keeps the default of the kernel. A revision applies it to the sockets that run.
    pub udp_receive_buffer_kib: Option<u32>,
    /// The send buffer of each UDP socket of a DNS listener, in KiB, as `udp_receive_buffer_kib`.
    /// The kernel caps it at `net.core.wmem_max`. 64 to 65536. None by default, which keeps the
    /// default of the kernel. A revision applies it to the sockets that run.
    pub udp_send_buffer_kib: Option<u32>,
    /// The host name that this node names when a client asks for its encrypted endpoints, at
    /// `_dns.resolver.arpa`. A host name of two labels or more, in any case and with no final dot.
    /// An IP address, a wildcard, and `resolver.arpa` or a name under it are refused. None by
    /// default, which answers that question with no endpoint. A name here needs an address in
    /// `tls_listen`, `https_listen`, `quic_listen`, `http3_listen`, `console_listen` or
    /// `api_listen`. A node with none in the first four answers with no endpoint, whatever the
    /// name.
    pub tls_server_name: Option<String>,
    /// Whether this node answers `_dns.resolver.arpa` with its encrypted endpoints, where
    /// `tls_server_name` names it. `true` by default.
    pub advertise_encrypted: Option<bool>,
    /// Which clients this server resolves for. An address or a subnet per entry, up to 64, and a
    /// query from anywhere else is answered REFUSED. An entry that starts with `!`, such as
    /// `!10.1.0.0/16`, denies its range inside a wider entry, and the entry with the longest
    /// prefix that holds a client decides. The default is loopback and the private ranges. An
    /// empty list resolves for nobody, which is a server that answers its own zones alone.
    pub allow_recursion: Option<Vec<String>>,
    /// Whether a client at an address that is not global, such as `10.0.0.5`, gets recursion over
    /// plain UDP at an address of `listen` that is global. `false` by default: a machine of the
    /// internet can forge such a source over UDP, so the server answers it as a client outside
    /// `allow_recursion`. Turn it on where your own clients ask a global address of this node from
    /// such a source, as a VPN client can. TCP and the encrypted transports do not read it. A
    /// revision applies it.
    pub recursion_private_on_global: Option<bool>,
    /// Which clients this server resolves for when a query arrives encrypted, over TLS. It
    /// replaces `allow_recursion` for those queries alone. The same entries, deny entries too,
    /// and the same default: loopback and the private ranges. A phone outside the house needs
    /// `["0.0.0.0/0", "::/0"]`, which gives any stranger who connects the resolver, the blocking
    /// and the local zones.
    pub encrypted_allow_recursion: Option<Vec<String>>,
    /// Clients no rate limit applies to, such as a monitoring box that asks every name every
    /// minute. An address or a subnet per entry, up to 64, and empty by default.
    pub rate_bypass: Option<Vec<String>>,
    /// Senders whose EDNS Client Subnet option this server honours, where `ecs_accept` is
    /// `"trusted"`. A resolver in front of this one, whose own clients the option names. An
    /// address or a subnet per entry, up to 64, and empty by default.
    pub ecs_trust: Option<Vec<String>>,
    /// Load balancers that put a PROXY protocol header in front of what they relay, to name the
    /// client behind them. A source in the list must send the header on every DNS listener, and a
    /// source outside it never has one read. An address or a subnet per entry, up to 64, and empty
    /// by default. Entries that together hold every public IPv4 address or all of `2000::/4`, such
    /// as `0.0.0.0/0` or `2000::/4`, are refused.
    pub proxy_protocol_from: Option<Vec<String>>,
    /// Where Prometheus reads, as one address, or an empty string to turn it off. The
    /// default is `127.0.0.1:9153`. Turning it on takes effect at once, and an address
    /// that cannot be bound is logged rather than refused: the revision still stands.
    /// Moving it and turning it off take effect at the next start, because the exporter
    /// installs a process-wide recorder that keeps one address for the life of the
    /// process.
    pub metrics_listen: Option<String>,
    /// Where to serve the web console and the management API, over TLS, on one origin. An address
    /// with a port after it, or without one to default to 5343. The rules of `listen` apply, but an
    /// entry takes no device, and an address and port of another TCP listener cannot also be here. Empty by default. A
    /// non-empty list needs a certificate: `tls_certificate_file` and `tls_private_key_file`,
    /// `tls_pkcs12_file`, or `acme_names`.
    /// A binary built without the console refuses a non-empty list.
    pub console_listen: Option<Vec<String>>,
    /// Whether each address of `console_listen` also answers HTTP/3 on its UDP port, the same
    /// address and port. `false` by default. No 0-RTT, and the same rules as over TCP. The UDP
    /// port of a door is its own whatever this says, so no DNS listener can take it.
    pub console_http3: Option<bool>,
    /// The address that people open the console at, such as `https://dns1.lan:5343`, where a login at
    /// a provider sends the browser back to. The scheme, the host in lower case and the port alone,
    /// with no `/` at the end and no `:443`. None by default. Through the API, an administrator with a
    /// session changes it, with the password again in the header `Tadoru-Proof`. A session without that
    /// header and an API token of an administrator get 403 `proof-needed`, and another account that can
    /// change this file gets 403 `not-permitted`. An edit of the file by hand and a caller of the Unix
    /// socket need no proof.
    pub console_url: Option<String>,
    /// Where to serve the management API alone, over TLS, for a script on another host. An address
    /// with a port after it, or without one to default to 8453. The rules of `console_listen`
    /// apply: a non-empty list needs a certificate source, and a wildcard address is refused. Each
    /// address serves TLS 1.3 alone. A caller there gets none of the trust that the socket gives
    /// its owner. Empty by default. The file also takes one address as a string,
    /// and `""` as an empty list.
    #[schema(value_type = Option<Vec<String>>)]
    pub api_listen: Option<AddressList>,
    /// The reverse proxies whose client header `console_listen` and `api_listen` believe. An
    /// address or a subnet per entry, up to 16, and empty by default. An entry that starts with
    /// `!`, such as `!192.168.1.66`, denies its range inside a wider entry, and the entry with the
    /// longest prefix that holds a peer decides. Allow entries that together hold every public
    /// IPv4 address or all of `2000::/4`, such as `0.0.0.0/0` or `2000::/4`, are refused, whatever
    /// the deny entries beside them.
    pub api_trust: Option<Vec<String>>,
    /// The header a proxy of `api_trust` names the client in. The default is
    /// `"X-Forwarded-For"`.
    pub api_client_header: Option<String>,
    /// How many UDP workers to run, each with its own socket. 0 to 256, and zero means
    /// one per core, which is the default. An address that starts serving with this revision gets
    /// this count; an address already served keeps its count until a restart.
    pub udp_workers: Option<u32>,
    /// Source ports this server never sends a query from, such as a port a VPN on this machine
    /// uses. A number for one port, or a string such as `"8000-8100"` for a range. Empty by
    /// default, and then the operating system picks each port. A list that leaves fewer than
    /// 4096 of the ports from 1024 up is refused, because a resolver with few source ports has
    /// given up the protection they give against a forged answer.
    pub exclude_ports: Option<Vec<PortEntry>>,
    /// The addresses of this machine that queries go out from, chosen at random for each query
    /// among those of the destination's family. One address per entry, up to 64. Empty by
    /// default, and then the operating system picks. A family with no entry is left to the
    /// operating system. An address this machine does not hold is refused where the revision
    /// becomes active.
    pub outbound_addresses: Option<Vec<String>>,
    /// The proxy that the requests of the server for itself go through: `http://` or
    /// `socks5://`, an IP address and a port, such as `socks5://127.0.0.1:9050`. An IPv6 address
    /// goes in brackets. No user part, path or name, and no default port. Empty by default, and
    /// then every request connects direct. A request through the proxy never falls back to a
    /// direct connection.
    pub outbound_proxy: Option<String>,
    /// Which requests use the proxy: any of `blocklists`, `acme`, `updates`, `forwarders` and
    /// `sign-in`, each once. `["blocklists", "acme", "updates"]` by default. An empty list beside a
    /// proxy is refused.
    pub outbound_proxy_for: Option<Vec<String>>,
    /// The hosts and networks that go direct, not through the proxy: a host suffix such as `lan`,
    /// which holds every name under it, an address, or a subnet. Up to 64 entries, each once after
    /// its normal form. Empty by default. A suffix with a leading dot or under `onion` is refused.
    pub outbound_proxy_bypass: Option<Vec<String>>,
    /// The user of the proxy, where it asks for one. 1 to 255 bytes. Through an HTTP proxy it holds
    /// no colon and no control character. Not set by default. The node secret
    /// `outbound_proxy_password` holds its password.
    pub outbound_proxy_user: Option<String>,
    /// Whether the server asks the list of releases of the project on GitHub, about once a day,
    /// for a newer release than the one that runs. `false` by default, and then it asks nothing.
    /// The request takes the route of `updates`. The server names a release in `GET /api/info`, and
    /// never downloads or installs one. A new value takes effect at once.
    pub update_check: Option<bool>,
    /// Whether a pre-release counts as a newer release for the update check. `false` by default. A
    /// server that runs a pre-release counts pre-releases whatever this says. A new value takes
    /// effect at once, with no new request.
    pub update_prereleases: Option<bool>,
    /// How often the answer cache is written to disk, in minutes, so a restart starts warm.
    /// 0 to 1440, and 15 by default. 0 turns the snapshot off and deletes the file.
    pub cache_snapshot_minutes: Option<u32>,
    /// The names a time client on this network asks for, each with every name below it. They
    /// answer without DNSSEC validation while the clock is not trusted. Up to 64 entries, and the
    /// default covers the pools of the common Linux distributions and the public time servers.
    pub clock_grace_names: Option<Vec<String>>,
    /// How long after a start the clock counts as unconfirmed where no time client has set it.
    /// 0 to 60 minutes, and 10 by default. 0 trusts a clock past the build floor from the start.
    /// A shorter window applies at once; a longer one waits for the next start.
    pub clock_grace_minutes: Option<u32>,
    /// The file whose presence says a time client set the clock since this machine booted. An
    /// absolute path, or an empty string where there is none. The default is
    /// `/run/systemd/timesync/synchronized`, the file systemd-timesyncd writes, on every platform.
    pub clock_synchronized_file: Option<String>,
    /// How much the server logs: `"error"`, `"warn"`, `"info"`, `"debug"` or `"trace"`, for every
    /// part of the server. The default is `"info"`. The environment variable `TADORU_LOG` wins
    /// where it is set, and it also takes a level for each part. A new value takes effect at once.
    pub log_level: Option<String>,
    /// How the server writes a log line: `"text"` for a person, or `"json"` for one JSON object
    /// to a line, for a log collector. The default is `"text"`. The environment variable
    /// `TADORU_LOG_FORMAT` wins where it is set. A new value takes effect at once.
    pub log_format: Option<String>,
    /// How many days of log files the server keeps in `logs/` of the state root, one file for
    /// each day. The default is 0, which writes no file. A new value takes effect at once, and a
    /// lower one deletes the older files at once.
    pub log_file_days: Option<u32>,
    /// The most room that the log files take in all, in MiB. The default is 256. Past it, the
    /// server deletes the oldest file other than that of the day. A new value takes effect at once.
    pub log_file_mib: Option<u32>,
    /// Whether a log line carries the time in the time zone of the machine, with its offset, such
    /// as `2026-11-06T17:02:03.123456+01:00`. The default is `false`, which writes UTC with a `Z`.
    /// The day of a log file follows the same zone. A new value takes effect at once. A change of
    /// the zone of the machine shows after a restart.
    pub log_local_time: Option<bool>,
    /// Whether the log keeps the four lines that report a fault of one resolution: three about an
    /// alias chain, and one about a reply that changed the case of the question. The default is
    /// `true`. With `false` they are dropped, and the lines about the server itself stay. The
    /// environment variable `TADORU_LOG` wins where it is set. A new value takes effect at once.
    pub log_resolution_errors: Option<bool>,
    /// Where the query log and the statistics live: `"disk"`, in the state root, or `"memory"`, in
    /// the runtime root on a tmpfs with a size, which a reboot empties. The default is `"disk"`.
    /// Where memory is asked for and the runtime root is not such a tmpfs, or has too little room,
    /// DNS answers and the query log is off, with the reason in the health. A change waits for a
    /// restart, and the copy at the old place stays until a person deletes it.
    pub telemetry_storage: Option<String>,
    /// The room that a query log in memory may take on its tmpfs, in MiB, and 256 by default. The
    /// hourly counts take one half, and the rows the other half, or `retention_mib` where that is
    /// less. A change takes 128 to 4096. A file that holds 16 to 127 already still loads, with a
    /// warning, and a start in memory then turns the query log off while DNS answers. A change
    /// waits for a restart. With `telemetry_storage = "disk"` it does nothing.
    pub telemetry_memory_mib: Option<u32>,
}

/// One entry of `exclude_ports`: a port, or a range written as `"low-high"`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(untagged)]
pub enum PortEntry {
    One(u16),
    Range(String),
}

/// `server.toml`: how this server resolves.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Server {
    /// Where to send a question this server cannot answer, in the `forward` mode. An address
    /// with a port after it, or without one to default to 53. A name is refused, because resolving one
    /// needs the resolver this list configures. A wildcard address and a port of zero
    /// are refused as well: neither is somewhere to send a query, and a wildcard means
    /// this machine. An entry that is one of this machine's own listening addresses is
    /// refused as the change is applied. 8 addresses at most, counting each address in the
    /// parentheses of an encrypted entry. `tcp://` and an address, such as `tcp://192.0.2.1`,
    /// asks over TCP alone on one kept connection, and comes back as `tcp://192.0.2.1:53`. It is
    /// not encrypted. Empty by default, which answers NXDOMAIN for
    /// every name this server does not hold.
    pub forwarders: Option<Vec<String>>,
    /// How a question no zone and no `[[forward]]` covers is answered. `forward` hands it to
    /// `forwarders`, and `recurse` walks from the root down to the servers that hold the name.
    /// `forward` by default, because nobody compared the checks of a walk with those of another
    /// validator yet. `recurse` beside a non-empty `forwarders` is refused, because the file then says
    /// two things.
    pub resolution: Option<String>,
    /// The addresses the recursive mode asks for the root's servers when it has none, one IP
    /// address per entry and no port. At most 64. Left out, the server uses the list built into
    /// it, which is the one the root's operator publishes. An empty list is refused, because a
    /// recursive server with no way to a root answers nothing. So is an address that is not a
    /// host on a network, such as loopback, and an address named twice.
    pub root_hints: Option<Vec<String>>,
    /// Whether an answer is checked against the DNSSEC signatures of its zone, from the root's
    /// keys down. On by default. A name whose chain is broken then answers SERVFAIL rather than
    /// with data an attacker can write. Turn it off to rule validation out while debugging, and to
    /// get the behavior of a server without it.
    pub dnssec_validation: Option<bool>,
    /// What a zone signed with SHA-1, DNSSEC algorithms 5 and 7, proves. `insecure`, the default,
    /// treats the two as unsupported, as RFC 9905 says. Such a zone then answers without the AD
    /// bit, as an unsigned zone does, where no other algorithm signs it. `validate` checks them the way the other algorithms are
    /// checked, for a zone that has not moved to a stronger algorithm yet. A change empties the
    /// cache, because an answer stored under one of the two is not an answer under the other.
    pub dnssec_sha1: Option<String>,
    /// Whether a cached, validated NSEC or NSEC3 record answers the other names it proves absent,
    /// with no question upstream, as RFC 8198 says. On by default. It does nothing while
    /// `dnssec_validation` is off. A name that a zone just added can stay absent here while the
    /// proof lives. That is three hours at most, and less where the zone's SOA says so. Turn it off
    /// to stop a checked denial answering the names it was not stored under. In the recursive mode,
    /// a name below a cached NXDOMAIN with an SOA gets that NXDOMAIN with the setting on or off. A
    /// change keeps the answer cache. Turning it off drops the ranges that the server holds.
    pub aggressive_nsec: Option<bool>,
    /// Whether each outgoing query writes its name in a random mixture of upper and lower case,
    /// and refuses a reply whose question comes back in another one. Every server treats the
    /// two as one name, so this costs nothing, and each letter is a bit a forged answer has to
    /// guess. On by default. A server that rewrites the case is found and asked in plain case
    /// for an hour. Turn it off to rule it out while debugging a middlebox.
    pub case_randomization: Option<bool>,
    /// How long the recursive mode leaves a name server alone after it answered for a zone as
    /// though it did not hold it, in minutes. 30 to 1440, and 30 by default, which is the least
    /// RFC 4697 section 2.2.1 recommends. The server is left alone for that zone only. Where every
    /// server of a zone is marked, the zone is asked anyway.
    pub lame_interval_minutes: Option<u32>,
    /// How many queries one client address can send in a minute over TCP, DoT, DoH, DoQ and DoH
    /// over HTTP/3, times `rate_window_minutes` in its window, before this server drops the rest
    /// until the window ends. A query over plain UDP spends the same count, and is held to this
    /// bar only where `rate_udp_queries_per_minute` is absent. 0 to 1000000, and 1000 by default.
    /// Zero turns this bar off: a query over those transports is never refused, and it is still
    /// counted where the bar of UDP is on. Where `rate_udp_queries_per_minute` is absent, zero
    /// turns the bar of UDP off too, and nothing is counted. The subnet of `rate_prefix` around
    /// the address, a /24 or a /56 by default, is allowed eight times as many.
    pub rate_queries_per_minute: Option<u32>,
    /// How many queries over plain UDP one client address can send in a minute, times
    /// `rate_window_minutes` in its window. It is a second bar on the same count: a query over
    /// plain UDP passes under this bar, and a query over TCP, DoT, DoH, DoQ or DoH over HTTP/3
    /// passes under `rate_queries_per_minute`, so a query over TCP spends what UDP can send too.
    /// 0 to 1000000. Without it, UDP takes `rate_queries_per_minute`, so the value of
    /// `rate_queries_per_minute` is its default. Zero turns this bar off, and queries over UDP are
    /// still counted where the other bar is on. The subnet of `rate_prefix` is allowed eight
    /// times as many.
    pub rate_udp_queries_per_minute: Option<u32>,
    /// How many answers of a zone one client address outside `allow_recursion` gets in a minute
    /// over plain UDP, times `rate_window_minutes` in its window. A UDP source can be forged, and
    /// the answer goes to the address it names, so past this bar such a client gets an empty
    /// answer with the TC bit set, and a real client asks again over TCP. An answer with no record
    /// in it, such as a bare REFUSED, is not counted. A signed answer is counted, an update and a
    /// NOTIFY included, and past the bar a signed update, a signed NOTIFY and a TSIG error get no
    /// answer. 0 to 1000000, and 60 by default. Zero turns this bar off. The subnet of
    /// `rate_prefix` is allowed eight times as many. A client over TCP, DoT, DoH, DoQ or DoH over
    /// HTTP/3 is not held to it, and neither is a client in `rate_bypass`.
    pub rate_stranger_answers_per_minute: Option<u32>,
    /// How many answers of a zone every client outside `allow_recursion` gets together in one
    /// second over plain UDP. Past it, each such client gets an empty answer with the TC bit set
    /// until the second ends, as past `rate_stranger_answers_per_minute`. 500 answers of 1232
    /// bytes are about 5 Mbit/s, which bounds what forged queries can make this server send to
    /// other addresses. 0 to 1000000, and 500 by default. Zero turns this budget off. A client of
    /// `allow_recursion` and a client in `rate_bypass` never spend it.
    pub rate_stranger_answers_per_second: Option<u32>,
    /// How many resolutions one client address can start in a minute, times `rate_window_minutes`
    /// in its window. A resolution is a question the cache could not answer, which costs this
    /// server a forward or a walk. 0 to 100000, and 100 by default. Zero turns the limit off. A
    /// client past it still gets cached answers.
    pub rate_resolutions_per_minute: Option<u32>,
    /// How many resolutions one client address can have running at once. 0 to 1000, and 100 by
    /// default. Zero turns the limit off.
    pub rate_resolutions_in_flight: Option<u32>,
    /// How many TCP connections one client address can hold open at once. Five times as many
    /// can be opened in a minute, which is five times this times `rate_window_minutes` in a window.
    /// A connection past either is closed before it is read. 0 to 1000, and 20 by default. Zero
    /// turns both limits off.
    pub rate_connections: Option<u32>,
    /// How many minutes one count of a client runs over. Each limit of a minute holds that many
    /// times as much over the window, and a client can spend the whole of it at once: with 5, a
    /// client can send 5000 queries in its five minutes at the default. Resolutions waiting and
    /// connections open are counts of now, so the window does not change them. Where the table of
    /// counts is full, the entry of a client at or over half of a limit is not dropped to make room
    /// before its window ends. 1 to 60, and 1 by default. A change applies to every client at once.
    pub rate_window_minutes: Option<u32>,
    /// The two prefix lengths that group the clients of the limits, as `"V4/V6"`, such as
    /// `"24/56"`, which is the default. The subnet of those lengths around each client address is
    /// allowed eight times the limits of one address. IPv4 takes 8 to 32, and IPv6 takes 32 to 128.
    /// `"32/128"` makes the subnet the address, so two addresses are never counted together. A
    /// change applies at once: each subnet starts its window again from the counts of its
    /// addresses, and the failures held off for a second are let go. The limits of a zone
    /// transfer keep a /24 and a /56.
    pub rate_prefix: Option<String>,
    /// The largest answer over UDP that this server sends to a client, in bytes, and the size that
    /// its answers offer in their OPT record. 512 to 4096, and 1232 by default. A client that
    /// offers less gets that much, and never less than 512, and a client with no OPT record gets
    /// 512 (RFC 1035 section 4.2.1). An answer that does not fit is cut, and the client asks again
    /// over TCP. A value above 1232 can be fragmented on the way, and a fragment can be lost or
    /// forged. A larger value also lets a forged query bring back a larger answer to its victim,
    /// so raise it only where the clients are known.
    pub edns_answer_payload: Option<u32>,
    /// The size that this server offers in the OPT record of each query that it sends, to a
    /// forwarder and to each server of the walk, in bytes. 512 to 4096, and 1232 by default. A
    /// server that answers more than fits gets the answer cut, and this server asks again over
    /// TCP. A value above 1232 invites answers that are fragmented on the way, and a fragment can
    /// be lost or forged.
    pub edns_upstream_payload: Option<u32>,
    /// Whether queries this server sends carry part of the client's address (RFC 7871), as
    /// `"off"` or a pair of prefix lengths such as `"24/56"`: the bits of an IPv4 client and of an
    /// IPv6 one. Off by default. It gives a server behind one public address nothing, because its
    /// clients are on private addresses, which no option carries, unless `ecs_network` names its
    /// public network. Turning it off needs `ecs_network` empty, or an empty `ecs_network` in the
    /// same body.
    pub ecs_send: Option<String>,
    /// Whether an EDNS Client Subnet option from a sender in `ecs_trust` is honoured, as `"off"`
    /// or `"trusted"`. Off by default. An option from anybody else is read and not used.
    pub ecs_accept: Option<String>,
    /// Zones whose servers never hear part of a client's address, beside the root, every
    /// top-level domain and the common public suffixes such as `co.uk`, which this server already
    /// leaves out. A name per entry, up to 64, and empty by default.
    pub ecs_exclude: Option<Vec<String>>,
    /// The networks that queries of the recursive mode carry in place of the address of a client
    /// that sent no option, at most one of each family, such as `["93.184.216.0/24"]`. Empty by
    /// default. For a server whose walk leaves through a network that is not its clients', such as
    /// a tunnel, or a house whose clients are on private addresses. Every client of the family
    /// with no option then sends this network, and shares one cached answer. A client whose option
    /// is ignored, or that sends a SOURCE of 0, still sends nothing. Each network routes on the
    /// internet, and is no longer than the bits of `ecs_send` for its family. It needs `ecs_send`:
    /// turning `ecs_send` off needs `ecs_network` empty, or an empty `ecs_network` in the same
    /// body. Each refusal names `ecs_network`. Each authoritative server that the walk asks, outside
    /// the root, the top-level domains, the public suffixes and `ecs_exclude`, learns the network.
    pub ecs_network: Option<Vec<String>>,
    /// How many resolutions this server runs at once, across every client. A query past it is
    /// answered SERVFAIL. 1 to 1024, and 256 by default: this server holds 1024 query sockets,
    /// and a resolution holds two at its worst, so 256 leave half of them for everything else.
    pub max_concurrent_resolutions: Option<u32>,
    /// Whether the recursive mode reaches a name server over IPv6: `"enabled"`, the default, uses
    /// whichever family answers and races the two for a server it has not measured. `"disabled"`
    /// never uses an IPv6 address, for a network with an IPv6 route and no IPv6 connectivity.
    /// `"preferred"` tries IPv6 first for a server it has not measured.
    pub ipv6: Option<String>,
    /// Whether the recursive mode asks a second name server where the first takes three times
    /// its own average to reply. On by default. The first reply that is of use wins. Off, a walk
    /// that asks one server sends no second query. It acts on a walk that `recursion_parallel`
    /// leaves at 1: where that setting is 1, and for background work, such as a prefetch. Off
    /// leaves the groups of `recursion_parallel` on.
    pub hedge: Option<bool>,
    /// How many addresses of the name servers of a zone the walk asks at once at its first
    /// exchange with the zone, for a question that a client waits for. The first reply of use
    /// wins. 1 to 3, and 1 by default, the walk of before with its hedge. With 2 or 3 the walk asks
    /// up to that many: fewer where fewer addresses are known or the budget of the walk is short,
    /// and one alone on a turn of exploration or where the query carries part of a client's
    /// address. The name servers get up to that many times the queries of a first exchange.
    /// Background work, such as a prefetch, walks as with 1: no group, and its hedge where `hedge`
    /// is on.
    pub recursion_parallel: Option<u32>,
    /// How much of a name the recursive mode tells each server on the way down (RFC 9156).
    /// `relaxed` tells each one only the next label, and where a server denies a name in the
    /// middle of a chain, asks the whole name once at that zone. `strict` never sends the whole
    /// name to a server that has not earned it, so a zone whose servers answer such a name wrongly
    /// stops resolving here while other resolvers still reach it. `off` sends the whole name to
    /// every server. `relaxed` by default. The forwarding mode sends whole names whatever this
    /// says, because the resolver it forwards to sees the whole name anyway.
    pub qname_minimization: Option<String>,
    /// How much memory the recursive mode's store of zone cuts accounts for, in bytes. At least
    /// 524288, and 8388608 by default. Nothing in it is served to a client: it is what the walk
    /// learned about which servers hold which zone.
    pub delegation_bytes: Option<u64>,
    /// How long one resolution takes at most, across every attempt, in milliseconds.
    /// 100 to 10000, and 3000 by default.
    pub resolution_deadline_ms: Option<u64>,
    /// How long to wait for one upstream before trying elsewhere, in milliseconds. 100
    /// to 10000, and 2000 by default. It must not outlive `resolution_deadline_ms`. The walk of
    /// the recursive mode waits this long for each name server, and a forwarder waits this long
    /// where `forwarder_timeout_ms` is absent.
    pub upstream_timeout_ms: Option<u64>,
    /// How many attempts after the first failure, for a forwarder where `forwarder_retries` is
    /// absent. 0 to 10, and 2 by default. Every upstream is tried at least once whatever this says.
    pub max_retries: Option<u32>,
    /// How long to wait for one forwarder before trying the next, in milliseconds: an entry of
    /// `forwarders` or of the `to` of a `[[forward]]`. 100 to 10000. Without it, a forwarder waits
    /// `upstream_timeout_ms`, so the value of `upstream_timeout_ms` is its default. It must not
    /// outlive `resolution_deadline_ms`. The walk of the recursive mode keeps
    /// `upstream_timeout_ms`.
    pub forwarder_timeout_ms: Option<u64>,
    /// How many attempts after the first failure, for a forwarder. 0 to 10. Without it, a
    /// forwarder takes `max_retries`, so the value of `max_retries` is its default. Every upstream
    /// is tried at least once whatever this says.
    pub forwarder_retries: Option<u32>,
    /// How many forwarders one question that a client waits for asks at once, and the first answer
    /// that passes the checks wins. 1 or 2, and 1 by default. With 2, the upstreams get about twice
    /// the queries. Background work, such as a prefetch, asks one at a time.
    pub forwarder_concurrency: Option<u32>,
    /// How far one measurement moves an upstream's average round-trip time, in
    /// hundredths. 1 to 100, and 20 by default.
    pub latency_alpha: Option<u32>,
    /// How much memory the cache accounts for, in bytes. At least 32768, and 67108864
    /// by default. The cache divides it between shards, so a budget near the floor
    /// leaves each shard very little.
    pub cache_bytes: Option<u64>,
    /// The shortest time to live an answer is stored with, in seconds. 0 to 86400, and
    /// 0 by default. It must not exceed `maximum_ttl`.
    pub minimum_ttl: Option<u32>,
    /// The longest, in seconds, so a week-long answer cannot pin a name that changed.
    /// 60 to 604800, and 86400 by default.
    pub maximum_ttl: Option<u32>,
    /// How long a resolution failure is remembered, in seconds (RFC 9520). 1 to 300,
    /// and 60 by default.
    pub failure_ttl: Option<u32>,
    /// How long a denial with no SOA record is kept, in seconds: an NXDOMAIN, or an answer with no
    /// record of the type asked, whose answer section is empty and whose authority section contains
    /// no SOA. An answer with no record and an NS set is a referral and is not kept, but an NXDOMAIN
    /// with the NS set of the zone above the name is. 0 to 300, and 0 by
    /// default, which keeps none, as RFC 2308 section 5 advises. The smaller of this and
    /// `maximum_ttl` applies, and a DNSSEC proof that expires sooner ends it sooner. Such a denial
    /// is never served stale, and the cache does not use it for the names below it. Two
    /// resolvers that keep these denials and forward to each other can pass one back and forth with
    /// no end, so keep 0 where this server forwards to a resolver that can forward back.
    pub denial_without_soa_ttl: Option<u32>,
    /// How long past its time to live an answer is kept for serve-stale, in seconds (RFC 8767).
    /// 0 to 604800, and 259200, three days, by default. 0 turns serve-stale off.
    pub stale_ttl: Option<u32>,
    /// The time to live a stale answer goes out with, in seconds. 1 to 300, and 30 by default.
    pub stale_answer_ttl: Option<u32>,
    /// After a failed refresh, how long stale data answers at once with no new attempt, in
    /// seconds. 1 to 300, and 30 by default.
    pub stale_reset_ttl: Option<u32>,
    /// How long a query waits for a refresh before it gets the stale answer, in milliseconds.
    /// 0 to 1800, and 1800 by default. 0 sends the stale answer at once and refreshes behind it.
    pub stale_max_wait_ms: Option<u32>,
    /// The share of an answer's time to live left, in percent, where a hit refreshes it before it
    /// expires. 0 to 50, and 10 by default. 0 turns prefetch off.
    pub prefetch_trigger_percent: Option<u32>,
    /// The shortest time to live an answer needs, in seconds, to be refreshed before it expires.
    /// 1 to 86400, and 10 by default. It must not exceed `maximum_ttl`.
    pub prefetch_minimum_ttl: Option<u32>,
    /// Whether an answer from outside that points at a private address is refused. On by
    /// default. It is what stops a name on the internet becoming a way to reach the router.
    pub rebind_protection: Option<bool>,
    /// Names whose private answers are expected, so the check lets them through. At most 64,
    /// and empty by default. One name per entry, and a name under an entry is not covered by it.
    pub rebind_allow: Option<Vec<String>>,
    /// Addresses and prefixes this network calls its own, added to the ranges the check already
    /// holds. At most 16, and empty by default. Write the global IPv6 prefix your provider
    /// delegates to you here, such as `2001:db8:1234::/56`. It reaches the inside of one network
    /// only, so no default can name it. An entry can be one address instead of a prefix. Three
    /// entries are refused: a prefix of length zero, which holds every address of its family, a
    /// range inside the part of IPv6 that holds an IPv4 address, which you write in its IPv4 form
    /// instead, and the same entry twice. `0.0.0.0` and `::` stay served whatever you write here.
    pub rebind_inside: Option<Vec<String>>,
    /// The NAT64 prefixes this network reaches IPv4 through, such as `64:ff9b::/96`. At most 4, and
    /// empty by default. An address inside one of these carries an IPv4 address (RFC 6052), and that
    /// address is what the check reads: a public one is served, and a private one is refused. This is
    /// a separate setting from `rebind_inside` because it is a separate rule. An entry has to be an
    /// IPv6 prefix of length 32, 40, 48, 56, 64 or 96, which is where RFC 6052 puts the address.
    pub rebind_nat64: Option<Vec<String>>,
    /// Whether this server answers the 97 reverse zones of RFC 6303 and RFC 7793 itself. They are
    /// the reverse names of the addresses that no name on the public internet answers for: the
    /// private ranges, the shared address space a carrier hands out, loopback, link-local, the
    /// documentation ranges and the broadcast address. On by default, and turning it off sends those
    /// queries to the forwarders, which is what a router that knows the names of the addresses it
    /// handed out needs. `localhost`, `test`, `invalid`, `home.arpa`, `local` and `onion` are
    /// answered here whatever this is set to.
    pub local_zones: Option<bool>,
    /// Whether the query log stores the name that was asked for, the upstream that answered, and
    /// the path of the answer. On by default, and turning it off stops new rows carrying them.
    pub store_names: Option<bool>,
    /// Whether the query log stores who asked: the address, and the client that
    /// `clients.toml` names for it. On by default.
    pub store_clients: Option<bool>,
    /// How long a query log row is kept, in days. 1 to 3650, and 30 by default. A change waits for
    /// a restart.
    pub retention_days: Option<u32>,
    /// The most room that the segments of the rows of the query log take on their disk, in MiB.
    /// 64 to 262144, and 1024 by default. Past it, the oldest whole segment goes. The hourly
    /// counts are apart from it: `stats_retention_days` keeps them. A change waits for a restart.
    pub retention_mib: Option<u32>,
    /// How long the hourly counts are kept, in days. 30 to 3650, and 1826 (five years) by default.
    /// Any days go with any `retention_mib`, because the counts are apart from the rows. A change
    /// waits for a restart.
    pub stats_retention_days: Option<u32>,
    /// Keep one question in this many as a row of the query log. A question that is not kept as a
    /// row still counts in the hourly counts, which stay exact; the busiest lists, the devices and
    /// the percentiles come from the kept rows. 1 to 1000, and 1 by default, which keeps every
    /// question. Updates and zone transfers are always kept. A change applies to the next
    /// question, with no restart.
    pub keep_one_row_in: Option<u32>,
    /// The suffixes that go to a resolver of your choosing rather than to `forwarders`. 32 at
    /// most, and none by default. Each is a `[[forward]]` table.
    #[serde(rename = "forward", skip_serializing_if = "Option::is_none")]
    pub forward: Option<Vec<Forward>>,
    /// The suffixes this server does not validate for a while, because their signatures are
    /// broken and their names still have to answer (RFC 7646). 32 at most, and none by default.
    /// Each is a `[[negative_trust_anchor]]` table. An entry acts until its `until`, and the
    /// cached answers under its suffix go when it starts and when it ends. No entry acts while
    /// the server does not trust its clock.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negative_trust_anchor: Option<Vec<NegativeTrustAnchor>>,
    /// The values a zone gets where nobody wrote one: the lifetime of a record that the API adds,
    /// the SOA of a zone that the API creates, the scheme of the serial, and who may ask a zone.
    /// A `[zones]` table, after every setting above it. In a PATCH, one key at a time by its dotted
    /// name, such as `zones.default_ttl`. Every key acts with no restart. `serial` acts on each
    /// change that the server makes to a zone, `query_from` on each query, `transfer` on each zone
    /// transfer and `notify` on each change of a serial. `default_ttl` and `ns_ttl` act on each
    /// record change and on `POST /api/zones`. `min_refresh`, `max_refresh`, `min_retry` and
    /// `max_retry` bound the timers of a secondary zone, and `zonemd` says what its copy needs of
    /// its ZONEMD record. The rest act on `POST /api/zones`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zones: Option<ZoneDefaults>,
    /// How long the server keeps who did what. An admin alone changes it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit: Option<Audit>,
}

/// `sign-in.toml`: how people sign in, beside the accounts of this server.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SignIn {
    /// After how many days an account from outside of this server has to sign in there again. 1 to
    /// 365, and 30 by default.
    pub outside_login_days: Option<u32>,
    /// The one provider of OpenID Connect, such as Authentik or Keycloak.
    pub oidc: Option<Oidc>,
}

/// `[oidc]` of `sign-in.toml`: the one provider of OpenID Connect. This version checks these settings
/// and keeps them, and offers no login at a provider yet.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Oidc {
    /// Whether people can sign in at the provider. `false` by default. `true` needs `name`, `issuer`
    /// and `client_id`.
    pub enabled: Option<bool>,
    /// The name of the provider on the login page. Up to 64 characters, with no control character and
    /// no space at an end. Empty by default.
    pub name: Option<String>,
    /// The issuer, as the provider writes it in its tokens, a `/` at the end included. An `https`
    /// address with no query, up to 2,048 characters. Empty by default.
    pub issuer: Option<String>,
    /// Where the metadata are, for a provider that has them at another place than below its issuer.
    /// An `https` address, up to 2,048 characters. Empty by default.
    pub metadata_url: Option<String>,
    /// The id of this server at the provider. Up to 1,024 characters of printable ASCII. Empty by
    /// default. The secret of the client is not in this file.
    pub client_id: Option<String>,
    /// How this server proves itself at the provider: `"basic"`, in the header of the request, or
    /// `"post"`, in its body. The default is `"basic"`.
    pub client_auth: Option<String>,
    /// What a login asks for. 1 to 32 scopes with `openid` among them, each once and of 1 to 256
    /// characters. The default is `["openid", "profile"]`.
    pub scopes: Option<Vec<String>>,
    /// The claim that holds the groups of a person. 1 to 256 bytes. The default is `"groups"`.
    pub groups_claim: Option<String>,
    /// Who gets an account at the first login: `"mapped"`, a person in a group that a group of this
    /// server is mapped to, `"off"`, nobody, or `"all"`. The default is `"mapped"`.
    pub sign_up: Option<String>,
}

/// `[audit]` of `server.toml`: how long the server keeps who did what.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Audit {
    /// How many days the audit keeps an entry. 30 to 3650, and 365 by default. After that, an act
    /// and a login go, and a change of the configuration loses its values and who made it, from
    /// where and why. A change of an account stays. It applies to the next clean-up, with no
    /// restart, and a lower number takes what is older then.
    pub keep_days: Option<u32>,
}

/// `[zones]` of `server.toml`: the defaults of a zone.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ZoneDefaults {
    /// The lifetime of a record that the API adds without one, in seconds. 0 to 2147483647, and
    /// 3600 by default.
    pub default_ttl: Option<u32>,
    /// The lifetime of the NS set of a primary or a stub that the API creates, and of an NS set
    /// that the API adds without a lifetime, in seconds. 0 to 2147483647. Without it, an NS set takes
    /// `default_ttl`, so the value of `default_ttl` is its default. A stub serves no lifetime of
    /// its own, so for a stub `ns_ttl` sets only the text of its `records.zone`.
    pub ns_ttl: Option<u32>,
    /// How the server moves the serial of a zone on each change it makes: `increment`, `unixtime`
    /// or `date`. `increment` by default, which never runs ahead of a date however many changes a
    /// day brings.
    pub serial: Option<String>,
    /// The primary name server of a zone that the API creates, which its SOA and its NS set name.
    /// A host name: labels of letters, digits and hyphens, with no hyphen at either end. An
    /// address, a wildcard and the root are refused. No default, because no name is right for
    /// every network.
    pub name_server: Option<String>,
    /// The mailbox of the person responsible for a created zone: a local part, which the apex of
    /// the zone completes, or a whole address. `hostmaster` by default (RFC 2142 section 7). A
    /// local part is letters, digits, dots and the signs of a plain mailbox, 63 bytes at most, and
    /// its dots become `\.` in the RNAME: `first.last@example.com` is `first\.last.example.com.`.
    /// A quoted local part, a space and a mailbox outside ASCII are refused.
    pub responsible: Option<String>,
    /// The lifetime of the SOA record of a created zone, in seconds. 0 to 2147483647, and 3600 by
    /// default.
    pub soa_ttl: Option<u32>,
    /// How often a secondary checks the serial of a created zone, in seconds. 60 to 2147483647,
    /// and 3600 by default. It is also the refresh of the SOA of a catalog zone of this server.
    pub refresh: Option<u32>,
    /// How long a secondary waits after a failed check, in seconds. 0 to 2147483647, and 900 by
    /// default. It is also the retry of the SOA of a catalog zone of this server.
    pub retry: Option<u32>,
    /// How long a secondary serves the zone without a check, in seconds. At least `refresh` plus
    /// `retry`, at most 2147483647, and 1209600 (two weeks) by default.
    pub expire: Option<u32>,
    /// The lifetime of a negative answer from a created zone, in seconds (RFC 2308 section 4). 0
    /// to 2147483647, and 300 by default.
    pub minimum: Option<u32>,
    /// The networks whose clients get answers from a zone. The private and local ranges of
    /// `allow_recursion` by default: `127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`,
    /// `192.168.0.0/16`, `169.254.0.0/16`, `fe80::/10` and `fc00::/7`. A zone that the internet
    /// asks needs `["0.0.0.0/0", "::/0"]`. 64 entries at most.
    pub query_from: Option<Vec<String>>,
    /// The secondaries that a zone notifies when its serial changes, for every zone that names no
    /// list of its own. Up to 16 entries, each an address with a port after it or left out for
    /// 53, such as `192.0.2.53` or `[2001:db8::53]:5300`. Nobody by default. A NOTIFY goes to
    /// each entry at a change of the serial and at each start, over UDP.
    pub notify: Option<Vec<String>>,
    /// The TSIG key that signs the NOTIFY of every zone whose `zone.toml` names no `notify_key`:
    /// the name of a key of the server, such as `notify.example.com`, which `GET /api/tsig-keys`
    /// lists. No key by default, so a NOTIFY goes unsigned. A zone whose key the server does not
    /// hold sends no NOTIFY, and the log warns at each revision.
    pub notify_key: Option<String>,
    /// The networks whose hosts can notify a secondary zone, beside its primaries, for each
    /// secondary whose `zone.toml` names none. Up to 64 entries, each an address or a subnet, such
    /// as `10.0.0.0/24`. None by default: the primaries of a zone can always notify it. A NOTIFY
    /// from inside one of them gets an answer, so keep the list to the hosts that notify.
    pub notify_from: Option<Vec<String>>,
    /// The least time between two checks of the serial of a secondary zone, in seconds, for each
    /// secondary whose `zone.toml` names none. The refresh of the SOA of its copy is held to it.
    /// Between 60 and 2147483647, and 300 by default.
    pub min_refresh: Option<u32>,
    /// The most time between two checks of the serial of a secondary zone, in seconds, for each
    /// secondary whose `zone.toml` names none. At least `min_refresh`, at most 2147483647, and
    /// 86400 (one day) by default.
    pub max_refresh: Option<u32>,
    /// The least time before a secondary zone tries again after a failed check, in seconds, for
    /// each secondary whose `zone.toml` names none. The retry of the SOA of its copy is held to it.
    /// Between 10 and 2147483647, and 60 by default.
    pub min_retry: Option<u32>,
    /// The most time before a secondary zone tries again after a failed check, in seconds, for
    /// each secondary whose `zone.toml` names none. At least `min_retry`, at most 2147483647, and
    /// 3600 by default.
    pub max_retry: Option<u32>,
    /// What a copy of a secondary zone needs of its ZONEMD record (RFC 8976) to load, for each
    /// secondary whose `zone.toml` names none: `off`, `verify` or `require`. `verify` by default:
    /// a copy whose ZONEMD record this build can check must match it, and a copy with none loads.
    /// Under `require`, only a copy that matches its ZONEMD record loads. `off` checks nothing.
    /// Each copy that a transfer brings is checked, and so is each saved copy at a start.
    pub zonemd: Option<String>,
    /// Who can transfer a zone that names no rules of its own, as `[[zones.transfer.allow]]`
    /// rules, written after every other key of `[zones]`. No rule by default, so no address can
    /// transfer a zone, loopback included. A client also needs to be inside `query_from`. A
    /// transfer goes over plain TCP, DNS over TLS on TLS 1.3, or DNS over QUIC.
    pub transfer: Option<ZoneTransfer>,
}

/// `[transfer]` of `zone.toml`, and `[zones.transfer]` of `server.toml`: who can transfer a zone.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ZoneTransfer {
    /// The rules, 16 at most: one `[[zones.transfer.allow]]` block each in `server.toml`, and one
    /// `[[transfer.allow]]` block each in `zone.toml`. A client that one rule allows can transfer
    /// the zone, where the `query_from` of the zone, and that of each zone of this server below
    /// it, hold the client too. No rule allows nobody.
    pub allow: Option<Vec<TransferAllow>>,
}

/// One rule of `allow`, a `[[zones.transfer.allow]]` block of `server.toml` or a
/// `[[transfer.allow]]` block of `zone.toml`: the conditions that a client must all match.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TransferAllow {
    /// The networks a client comes from: 1 to 64 addresses or ranges, in the forms of
    /// `query_from`, such as `192.0.2.53` or `198.51.100.0/28`. A rule names `from`, `key`,
    /// `client_certificate`, or more than one of them.
    pub from: Option<Vec<String>>,
    /// The TSIG keys that sign the request: the names of 1 to 8 keys, each a domain name of at most
    /// 128 octets in wire format, with or without its last dot, in any case. A request signed by
    /// one of them matches, from any address unless `from` names the networks too. An unsigned
    /// request never matches a rule with `key`. A name that the server holds no key of allows
    /// nobody, and the revision warns. `[[member.transfer.allow]]` and `[[group.transfer.allow]]`
    /// of a secondary catalog zone take it too, for each member that takes the rule.
    pub key: Option<Vec<String>>,
    /// `true`: the request must come over DNS over TLS on TLS 1.3, or over DNS over QUIC. `false`
    /// by default, which takes any channel, and a block that a route writes leaves it out at
    /// `false`. It is never a rule alone: a rule with it names `from`,
    /// `key` or `client_certificate` too. In this build, `[[member.transfer.allow]]` and
    /// `[[group.transfer.allow]]` of a secondary catalog zone refuse it.
    pub encrypted: Option<bool>,
    /// The client certificates that the rule takes, by the pins of their public keys: 1 to 8, each
    /// the SHA-256 of the SubjectPublicKeyInfo of a certificate in padded standard base64, 44
    /// characters. A request matches where it comes over TLS or QUIC with a certificate whose key
    /// is one of them, so a rule with it needs an encrypted channel whatever `encrypted` says.
    /// While a rule names a pin, the listeners of DNS over TLS and DNS over QUIC ask each client
    /// for a certificate. In this build, `[[member.transfer.allow]]` and
    /// `[[group.transfer.allow]]` of a secondary catalog zone refuse it.
    pub client_certificate: Option<Vec<String>>,
}

/// One `[[forward]]`: a suffix, and where the names inside it go.
///
/// It is how a house gets names for the machines the router knows about. The router holds the
/// names it handed out, and this server holds nothing about them.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    /// The name this entry is about, and every name under it, such as `home.lan` or
    /// `1.168.192.in-addr.arpa`. The longest matching suffix wins. The root is refused, because
    /// that is what `forwarders` already means, and so are `localhost` and `invalid`.
    pub suffix: Option<String>,
    /// Where to send a query for a name inside the suffix. Each destination takes a form of
    /// `forwarders`. A plain address takes a port after it, or defaults to 53, and so does
    /// `tcp://` and an address, which asks over TCP alone. A `tls://`, `https://`, `quic://` or
    /// `h3://` entry holds its addresses in parentheses. One destination is
    /// required, and 8 addresses in all. One forward holds plain destinations or encrypted ones,
    /// not both. A wildcard address and a port of zero are refused. So is one of this machine's own
    /// listeners, because a query to it comes back here and waits for itself.
    pub to: Option<Vec<String>>,
    /// Whether this suffix is validated: `validate`, which is the default, or `insecure` for a
    /// local zone with no chain to the root. A validating resolver treats unsigned data from a
    /// zone the public tree does not hold as bogus, and answers SERVFAIL for every name in it.
    pub dnssec: Option<String>,
    /// Why this suffix is `insecure`, in your own words. It shows in the file, on the API and in
    /// the log, and no client receives it. 255 bytes at most, no control characters, and only on
    /// an entry whose `dnssec` is `insecure`.
    pub note: Option<String>,
    /// Whether an answer from this destination that points at a private address is refused. On by
    /// default, the same as the setting of that name. Turn it off for a forward to a resolver on
    /// your own network, which answers private addresses for the names it handed out. It then
    /// applies to the names of this suffix alone, and a name outside the suffix in the same answer
    /// is still refused.
    pub rebind_protection: Option<bool>,
}

/// One `[[negative_trust_anchor]]`: a suffix that is not validated until a time.
///
/// It changes whether an answer is validated, and not where a query goes. So a name under it goes
/// to the upstream or the zone it went to before.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NegativeTrustAnchor {
    /// The name this entry is about, and every name under it, such as `broken.example`. The root
    /// is refused, and so is a name at or below a zone of your own, which answers before any
    /// validation.
    pub suffix: Option<String>,
    /// When the entry ends: a TOML date and time with an offset, such as `2026-10-01T18:00:00Z`.
    /// The file also takes the same text in quotes, and the API answers it in UTC. Required. An
    /// entry past it does nothing, and it stays in the file until you remove it. A change refuses a
    /// new or changed `until` that is not in the future, or that is more than 7 days after the
    /// change.
    #[schema(value_type = Option<String>)]
    pub until: Option<Moment>,
    /// Why, in your own words. It shows in the file, on the API and in the log. Every client that
    /// asks for a name under the suffix receives it too, in the text of Extended DNS Error 33, so
    /// write nothing private. 255 bytes at most, and no control characters.
    pub note: Option<String>,
    /// Whether a later release asks the suffix again from time to time, and ends the entry early
    /// once its answers validate. This release reads it and does nothing with it. On by default.
    pub probe: Option<bool>,
}

/// A list of addresses that the file can also write as one string, before anything is checked.
///
/// `api_listen` was one string, and it is a list now. A file of an older release still reads:
/// `""` is an empty list, and one address is a list of one. It writes back as a list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct AddressList(pub Vec<String>);

impl<'de> Deserialize<'de> for AddressList {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = AddressList;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a list of addresses, such as [\"192.168.1.2:8453\"]")
            }

            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<AddressList, E> {
                Ok(AddressList(match text {
                    "" => Vec::new(),
                    address => vec![String::from(address)],
                }))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<AddressList, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = seq.next_element::<String>()? {
                    entries.push(entry);
                }
                Ok(AddressList(entries))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// A date and time as the file wrote it, before anything is checked.
///
/// The text rather than a TOML date, because the API answers with this type as JSON, and JSON has
/// no date. The file takes a TOML date and time, and the same text in quotes. Both read to the same
/// text. `config show server.negative_trust_anchor` writes the text in quotes, which reads back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Moment(pub String);

impl<'de> Deserialize<'de> for Moment {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Moment;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a date and time, such as 2026-10-01T18:00:00Z")
            }

            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Moment, E> {
                Ok(Moment(String::from(text)))
            }

            // A TOML date and time arrives as a map of one private key. `toml` reads that map
            // itself, so the name of the key stays its own.
            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Moment, A::Error> {
                let datetime = toml::value::Datetime::deserialize(
                    serde::de::value::MapAccessDeserializer::new(map),
                )?;
                Ok(Moment(datetime.to_string()))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// `enabled` of `blocking.toml`, where a value that is not a bool is refused with the name of the
/// setting. The refusal of `serde` names a type alone, and a key that turns blocking off for every
/// client is one that a refusal must name. The refusal is serde's own of a wrong type, so its words
/// are fixed as those of every other setting, and name the kind of the value alone.
fn enabled_of<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Read {
        Bool(bool),
        Other(toml::Value),
    }
    match Option::<Read>::deserialize(deserializer)? {
        None => Ok(None),
        Some(Read::Bool(value)) => Ok(Some(value)),
        Some(Read::Other(value)) => {
            use serde::de::Unexpected;
            let found = match &value {
                toml::Value::String(text) => Unexpected::Str(text),
                toml::Value::Integer(number) => Unexpected::Signed(*number),
                toml::Value::Float(number) => Unexpected::Float(*number),
                toml::Value::Boolean(flag) => Unexpected::Bool(*flag),
                toml::Value::Array(_) => Unexpected::Seq,
                toml::Value::Table(_) => Unexpected::Map,
                toml::Value::Datetime(_) => Unexpected::Other("a date"),
            };
            Err(serde::de::Error::invalid_type(found, &"true or false"))
        }
    }
}

/// `blocking.toml`: the lists this server blocks from, and the names an operator decided
/// about.
///
/// Mostly entries rather than settings. Each list is a TOML array of tables: `[[source]]`,
/// `[[block]]` and `[[allow]]`. The two scalars decide how often a source is read.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Blocking {
    /// Whether blocking is on. `false` turns it off for every client, as a revision that a restart
    /// keeps: no rule is tested, and the canary and Private Relay answers are off too. On by
    /// default, and absent means on: a read gives `true` or `false`. A build older than this key
    /// refuses a file that holds it, whatever it says. The switch of `tadoru blocking disable`
    /// turns blocking off in memory beside this, and blocking is in force only where both say on.
    /// The lists stay current while it is off.
    #[serde(default, deserialize_with = "enabled_of")]
    pub enabled: Option<bool>,
    /// How many hours between reads of a source, where the source names no number of its own.
    /// A day by default, which is what both publishers' lists change in.
    pub refresh_hours: Option<u32>,
    /// The shortest interval this server will use, in minutes, whatever a publisher declares.
    /// An hour by default, at least 1, and at most the hours of `refresh_hours`. The publisher
    /// decides their cadence and this machine decides what it can afford.
    pub min_refresh_minutes: Option<u32>,
    /// What to answer for a name a rule blocks: `zero` for the null address, `nodata` for an
    /// empty answer, `nxdomain`, or `address` for one of your own. `zero` by default, which is
    /// what keeps a client talking to this server. `address` needs `block_v4` or `block_v6`.
    pub mode: Option<String>,
    /// The IPv4 address to answer with. Only where the mode is `address`: any other mode refuses
    /// an address.
    pub block_v4: Option<String>,
    /// The IPv6 address to answer with. Only where the mode is `address`: any other mode refuses
    /// an address.
    pub block_v6: Option<String>,
    /// How long a blocked answer lives, in seconds. Two by default: an operator who allows a
    /// name waits that long rather than five minutes.
    pub answer_ttl_seconds: Option<u32>,
    /// Whether a TXT question about a blocked name answers with the list and the rule. On by
    /// default.
    pub block_report: Option<bool>,
    /// Whether the names inside an answer are tested as well as the name asked for. On by
    /// default. It catches a tracker reached through an alias of the site that asked for it.
    pub cname_blocking: Option<bool>,
    /// Whether `use-application-dns.net` is answered NXDOMAIN, which tells Firefox that this
    /// network filters DNS. On by default. Turn it off on a server that filters nothing.
    pub canary: Option<bool>,
    /// What to do about the names Apple Private Relay starts up through: `allow`, which is the
    /// default, or `block`, which turns Private Relay off for this network.
    pub private_relay: Option<String>,
    /// A client address or subnet a rule never blocks. Empty by default.
    pub bypass: Option<Vec<String>>,
    /// The most decoded bytes one source's body may hold. 64 mebibytes by default.
    pub max_source_bytes: Option<u64>,
    /// How much of a body's rule lines may be unreadable, as a percentage. 20 by default: an
    /// error page from a proxy reads as thousands of unreadable lines.
    pub max_invalid_percent: Option<u32>,
    /// The fewest rules of its action a published list may compile to: block rules for a block
    /// source, and allow rules for an allow source. 100 by default. A source with a `path` starts
    /// from a floor of 1, because a file in the config root is what you typed. A number written
    /// here applies to that source too.
    pub min_rules: Option<u32>,
    /// How much of what a source held before a new body must still hold, as a percentage. 50 by
    /// default: a list that lost half its names is a broken publisher rather than an edit.
    pub min_share_percent: Option<u32>,
    /// The most bytes one source's compiled set may take. 256 mebibytes by default.
    pub max_compiled_bytes: Option<u64>,
    /// How far below the count its own header declares a body may read, as a percentage. 5 by
    /// default: a download a proxy cut short passes every other check.
    pub max_count_drift_percent: Option<u32>,
    /// The lists to block from, in the order they are tried.
    #[serde(rename = "source", skip_serializing_if = "Option::is_none")]
    pub source: Option<Vec<Source>>,
    /// Names this operator blocks whatever a block list says. An allow source, and an `@@` line of a
    /// source with `exceptions = "global"`, still allow them.
    #[serde(rename = "block", skip_serializing_if = "Option::is_none")]
    pub block: Option<Vec<Entry>>,
    /// Names this operator allows whatever the lists say.
    #[serde(rename = "allow", skip_serializing_if = "Option::is_none")]
    pub allow: Option<Vec<Entry>>,
    /// Rules that match a name by its shape rather than by the name.
    #[serde(rename = "regex", skip_serializing_if = "Option::is_none")]
    pub regex: Option<Vec<Regex>>,
}

/// One `[[source]]`: a published list, named by an id, at a URL or at a path.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
// Named for its file in the schema, where `Source` alone could be anything.
#[schema(as = BlockingSource)]
pub struct Source {
    /// What to call this source. Lower case letters, digits and hyphens, 40 bytes at most,
    /// and unique in the file. It names the files the content is written to and the
    /// `block_list` column of a blocked query's row, so it is checked like a name.
    pub id: Option<String>,
    /// Where to fetch it. `https` only: a blocklist over plain HTTP is a list anybody on
    /// the path can edit. One of `url` or `path`, never both. 2048 bytes at most, counted after
    /// the spaces at its ends are trimmed.
    pub url: Option<String>,
    /// A file to read instead, relative to the config root. One of `url` or `path`, never both. No
    /// leading `/`, no `..`, and no symbolic link anywhere along it. 512 bytes and 8 parts at most.
    pub path: Option<String>,
    /// Whether the `url` may lead to an address inside this network: `true`, for a list served on a
    /// machine of the house or on this one. Off by default, so every hop of the fetch reaches a
    /// public address or the fetch ends. Only an admin sets it. It covers the host and the port that
    /// the `url` names; a redirect to another host reaches a public address alone. It never reaches
    /// the unspecified address, link-local, multicast or broadcast. A `path` source takes no
    /// `private = true`: it is refused with the setting `private`. A read gives `true` or `null`.
    pub private: Option<bool>,
    /// What the rules of this list do: `block`, which is the default, or `allow`. An allow
    /// source reads every rule of its body as a name to allow, a plain name and a `||name^` line
    /// alike, and cancels every block of the groups that use it. It takes no `exceptions`.
    pub action: Option<String>,
    /// Whether a plain name in this list covers the names under it. On by default, which is
    /// what both publishers mean by their plain-domain files.
    pub subtree: Option<bool>,
    /// Whose blocks this source's own allow rules cancel: `source` for its own, which is the
    /// default, or `global` for every source. A block source alone takes it.
    pub exceptions: Option<String>,
    /// Which dialect to read this list as: `auto`, which classifies each line on its own, or
    /// `abp` for Adblock Plus, which counts everything that is not one of its forms. `auto` by
    /// default, and it reads an Adblock list without being told.
    pub format: Option<String>,
    /// How many hours between reads of this one source. It wins over the file's own number and
    /// over the expiry the publisher declares.
    pub refresh_hours: Option<u32>,
    /// The most decoded bytes this one source's body may hold.
    pub max_source_bytes: Option<u64>,
    /// How much of this one source's rule lines may be unreadable, as a percentage.
    pub max_invalid_percent: Option<u32>,
    /// The fewest rules of its action this one source may compile to: block rules for a block
    /// source, and allow rules for an allow source.
    pub min_rules: Option<u32>,
    /// How much of what this one source held before a new body must still hold, as a percentage.
    pub min_share_percent: Option<u32>,
    /// The most bytes this one source's compiled set may take.
    pub max_compiled_bytes: Option<u64>,
    /// How far below its own declared count this one source's body may read, as a percentage.
    pub max_count_drift_percent: Option<u32>,
}

/// One `[[regex]]`: a rule that matches a name by pattern rather than by name.
///
/// Typed fields rather than the modifiers a common blocker writes inside the pattern string. Three
/// decisions inside one string cannot be checked one at a time, and a typo in the middle is a rule
/// that quietly means something else.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
// Named for its file in the schema, where `Regex` alone could be anything.
#[schema(as = BlockingRegex)]
pub struct Regex {
    /// The expression, matched against the name in lower case with no trailing dot. It is
    /// required, and it is matched unanchored, so `ads\.` matches `img.ads.example.com`.
    pub pattern: Option<String>,
    /// What a match does: `block`, which is the default, or `allow`. An allow rule wins over
    /// every block, the same as an `[[allow]]` entry. An allow rule answers nothing, so it takes
    /// no `mode`, `block_v4` or `block_v6`.
    pub action: Option<String>,
    /// The query types this rule applies to, such as `["A", "AAAA"]`. Every type where the key
    /// is absent, and 16 distinct types at most: a type named twice counts once. An empty list
    /// is refused.
    pub qtype: Option<Vec<String>>,
    /// Whether the rule fires for the names the pattern does **not** match. Off by default. An
    /// inverted block rule blocks everything apart from what the pattern matches.
    pub invert: Option<bool>,
    /// What a blocked answer is for this rule: `zero`, `nodata`, `nxdomain` or `address`. The
    /// group's answer where this rule names none. `address` needs `block_v4` or `block_v6`, and
    /// an allow rule takes no mode.
    pub mode: Option<String>,
    /// The IPv4 address to answer with. Only where this rule's mode is `address`, which an
    /// address needs written.
    pub block_v4: Option<String>,
    /// The IPv6 address to answer with. Only where this rule's mode is `address`, which an
    /// address needs written.
    pub block_v6: Option<String>,
    /// The groups this rule applies to, by name. Every group where the key is absent, and an
    /// empty list is refused: a rule for nobody is a rule nothing reads.
    pub groups: Option<Vec<String>>,
    /// Why, for the person reading the file in a year. Nothing reads it.
    pub note: Option<String>,
}

/// `clients.toml`: who is asking, by name, and the policy each one is under.
///
/// Entries only. Each `[[client]]` is a name and the selectors that pick it out, each
/// `[[group]]` is a policy a client joins, and the file carries no settings of its own.
///
/// Both in one file because a group is what a client is for.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Clients {
    /// The clients this server knows about. 256 at most.
    #[serde(rename = "client", skip_serializing_if = "Option::is_none")]
    pub client: Option<Vec<Client>>,
    /// The groups a client joins. 64 at most, and `default` is one of them whether the file
    /// writes it, so a file that leaves it out holds 63 others.
    #[serde(rename = "group", skip_serializing_if = "Option::is_none")]
    pub group: Option<Vec<Group>>,
}

/// One `[[client]]`: a name, and the selectors that pick it out.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
// Named for its file in the schema, where `Client` alone could be anything.
#[schema(as = ClientsClient)]
pub struct Client {
    /// What to call this client. Lower case letters, digits and hyphens, 40 bytes at most,
    /// and unique in the file. It names the client in a query log row, so it is checked like
    /// a name. `default` is refused: that is the name every query matching no selector has.
    pub name: Option<String>,
    /// Source addresses that are this client, of either family. A subnet goes in `subnets`,
    /// and a link-local IPv6 address is refused. A client has one selector at least and 64 at
    /// most, across `addresses`, `subnets` and `arrived_on` together.
    pub addresses: Option<Vec<String>>,
    /// Prefixes whose addresses are this client, such as `192.168.20.0/24`. A bare address is
    /// a range of one. `/0` is refused, because that is what the `default` client means. It
    /// counts toward the 64 selectors of the client.
    pub subnets: Option<Vec<String>>,
    /// Listening addresses of this server. A query sent to one of them is this client, which
    /// is how an operator names a link rather than a machine. It counts toward the 64 selectors
    /// of the client.
    pub arrived_on: Option<Vec<String>>,
    /// The `[[group]]` this client is in, by name. A client with no group is in `default`, and
    /// a name no `[[group]]` in this file declares is refused.
    pub group: Option<String>,
}

/// One `[[group]]`: a blocking policy with a name, that a client joins.
///
/// A group says which sources apply to its clients, which names it allows or blocks above
/// the entries in `blocking.toml`, and what a blocked answer looks like for it.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
// Named for its file in the schema, where `Group` alone could be anything.
#[schema(as = ClientsGroup)]
pub struct Group {
    /// What to call this group. The alphabet and the length of a client name. `default` is
    /// allowed here and means the group every client with no `group` key is in.
    pub name: Option<String>,
    /// Which sources of `blocking.toml` apply: the word `all`, or a list of 64 of their ids at
    /// most. It is required, because an absent key that meant `all` and an empty list that meant none
    /// were two lines differing by two characters.
    pub sources: Option<SourceChoice>,
    /// Whether anything is tested for this group at all. `true` by default, and `false` is
    /// how an operator says "no blocking for these machines".
    pub blocking: Option<bool>,
    /// Names allowed for this group alone, above the `[[allow]]` entries of `blocking.toml`.
    /// A name covers the names under it. No note here, unlike a baseline entry. 1000 at most.
    pub allow: Option<Vec<String>>,
    /// Names blocked for this group alone, above the `[[block]]` entries of `blocking.toml`.
    /// 1000 at most.
    pub block: Option<Vec<String>>,
    /// What a blocked answer is for this group: `zero`, `nodata`, `nxdomain` or `address`.
    /// The `mode` of `blocking.toml` where this group names none. `address` needs `block_v4`
    /// or `block_v6`.
    pub mode: Option<String>,
    /// The IPv4 address to answer with. Only where this group's mode is `address`, which an
    /// address needs written.
    pub block_v4: Option<String>,
    /// The IPv6 address to answer with. Only where this group's mode is `address`, which an
    /// address needs written.
    pub block_v6: Option<String>,
    /// Whether the names inside an answer are tested for this group as well as the name asked
    /// for. The `cname_blocking` of `blocking.toml` where this group names none.
    pub cname_blocking: Option<bool>,
    /// Whether the canary domain is answered NXDOMAIN for this group. The `canary` of
    /// `blocking.toml` where this group names none.
    pub canary: Option<bool>,
    /// What this group does about the Private Relay names: `allow` or `block`. The
    /// `private_relay` of `blocking.toml` where this group names none.
    pub private_relay: Option<String>,
}

/// `sources = "all"`, or `sources = ["one", "two"]`.
///
/// Two shapes for one key, because "every enabled source, including one added tomorrow" is a
/// thing a file says rather than a thing a missing key implies. Untagged, so TOML reads the
/// word and the list without a wrapper an operator would have to write.
#[derive(Debug, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(untagged)]
// Named for its file in the schema, where `SourceChoice` alone could be anything.
#[schema(as = ClientsSourceChoice)]
pub enum SourceChoice {
    /// The word `all`. Any other word is refused while the file is checked, so the message
    /// names the group rather than coming out of the parser.
    Word(String),
    /// The ids this group uses, in the order they are tried.
    Ids(Vec<String>),
}

/// `zones/<zone-id>/zone.toml`: what one local zone is.
///
/// The directory holding it is the zone's identity, and this file says what the zone is
/// called. The two differ on purpose: a zone renamed keeps its directory, its history and its
/// rollbacks.
///
/// The records are in `records.zone` beside it, as an RFC 1035 master file. That file is not
/// TOML, so it has no type here.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Zone {
    /// The name this zone answers for, such as `home.arpa`. Required. The root is refused,
    /// because a zone for the root answers every name and nothing would resolve. A local root is
    /// the root alone, `"."`, because it answers no client.
    pub name: Option<String>,
    /// What kind of zone it is: `primary`, which is the default, where the records are here,
    /// `stub`, where the zone is on other servers and this server knows its name servers,
    /// `secondary`, whose records this server copies from its primaries by zone transfer,
    /// `catalog`, a catalog zone (RFC 9432) whose records this server builds, `local_root`, a
    /// copy of the root zone for the walk of this server alone (RFC 8806), or
    /// `secondary_catalog`, a secondary whose records are a catalog zone of another server, from
    /// which this server makes its members.
    pub kind: Option<String>,
    /// Whether the zone is served. `false` keeps the zone checked and out of the answers. On
    /// unless set. This build reads `false` and does not serve such a zone yet.
    pub enabled: Option<bool>,
    /// The servers that a stub learns its name servers from, or that a secondary or a local root
    /// copies its records from, each an address with a port after it or without one for 53, eight
    /// at most, and sixteen for a local root. Without it, a stub keeps its NS set and the
    /// addresses in `records.zone`, and with it, the zone has no `records.zone`. A secondary needs
    /// one at least, and has no `records.zone`, and so does a secondary catalog zone. A local root
    /// without it copies the root zone from the built-in list of sources. On a stub, a secondary,
    /// a secondary catalog zone or a local root alone.
    pub primaries: Option<Vec<String>>,
    /// Whether the answers under a stub are validated: `validate`, which is the default, or
    /// `insecure`, as in `[[forward]]`. On a stub alone.
    pub dnssec: Option<String>,
    /// Whether an answer under a stub that points at a private address is refused, as in
    /// `[[forward]]`. On unless set. On a stub alone.
    pub rebind_protection: Option<bool>,
    /// Who can change the zone with an RFC 2136 update. Without it, the zone takes no update. On a
    /// primary, and on a secondary with `forward` alone.
    pub update: Option<ZoneUpdate>,
    /// The lifetime of a record that the API adds to this zone without one, in seconds, in place
    /// of `default_ttl` of `[zones]` in `server.toml`. Between 0 and 2147483647. On a primary
    /// alone.
    pub default_ttl: Option<u32>,
    /// The lifetime of an NS set that the API adds to this zone without a lifetime, in seconds, in
    /// place of `ns_ttl` of `[zones]`. Between 0 and 2147483647. Without either, the NS set takes
    /// `default_ttl`. On a primary alone.
    pub ns_ttl: Option<u32>,
    /// Whether the records of this zone take an expiry time, the mark `;expires=` of
    /// `records.zone`. Off unless set, and then `;expires=` is the text of a comment. It cannot be
    /// turned on over an expiry time that has passed, nor off while a record holds one. On a
    /// primary whose records are one file alone.
    pub record_expiry: Option<bool>,
    /// How the server moves the serial of this zone, in place of `serial` of `[zones]`:
    /// `increment`, `unixtime` or `date`. On a primary alone.
    pub serial: Option<String>,
    /// The networks whose clients get answers from this zone, in place of `query_from` of
    /// `[zones]`, up to 64 entries. On a primary, a secondary, a catalog zone or a secondary
    /// catalog zone. A catalog zone and a secondary catalog zone without it answer loopback alone,
    /// `127.0.0.0/8` and `::1/128`.
    pub query_from: Option<Vec<String>>,
    /// The secondaries that this zone notifies when its serial changes, in place of `notify` of
    /// `[zones]` whole. Up to 16 entries, in the forms of `notify` of `[zones]`. `[]` notifies
    /// nobody. On a primary, a secondary, a catalog zone or a secondary catalog zone. A NOTIFY goes
    /// to each entry at a change of the serial and at each start, over UDP.
    pub notify: Option<Vec<String>>,
    /// The TSIG key that signs the NOTIFY of this zone, in place of `notify_key` of `[zones]`: the
    /// name of a key of the server, such as `notify.example.com`. Without it, the zone takes the
    /// key of `[zones]`, and without either its NOTIFY goes unsigned. A member of a secondary
    /// catalog zone without it takes the key of its first profile or of `[member]` first. Where the server does not
    /// hold the key, the zone sends no NOTIFY, and the log warns at each revision. On a primary, a
    /// secondary, a catalog zone or a secondary catalog zone.
    pub notify_key: Option<String>,
    /// The networks whose hosts can notify this secondary, beside its primaries, in place of
    /// `notify_from` of `[zones]` whole. Up to 64 entries, each an address or a subnet. `[]` lets
    /// the primaries alone notify it. On a secondary or a secondary catalog zone alone.
    pub notify_from: Option<Vec<String>>,
    /// The TSIG key of the primaries of this secondary: the name of a key of the server, such as
    /// `xfr.example.com`. The secondary signs its checks of the serial and its transfers with it,
    /// and takes a NOTIFY only where the key signed it, from a sender that its primaries or
    /// `notify_from` allow. Without it, the checks and the transfers go unsigned, and a NOTIFY is
    /// taken signed or not. Where the server does not hold the key, the secondary takes no NOTIFY
    /// and checks and transfers nothing, and the log warns at each revision. On a secondary and a
    /// secondary catalog zone. A member of a secondary catalog zone that names none takes the key
    /// of its first profile or of `[member]`, never the catalog's own.
    pub primary_key: Option<String>,
    /// The pins of the keys of the encrypted primaries of a secondary: 1 to 8, each the SHA-256 of
    /// the SubjectPublicKeyInfo of a certificate, in padded standard base64, each once. With them,
    /// a primary passes where the key of its certificate matches a pin, with no check of its chain,
    /// its name or its dates. On a secondary whose `primaries` are `tls://` or `quic://` entries
    /// alone.
    pub primary_pins: Option<Vec<String>>,
    /// Whether the secondary shows the client identity of transfers of this node to its primaries,
    /// for mutual TLS. Off unless set. On a secondary whose `primaries` are `tls://` or `quic://`
    /// entries alone, which also refuses `false` on plain primaries.
    pub primary_client_certificate: Option<bool>,
    /// The least time between two checks of the serial of a secondary, in seconds, in place of
    /// `min_refresh` of `[zones]`. The refresh of the SOA of the copy is held to it. Between 60 and
    /// 2147483647. On a secondary or a secondary catalog zone alone.
    pub min_refresh: Option<u32>,
    /// The most time between two checks of the serial of a secondary, in seconds, in place of
    /// `max_refresh` of `[zones]`. At least the `min_refresh` in force, and at most 2147483647. On a
    /// secondary or a secondary catalog zone alone.
    pub max_refresh: Option<u32>,
    /// The least time before a secondary tries again after a failed check, in seconds, in place of
    /// `min_retry` of `[zones]`. The retry of the SOA of the copy is held to it. Between 10 and
    /// 2147483647. On a secondary or a secondary catalog zone alone.
    pub min_retry: Option<u32>,
    /// The most time before a secondary tries again after a failed check, in seconds, in place of
    /// `max_retry` of `[zones]`. At least the `min_retry` in force, and at most 2147483647. On a
    /// secondary or a secondary catalog zone alone.
    pub max_retry: Option<u32>,
    /// What a copy of this secondary needs of its ZONEMD record (RFC 8976) to load, in place of
    /// `zonemd` of `[zones]`: `off`, `verify` or `require`. On a secondary or a secondary catalog
    /// zone alone.
    pub zonemd: Option<String>,
    /// The id of the catalog zone of this server that lists this zone, a zone of kind `catalog`.
    /// On a primary alone. This build builds the catalog zone and does not serve one yet.
    pub catalog: Option<String>,
    /// The values of `group` of this zone in its catalog zones: 0 to 8 values, each 1 to 255
    /// characters of printable ASCII, and each once. Needs `catalog`.
    pub catalog_groups: Option<Vec<String>>,
    /// The id of a second catalog zone of this server that lists this zone too, with a `coo` to
    /// the catalog zone of `catalog`: the catalog zone that the zone leaves. Needs `catalog`, and
    /// names another catalog zone.
    pub catalog_leaving: Option<String>,
    /// A number that the label of this zone in its catalog zones takes, 0 to 65535 and 0 by
    /// default. A new number gives the zone a new label, so each consumer removes the zone with
    /// its state and makes it again. Needs `catalog`.
    pub catalog_epoch: Option<u32>,
    /// The names under which a secondary catalog zone makes its members: 1 to 64 names, each
    /// once in any case. A member is a zone at or below one of them. `"."` covers every name, and
    /// warns. Required on a secondary catalog zone, and on it alone.
    pub member_names: Option<Vec<String>>,
    /// The most members that a secondary catalog zone makes, 1 to 200, and 50 by default. On a
    /// secondary catalog zone alone.
    pub max_members: Option<u32>,
    /// Who can transfer this zone, as `[[transfer.allow]]` rules, in place of those of `[zones]`
    /// whole. A `[transfer]` table with no rule, or `allow = []`, closes the zone. On a primary, a
    /// secondary, a catalog zone or a secondary catalog zone.
    pub transfer: Option<ZoneTransfer>,
    /// How this server signs the zone, `[signing]`. On a primary alone. This build checks the table
    /// and signs no zone yet, so it refuses `enabled = true`.
    pub signing: Option<ZoneSigning>,
    /// `[member]`: the settings that each member of a secondary catalog zone takes where its own
    /// `zone.toml` and its first `[[group]]` write none. On a secondary catalog zone alone.
    pub member: Option<MemberSettings>,
    /// `[[group]]`: the settings of the members of one group of a secondary catalog zone, 16
    /// profiles at most, each with its own `name`. A member takes the first profile, in the order
    /// of the file, that names one of its groups. On a secondary catalog zone alone.
    pub group: Option<Vec<MemberSettings>>,
    /// The id of the secondary catalog zone of this server that made this zone, a zone of kind
    /// `secondary_catalog` in the same revision. The zone then takes each setting that its own
    /// file leaves out from that catalog, and `primaries` is optional. On a secondary alone, with
    /// `member_label`. The catalog writes it in each member that it makes.
    pub member_of: Option<String>,
    /// The label of this zone in its secondary catalog zone: one label in the text form of a
    /// master file, with `\.` and `\DDD` escapes, 1 to 63 octets, in any case. Required with
    /// `member_of`, and on a secondary alone.
    pub member_label: Option<String>,
    /// The groups of this zone in its secondary catalog zone: 0 to 8 values, each 1 to 255
    /// characters of printable ASCII, and each once. The member takes the first `[[group]]` of
    /// the catalog, in the order of its file, that names one of them. Needs `member_of`.
    pub member_groups: Option<Vec<String>>,
}

/// `[member]` and each `[[group]]` of the `zone.toml` of a secondary catalog zone: the settings of
/// its members. Each takes the range of the key of the same name of `zone.toml`, and replaces the
/// value of a later place whole: the own `zone.toml` of a member first, then its first
/// `[[group]]`, then `[member]`, then `[zones]` of `server.toml`. Each other key of `zone.toml` is
/// refused here with the words of its kind.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MemberSettings {
    /// The value of `group` that this profile is for: 1 to 255 characters of printable ASCII,
    /// each name once in the file, two cases two names. Required in a `[[group]]`, and refused
    /// in `[member]`.
    pub name: Option<String>,
    /// Whether a member of this group is made. On unless set. In a `[[group]]` alone.
    pub take: Option<bool>,
    /// The servers that a member copies its records from, as `primaries` of `zone.toml`, 1 to 8.
    /// Where no place writes them, a member takes the `primaries` of its catalog.
    pub primaries: Option<Vec<String>>,
    /// The networks whose clients get answers from a member, as `query_from` of `zone.toml`.
    pub query_from: Option<Vec<String>>,
    /// The secondaries that a member notifies, as `notify` of `zone.toml`.
    pub notify: Option<Vec<String>>,
    /// The TSIG key that signs the NOTIFY of a member, as `notify_key` of `zone.toml`. Where no
    /// place writes it, a member takes `notify_key` of `[zones]`.
    pub notify_key: Option<String>,
    /// Who, beside its primaries, can notify a member, as `notify_from` of `zone.toml`.
    pub notify_from: Option<Vec<String>>,
    /// The TSIG key that signs each check and each transfer of a member, and that its NOTIFY in
    /// must carry, as `primary_key` of `zone.toml`. A member never takes the catalog's own key, so
    /// `[member]` gives the key of every member that names none of its own or of its profile.
    pub primary_key: Option<String>,
    /// The pins of the encrypted primaries of the table, as `primary_pins` of `zone.toml`: a member
    /// that takes the `primaries` of the table takes them with it.
    pub primary_pins: Option<Vec<String>>,
    /// Whether a member that takes the table shows the client identity of this node to its
    /// encrypted primaries, as `primary_client_certificate` of `zone.toml`. Refused in this build,
    /// `false` too: no reader of the client identity reads a table yet.
    pub primary_client_certificate: Option<bool>,
    /// As `min_refresh` of `zone.toml`, for a member.
    pub min_refresh: Option<u32>,
    /// As `max_refresh` of `zone.toml`, for a member.
    pub max_refresh: Option<u32>,
    /// As `min_retry` of `zone.toml`, for a member.
    pub min_retry: Option<u32>,
    /// As `max_retry` of `zone.toml`, for a member.
    pub max_retry: Option<u32>,
    /// Refused: a member turns off in its own `zone.toml`.
    pub enabled: Option<bool>,
    /// Refused: a member takes `zonemd` from its own `zone.toml` or from `[zones]`.
    pub zonemd: Option<String>,
    /// Refused: a key of a stub, and a member is a secondary.
    pub dnssec: Option<String>,
    /// Refused: a key of a stub, and a member is a secondary.
    pub rebind_protection: Option<bool>,
    /// Refused: a key of a primary, and a member is a secondary. Any value is refused, so it is
    /// read as a value of TOML of any shape.
    #[schema(value_type = Object)]
    pub update: Option<toml::Value>,
    /// Refused: a key of a primary, and a member is a secondary.
    pub default_ttl: Option<u32>,
    /// Refused: a key of a primary, and a member is a secondary.
    pub ns_ttl: Option<u32>,
    /// Refused: a key of a primary, and a member is a secondary.
    pub record_expiry: Option<bool>,
    /// Refused: a key of a primary, and a member is a secondary.
    pub serial: Option<String>,
    /// Who can transfer a member, as `[[member.transfer.allow]]` or `[[group.transfer.allow]]`
    /// rules, in the form of `[[transfer.allow]]` of `zone.toml`.
    pub transfer: Option<ZoneTransfer>,
}

/// `[signing]` of `zone.toml`: how this server signs a primary with DNSSEC.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ZoneSigning {
    /// Whether the zone is signed. Off unless set, and this build refuses `true`.
    pub enabled: Option<bool>,
    /// The algorithm of the key: `ecdsap256sha256`, which is the default, `ed25519`, or
    /// `rsasha256` for a key that was made elsewhere.
    pub algorithm: Option<String>,
    /// Whether the zone has two keys, one that signs the zone and one that signs the keys. Off
    /// unless set, and this build refuses `true`.
    pub split_keys: Option<bool>,
    /// How the zone proves that a name is not there: `nsec`, which is the default, or `nsec3`.
    pub denial: Option<String>,
    /// How many days a signature holds, 14 to 90, and 30 by default.
    pub signature_days: Option<u16>,
    /// How many days the key that signs the zone stays, on a zone with two keys alone. This build
    /// has no such zone, so it refuses the key.
    pub zsk_days: Option<u16>,
}

/// `[update]` of `zone.toml`: the rules of the update policy of a primary, or the rules of the
/// forwarding of a secondary.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ZoneUpdate {
    /// The rules, each one `[[update.allow]]`. An update must be covered by them. On a primary
    /// alone.
    pub allow: Option<Vec<UpdateAllow>>,
    /// How the records that updates add age, `[update.aging]`. Without it, they never age. This
    /// release reads and checks it, and a later release acts on it. On a primary alone.
    pub aging: Option<UpdateAging>,
    /// The clients whose signed updates a secondary forwards to its primaries, each one
    /// `[[update.forward]]`, 8 at most. On a secondary alone. A signed update that a rule takes
    /// goes to plain primaries. A secondary whose primaries are encrypted, over TLS or QUIC alone,
    /// forwards no update: each of its updates gets the answer of a zone with no forward.
    pub forward: Option<Vec<UpdateForward>>,
}

/// One `[[update.forward]]` of the `zone.toml` of a secondary: the clients whose signed updates
/// go to the primaries. A rule names `from`, `key` or both, and every condition must match. An
/// unsigned update never forwards.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateForward {
    /// The networks a client comes from, 1 to 64 addresses or ranges, such as `192.168.1.0/24`. An
    /// update signed by a key that this server does not hold forwards as it came, and only by a
    /// rule with `from`: the name of such a key proves nothing, so `from` decides.
    pub from: Option<Vec<String>>,
    /// The TSIG keys that sign the update: the names of 1 to 8 keys, in the form of `key` of
    /// `[[update.allow]]`. An update signed by a key that this server holds forwards only by a
    /// rule that names the key, signed again by `primary_key`, so the primary sees every such
    /// client as one. A rule of `key` alone whose key the server does not hold forwards nobody,
    /// and the revision warns.
    pub key: Option<Vec<String>>,
}

/// `[update.aging]` of `zone.toml`: the two intervals of aging. Each is a time with the
/// units of a lifetime in a zone file, such as `"7d"` or `"36h"`, from 1 hour to 365 days, and 7
/// days unless set.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateAging {
    /// How long after a refresh a further refresh of the record changes nothing.
    pub no_refresh_interval: Option<String>,
    /// How long after the no-refresh interval a record that nobody refreshed stays.
    pub refresh_interval: Option<String>,
}

/// One `[[update.allow]]`: who can change which names and types of the zone. A rule names
/// `from`, `key` or both, and every condition must match.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateAllow {
    /// The networks a sender comes from, as addresses or ranges, such as `192.168.1.2/32`.
    pub from: Option<Vec<String>>,
    /// The TSIG keys that sign the update: the names of 1 to 8 keys, each a domain name of at most
    /// 128 octets in wire format, with or without its last dot, in any case. An unsigned update
    /// never matches a rule with `key`. Only a rule with `key` covers the SOA and the NS set at
    /// the apex, where `types` names them. A zone holds 16 rules with `key` at most. A name that
    /// the server holds no key of allows nobody, and the revision warns.
    pub key: Option<Vec<String>>,
    /// The names the rule covers: a name, or `*.` and a name for every name below it.
    pub names: Option<Vec<String>>,
    /// The types the rule covers, by name, or `*` for every type.
    pub types: Option<Vec<String>>,
    /// Whether the rule takes an update over UDP, where a sender can forge its address. Off unless
    /// set for a rule without `key`, and on unless set for a rule with `key`, whose signature
    /// proves the sender.
    pub udp: Option<bool>,
}

/// One `[[block]]` or `[[allow]]`: a name an operator decided about.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
// Named for its file in the schema, where `Entry` alone could be anything.
#[schema(as = BlockingEntry)]
pub struct Entry {
    /// The name. It covers the names under it, the same as a plain name in a source with
    /// `subtree` on.
    pub name: Option<String>,
    /// Why, for the person reading the file in a year. Nothing reads it, and it goes in the
    /// audit row of the change that added it.
    pub note: Option<String>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Every setting one of the two files of settings carries, as TOML spells it.
    fn settings<T: serde::Serialize>(file: &T) -> Vec<String> {
        let value = serde_json::to_value(file).unwrap();
        value
            .as_object()
            .expect("a configuration file is an object")
            .keys()
            .cloned()
            .collect()
    }

    /// The keys of `file` that hold a value, as TOML spells them: a key left `None` is left out.
    fn written<T: serde::Serialize>(file: &T) -> Vec<String> {
        let value = serde_json::to_value(file).unwrap();
        value
            .as_object()
            .expect("a table is an object")
            .iter()
            .filter(|(_, value)| !value.is_null())
            .map(|(key, _)| key.clone())
            .collect()
    }

    /// Every key `blocking.toml` can carry.
    ///
    /// Mostly entries rather than settings, so most of its keys are the fields of a
    /// `[[source]]` and of an entry rather than top-level names. One example with every
    /// field set is what enumerates them, so a field added here without a row in the manual
    /// fails the build the same way a setting does.
    fn blocking_keys() -> Vec<String> {
        let example = Blocking {
            enabled: Some(true),
            refresh_hours: Some(24),
            min_refresh_minutes: Some(60),
            mode: Some(String::from("zero")),
            block_v4: Some(String::from("0.0.0.0")),
            block_v6: Some(String::from("::")),
            answer_ttl_seconds: Some(2),
            block_report: Some(true),
            cname_blocking: Some(true),
            canary: Some(true),
            private_relay: Some(String::from("allow")),
            bypass: Some(vec![String::from("192.168.1.10")]),
            max_source_bytes: Some(1),
            max_invalid_percent: Some(1),
            min_rules: Some(1),
            min_share_percent: Some(1),
            max_compiled_bytes: Some(1),
            max_count_drift_percent: Some(1),
            source: Some(vec![Source {
                id: Some(String::from("id")),
                url: Some(String::from("url")),
                path: Some(String::from("path")),
                private: Some(true),
                action: Some(String::from("block")),
                subtree: Some(true),
                exceptions: Some(String::from("source")),
                format: Some(String::from("auto")),
                refresh_hours: Some(24),
                max_source_bytes: Some(1),
                max_invalid_percent: Some(1),
                min_rules: Some(1),
                min_share_percent: Some(1),
                max_compiled_bytes: Some(1),
                max_count_drift_percent: Some(1),
            }]),
            block: Some(vec![Entry {
                name: Some(String::from("name")),
                note: Some(String::from("note")),
            }]),
            allow: Some(vec![Entry {
                name: Some(String::from("name")),
                note: Some(String::from("note")),
            }]),
            regex: Some(vec![Regex {
                pattern: Some(String::from("^ads\\.")),
                action: Some(String::from("block")),
                qtype: Some(vec![String::from("AAAA")]),
                invert: Some(false),
                mode: Some(String::from("nxdomain")),
                block_v4: Some(String::from("192.0.2.1")),
                block_v6: Some(String::from("2001:db8::1")),
                groups: Some(vec![String::from("kids")]),
                note: Some(String::from("note")),
            }]),
        };
        let value = serde_json::to_value(&example).unwrap();
        let mut out = Vec::new();
        // The fields of the tables inside the file, as a set. `name` is a field of both `[[block]]`
        // and `[[allow]]` and means the same thing in each, so one row of the manual covers it.
        let mut nested: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let object = value.as_object().expect("a file is an object");
        for (table, entries) in object {
            out.push(table.clone());
            let Some(entries) = entries.as_array() else {
                continue;
            };
            for entry in entries {
                let Some(fields) = entry.as_object() else {
                    continue;
                };
                for field in fields.keys() {
                    nested.insert(field.clone());
                }
            }
        }
        // A key that names a setting of the file **and** a setting of a source is two settings, so
        // the manual needs a row for each and this names it twice. `refresh_hours` is both, and a
        // version of this that deduped let either row disappear without failing. Found by review.
        out.extend(nested);
        out
    }

    /// Every key `clients.toml` can carry.
    ///
    /// Entries only, so its keys are `client` and the four fields of one client. One example
    /// with every field set is what enumerates them, the same as `blocking_keys`.
    ///
    /// `name` is a key here and a key of a `blocking.toml` entry, so it counts twice and the
    /// manual needs a row in each table. A client name and a blocked name are two different
    /// things, and one row cannot say both.
    fn clients_keys() -> Vec<String> {
        let example = Clients {
            client: Some(vec![Client {
                name: Some(String::from("name")),
                addresses: Some(vec![String::from("192.168.1.42")]),
                subnets: Some(vec![String::from("192.168.20.0/24")]),
                arrived_on: Some(vec![String::from("10.0.5.53")]),
                group: Some(String::from("kids")),
            }]),
            group: Some(vec![Group {
                name: Some(String::from("kids")),
                sources: Some(SourceChoice::Word(String::from("all"))),
                blocking: Some(true),
                allow: Some(vec![String::from("allowed.example")]),
                block: Some(vec![String::from("blocked.example")]),
                mode: Some(String::from("nxdomain")),
                block_v4: Some(String::from("192.0.2.1")),
                block_v6: Some(String::from("2001:db8::1")),
                cname_blocking: Some(false),
                canary: Some(false),
                private_relay: Some(String::from("block")),
            }]),
        };
        let value = serde_json::to_value(&example).unwrap();
        let mut out = Vec::new();
        let object = value.as_object().expect("a file is an object");
        for (table, entries) in object {
            out.push(table.clone());
            let Some(entries) = entries.as_array() else {
                continue;
            };
            for entry in entries {
                let Some(fields) = entry.as_object() else {
                    continue;
                };
                for field in fields.keys() {
                    out.push(field.clone());
                }
            }
        }
        out
    }

    /// Every key one `[[forward]]` of `server.toml` can carry, and the table's own name.
    ///
    /// [`settings`] cannot find these. A default `Server` holds no forward, and `From` writes the
    /// key only where there is one, so the file shape of the default names nothing about them. One
    /// example with every field set is what enumerates them, the same way `[[source]]` is
    /// enumerated. A field added here without a row in the manual then fails the build.
    fn forward_keys() -> Vec<String> {
        let example = Forward {
            suffix: Some(String::from("home.lan")),
            to: Some(vec![String::from("192.168.1.1")]),
            dnssec: Some(String::from("validate")),
            note: Some(String::from("why")),
            rebind_protection: Some(true),
        };
        let mut out = vec![String::from("forward")];
        out.extend(settings(&example));
        out
    }

    /// Every key one `[[negative_trust_anchor]]` of `server.toml` can carry, and the table's own
    /// name, enumerated from one example for the reason [`forward_keys`] gives.
    fn negative_anchor_keys() -> Vec<String> {
        let example = NegativeTrustAnchor {
            suffix: Some(String::from("broken.example")),
            until: Some(Moment(String::from("2026-10-01T18:00:00Z"))),
            note: Some(String::from("why")),
            probe: Some(true),
        };
        let mut out = vec![String::from("negative_trust_anchor")];
        out.extend(settings(&example));
        out
    }

    /// Every key the `[zones]` table of `server.toml` can carry, and the table's own name. One
    /// example with every field set enumerates them, because `name_server` has no default and the
    /// default table writes no key for it.
    fn zone_defaults_keys() -> Vec<String> {
        let example = ZoneDefaults {
            default_ttl: Some(3600),
            ns_ttl: Some(86400),
            serial: Some(String::from("increment")),
            name_server: Some(String::from("ns1.example.net")),
            responsible: Some(String::from("hostmaster")),
            soa_ttl: Some(3600),
            refresh: Some(3600),
            retry: Some(900),
            expire: Some(1_209_600),
            minimum: Some(300),
            query_from: Some(vec![String::from("0.0.0.0/0")]),
            notify: Some(vec![String::from("192.0.2.53")]),
            notify_key: Some(String::from("notify.example.com")),
            notify_from: Some(vec![String::from("10.0.0.0/24")]),
            min_refresh: Some(300),
            max_refresh: Some(86400),
            min_retry: Some(60),
            max_retry: Some(3600),
            zonemd: Some(String::from("verify")),
            transfer: Some(ZoneTransfer { allow: None }),
        };
        let mut out = vec![String::from("zones")];
        out.extend(settings(&example));
        // The rules of `[[zones.transfer.allow]]` take the keys of a rule of `zone.toml`, which
        // [`zones_keys`] names once for both files.
        out.push(String::from("transfer.allow"));
        out
    }

    /// The keys of `[audit]`, and the name of the table.
    fn audit_keys() -> Vec<String> {
        let mut out = vec![String::from("audit")];
        out.extend(settings(&Audit { keep_days: None }));
        out
    }

    /// The keys of `sign-in.toml` and of its one table.
    fn sign_in_keys() -> Vec<String> {
        let mut out = settings(&SignIn::default());
        out.extend(settings(&Oidc::default()));
        out
    }

    /// The one default a `[[negative_trust_anchor]]` has, which is its probe.
    ///
    /// The other three keys have none. An entry with no suffix or no end is refused, and a note is
    /// the operator's own words or nothing. From a checked entry, as [`forward_defaults`] is.
    fn negative_anchor_defaults() -> Vec<(String, String)> {
        let text = "[[negative_trust_anchor]]\nsuffix = \"broken.example\"\nuntil = 2026-10-01T18:00:00Z\n";
        let raw: Server = toml::from_str(text).expect("valid TOML");
        let checked = crate::Server::validate(raw, std::path::Path::new("server.toml"))
            .expect("an entry with neither note nor probe set");
        let back = Server::from(&checked);
        let anchors = back.negative_trust_anchor.expect("one entry");
        let first = anchors.first().expect("one entry");
        vec![(
            String::from("probe"),
            toml::Value::try_from(first.probe).unwrap().to_string(),
        )]
    }

    /// The one default a `[[forward]]` has, which is its DNSSEC policy.
    ///
    /// The other three keys have none. A forward with no suffix and no destination is refused,
    /// because nothing can stand in for which names it is about or where they go, and a note is
    /// the operator's own words or nothing.
    ///
    /// From a checked entry rather than from the word, so the page is held to what the server does
    /// with an entry that names no policy.
    fn forward_defaults() -> Vec<(String, String)> {
        let text = "[[forward]]\nsuffix = \"home.lan\"\nto = [\"192.168.1.1\"]\n";
        let raw: Server = toml::from_str(text).expect("valid TOML");
        let checked = crate::Server::validate(raw, std::path::Path::new("server.toml"))
            .expect("a forward with neither dnssec nor note set");
        let back = Server::from(&checked);
        let forward = back.forward.expect("one forward");
        let first = forward.first().expect("one forward");
        vec![(
            String::from("dnssec"),
            toml::Value::try_from(first.dnssec.clone())
                .unwrap()
                .to_string(),
        )]
    }

    /// Every key a zone's `zone.toml` can carry.
    ///
    /// `name` and `kind`, `update`, the keys of one `[[update.allow]]` under it, the keys of
    /// `[update.aging]`, `transfer` with the keys of one `[[transfer.allow]]`, and the settings that
    /// `[member]` and a `[[group]]` of a secondary catalog zone take, with `name` and `take` of a
    /// profile. The records beside it are a master file rather than TOML, so no key of this list is
    /// about them.
    fn zones_keys() -> Vec<String> {
        let example = Zone {
            name: Some(String::from("home.arpa")),
            kind: Some(String::from("primary")),
            enabled: Some(true),
            primaries: Some(vec![String::from("192.0.2.53")]),
            dnssec: Some(String::from("validate")),
            rebind_protection: Some(true),
            update: Some(ZoneUpdate {
                allow: None,
                aging: None,
                forward: None,
            }),
            default_ttl: Some(3600),
            ns_ttl: Some(86400),
            record_expiry: Some(false),
            serial: Some(String::from("increment")),
            query_from: Some(vec![String::from("192.168.1.0/24")]),
            notify: Some(vec![String::from("192.0.2.53")]),
            notify_key: Some(String::from("notify.example.com")),
            notify_from: Some(vec![String::from("10.0.0.0/24")]),
            primary_key: Some(String::from("xfr.example.com")),
            primary_pins: Some(vec![String::from(
                "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8=",
            )]),
            primary_client_certificate: Some(false),
            min_refresh: Some(300),
            max_refresh: Some(86400),
            min_retry: Some(60),
            max_retry: Some(3600),
            zonemd: Some(String::from("verify")),
            catalog: Some(String::from("catalog")),
            catalog_groups: Some(vec![String::from("operator-x-foo")]),
            catalog_leaving: Some(String::from("old-catalog")),
            catalog_epoch: Some(0),
            member_names: Some(vec![String::from("example.com")]),
            max_members: Some(50),
            transfer: Some(ZoneTransfer { allow: None }),
            signing: Some(ZoneSigning::default()),
            member: Some(MemberSettings::default()),
            group: Some(Vec::new()),
            member_of: Some(String::from("catalog-example")),
            member_label: Some(String::from("xcagvnti")),
            member_groups: Some(vec![String::from("operator-x-foo")]),
        };
        // The nine settings that `[member]` and a `[[group]]` take. The keys that they refuse
        // are left `None`, and so are left out: they have no row of their own.
        let member = MemberSettings {
            primaries: Some(vec![String::from("192.0.2.53")]),
            query_from: Some(vec![String::from("192.168.1.0/24")]),
            notify: Some(vec![String::from("192.0.2.53")]),
            notify_from: Some(vec![String::from("10.0.0.0/24")]),
            min_refresh: Some(300),
            max_refresh: Some(86400),
            min_retry: Some(60),
            max_retry: Some(3600),
            transfer: Some(ZoneTransfer { allow: None }),
            ..MemberSettings::default()
        };
        let rule = UpdateAllow {
            from: Some(vec![String::from("192.168.1.2")]),
            key: Some(vec![String::from("dhcp.home.arpa")]),
            names: Some(vec![String::from("*.dhcp.home.arpa")]),
            types: Some(vec![String::from("A")]),
            udp: Some(true),
        };
        let aging = UpdateAging {
            no_refresh_interval: Some(String::from("7d")),
            refresh_interval: Some(String::from("7d")),
        };
        let mut out = settings(&example);
        out.extend(written(&member));
        // The two keys of a profile alone.
        out.push(String::from("name"));
        out.push(String::from("take"));
        out.push(String::from("update.allow"));
        out.extend(settings(&rule));
        out.extend(settings(&ZoneSigning::default()));
        out.push(String::from("update.aging"));
        out.extend(settings(&aging));
        out.push(String::from("update.forward"));
        out.extend(settings(&UpdateForward {
            from: Some(vec![String::from("192.168.1.0/24")]),
            key: Some(vec![String::from("client.example.com")]),
        }));
        out.push(String::from("transfer.allow"));
        out.extend(settings(&TransferAllow {
            from: Some(vec![String::from("192.0.2.53")]),
            key: Some(vec![String::from("xfr.example.com")]),
            encrypted: Some(true),
            client_certificate: Some(vec![String::from(
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            )]),
        }));
        out
    }

    /// Every setting with the default the server uses, written the way TOML writes it.
    ///
    /// From the checked default rather than from the raw one, because the raw type's
    /// default is `None` everywhere and says nothing about what the server runs.
    fn defaults() -> Vec<(String, String)> {
        // The checked types, whose defaults are the values the server runs on. `Node`
        // and `Server` in this module are the raw ones, and their default is `None`
        // everywhere.
        let node = crate::node::Node::default();
        let server = crate::server::Server::default();
        let mut out = Vec::new();
        for file in [
            toml::Value::try_from(Node::from(&node)).unwrap(),
            toml::Value::try_from(Server::from(&server)).unwrap(),
        ] {
            let table = file.as_table().expect("a file is a table").clone();
            for (setting, value) in table {
                // A table of settings, such as `[zones]`, has a row for each of its keys and none
                // for its own name with a default.
                match value.as_table() {
                    Some(inner) => {
                        for (key, value) in inner {
                            out.push((key.clone(), value.to_string()));
                        }
                    }
                    None => out.push((setting, value.to_string())),
                }
            }
        }
        out.extend(blocking_defaults());
        out.extend(clients_defaults());
        out.extend(negative_anchor_defaults());
        out
    }

    /// The defaults of the keys that two files share by name, each with the heading of the part of
    /// the page that holds its table. `dnssec` and `rebind_protection` are keys of `[[forward]]`
    /// and of `zone.toml`, and `rebind_protection` is a key of `server.toml` too, so the first row
    /// of the page with the name can be another table's row. Review found the default of a stub
    /// read from the row of `server.toml`.
    fn scoped_defaults() -> Vec<(&'static str, String, String)> {
        let forward = forward_defaults().into_iter().map(|(key, default)| {
            (
                "### Sending some names to a resolver you choose",
                key,
                default,
            )
        });
        let zones = zones_defaults()
            .into_iter()
            .map(|(key, default)| ("## `zones/<zone-id>/zone.toml`", key, default));
        // `action` of a `[[source]]`, whose row comes before the one of a `[[regex]]` in the part
        // of `blocking.toml`. The writer leaves it out for a block source, so it is read from the
        // checked source and not from the shape of the file.
        let source = std::iter::once((
            "## `blocking.toml`",
            String::from("action"),
            source_action_default(),
        ));
        let audit = std::iter::once((
            "### How long the audit keeps an entry",
            String::from("keep_days"),
            crate::audit::Audit::default().keep_days().to_string(),
        ));
        // Each key of `sign-in.toml`, because `name` and `enabled` are keys of other files too.
        let sign_in = toml::Value::try_from(SignIn::from(&crate::sign_in::SignIn::default()))
            .unwrap()
            .as_table()
            .expect("a file is a table")
            .clone();
        let oidc = sign_in["oidc"].as_table().expect("a table").clone();
        let sign_in = sign_in
            .into_iter()
            .chain(oidc)
            .filter(|(key, _)| key != "oidc")
            .map(|(key, value)| ("## `sign-in.toml`", key, value.to_string()));
        forward
            .chain(zones)
            .chain(source)
            .chain(audit)
            .chain(sign_in)
            .collect()
    }

    /// The action of a source that leaves `action` out, as TOML text.
    fn source_action_default() -> String {
        let text = "[[source]]\nid = \"one\"\nurl = \"https://example.com/l\"\n";
        let raw: Blocking = toml::from_str(text).expect("valid TOML");
        let checked = crate::Blocking::validate(raw, std::path::Path::new("blocking.toml"))
            .expect("a source with no action");
        let action = checked.sources().first().expect("one source").action();
        toml::Value::String(String::from(action.word())).to_string()
    }

    /// The defaults a zone's `zone.toml` has: its kind, whether it is served, and the two
    /// settings of a stub, read out of a stub that sets neither.
    ///
    /// `name` has none: a zone with no name is refused, because nothing can stand in for what
    /// the zone answers for. `primaries` has none either, because without it a stub is static.
    fn zones_defaults() -> Vec<(String, String)> {
        let stub = crate::zones::validate_meta(
            &Zone {
                name: Some(String::from("corp.example")),
                kind: Some(String::from(crate::zones::STUB)),
                ..Zone::default()
            },
            std::path::Path::new("zone.toml"),
        )
        .unwrap();
        let crate::zones::ZoneKind::Stub(stub_settings) = stub.kind() else {
            panic!("a stub reads as a stub");
        };
        let value = |value: toml::Value| value.to_string();
        vec![
            (
                String::from("kind"),
                value(toml::Value::try_from(crate::zones::KIND).unwrap()),
            ),
            (
                String::from("enabled"),
                value(toml::Value::Boolean(stub.enabled())),
            ),
            (
                String::from("dnssec"),
                value(toml::Value::String(String::from(
                    stub_settings.dnssec().as_str(),
                ))),
            ),
            (
                String::from("rebind_protection"),
                value(toml::Value::Boolean(stub_settings.rebind_protection())),
            ),
            (
                String::from("catalog_epoch"),
                value(toml::Value::Integer(i64::from(
                    zone::catalog::Epoch::default().value(),
                ))),
            ),
            (
                String::from("primary_client_certificate"),
                value(toml::Value::Boolean(encrypted_shows_certificate())),
            ),
        ]
    }

    /// Whether a secondary with an encrypted primary that leaves `primary_client_certificate` out
    /// shows the client identity: the default of the key.
    fn encrypted_shows_certificate() -> bool {
        let secondary = crate::zones::validate_meta(
            &Zone {
                name: Some(String::from("corp.example")),
                kind: Some(String::from(crate::zones::SECONDARY)),
                primaries: Some(vec![String::from("tls://192.0.2.53")]),
                ..Zone::default()
            },
            std::path::Path::new("zone.toml"),
        )
        .unwrap();
        let crate::zones::ZoneKind::Secondary(secondary) = secondary.kind() else {
            panic!("a secondary reads as a secondary");
        };
        secondary
            .channel()
            .encrypted()
            .expect("an encrypted primary")
            .shows_client_certificate()
    }

    /// The two defaults a `[[source]]` has, read out of a source that sets neither.
    ///
    /// `blocking.toml` has no top-level settings, so the loop above finds none of these. The
    /// manual states them in its table, and a default changed in the code and left alone
    /// there is a row somebody plans against. Found by review.
    fn blocking_defaults() -> Vec<(String, String)> {
        let text = "[[source]]\nid = \"one\"\nurl = \"https://example.com/l\"\n";
        let raw: Blocking = toml::from_str(text).expect("valid TOML");
        let checked = crate::Blocking::validate(raw, std::path::Path::new("blocking.toml"))
            .expect("a source with neither field set");
        let back = Blocking::from(&checked);
        let source = back.source.expect("one source");
        let first = source.first().expect("one source");
        vec![
            (
                String::from("subtree"),
                toml::Value::try_from(first.subtree).unwrap().to_string(),
            ),
            (
                String::from("exceptions"),
                toml::Value::try_from(first.exceptions.clone())
                    .unwrap()
                    .to_string(),
            ),
        ]
    }

    /// The one default a `[[group]]` has, read out of a group that leaves it out.
    ///
    /// `clients.toml` has no top-level settings either, so the loop above finds this one
    /// nowhere. `blocking` is the only key of the file with a default the server invents. The
    /// rest are empty until somebody writes them, or they hand the answer to `blocking.toml`.
    /// A manual that said `false` here is a group an operator trusts to block and that blocks
    /// nothing. Found by review.
    fn clients_defaults() -> Vec<(String, String)> {
        let text = "[[group]]\nname = \"kids\"\nsources = \"all\"\n";
        let raw: Clients = toml::from_str(text).expect("valid TOML");
        let checked = crate::clients::validate(raw, std::path::Path::new("clients.toml"))
            .expect("a group with a name and its sources");
        let group = checked
            .groups()
            .iter()
            .find(|group| group.name.as_str() == "kids")
            .expect("the group this text declares");
        vec![(
            String::from("blocking"),
            toml::Value::try_from(group.blocking).unwrap().to_string(),
        )]
    }

    /// The manual names every setting, and names nothing that is not one.
    ///
    /// `docs/server/configuration.md` is written rather than generated, because a table of
    /// ranges reads better than anything a renderer produces. The list of settings is
    /// still the code's, so this test owns it: a setting added here without its row
    /// fails the build, and so does a row for a setting that is gone.
    #[test]
    fn the_manual_names_every_setting() {
        let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("the workspace root is two directories up")
            .join("docs/server/configuration.md");
        let text = std::fs::read_to_string(&page).expect("the manual page is there");

        // How many rows each key needs. One per setting it spells, which is two for a key that
        // names a setting of a file and a setting of a source, so neither row can disappear
        // quietly. Found by review of a check that asked only whether the key was mentioned.
        let mut wanted: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for setting in settings(&Node::default())
            .into_iter()
            .chain(settings(&Server::default()))
            .chain(blocking_keys())
            .chain(clients_keys())
            .chain(zones_keys())
            .chain(zone_defaults_keys())
            .chain(audit_keys())
            .chain(sign_in_keys())
            .chain(forward_keys())
            .chain(negative_anchor_keys())
        {
            *wanted.entry(setting).or_default() += 1;
        }
        let mut named = Vec::new();
        for (setting, rows) in &wanted {
            // In a table cell, as code. A mention in prose is not a row.
            let found = text.matches(&format!("| `{setting}`")).count();
            if found < *rows {
                named.push(format!(
                    "{setting} ({found} rows, and it is {rows} settings)"
                ));
            }
        }
        assert!(
            named.is_empty(),
            "docs/server/configuration.md has no row for {named:?}"
        );

        // The count above is over the whole page, so two rows in one table would satisfy a key that
        // means two settings while one of its two tables says nothing. A key twice in one table is
        // not something the page ever wants, so this refuses it and the count stays honest. Found by
        // review.
        let mut twice = Vec::new();
        for table in text.split("\n\n") {
            let mut seen: Vec<&str> = Vec::new();
            for line in table.lines().filter(|line| line.starts_with("| `")) {
                let key = line
                    .trim_start_matches("| `")
                    .split('`')
                    .next()
                    .unwrap_or_default();
                if seen.contains(&key) {
                    twice.push(String::from(key));
                }
                seen.push(key);
            }
        }
        assert!(
            twice.is_empty(),
            "docs/server/configuration.md has one table naming {twice:?} twice"
        );

        // The other direction: a row for something these files do not carry.
        let known: Vec<String> = settings(&Node::default())
            .into_iter()
            .chain(settings(&Server::default()))
            .chain(blocking_keys())
            .chain(clients_keys())
            .chain(zones_keys())
            .chain(zone_defaults_keys())
            .chain(audit_keys())
            .chain(sign_in_keys())
            .chain(forward_keys())
            .chain(negative_anchor_keys())
            .collect();
        for line in text.lines().filter(|line| line.starts_with("| `")) {
            let setting = line
                .trim_start_matches("| `")
                .split('`')
                .next()
                .unwrap_or_default();
            assert!(
                known.iter().any(|name| name == setting),
                "docs/server/configuration.md has a row for `{setting}`, which is not a setting"
            );
        }
    }

    /// The default in each row is the default the server uses.
    ///
    /// A row that names the setting and lies about its default is worse than no row:
    /// somebody sets a value believing they are changing something. The range and the
    /// prose are still nobody's but the writer's, which `docs/README.md` says.
    #[test]
    fn the_manual_says_the_real_default() {
        let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("the workspace root is two directories up")
            .join("docs/server/configuration.md");
        let text = std::fs::read_to_string(&page).expect("the manual page is there");

        // The part of the page from `heading` to the next heading.
        // The part of the page from `heading` to the next heading. A line inside a fenced block
        // is never a heading, so a `#` comment of an example cannot end the part, nor start one.
        // Review found a heading taken from inside a fence.
        let part = |heading: &str| -> String {
            let mut fenced = false;
            let mut inside = false;
            let mut lines = Vec::new();
            for line in text.lines() {
                let fence = line.starts_with("```");
                let is_heading =
                    !fenced && !fence && (line.starts_with("## ") || line.starts_with("### "));
                if is_heading && inside {
                    break;
                }
                if is_heading && line.starts_with(heading) {
                    inside = true;
                }
                if inside {
                    lines.push(line);
                }
                if fence {
                    fenced = !fenced;
                }
            }
            lines.join("\n")
        };
        let whole = text.clone();
        let mut wrong = Vec::new();
        let unscoped = defaults()
            .into_iter()
            .map(|(key, default)| (None, key, default));
        let scoped = scoped_defaults()
            .into_iter()
            .map(|(heading, key, default)| (Some(heading), key, default));
        for (heading, setting, default) in unscoped.chain(scoped) {
            let within = match heading {
                Some(heading) => part(heading),
                None => whole.clone(),
            };
            let Some(row) = within
                .lines()
                .find(|line| line.starts_with(&format!("| `{setting}`")))
            else {
                // A key of the whole page: `the_manual_names_every_setting` is the test for a
                // missing row. A key of one part: that test counts the page, and the row of
                // another table would satisfy it, so a row missing from its own part fails here.
                // Review found one skipped.
                if let Some(heading) = heading {
                    wrong.push(format!("`{setting}` has no row under {heading}"));
                }
                continue;
            };
            let said = row
                .split('|')
                .nth(2)
                .unwrap_or_default()
                .trim()
                .trim_matches('`')
                .to_string();
            if said != default {
                wrong.push(format!(
                    "`{setting}` says {said} and the default is {default}"
                ));
            }
        }
        assert!(wrong.is_empty(), "docs/server/configuration.md: {wrong:?}");
    }
}
