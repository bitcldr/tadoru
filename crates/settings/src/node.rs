//! `node.toml`: what this machine does.
//!
//! Node-local. Nothing here travels to another server in a cluster, because
//! every setting is about this machine's own network.

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::path::Path;

use tadoru_core::address::holds_every_public_address;
use tadoru_core::login_provider::HttpsUrl;
use tadoru_core::{ListenEntry, ListenList};

use crate::check;
use crate::error::ConfigError;
use crate::raw;
use crate::rules::{Applies, Limit, Rule, between};

pub(crate) mod proxy;

/// The name of this file inside the config root.
pub const FILE: &str = "node.toml";

/// The port a development run listens on.
///
/// Port 53 needs privilege that running from a checkout does not have. A
/// packaged installation binds 53 and drops privilege.
const DEVELOPMENT_PORT: u16 = 5300;

/// Where the metrics endpoint listens when the address names no port.
const METRICS_PORT: u16 = 9153;

/// Where `console_listen` listens when an address names no port: 53 for DNS and 43 for HTTPS.
const CONSOLE_PORT: u16 = 5343;

/// Where `api_listen` listens when an address names no port. Not 8053, the port of `http_listen`.
const API_PORT: u16 = 8453;

/// How many entries `api_trust` can hold, allow and deny entries counted. A home network has one
/// reverse proxy, or two.
pub const MAX_API_TRUST: usize = 16;

/// Where DNS over TLS listens when an address names no port (RFC 7858 section 3.1).
const TLS_PORT: u16 = 853;

/// The port of plain DNS, which RFC 7858 section 3.1 forbids to DNS over TLS.
const PLAIN_PORT: u16 = 53;

/// The port of `https_listen` where an entry names none, the port of HTTPS.
const HTTPS_PORT: u16 = 443;

/// The port of `http_listen` where an entry names none.
const HTTP_PORT: u16 = 8053;

/// Where DNS over QUIC listens when an address names no port (RFC 9250 section 4.1.1).
const QUIC_PORT: u16 = 853;

/// The port of `http3_listen` where an entry names none, the port of HTTPS.
const HTTP3_PORT: u16 = 443;

/// The URL path of every HTTP listener where the file names none, the path of the examples of
/// RFC 8484 section 4.1.1.
const HTTP_PATH: &str = "/dns-query";

/// The header a proxy names the client in where the file names none. Caddy and Traefik send it
/// by default, and nginx with one line.
const HTTP_CLIENT_HEADER: &str = "X-Forwarded-For";

/// How many addresses and subnets `allow_recursion` can hold.
///
/// The same number as `bypass` in `blocking.toml`, and for the same reason: every query that
/// needs recursion reads the whole list, so it stays small. A home network is a handful of
/// ranges, and an operator who needs more than this is describing something other than one
/// house.
pub const MAX_ALLOW_RECURSION: usize = 64;

/// How many bytes a name of a node holds, from the least to the most: one label of DNS at most.
/// [`is_node_name`] reads it, and so does the rule of `name`.
pub const NODE_NAME_LENGTH: (usize, usize) = (1, 63);

/// [`is_node_name`] as a regular expression in the syntax of JSON Schema, for the schema. The
/// length is the other limit of the rule of `name`.
pub const NODE_NAME_PATTERN: &str = "^[A-Za-z0-9_.-]+$";

/// How many UDP workers to run.
///
/// An enum rather than a number with a magic zero in it. The file writes zero
/// for "one per core", because a file needs a value there; the program should
/// not have to remember what zero means at each place it reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Workers {
    /// One per core, which is what a server should use.
    PerCore,
    /// Exactly this many, which is what a test or a small machine wants.
    Fixed(NonZeroUsize),
}

impl Workers {
    /// The number to actually start, asking the machine when it decides.
    pub fn count(self) -> usize {
        match self {
            Self::PerCore => std::thread::available_parallelism().map_or(1, NonZeroUsize::get),
            Self::Fixed(n) => n.get(),
        }
    }
}

/// The two files of the certificate that DNS over TLS presents.
///
/// One value for the pair, because one file without the other serves nothing. The paths alone:
/// the binary reads the files and judges what they hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFiles {
    certificate: std::path::PathBuf,
    private_key: std::path::PathBuf,
}

impl TlsFiles {
    /// The certificate chain, PEM, the leaf first.
    pub fn certificate(&self) -> &Path {
        &self.certificate
    }

    /// The private key of the leaf, PEM.
    pub fn private_key(&self) -> &Path {
        &self.private_key
    }
}

/// What this machine does, with every value checked.
///
/// The fields are private and the accessors return what is inside. `validate` is the only way to
/// make one, so a value of this type has been through every check: an invariant is enforced at
/// construction, and a public field is a way around it. `listen` cannot be emptied after the fact,
/// and the metrics address cannot be moved on top of a DNS listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    name: Option<String>,
    listen: Vec<ListenEntry>,
    tls_listen: Vec<ListenEntry>,
    /// The one source of the certificate, or none. A type with one slot cannot hold two.
    certificate: Option<crate::certificate::OwnedSource>,
    acme_settings: crate::certificate::AcmeSettings,
    https_listen: Vec<ListenEntry>,
    http_listen: Vec<ListenEntry>,
    http_socket: bool,
    http_path: String,
    http_trust: tadoru_core::AccessList,
    http_client_header: String,
    http_help_page: bool,
    quic_listen: Vec<ListenEntry>,
    http3_listen: Vec<ListenEntry>,
    quic_idle_timeout_seconds: u32,
    quic_max_streams: u32,
    quic_backlog: u32,
    tcp_idle_timeout_seconds: u32,
    tcp_read_timeout_seconds: u32,
    tcp_write_timeout_seconds: u32,
    tcp_backlog: u32,
    udp_receive_buffer_kib: Option<u32>,
    udp_send_buffer_kib: Option<u32>,
    tls_server_name: Option<dns_proto::Name<'static>>,
    advertise_encrypted: bool,
    recursion: tadoru_core::Recursion,
    recursion_private_on_global: bool,
    encrypted_recursion: tadoru_core::Recursion,
    rate_bypass: Vec<dns_proto::IpNet>,
    ecs_trust: Vec<dns_proto::IpNet>,
    proxy_protocol_from: Vec<dns_proto::IpNet>,
    metrics_listen: Option<SocketAddr>,
    console_listen: Vec<SocketAddr>,
    console_http3: bool,
    console_url: Option<HttpsUrl>,
    api_listen: Vec<SocketAddr>,
    api_trust: tadoru_core::AccessList,
    api_client_header: String,
    udp_workers: Workers,
    exclude_ports: Vec<std::ops::RangeInclusive<u16>>,
    outbound_addresses: Vec<IpAddr>,
    routes: tadoru_core::Routes,
    update_check: bool,
    update_prereleases: bool,
    cache_snapshot_minutes: u32,
    clock_grace_names: Vec<dns_proto::Name<'static>>,
    clock_grace_minutes: u32,
    clock_synchronized_file: Option<std::path::PathBuf>,
    log_level: crate::LogLevel,
    log_format: crate::LogFormat,
    log_file_days: u32,
    log_file_mib: u32,
    log_local_time: bool,
    log_resolution_errors: bool,
    telemetry_storage: tadoru_core::query_log_settings::Storage,
    telemetry_memory_mib: tadoru_core::query_log_settings::Room,
}

impl Node {
    /// The name of this node as a person reads it, where the file names one. Not an identity: a
    /// rename changes this alone.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// How much the server logs, for every part of it. `TADORU_LOG` wins where it is set.
    pub fn log_level(&self) -> crate::LogLevel {
        self.log_level
    }

    /// How the server writes a log line. `TADORU_LOG_FORMAT` wins where it is set.
    pub fn log_format(&self) -> crate::LogFormat {
        self.log_format
    }

    /// How many days of log files `STATE_ROOT/logs/` keeps, or `None` where the server writes no
    /// file.
    pub fn log_file_days(&self) -> Option<std::num::NonZeroU32> {
        std::num::NonZeroU32::new(self.log_file_days)
    }

    /// The most bytes that the log files take in all. The rule of the setting keeps its MiB within
    /// [`Self::LOG_FILE_MIB`], and the product is in `u64`, so it cannot overflow.
    pub fn log_file_bytes(&self) -> u64 {
        u64::from(self.log_file_mib) * 1_048_576
    }

    /// Whether a log line carries the time in the time zone of the machine, with its offset, in
    /// place of UTC.
    pub fn log_local_time(&self) -> bool {
        self.log_local_time
    }

    /// Whether the log keeps the four lines that report the fault of one resolution, the ones of
    /// the target `resolution`.
    pub fn log_resolution_errors(&self) -> bool {
        self.log_resolution_errors
    }

    /// Where this node asks the telemetry store to run: the disk by default, and memory where
    /// `telemetry_storage` says so.
    pub fn telemetry_storage(&self) -> tadoru_core::query_log_settings::Storage {
        self.telemetry_storage
    }

    /// The room of the mount that a store in memory may take. 64 MiB for every file until the
    /// setting comes.
    pub fn telemetry_memory_mib(&self) -> tadoru_core::query_log_settings::Room {
        self.telemetry_memory_mib
    }

    /// The warning of a `telemetry_memory_mib` under the least room that a change takes, which a
    /// stored file can still hold. A start logs it once, from the node that it serves, and `tadoru
    /// config validate` prints it beside its answer.
    pub fn small_room_warning(&self) -> Option<String> {
        small_room_warning(self.telemetry_memory_mib)
    }

    /// The place of the query log that a start of this revision asks for, as the process keeps it
    /// for [`Self::waits_for_restart`].
    pub fn telemetry_served(&self) -> tadoru_core::TelemetryServed {
        match self.telemetry_storage {
            tadoru_core::query_log_settings::Storage::Disk => tadoru_core::TelemetryServed::Disk,
            tadoru_core::query_log_settings::Storage::Memory => {
                tadoru_core::TelemetryServed::Memory {
                    mib: self.telemetry_memory_mib.mib(),
                }
            }
        }
    }

    /// This node with the place of the telemetry store given, so a test of the write path judges
    /// a place without the text of its keys.
    pub fn with_telemetry(
        self,
        storage: tadoru_core::query_log_settings::Storage,
        room: tadoru_core::query_log_settings::Room,
    ) -> Self {
        Self {
            telemetry_storage: storage,
            telemetry_memory_mib: room,
            ..self
        }
    }

    /// The source ports no query goes out from. Empty leaves the operating system to pick.
    pub fn exclude_ports(&self) -> &[std::ops::RangeInclusive<u16>] {
        &self.exclude_ports
    }

    /// How often the answer cache is written to disk, or `None` where the snapshot is off.
    /// Node-local, because what it trades is a
    /// property of one machine: a node on an SD card wants a longer interval than one on a disk.
    pub fn cache_snapshot(&self) -> Option<std::time::Duration> {
        match self.cache_snapshot_minutes {
            0 => None,
            minutes => Some(std::time::Duration::from_secs(u64::from(minutes) * 60)),
        }
    }

    /// The names a time client asks for, which answer while the clock is not trusted.
    /// Each covers every name below it.
    pub fn clock_grace_names(&self) -> &[dns_proto::Name<'static>] {
        &self.clock_grace_names
    }

    /// How long after a start the clock counts as unconfirmed with no witness. Zero trusts a clock
    /// past the build floor at once.
    pub fn clock_grace(&self) -> std::time::Duration {
        std::time::Duration::from_secs(u64::from(self.clock_grace_minutes) * 60)
    }

    /// The file whose presence says a time client set the clock, or `None` where there is none.
    pub fn clock_synchronized_file(&self) -> Option<&std::path::Path> {
        self.clock_synchronized_file.as_deref()
    }

    /// The addresses a query goes out from. Empty leaves the operating system to pick.
    ///
    /// Read here as addresses alone. Whether this machine holds each one is a question about the
    /// machine at the moment a generation becomes active, so the server asks it there.
    pub fn outbound_addresses(&self) -> &[IpAddr] {
        &self.outbound_addresses
    }

    /// The routes of the requests of the server for itself: `outbound_proxy`,
    /// `outbound_proxy_for`, `outbound_proxy_bypass` and `outbound_proxy_user`.
    /// The read of a set gives the forwarders of
    /// `server.toml` their routes by these (`cross_file::routed`).
    pub fn routes(&self) -> &tadoru_core::Routes {
        &self.routes
    }

    /// Whether the server asks GitHub about once a day for a newer release.
    /// `false` by default.
    pub fn update_check(&self) -> bool {
        self.update_check
    }

    /// Whether a pre-release counts as a newer release for the update check. `false` by default.
    /// A server that runs a pre-release counts pre-releases whatever this says.
    pub fn update_prereleases(&self) -> bool {
        self.update_prereleases
    }

    /// Where to answer DNS. Both UDP and TCP are served on every one of them,
    /// because a client that gets a truncated answer over UDP asks again over
    /// TCP and expects the same server to be there.
    pub fn listen(&self) -> &[ListenEntry] {
        &self.listen
    }

    /// Where to answer DNS over TLS. TCP alone, and no address here is also in [`Node::listen`].
    pub fn tls_listen(&self) -> &[ListenEntry] {
        &self.tls_listen
    }

    /// The files of the certificate that DNS over TLS presents, or `None` where the file names
    /// none.
    pub fn tls_files(&self) -> Option<&TlsFiles> {
        match &self.certificate {
            Some(crate::certificate::OwnedSource::Files(files)) => Some(files),
            _ => None,
        }
    }

    /// The PKCS #12 file of the certificate, or `None` where the file names none. Never named
    /// beside [`Node::tls_files`] or ACME.
    pub fn tls_pkcs12_file(&self) -> Option<&Path> {
        match &self.certificate {
            Some(crate::certificate::OwnedSource::Pkcs12(file)) => Some(file),
            _ => None,
        }
    }

    /// Whether the server makes the certificate of its encrypted listeners itself.
    pub fn tls_self_signed(&self) -> bool {
        matches!(
            self.certificate,
            Some(crate::certificate::OwnedSource::SelfSigned)
        )
    }

    /// The ACME entries, where `acme_names` names a name and every rule between the entries holds.
    pub fn acme(&self) -> Option<&crate::certificate::Acme> {
        match &self.certificate {
            Some(crate::certificate::OwnedSource::Acme(acme)) => Some(acme),
            _ => None,
        }
    }

    /// The challenge that `acme_challenge` names, read while `acme_names` is empty as well.
    pub fn acme_challenge(&self) -> crate::certificate::ChallengeKind {
        self.acme_settings.challenge
    }

    /// Where the certificate of the encrypted listeners comes from: the PEM files, the PKCS #12
    /// file, ACME, the server itself, or none. Never two, and never none while an encrypted listener holds an address.
    pub fn certificate_source(&self) -> Option<crate::certificate::CertificateSource<'_>> {
        self.certificate
            .as_ref()
            .map(crate::certificate::OwnedSource::source)
    }

    /// The addresses that answer DNS over HTTPS. Never
    /// non-empty while [`Node::certificate_source`] is `None`.
    pub fn https_listen(&self) -> &[ListenEntry] {
        &self.https_listen
    }

    /// The addresses that answer plain HTTP from a trusted reverse proxy.
    pub fn http_listen(&self) -> &[ListenEntry] {
        &self.http_listen
    }

    /// Whether plain HTTP from a reverse proxy is answered on `doh.sock` in the runtime root.
    pub fn http_socket(&self) -> bool {
        self.http_socket
    }

    /// The URL path of every HTTP listener.
    pub fn http_path(&self) -> &str {
        &self.http_path
    }

    /// The proxies whose client header the HTTP listeners believe: a sender that
    /// [`tadoru_core::AccessList::allows`], so a deny entry takes a proxy out of a wider
    /// entry. The accept of `server`, `Relays::trusted_by` and the discovery of designated
    /// resolvers in `pipeline` read this one list.
    pub fn http_trust(&self) -> &tadoru_core::AccessList {
        &self.http_trust
    }

    /// The header a trusted proxy names the client in, as the file writes it.
    pub fn http_client_header(&self) -> &str {
        &self.http_client_header
    }

    /// Whether a browser that opens the path of DoH gets the help page.
    pub fn http_help_page(&self) -> bool {
        self.http_help_page
    }

    /// The addresses that answer DNS over QUIC. UDP alone,
    /// and never non-empty while [`Node::certificate_source`] is `None`.
    pub fn quic_listen(&self) -> &[ListenEntry] {
        &self.quic_listen
    }

    /// The addresses that answer DNS over HTTPS on HTTP/3. UDP alone, and never non-empty while
    /// [`Node::certificate_source`] is `None`.
    pub fn http3_listen(&self) -> &[ListenEntry] {
        &self.http3_listen
    }

    /// The entries of the DNS listen list `list`: [`Node::listen`] and the five others, one at a
    /// time, for a reader that walks the six lists in one loop.
    pub fn listen_list(&self, list: ListenList) -> &[ListenEntry] {
        match list {
            ListenList::Listen => &self.listen,
            ListenList::TlsListen => &self.tls_listen,
            ListenList::HttpsListen => &self.https_listen,
            ListenList::HttpListen => &self.http_listen,
            ListenList::QuicListen => &self.quic_listen,
            ListenList::Http3Listen => &self.http3_listen,
        }
    }

    /// The idle timeout that every QUIC listener announces to its clients.
    pub fn quic_idle_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(u64::from(self.quic_idle_timeout_seconds))
    }

    /// How many queries or requests one QUIC connection can have open at once. At least 1.
    pub fn quic_max_streams(&self) -> u32 {
        self.quic_max_streams
    }

    /// How many connection attempts wait for the accept loop of a QUIC listener. At least 16.
    pub fn quic_backlog(&self) -> u32 {
        self.quic_backlog
    }

    /// How long a plain TCP connection can wait for a query, before its first one too (RFC 7766
    /// section 6.2.3). DNS over TLS keeps its own idle wait of 30 seconds.
    pub fn tcp_idle_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(u64::from(self.tcp_idle_timeout_seconds))
    }

    /// How long the rest of a message over TCP or TLS can take, once its length arrived. It
    /// closes a client that sends one octet a second to hold a place.
    pub fn tcp_read_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(u64::from(self.tcp_read_timeout_seconds))
    }

    /// How long one answer over TCP or TLS can take to reach the client, and the waits of the
    /// drain of a connection that closes and of the queue of a zone transfer.
    pub fn tcp_write_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(u64::from(self.tcp_write_timeout_seconds))
    }

    /// How many connections wait for the accept of each TCP listener of DNS.
    pub fn tcp_backlog(&self) -> u32 {
        self.tcp_backlog
    }

    /// The receive buffer of each UDP socket of a DNS listener, in bytes, or `None` for the default
    /// of the kernel.
    pub fn udp_receive_buffer_bytes(&self) -> Option<usize> {
        self.udp_receive_buffer_kib.map(kib_bytes)
    }

    /// The send buffer of each UDP socket of a DNS listener, in bytes, or `None` for the default of
    /// the kernel.
    pub fn udp_send_buffer_bytes(&self) -> Option<usize> {
        self.udp_send_buffer_kib.map(kib_bytes)
    }

    /// The host name that this node names as the target of its encrypted endpoints, at
    /// `_dns.resolver.arpa`.
    /// `None` where the file names none.
    pub fn tls_server_name(&self) -> Option<&dns_proto::Name<'static>> {
        self.tls_server_name.as_ref()
    }

    /// Whether this node answers `_dns.resolver.arpa` with its encrypted endpoints. It does so
    /// only where [`Node::tls_server_name`] names a host as well.
    pub fn advertise_encrypted(&self) -> bool {
        self.advertise_encrypted
    }

    /// Which clients this server resolves for when a query arrives encrypted.
    ///
    /// It replaces [`Node::recursion`] for those queries alone. A separate list keeps an open
    /// encrypted listener from opening the plain ones, where a forged source address turns an
    /// open resolver into a reflector.
    pub fn encrypted_recursion(&self) -> &tadoru_core::Recursion {
        &self.encrypted_recursion
    }

    /// Whether a listener of this node reads [`Node::encrypted_recursion`]: DNS over TLS, over
    /// HTTPS, over QUIC or over HTTP/3, or plain HTTP from a reverse proxy, on an address or on
    /// `doh.sock`. Each of them answers as DNS over HTTPS or over an encrypted transport. A target
    /// of an ANAME behind a `[[forward]]` or a stub must then be one that this list may resolve
    /// too.
    pub fn encrypted_listener(&self) -> bool {
        self.http_socket
            || [
                &self.tls_listen,
                &self.https_listen,
                &self.http_listen,
                &self.quic_listen,
                &self.http3_listen,
            ]
            .iter()
            .any(|addresses| !addresses.is_empty())
    }

    /// Which clients this server resolves for.
    ///
    /// Node-local, the same as `listen`, because it is about the networks this machine is
    /// plugged into. A query that needs work done on a client's behalf, from the cache or from
    /// upstream, is answered REFUSED for a client outside this list.
    pub fn recursion(&self) -> &tadoru_core::Recursion {
        &self.recursion
    }

    /// Whether a client that is not global gets recursion over plain UDP at a listener whose
    /// address is global, `recursion_private_on_global`. False by default, and then such a query is
    /// from a stranger, whatever [`Node::recursion`] says, because its source can be forged.
    pub fn recursion_private_on_global(&self) -> bool {
        self.recursion_private_on_global
    }

    /// The clients no rate limit applies to.
    ///
    /// Node-local for the reason the recursion list is: it names machines on the networks this
    /// server is plugged into.
    pub fn rate_bypass(&self) -> &[dns_proto::IpNet] {
        &self.rate_bypass
    }

    /// The senders whose EDNS Client Subnet option is honoured.
    ///
    /// Node-local for the reason the recursion list is: it names this machine's own neighbours.
    pub fn ecs_trust(&self) -> &[dns_proto::IpNet] {
        &self.ecs_trust
    }

    /// The load balancers that must send a PROXY protocol header.
    ///
    /// Node-local for the reason the recursion list is: it names this machine's own neighbours.
    pub fn proxy_protocol_from(&self) -> &[dns_proto::IpNet] {
        &self.proxy_protocol_from
    }

    /// Where the metrics endpoint listens, or `None` when it is turned off.
    pub fn metrics_listen(&self) -> Option<SocketAddr> {
        self.metrics_listen
    }

    pub fn udp_workers(&self) -> Workers {
        self.udp_workers
    }

    /// Where to serve the web console and the API on one origin, over TLS. Empty for none.
    /// TCP alone, and no address here is also in another TCP list.
    pub fn console_listen(&self) -> &[SocketAddr] {
        &self.console_listen
    }

    /// Whether each address of [`Node::console_listen`] also answers HTTP/3 on its UDP port.
    /// `false` by default. With no address there,
    /// it binds nothing.
    pub fn console_http3(&self) -> bool {
        self.console_http3
    }

    /// The address that people open the console at, where the file names one: the scheme, the host and
    /// the port, in their one spelling.
    pub fn console_url(&self) -> Option<&HttpsUrl> {
        self.console_url.as_ref()
    }

    /// Where to serve the API alone over TLS, for a script on another host. Empty for none.
    ///
    /// The socket in the runtime directory is always served. These are the addresses of a door on
    /// the network, which carries TLS. The preflight of a binary built without the
    /// console refuses an address of [`Node::console_listen`].
    pub fn api_listen(&self) -> &[SocketAddr] {
        &self.api_listen
    }

    /// The proxies whose client header `console_listen` and `api_listen` believe: a peer that
    /// [`tadoru_core::AccessList::allows`], so a deny entry takes a proxy out of a wider
    /// entry. Its allow entries never hold every public address of a family, deny entries or not.
    pub fn api_trust(&self) -> &tadoru_core::AccessList {
        &self.api_trust
    }

    /// The header a proxy of [`Node::api_trust`] names the client in, as the file writes it.
    pub fn api_client_header(&self) -> &str {
        &self.api_client_header
    }

    /// The settings of this revision whose change waits for a restart, given what the process
    /// serves, in the order of [`Node::RULES`]. Each has `Applies::SometimesAfterRestart` there.
    ///
    /// A served address of one of the six DNS listen lists keeps the sockets of its bind, and so
    /// the device that they were bound to. So the list waits where the device of one of its served
    /// addresses changed, from none, to none or to another, and a new address takes its device at
    /// once. A recorder that runs keeps its address, so another address or none waits. A recorder
    /// that does not run yet starts at the commit. An address of `listen` that is served keeps its
    /// sockets, so another count of `udp_workers` for it waits, and a new address takes the count
    /// at once. The clock gate only shortens its window, so a longer window waits.
    pub fn waits_for_restart(&self, serving: &tadoru_core::Serving) -> Vec<&'static str> {
        let mut waiting: Vec<&'static str> = ListenList::ALL
            .into_iter()
            .filter(|list| {
                self.listen_list(*list).iter().any(|entry| {
                    serving
                        .devices
                        .get(&(*list, entry.address()))
                        .is_some_and(|served| served.as_ref() != entry.device())
                })
            })
            .map(ListenList::setting)
            .collect();
        if serving
            .metrics
            .is_some_and(|running| self.metrics_listen != Some(running))
        {
            waiting.push("metrics_listen");
        }
        let workers = self.udp_workers.count();
        if self.listen.iter().any(|entry| {
            serving
                .udp_workers
                .get(&entry.address())
                .is_some_and(|served| *served != workers)
        }) {
            waiting.push("udp_workers");
        }
        if self.clock_grace() > serving.clock_grace {
            waiting.push("clock_grace_minutes");
        }
        waiting.extend(self.telemetry_waits(serving.telemetry));
        waiting
    }

    /// The settings of the place of the query log that wait for a restart, against the place that
    /// the start asked for: `telemetry_storage` where the storage differs, and
    /// `telemetry_memory_mib` where this revision and the start both ask for memory, with two
    /// rooms. A room of a revision that asks for the disk means nothing, and a move to memory takes
    /// its room with the storage, so neither names the room. Before the start asks, nothing waits.
    fn telemetry_waits(
        &self,
        served: Option<tadoru_core::TelemetryServed>,
    ) -> impl Iterator<Item = &'static str> {
        use tadoru_core::TelemetryServed;
        use tadoru_core::query_log_settings::Storage;
        let (storage, room) = (self.telemetry_storage, self.telemetry_memory_mib.mib());
        let (storage_waits, room_waits) = match served {
            None => (false, false),
            // The room comes with the storage at the restart, so the storage alone waits.
            Some(TelemetryServed::Disk) => (storage != Storage::Disk, false),
            Some(TelemetryServed::Memory { mib }) => (
                storage != Storage::Memory,
                storage == Storage::Memory && room != mib,
            ),
        };
        [
            storage_waits.then_some("telemetry_storage"),
            room_waits.then_some("telemetry_memory_mib"),
        ]
        .into_iter()
        .flatten()
    }

    /// How many UDP workers can be asked for. Past the top the sockets cost
    /// more than the parallelism returns, and a typed-in 10000 is a mistake
    /// either way. Zero is the file's way of writing "one per core".
    ///
    /// Public because each worker is one socket and one descriptor, so the
    /// descriptor limit in `packaging/tadoru.service` has to allow the top of
    /// this range per listening address (`tadoru/tests/packaging.rs`).
    pub const WORKERS: (u32, u32) = (0, 256);

    /// Minutes between two writes of the cache snapshot. A day at the top, and zero is off.
    const SNAPSHOT_MINUTES: (u32, u32) = (0, 1_440);

    /// Minutes the clock counts as unconfirmed after a start. Past an hour, a time client that has
    /// not synchronized has another problem, and a longer window only keeps grace open longer.
    const GRACE_MINUTES: (u32, u32) = (0, 60);

    /// Days of log files to keep. Zero writes no file, and a year is the most.
    const LOG_FILE_DAYS: (u32, u32) = (0, 365);

    /// The room of the log files in MiB: 16 MiB at least, so a day of a quiet server fits, and
    /// 64 GiB at most.
    pub const LOG_FILE_MIB: (u32, u32) = (16, 65_536);

    /// The longest window any revision may ask for. The binary starts its clock gate with this and
    /// each revision shortens it, because the gate's deadline only moves earlier.
    pub const LONGEST_GRACE: std::time::Duration =
        std::time::Duration::from_secs(Self::GRACE_MINUTES.1 as u64 * 60);

    /// The most names a time client is given. Sixty-four is far more than any client asks for.
    const MOST_GRACE_NAMES: usize = 64;

    /// Seconds of the QUIC idle timeout. Below 5, a phone pays a new handshake for each burst of
    /// queries. Past 5 minutes, a client that left holds its slot of the budget for nothing.
    const QUIC_IDLE_SECONDS: (u32, u32) = (5, 300);

    /// Streams one QUIC connection can have open. The top is the connection budget of a listener,
    /// because past it one client holds more queries than a whole listener of TCP clients.
    const QUIC_STREAMS: (u32, u32) = (1, 1_000);

    /// Connection attempts that wait for the accept loop of a QUIC listener.
    const QUIC_BACKLOG: (u32, u32) = (16, 4_096);

    /// Seconds a plain TCP connection waits for a query. Five minutes at the top, past which an
    /// idle client holds a place of the listener for nothing.
    const TCP_IDLE_SECONDS: (u32, u32) = (1, 300);

    /// Seconds for the rest of a message, and for one answer to leave. A minute at the top, past
    /// which one slow client holds a place of the listener for long.
    const TCP_STEP_SECONDS: (u32, u32) = (1, 60);

    /// Connections that wait for the accept of a TCP listener: the range of `quic_backlog`.
    const TCP_BACKLOG: (u32, u32) = (16, 4_096);

    /// KiB of a UDP buffer. 64 KiB is under the default of every kernel, and 64 MiB a burst of
    /// about 40,000 full datagrams.
    const UDP_BUFFER_KIB: (u32, u32) = (64, 65_536);

    /// The rule of each setting of this file, for the schema and for the test of the default file.
    ///
    /// Eleven settings can wait for a restart. An address
    /// of the six DNS listen lists that is served keeps the device of its bind.
    /// The recorder of `metrics_listen` keeps one
    /// address for the life of the process, and an address that is served keeps its count of
    /// `udp_workers`. The clock gate only shortens its
    /// window, so a longer `clock_grace_minutes` waits for the next start.
    /// The query log keeps the place and the
    /// room that the start asked for, so `telemetry_storage` and `telemetry_memory_mib` wait.
    /// Every other setting applies at once.
    pub const RULES: &'static [Rule] = &[
        Rule::of(
            "name",
            &[
                Limit::Length {
                    least: NODE_NAME_LENGTH.0,
                    most: NODE_NAME_LENGTH.1,
                },
                Limit::Pattern(NODE_NAME_PATTERN),
            ],
        ),
        Rule::of("listen", &[Limit::LeastItems(1)]).with_applies(Applies::SometimesAfterRestart),
        Rule::of("tls_listen", &[]).with_applies(Applies::SometimesAfterRestart),
        Rule::of("tls_certificate_file", &[]),
        Rule::of("tls_private_key_file", &[]),
        Rule::of("tls_pkcs12_file", &[]),
        Rule::of("tls_self_signed", &[]),
        Rule::of(
            "acme_names",
            &[Limit::MostItems(crate::certificate::MAX_NAMES)],
        ),
        // A name of an authority or a URL, which is open text.
        Rule::of("acme_directory", &[]),
        Rule::of("acme_terms_agreed", &[]),
        Rule::of("acme_contact", &[]),
        Rule::of(
            "acme_challenge",
            &[Limit::Choices(&["http-01", "tls-alpn-01", "dns-01"])],
        ),
        Rule::of("acme_http_listen", &[]),
        Rule::of(
            "acme_dns01_skip",
            &[Limit::MostItems(crate::certificate::MAX_DNS01_SKIP)],
        ),
        Rule::of("https_listen", &[]).with_applies(Applies::SometimesAfterRestart),
        Rule::of("http_listen", &[]).with_applies(Applies::SometimesAfterRestart),
        Rule::of("http_socket", &[]),
        Rule::of("http_path", &[]),
        Rule::of("http_trust", &[Limit::MostItems(MAX_ALLOW_RECURSION)]),
        Rule::of("http_client_header", &[]),
        Rule::of("http_help_page", &[]),
        Rule::of("quic_listen", &[]).with_applies(Applies::SometimesAfterRestart),
        Rule::of("http3_listen", &[]).with_applies(Applies::SometimesAfterRestart),
        Rule::of(
            "quic_idle_timeout_seconds",
            &[between(Self::QUIC_IDLE_SECONDS)],
        ),
        Rule::of("quic_max_streams", &[between(Self::QUIC_STREAMS)]),
        Rule::of("quic_backlog", &[between(Self::QUIC_BACKLOG)]),
        Rule::of(
            "tcp_idle_timeout_seconds",
            &[between(Self::TCP_IDLE_SECONDS)],
        ),
        Rule::of(
            "tcp_read_timeout_seconds",
            &[between(Self::TCP_STEP_SECONDS)],
        ),
        Rule::of(
            "tcp_write_timeout_seconds",
            &[between(Self::TCP_STEP_SECONDS)],
        ),
        Rule::of("tcp_backlog", &[between(Self::TCP_BACKLOG)]),
        Rule::of("udp_receive_buffer_kib", &[between(Self::UDP_BUFFER_KIB)]),
        Rule::of("udp_send_buffer_kib", &[between(Self::UDP_BUFFER_KIB)]),
        Rule::of("tls_server_name", &[]),
        Rule::of("advertise_encrypted", &[]),
        Rule::of("allow_recursion", &[Limit::MostItems(MAX_ALLOW_RECURSION)]),
        Rule::of("recursion_private_on_global", &[]),
        Rule::of(
            "encrypted_allow_recursion",
            &[Limit::MostItems(MAX_ALLOW_RECURSION)],
        ),
        Rule::of("rate_bypass", &[Limit::MostItems(MAX_ALLOW_RECURSION)]),
        Rule::of("ecs_trust", &[Limit::MostItems(MAX_ALLOW_RECURSION)]),
        Rule::of(
            "proxy_protocol_from",
            &[Limit::MostItems(MAX_ALLOW_RECURSION)],
        ),
        Rule::of("metrics_listen", &[]).with_applies(Applies::SometimesAfterRestart),
        Rule::of("console_listen", &[]),
        Rule::of("console_http3", &[]),
        Rule::of("console_url", &[]),
        Rule::of("api_listen", &[]),
        Rule::of("api_trust", &[Limit::MostItems(MAX_API_TRUST)]),
        Rule::of("api_client_header", &[]),
        Rule::of("udp_workers", &[between(Self::WORKERS)])
            .with_applies(Applies::SometimesAfterRestart),
        Rule::of("exclude_ports", &[]),
        Rule::of(
            "outbound_addresses",
            &[Limit::MostItems(MAX_ALLOW_RECURSION)],
        ),
        Rule::of("outbound_proxy", &[]),
        Rule::of(
            "outbound_proxy_for",
            &[
                Limit::MostItems(tadoru_core::RequestKind::WORDS.len()),
                Limit::ItemChoices(&tadoru_core::RequestKind::WORDS),
            ],
        ),
        Rule::of(
            "outbound_proxy_bypass",
            &[Limit::MostItems(proxy::MOST_BYPASS)],
        ),
        Rule::of(
            "outbound_proxy_user",
            &[
                Limit::Length {
                    least: 1,
                    most: 255,
                },
                Limit::Bytes(255),
            ],
        ),
        Rule::of("update_check", &[]),
        Rule::of("update_prereleases", &[]),
        Rule::of("cache_snapshot_minutes", &[between(Self::SNAPSHOT_MINUTES)]),
        Rule::of(
            "clock_grace_names",
            &[Limit::MostItems(Self::MOST_GRACE_NAMES)],
        ),
        Rule::of("clock_grace_minutes", &[between(Self::GRACE_MINUTES)])
            .with_applies(Applies::SometimesAfterRestart),
        Rule::of("clock_synchronized_file", &[]),
        Rule::of(
            "log_level",
            &[Limit::Choices(&["error", "warn", "info", "debug", "trace"])],
        ),
        Rule::of("log_format", &[Limit::Choices(&["text", "json"])]),
        Rule::of("log_file_days", &[between(Self::LOG_FILE_DAYS)]),
        Rule::of("log_file_mib", &[between(Self::LOG_FILE_MIB)]),
        Rule::of("log_local_time", &[]),
        Rule::of("log_resolution_errors", &[]),
        Rule::of("telemetry_storage", &[Limit::Choices(&["disk", "memory"])])
            .with_applies(Applies::SometimesAfterRestart),
        Rule::of(
            "telemetry_memory_mib",
            &[between((
                tadoru_core::query_log_settings::Room::LEAST,
                tadoru_core::query_log_settings::Room::MOST,
            ))],
        )
        .with_applies(Applies::SometimesAfterRestart),
    ];

    /// The rule of `telemetry_memory_mib` in a change on the write path, which takes the least room
    /// of a store in memory in either storage. The rule in [`Self::RULES`] is the one of the file,
    /// which still loads a smaller room that a stored generation holds.
    pub const CHANGED_ROOM: Rule = Rule::of(
        "telemetry_memory_mib",
        &[between((
            tadoru_core::query_log_settings::Room::LEAST_IN_MEMORY,
            tadoru_core::query_log_settings::Room::MOST,
        ))],
    )
    .with_applies(Applies::SometimesAfterRestart);

    /// Read, parse and validate the file.
    pub fn read(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|source| ConfigError::unreadable(path, &source))?;
        let raw: raw::Node = toml::from_str(&text)
            .map_err(|source| ConfigError::unparsable(path, &source, &text))?;
        Self::validate(raw, path)
    }

    /// Read, parse and validate the file the way the reconcile reads one: a regular file, opened
    /// without following a link and without waiting on a pipe, and refused past
    /// [`crate::MAX_FILE_BYTES`] before it is read whole. For a reader that runs before the lock,
    /// such as the start of the log, so that a pipe or a link in the config root cannot hold the
    /// start or feed it a file that the reconcile refuses.
    pub fn read_regular(path: &Path) -> Result<Self, ConfigError> {
        // The look at the name first, as the reconcile makes it. The open below refuses a link on
        // Unix, and this refuses one on a platform whose open would follow it.
        let named = std::fs::symlink_metadata(path)
            .map_err(|source| ConfigError::unreadable(path, &source))?;
        if named.file_type().is_symlink() {
            return Err(ConfigError::invalid(path, "content", "is a symbolic link"));
        }
        let bytes = crate::read::read_regular(path, crate::MAX_FILE_BYTES)?;
        let text = String::from_utf8(bytes).map_err(|_| {
            ConfigError::invalid(
                path,
                "content",
                "is not text, so it cannot be a configuration file",
            )
        })?;
        let raw: raw::Node = toml::from_str(&text)
            .map_err(|source| ConfigError::unparsable(path, &source, &text))?;
        Self::validate(raw, path)
    }

    /// Apply the defaults and check every value.
    ///
    /// Defaults are applied here rather than by `serde`, so a missing value and
    /// a written-out default take exactly one path. That is what makes the test
    /// comparing the default file with [`Node::default`] mean anything.
    pub fn validate(raw: raw::Node, file: &Path) -> Result<Self, ConfigError> {
        Self::validate_held(raw, file, crate::Held::Active)
    }

    /// [`Node::validate`] for `held`. A generation of the history, which a restore carries, is not
    /// refused for a list of proxies that trusts a whole family: a build from before the refusal of
    /// such a list took such an `http_trust`, and a rollback to that generation runs
    /// [`Node::validate`] and refuses it then.
    pub(crate) fn validate_held(
        raw: raw::Node,
        file: &Path,
        held: crate::Held,
    ) -> Result<Self, ConfigError> {
        let defaults = Self::default();
        let default_self_signed = defaults.tls_self_signed();
        let (telemetry_storage, telemetry_memory_mib) = requested_place(&raw, file)?;

        let name = held::name(raw.name, file, &defaults)?;
        let listen = held::listen(raw.listen, file, &defaults)?;
        // The address of each entry of a DNS list, which the checks of a collision compare. A
        // device does not make another socket of one address and port.
        let listen_at = addresses(&listen);

        let tls_listen = held::tls_listen(raw.tls_listen, file, &defaults, &listen_at)?;
        let tls_at = addresses(&tls_listen);
        let https_listen =
            held::https_listen(raw.https_listen, file, &defaults, &listen_at, &tls_at)?;
        let https_at = addresses(&https_listen);
        let http_listen = held::http_listen(
            raw.http_listen,
            file,
            &defaults,
            &listen_at,
            &tls_at,
            &https_at,
        )?;
        let http_at = addresses(&http_listen);
        let tcp = held::Tcp {
            listen: &listen_at,
            tls: &tls_at,
            https: &https_at,
            http: &http_at,
        };
        let console_listen = held::console_listen(raw.console_listen, file, &defaults, &tcp)?;
        let api_listen = held::api_listen(raw.api_listen, file, &defaults, &tcp, &console_listen)?;
        let api_trust = held::api_trust(raw.api_trust, file, &defaults, held)?;
        let api_client_header = held::api_client_header(raw.api_client_header, file, &defaults)?;
        let quic_listen = held::quic_listen(raw.quic_listen, file, &defaults, &listen_at)?;
        let quic_at = addresses(&quic_listen);
        let http3_listen =
            held::http3_listen(raw.http3_listen, file, &defaults, &listen_at, &quic_at)?;
        let http3_at = addresses(&http3_listen);
        // A door of the console keeps its UDP port for HTTP/3, whatever `console_http3` says.
        // `listen` meets the doors over TCP above, and here again for an
        // address that it writes with another scope.
        door_ports_kept(
            file,
            &console_listen,
            &[
                ("listen", &listen_at),
                ("quic_listen", &quic_at),
                ("http3_listen", &http3_at),
            ],
        )?;
        let quic_idle_timeout_seconds =
            held::quic_idle_timeout_seconds(raw.quic_idle_timeout_seconds, file, &defaults)?;
        let quic_max_streams = held::quic_max_streams(raw.quic_max_streams, file, &defaults)?;
        let quic_backlog = held::quic_backlog(raw.quic_backlog, file, &defaults)?;
        let tcp_idle_timeout_seconds =
            held::tcp_idle_timeout_seconds(raw.tcp_idle_timeout_seconds, file, &defaults)?;
        let tcp_read_timeout_seconds =
            held::tcp_read_timeout_seconds(raw.tcp_read_timeout_seconds, file, &defaults)?;
        let tcp_write_timeout_seconds =
            held::tcp_write_timeout_seconds(raw.tcp_write_timeout_seconds, file, &defaults)?;
        let tcp_backlog = held::tcp_backlog(raw.tcp_backlog, file, &defaults)?;
        let udp_receive_buffer_kib =
            held::udp_buffer_kib("udp_receive_buffer_kib", raw.udp_receive_buffer_kib, file)?;
        let udp_send_buffer_kib =
            held::udp_buffer_kib("udp_send_buffer_kib", raw.udp_send_buffer_kib, file)?;
        let tls_server_name = held::tls_server_name(raw.tls_server_name, file, &defaults)?;
        let http_path = held::http_path(raw.http_path, file, &defaults)?;
        let http_trust = held::http_trust(raw.http_trust, file, &defaults, held)?;
        let http_client_header = held::http_client_header(raw.http_client_header, file, &defaults)?;
        let http_help_page = raw.http_help_page.unwrap_or(defaults.http_help_page);
        let pem_named = raw.tls_certificate_file.is_some() || raw.tls_private_key_file.is_some();
        let tls_self_signed = held::tls_self_signed(
            raw.tls_self_signed,
            file,
            default_self_signed,
            pem_named,
            raw.tls_pkcs12_file.is_some(),
        )?;
        let tls_pkcs12_file = held::tls_pkcs12_file(raw.tls_pkcs12_file, file, pem_named)?;
        let tls_files = held::tls_files(raw.tls_certificate_file, raw.tls_private_key_file, file)?;
        let acme_settings = crate::certificate::settings(
            file,
            crate::certificate::RawAcme {
                names: raw.acme_names,
                directory: raw.acme_directory,
                terms_agreed: raw.acme_terms_agreed,
                contact: raw.acme_contact,
                challenge: raw.acme_challenge,
                http_listen: raw.acme_http_listen,
                dns01_skip: raw.acme_dns01_skip,
            },
            // `http_listen` is not here: an address of both lists serves DoH from a proxy and the
            // challenge on one socket.
            &[
                ("listen", &listen_at),
                ("tls_listen", &tls_at),
                ("https_listen", &https_at),
                ("console_listen", &console_listen),
                ("api_listen", &api_listen),
            ],
        )?;
        held::self_signed_beside_acme(file, tls_self_signed, &acme_settings)?;
        held::pkcs12_beside_acme(file, tls_pkcs12_file.as_ref(), &acme_settings)?;
        let reach = held::Reach {
            tls: &tls_listen,
            https: &https_listen,
            quic: &quic_listen,
            http3: &http3_listen,
            console: &console_listen,
            api: &api_listen,
        };
        let acme = held::acme(
            file,
            &acme_settings,
            match (&tls_files, &tls_pkcs12_file) {
                (Some(_), _) => Some("tls_certificate_file"),
                (None, Some(_)) => Some("tls_pkcs12_file"),
                (None, None) => None,
            },
            &reach,
        )?;
        let certificate = crate::certificate::OwnedSource::of(
            file,
            tls_files,
            tls_pkcs12_file,
            acme,
            tls_self_signed,
        )?;
        held::certificate_for_listeners(
            file,
            certificate.is_some(),
            [
                ("tls_listen", &tls_at, "DNS over TLS"),
                ("https_listen", &https_at, "DNS over HTTPS"),
                ("quic_listen", &quic_at, "DNS over QUIC"),
                ("http3_listen", &http3_at, "DNS over HTTP/3"),
                ("console_listen", &console_listen, "the console"),
                (
                    "api_listen",
                    &api_listen,
                    "the management API on the network",
                ),
            ],
        )?;
        held::tls_server_name_is_reachable(file, tls_server_name.as_ref(), &reach)?;

        let recursion = held::allow_recursion(raw.allow_recursion, file, &defaults)?;
        let encrypted_recursion =
            held::encrypted_allow_recursion(raw.encrypted_allow_recursion, file, &defaults)?;
        let rate_bypass = held::rate_bypass(raw.rate_bypass, file, &defaults)?;
        let ecs_trust = held::ecs_trust(raw.ecs_trust, file, &defaults)?;
        let proxy_protocol_from =
            held::proxy_protocol_from(raw.proxy_protocol_from, file, &defaults, held)?;

        let metrics_listen = held::metrics_listen(raw.metrics_listen.as_deref(), file, &defaults)?;
        held::metrics_not_a_dns_listener(file, metrics_listen, &tcp)?;
        held::metrics_not_a_door(file, metrics_listen, &console_listen, &api_listen)?;
        held::metrics_not_the_challenge_listener(file, metrics_listen, &acme_settings)?;

        let udp_workers = held::udp_workers(raw.udp_workers, file, &defaults)?;
        let exclude_ports = held::exclude_ports(raw.exclude_ports, file)?;
        let outbound_addresses = held::outbound_addresses(raw.outbound_addresses, file, &defaults)?;
        let routes = proxy::routes(
            file,
            proxy::Written {
                proxy: raw.outbound_proxy,
                kinds: raw.outbound_proxy_for,
                bypass: raw.outbound_proxy_bypass,
                user: raw.outbound_proxy_user,
            },
        )?;
        let cache_snapshot_minutes =
            held::cache_snapshot_minutes(raw.cache_snapshot_minutes, file, &defaults)?;
        let clock_grace_names = held::clock_grace_names(raw.clock_grace_names, file, &defaults)?;
        let clock_grace_minutes =
            held::clock_grace_minutes(raw.clock_grace_minutes, file, &defaults)?;
        let clock_synchronized_file =
            held::clock_synchronized_file(raw.clock_synchronized_file, file, &defaults)?;
        let log_level = held::log_level(raw.log_level.as_deref(), file, &defaults)?;
        let log_format = held::log_format(raw.log_format.as_deref(), file, &defaults)?;
        let log_file_days = held::log_file_days(raw.log_file_days, file, &defaults)?;
        let log_file_mib = held::log_file_mib(raw.log_file_mib, file, &defaults)?;

        Ok(Self {
            name,
            listen,
            tls_listen,
            certificate,
            acme_settings,
            https_listen,
            http_listen,
            http_socket: raw.http_socket.unwrap_or(defaults.http_socket),
            http_path,
            http_trust,
            http_client_header,
            http_help_page,
            quic_listen,
            http3_listen,
            quic_idle_timeout_seconds,
            quic_max_streams,
            quic_backlog,
            tcp_idle_timeout_seconds,
            tcp_read_timeout_seconds,
            tcp_write_timeout_seconds,
            tcp_backlog,
            udp_receive_buffer_kib,
            udp_send_buffer_kib,
            tls_server_name,
            advertise_encrypted: raw
                .advertise_encrypted
                .unwrap_or(defaults.advertise_encrypted),
            recursion,
            recursion_private_on_global: raw
                .recursion_private_on_global
                .unwrap_or(defaults.recursion_private_on_global),
            encrypted_recursion,
            rate_bypass,
            ecs_trust,
            proxy_protocol_from,
            metrics_listen,
            console_listen,
            console_http3: raw.console_http3.unwrap_or(defaults.console_http3),
            console_url: held::console_url(raw.console_url.as_deref(), file)?,
            api_listen,
            api_trust,
            api_client_header,
            udp_workers,
            exclude_ports,
            outbound_addresses,
            routes,
            update_check: raw.update_check.unwrap_or(defaults.update_check),
            update_prereleases: raw
                .update_prereleases
                .unwrap_or(defaults.update_prereleases),
            cache_snapshot_minutes,
            clock_grace_names,
            clock_grace_minutes,
            clock_synchronized_file,
            log_level,
            log_format,
            log_file_days,
            log_file_mib,
            log_local_time: raw.log_local_time.unwrap_or(defaults.log_local_time),
            log_resolution_errors: raw
                .log_resolution_errors
                .unwrap_or(defaults.log_resolution_errors),
            telemetry_storage,
            telemetry_memory_mib,
        })
    }
}

/// The place of the telemetry store that a `node.toml` asks for: `telemetry_storage`, `disk` by
/// default, and `telemetry_memory_mib`, 256 by default. [`Node::validate`] passes its refusal on,
/// and the write path reads a refusal as a place that is not known
/// (`ConfigManager::place_asked_by`).
pub fn requested_place(
    raw: &raw::Node,
    file: &Path,
) -> Result<
    (
        tadoru_core::query_log_settings::Storage,
        tadoru_core::query_log_settings::Room,
    ),
    ConfigError,
> {
    use tadoru_core::query_log_settings::{Room, Storage};
    let storage = match raw.telemetry_storage.as_deref() {
        None => Storage::default(),
        Some(word) => Storage::from_word(word).ok_or_else(|| {
            ConfigError::invalid(
                file,
                "telemetry_storage",
                format!("{word:?} is not a storage. Write \"disk\" or \"memory\""),
            )
        })?,
    };
    let room = match raw.telemetry_memory_mib {
        None => Room::DEFAULT,
        Some(mib) => {
            let mib = check::in_range(
                file,
                "telemetry_memory_mib",
                mib,
                (Room::LEAST, Room::MOST),
                " MiB",
            )?;
            Room::new(mib).ok_or_else(|| {
                ConfigError::invalid(file, "telemetry_memory_mib", "is not a room in MiB")
            })?
        }
    };
    Ok((storage, room))
}

/// The warning of a room under the least that a change takes, where `room` is one. Such a file
/// still loads, because a refusal there would stop a start, a recovery or a restore of a generation
/// that an older build wrote. A query log in memory then stays off while DNS answers.
fn small_room_warning(room: tadoru_core::query_log_settings::Room) -> Option<String> {
    let least = tadoru_core::query_log_settings::Room::LEAST_IN_MEMORY;
    (room.mib() < least).then(|| {
        format!(
            "telemetry_memory_mib is {mib} MiB, under the least of {least} MiB that a change \
             takes, so a start with telemetry_storage = \"memory\" turns the query log off while \
             DNS answers. Raise it to {least} MiB or more, or remove it for the default of \
             {default} MiB",
            mib = room.mib(),
            default = tadoru_core::query_log_settings::Room::DEFAULT.mib(),
        )
    })
}

/// [`Node::small_room_warning`] of the text of a `node.toml`, for a check that reads the file
/// alone. `None` where the text does not parse: the check of the file says why.
pub fn small_room_warning_of(text: &str) -> Option<String> {
    let raw: raw::Node = toml::from_str(text).ok()?;
    let (_, room) = requested_place(&raw, Path::new(FILE)).ok()?;
    small_room_warning(room)
}

impl Default for Node {
    /// The values the server runs on when the file says nothing.
    ///
    /// These are the numbers written into the default file, and the test in
    /// `defaults.rs` compares the two so they cannot drift apart.
    fn default() -> Self {
        Self {
            // The host name of the machine stands in, which the start reads.
            name: None,
            listen: vec![ListenEntry::from(SocketAddr::from((
                [127, 0, 0, 1],
                DEVELOPMENT_PORT,
            )))],
            // No DNS over TLS until the operator names an address and a certificate.
            tls_listen: Vec::new(),
            certificate: None,
            acme_settings: crate::certificate::AcmeSettings::default(),
            https_listen: Vec::new(),
            http_listen: Vec::new(),
            http_socket: false,
            http_path: String::from(HTTP_PATH),
            http_trust: tadoru_core::AccessList::default(),
            http_client_header: String::from(HTTP_CLIENT_HEADER),
            http_help_page: true,
            quic_listen: Vec::new(),
            http3_listen: Vec::new(),
            // The DoT value, for the same reason: a phone asks again a few seconds later, and a
            // short timeout makes it pay a new handshake.
            quic_idle_timeout_seconds: 30,
            // `MAX_IN_FLIGHT` of the TCP listener, so one QUIC client holds what one TCP client does.
            quic_max_streams: 100,
            quic_backlog: 256,
            // The constants of `server/src/tcp.rs` before the settings.
            tcp_idle_timeout_seconds: 10,
            tcp_read_timeout_seconds: 10,
            tcp_write_timeout_seconds: 10,
            // The `listen(128)` of `server/src/tcp.rs` before the setting.
            tcp_backlog: 128,
            // The defaults of the kernel, as before the settings.
            udp_receive_buffer_kib: None,
            udp_send_buffer_kib: None,
            // No host name, so no endpoint is named until the operator names one.
            tls_server_name: None,
            // A node with a host name and an encrypted listener wants clients to use them.
            advertise_encrypted: true,
            // Loopback and the private ranges, which is the house and nothing outside it.
            recursion: tadoru_core::Recursion::default(),
            // A source of the house at a global address over UDP is forged, unless the operator
            // says that its own clients ask from there.
            recursion_private_on_global: false,
            // The same as the plain list. Opening it to a phone outside the house is a decision,
            // so the default does not make it.
            encrypted_recursion: tadoru_core::Recursion::default(),
            rate_bypass: Vec::new(),
            ecs_trust: Vec::new(),
            proxy_protocol_from: Vec::new(),
            metrics_listen: Some(SocketAddr::from(([127, 0, 0, 1], 9153))),
            // The socket alone. An address on the network is the operator's decision, and it needs
            // a certificate.
            console_listen: Vec::new(),
            console_http3: false,
            // No login goes to a provider until the operator says where it comes back to.
            console_url: None,
            api_listen: Vec::new(),
            api_trust: tadoru_core::AccessList::default(),
            api_client_header: String::from(HTTP_CLIENT_HEADER),
            udp_workers: Workers::PerCore,
            exclude_ports: Vec::new(),
            // The kernel chooses, by the rules of RFC 6724, which is right on a machine with one
            // address of each family.
            outbound_addresses: Vec::new(),
            // No proxy, and the kinds that one would carry, the forwarders left out.
            routes: proxy::default_routes(),
            // Off: GitHub learns nothing of a node whose operator never asked.
            update_check: false,
            update_prereleases: false,
            // A crash loses at most this much of the cache, and a homelab cache of a few
            // mebibytes costs some hundreds of mebibytes a day written at this interval.
            cache_snapshot_minutes: 15,
            // The pools of Debian, Raspberry Pi OS and Fedora, the NTP Pool, the servers compiled
            // into systemd-timesyncd, and the public servers most operating systems use. The Google
            // entries are exact servers, because a subtree that large puts a whole company's names
            // outside validation.
            clock_grace_names: [
                "pool.ntp.org",
                "ntp.ubuntu.com",
                "time.cloudflare.com",
                "time.google.com",
                "time1.google.com",
                "time2.google.com",
                "time3.google.com",
                "time4.google.com",
                "time.apple.com",
                "time.windows.com",
                "time.nist.gov",
            ]
            .iter()
            .filter_map(|text| dns_proto::Name::from_text(text))
            .collect(),
            // A guess until the homelab measures a cold boot of the Raspberry Pi.
            clock_grace_minutes: 10,
            // The file systemd-timesyncd writes at its first synchronization after boot, in a
            // directory the kernel clears at every boot. chrony writes none, and the manual shows a
            // unit that creates one. One default on every platform, because the file is a fact
            // about the machine rather than about the build: where it never appears, the window
            // ends and the verdict is `Assumed`, which `clock_grace_minutes = 0` gives at once.
            clock_synchronized_file: Some(std::path::PathBuf::from(
                "/run/systemd/timesync/synchronized",
            )),
            // What the server logged before the file had a say.
            log_level: crate::LogLevel::Info,
            log_format: crate::LogFormat::Text,
            // The file is off until an operator asks for it.
            log_file_days: 0,
            log_file_mib: 256,
            // UTC, as a line has always been written.
            log_local_time: false,
            // The four lines have always been written.
            log_resolution_errors: true,
            // The state root, where the store has always been.
            telemetry_storage: tadoru_core::query_log_settings::Storage::Disk,
            telemetry_memory_mib: tadoru_core::query_log_settings::Room::DEFAULT,
        }
    }
}

/// The bytes of a buffer of `kib` KiB, as the socket asks for it.
fn kib_bytes(kib: u32) -> usize {
    usize::try_from(kib).map_or(usize::MAX, |kib| kib.saturating_mul(1024))
}

/// The names a time client asks for, each read as a name and not one that covers every name.
fn grace_names(
    file: &Path,
    entries: &[String],
) -> Result<Vec<dns_proto::Name<'static>>, ConfigError> {
    if entries.len() > Node::MOST_GRACE_NAMES {
        return Err(ConfigError::invalid(
            file,
            "clock_grace_names",
            format!(
                "names {} servers, and {} is the most a time client is given",
                entries.len(),
                Node::MOST_GRACE_NAMES
            ),
        ));
    }
    let mut names = Vec::with_capacity(entries.len());
    for (at, text) in entries.iter().enumerate() {
        let setting = format!("clock_grace_names[{at}]");
        let name = dns_proto::Name::from_text(text).ok_or_else(|| {
            ConfigError::invalid(file, &setting, format!("{text:?} is not a name"))
        })?;
        if name.is_root() {
            return Err(ConfigError::invalid(
                file,
                &setting,
                "is the root, which is every name, so no name would be validated",
            ));
        }
        names.push(name);
    }
    Ok(names)
}

/// The witness file: an absolute path, or `None` for an empty string.
///
/// A relative path is refused, because what it names depends on the working directory of the
/// process.
fn witness_file(file: &Path, text: &str) -> Result<Option<std::path::PathBuf>, ConfigError> {
    if text.is_empty() {
        return Ok(None);
    }
    absolute_path(file, "clock_synchronized_file", text).map(Some)
}

/// A path that `setting` holds, refused where it is relative.
///
/// What a relative path names depends on the working directory of the process.
/// The refusal of `tls_self_signed` beside another source of the certificate, which `other` names.
fn self_signed_beside(file: &Path, other: &str) -> ConfigError {
    ConfigError::invalid(
        file,
        "tls_self_signed",
        format!(
            "asks the server to make its certificate, and {other}. One certificate serves every \
             name, so name one source of the certificate"
        ),
    )
}

fn absolute_path(
    file: &Path,
    setting: &str,
    text: &str,
) -> Result<std::path::PathBuf, ConfigError> {
    let path = std::path::PathBuf::from(text);
    match path.is_absolute() {
        true => Ok(path),
        false => Err(ConfigError::invalid(
            file,
            setting,
            format!(
                "{text:?} is not an absolute path, and a relative one names another file from another directory"
            ),
        )),
    }
}

/// Whether two TCP sockets bound to these addresses want the same port of the same address.
///
/// A listener is never a wildcard, but the metrics endpoint can be. A wildcard holds the port on
/// every address of its family, so `0.0.0.0:853` and `127.0.0.1:853` cannot both be bound. An IPv6
/// wildcard holds IPv4 too, because an IPv6 socket can take IPv4, and an IPv4 wildcard holds no
/// IPv6 address. An IPv4 address written as an IPv6 one, such as `[::ffff:0.0.0.0]`, is the IPv4
/// address it writes.
fn overlaps(one: SocketAddr, other: SocketAddr) -> bool {
    let holds = |wildcard: IpAddr, address: IpAddr| match wildcard {
        IpAddr::V4(four) => four.is_unspecified() && address.is_ipv4(),
        IpAddr::V6(six) => six.is_unspecified(),
    };
    let (one_ip, other_ip) = (one.ip().to_canonical(), other.ip().to_canonical());
    one.port() == other.port()
        && (one_ip == other_ip || holds(one_ip, other_ip) || holds(other_ip, one_ip))
}

/// `tls_listen`, read and checked: the rules of `listen`, with port 853 as the default.
///
/// Port 53 is refused, because RFC 7858 section 3.1 keeps plain DNS off every port of DNS over
/// TLS. An entry in `listen` is refused, because one TCP port cannot be plain and encrypted.
fn tls_addresses(
    file: &Path,
    entries: &[String],
    plain: &[SocketAddr],
) -> Result<Vec<ListenEntry>, ConfigError> {
    let setting = "tls_listen";
    let tls = listen_entries(
        file,
        setting,
        entries,
        TLS_PORT,
        &[("listen", plain)],
        "TCP",
    )?;
    not_on_plain_port(file, setting, &tls, "DNS over TLS", TLS_PORT)?;
    Ok(tls)
}

/// Refuse an address on port 53 in the list of an encrypted protocol, which RFC 7858 section 3.1
/// and RFC 9250 section 4.1.1 keep off the port of plain DNS.
fn not_on_plain_port(
    file: &Path,
    setting: &str,
    entries: &[ListenEntry],
    protocol: &str,
    default_port: u16,
) -> Result<(), ConfigError> {
    match entries
        .iter()
        .map(ListenEntry::address)
        .find(|address| address.port() == PLAIN_PORT)
    {
        None => Ok(()),
        Some(address) => Err(ConfigError::invalid(
            file,
            setting,
            format!(
                "{address} is on port 53, which carries plain DNS. {protocol} takes another \
                 port, {default_port} by default"
            ),
        )),
    }
}

/// A list of listeners, read and checked: the rules of `listen`, `default_port` where an entry
/// names none, and no address and port that one of `taken` already holds.
///
/// One port of a transport serves one protocol, so the same address and port in two lists of
/// that transport is refused, and the refusal names the other list. `transport` is `TCP` or
/// `UDP`, and `taken` holds the lists that bind it. The same address on another port is another
/// socket, and it stays.
fn listener_addresses(
    file: &Path,
    setting: &str,
    entries: &[String],
    default_port: u16,
    taken: &[(&str, &[SocketAddr])],
    transport: &str,
) -> Result<Vec<SocketAddr>, ConfigError> {
    let mut addresses = Vec::with_capacity(entries.len());
    for entry in entries {
        let address = check::address(file, setting, entry, default_port)?;
        listener_address(file, setting, address, taken, &addresses, transport)?;
        addresses.push(address);
    }
    Ok(addresses)
}

/// One of the six DNS listen lists, read and checked: each entry through
/// [`ListenEntry::parse`], with `default_port` where it names none, then the rules of
/// [`listener_addresses`] on its address, with the same words.
///
/// After the address and the name of the device read, and before the rules of a listener, an
/// entry with a device is refused on a system that is not Linux, and an entry with a scope and a
/// device everywhere ([`device_rules`]). So a wildcard with a device gets the words of a wildcard
/// on Linux.
fn listen_entries(
    file: &Path,
    setting: &str,
    texts: &[String],
    default_port: u16,
    taken: &[(&str, &[SocketAddr])],
    transport: &str,
) -> Result<Vec<ListenEntry>, ConfigError> {
    let mut entries = Vec::with_capacity(texts.len());
    let mut seen = Vec::with_capacity(texts.len());
    for text in texts {
        let entry = ListenEntry::parse(text, default_port).map_err(|problem| match problem {
            tadoru_core::ListenEntryProblem::NotAnAddress => {
                check::not_an_address(file, setting, text, default_port)
            }
            device => ConfigError::invalid(file, setting, format!("{text:?} {device}")),
        })?;
        let address = entry.address();
        device_rules(file, setting, text, &entry, cfg!(target_os = "linux"))?;
        listener_address(file, setting, address, taken, &seen, transport)?;
        seen.push(address);
        entries.push(entry);
    }
    Ok(entries)
}

/// The rules of the device of `entry`, read from `text` of `setting`. A device binds a listener on
/// Linux alone (`linux`), because the kernels of other systems give `SO_BINDTODEVICE` no such form.
/// An address with a scope and a device is refused, because the scope of an address names a device
/// too, and the bind takes the scope in place of the device with no error. The server refuses the
/// same at its bind.
fn device_rules(
    file: &Path,
    setting: &str,
    text: &str,
    entry: &ListenEntry,
    linux: bool,
) -> Result<(), ConfigError> {
    let Some(device) = entry.device() else {
        return Ok(());
    };
    let address = entry.address();
    if !linux {
        return Err(ConfigError::invalid(
            file,
            setting,
            format!(
                "{text:?} names the device {:?}, and a listener binds to a device on Linux alone. \
                 Remove the device to listen on {address}",
                device.as_str()
            ),
        ));
    }
    if let SocketAddr::V6(scoped) = address
        && scoped.scope_id() != 0
    {
        return Err(ConfigError::invalid(
            file,
            setting,
            format!(
                "{text:?} names the scope %{} and the device {:?}. The scope of an address names \
                 a device too, so write one of them",
                scoped.scope_id(),
                device.as_str()
            ),
        ));
    }
    Ok(())
}

/// The rules of a listener on one `address` of `setting`: no wildcard, no IPv4 address in the
/// IPv6 form, no port zero, no address and port that a list of `taken` holds, and none that
/// `seen`, the entries of this list before it, holds.
fn listener_address(
    file: &Path,
    setting: &str,
    address: SocketAddr,
    taken: &[(&str, &[SocketAddr])],
    seen: &[SocketAddr],
    transport: &str,
) -> Result<(), ConfigError> {
    check::not_a_wildcard(file, setting, address)?;
    // After the wildcard rule, so `::ffff:0.0.0.0` reads as the wildcard it is.
    check::not_mapped_ipv4(file, setting, address)?;
    check::not_port_zero(file, setting, address)?;
    if let Some((other, _)) = taken.iter().find(|(_, held)| held.contains(&address)) {
        return Err(ConfigError::invalid(
            file,
            setting,
            format!("{address} is also in {other}, and one {transport} port serves one protocol"),
        ));
    }
    // Binding the same address twice fails at startup, and the second failure is the one
    // reported, which sends somebody looking at the wrong listener.
    if seen.contains(&address) {
        return Err(ConfigError::invalid(
            file,
            setting,
            format!("{address} is named twice, and it can be bound once"),
        ));
    }
    Ok(())
}

/// Refuse an address and port of `doors`, the list `console_listen`, that a UDP list of DNS in
/// `taken` also holds. A browser keeps an `Alt-Svc` for a day, so it must not reach a DNS listener
/// at the UDP port of a door, even in a later revision. Two spellings of one socket meet
/// ([`same_udp_socket`]).
fn door_ports_kept(
    file: &Path,
    doors: &[SocketAddr],
    taken: &[(&str, &[SocketAddr])],
) -> Result<(), ConfigError> {
    for door in doors {
        for (other, held) in taken {
            let Some(theirs) = held.iter().find(|held| same_udp_socket(**held, *door)) else {
                continue;
            };
            let named = match theirs == door {
                true => String::new(),
                false => format!(" as {theirs}"),
            };
            return Err(ConfigError::invalid(
                file,
                "console_listen",
                format!(
                    "{door} is also in {other}{named}. A door of the console keeps its UDP port \
                     for HTTP/3, so no DNS listener can take it"
                ),
            ));
        }
    }
    Ok(())
}

/// Whether a UDP bind of `one` and of `other` can take one socket. The address in the canonical
/// form and the port must be the same. The kernel binds an address that is not link-local with no
/// scope, so its scope does not count. A link-local address binds the link of its scope, and one
/// with no scope can name its link by a device, which this rule does not know. So a link-local
/// address with no scope meets every scope of the same address, which fails closed, and two
/// scopes that are both named and differ are two links.
fn same_udp_socket(one: SocketAddr, other: SocketAddr) -> bool {
    if one.ip().to_canonical() != other.ip().to_canonical() || one.port() != other.port() {
        return false;
    }
    match (one, other) {
        (SocketAddr::V6(one), SocketAddr::V6(other)) if one.ip().is_unicast_link_local() => {
            one.scope_id() == 0 || other.scope_id() == 0 || one.scope_id() == other.scope_id()
        }
        _ => true,
    }
}

/// The address of each entry, in order.
fn addresses(entries: &[ListenEntry]) -> Vec<SocketAddr> {
    entries.iter().map(ListenEntry::address).collect()
}

/// The entries of a list as the writer of `node.toml` writes them: each with its device, so the
/// list of a generation reads back as the same entries.
fn written(entries: &[ListenEntry]) -> Vec<String> {
    entries.iter().map(ToString::to_string).collect()
}

/// `tls_server_name`, checked: a host name of two labels or more, in lower case.
///
/// A final dot is refused rather than dropped, because the file writes every other name of this
/// kind without one, and the entry reads back as it was written. An address and a wildcard are not
/// host names, and `resolver.arpa` is the name a client asks about, so no endpoint can carry it
/// (RFC 9462 section 4).
fn server_name(file: &Path, text: &str) -> Result<dns_proto::Name<'static>, ConfigError> {
    let refuse = |why: String| ConfigError::invalid(file, "tls_server_name", why);
    if text.ends_with('.') {
        return Err(refuse(format!(
            "{text:?} ends in a dot. Write the host name with no final dot"
        )));
    }
    if text.parse::<IpAddr>().is_ok() {
        return Err(refuse(format!(
            "{text:?} is an IP address, and a client looks for a host name here"
        )));
    }
    if text.starts_with("*.") {
        return Err(refuse(format!(
            "{text:?} is a wildcard, and a client connects to one host"
        )));
    }
    let lower = text.to_ascii_lowercase();
    if !crate::certificate::is_host_name(&lower) {
        return Err(refuse(format!(
            "{text:?} is not a host name: two labels or more, of letters, digits and hyphens, 1 \
             to 63 characters each, and no hyphen at either end"
        )));
    }
    let name = dns_proto::Name::from_text(&lower)
        .ok_or_else(|| refuse(format!("{text:?} is not a name")))?;
    if zone::under_resolver_arpa(&name) {
        return Err(refuse(format!(
            "{text:?} is resolver.arpa or a name under it, which is the name a client asks about \
             rather than a host it can reach"
        )));
    }
    Ok(name)
}

/// The path that every ACME http-01 challenge lives under (RFC 8555 section 8.3), which
/// `http_path` cannot be under.
const ACME_CHALLENGE_PATH: &str = "/.well-known/acme-challenge/";

/// `http_path`, checked: a path that starts with `/`, is not under the path of the ACME http-01
/// challenge, and holds no `?`, `#` or space, which would make it a query, a fragment or two words
/// rather than a path.
fn url_path(file: &Path, path: String) -> Result<String, ConfigError> {
    let refused = |why: &str| {
        Err(ConfigError::invalid(
            file,
            "http_path",
            format!("{path:?} {why}. Write a path such as \"/dns-query\""),
        ))
    };
    if !path.starts_with('/') {
        return refused("does not start with /");
    }
    // The path of the ACME http-01 challenge, which an address of `http_listen` and of
    // `acme_http_listen` answers before DoH. Compared as written, as the listener compares a path.
    if path.starts_with(ACME_CHALLENGE_PATH) {
        return refused(&format!(
            "is under {ACME_CHALLENGE_PATH}, the path of the ACME http-01 challenge"
        ));
    }
    if let Some(bad) = path
        .chars()
        .find(|c| matches!(c, '?' | '#') || c.is_whitespace() || c.is_control())
    {
        return refused(&format!("holds {bad:?}, which a path cannot"));
    }
    Ok(path)
}

/// Whether `text` is a name of a node: 1 to 63 characters, of ASCII letters, digits, `-`, `_` and
/// `.`. The rule of `name`, which the start also holds the host name of the machine to, so that a
/// control character or a long line reaches no log line and no top bar of the console.
pub fn is_node_name(text: &str) -> bool {
    (NODE_NAME_LENGTH.0..=NODE_NAME_LENGTH.1).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

/// `name`, held to [`is_node_name`]. The refusal echoes at most the first 64 characters, with a
/// control character escaped, so a long line is not copied into a message.
fn node_name(file: &Path, text: String) -> Result<String, ConfigError> {
    if !is_node_name(&text) {
        let head: String = text.chars().take(64).collect();
        let more = if head.len() < text.len() { "..." } else { "" };
        return Err(ConfigError::invalid(
            file,
            "name",
            format!(
                "{head:?}{more} is not a name of a node. Write 1 to 63 characters, of ASCII \
                 letters, digits, \"-\", \"_\" and \".\", such as \"dns1\""
            ),
        ));
    }
    Ok(text)
}

/// A header name for `setting`, checked: a name as RFC 9110 section 5.1 writes one, a token of
/// the characters it lists.
fn header_name(file: &Path, setting: &str, name: String) -> Result<String, ConfigError> {
    let token = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c);
    if name.is_empty() || !name.chars().all(token) {
        return Err(ConfigError::invalid(
            file,
            setting,
            format!("{name:?} is not a header name. Write one such as \"X-Forwarded-For\""),
        ));
    }
    Ok(name)
}

/// The domain value back in the shape of the file, every field written.
///
/// Used to prove the default file names every setting this type has. A setting
/// added here and not documented there shows up as a missing key.
/// The fewest source ports an exclusion may leave, of the ports from 1024 up. Four times the
/// socket budget of 1024, so a picked port is free often enough that eight tries find one. The
/// resolver holds the same number as `ports::MIN_ALLOWED`, and `config` does not depend on it.
const MIN_ALLOWED_PORTS: u32 = 4096;

/// `exclude_ports`, read and checked: each entry a port or a range of them, and the whole list
/// leaving enough ports to pick from.
fn excluded_ports(
    file: &Path,
    entries: &[raw::PortEntry],
) -> Result<Vec<std::ops::RangeInclusive<u16>>, ConfigError> {
    let mut ranges = Vec::with_capacity(entries.len());
    for (at, entry) in entries.iter().enumerate() {
        let setting = format!("exclude_ports[{at}]");
        let range = match entry {
            raw::PortEntry::One(port) => *port..=*port,
            raw::PortEntry::Range(text) => {
                let parsed = text.split_once('-').and_then(|(low, high)| {
                    Some((
                        low.trim().parse::<u16>().ok()?,
                        high.trim().parse::<u16>().ok()?,
                    ))
                });
                match parsed {
                    Some((low, high)) if low <= high => low..=high,
                    _ => {
                        return Err(ConfigError::invalid(
                            file,
                            &setting,
                            format!(
                                "{text} is not a range. Write it as \"low-high\", such as \"8000-8100\""
                            ),
                        ));
                    }
                }
            }
        };
        ranges.push(range);
    }
    let left = allowed_ports(&ranges);
    if left < MIN_ALLOWED_PORTS {
        return Err(ConfigError::invalid(
            file,
            "exclude_ports",
            format!(
                "leaves {left} source ports, and a resolver needs at least {MIN_ALLOWED_PORTS}. \
                 Few source ports give up the protection they give against a forged answer"
            ),
        ));
    }
    Ok(ranges)
}

/// How many ports from 1024 up no range of `excluded` covers.
fn allowed_ports(excluded: &[std::ops::RangeInclusive<u16>]) -> u32 {
    (1024..=u32::from(u16::MAX))
        .filter(|port| {
            !excluded
                .iter()
                .any(|range| u32::from(*range.start()) <= *port && *port <= u32::from(*range.end()))
        })
        .fold(0, |count, _| count + 1)
}

/// `outbound_addresses`, read and checked: at most [`MAX_ALLOW_RECURSION`] entries, each one
/// address of this machine rather than a range.
///
/// The unspecified address is refused, because it is the kernel's choice, and an empty list
/// already says that. A mapped IPv4 address is refused, because a socket of the IPv4 family binds
/// the address it maps and an IPv6 destination cannot use it.
fn source_addresses(file: &Path, entries: &[String]) -> Result<Vec<IpAddr>, ConfigError> {
    let setting = "outbound_addresses";
    if entries.len() > MAX_ALLOW_RECURSION {
        return Err(ConfigError::invalid(
            file,
            setting,
            format!(
                "holds {} entries, and this file carries {MAX_ALLOW_RECURSION}",
                entries.len()
            ),
        ));
    }
    let mut addresses: Vec<IpAddr> = Vec::with_capacity(entries.len());
    for entry in entries {
        let address: IpAddr = entry.parse().map_err(|_| {
            ConfigError::invalid(
                file,
                setting,
                format!("{entry} is not an address. Each entry is one address, with no prefix"),
            )
        })?;
        if address.is_unspecified() {
            return Err(ConfigError::invalid(
                file,
                setting,
                format!(
                    "{entry} is the unspecified address, which leaves the choice to the system. \
                     Remove the setting for that"
                ),
            ));
        }
        if let IpAddr::V6(six) = address
            && six.to_ipv4_mapped().is_some()
        {
            return Err(ConfigError::invalid(
                file,
                setting,
                format!("{entry} writes an IPv4 address as an IPv6 one. Write it in the IPv4 form"),
            ));
        }
        if addresses.contains(&address) {
            return Err(ConfigError::invalid(
                file,
                setting,
                format!("{address} is named twice"),
            ));
        }
        addresses.push(address);
    }
    Ok(addresses)
}

/// `proxy_protocol_from`, read as every list of client rules is, with one more refusal: entries
/// that together hold every public address of a family, as [`holds_every_public_address`] reads
/// it. A header from a source in the list chooses the client address, so such a list
/// lets any machine on the internet choose its own.
/// One `/0` entry is the plain case, and two `/1` entries are the same list written another way.
/// Found by review. `["2000::/4"]` is refused too, and so is a list that holds every public IPv4
/// address but leaves out a range that is not public.
///
/// A generation of the history ([`crate::Held::History`]) skips the refusal, as for the lists of
/// proxies.
fn proxy_sources(
    file: &Path,
    entries: &[String],
    held: crate::Held,
) -> Result<Vec<dns_proto::IpNet>, ConfigError> {
    let setting = "proxy_protocol_from";
    let ranges = client_ranges(file, setting, entries)?;
    if held == crate::Held::History || hooks::whole_family_unchecked() {
        return Ok(ranges);
    }
    for v4 in [true, false] {
        if holds_every_public_address(&ranges, v4) {
            return Err(ConfigError::invalid(
                file,
                setting,
                format!(
                    "the entries together hold {}, so any machine could name its own client \
                     address. Name the load balancers, by address or by their own subnet",
                    public_of(v4)
                ),
            ));
        }
    }
    Ok(ranges)
}

/// The public addresses of a family that [`holds_every_public_address`] reads, as a refusal
/// names them.
fn public_of(v4: bool) -> &'static str {
    match v4 {
        true => {
            "every public IPv4 address, all of 0.0.0.0/0 but 224.0.0.0/3 and the private and \
             special ranges"
        }
        false => "every IPv6 address that the registries allocate, all of 2000::/4",
    }
}

/// `api_trust`, read and checked: [`MAX_API_TRUST`] entries at most, deny entries counted, the
/// entries and refusals of [`access_list`], and no list whose allow entries hold every public
/// address of a family ([`no_whole_family`]). Such a list lets any machine choose the address that its failed logins count under.
///
/// The count comes first, so a long list never reaches [`tadoru_core::AccessList::new`]. The
/// refusal of a whole family reads [`tadoru_core::AccessList::allow_entries`], with no deny
/// applied. So `["0.0.0.0/0", "!192.168.0.0/16"]` is refused, as `["0.0.0.0/0"]` is. A list with no
/// deny entry gets the answer of before.
///
/// The refusal reads every public address of a family, not only the whole family. So
/// `["2000::/4"]`, which holds every IPv6 address that the registries allocate, and a list that
/// holds every public IPv4 address and leaves out `10.0.0.0/8` are refused as `["0.0.0.0/0"]` is.
/// It still does not bound a narrower list: `["0.0.0.0/1"]` trusts half of the IPv4 addresses and
/// loads. A deny entry adds no way around it, because the refusal reads the allow entries alone.
fn trusted_proxies(
    file: &Path,
    entries: &[String],
    held: crate::Held,
) -> Result<tadoru_core::AccessList, ConfigError> {
    let setting = "api_trust";
    if entries.len() > MAX_API_TRUST {
        return Err(ConfigError::invalid(
            file,
            setting,
            format!(
                "holds {} entries, and it takes {MAX_API_TRUST} at most",
                entries.len()
            ),
        ));
    }
    let list = access_list(file, setting, entries)?;
    no_whole_family(file, setting, list, held)
}

/// `list`, the proxies of `setting`, refused where its allow entries hold a whole family: every
/// public IPv4 address, or every IPv6 address that the registries allocate, as
/// [`holds_every_public_address`] reads it. Such a list lets any machine on the internet
/// name its own client address: in `api_trust` the address that its failed logins count under,
/// and in `http_trust` the client of its DNS queries. Any other list is given back.
///
/// The refusal reads [`tadoru_core::AccessList::allow_entries`], with no deny applied, so a deny
/// entry cannot get past it. It runs after [`tadoru_core::AccessList::new`], so a list that `new`
/// refuses gives the message of `new`.
///
/// A generation of the history ([`crate::Held::History`]) skips it, so a restore takes an archive
/// whose earlier generations an older build wrote. A rollback to one checks it as
/// [`crate::Held::Active`].
fn no_whole_family(
    file: &Path,
    setting: &str,
    list: tadoru_core::AccessList,
    held: crate::Held,
) -> Result<tadoru_core::AccessList, ConfigError> {
    if held == crate::Held::History || hooks::whole_family_unchecked() {
        return Ok(list);
    }
    for v4 in [true, false] {
        if holds_every_public_address(list.allow_entries(), v4) {
            return Err(ConfigError::invalid(
                file,
                setting,
                format!(
                    "the allow entries together hold {}, so any machine could name its own client \
                     address, and a deny entry does not change that. Name the reverse proxies, by \
                     address or by their own subnet",
                    public_of(v4)
                ),
            ));
        }
    }
    Ok(list)
}

// The hook that lifts the refusal of a list of proxies that trusts a whole family, for a test of
// another crate that needs what an older build wrote. Only a test build with debug assertions
// holds it.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub(crate) mod hooks;

/// A build without the hook has its fallback, which gives what the check does alone: the refusal
/// always holds.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod hooks {
    #[inline(always)]
    pub(super) fn whole_family_unchecked() -> bool {
        false
    }
}

/// A list of client addresses and subnets, as `setting` holds them: at most
/// [`MAX_ALLOW_RECURSION`] entries, each one an address or a canonical subnet, none written in
/// the IPv4-mapped form, and none named twice.
///
/// One reader for every such list, so `allow_recursion` and `rate_bypass` refuse the same
/// things. An IPv4 entry written as an IPv6 one matches no client, so in a bypass list it reads
/// like a rule and exempts nobody.
pub(crate) fn client_ranges(
    file: &Path,
    setting: &str,
    entries: &[String],
) -> Result<Vec<dns_proto::IpNet>, ConfigError> {
    within_the_limit(file, setting, entries)?;
    let mut ranges: Vec<dns_proto::IpNet> = Vec::with_capacity(entries.len());
    for (at, entry) in entries.iter().enumerate() {
        // The place of this entry, such as `rate_bypass[1]`. The count above is a refusal of the
        // list, so it keeps `setting` alone.
        let place = format!("{setting}[{at}]");
        let range = dns_proto::IpNet::parse(entry).ok_or_else(|| {
            ConfigError::invalid(
                file,
                &place,
                format!("{entry} is not an address or a subnet"),
            )
        })?;
        check::not_a_mapped_range(file, &place, entry, range)?;
        // The same rule `listen` follows. A range named twice is read twice and means once, so
        // it is a typo in one of the two rather than a list an operator meant to write. It names
        // the second of the two.
        if ranges.contains(&range) {
            return Err(ConfigError::invalid(
                file,
                &place,
                format!("{range} is named twice, and one range holds a client once"),
            ));
        }
        ranges.push(range);
    }
    Ok(ranges)
}

/// Refuse a list of more than [`MAX_ALLOW_RECURSION`] entries, before a reader looks at any of
/// them.
fn within_the_limit(file: &Path, setting: &str, entries: &[String]) -> Result<(), ConfigError> {
    if entries.len() > MAX_ALLOW_RECURSION {
        return Err(ConfigError::invalid(
            file,
            setting,
            format!(
                "holds {} entries, and this file carries {MAX_ALLOW_RECURSION}",
                entries.len()
            ),
        ));
    }
    Ok(())
}

/// A recursion list, as `setting` holds it: [`MAX_ALLOW_RECURSION`] entries at most, deny entries
/// counted, read by [`access_list`] into a [`tadoru_core::Recursion`].
///
/// The count is checked first, so a long list never reaches [`tadoru_core::AccessList::new`],
/// which compares every pair of entries.
fn recursion_list(
    file: &Path,
    setting: &str,
    entries: &[String],
) -> Result<tadoru_core::Recursion, ConfigError> {
    within_the_limit(file, setting, entries)?;
    access_list(file, setting, entries).map(tadoru_core::Recursion::of)
}

/// `http_trust`, read and checked: [`MAX_ALLOW_RECURSION`] entries at most, deny entries counted,
/// read by [`access_list`], and no list whose allow entries hold every public address of a family
/// ([`no_whole_family`]). Such a list lets any machine on a public DoH listener name a client of
/// the LAN, and so get past `encrypted_allow_recursion`, the client rules, the bypass list of
/// blocking and the limits of each client.
///
/// The count comes first, so a long list never reaches [`tadoru_core::AccessList::new`], which
/// compares every pair of entries.
///
/// As for `api_trust`, the refusal reads every public address of a family, so
/// `["2000::/4"]` and a list that holds every public IPv4 address are refused, and a narrower list,
/// such as
/// `["0.0.0.0/1"]`, loads.
fn http_proxies(
    file: &Path,
    entries: &[String],
    held: crate::Held,
) -> Result<tadoru_core::AccessList, ConfigError> {
    let setting = "http_trust";
    within_the_limit(file, setting, entries)?;
    let list = access_list(file, setting, entries)?;
    no_whole_family(file, setting, list, held)
}

/// A list of `setting` whose entries can start with `!` to deny their range: the entries
/// of [`client_ranges`], read into a [`tadoru_core::AccessList`]. The caller checks the count of
/// the entries before it calls this.
///
/// Each entry meets the checks of an allow entry, whatever its sign: a range with a bit outside
/// its prefix, and a range in the IPv4-mapped form. Then the list meets the refusals of
/// [`tadoru_core::AccessProblem`]: a range named twice, an allow and a deny of one range, a list of
/// deny entries alone, and a deny entry that does not change what the list allows. Each message
/// names the setting.
fn access_list(
    file: &Path,
    setting: &str,
    entries: &[String],
) -> Result<tadoru_core::AccessList, ConfigError> {
    let mut read = Vec::with_capacity(entries.len());
    for (at, entry) in entries.iter().enumerate() {
        let place = format!("{setting}[{at}]");
        let parsed = tadoru_core::AccessEntry::parse(entry).ok_or_else(|| {
            ConfigError::invalid(
                file,
                &place,
                format!("{entry} is not an address or a subnet"),
            )
        })?;
        check::not_a_mapped_range(file, &place, entry, parsed.net)?;
        read.push(parsed);
    }
    // The place of the entry that the list refuses, and the list alone for a refusal of the whole
    // list, which is a list of deny entries alone.
    tadoru_core::AccessList::read(read).map_err(|refusal| {
        let place = match refusal.at {
            Some(at) => format!("{setting}[{at}]"),
            None => setting.to_owned(),
        };
        ConfigError::invalid(file, &place, refusal.problem.to_string())
    })
}

impl From<&Node> for raw::Node {
    fn from(node: &Node) -> Self {
        Self {
            // No default, so the default file names it in prose and writes no key.
            name: node.name.clone(),
            listen: Some(written(&node.listen)),
            tls_listen: Some(written(&node.tls_listen)),
            // No default, so the default file names the pair in prose and writes no key.
            tls_certificate_file: node
                .tls_files()
                .map(|files| files.certificate.display().to_string()),
            tls_private_key_file: node
                .tls_files()
                .map(|files| files.private_key.display().to_string()),
            // No default, so the default file names it in prose and writes no key.
            tls_pkcs12_file: node
                .tls_pkcs12_file()
                .map(|file| file.display().to_string()),
            tls_self_signed: Some(node.tls_self_signed()),
            acme_names: Some(node.acme_settings.names.clone()),
            acme_directory: Some(node.acme_settings.directory.clone()),
            acme_terms_agreed: Some(node.acme_settings.terms_agreed),
            acme_contact: Some(node.acme_settings.contact.clone()),
            acme_challenge: Some(node.acme_settings.challenge.word().to_owned()),
            acme_http_listen: Some(
                node.acme_settings
                    .http_listen
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            acme_dns01_skip: Some(
                node.acme_settings
                    .dns01_skip
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            https_listen: Some(written(&node.https_listen)),
            http_listen: Some(written(&node.http_listen)),
            http_socket: Some(node.http_socket),
            http_path: Some(node.http_path.clone()),
            // Each entry with its sign, so a deny entry survives each write of a generation.
            http_trust: Some(
                node.http_trust
                    .entries()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            http_client_header: Some(node.http_client_header.clone()),
            http_help_page: Some(node.http_help_page),
            quic_listen: Some(written(&node.quic_listen)),
            http3_listen: Some(written(&node.http3_listen)),
            quic_idle_timeout_seconds: Some(node.quic_idle_timeout_seconds),
            quic_max_streams: Some(node.quic_max_streams),
            quic_backlog: Some(node.quic_backlog),
            tcp_idle_timeout_seconds: Some(node.tcp_idle_timeout_seconds),
            tcp_read_timeout_seconds: Some(node.tcp_read_timeout_seconds),
            tcp_write_timeout_seconds: Some(node.tcp_write_timeout_seconds),
            tcp_backlog: Some(node.tcp_backlog),
            udp_receive_buffer_kib: node.udp_receive_buffer_kib,
            udp_send_buffer_kib: node.udp_send_buffer_kib,
            // Written with no final dot, which is how the file says it.
            tls_server_name: node
                .tls_server_name
                .as_ref()
                .map(|name| name.to_string().trim_end_matches('.').to_owned()),
            advertise_encrypted: Some(node.advertise_encrypted),
            // Each entry with its sign, so a deny entry survives each write of a generation.
            encrypted_allow_recursion: Some(
                node.encrypted_recursion
                    .entries()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            allow_recursion: Some(
                node.recursion
                    .entries()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            recursion_private_on_global: Some(node.recursion_private_on_global),
            rate_bypass: Some(node.rate_bypass.iter().map(ToString::to_string).collect()),
            ecs_trust: Some(node.ecs_trust.iter().map(ToString::to_string).collect()),
            proxy_protocol_from: Some(
                node.proxy_protocol_from
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            // Off is written as the empty string, which is how the file says it.
            metrics_listen: Some(
                node.metrics_listen
                    .map(|address| address.to_string())
                    .unwrap_or_default(),
            ),
            console_listen: Some(
                node.console_listen
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            console_http3: Some(node.console_http3),
            console_url: node.console_url.as_ref().map(|url| url.as_str().to_owned()),
            api_listen: Some(raw::AddressList(
                node.api_listen.iter().map(ToString::to_string).collect(),
            )),
            // Each entry with its sign, so a deny entry survives each write of a generation.
            api_trust: Some(
                node.api_trust
                    .entries()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            api_client_header: Some(node.api_client_header.clone()),
            udp_workers: Some(match node.udp_workers {
                Workers::PerCore => 0,
                Workers::Fixed(n) => u32::try_from(n.get()).unwrap_or(u32::MAX),
            }),
            exclude_ports: Some(
                node.exclude_ports
                    .iter()
                    .map(|range| match range.start() == range.end() {
                        true => raw::PortEntry::One(*range.start()),
                        false => {
                            raw::PortEntry::Range(format!("{}-{}", range.start(), range.end()))
                        }
                    })
                    .collect(),
            ),
            outbound_addresses: Some(
                node.outbound_addresses
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            outbound_proxy: Some(
                node.routes
                    .proxy()
                    .map(ToString::to_string)
                    .unwrap_or_default(),
            ),
            outbound_proxy_for: Some(
                node.routes
                    .kinds()
                    .iter()
                    .map(|kind| kind.word().to_owned())
                    .collect(),
            ),
            outbound_proxy_bypass: Some(
                node.routes
                    .bypass()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            // No default, so the default file names it in prose and writes no key.
            outbound_proxy_user: node.routes.user().map(str::to_owned),
            update_check: Some(node.update_check),
            update_prereleases: Some(node.update_prereleases),
            cache_snapshot_minutes: Some(node.cache_snapshot_minutes),
            clock_grace_names: Some(
                node.clock_grace_names
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            clock_grace_minutes: Some(node.clock_grace_minutes),
            clock_synchronized_file: Some(
                node.clock_synchronized_file
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_default(),
            ),
            log_level: Some(node.log_level.word().to_owned()),
            log_format: Some(node.log_format.word().to_owned()),
            log_file_days: Some(node.log_file_days),
            log_file_mib: Some(node.log_file_mib),
            log_local_time: Some(node.log_local_time),
            log_resolution_errors: Some(node.log_resolution_errors),
            telemetry_storage: Some(node.telemetry_storage.word().to_owned()),
            telemetry_memory_mib: Some(node.telemetry_memory_mib.mib()),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod telemetry_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod door_port_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod place_tests;

mod held;

#[cfg(test)]
mod tests;
