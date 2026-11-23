//! `node.toml`: what this machine does.
//!
//! Node-local. Nothing here travels to another server in a cluster, because
//! every setting is about this machine's own network.

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::path::Path;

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
    encrypted_recursion: tadoru_core::Recursion,
    rate_bypass: Vec<dns_proto::IpNet>,
    ecs_trust: Vec<dns_proto::IpNet>,
    proxy_protocol_from: Vec<dns_proto::IpNet>,
    metrics_listen: Option<SocketAddr>,
    console_listen: Vec<SocketAddr>,
    console_http3: bool,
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
    telemetry_storage: query_log::Storage,
    telemetry_memory_mib: query_log::Room,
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
    pub fn telemetry_storage(&self) -> query_log::Storage {
        self.telemetry_storage
    }

    /// The room of the mount that a store in memory may take. 64 MiB for every file until the
    /// setting comes.
    pub fn telemetry_memory_mib(&self) -> query_log::Room {
        self.telemetry_memory_mib
    }

    /// The place of the query log that a start of this revision asks for, as the process keeps it
    /// for [`Self::waits_for_restart`].
    pub fn telemetry_served(&self) -> tadoru_core::TelemetryServed {
        match self.telemetry_storage {
            query_log::Storage::Disk => tadoru_core::TelemetryServed::Disk,
            query_log::Storage::Memory => tadoru_core::TelemetryServed::Memory {
                mib: self.telemetry_memory_mib.mib(),
            },
        }
    }

    /// This node with the place of the telemetry store given, so a test of the write path judges
    /// a place without the text of its keys.
    #[cfg(test)]
    pub(crate) fn with_telemetry(self, storage: query_log::Storage, room: query_log::Room) -> Self {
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
        use query_log::Storage;
        use tadoru_core::TelemetryServed;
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
            &[between((query_log::Room::LEAST, query_log::Room::MOST))],
        )
        .with_applies(Applies::SometimesAfterRestart),
    ];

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
        let bytes = crate::command::read_regular(path, crate::MAX_FILE_BYTES)?;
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

        let name = match raw.name {
            None => defaults.name,
            Some(text) => Some(node_name(file, text)?),
        };
        let listen = match raw.listen {
            None => defaults.listen,
            Some(entries) => {
                // No other list is read before it, so it meets none.
                let listen =
                    listen_entries(file, "listen", &entries, DEVELOPMENT_PORT, &[], "UDP")?;
                check::not_empty(
                    file,
                    "listen",
                    &listen,
                    "A server that listens nowhere answers nobody. Remove the \
                     setting to use the default, or name an address",
                )?;
                listen
            }
        };
        // The address of each entry of a DNS list, which the checks of a collision compare. A
        // device does not make another socket of one address and port.
        let listen_at = addresses(&listen);

        let tls_listen = match raw.tls_listen {
            None => defaults.tls_listen,
            Some(entries) => tls_addresses(file, &entries, &listen_at)?,
        };
        let tls_at = addresses(&tls_listen);
        // One TCP port serves one protocol, so each list is checked against the lists read
        // before it, and the refusal names the one it collides with.
        let https_listen = match raw.https_listen {
            None => defaults.https_listen,
            Some(entries) => listen_entries(
                file,
                "https_listen",
                &entries,
                HTTPS_PORT,
                &[("listen", &listen_at), ("tls_listen", &tls_at)],
                "TCP",
            )?,
        };
        let https_at = addresses(&https_listen);
        let http_listen = match raw.http_listen {
            None => defaults.http_listen,
            Some(entries) => listen_entries(
                file,
                "http_listen",
                &entries,
                HTTP_PORT,
                &[
                    ("listen", &listen_at),
                    ("tls_listen", &tls_at),
                    ("https_listen", &https_at),
                ],
                "TCP",
            )?,
        };
        let http_at = addresses(&http_listen);
        // The two doors of the API are TCP, and one port serves one of them. So a door meets every
        // TCP list of DNS, and the other door.
        let console_listen = match raw.console_listen {
            None => defaults.console_listen,
            Some(entries) => listener_addresses(
                file,
                "console_listen",
                &entries,
                CONSOLE_PORT,
                &[
                    ("listen", &listen_at),
                    ("tls_listen", &tls_at),
                    ("https_listen", &https_at),
                    ("http_listen", &http_at),
                ],
                "TCP",
            )?,
        };
        let api_listen = match raw.api_listen {
            None => defaults.api_listen,
            Some(raw::AddressList(entries)) => listener_addresses(
                file,
                "api_listen",
                &entries,
                API_PORT,
                &[
                    ("listen", &listen_at),
                    ("tls_listen", &tls_at),
                    ("https_listen", &https_at),
                    ("http_listen", &http_at),
                    ("console_listen", &console_listen),
                ],
                "TCP",
            )?,
        };
        let api_trust = match raw.api_trust {
            None => defaults.api_trust,
            Some(entries) => trusted_proxies(file, &entries, held)?,
        };
        let api_client_header = match raw.api_client_header {
            None => defaults.api_client_header,
            Some(name) => header_name(file, "api_client_header", name)?,
        };
        // One UDP port serves one protocol as well. `listen` holds UDP on every entry, and the two
        // QUIC lists hold UDP alone, so they meet `listen` and each other, never `tls_listen`.
        let quic_listen = match raw.quic_listen {
            None => defaults.quic_listen,
            Some(entries) => {
                let quic = listen_entries(
                    file,
                    "quic_listen",
                    &entries,
                    QUIC_PORT,
                    &[("listen", &listen_at)],
                    "UDP",
                )?;
                not_on_plain_port(file, "quic_listen", &quic, "DNS over QUIC", QUIC_PORT)?;
                quic
            }
        };
        let quic_at = addresses(&quic_listen);
        let http3_listen = match raw.http3_listen {
            None => defaults.http3_listen,
            Some(entries) => listen_entries(
                file,
                "http3_listen",
                &entries,
                HTTP3_PORT,
                &[("listen", &listen_at), ("quic_listen", &quic_at)],
                "UDP",
            )?,
        };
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
        let quic_idle_timeout_seconds = match raw.quic_idle_timeout_seconds {
            None => defaults.quic_idle_timeout_seconds,
            Some(seconds) => check::in_range(
                file,
                "quic_idle_timeout_seconds",
                seconds,
                Self::QUIC_IDLE_SECONDS,
                " seconds",
            )?,
        };
        let quic_max_streams = match raw.quic_max_streams {
            None => defaults.quic_max_streams,
            Some(streams) => {
                check::in_range(file, "quic_max_streams", streams, Self::QUIC_STREAMS, "")?
            }
        };
        let quic_backlog = match raw.quic_backlog {
            None => defaults.quic_backlog,
            Some(backlog) => {
                check::in_range(file, "quic_backlog", backlog, Self::QUIC_BACKLOG, "")?
            }
        };
        let wait = |setting: &str, value: Option<u32>, default: u32, range| match value {
            None => Ok(default),
            Some(seconds) => check::in_range(file, setting, seconds, range, " seconds"),
        };
        let tcp_idle_timeout_seconds = wait(
            "tcp_idle_timeout_seconds",
            raw.tcp_idle_timeout_seconds,
            defaults.tcp_idle_timeout_seconds,
            Self::TCP_IDLE_SECONDS,
        )?;
        let tcp_read_timeout_seconds = wait(
            "tcp_read_timeout_seconds",
            raw.tcp_read_timeout_seconds,
            defaults.tcp_read_timeout_seconds,
            Self::TCP_STEP_SECONDS,
        )?;
        let tcp_write_timeout_seconds = wait(
            "tcp_write_timeout_seconds",
            raw.tcp_write_timeout_seconds,
            defaults.tcp_write_timeout_seconds,
            Self::TCP_STEP_SECONDS,
        )?;
        let tcp_backlog = match raw.tcp_backlog {
            None => defaults.tcp_backlog,
            Some(backlog) => check::in_range(file, "tcp_backlog", backlog, Self::TCP_BACKLOG, "")?,
        };
        let buffer = |setting: &str, value: Option<u32>| {
            value
                .map(|kib| check::in_range(file, setting, kib, Self::UDP_BUFFER_KIB, " KiB"))
                .transpose()
        };
        let udp_receive_buffer_kib = buffer("udp_receive_buffer_kib", raw.udp_receive_buffer_kib)?;
        let udp_send_buffer_kib = buffer("udp_send_buffer_kib", raw.udp_send_buffer_kib)?;
        let tls_server_name = match raw.tls_server_name {
            None => defaults.tls_server_name,
            Some(text) => Some(server_name(file, &text)?),
        };
        let http_path = match raw.http_path {
            None => defaults.http_path,
            Some(path) => url_path(file, path)?,
        };
        let http_trust = match raw.http_trust {
            None => defaults.http_trust,
            Some(entries) => http_proxies(file, &entries, held)?,
        };
        let http_client_header = match raw.http_client_header {
            None => defaults.http_client_header,
            Some(name) => header_name(file, "http_client_header", name)?,
        };
        let http_help_page = raw.http_help_page.unwrap_or(defaults.http_help_page);
        let pem_named = raw.tls_certificate_file.is_some() || raw.tls_private_key_file.is_some();
        // The setting of each refusal of a certificate that the server makes is tls_self_signed,
        // so the console puts the words under that input. Before the checks of
        // the PEM pair, so one PEM file alone beside it reads as two sources.
        let tls_self_signed = raw.tls_self_signed.unwrap_or(default_self_signed);
        if tls_self_signed && pem_named {
            return Err(self_signed_beside(
                file,
                "tls_certificate_file or tls_private_key_file names a PEM file",
            ));
        }
        if tls_self_signed && raw.tls_pkcs12_file.is_some() {
            return Err(self_signed_beside(
                file,
                "tls_pkcs12_file names a PKCS #12 file",
            ));
        }
        let tls_pkcs12_file = match raw.tls_pkcs12_file {
            None => None,
            Some(_) if pem_named => {
                return Err(ConfigError::invalid(
                    file,
                    "tls_pkcs12_file",
                    "names a PKCS #12 file, and tls_certificate_file or tls_private_key_file \
                     names a PEM file. One certificate serves every name, so name the PEM files \
                     or tls_pkcs12_file, not both",
                ));
            }
            Some(path) => Some(absolute_path(file, "tls_pkcs12_file", &path)?),
        };
        let tls_files = match (raw.tls_certificate_file, raw.tls_private_key_file) {
            (None, None) => None,
            (Some(certificate), Some(private_key)) => Some(TlsFiles {
                certificate: absolute_path(file, "tls_certificate_file", &certificate)?,
                private_key: absolute_path(file, "tls_private_key_file", &private_key)?,
            }),
            (Some(_), None) => {
                return Err(ConfigError::invalid(
                    file,
                    "tls_private_key_file",
                    "is missing, and tls_certificate_file names a certificate. A certificate \
                     serves only with its key, so name both or neither",
                ));
            }
            (None, Some(_)) => {
                return Err(ConfigError::invalid(
                    file,
                    "tls_certificate_file",
                    "is missing, and tls_private_key_file names a key. A key serves only with \
                     its certificate, so name both or neither",
                ));
            }
        };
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
        if tls_self_signed && !acme_settings.names.is_empty() {
            return Err(self_signed_beside(
                file,
                "acme_names names a certificate to order",
            ));
        }
        // The setting of the refusal is tls_pkcs12_file, as beside a PEM file, so the console puts
        // the words under that input.
        if tls_pkcs12_file.is_some() && !acme_settings.names.is_empty() {
            return Err(ConfigError::invalid(
                file,
                "tls_pkcs12_file",
                "names a PKCS #12 file, and acme_names names a certificate to order. One \
                 certificate serves every name, so name tls_pkcs12_file or acme_names, not both",
            ));
        }
        let acme = crate::certificate::active(
            file,
            &acme_settings,
            match (&tls_files, &tls_pkcs12_file) {
                (Some(_), _) => Some("tls_certificate_file"),
                (None, Some(_)) => Some("tls_pkcs12_file"),
                (None, None) => None,
            },
            &crate::certificate::Listeners {
                tls_over_tcp: !tls_listen.is_empty() || !https_listen.is_empty(),
                any_tls: !tls_listen.is_empty()
                    || !https_listen.is_empty()
                    || !quic_listen.is_empty()
                    || !http3_listen.is_empty()
                    || !console_listen.is_empty()
                    || !api_listen.is_empty(),
                door_on_443: console_listen
                    .iter()
                    .chain(&api_listen)
                    .copied()
                    .find(|door| door.port() == HTTPS_PORT),
            },
        )?;
        let certificate = crate::certificate::OwnedSource::of(
            file,
            tls_files,
            tls_pkcs12_file,
            acme,
            tls_self_signed,
        )?;
        let certified = certificate.is_some();
        for (setting, addresses, protocol) in [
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
        ] {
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

        // A host name with no encrypted listener names nothing a client can reach, so the entry
        // would do nothing. The doors of the console and of the API count, because the name is the
        // name of the certificate that the server makes for those doors. Discovery reads the four
        // DNS lists alone, so a node with only those doors advertises nothing.
        if tls_server_name.is_some()
            && tls_listen.is_empty()
            && https_listen.is_empty()
            && quic_listen.is_empty()
            && http3_listen.is_empty()
            && console_listen.is_empty()
            && api_listen.is_empty()
        {
            return Err(ConfigError::invalid(
                file,
                "tls_server_name",
                "names a host, and this node has no encrypted listener for a client to reach by \
                 it. Add an address to tls_listen, https_listen, quic_listen, http3_listen, \
                 console_listen or api_listen, or delete the entry",
            ));
        }

        // An empty list is a decision and a missing line is not, the same rule the two
        // endpoints below follow. `allow_recursion = []` resolves for nobody, which is a server
        // an operator still uses for its own zones.
        let recursion = match raw.allow_recursion {
            None => defaults.recursion,
            Some(entries) => recursion_list(file, "allow_recursion", &entries)?,
        };
        let encrypted_recursion = match raw.encrypted_allow_recursion {
            None => defaults.encrypted_recursion,
            Some(entries) => recursion_list(file, "encrypted_allow_recursion", &entries)?,
        };
        let rate_bypass = match raw.rate_bypass {
            None => defaults.rate_bypass,
            Some(entries) => client_ranges(file, "rate_bypass", &entries)?,
        };
        let ecs_trust = match raw.ecs_trust {
            None => defaults.ecs_trust,
            Some(entries) => client_ranges(file, "ecs_trust", &entries)?,
        };
        let proxy_protocol_from = match raw.proxy_protocol_from {
            None => defaults.proxy_protocol_from,
            Some(entries) => proxy_sources(file, &entries, held)?,
        };

        // An empty string turns the endpoint off. That is a value rather than a
        // missing setting: leaving the line out means "the default", and writing
        // an empty string means "I decided: none".
        let metrics_listen = match raw.metrics_listen.as_deref() {
            None => defaults.metrics_listen,
            Some("") => None,
            Some(text) => {
                let address = check::address(file, "metrics_listen", text, METRICS_PORT)?;
                check::not_port_zero(file, "metrics_listen", address)?;
                Some(address)
            }
        };

        // Metrics and DNS on one address is two servers wanting one socket. It
        // fails at startup, and whichever loses the race is the one blamed.
        if let Some(metrics) = metrics_listen
            && listen_at
                .iter()
                .chain(&tls_at)
                .chain(&https_at)
                .chain(&http_at)
                .any(|dns| overlaps(*dns, metrics))
        {
            return Err(ConfigError::invalid(
                file,
                "metrics_listen",
                format!("{metrics} is also a DNS listener, and one address serves one of them"),
            ));
        }

        // The metrics endpoint is TCP too, and it can be a wildcard, which holds the port on every
        // address.
        if let Some(metrics) = metrics_listen
            && let Some((setting, door)) = [
                ("console_listen", &console_listen),
                ("api_listen", &api_listen),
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
                format!(
                    "{metrics} is also in {setting} as {door}, and one address serves one of them"
                ),
            ));
        }

        // The HTTP-01 listener is TCP too, and one port serves one of them. The doors meet it in
        // the check of `acme_http_listen`.
        if let Some(endpoint) = metrics_listen
            && let Some(taken) = acme_settings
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

        let udp_workers = match raw.udp_workers {
            None => defaults.udp_workers,
            Some(n) => {
                let n = check::in_range(file, "udp_workers", n, Self::WORKERS, "")?;
                NonZeroUsize::new(n as usize).map_or(Workers::PerCore, Workers::Fixed)
            }
        };

        let exclude_ports = match raw.exclude_ports {
            None => Vec::new(),
            Some(entries) => excluded_ports(file, &entries)?,
        };
        let outbound_addresses = match raw.outbound_addresses {
            None => defaults.outbound_addresses,
            Some(entries) => source_addresses(file, &entries)?,
        };
        let routes = proxy::routes(
            file,
            proxy::Written {
                proxy: raw.outbound_proxy,
                kinds: raw.outbound_proxy_for,
                bypass: raw.outbound_proxy_bypass,
                user: raw.outbound_proxy_user,
            },
        )?;
        let cache_snapshot_minutes = match raw.cache_snapshot_minutes {
            None => defaults.cache_snapshot_minutes,
            Some(minutes) => check::in_range(
                file,
                "cache_snapshot_minutes",
                minutes,
                Self::SNAPSHOT_MINUTES,
                " minutes",
            )?,
        };

        let clock_grace_names = match raw.clock_grace_names {
            None => defaults.clock_grace_names,
            Some(entries) => grace_names(file, &entries)?,
        };
        let clock_grace_minutes = match raw.clock_grace_minutes {
            None => defaults.clock_grace_minutes,
            Some(minutes) => check::in_range(
                file,
                "clock_grace_minutes",
                minutes,
                Self::GRACE_MINUTES,
                " minutes",
            )?,
        };
        let clock_synchronized_file = match raw.clock_synchronized_file {
            None => defaults.clock_synchronized_file,
            Some(text) => witness_file(file, &text)?,
        };
        let log_level = match raw.log_level.as_deref() {
            None => defaults.log_level,
            Some(word) => crate::LogLevel::from_word(word).ok_or_else(|| {
                ConfigError::invalid(
                    file,
                    "log_level",
                    format!(
                        "{word:?} is not a level. Write \"error\", \"warn\", \"info\", \"debug\" or \"trace\". \
                         A level for each part of the server is a value of TADORU_LOG alone"
                    ),
                )
            })?,
        };
        let log_format = match raw.log_format.as_deref() {
            None => defaults.log_format,
            Some(word) => crate::LogFormat::from_word(word).ok_or_else(|| {
                ConfigError::invalid(
                    file,
                    "log_format",
                    format!("{word:?} is not a format. Write \"text\" or \"json\""),
                )
            })?,
        };

        let log_file_days = match raw.log_file_days {
            None => defaults.log_file_days,
            Some(days) => {
                check::in_range(file, "log_file_days", days, Self::LOG_FILE_DAYS, " days")?
            }
        };
        let log_file_mib = match raw.log_file_mib {
            None => defaults.log_file_mib,
            Some(mib) => check::in_range(file, "log_file_mib", mib, Self::LOG_FILE_MIB, " MiB")?,
        };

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
            encrypted_recursion,
            rate_bypass,
            ecs_trust,
            proxy_protocol_from,
            metrics_listen,
            console_listen,
            console_http3: raw.console_http3.unwrap_or(defaults.console_http3),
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
/// default, and `telemetry_memory_mib`, 64 by default. [`Node::validate`] passes its refusal on,
/// and the write path reads a refusal as a place that is not known
/// (`ConfigManager::place_asked_by`).
pub(crate) fn requested_place(
    raw: &raw::Node,
    file: &Path,
) -> Result<(query_log::Storage, query_log::Room), ConfigError> {
    use query_log::{Room, Storage};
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
            telemetry_storage: query_log::Storage::Disk,
            telemetry_memory_mib: query_log::Room::DEFAULT,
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
    if held == crate::Held::History || whole_family_unchecked() {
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
    if held == crate::Held::History || whole_family_unchecked() {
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

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
thread_local! {
    /// Set while [`without_whole_family_refusal`] runs on this thread.
    static WHOLE_FAMILY_UNCHECKED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether this thread runs inside [`without_whole_family_refusal`].
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
fn whole_family_unchecked() -> bool {
    WHOLE_FAMILY_UNCHECKED.with(std::cell::Cell::get)
}

/// Always no in a build without the hook of [`without_whole_family_refusal`].
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
fn whole_family_unchecked() -> bool {
    false
}

/// Run `run` with no refusal of a list of proxies that trusts a whole family on this thread, and
/// refuse again when `run` returns or panics. For a test of another crate that needs what a build
/// from before the refusal of such a list wrote, such as a generation with `http_trust =
/// ["0.0.0.0/0"]` in the history of an archive. Every other check of `node.toml` still runs, and
/// another thread still refuses. The feature `test-support` turns it on in a build with debug
/// assertions.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn without_whole_family_refusal<T>(run: impl FnOnce() -> T) -> T {
    /// Gives the state before it back on its drop, a panic included.
    struct Held(bool);
    impl Drop for Held {
        fn drop(&mut self) {
            WHOLE_FAMILY_UNCHECKED.with(|held| held.set(self.0));
        }
    }
    let _held = Held(WHOLE_FAMILY_UNCHECKED.with(|held| held.replace(true)));
    run()
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn without_whole_family_refusal() {}

/// The IPv4 ranges that are not public, which [`holds_every_public_address`] leaves out of
/// `0.0.0.0/0`, as the first and the last number of each, in order: this network
/// `0.0.0.0/8`, the private `10.0.0.0/8`, the shared `100.64.0.0/10`, the loopback `127.0.0.0/8`,
/// the link-local `169.254.0.0/16`, the private `172.16.0.0/12` and `192.168.0.0/16`, and the
/// multicast and reserved `224.0.0.0/3`.
const NOT_PUBLIC_V4: [(u32, u32); 8] = [
    (0x0000_0000, 0x00ff_ffff),
    (0x0a00_0000, 0x0aff_ffff),
    (0x6440_0000, 0x647f_ffff),
    (0x7f00_0000, 0x7fff_ffff),
    (0xa9fe_0000, 0xa9fe_ffff),
    (0xac10_0000, 0xac1f_ffff),
    (0xc0a8_0000, 0xc0a8_ffff),
    (0xe000_0000, 0xffff_ffff),
];

/// The spans of numbers that a list of proxies must not hold together, for IPv4 where `v4` holds:
/// the public IPv4 addresses, which are `0.0.0.0/0` less [`NOT_PUBLIC_V4`], or the IPv6 addresses
/// that the registries allocate, `2000::/4`.
fn public_spans(v4: bool) -> Vec<(u128, u128)> {
    if !v4 {
        return vec![(0x2000_u128 << 112, (0x3000_u128 << 112) - 1)];
    }
    let mut spans = Vec::new();
    let mut next = 0u128;
    for (first, last) in NOT_PUBLIC_V4 {
        let (first, last) = (u128::from(first), u128::from(last));
        if first > next {
            spans.push((next, first - 1));
        }
        next = next.max(last + 1);
    }
    spans
}

/// Whether the entries of `ranges` of one family, IPv4 where `v4` holds, together hold every
/// public address of it: each span of [`public_spans`] whole. A list that holds the
/// whole family, or all of `2000::/3`, holds these too. Each entry is a span of numbers, and for
/// each target span the sorted entries must leave no gap from its first number to its last.
///
/// A list of the private ranges, such as `10.0.0.0/8` and `fd00::/8`, never holds them, nor does
/// `64:ff9b::/96`, which is outside `2000::/4`.
fn holds_every_public_address(ranges: &[dns_proto::IpNet], v4: bool) -> bool {
    let mut spans: Vec<(u128, u128)> = ranges
        .iter()
        .filter_map(|range| {
            let (first, width) = match range.address() {
                IpAddr::V4(four) if v4 => (u128::from(u32::from(four)), 32),
                IpAddr::V6(six) if !v4 => (u128::from(six), 128),
                _ => return None,
            };
            let host_bits = width - u32::from(range.prefix());
            let hosts = u128::MAX.checked_shr(128 - host_bits).unwrap_or(0);
            Some((first, first | hosts))
        })
        .collect();
    spans.sort_unstable();
    public_spans(v4)
        .into_iter()
        .all(|(low, last)| holds_span(&spans, low, last))
}

/// Whether the sorted `spans` together hold every number from `low` to `last`.
fn holds_span(spans: &[(u128, u128)], low: u128, last: u128) -> bool {
    // The first number of the target that no span seen so far holds.
    let mut uncovered = low;
    for &(first, end) in spans {
        if end < uncovered {
            continue;
        }
        if first > uncovered {
            return false;
        }
        if end >= last {
            return true;
        }
        uncovered = end + 1;
    }
    false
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
    for entry in entries {
        let range = dns_proto::IpNet::parse(entry).ok_or_else(|| {
            ConfigError::invalid(
                file,
                setting,
                format!("{entry} is not an address or a subnet"),
            )
        })?;
        check::not_a_mapped_range(file, setting, entry, range)?;
        // The same rule `listen` follows. A range named twice is read twice and means once, so
        // it is a typo in one of the two rather than a list an operator meant to write.
        if ranges.contains(&range) {
            return Err(ConfigError::invalid(
                file,
                setting,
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
    for entry in entries {
        let parsed = tadoru_core::AccessEntry::parse(entry).ok_or_else(|| {
            ConfigError::invalid(
                file,
                setting,
                format!("{entry} is not an address or a subnet"),
            )
        })?;
        check::not_a_mapped_range(file, setting, entry, parsed.net)?;
        read.push(parsed);
    }
    tadoru_core::AccessList::new(read)
        .map_err(|problem| ConfigError::invalid(file, setting, problem.to_string()))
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
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Node, ConfigError> {
        let raw: raw::Node = toml::from_str(text).expect("the test wrote valid TOML");
        Node::validate(raw, Path::new("node.toml"))
    }

    /// The entry of `address`, with no device.
    fn at(address: &str) -> ListenEntry {
        ListenEntry::from(address.parse::<SocketAddr>().unwrap())
    }

    /// `name` takes 1 to 63 characters of ASCII letters, digits, `-`, `_` and `.`, and refuses
    /// anything else with the setting named. Left out, there is none.
    #[test]
    fn the_name_of_a_node_is_held_to_its_rule() {
        // Built rather than parsed, so a control character needs no TOML escape.
        let named = |name: &str| {
            let raw = raw::Node {
                name: Some(name.to_owned()),
                ..raw::Node::default()
            };
            Node::validate(raw, Path::new("node.toml"))
        };
        assert_eq!(parse("").unwrap().name(), None);
        assert_eq!(parse("name = \"dns1\"").unwrap().name(), Some("dns1"));
        let longest = "a".repeat(63);
        for good in ["d", "dns_1", "dns1.example.net", "dns-1.lab_2", &longest] {
            assert_eq!(named(good).unwrap().name(), Some(good), "{good}");
        }
        let too_long = "a".repeat(64);
        for bad in [
            "",
            &too_long,
            "dns 1",
            "dns\u{7}1",
            "dns\t1",
            "dn\u{e9}1",
            "dns1/x",
        ] {
            let error = named(bad).unwrap_err();
            assert_eq!(
                error.setting.as_deref(),
                Some("name"),
                "{bad:?}: {}",
                error.problem
            );
            assert!(!is_node_name(bad), "{bad:?}");
        }
    }

    /// A name of a node takes an ASCII letter, a digit, `-`, `_` and `.`, and no other byte of
    /// ASCII. The whole range, so a byte the pattern of the rule refuses cannot pass the check.
    #[test]
    fn a_name_of_a_node_takes_its_alphabet_and_no_other_byte() {
        for byte in 0..=127u8 {
            let sign = char::from(byte);
            let takes = sign.is_ascii_alphanumeric() || "-_.".contains(sign);
            assert_eq!(is_node_name(&format!("a{sign}")), takes, "{byte:#04x}");
        }
    }

    /// The refusal of a long name echoes the start of it, so the message stays short, and a
    /// control character in what it echoes is escaped.
    #[test]
    fn the_refusal_of_a_long_name_stays_short() {
        let raw = raw::Node {
            name: Some(format!("\u{7}{}", "a".repeat(10_000))),
            ..raw::Node::default()
        };
        let error = Node::validate(raw, Path::new("node.toml")).unwrap_err();
        assert!(error.problem.len() < 300, "{}", error.problem.len());
        assert!(error.problem.contains("\\u{7}aaa"), "{}", error.problem);
        assert!(error.problem.contains("\"..."), "{}", error.problem);
    }

    /// `tls_server_name` reads a host name in any case, and refuses everything else by name.
    #[test]
    fn the_server_name_is_a_host_name() {
        let tls = "tls_listen = [\"127.0.0.1:853\"]\n\
                   tls_certificate_file = \"/etc/tadoru/cert.pem\"\n\
                   tls_private_key_file = \"/etc/tadoru/key.pem\"\n";
        let node = parse(&format!("{tls}tls_server_name = \"DNS.Example.net\"\n")).unwrap();
        assert_eq!(
            node.tls_server_name(),
            Some(&dns_proto::Name::from_text("dns.example.net").unwrap())
        );
        assert!(node.advertise_encrypted());
        assert_eq!(parse("").unwrap().tls_server_name(), None);
        assert!(
            !parse("advertise_encrypted = false")
                .unwrap()
                .advertise_encrypted()
        );
        for (text, says) in [
            ("dns.example.net.", "final dot"),
            ("192.168.1.2", "IP address"),
            ("2001:db8::1", "IP address"),
            ("*.example.net", "wildcard"),
            ("dns", "not a host name"),
            ("dns_1.example.net", "not a host name"),
            ("-dns.example.net", "not a host name"),
            ("", "not a host name"),
        ] {
            let refused =
                parse(&format!("{tls}tls_server_name = {text:?}\n")).expect_err("not a host name");
            assert_eq!(
                refused.setting.as_deref(),
                Some("tls_server_name"),
                "{text}"
            );
            assert!(refused.to_string().contains(says), "{text}: {refused}");
        }
    }

    /// The log is at `info` and written as text where the file says nothing, and a file that names
    /// a level and a format reads back the same, through the projection the API answers with.
    #[test]
    fn the_log_settings_read_and_round_trip() {
        let node = parse("").unwrap();
        assert_eq!(node.log_level(), crate::LogLevel::Info);
        assert_eq!(node.log_format(), crate::LogFormat::Text);
        let node = parse("log_level = \"debug\"\nlog_format = \"json\"\n").unwrap();
        assert_eq!(node.log_level(), crate::LogLevel::Debug);
        assert_eq!(node.log_format(), crate::LogFormat::Json);
        let text = toml::to_string(&raw::Node::from(&node)).unwrap();
        assert!(text.contains("log_level = \"debug\""), "{text}");
        assert!(text.contains("log_format = \"json\""), "{text}");
        assert_eq!(parse(&text).unwrap(), node);
    }

    /// The log file is off by default with a room of 256 MiB. Each bound of the two settings is
    /// taken and the value past it refused with the setting named, and the room is the MiB in
    /// bytes, in `u64`. Break: a room multiplied in `u32`.
    #[test]
    fn the_log_file_settings_read_and_keep_their_bounds() {
        let node = parse("").unwrap();
        assert_eq!(node.log_file_days(), None);
        assert_eq!(node.log_file_bytes(), 268_435_456);
        for days in [0_u32, 1, 365] {
            let node = parse(&format!("log_file_days = {days}\n")).unwrap();
            assert_eq!(
                node.log_file_days().map_or(0, std::num::NonZeroU32::get),
                days
            );
        }
        for (mib, bytes) in [
            (16_u32, 16_777_216_u64),
            (256, 268_435_456),
            (4_096, 4_294_967_296),
            (65_536, 68_719_476_736),
        ] {
            let node = parse(&format!("log_file_mib = {mib}\n")).unwrap();
            assert_eq!(node.log_file_bytes(), bytes, "{mib}");
        }
        for (text, setting) in [
            ("log_file_days = 366\n", "log_file_days"),
            ("log_file_mib = 15\n", "log_file_mib"),
            ("log_file_mib = 65537\n", "log_file_mib"),
            ("log_file_mib = 0\n", "log_file_mib"),
        ] {
            let refused = parse(text).expect_err("past the bound");
            assert_eq!(refused.setting.as_deref(), Some(setting), "{text}");
        }
        let node = parse("log_file_days = 7\nlog_file_mib = 1024\n").unwrap();
        let text = toml::to_string(&raw::Node::from(&node)).unwrap();
        assert!(text.contains("log_file_days = 7"), "{text}");
        assert!(text.contains("log_file_mib = 1024"), "{text}");
        assert_eq!(parse(&text).unwrap(), node);
    }

    /// The update check and its choice of pre-releases are off by default, read both ways, and
    /// survive the round trip through the raw form. Break: a default of `true`.
    #[test]
    fn the_update_check_reads_and_is_off_by_default() {
        let off = parse("").unwrap();
        assert!(!off.update_check());
        assert!(!off.update_prereleases());
        let node = parse("update_check = true\nupdate_prereleases = true\n").unwrap();
        assert!(node.update_check());
        assert!(node.update_prereleases());
        // The choice of pre-releases is kept while the check is off, so a later turn on keeps it.
        let kept = parse("update_check = false\nupdate_prereleases = true\n").unwrap();
        assert!(!kept.update_check());
        assert!(kept.update_prereleases());
        let text = toml::to_string(&raw::Node::from(&kept)).unwrap();
        assert!(text.contains("update_prereleases = true"), "{text}");
        assert!(text.contains("update_check = false"), "{text}");
        assert_eq!(parse(&text).unwrap(), kept);
        assert!(toml::from_str::<raw::Node>("update_check = \"yes\"\n").is_err());
        assert!(toml::from_str::<raw::Node>("update_prereleases = 1\n").is_err());
    }

    /// The time of a line is in UTC by default, the setting reads both ways, and it survives the
    /// round trip through the raw form. Break: a default of `true`.
    #[test]
    fn log_local_time_reads_and_is_off_by_default() {
        assert!(!parse("").unwrap().log_local_time());
        assert!(!parse("log_local_time = false\n").unwrap().log_local_time());
        let node = parse("log_local_time = true\n").unwrap();
        assert!(node.log_local_time());
        let text = toml::to_string(&raw::Node::from(&node)).unwrap();
        assert!(text.contains("log_local_time = true"), "{text}");
        assert_eq!(parse(&text).unwrap(), node);
        assert!(toml::from_str::<raw::Node>("log_local_time = \"yes\"\n").is_err());
    }

    /// The four lines of a failed resolution are kept by default, the setting reads both ways, and
    /// it survives the round trip through the raw form. Break: a default of `false`.
    #[test]
    fn log_resolution_errors_reads_and_is_on_by_default() {
        assert!(parse("").unwrap().log_resolution_errors());
        assert!(
            parse("log_resolution_errors = true\n")
                .unwrap()
                .log_resolution_errors()
        );
        let node = parse("log_resolution_errors = false\n").unwrap();
        assert!(!node.log_resolution_errors());
        let text = toml::to_string(&raw::Node::from(&node)).unwrap();
        assert!(text.contains("log_resolution_errors = false"), "{text}");
        assert_eq!(parse(&text).unwrap(), node);
        assert!(toml::from_str::<raw::Node>("log_resolution_errors = 1\n").is_err());
    }

    /// A level that is not one, a list of targets, and a format that is not one are each refused
    /// with the setting named. The list stays with `TADORU_LOG`.
    #[test]
    fn a_log_setting_that_does_not_read_is_refused() {
        for (text, setting) in [
            ("log_level = \"loud\"\n", "log_level"),
            ("log_level = \"INFO\"\n", "log_level"),
            ("log_level = \"info,resolver=debug\"\n", "log_level"),
            ("log_level = \"\"\n", "log_level"),
            ("log_format = \"yaml\"\n", "log_format"),
            ("log_format = \"JSON\"\n", "log_format"),
        ] {
            let refused = parse(text).expect_err(text);
            assert_eq!(refused.setting.as_deref(), Some(setting), "{text}");
        }
        let refused = parse("log_level = \"loud\"\n").unwrap_err().to_string();
        assert!(
            refused.contains("\"error\", \"warn\", \"info\", \"debug\" or \"trace\""),
            "{refused}"
        );
    }

    /// `resolver.arpa` and every name under it, in any case, is the name a client asks about,
    /// and RFC 9462 section 4 forbids it as the target of an endpoint.
    #[test]
    fn the_server_name_is_not_under_resolver_arpa() {
        let tls = "tls_listen = [\"127.0.0.1:853\"]\n\
                   tls_certificate_file = \"/etc/tadoru/cert.pem\"\n\
                   tls_private_key_file = \"/etc/tadoru/key.pem\"\n";
        for text in ["resolver.arpa", "Resolver.ARPA", "x.resolver.arpa"] {
            let refused = parse(&format!("{tls}tls_server_name = {text:?}\n"))
                .expect_err("resolver.arpa is not a host");
            assert_eq!(
                refused.setting.as_deref(),
                Some("tls_server_name"),
                "{text}"
            );
            assert!(
                refused.to_string().contains("resolver.arpa"),
                "{text}: {refused}"
            );
        }
    }

    /// A host name needs an encrypted listener, and each of the four encrypted DNS lists is one
    /// alone. `http_listen` alone is not: it is plain HTTP. The doors of the console and of the
    /// API count too, in the test below.
    #[test]
    fn the_server_name_needs_an_encrypted_listener() {
        let refused =
            parse("tls_server_name = \"dns.example.net\"\n").expect_err("no encrypted listener");
        assert_eq!(refused.setting.as_deref(), Some("tls_server_name"));
        assert!(
            refused.to_string().contains("no encrypted listener"),
            "{refused}"
        );
        let files = "tls_certificate_file = \"/etc/tadoru/cert.pem\"\n\
                     tls_private_key_file = \"/etc/tadoru/key.pem\"\n\
                     tls_server_name = \"dns.example.net\"\n";
        for listener in [
            "tls_listen = [\"127.0.0.1:853\"]",
            "https_listen = [\"127.0.0.1:443\"]",
            "quic_listen = [\"127.0.0.1:853\"]",
            "http3_listen = [\"127.0.0.1:443\"]",
        ] {
            assert!(parse(&format!("{listener}\n{files}")).is_ok(), "{listener}");
        }
        assert!(parse(&format!("http_listen = [\"127.0.0.1:8080\"]\n{files}")).is_err());
    }

    /// A name loads beside the door of the console or of the API alone, with no encrypted DNS
    /// listener, because it is the name of the certificate that the server makes for those doors.
    /// The refusal of a name with none of the six names the two doors. Break: `console_listen` and
    /// `api_listen` left out of the check, or the refusal that does not name them.
    #[test]
    fn a_console_only_node_with_a_name_loads() {
        let files = "tls_certificate_file = \"/etc/tadoru/cert.pem\"\n\
                     tls_private_key_file = \"/etc/tadoru/key.pem\"\n\
                     tls_server_name = \"dns.example.net\"\n";
        for doors in [
            "console_listen = [\"127.0.0.1:8443\"]",
            "api_listen = [\"127.0.0.1:9443\"]",
            "console_listen = [\"127.0.0.1:8443\"]\napi_listen = [\"127.0.0.1:9443\"]",
        ] {
            let node = parse(&format!("listen = [\"127.0.0.1:53\"]\n{doors}\n{files}"))
                .unwrap_or_else(|refused| panic!("{doors}: {refused}"));
            assert_eq!(
                node.tls_server_name(),
                Some(&dns_proto::Name::from_text("dns.example.net").unwrap()),
                "{doors}"
            );
        }
        let refused = parse(&format!("listen = [\"127.0.0.1:53\"]\n{files}"))
            .expect_err("a plain listener is no encrypted listener");
        assert_eq!(refused.setting.as_deref(), Some("tls_server_name"));
        assert!(
            refused.to_string().contains("console_listen or api_listen"),
            "{refused}"
        );
    }

    /// Each listener that reads `encrypted_allow_recursion` counts as an encrypted listener, the
    /// plain HTTP of a reverse proxy and `doh.sock` included, and the plain listeners alone do not.
    #[test]
    fn each_listener_of_the_encrypted_list_counts() {
        assert!(!parse("").unwrap().encrypted_listener());
        assert!(
            !parse("listen = [\"127.0.0.1:53\"]")
                .unwrap()
                .encrypted_listener()
        );
        let files = "tls_certificate_file = \"/etc/tadoru/cert.pem\"\n\
                     tls_private_key_file = \"/etc/tadoru/key.pem\"\n";
        for listener in [
            "tls_listen = [\"127.0.0.1:853\"]",
            "https_listen = [\"127.0.0.1:443\"]",
            "http_listen = [\"127.0.0.1:8080\"]",
            "quic_listen = [\"127.0.0.1:853\"]",
            "http3_listen = [\"127.0.0.1:443\"]",
            "http_socket = true",
        ] {
            let node = parse(&format!("{listener}\n{files}")).unwrap();
            assert!(node.encrypted_listener(), "{listener}");
        }
    }

    /// A missing value and a written-out default take one path, so an empty
    /// file is exactly the defaults.
    #[test]
    fn an_empty_file_is_the_defaults() {
        assert_eq!(parse("").unwrap(), Node::default());
    }

    #[test]
    fn every_value_set_reaches_the_domain_type() {
        let node = parse(
            r#"
            listen = ["10.0.0.1:53", "[2001:db8::1]:53"]
            metrics_listen = "127.0.0.1:9999"
            udp_workers = 4
            "#,
        )
        .unwrap();

        assert_eq!(node.listen.len(), 2);
        assert_eq!(node.listen[0].address().port(), 53);
        assert!(node.listen[1].address().is_ipv6());
        assert_eq!(node.metrics_listen.unwrap().port(), 9999);
        assert_eq!(
            node.udp_workers,
            Workers::Fixed(NonZeroUsize::new(4).unwrap())
        );
    }

    /// Zero is the file's way of saying "one per core". The program gets an
    /// enum, so nothing downstream has to remember that.
    #[test]
    fn zero_workers_means_one_per_core() {
        assert_eq!(
            parse("udp_workers = 0").unwrap().udp_workers,
            Workers::PerCore
        );
        assert!(parse("udp_workers = 0").unwrap().udp_workers.count() >= 1);
    }

    #[test]
    fn the_worker_range_is_tested_at_both_ends() {
        assert!(parse("udp_workers = 256").is_ok());
        assert!(parse("udp_workers = 257").is_err());
    }

    const CERTIFICATE: &str = r#"
        tls_certificate_file = "/etc/tadoru/tls/chain.pem"
        tls_private_key_file = "/etc/tadoru/tls/key.pem"
    "#;

    /// The four sources of the certificate, as the lines that name each, with the one listener
    /// that they all serve.
    const SOURCES: [(&str, &str); 4] = [
        (
            "pem",
            "tls_certificate_file = \"/etc/tadoru/tls/chain.pem\"\n\
             tls_private_key_file = \"/etc/tadoru/tls/key.pem\"\n",
        ),
        (
            "pkcs12",
            "tls_pkcs12_file = \"/etc/tadoru/tls/server.p12\"\n",
        ),
        (
            "acme",
            "acme_terms_agreed = true\nacme_http_listen = [\"127.0.0.1:80\"]\n\
             acme_names = [\"dns.example.com\"]\n",
        ),
        ("self-signed", "tls_self_signed = true\n"),
    ];

    /// Each source alone reads, and its accessor and `certificate_source` say that source and no
    /// other. Each pair of sources is refused, with the setting and the words that the pair has
    /// always had, in either order of the lines.
    #[test]
    fn one_source_reads_and_each_pair_of_sources_is_refused_with_its_words() {
        let listener = "tls_listen = [\"127.0.0.1:853\"]\n";
        for (name, lines) in SOURCES {
            let node = parse(&format!("{listener}{lines}")).unwrap_or_else(|error| {
                panic!("{name}: {error}");
            });
            let seen = (
                node.tls_files().is_some(),
                node.tls_pkcs12_file().is_some(),
                node.acme().is_some(),
                node.tls_self_signed(),
            );
            let expected = match name {
                "pem" => (true, false, false, false),
                "pkcs12" => (false, true, false, false),
                "acme" => (false, false, true, false),
                _ => (false, false, false, true),
            };
            assert_eq!(seen, expected, "{name}");
            let source = node.certificate_source().expect(name);
            let kind = match source {
                crate::certificate::CertificateSource::Files(_) => "pem",
                crate::certificate::CertificateSource::Pkcs12(_) => "pkcs12",
                crate::certificate::CertificateSource::Acme(_) => "acme",
                crate::certificate::CertificateSource::SelfSigned => "self-signed",
            };
            assert_eq!(kind, name);
        }

        let beside = "One certificate serves every name, so name one source of the certificate";
        let words = |pair: (&str, &str)| -> (&'static str, &'static str) {
            match pair {
                ("pem", "pkcs12") => (
                    "tls_pkcs12_file",
                    "names a PKCS #12 file, and tls_certificate_file or tls_private_key_file \
                     names a PEM file. One certificate serves every name, so name the PEM files \
                     or tls_pkcs12_file, not both",
                ),
                ("pem", "acme") => (
                    "acme_names",
                    "names a certificate to order, and tls_certificate_file names one to read. \
                     One certificate serves every name, so name the files or acme_names, not both",
                ),
                ("pem", "self-signed") => (
                    "tls_self_signed",
                    "asks the server to make its certificate, and tls_certificate_file or \
                     tls_private_key_file names a PEM file. One certificate serves every name, \
                     so name one source of the certificate",
                ),
                ("pkcs12", "acme") => (
                    "tls_pkcs12_file",
                    "names a PKCS #12 file, and acme_names names a certificate to order. One \
                     certificate serves every name, so name tls_pkcs12_file or acme_names, not \
                     both",
                ),
                ("pkcs12", "self-signed") => (
                    "tls_self_signed",
                    "asks the server to make its certificate, and tls_pkcs12_file names a PKCS \
                     #12 file. One certificate serves every name, so name one source of the \
                     certificate",
                ),
                ("acme", "self-signed") => (
                    "tls_self_signed",
                    "asks the server to make its certificate, and acme_names names a \
                     certificate to order. One certificate serves every name, so name one \
                     source of the certificate",
                ),
                other => panic!("no such pair {other:?}"),
            }
        };
        let mut pairs = 0;
        for (first, (one, one_lines)) in SOURCES.iter().enumerate() {
            for (two, two_lines) in &SOURCES[first + 1..] {
                pairs += 1;
                let (setting, message) = words((one, two));
                assert!(message.len() > beside.len() - 20, "{one} {two}");
                for text in [
                    format!("{listener}{one_lines}{two_lines}"),
                    format!("{listener}{two_lines}{one_lines}"),
                ] {
                    let refused = parse(&text).unwrap_err();
                    assert_eq!(refused.setting.as_deref(), Some(setting), "{one} {two}");
                    assert!(
                        refused.to_string().contains(message),
                        "{one} {two}: {refused}"
                    );
                }
            }
        }
        assert_eq!(pairs, 6);
    }

    /// A node never holds two sources, even if the reader let a pair through: the one value that
    /// takes the parts refuses a second part.
    #[test]
    fn the_value_of_a_source_refuses_a_second_part() {
        use crate::certificate::OwnedSource;
        let files = || TlsFiles {
            certificate: "/etc/tadoru/tls/chain.pem".into(),
            private_key: "/etc/tadoru/tls/key.pem".into(),
        };
        let file = Path::new("node.toml");
        let pkcs12 = || Some(std::path::PathBuf::from("/etc/tadoru/tls/server.p12"));
        assert_eq!(
            OwnedSource::of(file, None, None, None, false).unwrap(),
            None
        );
        assert_eq!(
            OwnedSource::of(file, None, None, None, true).unwrap(),
            Some(OwnedSource::SelfSigned)
        );
        assert!(
            OwnedSource::of(file, Some(files()), None, None, false)
                .unwrap()
                .is_some()
        );
        assert!(OwnedSource::of(file, Some(files()), pkcs12(), None, false).is_err());
        assert!(OwnedSource::of(file, Some(files()), None, None, true).is_err());
        assert!(OwnedSource::of(file, None, pkcs12(), None, true).is_err());
    }

    /// A TLS address with its two files reaches the domain type, and a missing port is 853.
    #[test]
    fn a_tls_listener_with_its_files_is_read() {
        let node = parse(&format!(
            r#"tls_listen = ["192.168.1.2", "[2001:db8::2]:8853"]{CERTIFICATE}"#
        ))
        .unwrap();
        assert_eq!(
            node.tls_listen(),
            [at("192.168.1.2:853"), at("[2001:db8::2]:8853")]
        );
        let files = node.tls_files().unwrap();
        assert_eq!(files.certificate(), Path::new("/etc/tadoru/tls/chain.pem"));
        assert_eq!(files.private_key(), Path::new("/etc/tadoru/tls/key.pem"));
        assert!(parse("").unwrap().tls_listen().is_empty());
        assert!(parse("").unwrap().tls_files().is_none());
    }

    /// A PKCS #12 file is a source of its own: it serves a TLS listener alone, reads back as it
    /// was written, and is an absolute path.
    /// Break: leave the file out of `certified`, or out of `raw::Node::from`.
    #[test]
    fn a_pkcs12_file_is_a_source_of_the_certificate() {
        let text = r#"
            tls_listen = ["192.168.1.2"]
            tls_pkcs12_file = "/etc/tadoru/tls/server.p12"
        "#;
        let node = parse(text).unwrap();
        assert_eq!(
            node.tls_pkcs12_file(),
            Some(Path::new("/etc/tadoru/tls/server.p12"))
        );
        assert_eq!(
            node.certificate_source(),
            Some(crate::CertificateSource::Pkcs12(Path::new(
                "/etc/tadoru/tls/server.p12"
            )))
        );
        assert!(node.tls_files().is_none());
        let written = toml::to_string(&raw::Node::from(&node)).unwrap();
        assert!(
            written.contains(r#"tls_pkcs12_file = "/etc/tadoru/tls/server.p12""#),
            "{written}"
        );
        assert_eq!(parse(&written).unwrap(), node);
        assert!(parse("").unwrap().tls_pkcs12_file().is_none());

        let relative = parse(r#"tls_pkcs12_file = "server.p12""#).unwrap_err();
        assert_eq!(relative.setting.as_deref(), Some("tls_pkcs12_file"));
    }

    /// `tls_self_signed = true` is a source of its own: it serves a listener and a door alone,
    /// with a name on a node that has only doors, reads back as written, and is off by
    /// default. Beside each other source it is refused on its own setting, and an address with no
    /// source names it among the ways out. Break: leave it out of `certified`,
    /// of `raw::Node::from`, or of one of the three checks.
    #[test]
    fn a_self_signed_certificate_is_a_source_of_its_own() {
        let text = "tls_listen = [\"192.168.1.2\"]\napi_listen = [\"192.168.1.2:8443\"]\n\
                    tls_self_signed = true\n";
        let node = parse(text).unwrap();
        assert!(node.tls_self_signed());
        assert_eq!(
            node.certificate_source(),
            Some(crate::CertificateSource::SelfSigned)
        );
        let written = toml::to_string(&raw::Node::from(&node)).unwrap();
        assert!(written.contains("tls_self_signed = true"), "{written}");
        assert_eq!(parse(&written).unwrap(), node);
        let doors = parse(
            "console_listen = [\"192.168.1.2:8443\"]\ntls_server_name = \"dns.example.net\"\n\
             tls_self_signed = true\n",
        )
        .unwrap();
        assert_eq!(
            doors.certificate_source(),
            Some(crate::CertificateSource::SelfSigned)
        );
        let off = parse("").unwrap();
        assert!(!off.tls_self_signed());
        assert_eq!(off.certificate_source(), None);
        for other in [
            "tls_certificate_file = \"/etc/tadoru/tls/chain.pem\"\n\
             tls_private_key_file = \"/etc/tadoru/tls/key.pem\"\n",
            "tls_certificate_file = \"/etc/tadoru/tls/chain.pem\"\n",
            "tls_private_key_file = \"/etc/tadoru/tls/key.pem\"\n",
            "tls_pkcs12_file = \"/etc/tadoru/tls/server.p12\"\n",
            "acme_names = [\"dns.example.net\"]\nacme_terms_agreed = true\n",
        ] {
            let refused = parse(&format!("{text}{other}")).unwrap_err();
            assert_eq!(
                refused.setting.as_deref(),
                Some("tls_self_signed"),
                "{other}: {refused}"
            );
            assert!(
                refused
                    .to_string()
                    .contains("name one source of the certificate"),
                "{refused}"
            );
        }
        let missing = parse("tls_listen = [\"192.168.1.2\"]\n").unwrap_err();
        assert!(
            missing.to_string().contains("tls_self_signed = true"),
            "{missing}"
        );
    }

    /// One revision names one source, so a PKCS #12 file beside either PEM file, or beside
    /// `acme_names`, is refused, and each refusal names the setting to edit.
    /// Break: drop the check of the PEM files, or name no file to `certificate::active`.
    #[test]
    fn a_pkcs12_file_beside_another_source_is_refused() {
        let file = r#"tls_pkcs12_file = "/etc/tadoru/tls/server.p12""#;
        for pem in [
            r#"tls_certificate_file = "/etc/tadoru/tls/chain.pem""#,
            r#"tls_private_key_file = "/etc/tadoru/tls/key.pem""#,
            CERTIFICATE,
        ] {
            let refused =
                parse(&format!("tls_listen = [\"192.168.1.2\"]\n{file}\n{pem}")).unwrap_err();
            assert_eq!(refused.setting.as_deref(), Some("tls_pkcs12_file"), "{pem}");
            assert!(
                refused
                    .to_string()
                    .contains("name the PEM files or tls_pkcs12_file"),
                "{refused}"
            );
        }
        let refused = parse(&format!(
            "tls_listen = [\"192.168.1.2\"]\n{file}\nacme_names = [\"dns.example.net\"]\n\
             acme_terms_agreed = true\nacme_challenge = \"dns-01\""
        ))
        .unwrap_err();
        assert_eq!(refused.setting.as_deref(), Some("tls_pkcs12_file"));
        assert!(
            refused
                .to_string()
                .contains("name tls_pkcs12_file or acme_names"),
            "{refused}"
        );
        let missing = parse(r#"tls_listen = ["192.168.1.2"]"#).unwrap_err();
        assert!(missing.to_string().contains("tls_pkcs12_file"), "{missing}");
    }

    /// The six ACME entries reach the checked type, with the names in lower case and without a
    /// final dot, and the two directory names as their URLs.
    #[test]
    fn the_acme_entries_are_read() {
        let node = parse(
            r#"
            tls_listen = ["192.168.1.2"]
            acme_names = ["DNS.Example.net.", "doh.example.net"]
            acme_directory = "letsencrypt-staging"
            acme_terms_agreed = true
            acme_contact = ["mailto:admin@example.net"]
            acme_http_listen = ["192.168.1.2", "[2001:db8::2]:8080"]
        "#,
        )
        .unwrap();
        let acme = node.acme().unwrap();
        assert_eq!(acme.names(), ["dns.example.net", "doh.example.net"]);
        assert_eq!(acme.directory(), crate::certificate::LETSENCRYPT_STAGING);
        assert_eq!(acme.contact(), ["mailto:admin@example.net"]);
        assert_eq!(
            acme.challenge(),
            &crate::AcmeChallenge::Http01 {
                listen: vec![
                    "192.168.1.2:80".parse().unwrap(),
                    "[2001:db8::2]:8080".parse().unwrap()
                ]
            }
        );
        assert!(matches!(
            node.certificate_source(),
            Some(crate::CertificateSource::Acme(_))
        ));
        assert!(node.tls_files().is_none());

        let alpn = parse(
            r#"
            https_listen = ["192.168.1.2"]
            acme_names = ["dns.example.net"]
            acme_directory = "https://ca.home.lan/acme/directory"
            acme_terms_agreed = true
            acme_challenge = "tls-alpn-01"
        "#,
        )
        .unwrap();
        let acme = alpn.acme().unwrap();
        assert_eq!(acme.directory(), "https://ca.home.lan/acme/directory");
        assert_eq!(acme.challenge(), &crate::AcmeChallenge::TlsAlpn01);
        assert_eq!(parse("").unwrap().acme(), None);
        assert!(parse("").unwrap().certificate_source().is_none());

        // The entries survive while ACME is off, so `config get` prints what the file says.
        let off =
            parse("acme_directory = \"letsencrypt-staging\"\nacme_challenge = \"tls-alpn-01\"")
                .unwrap();
        assert_eq!(off.acme(), None);
        let text = toml::to_string(&raw::Node::from(&off)).unwrap();
        assert_eq!(parse(&text).unwrap(), off, "{text}");
        assert!(text.contains("letsencrypt-staging"), "{text}");
    }

    /// `acme_dns01_skip` reads IP addresses into the dns-01 challenge, an IPv4 address written as an
    /// IPv6 one in its IPv4 form, and reads back. It is kept while ACME is off, and refused with
    /// another challenge, for an entry that is not one address, for one written twice, and past 16.
    #[test]
    fn acme_dns01_skip_is_read_and_checked() {
        let dns01 = "tls_listen = [\"192.168.1.2\"]\nacme_terms_agreed = true\n\
                     acme_challenge = \"dns-01\"\nacme_names = [\"example.net\"]\n";
        let node = parse(&format!(
            "{dns01}acme_dns01_skip = [\"203.0.113.7\", \"2001:db8::7\", \"::ffff:198.51.100.1\"]\n"
        ))
        .unwrap();
        let skip: Vec<std::net::IpAddr> = ["203.0.113.7", "2001:db8::7", "198.51.100.1"]
            .iter()
            .map(|text| text.parse().unwrap())
            .collect();
        assert_eq!(
            node.acme().unwrap().challenge(),
            &crate::AcmeChallenge::Dns01 { skip }
        );
        let text = toml::to_string(&raw::Node::from(&node)).unwrap();
        assert_eq!(parse(&text).unwrap(), node, "{text}");
        let off =
            parse("acme_challenge = \"dns-01\"\nacme_dns01_skip = [\"203.0.113.7\"]\n").unwrap();
        assert_eq!(off.acme(), None);
        let text = toml::to_string(&raw::Node::from(&off)).unwrap();
        assert!(text.contains("203.0.113.7"), "{text}");

        let many: Vec<String> = (1..=17).map(|at| format!("\"203.0.113.{at}\"")).collect();
        for (list, challenge, says) in [
            (
                "\"203.0.113.7\"",
                "http-01",
                "Set acme_challenge = \"dns-01\"",
            ),
            (
                "\"203.0.113.7\"",
                "tls-alpn-01",
                "Set acme_challenge = \"dns-01\"",
            ),
            ("\"203.0.113.7:53\"", "dns-01", "not an IP address"),
            ("\"router.home.arpa\"", "dns-01", "not an IP address"),
            ("\"0.0.0.0\"", "dns-01", "every address"),
            ("\"::\"", "dns-01", "every address"),
            (
                "\"203.0.113.7\", \"::ffff:203.0.113.7\"",
                "dns-01",
                "named twice",
            ),
            (many.join(", ").as_str(), "dns-01", "16 at most"),
        ] {
            let error = parse(&format!(
                "acme_challenge = {challenge:?}\nacme_dns01_skip = [{list}]\n"
            ))
            .expect_err(list);
            assert_eq!(error.setting.as_deref(), Some("acme_dns01_skip"), "{list}");
            assert!(error.to_string().contains(says), "{list}: {error}");
        }
        assert!(
            parse(&format!("acme_dns01_skip = [{}]\n", many[..16].join(", "))).is_err(),
            "the default challenge is http-01"
        );
        // 16 is the limit, and all 16 are kept, in the order written. The setting is read while
        // ACME is off, so the list is read back through the file.
        let sixteen = parse(&format!(
            "tls_listen = [\"192.168.1.2\"]\nacme_terms_agreed = true\nacme_names = [\"example.net\"]\n\
             acme_challenge = \"dns-01\"\nacme_dns01_skip = [{}]\n",
            many[..16].join(", ")
        ))
        .expect("16 is the limit");
        let expected: Vec<std::net::IpAddr> = (1..=16)
            .map(|at| std::net::IpAddr::from([203, 0, 113, at]))
            .collect();
        assert_eq!(
            sixteen.acme().unwrap().challenge(),
            &crate::AcmeChallenge::Dns01 { skip: expected }
        );
    }

    /// dns-01 takes a wildcard: one leading `*.` label before a host name, in lower case and without
    /// a final dot, beside its base name. No listener of its own is needed, and the word reads back.
    /// Every other place of a `*` is refused, and so is a wildcard over a name of one label.
    #[test]
    fn dns01_takes_a_wildcard_name() {
        let node = |names: &str| {
            parse(&format!(
                "tls_listen = [\"192.168.1.2\"]\nacme_terms_agreed = true\n\
                 acme_challenge = \"dns-01\"\nacme_names = [{names}]\n"
            ))
        };
        let read = node(r#""example.net", "*.Example.NET.""#).unwrap();
        let acme = read.acme().unwrap();
        assert_eq!(acme.names(), ["example.net", "*.example.net"]);
        assert_eq!(
            acme.challenge(),
            &crate::AcmeChallenge::Dns01 { skip: Vec::new() }
        );
        let text = toml::to_string(&raw::Node::from(&read)).unwrap();
        assert!(text.contains("acme_challenge = \"dns-01\""), "{text}");
        assert_eq!(parse(&text).unwrap(), read, "{text}");

        // The record of dns-01 stands at `_acme-challenge.` and the base name, and that owner holds
        // 253 characters at most, so the base holds 237. The wildcard adds `*.` to the name and
        // nothing to the owner. Review found the first version measuring the name alone.
        let name_of = |length: usize| {
            let first = length - 3 * 64;
            format!(
                "{}.{}",
                "b".repeat(first),
                vec!["a".repeat(63); 3].join(".")
            )
        };
        assert_eq!(name_of(237).len(), 237);
        for (text, passes) in [
            (name_of(237), true),
            (name_of(238), false),
            (format!("*.{}", name_of(237)), true),
            (format!("*.{}", name_of(238)), false),
        ] {
            match node(&format!("{text:?}")) {
                Ok(_) => assert!(passes, "{} characters passed", text.len()),
                Err(error) => {
                    assert!(!passes, "{} characters: {error}", text.len());
                    assert!(error.to_string().contains("too long for dns-01"), "{error}");
                    assert!(error.to_string().contains("_acme-challenge."), "{error}");
                }
            }
        }
        // http-01 has no such record, so the rule of a name alone holds there.
        let http = |names: &str| {
            parse(&format!(
                "tls_listen = [\"192.168.1.2\"]\nacme_terms_agreed = true\n\
                 acme_http_listen = [\"192.168.1.2\"]\nacme_names = [{names}]\n"
            ))
        };
        assert!(http(&format!("{:?}", name_of(253))).is_ok());
        for (names, says) in [
            (r#""*.*.example.net""#, "not a host name"),
            (r#""www.*.example.net""#, "not a host name"),
            (r#""*example.net""#, "not a host name"),
            (r#""*.net""#, "not a host name"),
            (r#""*.""#, "not a host name"),
            (r#""*.192.168.1.2""#, "IP address"),
            (r#""*.example.net", "*.EXAMPLE.net""#, "named twice"),
        ] {
            let error = node(names).expect_err(names);
            assert_eq!(error.setting.as_deref(), Some("acme_names"), "{names}");
            assert!(error.to_string().contains(says), "{names}: {error}");
        }
        // A name that breaks the rules of a name says so under every challenge, before the rule of
        // the wildcard. Review asked for that order.
        for (names, says) in [
            (r#""*.*.example.net""#, "not a host name"),
            (r#""*.192.168.1.2""#, "IP address"),
        ] {
            let error = http(names).expect_err(names);
            assert!(error.to_string().contains(says), "{names}: {error}");
        }
    }

    /// Each refusal of the ACME entries, by the words its message carries.
    #[test]
    fn what_the_acme_entries_refuse() {
        let refused = |text: &str, words: &str| {
            let error = parse(text).expect_err(text);
            assert!(error.to_string().contains(words), "{text}: {error}");
        };
        let base = "tls_listen = [\"192.168.1.2\"]\nacme_terms_agreed = true\nacme_http_listen = [\"192.168.1.2\"]\n";
        let names = |list: &str| format!("{base}acme_names = [{list}]\n");

        refused(
            &names(r#""dns.example.net", "DNS.Example.net.""#),
            "named twice",
        );
        refused(&names(r#""192.168.1.2""#), "IP address");
        refused(&names(r#""2001:db8::1""#), "IP address");
        refused(
            &names(r#""*.example.net""#),
            "wildcard, and an authority proves a wildcard through the dns-01 challenge alone",
        );
        refused(
            &format!("{base}acme_challenge = \"tls-alpn-01\"\nacme_names = [\"*.example.net\"]\n"),
            "Set acme_challenge = \"dns-01\"",
        );
        refused(&names(r#""dns_1.example.net""#), "not a host name");
        refused(&names(r#""localhost""#), "not a host name");
        refused(&names(r#""-a.example.net""#), "not a host name");
        let many: Vec<String> = (0..101)
            .map(|at| format!("\"n{at}.example.net\""))
            .collect();
        refused(&names(&many.join(", ")), "100 at most");

        refused(
            &format!("{}{CERTIFICATE}", names(r#""dns.example.net""#)),
            "not both",
        );
        refused(
            "tls_listen = [\"192.168.1.2\"]\nacme_names = [\"dns.example.net\"]\nacme_http_listen = [\"192.168.1.2\"]\n",
            "acme_terms_agreed",
        );
        refused(
            "acme_names = [\"dns.example.net\"]\nacme_terms_agreed = true\nacme_http_listen = [\"192.168.1.2\"]\n",
            "no encrypted listener",
        );
        refused(
            "tls_listen = [\"192.168.1.2\"]\nacme_names = [\"dns.example.net\"]\nacme_terms_agreed = true\n",
            "acme_http_listen",
        );
        // TLS-ALPN-01 needs TCP, and the QUIC listeners use UDP.
        refused(
            "quic_listen = [\"192.168.1.2\"]\nhttp3_listen = [\"192.168.1.2\"]\nacme_names = [\"dns.example.net\"]\nacme_terms_agreed = true\nacme_challenge = \"tls-alpn-01\"\n",
            "UDP",
        );
        refused(
            &format!("{base}acme_challenge = \"dns-02\"\n"),
            "\"http-01\", \"tls-alpn-01\" or \"dns-01\"",
        );
        refused(
            &format!("{base}acme_directory = \"http://ca.test/dir\"\n"),
            "https://",
        );
        refused(&format!("{base}acme_directory = \"zerossl\"\n"), "https://");
        refused(
            &format!("{base}acme_contact = [\"admin@example.net\"]\n"),
            "mailto:",
        );
        refused(
            &format!("{base}acme_contact = [\"mailto:a@example.net\", \"mailto:a@example.net\"]\n"),
            "named twice",
        );
        // The rules of tls_listen, and no address another TCP listener holds.
        refused("acme_http_listen = [\"0.0.0.0\"]\n", "acme_http_listen");
        refused(
            "acme_http_listen = [\"192.168.1.2:0\"]\n",
            "acme_http_listen",
        );
        refused(
            "acme_http_listen = [\"dns.example.net\"]\n",
            "is not an address",
        );
        refused(
            "https_listen = [\"192.168.1.2:80\"]\nacme_http_listen = [\"192.168.1.2\"]\n",
            "also in https_listen",
        );
        refused(
            "acme_http_listen = [\"192.168.1.2\", \"192.168.1.2:80\"]\n",
            "named twice",
        );
        refused(
            "listen = [\"192.168.1.2:80\"]\nacme_http_listen = [\"192.168.1.2\"]\n",
            "also in listen",
        );
        refused(
            "metrics_listen = \"192.168.1.2:80\"\nacme_http_listen = [\"192.168.1.2\"]\n",
            "also in acme_http_listen",
        );
        refused(
            "api_listen = [\"192.168.1.2:80\"]\nacme_http_listen = [\"192.168.1.2\"]\n",
            "also in api_listen",
        );
        refused(
            "console_listen = [\"192.168.1.2:80\"]\nacme_http_listen = [\"192.168.1.2\"]\n",
            "also in console_listen",
        );
        // A listener needs a certificate from one source or the other.
        refused(
            "tls_listen = [\"192.168.1.2\"]\n",
            "or tls_self_signed = true",
        );
    }

    /// One address of `http_listen` and of `acme_http_listen` reads, and serves both.
    /// The control: `https_listen` on that address is
    /// still refused, and so is a wildcard of `http_listen`, which would hold the address of the
    /// challenge on another socket.
    #[test]
    fn an_address_of_http_listen_can_answer_the_challenge() {
        let acme = "tls_listen = [\"192.168.1.2\"]\nacme_terms_agreed = true\n\
                    acme_names = [\"dns.example.net\"]\n";
        let with = |http: &str, challenge: &str| {
            parse(&format!(
                "{acme}http_listen = [{http}]\nacme_http_listen = [{challenge}]\n"
            ))
        };
        let shared = with("\"192.168.1.2:80\"", "\"192.168.1.2:80\"").unwrap();
        assert_eq!(
            shared.http_listen()[0].address(),
            "192.168.1.2:80".parse().unwrap()
        );
        assert_eq!(
            shared.acme().map(crate::Acme::challenge),
            Some(&crate::AcmeChallenge::Http01 {
                listen: vec!["192.168.1.2:80".parse().unwrap()]
            })
        );
        let error = parse(&format!(
            "{acme}https_listen = [\"192.168.1.2:80\"]\nacme_http_listen = [\"192.168.1.2\"]\n"
        ))
        .unwrap_err()
        .to_string();
        assert!(error.contains("also in https_listen"), "{error}");

        // A wildcard of `http_listen` holds no address of the challenge: the list refuses a
        // wildcard, so an address of both lists is always the same one.
        let error = with("\"0.0.0.0:80\"", "\"192.168.1.2:80\"")
            .unwrap_err()
            .to_string();
        assert!(error.contains("listens on every address"), "{error}");
        assert!(with("\"192.168.1.3:80\"", "\"192.168.1.2:80\"").is_ok());
    }

    /// Each refusal of the DoT entries, by the words its message carries.
    #[test]
    fn what_a_tls_listener_refuses() {
        let refused = |text: &str, words: &str| {
            let error = parse(text).expect_err(text);
            assert!(error.to_string().contains(words), "{text}: {error}");
        };
        let with = |listen: &str| format!("\ntls_listen = [{listen}]{CERTIFICATE}");

        refused(&with(r#""dns.example.net""#), "is not an address");
        refused(&with(r#""0.0.0.0""#), "tls_listen");
        refused(&with(r#""192.168.1.2:0""#), "tls_listen");
        refused(&with(r#""::ffff:192.168.1.2""#), "tls_listen");
        refused(&with(r#""192.168.1.2:53""#), "port 53");
        refused(&with(r#""192.168.1.2", "192.168.1.2:853""#), "named twice");
        refused(
            &format!(
                r#"listen = ["192.168.1.2:8853"]{}"#,
                with(r#""192.168.1.2:8853""#)
            ),
            "also in listen",
        );
        // Another port of the same address is another socket, so it stays.
        assert!(
            parse(&format!(
                r#"listen = ["192.168.1.2:53"]{}"#,
                with(r#""192.168.1.2""#)
            ))
            .is_ok()
        );
        refused(
            &format!(
                r#"metrics_listen = "192.168.1.2:853"{}"#,
                with(r#""192.168.1.2""#)
            ),
            "metrics_listen",
        );
        refused(
            &format!(
                r#"api_listen = "192.168.1.2:853"{}"#,
                with(r#""192.168.1.2""#)
            ),
            "192.168.1.2:853 is also in tls_listen",
        );
        // A wildcard holds the port on every address, so it cannot be bound beside a listener.
        refused(
            &format!(
                r#"metrics_listen = "0.0.0.0:853"{}"#,
                with(r#""127.0.0.1""#)
            ),
            "metrics_listen",
        );
        refused(
            &format!(r#"api_listen = "[::]:853"{}"#, with(r#""127.0.0.1""#)),
            "[::]:853 listens on every address",
        );
        refused(
            r#"
            listen = ["127.0.0.1:9153"]
            metrics_listen = "0.0.0.0:9153"
            "#,
            "metrics_listen",
        );
        refused(
            &format!(
                r#"
            metrics_listen = "0.0.0.0:8453"
            api_listen = ["127.0.0.1:8453"]
            {CERTIFICATE}"#
            ),
            "0.0.0.0:8453 is also in api_listen as 127.0.0.1:8453",
        );
        assert!(
            parse(&format!(
                r#"metrics_listen = "0.0.0.0:9153"{}"#,
                with(r#""127.0.0.1""#)
            ))
            .is_ok()
        );
        // An IPv4 wildcard holds no IPv6 port.
        let text = format!(r#"metrics_listen = "0.0.0.0:853"{}"#, with(r#""::1""#));
        assert!(parse(&text).is_ok(), "{:?}", parse(&text));
    }

    /// The files go as a pair, a listener needs them, and a relative path names a file nobody
    /// meant.
    #[test]
    fn what_the_certificate_files_refuse() {
        let refused = |text: &str, words: &str| {
            let error = parse(text).expect_err(text);
            assert!(error.to_string().contains(words), "{text}: {error}");
        };
        refused(
            r#"tls_certificate_file = "/etc/tadoru/tls/chain.pem""#,
            "tls_private_key_file",
        );
        refused(
            r#"tls_private_key_file = "/etc/tadoru/tls/key.pem""#,
            "tls_certificate_file",
        );
        refused(r#"tls_listen = ["192.168.1.2"]"#, "needs a certificate");
        refused(
            r#"
            tls_certificate_file = "chain.pem"
            tls_private_key_file = "/etc/tadoru/tls/key.pem"
            "#,
            "not an absolute path",
        );
        let error = parse(
            r#"
            tls_certificate_file = "/etc/tadoru/tls/chain.pem"
            tls_private_key_file = "key.pem"
            "#,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("tls_private_key_file"),
            "{error}"
        );
        assert!(
            error.to_string().contains("not an absolute path"),
            "{error}"
        );
        // The files alone are accepted. They serve nothing until an address names them.
        assert!(parse(CERTIFICATE).unwrap().tls_files().is_some());
    }

    /// The six settings of DNS over HTTPS reach the domain type, with 443 and 8053 for a missing
    /// port, and their defaults where the file names nothing.
    #[test]
    fn the_http_settings_are_read() {
        let node = parse(&format!(
            r#"
            https_listen = ["192.168.1.2"]
            http_listen = ["127.0.0.1", "[::1]:9053"]
            http_socket = true
            http_path = "/resolve"
            http_trust = ["127.0.0.1", "10.0.0.0/8"]
            http_client_header = "X-Real-IP"
            http_help_page = false
            {CERTIFICATE}"#
        ))
        .unwrap();
        assert_eq!(node.https_listen(), [at("192.168.1.2:443")]);
        assert_eq!(node.http_listen(), [at("127.0.0.1:8053"), at("[::1]:9053")]);
        assert!(node.http_socket());
        assert_eq!(node.http_path(), "/resolve");
        assert_eq!(node.http_trust().entries().len(), 2);
        assert_eq!(node.http_client_header(), "X-Real-IP");
        assert!(!node.http_help_page());
        let text = toml::to_string(&raw::Node::from(&node)).unwrap();
        assert!(text.contains("http_help_page = false"), "{text}");
        assert_eq!(parse(&text).unwrap(), node);

        let defaults = parse("").unwrap();
        assert!(defaults.https_listen().is_empty());
        assert!(defaults.http_listen().is_empty());
        assert!(!defaults.http_socket());
        assert_eq!(defaults.http_path(), "/dns-query");
        assert!(defaults.http_trust().entries().is_empty());
        assert_eq!(defaults.http_client_header(), "X-Forwarded-For");
        assert!(defaults.http_help_page());
    }

    /// Each refusal of the DoH entries, by the words its message carries.
    #[test]
    fn what_the_http_settings_refuse() {
        let refused = |text: &str, words: &str| {
            let error = parse(text).expect_err(text);
            assert!(error.to_string().contains(words), "{text}: {error}");
        };
        let https = |listen: &str| format!("\nhttps_listen = [{listen}]{CERTIFICATE}");
        let http = |listen: &str| format!("\nhttp_listen = [{listen}]\n");

        // The rules of `listen`, for both lists.
        for list in [https, http] {
            refused(&list(r#""dns.example.net""#), "is not an address");
            refused(&list(r#""0.0.0.0""#), "_listen");
            refused(&list(r#""192.168.1.2:0""#), "_listen");
            refused(&list(r#""::ffff:192.168.1.2""#), "_listen");
            refused(
                &list(r#""192.168.1.2:8443", "192.168.1.2:8443""#),
                "named twice",
            );
        }

        // One address and port serves one protocol, and the refusal names the other list.
        refused(
            &format!(
                r#"listen = ["192.168.1.2:8443"]{}"#,
                https(r#""192.168.1.2:8443""#)
            ),
            "also in listen",
        );
        refused(
            &format!(
                r#"tls_listen = ["192.168.1.2:8443"]{}"#,
                https(r#""192.168.1.2:8443""#)
            ),
            "also in tls_listen",
        );
        refused(
            &format!(
                r#"https_listen = ["192.168.1.2:8443"]{}{}"#,
                http(r#""192.168.1.2:8443""#),
                CERTIFICATE
            ),
            "also in https_listen",
        );
        // Another port of the same address is another socket, so it stays.
        assert!(
            parse(&format!(
                r#"listen = ["192.168.1.2:53"]{}"#,
                https(r#""192.168.1.2""#)
            ))
            .is_ok()
        );
        // The metrics endpoint cannot take an HTTP listener's port either.
        refused(
            &format!(
                r#"metrics_listen = "127.0.0.1:8053"{}"#,
                http(r#""127.0.0.1""#)
            ),
            "also a DNS listener",
        );

        refused(r#"https_listen = ["192.168.1.2"]"#, "needs a certificate");

        refused(r#"http_path = "dns-query""#, "does not start with /");
        refused(r#"http_path = "/dns-query?x=1""#, "holds '?'");
        refused(r#"http_path = "/dns query""#, "holds ' '");
        refused(r#"http_path = "/dns#query""#, "holds '#'");
        // The path of the ACME http-01 challenge, as written, with its last slash.
        for path in [
            "/.well-known/acme-challenge/",
            "/.well-known/acme-challenge/x",
        ] {
            refused(
                &format!("http_path = \"{path}\""),
                "is under /.well-known/acme-challenge/, the path of the ACME http-01 challenge",
            );
        }
        for path in [
            "/.well-known/acme-challenge",
            "/.well-known/x",
            "/.Well-Known/acme-challenge/x",
        ] {
            let node = parse(&format!("http_path = \"{path}\"")).unwrap();
            assert_eq!(node.http_path(), path);
        }

        refused(r#"http_client_header = """#, "is not a header name");
        refused(
            r#"http_client_header = "X Forwarded For""#,
            "is not a header name",
        );
        refused(
            r#"http_client_header = "X-Forwarded-For:""#,
            "is not a header name",
        );

        refused(
            r#"http_trust = ["proxy.lan"]"#,
            "is not an address or a subnet",
        );
        refused(r#"http_trust = ["::ffff:10.0.0.1"]"#, "http_trust");
    }

    /// The five settings of DNS over QUIC reach the domain type, with 853 and 443 for a missing
    /// port, and their defaults where the file names nothing.
    #[test]
    fn the_quic_settings_are_read() {
        let node = parse(&format!(
            r#"
            quic_listen = ["192.168.1.2", "[2001:db8::2]:8853"]
            http3_listen = ["192.168.1.2"]
            quic_idle_timeout_seconds = 60
            quic_max_streams = 20
            quic_backlog = 1024
            {CERTIFICATE}"#
        ))
        .unwrap();
        assert_eq!(
            node.quic_listen(),
            [at("192.168.1.2:853"), at("[2001:db8::2]:8853")]
        );
        assert_eq!(node.http3_listen(), [at("192.168.1.2:443")]);
        assert_eq!(node.quic_idle_timeout(), std::time::Duration::from_secs(60));
        assert_eq!(node.quic_max_streams(), 20);
        assert_eq!(node.quic_backlog(), 1024);

        let defaults = parse("").unwrap();
        assert!(defaults.quic_listen().is_empty());
        assert!(defaults.http3_listen().is_empty());
        assert_eq!(
            defaults.quic_idle_timeout(),
            std::time::Duration::from_secs(30)
        );
        assert_eq!(defaults.quic_max_streams(), 100);
        assert_eq!(defaults.quic_backlog(), 256);
    }

    /// Each refusal of the DoQ entries, by the words its message carries.
    #[test]
    fn what_the_quic_settings_refuse() {
        let refused = |text: &str, words: &str| {
            let error = parse(text).expect_err(text);
            assert!(error.to_string().contains(words), "{text}: {error}");
        };
        let quic = |listen: &str| format!("\nquic_listen = [{listen}]{CERTIFICATE}");
        let http3 = |listen: &str| format!("\nhttp3_listen = [{listen}]{CERTIFICATE}");

        // The rules of `listen`, for both lists.
        for list in [quic, http3] {
            refused(&list(r#""dns.example.net""#), "is not an address");
            refused(&list(r#""0.0.0.0""#), "_listen");
            refused(&list(r#""192.168.1.2:0""#), "_listen");
            refused(&list(r#""::ffff:192.168.1.2""#), "_listen");
            refused(
                &list(r#""192.168.1.2:8853", "192.168.1.2:8853""#),
                "named twice",
            );
        }

        // Port 53 carries plain DNS, by RFC 9250 section 4.1.1.
        refused(&quic(r#""192.168.1.2:53""#), "port 53");

        // `listen` holds UDP on its port, and the two QUIC lists share UDP.
        refused(
            &format!(
                r#"listen = ["192.168.1.2:8853"]{}"#,
                quic(r#""192.168.1.2:8853""#)
            ),
            "also in listen, and one UDP port",
        );
        refused(
            &format!(
                r#"listen = ["192.168.1.2:8443"]{}"#,
                http3(r#""192.168.1.2:8443""#)
            ),
            "also in listen, and one UDP port",
        );
        refused(
            &format!(
                r#"quic_listen = ["192.168.1.2:8443"]{}"#,
                http3(r#""192.168.1.2:8443""#)
            ),
            "also in quic_listen, and one UDP port",
        );

        // A TCP list on the same address and port is another socket, so it stays.
        assert!(
            parse(&format!(
                r#"tls_listen = ["192.168.1.2"]{}"#,
                quic(r#""192.168.1.2""#)
            ))
            .is_ok()
        );
        assert!(
            parse(&format!(
                r#"https_listen = ["192.168.1.2"]{}"#,
                http3(r#""192.168.1.2""#)
            ))
            .is_ok()
        );

        refused(r#"quic_listen = ["192.168.1.2"]"#, "needs a certificate");
        refused(r#"http3_listen = ["192.168.1.2"]"#, "needs a certificate");

        for (setting, low, high) in [
            ("quic_idle_timeout_seconds", 4, 301),
            ("quic_max_streams", 0, 1001),
            ("quic_backlog", 15, 4097),
            ("tcp_idle_timeout_seconds", 0, 301),
            ("tcp_read_timeout_seconds", 0, 61),
            ("tcp_write_timeout_seconds", 0, 61),
            ("tcp_backlog", 15, 4097),
            ("udp_receive_buffer_kib", 63, 65537),
            ("udp_send_buffer_kib", 63, 65537),
        ] {
            refused(&format!("{setting} = {low}"), setting);
            refused(&format!("{setting} = {high}"), setting);
        }
        for (setting, low, high) in [
            ("quic_idle_timeout_seconds", 5, 300),
            ("quic_max_streams", 1, 1000),
            ("quic_backlog", 16, 4096),
            ("tcp_idle_timeout_seconds", 1, 300),
            ("tcp_read_timeout_seconds", 1, 60),
            ("tcp_write_timeout_seconds", 1, 60),
            ("tcp_backlog", 16, 4096),
            ("udp_receive_buffer_kib", 64, 65536),
            ("udp_send_buffer_kib", 64, 65536),
        ] {
            assert!(parse(&format!("{setting} = {low}")).is_ok(), "{setting}");
            assert!(parse(&format!("{setting} = {high}")).is_ok(), "{setting}");
        }
    }

    /// The encrypted list starts where the plain one does and is written apart from it.
    #[test]
    fn the_encrypted_recursion_list_is_its_own() {
        let node = parse("").unwrap();
        assert_eq!(node.encrypted_recursion(), node.recursion());

        let node = parse(r#"encrypted_allow_recursion = ["0.0.0.0/0", "::/0"]"#).unwrap();
        assert!(
            node.encrypted_recursion()
                .allows("203.0.113.5".parse().unwrap())
        );
        assert!(
            !node.recursion().allows("203.0.113.5".parse().unwrap()),
            "the plain list keeps its default"
        );
        let error = parse(r#"encrypted_allow_recursion = ["10.0.0.1/8"]"#).unwrap_err();
        assert!(
            error.to_string().contains("encrypted_allow_recursion"),
            "{error}"
        );
    }

    /// A first start resolves for the house, and for nobody on the internet.
    #[test]
    fn recursion_defaults_to_loopback_and_the_private_ranges() {
        let node = parse("").unwrap();
        assert_eq!(
            node.recursion().entries().len(),
            tadoru_core::Recursion::DEFAULTS.len()
        );
        assert!(node.recursion().allows("192.168.1.10".parse().unwrap()));
        assert!(node.recursion().allows("127.0.0.1".parse().unwrap()));
        assert!(!node.recursion().allows("203.0.113.5".parse().unwrap()));
    }

    /// A written list replaces the default rather than adding to it, and it reads a subnet of
    /// either family.
    #[test]
    fn a_bypass_list_is_read_like_the_recursion_list() {
        let node = parse(r#"rate_bypass = ["192.168.1.10", "10.0.5.0/24"]"#).unwrap();
        assert_eq!(node.rate_bypass().len(), 2);
        assert!(parse(r#"rate_bypass = ["::ffff:10.0.5.0/120"]"#).is_err());
        assert!(parse(r#"rate_bypass = ["10.0.5.0/24", "10.0.5.0/24"]"#).is_err());
        assert!(parse(r#"rate_bypass = ["10.0.5.1/24"]"#).is_err());
        assert!(parse("").unwrap().rate_bypass().is_empty());
    }

    /// `proxy_protocol_from` reads like every list of client rules, and also refuses entries that
    /// together hold every public address of a family, `/0` or not. The list holds 64
    /// entries at most.
    #[test]
    fn the_proxy_list_refuses_every_address_and_the_mapped_form() {
        let node = parse(r#"proxy_protocol_from = ["192.168.1.2", "2001:db8::/64"]"#).unwrap();
        assert_eq!(node.proxy_protocol_from().len(), 2);
        assert!(parse("").unwrap().proxy_protocol_from().is_empty());
        for refused in [
            r#"proxy_protocol_from = ["0.0.0.0/0"]"#,
            r#"proxy_protocol_from = ["10.0.0.1", "::/0"]"#,
            r#"proxy_protocol_from = ["0.0.0.0/1", "128.0.0.0/1"]"#,
            r#"proxy_protocol_from = ["128.0.0.0/2", "0.0.0.0/1", "192.0.0.0/2"]"#,
            r#"proxy_protocol_from = ["::/1", "8000::/1"]"#,
            r#"proxy_protocol_from = ["::ffff:10.0.0.1"]"#,
            r#"proxy_protocol_from = ["::10.0.0.1"]"#,
            r#"proxy_protocol_from = ["10.0.0.1", "10.0.0.1"]"#,
            r#"proxy_protocol_from = ["lb.lan"]"#,
        ] {
            let error = parse(refused).unwrap_err().to_string();
            assert!(error.contains("proxy_protocol_from"), "{refused}: {error}");
        }
        let every = parse(r#"proxy_protocol_from = ["0.0.0.0/0"]"#)
            .unwrap_err()
            .to_string();
        assert!(every.contains("hold every public IPv4 address"), "{every}");
        // Most of a family, with a gap, is a list of load balancers that an operator can mean.
        assert!(parse(r#"proxy_protocol_from = ["0.0.0.0/1", "128.0.0.0/2"]"#).is_ok());
        // `::/1` holds all of `2000::/4`, so it is refused; `8000::/1` holds none of it.
        assert!(parse(r#"proxy_protocol_from = ["0.0.0.0/1", "8000::/1"]"#).is_ok());
        assert!(parse(r#"proxy_protocol_from = ["::/1"]"#).is_err());
        let entries = |count: u8| {
            let list: Vec<String> = (0..count).map(|n| format!("\"10.0.0.{n}\"")).collect();
            format!("proxy_protocol_from = [{}]", list.join(", "))
        };
        assert!(parse(&entries(64)).is_ok());
        assert!(parse(&entries(65)).is_err());
    }

    #[test]
    fn a_written_recursion_list_is_the_whole_list() {
        let node = parse(r#"allow_recursion = ["192.168.5.0/24", "2001:db8:20::/64"]"#).unwrap();
        assert_eq!(node.recursion().entries().len(), 2);
        assert!(node.recursion().allows("192.168.5.7".parse().unwrap()));
        assert!(node.recursion().allows("2001:db8:20::1".parse().unwrap()));
        assert!(
            !node.recursion().allows("127.0.0.1".parse().unwrap()),
            "a list that names no loopback range does not hold loopback"
        );
    }

    /// An empty list is a decision. It resolves for nobody, which is a server an operator still
    /// uses for its own zones.
    #[test]
    fn an_empty_recursion_list_is_accepted_and_holds_nobody() {
        let node = parse("allow_recursion = []").unwrap();
        assert!(node.recursion().entries().is_empty());
        assert!(!node.recursion().allows("127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn what_a_recursion_list_refuses() {
        let error = parse(r#"allow_recursion = ["not an address"]"#)
            .expect_err("text that is not a range is refused");
        assert!(error.to_string().contains("allow_recursion"), "{error}");

        let error = parse(r#"allow_recursion = ["192.168.1.42/24"]"#)
            .expect_err("a bit outside the prefix is refused");
        assert!(error.to_string().contains("192.168.1.42/24"), "{error}");

        // Two spellings of one range are one range, so this pair is a typo in one of the two.
        let error = parse(r#"allow_recursion = ["10.0.0.1", "10.0.0.1/32"]"#)
            .expect_err("one range named twice is refused");
        assert!(error.to_string().contains("named twice"), "{error}");

        let many: Vec<String> = (0..=MAX_ALLOW_RECURSION)
            .map(|n| format!("\"10.{}.{}.0/24\"", n / 256, n % 256))
            .collect();
        let error = parse(&format!("allow_recursion = [{}]", many.join(", ")))
            .expect_err("a list past the cap is refused");
        assert!(
            error.to_string().contains(&MAX_ALLOW_RECURSION.to_string()),
            "{error}"
        );
    }

    /// A deny entry survives a write and a read of a generation. The answer of
    /// `GET /api/node` and `tadoru config show` come from [`raw::Node::from`], and a `PATCH` sends
    /// that value back through [`crate::edit_text`]. Each entry keeps its sign, in the order of the
    /// file, in both lists.
    #[test]
    fn a_deny_entry_survives_a_write_and_a_read() {
        let written =
            r#"["10.0.0.0/8", "!10.1.0.0/16", "10.1.2.0/24", "fd00::/8", "!fd00:1::/32"]"#;
        let text = format!("allow_recursion = {written}\nencrypted_allow_recursion = {written}\n");
        let node = parse(&text).unwrap();
        let expected = [
            "10.0.0.0/8",
            "!10.1.0.0/16",
            "10.1.2.0/24",
            "fd00::/8",
            "!fd00:1::/32",
        ];
        for list in [node.recursion(), node.encrypted_recursion()] {
            let entries: Vec<String> = list.entries().iter().map(ToString::to_string).collect();
            assert_eq!(entries, expected);
            assert!(!list.allows("10.1.5.1".parse().unwrap()));
            assert!(list.allows("10.1.2.1".parse().unwrap()));
        }

        let shape = toml::to_string(&raw::Node::from(&node)).unwrap();
        let back = parse(&shape).unwrap();
        assert_eq!(back, node, "the round trip changed it\n{shape}");

        for setting in ["allow_recursion", "encrypted_allow_recursion"] {
            let shown = crate::setting_value_of(FILE, &text, setting)
                .unwrap()
                .expect("a value");
            let shown: Vec<&str> = shown
                .as_array()
                .expect("a list")
                .iter()
                .map(|entry| entry.as_str().expect("a string"))
                .collect();
            assert_eq!(shown, expected, "{setting}");

            // The value shown, sent back as a `PATCH` would send it, writes the same list.
            let value = toml::Value::Array(
                shown
                    .iter()
                    .map(|entry| toml::Value::String((*entry).to_owned()))
                    .collect(),
            );
            let edited = crate::edit_text(
                Path::new(FILE),
                "",
                &crate::Payload::Set {
                    path: FILE.into(),
                    setting: setting.to_owned(),
                    value: value.to_string(),
                },
            )
            .unwrap();
            let read = parse(&edited).unwrap();
            let list = match setting {
                "allow_recursion" => read.recursion(),
                _ => read.encrypted_recursion(),
            };
            assert_eq!(list, node.recursion(), "{setting}\n{edited}");
        }
    }

    /// A deny entry meets the checks of an allow entry, and the list meets the refusals of
    /// [`tadoru_core::AccessList::new`], each of them naming the setting. Both lists refuse the
    /// same entries.
    #[test]
    fn what_a_recursion_list_of_deny_entries_refuses() {
        for setting in ["allow_recursion", "encrypted_allow_recursion"] {
            for (entries, said) in [
                (
                    r#""10.0.0.0/8", "!10.1.0.1/16""#,
                    "!10.1.0.1/16 is not an address",
                ),
                (r#""10.0.0.0/8", "!!10.1.0.0/16""#, "is not an address"),
                (r#""10.0.0.0/8", "! 10.1.0.0/16""#, "is not an address"),
                (r#""::/0", "!::ffff:10.1.0.0/112""#, "IPv4"),
                (r#""10.0.0.0/8", "!10.0.0.0/8""#, "both allowed and denied"),
                (r#""!10.1.0.0/16""#, "every entry is a deny entry"),
                (
                    r#""10.0.0.0/8", "!192.168.0.0/16""#,
                    "inside no allow entry",
                ),
                (
                    r#""10.0.0.0/8", "!10.1.0.0/16", "!10.1.2.0/24""#,
                    "which denies it already",
                ),
                (
                    r#""10.0.0.0/8", "!10.1.0.0/16", "10.1.0.0/17", "10.1.128.0/17""#,
                    "removing it changes nothing",
                ),
                (
                    r#""10.0.0.0/8", "!10.1.0.0/16", "!10.1.0.0/16""#,
                    "named twice",
                ),
            ] {
                let error = parse(&format!("{setting} = [{entries}]"))
                    .expect_err(entries)
                    .to_string();
                assert!(
                    error.contains(setting) && error.contains(said),
                    "{setting} = [{entries}]: {error}"
                );
            }
        }
    }

    /// The other lists of client rules take no deny entry: `rate_bypass`,
    /// `ecs_trust` and `query_from` of `[zones]` refuse an entry that starts with `!`.
    #[test]
    fn the_other_lists_of_client_rules_take_no_deny_entry() {
        for setting in ["rate_bypass", "ecs_trust"] {
            let error = parse(&format!(r#"{setting} = ["10.0.0.0/8", "!10.1.0.0/16"]"#))
                .expect_err(setting)
                .to_string();
            assert!(
                error.contains("!10.1.0.0/16 is not an address or a subnet"),
                "{setting}: {error}"
            );
        }
        let entries = ["10.0.0.0/8".to_owned(), "!10.1.0.0/16".to_owned()];
        let error = client_ranges(Path::new("server.toml"), "zones.query_from", &entries)
            .expect_err("a deny entry")
            .to_string();
        assert!(error.contains("is not an address or a subnet"), "{error}");
    }

    /// The limit of 64 entries counts both kinds, and a list over it is refused with the error of
    /// the count before [`tadoru_core::AccessList::new`] runs. The list of 65
    /// here is 65 deny entries alone, which that call refuses for another reason, so the error of
    /// the count shows that the count came first.
    #[test]
    fn the_limit_of_a_recursion_list_is_checked_before_the_list() {
        let denies = |count: usize| -> Vec<String> {
            (0..count)
                .map(|n| format!("\"!10.{}.{}.0/24\"", n / 256, n % 256))
                .collect()
        };
        for setting in ["allow_recursion", "encrypted_allow_recursion"] {
            let error = parse(&format!(
                "{setting} = [{}]",
                denies(MAX_ALLOW_RECURSION + 1).join(", ")
            ))
            .expect_err("a list past the cap")
            .to_string();
            assert!(
                error.contains(&format!("holds {} entries", MAX_ALLOW_RECURSION + 1)),
                "{setting}: {error}"
            );
            // 64 entries with deny entries among them is read.
            let mut full = vec!["\"10.0.0.0/8\"".to_owned()];
            full.extend(denies(MAX_ALLOW_RECURSION - 1));
            let node = parse(&format!("{setting} = [{}]", full.join(", "))).unwrap();
            let list = match setting {
                "allow_recursion" => node.recursion(),
                _ => node.encrypted_recursion(),
            };
            assert_eq!(list.entries().len(), MAX_ALLOW_RECURSION);
        }
    }

    /// Control: a list with no `!` decides as it did. Each entry allows its range, an address that
    /// no entry holds is outside, and the list writes back as it was written.
    #[test]
    fn a_recursion_list_with_no_deny_entry_decides_as_before() {
        let node =
            parse(r#"allow_recursion = ["192.168.5.0/24", "10.0.0.1", "fd00::/8"]"#).unwrap();
        for (client, allowed) in [
            ("192.168.5.7", true),
            ("10.0.0.1", true),
            ("10.0.0.2", false),
            ("fd12::1", true),
            ("2001:db8::1", false),
        ] {
            assert_eq!(
                node.recursion().allows(client.parse().unwrap()),
                allowed,
                "{client}"
            );
        }
        let written: Vec<String> = node
            .recursion()
            .entries()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(written, ["192.168.5.0/24", "10.0.0.1", "fd00::/8"]);
    }

    /// An empty string is a decision, and a missing line is not.
    #[test]
    fn an_empty_metrics_address_turns_it_off() {
        assert_eq!(
            parse(r#"metrics_listen = """#).unwrap().metrics_listen,
            None
        );
        assert!(parse("").unwrap().metrics_listen.is_some());
    }

    #[test]
    fn a_wildcard_listen_address_is_refused() {
        let error = parse(r#"listen = ["0.0.0.0:53"]"#).expect_err("a wildcard is refused");
        assert!(error.to_string().contains("every address"), "{error}");
    }

    /// Port zero asks the operating system to choose, and each listener binds
    /// separately, so they would get different ports and clients none of them.
    #[test]
    fn port_zero_is_refused_on_both_endpoints() {
        let error = parse(r#"listen = ["127.0.0.1:0"]"#).expect_err("port zero is refused");
        assert!(error.to_string().contains("choose a port"), "{error}");

        let error = parse(r#"metrics_listen = "127.0.0.1:0""#).expect_err("port zero is refused");
        assert!(error.to_string().contains("choose a port"), "{error}");
    }

    /// An address with no port written takes the default for that endpoint, and
    /// the two endpoints have different defaults.
    #[test]
    fn an_address_without_a_port_takes_the_default_for_its_endpoint() {
        assert_eq!(
            parse(r#"listen = ["10.0.0.1"]"#).unwrap().listen()[0]
                .address()
                .port(),
            DEVELOPMENT_PORT
        );
        assert_eq!(
            parse(r#"metrics_listen = "10.0.0.1""#)
                .unwrap()
                .metrics_listen()
                .unwrap()
                .port(),
            METRICS_PORT
        );
    }

    /// One address is bound once. Naming it twice fails at startup, and the
    /// failure names the second bind, which sends somebody to the wrong place.
    #[test]
    fn the_same_listen_address_twice_is_refused() {
        let error = parse(r#"listen = ["127.0.0.1:53", "127.0.0.1:53"]"#)
            .expect_err("one address is bound once");
        assert!(error.to_string().contains("twice"), "{error}");

        // Different ports on one address are two endpoints, which is fine.
        assert!(parse(r#"listen = ["127.0.0.1:53", "127.0.0.1:5353"]"#).is_ok());
    }

    /// Metrics and DNS on one address is two servers wanting one socket.
    #[test]
    fn metrics_on_a_dns_listener_is_refused() {
        let error = parse(r#"listen = ["127.0.0.1:9153"]"#)
            .expect_err("the default metrics address is in that list");
        assert!(error.to_string().contains("also a DNS listener"), "{error}");

        // Turning metrics off removes the conflict rather than keeping it.
        let both = "listen = [\"127.0.0.1:9153\"]\nmetrics_listen = \"\"";
        assert!(parse(both).is_ok());
    }

    #[test]
    fn listening_nowhere_is_refused() {
        let error = parse("listen = []").expect_err("an empty list is refused");
        assert!(error.to_string().contains("answers nobody"), "{error}");
    }

    /// Anything this crate can turn into the shape of a file, it reads back
    /// unchanged. Both values come through `parse`, so neither is a struct
    /// literal that skipped the checks.
    #[test]
    fn a_node_survives_a_round_trip_through_the_file_shape() {
        let named = &format!(
            r#"
            listen = ["10.0.0.1:53", "[2001:db8::1]:5300"]
            metrics_listen = ""
            udp_workers = 7
            console_listen = ["10.0.0.1", "[2001:db8::1]:9443"]
            api_listen = ["10.0.0.2:8453", "2001:db8::2"]
            api_trust = ["10.0.0.9", "2001:db8::/64"]
            api_client_header = "X-Real-IP"
            name = "dns1.example.net"
            {CERTIFICATE}"#
        );

        for node in [Node::default(), parse(named).unwrap()] {
            let text = toml::to_string(&raw::Node::from(&node)).unwrap();
            let back = parse(&text).unwrap();
            assert_eq!(back, node, "round trip changed it\n{text}");
        }
    }

    #[test]
    fn a_misspelled_key_is_an_error_naming_the_key() {
        let text = "udp_worker = 4";
        let source = toml::from_str::<raw::Node>(text).expect_err("a typo");
        let error = ConfigError::unparsable(Path::new("node.toml"), &source, text);
        assert!(error.to_string().contains("udp_worker"), "{error}");
        assert!(error.line.is_some(), "the parser gave no place");
    }

    /// The two doors of the API are off by default, read lists of addresses with their own default
    /// ports, and need a certificate.
    #[test]
    fn the_doors_of_the_api_are_off_until_an_address_says_otherwise() {
        let node = parse("").unwrap();
        assert!(node.console_listen().is_empty());
        assert!(node.api_listen().is_empty());
        assert!(node.api_trust().entries().is_empty());
        assert_eq!(node.api_client_header(), "X-Forwarded-For");

        let node = parse(&format!(
            r#"
            console_listen = ["192.168.1.2", "[fd00::2]:9443"]
            api_listen = ["192.168.1.2"]
            {CERTIFICATE}"#
        ))
        .unwrap();
        let ports = |doors: &[SocketAddr]| doors.iter().map(SocketAddr::port).collect::<Vec<_>>();
        assert_eq!(ports(node.console_listen()), [5343, 9443]);
        assert_eq!(ports(node.api_listen()), [8453]);
    }

    /// `api_listen` was one string, and a file of an older release still reads: `""` is an empty
    /// list, and one address is a list of one. It writes back as a list.
    #[test]
    fn api_listen_still_reads_the_string_of_an_older_release() {
        assert!(parse(r#"api_listen = """#).unwrap().api_listen().is_empty());
        assert!(parse("api_listen = []").unwrap().api_listen().is_empty());
        let node = parse(&format!(r#"api_listen = "127.0.0.1:8053"{CERTIFICATE}"#)).unwrap();
        assert_eq!(
            node.api_listen(),
            [SocketAddr::from(([127, 0, 0, 1], 8053))]
        );
        let written = toml::to_string(&raw::Node::from(&node)).unwrap();
        assert!(
            written.contains("api_listen = [\"127.0.0.1:8053\"]"),
            "{written}"
        );
        let refused = toml::from_str::<raw::Node>("api_listen = 8453").expect_err("a number");
        assert!(
            refused.to_string().contains("a list of addresses"),
            "{refused}"
        );
    }

    /// Each refusal of the doors, by the setting it names and the words its message carries.
    #[test]
    fn what_a_door_of_the_api_refuses() {
        let refused = |text: &str, setting: &str, words: &str| {
            let error = parse(text).expect_err(text);
            assert_eq!(error.setting.as_deref(), Some(setting), "{text}: {error}");
            assert!(error.problem.contains(words), "{text}: {}", error.problem);
        };
        for door in ["console_listen", "api_listen"] {
            let with = |entries: &str| format!("{door} = [{entries}]{CERTIFICATE}");
            refused(&with(r#""dns.example.net""#), door, "is not an address");
            refused(&with(r#""0.0.0.0""#), door, "listens on every address");
            refused(&with(r#""[::]:8443""#), door, "listens on every address");
            refused(&with(r#""192.168.1.2:0""#), door, "port");
            refused(&with(r#""::ffff:192.168.1.2""#), door, "written as an IPv6");
            refused(
                &with(r#""192.168.1.2:9000", "192.168.1.2:9000""#),
                door,
                "named twice",
            );
            for other in ["listen", "tls_listen", "https_listen", "http_listen"] {
                refused(
                    &format!(
                        "{other} = [\"192.168.1.2:9000\"]\n{}",
                        with(r#""192.168.1.2:9000""#)
                    ),
                    door,
                    &format!("also in {other}"),
                );
            }
            refused(
                &format!("{door} = [\"192.168.1.2\"]"),
                door,
                if door == "console_listen" {
                    "and the console needs a certificate"
                } else {
                    "and the management API on the network needs a certificate"
                },
            );
            // QUIC and HTTP/3 are UDP, so a door of `api_listen` can take the same port. A door of
            // `console_listen` keeps its UDP port for HTTP/3.
            let udp = parse(&format!(
                r#"quic_listen = ["192.168.1.2:9000"]
                http3_listen = ["192.168.2.2:9000"]
                {}"#,
                with(r#""192.168.1.2:9000", "192.168.2.2:9000""#)
            ));
            match door {
                "console_listen" => assert!(
                    udp.as_ref()
                        .is_err_and(|refused| refused.problem.contains("keeps its UDP port")),
                    "{udp:?}"
                ),
                _ => assert!(udp.is_ok(), "{udp:?}"),
            }
        }
        // One TCP address and port serves one door.
        refused(
            &format!(
                r#"console_listen = ["192.168.1.2:9000"]
                api_listen = ["192.168.1.2:9000"]{CERTIFICATE}"#
            ),
            "api_listen",
            "also in console_listen",
        );
        refused(
            &format!(
                r#"console_listen = ["192.168.1.2:9153"]
                metrics_listen = "0.0.0.0:9153"{CERTIFICATE}"#
            ),
            "metrics_listen",
            "also in console_listen as 192.168.1.2:9153",
        );
        // An IPv4 address written as an IPv6 one is that IPv4 address, the wildcard as well.
        for metrics in ["[::ffff:0.0.0.0]:9153", "[::ffff:192.168.1.2]:9153"] {
            refused(
                &format!(
                    r#"api_listen = ["192.168.1.2:9153"]
                    metrics_listen = "{metrics}"{CERTIFICATE}"#
                ),
                "metrics_listen",
                "also in api_listen as 192.168.1.2:9153",
            );
        }
        // An IPv6 wildcard holds IPv4 too, and an IPv4 wildcard holds no IPv6 address.
        refused(
            &format!(
                r#"console_listen = ["192.168.1.2:9153"]
                metrics_listen = "[::]:9153"{CERTIFICATE}"#
            ),
            "metrics_listen",
            "also in console_listen",
        );
        assert!(
            parse(&format!(
                r#"console_listen = ["[::1]:9153"]
                metrics_listen = "0.0.0.0:9153"{CERTIFICATE}"#
            ))
            .is_ok()
        );
        refused(
            &format!(
                r#"console_listen = ["[::1]:9153"]
                metrics_listen = "[::]:9153"{CERTIFICATE}"#
            ),
            "metrics_listen",
            "also in console_listen as [::1]:9153",
        );
        // The IPv4 wildcard written as an IPv6 address is the IPv4 wildcard, and holds no IPv6 port.
        assert!(
            parse(&format!(
                r#"console_listen = ["[::1]:9153"]
                metrics_listen = "[::ffff:0.0.0.0]:9153"{CERTIFICATE}"#
            ))
            .is_ok()
        );
    }

    /// The doors are TLS listeners for the rules of ACME, and TLS-ALPN-01 meets no door on port
    /// 443, because the authority asks there and a door answers no challenge.
    #[test]
    fn acme_counts_the_doors_and_keeps_tls_alpn_off_their_port() {
        let acme = r#"
            acme_names = ["dns.example.net"]
            acme_terms_agreed = true
        "#;
        for door in ["console_listen", "api_listen"] {
            let node = parse(&format!(
                "{door} = [\"192.168.1.2\"]\nacme_challenge = \"dns-01\"{acme}"
            ))
            .unwrap();
            assert!(node.acme().is_some(), "{door} serves the certificate");

            let error = parse(&format!(
                "https_listen = [\"192.168.1.2\"]\n{door} = [\"192.168.1.3:443\"]\n\
                 acme_challenge = \"tls-alpn-01\"{acme}"
            ))
            .expect_err("a door on 443");
            assert_eq!(error.setting.as_deref(), Some("acme_challenge"));
            assert!(
                error.problem.contains("192.168.1.3:443"),
                "{}",
                error.problem
            );

            // A door on 443 stands where the authority asks elsewhere, or where no authority asks.
            assert!(
                parse(&format!(
                    "{door} = [\"192.168.1.3:443\"]\nacme_http_listen = [\"192.168.1.3\"]{acme}"
                ))
                .is_ok(),
                "http-01"
            );
            assert!(
                parse(&format!(
                    "{door} = [\"192.168.1.3:443\"]\nacme_challenge = \"dns-01\"{acme}"
                ))
                .is_ok(),
                "dns-01"
            );
            assert!(
                parse(&format!("{door} = [\"192.168.1.3:443\"]{CERTIFICATE}")).is_ok(),
                "files"
            );
            // Another port leaves the challenge to DoH on 443.
            assert!(
                parse(&format!(
                    "https_listen = [\"192.168.1.2\"]\n{door} = [\"192.168.1.3\"]\n\
                     acme_challenge = \"tls-alpn-01\"{acme}"
                ))
                .is_ok()
            );
            // A door alone does not answer TLS-ALPN-01, so it still needs tls_listen or
            // https_listen.
            let error = parse(&format!(
                "{door} = [\"192.168.1.3\"]\nacme_challenge = \"tls-alpn-01\"{acme}"
            ))
            .expect_err("no DNS listener over TCP");
            assert!(
                error
                    .problem
                    .contains("tls_listen and https_listen are empty"),
                "{}",
                error.problem
            );
        }
    }

    /// `api_trust` is a list of clients of 16 entries at most that cannot hold every public
    /// address of a family, and `api_client_header` is a header name.
    #[test]
    fn api_trust_names_a_few_proxies_by_a_header() {
        let node = parse(
            r#"
            api_trust = ["192.168.1.10", "fd00::/64"]
            api_client_header = "X-Real-IP"
            "#,
        )
        .unwrap();
        assert_eq!(node.api_trust().entries().len(), 2);
        assert_eq!(node.api_client_header(), "X-Real-IP");

        let refused = |text: &str, setting: &str, words: &str| {
            let error = parse(text).expect_err(text);
            assert_eq!(error.setting.as_deref(), Some(setting), "{text}");
            assert!(error.problem.contains(words), "{text}: {}", error.problem);
        };
        let many: Vec<String> = (1..=17).map(|n| format!("\"192.168.1.{n}\"")).collect();
        refused(
            &format!("api_trust = [{}]", many.join(", ")),
            "api_trust",
            "16 at most",
        );
        assert!(parse(&format!("api_trust = [{}]", many[..16].join(", "))).is_ok());
        refused(
            r#"api_trust = ["0.0.0.0/0"]"#,
            "api_trust",
            "every public IPv4 address",
        );
        refused(
            r#"api_trust = ["0.0.0.0/1", "128.0.0.0/1"]"#,
            "api_trust",
            "every public IPv4",
        );
        refused(
            r#"api_trust = ["::/0"]"#,
            "api_trust",
            "every IPv6 address that the registries allocate",
        );
        refused(
            r#"api_trust = ["::ffff:0:0/96"]"#,
            "api_trust",
            "IPv4 address as an IPv6",
        );
        refused(
            r#"api_trust = ["proxy.home.lan"]"#,
            "api_trust",
            "not an address",
        );
        refused(
            r#"api_client_header = "X Forwarded""#,
            "api_client_header",
            "not a header name",
        );
        refused(
            r#"api_client_header = """#,
            "api_client_header",
            "not a header name",
        );
    }

    /// Every address from `1.0.0.0` to `223.255.255.255`, which holds every public IPv4 address
    /// and leaves out `0.0.0.0/8`, the first span that is not public. It holds the
    /// private ranges inside it, such as `10.0.0.0/8` and `192.168.0.0/16`.
    const FROM_ONE_TO_223: &str = r#""1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/3""#;

    /// The same, less `10.0.0.0/8`: every public IPv4 address, with a gap inside the IPv4 space
    /// where no public address is, so the cover runs across a range that is not public.
    const ALL_BUT_TEN: &str = r#""1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/7", "11.0.0.0/8", "12.0.0.0/6", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/3""#;

    /// Lists that each of the three lists of proxies reads: named proxies, private and special
    /// ranges, and wide lists that leave a public range out.
    const LOADS: [&str; 9] = [
        r#""127.0.0.1", "192.168.1.0/28", "!192.168.1.6", "fd00::7""#,
        r#""10.0.0.0/8""#,
        r#""fd00::/8""#,
        r#""64:ff9b::/96""#,
        r#""3000::/4""#,
        r#""0.0.0.0/1""#,
        // Most of the public space, with a gap, is not all of it.
        r#""1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/4""#,
        // `ALL_BUT_TEN` less the public `11.0.0.0/8`, beside the gap of `10.0.0.0/8`.
        r#""1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/7", "12.0.0.0/6", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/3""#,
        r#""2000::/5""#,
    ];

    /// The public IPv4 spans are `0.0.0.0/0` less `224.0.0.0/3`, `0.0.0.0/8`, `10.0.0.0/8`,
    /// `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12` and `192.168.0.0/16`,
    /// worked out by hand, and the IPv6 span is `2000::/4`.
    #[test]
    fn the_public_spans_are_worked_out_by_hand() {
        let v4: Vec<(u128, u128)> = [
            (0x0100_0000, 0x09ff_ffff),
            (0x0b00_0000, 0x643f_ffff),
            (0x6480_0000, 0x7eff_ffff),
            (0x8000_0000, 0xa9fd_ffff),
            (0xa9ff_0000, 0xac0f_ffff),
            (0xac20_0000, 0xc0a7_ffff),
            (0xc0a9_0000, 0xdfff_ffff),
        ]
        .into_iter()
        .map(|(first, last): (u32, u32)| (u128::from(first), u128::from(last)))
        .collect();
        assert_eq!(public_spans(true), v4);
        let v6: u128 = "2000::".parse::<std::net::Ipv6Addr>().unwrap().into();
        let end: u128 = "2fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .into();
        assert_eq!(public_spans(false), [(v6, end)]);
    }

    /// `proxy_protocol_from` refuses the same lists as the two lists of proxies, with its own
    /// words, and reads the same lists.
    #[test]
    fn the_load_balancers_refuse_every_public_address() {
        for list in [
            String::from(r#""2000::/4""#),
            String::from(r#""2000::/3""#),
            String::from(FROM_ONE_TO_223),
            String::from(ALL_BUT_TEN),
            String::from(r#""0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/3""#),
        ] {
            let text = format!("proxy_protocol_from = [{list}]");
            let error = parse(&text).expect_err(&text);
            assert_eq!(error.setting.as_deref(), Some("proxy_protocol_from"));
            assert!(
                error.problem.contains("the entries together hold every"),
                "{text}: {}",
                error.problem
            );
        }
        for list in LOADS.iter().filter(|list| !list.contains('!')) {
            let text = format!("proxy_protocol_from = [{list}]");
            parse(&text).unwrap_or_else(|error| panic!("{text}: {error}"));
        }
    }

    /// The refusal of a whole family reads the allow entries of `api_trust` and of `http_trust`,
    /// with no deny applied. `0.0.0.0/0`, two `/1` entries,
    /// `::/0`, and each of them with a deny entry inside, are refused. So are the lists of every
    /// public address with no `/0`: `["2000::/4"]`, `["2000::/3"]`, and the lists that hold every
    /// public IPv4 address but leave out `0.0.0.0/8` or `10.0.0.0/8`. A deny entry cannot trust every proxy but a hole. A list of named
    /// proxies, a private `/8`, `fd00::/8` and `64:ff9b::/96` are read.
    #[test]
    fn the_lists_of_proxies_refuse_a_whole_family_whatever_their_deny_entries() {
        for setting in ["api_trust", "http_trust"] {
            let v4 = "every public IPv4 address, all of 0.0.0.0/0 but 224.0.0.0/3 and the private \
                      and special ranges";
            let v6 = "every IPv6 address that the registries allocate, all of 2000::/4";
            for (entries, family) in [
                (r#""0.0.0.0/0""#, v4),
                (r#""0.0.0.0/1", "128.0.0.0/1""#, v4),
                (r#""0.0.0.0/0", "!192.168.0.0/16""#, v4),
                (r#""0.0.0.0/1", "128.0.0.0/1", "!10.0.0.0/8""#, v4),
                (
                    r#""192.168.1.10", "0.0.0.0/0", "!192.168.0.0/16", "192.168.1.0/24""#,
                    v4,
                ),
                (r#""0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/3""#, v4),
                (FROM_ONE_TO_223, v4),
                (ALL_BUT_TEN, v4),
                (&format!("{ALL_BUT_TEN}, \"!8.8.8.8\""), v4),
                (r#""::/0""#, v6),
                (r#""::/1", "8000::/1""#, v6),
                (r#""::/0", "!fd00::/8""#, v6),
                (r#""2000::/3""#, v6),
                (r#""2000::/4""#, v6),
                // An entry below the span does not hide the span after it.
                (r#""::1", "fd00::/8", "2000::/4""#, v6),
                (r#""2000::/5", "2800::/5", "!2001:db8::/32""#, v6),
            ] {
                let text = format!("{setting} = [{entries}]");
                let error = parse(&text).expect_err(&text);
                assert_eq!(error.setting.as_deref(), Some(setting), "{text}");
                assert!(
                    error
                        .problem
                        .contains(&format!("allow entries together hold {family}")),
                    "{text}: {}",
                    error.problem
                );
            }
            for entries in LOADS {
                let text = format!("{setting} = [{entries}]");
                parse(&text).unwrap_or_else(|error| panic!("{text}: {error}"));
            }
            // The order of the refusals: the count, then the entries and `AccessList::new`, then
            // the whole family. A list that also holds a whole family gives the earlier message.
            let limit = match setting {
                "api_trust" => MAX_API_TRUST,
                _ => MAX_ALLOW_RECURSION,
            };
            let mut oversized = vec![String::from(r#""0.0.0.0/0""#)];
            oversized.extend((0..limit).map(|n| format!("\"!10.0.{n}.0/24\"")));
            let count = format!("holds {} entries", limit + 1);
            for (entries, said) in [
                (
                    String::from(r#""0.0.0.0/0", "!0.0.0.0/0""#),
                    "both allowed and denied",
                ),
                (String::from(r#""::/0", "::/0""#), "named twice"),
                (oversized.join(", "), count.as_str()),
            ] {
                let text = format!("{setting} = [{entries}]");
                let error = parse(&text).expect_err(&text);
                assert_eq!(error.setting.as_deref(), Some(setting), "{text}");
                assert!(error.problem.contains(said), "{text}: {}", error.problem);
            }
        }
    }

    /// A list of named proxies with a deny entry inside one of their ranges is read, in `api_trust`
    /// and in `http_trust`. The denied address is not believed, the rest of the range is, and the
    /// list survives a write and a read of a generation with every sign, through the file shape,
    /// the value that `GET /api/node` shows, and a `PATCH` of that value.
    #[test]
    fn the_lists_of_proxies_take_a_deny_entry_inside_a_proxy_range() {
        for (setting, read) in [
            (
                "api_trust",
                Node::api_trust as fn(&Node) -> &tadoru_core::AccessList,
            ),
            ("http_trust", Node::http_trust),
        ] {
            a_list_of_proxies_keeps_its_deny_entries(setting, read);
        }
    }

    /// The checks of the test above, for the list of `setting`, which `read` gives back.
    fn a_list_of_proxies_keeps_its_deny_entries(
        setting: &str,
        read: fn(&Node) -> &tadoru_core::AccessList,
    ) {
        let expected = ["192.168.1.0/28", "!192.168.1.6", "fd00::/64", "!fd00::66"];
        let text =
            format!(r#"{setting} = ["192.168.1.0/28", "!192.168.1.6", "fd00::/64", "!fd00::66"]"#);
        let node = parse(&text).unwrap();
        let list = read(&node);
        for (peer, trusted) in [
            ("192.168.1.5", true),
            ("192.168.1.6", false),
            ("::ffff:192.168.1.6", false),
            ("192.168.1.7", true),
            ("192.168.1.16", false),
            ("fd00::65", true),
            ("fd00::66", false),
        ] {
            assert_eq!(
                list.allows(peer.parse().unwrap()),
                trusted,
                "{setting} {peer}"
            );
        }
        let entries: Vec<String> = list.entries().iter().map(ToString::to_string).collect();
        assert_eq!(entries, expected);

        let shape = toml::to_string(&raw::Node::from(&node)).unwrap();
        assert_eq!(
            parse(&shape).unwrap(),
            node,
            "the round trip changed it\n{shape}"
        );

        let shown = crate::setting_value_of(FILE, &text, setting)
            .unwrap()
            .expect("a value");
        let shown: Vec<&str> = shown
            .as_array()
            .expect("a list")
            .iter()
            .map(|entry| entry.as_str().expect("a string"))
            .collect();
        assert_eq!(shown, expected);
        let value = toml::Value::Array(
            shown
                .iter()
                .map(|entry| toml::Value::String((*entry).to_owned()))
                .collect(),
        );
        let edited = crate::edit_text(
            Path::new(FILE),
            "",
            &crate::Payload::Set {
                path: FILE.into(),
                setting: setting.to_owned(),
                value: value.to_string(),
            },
        )
        .unwrap();
        assert_eq!(read(&parse(&edited).unwrap()), list, "{edited}");
    }

    /// The lists of allow entries alone that `manual/server/configuration.md` gives for an older
    /// build allow the same addresses as the examples with a deny entry before them, no more. The
    /// test reads both from the page, so a change of the page alone that trusts one more address
    /// fails it. Deleting the deny entries alone would allow more. The recursion example holds for
    /// both recursion lists, which share one reader.
    #[test]
    fn the_lists_for_an_older_build_keep_what_a_deny_entry_leaves_out() {
        let page = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("the workspace root is two directories up")
            .join("manual/server/configuration.md");
        let text = std::fs::read_to_string(&page).expect("the manual page is there");
        // Each block of TOML, with the line of prose just before it.
        let mut blocks: Vec<(String, String)> = Vec::new();
        let mut before = String::new();
        let mut open: Option<String> = None;
        for line in text.lines() {
            match (&mut open, line) {
                (None, "```toml") => open = Some(String::new()),
                (None, _) if !line.trim().is_empty() => before = line.to_owned(),
                (Some(block), "```") => {
                    blocks.push((before.clone(), std::mem::take(block)));
                    open = None;
                }
                (Some(block), _) => {
                    block.push_str(line);
                    block.push('\n');
                }
                (None, _) => {}
            }
        }
        let entries = |block: &str, setting: &str| -> Vec<tadoru_core::AccessEntry> {
            let node = parse(block).unwrap_or_else(|error| panic!("{error}\n{block}"));
            match setting {
                "api_trust" => node.api_trust().entries().to_vec(),
                "http_trust" => node.http_trust().entries().to_vec(),
                "allow_recursion" => node.recursion().entries().to_vec(),
                _ => node.encrypted_recursion().entries().to_vec(),
            }
        };
        let set = |entries: &[tadoru_core::AccessEntry]| {
            tadoru_core::AccessList::new(entries.to_vec())
                .unwrap()
                .allowed_set()
                .to_vec()
        };
        let mut checked = Vec::new();
        for (at, (before, plain)) in blocks.iter().enumerate() {
            if !before.ends_with("example above becomes:") {
                continue;
            }
            let setting = plain.split_whitespace().next().expect("a setting");
            let (_, with_deny) = blocks[..at]
                .iter()
                .rev()
                .find(|(_, block)| block.starts_with(setting) && block.contains('!'))
                .unwrap_or_else(|| panic!("no example with a deny entry before {plain}"));
            let names: &[&str] = match setting {
                "allow_recursion" => &["allow_recursion", "encrypted_allow_recursion"],
                _ => &[setting],
            };
            for name in names {
                let rename = |block: &str| block.replacen(setting, name, 1);
                let denied = entries(&rename(with_deny), name);
                let plain_entries = entries(&rename(plain), name);
                assert!(
                    plain_entries
                        .iter()
                        .all(|entry| entry.sign == tadoru_core::Sign::Allow),
                    "{plain}"
                );
                assert_eq!(set(&denied), set(&plain_entries), "{name}: {plain}");
                let dropped: Vec<_> = denied
                    .into_iter()
                    .filter(|entry| entry.sign == tadoru_core::Sign::Allow)
                    .collect();
                assert_ne!(set(&dropped), set(&plain_entries), "{name}: {with_deny}");
                checked.push((*name).to_owned());
            }
        }
        assert_eq!(
            checked,
            [
                "api_trust",
                "http_trust",
                "allow_recursion",
                "encrypted_allow_recursion"
            ],
            "the page gives one list for an older build for each"
        );
    }

    /// A deny entry of `api_trust` or `http_trust` meets the checks of an allow entry, and the
    /// list meets the refusals of [`tadoru_core::AccessList::new`], each of them naming the
    /// setting, as the recursion lists do.
    #[test]
    fn what_the_lists_of_proxies_refuse_of_deny_entries() {
        for (entries, said) in [
            (
                r#""10.0.0.0/8", "!10.1.0.1/16""#,
                "!10.1.0.1/16 is not an address",
            ),
            (r#""10.0.0.0/8", "!!10.1.0.0/16""#, "is not an address"),
            (r#""::/1", "!::ffff:10.1.0.0/112""#, "IPv4"),
            (r#""10.0.0.0/8", "!10.0.0.0/8""#, "both allowed and denied"),
            (r#""!10.1.0.0/16""#, "every entry is a deny entry"),
            (
                r#""10.0.0.0/8", "!192.168.0.0/16""#,
                "inside no allow entry",
            ),
            (
                r#""10.0.0.0/8", "!10.1.0.0/16", "!10.1.2.0/24""#,
                "which denies it already",
            ),
            (
                r#""10.0.0.0/8", "!10.1.0.0/16", "10.1.0.0/17", "10.1.128.0/17""#,
                "removing it changes nothing",
            ),
            (
                r#""10.0.0.0/8", "!10.1.0.0/16", "!10.1.0.0/16""#,
                "named twice",
            ),
        ] {
            for setting in ["api_trust", "http_trust"] {
                let error = parse(&format!("{setting} = [{entries}]"))
                    .expect_err(entries)
                    .to_string();
                assert!(
                    error.contains(setting) && error.contains(said),
                    "{setting} = [{entries}]: {error}"
                );
            }
        }
    }

    /// The limit of 16 entries of `api_trust` counts both kinds, and a list over it is refused
    /// with the error of the count before [`tadoru_core::AccessList::new`] runs.
    /// The list of 17 here is 17 deny entries alone, which that call refuses for another reason,
    /// so the error of the count shows that the count came first.
    #[test]
    fn the_limit_of_api_trust_counts_deny_entries_before_the_list() {
        let denies = |count: usize| -> Vec<String> {
            (0..count).map(|n| format!("\"!10.0.{n}.0/24\"")).collect()
        };
        let error = parse(&format!(
            "api_trust = [{}]",
            denies(MAX_API_TRUST + 1).join(", ")
        ))
        .expect_err("a list past the cap");
        assert_eq!(error.setting.as_deref(), Some("api_trust"));
        assert!(
            error
                .problem
                .contains(&format!("holds {} entries", MAX_API_TRUST + 1)),
            "{}",
            error.problem
        );
        // One allow entry and 16 deny entries are 17 entries, refused by the count too.
        let mut over = vec!["\"10.0.0.0/8\"".to_owned()];
        over.extend(denies(MAX_API_TRUST));
        let error = parse(&format!("api_trust = [{}]", over.join(", "))).expect_err("17 entries");
        assert!(error.problem.contains("16 at most"), "{}", error.problem);
        // 16 entries with deny entries among them is read.
        let mut full = vec!["\"10.0.0.0/8\"".to_owned()];
        full.extend(denies(MAX_API_TRUST - 1));
        let node = parse(&format!("api_trust = [{}]", full.join(", "))).unwrap();
        assert_eq!(node.api_trust().entries().len(), MAX_API_TRUST);
    }

    /// The limit of 64 entries of `http_trust` counts both kinds, and a list over it is refused
    /// with the error of the count before [`tadoru_core::AccessList::new`] runs.
    /// The list of 65 is deny entries alone, which that call refuses for another reason, so the
    /// error of the count shows that the count came first.
    #[test]
    fn the_limit_of_http_trust_counts_deny_entries_before_the_list() {
        let denies = |count: usize| -> Vec<String> {
            (0..count).map(|n| format!("\"!10.0.{n}.0/24\"")).collect()
        };
        let error = parse(&format!(
            "http_trust = [{}]",
            denies(MAX_ALLOW_RECURSION + 1).join(", ")
        ))
        .expect_err("a list past the cap");
        assert_eq!(error.setting.as_deref(), Some("http_trust"));
        assert!(
            error
                .problem
                .contains(&format!("holds {} entries", MAX_ALLOW_RECURSION + 1)),
            "{}",
            error.problem
        );
        // 64 entries with deny entries among them is read.
        let mut full = vec!["\"10.0.0.0/8\"".to_owned()];
        full.extend(denies(MAX_ALLOW_RECURSION - 1));
        let node = parse(&format!("http_trust = [{}]", full.join(", "))).unwrap();
        assert_eq!(node.http_trust().entries().len(), MAX_ALLOW_RECURSION);
    }

    #[test]
    fn outbound_addresses_are_addresses_of_this_machine() {
        let node = parse("outbound_addresses = [\"192.0.2.10\", \"2001:db8::10\"]").unwrap();
        assert_eq!(
            node.outbound_addresses(),
            [
                "192.0.2.10".parse::<IpAddr>().unwrap(),
                "2001:db8::10".parse::<IpAddr>().unwrap()
            ]
        );
        assert!(parse("").unwrap().outbound_addresses().is_empty());
        for refused in [
            "\"192.0.2.0/24\"",
            "\"0.0.0.0\"",
            "\"::\"",
            "\"::ffff:192.0.2.10\"",
            "\"192.0.2.10\", \"192.0.2.10\"",
            "\"host.example\"",
        ] {
            let error = parse(&format!("outbound_addresses = [{refused}]")).unwrap_err();
            assert_eq!(
                error.setting.as_deref(),
                Some("outbound_addresses"),
                "{refused}"
            );
        }
        let many: Vec<String> = (0..=MAX_ALLOW_RECURSION)
            .map(|at| format!("\"192.0.2.{at}\""))
            .collect();
        let error = parse(&format!("outbound_addresses = [{}]", many.join(", "))).unwrap_err();
        assert_eq!(error.setting.as_deref(), Some("outbound_addresses"));
    }

    #[test]
    fn exclude_ports_takes_ports_and_ranges_and_keeps_enough() {
        let parse = |text: &str| {
            let raw: raw::Node = toml::from_str(text).expect("valid TOML");
            Node::validate(raw, Path::new("node.toml"))
        };
        let node = parse("exclude_ports = [4500, \"8000-8100\"]").unwrap();
        assert_eq!(node.exclude_ports(), [4500..=4500, 8000..=8100]);
        assert!(parse("").unwrap().exclude_ports().is_empty());

        let error = parse("exclude_ports = [\"1024-62000\"]").unwrap_err();
        assert_eq!(error.setting.as_deref(), Some("exclude_ports"));
        let error = parse("exclude_ports = [\"9000-8000\"]").unwrap_err();
        assert_eq!(error.setting.as_deref(), Some("exclude_ports[0]"));
        let error = parse("exclude_ports = [\"eight\"]").unwrap_err();
        assert_eq!(error.setting.as_deref(), Some("exclude_ports[0]"));
    }

    /// What a process that started with `node` serves.
    fn serving_of(node: &Node) -> tadoru_core::Serving {
        let workers = node.udp_workers().count();
        tadoru_core::Serving {
            metrics: node.metrics_listen(),
            udp_workers: node
                .listen()
                .iter()
                .map(|at| (at.address(), workers))
                .collect(),
            devices: ListenList::ALL
                .into_iter()
                .flat_map(|list| {
                    node.listen_list(list)
                        .iter()
                        .map(move |at| ((list, at.address()), at.device().cloned()))
                })
                .collect(),
            clock_grace: node.clock_grace(),
            telemetry: Some(node.telemetry_served()),
        }
    }

    /// What waits for a restart when `after` follows `before`.
    fn waits(before: &str, after: &str) -> Vec<&'static str> {
        let before = parse(before).unwrap_or_else(|error| panic!("{before:?}: {error}"));
        let after = parse(after).unwrap_or_else(|error| panic!("{after:?}: {error}"));
        after.waits_for_restart(&serving_of(&before))
    }

    /// A TLS listener with its two files, which several settings need beside them.
    const TLS: &str = "tls_listen = [\"127.0.0.1:853\"]\n\
                       tls_certificate_file = \"/etc/tadoru/tls/chain.pem\"\n\
                       tls_private_key_file = \"/etc/tadoru/tls/key.pem\"\n";

    /// An order of one certificate. A name of a certificate is checked with an order, and an order
    /// needs the terms, a TLS listener and the place of its challenge.
    const ACME: &str = "acme_terms_agreed = true\ntls_listen = [\"127.0.0.1:853\"]\n\
                        acme_http_listen = [\"127.0.0.1:80\"]\nacme_names = [\"dns.example.com\"]\n";

    /// One change of each setting of `node.toml`, as the line that the revision writes. The key of
    /// the line is the setting. A setting that gains a rule gains a line here, or the test below
    /// names it. Each of the six DNS listen lists gives a device to an address that is served.
    const CHANGES: &[&str] = &[
        "name = \"dns1\"",
        "listen = [\"127.0.0.1:5300@lo\"]",
        "tls_listen = [\"127.0.0.1:853@lo\"]",
        "tls_certificate_file = \"/etc/tadoru/tls/other.pem\"",
        "tls_private_key_file = \"/etc/tadoru/tls/other.pem\"",
        "tls_pkcs12_file = \"/etc/tadoru/tls/other.p12\"",
        "tls_self_signed = true",
        "acme_names = [\"doh.example.com\"]",
        "acme_directory = \"letsencrypt-staging\"",
        "acme_terms_agreed = true",
        "acme_contact = [\"mailto:ops@example.com\"]",
        "acme_challenge = \"dns-01\"",
        "acme_http_listen = [\"127.0.0.1:80\"]",
        "acme_dns01_skip = [\"192.0.2.1\"]",
        "https_listen = [\"127.0.0.1:443@lo\"]",
        "http_listen = [\"127.0.0.1:8080@lo\"]",
        "http_socket = true",
        "http_path = \"/query\"",
        "http_trust = [\"10.0.0.0/8\"]",
        "http_client_header = \"X-Real-IP\"",
        "http_help_page = false",
        "quic_listen = [\"127.0.0.1:853@lo\"]",
        "http3_listen = [\"127.0.0.1:443@lo\"]",
        "quic_idle_timeout_seconds = 60",
        "quic_max_streams = 200",
        "quic_backlog = 512",
        "tcp_idle_timeout_seconds = 20",
        "tcp_read_timeout_seconds = 5",
        "tcp_write_timeout_seconds = 15",
        "tcp_backlog = 512",
        "udp_receive_buffer_kib = 4096",
        "udp_send_buffer_kib = 1024",
        "tls_server_name = \"dns.example.net\"",
        "advertise_encrypted = false",
        "allow_recursion = [\"10.0.0.0/8\"]",
        "encrypted_allow_recursion = [\"10.0.0.0/8\"]",
        "rate_bypass = [\"10.0.0.0/8\"]",
        "ecs_trust = [\"10.0.0.0/8\"]",
        "proxy_protocol_from = [\"10.0.0.1\"]",
        "metrics_listen = \"\"",
        "console_listen = [\"127.0.0.1:9443\"]",
        "console_http3 = true",
        "api_listen = [\"127.0.0.1:8053\"]",
        "api_trust = [\"10.0.0.1\"]",
        "api_client_header = \"X-Real-IP\"",
        "udp_workers = 3",
        "exclude_ports = [8080]",
        "outbound_addresses = [\"192.0.2.1\"]",
        "outbound_proxy = \"socks5://127.0.0.1:9050\"",
        "outbound_proxy_for = [\"acme\"]",
        "outbound_proxy_bypass = [\"lan\"]",
        "outbound_proxy_user = \"dns\"",
        "update_check = true",
        "update_prereleases = true",
        "cache_snapshot_minutes = 7",
        "clock_grace_names = [\"time.example\"]",
        "clock_grace_minutes = 20",
        "clock_synchronized_file = \"/run/synchronized\"",
        "log_level = \"debug\"",
        "log_format = \"json\"",
        "log_file_days = 7",
        "log_file_mib = 512",
        "log_local_time = true",
        "log_resolution_errors = false",
        "telemetry_storage = \"memory\"",
        "telemetry_memory_mib = 128",
    ];

    /// The lines that the check of `setting` needs beside it, before the change.
    fn beside(setting: &str) -> &'static str {
        match setting {
            "tls_listen"
            | "tls_certificate_file"
            | "tls_private_key_file"
            | "tls_server_name"
            | "console_listen"
            | "api_listen" => TLS,
            "https_listen" => {
                "https_listen = [\"127.0.0.1:443\"]\n\
                 tls_certificate_file = \"/etc/tadoru/tls/chain.pem\"\n\
                 tls_private_key_file = \"/etc/tadoru/tls/key.pem\"\n"
            }
            "tls_pkcs12_file" => {
                "tls_listen = [\"127.0.0.1:853\"]\n\
                 tls_pkcs12_file = \"/etc/tadoru/tls/server.p12\"\n"
            }
            "http_listen" => "http_listen = [\"127.0.0.1:8080\"]\n",
            "quic_listen" => {
                "quic_listen = [\"127.0.0.1:853\"]\n\
                 tls_certificate_file = \"/etc/tadoru/tls/chain.pem\"\n\
                 tls_private_key_file = \"/etc/tadoru/tls/key.pem\"\n"
            }
            "http3_listen" => {
                "http3_listen = [\"127.0.0.1:443\"]\n\
                 tls_certificate_file = \"/etc/tadoru/tls/chain.pem\"\n\
                 tls_private_key_file = \"/etc/tadoru/tls/key.pem\"\n"
            }
            "acme_names" | "acme_directory" | "acme_contact" => ACME,
            "acme_dns01_skip" => "acme_challenge = \"dns-01\"\n",
            "udp_workers" => "udp_workers = 2\n",
            "telemetry_memory_mib" => "telemetry_storage = \"memory\"\n",
            _ => "",
        }
    }

    /// The key of a line of `node.toml`.
    fn key(line: &str) -> &str {
        line.split(" = ").next().unwrap_or(line)
    }

    /// `waits_for_restart` and `Node::RULES` cannot drift. The change of each setting, against what
    /// a process of the revision before it serves, names that setting alone where its rule has
    /// `SometimesAfterRestart`, and names nothing where it has not. So a rule that loses its
    /// restart or gains one fails here, and so does a name that no such rule gives.
    #[test]
    fn the_settings_that_wait_are_the_rules_that_say_so() {
        let mut changed: Vec<&str> = CHANGES.iter().map(|line| key(line)).collect();
        let mut ruled: Vec<&str> = Node::RULES.iter().map(|rule| rule.setting).collect();
        changed.sort_unstable();
        ruled.sort_unstable();
        assert_eq!(
            changed, ruled,
            "each rule has one change, and each change a rule"
        );

        for rule in Node::RULES {
            let setting = rule.setting;
            // A device reads on Linux alone, so elsewhere no change of a listen list can wait.
            if !cfg!(target_os = "linux")
                && ListenList::ALL.iter().any(|list| list.setting() == setting)
            {
                continue;
            }
            let line = CHANGES
                .iter()
                .find(|line| key(line) == setting)
                .expect("each rule has a change");
            let before = beside(setting);
            // The line takes the place of the line of the same key, where `before` has one.
            let mut after: String = before
                .lines()
                .filter(|kept| key(kept) != setting)
                .map(|kept| format!("{kept}\n"))
                .collect();
            after.push_str(line);
            let old = parse(before).unwrap_or_else(|error| panic!("{before:?}: {error}"));
            let new = parse(&after).unwrap_or_else(|error| panic!("{after:?}: {error}"));
            assert_ne!(old, new, "{setting}: the change changes nothing");
            let expected: &[&str] = match rule.applies {
                Applies::SometimesAfterRestart => &[setting],
                Applies::AtOnce => &[],
            };
            let named = new.waits_for_restart(&serving_of(&old));
            assert_eq!(named, expected, "{setting}: {after:?}");
        }
    }

    /// Each of the three settings names a restart where the process cannot follow the revision,
    /// and nothing where it can.
    #[test]
    fn a_restart_is_named_where_it_is_due() {
        let on = "metrics_listen = \"127.0.0.1:9153\"\n";
        assert_eq!(waits(on, "metrics_listen = \"\""), ["metrics_listen"]);
        assert_eq!(
            waits(on, "metrics_listen = \"127.0.0.1:9154\""),
            ["metrics_listen"]
        );
        assert!(waits(on, on).is_empty(), "the same address");
        let off = "metrics_listen = \"\"\n";
        assert!(waits(off, on).is_empty(), "a recorder starts at the commit");

        let served = "listen = [\"127.0.0.1:5300\"]\nudp_workers = 2\n";
        assert_eq!(
            waits(served, "listen = [\"127.0.0.1:5300\"]\nudp_workers = 3\n"),
            ["udp_workers"]
        );
        assert!(
            waits(served, "listen = [\"127.0.0.1:5301\"]\nudp_workers = 3\n").is_empty(),
            "a new address takes the new count"
        );
        assert!(
            waits(
                served,
                "listen = [\"127.0.0.1:5300\", \"127.0.0.1:5301\"]\nudp_workers = 2\n"
            )
            .is_empty(),
            "a new address with the count that runs"
        );

        let ten = "clock_grace_minutes = 10\n";
        assert_eq!(
            waits(ten, "clock_grace_minutes = 11"),
            ["clock_grace_minutes"]
        );
        assert!(waits(ten, "clock_grace_minutes = 9").is_empty(), "shorter");
        assert!(waits(ten, ten).is_empty(), "the same window");
    }

    /// The same, against what runs rather than what a revision asked for: the counts that each
    /// bind took, a recorder that did not install, and a bind that failed.
    #[test]
    fn a_restart_is_named_against_what_runs() {
        let a = SocketAddr::from(([127, 0, 0, 1], 5300));
        let b = SocketAddr::from(([127, 0, 0, 1], 5301));
        let running = |metrics: Option<SocketAddr>, udp_workers: &[(SocketAddr, usize)]| {
            tadoru_core::Serving {
                metrics,
                udp_workers: udp_workers.iter().copied().collect(),
                devices: std::collections::BTreeMap::new(),
                clock_grace: std::time::Duration::from_secs(600),
                telemetry: Some(tadoru_core::TelemetryServed::Disk),
            }
        };
        let both = "listen = [\"127.0.0.1:5300\", \"127.0.0.1:5301\"]\n";
        let three = parse(&format!(
            "{both}udp_workers = 3\nmetrics_listen = \"127.0.0.1:9153\""
        ))
        .unwrap();
        assert_eq!(
            three.waits_for_restart(&running(None, &[(a, 2), (b, 3)])),
            ["udp_workers"],
            "one of two addresses runs another count"
        );
        assert!(
            three
                .waits_for_restart(&running(None, &[(b, 3)]))
                .is_empty(),
            "an address whose bind failed is bound at the next commit"
        );
        assert!(
            three.waits_for_restart(&running(None, &[])).is_empty(),
            "a recorder that did not install starts at the next commit"
        );

        // The count of cores moved since the bind, and a restart takes the new one.
        let cores = Workers::PerCore.count();
        let per_core = parse(&format!("{both}udp_workers = 0")).unwrap();
        assert_eq!(
            per_core.waits_for_restart(&running(None, &[(a, cores + 1)])),
            ["udp_workers"]
        );
        assert!(
            per_core
                .waits_for_restart(&running(None, &[(a, cores)]))
                .is_empty()
        );

        let all = parse(&format!(
            "{both}udp_workers = 3\nmetrics_listen = \"\"\nclock_grace_minutes = 11"
        ))
        .unwrap();
        let on = Some(SocketAddr::from(([127, 0, 0, 1], 9153)));
        assert_eq!(
            all.waits_for_restart(&running(on, &[(a, 2)])),
            ["metrics_listen", "udp_workers", "clock_grace_minutes"]
        );
    }

    /// A change of the device of an address that is served names its list, for each of the six
    /// lists and each way: a device added, changed and removed. A new address with a device, the
    /// device that runs, and an address that left name nothing. The device that another list
    /// serves on the same address names nothing either, because the key holds the list.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_new_device_of_a_served_address_waits_for_a_restart() {
        for list in ListenList::ALL {
            let setting = list.setting();
            let at = |entries: &str| format!("{setting} = [{entries}]\n{CERTIFICATE}");
            let served = at("\"127.0.0.1:5353\"");
            let on_lo = at("\"127.0.0.1:5353@lo\"");
            let on_eth = at("\"127.0.0.1:5353@eth0\"");
            assert_eq!(waits(&served, &on_lo), [setting], "{setting}: added");
            assert_eq!(waits(&on_lo, &on_eth), [setting], "{setting}: changed");
            assert_eq!(waits(&on_lo, &served), [setting], "{setting}: removed");
            assert!(waits(&on_lo, &on_lo).is_empty(), "{setting}: the same");
            assert!(
                waits(&served, &at("\"127.0.0.1:5353\", \"127.0.0.1:5354@lo\"")).is_empty(),
                "{setting}: a new address takes its device"
            );
            assert!(
                waits(&on_lo, &at("\"127.0.0.1:5354@eth0\"")).is_empty(),
                "{setting}: the served address left"
            );
        }
        let node = parse("listen = [\"127.0.0.1:5353@lo\"]").unwrap();
        let mut serving = serving_of(&parse("listen = [\"127.0.0.1:5354\"]").unwrap());
        serving.devices = [(
            (ListenList::TlsListen, "127.0.0.1:5353".parse().unwrap()),
            None,
        )]
        .into();
        assert!(
            node.waits_for_restart(&serving).is_empty(),
            "another list served on the same address"
        );
    }

    /// The six DNS listen lists, the words of a refusal of `text`, in full.
    fn refusal(text: &str) -> (Option<String>, String) {
        let error = parse(text).expect_err(text);
        (error.setting, error.problem)
    }

    /// Every list reads every form of an address that it read before entries took a device, and
    /// the writer gives the canonical text of each, written here by hand. The text written reads
    /// back as the same node.
    #[test]
    fn every_listen_list_reads_and_writes_back_as_before() {
        let node = parse(&format!(
            r#"
            listen = ["10.0.0.1", "2001:db8::1", "[2001:db8::2]:53", "[fe80::1%7]:5353", "[fe80::2%0]:53"]
            tls_listen = ["10.0.0.1", "[2001:db8::1]:8853"]
            https_listen = ["10.0.0.1"]
            http_listen = ["10.0.0.1", "[::1]:9053"]
            quic_listen = ["10.0.0.1"]
            http3_listen = ["10.0.0.1", "[2001:db8::1]:8443"]
            {CERTIFICATE}"#
        ))
        .unwrap();
        let raw = raw::Node::from(&node);
        let lists = [
            (raw.listen.clone(), &node.listen),
            (raw.tls_listen.clone(), &node.tls_listen),
            (raw.https_listen.clone(), &node.https_listen),
            (raw.http_listen.clone(), &node.http_listen),
            (raw.quic_listen.clone(), &node.quic_listen),
            (raw.http3_listen.clone(), &node.http3_listen),
        ];
        let wanted: [&[&str]; 6] = [
            &[
                "10.0.0.1:5300",
                "[2001:db8::1]:5300",
                "[2001:db8::2]:53",
                "[fe80::1%7]:5353",
                "[fe80::2]:53",
            ],
            &["10.0.0.1:853", "[2001:db8::1]:8853"],
            &["10.0.0.1:443"],
            &["10.0.0.1:8053", "[::1]:9053"],
            &["10.0.0.1:853"],
            &["10.0.0.1:443", "[2001:db8::1]:8443"],
        ];
        for ((written, entries), wanted) in lists.into_iter().zip(wanted) {
            assert_eq!(written.unwrap(), wanted);
            assert!(entries.iter().all(|entry| entry.device().is_none()));
            let addresses: Vec<String> = entries.iter().map(|e| e.address().to_string()).collect();
            assert_eq!(addresses, wanted);
        }
        let again = Node::validate(raw, Path::new("node.toml")).unwrap();
        assert_eq!(again, node);
    }

    /// The writer of `node.toml` writes each entry of the six lists with its device. No file can
    /// name one in this version, so the fields are set here. Break: write `entry.address()` in
    /// one list.
    #[test]
    fn the_writer_keeps_the_device_of_each_listen_entry() {
        let on = |address: &str, device: &str| {
            ListenEntry::new(
                address.parse().unwrap(),
                Some(tadoru_core::Device::new(device).unwrap()),
            )
        };
        let node = Node {
            listen: vec![on("192.0.2.1:53", "eth0"), at("[2001:db8::1]:53")],
            tls_listen: vec![on("192.0.2.1:853", "vrf-blue")],
            https_listen: vec![on("192.0.2.1:443", "wg0")],
            http_listen: vec![on("[2001:db8::1]:8053", "lo")],
            quic_listen: vec![on("192.0.2.1:853", "br-lan")],
            http3_listen: vec![on("192.0.2.1:443", "eth1")],
            ..Node::default()
        };
        let raw = raw::Node::from(&node);
        assert_eq!(
            raw.listen.unwrap(),
            ["192.0.2.1:53@eth0", "[2001:db8::1]:53"]
        );
        assert_eq!(raw.tls_listen.unwrap(), ["192.0.2.1:853@vrf-blue"]);
        assert_eq!(raw.https_listen.unwrap(), ["192.0.2.1:443@wg0"]);
        assert_eq!(raw.http_listen.unwrap(), ["[2001:db8::1]:8053@lo"]);
        assert_eq!(raw.quic_listen.unwrap(), ["192.0.2.1:853@br-lan"]);
        assert_eq!(raw.http3_listen.unwrap(), ["192.0.2.1:443@eth1"]);
    }

    /// The words of a name that the rule of a device refuses, after its entry.
    const NAME_RULE: &str = "The name of a device holds no /, no :, no @, no white space, no \
                             control character, and no character whose UTF-8 holds the byte 0xA0";

    /// An entry with a device reads in each of the six lists on Linux, and the writer gives it back
    /// with its device. Break: refuse a device again.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_entry_with_a_device_reads_in_each_list() {
        for (list, entry, address, device) in [
            (
                ListenList::Listen,
                "192.0.2.1:53@eth0",
                "192.0.2.1:53",
                "eth0",
            ),
            (
                ListenList::TlsListen,
                "192.0.2.1@vrf-blue",
                "192.0.2.1:853",
                "vrf-blue",
            ),
            (
                ListenList::HttpsListen,
                "192.0.2.1@wg0",
                "192.0.2.1:443",
                "wg0",
            ),
            (
                ListenList::HttpListen,
                "[2001:db8::1]:8053@lo",
                "[2001:db8::1]:8053",
                "lo",
            ),
            (
                ListenList::QuicListen,
                "192.0.2.1:8853@eth0.100",
                "192.0.2.1:8853",
                "eth0.100",
            ),
            (
                ListenList::Http3Listen,
                "fe80::1@eth0",
                "[fe80::1]:443",
                "eth0",
            ),
        ] {
            let setting = list.setting();
            let node = parse(&format!("{setting} = [\"{entry}\"]\n{CERTIFICATE}"))
                .unwrap_or_else(|error| panic!("{setting} {entry}: {error}"));
            let read = node.listen_list(list);
            assert_eq!(read.len(), 1, "{setting}");
            assert_eq!(read[0].address().to_string(), address, "{setting}");
            assert_eq!(
                read[0].device().map(tadoru_core::Device::as_str),
                Some(device)
            );
            let again = Node::validate(raw::Node::from(&node), Path::new("node.toml")).unwrap();
            assert_eq!(again.listen_list(list), read, "{setting}");
            assert_eq!(read[0].to_string(), format!("{address}@{device}"));
        }
    }

    /// On a system that is not Linux, an entry with a device is refused in each of the six lists,
    /// with words that say why and name the address to listen on without it. The words are held on
    /// Linux too, through the argument that names the system. Control: with no device, nothing.
    #[test]
    fn a_device_is_refused_off_linux() {
        for (setting, text, port, address) in [
            ("listen", "192.0.2.1:53@eth0", 5300, "192.0.2.1:53"),
            ("tls_listen", "192.0.2.1@vrf-blue", 853, "192.0.2.1:853"),
            ("https_listen", "192.0.2.1@wg0", 443, "192.0.2.1:443"),
            (
                "http_listen",
                "[2001:db8::1]:8053@lo",
                8053,
                "[2001:db8::1]:8053",
            ),
            ("quic_listen", "192.0.2.1:8853@eth0", 853, "192.0.2.1:8853"),
            ("http3_listen", "192.0.2.1@eth0", 443, "192.0.2.1:443"),
        ] {
            let entry = ListenEntry::parse(text, port).unwrap();
            let device = entry.device().unwrap().as_str().to_owned();
            let wanted = format!(
                "{text:?} names the device \"{device}\", and a listener binds to a device on Linux \
                 alone. Remove the device to listen on {address}"
            );
            let error =
                device_rules(Path::new("node.toml"), setting, text, &entry, false).expect_err(text);
            assert_eq!(
                (error.setting.as_deref(), error.problem.as_str()),
                (Some(setting), wanted.as_str())
            );
            assert!(device_rules(Path::new("node.toml"), setting, text, &entry, true).is_ok());
            let bare = ListenEntry::parse(address, port).unwrap();
            assert!(device_rules(Path::new("node.toml"), setting, address, &bare, false).is_ok());
            #[cfg(not(target_os = "linux"))]
            assert_eq!(
                refusal(&format!("{setting} = [\"{text}\"]\n{CERTIFICATE}")),
                (Some(setting.to_owned()), wanted)
            );
        }
    }

    /// The rules of a listener apply to an entry with a device, with the words of an entry with
    /// none: a wildcard, a mapped address, port zero, and one address named twice in one list
    /// whatever the devices, and in two lists of one transport. An address with a scope and a
    /// device is refused. A TCP list and a UDP list take one address and port with two devices.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_rules_of_a_listener_apply_to_an_entry_with_a_device() {
        for (with, without) in [
            (r#"["0.0.0.0:53@eth0"]"#, r#"["0.0.0.0:53"]"#),
            (r#"["[::]:53@eth0"]"#, r#"["[::]:53"]"#),
            (
                r#"["[::ffff:192.0.2.1]:53@eth0"]"#,
                r#"["[::ffff:192.0.2.1]:53"]"#,
            ),
            (r#"["192.0.2.1:0@eth0"]"#, r#"["192.0.2.1:0"]"#),
            (
                r#"["192.0.2.1:53@eth0", "192.0.2.1:53@eth1"]"#,
                r#"["192.0.2.1:53", "192.0.2.1:53"]"#,
            ),
        ] {
            assert_eq!(
                refusal(&format!("listen = {with}")),
                refusal(&format!("listen = {without}")),
                "{with}"
            );
        }
        assert_eq!(
            refusal(&format!(
                "listen = [\"192.0.2.1:853@eth0\"]\ntls_listen = [\"192.0.2.1:853@eth1\"]\n\
                 {CERTIFICATE}"
            )),
            (
                Some("tls_listen".to_owned()),
                "192.0.2.1:853 is also in listen, and one TCP port serves one protocol".to_owned()
            )
        );
        let node = parse(&format!(
            "tls_listen = [\"192.0.2.1:853@eth0\"]\nquic_listen = [\"192.0.2.1:853@eth1\"]\n\
             {CERTIFICATE}"
        ))
        .unwrap();
        assert_eq!(
            node.tls_listen()[0].address(),
            node.quic_listen()[0].address()
        );
        assert_eq!(
            refusal("listen = [\"[fe80::1%7]:53@eth0\"]"),
            (
                Some("listen".to_owned()),
                "\"[fe80::1%7]:53@eth0\" names the scope %7 and the device \"eth0\". The scope of \
                 an address names a device too, so write one of them"
                    .to_owned()
            )
        );
    }

    /// The name of a device is read after its address and before the rules of a listener, and each
    /// name that the rule refuses gives words of its own, in full. A text that is not an address
    /// gives the words of an address first.
    #[test]
    fn a_name_that_is_no_device_is_refused_with_its_words() {
        let not_an_address = |text: &str| {
            format!(
                "{text:?} is not an address. Write an IP address, with a port after it or left \
                 out to use 5300. A name is not accepted, because resolving one needs the \
                 resolver this file configures"
            )
        };
        let character = |text: &str, name: &str, character: &str| {
            format!("{text:?} names the device {name:?}, which holds {character}. {NAME_RULE}")
        };
        for (list, words) in [
            (r#"["dns.example@a/b"]"#, not_an_address("dns.example@a/b")),
            (
                r#"["0.0.0.0:53@a/b"]"#,
                character("0.0.0.0:53@a/b", "a/b", "'/'"),
            ),
            (
                r#"["192.0.2.1:53@eth0:1"]"#,
                character("192.0.2.1:53@eth0:1", "eth0:1", "':'"),
            ),
            (
                r#"["192.0.2.1:53@à"]"#,
                character("192.0.2.1:53@à", "à", "'à'"),
            ),
            (
                r#"["192.0.2.1:53@eth0@x"]"#,
                character("192.0.2.1:53@eth0@x", "eth0@x", "'@'"),
            ),
            (
                r#"["192.0.2.1:53@"]"#,
                "\"192.0.2.1:53@\" names no device after @. Write the name of a device after @, \
                 or remove the @"
                    .to_owned(),
            ),
            (
                r#"["192.0.2.1:53@.."]"#,
                "\"192.0.2.1:53@..\" names the device \"..\", and no device is named . or .."
                    .to_owned(),
            ),
            (
                r#"["192.0.2.1:53@abcdefghijklmnop"]"#,
                "\"192.0.2.1:53@abcdefghijklmnop\" names the device \"abcdefghijklmnop\", which \
                 is 16 bytes. The name of a device is 15 bytes at most"
                    .to_owned(),
            ),
        ] {
            assert_eq!(
                refusal(&format!("listen = {list}")),
                (Some("listen".to_owned()), words),
                "{list}"
            );
        }
    }

    /// A control character in a refused name reaches the words escaped, never as it is.
    #[test]
    fn a_refused_device_shows_its_control_characters_escaped() {
        let (_, words) = refusal("listen = [\"192.0.2.1:53@a\\u0007b\\nc\"]");
        assert_eq!(
            words,
            format!(
                "\"192.0.2.1:53@a\\u{{7}}b\\nc\" names the device \"a\\u{{7}}b\\nc\", which holds \
                 '\\u{{7}}'. {NAME_RULE}"
            )
        );
        assert!(!words.chars().any(char::is_control), "{words:?}");
    }

    /// The doors and the responder of ACME take no device: an entry with one is not an address
    /// there, as before.
    #[test]
    fn the_doors_take_no_device() {
        for (setting, port) in [
            ("console_listen", 5343),
            ("api_listen", 8453),
            ("acme_http_listen", 80),
        ] {
            let text = "127.0.0.1:9443@lo";
            let (named, words) = refusal(&format!("{setting} = [\"{text}\"]\n{CERTIFICATE}"));
            assert_eq!(named.as_deref(), Some(setting));
            assert!(
                words.starts_with(&format!("{text:?} is not an address")),
                "{setting}: {words}"
            );
            assert!(
                words.contains(&format!("to use {port}")),
                "{setting}: {words}"
            );
        }
    }

    /// The forms that the lists refused before entries took a device give the same words, in
    /// full: a named scope, a scope with no port, a bare scope, brackets with no port, and white
    /// space around the entry or in its name.
    #[test]
    fn the_refusals_of_an_address_keep_their_words() {
        for (text, words) in [
            ("[fe80::1%eth0]:53", None),
            ("fe80::1%7", None),
            ("[fe80::1%7]", None),
            ("[2001:db8::1]", None),
            (" 10.0.0.1", None),
            ("10.0.0.1 ", None),
            ("10.0.0.1:99999", None),
            (
                "10.0.0.1:53@eth0 ",
                Some(
                    "\"10.0.0.1:53@eth0 \" names the device \"eth0 \", which holds ' '. The name \
                     of a device holds no /, no :, no @, no white space, no control character, \
                     and no character whose UTF-8 holds the byte 0xA0",
                ),
            ),
        ] {
            let wanted = words.map_or_else(
                || {
                    format!(
                        "{text:?} is not an address. Write an IP address, with a port after it \
                         or left out to use 853. A name is not accepted, because resolving one \
                         needs the resolver this file configures"
                    )
                },
                str::to_owned,
            );
            assert_eq!(
                refusal(&format!("tls_listen = [\"{text}\"]\n{CERTIFICATE}")),
                (Some("tls_listen".to_owned()), wanted),
                "{text:?}"
            );
        }
    }
}
