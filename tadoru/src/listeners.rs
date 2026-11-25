//! The listeners, and how a new generation changes them.
//!
//! A snapshot swap cannot change a socket. So the listeners are reconciled
//! instead: compare what is running with what the new snapshot asks for, and
//! change the difference.
//!
//! The order is what makes it safe. Binding happens **before** the generation is published, in
//! [`Listeners::bind_checked`], which the configuration write path calls as its preflight.
//! Publishing is a pointer write. Serving is handing an already-bound socket to a task. Only the
//! first of the three can fail, and when it does, nothing has changed.
//!
//! The certificate of the TLS listeners follows the same order. The preflight builds the TLS
//! configuration, which can fail, and the commit swaps one pointer that every TLS listener reads
//! per handshake.
//!
//! This lives in the binary because the binary owns the runtime and because
//! `config` must not depend on `server`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use config::Snapshot;
use pipeline::DnsService;
use tadoru_core::Transport;
use tokio::task::JoinHandle;

use crate::certificates;

mod console_http3;
mod device;
mod dns_leases;
mod gate;
mod help;
mod self_signed;
mod watch;

use dns_leases::{DnsLeases, Hold, Lease, Leased};

pub(crate) use console_http3::CLOSE_FLUSH;
pub(crate) use device::watch_devices;
pub(crate) use self_signed::watch as watch_self_signed;
pub(crate) use watch::watch_certificates;

/// What a listener answers: plain DNS on UDP and TCP, DNS over TLS, DNS over HTTPS, plain HTTP
/// from a proxy, plain HTTP from a proxy on `doh.sock`, DNS over QUIC, DNS over HTTPS on HTTP/3,
/// or the management API on a door of `api_listen` or `console_listen`.
///
/// Part of the key of a running listener. The configuration refuses one address and port in
/// two lists of one revision, but a revision can move an address from one list to another.
/// The address alone would then read as served, and the new kind would never be bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Kind {
    Plain,
    Tls,
    Https,
    /// Plain HTTP on an address of `http_listen`, of `acme_http_listen`, or of both. One socket
    /// serves the address in each of the three modes, so a revision that moves it between them
    /// binds nothing.
    Http,
    Socket,
    Quic,
    Http3,
    /// A door of `api_listen`.
    Api,
    /// A door of `console_listen`, which serves the console files beside the API in a build with
    /// the feature `console`.
    Console,
    /// The UDP door of an address of `console_listen`, over HTTP/3, where `console_http3` is on.
    ConsoleHttp3,
}

/// The key of `doh.sock` among the running listeners. A socket has no address, and there is one
/// of it, so its kind alone says which listener it is.
const SOCKET_KEY: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);

/// The sockets of one listener, bound and serving nothing yet.
enum Sockets {
    Plain {
        udp: server::udp::Bound,
        tcp: server::tcp::Bound,
        /// How many UDP workers the bind took, which the address keeps while it is served.
        workers: usize,
    },
    Tls(server::tcp::Bound),
    Https(server::tcp::Bound),
    Http(server::tcp::Bound),
    Socket(server::https::SocketBound),
    Quic(server::quic::Bound),
    Http3(server::quic::Bound),
    /// A door of the API.
    Door(TcpDoor, api::tcp::Bound),
    /// The UDP door of an address of `console_listen`.
    ConsoleHttp3(api::quic::Bound),
}

/// A door of the API that the listener set binds: one of `api_listen` or of `console_listen`. Its
/// own type rather than [`api::Door`], which also names the socket, which this set never binds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TcpDoor {
    Api,
    Console,
}

impl TcpDoor {
    /// The kind of the running listener of this door.
    fn kind(self) -> Kind {
        match self {
            Self::Api => Kind::Api,
            Self::Console => Kind::Console,
        }
    }

    /// The door that the router of this door serves as.
    fn api(self) -> api::Door {
        match self {
            Self::Api => api::Door::Api,
            Self::Console => api::Door::Console,
        }
    }

    /// The name of this door in the log.
    fn name(self) -> &'static str {
        match self {
            Self::Api => "API",
            Self::Console => "console",
        }
    }
}

/// One address, bound and serving nothing yet.
struct Prepared {
    address: SocketAddr,
    sockets: Sockets,
    /// The device that the sockets were bound to: that of the entry of a DNS listen list, and
    /// `None` for no device and for every other listener.
    device: Option<tadoru_core::Device>,
}

impl Prepared {
    fn kind(&self) -> Kind {
        match self.sockets {
            Sockets::Plain { .. } => Kind::Plain,
            Sockets::Tls(_) => Kind::Tls,
            Sockets::Https(_) => Kind::Https,
            Sockets::Http(_) => Kind::Http,
            Sockets::Socket(_) => Kind::Socket,
            Sockets::Quic(_) => Kind::Quic,
            Sockets::Http3(_) => Kind::Http3,
            Sockets::Door(door, _) => door.kind(),
            Sockets::ConsoleHttp3(_) => Kind::ConsoleHttp3,
        }
    }
}

/// The certificate that the check half of the preflight built, for the bind half of the same
/// snapshot. Opaque outside this module.
pub(crate) struct Built(Certificate);

/// What the commit does to the certificate the TLS listeners serve.
enum Certificate {
    /// The revision names no files, so no TLS listener runs after it.
    Unnamed,
    /// No preflight read the files of this revision, so the commit leaves the certificate and its
    /// problem as they are. Only a commit whose candidate belongs to another revision gets this.
    /// Review found that `Same` there cleared a refused read of the files that nothing had
    /// repeated.
    Unread,
    /// The preflight read the files of the revision. `read` is what it saw, and `ready` what
    /// it built of them. The commit decides under its locks whether to install `ready`:
    /// not where the password
    /// of a PKCS #12 file moved since the read, nor where a newer read of the same source wrote
    /// since. Where the content that serves is the one it read, nothing is installed, so the
    /// sessions and ticket keys stay, and no client pays a full handshake for a revision that
    /// changed something else.
    Read {
        read: watch::FilesRead,
        ready: Box<Ready>,
    },
    /// The certificate comes from ACME, for these entries. Where the entries are the ones served,
    /// what serves stays. Otherwise every slot empties, and the listeners refuse every handshake
    /// until an order for the new entries finishes.
    Acme(AcmeEntries),
    /// The certificate that the server makes (`tls_self_signed`): the names of the check half, or
    /// what the bind half chose.
    SelfSigned(self_signed::Plan),
}

/// What a preflight built of the files that it read, which its commit can install.
struct Ready {
    validity: tadoru_core::Validity,
    leaf: rustls::pki_types::CertificateDer<'static>,
    configurations: Configurations,
    /// The certificates of a PKCS #12 file left off its chain, logged once this serves.
    notes: Vec<config::pkcs12::LeftOut>,
}

/// What a kept certificate says in the health where the password of its PKCS #12 file changed
/// while a revision landed: after the preflight of the revision, or after the try of the password.
const PASSWORD_MOVED: &str = "the password of tls_pkcs12_file changed while a revision landed. The \
                              next read takes it";

/// The revision and the source generation that a change of the password looked at, and whether
/// that revision reads a PKCS #12 file. The reload after its commit compares them with those of
/// now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Under {
    revision: u64,
    generation: u64,
    pkcs12: bool,
}

/// The ACME entries a certificate belongs to: the names and the directory. A change of either asks
/// for another certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AcmeEntries {
    names: Vec<String>,
    directory: String,
}

/// The TLS configurations of one certificate: one each for DoT, DoH, the doors of the API, DoQ and
/// DoH3. They differ in ALPN, and the doors and the two of QUIC take TLS 1.3 alone. Each has its
/// own store of sessions (DoT and DoH) or its own ticket keys (the doors and QUIC), so no session
/// of one listener resumes on another.
struct Configurations {
    dot: Arc<server::tls::Config>,
    doh: Arc<server::tls::Config>,
    /// The doors of `api_listen` and `console_listen`, which share it.
    management: Arc<rustls::ServerConfig>,
    quic: Quic,
}

/// The three QUIC configurations of one certificate, in the form quinn takes: DoQ and DoH3, which
/// share their ticket keys, and the UDP doors of the console, with a ticketer of their own.
#[derive(Clone)]
struct Quic {
    doq: Arc<quinn::crypto::rustls::QuicServerConfig>,
    http3: Arc<quinn::crypto::rustls::QuicServerConfig>,
    doors: Arc<quinn::crypto::rustls::QuicServerConfig>,
}

impl Quic {
    /// The configuration an endpoint of `protocol` serves.
    fn of(&self, protocol: server::quic::Protocol) -> Arc<quinn::crypto::rustls::QuicServerConfig> {
        match protocol {
            server::quic::Protocol::Doq => self.doq.clone(),
            server::quic::Protocol::Http3 => self.http3.clone(),
        }
    }
}

impl Configurations {
    /// Every configuration from one key. The key passed the checks of `certificates.rs`, so what
    /// fails here is rustls itself. DoQ and DoH3 share one set of ticket keys.
    fn of(key: rustls::sign::CertifiedKey) -> Result<Self, String> {
        let failed = |error: rustls::Error| format!("cannot build the TLS configuration: {error}");
        let keys = server::quic::TicketKeys::new();
        let quic = |protocol| {
            server::quic::crypto_with(key.clone(), protocol, &keys)
                .map_err(|error| format!("cannot build the QUIC TLS configuration: {error}"))
        };
        Ok(Self {
            dot: Arc::new(server::tls::server_config(key.clone()).map_err(failed)?),
            doh: Arc::new(server::https::server_config(key.clone()).map_err(failed)?),
            management: Arc::new(api::tls::server_config(key.clone()).map_err(failed)?),
            quic: Quic {
                doq: quic(server::quic::Protocol::Doq)?,
                http3: quic(server::quic::Protocol::Http3)?,
                doors: api::tls::quic_config(key.clone()).map_err(|error| {
                    format!("cannot build the QUIC TLS configuration of the doors: {error}")
                })?,
            },
        })
    }
}

/// The pointers the encrypted listeners read per handshake.
#[derive(Clone)]
struct Lives {
    dot: server::tls::Live,
    doh: server::tls::Live,
    management: api::tls::Live,
}

/// What one preflight bound and built, for the commit of its revision.
struct Candidate {
    revision: u64,
    sockets: Vec<Prepared>,
    certificate: Certificate,
}

/// What the four encrypted transports serve, and the generation of its source, under one lock.
///
/// Every writer of the slots takes this lock: a revision, the watch of the files, and the ACME
/// task. A revision that changes the source of the certificate or its entries adds one to
/// the generation. A writer that read the generation before slow work checks it here before it
/// writes, so a result of an old source never overwrites the certificate of a newer one.
/// The accept loops do not take this lock.
#[derive(Default)]
struct Slots {
    served: Option<Served>,
    generation: u64,
    /// The source the generation belongs to.
    source: Option<SourceKey>,
    /// A generation of the certificate that the server makes, which a commit wrote and could not
    /// make the one that serves, for the renewal task. Kept here, under the source generation, so
    /// the task takes it out under the slots alone.
    deferred: Option<self_signed::Deferred>,
}

/// What names a source of the certificate: the two PEM paths, the PKCS #12 path, or the ACME
/// entries. A change of the password of the PKCS #12 file is no new source: the generation of the
/// secret guards it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SourceKey {
    Files {
        certificate: std::path::PathBuf,
        key: std::path::PathBuf,
    },
    Pkcs12 {
        file: std::path::PathBuf,
    },
    Acme(AcmeEntries),
    /// The certificate that the server makes, for these names. A change of the names is a new
    /// source generation, so a renewal for the old names is stale.
    SelfSigned(crate::self_signed::names::Names),
}

impl SourceKey {
    /// The source that `node` names, or `None` where it names neither.
    fn of(node: &config::Node) -> Option<Self> {
        match node.certificate_source()? {
            config::CertificateSource::Files(files) => Some(Self::Files {
                certificate: files.certificate().to_path_buf(),
                key: files.private_key().to_path_buf(),
            }),
            config::CertificateSource::Pkcs12(file) => Some(Self::Pkcs12 {
                file: file.to_path_buf(),
            }),
            config::CertificateSource::Acme(acme) => Some(Self::Acme(AcmeEntries {
                names: acme.names().to_vec(),
                directory: acme.directory().to_owned(),
            })),
            config::CertificateSource::SelfSigned => Some(Self::SelfSigned(
                crate::self_signed::names::Names::of_node(node),
            )),
        }
    }
}

/// What the TLS listeners serve now: a certificate, or an empty slot while ACME has not finished
/// its first order.
struct Served {
    /// The certificate that serves, or `None` while every slot is empty.
    current: Option<Current>,
    /// The ACME entries of the revision that serves, or `None` where the certificate comes from
    /// files.
    acme: Option<AcmeEntries>,
    /// Why the last ACME order of these entries failed. `None` after an order that served, and
    /// for new entries.
    acme_problem: Option<String>,
    /// The pointers every TLS and HTTPS listener reads per handshake. A change of certificate is
    /// a store here, and no listener restarts for it.
    lives: Lives,
    /// The QUIC configurations of this certificate, which an endpoint that starts later serves.
    /// `None` while every slot is empty.
    quic: Option<Quic>,
    /// The QUIC endpoints that run. quinn holds its configuration inside the endpoint and reads
    /// no pointer, so a change of certificate installs on each of them.
    endpoints: Vec<server::quic::Live>,
    /// The UDP doors of the console that run, by address, which a change of certificate installs
    /// on too.
    doors: std::collections::BTreeMap<SocketAddr, api::quic::Live>,
    /// A test holds the publish here, before the first QUIC endpoint takes the certificate.
    #[cfg(test)]
    gate: Option<std::sync::mpsc::Receiver<()>>,
    /// What the slots serve of the certificate that the server makes, where that is the source.
    self_signed: Option<self_signed::Signed>,
    /// The PKCS #12 file whose first certificate waits for a read with the password of now,
    /// because the password moved before the commit of its revision and nothing served before.
    /// The watch reads it, and its store makes the first `Current`.
    awaiting: Option<watch::Awaiting>,
}

/// The certificate that serves.
struct Current {
    /// The digest of the files it came from, which the next preflight and each read of the watch
    /// compare.
    content: [u8; 32],
    /// The certificate file of the revision that serves it, for the health report.
    file: std::path::PathBuf,
    /// When its leaf starts and expires.
    validity: tadoru_core::Validity,
    /// The leaf, which the discovery part of the health report checks for the name and the
    /// addresses.
    leaf: rustls::pki_types::CertificateDer<'static>,
    /// Why the last read of the watch failed. `None` after a read that worked.
    problem: Option<String>,
    /// What the watch of the files knows of them. The default for a certificate from ACME, which
    /// the watch does not read.
    watch: watch::Watch,
}

impl Served {
    /// Slots that hold nothing yet, for listeners that start before the first certificate.
    fn empty(acme: Option<AcmeEntries>) -> Self {
        Self {
            current: None,
            acme,
            acme_problem: None,
            lives: Lives {
                dot: Arc::new(arc_swap::ArcSwapOption::empty()),
                doh: Arc::new(arc_swap::ArcSwapOption::empty()),
                management: Arc::new(arc_swap::ArcSwapOption::empty()),
            },
            quic: None,
            endpoints: Vec::new(),
            doors: std::collections::BTreeMap::new(),
            #[cfg(test)]
            gate: None,
            self_signed: None,
            awaiting: None,
        }
    }

    /// Serve `configurations` on all four transports and the doors, in turn: DoT, DoH, the doors,
    /// then each QUIC endpoint. No call here waits on another task, so a handshake that starts
    /// after this returns gets the new certificate on every listener.
    fn store(&mut self, configurations: Configurations) {
        // The gauges of stored sessions follow the configurations that serve.
        configurations.dot.serve();
        configurations.doh.serve();
        self.lives.dot.store(Some(configurations.dot));
        self.lives.doh.store(Some(configurations.doh));
        self.lives.management.store(Some(configurations.management));
        self.quic = Some(configurations.quic);
        self.install_quic();
    }

    /// Empty every slot, in the same order as [`Served::store`]. Every new handshake then fails
    /// until a certificate is stored.
    fn clear(&mut self) {
        self.lives.dot.store(None);
        self.lives.doh.store(None);
        server::tls::clear_sessions();
        self.lives.management.store(None);
        self.quic = None;
        self.current = None;
        self.install_quic();
    }

    /// Install what [`Served::quic`] holds on every endpoint.
    fn install_quic(&mut self) {
        #[cfg(test)]
        if let Some(gate) = self.gate.take() {
            let _ = gate.recv();
        }
        let quic = self.quic.clone();
        for endpoint in &mut self.endpoints {
            endpoint.install(quic.as_ref().map(|quic| quic.of(endpoint.protocol())));
        }
        for door in self.doors.values_mut() {
            door.install(quic.as_ref().map(|quic| Arc::clone(&quic.doors)));
        }
    }
}

/// One address that is being served.
struct Running {
    /// Aborting these stops every listener but a door. A `JoinHandle` rather than a channel,
    /// because such a listener has nothing to say when it is asked to stop and the sockets close
    /// with the task. A door gets its stop instead, its handle is dropped, and its task ends on its
    /// own after the drain.
    tasks: Vec<JoinHandle<()>>,
    /// The endpoint of a QUIC listener, closed with the no-error code of its protocol before its
    /// tasks are aborted. A client then learns at once that the connection ended, rather than at
    /// its idle timeout.
    quic: Option<(server::quic::Listening, server::quic::Protocol)>,
    /// The stop of a door, which is not aborted. Its task closes the listening socket, gives each
    /// open connection the bounded graceful shutdown of `api::tcp`, and ends on its own, so the
    /// answer to a request in flight still arrives.
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    /// How many UDP workers a plain listener runs, as its bind took them. `None` for every other
    /// kind. A revision with another `udp_workers` leaves it, so this is what `Serving` reads.
    udp_workers: Option<usize>,
    /// The device that the sockets were bound to, as the bind took it, `None` for none. A
    /// revision with another device leaves it, so this is what `Serving` reads too.
    device: Option<tadoru_core::Device>,
    /// What the watch of the devices last saw of the sockets of this bind, which a new bind of the
    /// same address starts again.
    seen: device::Seen,
    /// The handles on the sockets of a listener of DNS, which a revision sets options on. Weak,
    /// because a handle keeps its socket open: the task that serves holds the strong one, so the
    /// sockets close when it ends, however it ends.
    handles: Handles,
    /// The ids of the leases of its tasks in the list of DNS listeners, which a revision that
    /// drops it withdraws before it aborts them. Empty for a listener that holds none.
    leases: Vec<u64>,
}

/// The handles on the sockets of one running listener.
/// Empty for `doh.sock`, the ACME responder and the doors, whose sockets take no option of a
/// revision.
#[derive(Default)]
struct Handles {
    /// One per UDP worker of a plain address, or the one socket of a QUIC endpoint.
    udp: Vec<server::handle::WeakUdp>,
    /// The listening socket of a plain, DoT, DoH or HTTP address.
    tcp: Option<server::handle::WeakTcp>,
}

impl Handles {
    /// The weak handles of `sockets`, taken before the listener owns them.
    fn of(sockets: &Sockets) -> Self {
        match sockets {
            Sockets::Plain { udp, tcp, .. } => Self {
                udp: udp
                    .handles()
                    .iter()
                    .map(|handle| handle.downgrade())
                    .collect(),
                tcp: Some(tcp.handle().downgrade()),
            },
            Sockets::Tls(tcp) | Sockets::Https(tcp) | Sockets::Http(tcp) => Self {
                udp: Vec::new(),
                tcp: Some(tcp.handle().downgrade()),
            },
            Sockets::Quic(udp) | Sockets::Http3(udp) => Self {
                udp: vec![udp.handle().downgrade()],
                tcp: None,
            },
            Sockets::Socket(_) | Sockets::Door(..) | Sockets::ConsoleHttp3(_) => Self::default(),
        }
    }
}

/// The options of the sockets of the listeners of DNS that a revision asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SocketOptions {
    backlog: u32,
    buffers: server::handle::Buffers,
}

impl SocketOptions {
    fn of(node: &config::Node) -> Self {
        Self {
            backlog: node.tcp_backlog(),
            buffers: server::handle::Buffers {
                receive: node.udp_receive_buffer_bytes(),
                send: node.udp_send_buffer_bytes(),
            },
        }
    }

    /// Whether the buffer of `direction` differs from `before`.
    fn changed(self, before: Self, direction: server::handle::Direction) -> bool {
        self.buffers.of(direction) != before.buffers.of(direction)
    }
}

impl Handles {
    /// Set what `now` changes from `before` on each socket whose task still serves, with the
    /// warning lines of every worker that got another outcome than the ones before it, and the
    /// gauge of `address`. A handle is upgraded for the call alone, so no socket outlives its task
    /// for it.
    fn apply(&self, address: SocketAddr, now: SocketOptions, before: SocketOptions) {
        if server::handle::Direction::BOTH
            .into_iter()
            .any(|direction| now.changed(before, direction))
        {
            let live: Vec<server::handle::Udp> = self
                .udp
                .iter()
                .filter_map(server::handle::WeakUdp::upgrade)
                .collect();
            let applied: Vec<server::handle::Applied> = live
                .iter()
                .map(|handle| {
                    server::handle::Direction::BOTH.map(|direction| {
                        now.changed(before, direction).then(|| {
                            server::handle::Outcome::of(
                                handle.apply_buffer(direction, now.buffers.of(direction)),
                            )
                        })
                    })
                })
                .collect();
            server::handle::warn_buffers(address, &applied);
            if let Some(first) = live.first() {
                first.publish_buffers(address);
            }
        }
        if now.backlog != before.backlog
            && let Some(handle) = self.tcp.as_ref().and_then(server::handle::WeakTcp::upgrade)
            && let Err(error) = handle.set_backlog(now.backlog)
        {
            tracing::warn!(%address, %error, "the backlog did not change, and keeps its value");
        }
    }

    /// Set the gauge of `address` from the first UDP socket whose task still serves, which speaks
    /// for the workers of the address. The handle lives for the call alone.
    fn publish_buffers(&self, address: SocketAddr) {
        if let Some(first) = self.udp.iter().find_map(server::handle::WeakUdp::upgrade) {
            first.publish_buffers(address);
        }
    }
}

/// What the bind of `sockets` set on the buffers of each UDP socket, which the commit that serves
/// them reports. Empty for a listener with no UDP socket.
fn applied_of(sockets: &Sockets) -> Vec<server::handle::Applied> {
    match sockets {
        Sockets::Plain { udp, .. } => udp.applied().to_vec(),
        Sockets::Quic(udp) | Sockets::Http3(udp) => vec![udp.applied().clone()],
        _ => Vec::new(),
    }
}

/// The line of a backlog above `net.core.somaxconn`, which a commit writes where its backlog is
/// new: at the first commit, and at each that changes it. `None` where it needs none.
fn backlog_line(
    before: Option<SocketOptions>,
    now: SocketOptions,
    somaxconn: Option<u32>,
) -> Option<String> {
    if before.is_some_and(|before| before.backlog == now.backlog) {
        return None;
    }
    server::handle::backlog_warning(now.backlog, somaxconn)
}

/// The certificate parts of `report`, from the leaf that `served` serves, or `None` where none
/// serves.
fn fit_of(
    served: Option<&Served>,
    report: &tadoru_core::DiscoveryReport,
) -> Option<tadoru_core::CertificateFit> {
    served
        .and_then(|served| served.current.as_ref())
        .and_then(|current| certificates::fit(&current.leaf, report))
}

/// The file the health report names for a certificate from ACME, under the state root.
const ACME_CURRENT: &str = "pki/acme/current";

/// The hooks of the DNS-01 records that the renewal module builds over the command applier and the
/// query path: the place of a record, the channel of its changes, the name servers of its zone, and
/// the probe of one of them.
pub(crate) type Dns01Hooks = (
    Arc<dyn acme::run::Dns01Place>,
    Arc<dyn acme::run::Dns01Submit>,
    Arc<dyn acme::run::Dns01NameServers>,
    Arc<dyn acme::run::Dns01Probe>,
);

/// The table of the TLS-ALPN-01 challenges, as the renewal task fills and empties it. Each change
/// copies the table, so a ClientHello reads a whole one.
struct ChallengeTable(server::tls::Challenges);

impl acme::run::TlsAlpnInsert for ChallengeTable {
    fn insert(
        &self,
        name: &str,
        certificate: Vec<u8>,
        key: Vec<u8>,
    ) -> Result<(), acme::run::TlsAlpnInsertError> {
        let config = server::tls::challenge_config(
            certificate.into(),
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.into()),
        )?;
        let config = Arc::new(config);
        self.0.rcu(|table| {
            let mut table = HashMap::clone(table);
            table.insert(name.to_owned(), Arc::clone(&config));
            table
        });
        Ok(())
    }
}

impl acme::run::TlsAlpnRemove for ChallengeTable {
    fn remove(&self, name: &str) {
        self.0.rcu(|table| {
            let mut table = HashMap::clone(table);
            table.remove(name);
            table
        });
    }
}

/// The publish of an issued certificate under the source generation.
impl acme::run::Publish for Listeners {
    fn publish(
        &self,
        generation: u64,
        issuance: &acme::run::Issuance,
        write: &mut dyn FnMut() -> Result<(), acme::store::StoreError>,
    ) -> Result<bool, acme::run::PublishError> {
        // Built from the bytes before the lock, so the write to the store runs only after the check
        // of the generation.
        let loaded = certificates::issued(&issuance.chain, &issuance.key)
            .map_err(acme::run::PublishError::Unservable)?;
        self.publish_issued(generation, loaded, ACME_CURRENT.into(), write)
    }
}

/// The listeners this server runs.
pub struct Listeners {
    max_udp_payload: u16,
    /// What the last preflight bound, and which revision it was bound for.
    ///
    /// One slot, not a map. The write path preflights and commits one command
    /// with its lock held, so there is never a second candidate waiting. What
    /// can be left here is a candidate whose command was refused **after** its
    /// preflight, and the next preflight drops it, which is what gives its ports
    /// back. Found by review: a map keyed by revision held those sockets until
    /// some later revision happened to commit.
    prepared: Mutex<Option<Candidate>>,
    running: Mutex<HashMap<(Kind, SocketAddr), Running>>,
    /// The certificate of the TLS listeners, if a revision named one.
    ///
    /// Written by the commit alone, so the preflight that compares against it and the commit
    /// that replaces it see the same value: the write path holds its lock across both.
    certificate: Mutex<Slots>,
    /// What the health report reads about the certificate, which every change above writes.
    /// Empty while no revision names the files.
    report: Arc<ArcSwap<Vec<tadoru_core::CertificateReport>>>,
    /// The discovery part of the health report: what each commit knows, with the certificate parts
    /// that every change of certificate writes again, because a certificate changes without a
    /// revision.
    discovery: Arc<ArcSwap<tadoru_core::DiscoveryReport>>,
    /// Each served listener whose sockets do not hold the device of their name, for the health
    /// answer. Each pass of the watch of the devices and each commit write it, under the lock of
    /// `running`.
    device_report: Arc<ArcSwap<Vec<tadoru_core::DeviceFault>>>,
    /// The tokens of the pending HTTP-01 challenges, which the ACME task writes and the responder
    /// reads.
    http01: acme::responder::Http01Tokens,
    /// The configurations of the pending TLS-ALPN-01 challenges, by server name, which the ACME
    /// task writes and the DoT and DoH listeners read per ClientHello.
    challenges: server::tls::Challenges,
    /// What the HTTP listeners read from the configuration: the path, the client header and the
    /// proxies believed. Every commit stores its revision's, so no HTTP listener restarts for it.
    http: server::https::LiveHttp,
    /// The three waits of a TCP or TLS connection, which each one reads at its accept. Every
    /// commit stores its revision's, so a revision applies to the next connection.
    waits: server::tcp::LiveWaits,
    /// The options of the sockets that the last commit applied, which the next one compares with
    /// its own to know what it changes on the sockets that serve. `None` before the first commit.
    options: Mutex<Option<SocketOptions>>,
    /// The device that the revision in force asks for each entry of the six DNS listen lists, which
    /// each commit writes under the lock of `running`. Its probe passed, so a later revision does
    /// not probe it again. Never
    /// lock `running` while this is locked.
    asked: Mutex<
        std::collections::BTreeMap<
            (tadoru_core::ListenList, SocketAddr),
            Option<tadoru_core::Device>,
        >,
    >,
    /// What each plain HTTP address served after the last commit, which the next one compares
    /// with its own to say which served address changed its mode.
    modes: Mutex<std::collections::BTreeMap<SocketAddr, server::https::plain::Mode>>,
    /// The runtime root, where `doh.sock` is.
    runtime_dir: std::path::PathBuf,
    /// Where listener tasks are started.
    ///
    /// Held rather than taken from the ambient runtime, because the caller is the
    /// configuration write path: it runs on the watcher's thread, or on the
    /// thread that started the server, and neither is inside the runtime.
    runtime: tokio::runtime::Handle,
    /// Told when a listener stops on its own, which is a failure of the promise
    /// the server makes rather than an ordinary event.
    stopped: tokio::sync::mpsc::UnboundedSender<String>,
    /// Whether a certificate serves now, which every change of certificate writes and the
    /// designation reads.
    serves: Arc<std::sync::atomic::AtomicBool>,
    /// What the doors of the API serve with, which [`Listeners::serve_doors`] sends once. The start
    /// commits its first revision before the API exists, so a door bound by that commit waits
    /// here, and the kernel holds its first clients meanwhile. Behind an `Arc`, so a door holds
    /// the read lock of the channel for the copy of a pointer alone.
    api: tokio::sync::watch::Sender<Option<Arc<api::ApiState>>>,
    /// The places that every UDP door of the console shares, for the life of the process, so a
    /// door that drains still holds its places while a new one serves.
    udp_places: api::quic::Places,
    /// The places that every DoQ and DoH3 listener shares, for the life of the process, so a
    /// listener that a revision retires still holds the places of its connections until quinn
    /// drops them, while a new one serves.
    quic_places: server::quic::Places,
    /// The DNS listeners that serve now, for the rule of the target of the DNS client.
    /// Each task that serves DNS holds its lease.
    dns: Arc<DnsLeases>,
    /// The secrets of the node, for the password of a PKCS #12 file. The secret task writes them,
    /// and each read of the file takes the password and its generation from here.
    secrets: Arc<crate::secrets::SecretBook>,
    /// One read of a PKCS #12 file at a time.
    pkcs12: gate::Gate,
    /// The certificate that the server makes: its store and its renewal task.
    self_signed: self_signed::Maker,
    /// The number of the next read of a file source. A result writes the certificate or the
    /// health only where its number is greater than that of the result that wrote last, so an
    /// older read never writes over a newer one.
    attempts: std::sync::atomic::AtomicU64,
    /// Told by a commit that kept what serves because the password moved, so the watch reads the
    /// file at once with the password of now.
    read_now: tokio::sync::Notify,
    /// The revision that the last commit that asked for a read put in force. The watch waits for
    /// it before it reads, so it reads the revision that asked.
    read_after: std::sync::atomic::AtomicU64,
    /// What a test runs in the reload of a password between its read and its store.
    #[cfg(test)]
    after_read: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// What a test runs where a read of the watch waits for the revision that asked for it.
    #[cfg(test)]
    before_wait: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// How many times a PKCS #12 file was read, for a test of the watch.
    #[cfg(test)]
    pkcs12_reads: std::sync::atomic::AtomicUsize,
    /// Told the tick and the changes of each pass of the watch of the devices, for a test of the
    /// watch.
    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    device_passes: Mutex<
        Option<tokio::sync::mpsc::UnboundedSender<(tokio::time::Instant, Vec<device::Change>)>>,
    >,
    /// What a test runs in a pass of the watch of the devices, between its read of the sockets and
    /// its write of what it saw.
    #[cfg(test)]
    device_between: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// What a test runs in a pass of the watch of the devices once it prepared its first bind,
    /// before it applies anything.
    #[cfg(test)]
    device_prepared: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Listeners {
    pub fn new(
        max_udp_payload: u16,
        runtime: tokio::runtime::Handle,
        runtime_dir: std::path::PathBuf,
        secrets: Arc<crate::secrets::SecretBook>,
    ) -> (Arc<Self>, tokio::sync::mpsc::UnboundedReceiver<String>) {
        // The defaults of `node.toml`, which the first commit replaces before any HTTP listener
        // runs. The header name is a constant, so it is a valid one.
        let http = server::https::Http::new(
            String::from("/dns-query"),
            "X-Forwarded-For",
            tadoru_core::AccessList::default(),
        )
        .unwrap_or_else(|_| unreachable!("a header name this code wrote"));
        let (stopped, stopping) = tokio::sync::mpsc::unbounded_channel();
        (
            Arc::new(Self {
                max_udp_payload,
                prepared: Mutex::new(None),
                running: Mutex::new(HashMap::new()),
                certificate: Mutex::new(Slots::default()),
                report: Arc::default(),
                discovery: Arc::default(),
                device_report: Arc::default(),
                http01: acme::responder::Http01Tokens::default(),
                challenges: server::tls::Challenges::default(),
                http: Arc::new(ArcSwap::from_pointee(http)),
                waits: Arc::new(ArcSwap::from_pointee(server::tcp::Waits::DEFAULT)),
                options: Mutex::new(None),
                asked: Mutex::new(std::collections::BTreeMap::new()),
                modes: Mutex::new(std::collections::BTreeMap::new()),
                runtime_dir,
                runtime,
                stopped,
                serves: Arc::default(),
                api: tokio::sync::watch::Sender::new(None),
                udp_places: api::quic::Places::default(),
                quic_places: server::quic::Places::default(),
                dns: DnsLeases::new(),
                secrets,
                pkcs12: gate::Gate::new(gate::PRIORITY),
                self_signed: self_signed::Maker::default(),
                attempts: std::sync::atomic::AtomicU64::new(1),
                read_now: tokio::sync::Notify::new(),
                read_after: std::sync::atomic::AtomicU64::new(0),
                #[cfg(test)]
                after_read: Mutex::new(None),
                #[cfg(test)]
                before_wait: Mutex::new(None),
                #[cfg(test)]
                pkcs12_reads: std::sync::atomic::AtomicUsize::new(0),
                #[cfg(test)]
                device_passes: Mutex::new(None),
                #[cfg(test)]
                device_between: Mutex::new(None),
                #[cfg(test)]
                device_prepared: Mutex::new(None),
            }),
            stopping,
        )
    }

    /// Bind whatever this snapshot asks for and is not already served, and keep it with
    /// `certificate`, which [`Listeners::certificate_for`] built for the same snapshot.
    ///
    /// This is the bind half of the preflight. It runs on the thread that submits the command,
    /// with the configuration lock held and no async runtime, which is why the binds are
    /// synchronous. It refuses only a bind.
    ///
    /// An address that is already served is not rebound. `SO_REUSEPORT` would
    /// allow it, and binding a second set of sockets for an address that is
    /// already answering would spread that address's traffic across sockets
    /// nobody is going to serve.
    pub fn bind_checked(&self, snapshot: &Snapshot, certificate: Built) -> Result<(), String> {
        // Whatever a previous preflight left belonged to a command that was
        // refused, and its sockets are still bound. They go **before** anything
        // is bound here, or this bind fails against our own leftovers when the
        // new generation asks for the same address. Found by review.
        self.forget_prepared();
        // Before any bind, so no answer names a UDP door on a port that a DNS listener of this
        // revision takes, until a refused bind drops them or the commit serves them.
        let alternatives = self.udp_places.alternatives();
        let held = alternatives.hold_candidate(console_http3::dns_udp_ports(&snapshot.node));
        let Built(certificate) = certificate;

        let served: Vec<(Kind, SocketAddr)> = match self.running.lock() {
            Ok(running) => running.keys().copied().collect(),
            Err(poisoned) => poisoned.into_inner().keys().copied().collect(),
        };

        // From the snapshot being bound for, which is what makes `udp_workers` a setting rather
        // than a guess. An address that is already served keeps the sockets it has, so changing the
        // count for one of those is a restart.
        let workers = snapshot.node.udp_workers().count();
        // A new address takes the options of this revision at its bind.
        let options = SocketOptions::of(&snapshot.node);

        let mut prepared = Vec::new();
        // Each list is keyed by the address of its entries.
        for entry in snapshot.node.listen() {
            let address = entry.address();
            if served.contains(&(Kind::Plain, address)) {
                continue;
            }
            let udp = server::udp::bind_all_with(entry, workers, options.buffers)
                .map_err(|error| format!("cannot listen on {entry} over UDP: {error}"))?;
            let tcp = server::tcp::bind_with(entry, options.backlog)
                .map_err(|error| format!("cannot listen on {entry} over TCP: {error}"))?;
            prepared.push(Prepared {
                address,
                sockets: Sockets::Plain { udp, tcp, workers },
                device: entry.device().cloned(),
            });
        }
        // An address that moves between the two lists in one revision is still held by its old
        // listener here, because the commit stops the old one after it starts the new one. That
        // bind fails and names the address, and the move takes two revisions.
        for entry in snapshot.node.tls_listen() {
            let address = entry.address();
            if served.contains(&(Kind::Tls, address)) {
                continue;
            }
            // The bind of `tls.rs` is this one, under the name of its transport.
            let tcp = server::tcp::bind_with(entry, options.backlog)
                .map_err(|error| format!("cannot listen on {entry} over TLS: {error}"))?;
            prepared.push(Prepared {
                address,
                sockets: Sockets::Tls(tcp),
                device: entry.device().cloned(),
            });
        }
        for entry in snapshot.node.https_listen() {
            let address = entry.address();
            if served.contains(&(Kind::Https, address)) {
                continue;
            }
            let tcp = server::tcp::bind_with(entry, options.backlog)
                .map_err(|error| format!("cannot listen on {entry} over HTTPS: {error}"))?;
            prepared.push(Prepared {
                address,
                sockets: Sockets::Https(tcp),
                device: entry.device().cloned(),
            });
        }
        // One socket for each address of `http_listen` and of the HTTP-01 responder, which serves
        // the address in its mode. An entry of `http_listen` gives the socket its device, and an
        // address of the responder alone has none. A port another program holds is a refused
        // revision now, rather than a failed renewal two months later.
        for entry in snapshot.node.http_listen() {
            let address = entry.address();
            if served.contains(&(Kind::Http, address)) {
                continue;
            }
            let tcp = server::tcp::bind_with(entry, options.backlog)
                .map_err(|error| format!("cannot listen on {entry} over HTTP: {error}"))?;
            prepared.push(Prepared {
                address,
                sockets: Sockets::Http(tcp),
                device: entry.device().cloned(),
            });
        }
        for address in http01_listen(&snapshot.node) {
            if served.contains(&(Kind::Http, *address))
                || holds(snapshot.node.http_listen(), *address)
            {
                continue;
            }
            let entry = tadoru_core::ListenEntry::new(*address, None);
            let tcp = server::tcp::bind_with(&entry, options.backlog).map_err(|error| {
                format!("cannot listen on {address} for the ACME http-01 challenge: {error}")
            })?;
            prepared.push(Prepared {
                address: *address,
                sockets: Sockets::Http(tcp),
                device: None,
            });
        }
        // UDP, so an address and port here can also be in a TCP list. The configuration refuses one
        // that `listen` holds, because `listen` binds UDP as well.
        for (kind, list, name) in [
            (Kind::Quic, snapshot.node.quic_listen(), "QUIC"),
            (Kind::Http3, snapshot.node.http3_listen(), "HTTP/3"),
        ] {
            for entry in list {
                let address = entry.address();
                if served.contains(&(kind, address)) {
                    continue;
                }
                let udp = server::quic::bind_with(entry, options.buffers)
                    .map_err(|error| format!("cannot listen on {entry} over {name}: {error}"))?;
                prepared.push(Prepared {
                    address,
                    sockets: match kind {
                        Kind::Quic => Sockets::Quic(udp),
                        _ => Sockets::Http3(udp),
                    },
                    device: entry.device().cloned(),
                });
            }
        }
        // The doors of the API. A move between the two lists in one revision is refused like the
        // move from `listen` to `tls_listen` above.
        for (door, list) in [
            (TcpDoor::Console, snapshot.node.console_listen()),
            (TcpDoor::Api, snapshot.node.api_listen()),
        ] {
            for address in list {
                if served.contains(&(door.kind(), *address)) {
                    continue;
                }
                let tcp = api::tcp::bind(*address).map_err(|error| {
                    format!(
                        "cannot listen on {address} for the {}: {error}",
                        door.name()
                    )
                })?;
                prepared.push(Prepared {
                    address: *address,
                    sockets: Sockets::Door(door, tcp),
                    device: None,
                });
            }
        }
        // The UDP doors of the console, on the same addresses and ports. The configuration keeps
        // each from every UDP list of DNS.
        if snapshot.node.console_http3() {
            for address in snapshot.node.console_listen() {
                if served.contains(&(Kind::ConsoleHttp3, *address)) {
                    continue;
                }
                let udp = api::quic::bind(*address).map_err(|error| {
                    format!("cannot listen on {address} over HTTP/3 for the console: {error}")
                })?;
                prepared.push(Prepared {
                    address: *address,
                    sockets: Sockets::ConsoleHttp3(udp),
                    device: None,
                });
            }
        }
        if snapshot.node.http_socket() && !served.contains(&(Kind::Socket, SOCKET_KEY)) {
            let path = self.runtime_dir.join(server::https::SOCKET);
            let socket = server::https::bind_socket(&path)
                .map_err(|error| format!("cannot listen on {}: {error}", path.display()))?;
            prepared.push(Prepared {
                address: SOCKET_KEY,
                sockets: Sockets::Socket(socket),
                device: None,
            });
        }

        // The bind half of the certificate that the server makes, after every bind worked, so a
        // refused bind writes no generation.
        let certificate = match certificate {
            Certificate::SelfSigned(self_signed::Plan::Wanted(names)) => {
                Certificate::SelfSigned(self.prepare_self_signed(names, snapshot.revision)?)
            }
            certificate => certificate,
        };
        let candidate = Candidate {
            revision: snapshot.revision,
            sockets: prepared,
            certificate,
        };
        match self.prepared.lock() {
            Ok(mut waiting) => *waiting = Some(candidate),
            Err(poisoned) => *poisoned.into_inner() = Some(candidate),
        }
        held.keep();
        Ok(())
    }

    /// What the commit does to the certificate, with the configuration built where it changed,
    /// from a read of the files that `snapshot` names. Part of the check half of the preflight: it
    /// reads the files and what serves, and binds nothing.
    ///
    /// A read that the files refuse refuses the revision, so a bad file is a refused revision
    /// rather than a failed handshake. The judgement of a file belongs to `certificates`, and this
    /// set only serves what passed. The read notes the metadata of what it opened, which the watch
    /// compares with the paths from the commit on.
    pub(crate) fn certificate_for(&self, snapshot: &Snapshot) -> Result<Built, String> {
        let seen = certificates::Source::of(&snapshot.node).map(|source| {
            // The preflight waits for a read of the file in progress.
            let entered = source.is_pkcs12().then(|| self.pkcs12.enter());
            self.read_source(source, entered)
        });
        self.certificate_seen(snapshot, seen)
    }

    /// Read the files of `source` with the next attempt number. A PKCS #12 file is read inside
    /// the gate, which the caller entered as `entered`. The PEM files take no gate.
    fn read_source(
        &self,
        source: certificates::Source<'_>,
        entered: Option<gate::Entered<'_>>,
    ) -> certificates::Seen {
        #[cfg(test)]
        if source.is_pkcs12() {
            self.pkcs12_reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let attempt = self
            .attempts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut seen = certificates::see_source(source, &self.secrets.load());
        seen.attempt = attempt;
        drop(entered);
        seen
    }

    /// [`Listeners::certificate_for`], with what the caller read of the files, and `None` where
    /// the snapshot names none.
    fn certificate_seen(
        &self,
        snapshot: &Snapshot,
        seen: Option<certificates::Seen>,
    ) -> Result<Built, String> {
        self.certificate_of(snapshot, seen).map(Built)
    }

    fn certificate_of(
        &self,
        snapshot: &Snapshot,
        seen: Option<certificates::Seen>,
    ) -> Result<Certificate, String> {
        if snapshot.node.tls_self_signed() {
            return Ok(Certificate::SelfSigned(self_signed::Plan::Wanted(
                crate::self_signed::names::Names::of_node(&snapshot.node),
            )));
        }
        if let Some(acme) = snapshot.node.acme() {
            return Ok(Certificate::Acme(AcmeEntries {
                names: acme.names().to_vec(),
                directory: acme.directory().to_owned(),
            }));
        }
        let Some(certificates::Seen {
            observed,
            loaded,
            password_generation,
            attempt,
        }) = seen
        else {
            return Ok(Certificate::Unnamed);
        };
        let loaded = loaded.map_err(|refused| refused.to_string())?;
        let read = watch::FilesRead {
            observed,
            content: loaded.content,
            attempt,
            password_generation,
        };
        Ok(Certificate::Read {
            read,
            ready: Box::new(Ready {
                validity: loaded.validity,
                leaf: loaded.leaf(),
                notes: loaded.notes,
                configurations: Configurations::of(loaded.key)?,
            }),
        })
    }

    /// Give back whatever a preflight bound and nothing committed.
    fn forget_prepared(&self) {
        let dropped = match self.prepared.lock() {
            Ok(mut waiting) => waiting.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(Candidate {
            revision, sockets, ..
        }) = dropped
            && !sockets.is_empty()
        {
            tracing::debug!(
                revision,
                addresses = sockets.len(),
                "gave back sockets bound for a change that was refused"
            );
        }
    }

    /// Serve what was bound for this revision, and stop what it does not want.
    ///
    /// Neither half can fail: serving is handing over a socket that is already
    /// bound, and stopping is aborting a task, or for a door, sending its stop.
    pub fn commit(&self, snapshot: &Snapshot, service: &DnsService) {
        // What the preflight for this revision bound. Anything bound for another
        // one belonged to a command that was refused, and dropping it here gives
        // its ports back.
        let taken = match self.prepared.lock() {
            Ok(mut waiting) => waiting.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        let (mine, certificate) = match taken {
            Some(candidate) if candidate.revision == snapshot.revision => {
                (candidate.sockets, candidate.certificate)
            }
            Some(Candidate {
                revision, sockets, ..
            }) => {
                tracing::debug!(
                    revision,
                    addresses = sockets.len(),
                    "gave back sockets bound for a change that was refused"
                );
                (Vec::new(), Certificate::Unread)
            }
            None => (Vec::new(), Certificate::Unread),
        };

        // Before the listeners, so a new TLS listener starts on the certificate of this revision.
        let file =
            certificates::Source::of(&snapshot.node).map(|source| source.file().to_path_buf());
        let source = SourceKey::of(&snapshot.node);
        // The revision that a read at once of this commit must see.
        self.read_after
            .store(snapshot.revision, std::sync::atomic::Ordering::Release);
        // A due watch has nothing to wait for once no PKCS #12 file is the source.
        if !matches!(source, Some(SourceKey::Pkcs12 { .. })) {
            self.pkcs12.forget_due();
        }
        let lives = self.publish(certificate, file, source);
        // The settings of the HTTP listeners, before any of them starts. The configuration checked
        // the header name, so a failure keeps the settings that run and says so.
        match server::https::Http::new(
            snapshot.node.http_path().to_owned(),
            snapshot.node.http_client_header(),
            snapshot.node.http_trust().clone(),
        ) {
            Ok(http) => {
                let modes = plain_modes(&snapshot.node);
                self.note_modes(&modes);
                let tokens = {
                    let http01 = self.http01.clone();
                    server::https::challenge::Tokens::new(move |token| http01.get(token))
                };
                let http = http
                    .with_http3(addresses(snapshot.node.http3_listen()).collect())
                    .with_modes(modes, tokens);
                // The help pages of this revision, or none where `http_help_page` is off.
                let http = match help::pages(&snapshot.node) {
                    Some(pages) => http.with_help(pages),
                    None => http,
                };
                self.http.store(Arc::new(http));
            }
            Err(error) => {
                tracing::error!(%error, "the HTTP settings of this revision did not apply")
            }
        }
        // The waits of TCP and TLS, before any listener starts, for each connection from now.
        self.waits.store(Arc::new(server::tcp::Waits {
            idle: snapshot.node.tcp_idle_timeout(),
            read: snapshot.node.tcp_read_timeout(),
            write: snapshot.node.tcp_write_timeout(),
        }));

        let tuning = server::quic::Tuning {
            idle_timeout: snapshot.node.quic_idle_timeout(),
            max_streams: snapshot.node.quic_max_streams(),
            backlog: snapshot.node.quic_backlog(),
        };
        self.retune(tuning);
        let mut running = match self.running.lock() {
            Ok(running) => running,
            Err(poisoned) => poisoned.into_inner(),
        };
        // Under the lock of `running`, where the watch of the devices reads it, so a pass sees the
        // asks and the listeners of one commit. The lock of `asked` is only ever
        // taken inside that of `running`, or alone.
        self.note_asked(&snapshot.node);

        // The addresses bound for this revision, which took its options at their bind, with what
        // the bind set on their buffers. Reported once they serve, so a candidate that never
        // commits writes nothing.
        let mut fresh = std::collections::HashMap::new();
        for prepared in mine {
            let address = prepared.address;
            let kind = prepared.kind();
            fresh.insert((kind, address), applied_of(&prepared.sockets));
            let handles = Handles::of(&prepared.sockets);
            let device = prepared.device;
            let mut udp_workers = None;
            // The leases of the tasks of this address in the list of DNS listeners, each made once
            // its socket is bound and just before its task starts.
            let mut leases = Vec::new();
            let mut lease = |transport| {
                let lease = self.dns_lease(address, transport, device.as_ref());
                leases.extend(lease.as_ref().map(Lease::id));
                lease
            };
            let tasks = match prepared.sockets {
                Sockets::Plain { udp, tcp, workers } => {
                    udp_workers = Some(workers);
                    tracing::info!(%address, transport = "UDP", "listening");
                    tracing::info!(%address, transport = "TCP", "listening");
                    // Each hold owns the lease and strong handles of its sockets before the task
                    // starts, so a lease goes before the last handle closes, however it ends.
                    let udp_hold = Hold::new(lease(Transport::Udp), udp.handles().to_vec());
                    let tcp_hold = Hold::new(lease(Transport::Tcp), tcp.handle().clone());
                    vec![
                        self.spawn_udp(address, udp, service.clone(), udp_hold),
                        self.spawn_tcp(address, tcp, service.clone(), tcp_hold),
                    ]
                }
                Sockets::Tls(tcp) => {
                    // A revision with an address in `tls_listen` names both files, which the
                    // configuration holds, so the certificate is there. The arm stays rather
                    // than a panic, because a socket left unserved is the smaller failure.
                    let Some(lives) = lives.clone() else {
                        tracing::error!(%address, "no certificate for a TLS listener");
                        continue;
                    };
                    tracing::info!(%address, transport = "TLS", "listening");
                    let hold = Hold::new(lease(Transport::Tls), tcp.handle().clone());
                    vec![self.spawn_tls(address, tcp, lives.dot, service.clone(), hold)]
                }
                Sockets::Https(tcp) => {
                    // The same reason as TLS: `https_listen` needs both files.
                    let Some(lives) = lives.clone() else {
                        tracing::error!(%address, "no certificate for an HTTPS listener");
                        continue;
                    };
                    tracing::info!(%address, transport = "HTTPS", "listening");
                    let hold = Hold::new(lease(Transport::Https), tcp.handle().clone());
                    vec![self.spawn_https(address, tcp, lives.doh, service.clone(), hold)]
                }
                Sockets::Http(tcp) => {
                    let transport = match holds(snapshot.node.http_listen(), address) {
                        true => "HTTP",
                        false => "ACME http-01",
                    };
                    tracing::info!(%address, transport, "listening");
                    vec![self.spawn_http(address, tcp, service.clone())]
                }
                Sockets::Socket(socket) => {
                    tracing::info!(
                        socket = %self.runtime_dir.join(server::https::SOCKET).display(),
                        transport = "HTTP",
                        "listening"
                    );
                    vec![self.spawn_socket(socket, service.clone())]
                }
                Sockets::Quic(udp) | Sockets::Http3(udp) => {
                    let protocol = match kind {
                        Kind::Quic => server::quic::Protocol::Doq,
                        _ => server::quic::Protocol::Http3,
                    };
                    // Each protocol leases its own transport, so the DNS client may ask this
                    // listener over `h3` alone, and an attempt over `https` goes
                    // over TCP.
                    let lease = lease(protocol.transport());
                    // Built before the start of the endpoint, which drops the socket where it
                    // fails, so the lease still goes before the last handle closes.
                    let hold = Hold::new(lease, udp.handle().clone());
                    let Some((task, endpoint)) =
                        self.spawn_quic(address, udp, protocol, tuning, service.clone(), hold)
                    else {
                        continue;
                    };
                    running.insert(
                        (kind, address),
                        Running {
                            tasks: vec![task],
                            quic: Some((endpoint, protocol)),
                            stop: None,
                            udp_workers: None,
                            device,
                            seen: device::Seen::default(),
                            handles,
                            leases,
                        },
                    );
                    continue;
                }
                Sockets::Door(door, tcp) => {
                    // The same reason as TLS: both lists need a source of a certificate.
                    let Some(lives) = lives.clone() else {
                        tracing::error!(%address, "no certificate for a door of the API");
                        continue;
                    };
                    tracing::info!(%address, transport = door.name(), "listening");
                    let (task, stop) = self.spawn_door(address, door, tcp, lives.management);
                    running.insert(
                        (kind, address),
                        Running {
                            tasks: vec![task],
                            quic: None,
                            stop: Some(stop),
                            udp_workers: None,
                            device,
                            seen: device::Seen::default(),
                            handles,
                            leases: Vec::new(),
                        },
                    );
                    continue;
                }
                Sockets::ConsoleHttp3(udp) => {
                    let Some((task, stop)) = self.spawn_console_http3(address, udp) else {
                        continue;
                    };
                    running.insert(
                        (kind, address),
                        Running {
                            tasks: vec![task],
                            quic: None,
                            stop: Some(stop),
                            udp_workers: None,
                            device,
                            seen: device::Seen::default(),
                            handles,
                            leases: Vec::new(),
                        },
                    );
                    continue;
                }
            };
            running.insert(
                (kind, address),
                Running {
                    tasks,
                    quic: None,
                    stop: None,
                    udp_workers,
                    device,
                    seen: device::Seen::default(),
                    handles,
                    leases,
                },
            );
        }

        // What the new snapshot does not ask for. Aborted after the new
        // listeners are serving, so an address that stays in the list is never
        // unserved for a moment.
        let node = &snapshot.node;
        let gone: Vec<(Kind, SocketAddr)> = running
            .keys()
            .copied()
            .filter(|(kind, address)| match kind {
                Kind::Plain => !holds(node.listen(), *address),
                Kind::Tls => !holds(node.tls_listen(), *address),
                Kind::Https => !holds(node.https_listen(), *address),
                Kind::Http => {
                    !holds(node.http_listen(), *address) && !http01_listen(node).contains(address)
                }
                Kind::Socket => !node.http_socket(),
                Kind::Quic => !holds(node.quic_listen(), *address),
                Kind::Http3 => !holds(node.http3_listen(), *address),
                Kind::Api => !node.api_listen().contains(address),
                Kind::Console => !node.console_listen().contains(address),
                Kind::ConsoleHttp3 => {
                    !(node.console_http3() && node.console_listen().contains(address))
                }
            })
            .collect();
        for key in gone {
            if let Some(Running {
                tasks,
                quic,
                stop,
                leases,
                ..
            }) = running.remove(&key)
            {
                // Out of the list of DNS listeners before any socket of it starts to close.
                for id in leases {
                    self.dns.withdraw(id);
                }
                if let Some((endpoint, protocol)) = quic {
                    self.forget_endpoint(&endpoint);
                    endpoint.close(protocol.no_error(), b"");
                }
                // A UDP door takes no certificate once it stops, and its drain closes it.
                if key.0 == Kind::ConsoleHttp3 {
                    self.forget_door(key.1);
                }
                match stop {
                    // The door bounds its own drain, so its task is left to end.
                    Some(stop) => {
                        let _ = stop.send(());
                    }
                    None => tasks.iter().for_each(JoinHandle::abort),
                }
                let (kind, address) = key;
                tracing::info!(%address, ?kind, "stopped listening");
            }
        }
        // The DNS listeners of this revision alone hold UDP ports from here on.
        let alternatives = self.udp_places.alternatives();
        alternatives.commit_dns_ports(console_http3::dns_udp_ports(node));
        // A listener stopped leaves the health of the devices at once, and a new bind is not in it.
        self.publish_devices(&running);

        // The options of this revision, on the sockets that served before it. Published already,
        // so a call that fails warns and leaves its socket as it was.
        let now = SocketOptions::of(node);
        let before = match self.options.lock() {
            Ok(mut options) => options.replace(now),
            Err(poisoned) => poisoned.into_inner().replace(now),
        };
        if let Some(warning) = backlog_line(before, now, server::handle::somaxconn()) {
            tracing::warn!("{warning}");
        }
        for (key, applied) in &fresh {
            if let Some(served) = running.get(key) {
                server::handle::warn_buffers(key.1, applied);
                served.handles.publish_buffers(key.1);
            }
        }
        if let Some(before) = before.filter(|before| *before != now) {
            for (key, served) in running.iter().filter(|(key, _)| !fresh.contains_key(*key)) {
                served.handles.apply(key.1, now, before);
            }
        }
    }

    /// Keep `modes`, the modes of the plain HTTP addresses of the revision this commit puts in
    /// force, and say which address that served before serves another mode now. A new address says
    /// so in its "listening" line.
    fn note_modes(
        &self,
        modes: &std::collections::BTreeMap<SocketAddr, server::https::plain::Mode>,
    ) {
        let mut before = match self.modes.lock() {
            Ok(before) => before,
            Err(poisoned) => poisoned.into_inner(),
        };
        for (address, mode) in modes {
            if before.get(address).is_some_and(|was| was != mode) {
                tracing::info!(%address, serves = serves(*mode), "a served address changed what it serves");
            }
        }
        before.clone_from(modes);
    }

    /// Put `tuning` on every QUIC endpoint that runs on another. The three numbers apply to every
    /// QUIC listener, so a revision that changes them changes the endpoints that stay as well.
    fn retune(&self, tuning: server::quic::Tuning) {
        let mut slots = self.slots();
        let served = &mut slots.served;
        let Some(served) = served.as_mut() else {
            return;
        };
        let quic = served.quic.clone();
        for endpoint in served
            .endpoints
            .iter_mut()
            .filter(|endpoint| endpoint.tuning() != tuning)
        {
            let crypto = quic.as_ref().map(|quic| quic.of(endpoint.protocol()));
            endpoint.retune(tuning, crypto);
        }
    }

    /// Stop installing certificates on `endpoint`, which is about to close.
    fn forget_endpoint(&self, endpoint: &server::quic::Listening) {
        let mut slots = self.slots();
        let served = &mut slots.served;
        if let Some(served) = served.as_mut() {
            let address = endpoint.local_addr().ok();
            served
                .endpoints
                .retain(|live| live.accepting().local_addr().ok() != address);
        }
    }

    /// Put the certificate of a revision in force, and return the pointers the encrypted listeners
    /// read.
    ///
    /// `file` is the certificate file the revision names. The preflight read it, so a problem
    /// that a read of the watch left behind is over.
    fn publish(
        &self,
        certificate: Certificate,
        file: Option<std::path::PathBuf>,
        source: Option<SourceKey>,
    ) -> Option<Lives> {
        let mut slots = self.slots();
        let same_source = slots.source == source;
        // A new source, or new entries of it, makes every result of the old one stale.
        if slots.source != source {
            slots.generation += 1;
            slots.source = source;
        }
        if matches!(slots.source, Some(SourceKey::SelfSigned(_))) {
            self.publish_self_signed(&mut slots, certificate);
            self.report_on(slots.served.as_ref());
            return slots.served.as_ref().map(|served| served.lives.clone());
        }
        // Another source: no generation of the certificate that the server makes waits or serves.
        slots.deferred = None;
        if let Some(served) = slots.served.as_mut() {
            served.self_signed = None;
        }
        let served = &mut slots.served;
        match (certificate, file) {
            // The same ACME entries keep what serves. Other entries, or a change from files, empty
            // every slot, so no new handshake gets the old certificate after this returns.
            (Certificate::Acme(entries), _) => match served.as_mut() {
                Some(current) if current.acme.as_ref() == Some(&entries) => {}
                Some(current) => {
                    current.clear();
                    current.awaiting = None;
                    current.acme = Some(entries);
                    current.acme_problem = None;
                }
                None => *served = Some(Served::empty(Some(entries))),
            },
            // No TLS listener runs after this revision, so nothing reads the pointer. The gauges
            // of stored sessions go to 0, as after a clear, and no old store sets them again.
            (Certificate::Unnamed, _) | (_, None) => {
                if served.take().is_some() {
                    server::tls::clear_sessions();
                }
            }
            // A plan of the certificate that the server makes goes with its own source, above.
            (Certificate::Unread | Certificate::SelfSigned(_), Some(_)) => {}
            (Certificate::Read { read, ready }, Some(file)) => {
                let Some(generation) = read.password_generation else {
                    install_read(served, read, *ready, file, same_source);
                    self.report_on(served.as_ref());
                    return served.as_ref().map(|served| served.lives.clone());
                };
                // A PKCS #12 file: the check of the generation of its password and the install
                // run under the read lock of the book, after the publishing lock and the slots,
                // so no write of the password commits between them.
                let installed = self.secrets.while_current(
                    tadoru_core::NodeSecret::TlsPkcs12Password,
                    generation,
                    |_| {
                        #[cfg(test)]
                        watch::tests::held(watch::tests::Hold::InCommit);
                        install_read(served, read, *ready, file.clone(), same_source);
                    },
                );
                if installed.is_none() {
                    self.keep_or_wait(served, file, same_source);
                }
            }
        }
        self.report_on(served.as_ref());
        served.as_ref().map(|served| served.lives.clone())
    }

    /// What a change of the password looks at now, with no read: the revision, the source
    /// generation, and whether the revision reads a PKCS #12 file.
    pub(crate) fn under(&self, live: &config::Live) -> Under {
        let generation = self.source_generation();
        let snapshot = live.snapshot();
        Under {
            revision: snapshot.revision,
            generation,
            pkcs12: certificates::Source::of(&snapshot.node)
                .is_some_and(certificates::Source::is_pkcs12),
        }
    }

    /// Try `candidate`, the new password, or `None` for a clear, on the PKCS #12 file of the
    /// running revision, before the secret task writes anything. Every check of the file and the
    /// judge run, through the gate, and nothing is stored. The answer is what the try looked at,
    /// for the reload after the commit. A revision that reads no PKCS #12 file tries nothing.
    pub(crate) fn try_password(
        &self,
        live: &config::Live,
        candidate: Option<&tadoru_core::Secret>,
    ) -> Result<Under, tadoru_core::Refusal> {
        let generation = self.source_generation();
        let snapshot = live.snapshot();
        let source = certificates::Source::of(&snapshot.node);
        let under = Under {
            revision: snapshot.revision,
            generation,
            pkcs12: source.is_some_and(certificates::Source::is_pkcs12),
        };
        let Some(certificates::Source::Pkcs12(file)) = source else {
            return Ok(under);
        };
        let password = match candidate {
            Some(value) => certificates::Password::Set(value),
            None => certificates::Password::Unset,
        };
        let entered = self.pkcs12.enter();
        let loaded = certificates::see_pkcs12(file, password).loaded;
        drop(entered);
        match loaded {
            Ok(_) => Ok(under),
            Err(refused) if refused.by_password() => Err(tadoru_core::Refusal::DoesNotOpen),
            Err(_) => Err(tadoru_core::Refusal::CannotServe),
        }
    }

    /// The reload after a commit of the password at `generation`, which the try of `under`
    /// allowed.
    ///
    /// Where the revision or the source moved since the try, the moved branch answers. Else a
    /// revision that reads no PKCS #12 file reloads nothing. Else the file is read again, through
    /// the gate, with the password of the book at `generation`, because it can have changed since
    /// the try, and its store runs under every guard.
    pub(crate) fn reload_password(
        &self,
        live: &config::Live,
        under: Under,
        generation: u64,
    ) -> tadoru_core::Reload {
        use tadoru_core::{Reload, ReloadFailure};
        if self.source_generation() != under.generation || live.revision() != under.revision {
            return self.password_moved(live, generation);
        }
        if !under.pkcs12 {
            return Reload::None;
        }
        let snapshot = live.snapshot();
        let Some(source) = certificates::Source::of(&snapshot.node) else {
            return Reload::Failed(ReloadFailure::Moved);
        };
        let seen = self.read_source(source, Some(self.pkcs12.enter()));
        if seen.password_generation != Some(generation) {
            // The book moved past the commit that this reload follows.
            return Reload::Failed(ReloadFailure::Moved);
        }
        let failure = match &seen.loaded {
            Ok(_) => None,
            Err(refused) if refused.by_password() => Some(ReloadFailure::DoesNotOpen),
            Err(_) => Some(ReloadFailure::Refused),
        };
        #[cfg(test)]
        if let Some(hook) = self
            .after_read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            hook();
        }
        let reading = watch::Reading::of(snapshot.revision, under.generation, source, seen);
        match (self.store_certificate(live, reading), failure) {
            (watch::Watched::Served | watch::Watched::Same, None) => Reload::Served,
            (watch::Watched::Refused { .. } | watch::Watched::Unserved { .. }, Some(failure)) => {
                Reload::Failed(failure)
            }
            // A revision landed, or a newer read wrote, after the check of the revision above. The
            // moved branch decides under all its locks: `served` where a read with this password
            // serves, else a read is pending and the health says why.
            (watch::Watched::Stale | watch::Watched::Superseded, _) => {
                self.password_moved(live, generation)
            }
            _ => Reload::Failed(ReloadFailure::Moved),
        }
    }

    /// Wait until the revision of the last commit that asked for a read is in force. A commit asks
    /// inside its activation, under the publishing lock, so one wait for that lock is enough.
    pub(super) fn wait_for_asked(&self, live: &config::Live) {
        let asked = self.read_after.load(std::sync::atomic::Ordering::Acquire);
        if live.revision() < asked {
            #[cfg(test)]
            if let Some(hook) = self
                .before_wait
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                hook();
            }
            live.while_current(|_| ());
        }
    }

    /// The moved branch of [`Listeners::reload_password`]: the revision or the source moved since
    /// the try. Everything is decided and written in one section, under the publishing lock, the
    /// slots and the read lock of the book:
    ///
    /// - where the source of now is no PKCS #12 file, nothing is written;
    /// - where a newer read already took the password of `generation`, nothing is written, and the
    ///   answer is `Served` where it served;
    /// - else a read is pending, the health says why, and the watch reads at once.
    fn password_moved(&self, live: &config::Live, generation: u64) -> tadoru_core::Reload {
        use tadoru_core::{Reload, ReloadFailure};
        let moved = Reload::Failed(ReloadFailure::Moved);
        live.while_current(|_| {
            let mut slots = self.slots();
            if !matches!(slots.source, Some(SourceKey::Pkcs12 { .. })) {
                return moved;
            }
            self.secrets
                .while_current(
                    tadoru_core::NodeSecret::TlsPkcs12Password,
                    generation,
                    |_| {
                        let served = slots.served.as_mut()?;
                        let current = served.current.as_mut()?;
                        if current.watch.password_generation() == Some(generation) {
                            return Some(match current.problem {
                                None => Reload::Served,
                                Some(_) => moved,
                            });
                        }
                        current.watch.ask_read();
                        current.problem = Some(String::from(PASSWORD_MOVED));
                        self.report_on(Some(served));
                        self.read_now.notify_one();
                        Some(moved)
                    },
                )
                .flatten()
                .unwrap_or(moved)
        })
    }

    /// The commit of a revision whose preflight read its PKCS #12 file with a password that moved
    /// since. A read of the same source with the password of now that wrote since the preflight,
    /// such as the reload after the write of the password, stays (step 2). Otherwise step 1.
    fn keep_or_wait(
        &self,
        served: &mut Option<Served>,
        file: std::path::PathBuf,
        same_source: bool,
    ) {
        let now = self
            .secrets
            .load()
            .entry(tadoru_core::NodeSecret::TlsPkcs12Password)
            .generation;
        let taken = served
            .as_mut()
            .and_then(|served| served.current.as_mut())
            .filter(|current| same_source && current.watch.password_generation() == Some(now));
        match taken {
            Some(current) => current.file = file,
            None => self.keep_for_password(served, file),
        }
    }

    /// The first check of the commit of a revision that read a PKCS #12 file: the password moved
    /// since the preflight, so what it read is not published. What serves keeps serving, a read is
    /// pending, the health says why, and the watch reads at once with the password of now, outside
    /// the publishing lock.
    ///
    /// The certificate that serves can belong to the old source. Its `file` stays, so the health
    /// does not claim the new file. A certificate of ACME leaves ACME mode, so the watch reads the
    /// slot, and a late order of the old entries is dropped by its source generation. Where
    /// nothing served, the slot waits for its first read (`awaiting`).
    fn keep_for_password(&self, served: &mut Option<Served>, file: std::path::PathBuf) {
        let target = served.get_or_insert_with(|| Served::empty(None));
        target.acme = None;
        target.acme_problem = None;
        match target.current.as_mut() {
            Some(current) => {
                current.watch.ask_read();
                current.problem = Some(String::from(PASSWORD_MOVED));
            }
            None => target.awaiting = Some(watch::Awaiting::new(file)),
        }
        self.read_now.notify_one();
    }

    /// Write what the health report and the expiry gauge read, from what is served now.
    ///
    /// The gauge keeps its last value after the files leave the configuration, because the
    /// exporter has no way to drop one series. The health report is what says no certificate
    /// serves.
    fn report_on(&self, served: Option<&Served>) {
        self.serves.store(
            served.is_some_and(|served| served.current.is_some()),
            std::sync::atomic::Ordering::Release,
        );
        let report = served.and_then(|served| {
            if served.self_signed.is_some() {
                return Self::self_signed_report(served);
            }
            match (&served.acme, &served.current) {
                // A source of ACME has an entry before its first certificate, which says it waits.
                (Some(_), current) => Some(tadoru_core::CertificateReport {
                    origin: tadoru_core::CertificateOrigin::Acme,
                    file: std::path::PathBuf::from(ACME_CURRENT),
                    validity: current.as_ref().map(|current| current.validity),
                    problem: served.acme_problem.clone(),
                    fingerprints: None,
                }),
                (None, Some(current)) => Some(tadoru_core::CertificateReport {
                    origin: tadoru_core::CertificateOrigin::Files,
                    file: current.file.clone(),
                    validity: Some(current.validity),
                    problem: current.problem.clone(),
                    fingerprints: None,
                }),
                // A slot that waits for the first read of its PKCS #12 file, with the refusal of that
                // read, so the health names the file while every handshake fails. It reads
                // `waiting_for_files`, or `reload_failed` after a refusal.
                (None, None) => {
                    served
                        .awaiting
                        .as_ref()
                        .map(|awaiting| tadoru_core::CertificateReport {
                            origin: tadoru_core::CertificateOrigin::Files,
                            file: awaiting.file.clone(),
                            validity: None,
                            problem: awaiting.problem.clone(),
                            fingerprints: None,
                        })
                }
            }
        });
        if let Some(validity) = report.as_ref().and_then(|report| report.validity) {
            let seconds = validity
                .expires
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs());
            #[allow(clippy::cast_precision_loss)]
            metrics::gauge!(pipeline::telemetry::TLS_CERTIFICATE_EXPIRY).set(seconds as f64);
        }
        self.report.store(Arc::new(report.into_iter().collect()));
        self.refit(served);
    }

    /// Fill the certificate parts of the discovery report from what serves now.
    fn refit(&self, served: Option<&Served>) {
        let mut report = tadoru_core::DiscoveryReport::clone(&self.discovery.load());
        report.certificate = fit_of(served, &report);
        self.discovery.store(Arc::new(report));
    }

    /// Publish what a commit knows about discovery, with the certificate parts of what serves, in
    /// one store, so a health read never sees the report without them.
    pub fn publish_discovery(&self, mut report: tadoru_core::DiscoveryReport) {
        let slots = self.slots();
        report.certificate = fit_of(slots.served.as_ref(), &report);
        self.discovery.store(Arc::new(report));
    }

    /// What the health report reads about discovery, which this set keeps current.
    pub fn discovery_report(&self) -> Arc<ArcSwap<tadoru_core::DiscoveryReport>> {
        Arc::clone(&self.discovery)
    }

    /// The slots and the generation, locked. A poisoned lock still holds a value that every write
    /// left whole, because a write is a store of pointers, so the value is read rather than lost.
    fn slots(&self) -> std::sync::MutexGuard<'_, Slots> {
        match self.certificate.lock() {
            Ok(slots) => slots,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// What the health report reads about the certificate, which this set keeps current.
    pub fn certificate_report(&self) -> Arc<ArcSwap<Vec<tadoru_core::CertificateReport>>> {
        Arc::clone(&self.report)
    }

    /// Whether a certificate serves now, which this set keeps current.
    pub fn certificate_serves(&self) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::clone(&self.serves)
    }

    /// A reader of the DNS listeners that serve now, which the rule of the target of the DNS client
    /// reads before each socket of a query opens.
    pub(crate) fn dns_listeners(
        &self,
    ) -> tokio::sync::watch::Receiver<Arc<[tadoru_core::destination::DnsListener]>> {
        self.dns.subscribe()
    }

    /// The lease of a task that serves `transport` at `address`, or none for a listener bound to a
    /// device, `lo` included. With `SO_BINDTODEVICE`, a socket takes only the packets of its device,
    /// and another process can bind the same port on another device. The rule cannot tell which
    /// device a query to loopback reaches, so no listener with a device opens the exception.
    fn dns_lease(
        &self,
        address: SocketAddr,
        transport: Transport,
        device: Option<&tadoru_core::Device>,
    ) -> Option<Lease> {
        device.is_none().then(|| {
            self.dns
                .lease(tadoru_core::destination::DnsListener { address, transport })
        })
    }

    /// How many addresses are being served, for the startup log and a test.
    ///
    /// An address that serves plain DNS and DNS over TLS on two ports counts twice.
    pub fn serving(&self) -> usize {
        match self.running.lock() {
            Ok(running) => running.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    /// The worker count of each plain address that is served, as its bind took it, for
    /// [`tadoru_core::Serving`].
    pub fn udp_workers(&self) -> std::collections::BTreeMap<SocketAddr, usize> {
        let running = match self.running.lock() {
            Ok(running) => running,
            Err(poisoned) => poisoned.into_inner(),
        };
        running
            .iter()
            .filter_map(|((_, address), served)| Some((*address, served.udp_workers?)))
            .collect()
    }

    /// The addresses being served, for a test that checks which ones.
    #[cfg(test)]
    fn addresses(&self) -> Vec<SocketAddr> {
        let mut addresses: Vec<SocketAddr> = match self.running.lock() {
            Ok(running) => running.keys().map(|(_, address)| *address).collect(),
            Err(poisoned) => poisoned
                .into_inner()
                .keys()
                .map(|(_, address)| *address)
                .collect(),
        };
        addresses.sort_unstable();
        addresses
    }

    /// The receive and the send buffer of each UDP socket of each running listener, in the terms of
    /// the settings, for a test that reads them back.
    #[cfg(test)]
    fn buffers(&self) -> std::collections::BTreeMap<(Kind, SocketAddr), Vec<(usize, usize)>> {
        use server::handle::Direction;
        let running = match self.running.lock() {
            Ok(running) => running,
            Err(poisoned) => poisoned.into_inner(),
        };
        running
            .iter()
            .filter(|(_, served)| !served.handles.udp.is_empty())
            .map(|(key, served)| {
                let sizes = served
                    .handles
                    .udp
                    .iter()
                    .filter_map(server::handle::WeakUdp::upgrade)
                    .map(|handle| {
                        let size = |direction| {
                            handle
                                .buffer(direction)
                                .unwrap_or_else(|error| panic!("{error}"))
                        };
                        (size(Direction::Receive), size(Direction::Send))
                    })
                    .collect();
                (*key, sizes)
            })
            .collect()
    }

    /// The backlog that each running TCP listener of DNS asked for last, for a test.
    #[cfg(test)]
    fn backlogs(&self) -> std::collections::BTreeMap<(Kind, SocketAddr), u32> {
        let running = match self.running.lock() {
            Ok(running) => running,
            Err(poisoned) => poisoned.into_inner(),
        };
        running
            .iter()
            .filter_map(|(key, served)| {
                let handle = served.handles.tcp.as_ref()?.upgrade()?;
                Some((*key, handle.backlog()))
            })
            .collect()
    }

    /// The addresses of the handles of each running listener that still upgrade: those of its UDP
    /// sockets, and that of its TCP socket, for a test that counts them.
    #[cfg(test)]
    fn handle_addresses(
        &self,
    ) -> std::collections::BTreeMap<(Kind, SocketAddr), (Vec<SocketAddr>, Option<SocketAddr>)> {
        let running = match self.running.lock() {
            Ok(running) => running,
            Err(poisoned) => poisoned.into_inner(),
        };
        running
            .iter()
            .map(|(key, served)| {
                let address = |address: std::io::Result<SocketAddr>| {
                    address.unwrap_or_else(|error| panic!("{error}"))
                };
                let udp = served
                    .handles
                    .udp
                    .iter()
                    .filter_map(server::handle::WeakUdp::upgrade)
                    .map(|handle| address(handle.address()))
                    .collect();
                let tcp = served
                    .handles
                    .tcp
                    .as_ref()
                    .and_then(server::handle::WeakTcp::upgrade)
                    .map(|handle| address(handle.address()));
                (*key, (udp, tcp))
            })
            .collect()
    }

    /// The generation of the source of the certificate, which an ACME order reads when it starts.
    pub fn source_generation(&self) -> u64 {
        self.slots().generation
    }

    /// The source generation, where the source in force is the ACME source that `node` names.
    /// `None` where it is another source, or where the commit of `node` has not run yet. The
    /// renewal task reads the generation and its plan from one `node` this way, so an order never
    /// runs under the generation of another source.
    pub fn acme_generation(&self, node: &config::Node) -> Option<u64> {
        let key = SourceKey::of(node).filter(|key| matches!(key, SourceKey::Acme(_)))?;
        let slots = self.slots();
        (slots.source.as_ref() == Some(&key)).then_some(slots.generation)
    }

    /// Record why the last ACME order failed, for the health report, or clear the problem with
    /// `None`. A failure of an order of an old source generation records nothing, because it
    /// belongs to entries that no longer serve. Nothing happens where the source is not ACME.
    pub fn set_acme_problem(&self, generation: Option<u64>, problem: Option<String>) {
        let mut slots = self.slots();
        if generation.is_some_and(|generation| generation != slots.generation) {
            return;
        }
        if let Some(served) = slots.served.as_mut().filter(|served| served.acme.is_some()) {
            served.acme_problem = problem;
            let served = slots.served.as_ref();
            self.report_on(served);
        }
    }

    /// Whether every slot waits for its first ACME certificate.
    pub fn acme_waiting(&self) -> bool {
        self.slots()
            .served
            .as_ref()
            .is_some_and(|served| served.acme.is_some() && served.current.is_none())
    }

    /// What the renewal task writes to: the HTTP-01 tokens, the TLS-ALPN-01 table, the channel of
    /// DNS-01 records, `place_dns01` and `submit_dns01`, and the publish of an issued certificate
    /// under the source generation.
    pub fn acme_sinks(
        self: &Arc<Self>,
        (place_dns01, submit_dns01, name_servers_dns01, probe_dns01): Dns01Hooks,
    ) -> acme::run::Sinks {
        let table = Arc::new(ChallengeTable(Arc::clone(&self.challenges)));
        acme::run::Sinks {
            http01: self.http01.clone(),
            insert_tls_alpn01: Arc::clone(&table) as Arc<dyn acme::run::TlsAlpnInsert>,
            remove_tls_alpn01: table,
            place_dns01,
            submit_dns01,
            name_servers_dns01,
            probe_dns01,
            publish: Arc::clone(self) as Arc<dyn acme::run::Publish>,
        }
    }

    /// Serve the certificate that `pki/acme/` holds, where every slot waits for ACME and the
    /// stored certificate is for the names and the directory of `node`. A restart then serves at
    /// once, and orders nothing while the certificate is inside its renewal time. Returns whether
    /// it served.
    pub fn serve_stored(&self, node: &config::Node, store: &acme::store::Store) -> bool {
        let (Some(generation), Some(acme)) = (self.acme_generation(node), node.acme()) else {
            return false;
        };
        if !self.acme_waiting() {
            return false;
        }
        let stored = match store.current() {
            Ok(Some(stored)) => stored,
            Ok(None) => return false,
            Err(error) => {
                tracing::warn!(%error, "the stored ACME certificate could not be read");
                return false;
            }
        };
        let mut stored_names = stored.order.names.clone();
        let mut names = acme.names().to_vec();
        stored_names.sort();
        names.sort();
        if stored.order.directory != acme.directory() || stored_names != names {
            return false;
        }
        let loaded = match certificates::issued(&stored.chain, &stored.key) {
            Ok(loaded) => loaded,
            Err(error) => {
                tracing::warn!(%error, "the stored ACME certificate cannot serve");
                return false;
            }
        };
        // `current` already names it, so there is nothing to write.
        self.publish_issued(generation, loaded, ACME_CURRENT.into(), || Ok(()))
            .unwrap_or_else(|error| {
                tracing::warn!(%error, "the stored ACME certificate cannot serve");
                false
            })
    }

    /// Serve `loaded`, the certificate an ACME order issued, where the source is still the ACME
    /// source of `generation`. `write` runs first, under the same lock: the write of `current` in
    /// `pki/acme/`. Returns `Ok(false)` and calls nothing where the source changed after the order
    /// started, so an order that started under ACME never overwrites a certificate that a later
    /// revision published.
    pub fn publish_issued(
        &self,
        generation: u64,
        loaded: certificates::Loaded,
        file: std::path::PathBuf,
        write: impl FnOnce() -> Result<(), acme::store::StoreError>,
    ) -> Result<bool, acme::run::PublishError> {
        let mut slots = self.slots();
        if slots.generation != generation {
            return Ok(false);
        }
        let Some(served) = slots.served.as_mut().filter(|served| served.acme.is_some()) else {
            return Ok(false);
        };
        // Built before the write, so a certificate that cannot serve never becomes `current`, and
        // stored after it, so `current` names what serves whenever the slots hold it.
        let leaf = loaded.leaf();
        let configurations =
            Configurations::of(loaded.key).map_err(acme::run::PublishError::Unservable)?;
        write()?;
        served.store(configurations);
        served.acme_problem = None;
        served.current = Some(Current {
            content: loaded.content,
            file,
            validity: loaded.validity,
            leaf,
            problem: None,
            watch: watch::Watch::default(),
        });
        let served = slots.served.as_ref();
        self.report_on(served);
        Ok(true)
    }

    /// Serve `loaded` as an ACME certificate of the running source, for a test.
    #[cfg(test)]
    fn store_issued(&self, loaded: certificates::Loaded) {
        let generation = self.source_generation();
        let stored = self.publish_issued(generation, loaded, ACME_CURRENT.into(), || Ok(()));
        assert_eq!(stored, Ok(true), "the test stores under the running source");
    }

    /// Show the buffers of the UDP sockets of each listener of DNS from the recorder of metrics
    /// that runs now. The binary calls it once it installed the recorder, which comes after the
    /// first commit, so a buffer that the start set shows.
    pub fn publish_buffers(&self) {
        let running = match self.running.lock() {
            Ok(running) => running,
            Err(poisoned) => poisoned.into_inner(),
        };
        for ((_, address), served) in running.iter() {
            served.handles.publish_buffers(*address);
        }
    }

    /// Show the stored TLS sessions of DoT and DoH from the recorder of metrics that runs now. The
    /// binary calls it once it installed the recorder, which comes after the first commit.
    pub fn publish_sessions(&self) {
        if let Some(served) = self.slots().served.as_ref() {
            for live in [&served.lives.dot, &served.lives.doh] {
                if let Some(configuration) = live.load_full() {
                    configuration.serve();
                }
            }
        }
    }

    /// The TLS configuration served now, for a test that checks whether a revision replaced it.
    #[cfg(test)]
    fn served_configuration(&self) -> Option<Arc<server::tls::Config>> {
        self.slots()
            .served
            .as_ref()
            .and_then(|served| served.lives.dot.load_full())
    }

    /// Give the doors of the API what they serve with. A door that a commit bound before this waits
    /// for it, and one bound after it serves at once. Each door takes the first state that it
    /// finds, and does not follow a later one.
    ///
    /// The start calls this after its last look for a stop. It takes the write lock of the channel
    /// for the swap of one pointer, and does no IO. A door holds the read lock for the copy of the
    /// `Arc` alone, and copies the state after the lock is gone, so the swap waits for no work of a
    /// door.
    pub fn serve_doors(&self, state: api::ApiState) {
        self.api.send_replace(Some(Arc::new(state)));
    }

    /// Drop what [`Listeners::serve_doors`] gave, at the stop. A door that serves keeps its own
    /// copy until the runtime ends it, and a door that waits stays waiting. Like the swap of
    /// [`Listeners::serve_doors`], this does no IO and waits for no work of a door.
    pub fn forget_doors(&self) {
        self.api.send_replace(None);
    }

    /// Serve the door on `bound` until its stop fires, once [`Listeners::serve_doors`] gave it the
    /// state of the API. A peer is exempt from the cap of a peer while `api_trust` of the running
    /// generation holds it, read at each call through [`api::guard::trusts`], the reader of the
    /// guard. So a new list needs no new door. The door and the guard read the same `Live`, but
    /// each takes its own snapshot, so one request at the moment of a commit can meet two
    /// generations. The next request reads the new one.
    fn spawn_door(
        &self,
        address: SocketAddr,
        door: TcpDoor,
        bound: api::tcp::Bound,
        certificate: api::tls::Live,
    ) -> (JoinHandle<()>, tokio::sync::oneshot::Sender<()>) {
        let (stop, stopping) = tokio::sync::oneshot::channel::<()>();
        let mut api = self.api.subscribe();
        let stopped = self.stopped.clone();
        // What `Alt-Svc` names for this address, which only a door of the console reads.
        let alternative = self.udp_places.alternatives().of(address);
        let task = self.runtime.spawn(async move {
            // A dropped sender stops the door too, so a door never outlives its entry.
            let mut stopping = std::pin::pin!(async {
                let _ = stopping.await;
            });
            let shared = tokio::select! {
                () = &mut stopping => return,
                state = api.wait_for(Option::is_some) => {
                    state.ok().and_then(|state| state.as_ref().map(Arc::clone))
                }
            };
            // The copy of the state, after the read lock of the channel is gone.
            let Some(state) = shared.map(|shared| api::ApiState::clone(&shared)) else {
                return;
            };
            tracing::debug!(%address, "a door of the API serves");
            let live = Arc::clone(&state.live);
            let exempt = move |peer| api::guard::trusts(&live.snapshot().node, peer);
            // The loop ends with `Ok` only when it was asked to stop, which is no news.
            if let Err(error) = api::tcp::serve(
                bound,
                door.api(),
                state,
                certificate,
                exempt,
                alternative,
                stopping,
            )
            .await
            {
                let _ = stopped.send(format!(
                    "the {} listener on {address} failed: {error}",
                    door.name()
                ));
            }
        });
        (task, stop)
    }

    fn spawn_udp(
        &self,
        address: SocketAddr,
        bound: server::udp::Bound,
        service: DnsService,
        hold: Hold<Vec<server::handle::Udp>>,
    ) -> JoinHandle<()> {
        let stopped = self.stopped.clone();
        let max_udp_payload = self.max_udp_payload;
        // Built before the spawn, so an abort before the first poll still withdraws the lease
        // before the last handle of a socket closes.
        let leased = Leased::new(
            hold,
            server::udp::serve_bound(bound, service, max_udp_payload),
        );
        self.runtime.spawn(async move {
            let outcome = leased.await;
            let _ = stopped.send(match outcome {
                Ok(()) => format!("the UDP listener on {address} stopped"),
                Err(error) => format!("the UDP listener on {address} failed: {error}"),
            });
        })
    }

    fn spawn_tcp(
        &self,
        address: SocketAddr,
        bound: server::tcp::Bound,
        service: DnsService,
        hold: Hold<server::handle::Tcp>,
    ) -> JoinHandle<()> {
        let stopped = self.stopped.clone();
        let max_udp_payload = self.max_udp_payload;
        let waits = Arc::clone(&self.waits);
        let leased = Leased::new(
            hold,
            server::tcp::serve_bound(bound, service, max_udp_payload, waits),
        );
        self.runtime.spawn(async move {
            let outcome = leased.await;
            let _ = stopped.send(match outcome {
                Ok(()) => format!("the TCP listener on {address} stopped"),
                Err(error) => format!("the TCP listener on {address} failed: {error}"),
            });
        })
    }

    fn spawn_https(
        &self,
        address: SocketAddr,
        bound: server::tcp::Bound,
        certificate: server::tls::Live,
        service: DnsService,
        hold: Hold<server::handle::Tcp>,
    ) -> JoinHandle<()> {
        let stopped = self.stopped.clone();
        let max_udp_payload = self.max_udp_payload;
        let http = Arc::clone(&self.http);
        let challenges = Arc::clone(&self.challenges);
        let serving = server::https::serve_bound(
            bound,
            certificate,
            challenges,
            http,
            service,
            max_udp_payload,
        );
        let leased = Leased::new(hold, serving);
        self.runtime.spawn(async move {
            let outcome = leased.await;
            let _ = stopped.send(match outcome {
                Ok(()) => format!("the HTTPS listener on {address} stopped"),
                Err(error) => format!("the HTTPS listener on {address} failed: {error}"),
            });
        })
    }

    fn spawn_http(
        &self,
        address: SocketAddr,
        bound: server::tcp::Bound,
        service: DnsService,
    ) -> JoinHandle<()> {
        let stopped = self.stopped.clone();
        let max_udp_payload = self.max_udp_payload;
        let http = Arc::clone(&self.http);
        self.runtime.spawn(async move {
            let outcome =
                server::https::serve_plain_bound(bound, address, http, service, max_udp_payload)
                    .await;
            let _ = stopped.send(match outcome {
                Ok(()) => format!("the HTTP listener on {address} stopped"),
                Err(error) => format!("the HTTP listener on {address} failed: {error}"),
            });
        })
    }

    fn spawn_socket(
        &self,
        bound: server::https::SocketBound,
        service: DnsService,
    ) -> JoinHandle<()> {
        let stopped = self.stopped.clone();
        let max_udp_payload = self.max_udp_payload;
        let http = Arc::clone(&self.http);
        self.runtime.spawn(async move {
            let outcome =
                server::https::serve_socket_bound(bound, http, service, max_udp_payload).await;
            let _ = stopped.send(match outcome {
                Ok(()) => String::from("the HTTP listener on doh.sock stopped"),
                Err(error) => format!("the HTTP listener on doh.sock failed: {error}"),
            });
        })
    }

    /// Start a QUIC endpoint on `bound` and serve it, on the certificate served now, or with no
    /// certificate while ACME has not finished its first order. The endpoint joins the ones a
    /// change of certificate installs on. `None` where no source of a certificate is named, which
    /// the configuration rules out, because both QUIC lists need one.
    fn spawn_quic(
        &self,
        address: SocketAddr,
        bound: server::quic::Bound,
        protocol: server::quic::Protocol,
        tuning: server::quic::Tuning,
        service: DnsService,
        hold: Hold<server::handle::Udp>,
    ) -> Option<(JoinHandle<()>, server::quic::Listening)> {
        let mut slots = self.slots();
        let served = &mut slots.served;
        let Some(served) = served.as_mut() else {
            tracing::error!(%address, "no certificate for a QUIC listener");
            return None;
        };
        // quinn starts the task that drives the socket, so this runs inside the runtime.
        let entered = self.runtime.enter();
        let crypto = served.quic.as_ref().map(|quic| quic.of(protocol));
        let max_streams = tuning.max_streams;
        let live = match server::quic::Live::start(bound, protocol, tuning, crypto) {
            Ok(live) => live,
            Err(error) => {
                tracing::error!(%address, %error, "a QUIC listener did not start");
                return None;
            }
        };
        drop(entered);
        let endpoint = live.accepting();
        let accepting = live.accepting();
        served.endpoints.push(live);
        tracing::info!(%address, transport = protocol.label(), "listening");

        let stopped = self.stopped.clone();
        let max_udp_payload = self.max_udp_payload;
        let http = Arc::clone(&self.http);
        let serving = service.clone();
        let places = self.quic_places.clone();
        // The future is built before the spawn, with the hold that the caller made before the start
        // of the endpoint, so the lease goes before the strong handle of the socket closes, an
        // abort before the first poll included. quinn's endpoint holds the socket too, until the
        // endpoint closes.
        let accepts = async move {
            match protocol {
                server::quic::Protocol::Doq => {
                    server::quic::accept(
                        accepting,
                        protocol,
                        service,
                        places,
                        move |connection, admission| {
                            server::doq::serve(
                                connection,
                                admission,
                                address,
                                serving.clone(),
                                max_udp_payload,
                            )
                        },
                    )
                    .await;
                }
                server::quic::Protocol::Http3 => {
                    server::quic::accept(
                        accepting,
                        protocol,
                        service,
                        places,
                        move |connection, admission| {
                            server::http3::serve(
                                connection,
                                admission,
                                address,
                                serving.clone(),
                                Arc::clone(&http),
                                max_udp_payload,
                                max_streams,
                                server::http3::Waits::SERVED,
                            )
                        },
                    )
                    .await;
                }
            }
        };
        let leased = Leased::new(hold, accepts);
        let task = self.runtime.spawn(async move {
            leased.await;
            let _ = stopped.send(format!(
                "the {} listener on {address} stopped",
                protocol.label()
            ));
        });
        Some((task, endpoint))
    }

    fn spawn_tls(
        &self,
        address: SocketAddr,
        bound: server::tcp::Bound,
        certificate: server::tls::Live,
        service: DnsService,
        hold: Hold<server::handle::Tcp>,
    ) -> JoinHandle<()> {
        let stopped = self.stopped.clone();
        let max_udp_payload = self.max_udp_payload;
        let challenges = Arc::clone(&self.challenges);
        let waits = Arc::clone(&self.waits);
        let serving = server::tls::serve_bound(
            bound,
            certificate,
            challenges,
            service,
            max_udp_payload,
            waits,
        );
        let leased = Leased::new(hold, serving);
        self.runtime.spawn(async move {
            let outcome = leased.await;
            let _ = stopped.send(match outcome {
                Ok(()) => format!("the TLS listener on {address} stopped"),
                Err(error) => format!("the TLS listener on {address} failed: {error}"),
            });
        })
    }
}

/// The later steps of the commit of a revision whose preflight read its files, with the password of
/// now where they are a PKCS #12 file, under the publishing lock and the slots:
///
/// 2. A newer read of the same source wrote since the preflight: what it wrote stays, the
///    certificate and its health, or the refusal of a slot that waits for its first certificate,
///    with its health and the state of its next read. Only the file of the report
///    follows the revision.
/// 3. The content that serves is the one that the preflight read: nothing is installed, so the
///    sessions and ticket keys stay. The watch state becomes that of the read.
/// 4. Otherwise `ready` serves: a new source, a first certificate, or a preflight whose read
///    is newer than the content that serves.
fn install_read(
    served: &mut Option<Served>,
    read: watch::FilesRead,
    ready: Ready,
    file: std::path::PathBuf,
    same_source: bool,
) {
    let current = served
        .as_mut()
        .filter(|served| served.acme.is_none())
        .and_then(|served| served.current.as_mut())
        .filter(|_| same_source);
    if let Some(current) = current {
        if !read.newer_than(&current.watch) {
            current.file = file;
            return;
        }
        if current.content == read.content {
            current.file = file;
            current.problem = None;
            current.watch = watch::Watch::of(read);
            return;
        }
    }
    let awaiting = served
        .as_mut()
        .filter(|served| same_source && served.acme.is_none() && served.current.is_none())
        .and_then(|served| served.awaiting.as_mut());
    if let Some(awaiting) = awaiting
        && !read.newer_than(&awaiting.watch)
    {
        awaiting.file = file;
        return;
    }
    certificates::log_notes(&file, &ready.notes);
    // A store rather than a new pointer, so the listeners that run keep reading it and the next
    // handshake meets the new certificate.
    let target = served.get_or_insert_with(|| Served::empty(None));
    target.acme = None;
    target.acme_problem = None;
    target.awaiting = None;
    target.store(ready.configurations);
    target.current = Some(Current {
        content: read.content,
        file,
        validity: ready.validity,
        leaf: ready.leaf,
        problem: None,
        watch: watch::Watch::of(read),
    });
}

/// The address of each entry of a DNS listen list, which keys its listener.
fn addresses(entries: &[tadoru_core::ListenEntry]) -> impl Iterator<Item = SocketAddr> + '_ {
    entries.iter().map(tadoru_core::ListenEntry::address)
}

/// Whether an entry of a DNS listen list is on `address`.
fn holds(entries: &[tadoru_core::ListenEntry], address: SocketAddr) -> bool {
    addresses(entries).any(|held| held == address)
}

/// What each plain HTTP address of `node` serves: DoH where `http_listen` holds it, the challenge
/// where the HTTP-01 responder answers on it, and both where both hold it.
fn plain_modes(
    node: &config::Node,
) -> std::collections::BTreeMap<SocketAddr, server::https::plain::Mode> {
    let http01 = http01_listen(node);
    addresses(node.http_listen())
        .chain(http01.iter().copied())
        .filter_map(|address| {
            let mode = server::https::plain::Mode::of(server::https::plain::Lists {
                http_listen: holds(node.http_listen(), address),
                acme_http_listen: http01.contains(&address),
            })?;
            Some((address, mode))
        })
        .collect()
}

/// The words of the log for `mode`.
fn serves(mode: server::https::plain::Mode) -> &'static str {
    match mode {
        server::https::plain::Mode::Doh => "DoH from a proxy",
        server::https::plain::Mode::Challenge => "the ACME http-01 challenge",
        server::https::plain::Mode::Shared => "DoH from a proxy and the ACME http-01 challenge",
    }
}

/// The addresses of the HTTP-01 responder that `node` names: those of `acme_http_listen` where
/// ACME is on with the http-01 challenge, and none otherwise.
fn http01_listen(node: &config::Node) -> &[SocketAddr] {
    match node.acme().map(config::Acme::challenge) {
        Some(config::AcmeChallenge::Http01 { listen }) => listen,
        _ => &[],
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use super::*;
    use config::{Node, Server, Snapshot};

    mod console_http3;

    #[cfg(target_os = "linux")]
    pub(crate) use super::device::tests::devices_bind;

    impl Listeners {
        /// The two parts of the preflight that this set runs, in the order of `Reload::bind_for`:
        /// the certificate of `loaded`, then the bind. The metadata of the read is that of the
        /// paths now.
        pub(crate) fn bind_for(
            &self,
            snapshot: &Snapshot,
            loaded: Option<certificates::Loaded>,
        ) -> Result<(), String> {
            let seen = loaded.map(|loaded| certificates::Seen {
                observed: certificates::Source::of(&snapshot.node)
                    .map(certificates::Observed::of_source)
                    .unwrap_or_default(),
                loaded: Ok(loaded),
                password_generation: None,
                attempt: self
                    .attempts
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            });
            let certificate = self.certificate_seen(snapshot, seen)?;
            self.bind_checked(snapshot, certificate)
        }
    }

    /// A snapshot that listens on these addresses and nothing else.
    ///
    /// Built through the validating path, so the addresses go through the same
    /// checks a file's would.
    pub(crate) fn listening_on(revision: u64, addresses: &[SocketAddr]) -> Snapshot {
        listening_with(revision, addresses, 1)
    }

    /// The same, with `workers` UDP workers for each address.
    fn listening_with(revision: u64, addresses: &[SocketAddr], workers: u32) -> Snapshot {
        let listen = addresses
            .iter()
            .map(|address| format!("\"{address}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let raw: config::raw::Node = toml::from_str(&format!(
            "listen = [{listen}]\nudp_workers = {workers}\nmetrics_listen = \"\"\n"
        ))
        .unwrap();
        let node = Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
        Snapshot::new(
            revision,
            node,
            Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        )
    }

    /// A loopback address whose port is free, and that no other test of this process takes.
    ///
    /// The ports come from 20000 to 31999, below the ranges that Linux (from 32768) and macOS (from
    /// 49152) lend out by default to a socket that asks for any port. Each process takes a block of
    /// 1000 of them by its id, and its tests take the ports of the block one after another. A port
    /// the system lent and took back raced with the sockets of the tests that ran beside this one:
    /// one of them bound it first, and the listener failed with "Address already in use" in about
    /// one full run in three. A runner whose own range reaches below 32000 can still collide.
    pub(crate) fn free_address() -> SocketAddr {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        const FIRST: u32 = 20_000;
        const BLOCK: u32 = 1_000;
        const BLOCKS: u32 = 12;
        let block = std::process::id() % BLOCKS;
        for _ in 0..BLOCKS * BLOCK {
            let step = NEXT.fetch_add(1, Ordering::Relaxed) % (BLOCKS * BLOCK);
            // The block of this process first, then the others, so a full block moves on.
            let port = FIRST + (block * BLOCK + step) % (BLOCKS * BLOCK);
            let address = SocketAddr::from(([127, 0, 0, 1], u16::try_from(port).unwrap()));
            // Free over both transports now, because a listener binds both.
            if std::net::TcpListener::bind(address).is_ok()
                && std::net::UdpSocket::bind(address).is_ok()
            {
                return address;
            }
        }
        panic!(
            "no port from {FIRST} to {} is free over TCP and UDP",
            FIRST + BLOCKS * BLOCK - 1
        );
    }

    /// The whole cycle: bind for a snapshot, serve it, then serve one that does
    /// not want it.
    ///
    /// The addresses are asked a real question at each step, because the map this
    /// keeps is bookkeeping and the socket is the thing that matters. Found by
    /// review: the first version asserted the bookkeeping alone.
    #[tokio::test]
    async fn an_address_that_leaves_the_list_stops_being_served() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let first = free_address();
        let second = free_address();

        let both = listening_on(1, &[first, second]);
        listeners.bind_for(&both, None).unwrap();
        listeners.commit(&both, &service);
        assert_eq!(listeners.addresses(), sorted(&[first, second]));
        assert!(answers(first).await, "the first address does not answer");
        assert!(answers(second).await, "the second address does not answer");

        // A generation that keeps one and drops the other.
        let one = listening_on(2, &[first]);
        listeners.bind_for(&one, None).unwrap();
        listeners.commit(&one, &service);
        assert_eq!(listeners.addresses(), vec![first]);
        assert_eq!(listeners.serving(), 1);
        assert!(answers(first).await, "the address that stayed stopped");
        assert!(
            !answers(second).await,
            "the address that left the list is still answering"
        );
    }

    /// Whether a DNS query to this address is answered.
    ///
    /// One datagram and a short wait. Nothing else is listening on a port the
    /// operating system just handed out, so silence means this server is not.
    async fn answers(address: SocketAddr) -> bool {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // A minimal query for `example.test`, which the pipeline answers from its
        // own data and without an upstream.
        let mut query = vec![0x33, 0x44, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(b"\x07example\x04test\x00\x00\x01\x00\x01");
        if socket.send_to(&query, address).await.is_err() {
            return false;
        }
        let mut answer = vec![0u8; 512];
        tokio::time::timeout(
            std::time::Duration::from_millis(500),
            socket.recv_from(&mut answer),
        )
        .await
        .is_ok_and(|received| received.is_ok())
    }

    /// An address that is already served is not bound again, and it keeps
    /// serving across a generation that still asks for it.
    #[tokio::test]
    async fn an_address_that_stays_is_not_rebound() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let address = free_address();

        let first = listening_on(1, &[address]);
        listeners.bind_for(&first, None).unwrap();
        listeners.commit(&first, &service);
        let before = listeners.addresses();

        let second = listening_on(2, &[address]);
        listeners.bind_for(&second, None).unwrap();
        listeners.commit(&second, &service);

        assert_eq!(listeners.addresses(), before);
        assert_eq!(listeners.serving(), 1);
    }

    /// An address that is served keeps the worker count of its bind, and an address that a
    /// revision adds takes the count of that revision. So `Serving` reads the binds.
    #[tokio::test]
    async fn an_address_keeps_the_workers_of_its_bind() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let (kept, added) = (free_address(), free_address());

        let first = listening_with(1, &[kept], 1);
        listeners.bind_for(&first, None).unwrap();
        listeners.commit(&first, &service);
        assert_eq!(listeners.udp_workers(), [(kept, 1)].into());

        let second = listening_with(2, &[kept, added], 2);
        listeners.bind_for(&second, None).unwrap();
        listeners.commit(&second, &service);
        assert_eq!(listeners.udp_workers(), [(kept, 1), (added, 2)].into());

        let third = listening_with(3, &[added], 2);
        listeners.bind_for(&third, None).unwrap();
        listeners.commit(&third, &service);
        assert_eq!(
            listeners.udp_workers(),
            [(added, 2)].into(),
            "a dropped address"
        );
    }

    /// A port something else holds is refused by the preflight, and nothing is
    /// served because of it.
    #[tokio::test]
    async fn a_port_that_is_held_is_refused_by_the_preflight() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let held = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = held.local_addr().unwrap();

        let wanted = listening_on(1, &[address]);
        let problem = listeners
            .bind_for(&wanted, None)
            .expect_err("the address is held by this test");
        assert!(problem.contains(&address.to_string()), "{problem}");
        assert_eq!(listeners.serving(), 0);
    }

    /// Sockets bound for a change that was refused are given back at the next
    /// commit, rather than held for the life of the process.
    #[tokio::test]
    async fn sockets_bound_for_a_refused_change_are_given_back() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let running = free_address();
        let abandoned = free_address();

        // Revision 1 serves one address.
        let first = listening_on(1, &[running]);
        listeners.bind_for(&first, None).unwrap();
        listeners.commit(&first, &service);

        // Revision 2 binds another and is then refused, so nothing commits it.
        listeners
            .bind_for(&listening_on(2, &[running, abandoned]), None)
            .unwrap();

        // Revision 3 does not want it. Committing 3 drops what 2 bound, so the
        // port is free again.
        let third = listening_on(3, &[running]);
        listeners.bind_for(&third, None).unwrap();
        listeners.commit(&third, &service);
        assert_eq!(listeners.addresses(), vec![running]);

        std::net::UdpSocket::bind(abandoned)
            .expect("the socket bound for the refused change was not given back");
    }

    /// A snapshot with one plain address, these TLS addresses, and the two certificate files.
    pub(crate) fn serving_tls(
        revision: u64,
        plain: SocketAddr,
        tls: &[SocketAddr],
        certificate: &std::path::Path,
        key: &std::path::Path,
    ) -> Snapshot {
        let tls = tls
            .iter()
            .map(|address| format!("\"{address}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let raw: config::raw::Node = toml::from_str(&format!(
            "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n\
             tls_listen = [{tls}]\ntls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
            certificate.display().to_string(),
            key.display().to_string(),
        ))
        .unwrap();
        let node = Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
        Snapshot::new(
            revision,
            node,
            Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        )
    }

    /// The certificate files of `snapshot`, loaded and judged the way the preflight does it.
    fn loaded(snapshot: &Snapshot) -> Option<certificates::Loaded> {
        snapshot
            .node
            .tls_files()
            .map(|files| certificates::load(files).unwrap())
    }

    /// A self-signed certificate for `dns.example.test` and its key, made in memory.
    pub(crate) struct Made {
        pub(crate) chain: String,
        pub(crate) key: String,
        pub(crate) leaf: rustls::pki_types::CertificateDer<'static>,
    }

    /// Two certificates, so a test can swap one for the other.
    ///
    /// rcgen rather than the `make.sh` of `certificates.rs`. A process that a test spawns keeps a
    /// copy of a socket that a parallel test binds at that moment. The other test then finds
    /// the port it gave back still held until the process ends. Found by the tests of this
    /// file, which failed nearly every run beside a test that ran `make.sh`.
    pub(crate) fn made(which: usize) -> &'static Made {
        static MADE: std::sync::OnceLock<Vec<Made>> = std::sync::OnceLock::new();
        let all = MADE.get_or_init(|| {
            (0..2)
                .map(|_| {
                    let key = rcgen::KeyPair::generate().unwrap();
                    let params =
                        rcgen::CertificateParams::new(vec![String::from("dns.example.test")])
                            .unwrap();
                    let certificate = params.self_signed(&key).unwrap();
                    Made {
                        chain: certificate.pem(),
                        key: key.serialize_pem(),
                        leaf: certificate.der().clone(),
                    }
                })
                .collect()
        });
        &all[which]
    }

    /// A certificate that holds `127.0.0.1` beside `dns.example.test`, for a client that found the
    /// server by its address and checks the address rather than a name (RFC 9462 section 4.2).
    /// Apart from [`made`], because the ACME store refuses a certificate whose names are not
    /// those of its order.
    fn made_for_address() -> &'static Made {
        static MADE: std::sync::OnceLock<Made> = std::sync::OnceLock::new();
        MADE.get_or_init(|| {
            let key = rcgen::KeyPair::generate().unwrap();
            let params = rcgen::CertificateParams::new(vec![
                String::from("dns.example.test"),
                String::from("127.0.0.1"),
            ])
            .unwrap();
            let certificate = params.self_signed(&key).unwrap();
            Made {
                chain: certificate.pem(),
                key: key.serialize_pem(),
                leaf: certificate.der().clone(),
            }
        })
    }

    /// Place certificate `which` and its key at the modes certbot leaves.
    pub(crate) fn placed_pair(
        dir: &std::path::Path,
        which: usize,
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let made = made(which);
        (
            certificates::tests::placed(dir, &format!("{which}.crt"), made.chain.as_bytes(), 0o644),
            certificates::tests::placed(dir, &format!("{which}.key"), made.key.as_bytes(), 0o600),
        )
    }

    /// Whether a DNS query over TLS to this address is answered, by a client that trusts both
    /// certificates of [`made`].
    async fn answers_over_tls(address: SocketAddr) -> bool {
        leaf_over_tls(address).await.is_some()
    }

    /// The leaf certificate of a TLS connection whose DNS query was answered, or `None` where
    /// the query was not.
    pub(crate) async fn leaf_over_tls(
        address: SocketAddr,
    ) -> Option<rustls::pki_types::CertificateDer<'static>> {
        leaf_over_tls_trusting(address, &[]).await
    }

    /// [`leaf_over_tls`], by a client that also trusts `more`, such as the test CA of `make.sh`.
    pub(crate) async fn leaf_over_tls_trusting(
        address: SocketAddr,
        more: &[rustls::pki_types::CertificateDer<'static>],
    ) -> Option<rustls::pki_types::CertificateDer<'static>> {
        let mut roots = rustls::RootCertStore::empty();
        for which in 0..2 {
            roots.add(made(which).leaf.clone()).unwrap();
        }
        for root in more {
            roots.add(root.clone()).unwrap();
        }
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let name = rustls::pki_types::ServerName::try_from("dns.example.test").unwrap();

        let asked = async {
            let socket = tokio::net::TcpStream::connect(address).await.ok()?;
            let mut stream = connector.connect(name, socket).await.ok()?;
            let mut query = vec![0x33, 0x44, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            query.extend_from_slice(b"\x07example\x04test\x00\x00\x01\x00\x01");
            server::tcp::write_message(&mut stream, &query).await.ok()?;
            let answer = server::tcp::read_message(&mut stream).await.ok()?;
            if answer.get(..2) != Some(&[0x33, 0x44][..]) {
                return None;
            }
            let leaf = stream.get_ref().1.peer_certificates()?.first()?;
            Some(leaf.clone().into_owned())
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), asked)
            .await
            .ok()
            .flatten()
    }

    /// The discovery report takes its certificate parts from the certificate that serves: none
    /// before a certificate serves, and the parts of the served leaf after the commit.
    #[tokio::test]
    async fn the_discovery_report_reads_the_certificate_that_serves() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let plain = free_address();
        let report = tadoru_core::DiscoveryReport {
            name: Some(String::from("dns.example.test")),
            plain: vec![plain.ip()],
            sets: vec![plain.ip()],
            opportunistic: vec![plain.ip()],
            ..tadoru_core::DiscoveryReport::default()
        };
        listeners.publish_discovery(report.clone());
        assert_eq!(listeners.discovery_report().load().certificate, None);

        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let snapshot = serving_tls(1, plain, &[free_address()], &chain, &key);
        listeners.bind_for(&snapshot, loaded(&snapshot)).unwrap();
        listeners.commit(&snapshot, &service);
        listeners.publish_discovery(report);
        let fitted = listeners
            .discovery_report()
            .load()
            .certificate
            .clone()
            .expect("a certificate serves");
        assert!(fitted.for_name);
        assert_eq!(
            fitted.upgrades,
            [(plain.ip(), tadoru_core::Upgrade::Opportunistic)]
        );
    }

    /// An address in `tls_listen` answers DNS over TLS after the commit, with the certificate
    /// the files name, and stops when a revision drops it. The plain address beside it keeps
    /// answering throughout.
    #[tokio::test]
    async fn an_address_in_tls_listen_answers_over_tls() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let plain = free_address();
        let encrypted = free_address();

        let first = serving_tls(1, plain, &[encrypted], &chain, &key);
        listeners.bind_for(&first, loaded(&first)).unwrap();
        listeners.commit(&first, &service);
        assert_eq!(listeners.serving(), 2);
        assert!(
            answers_over_tls(encrypted).await,
            "the TLS address does not answer"
        );
        assert!(answers(plain).await, "the plain address does not answer");

        let second = serving_tls(2, plain, &[], &chain, &key);
        listeners.bind_for(&second, loaded(&second)).unwrap();
        listeners.commit(&second, &service);
        assert_eq!(listeners.addresses(), vec![plain]);
        assert!(
            !answers_over_tls(encrypted).await,
            "the TLS address that left the list is still answering"
        );
        assert!(answers(plain).await, "the plain address stopped");
    }

    /// A revision that leaves the files alone keeps the TLS configuration, and with it the
    /// sessions and ticket keys, so no client pays a full handshake for it. A revision with other files
    /// replaces it, and the listener that runs serves the new one without a restart.
    #[tokio::test]
    async fn the_configuration_changes_only_with_the_files() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (first_chain, first_key) = placed_pair(dir.path(), 0);
        let (second_chain, second_key) = placed_pair(dir.path(), 1);
        let plain = free_address();
        let encrypted = free_address();

        let first = serving_tls(1, plain, &[encrypted], &first_chain, &first_key);
        listeners.bind_for(&first, loaded(&first)).unwrap();
        listeners.commit(&first, &service);
        let before = listeners.served_configuration().unwrap();

        let same = serving_tls(2, plain, &[encrypted], &first_chain, &first_key);
        listeners.bind_for(&same, loaded(&same)).unwrap();
        listeners.commit(&same, &service);
        assert!(
            Arc::ptr_eq(&before, &listeners.served_configuration().unwrap()),
            "the same files built a new configuration"
        );

        let other = serving_tls(3, plain, &[encrypted], &second_chain, &second_key);
        listeners.bind_for(&other, loaded(&other)).unwrap();
        listeners.commit(&other, &service);
        assert!(
            !Arc::ptr_eq(&before, &listeners.served_configuration().unwrap()),
            "other files kept the old configuration"
        );
        // The client trusts both, so an answer alone does not tell them apart.
        assert_eq!(
            leaf_over_tls(encrypted).await,
            Some(made(1).leaf.clone()),
            "the listener that runs does not serve the new certificate"
        );
    }

    /// A revision that drops the files and the TLS addresses forgets the certificate, so a later
    /// revision with the same files builds it again rather than reading a pointer nobody serves.
    #[tokio::test]
    async fn a_revision_without_files_forgets_the_certificate() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let plain = free_address();
        let encrypted = free_address();

        let first = serving_tls(1, plain, &[encrypted], &chain, &key);
        listeners.bind_for(&first, loaded(&first)).unwrap();
        listeners.commit(&first, &service);
        assert!(listeners.served_configuration().is_some());

        assert_eq!(listeners.certificate_report().load().len(), 1);

        let none = listening_on(2, &[plain]);
        listeners.bind_for(&none, None).unwrap();
        listeners.commit(&none, &service);
        assert!(listeners.served_configuration().is_none());
        assert!(
            listeners.certificate_report().load().is_empty(),
            "the health report names a certificate nothing serves"
        );
        assert_eq!(listeners.addresses(), vec![plain]);
    }

    /// A revision that drops the files and the TLS addresses shows no stored session: the gauges
    /// of DoT and DoH go to 0, as after a clear. Other tests of this binary serve stores of their
    /// own at the same time and can take the place of this one, so the test puts a count in its
    /// gauges by hand, as a stored session would, rather than through a handshake.
    #[tokio::test]
    async fn a_revision_without_files_shows_no_stored_session() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let stored = |transport: &str, part: &str| -> Option<f64> {
            let series = [
                format!("transport=\"{transport}\""),
                format!("part=\"{part}\""),
            ];
            handle
                .render()
                .lines()
                .find(|line| {
                    line.starts_with(&format!("{}{{", server::telemetry::TLS_SESSIONS_STORED))
                        && series.iter().all(|label| line.contains(label.as_str()))
                })
                .and_then(|line| line.rsplit(' ').next()?.parse().ok())
        };
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let plain = free_address();
        let encrypted = free_address();

        let first = serving_tls(1, plain, &[encrypted], &chain, &key);
        listeners.bind_for(&first, loaded(&first)).unwrap();
        metrics::with_local_recorder(&recorder, || {
            listeners.commit(&first, &service);
            for transport in ["tls", "https"] {
                metrics::gauge!(
                    server::telemetry::TLS_SESSIONS_STORED,
                    "transport" => transport,
                    "part" => "new"
                )
                .set(3.0);
            }
        });
        assert_eq!(stored("tls", "new"), Some(3.0));
        assert_eq!(stored("https", "new"), Some(3.0));

        let none = listening_on(2, &[plain]);
        listeners.bind_for(&none, None).unwrap();
        metrics::with_local_recorder(&recorder, || listeners.commit(&none, &service));
        assert!(listeners.served_configuration().is_none());
        for transport in ["tls", "https"] {
            for part in ["new", "resumed"] {
                assert_eq!(
                    stored(transport, part),
                    Some(0.0),
                    "{transport} {part} after the files left"
                );
            }
        }
    }

    /// A read of the content, as the hourly one, serves a changed file from the next handshake. A
    /// broken file is refused, and the certificate before it keeps serving.
    #[tokio::test]
    async fn a_reload_serves_changed_files_and_keeps_the_old_for_broken_ones() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let place = |chain: &[u8], key: &[u8]| {
            (
                certificates::tests::placed(dir.path(), "chain.pem", chain, 0o644),
                certificates::tests::placed(dir.path(), "key.pem", key, 0o600),
            )
        };
        let (chain, key) = place(made(0).chain.as_bytes(), made(0).key.as_bytes());
        let plain = free_address();
        let encrypted = free_address();
        let first = serving_tls(1, plain, &[encrypted], &chain, &key);
        listeners.bind_for(&first, loaded(&first)).unwrap();
        listeners.commit(&first, &service);
        let live = config::Live::new(first);

        assert_eq!(
            listeners.watch_certificate(&live, watch::Look::Content),
            watch::Watched::Same,
            "nothing changed"
        );

        place(made(1).chain.as_bytes(), made(1).key.as_bytes());
        assert_eq!(
            listeners.watch_certificate(&live, watch::Look::Content),
            watch::Watched::Served
        );
        assert_eq!(
            leaf_over_tls(encrypted).await,
            Some(made(1).leaf.clone()),
            "the next handshake does not meet the renewed certificate"
        );

        place(b"not a certificate", made(1).key.as_bytes());
        let watch::Watched::Refused { refusal, .. } =
            listeners.watch_certificate(&live, watch::Look::Content)
        else {
            panic!("a broken file is refused");
        };
        assert!(refusal.contains("tls_certificate_file"), "{refusal}");
        assert_eq!(
            leaf_over_tls(encrypted).await,
            Some(made(1).leaf.clone()),
            "a broken file replaced the certificate"
        );

        // The health report names the refusal, and the next read that works clears it.
        let report = listeners.certificate_report().load_full();
        assert_eq!(report.len(), 1);
        assert_eq!(report[0].file, chain);
        assert_eq!(report[0].problem.as_deref(), Some(refusal.as_str()));
        place(made(1).chain.as_bytes(), made(1).key.as_bytes());
        assert_eq!(
            listeners.watch_certificate(&live, watch::Look::Content),
            watch::Watched::Same
        );
        assert_eq!(listeners.certificate_report().load()[0].problem, None);
    }

    /// A reload that read the files of a revision that stopped running before the store stores
    /// nothing. The revision that replaced it read its own files at its preflight.
    #[tokio::test]
    async fn a_reload_from_a_revision_that_left_stores_nothing() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (first_chain, first_key) = placed_pair(dir.path(), 0);
        let (second_chain, second_key) = placed_pair(dir.path(), 1);
        let plain = free_address();
        let encrypted = free_address();
        let first = serving_tls(1, plain, &[encrypted], &first_chain, &first_key);
        listeners.bind_for(&first, loaded(&first)).unwrap();
        listeners.commit(&first, &service);
        let before = listeners.served_configuration().unwrap();

        // The reload reads revision 1, whose files now hold certificate 1. Revision 2 is published
        // between the read and the store, so the store finds another revision running.
        let live = config::Live::new(serving_tls(
            1,
            plain,
            &[encrypted],
            &second_chain,
            &second_key,
        ));
        let read = listeners
            .read_certificate(&live, watch::Look::Content)
            .unwrap()
            .unwrap();
        live.publish(serving_tls(
            2,
            plain,
            &[encrypted],
            &first_chain,
            &first_key,
        ));

        assert_eq!(
            listeners.store_certificate(&live, read),
            watch::Watched::Stale
        );
        assert!(
            Arc::ptr_eq(&before, &listeners.served_configuration().unwrap()),
            "a reload of a revision that left replaced the certificate"
        );
    }

    /// A reload that read the files before a revision changed the source to ACME stores nothing.
    /// Where an ACME certificate serves, every transport keeps it. Where none does yet, every
    /// transport still refuses the handshake, because the reload never fills a slot that waits
    /// for ACME.
    #[tokio::test]
    async fn a_reload_from_before_a_change_to_acme_stores_nothing() {
        for issued in [true, false] {
            let (listeners, _stopping) = Listeners::new(
                1232,
                tokio::runtime::Handle::current(),
                std::env::temp_dir(),
                crate::secrets::SecretBook::unset(),
            );
            let service = DnsService::new();
            let dir = tempfile::tempdir().unwrap();
            let (file_chain, file_key) = placed_pair(dir.path(), 0);
            let (acme_chain, acme_key) = placed_pair(dir.path(), 1);
            let encrypted = Encrypted::free();
            let plain = free_address();
            let from_files = serving_all(1, plain, &encrypted, &files(&file_chain, &file_key));
            listeners
                .bind_for(&from_files, loaded(&from_files))
                .unwrap();
            listeners.commit(&from_files, &service);

            // The reload reads the files and builds what it read. The revision that changes the
            // source to ACME lands before the store.
            let live = config::Live::new(serving_all(
                1,
                plain,
                &encrypted,
                &files(&file_chain, &file_key),
            ));
            let read = listeners
                .read_certificate(&live, watch::Look::Content)
                .unwrap()
                .unwrap();
            let to_acme = serving_all(2, plain, &encrypted, ACME);
            listeners.bind_for(&to_acme, None).unwrap();
            listeners.commit(&to_acme, &service);
            if issued {
                listeners.store_issued(
                    loaded(&serving_tls(9, free_address(), &[], &acme_chain, &acme_key)).unwrap(),
                );
            }

            assert_eq!(
                listeners.store_certificate(&live, read),
                watch::Watched::Stale
            );
            if issued {
                assert_eq!(
                    leaf_over_tls(encrypted.tls).await,
                    Some(made(1).leaf.clone())
                );
                assert_eq!(
                    leaf_over_quic_offering(encrypted.quic, b"doq").await,
                    Some(made(1).leaf.clone())
                );
                assert_eq!(encrypted.served().await, [true; 4]);
            } else {
                assert_eq!(
                    encrypted.served().await,
                    [false; 4],
                    "the reload filled a slot"
                );
            }
        }
    }

    /// A client that found the server by its address uses the address as the host of its DoH
    /// request and sends no server name (RFC 9462 section 6.3). It expands the template of the DoH
    /// record of the designation and gets an answer, for each path.
    ///
    /// Expansion fills `{?dns}` as RFC 6570 section 3.2.1 does. A path of unreserved segments is
    /// one that resolution and normalization by RFC 3986 sections 5.2 and 6.2.2 leave as it is,
    /// which `doh_template` holds, so the client asks for exactly the path the listener serves.
    #[tokio::test]
    async fn a_client_that_found_the_server_by_its_address_gets_an_answer() {
        let dir = tempfile::tempdir().unwrap();
        let made = made_for_address();
        let chain = certificates::tests::placed(dir.path(), "a.crt", made.chain.as_bytes(), 0o644);
        let key = certificates::tests::placed(dir.path(), "a.key", made.key.as_bytes(), 0o600);
        for (revision, path) in (1..).zip(["/dns-query", "/resolve", "/v1/dns", "/a~b_c.d"]) {
            let (listeners, _stopping) = Listeners::new(
                1232,
                tokio::runtime::Handle::current(),
                std::env::temp_dir(),
                crate::secrets::SecretBook::unset(),
            );
            let service = DnsService::new();
            let https = free_address();
            let raw: config::raw::Node = toml::from_str(&format!(
                "listen = [\"{}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n\
                 https_listen = [\"{https}\"]\nhttp_path = {path:?}\n\
                 tls_server_name = \"dns.example.test\"\n\
                 tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
                free_address(),
                chain.display().to_string(),
                key.display().to_string(),
            ))
            .unwrap();
            let node = Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
            let snapshot = Snapshot::new(
                revision,
                node,
                Server::default(),
                config::Blocking::default(),
                config::clients::Checked::default(),
                std::collections::BTreeMap::new(),
                std::sync::Arc::default(),
            );
            listeners.bind_for(&snapshot, loaded(&snapshot)).unwrap();
            listeners.commit(&snapshot, &service);

            let template = pipeline::designation::doh_template(path).expect("a template");
            let target =
                template.replace("{?dns}", "?dns=M0QBAAABAAAAAAAAB2V4YW1wbGUEdGVzdAAAAQAB");
            assert_eq!(
                target.split('?').next(),
                Some(path),
                "the client asks for the path"
            );
            assert_eq!(
                by_address(https, &target).await,
                Some(http::StatusCode::OK),
                "{path}"
            );
        }
    }

    /// The status of a DoH GET for `target` over HTTPS, with the address as the host and no server
    /// name, by a client that checks the address in the certificate.
    async fn by_address(address: SocketAddr, target: &str) -> Option<http::StatusCode> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(made_for_address().leaf.clone()).unwrap();
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        // An address as the server name: rustls checks the address and sends no SNI.
        let name = rustls::pki_types::ServerName::IpAddress(address.ip().into());
        let request = http::Request::get(target)
            .header("host", address.to_string())
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();
        let asked = async {
            let socket = tokio::net::TcpStream::connect(address).await.ok()?;
            let stream = connector.connect(name, socket).await.ok()?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                    .await
                    .ok()?;
            tokio::spawn(connection);
            let response = sender.send_request(request).await.ok()?;
            Some(response.status())
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), asked)
            .await
            .ok()
            .flatten()
    }

    /// A snapshot with one plain address and the three HTTP listeners: `https`, `http` from a
    /// proxy at 127.0.0.1, and `doh.sock` where `socket` says, with the certificate files.
    fn serving_doh(
        revision: u64,
        plain: SocketAddr,
        https: &[SocketAddr],
        http: &[SocketAddr],
        socket: bool,
        certificate: &std::path::Path,
        key: &std::path::Path,
    ) -> Snapshot {
        let list = |addresses: &[SocketAddr]| {
            addresses
                .iter()
                .map(|address| format!("\"{address}\""))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let raw: config::raw::Node = toml::from_str(&format!(
            "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n\
             https_listen = [{}]\nhttp_listen = [{}]\nhttp_socket = {socket}\n\
             http_trust = [\"127.0.0.1\"]\n\
             tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
            list(https),
            list(http),
            certificate.display().to_string(),
            key.display().to_string(),
        ))
        .unwrap();
        let node = Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
        Snapshot::new(
            revision,
            node,
            Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        )
    }

    /// The test query by GET, as a proxy forwards it for 198.51.100.7.
    fn doh_get() -> http::Request<http_body_util::Empty<bytes::Bytes>> {
        // `example.test A`, written as base64url by hand: twelve octets of header and the question.
        http::Request::get("/dns-query?dns=M0QBAAABAAAAAAAAB2V4YW1wbGUEdGVzdAAAAQAB")
            .header("host", "dns.example.test")
            .header("x-forwarded-for", "198.51.100.7")
            .body(http_body_util::Empty::new())
            .unwrap()
    }

    /// The status of one GET over a connection already open.
    async fn status_over<S>(stream: S) -> Option<http::StatusCode>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    {
        head_over(stream).await.map(|head| head.status)
    }

    /// The status and headers of one DoH GET over `stream`.
    async fn head_over<S>(stream: S) -> Option<http::response::Parts>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    {
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .ok()?;
        tokio::spawn(connection);
        let response = sender.send_request(doh_get()).await.ok()?;
        Some(response.into_parts().0)
    }

    /// The status of a GET over HTTPS to `address`, trusting both test certificates.
    async fn over_https(address: SocketAddr) -> Option<http::StatusCode> {
        head_over_https(address).await.map(|head| head.status)
    }

    /// The status and headers of one DoH GET over HTTPS to `address`.
    async fn head_over_https(address: SocketAddr) -> Option<http::response::Parts> {
        let mut roots = rustls::RootCertStore::empty();
        for which in 0..2 {
            roots.add(made(which).leaf.clone()).unwrap();
        }
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let name = rustls::pki_types::ServerName::try_from("dns.example.test").unwrap();
        let asked = async {
            let socket = tokio::net::TcpStream::connect(address).await.ok()?;
            let stream = connector.connect(name, socket).await.ok()?;
            head_over(stream).await
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), asked)
            .await
            .ok()
            .flatten()
    }

    async fn over_http(address: SocketAddr) -> Option<http::StatusCode> {
        let asked = async {
            let socket = tokio::net::TcpStream::connect(address).await.ok()?;
            status_over(socket).await
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), asked)
            .await
            .ok()
            .flatten()
    }

    async fn over_socket(path: &std::path::Path) -> Option<http::StatusCode> {
        let asked = async {
            let socket = tokio::net::UnixStream::connect(path).await.ok()?;
            status_over(socket).await
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), asked)
            .await
            .ok()
            .flatten()
    }

    /// Put the HTTP trust of `snapshot` in the policy of `service`, as the binary builds both from
    /// one revision. `handle` checks the claim of each request against it.
    fn trust_as(service: &DnsService, snapshot: &Snapshot) {
        let running = service.settings();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                http_trust: snapshot.node.http_trust().clone(),
                http_client_header: Box::from(snapshot.node.http_client_header()),
                ..running
            },
        );
    }

    /// The three HTTP listeners answer DNS over HTTPS after the commit, and stop when a revision
    /// drops them. The plain address beside them keeps answering throughout.
    #[tokio::test]
    async fn the_http_listeners_answer_and_stop_with_the_revision() {
        // A short directory, because macOS caps the path of a socket near 104 octets.
        let runtime_dir = tempfile::Builder::new()
            .prefix("rt")
            .tempdir_in("/tmp")
            .unwrap();
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            runtime_dir.path().to_path_buf(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let plain = free_address();
        let https = free_address();
        let http = free_address();
        let socket = runtime_dir.path().join(server::https::SOCKET);

        let first = serving_doh(1, plain, &[https], &[http], true, &chain, &key);
        trust_as(&service, &first);
        listeners.bind_for(&first, loaded(&first)).unwrap();
        listeners.commit(&first, &service);
        assert_eq!(listeners.serving(), 4, "plain, HTTPS, HTTP and the socket");
        assert_eq!(over_https(https).await, Some(http::StatusCode::OK));
        assert_eq!(over_http(http).await, Some(http::StatusCode::OK));
        assert_eq!(over_socket(&socket).await, Some(http::StatusCode::OK));

        let second = serving_doh(2, plain, &[], &[], false, &chain, &key);
        listeners.bind_for(&second, loaded(&second)).unwrap();
        listeners.commit(&second, &service);
        assert_eq!(listeners.addresses(), vec![plain]);
        assert_eq!(over_https(https).await, None, "HTTPS still answers");
        assert_eq!(over_http(http).await, None, "HTTP still answers");
        assert_eq!(over_socket(&socket).await, None, "the socket still answers");
        assert!(answers(plain).await, "the plain address stopped");
    }

    /// A revision with other certificate files reaches the HTTPS listener without a restart, as it
    /// reaches DoT, and the two listeners hold configurations of their own.
    #[tokio::test]
    async fn a_new_certificate_reaches_the_https_listener() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (first_chain, first_key) = placed_pair(dir.path(), 0);
        let (second_chain, second_key) = placed_pair(dir.path(), 1);
        let plain = free_address();
        let https = free_address();

        let first = serving_doh(1, plain, &[https], &[], false, &first_chain, &first_key);
        trust_as(&service, &first);
        listeners.bind_for(&first, loaded(&first)).unwrap();
        listeners.commit(&first, &service);
        let lives = listeners.slots().served.as_ref().unwrap().lives.clone();
        assert!(
            !Arc::ptr_eq(
                &lives.dot.load_full().unwrap(),
                &lives.doh.load_full().unwrap()
            ),
            "DoT and DoH share one configuration"
        );
        assert_eq!(
            lives.doh.load_full().unwrap().alpn_protocols(),
            [b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        let before = lives.doh.load_full().unwrap();

        let other = serving_doh(2, plain, &[https], &[], false, &second_chain, &second_key);
        listeners.bind_for(&other, loaded(&other)).unwrap();
        listeners.commit(&other, &service);
        assert!(
            !Arc::ptr_eq(&before, &lives.doh.load_full().unwrap()),
            "the HTTPS configuration stayed"
        );
        assert_eq!(over_https(https).await, Some(http::StatusCode::OK));
    }

    /// A new certificate is installed on every QUIC endpoint that runs, so the next QUIC handshake
    /// meets it. quinn reads no pointer, so this is the one path a QUIC endpoint has to it.
    #[tokio::test]
    async fn a_new_certificate_reaches_a_quic_endpoint() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (first_chain, first_key) = placed_pair(dir.path(), 0);
        let (second_chain, second_key) = placed_pair(dir.path(), 1);
        let plain = free_address();
        let https = free_address();

        let first = serving_doh(1, plain, &[https], &[], false, &first_chain, &first_key);
        trust_as(&service, &first);
        listeners.bind_for(&first, loaded(&first)).unwrap();
        listeners.commit(&first, &service);

        // An endpoint of DoQ on the configuration served now, as the listener set registers one.
        let protocol = server::quic::Protocol::Doq;
        let tuning = server::quic::Tuning {
            idle_timeout: std::time::Duration::from_secs(30),
            max_streams: 100,
            backlog: 256,
        };
        let endpoint = {
            let mut slots = listeners.slots();
            let served = slots.served.as_mut().unwrap();
            let crypto = served.quic.as_ref().unwrap().of(protocol);
            let config = server::quic::server_config(crypto, tuning, protocol);
            let bound = server::quic::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let listening = bound.endpoint(Some(config.clone())).unwrap();
            served.endpoints.push(server::quic::Live::new(
                listening.clone(),
                protocol,
                tuning,
                Some(config),
            ));
            listening
        };
        // The accept loop of the server, which holds each connection until the client closes it.
        tokio::spawn(server::quic::accept(
            endpoint.clone(),
            protocol,
            service.clone(),
            server::quic::Places::default(),
            |connection, admission| async move {
                connection.closed().await;
                drop(admission);
            },
        ));
        let address = endpoint.local_addr().unwrap();
        assert_eq!(leaf_over_quic(address).await, Some(made(0).leaf.clone()));

        let other = serving_doh(2, plain, &[https], &[], false, &second_chain, &second_key);
        listeners.bind_for(&other, loaded(&other)).unwrap();
        listeners.commit(&other, &service);
        assert_eq!(leaf_over_quic(address).await, Some(made(1).leaf.clone()));
        endpoint.close(quinn::VarInt::from_u32(0), b"");
    }

    /// DoQ and DoH3 of one certificate share their ticket keys as `Configurations::of` builds
    /// them: a ticket that the DoQ endpoint issued resumes on the DoH3 endpoint. The
    /// client counts the certificates it checks, and a resumed handshake sends none. The control
    /// serves DoH3 from a second build of the same key, whose keys are its own, so the same
    /// ticket, offered there, ends in a full handshake.
    #[tokio::test]
    async fn doq_and_doh3_of_one_certificate_share_their_ticket_keys() {
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let snapshot = serving_tls(1, free_address(), &[free_address()], &chain, &key);
        for shared in [true, false] {
            let built = Configurations::of(loaded(&snapshot).unwrap().key).unwrap();
            let apart = Configurations::of(loaded(&snapshot).unwrap().key).unwrap();
            let doh3 = if shared { &built } else { &apart };
            let doq = quic_on(built.quic.of(server::quic::Protocol::Doq));
            let http3 = quic_on(doh3.quic.of(server::quic::Protocol::Http3));

            let store = Arc::new(Tickets::default());
            let mut roots = rustls::RootCertStore::empty();
            roots.add(made(0).leaf.clone()).unwrap();
            let checking = Arc::new(Checking {
                inner: rustls::client::WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    Arc::new(rustls::crypto::ring::default_provider()),
                )
                .build()
                .unwrap(),
                checked: std::sync::atomic::AtomicUsize::new(0),
            });
            // rustls offers a ticket only to a client of the verifier and the client certificates
            // that stored it, so the two clients share both.
            let mut resolver = None;
            let mut client_of = |alpn: &[u8]| {
                let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::clone(&checking) as _)
                .with_no_client_auth();
                tls.client_auth_cert_resolver = Arc::clone(
                    resolver.get_or_insert_with(|| Arc::clone(&tls.client_auth_cert_resolver)),
                );
                tls.alpn_protocols = vec![alpn.to_vec()];
                tls.resumption = rustls::client::Resumption::store(Arc::clone(&store) as _);
                let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
                let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
                client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
                client
            };
            let doq_client = client_of(b"doq");
            let http3_client = client_of(b"h3");

            let first = doq_client
                .connect(doq.local_addr().unwrap(), "dns.example.test")
                .unwrap()
                .await
                .unwrap();
            for _ in 0..200 {
                if store.inserted.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            first.close(quinn::VarInt::from_u32(0), b"");
            assert_eq!(checking.checked(), 1);
            let second = http3_client
                .connect(http3.local_addr().unwrap(), "dns.example.test")
                .unwrap()
                .await
                .expect("the DoH3 handshake failed");
            assert_eq!(
                store.offered.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "the client offered no ticket, so the test proves nothing"
            );
            assert_eq!(checking.checked() == 1, shared, "shared {shared}");
            second.close(quinn::VarInt::from_u32(0), b"");
            for endpoint in [doq, http3] {
                endpoint.close(quinn::VarInt::from_u32(0), b"");
            }
        }
    }

    /// A QUIC endpoint on loopback that serves `crypto` and holds each connection until its
    /// client closes it.
    fn quic_on(crypto: Arc<quinn::crypto::rustls::QuicServerConfig>) -> quinn::Endpoint {
        let config = quinn::ServerConfig::with_crypto(crypto);
        let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let accepting = endpoint.clone();
        tokio::spawn(async move {
            while let Some(incoming) = accepting.accept().await {
                tokio::spawn(async move {
                    if let Ok(connection) = incoming.await {
                        connection.closed().await;
                    }
                });
            }
        });
        endpoint
    }

    /// A verifier of the client that counts the certificates it checks.
    #[derive(Debug)]
    struct Checking {
        inner: Arc<rustls::client::WebPkiServerVerifier>,
        checked: std::sync::atomic::AtomicUsize,
    }

    impl Checking {
        fn checked(&self) -> usize {
            self.checked.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl rustls::client::danger::ServerCertVerifier for Checking {
        fn verify_server_cert(
            &self,
            end_entity: &rustls::pki_types::CertificateDer<'_>,
            intermediates: &[rustls::pki_types::CertificateDer<'_>],
            server_name: &rustls::pki_types::ServerName<'_>,
            ocsp_response: &[u8],
            now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            self.checked
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            )
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            self.inner.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            self.inner.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
    }

    /// The session store of a client, with a count of the tickets it stored and of the ones it
    /// gave to a handshake to offer.
    #[derive(Debug)]
    struct Tickets {
        inner: rustls::client::ClientSessionMemoryCache,
        inserted: std::sync::atomic::AtomicUsize,
        offered: std::sync::atomic::AtomicUsize,
    }

    impl Default for Tickets {
        fn default() -> Self {
            Self {
                inner: rustls::client::ClientSessionMemoryCache::new(16),
                inserted: std::sync::atomic::AtomicUsize::new(0),
                offered: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    impl rustls::client::ClientSessionStore for Tickets {
        fn set_kx_hint(
            &self,
            name: rustls::pki_types::ServerName<'static>,
            group: rustls::NamedGroup,
        ) {
            self.inner.set_kx_hint(name, group);
        }
        fn kx_hint(&self, name: &rustls::pki_types::ServerName<'_>) -> Option<rustls::NamedGroup> {
            self.inner.kx_hint(name)
        }
        fn set_tls12_session(
            &self,
            name: rustls::pki_types::ServerName<'static>,
            value: rustls::client::Tls12ClientSessionValue,
        ) {
            self.inner.set_tls12_session(name, value);
        }
        fn tls12_session(
            &self,
            name: &rustls::pki_types::ServerName<'_>,
        ) -> Option<rustls::client::Tls12ClientSessionValue> {
            self.inner.tls12_session(name)
        }
        fn remove_tls12_session(&self, name: &rustls::pki_types::ServerName<'static>) {
            self.inner.remove_tls12_session(name);
        }
        fn insert_tls13_ticket(
            &self,
            name: rustls::pki_types::ServerName<'static>,
            value: rustls::client::Tls13ClientSessionValue,
        ) {
            self.inserted
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.insert_tls13_ticket(name, value);
        }
        fn take_tls13_ticket(
            &self,
            name: &rustls::pki_types::ServerName<'static>,
        ) -> Option<rustls::client::Tls13ClientSessionValue> {
            let ticket = self.inner.take_tls13_ticket(name);
            if ticket.is_some() {
                self.offered
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            ticket
        }
    }

    /// The leaf a DoQ endpoint at this address presents, to a client that trusts both
    /// certificates of [`made`].
    async fn leaf_over_quic(
        address: SocketAddr,
    ) -> Option<rustls::pki_types::CertificateDer<'static>> {
        leaf_over_quic_offering(address, b"doq").await
    }

    /// The leaf a QUIC endpoint at this address presents to a client that offers `alpn`, or
    /// `None` where the handshake fails.
    async fn leaf_over_quic_offering(
        address: SocketAddr,
        alpn: &[u8],
    ) -> Option<rustls::pki_types::CertificateDer<'static>> {
        let mut roots = rustls::RootCertStore::empty();
        for which in 0..2 {
            roots.add(made(which).leaf.clone()).unwrap();
        }
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        tls.alpn_protocols = vec![alpn.to_vec()];
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
        let connecting = client.connect(address, "dns.example.test").unwrap();
        let connection = tokio::time::timeout(std::time::Duration::from_secs(5), connecting)
            .await
            .ok()?
            .ok()?;
        let leaf = connection
            .peer_identity()?
            .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
            .ok()?
            .first()
            .cloned();
        client.close(quinn::VarInt::from_u32(0), b"");
        leaf
    }

    /// A snapshot that serves plain DNS on `plain` and one address of each encrypted transport,
    /// with the certificate that `source` names in TOML.
    fn serving_all(
        revision: u64,
        plain: SocketAddr,
        encrypted: &Encrypted,
        source: &str,
    ) -> Snapshot {
        let raw: config::raw::Node = toml::from_str(&format!(
            "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n\
             tls_listen = [\"{}\"]\nhttps_listen = [\"{}\"]\n\
             quic_listen = [\"{}\"]\nhttp3_listen = [\"{}\"]\n{source}",
            encrypted.tls, encrypted.https, encrypted.quic, encrypted.http3,
        ))
        .unwrap();
        let node = Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
        Snapshot::new(
            revision,
            node,
            Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        )
    }

    /// One address of each encrypted transport.
    struct Encrypted {
        tls: SocketAddr,
        https: SocketAddr,
        quic: SocketAddr,
        http3: SocketAddr,
    }

    impl Encrypted {
        fn free() -> Self {
            Self {
                tls: free_address(),
                https: free_address(),
                quic: free_address(),
                http3: free_address(),
            }
        }

        /// Which of DoT, DoH, DoQ and DoH3 finish a handshake and present a certificate of
        /// [`made`].
        async fn served(&self) -> [bool; 4] {
            [
                answers_over_tls(self.tls).await,
                over_https(self.https).await.is_some(),
                leaf_over_quic_offering(self.quic, b"doq").await.is_some(),
                leaf_over_quic_offering(self.http3, b"h3").await.is_some(),
            ]
        }
    }

    /// The ACME entries of a node that takes its certificate from an authority.
    const ACME: &str = "acme_names = [\"dns.example.test\"]\nacme_terms_agreed = true\n\
                        acme_challenge = \"tls-alpn-01\"\n";

    /// The files of `which` as the source, in TOML.
    fn files(chain: &std::path::Path, key: &std::path::Path) -> String {
        format!(
            "tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
            chain.display().to_string(),
            key.display().to_string()
        )
    }

    /// With ACME as the source and no order finished, all four transports listen and refuse every
    /// handshake. After a store, the next handshake on each one succeeds.
    #[tokio::test]
    async fn an_empty_slot_refuses_until_a_certificate_is_stored() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let encrypted = Encrypted::free();
        let waiting = serving_all(1, free_address(), &encrypted, ACME);
        listeners.bind_for(&waiting, None).unwrap();
        listeners.commit(&waiting, &service);
        assert_eq!(encrypted.served().await, [false; 4], "an empty slot served");

        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let issued = loaded(&serving_tls(9, free_address(), &[], &chain, &key)).unwrap();
        listeners.store_issued(issued);
        assert_eq!(
            encrypted.served().await,
            [true; 4],
            "the stored certificate"
        );

        // A revision with the same entries keeps what serves.
        let again = serving_all(2, free_address(), &encrypted, ACME);
        listeners.bind_for(&again, None).unwrap();
        listeners.commit(&again, &service);
        assert_eq!(
            encrypted.served().await,
            [true; 4],
            "a revision emptied the slot"
        );
    }

    /// Each running listener of DNS keeps one handle on each of its sockets, on its own address,
    /// and the others keep none. A listener that stops drops its handles, so its ports come back.
    #[tokio::test]
    async fn each_listener_of_dns_keeps_a_handle_on_each_socket() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let (plain, http, door) = (free_address(), free_address(), free_address());
        let encrypted = Encrypted::free();
        // Two workers, the HTTP of a proxy and a door of the API, beside one address of each
        // encrypted transport.
        let raw: config::raw::Node = toml::from_str(&format!(
            "listen = [\"{plain}\"]\nudp_workers = 2\nmetrics_listen = \"\"\n\
             tls_listen = [\"{}\"]\nhttps_listen = [\"{}\"]\nhttp_listen = [\"{http}\"]\n\
             quic_listen = [\"{}\"]\nhttp3_listen = [\"{}\"]\napi_listen = [\"{door}\"]\n{ACME}",
            encrypted.tls, encrypted.https, encrypted.quic, encrypted.http3,
        ))
        .unwrap();
        let all = Snapshot::new(
            1,
            Node::validate(raw, std::path::Path::new("node.toml")).unwrap(),
            Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        );
        listeners.bind_for(&all, None).unwrap();
        listeners.commit(&all, &service);
        // The tasks run first, so a handle that a task let go when it started no longer upgrades.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(answers(plain).await, "the plain address does not answer");

        let expected: std::collections::BTreeMap<_, _> = [
            ((Kind::Plain, plain), (vec![plain, plain], Some(plain))),
            ((Kind::Tls, encrypted.tls), (vec![], Some(encrypted.tls))),
            (
                (Kind::Https, encrypted.https),
                (vec![], Some(encrypted.https)),
            ),
            ((Kind::Http, http), (vec![], Some(http))),
            ((Kind::Quic, encrypted.quic), (vec![encrypted.quic], None)),
            (
                (Kind::Http3, encrypted.http3),
                (vec![encrypted.http3], None),
            ),
            ((Kind::Api, door), (vec![], None)),
        ]
        .into();
        assert_eq!(listeners.handle_addresses(), expected);

        // A revision that serves another plain address alone, with one worker.
        let other = free_address();
        let one = listening_on(2, &[other]);
        listeners.bind_for(&one, None).unwrap();
        listeners.commit(&one, &service);
        assert_eq!(
            listeners.handle_addresses(),
            [((Kind::Plain, other), (vec![other], Some(other)))].into()
        );
        // The tasks end after their abort, and a handle that outlived them would hold the port. A
        // worker that shares its address would also take a share of the datagrams of a later bind.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        for (name, address, tcp) in [
            ("UDP", plain, false),
            ("TCP", plain, true),
            ("TLS", encrypted.tls, true),
            ("HTTPS", encrypted.https, true),
            ("HTTP", http, true),
            ("QUIC", encrypted.quic, false),
            ("HTTP/3", encrypted.http3, false),
        ] {
            let free = || match tcp {
                true => std::net::TcpListener::bind(address).is_ok(),
                false => std::net::UdpSocket::bind(address).is_ok(),
            };
            while !free() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the {name} port is still held"
                );
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }
    }

    /// A snapshot that serves plain DNS on `plain` with two workers, DoQ, HTTP/3 and DoT at the
    /// three addresses of `encrypted`, with ACME as the source of the certificate, and `options` of
    /// `node.toml` on top.
    fn serving_udp(
        revision: u64,
        plain: &[SocketAddr],
        encrypted: (SocketAddr, SocketAddr, SocketAddr),
        options: &str,
    ) -> Snapshot {
        let listen = plain
            .iter()
            .map(|address| format!("\"{address}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let raw: config::raw::Node = toml::from_str(&format!(
            "listen = [{listen}]\nudp_workers = 2\nmetrics_listen = \"\"\n\
             quic_listen = [\"{}\"]\nhttp3_listen = [\"{}\"]\ntls_listen = [\"{}\"]\n{ACME}{options}",
            encrypted.0, encrypted.1, encrypted.2,
        ))
        .unwrap();
        Snapshot::new(
            revision,
            Node::validate(raw, std::path::Path::new("node.toml")).unwrap(),
            Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        )
    }

    /// The buffers of a fresh UDP socket of a listener on the loopback, which no setting touched, in
    /// the terms of the settings: the default of the kernel.
    fn kernel_buffers() -> (usize, usize) {
        use server::handle::Direction;
        let bound = server::udp::bind_all("127.0.0.1:0".parse().unwrap(), 1).unwrap();
        let handle = &bound.handles()[0];
        (
            handle.buffer(Direction::Receive).unwrap(),
            handle.buffer(Direction::Send).unwrap(),
        )
    }

    /// Two sizes of a buffer in KiB, unlike the default of the kernel and under the caps of this
    /// host, or `None` where the caps leave none.
    fn asked_kib() -> Option<(u32, u32)> {
        let cap = |name: &str| -> usize {
            std::fs::read_to_string(format!("/proc/sys/net/core/{name}"))
                .ok()
                .and_then(|text| text.trim().parse().ok())
                .unwrap_or(usize::MAX)
        };
        let (receive, send) = kernel_buffers();
        let pick = |default: usize, cap: usize| {
            [64_u32, 96, 128].into_iter().find(|kib| {
                let bytes = *kib as usize * 1024;
                bytes != default && bytes <= cap
            })
        };
        let asked = pick(receive, cap("rmem_max")).zip(pick(send, cap("wmem_max")));
        if asked.is_none() {
            eprintln!("skipped: the caps of this host leave no buffer to ask for");
        }
        asked
    }

    /// The buffers that a reset gives back on this host, in the terms of the settings. A reset asks
    /// for the default, and the cap of now cuts it, so a host whose default is above its cap gets
    /// the cap. In these terms an odd raw default comes back alike.
    fn reset_buffers() -> (usize, usize) {
        use server::handle::{Direction, cap};
        let (receive, send) = kernel_buffers();
        let at_most = |size: usize, direction| cap(direction).map_or(size, |cap| size.min(cap));
        (
            at_most(receive, Direction::Receive),
            at_most(send, Direction::Send),
        )
    }

    /// The value of the gauge of `address` and `direction` that `rendered` shows, if any.
    fn buffer_gauge(
        rendered: &metrics_exporter_prometheus::PrometheusHandle,
        address: SocketAddr,
        direction: &str,
    ) -> Option<f64> {
        rendered
            .render()
            .lines()
            .find(|line| {
                line.starts_with(&format!("{}{{", server::telemetry::UDP_SOCKET_BUFFER))
                    && line.contains(&format!("address=\"{address}\""))
                    && line.contains(&format!("direction=\"{direction}\""))
            })
            .and_then(|line| line.rsplit(' ').next()?.parse().ok())
    }

    /// The UDP sockets of the plain workers, DoQ and HTTP/3 take the buffers of a revision while
    /// they serve, and give back the default of the kernel when a revision removes them, where the
    /// cap of the host lets them. The gauge of each address follows, from the first commit on.
    /// Nothing is bound again: the handles of the sockets are the ones of the first bind.
    #[tokio::test]
    async fn a_revision_sets_the_buffers_of_the_sockets_that_serve_and_takes_them_back() {
        let Some((receive_kib, send_kib)) = asked_kib() else {
            return;
        };
        let (receive, send) = (receive_kib as usize * 1024, send_kib as usize * 1024);
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let rendered = recorder.handle();
        let gauge = |address, direction| buffer_gauge(&rendered, address, direction);
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let plain = free_address();
        let quic = (free_address(), free_address(), free_address());
        let kernel = kernel_buffers();
        let reset = reset_buffers();
        let every = |listeners: &Listeners, sizes: (usize, usize), when: &str| {
            let buffers = listeners.buffers();
            assert_eq!(buffers.len(), 3, "{when}: {buffers:?}");
            for (key, sockets) in buffers {
                let count = if key.0 == Kind::Plain { 2 } else { 1 };
                assert_eq!(sockets, vec![sizes; count], "{when}: {key:?}");
            }
        };

        let none = serving_udp(1, &[plain], quic, "");
        listeners.bind_for(&none, None).unwrap();
        metrics::with_local_recorder(&recorder, || listeners.commit(&none, &service));
        let handles = listeners.handle_addresses();
        every(&listeners, kernel, "revision 1");
        #[allow(clippy::cast_precision_loss)]
        for address in [plain, quic.0, quic.1] {
            assert_eq!(
                gauge(address, "receive"),
                Some(kernel.0 as f64),
                "{address} at first"
            );
        }

        let some = serving_udp(
            2,
            &[plain],
            quic,
            &format!(
                "tcp_backlog = 64\nudp_receive_buffer_kib = {receive_kib}\nudp_send_buffer_kib = {send_kib}\n"
            ),
        );
        listeners.bind_for(&some, None).unwrap();
        metrics::with_local_recorder(&recorder, || listeners.commit(&some, &service));
        every(&listeners, (receive, send), "revision 2");
        assert_eq!(
            listeners.handle_addresses(),
            handles,
            "a socket was bound again"
        );
        #[allow(clippy::cast_precision_loss)]
        for address in [plain, quic.0, quic.1] {
            assert_eq!(gauge(address, "receive"), Some(receive as f64), "{address}");
            assert_eq!(gauge(address, "send"), Some(send as f64), "{address}");
        }

        let again = serving_udp(3, &[plain], quic, "");
        listeners.bind_for(&again, None).unwrap();
        metrics::with_local_recorder(&recorder, || listeners.commit(&again, &service));
        every(&listeners, reset, "revision 3");
        #[allow(clippy::cast_precision_loss)]
        for address in [plain, quic.0, quic.1] {
            assert_eq!(gauge(address, "receive"), Some(reset.0 as f64), "{address}");
            assert_eq!(gauge(address, "send"), Some(reset.1 as f64), "{address}");
        }
    }

    /// The plain workers, DoQ and HTTP/3 take the buffers of a revision at their bind. A socket
    /// bound while a buffer is set gives back the default of the kernel when a revision removes the
    /// setting, not the size of its bind. An address that a revision adds takes
    /// the buffers of that revision at once, beside one that served before it.
    #[tokio::test]
    async fn a_socket_bound_with_a_buffer_goes_back_to_the_kernel_default() {
        let Some((receive_kib, send_kib)) = asked_kib() else {
            return;
        };
        let asked = (receive_kib as usize * 1024, send_kib as usize * 1024);
        let options =
            format!("udp_receive_buffer_kib = {receive_kib}\nudp_send_buffer_kib = {send_kib}\n");
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let (first, added) = (free_address(), free_address());
        let quic = (free_address(), free_address(), free_address());
        let reset = reset_buffers();
        let of =
            |listeners: &Listeners, address| listeners.buffers()[&(Kind::Plain, address)].clone();

        let bound = serving_udp(1, &[first], quic, &options);
        listeners.bind_for(&bound, None).unwrap();
        listeners.commit(&bound, &service);
        assert_eq!(of(&listeners, first), vec![asked; 2], "at the bind");
        for key in [(Kind::Quic, quic.0), (Kind::Http3, quic.1)] {
            assert_eq!(
                listeners.buffers()[&key],
                vec![asked],
                "{key:?} at the bind"
            );
        }

        let removed = serving_udp(2, &[first], quic, "");
        listeners.bind_for(&removed, None).unwrap();
        listeners.commit(&removed, &service);
        assert_eq!(of(&listeners, first), vec![reset; 2], "after the removal");

        let added_with = serving_udp(3, &[first, added], quic, &options);
        listeners.bind_for(&added_with, None).unwrap();
        listeners.commit(&added_with, &service);
        assert_eq!(of(&listeners, added), vec![asked; 2], "the new address");
        assert_eq!(
            of(&listeners, first),
            vec![asked; 2],
            "the address that served"
        );
    }

    /// The start commits its first revision before the recorder of metrics runs, so the gauge of
    /// a buffer shows only once `publish_buffers` sets it again, as the binary does when it
    /// installs the recorder.
    #[tokio::test]
    async fn the_buffers_show_once_the_recorder_runs() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let plain = free_address();
        let quic = (free_address(), free_address(), free_address());
        let serving = serving_udp(1, &[plain], quic, "");
        listeners.bind_for(&serving, None).unwrap();
        listeners.commit(&serving, &service);

        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let rendered = recorder.handle();
        assert_eq!(buffer_gauge(&rendered, plain, "receive"), None);
        metrics::with_local_recorder(&recorder, || listeners.publish_buffers());
        let kernel = kernel_buffers();
        #[allow(clippy::cast_precision_loss)]
        for address in [plain, quic.0, quic.1] {
            assert_eq!(
                buffer_gauge(&rendered, address, "receive"),
                Some(kernel.0 as f64),
                "{address}"
            );
            assert_eq!(
                buffer_gauge(&rendered, address, "send"),
                Some(kernel.1 as f64),
                "{address}"
            );
        }
    }

    /// What this thread logs while it lives.
    struct Logged {
        kept: Arc<std::sync::Mutex<Vec<u8>>>,
        _default: tracing::subscriber::DefaultGuard,
    }

    impl Logged {
        fn start() -> Self {
            // A second dispatcher alive for the whole binary, so the interest of a callsite is
            // never cached from a thread with no subscriber (`server/src/testing.rs` does the
            // same).
            static SECOND: std::sync::LazyLock<tracing::Dispatch> =
                std::sync::LazyLock::new(|| {
                    tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
                });
            std::sync::LazyLock::force(&SECOND);
            let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
            let writer = Arc::clone(&kept);
            let subscriber = tracing_subscriber::fmt()
                .with_writer(move || Kept(Arc::clone(&writer)))
                .with_ansi(false)
                .with_max_level(tracing::Level::WARN)
                .finish();
            Self {
                kept,
                _default: tracing::subscriber::set_default(subscriber),
            }
        }

        fn text(&self) -> String {
            String::from_utf8_lossy(&self.kept.lock().unwrap()).into_owned()
        }
    }

    struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A bind writes neither the gauge nor the lines of its buffers, so a candidate that never
    /// commits leaves no series and no warning. Its commit writes both. The
    /// buffer asked, 64 MiB, is above the cap of a host with the sysctls of the kernel, so its
    /// commit warns.
    #[tokio::test]
    async fn a_candidate_that_never_commits_says_nothing_of_its_buffers() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let plain = free_address();
        let quic = (free_address(), free_address(), free_address());
        let options = "udp_receive_buffer_kib = 65536\n";
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let rendered = recorder.handle();
        let logged = Logged::start();

        let dropped = serving_udp(1, &[plain], quic, options);
        metrics::with_local_recorder(&recorder, || {
            listeners.bind_for(&dropped, None).unwrap();
            listeners.forget_prepared();
        });
        assert_eq!(buffer_gauge(&rendered, plain, "receive"), None);
        assert!(
            !logged.text().contains("buffer of the UDP sockets"),
            "{}",
            logged.text()
        );

        let committed = serving_udp(2, &[plain], quic, options);
        metrics::with_local_recorder(&recorder, || {
            listeners.bind_for(&committed, None).unwrap();
            listeners.commit(&committed, &service);
        });
        assert!(buffer_gauge(&rendered, plain, "receive").is_some());
        let capped = server::handle::cap(server::handle::Direction::Receive)
            .is_some_and(|cap| cap < 64 * 1024 * 1024);
        assert_eq!(
            logged.text().contains("buffer of the UDP sockets"),
            capped,
            "{}",
            logged.text()
        );
    }

    /// The backlog of a revision reaches each TCP listener of DNS: plain TCP, DoT, DoH and
    /// `http_listen`, at its bind and at each revision that changes it, and the default of 128
    /// comes back when a revision removes it. The kernel cannot give the backlog back, so the test
    /// reads what each handle asked last.
    #[tokio::test]
    async fn a_revision_sets_the_backlog_of_each_tcp_listener() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let (plain, tls, https, http) = (
            free_address(),
            free_address(),
            free_address(),
            free_address(),
        );
        let revision = |number: u64, options: &str| {
            let raw: config::raw::Node = toml::from_str(&format!(
                "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n\
                 tls_listen = [\"{tls}\"]\nhttps_listen = [\"{https}\"]\n\
                 http_listen = [\"{http}\"]\n{ACME}{options}"
            ))
            .unwrap();
            Snapshot::new(
                number,
                Node::validate(raw, std::path::Path::new("node.toml")).unwrap(),
                Server::default(),
                config::Blocking::default(),
                config::clients::Checked::default(),
                std::collections::BTreeMap::new(),
                std::sync::Arc::default(),
            )
        };
        let every = |backlog: u32| -> std::collections::BTreeMap<_, _> {
            [
                ((Kind::Plain, plain), backlog),
                ((Kind::Tls, tls), backlog),
                ((Kind::Https, https), backlog),
                ((Kind::Http, http), backlog),
            ]
            .into()
        };
        for (number, options, backlog) in [
            (1, "tcp_backlog = 64\n", 64),
            (2, "tcp_backlog = 200\n", 200),
            (3, "", 128),
        ] {
            let snapshot = revision(number, options);
            listeners.bind_for(&snapshot, None).unwrap();
            listeners.commit(&snapshot, &service);
            assert_eq!(listeners.backlogs(), every(backlog), "revision {number}");
        }
    }

    /// The line of `net.core.somaxconn` comes at the first commit and at a commit that changes the
    /// backlog, where the backlog is above the cap, and not at a commit that keeps it.
    #[test]
    fn the_somaxconn_line_comes_where_the_backlog_is_new() {
        let options = |backlog| SocketOptions {
            backlog,
            buffers: server::handle::Buffers::KERNEL,
        };
        let line = |before, now, cap| backlog_line(before, options(now), cap).is_some();
        assert!(line(None, 4096, Some(128)), "the first commit");
        assert!(line(Some(options(128)), 4096, Some(128)), "a change");
        assert!(
            !line(Some(options(4096)), 4096, Some(128)),
            "the same backlog"
        );
        assert!(!line(None, 128, Some(128)), "at the cap");
        assert!(!line(None, 4096, None), "no cap that reads");
    }

    /// The tasks that serve hold the handles, and the listener set holds weak ones. So when the
    /// runtime stops, as at the stop of the server, the sockets close while the listener set lives
    /// on. A strong handle in the set would hold each port.
    #[test]
    fn a_stopped_runtime_gives_back_the_ports_while_the_listeners_live() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (listeners, _stopping) = Listeners::new(
            1232,
            runtime.handle().clone(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let address = free_address();
        let serving = listening_with(1, &[address], 2);
        listeners.bind_for(&serving, None).unwrap();
        listeners.commit(&serving, &service);
        assert_eq!(
            listeners.handle_addresses(),
            [((Kind::Plain, address), (vec![address; 2], Some(address)))].into()
        );

        runtime.shutdown_timeout(std::time::Duration::from_secs(5));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::net::UdpSocket::bind(address).is_err()
            || std::net::TcpListener::bind(address).is_err()
        {
            assert!(
                std::time::Instant::now() < deadline,
                "the ports of {address} are still held"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(
            listeners.serving(),
            1,
            "the listener set let go of its entry"
        );
        assert_eq!(
            listeners.handle_addresses(),
            [((Kind::Plain, address), (vec![], None))].into(),
            "a weak handle upgraded after its socket closed"
        );
    }

    /// The descriptors of one plain address of three workers, counted in a child process where no
    /// other test opens a file. Its preflight and its commit cost two for each of its four sockets,
    /// the socket and its handle: 8. A revision that replaces it with another address holds both
    /// sets between its preflight and its commit, 16, and the old set closes after the commit.
    /// `tadoru/tests/packaging.rs` counts the limit of the unit at these costs.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_listener_costs_two_descriptors_a_socket_and_a_replacement_holds_both() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "listeners::tests::a_child_that_counts_its_descriptors",
                "--ignored",
                "--test-threads=1",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "the child ran no test"
        );
    }

    /// The child of `a_listener_costs_two_descriptors_a_socket_and_a_replacement_holds_both`.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "a_listener_costs_two_descriptors_a_socket_and_a_replacement_holds_both runs it in \
                a child process"]
    fn a_child_that_counts_its_descriptors() {
        // The fewest open descriptors over a few reads. The sampler of the drops of the kernel
        // opens the tables of `/proc` for a moment on a thread of its own, and a read can see it.
        fn open() -> usize {
            (0..10)
                .map(|_| {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    std::fs::read_dir("/proc/self/fd").unwrap().count()
                })
                .min()
                .unwrap()
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (listeners, _stopping) = Listeners::new(
            1232,
            runtime.handle().clone(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let (first, second) = (free_address(), free_address());
        let before = open();

        let one = listening_with(1, &[first], 3);
        listeners.bind_for(&one, None).unwrap();
        assert_eq!(open(), before + 8, "after the preflight");
        listeners.commit(&one, &service);
        assert_eq!(open(), before + 8, "after the commit");

        let two = listening_with(2, &[second], 3);
        listeners.bind_for(&two, None).unwrap();
        assert_eq!(open(), before + 16, "between the preflight and the commit");
        listeners.commit(&two, &service);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while open() != before + 8 {
            assert!(
                std::time::Instant::now() < deadline,
                "{} open after the commit of the replacement, not {}",
                open(),
                before + 8
            );
        }
        runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    }

    /// The status and the body of one HTTP GET of `path` at `address`, or `None` where nothing
    /// answers.
    async fn http01_get(address: SocketAddr, path: &str) -> Option<(u16, String)> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(address).await.ok()?;
        stream
            .write_all(format!("GET {path} HTTP/1.1\r\nHost: dns.example.test\r\n\r\n").as_bytes())
            .await
            .ok()?;
        let mut text = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_string(&mut text),
        )
        .await
        .ok()?
        .ok()?;
        let status = text.get(9..12)?.parse().ok()?;
        let body = text.split_once("\r\n\r\n")?.1.to_owned();
        Some((status, body))
    }

    /// The preflight binds the HTTP-01 responder of `acme_http_listen`, the commit serves it, and a
    /// revision without ACME stops it. A port that is held refuses the revision.
    #[tokio::test]
    async fn the_http01_responder_follows_the_revision() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let encrypted = Encrypted::free();
        let plain = free_address();
        let responder = free_address();
        let http01 = format!(
            "acme_names = [\"dns.example.test\"]\nacme_terms_agreed = true\n\
             acme_http_listen = [\"{responder}\"]\n"
        );
        let waiting = serving_all(1, plain, &encrypted, &http01);
        listeners.bind_for(&waiting, None).unwrap();
        listeners.commit(&waiting, &service);

        let path = "/.well-known/acme-challenge/tok_1";
        assert_eq!(
            http01_get(responder, path).await,
            Some((404, String::new()))
        );
        listeners.http01.insert("tok_1", "tok_1.thumbprint");
        assert_eq!(
            http01_get(responder, path).await,
            Some((200, String::from("tok_1.thumbprint")))
        );

        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let from_files = serving_all(2, plain, &encrypted, &files(&chain, &key));
        listeners
            .bind_for(&from_files, loaded(&from_files))
            .unwrap();
        listeners.commit(&from_files, &service);
        assert_eq!(
            http01_get(responder, path).await,
            None,
            "the responder still answers"
        );

        // A port another program holds refuses the revision at its preflight.
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let taken = held.local_addr().unwrap();
        let blocked = serving_all(
            3,
            plain,
            &encrypted,
            &format!(
                "acme_names = [\"dns.example.test\"]\nacme_terms_agreed = true\n\
                 acme_http_listen = [\"{taken}\"]\n"
            ),
        );
        let refused = listeners.bind_for(&blocked, None).unwrap_err();
        assert!(refused.contains("http-01"), "{refused}");
        assert!(refused.contains(&taken.to_string()), "{refused}");
    }

    /// The three modes of one plain HTTP address, in TOML, with a proxy of `http_trust` on
    /// 127.0.0.2. `Doh` takes its certificate by TLS-ALPN-01, so no responder of HTTP-01 runs.
    fn plain_mode(address: SocketAddr, mode: server::https::plain::Mode) -> String {
        use server::https::plain::Mode;
        let names = "acme_names = [\"dns.example.test\"]\nacme_terms_agreed = true\n\
                     http_trust = [\"127.0.0.2\"]\n";
        match mode {
            Mode::Doh => {
                format!("{names}acme_challenge = \"tls-alpn-01\"\nhttp_listen = [\"{address}\"]\n")
            }
            Mode::Challenge => format!("{names}acme_http_listen = [\"{address}\"]\n"),
            Mode::Shared => format!(
                "{names}http_listen = [\"{address}\"]\nacme_http_listen = [\"{address}\"]\n"
            ),
        }
    }

    /// Send `request` to `address` from `from`, and read until the server closes the connection,
    /// inside five seconds.
    async fn plain_exchange(address: SocketAddr, from: &str, request: &[u8]) -> Vec<u8> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(format!("{from}:0").parse().unwrap()).unwrap();
        let mut reply = Vec::new();
        // The connect, the write and the read share one deadline.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut stream = socket.connect(address).await.unwrap();
            if !request.is_empty() {
                stream.write_all(request).await.unwrap();
            }
            let _ = stream.read_to_end(&mut reply).await;
        })
        .await
        .expect("the server closed the connection");
        reply
    }

    /// The status of an HTTP/1.1 reply, or 0 for none.
    fn plain_status(reply: &[u8]) -> u16 {
        reply
            .strip_prefix(b"HTTP/1.1 ")
            .and_then(|rest| std::str::from_utf8(rest.get(..3)?).ok())
            .and_then(|code| code.parse().ok())
            .unwrap_or(0)
    }

    /// A GET of DoH from a proxy that names its client, and asks to close after the answer.
    fn plain_doh() -> Vec<u8> {
        // A query for `example.test A` with ID 0, in base64url.
        b"GET /dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUEdGVzdAAAAQAB HTTP/1.1\r\nHost: dns\r\n\
          X-Forwarded-For: 198.51.100.7\r\nConnection: close\r\n\r\n"
            .to_vec()
    }

    /// What the address answers in `mode`, checked from a stranger on 127.0.0.1 and from the
    /// proxy on 127.0.0.2.
    async fn answers_in(address: SocketAddr, mode: server::https::plain::Mode) {
        use server::https::plain::Mode;
        let token = b"GET /.well-known/acme-challenge/tok_1 HTTP/1.1\r\nHost: a\r\n\r\n";
        let stranger_token = plain_status(&plain_exchange(address, "127.0.0.1", token).await);
        let stranger_doh = plain_exchange(address, "127.0.0.1", &plain_doh()).await;
        let proxy_doh = plain_status(&plain_exchange(address, "127.0.0.2", &plain_doh()).await);
        match mode {
            Mode::Doh => {
                // The fixed 403, written before the stranger sends a byte.
                let before = plain_exchange(address, "127.0.0.1", b"").await;
                assert!(before.starts_with(b"HTTP/1.1 403"), "{before:?}");
                assert_eq!(stranger_token, 403, "{mode:?}");
                assert_eq!(proxy_doh, 200, "{mode:?}");
            }
            Mode::Challenge => {
                assert_eq!(stranger_token, 200, "{mode:?}");
                assert_eq!(plain_status(&stranger_doh), 404, "{mode:?}");
                assert_eq!(proxy_doh, 404, "{mode:?}");
            }
            Mode::Shared => {
                assert_eq!(stranger_token, 200, "{mode:?}");
                assert_eq!(plain_status(&stranger_doh), 403, "{mode:?}");
                assert_eq!(proxy_doh, 200, "{mode:?}");
            }
        }
    }

    /// A revision between each two of the three modes, on one served address on a fixed port.
    /// Each revision is accepted, which a new bind on the port that the first socket holds would
    /// refuse, and the socket of the first bind serves throughout. The first revision binds the
    /// shared address once, from absent.
    #[tokio::test]
    async fn a_revision_moves_a_served_address_between_the_three_modes_with_no_new_bind() {
        use server::https::plain::Mode;
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let encrypted = Encrypted::free();
        let plain = free_address();
        let address = free_address();
        listeners.http01.insert("tok_1", "tok_1.thumbprint");
        let mut first = None;
        let moves = [
            Mode::Shared,
            Mode::Doh,
            Mode::Challenge,
            Mode::Shared,
            Mode::Doh,
            Mode::Shared,
            Mode::Challenge,
            Mode::Doh,
        ];
        for (revision, mode) in (1..).zip(moves) {
            let snapshot = serving_all(revision, plain, &encrypted, &plain_mode(address, mode));
            trust_as(&service, &snapshot);
            listeners
                .bind_for(&snapshot, None)
                .unwrap_or_else(|error| panic!("{mode:?}: {error}"));
            listeners.commit(&snapshot, &service);
            let handles = listeners.handle_addresses();
            let keys: Vec<_> = handles
                .keys()
                .filter(|(_, served)| *served == address)
                .collect();
            assert_eq!(keys, [&(Kind::Http, address)], "{mode:?}");
            let weak = {
                let running = listeners.running.lock().unwrap();
                running[&(Kind::Http, address)].handles.tcp.clone().unwrap()
            };
            let first = first.get_or_insert(weak.clone());
            assert!(
                first.upgrade().is_some(),
                "the first socket closed at {mode:?}"
            );
            answers_in(address, mode).await;
        }
    }

    /// A revision that removes the proxy from `http_trust` on a shared address: the next request
    /// on its open connection gets no answer and the connection ends, and the DoH of its next
    /// connection gets 403 before its body, as a stranger's.
    #[tokio::test]
    async fn a_proxy_removed_from_a_shared_address_is_refused() {
        use server::https::plain::Mode;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let encrypted = Encrypted::free();
        let plain = free_address();
        let address = free_address();
        let shared = serving_all(1, plain, &encrypted, &plain_mode(address, Mode::Shared));
        trust_as(&service, &shared);
        listeners.bind_for(&shared, None).unwrap();
        listeners.commit(&shared, &service);

        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
        let mut proxy = socket.connect(address).await.unwrap();
        let kept = b"GET /dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUEdGVzdAAAAQAB HTTP/1.1\r\n\
                     Host: dns\r\nX-Forwarded-For: 198.51.100.7\r\n\r\n";
        proxy.write_all(kept).await.unwrap();
        let mut first = [0u8; 12];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            proxy.read_exact(&mut first),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&first, b"HTTP/1.1 200");

        let removed = serving_all(
            2,
            plain,
            &encrypted,
            &plain_mode(address, Mode::Shared).replace("127.0.0.2", "10.0.0.1"),
        );
        trust_as(&service, &removed);
        listeners.bind_for(&removed, None).unwrap();
        listeners.commit(&removed, &service);
        // What is left of the first answer, then nothing for the second request: the end.
        let _ = proxy.write_all(kept).await;
        let mut rest = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            proxy.read_to_end(&mut rest),
        )
        .await
        .expect("the connection ended")
        .ok();
        let rest = String::from_utf8_lossy(&rest);
        assert_eq!(
            rest.matches("HTTP/1.1 ").count(),
            0,
            "a second answer: {rest}"
        );

        let next = plain_exchange(
            address,
            "127.0.0.2",
            b"POST /dns-query HTTP/1.1\r\nHost: dns\r\nContent-Type: application/dns-message\r\n\
              Content-Length: 100\r\n\r\n",
        )
        .await;
        assert_eq!(plain_status(&next), 403, "{next:?}");
    }

    /// An order that started under ACME and finishes after a revision changed the source to files
    /// is stale. It writes nothing to `pki/acme/` and publishes nothing, so every transport keeps
    /// the file certificate. An order of the new ACME source after that publishes.
    #[tokio::test]
    async fn an_order_that_outlives_its_source_publishes_nothing() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (file_chain, file_key) = placed_pair(dir.path(), 0);
        let (acme_chain, acme_key) = placed_pair(dir.path(), 1);
        let issued =
            || loaded(&serving_tls(9, free_address(), &[], &acme_chain, &acme_key)).unwrap();
        let encrypted = Encrypted::free();
        let plain = free_address();

        let waiting = serving_all(1, plain, &encrypted, ACME);
        listeners.bind_for(&waiting, None).unwrap();
        listeners.commit(&waiting, &service);
        // The order starts, and reads the generation.
        let started = listeners.source_generation();

        let from_files = serving_all(2, plain, &encrypted, &files(&file_chain, &file_key));
        listeners
            .bind_for(&from_files, loaded(&from_files))
            .unwrap();
        listeners.commit(&from_files, &service);

        // The order finishes.
        let mut wrote = false;
        let stored = listeners.publish_issued(started, issued(), "current".into(), || {
            wrote = true;
            Ok(())
        });
        assert_eq!(stored, Ok(false), "a stale order published");
        assert!(!wrote, "a stale order wrote current");
        assert_eq!(
            leaf_over_tls(encrypted.tls).await,
            Some(made(0).leaf.clone())
        );
        assert_eq!(
            over_https(encrypted.https).await,
            Some(http::StatusCode::OK)
        );
        for (address, alpn) in [(encrypted.quic, &b"doq"[..]), (encrypted.http3, b"h3")] {
            assert_eq!(
                leaf_over_quic_offering(address, alpn).await,
                Some(made(0).leaf.clone()),
                "{alpn:?}"
            );
        }

        // A new ACME source, and an order that starts under it, publishes.
        let again = serving_all(3, plain, &encrypted, ACME);
        listeners.bind_for(&again, None).unwrap();
        listeners.commit(&again, &service);
        let started = listeners.source_generation();

        // A write of `current` that fails stores nothing, so the slots stay empty.
        let full = || acme::store::StoreError::Io {
            path: std::path::PathBuf::from("current"),
            detail: String::from("the disk is full"),
        };
        let refused = listeners.publish_issued(started, issued(), "current".into(), || Err(full()));
        assert_eq!(refused, Err(acme::run::PublishError::Store(full())));
        assert_eq!(
            encrypted.served().await,
            [false; 4],
            "a failed write stored"
        );

        let stored = listeners.publish_issued(started, issued(), "current".into(), || Ok(()));
        assert_eq!(stored, Ok(true));
        assert_eq!(
            leaf_over_tls(encrypted.tls).await,
            Some(made(1).leaf.clone())
        );
        assert_eq!(
            leaf_over_quic_offering(encrypted.http3, b"h3").await,
            Some(made(1).leaf.clone())
        );
    }

    /// A change back from ACME to files leaves ACME mode, even where the files hold the octets
    /// that ACME stored. The watch reads the files again from then on.
    #[tokio::test]
    async fn a_change_back_to_files_leaves_acme_mode() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let encrypted = Encrypted::free();
        let plain = free_address();
        let waiting = serving_all(1, plain, &encrypted, ACME);
        listeners.bind_for(&waiting, None).unwrap();
        listeners.commit(&waiting, &service);
        let from_files = serving_all(2, plain, &encrypted, &files(&chain, &key));
        listeners.store_issued(loaded(&from_files).unwrap());

        listeners
            .bind_for(&from_files, loaded(&from_files))
            .unwrap();
        listeners.commit(&from_files, &service);
        let acme = listeners
            .slots()
            .served
            .as_ref()
            .map(|served| served.acme.clone());
        assert_eq!(acme, Some(None), "the slot stayed in ACME mode");
        assert_eq!(encrypted.served().await, [true; 4]);
    }

    /// A change of the source from files to ACME leaves no transport serving the file certificate,
    /// from the commit on.
    #[tokio::test]
    async fn a_change_to_acme_stops_the_file_certificate() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let encrypted = Encrypted::free();
        let plain = free_address();
        let from_files = serving_all(1, plain, &encrypted, &files(&chain, &key));
        listeners
            .bind_for(&from_files, loaded(&from_files))
            .unwrap();
        listeners.commit(&from_files, &service);
        assert_eq!(encrypted.served().await, [true; 4], "the file certificate");
        let lives = listeners.slots().served.as_ref().unwrap().lives.clone();
        assert!(lives.management.load().is_some(), "the doors have no slot");

        let to_acme = serving_all(2, plain, &encrypted, ACME);
        listeners.bind_for(&to_acme, None).unwrap();
        listeners.commit(&to_acme, &service);
        assert_eq!(
            encrypted.served().await,
            [false; 4],
            "the file certificate still served"
        );
        assert!(
            lives.management.load().is_none(),
            "the doors still serve the file certificate"
        );
    }

    /// The publish writes DoT and DoH, then each QUIC endpoint, and returns after the last one. A
    /// test gate holds it before the first QUIC endpoint: it has not returned then. Once the gate
    /// opens and the publish returns, a full handshake succeeds on all four transports.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_publish_returns_after_the_last_transport() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let encrypted = Encrypted::free();
        let waiting = serving_all(1, free_address(), &encrypted, ACME);
        listeners.bind_for(&waiting, None).unwrap();
        listeners.commit(&waiting, &service);

        let (open, gate) = std::sync::mpsc::channel();
        listeners.slots().served.as_mut().unwrap().gate = Some(gate);
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let issued = loaded(&serving_tls(9, free_address(), &[], &chain, &key)).unwrap();
        let publishing = Arc::clone(&listeners);
        let publish = std::thread::spawn(move || publishing.store_issued(issued));
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(
            !publish.is_finished(),
            "the publish returned before the QUIC endpoints"
        );

        open.send(()).unwrap();
        publish.join().unwrap();
        assert_eq!(
            encrypted.served().await,
            [true; 4],
            "a transport missed the publish"
        );
    }

    /// A snapshot that serves plain DNS on `plain`, DoQ on `quic` and DoH3 on `http3`.
    fn serving_quic(
        revision: u64,
        plain: SocketAddr,
        quic: &[SocketAddr],
        http3: &[SocketAddr],
        certificate: &std::path::Path,
        key: &std::path::Path,
    ) -> Snapshot {
        let list = |addresses: &[SocketAddr]| {
            addresses
                .iter()
                .map(|address| format!("\"{address}\""))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let raw: config::raw::Node = toml::from_str(&format!(
            "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n\
             quic_listen = [{}]\nhttp3_listen = [{}]\n\
             tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
            list(quic),
            list(http3),
            certificate.display().to_string(),
            key.display().to_string(),
        ))
        .unwrap();
        let node = Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
        Snapshot::new(
            revision,
            node,
            Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        )
    }

    /// A QUIC connection to `address` that offers `alpn`, from a client that trusts both
    /// certificates of [`made`].
    async fn quic_connection(address: SocketAddr, alpn: &[u8]) -> quinn::Connection {
        let mut roots = rustls::RootCertStore::empty();
        for which in 0..2 {
            roots.add(made(which).leaf.clone()).unwrap();
        }
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        tls.alpn_protocols = vec![alpn.to_vec()];
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.connect(address, "dns.example.test").unwrap(),
        )
        .await
        .unwrap()
        .unwrap()
    }

    /// The DoQ and DoH3 listeners of every revision share one budget, which outlives a revision
    /// that serves no QUIC. Two attempts whose handshakes stall,
    /// one on each protocol, fill a budget of two. A revision with no QUIC listener retires both,
    /// and the next one serves DoQ and DoH3 on new addresses: a client of the new DoH3 listener is
    /// refused while the two stalled attempts drain, and served once their places came back.
    /// Break: places that `spawn_quic` or `commit` makes anew: the new listener admits at once.
    // The small budget is a hook that a build with debug assertions alone holds.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn the_listeners_keep_one_budget_across_revisions() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let places = server::quic::Places::with_budget(2);
        let listeners = with_quic_places(listeners, places.clone());
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let plain = free_address();
        let (doq, doh3) = (free_address(), free_address());
        let first = serving_quic(1, plain, &[doq], &[doh3], &chain, &key);
        listeners.bind_for(&first, loaded(&first)).unwrap();
        listeners.commit(&first, &service);
        // A client whose first packets reach the listener and to which nothing comes back, so
        // its handshake stalls with its place taken.
        let mut stalled = Vec::new();
        for (address, alpn) in [(doq, &b"doq"[..]), (doh3, &b"h3"[..])] {
            let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let client = quic_client(alpn);
            let connecting = client.connect(relay.local_addr().unwrap(), "dns.example.test");
            let relaying = tokio::spawn(async move {
                let mut buffer = vec![0_u8; 65_536];
                while let Ok((length, _)) = relay.recv_from(&mut buffer).await {
                    let _ = relay.send_to(&buffer[..length], address).await;
                }
            });
            stalled.push((client, connecting.unwrap(), relaying));
        }
        let held = |count| {
            let places = places.clone();
            async move {
                let start = std::time::Instant::now();
                while places.held_now() != count {
                    if start.elapsed() > std::time::Duration::from_secs(20) {
                        return false;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                true
            }
        };
        assert!(
            held(2).await,
            "the stalled attempts hold no places of the listeners"
        );
        let none = serving_quic(2, plain, &[], &[], &chain, &key);
        listeners.bind_for(&none, loaded(&none)).unwrap();
        listeners.commit(&none, &service);
        let (doq, doh3) = (free_address(), free_address());
        let third = serving_quic(3, plain, &[doq], &[doh3], &chain, &key);
        listeners.bind_for(&third, loaded(&third)).unwrap();
        listeners.commit(&third, &service);
        let client = quic_client(b"h3");
        let refused = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.connect(doh3, "dns.example.test").unwrap(),
        )
        .await
        .expect("the refusal comes within its deadline");
        assert!(
            matches!(&refused, Err(quinn::ConnectionError::ConnectionClosed(close))
                if close.error_code == quinn::TransportErrorCode::CONNECTION_REFUSED),
            "{refused:?}"
        );
        assert_eq!(places.held_now(), 2, "a place came back before the refusal");
        assert!(
            held(0).await,
            "the places of the retired listeners never came back"
        );
        let served = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.connect(doh3, "dns.example.test").unwrap(),
        )
        .await
        .expect("the attempt ends within its deadline");
        assert!(served.is_ok(), "{served:?}");
        drop(stalled);
    }

    /// `listeners` with the places of its QUIC listeners replaced by `places`, for a test that
    /// makes their budget small. It runs before anything else holds `listeners`.
    #[cfg(debug_assertions)]
    fn with_quic_places(
        mut listeners: Arc<Listeners>,
        places: server::quic::Places,
    ) -> Arc<Listeners> {
        let only = Arc::get_mut(&mut listeners).expect("no other handle on the listeners yet");
        only.quic_places = places;
        listeners
    }

    /// A QUIC client that offers `alpn` and trusts both certificates of [`made`].
    #[cfg(debug_assertions)]
    fn quic_client(alpn: &[u8]) -> quinn::Endpoint {
        let mut roots = rustls::RootCertStore::empty();
        for which in 0..2 {
            roots.add(made(which).leaf.clone()).unwrap();
        }
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        tls.alpn_protocols = vec![alpn.to_vec()];
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
        client
    }

    /// Both QUIC lists are bound in the preflight and served after the commit: a DoQ query gets
    /// its answer. A revision that drops them closes each endpoint with the no-error code of its
    /// protocol, so an open connection learns of it at once rather than at its idle timeout.
    #[tokio::test]
    async fn the_quic_listeners_answer_and_close_with_the_revision() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let plain = free_address();
        let quic = free_address();
        let http3 = free_address();

        let first = serving_quic(1, plain, &[quic], &[http3], &chain, &key);
        listeners.bind_for(&first, loaded(&first)).unwrap();
        listeners.commit(&first, &service);
        assert_eq!(listeners.serving(), 3, "plain, DoQ and DoH3");

        let doq = quic_connection(quic, b"doq").await;
        let (mut send, mut recv) = doq.open_bi().await.unwrap();
        let mut query = vec![0, 30, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(b"\x07example\x04test\x00\x00\x01\x00\x01");
        send.write_all(&query).await.unwrap();
        send.finish().unwrap();
        let answer = recv.read_to_end(65_537).await.unwrap();
        assert_eq!(&answer[2..4], &[0, 0], "the answer carries the ID 0");
        let h3 = quic_connection(http3, b"h3").await;
        // The client is connected before the server confirms the handshake. A close before the
        // confirmation goes out as a transport APPLICATION_ERROR with no code, by RFC 9000 section
        // 10.2.3. The DoQ connection has its answer, which the server sends after it has the
        // client's last handshake packet. The DoH3 connection gets the same proof: a stream of an
        // unknown type, which HTTP/3 says to ignore, is finished, and the server acknowledges or
        // stops it only once it has read that 1-RTT data. The wait runs under a deadline.
        let mut unknown = h3.open_uni().await.unwrap();
        unknown.write_all(&[0x40, 0x21]).await.unwrap();
        unknown.finish().unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), unknown.stopped())
            .await
            .expect("the server reads the stream within its deadline")
            .expect("the connection stays open");

        let second = serving_quic(2, plain, &[], &[], &chain, &key);
        listeners.bind_for(&second, loaded(&second)).unwrap();
        listeners.commit(&second, &service);
        assert_eq!(listeners.addresses(), vec![plain]);
        for (connection, code) in [(&doq, 0x0), (&h3, 0x0100)] {
            let closed =
                tokio::time::timeout(std::time::Duration::from_secs(1), connection.closed())
                    .await
                    .expect("the close reaches the client at once");
            assert!(
                matches!(
                    &closed,
                    quinn::ConnectionError::ApplicationClosed(close)
                        if close.error_code == quinn::VarInt::from_u32(code)
                ),
                "{code:#x}: {closed:?}"
            );
        }
        assert!(answers(plain).await, "the plain address stopped");
    }

    /// An HTTPS response names the HTTP/3 listener of its own IP address in Alt-Svc, from the
    /// `http3_listen` of the revision. A revision that drops it stops the header.
    #[tokio::test]
    async fn an_https_response_advertises_the_http3_listener_of_the_revision() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let plain = free_address();
        let https = free_address();
        let http3 = free_address();
        let snapshot = |revision: u64, http3: &[SocketAddr]| {
            let list = http3
                .iter()
                .map(|address| format!("\"{address}\""))
                .collect::<Vec<_>>()
                .join(", ");
            let raw: config::raw::Node = toml::from_str(&format!(
                "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n\
                 https_listen = [\"{https}\"]\nhttp3_listen = [{list}]\n\
                 tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
                chain.display().to_string(),
                key.display().to_string(),
            ))
            .unwrap();
            Snapshot::new(
                revision,
                Node::validate(raw, std::path::Path::new("node.toml")).unwrap(),
                Server::default(),
                config::Blocking::default(),
                config::clients::Checked::default(),
                std::collections::BTreeMap::new(),
                std::sync::Arc::default(),
            )
        };

        let first = snapshot(1, &[http3]);
        listeners.bind_for(&first, loaded(&first)).unwrap();
        listeners.commit(&first, &service);
        let head = head_over_https(https).await.unwrap();
        assert_eq!(
            head.headers.get(http::header::ALT_SVC).unwrap(),
            &format!("h3=\":{}\"; ma=86400", http3.port())
        );

        let second = snapshot(2, &[]);
        listeners.bind_for(&second, loaded(&second)).unwrap();
        listeners.commit(&second, &service);
        let head = head_over_https(https).await.unwrap();
        assert!(head.headers.get(http::header::ALT_SVC).is_none());
    }

    /// Each commit puts the TCP waits of its `node.toml` on the live value that the TCP and TLS
    /// listeners read at each accept: the three settings where the file names them, and 10
    /// seconds each where it names none, and a listener kept across a revision serves its next
    /// connection with them.
    #[tokio::test]
    async fn a_commit_puts_the_tcp_waits_of_its_revision_on_the_listeners() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let plain = free_address();
        let snapshot = |revision: u64, waits: &str| {
            let raw: config::raw::Node = toml::from_str(&format!(
                "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n{waits}"
            ))
            .unwrap();
            Snapshot::new(
                revision,
                Node::validate(raw, std::path::Path::new("node.toml")).unwrap(),
                Server::default(),
                config::Blocking::default(),
                config::clients::Checked::default(),
                std::collections::BTreeMap::new(),
                std::sync::Arc::default(),
            )
        };
        let first = snapshot(
            1,
            "tcp_idle_timeout_seconds = 20\ntcp_read_timeout_seconds = 60\n\
             tcp_write_timeout_seconds = 15\n",
        );
        listeners.bind_for(&first, None).unwrap();
        listeners.commit(&first, &service);
        assert_eq!(
            **listeners.waits.load(),
            server::tcp::Waits {
                idle: std::time::Duration::from_secs(20),
                read: std::time::Duration::from_secs(60),
                write: std::time::Duration::from_secs(15),
            }
        );
        let second = snapshot(2, "");
        listeners.bind_for(&second, None).unwrap();
        listeners.commit(&second, &service);
        assert_eq!(**listeners.waits.load(), server::tcp::Waits::DEFAULT);

        // The TCP listener of `listen` stays across the next revision, and its next connection
        // takes the new idle wait of 1 second: a client that sends nothing is closed within it,
        // where the default would hold it for 10.
        let third = snapshot(3, "tcp_idle_timeout_seconds = 1\n");
        listeners.bind_for(&third, None).unwrap();
        listeners.commit(&third, &service);
        let start = std::time::Instant::now();
        let mut silent = tokio::net::TcpStream::connect(plain).await.unwrap();
        let mut rest = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::io::AsyncReadExt::read_to_end(&mut silent, &mut rest),
        )
        .await
        .expect("the kept listener closed the silent client within its new idle wait")
        .ok();
        let waited = start.elapsed();
        assert!(
            rest.is_empty(),
            "the server sent {} octets unasked",
            rest.len()
        );
        assert!(
            waited >= std::time::Duration::from_millis(700)
                && waited < std::time::Duration::from_secs(3),
            "{waited:?}"
        );
    }

    /// A revision that changes the tuning puts it on the QUIC endpoints that stay.
    #[tokio::test]
    async fn a_new_tuning_reaches_the_endpoints_that_stay() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let plain = free_address();
        let quic = free_address();
        let first = serving_quic(1, plain, &[quic], &[], &chain, &key);
        listeners.bind_for(&first, loaded(&first)).unwrap();
        listeners.commit(&first, &service);

        let raw: config::raw::Node = toml::from_str(&format!(
            "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n\
             quic_listen = [\"{quic}\"]\nquic_max_streams = 7\n\
             tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
            chain.display().to_string(),
            key.display().to_string(),
        ))
        .unwrap();
        let second = Snapshot::new(
            2,
            Node::validate(raw, std::path::Path::new("node.toml")).unwrap(),
            Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        );
        listeners.bind_for(&second, loaded(&second)).unwrap();
        listeners.commit(&second, &service);
        let tunings: Vec<u32> = listeners
            .slots()
            .served
            .as_ref()
            .unwrap()
            .endpoints
            .iter()
            .map(|live| live.tuning().max_streams)
            .collect();
        assert_eq!(tunings, vec![7]);
    }

    /// An address that moves from `listen` to `tls_listen` in one revision is refused, because
    /// the plain listener holds the port until the commit. In two revisions it moves, and then it
    /// answers over TLS alone. The way back is the same two steps, and its first step only
    /// removes, so it binds nothing that can fail.
    #[tokio::test]
    async fn an_address_moves_between_the_lists_in_two_revisions() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let kept = free_address();
        let moved = free_address();

        let first = listening_on(1, &[kept, moved]);
        listeners.bind_for(&first, None).unwrap();
        listeners.commit(&first, &service);

        let at_once = serving_tls(2, kept, &[moved], &chain, &key);
        let refusal = listeners
            .bind_for(&at_once, loaded(&at_once))
            .expect_err("the plain listener holds the port");
        assert!(refusal.contains("over TLS"), "{refusal}");
        assert!(
            answers(moved).await,
            "the refused revision stopped the address"
        );

        let removed = listening_on(3, &[kept]);
        listeners.bind_for(&removed, None).unwrap();
        listeners.commit(&removed, &service);
        let added = serving_tls(4, kept, &[moved], &chain, &key);
        bind_when_free(&listeners, &added, loaded(&added)).await;
        listeners.commit(&added, &service);
        assert!(
            answers_over_tls(moved).await,
            "the moved address does not answer"
        );
        assert!(
            !answers(moved).await,
            "the moved address still answers plain UDP"
        );

        let back = listening_on(5, &[kept]);
        listeners.bind_for(&back, None).unwrap();
        listeners.commit(&back, &service);
        let plain_again = listening_on(6, &[kept, moved]);
        bind_when_free(&listeners, &plain_again, None).await;
        listeners.commit(&plain_again, &service);
        assert!(answers(moved).await, "the address did not move back");
    }

    /// The preflight of `snapshot`, tried until a port that a commit just gave up is free.
    ///
    /// A commit aborts the old listener, and the task drops its socket at its next poll, a moment
    /// later. An operator applies the next revision seconds after the first, so the wait here is
    /// the test standing in for that person. Two seconds and no more, so a port that stays held
    /// fails the test.
    async fn bind_when_free(
        listeners: &Listeners,
        snapshot: &Snapshot,
        certificate: Option<certificates::Loaded>,
    ) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut certificate = certificate;
        loop {
            // The certificate is moved into the preflight, so a retry loads it again.
            let attempt = certificate.take().or_else(|| loaded(snapshot));
            match listeners.bind_for(snapshot, attempt) {
                Ok(()) => return,
                Err(problem) if std::time::Instant::now() > deadline => panic!("{problem}"),
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
            }
        }
    }

    fn sorted(addresses: &[SocketAddr]) -> Vec<SocketAddr> {
        let mut sorted = addresses.to_vec();
        sorted.sort_unstable();
        sorted
    }

    /// The PKCS #8 DER of the key of certificate `which`, as an ACME order holds it.
    fn key_der(which: usize) -> Vec<u8> {
        use rustls::pki_types::pem::PemObject;
        rustls::pki_types::PrivatePkcs8KeyDer::from_pem_slice(made(which).key.as_bytes())
            .unwrap()
            .secret_pkcs8_der()
            .to_vec()
    }

    /// Write certificate `which` into `store` as an ACME order of `names` and `directory`, and make
    /// it current.
    fn stored(store: &acme::store::Store, which: usize, names: &[&str], directory: &str) {
        let order = acme::store::OrderRecord {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
            directory: directory.to_owned(),
            order: String::from("https://ca.test/order/1"),
            renewal: None,
        };
        let serial = store
            .write_certificate(made(which).chain.as_bytes(), &key_der(which), &order)
            .unwrap();
        store.make_current(&serial).unwrap();
    }

    /// The certificate that `pki/acme/` holds serves at once on every transport, where every slot
    /// waits for ACME and the certificate is for the names and the directory of the revision. A
    /// certificate of another directory does not serve. The store refuses a certificate for other
    /// names than its order, which its own test holds.
    #[tokio::test]
    async fn the_stored_acme_certificate_serves_at_once() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let encrypted = Encrypted::free();
        let to_acme = serving_all(1, free_address(), &encrypted, ACME);
        listeners.bind_for(&to_acme, None).unwrap();
        listeners.commit(&to_acme, &service);
        let directory = to_acme.node.acme().unwrap().directory().to_owned();

        let dir = tempfile::tempdir().unwrap();
        let store = acme::store::Store::new(dir.path());
        assert!(
            !listeners.serve_stored(&to_acme.node, &store),
            "an empty store served"
        );
        stored(
            &store,
            1,
            &["dns.example.test"],
            "https://other.test/directory",
        );
        assert!(
            !listeners.serve_stored(&to_acme.node, &store),
            "a certificate of another directory served"
        );
        assert_eq!(encrypted.served().await, [false; 4]);

        stored(&store, 1, &["dns.example.test"], &directory);
        assert!(listeners.serve_stored(&to_acme.node, &store));
        assert_eq!(
            leaf_over_tls(encrypted.tls).await,
            Some(made(1).leaf.clone())
        );
        assert_eq!(encrypted.served().await, [true; 4]);
        assert!(
            !listeners.serve_stored(&to_acme.node, &store),
            "a slot that serves was served again"
        );
    }

    /// The publish of the renewal task, end to end. An order that started under ACME and finished
    /// after a revision changed the source to files serves nothing and writes nothing to
    /// `pki/acme/`: DoT and DoQ keep the file certificate, and all four transports answer.
    /// Without the revision, the order serves, and `current` names its certificate.
    #[tokio::test]
    async fn an_issued_certificate_serves_only_under_its_source() {
        for changed in [true, false] {
            let (listeners, _stopping) = Listeners::new(
                1232,
                tokio::runtime::Handle::current(),
                std::env::temp_dir(),
                crate::secrets::SecretBook::unset(),
            );
            let service = DnsService::new();
            let dir = tempfile::tempdir().unwrap();
            let (file_chain, file_key) = placed_pair(dir.path(), 0);
            let encrypted = Encrypted::free();
            let plain = free_address();
            let to_acme = serving_all(1, plain, &encrypted, ACME);
            listeners.bind_for(&to_acme, None).unwrap();
            listeners.commit(&to_acme, &service);
            let sinks = listeners.acme_sinks(no_zones());
            let generation = listeners.acme_generation(&to_acme.node).unwrap();
            if changed {
                let from_files = serving_all(2, plain, &encrypted, &files(&file_chain, &file_key));
                listeners
                    .bind_for(&from_files, loaded(&from_files))
                    .unwrap();
                listeners.commit(&from_files, &service);
                assert_eq!(listeners.acme_generation(&from_files.node), None);
            }

            let issuance = acme::run::Issuance {
                chain: made(1).chain.clone().into_bytes(),
                key: key_der(1),
            };
            // The write of the run: the certificate directory, then `current`.
            let store = acme::store::Store::new(dir.path());
            let order = acme::store::OrderRecord {
                names: vec![String::from("dns.example.test")],
                directory: to_acme.node.acme().unwrap().directory().to_owned(),
                order: String::from("https://ca.test/order/1"),
                renewal: None,
            };
            let mut write = || {
                let serial = store.write_certificate(&issuance.chain, &issuance.key, &order)?;
                store.make_current(&serial)
            };
            let served = sinks.publish.publish(generation, &issuance, &mut write);
            assert_eq!(served, Ok(!changed));
            assert_eq!(
                store.current().unwrap().is_some(),
                !changed,
                "the write ran under the wrong source"
            );
            assert_eq!(
                dir.path().join("pki/acme/certificates").exists(),
                !changed,
                "a stale order wrote its certificate"
            );
            let expected = made(usize::from(!changed)).leaf.clone();
            assert_eq!(leaf_over_tls(encrypted.tls).await, Some(expected.clone()));
            assert_eq!(
                leaf_over_quic_offering(encrypted.quic, b"doq").await,
                Some(expected)
            );
            assert_eq!(encrypted.served().await, [true; 4]);
        }
    }

    /// A channel of DNS-01 records that places none and refuses each, for the tests that write no
    /// zone.
    fn no_zones() -> Dns01Hooks {
        (
            Arc::new(|_name: &str, _value: &str| {
                Err(acme::run::Dns01PlaceError::NotHeld {
                    zone: String::from("example-test"),
                })
            }),
            Arc::new(|_request: acme::run::Dns01Request| {
                Box::pin(async {
                    config::command::acme::AcmeOutcome::RefusedFinal(String::from(
                        "this test serves no zone",
                    ))
                })
            }),
            Arc::new(|_zone: &str| {
                Box::pin(async {
                    Err(acme::run::Dns01NameServersError::NotHeld {
                        zone: String::from("example-test"),
                    })
                })
            }),
            Arc::new(|_address, _expect| {
                Box::pin(async {
                    acme::run::Probed::NoAnswer(String::from("this test serves no zone"))
                })
            }),
        )
    }

    /// The TLS-ALPN-01 sinks put the challenge configuration of a name into the table that the
    /// accept loops read, and take it out.
    #[tokio::test]
    async fn the_tls_alpn01_sinks_fill_and_empty_the_table() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let sinks = listeners.acme_sinks(no_zones());
        let (certificate, key) =
            acme::der::challenge_certificate("dns.example.test", "tok_1.thumbprint", 1_767_225_600)
                .unwrap();
        sinks
            .insert_tls_alpn01
            .insert("dns.example.test", certificate, key)
            .unwrap();
        assert!(listeners.challenges.load().contains_key("dns.example.test"));
        sinks.remove_tls_alpn01.remove("dns.example.test");
        assert!(listeners.challenges.load().is_empty());
        let refused = sinks
            .insert_tls_alpn01
            .insert("dns.example.test", vec![1, 2], vec![3]);
        let Err(error @ acme::run::TlsAlpnInsertError::Config(_)) = refused else {
            panic!("a key that does not read went in: {refused:?}");
        };
        assert_eq!(
            error.to_string(),
            "unexpected error: failed to parse private key as RSA, ECDSA, or EdDSA"
        );
        assert!(listeners.challenges.load().is_empty());
    }

    /// The publish of the sinks refuses a chain that does not load with the words of the loader,
    /// before it writes anything. Break: call the write before the chain loads.
    #[tokio::test]
    async fn the_publish_refuses_an_unservable_chain_before_the_write() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let sinks = listeners.acme_sinks(no_zones());
        let issuance = acme::run::Issuance {
            chain: b"no chain".to_vec(),
            key: key_der(1),
        };
        let mut wrote = false;
        let mut write = || {
            wrote = true;
            Ok(())
        };
        let published = sinks
            .publish
            .publish(listeners.source_generation(), &issuance, &mut write);
        assert_eq!(
            published,
            Err(acme::run::PublishError::Unservable(String::from(
                "the issued chain holds no certificate"
            )))
        );
        assert!(!wrote, "the write ran for a chain that does not load");
    }

    /// An issued pair loads from its bytes, and a key that is not the key of the leaf, or a chain
    /// with no certificate, is refused.
    #[test]
    fn an_issued_pair_loads_from_its_bytes() {
        let chain = made(1).chain.as_bytes();
        assert!(certificates::issued(chain, &key_der(1)).is_ok());
        assert!(certificates::issued(chain, &key_der(0)).is_err());
        assert!(certificates::issued(b"no chain", &key_der(1)).is_err());
    }

    /// The health report of an ACME source: waiting before the first certificate, failing after
    /// a failed order, and in order once a certificate serves. New entries clear the problem.
    #[tokio::test]
    async fn the_health_report_follows_the_acme_source() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let encrypted = Encrypted::free();
        let plain = free_address();
        let to_acme = serving_all(1, plain, &encrypted, ACME);
        listeners.bind_for(&to_acme, None).unwrap();
        listeners.commit(&to_acme, &service);
        let state = || {
            let report = listeners.certificate_report().load_full();
            assert_eq!(report.len(), 1, "{report:?}");
            assert_eq!(report[0].origin, tadoru_core::CertificateOrigin::Acme);
            report[0].state(std::time::SystemTime::now())
        };
        assert_eq!(state(), tadoru_core::CertificateState::WaitingForAcme);

        let generation = listeners.acme_generation(&to_acme.node).unwrap();
        listeners.set_acme_problem(
            Some(generation + 1),
            Some(String::from("an order of another source")),
        );
        assert_eq!(state(), tadoru_core::CertificateState::WaitingForAcme);
        listeners.set_acme_problem(
            Some(generation),
            Some(String::from("the newOrder step failed with rateLimited: x")),
        );
        assert_eq!(state(), tadoru_core::CertificateState::RenewalFailing);
        listeners.set_acme_problem(None, None);
        assert_eq!(state(), tadoru_core::CertificateState::WaitingForAcme);
        listeners.set_acme_problem(Some(generation), Some(String::from("x")));

        let loaded = certificates::issued(made(1).chain.as_bytes(), &key_der(1)).unwrap();
        assert_eq!(
            listeners.publish_issued(generation, loaded, ACME_CURRENT.into(), || Ok(())),
            Ok(true)
        );
        assert_eq!(state(), tadoru_core::CertificateState::Ok);

        listeners.set_acme_problem(
            Some(generation),
            Some(String::from("the finalize step failed")),
        );
        let other = serving_all(
            2,
            plain,
            &encrypted,
            "acme_names = [\"doh.example.test\"]\nacme_terms_agreed = true\n\
             acme_challenge = \"tls-alpn-01\"\n",
        );
        listeners.bind_for(&other, None).unwrap();
        listeners.commit(&other, &service);
        assert_eq!(state(), tadoru_core::CertificateState::WaitingForAcme);
    }

    /// A token of the account that [`api_state`] makes.
    const TOKEN: &str =
        "testtoken.00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    /// The state of an API whose one account holds [`TOKEN`], as the start builds it with nothing
    /// behind the optional parts.
    fn api_state() -> (tempfile::TempDir, api::ApiState) {
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| config::Decided {
            path: dir.path().join(name),
            source: config::Source::Flag,
        };
        let roots = config::Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();
        let live = Arc::new(config::Live::starting());
        let manager = Arc::new(
            config::ConfigManager::open(&roots)
                .unwrap()
                .with_live(Arc::clone(&live)),
        );
        manager.adopt(100).unwrap();
        let auth = state::AuthStore::open(&roots.state.path).unwrap();
        let by = state::Actor::nobody("test");
        let account = auth
            .create_account("tester", tadoru_core::Role::Viewer, None, None, &by, 100)
            .unwrap();
        let presented = tadoru_core::Presented::parse(TOKEN).unwrap();
        let token = state::Token {
            id: presented.id,
            verifier: tadoru_core::hash_token(&presented.secret),
            kind: state::TokenKind::Api,
            label: None,
            account: Some(account.id),
            created_at: 100,
            expires_at: None,
            spent_at: None,
        };
        auth.put_token(&token, None, 100).unwrap();
        let state = api::ApiState {
            config: manager,
            live,
            auth: Arc::new(auth),
            attempts: Arc::default(),
            auth_reads: Arc::default(),
            writing: Arc::new(tokio::sync::Semaphore::new(api::WRITING_AT_ONCE)),
            checking: Arc::new(tokio::sync::Semaphore::new(api::CHECKING_AT_ONCE)),
            hashing: Arc::new(tokio::sync::Semaphore::new(api::HASHING_AT_ONCE)),
            comparing: Arc::new(tokio::sync::Semaphore::new(
                api::difference::COMPARING_AT_ONCE,
            )),
            scanning: Arc::new(tokio::sync::Semaphore::new(api::SCANNING_AT_ONCE)),
            bodies: Arc::default(),
            queries: None,
            query_log: None,
            blocking: None,
            switch: Arc::new(ArcSwap::from_pointee(tadoru_core::Switch::On)),
            cache: None,
            search: None,
            dns_client: None,
            signatures: None,
            clock: None,
            zone_clock: None,
            expiry: None,
            lifted: Arc::default(),
            anchors: None,
            certificates: None,
            discovery: None,
            secrets: None,
            listener_devices: None,
            node_secrets: None,
            stubs_in_force: api::Published::default(),
            anames: api::Published::default(),
            info: None,
            serving: None,
            logs: None,
        };
        (dir, state)
    }

    /// A snapshot with one plain address, these doors of the API and of the console, and the two
    /// certificate files.
    fn serving_doors(
        revision: u64,
        plain: SocketAddr,
        api: &[SocketAddr],
        console: &[SocketAddr],
        (certificate, key): (&std::path::Path, &std::path::Path),
    ) -> Snapshot {
        let list = |addresses: &[SocketAddr]| {
            addresses
                .iter()
                .map(|address| format!("\"{address}\""))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let raw: config::raw::Node = toml::from_str(&format!(
            "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n\
             api_listen = [{}]\nconsole_listen = [{}]\n\
             tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
            list(api),
            list(console),
            certificate.display().to_string(),
            key.display().to_string(),
        ))
        .unwrap();
        let node = Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
        Snapshot::new(
            revision,
            node,
            Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        )
    }

    /// A TLS connection to a door at `address`, over HTTP/1.1, by a client that trusts both
    /// certificates of [`made`]. `None` where the door is not there or the handshake failed.
    async fn door_connection(
        address: SocketAddr,
    ) -> Option<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
        let mut roots = rustls::RootCertStore::empty();
        for which in 0..2 {
            roots.add(made(which).leaf.clone()).unwrap();
        }
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let name = rustls::pki_types::ServerName::try_from("dns.example.test").unwrap();
        let connected = async {
            let socket = tokio::net::TcpStream::connect(address).await.ok()?;
            connector.connect(name, socket).await.ok()
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), connected)
            .await
            .ok()
            .flatten()
    }

    /// The status of `GET /api/server` with [`TOKEN`] through the door at `address`, and the leaf
    /// that the handshake met.
    async fn read_server(
        address: SocketAddr,
    ) -> Option<(http::StatusCode, rustls::pki_types::CertificateDer<'static>)> {
        read_path(address, "/api/server")
            .await
            .map(|(answer, leaf)| (answer.status(), leaf))
    }

    /// The head of the answer of a door at `address` to a GET of `path` with a token, and the
    /// leaf that the door showed.
    async fn read_path(
        address: SocketAddr,
        path: &str,
    ) -> Option<(
        http::Response<hyper::body::Incoming>,
        rustls::pki_types::CertificateDer<'static>,
    )> {
        let stream = door_connection(address).await?;
        let leaf = stream.get_ref().1.peer_certificates()?.first()?.clone();
        let request = http::Request::get(path)
            .header("host", "dns.example.test")
            .header("authorization", format!("Bearer {TOKEN}"))
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();
        let asked = async {
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                    .await
                    .ok()?;
            tokio::spawn(connection);
            sender.send_request(request).await.ok()
        };
        let answer = tokio::time::timeout(std::time::Duration::from_secs(5), asked)
            .await
            .ok()
            .flatten()?;
        Some((answer, leaf))
    }

    /// Whether the DNS listener at `address` answers a query for `example.test` within a second,
    /// asked from this thread, so the runtime under test does no part of the asking.
    #[cfg(debug_assertions)]
    fn answers_from_here(address: SocketAddr) -> bool {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        let mut query = vec![0x55, 0x66, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(b"\x07example\x04test\x00\x00\x01\x00\x01");
        socket.send_to(&query, address).unwrap();
        let mut answer = [0u8; 512];
        socket
            .recv_from(&mut answer)
            .is_ok_and(|(length, _)| length >= 2 && answer[..2] == [0x55, 0x66])
    }

    /// A held store of the accounts leaves DNS answering. One runtime of 2 workers
    /// serves DNS and a door of the API. With the lock of the store held, eight requests with a
    /// token wait in the reads of their proofs, and a DNS query still gets its answer within a
    /// second. Break: the read of `api::auth::Reads` runs as a task on a worker, so the eight
    /// requests hold both workers.
    #[cfg(debug_assertions)]
    #[test]
    fn a_held_accounts_store_leaves_dns_answering() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let _entered = runtime.enter();
        let (listeners, _stopping) = Listeners::new(
            1232,
            runtime.handle().clone(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let plain = free_address();
        let door = free_address();
        let serving = serving_doors(1, plain, &[door], &[], (&chain, &key));
        listeners.bind_for(&serving, loaded(&serving)).unwrap();
        listeners.commit(&serving, &service);
        let (_state_dir, state) = api_state();
        let store = Arc::clone(&state.auth);
        let reads = Arc::clone(&state.auth_reads);
        listeners.serve_doors(state);
        assert!(answers_from_here(plain), "DNS does not answer at all");

        let held = state::auth::testing::hold(&store);
        let waiting: Vec<_> = (0..8).map(|_| runtime.spawn(read_server(door))).collect();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while reads.in_flight() < 8 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let answered = answers_from_here(plain);
        let in_flight = reads.in_flight();
        drop(held);
        assert!(answered, "DNS gave no answer while the accounts were held");
        assert_eq!(in_flight, 8);
        for request in waiting {
            assert!(runtime.block_on(request).unwrap().is_some());
        }
    }

    /// The stop of the runtime does not wait for a read of the accounts that a held store keeps on
    /// its thread. A child process serves a door, holds the store, sends a request with a
    /// token whose proof waits in its read, and stops with `stop_runtime`. It ends before the
    /// watchdog of 30 seconds. Break: `drop(runtime)` in `stop_runtime`, which waits for the
    /// blocking thread, and the thread waits for the store that the stopping thread holds.
    #[cfg(debug_assertions)]
    #[test]
    fn a_held_read_of_the_accounts_does_not_hold_the_stop() {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "listeners::tests::a_child_that_stops_with_a_held_read",
                "--ignored",
                "--test-threads=1",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let began = std::time::Instant::now();
        let ended = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break Some(status);
            }
            if began.elapsed() > std::time::Duration::from_secs(30) {
                child.kill().unwrap();
                child.wait().unwrap();
                break None;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let status = ended.expect("the stop waited for the held read");
        assert!(status.success(), "{status}");
    }

    /// The child of `a_held_read_of_the_accounts_does_not_hold_the_stop`.
    #[cfg(debug_assertions)]
    #[test]
    #[ignore = "a_held_read_of_the_accounts_does_not_hold_the_stop runs it in a child process"]
    fn a_child_that_stops_with_a_held_read() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let entered = runtime.enter();
        let (listeners, _stopping) = Listeners::new(
            1232,
            runtime.handle().clone(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let door = free_address();
        let serving = serving_doors(1, free_address(), &[door], &[], (&chain, &key));
        listeners.bind_for(&serving, loaded(&serving)).unwrap();
        listeners.commit(&serving, &service);
        let (_state_dir, state) = api_state();
        let store = Arc::clone(&state.auth);
        let reads = Arc::clone(&state.auth_reads);
        listeners.serve_doors(state);

        let held = state::auth::testing::hold(&store);
        let _request = runtime.spawn(read_server(door));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while reads.in_flight() == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(reads.in_flight(), 1, "the read never waited for the store");
        drop(entered);
        crate::stop_runtime(runtime);
        drop(held);
    }

    /// A door of `api_listen` that a commit bound before the API existed serves once it does: a
    /// client on loopback that connected while the door waited reads `/api/server` with a token.
    /// A door that a revision drops while it waits ends without a word on the channel of stopped
    /// listeners.
    #[tokio::test]
    async fn a_door_of_the_api_answers_a_token() {
        let (listeners, mut stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let plain = free_address();
        let door = free_address();
        let dropped = free_address();

        let first = serving_doors(1, plain, &[door, dropped], &[], (&chain, &key));
        listeners.bind_for(&first, loaded(&first)).unwrap();
        listeners.commit(&first, &service);
        assert_eq!(listeners.serving(), 3, "plain and the two doors");
        let client = tokio::spawn(read_server(door));
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!client.is_finished(), "the door served with no state");

        let second = serving_doors(2, plain, &[door], &[], (&chain, &key));
        listeners.bind_for(&second, loaded(&second)).unwrap();
        listeners.commit(&second, &service);
        let (_state_dir, state) = api_state();
        listeners.serve_doors(state);
        let (status, leaf) = client.await.unwrap().expect("the door answers");
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(leaf, made(0).leaf);
        assert!(
            stopping.try_recv().is_err(),
            "a dropped door said it stopped"
        );
    }

    /// A door that waits for the state of the API stays waiting where the stop forgets the state
    /// before the door takes it, and serves nothing. The state is given and forgotten with no
    /// await between, as the stop can do it before the door runs. A revision that drops the door
    /// then ends it, and its client gets no answer. Breaks: a door that takes the first value of
    /// the channel of any kind, and it ends at once; a `forget_doors` that keeps the state, and the
    /// door serves it.
    #[tokio::test]
    async fn a_waiting_door_serves_nothing_after_the_state_is_forgotten() {
        let (listeners, mut stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let plain = free_address();
        let door = free_address();

        let first = serving_doors(1, plain, &[door], &[], (&chain, &key));
        listeners.bind_for(&first, loaded(&first)).unwrap();
        listeners.commit(&first, &service);
        let client = tokio::spawn(read_server(door));
        let (_state_dir, state) = api_state();
        listeners.serve_doors(state);
        listeners.forget_doors();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            !client.is_finished(),
            "the door ended or served at the forget"
        );

        let second = serving_doors(2, plain, &[], &[], (&chain, &key));
        listeners.bind_for(&second, loaded(&second)).unwrap();
        listeners.commit(&second, &service);
        let answer = tokio::time::timeout(std::time::Duration::from_secs(10), client)
            .await
            .expect("the client ends once the door goes")
            .unwrap();
        assert!(answer.is_none(), "the door served after the forget");
        assert!(
            stopping.try_recv().is_err(),
            "a dropped door said it stopped"
        );
    }

    /// A revision that drops a door still delivers the answer to the request in flight on it: the
    /// door closes its listening socket and drains its connections rather than dying with them.
    #[tokio::test]
    async fn a_dropped_door_finishes_the_request_in_flight() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let plain = free_address();
        let door = free_address();
        let (_state_dir, state) = api_state();
        listeners.serve_doors(state);

        let first = serving_doors(1, plain, &[door], &[], (&chain, &key));
        listeners.bind_for(&first, loaded(&first)).unwrap();
        listeners.commit(&first, &service);

        // A login whose body has not arrived. hyper answers `100 Continue` when the handler starts
        // to read the body, so the request is in the router when the revision lands.
        let mut stream = door_connection(door).await.expect("the door answers");
        stream
            .write_all(
                b"POST /api/session HTTP/1.1\r\nhost: dns.example.test\r\n\
                  content-type: application/json\r\ncontent-length: 2\r\n\
                  expect: 100-continue\r\n\r\n",
            )
            .await
            .unwrap();
        let mut read = vec![0u8; 4096];
        let continued =
            tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut read))
                .await
                .unwrap()
                .unwrap();
        assert!(
            read[..continued].starts_with(b"HTTP/1.1 100"),
            "{:?}",
            String::from_utf8_lossy(&read[..continued])
        );

        let second = serving_doors(2, plain, &[], &[], (&chain, &key));
        listeners.bind_for(&second, loaded(&second)).unwrap();
        listeners.commit(&second, &service);
        assert_eq!(listeners.addresses(), vec![plain]);

        stream.write_all(b"{}").await.unwrap();
        // Read until the head and the body of its `content-length` are in. A cut before that
        // fails here, and only after it may the close lack the TLS alert.
        let mut answer = Vec::new();
        let length = loop {
            if let Some(length) = whole_answer(&answer) {
                break length;
            }
            let mut chunk = [0u8; 4096];
            let read =
                tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut chunk))
                    .await
                    .expect("the answer arrives");
            match read {
                Ok(0) | Err(_) => panic!(
                    "the door cut the answer: {:?}",
                    String::from_utf8_lossy(&answer)
                ),
                Ok(read) => answer.extend_from_slice(&chunk[..read]),
            }
        };
        assert_eq!(answer.len(), length, "more than one answer");
        // A login with no name: the body was read whole, and the route refused what it holds.
        let text = String::from_utf8_lossy(&answer);
        assert!(text.starts_with("HTTP/1.1 422 "), "{text:?}");
        assert!(
            text.contains(r#""type":"/problems/unreadable-body""#),
            "{text:?}"
        );
        let mut rest = [0u8; 16];
        let closed =
            tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut rest))
                .await
                .expect("the connection closes after its answer");
        assert!(matches!(closed, Ok(0) | Err(_)), "{closed:?}");

        // The listening socket closed before the drain, so no new client waits on it.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::net::TcpStream::connect(door).await.is_ok() {
            assert!(
                std::time::Instant::now() < deadline,
                "the dropped door still accepts"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    /// A revision with other certificate files reaches a door without a new listener: the next
    /// handshake meets the new leaf, and the slot of the doors is a configuration of its own.
    #[tokio::test]
    async fn a_new_certificate_reaches_a_door() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let first_pair = placed_pair(dir.path(), 0);
        let second_pair = placed_pair(dir.path(), 1);
        let plain = free_address();
        let door = free_address();
        let (_state_dir, state) = api_state();
        listeners.serve_doors(state);

        let first = serving_doors(1, plain, &[door], &[], (&first_pair.0, &first_pair.1));
        listeners.bind_for(&first, loaded(&first)).unwrap();
        listeners.commit(&first, &service);
        assert_eq!(read_server(door).await.unwrap().1, made(0).leaf);

        let other = serving_doors(2, plain, &[door], &[], (&second_pair.0, &second_pair.1));
        listeners.bind_for(&other, loaded(&other)).unwrap();
        listeners.commit(&other, &service);
        let (status, leaf) = read_server(door).await.expect("the door answers");
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(leaf, made(1).leaf);
    }

    /// A door of `console_listen` serves the API with a token, keeps serving across a revision that
    /// keeps it, and stops when a revision drops it from the list. In a build with the feature
    /// `console`, it serves the console files on the other paths.
    #[tokio::test]
    async fn a_door_of_the_console_serves_and_stops_with_its_list() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let plain = free_address();
        let door = free_address();
        let (_state_dir, state) = api_state();
        listeners.serve_doors(state);

        for revision in [1, 2] {
            let kept = serving_doors(revision, plain, &[], &[door], (&chain, &key));
            listeners.bind_for(&kept, loaded(&kept)).unwrap();
            listeners.commit(&kept, &service);
            assert_eq!(listeners.addresses(), sorted(&[plain, door]));
            assert_eq!(
                read_server(door).await.map(|(status, _)| status),
                Some(http::StatusCode::OK),
                "revision {revision}"
            );
        }
        // A path outside `/api` is a console file in a build with the feature, which goes out with
        // the policy of the console, and the 404 of the API in a build without it.
        let (answer, _) = read_path(door, "/").await.unwrap();
        #[cfg(feature = "console")]
        {
            assert_eq!(answer.status(), http::StatusCode::OK);
            assert_eq!(
                answer.headers()["content-security-policy"],
                api::console::Files::embedded().policy()
            );
        }
        #[cfg(not(feature = "console"))]
        assert_eq!(answer.status(), http::StatusCode::NOT_FOUND);

        let dropped = serving_doors(3, plain, &[], &[], (&chain, &key));
        listeners.bind_for(&dropped, loaded(&dropped)).unwrap();
        listeners.commit(&dropped, &service);
        assert_eq!(listeners.addresses(), vec![plain]);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::net::TcpStream::connect(door).await.is_ok() {
            assert!(
                std::time::Instant::now() < deadline,
                "the dropped console door still accepts"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    /// The length of the whole HTTP/1.1 answer at the start of `read`, its head and the body of its
    /// `content-length`, or `None` while part of it has still to arrive.
    fn whole_answer(read: &[u8]) -> Option<usize> {
        let head = read.windows(4).position(|window| window == b"\r\n\r\n")? + 4;
        let text = String::from_utf8_lossy(&read[..head]).to_ascii_lowercase();
        let body: usize = text
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .map_or(0, |length| length.trim().parse().unwrap());
        (read.len() >= head + body).then_some(head + body)
    }

    /// An address that moves from `api_listen` to `console_listen` in one revision is refused,
    /// because the door of the API holds the port until the commit, and that door keeps serving.
    #[tokio::test]
    async fn a_door_moved_to_the_console_in_one_revision_is_refused() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let plain = free_address();
        let door = free_address();
        let (_state_dir, state) = api_state();
        listeners.serve_doors(state);

        let first = serving_doors(1, plain, &[door], &[], (&chain, &key));
        listeners.bind_for(&first, loaded(&first)).unwrap();
        listeners.commit(&first, &service);

        let moved = serving_doors(2, plain, &[], &[door], (&chain, &key));
        let refusal = listeners
            .bind_for(&moved, loaded(&moved))
            .expect_err("the door of the API holds the port");
        assert!(refusal.contains(&door.to_string()), "{refusal}");
        assert!(refusal.contains("for the console"), "{refusal}");
        assert!(refusal.contains("in use"), "{refusal}");
        assert_eq!(
            read_server(door).await.map(|(status, _)| status),
            Some(http::StatusCode::OK),
            "the refused revision stopped the door"
        );
    }
}
