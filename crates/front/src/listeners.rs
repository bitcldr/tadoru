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
//! This lives in `front` and not in `config`, because `config` must not depend on `server`. The
//! binary owns the runtime and hands its handle in.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tadoru_core::Revision;

use arc_swap::ArcSwap;
use config::command::SettingRefusal;
use pipeline::DnsService;
use settings::Snapshot;
use tadoru_core::{ListenList, Transport};
use tokio::task::JoinHandle;

use crate::certificates;

mod console_http3;
mod device;
mod dns_leases;
mod gate;
mod help;
mod offer;
mod pkcs12;
mod self_signed;
mod watch;

use dns_leases::{DnsLeases, Hold, Lease, Leased};

pub use console_http3::CLOSE_FLUSH;
pub use device::watch_devices;
pub use self_signed::watch as watch_self_signed;
pub use watch::watch_certificates;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::listeners";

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

    /// The list of `node.toml` that names the addresses of this door.
    fn setting(self) -> &'static str {
        match self {
            Self::Api => "api_listen",
            Self::Console => "console_listen",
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
pub struct Built(Certificate);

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
    notes: Vec<cert_files::pkcs12::LeftOut>,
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
/// own store of sessions (DoT and DoH) or ticket keys (DoQ and DoH3), so no session of one of
/// these resumes on another, save between DoQ and DoH3 where DoQ asks for no client certificate.
/// The doors resume nothing.
///
/// DoT and DoQ ask each client for a certificate where `offer` is on. `templates` hold DoT, DoQ
/// and DoH3 for both offers, so a change of the offer serves them again with nothing that can fail.
struct Configurations {
    dot: Arc<server::tls::Config>,
    doh: Arc<server::tls::Config>,
    /// The doors of `api_listen` and `console_listen`, which share it.
    management: Arc<rustls::ServerConfig>,
    quic: Quic,
    templates: Arc<offer::Templates>,
    offer: server::tls::ClientOffer,
}

/// The three QUIC configurations of one certificate, in the form quinn takes: DoQ and DoH3, which
/// share their ticket keys where DoQ asks for no client certificate, and the UDP doors of the
/// console, which issue no ticket.
#[derive(Clone)]
struct Quic {
    doq: Arc<server::quic::Crypto>,
    http3: Arc<server::quic::Crypto>,
    doors: Arc<quinn::crypto::rustls::QuicServerConfig>,
}

impl Quic {
    /// The configuration an endpoint of `protocol` serves.
    fn of(&self, protocol: server::quic::Protocol) -> Arc<server::quic::Crypto> {
        match protocol {
            server::quic::Protocol::Doq => self.doq.clone(),
            server::quic::Protocol::Http3 => self.http3.clone(),
        }
    }
}

impl Configurations {
    /// Every configuration from one key, with DoT and DoQ on `offer`. The key passed the checks
    /// of `certificates.rs`, so what fails here is rustls itself. DoQ and DoH3 share one set of
    /// ticket keys.
    fn of(
        key: rustls::sign::CertifiedKey,
        offer: server::tls::ClientOffer,
    ) -> Result<Self, String> {
        let failed = |error: rustls::Error| format!("cannot build the TLS configuration: {error}");
        let templates = Arc::new(offer::Templates::of(&key)?);
        let offered = templates.serve(offer);
        Ok(Self {
            dot: offered.dot,
            doh: Arc::new(server::https::server_config(key.clone()).map_err(failed)?),
            management: Arc::new(api::tls::server_config(key.clone()).map_err(failed)?),
            quic: Quic {
                doq: offered.doq,
                http3: offered.http3,
                doors: api::tls::quic_config(key).map_err(|error| {
                    format!("cannot build the QUIC TLS configuration of the doors: {error}")
                })?,
            },
            templates,
            offer,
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
    /// The offer of a client certificate of the revision in force, which only a commit writes.
    /// Every store serves it.
    offer: server::tls::ClientOffer,
    /// What the log last said of the offer.
    announced: offer::Announced,
    /// The source the generation belongs to.
    source: Option<SourceKey>,
    /// The revision of the last commit, which writes it before any step of its source. A renewal
    /// of the certificate that the server makes stamps its generation with at least this
    /// revision: a commit that unwinds before `settings::Live` moves can leave the store marked by
    /// a revision that `Live` never names.
    revision: Revision,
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
    fn of(node: &settings::Node) -> Option<Self> {
        match node.certificate_source()? {
            settings::CertificateSource::Files(files) => Some(Self::Files {
                certificate: files.certificate().to_path_buf(),
                key: files.private_key().to_path_buf(),
            }),
            settings::CertificateSource::Pkcs12(file) => Some(Self::Pkcs12 {
                file: file.to_path_buf(),
            }),
            settings::CertificateSource::Acme(acme) => Some(Self::Acme(AcmeEntries {
                names: acme.names().to_vec(),
                directory: acme.directory().to_owned(),
            })),
            settings::CertificateSource::SelfSigned => Some(Self::SelfSigned(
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
    /// The templates of the certificate that serves, and the offer that it serves with. `None`
    /// while every slot is empty.
    built: Option<offer::Keyed>,
    /// The stores whose configurations had another offer than the one in force, for a test.
    #[cfg(test)]
    changes: usize,
    /// The turns of the offer at a commit, for a test.
    #[cfg(test)]
    turns: usize,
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
            built: None,
            #[cfg(test)]
            changes: 0,
            #[cfg(test)]
            turns: 0,
        }
    }

    /// Serve `configurations` on all four transports and the doors, in turn: DoT, DoH, the doors,
    /// then each QUIC endpoint. No call here waits on another task, so a handshake that starts
    /// after this returns gets the new certificate on every listener. Where they were built with
    /// another offer than `offer`, the offer in force, the templates of their certificate serve
    /// `offer` in their place, which cannot fail.
    fn store(&mut self, mut configurations: Configurations, offer: server::tls::ClientOffer) {
        if offer::resolve(&mut configurations, offer) {
            #[cfg(test)]
            {
                self.changes += 1;
            }
        }
        self.built = Some(offer::Keyed {
            templates: Arc::clone(&configurations.templates),
            offer: configurations.offer,
        });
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
        self.built = None;
        self.install_quic();
    }

    /// Install what [`Served::quic`] holds on every endpoint.
    fn install_quic(&mut self) {
        #[cfg(test)]
        if let Some(gate) = self.gate.take() {
            let _ = gate.recv();
        }
        self.install_endpoints();
        let quic = self.quic.clone();
        for door in self.doors.values_mut() {
            door.install(quic.as_ref().map(|quic| Arc::clone(&quic.doors)));
        }
    }

    /// Install what [`Served::quic`] holds on each endpoint of DoQ and DoH3, and on no door.
    fn install_endpoints(&mut self) {
        let quic = self.quic.clone();
        for endpoint in &mut self.endpoints {
            endpoint.install(quic.as_ref().map(|quic| quic.of(endpoint.protocol())));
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
    fn of(node: &settings::Node) -> Self {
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
            tracing::warn!(target: TARGET, %address, %error, "the backlog did not change, and keeps its value");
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
    /// synchronous. It refuses only a bind, and names the setting of `node.toml` that asked for it:
    /// the list of the entry, `http_socket`, or `tls_self_signed`.
    ///
    /// An address that is already served is not rebound. `SO_REUSEPORT` would
    /// allow it, and binding a second set of sockets for an address that is
    /// already answering would spread that address's traffic across sockets
    /// nobody is going to serve.
    pub fn bind_checked(
        &self,
        snapshot: &Snapshot,
        certificate: Built,
    ) -> Result<(), SettingRefusal> {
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
        let refused =
            |list: ListenList| move |words: String| SettingRefusal::new(list.setting(), words);
        // Each list is keyed by the address of its entries.
        for entry in snapshot.node.listen() {
            let address = entry.address();
            if served.contains(&(Kind::Plain, address)) {
                continue;
            }
            let udp = server::udp::bind_all_with(entry, workers, options.buffers)
                .map_err(|error| format!("cannot listen on {entry} over UDP: {error}"))
                .map_err(refused(ListenList::Listen))?;
            let tcp = server::tcp::bind_with(entry, options.backlog)
                .map_err(|error| format!("cannot listen on {entry} over TCP: {error}"))
                .map_err(refused(ListenList::Listen))?;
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
                .map_err(|error| format!("cannot listen on {entry} over TLS: {error}"))
                .map_err(refused(ListenList::TlsListen))?;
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
                .map_err(|error| format!("cannot listen on {entry} over HTTPS: {error}"))
                .map_err(refused(ListenList::HttpsListen))?;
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
                .map_err(|error| format!("cannot listen on {entry} over HTTP: {error}"))
                .map_err(refused(ListenList::HttpListen))?;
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
                SettingRefusal::new(
                    "acme_http_listen",
                    format!("cannot listen on {address} for the ACME http-01 challenge: {error}"),
                )
            })?;
            prepared.push(Prepared {
                address: *address,
                sockets: Sockets::Http(tcp),
                device: None,
            });
        }
        // UDP, so an address and port here can also be in a TCP list. The configuration refuses one
        // that `listen` holds, because `listen` binds UDP as well.
        for (kind, list, entries, name) in [
            (
                Kind::Quic,
                ListenList::QuicListen,
                snapshot.node.quic_listen(),
                "QUIC",
            ),
            (
                Kind::Http3,
                ListenList::Http3Listen,
                snapshot.node.http3_listen(),
                "HTTP/3",
            ),
        ] {
            for entry in entries {
                let address = entry.address();
                if served.contains(&(kind, address)) {
                    continue;
                }
                let udp = server::quic::bind_with(entry, options.buffers)
                    .map_err(|error| format!("cannot listen on {entry} over {name}: {error}"))
                    .map_err(refused(list))?;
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
                    SettingRefusal::new(
                        door.setting(),
                        format!(
                            "cannot listen on {address} for the {}: {error}",
                            door.name()
                        ),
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
                    SettingRefusal::new(
                        TcpDoor::Console.setting(),
                        format!("cannot listen on {address} over HTTP/3 for the console: {error}"),
                    )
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
            let socket = server::https::bind_socket(&path).map_err(|error| {
                SettingRefusal::new(
                    "http_socket",
                    format!("cannot listen on {}: {error}", path.display()),
                )
            })?;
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
                let plan = self
                    .prepare_self_signed(names, snapshot.revision.value(), offer::of(snapshot))
                    .map_err(|words| SettingRefusal::new("tls_self_signed", words))?;
                Certificate::SelfSigned(plan)
            }
            certificate => certificate,
        };
        let candidate = Candidate {
            revision: snapshot.revision.value(),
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
    /// compares with the paths from the commit on. A refusal names the setting of the file that
    /// failed, such as `tls_pkcs12_file`.
    pub fn certificate_for(&self, snapshot: &Snapshot) -> Result<Built, SettingRefusal> {
        self.certificate_for_command(snapshot, None)
    }

    /// [`Listeners::certificate_for`] in the save or the recovery of `command`, which a password
    /// staged with that command opens the PKCS #12 file of.
    pub fn certificate_for_command(
        &self,
        snapshot: &Snapshot,
        command: Option<&tadoru_core::CommandId>,
    ) -> Result<Built, SettingRefusal> {
        let seen = certificates::Source::of(&snapshot.node).map(|source| {
            // The preflight waits for a read of the file in progress.
            let entered = source.is_pkcs12().then(|| self.pkcs12.enter());
            self.read_source_for(source, entered, command)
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
        self.read_source_for(source, entered, None)
    }

    /// [`Listeners::read_source`] in the save or the recovery of `command`.
    fn read_source_for(
        &self,
        source: certificates::Source<'_>,
        entered: Option<gate::Entered<'_>>,
        command: Option<&tadoru_core::CommandId>,
    ) -> certificates::Seen {
        #[cfg(test)]
        if source.is_pkcs12() {
            self.pkcs12_reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let attempt = self
            .attempts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut seen =
            certificates::see_source(source, &self.secrets.load(), command, self.state_root());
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
    ) -> Result<Built, SettingRefusal> {
        self.certificate_of(snapshot, seen).map(Built)
    }

    fn certificate_of(
        &self,
        snapshot: &Snapshot,
        seen: Option<certificates::Seen>,
    ) -> Result<Certificate, SettingRefusal> {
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
        let loaded = loaded
            .map_err(|refused| SettingRefusal::new(refused.setting(), refused.to_string()))?;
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
                // A key that rustls does not take names the file that the health report names: the
                // chain of the PEM files, or the PKCS #12 file.
                configurations: Configurations::of(loaded.key, offer::of(snapshot)).map_err(
                    |words| {
                        let setting = certificates::Source::of(&snapshot.node)
                            .map_or("tls_certificate_file", certificates::Source::setting);
                        SettingRefusal::new(setting, words)
                    },
                )?,
            }),
        })
    }

    /// Give back whatever a preflight bound and nothing committed. The binary calls it where a
    /// step of the bind half after the binds refuses the revision.
    pub fn forget_prepared(&self) {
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
                target: TARGET,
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
                    target: TARGET,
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
        self.read_after.store(
            snapshot.revision.value(),
            std::sync::atomic::Ordering::Release,
        );
        // A due watch has nothing to wait for once no PKCS #12 file is the source.
        if !matches!(source, Some(SourceKey::Pkcs12 { .. })) {
            self.pkcs12.forget_due();
        }
        let lives = self.publish(
            snapshot.revision,
            certificate,
            file,
            source,
            offer::of(snapshot),
        );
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
                tracing::error!(target: TARGET, %error, "the HTTP settings of this revision did not apply")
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
                    tracing::info!(target: TARGET, %address, transport = "UDP", "listening");
                    tracing::info!(target: TARGET, %address, transport = "TCP", "listening");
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
                        tracing::error!(target: TARGET, %address, "no certificate for a TLS listener");
                        continue;
                    };
                    tracing::info!(target: TARGET, %address, transport = "TLS", "listening");
                    let hold = Hold::new(lease(Transport::Tls), tcp.handle().clone());
                    vec![self.spawn_tls(address, tcp, lives.dot, service.clone(), hold)]
                }
                Sockets::Https(tcp) => {
                    // The same reason as TLS: `https_listen` needs both files.
                    let Some(lives) = lives.clone() else {
                        tracing::error!(target: TARGET, %address, "no certificate for an HTTPS listener");
                        continue;
                    };
                    tracing::info!(target: TARGET, %address, transport = "HTTPS", "listening");
                    let hold = Hold::new(lease(Transport::Https), tcp.handle().clone());
                    vec![self.spawn_https(address, tcp, lives.doh, service.clone(), hold)]
                }
                Sockets::Http(tcp) => {
                    let transport = match holds(snapshot.node.http_listen(), address) {
                        true => "HTTP",
                        false => "ACME http-01",
                    };
                    tracing::info!(target: TARGET, %address, transport, "listening");
                    vec![self.spawn_http(address, tcp, service.clone())]
                }
                Sockets::Socket(socket) => {
                    tracing::info!(
                        target: TARGET,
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
                        tracing::error!(target: TARGET, %address, "no certificate for a door of the API");
                        continue;
                    };
                    tracing::info!(target: TARGET, %address, transport = door.name(), "listening");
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
                tracing::info!(target: TARGET, %address, ?kind, "stopped listening");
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
            tracing::warn!(target: TARGET, "{warning}");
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
                tracing::info!(target: TARGET, %address, serves = serves(*mode), "a served address changed what it serves");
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

    /// Put the certificate of `revision` in force, and return the pointers the encrypted listeners
    /// read.
    ///
    /// `file` is the certificate file the revision names. The preflight read it, so a problem
    /// that a read of the watch left behind is over. `offer` is the offer of a client certificate
    /// of the revision: every install of this step serves it, and a certificate that keeps serving
    /// serves its templates with it after the step. So every path out of the step turns the offer,
    /// and nothing in the turn can fail.
    fn publish(
        &self,
        revision: Revision,
        certificate: Certificate,
        file: Option<std::path::PathBuf>,
        source: Option<SourceKey>,
        offer: server::tls::ClientOffer,
    ) -> Option<Lives> {
        let mut guard = self.slots();
        let slots = &mut *guard;
        slots.revision = slots.revision.max(revision);
        slots.offer = offer;
        self.publish_source(slots, certificate, file, source);
        offer::reoffer(&mut slots.served, offer);
        self.report_on(slots.served.as_ref());
        offer::announce(slots);
        slots.served.as_ref().map(|served| served.lives.clone())
    }

    /// The step of the source of [`Listeners::publish`], under the slots.
    fn publish_source(
        &self,
        slots: &mut Slots,
        certificate: Certificate,
        file: Option<std::path::PathBuf>,
        source: Option<SourceKey>,
    ) {
        let offer = slots.offer;
        let same_source = slots.source == source;
        // A new source, or new entries of it, makes every result of the old one stale.
        if slots.source != source {
            slots.generation += 1;
            slots.source = source;
        }
        if matches!(slots.source, Some(SourceKey::SelfSigned(_))) {
            self.publish_self_signed(slots, certificate);
            return;
        }
        // Another source: no generation of the certificate that the server makes waits or serves.
        slots.deferred = None;
        if let Some(served) = slots.served.as_mut() {
            served.self_signed = None;
        }
        let acme = match &slots.source {
            Some(SourceKey::Acme(entries)) => Some(entries.clone()),
            _ => None,
        };
        let named = slots.source.is_some();
        let served = &mut slots.served;
        match (certificate, file) {
            (Certificate::Acme(entries), _) => wait_for_acme(served, entries),
            // A commit with no preflight of its own keeps what serves where its source is the one
            // in force. The source of ACME names no file.
            (Certificate::Unread, _) if same_source && named => {}
            // A commit with no preflight of a new source of ACME takes the step of that source.
            (Certificate::Unread, _) if acme.is_some() => {
                if let Some(entries) = acme {
                    wait_for_acme(served, entries);
                }
            }
            // A commit with no preflight of new files empties every slot, so nothing of the old
            // source serves, and the watch serves the files at its first read.
            (Certificate::Unread, Some(file)) => {
                let target = served.get_or_insert_with(|| Served::empty(None));
                target.clear();
                target.acme = None;
                target.acme_problem = None;
                target.awaiting = Some(watch::Awaiting::new(file));
                self.read_now.notify_one();
            }
            // No TLS listener runs after this revision, so nothing reads the pointer. The gauges
            // of stored sessions go to 0, as after a clear, and no old store sets them again. The
            // clear comes before the drop, so a QUIC endpoint that closes later refuses each
            // attempt that waits in its queue rather than serve it the old certificate.
            (Certificate::Unnamed, _) | (_, None) => {
                if let Some(mut gone) = served.take() {
                    gone.clear();
                }
            }
            // A plan of the certificate that the server makes goes with its own source, above.
            (Certificate::SelfSigned(_), Some(_)) => {}
            (Certificate::Read { read, ready }, Some(file)) => {
                let Some(generation) = read.password_generation else {
                    install_read(served, read, *ready, file, same_source, offer);
                    return;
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
                        install_read(served, read, *ready, file.clone(), same_source, offer);
                    },
                );
                if installed.is_none() {
                    self.keep_or_wait(served, file, same_source);
                }
            }
        }
    }

    /// What a change of the password looks at now, with no read: the revision, the source
    /// generation, and whether the revision reads a PKCS #12 file.
    pub(crate) fn under(&self, live: &settings::Live) -> Under {
        let generation = self.source_generation();
        let snapshot = live.snapshot();
        Under {
            revision: snapshot.revision.value(),
            generation,
            pkcs12: certificates::Source::of(&snapshot.node)
                .is_some_and(certificates::Source::is_pkcs12),
        }
    }

    /// Try `candidate`, the new password, or `None` for a clear, on the PKCS #12 file of the
    /// running revision, before the secret task writes anything. Every check of the file and the
    /// judge run, through the gate, and nothing is stored. The answer is what the try looked at,
    /// for the reload after the commit. A revision that reads no PKCS #12 file tries nothing.
    #[cfg(test)]
    pub(crate) fn try_password(
        &self,
        live: &settings::Live,
        candidate: Option<&tadoru_core::Secret>,
    ) -> Result<Under, tadoru_core::Refusal> {
        self.try_password_judged(live, candidate)
            .map(|(under, _)| under)
    }

    /// [`Listeners::try_password`], with the PKCS #12 file that the try read and its device and
    /// inode, which a write of the password checks that the path still names right before it.
    pub(crate) fn try_password_judged(
        &self,
        live: &settings::Live,
        candidate: Option<&tadoru_core::Secret>,
    ) -> Result<
        (
            Under,
            Option<(std::path::PathBuf, certificates::FileJudged)>,
        ),
        tadoru_core::Refusal,
    > {
        let generation = self.source_generation();
        let snapshot = live.snapshot();
        let source = certificates::Source::of(&snapshot.node);
        let under = Under {
            revision: snapshot.revision.value(),
            generation,
            pkcs12: source.is_some_and(certificates::Source::is_pkcs12),
        };
        let Some(certificates::Source::Pkcs12(file)) = source else {
            return Ok((under, None));
        };
        let password = match candidate {
            Some(value) => certificates::Password::Set(value),
            None => certificates::Password::Unset,
        };
        let entered = self.pkcs12.enter();
        let seen = certificates::see_pkcs12(file, password);
        drop(entered);
        let judged = seen.observed.certificate_identity();
        match seen.loaded {
            Ok(_) => Ok((under, Some((file.to_owned(), judged)))),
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
        live: &settings::Live,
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
        let reading = watch::Reading::of(snapshot.revision.value(), under.generation, source, seen);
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
    pub(super) fn wait_for_asked(&self, live: &settings::Live) {
        let asked = self.read_after.load(std::sync::atomic::Ordering::Acquire);
        if live.revision() < Revision::new(asked) {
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
    fn password_moved(&self, live: &settings::Live, generation: u64) -> tadoru_core::Reload {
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
    /// reads before each socket of a query opens. It leaves out a listener bound to a device.
    pub fn dns_listeners(
        &self,
    ) -> tokio::sync::watch::Receiver<Arc<[tadoru_core::destination::DnsListener]>> {
        self.dns.subscribe()
    }

    /// A reader of every DNS listener that serves now, those bound to a device included, each with
    /// the scope of its address. The forward of an update reads it, so it sends nothing to this
    /// server itself.
    pub fn own_listeners(
        &self,
    ) -> tokio::sync::watch::Receiver<Arc<[tadoru_core::destination::DnsListener]>> {
        self.dns.subscribe_every()
    }

    /// The lease of a task that serves `transport` at `address`. A listener bound to a device,
    /// `lo` included, is in the list of every listener alone. With `SO_BINDTODEVICE`, a socket
    /// takes only the packets of its device, and another process can bind the same port on another
    /// device. The rule of the DNS client cannot tell which device a query to loopback reaches, so
    /// no listener with a device opens its exception.
    fn dns_lease(
        &self,
        address: SocketAddr,
        transport: Transport,
        device: Option<&tadoru_core::Device>,
    ) -> Option<Lease> {
        Some(self.dns.lease(
            tadoru_core::destination::DnsListener { address, transport },
            device.is_none(),
        ))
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
    pub(crate) fn source_generation(&self) -> u64 {
        self.slots().generation
    }

    /// The source generation, where the source in force is the ACME source that `node` names.
    /// `None` where it is another source, or where the commit of `node` has not run yet. The
    /// renewal task reads the generation and its plan from one `node` this way, so an order never
    /// runs under the generation of another source.
    pub(crate) fn acme_generation(&self, node: &settings::Node) -> Option<u64> {
        let key = SourceKey::of(node).filter(|key| matches!(key, SourceKey::Acme(_)))?;
        let slots = self.slots();
        (slots.source.as_ref() == Some(&key)).then_some(slots.generation)
    }

    /// Record why the last ACME order failed, for the health report, or clear the problem with
    /// `None`. A failure of an order of an old source generation records nothing, because it
    /// belongs to entries that no longer serve. Nothing happens where the source is not ACME.
    pub(crate) fn set_acme_problem(&self, generation: Option<u64>, problem: Option<String>) {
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
    pub(crate) fn acme_waiting(&self) -> bool {
        self.slots()
            .served
            .as_ref()
            .is_some_and(|served| served.acme.is_some() && served.current.is_none())
    }

    /// What the renewal task writes to: the HTTP-01 tokens, the TLS-ALPN-01 table, the channel of
    /// DNS-01 records, `place_dns01` and `submit_dns01`, and the publish of an issued certificate
    /// under the source generation.
    pub(crate) fn acme_sinks(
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
    pub(crate) fn serve_stored(&self, node: &settings::Node, store: &acme::store::Store) -> bool {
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
                tracing::warn!(target: TARGET, %error, "the stored ACME certificate could not be read");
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
                tracing::warn!(target: TARGET, %error, "the stored ACME certificate cannot serve");
                return false;
            }
        };
        // `current` already names it, so there is nothing to write.
        self.publish_issued(generation, loaded, ACME_CURRENT.into(), || Ok(()))
            .unwrap_or_else(|error| {
                tracing::warn!(target: TARGET, %error, "the stored ACME certificate cannot serve");
                false
            })
    }

    /// Serve `loaded`, the certificate an ACME order issued, where the source is still the ACME
    /// source of `generation`. `write` runs first, under the same lock: the write of `current` in
    /// `pki/acme/`. Returns `Ok(false)` and calls nothing where the source changed after the order
    /// started, so an order that started under ACME never overwrites a certificate that a later
    /// revision published.
    pub(crate) fn publish_issued(
        &self,
        generation: u64,
        loaded: certificates::Loaded,
        file: std::path::PathBuf,
        write: impl FnOnce() -> Result<(), acme::store::StoreError>,
    ) -> Result<bool, acme::run::PublishError> {
        let mut guard = self.slots();
        let slots = &mut *guard;
        if slots.generation != generation {
            return Ok(false);
        }
        let offer = slots.offer;
        let Some(served) = slots.served.as_mut().filter(|served| served.acme.is_some()) else {
            return Ok(false);
        };
        // Built before the write, so a certificate that cannot serve never becomes `current`, and
        // stored after it, so `current` names what serves whenever the slots hold it.
        let leaf = loaded.leaf();
        let configurations =
            Configurations::of(loaded.key, offer).map_err(acme::run::PublishError::Unservable)?;
        write()?;
        served.store(configurations, offer);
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
        offer::announce(slots);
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
            tracing::debug!(target: TARGET, %address, "a door of the API serves");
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
            tracing::error!(target: TARGET, %address, "no certificate for a QUIC listener");
            return None;
        };
        // quinn starts the task that drives the socket, so this runs inside the runtime.
        let entered = self.runtime.enter();
        let crypto = served.quic.as_ref().map(|quic| quic.of(protocol));
        let max_streams = tuning.max_streams;
        let live = match server::quic::Live::start(bound, protocol, tuning, crypto) {
            Ok(live) => live,
            Err(error) => {
                tracing::error!(target: TARGET, %address, %error, "a QUIC listener did not start");
                return None;
            }
        };
        drop(entered);
        let endpoint = live.accepting();
        let accepting = live.accepting();
        served.endpoints.push(live);
        tracing::info!(target: TARGET, %address, transport = protocol.label(), "listening");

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

/// The step of a commit whose source is ACME, for `entries`. The same entries keep what serves.
/// Other entries, or a change from another source, empty every slot, so no new handshake gets the
/// old certificate after this returns, and the slots wait for an order of the new entries.
fn wait_for_acme(served: &mut Option<Served>, entries: AcmeEntries) {
    match served.as_mut() {
        Some(current) if current.acme.as_ref() == Some(&entries) => {}
        Some(current) => {
            current.clear();
            current.awaiting = None;
            current.acme = Some(entries);
            current.acme_problem = None;
        }
        None => *served = Some(Served::empty(Some(entries))),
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
    offer: server::tls::ClientOffer,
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
    target.store(ready.configurations, offer);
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
    node: &settings::Node,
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
fn http01_listen(node: &settings::Node) -> &[SocketAddr] {
    match node.acme().map(settings::Acme::challenge) {
        Some(settings::AcmeChallenge::Http01 { listen }) => listen,
        _ => &[],
    }
}

#[cfg(test)]
pub(crate) mod tests;

/// The fixtures of the listeners, which the tests of the binary use too. They only add to the
/// crate.
#[cfg(any(test, feature = "test-support"))]
pub mod testing;
