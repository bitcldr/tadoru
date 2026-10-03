//! The listeners, and how a new generation changes them.
//!
//! A snapshot swap cannot change a socket. So the listeners are reconciled
//! instead: compare what is running with what the new snapshot asks for, and
//! change the difference.
//!
//! The order is what makes it safe, and it is the order in `07-hot-reload.md`.
//! Binding happens **before** the generation is published, in [`Listeners::bind_for`],
//! which the configuration write path calls as its preflight. Publishing is a
//! pointer write. Serving is handing an already-bound socket to a task. Only the
//! first of the three can fail, and when it does, nothing has changed.
//!
//! The certificate of the TLS listeners follows the same order. The preflight builds the TLS
//! configuration, which can fail, and the commit swaps one pointer that every TLS listener reads
//! per handshake (`08-encrypted-transports/01-dot.md`).
//!
//! This lives in the binary because the binary owns the runtime and because
//! `config` must not depend on `server` (`docs/00-project/01-architecture.md`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use config::Snapshot;
use pipeline::DnsService;
use tokio::task::JoinHandle;

use crate::certificates;

/// What a listener answers: plain DNS on UDP and TCP, DNS over TLS, DNS over HTTPS, plain HTTP
/// from a proxy, plain HTTP from a proxy on `doh.sock`, DNS over QUIC, or DNS over HTTPS on
/// HTTP/3.
///
/// Part of the key of a running listener. The configuration refuses one address and port in
/// two lists of one revision, but a revision can move an address from one list to another.
/// The address alone would then read as served, and the new kind would never be bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Kind {
    Plain,
    Tls,
    Https,
    Http,
    Socket,
    Quic,
    Http3,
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
    },
    Tls(server::tcp::Bound),
    Https(server::tcp::Bound),
    Http(server::tcp::Bound),
    Socket(server::https::SocketBound),
    Quic(server::quic::Bound),
    Http3(server::quic::Bound),
}

/// One address, bound and serving nothing yet.
struct Prepared {
    address: SocketAddr,
    sockets: Sockets,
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
        }
    }
}

/// What the commit does to the certificate the TLS listeners serve.
enum Certificate {
    /// The revision names no files, so no TLS listener runs after it.
    Unnamed,
    /// The files hold what is served now. The configuration stays, and so do its ticket keys, so
    /// no client pays a full handshake for a revision that changed something else.
    Same,
    /// No preflight read the files of this revision, so the commit leaves the certificate and its
    /// problem as they are. Only a commit whose candidate belongs to another revision gets this.
    /// Review found that `Same` there cleared a refused hourly read that nothing had repeated.
    Unread,
    /// The files changed, and these configurations replace the ones served.
    New {
        content: [u8; 32],
        expires: std::time::SystemTime,
        configurations: Configurations,
    },
}

/// The TLS configurations of one certificate: one each for DoT, DoH, DoQ and DoH3. They differ
/// in ALPN, and the two of QUIC take TLS 1.3 alone. Each has its own ticket keys and session
/// cache, so no ticket of one listener resumes on another (`08-encrypted-transports/02-doh.md`).
struct Configurations {
    dot: Arc<rustls::ServerConfig>,
    doh: Arc<rustls::ServerConfig>,
    quic: Quic,
}

/// The two QUIC configurations of one certificate, in the form quinn takes.
#[derive(Clone)]
struct Quic {
    doq: Arc<quinn::crypto::rustls::QuicServerConfig>,
    http3: Arc<quinn::crypto::rustls::QuicServerConfig>,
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
    /// fails here is rustls itself, such as a ticketer it cannot make.
    fn of(key: rustls::sign::CertifiedKey) -> Result<Self, String> {
        let failed = |error: rustls::Error| format!("cannot build the TLS configuration: {error}");
        let quic = |protocol| {
            server::quic::crypto(key.clone(), protocol)
                .map_err(|error| format!("cannot build the QUIC TLS configuration: {error}"))
        };
        Ok(Self {
            dot: Arc::new(server::tls::server_config(key.clone()).map_err(failed)?),
            doh: Arc::new(server::https::server_config(key.clone()).map_err(failed)?),
            quic: Quic {
                doq: quic(server::quic::Protocol::Doq)?,
                http3: quic(server::quic::Protocol::Http3)?,
            },
        })
    }
}

/// The pointers the encrypted listeners read per handshake.
#[derive(Clone)]
struct Lives {
    dot: server::tls::Live,
    doh: server::tls::Live,
}

/// What one preflight bound and built, for the commit of its revision.
struct Candidate {
    revision: u64,
    sockets: Vec<Prepared>,
    certificate: Certificate,
}

/// The certificate the TLS listeners serve now.
struct Served {
    /// The digest of the files it came from, which the next preflight compares.
    content: [u8; 32],
    /// The certificate file of the revision that serves it, for the health report.
    file: std::path::PathBuf,
    /// When its leaf expires.
    expires: std::time::SystemTime,
    /// Why the last hourly read of the files failed. `None` after a read that worked.
    problem: Option<String>,
    /// The pointers every TLS and HTTPS listener reads per handshake. A change of certificate is
    /// a store here, and no listener restarts for it.
    lives: Lives,
    /// The QUIC configurations of this certificate, which an endpoint that starts later serves.
    quic: Quic,
    /// The QUIC endpoints that run. quinn holds its configuration inside the endpoint and reads
    /// no pointer, so a change of certificate installs on each of them
    /// (`08-encrypted-transports/03-doq.md`).
    endpoints: Vec<server::quic::Live>,
}

impl Served {
    fn store(&mut self, configurations: Configurations) {
        self.lives.dot.store(configurations.dot);
        self.lives.doh.store(configurations.doh);
        self.quic = configurations.quic;
        for endpoint in &self.endpoints {
            endpoint.install(self.quic.of(endpoint.protocol()));
        }
    }
}

/// One address that is being served.
struct Running {
    /// Aborting these stops the listener. A `JoinHandle` rather than a channel,
    /// because a listener has nothing to say when it is asked to stop and the
    /// sockets close with the task.
    tasks: Vec<JoinHandle<()>>,
    /// The endpoint of a QUIC listener, closed with the no-error code of its protocol before its
    /// tasks are aborted. A client then learns at once that the connection ended, rather than at
    /// its idle timeout (`08-encrypted-transports/03-doq.md`).
    quic: Option<(quinn::Endpoint, server::quic::Protocol)>,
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
    certificate: Mutex<Option<Served>>,
    /// What the health report reads about the certificate, which every change above writes.
    /// Empty while no revision names the files.
    report: Arc<ArcSwap<Vec<ariadne_core::CertificateReport>>>,
    /// What the HTTP listeners read from the configuration: the path, the client header and the
    /// proxies believed. Every commit stores its revision's, so no HTTP listener restarts for it.
    http: server::https::LiveHttp,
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
}

impl Listeners {
    pub fn new(
        max_udp_payload: u16,
        runtime: tokio::runtime::Handle,
        runtime_dir: std::path::PathBuf,
    ) -> (Arc<Self>, tokio::sync::mpsc::UnboundedReceiver<String>) {
        // The defaults of `node.toml`, which the first commit replaces before any HTTP listener
        // runs. The header name is a constant, so it is a valid one.
        let http =
            server::https::Http::new(String::from("/dns-query"), "X-Forwarded-For", Vec::new())
                .unwrap_or_else(|_| unreachable!("a header name this code wrote"));
        let (stopped, stopping) = tokio::sync::mpsc::unbounded_channel();
        (
            Arc::new(Self {
                max_udp_payload,
                prepared: Mutex::new(None),
                running: Mutex::new(HashMap::new()),
                certificate: Mutex::new(None),
                report: Arc::default(),
                http: Arc::new(ArcSwap::from_pointee(http)),
                runtime_dir,
                runtime,
                stopped,
            }),
            stopping,
        )
    }

    /// Bind whatever this snapshot asks for and is not already served, and build the TLS
    /// configuration of `certificate` where its files changed.
    ///
    /// This is the preflight. It runs on the thread that submits the command,
    /// with the configuration lock held and no async runtime, which is why the
    /// binds are synchronous.
    ///
    /// `certificate` is what the caller loaded from the files the snapshot names, and `None`
    /// where it names none. The caller loads it because the judgement of a file belongs to the
    /// binary, and this set only serves what passed.
    ///
    /// An address that is already served is not rebound. `SO_REUSEPORT` would
    /// allow it, and binding a second set of sockets for an address that is
    /// already answering would spread that address's traffic across sockets
    /// nobody is going to serve.
    pub fn bind_for(
        &self,
        snapshot: &Snapshot,
        certificate: Option<certificates::Loaded>,
    ) -> Result<(), String> {
        // Whatever a previous preflight left belonged to a command that was
        // refused, and its sockets are still bound. They go **before** anything
        // is bound here, or this bind fails against our own leftovers when the
        // new generation asks for the same address. Found by review.
        self.forget_prepared();

        let certificate = self.certificate_for(certificate)?;

        let served: Vec<(Kind, SocketAddr)> = match self.running.lock() {
            Ok(running) => running.keys().copied().collect(),
            Err(poisoned) => poisoned.into_inner().keys().copied().collect(),
        };

        // From the snapshot being bound for, which is what makes `udp_workers`
        // a setting rather than a guess. An address that is already served keeps
        // the sockets it has, so changing the count for one of those is a
        // restart, and the feature file says so.
        let workers = snapshot.node.udp_workers().count();

        let mut prepared = Vec::new();
        for address in snapshot.node.listen() {
            if served.contains(&(Kind::Plain, *address)) {
                continue;
            }
            let udp = server::udp::bind_all(*address, workers)
                .map_err(|error| format!("cannot listen on {address} over UDP: {error}"))?;
            let tcp = server::tcp::bind(*address)
                .map_err(|error| format!("cannot listen on {address} over TCP: {error}"))?;
            prepared.push(Prepared {
                address: *address,
                sockets: Sockets::Plain { udp, tcp },
            });
        }
        // An address that moves between the two lists in one revision is still held by its old
        // listener here, because the commit stops the old one after it starts the new one. That
        // bind fails and names the address, and the move takes two revisions.
        for address in snapshot.node.tls_listen() {
            if served.contains(&(Kind::Tls, *address)) {
                continue;
            }
            let tcp = server::tls::bind(*address)
                .map_err(|error| format!("cannot listen on {address} over TLS: {error}"))?;
            prepared.push(Prepared {
                address: *address,
                sockets: Sockets::Tls(tcp),
            });
        }
        for address in snapshot.node.https_listen() {
            if served.contains(&(Kind::Https, *address)) {
                continue;
            }
            let tcp = server::https::bind(*address)
                .map_err(|error| format!("cannot listen on {address} over HTTPS: {error}"))?;
            prepared.push(Prepared {
                address: *address,
                sockets: Sockets::Https(tcp),
            });
        }
        for address in snapshot.node.http_listen() {
            if served.contains(&(Kind::Http, *address)) {
                continue;
            }
            let tcp = server::https::bind(*address)
                .map_err(|error| format!("cannot listen on {address} over HTTP: {error}"))?;
            prepared.push(Prepared {
                address: *address,
                sockets: Sockets::Http(tcp),
            });
        }
        // UDP, so an address and port here can also be in a TCP list. The configuration refuses one
        // that `listen` holds, because `listen` binds UDP as well.
        for (kind, list, name) in [
            (Kind::Quic, snapshot.node.quic_listen(), "QUIC"),
            (Kind::Http3, snapshot.node.http3_listen(), "HTTP/3"),
        ] {
            for address in list {
                if served.contains(&(kind, *address)) {
                    continue;
                }
                let udp = server::quic::bind(*address)
                    .map_err(|error| format!("cannot listen on {address} over {name}: {error}"))?;
                prepared.push(Prepared {
                    address: *address,
                    sockets: match kind {
                        Kind::Quic => Sockets::Quic(udp),
                        _ => Sockets::Http3(udp),
                    },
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
            });
        }

        let candidate = Candidate {
            revision: snapshot.revision,
            sockets: prepared,
            certificate,
        };
        match self.prepared.lock() {
            Ok(mut waiting) => *waiting = Some(candidate),
            Err(poisoned) => *poisoned.into_inner() = Some(candidate),
        }
        Ok(())
    }

    /// What the commit does to the certificate, with the configuration built where it changed.
    fn certificate_for(&self, loaded: Option<certificates::Loaded>) -> Result<Certificate, String> {
        let Some(loaded) = loaded else {
            return Ok(Certificate::Unnamed);
        };
        let same = match self.certificate.lock() {
            Ok(served) => served.as_ref().map(|served| served.content),
            Err(poisoned) => poisoned.into_inner().as_ref().map(|served| served.content),
        } == Some(loaded.content);
        if same {
            return Ok(Certificate::Same);
        }
        Ok(Certificate::New {
            content: loaded.content,
            expires: loaded.expires,
            configurations: Configurations::of(loaded.key)?,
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
    /// bound, and stopping is aborting a task.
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
        let file = snapshot
            .node
            .tls_files()
            .map(|files| files.certificate().to_path_buf());
        let lives = self.publish(certificate, file);
        // The settings of the HTTP listeners, before any of them starts. The configuration checked
        // the header name, so a failure keeps the settings that run and says so.
        match server::https::Http::new(
            snapshot.node.http_path().to_owned(),
            snapshot.node.http_client_header(),
            snapshot.node.http_trust().to_vec(),
        ) {
            Ok(http) => self.http.store(Arc::new(
                http.with_http3(snapshot.node.http3_listen().to_vec()),
            )),
            Err(error) => {
                tracing::error!(%error, "the HTTP settings of this revision did not apply")
            }
        }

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

        for prepared in mine {
            let address = prepared.address;
            let kind = prepared.kind();
            let tasks = match prepared.sockets {
                Sockets::Plain { udp, tcp } => {
                    tracing::info!(%address, transport = "UDP", "listening");
                    tracing::info!(%address, transport = "TCP", "listening");
                    vec![
                        self.spawn_udp(address, udp, service.clone()),
                        self.spawn_tcp(address, tcp, service.clone()),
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
                    vec![self.spawn_tls(address, tcp, lives.dot, service.clone())]
                }
                Sockets::Https(tcp) => {
                    // The same reason as TLS: `https_listen` needs both files.
                    let Some(lives) = lives.clone() else {
                        tracing::error!(%address, "no certificate for an HTTPS listener");
                        continue;
                    };
                    tracing::info!(%address, transport = "HTTPS", "listening");
                    vec![self.spawn_https(address, tcp, lives.doh, service.clone())]
                }
                Sockets::Http(tcp) => {
                    tracing::info!(%address, transport = "HTTP", "listening");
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
                    let Some((task, endpoint)) =
                        self.spawn_quic(address, udp, protocol, tuning, service.clone())
                    else {
                        continue;
                    };
                    running.insert(
                        (kind, address),
                        Running {
                            tasks: vec![task],
                            quic: Some((endpoint, protocol)),
                        },
                    );
                    continue;
                }
            };
            running.insert((kind, address), Running { tasks, quic: None });
        }

        // What the new snapshot does not ask for. Aborted after the new
        // listeners are serving, so an address that stays in the list is never
        // unserved for a moment.
        let node = &snapshot.node;
        let gone: Vec<(Kind, SocketAddr)> = running
            .keys()
            .copied()
            .filter(|(kind, address)| match kind {
                Kind::Plain => !node.listen().contains(address),
                Kind::Tls => !node.tls_listen().contains(address),
                Kind::Https => !node.https_listen().contains(address),
                Kind::Http => !node.http_listen().contains(address),
                Kind::Socket => !node.http_socket(),
                Kind::Quic => !node.quic_listen().contains(address),
                Kind::Http3 => !node.http3_listen().contains(address),
            })
            .collect();
        for key in gone {
            if let Some(Running { tasks, quic }) = running.remove(&key) {
                if let Some((endpoint, protocol)) = quic {
                    self.forget_endpoint(&endpoint);
                    endpoint.close(protocol.no_error(), b"");
                }
                for task in tasks {
                    task.abort();
                }
                let (kind, address) = key;
                tracing::info!(%address, ?kind, "stopped listening");
            }
        }
    }

    /// Put `tuning` on every QUIC endpoint that runs on another. The three numbers apply to every
    /// QUIC listener, so a revision that changes them changes the endpoints that stay as well.
    fn retune(&self, tuning: server::quic::Tuning) {
        let mut served = match self.certificate.lock() {
            Ok(served) => served,
            Err(poisoned) => poisoned.into_inner(),
        };
        let Some(served) = served.as_mut() else {
            return;
        };
        let quic = served.quic.clone();
        for endpoint in served
            .endpoints
            .iter_mut()
            .filter(|endpoint| endpoint.tuning() != tuning)
        {
            endpoint.retune(tuning, quic.of(endpoint.protocol()));
        }
    }

    /// Stop installing certificates on `endpoint`, which is about to close.
    fn forget_endpoint(&self, endpoint: &quinn::Endpoint) {
        let mut served = match self.certificate.lock() {
            Ok(served) => served,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(served) = served.as_mut() {
            let address = endpoint.local_addr().ok();
            served
                .endpoints
                .retain(|live| live.endpoint().local_addr().ok() != address);
        }
    }

    /// Put the certificate of a revision in force, and return the pointers the encrypted listeners
    /// read.
    ///
    /// `file` is the certificate file the revision names. The preflight read it, so a problem
    /// that an hourly read left behind is over.
    fn publish(&self, certificate: Certificate, file: Option<std::path::PathBuf>) -> Option<Lives> {
        let mut served = match self.certificate.lock() {
            Ok(served) => served,
            Err(poisoned) => poisoned.into_inner(),
        };
        match (certificate, file) {
            // No TLS listener runs after this revision, so nothing reads the pointer.
            (Certificate::Unnamed, _) | (_, None) => *served = None,
            (Certificate::Unread, Some(_)) => {}
            (Certificate::Same, Some(file)) => {
                if let Some(current) = served.as_mut() {
                    current.file = file;
                    current.problem = None;
                }
            }
            (
                Certificate::New {
                    content,
                    expires,
                    configurations,
                },
                Some(file),
            ) => match served.as_mut() {
                // A store rather than a new pointer, so the listeners that run keep reading
                // it and the next handshake meets the new certificate.
                Some(current) => {
                    current.store(configurations);
                    current.content = content;
                    current.file = file;
                    current.expires = expires;
                    current.problem = None;
                }
                None => {
                    *served = Some(Served {
                        content,
                        file,
                        expires,
                        problem: None,
                        lives: Lives {
                            dot: Arc::new(ArcSwap::new(configurations.dot)),
                            doh: Arc::new(ArcSwap::new(configurations.doh)),
                        },
                        quic: configurations.quic,
                        endpoints: Vec::new(),
                    });
                }
            },
        }
        self.report_on(served.as_ref());
        served.as_ref().map(|served| served.lives.clone())
    }

    /// Write what the health report and the expiry gauge read, from what is served now.
    ///
    /// The gauge keeps its last value after the files leave the configuration, because the
    /// exporter has no way to drop one series. The health report is what says no certificate
    /// serves.
    fn report_on(&self, served: Option<&Served>) {
        let report = served.map(|served| ariadne_core::CertificateReport {
            file: served.file.clone(),
            expires: served.expires,
            problem: served.problem.clone(),
        });
        if let Some(report) = &report {
            let seconds = report
                .expires
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs());
            #[allow(clippy::cast_precision_loss)]
            metrics::gauge!(pipeline::telemetry::TLS_CERTIFICATE_EXPIRY).set(seconds as f64);
        }
        self.report.store(Arc::new(report.into_iter().collect()));
    }

    /// What the health report reads about the certificate, which this set keeps current.
    pub fn certificate_report(&self) -> Arc<ArcSwap<Vec<ariadne_core::CertificateReport>>> {
        Arc::clone(&self.report)
    }

    /// Read the certificate files of the running revision again, and serve them where their
    /// content changed. Returns whether the certificate changed.
    ///
    /// certbot renews a certificate without telling anybody, so a task calls this every hour
    /// (`08-encrypted-transports/01-dot.md`). The files are read outside the publishing lock,
    /// because the lock is for a pointer swap rather than for a disk. The store happens inside
    /// it, and only if the revision the paths came from is still the running one. A revision
    /// that landed in between read its own files at its preflight, and a store from the old
    /// paths would undo it.
    ///
    /// A file that fails the checks returns the refusal and stores nothing, so the old
    /// certificate keeps serving. The same content builds nothing, so the hourly read costs no
    /// client a full handshake.
    ///
    /// One race is left. A revision whose preflight read the files a moment before this read
    /// them stores what it read at its commit, after this store. If certbot wrote between the
    /// two reads, the older content serves until the next hour.
    pub fn reload_certificate(&self, live: &config::Live) -> Result<bool, String> {
        match read_certificate(live) {
            Some((revision, read)) => self.store_certificate(live, revision, read),
            None => Ok(false),
        }
    }

    /// The second half of [`Listeners::reload_certificate`]: store what the files of `revision`
    /// hold, if that revision still runs and the content changed. A read that failed is stored
    /// as the problem of the certificate that keeps serving.
    fn store_certificate(
        &self,
        live: &config::Live,
        revision: u64,
        read: Result<certificates::Loaded, String>,
    ) -> Result<bool, String> {
        live.while_current(|current| {
            if current.revision != revision {
                return Ok(false);
            }
            let mut served = match self.certificate.lock() {
                Ok(served) => served,
                Err(poisoned) => poisoned.into_inner(),
            };
            // No certificate is served before the first commit, and that commit reads the files
            // itself.
            let Some(current) = served.as_mut() else {
                return Ok(false);
            };
            let outcome = match read {
                Err(problem) => Err(problem),
                Ok(loaded) if loaded.content == current.content => Ok(false),
                Ok(loaded) => Configurations::of(loaded.key).map(|configurations| {
                    current.store(configurations);
                    current.content = loaded.content;
                    current.expires = loaded.expires;
                    true
                }),
            };
            current.problem = outcome.as_ref().err().cloned();
            self.report_on(Some(current));
            outcome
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

    /// The TLS configuration served now, for a test that checks whether a revision replaced it.
    #[cfg(test)]
    fn served_configuration(&self) -> Option<Arc<rustls::ServerConfig>> {
        match self.certificate.lock() {
            Ok(served) => served.as_ref().map(|served| served.lives.dot.load_full()),
            Err(poisoned) => poisoned
                .into_inner()
                .as_ref()
                .map(|served| served.lives.dot.load_full()),
        }
    }

    fn spawn_udp(
        &self,
        address: SocketAddr,
        bound: server::udp::Bound,
        service: DnsService,
    ) -> JoinHandle<()> {
        let stopped = self.stopped.clone();
        let max_udp_payload = self.max_udp_payload;
        self.runtime.spawn(async move {
            let outcome = server::udp::serve_bound(bound, service, max_udp_payload).await;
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
    ) -> JoinHandle<()> {
        let stopped = self.stopped.clone();
        let max_udp_payload = self.max_udp_payload;
        self.runtime.spawn(async move {
            let outcome = server::tcp::serve_bound(bound, service, max_udp_payload).await;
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
    ) -> JoinHandle<()> {
        let stopped = self.stopped.clone();
        let max_udp_payload = self.max_udp_payload;
        let http = Arc::clone(&self.http);
        self.runtime.spawn(async move {
            let outcome =
                server::https::serve_bound(bound, certificate, http, service, max_udp_payload)
                    .await;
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
                server::https::serve_plain_bound(bound, http, service, max_udp_payload).await;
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

    /// Start a QUIC endpoint on `bound` and serve it, on the certificate served now. The endpoint
    /// joins the ones a change of certificate installs on. `None` where no certificate serves,
    /// which the configuration rules out, because both QUIC lists need the files.
    fn spawn_quic(
        &self,
        address: SocketAddr,
        bound: server::quic::Bound,
        protocol: server::quic::Protocol,
        tuning: server::quic::Tuning,
        service: DnsService,
    ) -> Option<(JoinHandle<()>, quinn::Endpoint)> {
        let mut served = match self.certificate.lock() {
            Ok(served) => served,
            Err(poisoned) => poisoned.into_inner(),
        };
        let Some(served) = served.as_mut() else {
            tracing::error!(%address, "no certificate for a QUIC listener");
            return None;
        };
        // quinn starts the task that drives the socket, so this runs inside the runtime.
        let entered = self.runtime.enter();
        let live =
            match server::quic::Live::start(bound, protocol, tuning, served.quic.of(protocol)) {
                Ok(live) => live,
                Err(error) => {
                    tracing::error!(%address, %error, "a QUIC listener did not start");
                    return None;
                }
            };
        drop(entered);
        let endpoint = live.endpoint().clone();
        served.endpoints.push(live);
        tracing::info!(%address, transport = protocol.label(), "listening");

        let stopped = self.stopped.clone();
        let max_udp_payload = self.max_udp_payload;
        let http = Arc::clone(&self.http);
        let serving = service.clone();
        let accepting = endpoint.clone();
        let task = self.runtime.spawn(async move {
            match protocol {
                server::quic::Protocol::Doq => {
                    server::quic::accept(
                        accepting,
                        protocol,
                        service,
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
                        move |connection, admission| {
                            server::http3::serve(
                                connection,
                                admission,
                                address,
                                serving.clone(),
                                Arc::clone(&http),
                                max_udp_payload,
                            )
                        },
                    )
                    .await;
                }
            }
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
    ) -> JoinHandle<()> {
        let stopped = self.stopped.clone();
        let max_udp_payload = self.max_udp_payload;
        self.runtime.spawn(async move {
            let outcome =
                server::tls::serve_bound(bound, certificate, service, max_udp_payload).await;
            let _ = stopped.send(match outcome {
                Ok(()) => format!("the TLS listener on {address} stopped"),
                Err(error) => format!("the TLS listener on {address} failed: {error}"),
            });
        })
    }
}

/// The first half of [`Listeners::reload_certificate`]: the files the running revision names,
/// loaded and judged, with that revision. `None` where it names no files.
fn read_certificate(live: &config::Live) -> Option<(u64, Result<certificates::Loaded, String>)> {
    let snapshot = live.snapshot();
    let files = snapshot.node.tls_files()?;
    let read = certificates::load(files).map_err(|refused| refused.to_string());
    Some((snapshot.revision, read))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use config::{Node, Server, Snapshot};

    /// A snapshot that listens on these addresses and nothing else.
    ///
    /// Built through the validating path, so the addresses go through the same
    /// checks a file's would.
    fn listening_on(revision: u64, addresses: &[SocketAddr]) -> Snapshot {
        let listen = addresses
            .iter()
            .map(|address| format!("\"{address}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let raw: config::raw::Node = toml::from_str(&format!(
            "listen = [{listen}]\nudp_workers = 1\nmetrics_listen = \"\"\n"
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

    /// An address the operating system just gave us, and gave back.
    ///
    /// Bound and dropped, so the port is free and almost certainly still free a
    /// moment later. Asking for a fixed port would collide with whatever else
    /// runs on the machine.
    fn free_address() -> SocketAddr {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap()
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

    /// A port something else holds is refused by the preflight, and nothing is
    /// served because of it.
    #[tokio::test]
    async fn a_port_that_is_held_is_refused_by_the_preflight() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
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
    fn serving_tls(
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
    struct Made {
        chain: String,
        key: String,
        leaf: rustls::pki_types::CertificateDer<'static>,
    }

    /// Two certificates, so a test can swap one for the other.
    ///
    /// rcgen rather than the `make.sh` of `certificates.rs`. A process that a test spawns keeps a
    /// copy of a socket that a parallel test binds at that moment. The other test then finds
    /// the port it gave back still held until the process ends. Found by the tests of this
    /// file, which failed nearly every run beside a test that ran `make.sh`.
    fn made(which: usize) -> &'static Made {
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

    /// Place certificate `which` and its key at the modes certbot leaves.
    fn placed_pair(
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
    async fn leaf_over_tls(
        address: SocketAddr,
    ) -> Option<rustls::pki_types::CertificateDer<'static>> {
        let mut roots = rustls::RootCertStore::empty();
        for which in 0..2 {
            roots.add(made(which).leaf.clone()).unwrap();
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

    /// An address in `tls_listen` answers DNS over TLS after the commit, with the certificate
    /// the files name, and stops when a revision drops it. The plain address beside it keeps
    /// answering throughout.
    #[tokio::test]
    async fn an_address_in_tls_listen_answers_over_tls() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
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
    /// ticket keys, so no client pays a full handshake for it. A revision with other files
    /// replaces it, and the listener that runs serves the new one without a restart.
    #[tokio::test]
    async fn the_configuration_changes_only_with_the_files() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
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

    /// The hourly reload serves a changed file from the next handshake. A broken file is refused,
    /// and the certificate before it keeps serving.
    #[tokio::test]
    async fn a_reload_serves_changed_files_and_keeps_the_old_for_broken_ones() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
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
            listeners.reload_certificate(&live),
            Ok(false),
            "nothing changed"
        );

        place(made(1).chain.as_bytes(), made(1).key.as_bytes());
        assert_eq!(listeners.reload_certificate(&live), Ok(true));
        assert_eq!(
            leaf_over_tls(encrypted).await,
            Some(made(1).leaf.clone()),
            "the next handshake does not meet the renewed certificate"
        );

        place(b"not a certificate", made(1).key.as_bytes());
        let refusal = listeners
            .reload_certificate(&live)
            .expect_err("a broken file is refused");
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
        assert_eq!(listeners.reload_certificate(&live), Ok(false));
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
        let (revision, read) = read_certificate(&live).unwrap();
        live.publish(serving_tls(
            2,
            plain,
            &[encrypted],
            &first_chain,
            &first_key,
        ));

        assert_eq!(
            listeners.store_certificate(&live, revision, read),
            Ok(false)
        );
        assert!(
            Arc::ptr_eq(&before, &listeners.served_configuration().unwrap()),
            "a reload of a revision that left replaced the certificate"
        );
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
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let plain = free_address();
        let https = free_address();
        let http = free_address();
        let socket = runtime_dir.path().join(server::https::SOCKET);

        let first = serving_doh(1, plain, &[https], &[http], true, &chain, &key);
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
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (first_chain, first_key) = placed_pair(dir.path(), 0);
        let (second_chain, second_key) = placed_pair(dir.path(), 1);
        let plain = free_address();
        let https = free_address();

        let first = serving_doh(1, plain, &[https], &[], false, &first_chain, &first_key);
        listeners.bind_for(&first, loaded(&first)).unwrap();
        listeners.commit(&first, &service);
        let lives = match listeners.certificate.lock() {
            Ok(served) => served.as_ref().unwrap().lives.clone(),
            Err(poisoned) => poisoned.into_inner().as_ref().unwrap().lives.clone(),
        };
        assert!(
            !Arc::ptr_eq(&lives.dot.load_full(), &lives.doh.load_full()),
            "DoT and DoH share one configuration"
        );
        assert_eq!(
            lives.doh.load().alpn_protocols,
            [b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        let before = lives.doh.load_full();

        let other = serving_doh(2, plain, &[https], &[], false, &second_chain, &second_key);
        listeners.bind_for(&other, loaded(&other)).unwrap();
        listeners.commit(&other, &service);
        assert!(
            !Arc::ptr_eq(&before, &lives.doh.load_full()),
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
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (first_chain, first_key) = placed_pair(dir.path(), 0);
        let (second_chain, second_key) = placed_pair(dir.path(), 1);
        let plain = free_address();
        let https = free_address();

        let first = serving_doh(1, plain, &[https], &[], false, &first_chain, &first_key);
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
            let mut served = match listeners.certificate.lock() {
                Ok(served) => served,
                Err(poisoned) => poisoned.into_inner(),
            };
            let served = served.as_mut().unwrap();
            let config = server::quic::server_config(served.quic.of(protocol), tuning, protocol);
            let endpoint =
                quinn::Endpoint::server(config.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();
            served.endpoints.push(server::quic::Live::new(
                endpoint.clone(),
                protocol,
                tuning,
                config,
            ));
            endpoint
        };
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
        let address = endpoint.local_addr().unwrap();
        assert_eq!(leaf_over_quic(address).await, Some(made(0).leaf.clone()));

        let other = serving_doh(2, plain, &[https], &[], false, &second_chain, &second_key);
        listeners.bind_for(&other, loaded(&other)).unwrap();
        listeners.commit(&other, &service);
        assert_eq!(leaf_over_quic(address).await, Some(made(1).leaf.clone()));
        endpoint.close(quinn::VarInt::from_u32(0), b"");
    }

    /// The leaf a DoQ endpoint at this address presents, to a client that trusts both
    /// certificates of [`made`].
    async fn leaf_over_quic(
        address: SocketAddr,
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
        tls.alpn_protocols = vec![b"doq".to_vec()];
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

    /// Both QUIC lists are bound in the preflight and served after the commit: a DoQ query gets
    /// its answer. A revision that drops them closes each endpoint with the no-error code of its
    /// protocol, so an open connection learns of it at once rather than at its idle timeout.
    #[tokio::test]
    async fn the_quic_listeners_answer_and_close_with_the_revision() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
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
        // 10.2.3, so the test gives the client's last handshake packet a moment to arrive.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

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

    /// A revision that changes the tuning puts it on the QUIC endpoints that stay.
    #[tokio::test]
    async fn a_new_tuning_reaches_the_endpoints_that_stay() {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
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
        let tunings: Vec<u32> = match listeners.certificate.lock() {
            Ok(served) => served
                .as_ref()
                .unwrap()
                .endpoints
                .iter()
                .map(|live| live.tuning().max_streams)
                .collect(),
            Err(_) => unreachable!(),
        };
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
}
