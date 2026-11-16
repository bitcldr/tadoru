//! The QUIC endpoints of the upstream clients: one per address family, shared by every protocol
//! that runs over QUIC.
//!
//! The endpoints know no protocol. Each connection opens with the client config of its own
//! protocol: its ALPN token, its session cache and its transport. The socket of each family and its
//! place in the socket budget are shared (`11-console-parity/05-resolver-and-forwarders.md`, "The
//! endpoint and the connection").
//!
//! The pool of each protocol takes the outbound rules of a revision under the lock of the
//! endpoints. The choice of an endpoint and the publish of a new one read the rules under the same
//! lock. A new socket binds outside it, so the publish checks the socket again, and the pool checks
//! the local address of each new connection once more under its own lock
//! (`08-encrypted-transports/04-encrypted-forwarders.md`, the connect task and the DoQ endpoint).

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};

#[cfg(test)]
use std::sync::TryLockError;
use std::task::{Context, Poll};

use quinn::{
    AsyncUdpSocket, ClientConfig, Connection, ConnectionError, Endpoint, EndpointConfig, Runtime,
    TokioRuntime, UdpPoller, VarInt,
};
use rustls::pki_types::ServerName;

use crate::UpstreamError;
use crate::budget::{Permit, SocketBudget};
use crate::client::{bind_ephemeral, socket_error};
use crate::connections::{Outbound, Pool};

/// The TLS alerts that a refused certificate raises: bad, unsupported, revoked, expired or unknown
/// certificate, unknown CA, and a signature that does not check. quinn reports the alert, not the
/// error of rustls.
///
/// rustls sends 51 (`decrypt_error`) for a signature of the chain that does not check or whose
/// algorithm it does not take, such as a root with the name of the issuer that did not sign the
/// certificate, or a signature of the handshake that does not check or does not fit the key. A
/// signature of the handshake with a scheme that the client does not take sends 47, which stays a
/// failure of the handshake. It sends 51 too for a server Finished that does not check, which is no
/// refusal of the certificate but reads as one here, because the alert is all that quinn reports
/// (11.05 task 22).
const CERTIFICATE_ALERTS: [u8; 7] = [42, 43, 44, 45, 46, 48, 51];

/// The endpoint of each address family, made by the first connection of the family. A clone
/// shares the endpoints.
#[derive(Clone, Default)]
pub(crate) struct Endpoints {
    families: Arc<Mutex<Families>>,
    /// A step that [`Self::set_rules`] runs under its lock after the pools took the rules, so a
    /// test can look at the pools there.
    #[cfg(test)]
    after_pools: Arc<Mutex<Option<Step>>>,
}

/// A step that a test runs inside [`Endpoints::set_rules`].
#[cfg(test)]
type Step = Box<dyn FnOnce() + Send>;

/// The endpoint of each address family, where there is one.
#[derive(Default)]
struct Families {
    v4: Option<Endpoint>,
    v6: Option<Endpoint>,
}

impl Families {
    fn of(&mut self, target: SocketAddr) -> &mut Option<Endpoint> {
        match target {
            SocketAddr::V4(_) => &mut self.v4,
            SocketAddr::V6(_) => &mut self.v6,
        }
    }
}

/// The UDP socket of an endpoint, with the place in the socket budget that it holds.
///
/// quinn keeps the socket in the endpoint driver and in the state of each connection, so no step
/// of the `Endpoint` API proves that the socket closed. The permit rides on the socket instead:
/// it goes back when the last handle of this wrapper drops, whoever held it. Each poller that
/// quinn asks for holds a handle too. The socket is the first field, so it closes before the
/// permit goes back.
#[derive(Debug)]
pub(crate) struct BudgetSocket {
    socket: Arc<dyn AsyncUdpSocket>,
    _permit: Permit,
}

impl BudgetSocket {
    /// Wrap `socket`, which holds `permit`, for quinn on tokio.
    pub(crate) fn new(socket: std::net::UdpSocket, permit: Permit) -> std::io::Result<Self> {
        Ok(Self {
            socket: TokioRuntime.wrap_udp_socket(socket)?,
            _permit: permit,
        })
    }
}

impl AsyncUdpSocket for BudgetSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let inner = Arc::clone(&self.socket).create_io_poller();
        Box::pin(Polling {
            inner,
            _socket: self,
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> std::io::Result<()> {
        self.socket.try_send(transmit)
    }

    fn poll_recv(
        &self,
        context: &mut Context<'_>,
        buffers: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        self.socket.poll_recv(context, buffers, meta)
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.socket.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.socket.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }
}

/// A poller of the inner socket that keeps the [`BudgetSocket`] alive while it exists. The inner
/// poller is the first field, so its handle of the socket drops before the wrapper can return the
/// place.
#[derive(Debug)]
struct Polling {
    inner: Pin<Box<dyn UdpPoller>>,
    _socket: Arc<BudgetSocket>,
}

impl UdpPoller for Polling {
    fn poll_writable(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_writable(context)
    }
}

/// Whether the socket of `endpoint` fits `rules`.
fn fits(endpoint: &Endpoint, rules: &Outbound) -> bool {
    endpoint.local_addr().is_ok_and(|local| rules.allows(local))
}

/// Wait until every connection of `endpoint` ended, close it, and drop it. A connection ends once
/// the last query on it drops its handle, and then it drains for three probe timeouts (RFC 9000
/// section 10.2). The socket closes once the last handle of it drops, which can come later, and
/// its place in the budget comes back then.
fn retire(endpoint: Endpoint) {
    tokio::spawn(async move {
        endpoint.wait_idle().await;
        endpoint.close(VarInt::from_u32(0), b"");
    });
}

/// A new endpoint for the family of `target`, on a socket bound under `rules` that holds a place
/// of `budget`. The endpoint has no default client config, so each connect names its own.
async fn bind(
    target: SocketAddr,
    budget: &SocketBudget,
    rules: &Outbound,
) -> Result<Endpoint, UpstreamError> {
    // The socket of the endpoint holds this place in the budget.
    let permit = budget.acquire()?;
    let socket = bind_ephemeral(target, rules.local())
        .await?
        .into_std()
        .map_err(|error| socket_error(target, error))?;
    let socket = BudgetSocket::new(socket, permit).map_err(|error| socket_error(target, error))?;
    Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        None,
        Arc::new(socket),
        Arc::new(TokioRuntime),
    )
    .map_err(|error| socket_error(target, error))
}

impl Endpoints {
    /// Connect to `target` for `name` with `client`, the config of one protocol, from the
    /// endpoint of the family of `target`. The rules come from `pool`, the pool of that protocol,
    /// which checks the local address again once this ends. Answers the connection and its local
    /// address.
    pub(crate) async fn connect<C: Clone + Send + Sync + 'static>(
        &self,
        client: &ClientConfig,
        target: SocketAddr,
        name: &ServerName<'static>,
        budget: &SocketBudget,
        pool: &Pool<C>,
    ) -> Result<(Connection, SocketAddr), UpstreamError> {
        let endpoint = self.endpoint(target, budget, pool).await?;
        let local = endpoint
            .local_addr()
            .map_err(|error| socket_error(target, error))?;
        let connecting = endpoint
            .connect_with(client.clone(), target, &name.to_str())
            .map_err(|error| {
                UpstreamError::handshake(
                    tadoru_core::Destination::Address(target),
                    std::io::Error::other(error),
                )
            })?;
        let connection = connecting
            .await
            .map_err(|error| connect_error(target, error))?;
        Ok((connection, local))
    }

    /// Put the outbound rules of a revision in force. `pools` gives `rules` to the pool of each
    /// protocol. Every pool that shares these endpoints takes the same rules here.
    ///
    /// `pools` runs under the lock of the endpoints, which the choice and the publish of an
    /// endpoint take too. So neither sees the endpoints of one revision with a pool of another. A
    /// socket that bound outside the lock under the old rules is checked again when it publishes.
    ///
    /// An endpoint that breaks the rules retires: it keeps its connections until they end, and
    /// the next connect of its family binds a new one.
    pub(crate) fn set_rules(&self, rules: &Outbound, pools: impl FnOnce(&Outbound)) {
        // The endpoints first, then the pools, the order of `select` and `publish`.
        let mut guard = self.lock();
        pools(rules);
        #[cfg(test)]
        if let Some(step) = self
            .after_pools
            .lock()
            .ok()
            .and_then(|mut step| step.take())
        {
            step();
        }
        let families = &mut *guard;
        for slot in [&mut families.v4, &mut families.v6] {
            if slot.as_ref().is_some_and(|endpoint| !fits(endpoint, rules))
                && let Some(old) = slot.take()
            {
                retire(old);
            }
        }
    }

    /// The endpoint of the family of `target`, bound now where there is none yet, or where the
    /// one there no longer fits the outbound rules of `pool`. The connections of a replaced
    /// endpoint keep it until they close. The drain of that endpoint is the task of a revision.
    ///
    /// `select` and `publish` take the lock of the endpoints before the lock of the pool, as
    /// [`Self::set_rules`] does, so the rules they read are the rules in force. The bind between
    /// them reads the rules without the lock, and the publish checks its socket again.
    pub(crate) async fn endpoint<C: Clone + Send + Sync + 'static>(
        &self,
        target: SocketAddr,
        budget: &SocketBudget,
        pool: &Pool<C>,
    ) -> Result<Endpoint, UpstreamError> {
        if let Some(endpoint) = self.select(target, pool) {
            return Ok(endpoint);
        }
        let made = bind(target, budget, &pool.rules()).await?;
        self.publish(made, target, pool)
    }

    /// The endpoint of the family of `target` where it fits the rules of `pool`. One that no
    /// longer fits retires now, so its place in the budget comes back once its socket closed, and
    /// a new one can take it.
    fn select<C: Clone + Send + Sync + 'static>(
        &self,
        target: SocketAddr,
        pool: &Pool<C>,
    ) -> Option<Endpoint> {
        let mut families = self.lock();
        let rules = pool.rules();
        let slot = families.of(target);
        if let Some(endpoint) = slot.as_ref().filter(|endpoint| fits(endpoint, &rules)) {
            return Some(endpoint.clone());
        }
        if let Some(old) = slot.take() {
            retire(old);
        }
        None
    }

    /// Keep `made`, just bound for the family of `target`, where no endpoint that fits the rules of
    /// `pool` got there first.
    fn publish<C: Clone + Send + Sync + 'static>(
        &self,
        made: Endpoint,
        target: SocketAddr,
        pool: &Pool<C>,
    ) -> Result<Endpoint, UpstreamError> {
        let mut families = self.lock();
        // The rules now. A revision can have changed them while this socket was bound, and then
        // the new endpoint is refused rather than kept.
        let rules = pool.rules();
        let slot = families.of(target);
        // Two connects of one family can bind at once. The first to get here keeps its endpoint,
        // and the other one closes with its socket.
        if let Some(endpoint) = slot.as_ref().filter(|endpoint| fits(endpoint, &rules)) {
            return Ok(endpoint.clone());
        }
        if !fits(&made, &rules) {
            return Err(UpstreamError::ConnectionLost {
                address: tadoru_core::Destination::Address(target),
            });
        }
        if let Some(old) = slot.take() {
            retire(old);
        }
        Ok(slot.insert(made).clone())
    }

    fn lock(&self) -> MutexGuard<'_, Families> {
        match self.families.lock() {
            Ok(families) => families,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Run `step` in the next [`Self::set_rules`], under its lock, after the pools took the rules.
    #[cfg(test)]
    pub(crate) fn after_pools(&self, step: impl FnOnce() + Send + 'static) {
        if let Ok(mut slot) = self.after_pools.lock() {
            *slot = Some(Box::new(step));
        }
    }

    /// Whether the lock of the endpoints is held now, by this thread or by another one.
    #[cfg(test)]
    pub(crate) fn is_locked(&self) -> bool {
        matches!(self.families.try_lock(), Err(TryLockError::WouldBlock))
    }

    /// The local address of the endpoint of the IPv4 family, where there is one.
    #[cfg(test)]
    pub(crate) fn v4(&self) -> Option<SocketAddr> {
        self.lock()
            .v4
            .as_ref()
            .and_then(|endpoint| endpoint.local_addr().ok())
    }
}

/// The error of a failed QUIC handshake: `Certificate` where the TLS alert says this client
/// refused the certificate, and `Handshake` for the rest.
fn connect_error(address: SocketAddr, error: ConnectionError) -> UpstreamError {
    if let ConnectionError::TransportError(transport) = &error {
        let code = u64::from(transport.code);
        let refused = code & !0xff == 0x100
            && u8::try_from(code & 0xff).is_ok_and(|alert| CERTIFICATE_ALERTS.contains(&alert));
        if refused {
            let reason = rustls::OtherError(Arc::new(error.clone()));
            return UpstreamError::certificate_alert(
                tadoru_core::Destination::Address(address),
                u8::try_from(code & 0xff).unwrap_or_default(),
                rustls::Error::InvalidCertificate(rustls::CertificateError::Other(reason)),
            );
        }
    }
    if matches!(error, ConnectionError::TimedOut) {
        return UpstreamError::TimedOut {
            address: tadoru_core::Destination::Address(address),
        };
    }
    UpstreamError::handshake(
        tadoru_core::Destination::Address(address),
        std::io::Error::other(error),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// The longest that a test here waits for a step that must come.
    const LIMIT: Duration = Duration::from_secs(10);

    /// A server of QUIC on loopback that offers `doq` with `chain` and `key`, and does nothing
    /// past the handshake. It takes no connection once the handle is aborted.
    fn quic_server(
        chain: Vec<rustls::pki_types::CertificateDer<'static>>,
        key: &rcgen::KeyPair,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let mut tls = rustls::ServerConfig::builder_with_provider(crate::crypto::tls_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                chain,
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
        tls.alpn_protocols = vec![b"doq".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap();
        let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let server = Endpoint::server(config, SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let socket = server.local_addr().unwrap();
        let accepting = tokio::spawn(async move {
            while let Some(incoming) = server.accept().await {
                let _ = incoming.await;
            }
        });
        (socket, accepting)
    }

    /// A root that has the name of the issuer of the server's certificate, and another key, so it
    /// did not sign that certificate. rustls refuses it with `BadSignature` and alert 51, and the
    /// connect fails as a certificate, not as a handshake (11.05 task 22). Control: the root that
    /// did sign it connects, so the chain of the test is sound. Break: leave 51 out of
    /// `CERTIFICATE_ALERTS`, and the refusal reads `handshake`.
    #[tokio::test]
    async fn a_root_with_the_name_of_the_issuer_that_did_not_sign_is_a_certificate_failure() {
        const NAME: &str = "doq.example.test";
        let authority = || {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "Test Issuer");
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params
        };
        let signing = rcgen::KeyPair::generate().unwrap();
        let issuer = rcgen::CertifiedIssuer::self_signed(authority(), signing).unwrap();
        let impostor = authority()
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec![NAME.to_owned()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        let (socket, accepting) = quic_server(vec![certificate.der().clone()], &key);
        let name = ServerName::try_from(NAME).unwrap();
        for (root, refused) in [(impostor.der(), true), (issuer.der(), false)] {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(root.clone()).unwrap();
            let crypto = Arc::clone(crate::TlsClients::new(roots).unwrap().quic());
            let client = ClientConfig::new(crypto);
            let (endpoints, pool, budget) = (
                Endpoints::default(),
                Pool::<()>::default(),
                SocketBudget::default(),
            );
            let connected = tokio::time::timeout(
                LIMIT,
                endpoints.connect(&client, socket, &name, &budget, &pool),
            )
            .await
            .expect("the connect ends within its limit");
            match (connected, refused) {
                (Err(error), true) => {
                    assert_eq!(error.label(), "certificate", "{error}");
                    assert!(
                        matches!(
                            error,
                            UpstreamError::Certificate {
                                category: "another certificate failure",
                                ..
                            }
                        ),
                        "{error:?}"
                    );
                }
                (Ok((connection, _)), false) => connection.close(VarInt::from_u32(0), b""),
                (connected, _) => panic!("refused {refused}: {:?}", connected.map(|_| ())),
            }
        }
        accepting.abort();
    }

    /// An address of the IPv4 family. No test here sends to it.
    fn target() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 853))
    }

    /// Rules that leave out `port`.
    fn without_port(port: u16) -> Outbound {
        Outbound {
            ports: crate::ports::PortSet::excluding(std::slice::from_ref(&(port..=port)))
                .map(Arc::new),
            sources: Vec::new(),
        }
    }

    fn port_of(endpoint: &Endpoint) -> u16 {
        endpoint.local_addr().unwrap().port()
    }

    /// An endpoint bound before a revision whose rules refuse it is not kept: the connect fails,
    /// and the family has no endpoint.
    #[tokio::test]
    async fn a_bind_that_the_new_rules_refuse_is_not_published() {
        let (endpoints, pool, budget) = (
            Endpoints::default(),
            Pool::<()>::default(),
            SocketBudget::default(),
        );
        let made = bind(target(), &budget, &pool.rules()).await.unwrap();
        drop(pool.set_rules(without_port(port_of(&made))));
        let refused = endpoints.publish(made, target(), &pool).unwrap_err();
        assert_eq!(refused.label(), "connection_lost", "{refused}");
        assert!(endpoints.v4().is_none());
    }

    /// Of two binds at once, the first to publish keeps its endpoint. The second gets that one
    /// while it fits the rules, before its own is checked, so new rules that refuse only the
    /// second leave the first in place.
    #[tokio::test]
    async fn a_published_endpoint_that_fits_wins_over_a_later_bind() {
        let (endpoints, pool, budget) = (
            Endpoints::default(),
            Pool::<()>::default(),
            SocketBudget::default(),
        );
        let first = bind(target(), &budget, &pool.rules()).await.unwrap();
        let second = bind(target(), &budget, &pool.rules()).await.unwrap();
        let kept = first.local_addr().unwrap();
        assert_eq!(
            endpoints
                .publish(first, target(), &pool)
                .unwrap()
                .local_addr()
                .unwrap(),
            kept
        );
        drop(pool.set_rules(without_port(port_of(&second))));
        let got = endpoints.publish(second, target(), &pool).unwrap();
        assert_eq!(got.local_addr().unwrap(), kept);
        assert_eq!(endpoints.v4(), Some(kept));
    }

    /// Where the published endpoint no longer fits, a later bind that fits takes its slot.
    #[tokio::test]
    async fn a_later_bind_that_fits_replaces_an_endpoint_that_does_not() {
        let (endpoints, pool, budget) = (
            Endpoints::default(),
            Pool::<()>::default(),
            SocketBudget::default(),
        );
        let first = bind(target(), &budget, &pool.rules()).await.unwrap();
        let second = bind(target(), &budget, &pool.rules()).await.unwrap();
        let (old, new) = (port_of(&first), second.local_addr().unwrap());
        endpoints.publish(first, target(), &pool).unwrap();
        drop(pool.set_rules(without_port(old)));
        let got = endpoints.publish(second, target(), &pool).unwrap();
        assert_eq!(got.local_addr().unwrap(), new);
        assert_eq!(endpoints.v4(), Some(new));
    }

    /// While the pools take new rules, under the lock of `Endpoints::set_rules`, no connect
    /// picks an endpoint. Once they hold the rules, the connect gets an endpoint that fits them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_connect_waits_while_the_pools_take_new_rules() {
        let (endpoints, pool, budget) = (
            Endpoints::default(),
            Pool::<()>::default(),
            SocketBudget::default(),
        );
        let old = endpoints.endpoint(target(), &budget, &pool).await.unwrap();
        let rules = without_port(port_of(&old));
        drop(old);
        let (entered, inside) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let (ended, end) = tokio::sync::oneshot::channel();
        let updating = std::thread::spawn({
            let (endpoints, pool, rules) = (endpoints.clone(), pool.clone(), rules.clone());
            // The retire of the old endpoint starts a task.
            let runtime = tokio::runtime::Handle::current();
            move || {
                let _runtime = runtime.enter();
                let locked = endpoints.clone();
                endpoints.set_rules(&rules, |rules| {
                    // The callback runs with the lock of the endpoints held.
                    entered.send(locked.is_locked()).unwrap();
                    held.recv_timeout(LIMIT).expect("no release came");
                    drop(pool.set_rules(rules.clone()));
                });
                ended.send(()).unwrap();
            }
        });
        let locked = tokio::time::timeout(LIMIT, inside)
            .await
            .expect("the callback did not run")
            .unwrap();
        assert!(locked, "the callback ran without the lock of the endpoints");
        let mut picking = tokio::spawn({
            let (endpoints, pool, budget) = (endpoints.clone(), pool.clone(), budget.clone());
            async move {
                let endpoint = endpoints.endpoint(target(), &budget, &pool).await.unwrap();
                endpoint.local_addr().unwrap()
            }
        });
        let early = tokio::time::timeout(Duration::from_millis(300), &mut picking).await;
        assert!(
            early.is_err(),
            "a connect picked an endpoint during the change: {early:?}"
        );
        release.send(()).unwrap();
        tokio::time::timeout(LIMIT, end)
            .await
            .expect("the update of the rules did not end")
            .unwrap();
        updating.join().unwrap();
        let picked = tokio::time::timeout(LIMIT, picking).await.unwrap().unwrap();
        assert!(rules.allows(picked), "{picked} breaks the new rules");
    }
}
