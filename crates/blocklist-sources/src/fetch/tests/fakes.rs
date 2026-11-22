//! The fakes of the tests of a fetch through a proxy: a lookup fixture that counts each lookup and
//! each socket, a SOCKS5 proxy and an HTTP proxy on loopback, and an origin whose body stalls.
//!
//! Each proxy maps a name under `.invalid` to an origin on loopback, so a lookup of the name on this
//! machine would fail: the name reaches the proxy as bytes alone. Each wait of a fake is bounded
//! by [`BOUND`], so a broken fetch fails a test and does not hang it.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use crate::fetch::Net;

/// The longest wait of a fake or of a test for a fake.
pub(crate) const BOUND: Duration = Duration::from_secs(10);

/// The lookups and the sockets of a fetch, from a table of the test, each one recorded.
pub(crate) struct Lookups {
    table: HashMap<String, Vec<IpAddr>>,
    asked: Mutex<Vec<String>>,
    /// Each socket that was asked for, with the time of the clock of tokio when it was.
    opened: Mutex<Vec<(SocketAddr, tokio::time::Instant)>>,
    /// The count of `opened`, for a test that waits for a socket.
    count: tokio::sync::watch::Sender<usize>,
    /// The addresses whose socket is refused at once, with no IO, as by a host that is down.
    refused: Mutex<Vec<SocketAddr>>,
    /// Answers of a host that come before its answer of `table`, one per lookup, so a name can
    /// answer one address and then another (rebinding over time).
    queued: Mutex<HashMap<String, std::collections::VecDeque<Vec<IpAddr>>>>,
    /// Addresses whose socket opens to another one, so a hop to a public address reaches an
    /// origin on loopback while the rule of the hop sees the public address.
    stand_ins: Mutex<HashMap<IpAddr, SocketAddr>>,
}

impl Lookups {
    /// A fixture where each host of `table` has its address.
    pub(crate) fn new(table: &[(&str, IpAddr)]) -> Arc<Self> {
        let mut map: HashMap<String, Vec<IpAddr>> = HashMap::new();
        for (host, address) in table {
            map.entry(host.to_ascii_lowercase())
                .or_default()
                .push(*address);
        }
        Arc::new(Self {
            table: map,
            asked: Mutex::default(),
            opened: Mutex::default(),
            count: tokio::sync::watch::Sender::new(0),
            refused: Mutex::default(),
            queued: Mutex::default(),
            stand_ins: Mutex::default(),
        })
    }

    /// Answer `addresses` at the next lookup of `host` that no earlier queued answer takes.
    pub(crate) fn then_answer(&self, host: &str, addresses: &[IpAddr]) {
        self.queued
            .lock()
            .unwrap()
            .entry(host.to_ascii_lowercase())
            .or_default()
            .push_back(addresses.to_vec());
    }

    /// Open each socket to `address` at `to` in its place. The socket is recorded as one to
    /// `address`.
    pub(crate) fn stand_in(&self, address: IpAddr, to: SocketAddr) {
        self.stand_ins.lock().unwrap().insert(address, to);
    }

    /// Refuse each socket to `address` from now on, at once and with no IO, so a test under a
    /// paused clock opens nothing that the clock could outrun.
    pub(crate) fn refuse(&self, address: SocketAddr) {
        self.refused.lock().unwrap().push(address);
    }

    /// The `Net` of a fetcher that uses this fixture.
    pub(crate) fn net(self: &Arc<Self>) -> Net {
        Net::Fixture(Arc::clone(self))
    }

    /// The addresses of `host`, as `lookup_host` gives them: an address literal is itself.
    pub(crate) fn lookup(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        self.asked.lock().unwrap().push(String::from(host));
        if let Ok(address) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(address, port)]);
        }
        let queued = self
            .queued
            .lock()
            .unwrap()
            .get_mut(&host.to_ascii_lowercase())
            .and_then(std::collections::VecDeque::pop_front);
        if let Some(found) = queued {
            return Ok(found
                .iter()
                .map(|address| SocketAddr::new(*address, port))
                .collect());
        }
        self.table
            .get(&host.to_ascii_lowercase())
            .map(|found| {
                found
                    .iter()
                    .map(|address| SocketAddr::new(*address, port))
                    .collect()
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not in the fixture"))
    }

    /// A socket to `address`, recorded before it opens.
    pub(crate) async fn open(&self, address: SocketAddr) -> io::Result<TcpStream> {
        self.opened
            .lock()
            .unwrap()
            .push((address, tokio::time::Instant::now()));
        self.count.send_modify(|count| *count += 1);
        if self.refused.lock().unwrap().contains(&address) {
            return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
        }
        let to = self.stand_ins.lock().unwrap().get(&address.ip()).copied();
        TcpStream::connect(to.unwrap_or(address)).await
    }

    /// Each host that a fetch looked up, in order.
    pub(crate) fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    /// Each address that a fetch opened a socket to, in order.
    pub(crate) fn opened(&self) -> Vec<SocketAddr> {
        self.opened
            .lock()
            .unwrap()
            .iter()
            .map(|(address, _)| *address)
            .collect()
    }

    /// The time of the clock of tokio of each socket, in order.
    pub(crate) fn opened_at(&self) -> Vec<tokio::time::Instant> {
        self.opened
            .lock()
            .unwrap()
            .iter()
            .map(|(_, at)| *at)
            .collect()
    }

    /// Wait until `count` sockets were asked for, within `bound` of the clock of tokio.
    pub(crate) async fn sockets(&self, count: usize, bound: Duration) {
        let mut seen = self.count.subscribe();
        tokio::time::timeout(bound, seen.wait_for(|opened| *opened >= count))
            .await
            .expect("the socket was not asked for")
            .unwrap();
    }
}

/// What a fake proxy does with a connection.
#[derive(Clone)]
pub(crate) enum Act {
    /// It opens the tunnel to the origin that its map names.
    Tunnel,
    /// It reads the first message, the method offer or the head of `CONNECT`, says so, and then
    /// answers nothing.
    Stall,
    /// It reads the first message, and answers these bytes in place of its reply, then closes.
    Answer(Vec<u8>),
}

/// What a fake proxy was sent.
#[derive(Debug, Default, Clone)]
pub(crate) struct Sent {
    /// Each connection that it accepted.
    pub(crate) accepted: usize,
    /// Each destination of `CONNECT`, as `host:port`.
    pub(crate) connects: Vec<String>,
    /// Each user and password of RFC 1929.
    pub(crate) logins: Vec<(Vec<u8>, Vec<u8>)>,
    /// Each head of an HTTP `CONNECT`.
    pub(crate) heads: Vec<String>,
}

/// A fake proxy on loopback.
pub(crate) struct Proxy {
    address: SocketAddr,
    sent: Arc<Mutex<Sent>>,
    accepting: JoinHandle<()>,
    /// A permit for each connection that reached its stall.
    stalled: Arc<Semaphore>,
    /// A permit for each stalled connection whose peer then closed it.
    closed: Arc<Semaphore>,
}

/// The kind of a fake proxy.
#[derive(Clone, Copy)]
enum Kind {
    Socks5,
    Http,
}

/// What a connection of a fake proxy needs.
#[derive(Clone)]
struct Serving {
    kind: Kind,
    map: Arc<HashMap<String, SocketAddr>>,
    act: Act,
    /// The login that the fake SOCKS5 proxy takes.
    login: Option<(String, String)>,
    sent: Arc<Mutex<Sent>>,
    stalled: Arc<Semaphore>,
    closed: Arc<Semaphore>,
}

impl Proxy {
    /// A fake SOCKS5 proxy. It takes the login `login` where the client offers one, and maps each
    /// host of `map` to its origin.
    pub(crate) async fn socks5(
        map: &[(&str, SocketAddr)],
        act: Act,
        login: Option<(&str, &str)>,
    ) -> Self {
        Self::start(Kind::Socks5, map, act, login).await
    }

    /// A fake HTTP proxy, which maps each host of `map` to its origin.
    pub(crate) async fn http(map: &[(&str, SocketAddr)], act: Act) -> Self {
        Self::start(Kind::Http, map, act, None).await
    }

    async fn start(
        kind: Kind,
        map: &[(&str, SocketAddr)],
        act: Act,
        login: Option<(&str, &str)>,
    ) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let sent = Arc::new(Mutex::new(Sent::default()));
        let (stalled, closed) = (Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(0)));
        let serving = Serving {
            kind,
            map: Arc::new(
                map.iter()
                    .map(|(host, at)| (String::from(*host), *at))
                    .collect(),
            ),
            act,
            login: login.map(|(user, password)| (String::from(user), String::from(password))),
            sent: Arc::clone(&sent),
            stalled: Arc::clone(&stalled),
            closed: Arc::clone(&closed),
        };
        let accepting = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                serving.sent.lock().unwrap().accepted += 1;
                let serving = serving.clone();
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(BOUND, serving.serve(socket)).await;
                });
            }
        });
        Self {
            address,
            sent,
            accepting,
            stalled,
            closed,
        }
    }

    /// The address of the proxy.
    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    /// What the proxy was sent so far.
    pub(crate) fn sent(&self) -> Sent {
        self.sent.lock().unwrap().clone()
    }

    /// Stop the proxy: its listener is closed once this returns, so its port refuses.
    pub(crate) async fn stop(&mut self) {
        self.accepting.abort();
        let _ = (&mut self.accepting).await;
    }

    /// Wait until a connection reached its stall.
    pub(crate) async fn stalled(&self) {
        let permit = tokio::time::timeout(BOUND, self.stalled.acquire())
            .await
            .expect("no connection reached its stall");
        permit.unwrap().forget();
    }

    /// Wait until the peer of a stalled connection closed it.
    pub(crate) async fn closed(&self) {
        let permit = tokio::time::timeout(BOUND, self.closed.acquire())
            .await
            .expect("the fetch did not close its socket");
        permit.unwrap().forget();
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

impl Serving {
    async fn serve(self, socket: TcpStream) -> io::Result<()> {
        match self.kind {
            Kind::Socks5 => self.socks5(socket).await,
            Kind::Http => self.http(socket).await,
        }
    }

    /// The stall of `act`: say it, then wait for the end of the stream, and say that.
    async fn stall(&self, socket: &mut (impl AsyncRead + Unpin)) {
        self.stalled.add_permits(1);
        let mut byte = [0u8; 1];
        // A read of 0 bytes or an error is the close of the peer.
        while let Ok(1..) = socket.read(&mut byte).await {}
        self.closed.add_permits(1);
    }

    async fn socks5(self, mut socket: TcpStream) -> io::Result<()> {
        let mut head = [0u8; 2];
        socket.read_exact(&mut head).await?;
        let mut methods = vec![0u8; usize::from(head[1])];
        socket.read_exact(&mut methods).await?;
        match &self.act {
            Act::Stall => {
                self.stall(&mut socket).await;
                return Ok(());
            }
            Act::Answer(bytes) => return socket.write_all(bytes).await,
            Act::Tunnel => {}
        }
        if methods.contains(&0x02) {
            socket.write_all(&[0x05, 0x02]).await?;
            let mut version = [0u8; 2];
            socket.read_exact(&mut version).await?;
            let mut user = vec![0u8; usize::from(version[1])];
            socket.read_exact(&mut user).await?;
            let mut length = [0u8; 1];
            socket.read_exact(&mut length).await?;
            let mut password = vec![0u8; usize::from(length[0])];
            socket.read_exact(&mut password).await?;
            let taken = self
                .login
                .as_ref()
                .is_some_and(|(want_user, want_password)| {
                    want_user.as_bytes() == user && want_password.as_bytes() == password
                });
            self.sent.lock().unwrap().logins.push((user, password));
            if !taken {
                return socket.write_all(&[0x01, 0x01]).await;
            }
            socket.write_all(&[0x01, 0x00]).await?;
        } else {
            socket.write_all(&[0x05, 0x00]).await?;
        }
        let mut request = [0u8; 4];
        socket.read_exact(&mut request).await?;
        let host = match request[3] {
            0x03 => {
                let mut length = [0u8; 1];
                socket.read_exact(&mut length).await?;
                let mut name = vec![0u8; usize::from(length[0])];
                socket.read_exact(&mut name).await?;
                String::from_utf8_lossy(&name).into_owned()
            }
            0x01 => {
                let mut four = [0u8; 4];
                socket.read_exact(&mut four).await?;
                std::net::Ipv4Addr::from(four).to_string()
            }
            _ => {
                let mut six = [0u8; 16];
                socket.read_exact(&mut six).await?;
                format!("[{}]", std::net::Ipv6Addr::from(six))
            }
        };
        let mut port = [0u8; 2];
        socket.read_exact(&mut port).await?;
        let port = u16::from_be_bytes(port);
        self.sent
            .lock()
            .unwrap()
            .connects
            .push(format!("{host}:{port}"));
        let Some(origin) = self.map.get(&host).copied() else {
            // Host unreachable, bound to nothing.
            return socket
                .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
        };
        let mut upstream = TcpStream::connect(origin).await?;
        socket
            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
            .await?;
        tokio::io::copy_bidirectional(&mut socket, &mut upstream).await?;
        Ok(())
    }

    async fn http(self, mut socket: TcpStream) -> io::Result<()> {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
            if socket.read(&mut byte).await? == 0 {
                return Ok(());
            }
            head.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        self.sent.lock().unwrap().heads.push(head.clone());
        match &self.act {
            Act::Stall => {
                self.stall(&mut socket).await;
                return Ok(());
            }
            Act::Answer(bytes) => return socket.write_all(bytes).await,
            Act::Tunnel => {}
        }
        let authority = head
            .strip_prefix("CONNECT ")
            .and_then(|rest| rest.split_once(' '))
            .map(|(authority, _)| String::from(authority))
            .unwrap_or_default();
        self.sent.lock().unwrap().connects.push(authority.clone());
        let host = authority
            .rsplit_once(':')
            .map_or(authority.as_str(), |(host, _)| host);
        let Some(origin) = self.map.get(host).copied() else {
            return socket.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
        };
        let mut upstream = TcpStream::connect(origin).await?;
        socket
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await?;
        tokio::io::copy_bidirectional(&mut socket, &mut upstream).await?;
        Ok(())
    }
}

/// An origin over TLS that answers the head of a body and its first bytes, and then stalls.
pub(crate) struct Stalling {
    port: u16,
    certificate: Vec<u8>,
    stalled: Arc<Semaphore>,
    closed: Arc<Semaphore>,
}

impl Stalling {
    /// An origin whose certificate names `name`.
    pub(crate) async fn start(name: &str) -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![String::from(name)]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        let certificate = params.self_signed(&key).unwrap();
        let der = certificate.der().to_vec();
        let config = tokio_rustls::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (stalled, closed) = (Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(0)));
        let (said, ended) = (Arc::clone(&stalled), Arc::clone(&closed));
        tokio::spawn(async move {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let served = async {
                let mut stream = acceptor.accept(socket).await?;
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).await? == 0 {
                        return Ok(());
                    }
                    head.push(byte[0]);
                }
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 100000\r\n\r\nads.example.com\n",
                    )
                    .await?;
                stream.flush().await?;
                said.add_permits(1);
                while let Ok(1..) = stream.read(&mut byte).await {}
                ended.add_permits(1);
                io::Result::Ok(())
            };
            let _ = tokio::time::timeout(BOUND, served).await;
        });
        Self {
            port,
            certificate: der,
            stalled,
            closed,
        }
    }

    /// The address the origin listens on.
    pub(crate) fn address(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    /// The port the origin listens on.
    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    /// A trust store that holds this origin's certificate alone.
    pub(crate) fn roots(&self) -> tokio_rustls::rustls::RootCertStore {
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots
            .add(tokio_rustls::rustls::pki_types::CertificateDer::from(
                self.certificate.clone(),
            ))
            .unwrap();
        roots
    }

    /// Wait until the origin sent the first bytes of its body.
    pub(crate) async fn stalled(&self) {
        let permit = tokio::time::timeout(BOUND, self.stalled.acquire())
            .await
            .expect("the body did not start");
        permit.unwrap().forget();
    }

    /// Wait until the peer of the origin closed the stream.
    pub(crate) async fn closed(&self) {
        let permit = tokio::time::timeout(BOUND, self.closed.acquire())
            .await
            .expect("the stream to the origin did not close");
        permit.unwrap().forget();
    }
}
