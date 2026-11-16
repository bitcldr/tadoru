//! The fakes of the tests of the routes: a SOCKS5 or HTTP proxy that maps names to the canned
//! authority, a peer that never answers, and the lookups and sockets of the client, which a test
//! counts.
//!
//! Each proxied host of a test is a name under `.invalid`, which cannot resolve on this machine.
//! The proxy maps it to the authority on loopback. A direct host resolves through [`Lookups`]
//! alone, so a test that finds no lookup of a proxied host knows that the client looked up none.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use tadoru_core::{Bypass, Proxy, ProxyKind, RequestKind, Routes};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use crate::client::Way;

/// The lookups and the sockets of a client of a test.
pub(crate) struct Lookups {
    table: Vec<(String, IpAddr)>,
    asked: Mutex<Vec<String>>,
    opened: Mutex<Vec<SocketAddr>>,
}

impl Lookups {
    /// A fixture that resolves each name of `table` to its address, and no other name.
    pub(crate) fn new(table: &[(&str, IpAddr)]) -> Arc<Self> {
        Arc::new(Self {
            table: table
                .iter()
                .map(|(name, address)| ((*name).to_owned(), *address))
                .collect(),
            asked: Mutex::default(),
            opened: Mutex::default(),
        })
    }

    pub(crate) fn lookup(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        self.asked.lock().unwrap().push(host.to_owned());
        self.table
            .iter()
            .find(|(name, _)| name == host)
            .map(|(_, address)| vec![SocketAddr::new(*address, port)])
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not in the table of the test"))
    }

    pub(crate) async fn open(&self, address: SocketAddr) -> io::Result<TcpStream> {
        self.opened.lock().unwrap().push(address);
        TcpStream::connect(address).await
    }

    /// Each name that the client looked up, in order.
    pub(crate) fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    /// Each address that the client opened a socket to, in order.
    pub(crate) fn opened(&self) -> Vec<SocketAddr> {
        self.opened.lock().unwrap().clone()
    }
}

/// What a fake proxy does with a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Act {
    /// It opens the tunnel to a mapped destination, and refuses any other.
    Serve,
    /// It reads the first bytes and never answers.
    Stall,
    /// It refuses the login: SOCKS5 answers the login with a failure, HTTP answers 407.
    RefuseLogin,
}

#[derive(Default)]
struct Shared {
    /// Each destination, as `host:port`, and the address that it reaches.
    map: Mutex<Vec<(String, SocketAddr)>>,
    /// Each destination that a client asked for, as `host:port`, in order.
    tunnels: Mutex<Vec<String>>,
    /// The hosts that the proxy refuses, though mapped.
    refused: Mutex<Vec<String>>,
    /// The `Proxy-Authorization` of each HTTP request, or the `user:password` of each SOCKS5
    /// login.
    logins: Mutex<Vec<String>>,
    act: Mutex<Option<Act>>,
}

/// A SOCKS5 or HTTP proxy on loopback.
pub(crate) struct FakeProxy {
    kind: ProxyKind,
    address: SocketAddr,
    shared: Arc<Shared>,
}

impl FakeProxy {
    /// A proxy of `kind` that opens a tunnel to each destination of `map`, `host:port` and the
    /// address it reaches.
    pub(crate) async fn start(kind: ProxyKind, map: &[(String, SocketAddr)]) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let shared = Arc::new(Shared::default());
        *shared.map.lock().unwrap() = map.to_vec();
        *shared.act.lock().unwrap() = Some(Act::Serve);
        let serving = Arc::clone(&shared);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let shared = Arc::clone(&serving);
                tokio::spawn(async move {
                    let _ = match kind {
                        ProxyKind::Socks5 => socks5(stream, &shared).await,
                        ProxyKind::Http => http(stream, &shared).await,
                    };
                });
            }
        });
        Self {
            kind,
            address,
            shared,
        }
    }

    /// A proxy of `kind` that maps each of `hosts` at the port of `authority` to it.
    pub(crate) async fn to(kind: ProxyKind, authority: &super::Authority, hosts: &[&str]) -> Self {
        let at = SocketAddr::from(([127, 0, 0, 1], authority.port()));
        let map: Vec<(String, SocketAddr)> = hosts
            .iter()
            .map(|host| (format!("{host}:{}", authority.port()), at))
            .collect();
        Self::start(kind, &map).await
    }

    pub(crate) fn proxy(&self) -> Proxy {
        Proxy::new(self.kind, self.address).unwrap()
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    /// Map one more destination, `host:port`, to `at`.
    pub(crate) fn map(&self, destination: &str, at: SocketAddr) {
        self.shared
            .map
            .lock()
            .unwrap()
            .push((destination.to_owned(), at));
    }

    /// Refuse each tunnel to `host` from now on.
    pub(crate) fn refuse(&self, host: &str) {
        self.shared.refused.lock().unwrap().push(host.to_owned());
    }

    /// Do `act` with each connection from now on.
    pub(crate) fn act(&self, act: Act) {
        *self.shared.act.lock().unwrap() = Some(act);
    }

    /// Each destination that a client asked for, as `host:port`, in order.
    pub(crate) fn tunnels(&self) -> Vec<String> {
        self.shared.tunnels.lock().unwrap().clone()
    }

    /// Each login that a client sent.
    pub(crate) fn logins(&self) -> Vec<String> {
        self.shared.logins.lock().unwrap().clone()
    }
}

/// The routes of `proxy` for ACME alone, with `bypass`, and no user.
pub(crate) fn proxied_way(proxy: &FakeProxy, bypass: &[&str]) -> Way {
    Way::new(routes(proxy, &[RequestKind::Acme], bypass, None), None)
}

/// The routes of `proxy` for `kinds`, with `bypass` and `user`.
pub(crate) fn routes(
    proxy: &FakeProxy,
    kinds: &[RequestKind],
    bypass: &[&str],
    user: Option<&str>,
) -> Routes {
    let bypass = bypass
        .iter()
        .map(|entry| Bypass::parse(entry).unwrap())
        .collect();
    Routes::new(
        Some(proxy.proxy()),
        kinds.to_vec(),
        bypass,
        user.map(str::to_owned),
    )
    .unwrap()
}

/// The act of now, and the address of `destination` where the proxy opens a tunnel to it.
fn decide(shared: &Shared, destination: &str) -> Option<SocketAddr> {
    shared.tunnels.lock().unwrap().push(destination.to_owned());
    let host = destination
        .rsplit_once(':')
        .map_or(destination, |(host, _)| host);
    if shared
        .refused
        .lock()
        .unwrap()
        .iter()
        .any(|refused| refused == host)
    {
        return None;
    }
    shared
        .map
        .lock()
        .unwrap()
        .iter()
        .find(|(name, _)| name == destination)
        .map(|(_, at)| *at)
}

fn act(shared: &Shared) -> Act {
    shared.act.lock().unwrap().unwrap_or(Act::Serve)
}

async fn socks5(mut stream: TcpStream, shared: &Shared) -> io::Result<()> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    let mut methods = vec![0u8; usize::from(head[1])];
    stream.read_exact(&mut methods).await?;
    let act = act(shared);
    if act == Act::Stall {
        std::future::pending::<()>().await;
    }
    if methods.contains(&2) {
        stream.write_all(&[5, 2]).await?;
        let mut version = [0u8; 2];
        stream.read_exact(&mut version).await?;
        let mut user = vec![0u8; usize::from(version[1])];
        stream.read_exact(&mut user).await?;
        let mut length = [0u8; 1];
        stream.read_exact(&mut length).await?;
        let mut password = vec![0u8; usize::from(length[0])];
        stream.read_exact(&mut password).await?;
        shared.logins.lock().unwrap().push(format!(
            "{}:{}",
            String::from_utf8_lossy(&user),
            String::from_utf8_lossy(&password)
        ));
        if act == Act::RefuseLogin {
            return stream.write_all(&[1, 1]).await;
        }
        stream.write_all(&[1, 0]).await?;
    } else {
        stream.write_all(&[5, 0]).await?;
    }
    let mut request = [0u8; 4];
    stream.read_exact(&mut request).await?;
    let host = match request[3] {
        1 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            IpAddr::from(octets).to_string()
        }
        4 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            format!("[{}]", IpAddr::from(octets))
        }
        _ => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            let mut name = vec![0u8; usize::from(length[0])];
            stream.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    let destination = format!("{host}:{}", u16::from_be_bytes(port));
    let Some(at) = decide(shared, &destination) else {
        // X'04': host unreachable.
        return stream.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    };
    let Ok(mut peer) = TcpStream::connect(at).await else {
        return stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    };
    stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    tokio::io::copy_bidirectional(&mut stream, &mut peer).await?;
    Ok(())
}

async fn http(mut stream: TcpStream, shared: &Shared) -> io::Result<()> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
        if stream.read(&mut byte).await? == 0 {
            return Ok(());
        }
        head.push(byte[0]);
    }
    let act = act(shared);
    if act == Act::Stall {
        std::future::pending::<()>().await;
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let destination = text
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("CONNECT "))
        .and_then(|rest| rest.split(' ').next())
        .unwrap_or_default()
        .to_owned();
    if let Some(login) = text.lines().find_map(|line| {
        line.to_ascii_lowercase()
            .starts_with("proxy-authorization:")
            .then(|| line["proxy-authorization:".len()..].trim().to_owned())
    }) {
        shared.logins.lock().unwrap().push(login);
    }
    if act == Act::RefuseLogin {
        return stream
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .await;
    }
    let Some(at) = decide(shared, &destination) else {
        return stream.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
    };
    let Ok(mut peer) = TcpStream::connect(at).await else {
        return stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
    };
    stream
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await?;
    tokio::io::copy_bidirectional(&mut stream, &mut peer).await?;
    Ok(())
}

/// A peer on loopback that takes each connection and never sends a byte, so a TLS handshake with
/// it never ends.
pub(crate) struct Silent {
    address: SocketAddr,
}

impl Silent {
    pub(crate) async fn start() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        Self { address }
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }
}
