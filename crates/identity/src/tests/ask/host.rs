//! A host on loopback that follows a script, one step for each connection, and the net of a client
//! that finds it. It runs on threads of its own, so what its TLS library logs is not in the log of a
//! test.

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{CertificateParams, DnType, KeyPair};
use tokio_rustls::rustls::crypto::ring::default_provider;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

use crate::ask::ProviderClient;
use crate::ask::exchange::Net;

/// A bound for a wait that ends at once where the code is right.
pub(super) const PATIENCE: Duration = Duration::from_secs(20);

/// A gate that a test opens once.
#[derive(Clone)]
pub(super) struct Gate(Arc<Mutex<Receiver<()>>>);

impl Gate {
    /// The gate, and what opens it.
    pub(super) fn new() -> (Self, Sender<()>) {
        let (open, wait) = channel();
        (Self(Arc::new(Mutex::new(wait))), open)
    }

    /// Wait until the test opens the gate or ends.
    pub(super) fn wait(&self) {
        let _ = self.0.lock().unwrap().recv();
    }
}

/// What the host does with one connection.
#[derive(Clone)]
pub(super) enum Act {
    /// It takes the first octet of the handshake and never answers.
    NoHandshake,
    /// It reads the request, says this, and keeps the connection open.
    Say(Vec<u8>),
    /// The same, once the test opens the gate.
    SayBehind(Gate, Vec<u8>),
    /// It says this and ends TLS.
    SayAndEnd(Vec<u8>),
    /// It says this and closes the socket with no end of TLS.
    SayAndDrop(Vec<u8>),
    /// It says this, and then the second part again and again, with a wait between.
    Repeat(Vec<u8>, Vec<u8>, Duration),
}

/// What stands before TLS.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Front {
    Nothing,
    /// An HTTP proxy that opens each tunnel to this same host.
    Proxy,
    ProxyThatRefuses,
    ProxyThatStalls,
}

#[derive(Debug, PartialEq)]
pub(super) enum Event {
    /// The client asked a proxy for a tunnel, with this head.
    Tunnel(String),
    /// The handshake began, and the host does not answer. Or one more connection came.
    Held,
    /// The host read this request, whose handshake named this server.
    Request(String, Option<String>),
    /// The handshake failed, so no request came.
    NoTls,
    /// The client closed the connection.
    Closed,
}

/// A certificate with its key.
pub(super) struct Identity {
    certificate: CertificateDer<'static>,
    key: Vec<u8>,
}

impl Identity {
    pub(super) fn of(names: &[&str]) -> Self {
        Self::changed(names, |_| {})
    }

    pub(super) fn changed(names: &[&str], change: impl FnOnce(&mut CertificateParams)) -> Self {
        let key = KeyPair::generate().unwrap();
        let names: Vec<_> = names.iter().map(|name| (*name).to_owned()).collect();
        let mut params = CertificateParams::new(names).unwrap();
        change(&mut params);
        Self {
            certificate: params.self_signed(&key).unwrap().der().clone(),
            key: key.serialize_der(),
        }
    }

    pub(super) fn common_name(names: &[&str], name: &str) -> Self {
        Self::changed(names, |params| {
            params.distinguished_name.push(DnType::CommonName, name);
        })
    }

    pub(super) fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.certificate.clone()).unwrap();
        roots
    }

    fn config(&self) -> Arc<ServerConfig> {
        let key = PrivateKeyDer::Pkcs8(self.key.clone().into());
        let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![self.certificate.clone()], key)
            .unwrap();
        Arc::new(config)
    }
}

pub(super) struct Host {
    pub(super) port: u16,
    events: Receiver<Event>,
}

impl Host {
    pub(super) fn start(identity: &Identity, acts: Vec<Act>) -> Self {
        Self::behind(Front::Nothing, identity, acts)
    }

    pub(super) fn behind(front: Front, identity: &Identity, acts: Vec<Act>) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = identity.config();
        let (events, received) = channel();
        std::thread::spawn(move || {
            for act in acts {
                let Ok((socket, _)) = listener.accept() else {
                    return;
                };
                let (config, events) = (Arc::clone(&config), events.clone());
                std::thread::spawn(move || serve(socket, front, config, &act, &events));
            }
            // The listener stays, so one more connection is an event and no refusal.
            while let Ok((socket, _)) = listener.accept() {
                let _ = events.send(Event::Held);
                drop(socket);
            }
        });
        Self {
            port,
            events: received,
        }
    }

    /// The next event, which has to come.
    pub(super) fn event(&self) -> Event {
        self.events.recv_timeout(PATIENCE).unwrap()
    }

    /// The next event, while the tasks of the test go on.
    pub(super) async fn reached(&self) -> Event {
        let begun = std::time::Instant::now();
        while begun.elapsed() < PATIENCE {
            if let Ok(event) = self.events.try_recv() {
                return event;
            }
            std::thread::sleep(Duration::from_millis(1));
            tokio::task::yield_now().await;
        }
        panic!("the client did not come this far");
    }

    /// The next request, in full.
    pub(super) fn request(&self) -> String {
        match self.event() {
            Event::Request(text, _) => text,
            other => panic!("{other:?} came in place of a request"),
        }
    }

    /// No event waits. A host whose client gave up says nothing later: it has no more to do.
    pub(super) fn silent(&self) -> bool {
        self.events.try_recv().is_err()
    }

    /// Every request until the client closed `connections` connections.
    pub(super) fn requests(&self, connections: usize) -> Vec<String> {
        let mut requests = Vec::new();
        let mut closed = 0;
        while closed < connections {
            match self.event() {
                Event::Request(text, _) => requests.push(text),
                Event::Closed | Event::NoTls => closed += 1,
                Event::Tunnel(_) | Event::Held => {}
            }
        }
        requests
    }
}

fn serve(
    mut socket: TcpStream,
    front: Front,
    config: Arc<ServerConfig>,
    act: &Act,
    events: &Sender<Event>,
) {
    let say = |event| {
        let _ = events.send(event);
    };
    socket.set_read_timeout(Some(PATIENCE)).unwrap();
    socket.set_write_timeout(Some(PATIENCE)).unwrap();
    if front != Front::Nothing {
        let head = until_blank_line(&mut socket);
        say(Event::Tunnel(head));
        match front {
            Front::ProxyThatRefuses => {
                let _ = socket.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
                return;
            }
            Front::ProxyThatStalls => return hold(&mut socket, events),
            _ => socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap(),
        }
    }
    if let Act::NoHandshake = act {
        // The first octet of the handshake shows that the client has its socket.
        let _ = socket.read(&mut [0]);
        say(Event::Held);
        return hold(&mut socket, events);
    }
    let mut stream = StreamOwned::new(ServerConnection::new(config).unwrap(), socket);
    while stream.conn.is_handshaking() {
        if stream.conn.complete_io(&mut stream.sock).is_err() {
            return say(Event::NoTls);
        }
    }
    let mut request = until_blank_line(&mut stream);
    if request.is_empty() {
        return say(Event::NoTls);
    }
    let length = request
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "))
        .map_or(0, |length| length.parse().unwrap());
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    request.push_str(&String::from_utf8(body).unwrap());
    let named = stream.conn.server_name().map(str::to_owned);
    say(Event::Request(request, named));
    match act {
        Act::NoHandshake => {}
        Act::Say(octets) => {
            let _ = stream.write_all(octets);
        }
        Act::SayBehind(gate, octets) => {
            gate.wait();
            let _ = stream.write_all(octets);
        }
        Act::SayAndEnd(octets) => {
            let _ = stream.write_all(octets);
            stream.conn.send_close_notify();
            let _ = stream.flush();
            let _ = stream.sock.shutdown(std::net::Shutdown::Write);
        }
        Act::SayAndDrop(octets) => {
            let _ = stream.write_all(octets);
            let _ = stream.flush();
            let _ = stream.sock.shutdown(std::net::Shutdown::Write);
        }
        Act::Repeat(octets, again, wait) => {
            let mut sent = stream.write_all(octets);
            while sent.is_ok() {
                std::thread::sleep(*wait);
                sent = stream.write_all(again).and_then(|()| stream.flush());
            }
            return say(Event::Closed);
        }
    }
    let _ = stream.flush();
    hold(&mut stream.sock, events);
}

/// Keep the connection until the client closes it.
fn hold(socket: &mut impl Read, events: &Sender<Event>) {
    let mut octets = [0; 1024];
    loop {
        match socket.read(&mut octets) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            // A wait that ran out is no close, so the test that waits for one fails.
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return;
            }
            Err(_) => break,
        }
    }
    let _ = events.send(Event::Closed);
}

fn until_blank_line(stream: &mut impl Read) -> String {
    let mut head = Vec::new();
    let mut octet = [0];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut octet) {
            Ok(1) => head.push(octet[0]),
            _ => return String::new(),
        }
    }
    String::from_utf8(head).unwrap()
}

/// The lookups and the sockets of a client. Each name has addresses of its own, and each address
/// goes to a port of loopback, so an address of a provider can have the port 443.
#[derive(Clone, Default)]
pub(super) struct Script {
    names: BTreeMap<String, Vec<IpAddr>>,
    ports: BTreeMap<IpAddr, u16>,
    /// Each name that was looked up, and each address that was opened.
    pub(super) looked_up: Arc<Mutex<Vec<String>>>,
    pub(super) opened: Arc<Mutex<Vec<SocketAddr>>>,
}

impl Script {
    /// `name` has one more address, which goes to `port`. With no port, nobody listens there.
    pub(super) fn with(mut self, name: &str, port: Option<u16>) -> Self {
        let address = IpAddr::from([192, 0, 2, u8::try_from(self.ports.len() + 1).unwrap()]);
        self.names.entry(name.to_owned()).or_default().push(address);
        self.ports.insert(address, port.unwrap_or_default());
        self
    }

    /// `name` has the address `address`, which goes to `port`.
    pub(super) fn at(mut self, name: &str, address: IpAddr, port: u16) -> Self {
        self.names.entry(name.to_owned()).or_default().push(address);
        self.ports.insert(address, port);
        self
    }

    /// Nobody listens at `address`.
    pub(super) fn closed(mut self, address: [u8; 4]) -> Self {
        self.ports.insert(address.into(), 0);
        self
    }

    /// The host at the names of a provider.
    pub(super) fn to(host: &Host) -> Self {
        Self::default().with("id.example", Some(host.port))
    }

    pub(super) fn net(&self) -> Net {
        let (names, looked_up) = (self.names.clone(), Arc::clone(&self.looked_up));
        let (ports, opened) = (self.ports.clone(), Arc::clone(&self.opened));
        Net::new(
            move |name, port| {
                looked_up.lock().unwrap().push(name.to_owned());
                let found = names.get(name).ok_or(ErrorKind::NotFound)?;
                Ok(found.iter().map(|at| SocketAddr::new(*at, port)).collect())
            },
            move |at| {
                opened.lock().unwrap().push(at);
                let port = ports.get(&at.ip()).copied().unwrap_or(at.port());
                Box::pin(async move {
                    match port {
                        0 => Err(ErrorKind::ConnectionRefused.into()),
                        port => tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await,
                    }
                })
            },
        )
    }

    pub(super) fn client(&self, identity: &Identity) -> ProviderClient {
        ProviderClient::with_net(identity.roots(), "test", self.net())
    }

    pub(super) fn lookups(&self) -> Vec<String> {
        self.looked_up.lock().unwrap().clone()
    }

    pub(super) fn sockets(&self) -> usize {
        self.opened.lock().unwrap().len()
    }
}
