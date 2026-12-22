//! A fake primary over DoQ on loopback, on quinn, with the TLS of [`super::xot`], and a relay of
//! UDP that counts the datagrams of the client.
//!
//! The fake reads each query to the FIN of its stream, so a client that reads before its FIN gets
//! no answer. It records, for each connection, the source, the pin of the client leaf, each query,
//! the codes of the resets and the stops that the client sent, and the reason of the close.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quinn::crypto::rustls::QuicServerConfig;
use quinn::{ConnectionError, ReadToEndError, VarInt};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::xot::{Setup, held, server_config};
use crate::xot::pin_of;

/// What the fake sends on the stream of one query.
#[derive(Debug, Clone)]
pub struct QuicReply {
    /// The messages, each after its length of two octets.
    pub frames: Vec<Vec<u8>>,
    /// Octets after the frames, as they are.
    pub raw: Vec<u8>,
    /// Whether the stream ends with a FIN. Else it stays open, as a primary that never ends it.
    pub fin: bool,
    /// A reset of the answer stream with this code, in place of the answer.
    pub reset: Option<u32>,
    /// A close of the connection with this code of the application, after the frames.
    pub close: Option<u32>,
    /// A wait before the answer, which a stop of the client ends.
    pub delay: Duration,
    /// A stop of the query stream with this code, sent once the frame of the query is read and
    /// before its FIN, then the answer.
    pub stop: Option<u32>,
}

/// How a fake takes its connections.
#[derive(Debug, Clone, Copy, Default)]
pub struct QuicOptions {
    /// The octets that each stream takes at most before the fake reads them.
    pub window: Option<u32>,
    /// Whether the fake reads none of a query: it waits for its reset or its stop, as a primary
    /// that holds the client.
    pub holds: bool,
    /// The streams that a client can open at once, where the default of quinn does not apply.
    pub streams: Option<u32>,
    /// Whether the fake takes data before the end of the handshake, so its tickets let a client
    /// send some.
    pub early: bool,
}

impl QuicReply {
    pub fn of(frames: Vec<Vec<u8>>) -> Self {
        Self {
            frames,
            raw: Vec::new(),
            fin: true,
            reset: None,
            close: None,
            delay: Duration::ZERO,
            stop: None,
        }
    }
}

/// The answer of the fake to the query of index `n` of its connection.
pub type QuicAnswers = Arc<dyn Fn(usize, &[u8]) -> QuicReply + Send + Sync>;

/// What the fake saw of one connection, at its end.
#[derive(Debug, Clone, Default)]
pub struct QuicSeen {
    pub source: Option<SocketAddr>,
    pub client_pin: Option<dns_proto::KeyPin>,
    pub queries: Vec<Vec<u8>>,
    pub resets: Vec<u64>,
    pub stops: Vec<u64>,
    pub close: Option<ConnectionError>,
}

impl QuicSeen {
    /// The code of the application close of the client, where it closed with one.
    pub fn close_code(&self) -> Option<u64> {
        match &self.close {
            Some(ConnectionError::ApplicationClosed(close)) => Some(close.error_code.into_inner()),
            _ => None,
        }
    }
}

/// A fake primary over DoQ on 127.0.0.1. It takes no connection once it drops.
pub struct QuicFake {
    pub address: SocketAddr,
    seen: Arc<Mutex<Vec<QuicSeen>>>,
    /// The streams that the fake accepted so far, over every connection.
    streams: Arc<AtomicUsize>,
    /// Whether the fake stopped a query stream, as a reply asked.
    pub stopped: Arc<AtomicBool>,
    /// The connections that the fake took, to read their counts of frames.
    connections: Arc<Mutex<Vec<quinn::Connection>>>,
    accepting: JoinHandle<()>,
}

impl Drop for QuicFake {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

impl QuicFake {
    /// A fake of `setup`, whose ALPN is `doq` where the setup names `dot`. With `window`, each
    /// stream takes that many octets at most, and the fake reads none of a query: it waits for its
    /// reset or its stop, as a primary that holds the client.
    pub async fn start(setup: Setup, answers: QuicAnswers, window: Option<u32>) -> Self {
        let options = QuicOptions {
            window,
            holds: window.is_some(),
            ..QuicOptions::default()
        };
        Self::start_with(setup, answers, options).await
    }

    /// A fake of `setup` that takes its connections by `options`.
    pub async fn start_with(mut setup: Setup, answers: QuicAnswers, options: QuicOptions) -> Self {
        if setup.alpn == Some(b"dot") {
            setup.alpn = Some(b"doq");
        }
        let full = Arc::new(AtomicUsize::new(0));
        let mut tls = server_config(&setup, &full);
        if options.early {
            // quinn takes early data only where the limit of rustls is the largest.
            tls.max_early_data_size = u32::MAX;
        }
        let crypto = QuicServerConfig::try_from(Arc::new(tls)).expect("a QUIC server config");
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        if let Some(window) = options.window {
            transport.stream_receive_window(VarInt::from_u32(window));
        }
        if let Some(streams) = options.streams {
            transport.max_concurrent_bidi_streams(VarInt::from_u32(streams));
        }
        config.transport_config(Arc::new(transport));
        let endpoint = quinn::Endpoint::server(config, SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("a port on loopback");
        let address = endpoint.local_addr().expect("its address");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let streams = Arc::new(AtomicUsize::new(0));
        let stopped = Arc::new(AtomicBool::new(false));
        let (kept, counted, marked) = (
            Arc::clone(&seen),
            Arc::clone(&streams),
            Arc::clone(&stopped),
        );
        let holds = options.holds;
        let connections = Arc::new(Mutex::new(Vec::new()));
        let taken = Arc::clone(&connections);
        let accepting = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let (answers, kept, counted, marked, taken) = (
                    Arc::clone(&answers),
                    Arc::clone(&kept),
                    Arc::clone(&counted),
                    Arc::clone(&marked),
                    Arc::clone(&taken),
                );
                tokio::spawn(async move {
                    let source = incoming.remote_address();
                    let mut seen = QuicSeen {
                        source: Some(source),
                        ..QuicSeen::default()
                    };
                    match incoming.await {
                        Ok(connection) => {
                            held(&taken).push(connection.clone());
                            seen.client_pin = connection
                                .peer_identity()
                                .and_then(|identity| {
                                    identity
                                        .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                                        .ok()
                                })
                                .and_then(|chain| chain.first().and_then(pin_of));
                            let serving = Serving {
                                answers: &answers,
                                streams: &counted,
                                stopped: &marked,
                                holds,
                            };
                            serve(&connection, &serving, &mut seen).await;
                            seen.close = connection.close_reason();
                        }
                        Err(error) => seen.close = Some(error),
                    }
                    held(&kept).push(seen);
                });
            }
        });
        let _ = full;
        Self {
            address,
            seen,
            streams,
            stopped,
            connections,
            accepting,
        }
    }

    /// The STREAM frames that the fake took so far, over every connection.
    pub fn stream_frames(&self) -> u64 {
        let connections = held(&self.connections);
        connections
            .iter()
            .map(|connection| connection.stats().frame_rx.stream)
            .sum()
    }

    /// Send one DATAGRAM frame on each connection that the fake took, which the client
    /// acknowledges: a read that wakes the drivers of quinn on the side of the client. The count
    /// of the connections that took it.
    pub fn send_datagram(&self) -> usize {
        let connections = held(&self.connections);
        connections
            .iter()
            .filter(|connection| {
                connection
                    .send_datagram(bytes::Bytes::from_static(b"wake"))
                    .is_ok()
            })
            .count()
    }

    /// The connections whose handshake the fake ended so far.
    pub fn taken(&self) -> usize {
        held(&self.connections).len()
    }

    /// The streams that the fake accepted so far.
    pub fn streams(&self) -> usize {
        self.streams.load(Ordering::SeqCst)
    }

    /// What the fake saw of the connections that ended so far, with no wait.
    pub fn seen_now(&self) -> Vec<QuicSeen> {
        held(&self.seen).clone()
    }

    /// What the fake saw of its first `count` connections, once each ended, within 10 seconds.
    pub async fn seen(&self, count: usize) -> Vec<QuicSeen> {
        let waited = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if held(&self.seen).len() >= count {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            waited.is_ok(),
            "the fake saw fewer than {count} connections end"
        );
        held(&self.seen).clone()
    }
}

/// What the fake answers with, and what it counts.
struct Serving<'a> {
    answers: &'a QuicAnswers,
    streams: &'a AtomicUsize,
    stopped: &'a AtomicBool,
    holds: bool,
}

/// Answer each query of `connection` by `serving`, to the end of the connection.
async fn serve(connection: &quinn::Connection, serving: &Serving<'_>, seen: &mut QuicSeen) {
    // Streams that stay open, as a primary that never ends them.
    let mut open = Vec::new();
    for index in 0.. {
        let Ok((mut send, mut recv)) = connection.accept_bi().await else {
            return;
        };
        serving.streams.fetch_add(1, Ordering::SeqCst);
        if serving.holds {
            let waited = Duration::from_secs(5);
            let (reset, stopped) = tokio::join!(
                tokio::time::timeout(waited, recv.received_reset()),
                tokio::time::timeout(waited, send.stopped()),
            );
            if let Ok(Ok(Some(code))) = reset {
                seen.resets.push(code.into_inner());
            }
            if let Ok(Ok(Some(code))) = stopped {
                seen.stops.push(code.into_inner());
            }
            continue;
        }
        let query = match read_query(&mut recv).await {
            Ok(query) => query,
            Err(Some(code)) => {
                seen.resets.push(code);
                if let Ok(Ok(Some(code))) =
                    tokio::time::timeout(Duration::from_secs(1), send.stopped()).await
                {
                    seen.stops.push(code.into_inner());
                }
                continue;
            }
            Err(None) => return,
        };
        seen.queries.push(query.clone());
        let reply = (serving.answers)(index, &query);
        match reply.stop {
            Some(code) => {
                let _ = recv.stop(VarInt::from_u32(code));
            }
            // The fake answers only after the FIN of the query.
            None => match recv.read_to_end(65_535).await {
                Ok(_) => {}
                Err(ReadToEndError::Read(quinn::ReadError::Reset(code))) => {
                    seen.resets.push(code.into_inner());
                    continue;
                }
                Err(_) => return,
            },
        }
        if !reply.delay.is_zero() {
            tokio::select! {
                () = tokio::time::sleep(reply.delay) => {}
                stopped = send.stopped() => {
                    if let Ok(Some(code)) = stopped {
                        seen.stops.push(code.into_inner());
                    }
                    continue;
                }
            }
        }
        if let Some(code) = reply.reset {
            let _ = send.reset(VarInt::from_u32(code));
            continue;
        }
        let mut octets = Vec::new();
        for frame in &reply.frames {
            octets.extend(
                u16::try_from(frame.len())
                    .expect("a frame that fits")
                    .to_be_bytes(),
            );
            octets.extend(frame);
        }
        octets.extend(&reply.raw);
        if send.write_all(&octets).await.is_err() {
            return;
        }
        if let Some(code) = reply.close {
            connection.close(VarInt::from_u32(code), b"");
            return;
        }
        match reply.fin {
            true => {
                let _ = send.finish();
                if reply.stop.is_some() {
                    serving.stopped.store(true, Ordering::SeqCst);
                }
                let _ = tokio::time::timeout(Duration::from_secs(2), send.stopped()).await;
            }
            false => open.push(send),
        }
    }
}

/// The frame of the query on `recv`, after its length of two octets: `Err` with the code of a
/// reset of the client, or with none where the stream failed otherwise.
async fn read_query(recv: &mut quinn::RecvStream) -> Result<Vec<u8>, Option<u64>> {
    let failed = |error: quinn::ReadExactError| match error {
        quinn::ReadExactError::ReadError(quinn::ReadError::Reset(code)) => Some(code.into_inner()),
        _ => None,
    };
    let mut prefix = [0u8; 2];
    recv.read_exact(&mut prefix).await.map_err(failed)?;
    let mut query = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    recv.read_exact(&mut query).await.map_err(failed)?;
    Ok(query)
}

/// A relay of UDP in front of `target`, which counts the datagrams of the client and can drop
/// those of the primary.
pub struct UdpRelay {
    pub address: SocketAddr,
    sent: Arc<Mutex<Vec<Instant>>>,
    /// The datagrams of the client that held a packet of early data.
    early: Arc<AtomicUsize>,
    pub drop_down: Arc<AtomicBool>,
    tasks: [JoinHandle<()>; 2],
}

impl Drop for UdpRelay {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl UdpRelay {
    pub async fn start(target: SocketAddr) -> Self {
        let outer = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("a port"));
        let inner = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("a port"));
        inner.connect(target).await.expect("a connect on loopback");
        let address = outer.local_addr().expect("its address");
        let sent = Arc::new(Mutex::new(Vec::new()));
        let early = Arc::new(AtomicUsize::new(0));
        let drop_down = Arc::new(AtomicBool::new(false));
        let client = Arc::new(Mutex::new(None));
        let up = {
            let (outer, inner, sent, client, early) = (
                Arc::clone(&outer),
                Arc::clone(&inner),
                Arc::clone(&sent),
                Arc::clone(&client),
                Arc::clone(&early),
            );
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 65_536];
                while let Ok((read, from)) = outer.recv_from(&mut buffer).await {
                    held(&sent).push(Instant::now());
                    if holds_early_data(&buffer[..read]) {
                        early.fetch_add(1, Ordering::SeqCst);
                    }
                    *held(&client) = Some(from);
                    let _ = inner.send(&buffer[..read]).await;
                }
            })
        };
        let down = {
            let (drop_down, client) = (Arc::clone(&drop_down), Arc::clone(&client));
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 65_536];
                while let Ok(read) = inner.recv(&mut buffer).await {
                    if drop_down.load(Ordering::SeqCst) {
                        continue;
                    }
                    let to = *held(&client);
                    if let Some(to) = to {
                        let _ = outer.send_to(&buffer[..read], to).await;
                    }
                }
            })
        };
        Self {
            address,
            sent,
            early,
            drop_down,
            tasks: [up, down],
        }
    }

    /// The datagrams of the client that held a packet of early data.
    pub fn early(&self) -> usize {
        self.early.load(Ordering::SeqCst)
    }

    /// The datagrams of the client since `since`.
    pub fn sent_since(&self, since: Instant) -> usize {
        held(&self.sent).iter().filter(|at| **at >= since).count()
    }
}

/// Whether `datagram` holds a 0-RTT packet: a packet of the long header of type 1, which header
/// protection leaves in the clear (RFC 9000 section 17.2). The packets of one datagram are walked
/// by their lengths.
fn holds_early_data(datagram: &[u8]) -> bool {
    let mut at = 0;
    while let Some(&first) = datagram.get(at) {
        if first & 0x80 == 0 {
            return false;
        }
        let kind = (first >> 4) & 0x3;
        if kind == 1 {
            return true;
        }
        let Some(end) = long_packet_end(datagram, at, kind) else {
            return false;
        };
        at = end;
    }
    false
}

/// The end of the long packet at `at` of `kind`, where its header reads.
fn long_packet_end(datagram: &[u8], at: usize, kind: u8) -> Option<usize> {
    let mut at = at + 5;
    for _ in 0..2 {
        let length = usize::from(*datagram.get(at)?);
        at += 1 + length;
    }
    if kind == 3 {
        return None;
    }
    if kind == 0 {
        let (token, read) = varint(datagram.get(at..)?)?;
        at += read + token;
    }
    let (length, read) = varint(datagram.get(at..)?)?;
    Some(at + read + length)
}

/// A variable-length integer of QUIC and its octets (RFC 9000 section 16).
fn varint(octets: &[u8]) -> Option<(usize, usize)> {
    let first = *octets.first()?;
    let read = 1usize << (first >> 6);
    let mut value = u64::from(first & 0x3f);
    for octet in octets.get(1..read)? {
        value = (value << 8) | u64::from(*octet);
    }
    Some((usize::try_from(value).ok()?, read))
}
