//! The clients of the encrypted transports. Each one checks the certificate of the server against
//! the authority of the test, and each question has a connection of its own.

use std::io::{BufRead as _, BufReader, Error, Read as _, Result, Write as _};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::authority::{Authority, HOST};
use crate::server::{Over, Timed, exchange, framed, in_time};

/// The path of DNS over HTTPS.
const PATH: &str = "/dns-query";

/// The type of a DNS message in HTTP (RFC 8484 section 6).
const DNS_MESSAGE: &str = "application/dns-message";

/// The most octets of one stream of QUIC.
const LARGEST: usize = 1 << 20;

/// The frames of HTTP/3 that this client reads (RFC 9114 section 7.2).
const DATA: u64 = 0;
const HEADERS: u64 = 1;

/// A client that trusts one authority.
pub struct Client {
    roots: Arc<RootCertStore>,
}

impl Client {
    pub fn new(authority: &Authority) -> Self {
        Self {
            roots: Arc::new(authority.roots()),
        }
    }

    /// Send `query` over `over` from the address `client`, and give the message that comes back.
    pub fn ask(
        &self,
        over: Over,
        client: Ipv4Addr,
        server: SocketAddr,
        query: &[u8],
        deadline: Instant,
    ) -> Result<Vec<u8>> {
        match over {
            Over::Tls => exchange(&mut self.tls(b"dot", client, server, deadline)?, query),
            Over::Https => post(self.tls(b"http/1.1", client, server, deadline)?, query),
            Over::Quic => {
                let stream = self.quic(b"doq", client, server, &framed(query)?, deadline)?;
                match stream.split_first_chunk() {
                    Some((length, answer))
                        if usize::from(u16::from_be_bytes(*length)) == answer.len() =>
                    {
                        Ok(answer.to_vec())
                    }
                    _ => Err(Error::other("the stream does not hold one message")),
                }
            }
            Over::Http3 => {
                let path = format!("{PATH}?dns={}", URL_SAFE_NO_PAD.encode(query));
                self.get(client, server, &path, deadline)
            }
            Over::Udp | Over::Tcp => Err(Error::other("a plain transport")),
        }
    }

    /// The body of `GET path` over HTTP/3, whose status must be 200.
    pub fn get(
        &self,
        client: Ipv4Addr,
        server: SocketAddr,
        path: &str,
        deadline: Instant,
    ) -> Result<Vec<u8>> {
        let answer = self.quic(b"h3", client, server, &get_frame(path), deadline)?;
        body_of(&answer).ok_or_else(|| Error::other(format!("no answer with a 200: {answer:?}")))
    }

    fn config(&self, alpn: &[u8]) -> Result<ClientConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(Error::other)?
            .with_root_certificates(Arc::clone(&self.roots))
            .with_no_client_auth();
        config.alpn_protocols = vec![alpn.to_vec()];
        Ok(config)
    }

    /// A connection whose handshake is over and in which the server chose `alpn`.
    fn tls(
        &self,
        alpn: &[u8],
        client: Ipv4Addr,
        server: SocketAddr,
        deadline: Instant,
    ) -> Result<StreamOwned<ClientConnection, Timed>> {
        let host = ServerName::try_from(HOST).map_err(Error::other)?;
        let mut connection =
            ClientConnection::new(Arc::new(self.config(alpn)?), host).map_err(Error::other)?;
        let mut stream = Timed::connect(client, server, deadline)?;
        while connection.is_handshaking() {
            connection.complete_io(&mut stream)?;
        }
        // A server that chooses no protocol still ends the handshake of TLS (RFC 7301 section 3.2).
        if connection.alpn_protocol() != Some(alpn) {
            return Err(Error::other("the server did not choose the protocol"));
        }
        Ok(StreamOwned::new(connection, stream))
    }

    /// Send `request` on a stream of its own over QUIC, and give all that comes back on it.
    fn quic(
        &self,
        alpn: &[u8],
        client: Ipv4Addr,
        server: SocketAddr,
        request: &[u8],
        deadline: Instant,
    ) -> Result<Vec<u8>> {
        let crypto = QuicClientConfig::try_from(self.config(alpn)?).map_err(Error::other)?;
        let config = quinn::ClientConfig::new(Arc::new(crypto));
        in_time(deadline, async {
            let endpoint = quinn::Endpoint::client((client, 0).into())?;
            let connection = endpoint
                .connect_with(config, server, HOST)
                .map_err(Error::other)?
                .await?;
            let (mut send, mut receive) = connection.open_bi().await?;
            send.write_all(request).await?;
            send.finish().map_err(Error::other)?;
            let answer = receive.read_to_end(LARGEST).await.map_err(Error::other)?;
            connection.close(0u8.into(), b"");
            Ok(answer)
        })
    }
}

/// The body of the answer to a POST of `query` on `stream`. The status must be 200, and the body a
/// DNS message.
fn post(stream: StreamOwned<ClientConnection, Timed>, query: &[u8]) -> Result<Vec<u8>> {
    let mut stream = BufReader::new(stream);
    let head = format!(
        "POST {PATH} HTTP/1.1\r\nHost: {HOST}\r\nContent-Type: {DNS_MESSAGE}\r\n\
         Accept: {DNS_MESSAGE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        query.len()
    );
    let writer = stream.get_mut();
    writer.write_all(&[head.as_bytes(), query].concat())?;
    writer.flush()?;
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") && stream.read_line(&mut head)? > 0 {}
    let field = |wanted: &str| {
        head.lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
            .map(|(_, value)| value.trim())
    };
    let whole = head.starts_with("HTTP/1.1 200 ") && field("content-type") == Some(DNS_MESSAGE);
    match field("content-length").and_then(|length| length.parse().ok()) {
        Some(length) if whole => {
            let mut answer = vec![0u8; length];
            stream.read_exact(&mut answer)?;
            Ok(answer)
        }
        _ => Err(Error::other(format!("no DNS message with a 200: {head}"))),
    }
}

/// The HEADERS frame of `GET path`. Each field is a literal with a literal name, so it needs no
/// table of QPACK (RFC 9204 section 4.5.6).
fn get_frame(path: &str) -> Vec<u8> {
    let mut section = vec![0, 0];
    for (name, value) in [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", HOST),
        (":path", path),
    ] {
        prefixed(&mut section, 0x20, 3, name.len());
        section.extend_from_slice(name.as_bytes());
        prefixed(&mut section, 0, 7, value.len());
        section.extend_from_slice(value.as_bytes());
    }
    // The kind HEADERS, and a length of QUIC in two octets, which holds up to 16,383 (RFC 9000
    // section 16).
    let length = u16::try_from(section.len()).expect("a short request") | 0x4000;
    let mut frame = vec![1];
    frame.extend(length.to_be_bytes());
    frame.extend(section);
    frame
}

/// Put `value` after the flags `first` as an integer with a prefix of `bits` bits (RFC 7541 section
/// 5.1).
fn prefixed(out: &mut Vec<u8>, first: u8, bits: u32, value: usize) {
    let octet = |value: usize| u8::try_from(value).expect("one octet");
    let most = (1 << bits) - 1;
    if value < most {
        out.push(first | octet(value));
        return;
    }
    out.push(first | octet(most));
    let mut rest = value - most;
    while rest >= 128 {
        out.push(octet(rest % 128) | 0x80);
        rest /= 128;
    }
    out.push(octet(rest));
}

/// The body in the frames of `stream`, where its head says status 200. The server writes that
/// status as entry 25 of the static table of QPACK (RFC 9204 appendix A), after the two octets of
/// the prefix.
fn body_of(mut stream: &[u8]) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    let mut answered = false;
    while !stream.is_empty() {
        let kind = integer(&mut stream)?;
        let length = usize::try_from(integer(&mut stream)?).ok()?;
        let (frame, rest) = stream.split_at_checked(length)?;
        stream = rest;
        match kind {
            HEADERS if !answered => answered = frame.get(2) == Some(&(0xc0 | 25)),
            DATA => body.extend_from_slice(frame),
            _ => {}
        }
    }
    answered.then_some(body)
}

/// Take an integer of QUIC off the front of `bytes`. Its first two bits say how many octets it has
/// (RFC 9000 section 16).
fn integer(bytes: &mut &[u8]) -> Option<u64> {
    let first = *bytes.first()?;
    let (octets, rest) = bytes.split_at_checked(1 << (first >> 6))?;
    *bytes = rest;
    let start = u64::from(first & 0x3f);
    let more = octets[1..].iter();
    Some(more.fold(start, |sum, &octet| (sum << 8) | u64::from(octet)))
}
