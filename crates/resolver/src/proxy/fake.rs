//! A fake SOCKS5 proxy and a fake HTTP proxy on loopback, for the tests of a connection through a
//! proxy. Each maps every destination that it is asked for to one origin on loopback, records what
//! it was asked, and then copies both ways.
//!
//! A user and a password that a fake reads are kept as [`Redacted`], whose `Debug` prints neither,
//! so a failed assert prints no part of a credential (plan review PR-P-008).

use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

/// Bytes of a credential that the fake read. Its `Debug` prints `<redacted>`. A test compares it
/// with [`Redacted::is`], which prints nothing.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Redacted(Vec<u8>);

impl Redacted {
    pub(crate) fn is(&self, text: &str) -> bool {
        self.0 == text.as_bytes()
    }
}

impl fmt::Debug for Redacted {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("<redacted>")
    }
}

/// What the fake read of one connection.
#[derive(Debug, Clone, Default)]
pub(crate) struct Asked {
    /// The address of the client's end of the socket to the proxy.
    pub(crate) from: Option<SocketAddr>,
    /// The user and the password of RFC 1929, or of Basic.
    pub(crate) login: Option<(Redacted, Redacted)>,
    /// SOCKS5: ATYP of `CONNECT`, 1, 3 or 4.
    pub(crate) kind: Option<u8>,
    /// SOCKS5: the address of `CONNECT`, as its bytes: four, sixteen, or the bytes of a name.
    pub(crate) address: Vec<u8>,
    /// SOCKS5: the port of `CONNECT`.
    pub(crate) port: u16,
    /// HTTP: the request line, such as `CONNECT 192.0.2.1:853 HTTP/1.1`.
    pub(crate) line: String,
    /// HTTP: the whole head, with its fields, but for `Proxy-Authorization`.
    pub(crate) head: String,
    /// HTTP: the value of `Proxy-Authorization`, such as `Basic dXNlcjpwYXNz`.
    pub(crate) authorization: Option<Redacted>,
}

/// How the fake answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    /// It opens the tunnel to the origin.
    Tunnel,
    /// SOCKS5: it refuses `CONNECT` with this reply code. HTTP: with this status.
    Refuse(u16),
    /// It refuses the login: SOCKS5 status 1, or HTTP 407.
    RefuseLogin,
    /// It reads the method offer and never answers.
    Silent,
}

/// A fake proxy on loopback.
pub(crate) struct Fake {
    pub(crate) address: SocketAddr,
    asked: Arc<Mutex<Vec<Asked>>>,
    /// One permit for each request that the fake read whole, before it answers it.
    pub(crate) heard: Arc<Semaphore>,
    /// One permit for each answer that the fake wrote.
    pub(crate) answered: Arc<Semaphore>,
}

impl Fake {
    /// A SOCKS5 proxy that answers `answer` and tunnels to `origin`, after `delay`.
    pub(crate) async fn socks(origin: SocketAddr, answer: Answer, delay: Duration) -> Self {
        Self::start(origin, answer, delay, None, Kind::Socks).await
    }

    /// A SOCKS5 proxy whose answers wait at `gate`, a permit for each.
    pub(crate) async fn socks_held(origin: SocketAddr, gate: Arc<Semaphore>) -> Self {
        Self::start(
            origin,
            Answer::Tunnel,
            Duration::ZERO,
            Some(gate),
            Kind::Socks,
        )
        .await
    }

    /// An HTTP proxy that answers `answer` and tunnels to `origin`.
    pub(crate) async fn http(origin: SocketAddr, answer: Answer) -> Self {
        Self::start(origin, answer, Duration::ZERO, None, Kind::Http).await
    }

    async fn start(
        origin: SocketAddr,
        answer: Answer,
        delay: Duration,
        gate: Option<Arc<Semaphore>>,
        kind: Kind,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let heard = Arc::new(Semaphore::new(0));
        let answered = Arc::new(Semaphore::new(0));
        let fake = Self {
            address,
            asked: Arc::clone(&asked),
            heard: Arc::clone(&heard),
            answered: Arc::clone(&answered),
        };
        tokio::spawn(async move {
            while let Ok((client, from)) = listener.accept().await {
                let (asked, heard, answered, gate) = (
                    Arc::clone(&asked),
                    Arc::clone(&heard),
                    Arc::clone(&answered),
                    gate.clone(),
                );
                tokio::spawn(async move {
                    let at = {
                        let mut asked = asked.lock().unwrap();
                        asked.push(Asked {
                            from: Some(from),
                            ..Asked::default()
                        });
                        asked.len() - 1
                    };
                    let served = Served {
                        asked,
                        at,
                        heard,
                        answered,
                        gate,
                        delay,
                        answer,
                    };
                    let _ = match kind {
                        Kind::Socks => served.socks(client, origin).await,
                        Kind::Http => served.http(client, origin).await,
                    };
                });
            }
        });
        fake
    }

    /// What the fake read of each connection, in the order it accepted them.
    pub(crate) fn asked(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }

    /// How many connections it accepted.
    pub(crate) fn accepted(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

#[derive(Debug, Clone, Copy)]
enum Kind {
    Socks,
    Http,
}

/// One connection that the fake serves.
struct Served {
    asked: Arc<Mutex<Vec<Asked>>>,
    at: usize,
    heard: Arc<Semaphore>,
    answered: Arc<Semaphore>,
    gate: Option<Arc<Semaphore>>,
    delay: Duration,
    answer: Answer,
}

impl Served {
    fn note(&self, change: impl FnOnce(&mut Asked)) {
        change(&mut self.asked.lock().unwrap()[self.at]);
    }

    /// Wait for the gate and the delay, the moment before an answer.
    async fn hold(&self) {
        self.heard.add_permits(1);
        if let Some(gate) = &self.gate
            && let Ok(permit) = gate.acquire().await
        {
            permit.forget();
        }
        tokio::time::sleep(self.delay).await;
    }

    async fn socks(self, mut client: TcpStream, origin: SocketAddr) -> std::io::Result<()> {
        let mut head = [0u8; 2];
        client.read_exact(&mut head).await?;
        let mut methods = vec![0u8; usize::from(head[1])];
        client.read_exact(&mut methods).await?;
        if self.answer == Answer::Silent {
            self.heard.add_permits(1);
            std::future::pending::<()>().await;
        }
        let method = methods[0];
        client.write_all(&[5, method]).await?;
        if method == 2 {
            let mut version = [0u8; 2];
            client.read_exact(&mut version).await?;
            let mut user = vec![0u8; usize::from(version[1])];
            client.read_exact(&mut user).await?;
            let mut length = [0u8; 1];
            client.read_exact(&mut length).await?;
            let mut password = vec![0u8; usize::from(length[0])];
            client.read_exact(&mut password).await?;
            self.note(|asked| asked.login = Some((Redacted(user), Redacted(password))));
            if self.answer == Answer::RefuseLogin {
                client.write_all(&[1, 1]).await?;
                self.answered.add_permits(1);
                return Ok(());
            }
            client.write_all(&[1, 0]).await?;
        }
        let mut request = [0u8; 4];
        client.read_exact(&mut request).await?;
        let kind = request[3];
        let address = match kind {
            1 => {
                let mut four = vec![0u8; 4];
                client.read_exact(&mut four).await?;
                four
            }
            4 => {
                let mut sixteen = vec![0u8; 16];
                client.read_exact(&mut sixteen).await?;
                sixteen
            }
            _ => {
                let mut length = [0u8; 1];
                client.read_exact(&mut length).await?;
                let mut name = vec![0u8; usize::from(length[0])];
                client.read_exact(&mut name).await?;
                name
            }
        };
        let mut port = [0u8; 2];
        client.read_exact(&mut port).await?;
        self.note(|asked| {
            asked.kind = Some(kind);
            asked.address = address;
            asked.port = u16::from_be_bytes(port);
        });
        self.hold().await;
        if let Answer::Refuse(code) = self.answer {
            let code = u8::try_from(code).unwrap_or(1);
            client.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            self.answered.add_permits(1);
            return Ok(());
        }
        let mut upstream = TcpStream::connect(origin).await?;
        client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
        self.answered.add_permits(1);
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        Ok(())
    }

    async fn http(self, mut client: TcpStream, origin: SocketAddr) -> std::io::Result<()> {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
            client.read_exact(&mut byte).await?;
            head.push(byte[0]);
        }
        let text = String::from_utf8_lossy(&head).into_owned();
        let line = text.lines().next().unwrap_or_default().to_owned();
        let mut kept = String::new();
        let mut authorization = None;
        for field in text.split_inclusive("\r\n") {
            match field.split_once(':') {
                Some((name, value)) if name.eq_ignore_ascii_case("proxy-authorization") => {
                    authorization = Some(Redacted(value.trim().as_bytes().to_vec()));
                }
                _ => kept.push_str(field),
            }
        }
        self.note(|asked| {
            asked.line = line;
            asked.head = kept;
            asked.authorization = authorization;
        });
        self.hold().await;
        match self.answer {
            Answer::Refuse(code) => {
                let reply = format!("HTTP/1.1 {code} Refused\r\ncontent-length: 0\r\n\r\n");
                client.write_all(reply.as_bytes()).await?;
                self.answered.add_permits(1);
                Ok(())
            }
            Answer::RefuseLogin => {
                client
                    .write_all(b"HTTP/1.1 407 Who\r\ncontent-length: 0\r\n\r\n")
                    .await?;
                self.answered.add_permits(1);
                Ok(())
            }
            Answer::Silent => std::future::pending().await,
            Answer::Tunnel => {
                let mut upstream = TcpStream::connect(origin).await?;
                client
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await?;
                self.answered.add_permits(1);
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                Ok(())
            }
        }
    }
}
