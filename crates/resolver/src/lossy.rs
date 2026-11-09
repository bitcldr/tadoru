//! A server for tests behind a path that drops fragments, over UDP and TCP on one port.
//!
//! Each reply comes from a script. Over UDP the path decides what arrives: a reply larger than
//! the size the query offered goes back cut, with TC set and nothing in it, as a server cuts it.
//! A reply that fits the offer but is larger than the path carries is lost, as its fragments would
//! be. Every other reply arrives. Over TCP every reply arrives whole, after the first
//! `silent_streams` connections, which get nothing. Each query is recorded with its transport, its
//! offer and its bits, so a test reads what each query offered (task 9b of
//! `11-console-parity/06-transport-settings.md`).

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use dns_proto::{Class, Message, RData, Record, Ttl};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

pub(crate) use crate::scripted::Over;

/// One query, as the server read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Asked {
    pub(crate) over: Over,
    /// The size its OPT record offered, or `None` where it carried none.
    pub(crate) offer: Option<u16>,
    pub(crate) dnssec_ok: bool,
    pub(crate) checking_disabled: bool,
    pub(crate) client_subnet: bool,
}

/// What the server answers to one query, before the path has its say.
pub(crate) type Script = dyn Fn(&Message<'_>) -> Message<'static> + Send + Sync;

/// A server on one loopback port, behind a path that carries datagrams of `path` bytes at most.
pub(crate) struct Lossy {
    pub(crate) address: SocketAddr,
    asked: Arc<Mutex<Vec<Asked>>>,
    tasks: [tokio::task::JoinHandle<()>; 2],
}

impl Lossy {
    /// A server that answers every question with `records` A records, behind a path of `path`
    /// bytes. 120 records make an answer of about 2000 bytes.
    pub(crate) async fn answering(path: usize, records: usize) -> Self {
        Self::serve(path, 0, Box::new(move |query| many(query, records))).await
    }

    /// A server that answers by `script`, behind a path of `path` bytes, whose first
    /// `silent_streams` TCP connections get nothing.
    pub(crate) async fn serve(path: usize, silent_streams: usize, script: Box<Script>) -> Self {
        let script: Arc<Script> = Arc::from(script);
        let (socket, listener) = 'pair: {
            for _ in 0..20 {
                let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let port = socket.local_addr().unwrap().port();
                if let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
                    break 'pair (socket, listener);
                }
            }
            panic!("no port was free for both UDP and TCP");
        };
        let address = socket.local_addr().unwrap();
        let asked: Arc<Mutex<Vec<Asked>>> = Arc::default();
        let (noting, datagrams) = (Arc::clone(&asked), Arc::clone(&script));
        let udp = tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let Ok(query) = Message::parse(&buffer[..len]) else {
                    continue;
                };
                noting.lock().unwrap().push(asked_of(&query, Over::Udp));
                let whole = wire(&datagrams(&query));
                let offer = query
                    .edns
                    .as_ref()
                    .map_or(512, |edns| usize::from(edns.payload_size.max(512)));
                let reply = match whole.len() {
                    len if len > offer => {
                        let mut cut = Message::response_to(&query, 1232).into_owned();
                        cut.flags = cut.flags.with_truncated(true);
                        wire(&cut)
                    }
                    // The fragments of the reply are lost on the way.
                    len if len > path => continue,
                    _ => whole,
                };
                let _ = socket.send_to(&reply, from).await;
            }
        });
        let streams = Arc::new(AtomicUsize::new(0));
        let noted = Arc::clone(&asked);
        let tcp = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (noting, script) = (Arc::clone(&noted), Arc::clone(&script));
                let held = streams.fetch_add(1, Ordering::SeqCst) < silent_streams;
                tokio::spawn(async move {
                    loop {
                        let mut prefix = [0u8; 2];
                        if stream.read_exact(&mut prefix).await.is_err() {
                            return;
                        }
                        let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                        if stream.read_exact(&mut body).await.is_err() {
                            return;
                        }
                        let Ok(query) = Message::parse(&body) else {
                            return;
                        };
                        noting.lock().unwrap().push(asked_of(&query, Over::Tcp));
                        if held {
                            continue;
                        }
                        let reply = wire(&script(&query));
                        let length = u16::try_from(reply.len()).unwrap();
                        let _ = stream.write_all(&length.to_be_bytes()).await;
                        let _ = stream.write_all(&reply).await;
                    }
                });
            }
        });
        Self {
            address,
            asked,
            tasks: [udp, tcp],
        }
    }

    /// Every query the server read, in order.
    pub(crate) fn asked(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }

    /// What each query over `over` offered, in order.
    pub(crate) fn offers(&self, over: Over) -> Vec<Option<u16>> {
        self.asked()
            .into_iter()
            .filter(|asked| asked.over == over)
            .map(|asked| asked.offer)
            .collect()
    }
}

impl Drop for Lossy {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// An answer to `query` with `count` A records, in the order of their addresses.
pub(crate) fn many(query: &Message<'_>, count: usize) -> Message<'static> {
    let mut reply = Message::response_to(query, 1232).into_owned();
    for at in 0..count {
        let [_, _, high, low] = u32::try_from(at).unwrap().to_be_bytes();
        reply.answers.push(Record::new(
            query.questions[0].name.clone().into_owned(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A(Ipv4Addr::new(192, 0, high, low)),
        ));
    }
    reply
}

fn wire(message: &Message<'_>) -> Vec<u8> {
    let mut bytes = Vec::new();
    message.write(&mut bytes).unwrap();
    bytes
}

fn asked_of(query: &Message<'_>, over: Over) -> Asked {
    let edns = query.edns.as_ref();
    Asked {
        over,
        offer: edns.map(|edns| edns.payload_size),
        dnssec_ok: edns.is_some_and(|edns| edns.dnssec_ok),
        checking_disabled: query.flags.checking_disabled(),
        client_subnet: edns.is_some_and(|edns| edns.client_subnet().is_some()),
    }
}
