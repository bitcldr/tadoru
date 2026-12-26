//! A primary on loopback for the tests of the refresh task: the SOA over UDP, and AXFR and IXFR
//! over TCP on the same port, for each zone that it serves. Each zone of it holds its SOA, its NS,
//! the address of `ns`, and `www` at an address that follows the serial, so one serial names the
//! same records unless a test gives `www` another. A zone can hold a ZONEMD record at its apex
//! too. The differences of an IXFR never touch it, so a copy that an IXFR gives holds the ZONEMD
//! of the serial before.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use dns_proto::{
    Class, Edns, Expire, ExtendedError, InfoCode, Message, Name, RData, Rcode, Record, RecordType,
    Serial, Soa, Ttl,
};
use tadoru_core::tsig::{Judged, Replays, Signed, judge};
use tadoru_core::{Transport, TsigKeys};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;
use zone::zonemd::HashAlgorithm;

pub(super) fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// How the primary answers IXFR for a zone.
#[derive(Debug, Clone)]
pub(super) enum Ixfr {
    /// The whole zone, as an answer to AXFR.
    Whole,
    /// Its SOA at this serial alone.
    Alone(u32),
    /// The differences, each from a serial to the next, from the serial of the query.
    Differences(Vec<(u32, u32)>),
    /// One difference from the serial of the query to the serial of the zone, which deletes `www`
    /// at this serial, so it does not apply where the copy holds another.
    Deleting(u32),
    /// A first message that starts the differences, then a message with REFUSED.
    RefusedLater,
}

/// The ZONEMD record at the apex of a zone of the primary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Digest {
    /// No ZONEMD record.
    None,
    /// A record of the scheme SIMPLE and this algorithm, whose digest matches the records.
    Good(HashAlgorithm),
    /// A record of SIMPLE and SHA-384 whose digest has one octet changed.
    Wrong,
    /// A record of the private scheme 241, which this server cannot verify.
    Private,
}

/// What the primary serves for one zone.
#[derive(Debug, Clone)]
pub(super) struct Served {
    pub(super) serial: u32,
    /// The refresh, the retry and the expire of its SOA.
    pub(super) timers: (u32, u32, u32),
    /// The serial of the answer to the SOA query, where it is not the serial of the zone.
    pub(super) answers: Option<u32>,
    /// The seconds of EDNS EXPIRE in each answer to a query with an OPT record.
    pub(super) expire: Option<u32>,
    pub(super) ixfr: Ixfr,
    /// No answer to the SOA query.
    pub(super) silent: bool,
    /// REFUSED to each query.
    pub(super) refused: bool,
    /// REFUSED to the SOA query alone.
    pub(super) soa_refused: bool,
    /// The Extended DNS Error of each refusal of the SOA query and of each code of IXFR, with its
    /// text, where one is set.
    pub(super) extended: Option<(u16, &'static str)>,
    /// The connection of a stream other than TCP closes after the answer to a query of this type.
    pub(super) closes_after: Option<RecordType>,
    /// The code of each answer to IXFR, with no record, where one is set.
    pub(super) ixfr_code: Option<Rcode>,
    /// The ZONEMD record of the apex.
    pub(super) zonemd: Digest,
    /// The serial whose address `www` takes in a whole zone, where it is not the serial of the
    /// zone: other records at the same serial.
    pub(super) www: Option<u32>,
    /// A whole zone carries an address outside the zone too, which the reader refuses.
    pub(super) outside: bool,
    /// The records of the zone after its SOA, in place of those of every zone, sent in messages
    /// of a count of records each, as a catalog zone of a test holds them.
    pub(super) content: Option<Arc<Content>>,
}

/// The records of a zone that a test gives, and how many go in one message.
#[derive(Debug)]
pub(super) struct Content {
    pub(super) records: Vec<Record<'static>>,
    pub(super) per_message: usize,
    /// The answer to IXFR from this serial: the records that it deletes and those that it adds.
    pub(super) ixfr: Option<(u32, Vec<Record<'static>>, Vec<Record<'static>>)>,
}

impl Served {
    pub(super) fn at(serial: u32) -> Self {
        Self {
            serial,
            timers: (3600, 600, 7200),
            answers: None,
            expire: None,
            ixfr: Ixfr::Whole,
            silent: false,
            refused: false,
            soa_refused: false,
            extended: None,
            closes_after: None,
            ixfr_code: None,
            zonemd: Digest::None,
            www: None,
            outside: false,
            content: None,
        }
    }
}

/// The SOA record of `apex` at `serial` with `timers`.
pub(super) fn soa(
    apex: &Name<'static>,
    serial: u32,
    (refresh, retry, expire): (u32, u32, u32),
) -> Record<'static> {
    let data = Soa {
        mname: name(&format!("ns.{apex}")),
        rname: name(&format!("admin.{apex}")),
        serial: Serial::new(serial),
        refresh,
        retry,
        expire,
        minimum: 300,
    };
    Record::new(
        apex.clone(),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Soa(data),
    )
}

/// The address of `www` at `serial`.
fn www(apex: &Name<'static>, serial: u32) -> Record<'static> {
    let last = u8::try_from(serial % 200).unwrap() + 1;
    Record::new(
        name(&format!("www.{apex}")),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A(Ipv4Addr::new(192, 0, 2, last)),
    )
}

/// The records of `apex` at `serial` after its SOA.
pub(super) fn records(apex: &Name<'static>, serial: u32) -> Vec<Record<'static>> {
    vec![
        Record::new(
            apex.clone(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Ns(name(&format!("ns.{apex}"))),
        ),
        Record::new(
            name(&format!("ns.{apex}")),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A(Ipv4Addr::new(192, 0, 2, 250)),
        ),
        www(apex, serial),
    ]
}

/// The ZONEMD record of `apex` at `serial` by `digest`, over its SOA with `timers` and its records.
fn zonemd_of(
    apex: &Name<'static>,
    serial: u32,
    timers: (u32, u32, u32),
    digest: Digest,
) -> Option<Record<'static>> {
    let mut zone = records(apex, serial);
    zone.push(soa(apex, serial, timers));
    zonemd(apex, serial, &zone, digest)
}

/// The ZONEMD record of `apex` at `serial` by `digest`, over the records of `zone`.
pub(super) fn zonemd(
    apex: &Name<'static>,
    serial: u32,
    zone: &[Record<'static>],
    digest: Digest,
) -> Option<Record<'static>> {
    let (scheme, algorithm, wrong) = match digest {
        Digest::None => return None,
        Digest::Good(algorithm) => (1, algorithm, false),
        Digest::Wrong => (1, HashAlgorithm::Sha384, true),
        Digest::Private => (241, HashAlgorithm::Sha384, false),
    };
    let mut hash = zone::zonemd::simple_digest(apex, zone, algorithm);
    if wrong {
        hash[0] ^= 1;
    }
    let mut data = serial.to_be_bytes().to_vec();
    data.extend_from_slice(&[scheme, algorithm.value()]);
    data.extend(hash);
    let rdata = RData::parse(&data, RecordType::ZONEMD, 0..data.len())
        .unwrap()
        .into_owned();
    Some(Record::new(
        apex.clone(),
        Class::IN,
        Ttl::new(300).unwrap(),
        rdata,
    ))
}

/// The places of the gate of the transfers, which a test can take all of to hold them.
pub(super) const GATE: u32 = 1024;

/// How the primary signs the answer to a query that its key set judged signed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Answer {
    /// Each answer, and each message of a transfer, signed as a server signs them.
    #[default]
    Signed,
    /// No record on any answer.
    Unsigned,
    /// Signed, with one octet of the MAC of the answer, or of the first message, changed.
    BadMac,
    /// The answers over UDP signed, and the messages over TCP with no record.
    UnsignedOverTcp,
}

/// The TSIG side of the primary, where a test gives it keys: each query meets `judge` with
/// `keys` at its wall clock moved by `ahead` seconds.
#[derive(Debug, Default)]
pub(super) struct Tsig {
    pub(super) keys: TsigKeys,
    pub(super) answer: Answer,
    pub(super) ahead: u64,
    /// The primary drops each query with no TSIG record, as a primary that asks for the key does.
    pub(super) drops_unsigned: bool,
    /// Whether each query carried a TSIG record, in the order that the primary took them, before
    /// it answered or dropped them.
    pub(super) signed: Vec<bool>,
    /// The key set of the server under test, which the primary empties once it answered a signed
    /// SOA query, so a test changes the set between the check of a try and its transfer.
    pub(super) empties_after_soa: Option<Arc<arc_swap::ArcSwap<TsigKeys>>>,
}

/// What the primary does with one query.
enum Met {
    /// An unsigned query, which the primary answers as it does with no keys.
    Plain(Message<'static>),
    /// A query that the key set judged signed, without its record.
    Signed(Box<Signed>, Message<'static>),
    /// The refusal of the check of its record.
    Refused(Vec<u8>),
    /// No answer.
    Dropped,
}

/// What the primary answers to one query on a stream.
pub(super) enum Streamed {
    /// The messages of the answer, each without its length.
    Frames(Vec<Vec<u8>>),
    /// The refusal of the check of its TSIG record, after which the primary closes.
    Refused(Vec<u8>),
    /// No answer, and a close.
    Dropped,
}

/// A query that the primary took: its transport, its type, and its apex.
pub(super) type Asked = (&'static str, RecordType, String);

/// The primary, and what the tests read of it.
#[derive(Clone)]
pub(super) struct Primary {
    pub(super) address: SocketAddr,
    pub(super) zones: Arc<Mutex<BTreeMap<String, Served>>>,
    pub(super) asked: Arc<Mutex<Vec<Asked>>>,
    /// The transfers that run now, and the most that ran at once.
    pub(super) open: Arc<AtomicUsize>,
    pub(super) most: Arc<AtomicUsize>,
    /// Each transfer waits for a place of this before it answers.
    pub(super) gate: Arc<Semaphore>,
    /// The octets of the messages of the transfers that went out, without the length of two
    /// octets before each.
    pub(super) sent: Arc<AtomicUsize>,
    /// The TSIG side, where a test gave the primary keys.
    pub(super) tsig: Arc<Mutex<Option<Tsig>>>,
    /// The peer of each TCP connection that the primary accepted, a query on it or not, in the
    /// order of its accepts.
    accepted: Arc<Mutex<Vec<SocketAddr>>>,
}

impl Primary {
    /// A primary on a port of 127.0.0.1 that serves `zones`, each by its apex with no final dot.
    pub(super) async fn new(zones: &[(&str, Served)]) -> Self {
        Self::at(Ipv4Addr::LOCALHOST, zones).await
    }

    /// A primary on a port of the loopback address `ip`, as [`Primary::new`].
    pub(super) async fn at(ip: Ipv4Addr, zones: &[(&str, Served)]) -> Self {
        let (udp, tcp) = loop {
            let tcp = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
            let port = tcp.local_addr().unwrap().port();
            if let Ok(udp) = tokio::net::UdpSocket::bind((ip, port)).await {
                break (udp, tcp);
            }
        };
        let primary = Self {
            address: tcp.local_addr().unwrap(),
            zones: Arc::new(Mutex::new(
                zones
                    .iter()
                    .map(|(apex, served)| ((*apex).to_owned(), served.clone()))
                    .collect(),
            )),
            asked: Arc::default(),
            open: Arc::default(),
            most: Arc::default(),
            gate: Arc::new(Semaphore::new(GATE as usize)),
            sent: Arc::default(),
            tsig: Arc::default(),
            accepted: Arc::default(),
        };
        let answering = primary.clone();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((length, sender)) = udp.recv_from(&mut buffer).await {
                let reply = match answering.met(&buffer[..length], Transport::Udp) {
                    Met::Plain(query) => answering.soa_answer(&query, "udp"),
                    Met::Signed(signed, query) => {
                        let reply = answering
                            .soa_answer(&query, "udp")
                            .map(|reply| answering.sealed(&signed, reply));
                        answering.empty_after_soa();
                        reply
                    }
                    Met::Refused(refusal) => Some(refusal),
                    Met::Dropped => None,
                };
                if let Some(reply) = reply {
                    let _ = udp.send_to(&reply, sender).await;
                }
            }
        });
        let transferring = primary.clone();
        tokio::spawn(async move {
            while let Ok((stream, peer)) = tcp.accept().await {
                transferring.accepted.lock().unwrap().push(peer);
                tokio::spawn(transferring.clone().transfer(stream));
            }
        });
        primary
    }

    /// The TCP connections that the primary accepted before a control connection that this call
    /// makes now. The listener takes the connections of its queue in the order that they came, so
    /// each connect that ended before this call counts, also one that the accept loop had not taken
    /// yet. The control closes with nothing on it, and its transfer ends at its first read. Its
    /// connect blocks the thread, so the paused clock of a test does not move while it runs.
    #[cfg(debug_assertions)]
    pub(super) async fn accepts_before_a_control(&self) -> usize {
        let control = std::net::TcpStream::connect(self.address).unwrap();
        let mine = control.local_addr().unwrap();
        drop(control);
        let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            if let Some(before) = self
                .accepted
                .lock()
                .unwrap()
                .iter()
                .position(|peer| *peer == mine)
            {
                return before;
            }
            assert!(
                std::time::Instant::now() < end,
                "the primary took no control connection"
            );
            tokio::task::yield_now().await;
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// Change what the primary serves for `apex`.
    pub(super) fn set(&self, apex: &str, change: impl FnOnce(&mut Served)) {
        change(self.zones.lock().unwrap().get_mut(apex).unwrap());
    }

    /// The types of the queries over TCP, in order.
    pub(super) fn transfers(&self) -> Vec<RecordType> {
        self.asked
            .lock()
            .unwrap()
            .iter()
            .filter(|(over, _, _)| *over == "tcp")
            .map(|(_, qtype, _)| *qtype)
            .collect()
    }

    /// How many queries for `apex` came over TCP.
    #[cfg(debug_assertions)]
    pub(super) fn transfers_of(&self, apex: &str) -> usize {
        self.asked
            .lock()
            .unwrap()
            .iter()
            .filter(|(over, _, asked)| *over == "tcp" && asked == apex)
            .count()
    }

    /// The transport and the type of each query for `apex`, in order.
    pub(super) fn asked_of(&self, apex: &str) -> Vec<(&'static str, RecordType)> {
        self.asked
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, _, asked)| asked == apex)
            .map(|(over, qtype, _)| (*over, *qtype))
            .collect()
    }

    /// Give the primary keys: from now on, each query meets them.
    pub(super) fn keyed(&self, tsig: Tsig) {
        *self.tsig.lock().unwrap() = Some(tsig);
    }

    /// Change the TSIG side of the primary.
    pub(super) fn set_tsig(&self, change: impl FnOnce(&mut Tsig)) {
        change(self.tsig.lock().unwrap().as_mut().unwrap());
    }

    /// Whether each query carried a TSIG record, in order.
    pub(super) fn signed(&self) -> Vec<bool> {
        self.tsig
            .lock()
            .unwrap()
            .as_ref()
            .map_or_else(Vec::new, |tsig| tsig.signed.clone())
    }

    /// What the primary does with the query `wire`, which came over `transport`.
    fn met(&self, wire: &[u8], transport: Transport) -> Met {
        let mut tsig = self.tsig.lock().unwrap();
        let Some(tsig) = tsig.as_mut() else {
            return Met::Plain(Message::parse(wire).unwrap().into_owned());
        };
        let now = crate::secondary::tests::tsig::unix_now() + tsig.ahead;
        match judge(wire, &tsig.keys, &Replays::new(), transport, now) {
            Judged::Signed(signed) => {
                tsig.signed.push(true);
                let query = Message::parse(signed.request()).unwrap().into_owned();
                Met::Signed(Box::new(signed), query)
            }
            Judged::Unsigned => {
                tsig.signed.push(false);
                match tsig.drops_unsigned {
                    true => Met::Dropped,
                    false => Met::Plain(Message::parse(wire).unwrap().into_owned()),
                }
            }
            Judged::Refused(refusal) => {
                tsig.signed.push(true);
                let mut out = Vec::new();
                refusal.write(1232, &mut out).unwrap();
                Met::Refused(out)
            }
            Judged::Response | Judged::Foreign(_) => Met::Dropped,
        }
    }

    /// Empty the key set of the server under test, where a test asked for it.
    fn empty_after_soa(&self) {
        let set = self
            .tsig
            .lock()
            .unwrap()
            .as_mut()
            .and_then(|tsig| tsig.empties_after_soa.take());
        if let Some(set) = set {
            set.store(Arc::new(TsigKeys::new()));
        }
    }

    /// How the primary answers a signed query now.
    fn answer(&self) -> Answer {
        self.tsig
            .lock()
            .unwrap()
            .as_ref()
            .map_or(Answer::Unsigned, |tsig| tsig.answer)
    }

    /// `reply` to the query of `signed`, as [`Self::answer`] says.
    fn sealed(&self, signed: &Signed, mut reply: Vec<u8>) -> Vec<u8> {
        let answer = self.answer();
        if answer != Answer::Unsigned {
            signed
                .sign(&mut reply, crate::secondary::tests::tsig::unix_now())
                .unwrap();
        }
        if answer == Answer::BadMac {
            // The record ends with the Original ID, the Error and Other Len: 6 octets after the
            // MAC.
            let at = reply.len() - 7;
            reply[at] ^= 1;
        }
        reply
    }

    /// How many queries came, over both transports.
    pub(super) fn queries(&self) -> usize {
        self.asked.lock().unwrap().len()
    }

    /// The zone of the question of `query`, and the reply that carries the OPT record and the
    /// EDNS EXPIRE of the zone where the query has an OPT record.
    fn reply_to(&self, query: &Message<'static>) -> (Option<Served>, Message<'static>, String) {
        let question = query.questions[0].clone();
        let apex = question.name.to_string().trim_end_matches('.').to_owned();
        let served = self.zones.lock().unwrap().get(&apex).cloned();
        let mut reply = Message::response_to(query, 1232).into_owned();
        reply.flags = reply.flags.with_authoritative(true);
        reply.edns = query.edns.as_ref().map(|_| {
            Edns::new(1232).with_expire(
                served
                    .as_ref()
                    .and_then(|served| served.expire.map(Expire::Seconds)),
            )
        });
        (served, reply, apex)
    }

    /// The answer to the SOA query `query`, which came `over` a transport, or none where the zone
    /// is silent.
    fn soa_answer(&self, query: &Message<'static>, over: &'static str) -> Option<Vec<u8>> {
        let (served, mut reply, apex) = self.reply_to(query);
        self.asked
            .lock()
            .unwrap()
            .push((over, query.questions[0].qtype, apex.clone()));
        let served = served?;
        if served.silent {
            return None;
        }
        match served.refused || served.soa_refused {
            true => {
                reply.set_rcode(Rcode::REFUSED);
                extended(&mut reply, served.extended);
            }
            false => {
                let serial = served.answers.unwrap_or(served.serial);
                reply.answers.push(soa(&name(&apex), serial, served.timers));
            }
        }
        let mut wire = Vec::new();
        reply.write(&mut wire).unwrap();
        Some(wire)
    }

    /// Read one query from `stream`, and answer it.
    async fn transfer(self, mut stream: tokio::net::TcpStream) {
        let mut length = [0u8; 2];
        if stream.read_exact(&mut length).await.is_err() {
            return;
        }
        let mut wire = vec![0u8; usize::from(u16::from_be_bytes(length))];
        if stream.read_exact(&mut wire).await.is_err() {
            return;
        }
        let frames = match self.streamed(&wire, Transport::Tcp, "tcp") {
            Streamed::Frames(frames) => frames,
            Streamed::Refused(refusal) => {
                let mut framed = u16::try_from(refusal.len()).unwrap().to_be_bytes().to_vec();
                framed.extend(refusal);
                let _ = stream.write_all(&framed).await;
                let _ = stream.shutdown().await;
                return;
            }
            Streamed::Dropped => {
                let _ = stream.shutdown().await;
                return;
            }
        };
        let now = self.open.fetch_add(1, Ordering::SeqCst) + 1;
        self.most.fetch_max(now, Ordering::SeqCst);
        let _place = self.gate.acquire().await.unwrap();
        for out in frames {
            let mut framed = u16::try_from(out.len()).unwrap().to_be_bytes().to_vec();
            framed.extend(out);
            if stream.write_all(&framed).await.is_err() {
                break;
            }
            self.sent.fetch_add(framed.len() - 2, Ordering::SeqCst);
        }
        let _ = stream.shutdown().await;
        self.open.fetch_sub(1, Ordering::SeqCst);
    }

    /// Whether the connection of a stream other than TCP closes after its answer to the query
    /// `wire`.
    pub(super) fn closes_after(&self, wire: &[u8]) -> bool {
        let Ok(query) = Message::parse(wire) else {
            return false;
        };
        let Some(question) = query.questions.first() else {
            return false;
        };
        let apex = question.name.to_string().trim_end_matches('.').to_owned();
        let zones = self.zones.lock().unwrap();
        zones.get(&apex).and_then(|served| served.closes_after) == Some(question.qtype)
    }

    /// The answer to the query `wire` on a stream of `transport`, which the list of the queries
    /// names `over`. Over a stream other than TCP, the SOA query takes its answer there too.
    pub(super) fn streamed(
        &self,
        wire: &[u8],
        transport: Transport,
        over: &'static str,
    ) -> Streamed {
        let (query, signed) = match self.met(wire, transport) {
            Met::Plain(query) => (query, None),
            Met::Signed(signed, query) => (query, Some(signed)),
            Met::Refused(refusal) => return Streamed::Refused(refusal),
            Met::Dropped => return Streamed::Dropped,
        };
        if over != "tcp" && query.questions[0].qtype == RecordType::SOA {
            let Some(reply) = self.soa_answer(&query, over) else {
                return Streamed::Dropped;
            };
            let reply = match &signed {
                Some(signed) => self.sealed(signed, reply),
                None => reply,
            };
            return Streamed::Frames(vec![reply]);
        }
        let answer = self.answer();
        let mut signer = signed
            .as_ref()
            .filter(|_| !matches!(answer, Answer::Unsigned | Answer::UnsignedOverTcp))
            .map(|signed| signed.stream());
        let mut first = true;
        let mut seal = move |out: &mut Vec<u8>| {
            if let Some(signer) = signer.as_mut() {
                signer
                    .sign(out, crate::secondary::tests::tsig::unix_now())
                    .unwrap();
                if first && answer == Answer::BadMac {
                    let at = out.len() - 7;
                    out[at] ^= 1;
                }
            }
            first = false;
        };
        let (served, mut reply, apex) = self.reply_to(&query);
        let qtype = query.questions[0].qtype;
        self.asked.lock().unwrap().push((over, qtype, apex.clone()));
        let apex = name(&apex);
        let mut frames = Vec::new();
        if let Some(content) = served.as_ref().and_then(|served| served.content.clone()) {
            let served = served.unwrap_or_else(|| Served::at(0));
            let asked = query
                .authorities
                .first()
                .and_then(|record| match &record.rdata {
                    RData::Soa(soa) => Some(soa.serial.value()),
                    _ => None,
                });
            let top = soa(&apex, served.serial, served.timers);
            let mut answers = vec![top.clone()];
            match &content.ixfr {
                Some((from, deleted, added))
                    if qtype == RecordType::IXFR && asked == Some(*from) =>
                {
                    answers.push(soa(&apex, *from, served.timers));
                    answers.extend(deleted.iter().cloned());
                    answers.push(top.clone());
                    answers.extend(added.iter().cloned());
                }
                _ => answers.extend(content.records.iter().cloned()),
            }
            answers.push(top);
            for chunk in answers.chunks(content.per_message.max(1)) {
                let mut message = reply.clone();
                message.answers = chunk.to_vec();
                let mut out = Vec::new();
                message.write(&mut out).unwrap();
                seal(&mut out);
                frames.push(out);
            }
            return Streamed::Frames(frames);
        }
        match served {
            Some(served) if !served.refused => {
                let whole = |reply: &mut Message<'static>| {
                    reply.answers.push(soa(&apex, served.serial, served.timers));
                    let www_at = served.www.unwrap_or(served.serial);
                    reply.answers.extend(records(&apex, www_at));
                    reply.answers.extend(zonemd_of(
                        &apex,
                        served.serial,
                        served.timers,
                        served.zonemd,
                    ));
                    if served.outside {
                        reply.answers.push(www(&name("other.test"), served.serial));
                    }
                    reply.answers.push(soa(&apex, served.serial, served.timers));
                };
                let asked = query
                    .authorities
                    .first()
                    .and_then(|record| match &record.rdata {
                        RData::Soa(soa) => Some(soa.serial.value()),
                        _ => None,
                    });
                match (qtype, &served.ixfr) {
                    (RecordType::IXFR, _) if served.ixfr_code.is_some() => {
                        match served.extended {
                            Some(_) => extended(&mut reply, served.extended),
                            None => reply.edns = None,
                        }
                        reply.set_rcode(served.ixfr_code.unwrap_or(Rcode::SERVFAIL));
                    }
                    (RecordType::IXFR, Ixfr::RefusedLater) => {
                        let mut first = reply.clone();
                        first.answers.push(soa(&apex, served.serial, served.timers));
                        first
                            .answers
                            .push(soa(&apex, asked.unwrap_or(0), served.timers));
                        let mut out = Vec::new();
                        first.write(&mut out).unwrap();
                        seal(&mut out);
                        frames.push(out);
                        reply.set_rcode(Rcode::REFUSED);
                    }
                    (RecordType::IXFR, Ixfr::Alone(serial)) => {
                        reply.answers.push(soa(&apex, *serial, served.timers));
                    }
                    (RecordType::IXFR, Ixfr::Differences(steps)) => {
                        reply.answers.push(soa(&apex, served.serial, served.timers));
                        for (from, to) in steps.iter().filter(|(from, _)| Some(*from) >= asked) {
                            reply.answers.push(soa(&apex, *from, served.timers));
                            reply.answers.push(www(&apex, *from));
                            reply.answers.push(soa(&apex, *to, served.timers));
                            reply.answers.push(www(&apex, *to));
                        }
                        reply.answers.push(soa(&apex, served.serial, served.timers));
                    }
                    (RecordType::IXFR, Ixfr::Deleting(wrong)) => {
                        let from = asked.unwrap_or(0);
                        reply.answers.push(soa(&apex, served.serial, served.timers));
                        reply.answers.push(soa(&apex, from, served.timers));
                        reply.answers.push(www(&apex, *wrong));
                        reply.answers.push(soa(&apex, served.serial, served.timers));
                        reply.answers.push(www(&apex, served.serial));
                        reply.answers.push(soa(&apex, served.serial, served.timers));
                    }
                    _ => whole(&mut reply),
                }
            }
            _ => reply.set_rcode(Rcode::REFUSED),
        }
        let mut out = Vec::new();
        reply.write(&mut out).unwrap();
        seal(&mut out);
        frames.push(out);
        Streamed::Frames(frames)
    }
}

/// Put the Extended DNS Error `error`, with its text, on `reply` where it has an OPT record. With
/// no error, the OPT record stays as it is.
fn extended(reply: &mut Message<'static>, error: Option<(u16, &'static str)>) {
    let Some((code, text)) = error else {
        return;
    };
    if let Some(edns) = reply.edns.take() {
        let error = ExtendedError::new(InfoCode::new(code)).with_text(text);
        reply.edns = Some(edns.with_extended_errors(&[error]));
    }
}

/// A REFUSED answer to a SOA query with an OPT record keeps its OPT record, with no Extended DNS
/// Error where the zone sets none, and with the error where it sets one. Break: the OPT record
/// taken also with no error (no OPT record in the first answer).
#[tokio::test]
async fn a_refused_soa_answer_keeps_its_opt_record() {
    let primary = Primary::new(&[("copy.test", Served::at(10))]).await;
    let question = dns_proto::Question {
        name: name("copy.test"),
        qtype: RecordType::SOA,
        qclass: Class::IN,
    };
    let mut query = Message::query(7, dns_proto::Opcode::QUERY, question);
    query.edns = Some(Edns::new(1232));
    for error in [None, Some((18, "no"))] {
        primary.set("copy.test", |served| {
            served.refused = true;
            served.extended = error;
        });
        let wire = primary.soa_answer(&query, "udp").unwrap();
        let reply = Message::parse(&wire).unwrap();
        assert_eq!(reply.rcode(), Rcode::REFUSED);
        let edns = reply.edns.as_ref().expect("an OPT record");
        let codes: Vec<u16> = edns
            .extended_errors()
            .map(|error| error.unwrap().code().value())
            .collect();
        assert_eq!(
            codes,
            error.map(|(code, _)| code).into_iter().collect::<Vec<_>>()
        );
    }
}
