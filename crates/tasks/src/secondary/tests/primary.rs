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
    Class, Edns, Expire, Message, Name, RData, Rcode, Record, RecordType, Serial, Soa, Ttl,
};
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
fn records(apex: &Name<'static>, serial: u32) -> Vec<Record<'static>> {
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
fn zonemd(
    apex: &Name<'static>,
    serial: u32,
    timers: (u32, u32, u32),
    digest: Digest,
) -> Option<Record<'static>> {
    let (scheme, algorithm, wrong) = match digest {
        Digest::None => return None,
        Digest::Good(algorithm) => (1, algorithm, false),
        Digest::Wrong => (1, HashAlgorithm::Sha384, true),
        Digest::Private => (241, HashAlgorithm::Sha384, false),
    };
    let mut zone = records(apex, serial);
    zone.push(soa(apex, serial, timers));
    let mut hash = zone::zonemd::simple_digest(apex, &zone, algorithm);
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
        };
        let answering = primary.clone();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((length, sender)) = udp.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..length]).unwrap().into_owned();
                if let Some(reply) = answering.soa_answer(&query) {
                    let _ = udp.send_to(&reply, sender).await;
                }
            }
        });
        let transferring = primary.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = tcp.accept().await {
                tokio::spawn(transferring.clone().transfer(stream));
            }
        });
        primary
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

    fn soa_answer(&self, query: &Message<'static>) -> Option<Vec<u8>> {
        let (served, mut reply, apex) = self.reply_to(query);
        self.asked
            .lock()
            .unwrap()
            .push(("udp", query.questions[0].qtype, apex.clone()));
        let served = served?;
        if served.silent {
            return None;
        }
        match served.refused {
            true => reply.set_rcode(Rcode::REFUSED),
            false => {
                let serial = served.answers.unwrap_or(served.serial);
                reply.answers.push(soa(&name(&apex), serial, served.timers));
            }
        }
        let mut wire = Vec::new();
        reply.write(&mut wire).unwrap();
        Some(wire)
    }

    /// Read one query from `stream`, and answer it with one message.
    async fn transfer(self, mut stream: tokio::net::TcpStream) {
        let mut length = [0u8; 2];
        if stream.read_exact(&mut length).await.is_err() {
            return;
        }
        let mut wire = vec![0u8; usize::from(u16::from_be_bytes(length))];
        if stream.read_exact(&mut wire).await.is_err() {
            return;
        }
        let query = Message::parse(&wire).unwrap().into_owned();
        let (served, mut reply, apex) = self.reply_to(&query);
        let qtype = query.questions[0].qtype;
        self.asked
            .lock()
            .unwrap()
            .push(("tcp", qtype, apex.clone()));
        let now = self.open.fetch_add(1, Ordering::SeqCst) + 1;
        self.most.fetch_max(now, Ordering::SeqCst);
        let _place = self.gate.acquire().await.unwrap();
        let apex = name(&apex);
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
                let mut framed = u16::try_from(out.len()).unwrap().to_be_bytes().to_vec();
                framed.extend(out);
                if stream.write_all(&framed).await.is_err() {
                    break;
                }
                self.sent.fetch_add(framed.len() - 2, Ordering::SeqCst);
            }
            let _ = stream.shutdown().await;
            self.open.fetch_sub(1, Ordering::SeqCst);
            return;
        }
        match served {
            Some(served) if !served.refused => {
                let whole = |reply: &mut Message<'static>| {
                    reply.answers.push(soa(&apex, served.serial, served.timers));
                    let www_at = served.www.unwrap_or(served.serial);
                    reply.answers.extend(records(&apex, www_at));
                    reply.answers.extend(zonemd(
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
                        reply.edns = None;
                        reply.set_rcode(served.ixfr_code.unwrap_or(Rcode::SERVFAIL));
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
        let mut framed = u16::try_from(out.len()).unwrap().to_be_bytes().to_vec();
        framed.extend(out);
        if stream.write_all(&framed).await.is_ok() {
            self.sent.fetch_add(framed.len() - 2, Ordering::SeqCst);
        }
        let _ = stream.shutdown().await;
        self.open.fetch_sub(1, Ordering::SeqCst);
    }
}
