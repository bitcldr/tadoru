//! The scratch root of the tests of the local root, and the servers on loopback that serve it.
//!
//! The root holds the apex with its SOA, NS, DNSKEY, NSEC and ZONEMD sets, each signed, then the
//! cut `com` with a signed DS set and a signed NSEC, and the cut `net` with no DS set and a signed
//! NSEC. Each cut has its glue, and the root server `a.root-servers.net` has its address below
//! `net`. A test can break one part of it ([`Fault`]).
//!
//! The source serves the root by AXFR and IXFR over TCP and its SOA over UDP. The root server
//! answers from the index of the true root, and the servers of `com` and `net` answer from a
//! table. Each counts its queries.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use dns_proto::{
    Class, Edns, Expire, Message, Name, Nsec, RData, Record, RecordType, Rrsig, Serial, Soa, Ttl,
    TypeBitmap,
};
use resolver::testing::Signed;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zone::zonemd::HashAlgorithm;

/// The address of the root server, the one hint of the server of the tests.
pub(super) const ROOT_SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// The address of the server of `com`, its glue in the root.
pub(super) const COM_SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
/// The address of the server of `net`, its glue in the root.
pub(super) const NET_SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);
/// The address of the server of `org`, its glue in a root of [`Fault::NewTld`]. No server answers
/// there.
const ORG_SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 30);

pub(super) fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn record(owner: &str, ttl: u32, rdata: RData<'static>) -> Record<'static> {
    Record::new(name(owner), Class::IN, Ttl::new(ttl).unwrap(), rdata)
}

fn nsec(owner: &str, next: &str, types: &[RecordType]) -> Record<'static> {
    let nsec = Nsec {
        next_domain_name: name(next),
        type_bit_maps: TypeBitmap::from_types(types),
    };
    record(owner, 86_400, RData::Nsec(nsec))
}

/// What a test breaks in the scratch root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    None,
    /// The address of `ns.com` changed after the digest, so the ZONEMD digest does not match.
    Glue,
    /// No ZONEMD record, where the signed NSEC of the apex names ZONEMD.
    NoZonemd,
    /// The root signed by a key that no anchor holds.
    OtherKey,
    /// The signature over the DS set of `com` broken before the digest, so the copy loads and its
    /// reply for `com` fails validation.
    BrokenDs,
    /// The cut `org` added, with its glue and a signed NSEC, and no DS set.
    NewTld,
}

/// The scratch root and the zone of `com`, each signed by its key for a window from 2 days before
/// the wall clock to 14 days after it.
pub(super) struct Scratch {
    root: Signed,
    other: Signed,
    com: Signed,
    window: (u32, u32),
}

impl Scratch {
    pub(super) fn new() -> Self {
        let at = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let at = u32::try_from(at).unwrap();
        Self {
            root: Signed::new("."),
            other: Signed::new("."),
            com: Signed::new("com."),
            window: (at - 2 * 86_400, at + 14 * 86_400),
        }
    }

    /// The key of this root as the only trust anchor.
    pub(super) fn anchors(&self) -> Arc<resolver::Anchors> {
        Arc::new(resolver::Anchors::new(self.root.anchor()))
    }

    fn sign(&self, signer: &Signed, records: Vec<Record<'static>>) -> Vec<Record<'static>> {
        signer.sign_within(records, self.window)
    }

    /// The records of the root at `serial` with `fault`, its SOA among them.
    pub(super) fn zone(&self, serial: u32, fault: Fault) -> Vec<Record<'static>> {
        let signer = match fault {
            Fault::OtherKey => &self.other,
            _ => &self.root,
        };
        let mut records = self.unsummed(signer, serial, fault);
        if fault != Fault::NoZonemd {
            let summed = zonemd(serial, &records);
            records.extend(self.sign(signer, vec![summed]));
        }
        if fault == Fault::Glue {
            for record in &mut records {
                if record.name == name("ns.com.") {
                    record.rdata = RData::A(Ipv4Addr::new(192, 0, 2, 11));
                }
            }
        }
        records
    }

    /// The records of the root before its ZONEMD record.
    fn unsummed(&self, signer: &Signed, serial: u32, fault: Fault) -> Vec<Record<'static>> {
        let soa = Soa {
            mname: name("a.root-servers.net."),
            rname: name("nstld.verisign-grs.com."),
            serial: Serial::new(serial),
            refresh: 1800,
            retry: 900,
            expire: 604_800,
            minimum: 86_400,
        };
        let mut records = Vec::new();
        records.extend(self.sign(signer, vec![record(".", 86_400, RData::Soa(soa))]));
        records.extend(self.sign(
            signer,
            vec![record(".", 518_400, RData::Ns(name("a.root-servers.net.")))],
        ));
        records.extend(self.sign(
            signer,
            vec![record(".", 172_800, RData::Dnskey(signer.dnskey.clone()))],
        ));
        let apex = [
            RecordType::NS,
            RecordType::SOA,
            RecordType::RRSIG,
            RecordType::NSEC,
            RecordType::DNSKEY,
            RecordType::ZONEMD,
        ];
        records.extend(self.sign(signer, vec![nsec(".", "com.", &apex)]));
        records.push(record("com.", 172_800, RData::Ns(name("ns.com."))));
        records.push(record("ns.com.", 172_800, RData::A(COM_SERVER)));
        let mut ds = self.sign(signer, vec![self.com.ds()]);
        if fault == Fault::BrokenDs {
            ds = ds.into_iter().map(broken).collect();
        }
        records.extend(ds);
        let signed_cut = [
            RecordType::NS,
            RecordType::DS,
            RecordType::RRSIG,
            RecordType::NSEC,
        ];
        records.extend(self.sign(signer, vec![nsec("com.", "net.", &signed_cut)]));
        records.push(record("net.", 172_800, RData::Ns(name("ns.net."))));
        records.push(record("ns.net.", 172_800, RData::A(NET_SERVER)));
        records.push(record(
            "a.root-servers.net.",
            518_400,
            RData::A(ROOT_SERVER),
        ));
        let cut = [RecordType::NS, RecordType::RRSIG, RecordType::NSEC];
        let after_net = match fault {
            Fault::NewTld => "org.",
            _ => ".",
        };
        records.extend(self.sign(signer, vec![nsec("net.", after_net, &cut)]));
        if fault == Fault::NewTld {
            records.push(record("org.", 172_800, RData::Ns(name("ns.org."))));
            records.push(record("ns.org.", 172_800, RData::A(ORG_SERVER)));
            records.extend(self.sign(signer, vec![nsec("org.", ".", &cut)]));
        }
        records
    }

    /// What the server of `com` answers: its signed DNSKEY set, a signed address of `www.com`, the
    /// signed alias `alias.com` to `www.net`, and an address of `bad.com` with a broken signature.
    pub(super) fn com_answers(&self) -> Answers {
        let key = record("com.", 3_600, RData::Dnskey(self.com.dnskey.clone()));
        let www = record("www.com.", 3_600, RData::A(Ipv4Addr::new(192, 0, 2, 80)));
        let mut answers = Answers::default();
        answers.insert(
            (name("com."), RecordType::DNSKEY),
            self.sign(&self.com, vec![key]),
        );
        answers.insert(
            (name("www.com."), RecordType::A),
            self.sign(&self.com, vec![www]),
        );
        let alias = record("alias.com.", 3_600, RData::Cname(name("www.net.")));
        answers.insert(
            (name("alias.com."), RecordType::A),
            self.sign(&self.com, vec![alias]),
        );
        let bad = record("bad.com.", 3_600, RData::A(Ipv4Addr::new(192, 0, 2, 82)));
        let bad = self.sign(&self.com, vec![bad]).into_iter().map(broken);
        answers.insert((name("bad.com."), RecordType::A), bad.collect());
        answers
    }
}

/// What the server of `net` answers: an address of `www.net`, unsigned, since `net` holds no DS
/// set in the root.
pub(super) fn net_answers() -> Answers {
    let mut answers = Answers::default();
    answers.insert(
        (name("www.net."), RecordType::A),
        vec![record(
            "www.net.",
            3_600,
            RData::A(Ipv4Addr::new(192, 0, 2, 81)),
        )],
    );
    answers
}

/// `record` with its signature changed, where it is an RRSIG record.
fn broken(record: Record<'static>) -> Record<'static> {
    let RData::Rrsig(sig) = &record.rdata else {
        return record;
    };
    let mut signature = sig.signature().to_vec();
    signature[0] ^= 0xff;
    let changed = Rrsig::new(
        sig.type_covered(),
        sig.algorithm(),
        sig.labels(),
        sig.original_ttl(),
        sig.signature_expiration(),
        sig.signature_inception(),
        sig.key_tag(),
        sig.signer_name().clone(),
        signature,
    );
    Record::new(
        record.name.clone(),
        record.class,
        record.ttl,
        RData::Rrsig(changed),
    )
}

/// The ZONEMD record at `serial` of SIMPLE and SHA-384 over `records`.
fn zonemd(serial: u32, records: &[Record<'static>]) -> Record<'static> {
    let digest = zone::zonemd::simple_digest(&Name::root(), records, HashAlgorithm::Sha384);
    let mut data = serial.to_be_bytes().to_vec();
    data.extend_from_slice(&[1, HashAlgorithm::Sha384.value()]);
    data.extend(digest);
    let rdata = RData::parse(&data, RecordType::ZONEMD, 0..data.len())
        .unwrap()
        .into_owned();
    record(".", 86_400, rdata)
}

/// The records that a server answers for each name and type.
pub(super) type Answers = HashMap<(Name<'static>, RecordType), Vec<Record<'static>>>;

/// How a server answers one query, in place of the server of the test.
type Answering = Arc<dyn Fn(&Message<'static>) -> Option<Message<'static>> + Send + Sync>;

/// A server on one port of `127.0.0.1`, over UDP and TCP, that counts each query.
pub(super) struct Server {
    pub(super) address: SocketAddr,
    queries: Arc<AtomicUsize>,
    tasks: [tokio::task::JoinHandle<()>; 2],
}

impl Server {
    async fn bind(answering: Answering) -> Self {
        let (udp, tcp) = loop {
            let tcp = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let port = tcp.local_addr().unwrap().port();
            if let Ok(udp) = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await {
                break (udp, tcp);
            }
        };
        let address = tcp.local_addr().unwrap();
        let queries: Arc<AtomicUsize> = Arc::default();
        let (counted, answer) = (Arc::clone(&queries), Arc::clone(&answering));
        let by_udp = tokio::spawn(async move {
            let mut buffer = vec![0u8; 65_535];
            while let Ok((length, sender)) = udp.recv_from(&mut buffer).await {
                let Ok(query) = Message::parse(&buffer[..length]) else {
                    continue;
                };
                counted.fetch_add(1, Ordering::SeqCst);
                if let Some(reply) = answer(&query.into_owned()) {
                    let mut wire = Vec::new();
                    reply.write(&mut wire).unwrap();
                    let _ = udp.send_to(&wire, sender).await;
                }
            }
        });
        let counted = Arc::clone(&queries);
        let by_tcp = tokio::spawn(async move {
            while let Ok((stream, _)) = tcp.accept().await {
                let (counted, answer) = (Arc::clone(&counted), Arc::clone(&answering));
                tokio::spawn(async move {
                    let mut stream = stream;
                    let mut length = [0u8; 2];
                    if stream.read_exact(&mut length).await.is_err() {
                        return;
                    }
                    let mut wire = vec![0u8; usize::from(u16::from_be_bytes(length))];
                    if stream.read_exact(&mut wire).await.is_err() {
                        return;
                    }
                    let Ok(query) = Message::parse(&wire) else {
                        return;
                    };
                    counted.fetch_add(1, Ordering::SeqCst);
                    let Some(reply) = answer(&query.into_owned()) else {
                        return;
                    };
                    let mut out = Vec::new();
                    reply.write(&mut out).unwrap();
                    let mut framed = u16::try_from(out.len()).unwrap().to_be_bytes().to_vec();
                    framed.extend(out);
                    let _ = stream.write_all(&framed).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            address,
            queries,
            tasks: [by_udp, by_tcp],
        }
    }

    /// The queries that came, over both transports.
    pub(super) fn queries(&self) -> usize {
        self.queries.load(Ordering::SeqCst)
    }

    /// A root server that answers from the index of `records`, as a root server that holds them.
    pub(super) async fn root(records: &[Record<'static>]) -> Self {
        let index = Arc::new(resolver::RootIndex::build(records).unwrap());
        Self::bind(Arc::new(move |query| {
            let mut reply = index.reply(query.questions.first()?);
            reply.id = query.id;
            Some(reply)
        }))
        .await
    }

    /// An authority that answers `answers` with AA set, and an empty answer for any other question.
    pub(super) async fn authority(answers: Answers) -> Self {
        Self::bind(Arc::new(move |query| {
            let question = query.questions.first()?;
            let mut reply = Message::response_to(query, 4096).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            let key = (question.name.clone(), question.qtype);
            if let Some(records) = answers.get(&key) {
                reply.answers = records.clone();
            }
            if let Some(edns) = &query.edns {
                let mut answered = Edns::new(4096);
                answered.dnssec_ok = edns.dnssec_ok;
                reply.edns = Some(answered);
            }
            Some(reply)
        }))
        .await
    }

    /// The route of a walk to this server, for the address `at`.
    pub(super) fn route(&self, at: Ipv4Addr) -> (IpAddr, SocketAddr) {
        (IpAddr::V4(at), self.address)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// What the source serves, and how.
#[derive(Default)]
struct Serving {
    zone: Vec<Record<'static>>,
    /// The seconds of EDNS EXPIRE in each transfer, where it sends one.
    expire: Option<u32>,
}

/// A source of the root: the SOA over UDP, and AXFR and IXFR over TCP, each with the whole zone,
/// which the client takes as a full transfer. It counts the transfers.
pub(super) struct Source {
    server: Server,
    serving: Arc<Mutex<Serving>>,
    silent: Arc<AtomicBool>,
    transfers: Arc<AtomicUsize>,
}

impl Source {
    pub(super) async fn new() -> Self {
        let serving: Arc<Mutex<Serving>> = Arc::default();
        let silent: Arc<AtomicBool> = Arc::default();
        let transfers: Arc<AtomicUsize> = Arc::default();
        let (served, quiet, counted) = (
            Arc::clone(&serving),
            Arc::clone(&silent),
            Arc::clone(&transfers),
        );
        let server = Server::bind(Arc::new(move |query| {
            if quiet.load(Ordering::SeqCst) {
                return None;
            }
            let qtype = query.questions.first()?.qtype;
            let serving = served.lock().unwrap();
            let soa = serving
                .zone
                .iter()
                .find(|record| matches!(record.rdata, RData::Soa(_)))?
                .clone();
            let mut reply = Message::response_to(query, 1232).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            if qtype == RecordType::SOA {
                reply.answers.push(soa);
                return Some(reply);
            }
            counted.fetch_add(1, Ordering::SeqCst);
            reply.answers.push(soa.clone());
            reply.answers.extend(
                serving
                    .zone
                    .iter()
                    .filter(|record| !matches!(record.rdata, RData::Soa(_)))
                    .cloned(),
            );
            reply.answers.push(soa);
            if let (Some(seconds), Some(_)) = (serving.expire, &query.edns) {
                reply.edns = Some(Edns::new(1232).with_expire(Some(Expire::Seconds(seconds))));
            }
            Some(reply)
        }))
        .await;
        Self {
            server,
            serving,
            silent,
            transfers,
        }
    }

    pub(super) fn address(&self) -> SocketAddr {
        self.server.address
    }

    /// Serve `zone` from now on.
    pub(super) fn serve(&self, zone: Vec<Record<'static>>) {
        self.serving.lock().unwrap().zone = zone;
    }

    /// Send an EDNS EXPIRE of `seconds` in each transfer from now on.
    pub(super) fn expire_in(&self, seconds: u32) {
        self.serving.lock().unwrap().expire = Some(seconds);
    }

    /// Answer nothing from now on.
    pub(super) fn go_silent(&self) {
        self.silent.store(true, Ordering::SeqCst);
    }

    /// The transfers that the source answered, AXFR and IXFR.
    pub(super) fn transfers(&self) -> usize {
        self.transfers.load(Ordering::SeqCst)
    }
}
