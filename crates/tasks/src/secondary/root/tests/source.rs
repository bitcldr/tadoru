//! A source of the root on loopback for the tests of the try, and the scratch root that it serves.
//!
//! The source answers the SOA query over UDP, and AXFR and IXFR over TCP on the same port, with one
//! message each. It counts each query by its transport and its type. The scratch root holds the
//! apex with its SOA, its NS, its DNSKEY, its NSEC and its ZONEMD, each signed, then the cuts `com`
//! and `net`, each with its NS, its glue and its signed NSEC. A test can break one part of it.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use dns_proto::{
    Class, Message, Name, Nsec, RData, Record, RecordType, Serial, Soa, Ttl, TypeBitmap,
};
use resolver::testing::Signed;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zone::zonemd::HashAlgorithm;

pub(super) fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

pub(super) fn record(owner: &str, ttl: u32, rdata: RData<'static>) -> Record<'static> {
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
    /// No ZONEMD record and no signature over it, where the signed NSEC of the apex names ZONEMD.
    NoZonemd,
    /// A CNAME record at the cut `com`, which the digest covers.
    Alias,
    /// An NSEC3PARAM record at the apex, which the digest covers.
    Nsec3,
    /// The ZONEMD record and its signature of the serial before.
    StaleZonemd,
    /// Another address of `ns.com` before the digest: a valid copy with other records at the same
    /// serial.
    OtherGlue,
}

/// The scratch root, signed by its key for a window around the paused wall of the tests.
pub(super) struct Scratch {
    pub(super) signer: Signed,
    window: (u32, u32),
}

impl Scratch {
    /// A root with a new key, whose signatures hold from 2 days before `wall` to 14 days after.
    pub(super) fn new(wall: SystemTime) -> Self {
        let at = wall
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let at = u32::try_from(at).unwrap();
        Self {
            signer: Signed::new("."),
            window: (at - 2 * 86_400, at + 14 * 86_400),
        }
    }

    /// The key of this root as the only trust anchor.
    pub(super) fn anchors(&self) -> Arc<resolver::Anchors> {
        Arc::new(resolver::Anchors::new(self.signer.anchor()))
    }

    fn sign(&self, records: Vec<Record<'static>>) -> Vec<Record<'static>> {
        self.signer.sign_within(records, self.window)
    }

    /// The SOA record of the root at `serial`.
    pub(super) fn soa(serial: u32) -> Record<'static> {
        let soa = Soa {
            mname: name("a.root-servers.net."),
            rname: name("nstld.verisign-grs.com."),
            serial: Serial::new(serial),
            refresh: 1800,
            retry: 900,
            expire: 604_800,
            minimum: 86_400,
        };
        record(".", 86_400, RData::Soa(soa))
    }

    /// The records of the root at `serial` with `fault`, its SOA among them.
    pub(super) fn zone(&self, serial: u32, fault: Fault) -> Vec<Record<'static>> {
        let mut records = self.unsummed(serial, fault);
        let summed_at = match fault {
            Fault::StaleZonemd => serial - 1,
            _ => serial,
        };
        if fault != Fault::NoZonemd {
            let summed = match fault {
                Fault::StaleZonemd => self.unsummed(summed_at, Fault::None),
                _ => records.clone(),
            };
            records.extend(self.sign(vec![zonemd(summed_at, &summed)]));
        }
        if fault == Fault::Glue {
            for record in &mut records {
                if record.name == name("ns.com.") {
                    record.rdata = RData::A(Ipv4Addr::new(192, 0, 2, 54));
                }
            }
        }
        records
    }

    /// The records of the root at `serial` with `fault`, before its ZONEMD record.
    fn unsummed(&self, serial: u32, fault: Fault) -> Vec<Record<'static>> {
        let mut records = Vec::new();
        records.extend(self.sign(vec![Self::soa(serial)]));
        records.extend(self.sign(vec![record(
            ".",
            518_400,
            RData::Ns(name("a.root-servers.net.")),
        )]));
        records.extend(self.sign(vec![record(
            ".",
            172_800,
            RData::Dnskey(self.signer.dnskey.clone()),
        )]));
        let apex = [
            RecordType::NS,
            RecordType::SOA,
            RecordType::RRSIG,
            RecordType::NSEC,
            RecordType::DNSKEY,
            RecordType::ZONEMD,
        ];
        records.extend(self.sign(vec![nsec(".", "com.", &apex)]));
        records.push(record("com.", 172_800, RData::Ns(name("ns.com."))));
        let glue = match fault {
            Fault::OtherGlue => Ipv4Addr::new(192, 0, 2, 55),
            _ => Ipv4Addr::new(192, 0, 2, 53),
        };
        records.push(record("ns.com.", 172_800, RData::A(glue)));
        let cut = [RecordType::NS, RecordType::RRSIG, RecordType::NSEC];
        records.extend(self.sign(vec![nsec("com.", "net.", &cut)]));
        records.push(record(
            "net.",
            172_800,
            RData::Ns(name("a.root-servers.net.")),
        ));
        records.push(record(
            "a.root-servers.net.",
            518_400,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        ));
        records.extend(self.sign(vec![nsec("net.", ".", &cut)]));
        match fault {
            Fault::Alias => records.push(record("com.", 300, RData::Cname(name("net.")))),
            Fault::Nsec3 => {
                // Hash 1, no flags, no iterations and no salt.
                let data = [1, 0, 0, 0, 0];
                let rdata = RData::parse(&data, RecordType::NSEC3PARAM, 0..data.len())
                    .unwrap()
                    .into_owned();
                records.push(record(".", 0, rdata));
            }
            _ => {}
        }
        records
    }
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

/// The answer to IXFR from `old` to `new`, the records of two copies: the SOA of `new`, the SOA of
/// `old` with each record that `new` does not hold, then the SOA of `new` with each record that
/// `old` does not hold, and the SOA of `new` again.
pub(super) fn ixfr(old: &[Record<'static>], new: &[Record<'static>]) -> Vec<Record<'static>> {
    let soa = |records: &[Record<'static>]| {
        records
            .iter()
            .find(|record| matches!(record.rdata, RData::Soa(_)))
            .cloned()
            .unwrap()
    };
    let other = |records: &[Record<'static>], than: &[Record<'static>]| -> Vec<Record<'static>> {
        records
            .iter()
            .filter(|record| !matches!(record.rdata, RData::Soa(_)) && !than.contains(record))
            .cloned()
            .collect()
    };
    let mut answer = vec![soa(new), soa(old)];
    answer.extend(other(old, new));
    answer.push(soa(new));
    answer.extend(other(new, old));
    answer.push(soa(new));
    answer
}

/// What the source serves: the records of the root, its SOA among them, and the answer to IXFR,
/// where it is not the whole zone.
#[derive(Debug, Clone, Default)]
pub(super) struct Served {
    pub(super) zone: Vec<Record<'static>>,
    pub(super) ixfr: Option<Vec<Record<'static>>>,
}

/// A query that the source took: its transport and its type.
pub(super) type Asked = (&'static str, RecordType);

/// The source, and what the tests read of it.
#[derive(Clone)]
pub(super) struct Source {
    pub(super) address: SocketAddr,
    served: Arc<Mutex<Served>>,
    asked: Arc<Mutex<Vec<Asked>>>,
}

impl Source {
    /// A source on a port of 127.0.0.1 that serves nothing yet.
    pub(super) async fn new() -> Self {
        let (udp, tcp) = loop {
            let tcp = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let port = tcp.local_addr().unwrap().port();
            if let Ok(udp) = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await {
                break (udp, tcp);
            }
        };
        let source = Self {
            address: tcp.local_addr().unwrap(),
            served: Arc::default(),
            asked: Arc::default(),
        };
        let answering = source.clone();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((length, sender)) = udp.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..length]).unwrap().into_owned();
                let reply = answering.answer("udp", &query);
                let _ = udp.send_to(&reply, sender).await;
            }
        });
        let transferring = source.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = tcp.accept().await {
                tokio::spawn(transferring.clone().transfer(stream));
            }
        });
        source
    }

    /// Serve `zone`, and `ixfr` as the answer to IXFR, or the whole zone where it is `None`.
    pub(super) fn serve(&self, zone: Vec<Record<'static>>, ixfr: Option<Vec<Record<'static>>>) {
        *self.served.lock().unwrap() = Served { zone, ixfr };
    }

    /// The queries that came, in order.
    pub(super) fn asked(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }

    /// Forget the queries that came.
    pub(super) fn forget(&self) {
        self.asked.lock().unwrap().clear();
    }

    /// The reply to `query`, which came over `over`, in its wire form.
    fn answer(&self, over: &'static str, query: &Message<'static>) -> Vec<u8> {
        let qtype = query.questions[0].qtype;
        self.asked.lock().unwrap().push((over, qtype));
        let served = self.served.lock().unwrap().clone();
        let mut reply = Message::response_to(query, 1232).into_owned();
        reply.flags = reply.flags.with_authoritative(true);
        let soa = served
            .zone
            .iter()
            .find(|record| matches!(record.rdata, RData::Soa(_)))
            .cloned();
        match (qtype, soa) {
            (_, None) => reply.set_rcode(dns_proto::Rcode::REFUSED),
            (RecordType::SOA, Some(soa)) => reply.answers.push(soa),
            (RecordType::IXFR, Some(_)) if served.ixfr.is_some() => {
                reply.answers.extend(served.ixfr.unwrap_or_default());
            }
            (_, Some(soa)) => {
                reply.answers.push(soa.clone());
                reply.answers.extend(
                    served
                        .zone
                        .iter()
                        .filter(|record| !matches!(record.rdata, RData::Soa(_)))
                        .cloned(),
                );
                reply.answers.push(soa);
            }
        }
        let mut wire = Vec::new();
        reply.write(&mut wire).unwrap();
        wire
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
        let out = self.answer("tcp", &query);
        let mut framed = u16::try_from(out.len()).unwrap().to_be_bytes().to_vec();
        framed.extend(out);
        let _ = stream.write_all(&framed).await;
        let _ = stream.shutdown().await;
    }
}
