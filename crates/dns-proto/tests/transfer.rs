//! Random zones through the writer of a transfer and back through its reader.
//!
//! A seeded generator builds zones of A, AAAA, NS, CNAME, PTR, DNAME, MX, TXT, SRV, RP, MINFO,
//! NAPTR, DNSKEY, RRSIG, DS, NSEC, NSEC3, NSEC3PARAM, SVCB, HTTPS and types this crate does not
//! know, so each rule of compression and each length of a type is in play, with owners in mixed
//! case. Each zone goes
//! through `transfer::Pack` at two aims, and the messages go through `transfer::Reader` as an AXFR
//! answer and as an IXFR answer in the form of AXFR. The reader must give the zone back whole: the
//! SOA and every record, in their order, octet for octet once written in full. The same zone with
//! copies of its records put in reads back without them. A writer broken on purpose, which drops
//! the last record or the closing SOA, must fail the same check, so the check can fail.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::borrow::Cow;
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use dns_proto::transfer::{
    Limits, Mode, Pack, Reader, Step, TRANSFER_MESSAGE, TransferError, Transferred,
};
use dns_proto::{
    Algorithm, Class, DigestType, Dnskey, DnskeyFlags, Ds, Edns, Name, Naptr, Nsec, Nsec3,
    Nsec3Hash, Nsec3Param, Question, RData, Record, RecordType, Rp, Rrsig, ServiceBinding, Soa,
    SvcParam, Ttl, TxtData, TypeBitmap, UnknownRdata,
};

/// xorshift64, from fixed seeds, so that a failure repeats.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }
}

const APEXES: [&str; 3] = ["example.com.", "Zone.Test.", "a.b.c."];
const LABELS: [&str; 7] = ["www", "WWW", "mail", "a", "B", "x-1", "_tcp"];

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// A name at the apex or up to three labels below it.
fn owner(random: &mut Random, apex: &str) -> Name<'static> {
    let mut text = String::new();
    for _ in 0..random.below(4) {
        text.push_str(random.pick(&LABELS));
        text.push('.');
    }
    text.push_str(apex);
    name(&text)
}

fn rdata(random: &mut Random, apex: &str) -> RData<'static> {
    let octets = |random: &mut Random, len: usize| {
        (0..len)
            .map(|_| random.below(256) as u8)
            .collect::<Vec<u8>>()
    };
    let bitmap = || TypeBitmap::new(b"\x00\x02\x40\x01".to_vec()).unwrap();
    match random.below(22) {
        0 => RData::A(Ipv4Addr::from(random.below(1 << 30) as u32)),
        1 => RData::Aaaa(Ipv6Addr::from(random.below(1 << 30) as u128)),
        2 => RData::Ns(owner(random, apex)),
        3 => RData::Mx {
            preference: random.below(100) as u16,
            exchange: owner(random, apex),
        },
        4 => {
            let len = random.below(60);
            let mut text = vec![len as u8];
            text.extend(octets(random, len));
            RData::Txt(TxtData::new(&text).unwrap()).into_owned()
        }
        5 => RData::Srv {
            priority: 0,
            weight: random.below(10) as u16,
            port: 443,
            target: owner(random, apex),
        },
        6 => RData::Cname(owner(random, apex)),
        7 => {
            let len = random.below(40);
            let data = octets(random, len);
            RData::Unknown(UnknownRdata::new(RecordType::new(65280), &data).unwrap()).into_owned()
        }
        8 => {
            let target = owner(random, apex);
            RData::Unknown(UnknownRdata::new(RecordType::new(65281), target.wire()).unwrap())
                .into_owned()
        }
        9 => RData::Ptr(owner(random, apex)),
        10 => RData::Dname(owner(random, apex)),
        11 => RData::Rp(Rp {
            mailbox: owner(random, apex),
            text: owner(random, apex),
        }),
        12 => RData::Minfo {
            rmailbx: owner(random, apex),
            emailbx: owner(random, apex),
        },
        13 => RData::Naptr(
            Naptr::new(
                100,
                random.below(10) as u16,
                b"S".to_vec(),
                b"SIP+D2U".to_vec(),
                Vec::new(),
                owner(random, apex),
            )
            .unwrap(),
        ),
        14 => {
            let len = 1 + random.below(64);
            RData::Dnskey(Dnskey::new(
                DnskeyFlags::new(257),
                3,
                Algorithm::RSASHA256,
                octets(random, len),
            ))
        }
        15 => {
            let len = 1 + random.below(64);
            RData::Rrsig(Rrsig::new(
                RecordType::A,
                Algorithm::RSASHA256,
                2,
                300,
                1_900_000_000,
                1_800_000_000,
                random.below(65_536) as u16,
                owner(random, apex),
                octets(random, len),
            ))
        }
        16 => RData::Ds(Ds::new(
            random.below(65_536) as u16,
            Algorithm::RSASHA256,
            DigestType::SHA256,
            octets(random, 32),
        )),
        17 => RData::Nsec(Nsec {
            next_domain_name: owner(random, apex),
            type_bit_maps: bitmap(),
        }),
        18 => RData::Nsec3(
            Nsec3::new(
                Nsec3Hash::SHA1,
                0,
                10,
                octets(random, 4),
                octets(random, 20),
                bitmap(),
            )
            .unwrap(),
        ),
        19 => {
            RData::Nsec3Param(Nsec3Param::new(Nsec3Hash::SHA1, 0, 10, octets(random, 4)).unwrap())
        }
        kind => {
            let params = vec![
                SvcParam::Alpn(vec![Cow::Owned(b"h2".to_vec())]),
                SvcParam::Port(443 + random.below(100) as u16),
            ];
            let binding = ServiceBinding::new(1, owner(random, apex), params).unwrap();
            if kind == 20 {
                RData::Svcb(binding)
            } else {
                RData::Https(binding)
            }
        }
    }
}

/// What makes two records one, as RFC 4034 section 6.2 writes it, without the TTL.
fn identity(record: &Record<'_>) -> Vec<u8> {
    let mut key = Vec::new();
    record.name.write_canonical(&mut key);
    key.extend(record.record_type().value().to_be_bytes());
    key.extend(record.class.value().to_be_bytes());
    record.rdata.write_canonical(&mut key).unwrap();
    key
}

/// A zone: its SOA and `count` records at most, each once.
fn zone(random: &mut Random, count: usize) -> (Record<'static>, Vec<Record<'static>>) {
    let apex = random.pick(&APEXES);
    let soa = Record::new(
        name(apex),
        Class::IN,
        Ttl::new(3600).unwrap(),
        RData::Soa(Soa {
            mname: name(&format!("ns.{apex}")),
            rname: name(&format!("admin.{apex}")),
            serial: random.below(1 << 31) as u32,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
        }),
    );
    let mut seen = HashSet::new();
    let mut records = Vec::new();
    for _ in 0..count {
        let ttl = Ttl::new(random.below(86_400) as u32).unwrap();
        let record = Record::new(owner(random, apex), Class::IN, ttl, rdata(random, apex));
        if seen.insert(identity(&record)) {
            records.push(record);
        }
    }
    (soa, records)
}

fn in_full(record: &Record<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    record.write(&mut out).unwrap();
    out
}

/// The messages of the stream `records`, from `Pack` at `aim`, for a question of `qtype`.
fn stream(
    apex: &Name<'static>,
    qtype: RecordType,
    records: &[Record<'static>],
    aim: usize,
) -> Vec<Vec<u8>> {
    let question = Question {
        name: apex.clone(),
        qtype,
        qclass: Class::IN,
    };
    Pack::new(
        7,
        question,
        false,
        Some(&Edns::new(1232)),
        1232,
        records.iter(),
    )
    .with_aim(aim)
    .map(Result::unwrap)
    .collect()
}

/// Read `messages` to the end, and finish where the reader still waits.
fn read(
    apex: &Name<'static>,
    mode: Mode,
    messages: &[Vec<u8>],
) -> Result<Transferred, TransferError> {
    let limits = Limits {
        records: 100_000,
        messages: 10_000,
        octets: 1 << 30,
    };
    let mut reader = Reader::new(7, apex.clone(), mode, limits);
    for message in messages {
        match reader.read(message)? {
            Step::More(next) => reader = next,
            Step::Done(done) => return Ok(done),
        }
    }
    Err(reader.finish())
}

/// Whether `got` is the zone of `soa` and `records` whole, in order, octet for octet in full.
fn matches(
    soa: &Record<'_>,
    records: &[Record<'_>],
    got: &Result<Transferred, TransferError>,
) -> Result<(), String> {
    let Ok(Transferred::Whole {
        soa: read_soa,
        records: read,
    }) = got
    else {
        return Err(format!("not a whole zone: {got:?}"));
    };
    if in_full(read_soa) != in_full(soa) {
        return Err(format!("the SOA {read_soa} for {soa}"));
    }
    if read.len() != records.len() {
        return Err(format!("{} records for {}", read.len(), records.len()));
    }
    match read
        .iter()
        .zip(records)
        .find(|(read, given)| in_full(read) != in_full(given))
    {
        Some((read, given)) => Err(format!("{read} for {given}")),
        None => Ok(()),
    }
}

/// The stream of a zone: its SOA, its records, its SOA again.
fn whole_stream(soa: &Record<'static>, records: &[Record<'static>]) -> Vec<Record<'static>> {
    let mut all = vec![soa.clone()];
    all.extend_from_slice(records);
    all.push(soa.clone());
    all
}

#[test]
fn random_zones_go_through_the_writer_and_back_through_the_reader() {
    let mut random = Random(0x2545_f491_4f6c_dd1d);
    for round in 0..60 {
        let count = 1 + random.below(if round % 10 == 0 { 2_000 } else { 200 });
        let (soa, records) = zone(&mut random, count);
        let apex = soa.name.clone();
        let RData::Soa(data) = &soa.rdata else {
            unreachable!()
        };
        let serial = data.serial;
        let modes = [
            (Mode::Axfr, RecordType::AXFR),
            (
                Mode::Ixfr {
                    serial: serial.wrapping_sub(1),
                    datagram: false,
                },
                RecordType::IXFR,
            ),
        ];
        for aim in [512, TRANSFER_MESSAGE] {
            for (mode, qtype) in modes {
                let case = format!("round {round}, aim {aim}, {mode:?}");
                let messages = stream(&apex, qtype, &whole_stream(&soa, &records), aim);
                assert_eq!(
                    matches(&soa, &records, &read(&apex, mode, &messages)),
                    Ok(()),
                    "{case}"
                );

                // The controls: a writer that drops the last record, or the closing SOA.
                let short = whole_stream(&soa, &records[..records.len() - 1]);
                let broken = read(&apex, mode, &stream(&apex, qtype, &short, aim));
                assert!(
                    matches(&soa, &records, &broken).is_err(),
                    "{case}: the control passed"
                );
                let open = &whole_stream(&soa, &records)[..records.len() + 1];
                let unfinished = read(&apex, mode, &stream(&apex, qtype, open, aim));
                assert_eq!(unfinished, Err(TransferError::Unfinished), "{case}");
            }
        }
        let current = Mode::Ixfr {
            serial,
            datagram: false,
        };
        let lone = stream(
            &apex,
            RecordType::IXFR,
            std::slice::from_ref(&soa),
            TRANSFER_MESSAGE,
        );
        assert_eq!(
            read(&apex, current, &lone),
            Ok(Transferred::Current { soa: soa.clone() })
        );
    }
}

/// Copies of records, exact or with the owner in another case, read back as the zone without
/// them: the first copy of each stays in its place and its case.
#[test]
fn copies_put_in_a_random_zone_are_dropped() {
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    for round in 0..40 {
        let count = 1 + random.below(300);
        let (soa, records) = zone(&mut random, count);
        let mut with_copies = records.clone();
        for _ in 0..1 + random.below(20) {
            let at = random.below(records.len());
            let mut copy = records[at].clone();
            if random.below(2) == 0 {
                copy.name = name(&copy.name.to_string().to_uppercase());
            }
            // After the first copy, wherever earlier copies moved it.
            let first = with_copies
                .iter()
                .position(|record| identity(record) == identity(&copy))
                .unwrap();
            let place = first + 1 + random.below(with_copies.len() - first);
            with_copies.insert(place, copy);
        }
        let apex = soa.name.clone();
        let messages = stream(
            &apex,
            RecordType::AXFR,
            &whole_stream(&soa, &with_copies),
            512,
        );
        let got = read(&apex, Mode::Axfr, &messages);
        assert_eq!(matches(&soa, &records, &got), Ok(()), "round {round}");
    }
}
