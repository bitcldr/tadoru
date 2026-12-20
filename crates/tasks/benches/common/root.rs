//! A root zone of the size and the shape of the real one, signed by a key of `test-signing`, for
//! the bench of a try of a local root and its test.
//!
//! The counts follow the root zone of 2026-12-09 that `crates/zone/tests/data/zonemd/` keeps:
//! 1,435 TLDs, 24,904 records, some 5.3 NS records and 4.1 names of glue for each TLD, a DS set at
//! 94 % of the TLDs, and an NSEC chain over the apex and every TLD. This root holds 24,869 records.
//!
//! - [`TLDS`] TLDs. The first is `net`, below whose cut the 13 root servers have their glue. The
//!   label of each other TLD is three letters of its number in base 26, then 0 to 5 more letters,
//!   so the labels run from 3 to 8 letters.
//! - The NS set of TLD `n` holds `NS_COUNTS[n % 20]` servers. The first four are below the cut,
//!   `nsK.nic.<tld>.`, and five where the set holds eight. Each has an A record, and an AAAA record
//!   for 39 names of 40. The others are names under `net` with no glue.
//! - A DS set at 16 TLDs of 17, of two records at every 7th of them and of one at the others.
//! - The apex: the SOA with the timers of the real root, 13 NS, a DNSKEY set of three keys of
//!   which one signs, an NSEC and a ZONEMD record of SIMPLE and SHA-384. Each set of the apex, each
//!   DS set and each NSEC set is signed.
//!
//! The signatures are Ed25519, of 64 octets, where the root signs with RSA/SHA-256 of 256 octets.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dns_proto::{
    Algorithm, Class, DigestType, Dnskey, DnskeyFlags, Ds, Name, Nsec, RData, Record, RecordType,
    Serial, Soa, Ttl, TypeBitmap, Zonemd,
};
use resolver::testing::Signed;
use zone::zonemd::HashAlgorithm;

/// The TLDs of the generated root.
pub const TLDS: usize = 1_450;

/// The NS records of TLD `n`: `NS_COUNTS[n % 20]`, 5.2 on average.
const NS_COUNTS: [usize; 20] = [4, 6, 4, 6, 4, 6, 4, 6, 4, 6, 4, 6, 2, 5, 6, 8, 4, 6, 8, 5];

/// The servers of a TLD that are below its cut, with glue: four, and five of a set of eight.
fn glue_names(count: usize) -> usize {
    if count >= 8 { 5 } else { 4 }
}

/// The lifetimes of the real root: the SOA and the NSEC sets, the apex NS set, the DNSKEY set, the
/// delegations with their glue, and the DS sets.
const DAY: u32 = 86_400;
const DAYS_2: u32 = 172_800;
const DAYS_6: u32 = 518_400;

/// What the generator makes once: the key that signs, the window of its signatures, and every
/// record but the SOA and the ZONEMD record, with their signatures.
pub struct Generator {
    signer: Signed,
    window: (u32, u32),
    body: Vec<Record<'static>>,
}

impl Generator {
    /// A root with a new key, whose signatures hold from 2 days before `now` to 14 days after.
    pub fn new(now: SystemTime) -> Self {
        let at = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let at = u32::try_from(at).unwrap_or(u32::MAX);
        let mut generator = Self {
            signer: Signed::around_now("."),
            window: (at.saturating_sub(2 * DAY), at.saturating_add(14 * DAY)),
            body: Vec::new(),
        };
        generator.body = generator.body();
        generator
    }

    /// The key of this root as the only trust anchor.
    pub fn anchors(&self) -> Arc<resolver::Anchors> {
        Arc::new(resolver::Anchors::new(self.signer.anchor()))
    }

    /// Every record of the root at `serial`, its SOA and its ZONEMD record among them.
    pub fn root(&self, serial: u32) -> Vec<Record<'static>> {
        let mut records = self.sign(vec![soa(serial)]);
        records.extend(self.body.iter().cloned());
        let digest = zone::zonemd::simple_digest(&Name::root(), &records, HashAlgorithm::Sha384);
        let zonemd = Zonemd::new(
            Serial::new(serial),
            1,
            HashAlgorithm::Sha384.value(),
            digest,
        );
        records.extend(self.sign(vec![record(".", DAY, RData::Zonemd(zonemd))]));
        records
    }

    fn sign(&self, records: Vec<Record<'static>>) -> Vec<Record<'static>> {
        self.signer.sign_within(records, self.window)
    }

    /// The records of the root but its SOA and its ZONEMD record.
    fn body(&self) -> Vec<Record<'static>> {
        let mut labels: Vec<String> = (0..TLDS).map(label).collect();
        labels.sort();
        let mut records = Vec::new();
        let servers: Vec<Record<'static>> = ROOT_SERVERS
            .iter()
            .map(|server| {
                record(
                    ".",
                    DAYS_6,
                    RData::Ns(name(&format!("{server}.root-servers.net."))),
                )
            })
            .collect();
        records.extend(self.sign(servers));
        let keys = vec![
            record(".", DAYS_2, RData::Dnskey(self.signer.dnskey.clone())),
            record(".", DAYS_2, RData::Dnskey(other_key(1))),
            record(".", DAYS_2, RData::Dnskey(other_key(2))),
        ];
        records.extend(self.sign(keys));
        let apex = [
            RecordType::NS,
            RecordType::SOA,
            RecordType::RRSIG,
            RecordType::NSEC,
            RecordType::DNSKEY,
            RecordType::ZONEMD,
        ];
        records.extend(self.sign(vec![nsec(".", &labels[0], &apex)]));
        let mut glue = 0usize;
        for (at, tld) in labels.iter().enumerate() {
            let n = number_of(tld);
            let next = labels.get(at + 1).map_or(".", String::as_str);
            records.extend(self.delegation(n, tld, next, &mut glue));
        }
        for (k, server) in ROOT_SERVERS.iter().enumerate() {
            let owner = format!("{server}.root-servers.net.");
            let k = u8::try_from(k).unwrap_or(0);
            records.push(record(
                &owner,
                DAYS_6,
                RData::A(Ipv4Addr::new(192, 0, 2, k + 1)),
            ));
            let six = Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, u16::from(k) + 1);
            records.push(record(&owner, DAYS_6, RData::Aaaa(six)));
        }
        records
    }

    /// The records of TLD `n` with the label `tld`, whose NSEC names `next`: its NS set, its glue,
    /// its DS set where it has one, and its NSEC, each DS and NSEC set signed. `glue` counts the
    /// names of glue so far.
    fn delegation(
        &self,
        n: usize,
        tld: &str,
        next: &str,
        glue: &mut usize,
    ) -> Vec<Record<'static>> {
        let mut records = Vec::new();
        let count = NS_COUNTS[n % NS_COUNTS.len()];
        let below = glue_names(count);
        for k in 0..count {
            let server = if k < below {
                format!("ns{k}.nic.{tld}.")
            } else {
                format!("ns{k}.host{}.net.", n % 97)
            };
            records.push(record(&format!("{tld}."), DAYS_2, RData::Ns(name(&server))));
            if k < below {
                records.extend(addresses(&server, *glue));
                *glue += 1;
            }
        }
        let signed = n % 17 != 16;
        if signed {
            let mut ds = vec![record(&format!("{tld}."), DAY, RData::Ds(ds_of(n, 0)))];
            if n.is_multiple_of(7) {
                ds.push(record(&format!("{tld}."), DAY, RData::Ds(ds_of(n, 1))));
            }
            records.extend(self.sign(ds));
        }
        let types: &[RecordType] = if signed {
            &[
                RecordType::NS,
                RecordType::DS,
                RecordType::RRSIG,
                RecordType::NSEC,
            ]
        } else {
            &[RecordType::NS, RecordType::RRSIG, RecordType::NSEC]
        };
        let next = if next == "." {
            String::from(".")
        } else {
            format!("{next}.")
        };
        records.extend(self.sign(vec![nsec(&format!("{tld}."), &next, types)]));
        records
    }
}

/// The letters of the root servers.
const ROOT_SERVERS: [&str; 13] = [
    "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m",
];

/// The label of TLD `n`: `net` for 0, else three letters of `n` in base 26 and `n % 6` more.
fn label(n: usize) -> String {
    if n == 0 {
        return String::from("net");
    }
    let letter = |value: usize| char::from(b'a' + u8::try_from(value % 26).unwrap_or(0));
    let mut text: String = [n / 676, n / 26, n].into_iter().map(letter).collect();
    text.extend(std::iter::repeat_n('x', n % 6));
    text
}

/// The number of the TLD whose label is `tld`, the inverse of [`label`].
fn number_of(tld: &str) -> usize {
    if tld == "net" {
        return 0;
    }
    tld.bytes()
        .take(3)
        .fold(0, |number, letter| number * 26 + usize::from(letter - b'a'))
}

/// The A record of `server`, the glue name number `glue`, and its AAAA record for 39 of 40.
fn addresses(server: &str, glue: usize) -> Vec<Record<'static>> {
    let [_, _, high, low] = u32::try_from(glue).unwrap_or(0).to_be_bytes();
    let mut records = vec![record(
        server,
        DAYS_2,
        RData::A(Ipv4Addr::new(198, 18, high, low)),
    )];
    if glue % 40 != 39 {
        let six = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, u16::from(high), u16::from(low));
        records.push(record(server, DAYS_2, RData::Aaaa(six)));
    }
    records
}

/// DS record `k` of TLD `n`: a key tag, the algorithm 8 or 13, and a digest of SHA-256 that names
/// no key, which no step of a try reads.
fn ds_of(n: usize, k: usize) -> Ds<'static> {
    let tag = u16::try_from((n * 7 + k * 13_001) % 65_536).unwrap_or(0);
    let algorithm = if n.is_multiple_of(3) {
        Algorithm::ECDSAP256SHA256
    } else {
        Algorithm::RSASHA256
    };
    let digest: Vec<u8> = (0..32)
        .map(|at| u8::try_from((n + k + at) % 256).unwrap_or(0))
        .collect();
    Ds::new(tag, algorithm, DigestType::SHA256, digest)
}

/// A DNSKEY of the apex that signs nothing, as the key of a zone that waits for a roll.
fn other_key(k: u8) -> Dnskey<'static> {
    Dnskey::new(
        DnskeyFlags::new(256),
        Dnskey::PROTOCOL,
        Algorithm::ED25519,
        vec![k; 32],
    )
}

/// The SOA record of the root at `serial`, with the timers of the real root.
fn soa(serial: u32) -> Record<'static> {
    let soa = Soa {
        mname: name("a.root-servers.net."),
        rname: name("nstld.verisign-grs.com."),
        serial: Serial::new(serial),
        refresh: 1_800,
        retry: 900,
        expire: 604_800,
        minimum: DAY,
    };
    record(".", DAY, RData::Soa(soa))
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap_or_else(Name::root)
}

fn record(owner: &str, ttl: u32, rdata: RData<'static>) -> Record<'static> {
    Record::new(
        name(owner),
        Class::IN,
        Ttl::new(ttl).unwrap_or(Ttl::ZERO),
        rdata,
    )
}

fn nsec(owner: &str, next: &str, types: &[RecordType]) -> Record<'static> {
    let next = if next == "." || next.ends_with('.') {
        name(next)
    } else {
        name(&format!("{next}."))
    };
    let nsec = Nsec {
        next_domain_name: next,
        type_bit_maps: TypeBitmap::from_types(types),
    };
    record(owner, DAY, RData::Nsec(nsec))
}
