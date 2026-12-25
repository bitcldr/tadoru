//! Fuzz the reader of the file of a signed version: any octets in, a version or a refusal out, and
//! never a panic.
//!
//! The first octet chooses the input. Zero, the rest is the file as it is. Else the rest edits a
//! valid file of one signed zone, three octets for each edit: where, and what. With the
//! bit 4 of the first octet that zone has its NSEC chain, and with the bit 8 its NSEC3 chain. With
//! the two low bits of the first octet, the target then puts a right checksum on the header and a
//! right digest on the body, as both stand after the edits, so the rules of the body are reached,
//! which random octets never pass.
//!
//! A file that reads and goes onto its source writes again to the same octets.
#![no_main]

use std::sync::{Arc, OnceLock};
use std::time::{Duration, UNIX_EPOCH};

use dns_proto::{
    Algorithm, Class, Dnskey, DnskeyFlags, Name, RData, Record, RecordType, Rrsig, Serial, Ttl,
};
use libfuzzer_sys::fuzz_target;
use zone::sign::{
    Covered, Draft, Judged, Limit, NoSignature, Reuse, SignatureDays, SigningRules, ZoneKey,
};
use zone::signed_file::{Base, Change, Denial, Encoded, Header, Made, Policy, SignedFile};
use zone::{Zone, ZoneId};

const SOURCE: &str = "$TTL 300\n@ IN SOA ns admin 5 3600 600 604800 300\n@ IN NS ns\n\
                      ns IN A 192.0.2.1\nMixed IN TXT \"text\"\nsub IN NS ns.sub\n\
                      ns.sub IN A 192.0.2.2\n";

fn apex() -> Name<'static> {
    Name::from_text("example.test").expect("a name")
}

fn source() -> Zone {
    let id = ZoneId::new("example-test").expect("an id");
    Zone::read(id, apex(), SOURCE).expect("a zone")
}

/// A key whose signature is always the same octets.
struct Key(Dnskey<'static>);

impl ZoneKey for Key {
    fn dnskey(&self) -> &Dnskey<'static> {
        &self.0
    }

    fn signs(&self, _: Covered) -> bool {
        true
    }

    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, NoSignature> {
        Ok(vec![2; 64])
    }

    fn made(&self, _: &[u8], _: &[u8]) -> bool {
        true
    }
}

fn key() -> Key {
    Key(Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ECDSAP256SHA256,
        vec![1; 64],
    ))
}

/// The source as the signer signs it, with a chain of `denial`.
fn chained(denial: Denial) -> Zone {
    let rules = SigningRules {
        days: SignatureDays::new(30).expect("days"),
        denial,
    };
    let limit = Limit {
        signatures: usize::MAX,
        octets: usize::MAX,
        stop: &|| false,
    };
    let (keys, now) = ([key()], UNIX_EPOCH + Duration::from_secs(1_900_000_000));
    let source = Arc::new(source());
    let draft = Draft::of(source, Reuse::Nothing, rules, &keys, now, &limit).expect("a draft");
    let base = zone::sign::Base::default();
    match draft.judge(base, &keys, &limit).expect("a judgement") {
        Judged::Changed(changed) => changed
            .finish(Serial::new(1_000_000), &keys, &limit)
            .expect("a version")
            .into_zone(),
        Judged::Same(_) => panic!("there is no version before"),
    }
}

/// The source with the signatures of a version from before the chain.
fn chainless() -> Zone {
    let zone = source();
    let mut soa = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .expect("a SOA")
        .clone();
    let RData::Soa(fields) = &mut soa.rdata else {
        panic!("no SOA");
    };
    fields.serial = Serial::new(1_000_000);
    let Key(key) = key();
    let signature = |owner: &str, covered, ttl| {
        let owner = Name::from_text(owner).expect("a name");
        let signature = Rrsig::new(
            covered,
            Algorithm::ECDSAP256SHA256,
            u8::try_from(owner.rrsig_label_count()).expect("few labels"),
            ttl,
            2_000_000_000,
            1_900_000_000,
            key.key_tag(),
            apex(),
            vec![2; 64],
        );
        let ttl = Ttl::new(ttl).expect("a ttl");
        Record::new(owner, Class::IN, ttl, RData::Rrsig(signature))
    };
    let mut overlay = vec![
        Record::new(
            apex(),
            Class::IN,
            Ttl::new(3_600).expect("a ttl"),
            RData::Dnskey(key.clone()),
        ),
        signature("example.test", RecordType::SOA, 300),
        signature("Mixed.example.test", RecordType::TXT, 300),
    ];
    zone.with_signed(soa, overlay).expect("a signed zone")
}

/// The file of the signed source, with no chain and with each one.
fn valid(denial: Option<Denial>) -> &'static [u8] {
    static FILES: [OnceLock<Vec<u8>>; 3] = [const { OnceLock::new() }; 3];
    let at = match denial {
        None => 0,
        Some(Denial::Nsec) => 1,
        Some(Denial::Nsec3) => 2,
    };
    FILES[at].get_or_init(|| {
        let zone = denial.map_or_else(chainless, chained);
        let made = Made {
            key: [3; 32],
            policy: Policy {
                algorithm: Algorithm::ECDSAP256SHA256,
                split_keys: false,
                denial: denial.unwrap_or(Denial::Nsec),
                signature_days: 30,
            },
            base: Base::Row {
                serial: Serial::new(9),
                digest_version: 1,
                digest: Some([4; 32]),
            },
            change: Change::Decision {
                command: String::from("apply:7#1"),
            },
        };
        let mut file = Vec::new();
        let encoded = Encoded::of(&zone).expect("a version");
        encoded.write_to(&made, &mut file).expect("a write");
        file
    })
}

/// The octets of the header that `file` says it has, where it has them.
fn header_length(file: &[u8]) -> Option<usize> {
    let length = usize::from(u16::from_be_bytes(*file.get(10..12)?.first_chunk()?));
    (length >= 48 && length <= file.len()).then_some(length)
}

/// The record forms of `body`, where it splits into them.
fn forms(mut body: &[u8]) -> Option<Vec<&[u8]>> {
    let mut forms = Vec::new();
    while !body.is_empty() {
        let mut at = 0;
        loop {
            let label = usize::from(*body.get(at)?);
            at += 1 + label;
            if label == 0 {
                break;
            }
        }
        let length = u16::from_be_bytes(*body.get(at + 8..at + 10)?.first_chunk()?);
        let end = at + 10 + usize::from(length);
        forms.push(body.get(..end)?);
        body = &body[end..];
    }
    Some(forms)
}

/// Put a right digest of the body and a right checksum of the header on `file`, and the count and
/// the octets of the body in its header.
fn seal(file: &mut [u8]) {
    let Some(length) = header_length(file) else {
        return;
    };
    let (header, body) = file.split_at_mut(length);
    let Some(forms) = forms(body) else {
        return;
    };
    let mut digest =
        blake3::Hasher::new_derive_key("tadoru 2026-10-28 zone content digest version 1");
    digest.update(&(forms.len() as u64).to_be_bytes());
    for form in &forms {
        digest.update(&(form.len() as u64).to_be_bytes());
        digest.update(form);
    }
    digest.update(&0_u64.to_be_bytes());
    // The apex, then the version of the digest rules, the source, the key and the served serial.
    let mut at = 12;
    while let Some(&label) = header.get(at) {
        at += 1 + usize::from(label);
        if label == 0 {
            break;
        }
    }
    let at = at + 2 + 32 + 32 + 4;
    if let Some(field) = header.get_mut(at..at + 32) {
        field.copy_from_slice(digest.finalize().as_bytes());
    }
    let count = u32::try_from(forms.len()).unwrap_or(u32::MAX);
    let octets = body.len() as u64;
    let end = length - 32;
    header[end - 12..end - 8].copy_from_slice(&count.to_be_bytes());
    header[end - 8..end].copy_from_slice(&octets.to_be_bytes());
    let mut sum = blake3::Hasher::new_derive_key("tadoru 2026-12-24 signed file header");
    sum.update(&header[..end]);
    header[end..].copy_from_slice(sum.finalize().as_bytes());
}

fn check(file: &[u8]) {
    let _ = Header::read_from(&mut &file[..]);
    let Ok(read) = SignedFile::read_from(&apex(), file.len() as u64, &mut &file[..]) else {
        return;
    };
    let header = read.header().clone();
    let Ok(zone) = read.onto(source()) else {
        return;
    };
    let mut written = Vec::new();
    let encoded = Encoded::of(&zone).expect("a zone that was read");
    let again = encoded
        .write_to(header.made(), &mut written)
        .expect("a write");
    assert_eq!(again, header);
    assert_eq!(written, file);
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode == 0 {
        check(rest);
        return;
    }
    let mut file = valid(match mode & 12 {
        0 => None,
        4 => Some(Denial::Nsec),
        _ => Some(Denial::Nsec3),
    })
    .to_vec();
    for edit in rest.chunks_exact(3) {
        let at = usize::from(u16::from_be_bytes([edit[0], edit[1]])) % (file.len() + 1);
        match mode >> 6 {
            0 | 1 if at < file.len() => file[at] = edit[2],
            0 | 1 => file.push(edit[2]),
            2 => file.insert(at, edit[2]),
            _ if at < file.len() => {
                file.remove(at);
            }
            _ => {}
        }
    }
    if mode & 3 != 0 {
        seal(&mut file);
    }
    check(&file);
});
