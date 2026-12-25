//! A zone signed by real keys, a service that answers from it, and a validator of its answers. The
//! tests of the signed answers, the count of their allocations, the bench and the fuzz target
//! `signed_answer` share it.
//!
//! The validator reads the octets that the service wrote. It checks each signature with the keys of
//! the zone, and each denial with [`resolver::denial`]. A fault that the signer and the validator
//! share passes both, so the tests also hold fixed lists of records, and `delv` runs apart.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use dns_proto::{
    Algorithm, Dnskey, DnskeyFlags, Message, Name, RData, Rcode, Record, RecordType, Rrsig, Serial,
};
use pipeline::{DnsService, PeerAddress, QueryContext, Relays, Response, Transport};
use resolver::denial::{Claim, plan};
use resolver::{CandidateKeys, CryptoBudget, DsMatch, Expansion, SerialTime, Support, ZoneKeys};
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, ED25519, EcdsaKeyPair,
    Ed25519KeyPair, KeyPair, UnparsedPublicKey,
};
use tadoru_core::{Evidence, RecordSet};
use zone::sign::{
    Base, Covered, Draft, Judged, Limit, NoSignature, Reuse, SignatureDays, SigningRules, ZoneKey,
};
use zone::signed_file::Denial;
use zone::{Zone, ZoneId};

/// How many questions one input of the fuzz target asks.
pub const QUESTIONS: usize = 4;

/// The time that the zones are signed and judged at, in seconds since 1970.
pub const NOW: u64 = 1_790_000_000;

/// The serial of the source and of the signed form, so both serve one SOA.
pub const SERIAL: u32 = 1_081_539_377;

/// The zone of RFC 4035 appendix A, without its keys and signatures, and more names: an empty
/// non-terminal, an alias to each kind of end, and a name of mixed case. Its negative answers live
/// for less than its SOA.
pub const EXAMPLE: &str = "$TTL 3600\n\
@ IN SOA ns1 bugs.x.w 1081539377 3600 300 3600000 1800\n\
@ NS ns1\n\
@ NS ns2\n\
@ MX 1 xx\n\
a NS ns1.a\n\
a NS ns2.a\n\
a DS 57855 5 1 B6DCD485719ADCA18E5F3D48A2331627FDD3636B\n\
ns1.a A 192.0.2.5\n\
ns2.a A 192.0.2.6\n\
ai A 192.0.2.9\n\
ai HINFO \"cpu\" \"os\"\n\
ai AAAA 2001:db8::f00:baa9\n\
b NS ns1.b\n\
b NS ns2.b\n\
ns1.b A 192.0.2.7\n\
ns2.b A 192.0.2.8\n\
ns1 A 192.0.2.1\n\
ns2 A 192.0.2.2\n\
*.w MX 1 ai\n\
x.w MX 1 xx\n\
x.y.w MX 1 xx\n\
xx A 192.0.2.10\n\
xx HINFO \"cpu\" \"other\"\n\
xx AAAA 2001:db8::f00:baaa\n\
leaf.deep A 192.0.2.11\n\
to-data CNAME ai\n\
to-none CNAME nothing\n\
to-wild CNAME q.r.w\n\
to-cut CNAME mc.b\n\
to-other CNAME host.other.\n\
zz DNAME deep\n";

/// The zone that an alias of [`EXAMPLE`] leads to.
pub const OTHER: &str = "$TTL 600\n\
@ IN SOA ns admin 1081539377 3600 300 3600000 900\n\
@ NS ns\n\
ns A 192.0.2.20\n\
host A 192.0.2.21\n";

pub fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

enum Pair {
    Ed25519(Ed25519KeyPair),
    P256(EcdsaKeyPair),
}

/// A key that signs the whole zone, with real signatures.
pub struct TestKey {
    dnskey: Dnskey<'static>,
    pair: Pair,
}

impl TestKey {
    fn of(algorithm: Algorithm, public: Vec<u8>, pair: Pair) -> Self {
        let dnskey = Dnskey::new(DnskeyFlags::new(257), Dnskey::PROTOCOL, algorithm, public);
        Self { dnskey, pair }
    }

    /// The Ed25519 key of a seed that repeats `number`. Its signatures are the same at each run.
    pub fn ed25519(number: u8) -> Self {
        let pair = Ed25519KeyPair::from_seed_unchecked(&[number; 32]).unwrap();
        let public = pair.public_key().as_ref().to_vec();
        Self::of(Algorithm::ED25519, public, Pair::Ed25519(pair))
    }

    /// A new key of ECDSA P-256.
    pub fn p256() -> Self {
        let random = ring::rand::SystemRandom::new();
        let rules = &ECDSA_P256_SHA256_FIXED_SIGNING;
        let file = EcdsaKeyPair::generate_pkcs8(rules, &random).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(rules, file.as_ref(), &random).unwrap();
        // DNSSEC leaves out the first octet, which names the form of the point (RFC 6605 section 4).
        let public = pair.public_key().as_ref()[1..].to_vec();
        Self::of(Algorithm::ECDSAP256SHA256, public, Pair::P256(pair))
    }
}

impl ZoneKey for TestKey {
    fn dnskey(&self) -> &Dnskey<'static> {
        &self.dnskey
    }

    fn signs(&self, _: Covered) -> bool {
        true
    }

    fn sign(&self, octets: &[u8]) -> Result<Vec<u8>, NoSignature> {
        match &self.pair {
            Pair::Ed25519(pair) => Ok(pair.sign(octets).as_ref().to_vec()),
            Pair::P256(pair) => pair
                .sign(&ring::rand::SystemRandom::new(), octets)
                .map(|signature| signature.as_ref().to_vec())
                .map_err(|_| NoSignature),
        }
    }

    fn made(&self, octets: &[u8], signature: &[u8]) -> bool {
        match &self.pair {
            Pair::Ed25519(pair) => {
                UnparsedPublicKey::new(&ED25519, pair.public_key()).verify(octets, signature)
            }
            Pair::P256(pair) => UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pair.public_key())
                .verify(octets, signature),
        }
        .is_ok()
    }
}

/// A key that writes `octets` octets for each signature, which no key verifies: the size of RSA.
pub struct SizedKey {
    dnskey: Dnskey<'static>,
    octets: usize,
}

impl SizedKey {
    /// `number` tells two keys apart.
    pub fn rsa(octets: usize, number: u8) -> Self {
        let public = vec![number; octets + 4];
        let algorithm = Algorithm::RSASHA256;
        let dnskey = Dnskey::new(DnskeyFlags::new(257), Dnskey::PROTOCOL, algorithm, public);
        Self { dnskey, octets }
    }
}

impl ZoneKey for SizedKey {
    fn dnskey(&self) -> &Dnskey<'static> {
        &self.dnskey
    }

    fn signs(&self, _: Covered) -> bool {
        true
    }

    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, NoSignature> {
        Ok(vec![2; self.octets])
    }

    fn made(&self, _: &[u8], _: &[u8]) -> bool {
        true
    }
}

/// The zone of `text` at `apex`, not signed, or `None` where the reader refuses it.
pub fn plain(apex: &str, text: &str) -> Option<Zone> {
    let id = format!("{}-zone", apex.trim_end_matches('.').replace('.', "-"));
    Zone::read(ZoneId::new(&id).unwrap(), name(apex), text).ok()
}

/// The zone of `text` at `apex` as the signer signs it at `now` with `keys`, or `None` where the
/// reader refuses it or it takes no chain of this kind.
pub fn signed_at<K: ZoneKey>(
    apex: &str,
    text: &str,
    denial: Denial,
    keys: &[K],
    now: u64,
) -> Option<Zone> {
    let source = plain(apex, text)?;
    let serial = source.served_soa().serial.value();
    made(source, serial, denial, keys, now)
}

/// The signed form of `source`, which serves the serial `serial`.
fn made<K: ZoneKey>(
    source: Zone,
    serial: u32,
    denial: Denial,
    keys: &[K],
    now: u64,
) -> Option<Zone> {
    let rules = SigningRules {
        days: SignatureDays::new(30).unwrap(),
        denial,
    };
    let limit = Limit {
        signatures: usize::MAX,
        octets: usize::MAX,
        stop: &|| false,
    };
    let now = UNIX_EPOCH + Duration::from_secs(now);
    let draft = Draft::of(Arc::new(source), Reuse::Nothing, rules, keys, now, &limit).ok()?;
    match draft
        .judge(Base::default(), keys, &limit)
        .expect("a judgement")
    {
        Judged::Changed(changed) => Some(
            changed
                .finish(Serial::new(serial), keys, &limit)
                .expect("a version")
                .into_zone(),
        ),
        Judged::Same(_) => panic!("there is no version before"),
    }
}

/// [`signed`], with `serial` as the served serial.
pub fn signed_serving<K: ZoneKey>(
    apex: &str,
    text: &str,
    serial: u32,
    denial: Denial,
    keys: &[K],
) -> Option<Zone> {
    made(plain(apex, text)?, serial, denial, keys, NOW)
}

/// [`signed_at`] at [`NOW`].
pub fn signed<K: ZoneKey>(apex: &str, text: &str, denial: Denial, keys: &[K]) -> Option<Zone> {
    signed_at(apex, text, denial, keys, NOW)
}

/// `zone` with `change` made to the list of the records of its signed form.
pub fn altered(zone: &Zone, change: impl FnOnce(&mut Vec<Record<'static>>)) -> Zone {
    let mut soa = None;
    let mut overlay = Vec::new();
    for form in zone.transferable() {
        let (record, _) = Record::parse(&form, 0).expect("a record");
        match record.record_type() {
            RecordType::SOA => soa = Some(record.into_owned()),
            RecordType::DNSKEY
            | RecordType::RRSIG
            | RecordType::NSEC
            | RecordType::NSEC3
            | RecordType::NSEC3PARAM => overlay.push(record.into_owned()),
            _ => {}
        }
    }
    change(&mut overlay);
    let soa = soa.expect("a SOA record");
    zone.clone()
        .with_signed(soa, overlay)
        .expect("a signed form")
}

/// What a query sets beside its question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bits {
    /// The size of the OPT record, or none for a query with no OPT record.
    pub size: Option<u16>,
    pub dnssec: bool,
    pub recursion: bool,
    pub authentic: bool,
    pub checking_disabled: bool,
}

/// DO set, room for any answer, and no other bit.
pub const DO: Bits = Bits {
    size: Some(4_096),
    dnssec: true,
    recursion: false,
    authentic: false,
    checking_disabled: false,
};

/// The same with DO clear.
pub const CLEAR: Bits = Bits {
    dnssec: false,
    ..DO
};

/// A query for `asked`, with the case of its letters as it is written.
pub fn query(asked: &str, qtype: RecordType, bits: Bits) -> Vec<u8> {
    let flags = [
        u8::from(bits.recursion),
        (u8::from(bits.authentic) << 5) | (u8::from(bits.checking_disabled) << 4),
    ];
    let options = u8::from(bits.size.is_some());
    let mut bytes = vec![0x12, 0x34, flags[0], flags[1], 0, 1, 0, 0, 0, 0, 0, options];
    for label in asked.split('.').filter(|label| !label.is_empty()) {
        bytes.push(u8::try_from(label.len()).unwrap());
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.push(0);
    bytes.extend_from_slice(&qtype.value().to_be_bytes());
    bytes.extend_from_slice(&[0, 1]);
    if let Some(size) = bits.size {
        bytes.extend_from_slice(&[0, 0, 41]);
        bytes.extend_from_slice(&size.to_be_bytes());
        bytes.extend_from_slice(&[0, 0, u8::from(bits.dnssec) << 7, 0, 0, 0]);
    }
    bytes
}

/// A service of some zones, and the runtime that drives it.
pub struct Server {
    pub service: DnsService,
    runtime: tokio::runtime::Runtime,
}

impl Server {
    pub fn of(service: DnsService) -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        Self { service, runtime }
    }

    /// A server of `zones`, which sends up to 4096 octets over UDP and resolves nothing.
    pub fn serving(zones: Vec<Zone>) -> Self {
        let zones = zone::Zones::new(zones, zone::Served::Upstream).expect("zones");
        let settings = pipeline::Settings {
            zones: Arc::new(zones),
            edns_answer_payload: 4_096,
            rates: tadoru_core::RateLimits::off(),
            ..pipeline::Settings::default()
        };
        let service = DnsService::new();
        service.reload(tadoru_core::Revision::new(1), settings);
        Self::of(service)
    }

    /// The octets of the reply to `query`.
    pub fn ask(&self, query: &[u8], transport: Transport) -> Vec<u8> {
        let context = QueryContext::new(
            PeerAddress::new(SocketAddr::from(([127, 0, 0, 1], 53_535))).unwrap(),
            SocketAddr::from(([127, 0, 0, 1], 53)),
            transport,
            4_096,
            Relays::PLAIN,
        );
        let mut out = Vec::new();
        let response = self
            .runtime
            .block_on(self.service.handle(query, context, &mut out));
        assert!(matches!(response, Response::Answered), "{response:?}");
        out
    }

    /// The whole reply over TCP.
    pub fn whole(&self, asked: &str, qtype: RecordType, bits: Bits) -> Message<'static> {
        let reply = self.ask(&query(asked, qtype, bits), Transport::Tcp);
        Message::parse(&reply).expect("a reply").into_owned()
    }
}

/// The type of `record`, with the type that it covers where it is a signature.
fn kind(record: &Record<'_>) -> (RecordType, Option<RecordType>) {
    match &record.rdata {
        RData::Rrsig(rrsig) => (RecordType::RRSIG, Some(rrsig.type_covered())),
        _ => (record.record_type(), None),
    }
}

/// `record` as its owner, its type and the type that it covers, for a list that a test writes out.
pub fn line(record: &Record<'_>) -> String {
    let owner = record.name.to_string();
    let owner = match owner.trim_end_matches('.') {
        "" => ".",
        owner => owner,
    };
    match kind(record) {
        (_, Some(covered)) => format!("{owner} RRSIG {covered}"),
        (rtype, None) => format!("{owner} {rtype}"),
    }
}

pub fn lines(records: &[Record<'_>]) -> Vec<String> {
    records.iter().map(line).collect()
}

/// The keys of `zone`, a zone that `keys` signs, as a validator that trusts the first of them has
/// them.
pub fn keys_of(zone: &Zone, anchor: &Dnskey<'static>) -> ZoneKeys {
    let zone::Found::Data(set) = zone.look_up(zone.apex(), RecordType::DNSKEY) else {
        panic!("no DNSKEY set");
    };
    let signatures = zone.signatures(zone.apex(), RecordType::DNSKEY).to_vec();
    let set = RecordSet::new(set.to_vec())
        .and_then(|set| set.with_signatures(signatures))
        .expect("a set");
    let candidates = CandidateKeys::new(&set, Support::default()).expect("keys");
    let DsMatch::Matched(entry) = candidates.match_anchor(std::slice::from_ref(anchor)) else {
        panic!("the anchor is not in the set");
    };
    entry
        .authenticate(SerialTime::from_unix(NOW), &mut CryptoBudget::default())
        .expect("the keys")
        .0
}

/// What a validator took from an answer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Took {
    Data,
    Wildcard,
    NoData,
    NoName,
    SignedReferral,
    UnsignedReferral,
    /// Aliases alone, whose end no zone of the server holds.
    Aliases,
}

/// The set of `rtype` at `owner` in `section`, with its signatures.
/// The records of `reply` that belong to the zone `apex`.
fn part(reply: &Message<'static>, apex: &Name<'_>) -> Message<'static> {
    let mut part = reply.clone();
    for section in [
        &mut part.answers,
        &mut part.authorities,
        &mut part.additionals,
    ] {
        section.retain(|record| record.name.is_subdomain_of(apex));
    }
    part
}

fn set_in(section: &[Record<'static>], owner: &Name<'_>, rtype: RecordType) -> Option<RecordSet> {
    let (mut set, mut signatures) = (Vec::new(), Vec::new());
    for record in section.iter().filter(|record| record.name == *owner) {
        match kind(record) {
            (_, Some(covered)) if covered == rtype => signatures.push(record.clone()),
            (held, None) if held == rtype => set.push(record.clone()),
            _ => {}
        }
    }
    RecordSet::new(set)?.with_signatures(signatures)
}

/// The records of denial in the authority section, each set with its signatures.
fn evidence(reply: &Message<'static>) -> Evidence {
    let sets = reply
        .authorities
        .iter()
        .filter(|record| matches!(record.record_type(), RecordType::NSEC | RecordType::NSEC3))
        .map(|record| {
            set_in(&reply.authorities, &record.name, record.record_type()).expect("a set")
        })
        .collect();
    Evidence::new(sets, Vec::new()).expect("evidence")
}

/// The name that the aliases of `reply` lead to from `asked`.
fn end_of(reply: &Message<'static>, asked: &Name<'static>, qtype: RecordType) -> Name<'static> {
    let mut end = asked.clone();
    while qtype != RecordType::CNAME
        && let Some(target) = reply.answers.iter().find_map(|record| match &record.rdata {
            RData::Cname(target) if record.name == end => Some(target.clone()),
            _ => None,
        })
    {
        end = target;
    }
    end
}

/// [`judge`] for a drawn question. It gives no verdict on the answer that DS has no data at `apex`,
/// also behind an alias: the zone above proves that one, so this zone cannot.
pub fn judge_drawn(
    reply: &Message<'static>,
    asked: &Name<'static>,
    qtype: RecordType,
    apex: &Name<'static>,
    keys: &ZoneKeys,
) -> Result<Option<Took>, String> {
    let end = end_of(reply, asked, qtype);
    let of_the_zone_above = qtype == RecordType::DS
        && reply.rcode() == Rcode::NOERROR
        && end == *apex
        && set_in(&reply.answers, &end, qtype).is_none();
    match judge(reply, asked, qtype, keys) {
        Err(_) if of_the_zone_above => Ok(None),
        judged => judged.map(Some),
    }
}

/// Change an octet of the signature that `record` is, or say that it is none.
pub fn damage(record: &mut Record<'static>) -> bool {
    let RData::Rrsig(rrsig) = &record.rdata else {
        return false;
    };
    let mut signature = rrsig.signature().to_vec();
    signature[0] ^= 1;
    record.rdata = RData::Rrsig(Rrsig::new(
        rrsig.type_covered(),
        rrsig.algorithm(),
        rrsig.labels(),
        rrsig.original_ttl(),
        rrsig.signature_expiration(),
        rrsig.signature_inception(),
        rrsig.key_tag(),
        rrsig.signer_name().clone(),
        signature,
    ));
    true
}

/// Judge `reply`, whole, to the question for `qtype` at `asked` as a validator with `keys` does, or
/// say what is wrong with it. Each alias of the zone of `keys` is judged hop by hop. An alias of
/// another zone is followed and taken as it is.
pub fn judge(
    reply: &Message<'static>,
    asked: &Name<'static>,
    qtype: RecordType,
    keys: &ZoneKeys,
) -> Result<Took, String> {
    let now = SerialTime::from_unix(NOW);
    let mut budget = CryptoBudget::default();
    // A signature stands beside its set, with the lifetime of the set.
    for section in [&reply.answers, &reply.authorities, &reply.additionals] {
        for record in section.iter() {
            let (_, Some(covered)) = kind(record) else {
                continue;
            };
            let beside = section.iter().any(|set| {
                kind(set) == (covered, None) && set.name == record.name && set.ttl == record.ttl
            });
            if !beside {
                return Err(format!("{} stands alone", line(record)));
            }
        }
    }
    let end = end_of(reply, asked, qtype);
    // The records of denial that a claim read, so that none is one too many.
    let mut used = std::collections::BTreeSet::new();
    let mut proves = |claim: Claim<'_>| -> Result<(), String> {
        let evidence = evidence(reply);
        let planned = plan(claim, &evidence, &mut budget).map_err(|why| format!("{why:?}"))?;
        used.extend(
            planned
                .uses()
                .iter()
                .map(|set| (set.name().to_string(), set.rtype())),
        );
        planned
            .verify(keys, now, &mut budget)
            .map(drop)
            .map_err(|why| format!("{why:?}"))
    };
    // Each signature of the zone is judged alone: one that verifies says nothing about the next.
    // A validator leaves out the signature of another signer.
    let verified = |section: &[Record<'static>], owner: &Name<'_>, rtype: RecordType| {
        let set = set_in(section, owner, rtype).ok_or(format!("no {rtype} at {owner}"))?;
        let mut taken = None;
        for alone in section.iter().filter(|record| {
            record.name == *owner
                && kind(record) == (RecordType::RRSIG, Some(rtype))
                && matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.signer_name() == keys.zone())
        }) {
            let set = RecordSet::new(set.to_records(set.ttl()))
                .and_then(|set| set.with_signatures(vec![alone.clone()]))
                .ok_or(format!("no {rtype} at {owner}"))?;
            let one = keys
                .verify(&set, now, &mut CryptoBudget::default())
                .map_err(|why| format!("{rtype} at {owner}: {why:?}"))?;
            taken = Some(one);
        }
        taken.ok_or(format!("no signature over {rtype} at {owner}"))
    };
    for alias in &reply.answers {
        let rtype = alias.record_type();
        if !matches!(rtype, RecordType::CNAME | RecordType::DNAME)
            || rtype == qtype
            || !alias.name.is_subdomain_of(keys.zone())
        {
            continue;
        }
        let signer = reply.answers.iter().find_map(|record| match &record.rdata {
            RData::Rrsig(rrsig) if record.name == alias.name && rrsig.type_covered() == rtype => {
                Some(rrsig.signer_name().clone())
            }
            _ => None,
        });
        match signer {
            Some(signer) if signer != *keys.zone() => continue,
            Some(_) => {}
            // The alias that a DNAME made takes no signature of its own.
            None if reply.answers.iter().any(|dname| {
                dname.record_type() == RecordType::DNAME
                    && dname.name != alias.name
                    && alias.name.is_subdomain_of(&dname.name)
            }) =>
            {
                continue;
            }
            None => return Err(format!("{} stands alone", line(alias))),
        }
        if let Expansion::Wildcard { closest_encloser } =
            verified(&reply.answers, &alias.name, rtype)?.expansion
        {
            proves(Claim::Wildcard {
                name: &alias.name,
                closest_encloser: &closest_encloser,
            })?;
        }
    }
    let denies =
        |record: &&Record<'_>| matches!(record.record_type(), RecordType::SOA | RecordType::NS);
    let soa = reply
        .authorities
        .iter()
        .find(|record| record.record_type() == RecordType::SOA);
    let took = if set_in(&reply.answers, &end, qtype).is_some() {
        match verified(&reply.answers, &end, qtype)?.expansion {
            Expansion::None => Took::Data,
            Expansion::Wildcard { closest_encloser } => {
                proves(Claim::Wildcard {
                    name: &end,
                    closest_encloser: &closest_encloser,
                })?;
                Took::Wildcard
            }
        }
    } else if let Some(soa) = soa {
        verified(&reply.authorities, &soa.name, RecordType::SOA)?;
        if reply.rcode() == Rcode::NXDOMAIN {
            proves(Claim::NoName { name: &end })?;
            Took::NoName
        } else {
            proves(Claim::NoData { name: &end, qtype })?;
            Took::NoData
        }
    } else if reply.authorities.iter().find(denies).is_none() && end != *asked {
        Took::Aliases
    } else {
        let cut = reply
            .authorities
            .iter()
            .find(|record| record.record_type() == RecordType::NS)
            .ok_or(String::from("no SOA and no NS"))?;
        if set_in(&reply.authorities, &cut.name, RecordType::DS).is_some() {
            verified(&reply.authorities, &cut.name, RecordType::DS)?;
            Took::SignedReferral
        } else {
            proves(Claim::Unsigned { cut: &cut.name })?;
            Took::UnsignedReferral
        }
    };
    if used.len() != evidence(reply).sets().len() {
        return Err(String::from("a record of the proof is one too many"));
    }
    Ok(took)
}

/// Hold `cut`, a reply that can be truncated, to `whole`: each section is a part of that of `whole`
/// in the same order, no set is in part, and TC is set exactly where a needed record is missing. The
/// first `required` records of the additional section are needed.
pub fn holds_whole_sets(whole: &Message<'static>, cut: &Message<'static>, required: usize) {
    let sections = [
        (&whole.answers, &cut.answers, whole.answers.len()),
        (
            &whole.authorities,
            &cut.authorities,
            whole.authorities.len(),
        ),
        (&whole.additionals, &cut.additionals, required),
    ];
    let mut missing = false;
    for (whole, cut, needed) in sections {
        let mut left = whole.iter();
        for record in cut {
            assert!(left.any(|held| held == record), "{} moved", line(record));
        }
        let same = |a: &Record<'_>, b: &Record<'_>| a.name == b.name && kind(a) == kind(b);
        for record in cut {
            let of = |section: &[Record<'static>]| {
                section.iter().filter(|other| same(other, record)).count()
            };
            assert_eq!(of(cut), of(whole), "{} in part", line(record));
        }
        missing |= whole[..needed].iter().any(|record| !cut.contains(record));
    }
    assert_eq!(
        cut.flags.truncated(),
        missing,
        "{:?}",
        lines(&cut.authorities)
    );
}

/// How many records at the front of the additional section of `whole` its delegation needs: the
/// addresses of the servers inside it.
pub fn required_glue(whole: &Message<'static>) -> usize {
    match whole.authorities.first() {
        Some(ns) if ns.record_type() == RecordType::NS => whole
            .additionals
            .iter()
            .take_while(|record| record.name.is_subdomain_of(&ns.name))
            .count(),
        _ => 0,
    }
}

/// The numbers of [`hold_a_drawn_zone`] from `octets`, two octets for each, and zero after the last.
pub fn draws(octets: &[u8]) -> impl FnMut(u64) -> u64 + '_ {
    let mut pairs = octets.chunks(2);
    move |below| {
        let pair = pairs.next().unwrap_or_default();
        pair.iter()
            .fold(0, |sum, octet| sum << 8 | u64::from(*octet))
            % below
    }
}

/// A name of one to three labels, from a small alphabet, so names meet.
fn drawn_name(draw: &mut dyn FnMut(u64) -> u64) -> String {
    const LABELS: [&str; 5] = ["a", "b", "c", "*", "zz"];
    let count = 1 + draw(3);
    let labels: Vec<&str> = (0..count)
        .map(|_| LABELS[usize::try_from(draw(5)).unwrap()])
        .collect();
    labels.join(".")
}

/// Draw a small zone, sign it, ask it some questions, and hold each reply to the rules: a whole
/// answer validates, a truncated one holds whole sets, and one to a query with DO clear has the
/// octets of the zone that is not signed. An alias can lead into a second signed zone, `other.test`,
/// whose part of the reply its own keys judge. It gives the kind of the chain and what the validator took,
/// or `None` where the zone takes no signature. `draw` gives a number below its bound.
///
/// Left out of the validation until the signing of an answer is complete: a positive answer to ANY,
/// an answer to ANY behind an alias, the type RRSIG, and DS at the apex, which the zone above proves.
pub fn hold_a_drawn_zone(
    draw: &mut dyn FnMut(u64) -> u64,
    questions: usize,
) -> Option<(Denial, Vec<Took>)> {
    use RecordType as T;
    const APEX: &str = "example.test";
    const OTHER: &str = "other.test";
    const AWAY: &str = "$TTL 300\n@ IN SOA ns admin 5 3600 600 604800 300\n@ IN NS ns\n\
                        ns IN A 192.0.2.1\naway IN A 192.0.2.4\n";
    let form = usize::try_from(draw(6)).unwrap();
    let minimum = [60, 300, 900][form % 3];
    let denial = [Denial::Nsec, Denial::Nsec3][form / 3];
    let mut text = format!(
        "$TTL 300\n@ IN SOA ns admin 5 3600 600 604800 {minimum}\n@ IN NS ns\nns IN A 192.0.2.1\n"
    );
    for _ in 0..=draw(7) {
        let owner = drawn_name(draw);
        text.push_str(&match draw(8) {
            0 => format!("{owner} IN A 192.0.2.2\n"),
            1 | 2 => format!("{owner} IN TXT \"t\"\n"),
            3 => match draw(4) {
                0 => format!("{owner} IN CNAME away.other.test.\n"),
                _ => format!("{owner} IN CNAME {}\n", drawn_name(draw)),
            },
            4 => format!("{owner} IN NS ns\n"),
            5 => format!("{owner} IN NS ns.{owner}\nns.{owner} IN A 192.0.2.3\n"),
            6 => format!("{owner} IN DNAME {}\n", drawn_name(draw)),
            _ => format!(
                "{owner} IN NS ns\n{owner} IN DS 1 13 2 {}\n",
                "0".repeat(64)
            ),
        });
    }
    let keys: Vec<TestKey> = (0..=draw(2))
        .map(|key| TestKey::ed25519(key as u8))
        .collect();
    let zone = signed(APEX, &text, denial, &keys)?;
    let validator = keys_of(&zone, keys[0].dnskey());
    let other = signed(OTHER, AWAY, denial, &keys)?;
    let others = keys_of(&other, keys[0].dnskey());
    let bare = Server::serving(vec![
        plain(APEX, &text).expect("a zone"),
        plain(OTHER, AWAY).expect("a zone"),
    ]);
    let server = Server::serving(vec![zone, other]);
    let mut took = Vec::new();
    for _ in 0..questions {
        let asked = match draw(12) {
            0 => String::from(APEX),
            1 => format!("ns.{APEX}"),
            _ => format!("{}.{APEX}", drawn_name(draw)),
        };
        const TYPES: [RecordType; 9] = [
            T::A,
            T::TXT,
            T::NS,
            T::DS,
            T::MX,
            T::NSEC,
            T::CNAME,
            T::ANY,
            T::RRSIG,
        ];
        let qtype = TYPES[usize::try_from(draw(9)).unwrap()];
        let at_apex = asked == APEX;
        let what = format!("{asked} {qtype} of\n{text}");

        let bits = Bits {
            checking_disabled: draw(2) == 1,
            ..CLEAR
        };
        // The type RRSIG gives the signatures of a signed zone, whatever DO says.
        if qtype != T::RRSIG
            && (qtype != T::NSEC || denial == Denial::Nsec3)
            && !(at_apex && qtype == T::ANY)
        {
            for transport in [Transport::Udp, Transport::Tcp] {
                let query = query(&asked, qtype, bits);
                let (signed, bare) = (server.ask(&query, transport), bare.ask(&query, transport));
                assert_eq!(signed, bare, "DO clear: {what}");
            }
        }

        let bits = Bits {
            dnssec: true,
            ..bits
        };
        let whole = server.whole(&asked, qtype, bits);
        assert!(!whole.flags.authentic_data(), "{what}");
        assert_ne!(whole.rcode(), Rcode::SERVFAIL, "{what}");
        // Over plain UDP ANY and the type RRSIG keep a part of the answer, with TC clear.
        if !matches!(qtype, T::ANY | T::RRSIG) {
            let size = 512 + u16::try_from(draw(1_000)).unwrap();
            let bits = Bits {
                size: Some(size),
                ..bits
            };
            let cut = server.ask(&query(&asked, qtype, bits), Transport::Udp);
            assert!(cut.len() <= usize::from(size), "{what}");
            let cut = Message::parse(&cut).expect("a reply").into_owned();
            holds_whole_sets(&whole, &cut, required_glue(&whole));
        }

        // The judge reads the set of one type, so an answer with records to ANY or to the type
        // RRSIG is not its question.
        let later = match qtype {
            T::RRSIG | T::ANY => whole.answers.iter().any(|record| {
                let rtype = match &record.rdata {
                    RData::Rrsig(rrsig) => rrsig.type_covered(),
                    _ => record.record_type(),
                };
                // A record of the chain that leads away is not the answer at the end of it.
                !matches!(rtype, T::DNAME | T::CNAME)
                    || (record.name == name(&asked) && record.record_type() != T::CNAME)
            }),
            // The CNAME of a DNAME takes no signature. That of the DNAME stands for it.
            T::CNAME => whole
                .answers
                .iter()
                .any(|record| record.record_type() == T::DNAME),
            _ => whole.rcode() == Rcode::YXDOMAIN,
        };
        if later {
            continue;
        }
        // A question for CNAME does not follow the alias.
        let crossed = whole.answers.iter().find_map(|record| match &record.rdata {
            RData::Cname(target) if qtype != T::CNAME && target.is_subdomain_of(others.zone()) => {
                Some(target.clone())
            }
            _ => None,
        });
        let mut parts = Vec::new();
        match crossed {
            Some(target) => {
                parts.push((
                    part(&whole, validator.zone()),
                    name(&asked),
                    &validator,
                    APEX,
                ));
                parts.push((part(&whole, others.zone()), target, &others, OTHER));
            }
            None => parts.push((whole, name(&asked), &validator, APEX)),
        }
        for (reply, asked, keys, apex) in parts {
            match judge_drawn(&reply, &asked, qtype, &name(apex), keys) {
                Ok(one) => took.extend(one),
                Err(why) => panic!("{why}: {what}"),
            }
        }
    }
    Some((denial, took))
}

/// Serve on loopback over UDP and TCP on one port, and give the port. `made` gives what answers a query,
/// one for each thread. The threads end with the process.
pub fn serve<F>(made: impl Fn() -> F + Clone + Send + 'static) -> u16
where
    F: Fn(&[u8], Transport) -> Vec<u8>,
{
    use std::io::{Read, Write};
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = udp.local_addr().unwrap().port();
    let tcp = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let other = made.clone();
    std::thread::spawn(move || {
        let answers = other();
        let mut buffer = [0_u8; 4_096];
        while let Ok((length, from)) = udp.recv_from(&mut buffer) {
            let reply = answers(&buffer[..length], Transport::Udp);
            udp.send_to(&reply, from).unwrap();
        }
    });
    std::thread::spawn(move || {
        let answers = made();
        for stream in tcp.incoming() {
            let mut stream = stream.unwrap();
            let mut length = [0_u8; 2];
            while stream.read_exact(&mut length).is_ok() {
                let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
                stream.read_exact(&mut query).unwrap();
                let reply = answers(&query, Transport::Tcp);
                let length = u16::try_from(reply.len()).unwrap().to_be_bytes();
                stream.write_all(&[&length[..], &reply].concat()).unwrap();
            }
        }
    });
    port
}

/// `key` at `apex` as the trust anchor of `delv`.
pub fn anchor_of(apex: &str, key: &Dnskey<'_>) -> String {
    format!(
        "trust-anchors {{ \"{apex}\" static-key {} 3 {} \"{}\"; }};\n",
        key.flags().value(),
        key.algorithm().value(),
        base64_of(key.public_key())
    )
}

/// `octets` in base64 with its padding.
fn base64_of(octets: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    octets
        .chunks(3)
        .flat_map(|chunk| {
            let held = [0, 1, 2].map(|at| u32::from(chunk.get(at).copied().unwrap_or(0)));
            let bits = held[0] << 16 | held[1] << 8 | held[2];
            (0..4).map(move |at| match at <= chunk.len() {
                true => char::from(LETTERS[(bits >> (18 - 6 * at)) as usize & 63]),
                false => '=',
            })
        })
        .collect()
}
