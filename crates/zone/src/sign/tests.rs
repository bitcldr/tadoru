//! The keys here sign with a hash of the public key, the octets and a count. So two signatures over
//! one input differ, as with ECDSA, and a second signature that nobody asked for shows.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::time::Duration;

use dns_proto::{Algorithm, DnskeyFlags};

use super::*;
use crate::digest::wire_form;
use crate::signed::Signed;
use crate::{Origin, RowState, ZoneId};

pub(super) const NOW: u64 = 1_800_000_000;
const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;

const DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

thread_local! {
    static COUNT: Cell<u64> = const { Cell::new(0) };
    /// The stop flag that a key raises ([`TestKey::raises`]).
    static RAISED: Cell<bool> = const { Cell::new(false) };
}

/// A key whose signature is a hash.
#[derive(Clone)]
pub(super) struct TestKey {
    dnskey: Dnskey<'static>,
    keys: bool,
    rest: bool,
    /// The type of the set that it gives no signature for.
    fails: Option<RecordType>,
    /// Whether two signatures over one input are the same.
    repeats: bool,
    /// The type of the set whose signature raises [`RAISED`].
    raises: Option<RecordType>,
    signed: Cell<usize>,
    checked: Cell<usize>,
}

impl TestKey {
    fn new(public: [u8; 4], flags: u16, keys: bool, rest: bool) -> Self {
        let mut octets = vec![7; 64];
        octets[..4].copy_from_slice(&public);
        let flags = DnskeyFlags::new(flags);
        let algorithm = Algorithm::ECDSAP256SHA256;
        Self {
            dnskey: Dnskey::new(flags, Dnskey::PROTOCOL, algorithm, octets),
            keys,
            rest,
            fails: None,
            repeats: false,
            raises: None,
            signed: Cell::new(0),
            checked: Cell::new(0),
        }
    }

    pub(super) fn csk(number: u8) -> Self {
        Self::new([number, 0, 0, 1], 257, true, true)
    }

    /// Another CSK with the key tag of `csk(number)`: a tag is a sum of words of 16 bits.
    pub(super) fn twin(number: u8) -> Self {
        Self::new([0, 1, number, 0], 257, true, true)
    }

    pub(super) fn answers(mut self, keys: bool, rest: bool) -> Self {
        (self.keys, self.rest) = (keys, rest);
        self
    }

    fn signature(&self, octets: &[u8], count: u64) -> Vec<u8> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(self.dnskey.public_key());
        hasher.update(&count.to_be_bytes());
        hasher.update(octets);
        [&count.to_be_bytes()[..], hasher.finalize().as_bytes()].concat()
    }

    /// `made`, with no count.
    fn wrote(&self, octets: &[u8], signature: &[u8]) -> bool {
        let count = u64::from_be_bytes(signature[..8].try_into().unwrap());
        self.signature(octets, count) == signature
    }
}

impl ZoneKey for TestKey {
    fn dnskey(&self) -> &Dnskey<'static> {
        &self.dnskey
    }

    fn signs(&self, covered: Covered) -> bool {
        match covered {
            Covered::Keys => self.keys,
            Covered::Rest => self.rest,
        }
    }

    fn sign(&self, octets: &[u8]) -> Result<Vec<u8>, NoSignature> {
        if self
            .fails
            .is_some_and(|rtype| octets[..2] == rtype.value().to_be_bytes())
        {
            return Err(NoSignature);
        }
        self.signed.set(self.signed.get() + 1);
        COUNT.set(COUNT.get() + 1);
        if self
            .raises
            .is_some_and(|rtype| octets[..2] == rtype.value().to_be_bytes())
        {
            RAISED.set(true);
        }
        let count = match self.repeats {
            true => 0,
            false => COUNT.get(),
        };
        Ok(self.signature(octets, count))
    }

    fn made(&self, octets: &[u8], signature: &[u8]) -> bool {
        self.checked.set(self.checked.get() + 1);
        self.wrote(octets, signature)
    }
}

pub(super) fn made(keys: &[TestKey]) -> usize {
    keys.iter().map(|key| key.signed.get()).sum()
}

pub(super) fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

pub(super) fn read(serial: u32, body: &str) -> Arc<Zone> {
    let text = format!(
        "$TTL 300\n@ 3600 IN SOA ns admin {serial} 3600 600 604800 300\n@ IN NS ns\n\
         ns IN A 192.0.2.1\n{body}"
    );
    let id = ZoneId::new("example-test").unwrap();
    Arc::new(Zone::read(id, name("example.test"), &text).unwrap())
}

fn plain(serial: u32) -> Arc<Zone> {
    read(serial, "www IN A 192.0.2.80\nwww IN TXT \"a\"\n")
}

pub(super) fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

pub(super) fn days(days: u16) -> SignatureDays {
    SignatureDays::new(days).unwrap()
}

/// `days` with an NSEC chain.
pub(super) fn rules(days: u16) -> SigningRules {
    rules_of(days, Denial::Nsec)
}

pub(super) fn rules_of(days: u16, denial: Denial) -> SigningRules {
    let days = self::days(days);
    SigningRules { days, denial }
}

pub(super) const FREE: Limit<'static> = Limit {
    signatures: usize::MAX,
    octets: usize::MAX,
    stop: &|| false,
};

pub(super) fn draft(source: &Arc<Zone>, reuse: Reuse<'_>, keys: &[TestKey], now: u64) -> Draft {
    Draft::of(source.clone(), reuse, rules(30), keys, at(now), &FREE).unwrap()
}

/// The first version of `source`, with the serial `n`.
pub(super) fn first(source: &Arc<Zone>, keys: &[TestKey], n: u32) -> Arc<Zone> {
    first_of(source, keys, n, Denial::Nsec)
}

pub(super) fn first_of(source: &Arc<Zone>, keys: &[TestKey], n: u32, denial: Denial) -> Arc<Zone> {
    let rules = rules_of(30, denial);
    let draft = Draft::of(source.clone(), Reuse::Nothing, rules, keys, at(NOW), &FREE).unwrap();
    let changed = changed(draft.judge(Base::default(), keys, &FREE).unwrap());
    Arc::new(
        changed
            .finish(Serial::new(n), keys, &FREE)
            .unwrap()
            .into_zone(),
    )
}

pub(super) fn base(served: &Arc<Zone>) -> Base {
    Base {
        served: Some(served.clone()),
        row: Some(row(served.served_soa().serial.value(), Some(served))),
    }
}

/// The row of a witness that served `content` with the serial `serial`.
pub(super) fn row(serial: u32, content: Option<&Zone>) -> Witnessed {
    let serial = Serial::new(serial);
    let digest = content.map(Zone::digest);
    Witnessed::new(
        serial,
        serial,
        digest,
        ContentDigest::VERSION,
        RowState::Served,
    )
    .unwrap()
}

/// What the run after `served` says, `now`.
pub(super) fn next(source: &Arc<Zone>, served: &Arc<Zone>, keys: &[TestKey], now: u64) -> Judged {
    next_of(source, served, keys, now, Denial::Nsec)
}

pub(super) fn next_of(
    source: &Arc<Zone>,
    served: &Arc<Zone>,
    keys: &[TestKey],
    now: u64,
    denial: Denial,
) -> Judged {
    let (reuse, rules) = (Reuse::Signed(served), rules_of(30, denial));
    Draft::of(source.clone(), reuse, rules, keys, at(now), &FREE)
        .unwrap()
        .judge(base(served), keys, &FREE)
        .unwrap()
}

pub(super) fn changed(judged: Judged) -> Changed {
    match judged {
        Judged::Changed(changed) => changed,
        Judged::Same(_) => panic!("the version is the same"),
    }
}

pub(super) fn same(judged: Judged) -> Version {
    match judged {
        Judged::Same(version) => *version,
        Judged::Changed(_) => panic!("the version changed"),
    }
}

fn rrsigs(zone: &Zone) -> impl Iterator<Item = (&Record<'static>, &Rrsig<'static>)> {
    zone.signed()
        .unwrap()
        .owners
        .values()
        .flatten()
        .filter_map(|record| match &record.rdata {
            RData::Rrsig(rrsig) => Some((record, rrsig)),
            _ => None,
        })
}

fn rrsig<'z>(zone: &'z Zone, owner: &str, rtype: RecordType) -> &'z Rrsig<'static> {
    let found: Vec<_> = rrsigs(zone)
        .filter(|(record, rrsig)| record.name == name(owner) && rrsig.type_covered() == rtype)
        .collect();
    assert_eq!(found.len(), 1, "{owner} {rtype}");
    found[0].1
}

/// The owner in lower case and the type of each signature, sorted.
fn list(zone: &Zone) -> Vec<(String, u16)> {
    let mut list: Vec<(String, u16)> = rrsigs(zone)
        .map(|(record, rrsig)| {
            let owner = record.name.to_string().to_ascii_lowercase();
            (owner, rrsig.type_covered().value())
        })
        .collect();
    list.sort();
    list
}

/// What `rrsig` covers over `records`, by RFC 4034 section 3.1.8.1, for a zone with no name under
/// a wildcard. The fields and the order are written here by hand. The canonical form of the data
/// comes from `dns-proto`, as in the signer, so this is no check of that form.
fn octets(rrsig: &Rrsig<'_>, records: &[&Record<'static>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(rrsig.type_covered().value().to_be_bytes());
    out.extend([rrsig.algorithm().value(), rrsig.labels()]);
    out.extend(rrsig.original_ttl().to_be_bytes());
    out.extend(rrsig.signature_expiration().to_be_bytes());
    out.extend(rrsig.signature_inception().to_be_bytes());
    out.extend(rrsig.key_tag().to_be_bytes());
    out.extend(rrsig.signer_name().wire().to_ascii_lowercase());
    let data: BTreeSet<Vec<u8>> = records
        .iter()
        .map(|record| {
            let mut data = Vec::new();
            record.rdata.write_canonical(&mut data).unwrap();
            data
        })
        .collect();
    for data in data {
        out.extend(records[0].name.wire().to_ascii_lowercase());
        out.extend(rrsig.type_covered().value().to_be_bytes());
        out.extend([0, 1]);
        out.extend(rrsig.original_ttl().to_be_bytes());
        out.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
        out.extend(data);
    }
    out
}

/// Every set that must have a signature has one good one by each key that signs it, whose fields
/// are right at `now`, and there is no other. The sets come from the records that the zone serves
/// and its cuts, and not from the list of the signer.
pub(super) fn check(zone: &Zone, keys: &[TestKey], now: u64) {
    let mut sets: std::collections::BTreeMap<(Vec<u8>, u16), Vec<&Record<'static>>> =
        std::collections::BTreeMap::new();
    for record in zone.served_records() {
        let rtype = record.record_type();
        let signed = match zone.cut_at_or_above(&record.name) {
            Some(cut) => {
                cut.ns()[0].name == record.name
                    && [RecordType::DS, RecordType::NSEC].contains(&rtype)
            }
            None => rtype != RecordType::RRSIG,
        };
        if signed {
            let key = (record.name.wire().to_ascii_lowercase(), rtype.value());
            sets.entry(key).or_default().push(record);
        }
    }
    let mut good = 0;
    for ((owner, rtype), records) in &sets {
        let signers = keys.iter().filter(|key| match *rtype {
            48 => key.keys,
            _ => key.rest,
        });
        for key in signers {
            let found = rrsigs(zone)
                .filter(|(record, rrsig)| {
                    record.name.wire().to_ascii_lowercase() == *owner
                        && rrsig.type_covered().value() == *rtype
                        && rrsig.key_tag() == key.dnskey.key_tag()
                        && key.wrote(&octets(rrsig, records), rrsig.signature())
                })
                .collect::<Vec<_>>();
            assert_eq!(found.len(), 1, "{} {rtype}", records[0].name);
            let (record, rrsig) = found[0];
            assert_eq!(record.name.wire(), records[0].name.wire());
            assert_eq!(record.ttl, records[0].ttl);
            assert_eq!(rrsig.original_ttl(), records[0].ttl.seconds());
            assert_eq!(rrsig.signer_name().wire(), zone.apex().wire());
            // A wildcard label counts, but for the first one of the owner (RFC 4034 section 3.1.3).
            let owner = records[0].name.to_string();
            let owner = owner.trim_end_matches('.');
            let labels = owner.strip_prefix("*.").unwrap_or(owner).split('.').count();
            assert_eq!(usize::from(rrsig.labels()), labels);
            assert!(u64::from(rrsig.signature_inception()) <= now);
            assert!(u64::from(rrsig.signature_expiration()) > now);
            good += 1;
        }
    }
    assert_eq!(rrsigs(zone).count(), good, "no other signature");
}

/// `zone` with each signature changed by `change`, by hand and past the gate.
fn altered(
    zone: &Zone,
    change: impl Fn(&Record<'static>, &Rrsig<'static>) -> Rrsig<'static>,
) -> Zone {
    let mut zone = zone.clone();
    let mut signed: Signed = zone.signed().unwrap().clone();
    for record in signed.owners.values_mut().flatten() {
        if let RData::Rrsig(rrsig) = &record.rdata {
            record.rdata = RData::Rrsig(change(record, rrsig));
        }
    }
    zone.signed = Some(Arc::new(signed));
    zone
}

/// A copy of `rrsig` with other fields.
fn fields(
    rrsig: &Rrsig<'static>,
    labels: u8,
    ttl: u32,
    (inception, expiration): (u32, u32),
    signer: Name<'static>,
) -> Rrsig<'static> {
    Rrsig::new(
        rrsig.type_covered(),
        rrsig.algorithm(),
        labels,
        ttl,
        expiration,
        inception,
        rrsig.key_tag(),
        signer,
        rrsig.signature().to_vec(),
    )
}

#[test]
fn a_signature_covers_each_set_and_the_chain_and_no_ns_of_a_cut_and_no_glue() {
    let source = read(
        5,
        &format!(
            "Www IN A 192.0.2.80\nwww IN A 192.0.2.81\nwww IN TXT \"a\"\n*.wild IN A 192.0.2.4\n\
             a.b.empty IN AAAA 2001:db8::1\nalias IN CNAME www\ntree IN DNAME example.net.\n\
             sub IN NS ns.sub\nsub IN DS 1 13 2 {DIGEST}\nns.sub IN A 192.0.2.2\n\
             bare IN NS ns.bare\nns.bare IN A 192.0.2.5\nself IN NS self\nself IN A 192.0.2.3\n\
             ;off gone IN A 192.0.2.9\n"
        ),
    );
    let keys = [TestKey::csk(1)];
    let zone = first(&source, &keys, 9);
    let mut expected: Vec<(String, u16)> = [
        ("*.wild.example.test.", 1),
        ("*.wild.example.test.", 47),
        ("www.example.test.", 1),
        ("www.example.test.", 16),
        ("www.example.test.", 47),
        ("a.b.empty.example.test.", 28),
        ("a.b.empty.example.test.", 47),
        ("alias.example.test.", 5),
        ("alias.example.test.", 47),
        ("example.test.", 2),
        ("example.test.", 6),
        ("example.test.", 47),
        ("example.test.", 48),
        ("ns.example.test.", 1),
        ("ns.example.test.", 47),
        ("sub.example.test.", 43),
        ("sub.example.test.", 47),
        ("bare.example.test.", 47),
        ("self.example.test.", 47),
        ("tree.example.test.", 39),
        ("tree.example.test.", 47),
    ]
    .map(|(owner, rtype)| (owner.to_owned(), rtype))
    .into();
    expected.sort();
    assert_eq!(list(&zone), expected);
    check(&zone, &keys, NOW);
    assert_eq!(zone.served_soa().serial, Serial::new(9));
    assert_eq!(zone.soa().serial, Serial::new(5));

    let new = rrsig(&zone, "example.test", RecordType::DNSKEY);
    assert_eq!(new.original_ttl(), 3_600);
    assert_eq!(u64::from(new.signature_inception()), NOW - HOUR);
    assert_eq!(u64::from(new.signature_expiration()), NOW + 30 * DAY);
}

#[test]
fn a_change_of_the_ttl_alone_makes_a_new_signature_with_the_new_ttl() {
    let keys = [TestKey::csk(1)];
    let served = first(&read(5, "www 300 IN A 192.0.2.80\n"), &keys, 5);
    let source = read(6, "www 60 IN A 192.0.2.80\n");
    let version = changed(next(&source, &served, &keys, NOW))
        .finish(Serial::new(6), &keys, &FREE)
        .unwrap();
    let new = rrsig(version.zone(), "www.example.test", RecordType::A);
    assert_eq!(new.original_ttl(), 60);
    check(version.zone(), &keys, NOW);
    // The NS, the address of `ns`, the DNSKEY set and the chain of three names stay.
    assert_eq!(version.work().kept, 3 + 3);
    assert_eq!(version.work().signatures, 2);
}

#[test]
fn a_change_of_the_case_of_an_https_target_makes_a_new_signature() {
    let keys = [TestKey::csk(1)];
    let served = first(&read(5, "www IN HTTPS 1 host.example.net.\n"), &keys, 5);
    let source = read(6, "www IN HTTPS 1 HOST.example.net.\n");
    let version = changed(next(&source, &served, &keys, NOW))
        .finish(Serial::new(6), &keys, &FREE)
        .unwrap();
    check(version.zone(), &keys, NOW);
}

/// Break: `judge` signs the SOA again, or the run signs each set again.
#[test]
fn a_run_with_no_change_signs_nothing_and_gives_the_same_digest() {
    let keys = [TestKey::csk(1)];
    let source = plain(5);
    let served = first(&source, &keys, 5);
    let before = made(&keys);
    let version = same(next(&source, &served, &keys, NOW + DAY));
    assert_eq!(made(&keys), before);
    assert_eq!(version.zone().digest(), served.digest());
    assert_eq!(
        version.work(),
        Work {
            signatures: 0,
            octets: 0,
            kept: 9
        }
    );
}

/// The DS set and the NSEC record of a cut keep their signatures, and the glue beside it has none to
/// look for.
#[test]
fn a_run_with_no_change_signs_nothing_at_a_cut() {
    let keys = [TestKey::csk(1)];
    let body = format!("sub IN NS ns.sub\nsub IN DS 1 13 2 {DIGEST}\nns.sub IN A 192.0.2.2\n");
    let source = read(5, &body);
    let served = first(&source, &keys, 5);
    let version = same(next(&source, &served, &keys, NOW));
    assert_eq!((version.work().signatures, version.work().kept), (0, 8));
}

#[test]
fn a_new_serial_of_the_source_alone_changes_nothing_that_is_served() {
    let keys = [TestKey::csk(1)];
    let served = first(&plain(5), &keys, 9);
    let version = same(next(&plain(6), &served, &keys, NOW));
    assert_eq!(version.zone().digest(), served.digest());
    assert_eq!(version.zone().soa().serial, Serial::new(6));
    assert_ne!(version.zone().source_digest(), served.source_digest());
}

/// The digest of a zone reads the case of each name, and `==` of two zones does not.
#[test]
fn a_change_that_the_digest_sees_is_a_change() {
    let keys = [TestKey::csk(1)];
    let served = first(&plain(5), &keys, 5);
    let with = |soa: &str, body: &str| {
        let text = format!("$TTL 300\n@ 3600 IN SOA {soa}\n@ IN NS ns\nns IN A 192.0.2.1\n{body}");
        let id = ZoneId::new("example-test").unwrap();
        Arc::new(Zone::read(id, name("example.test"), &text).unwrap())
    };
    const SOA: &str = "ns admin 5 3600 600 604800 300";
    const BODY: &str = "www IN A 192.0.2.80\nwww IN TXT \"a\"\n";
    same(next(&with(SOA, BODY), &served, &keys, NOW));
    for (soa, body) in [
        (SOA, "WWW IN A 192.0.2.80\nWWW IN TXT \"a\"\n"),
        ("ns ADMIN 5 3600 600 604800 300", BODY),
        ("ns admin 5 3600 600 604800 299", BODY),
        (SOA, "www IN A 192.0.2.80\n"),
        (
            SOA,
            "www IN A 192.0.2.80\nwww IN TXT \"a\"\nx IN A 192.0.2.7\n",
        ),
    ] {
        let version = changed(next(&with(soa, body), &served, &keys, NOW))
            .finish(Serial::new(6), &keys, &FREE)
            .unwrap();
        check(version.zone(), &keys, NOW);
        assert_ne!(version.zone().digest(), served.digest(), "{soa} {body}");
        assert_eq!(
            rrsigs(version.zone())
                .filter(|(_, rrsig)| rrsig.type_covered() == RecordType::SOA)
                .count(),
            1
        );
    }
}

#[test]
fn a_serial_that_has_a_content_is_never_signed_again() {
    let keys = [TestKey::csk(1)];
    let source = plain(5);
    let base = |served: Option<&Arc<Zone>>, serial: Option<u32>| Base {
        served: served.cloned(),
        row: serial.map(|serial| row(serial, served.map(|served| &**served))),
    };
    let finish = |source: &Arc<Zone>, base: Base, n: u32| {
        changed(
            draft(source, Reuse::Nothing, &keys, NOW)
                .judge(base, &keys, &FREE)
                .unwrap(),
        )
        .finish(Serial::new(n), &keys, &FREE)
        .map(|version| version.zone().served_soa().serial.value())
    };
    let refused = |n| Err(DraftError::SerialNotMoved(Serial::new(n)));
    // An unsigned zone was served under 5.
    assert_eq!(finish(&source, base(Some(&source), Some(5)), 5), refused(5));
    assert_eq!(finish(&source, base(Some(&source), Some(5)), 6), Ok(6));
    // After a start, a stopped placeholder shows the serial of the source.
    let stopped = Arc::new(source.stopped_from("wait".into()));
    assert_eq!(finish(&source, base(Some(&stopped), None), 5), Ok(5));
    assert_eq!(
        finish(&source, base(Some(&stopped), Some(9)), 9),
        refused(9)
    );
    assert_eq!(finish(&source, base(Some(&stopped), Some(9)), 10), Ok(10));
    assert_eq!(finish(&source, base(None, Some(9)), 9), refused(9));

    // Behind the row, and half a circle from it, which has no order. One step less is ahead.
    const HALF: u32 = 1 << 31;
    for behind in [8, 5, 9 + HALF, 10 + HALF] {
        assert_eq!(
            finish(&source, base(None, Some(9)), behind),
            refused(behind)
        );
    }
    assert_eq!(finish(&source, base(None, Some(9)), 8 + HALF), Ok(8 + HALF));

    // A signed version is served under 5, and the row names another serial or none.
    let served = first(&source, &keys, 5);
    let edited = read(5, "www IN A 192.0.2.81\n");
    for serial in [None, Some(9)] {
        let base = || base(Some(&served), serial);
        for source in [&source, &edited] {
            assert_eq!(finish(source, base(), 5), refused(5));
            assert_eq!(finish(source, base(), 10), Ok(10));
        }
        let judged = draft(&source, Reuse::Signed(&served), &keys, NOW).judge(base(), &keys, &FREE);
        changed(judged.unwrap());
    }

    // The serial turns from the end of the circle to its start.
    let last = first(&source, &keys, u32::MAX);
    let base = || base(Some(&last), Some(u32::MAX));
    assert_eq!(finish(&edited, base(), u32::MAX), refused(u32::MAX));
    assert_eq!(finish(&edited, base(), 0), Ok(0));
}

/// The row names the served content by its serial and its digest, and one of them is not enough.
#[test]
fn a_row_with_another_digest_is_no_proof_of_the_served_version() {
    let keys = [TestKey::csk(1)];
    let source = plain(5);
    let served = first(&source, &keys, 5);
    let old_rules = Witnessed::new(
        Serial::new(5),
        Serial::new(5),
        Some(served.digest()),
        ContentDigest::VERSION + 1,
        RowState::Served,
    );
    let with = |row: Witnessed| Base {
        served: Some(served.clone()),
        row: Some(row),
    };
    let judge = |base: Base| {
        draft(&source, Reuse::Signed(&served), &keys, NOW)
            .judge(base, &keys, &FREE)
            .unwrap()
    };
    let kept = same(judge(with(row(5, Some(&served)))));
    for other in [
        row(5, Some(&source)),
        row(5, None),
        row(6, Some(&served)),
        old_rules.unwrap(),
    ] {
        let version = changed(judge(with(other))).finish(Serial::new(7), &keys, &FREE);
        // The signature of the served SOA is not there beside the new one.
        check(version.unwrap().zone(), &keys, NOW);
        assert!(!kept.rests_on(&source, &with(other), &keys, rules(30)));
    }
    assert!(kept.rests_on(&source, &with(row(5, Some(&served))), &keys, rules(30)));
}

/// All of the row fits but its state, so only the state can refuse. A zone with such a row stops, and
/// a `Changed` lets the caller sign a new version instead.
#[test]
fn a_fenced_row_gives_no_version_and_no_signature() {
    let keys = [TestKey::csk(1)];
    let source = plain(5);
    let served = first(&source, &keys, 5);
    let with = |state: RowState, serial: u32| {
        let digest = Some(served.digest());
        let serial = Serial::new(serial);
        let row = Witnessed::new(serial, serial, digest, ContentDigest::VERSION, state);
        Base {
            served: Some(served.clone()),
            row: Some(row.unwrap()),
        }
    };
    for serial in [5, 9] {
        for reuse in [Reuse::Signed(&served), Reuse::Nothing] {
            let drafted = draft(&source, reuse, &keys, NOW);
            let count = made(&keys);
            let judged = drafted.judge(with(RowState::Fenced, serial), &keys, &FREE);
            assert_eq!(judged.unwrap_err(), DraftError::Fenced);
            assert_eq!(made(&keys), count);
        }
    }
    // The control: the same row, not fenced.
    let drafted = draft(&source, Reuse::Signed(&served), &keys, NOW);
    let judged = drafted.judge(with(RowState::Served, 5), &keys, &FREE);
    same(judged.unwrap());
}

/// A key that signs one input the same way each time, as Ed25519 does, so every record but the bad
/// signature comes out as it was.
#[test]
fn a_run_that_takes_nothing_old_keeps_no_signature_of_the_soa() {
    let mut key = TestKey::csk(1);
    key.repeats = true;
    let keys = [key];
    let source = plain(5);
    let good = first(&source, &keys, 5);
    let bad = altered(&good, |_, rrsig| match rrsig.type_covered() {
        RecordType::SOA => {
            let mut octets = rrsig.signature().to_vec();
            octets[20] ^= 1;
            let times = (rrsig.signature_inception(), rrsig.signature_expiration());
            let (labels, ttl) = (rrsig.labels(), rrsig.original_ttl());
            Rrsig::new(
                RecordType::SOA,
                rrsig.algorithm(),
                labels,
                ttl,
                times.1,
                times.0,
                rrsig.key_tag(),
                name("example.test"),
                octets,
            )
        }
        _ => rrsig.clone(),
    });
    // The gate of a signed version checks no signature, so it takes the bad one.
    let records = bad.signed().unwrap().owners.values().flatten().cloned();
    let soa = bad.soa_record().unwrap().clone();
    let served = Zone::clone(&source).with_signed(soa, records.collect());
    let served = Arc::new(served.unwrap());

    let judge = |served: &Arc<Zone>, reuse: Reuse<'_>| {
        draft(&source, reuse, &keys, NOW)
            .judge(base(served), &keys, &FREE)
            .unwrap()
    };
    let version = changed(judge(&served, Reuse::Nothing)).finish(Serial::new(6), &keys, &FREE);
    let version = version.unwrap();
    assert_eq!((version.work().signatures, version.work().kept), (9, 0));
    check(version.zone(), &keys, NOW);
    changed(judge(&good, Reuse::Nothing));
    // The control: with the promise the same version stays, so the SOA alone decides above.
    same(judge(&good, Reuse::Signed(&good)));
    same(judge(&served, Reuse::Signed(&served)));
}

#[test]
fn each_call_refuses_keys_that_changed_since_the_draft() {
    let source = plain(5);
    let ksk = || TestKey::csk(1).answers(true, false);
    let keys = [
        ksk(),
        TestKey::csk(2).answers(false, true),
        TestKey::csk(3).answers(false, false),
    ];
    // The step of a rollover changes no DNSKEY record.
    let swapped = [
        ksk(),
        TestKey::csk(2).answers(false, false),
        TestKey::csk(3).answers(false, true),
    ];
    let other = [
        ksk(),
        keys[1].clone(),
        TestKey::csk(4).answers(false, false),
    ];
    let refused = DraftError::Keys(KeysProblem::Changed);
    let draft = || draft(&source, Reuse::Nothing, &keys, NOW);
    for wrong in [&swapped[..], &other, &keys[..2]] {
        let judged = draft().judge(Base::default(), wrong, &FREE);
        assert_eq!(judged.unwrap_err(), refused);
        let ready = changed(draft().judge(Base::default(), &keys, &FREE).unwrap());
        let finished = ready.finish(Serial::new(6), wrong, &FREE);
        assert_eq!(finished.unwrap_err(), refused);
    }
    let ready = changed(draft().judge(Base::default(), &keys, &FREE).unwrap());
    let version = ready.finish(Serial::new(6), &keys, &FREE).unwrap();
    assert!(version.rests_on(&source, &Base::default(), &keys, rules(30)));
    assert!(!version.rests_on(&source, &Base::default(), &swapped, rules(30)));
}

#[test]
fn a_version_rests_on_its_inputs_and_on_no_other() {
    let keys = [TestKey::csk(1)];
    let source = plain(5);
    let served = first(&source, &keys, 5);
    let version = same(next(&source, &served, &keys, NOW));
    let rests = |source: &Arc<Zone>, base: &Base, key: u8, last: u16| {
        version.rests_on(source, base, &[TestKey::csk(key)], rules(last))
    };
    assert!(rests(&source, &base(&served), 1, 30));
    // An equal value in another place is another input.
    assert!(!rests(&plain(5), &base(&served), 1, 30));
    let copy = Arc::new(Zone::clone(&served));
    assert!(!rests(&source, &base(&copy), 1, 30));
    for (one, row) in [
        (Some(served.clone()), None),
        (Some(served.clone()), Some(row(6, Some(&served)))),
        (Some(served.clone()), Some(row(5, Some(&source)))),
        (None, Some(row(5, Some(&served)))),
    ] {
        let base = Base { served: one, row };
        assert!(!rests(&source, &base, 1, 30));
    }
    assert!(!rests(&source, &base(&served), 2, 30));
    assert!(!rests(&source, &base(&served), 1, 29));
    let other = rules_of(30, Denial::Nsec3);
    assert!(!version.rests_on(&source, &base(&served), &keys, other));
}

#[test]
fn a_source_that_a_signer_leaves_alone_is_refused_before_a_signature() {
    let keys = [TestKey::csk(1)];
    let refusal = |source: Arc<Zone>| {
        Draft::of(source, Reuse::Nothing, rules(30), &keys, at(NOW), &FREE).unwrap_err()
    };
    for (rtype, data) in [
        (59, "TYPE59 \\# 4 00010D02"),
        (60, "TYPE60 \\# 5 0101030D07"),
    ] {
        let rtype = RecordType::new(rtype);
        let source = read(5, &format!("@ IN {data}\n"));
        assert_eq!(refusal(source), DraftError::ParentSignal { rtype });
    }
    let mut zone = Zone::clone(&plain(5));
    zone.origin = Origin::BuiltIn;
    assert_eq!(
        refusal(Arc::new(zone)),
        DraftError::Signed(SignedError::BuiltIn)
    );
    let stopped = Arc::new(plain(5).stopped_from("x".into()));
    assert_eq!(refusal(stopped), DraftError::Signed(SignedError::Stopped));
    let aname = read(5, "x IN ANAME www.example.net.\n");
    let expected = SignedError::Aname {
        name: name("x.example.test"),
    };
    assert_eq!(refusal(aname), DraftError::Signed(expected));

    // The reader refuses a record of a signer, so it goes in by hand.
    let mut zone = Zone::clone(&plain(5));
    let owner = name("www.example.test");
    let key = RData::Dnskey(TestKey::csk(2).dnskey);
    let record = Record::new(owner.clone(), Class::IN, DNSKEY_TTL, key);
    zone.names
        .get_mut(&key_of(&owner))
        .unwrap()
        .records
        .push(record);
    let expected = DraftError::SignerType {
        name: owner,
        rtype: RecordType::DNSKEY,
    };
    assert_eq!(refusal(Arc::new(zone)), expected);
    assert_eq!(made(&keys), 0);
}

/// An A6 record (RFC 2874) with a prefix of 200 bits, which has no canonical form. The reader of a
/// zone takes it.
const BROKEN: &str = "www IN TYPE38 \\# 1 C8\n";

#[test]
fn a_set_with_two_lifetimes_or_no_canonical_form_is_refused_by_name() {
    let keys = [TestKey::csk(1)];
    let owner = name("www.example.test");
    let refusal = |zone: Arc<Zone>| {
        Draft::of(zone, Reuse::Nothing, rules(30), &keys, at(NOW), &FREE).unwrap_err()
    };
    let error = refusal(read(5, BROKEN));
    assert!(
        matches!(&error, DraftError::Set { name, rtype, .. }
            if *name == owner && *rtype == RecordType::new(38)),
        "{error:?}"
    );
    // The reader refuses two lifetimes in one set, so the second record goes in by hand.
    let mut zone = Zone::clone(&read(5, "www IN A 192.0.2.80\n"));
    let ttl = Ttl::new(60).unwrap();
    let record = Record::new(
        owner.clone(),
        Class::IN,
        ttl,
        RData::A([192, 0, 2, 99].into()),
    );
    let held = zone.names.get_mut(&key_of(&owner)).unwrap();
    held.records.push(record);
    let (name, rtype) = (owner, RecordType::A);
    assert_eq!(
        refusal(Arc::new(zone)),
        DraftError::MixedTtl { name, rtype }
    );
}

#[test]
fn the_keys_of_a_zone_are_judged_before_a_signature() {
    let csk = TestKey::csk;
    let ksk = |number| csk(number).answers(true, false);
    let zsk = |number| csk(number).answers(false, true);
    let idle = |number| csk(number).answers(false, false);
    let mut other = idle(9);
    other.dnskey = Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ED25519,
        vec![1; 32],
    );
    let eight = |last: u8| -> Vec<TestKey> {
        std::iter::once(csk(1))
            .chain((2..=last).map(idle))
            .collect()
    };
    for (keys, expected) in [
        (vec![], Some(KeysProblem::None)),
        (eight(8), None),
        (eight(9), Some(KeysProblem::TooMany)),
        (vec![csk(1), idle(1)], Some(KeysProblem::Twice)),
        (vec![csk(1), other], Some(KeysProblem::MixedAlgorithm)),
        (vec![zsk(1)], Some(KeysProblem::NoneFor(Covered::Keys))),
        (vec![ksk(1)], Some(KeysProblem::NoneFor(Covered::Rest))),
        (vec![csk(1), csk(2)], None),
        (vec![ksk(1), ksk(2), zsk(3), zsk(4)], None),
        (
            vec![csk(1), ksk(2), ksk(3)],
            Some(KeysProblem::TooManyFor(Covered::Keys)),
        ),
        (
            vec![csk(1), zsk(2), zsk(3)],
            Some(KeysProblem::TooManyFor(Covered::Rest)),
        ),
    ] {
        let source = plain(5);
        let run = Draft::of(source, Reuse::Nothing, rules(30), &keys, at(NOW), &FREE);
        assert_eq!(run.err(), expected.map(DraftError::Keys));
        if expected.is_some() {
            assert_eq!(made(&keys), 0);
        }
    }
}

/// Two keys with one tag: the tag does not say which of them made a signature.
#[test]
fn a_key_with_the_tag_of_a_key_that_went_signs_each_set_again() {
    let (old, new) = ([TestKey::csk(5)], [TestKey::twin(5)]);
    assert_eq!(old[0].dnskey.key_tag(), new[0].dnskey.key_tag());
    let source = plain(5);
    let served = first(&source, &old, 5);
    let version = changed(next(&source, &served, &new, NOW))
        .finish(Serial::new(6), &new, &FREE)
        .unwrap();
    assert_eq!(version.work().kept, 0);
    check(version.zone(), &new, NOW);
}

#[test]
fn two_keys_with_one_tag_in_one_set_keep_each_its_own_signatures() {
    let source = plain(5);
    let ksk = || TestKey::csk(1).answers(true, false);
    let before = [
        ksk(),
        TestKey::csk(5).answers(false, true),
        TestKey::twin(5).answers(false, false),
    ];
    let after = [
        ksk(),
        TestKey::csk(5).answers(false, false),
        TestKey::twin(5).answers(false, true),
    ];
    let served = first(&source, &before, 5);
    let draft_after = draft(&source, Reuse::Signed(&served), &after, NOW);
    // The DNSKEY set and its signature stay. Each old signature of the rest was asked about.
    assert_eq!(draft_after.work().kept, 1);
    assert_eq!(after[2].checked.get(), 7);
    let version = changed(draft_after.judge(base(&served), &after, &FREE).unwrap())
        .finish(Serial::new(6), &after, &FREE)
        .unwrap();
    check(version.zone(), &after, NOW);

    // The run after it keeps all, from the zone and from a draft.
    let served = Arc::new(version.into_zone());
    let count = made(&after);
    same(next(&source, &served, &after, NOW));
    let again = draft(&source, Reuse::Signed(&served), &after, NOW);
    let from_draft = draft(&source, Reuse::Draft(&again), &after, NOW);
    same(from_draft.judge(base(&served), &after, &FREE).unwrap());
    assert_eq!(made(&after), count);
}

#[test]
fn two_active_keys_with_one_tag_sign_each_set_once_each() {
    let keys = [TestKey::csk(5), TestKey::twin(5)];
    let source = plain(5);
    let served = first(&source, &keys, 5);
    check(&served, &keys, NOW);
    let count = made(&keys);
    let version = same(next(&source, &served, &keys, NOW));
    check(version.zone(), &keys, NOW);
    assert_eq!(made(&keys), count);
}

/// The signature of the SOA by a key that no longer signs is there too, so it is not the same.
#[test]
fn a_signature_of_the_soa_by_a_key_that_stopped_is_a_change() {
    let source = plain(5);
    let both = [TestKey::csk(1), TestKey::csk(2)];
    let served = first(&source, &both, 5);
    let one = [TestKey::csk(1), TestKey::csk(2).answers(false, false)];
    let version = changed(next(&source, &served, &one, NOW))
        .finish(Serial::new(6), &one, &FREE)
        .unwrap();
    check(version.zone(), &one, NOW);
}

#[test]
fn a_signature_goes_when_half_of_its_days_and_one_hour_are_left() {
    let keys = [TestKey::csk(1)];
    let source = plain(5);
    for last in [14u16, 15, 30, 90] {
        let run = |reuse: Reuse<'_>, now: u64| {
            Draft::of(source.clone(), reuse, rules(last), &keys, at(now), &FREE).unwrap()
        };
        let old = run(Reuse::Nothing, NOW);
        let due = NOW + u64::from(last) * DAY / 2 - HOUR;
        assert_eq!(run(Reuse::Draft(&old), due - 1).work().kept, 8, "{last}");
        assert_eq!(run(Reuse::Draft(&old), due).work().kept, 0, "{last}");
    }
    assert_eq!(SignatureDays::new(13), None);
    assert_eq!(SignatureDays::new(91), None);
}

#[test]
fn a_due_signature_of_the_soa_alone_is_a_change() {
    let keys = [TestKey::csk(1)];
    let source = plain(5);
    let served = first(&source, &keys, 5);
    let short = altered(&served, |_, rrsig| match rrsig.type_covered() {
        RecordType::SOA => {
            let times = (
                u32::try_from(NOW - HOUR).unwrap(),
                u32::try_from(NOW + 15 * DAY).unwrap(),
            );
            let new = fields(
                rrsig,
                rrsig.labels(),
                rrsig.original_ttl(),
                times,
                name("example.test"),
            );
            let soa = served.soa_record().unwrap();
            let signature = keys[0].sign(&octets(&new, &[soa])).unwrap();
            Rrsig::new(
                RecordType::SOA,
                new.algorithm(),
                new.labels(),
                new.original_ttl(),
                new.signature_expiration(),
                new.signature_inception(),
                new.key_tag(),
                name("example.test"),
                signature,
            )
        }
        _ => rrsig.clone(),
    });
    check(&short, &keys, NOW);
    let version = changed(next(&source, &Arc::new(short), &keys, NOW))
        .finish(Serial::new(6), &keys, &FREE)
        .unwrap();
    assert_eq!((version.work().signatures, version.work().kept), (1, 8));
    check(version.zone(), &keys, NOW);

    // Fewer days in the policy make nothing due.
    let run = Draft::of(
        source.clone(),
        Reuse::Signed(&served),
        rules(14),
        &keys,
        at(NOW),
        &FREE,
    );
    same(run.unwrap().judge(base(&served), &keys, &FREE).unwrap());
}

/// The time left is read only inside one ordered window. The signatures come from a zone whose
/// times were changed by hand, and all but the times is right, so only the window can refuse.
#[test]
fn a_signature_outside_its_window_is_made_again() {
    const HALF: u32 = 1 << 31;
    let now = u32::try_from(NOW).unwrap();
    let month = u32::try_from(30 * DAY).unwrap();
    let kept = |inception: u32, expiration: u32, now: u32| {
        let rrsig = Rrsig::new(
            RecordType::A,
            Algorithm::ED25519,
            1,
            1,
            expiration,
            inception,
            1,
            Name::root(),
            vec![],
        );
        times::stays(&rrsig, now, days(30))
    };
    assert!(kept(now, now + month, now));
    assert!(kept(now - 1, now + month, now));
    assert!(!kept(now + 1, now + month, now), "it begins later");
    assert!(!kept(now - month, now - 1, now), "it ended");
    assert!(!kept(now - month, now, now), "it ends now");
    assert!(!kept(now.wrapping_sub(HALF), now + month, now));
    assert!(!kept(now - 1, now.wrapping_add(HALF), now));
    assert!(!kept(now - month, (now - month).wrapping_add(HALF), now));
    assert!(!kept(now + month, now - month, now), "the end is first");
    // The turn of the 32 bits, inside the lifetime.
    assert!(kept(u32::MAX - 10, month, 5));
    assert!(kept(u32::MAX - 20, month, u32::MAX - 10));
    assert!(!kept(3, month, u32::MAX - 10));
}

#[test]
fn a_run_works_in_the_first_hour_of_1970_and_past_the_turn_of_the_32_bits() {
    let keys = [TestKey::csk(1)];
    let source = plain(5);
    for now in [0, 100, u64::from(u32::MAX) - 100, (1 << 32) + 7] {
        let old = draft(&source, Reuse::Nothing, &keys, now);
        assert_eq!(
            draft(&source, Reuse::Draft(&old), &keys, now + DAY)
                .work()
                .kept,
            8
        );
        let zone = changed(old.judge(Base::default(), &keys, &FREE).unwrap())
            .finish(Serial::new(5), &keys, &FREE)
            .unwrap()
            .into_zone();
        let times = zone.signature_times(at(now + 1)).unwrap();
        assert_eq!(
            times.newest_inception,
            at(now + 1) - Duration::from_secs(HOUR + 1)
        );
        assert_eq!(times.earliest_end, at(now + 30 * DAY));
        assert!(times.hold_at(at(now)));
    }
    let before = SystemTime::UNIX_EPOCH - Duration::from_secs(1);
    let run = Draft::of(
        source.clone(),
        Reuse::Nothing,
        rules(30),
        &keys,
        before,
        &FREE,
    );
    assert_eq!(run.unwrap_err(), DraftError::Time);
    assert_eq!(source.signature_times(at(NOW)), None);
}

#[test]
fn the_times_of_a_zone_are_the_newest_inception_and_the_earliest_end() {
    const HALF: u64 = 1 << 31;
    let keys = [TestKey::csk(1)];
    let zone = first(&plain(5), &keys, 5);
    let with = |inception: u64, end: u64| {
        let times = (inception as u32, end as u32);
        altered(&zone, |_, rrsig| match rrsig.type_covered() {
            RecordType::TXT => fields(rrsig, 1, 1, times, name("example.test")),
            _ => rrsig.clone(),
        })
        .signature_times(at(NOW))
        .unwrap()
    };
    let times = with(NOW - 60, NOW + DAY);
    assert_eq!(times.newest_inception, at(NOW - 60));
    assert_eq!(times.earliest_end, at(NOW + DAY));
    assert!(times.hold_at(at(NOW - 60)));
    // The clock went back two minutes after the run.
    assert!(!times.hold_at(at(NOW - 120)));
    assert!(times.hold_at(at(NOW + DAY - 1)));
    assert!(!times.hold_at(at(NOW + DAY)));
    // One second past half a circle turns to the other side, and half a circle itself refuses.
    assert_eq!(with(NOW + 5, NOW - 5).newest_inception, at(NOW + 5));
    assert_eq!(with(NOW + 5, NOW - 5).earliest_end, at(NOW - 5));
    assert_eq!(with(NOW + HALF, NOW + DAY).newest_inception, at(NOW + HALF));
    let refusing = at(NOW) - Duration::from_secs(HALF);
    assert_eq!(with(NOW, NOW + HALF).earliest_end, refusing);
}

/// Each end is less than half a circle from the time of the question, so each has a side. The two
/// together have no order, or the other one.
#[test]
fn a_signature_whose_end_is_not_ahead_of_its_start_holds_at_no_time() {
    const QUARTER: u64 = 1 << 30;
    let keys = [TestKey::csk(1)];
    let zone = first(&plain(5), &keys, 5);
    let with = |before: u64, after: u64| {
        let times = ((NOW - before) as u32, (NOW + after) as u32);
        altered(&zone, |_, rrsig| match rrsig.type_covered() {
            RecordType::TXT => fields(rrsig, 1, 1, times, name("example.test")),
            _ => rrsig.clone(),
        })
        .signature_times(at(NOW))
        .unwrap()
    };
    // The control, one second under half a circle: only the other signatures bound the time.
    assert!(with(QUARTER, QUARTER - 1).hold_at(at(NOW)));
    for (before, after) in [
        (QUARTER, QUARTER),
        (QUARTER, QUARTER + 1),
        (QUARTER + 9, QUARTER),
    ] {
        let times = with(before, after);
        for moment in [NOW - before, NOW - HOUR, NOW, NOW + DAY, NOW + after] {
            assert!(!times.hold_at(at(moment)), "{before} {after} {moment}");
        }
        // A caller that plans by the end sees that the end is over.
        assert_eq!(times.earliest_end, at(NOW - before));
    }
}

/// An old part that is wrong in any way costs a signature, and is no error.
#[test]
fn an_old_signature_with_another_field_is_made_again() {
    let keys = [TestKey::csk(1)];
    let source = plain(5);
    let served = first(&source, &keys, 5);
    let apex = || name("example.test");
    let times =
        |rrsig: &Rrsig<'static>| (rrsig.signature_inception(), rrsig.signature_expiration());
    let ttl = altered(&served, |_, rrsig| {
        fields(rrsig, rrsig.labels(), 299, times(rrsig), apex())
    });
    let fewer = altered(&served, |_, rrsig| {
        fields(rrsig, 1, rrsig.original_ttl(), times(rrsig), apex())
    });
    let more = altered(&served, |_, rrsig| {
        fields(rrsig, 9, rrsig.original_ttl(), times(rrsig), apex())
    });
    let signer = altered(&served, |_, rrsig| {
        fields(
            rrsig,
            rrsig.labels(),
            rrsig.original_ttl(),
            times(rrsig),
            name("test"),
        )
    });
    for old in [ttl, fewer, more, signer] {
        let draft = draft(&source, Reuse::Signed(&old), &keys, NOW);
        assert_eq!(draft.work().kept, 0);
    }
    // An old set with no canonical form: here its records change by hand after it was signed.
    let good = read(
        5,
        "www IN TYPE38 \\# 17 0020010DB8000000000000000000000001\n",
    );
    let served = first(&good, &keys, 5);
    let mut old = Zone::clone(&served);
    old.names = Zone::clone(&read(5, BROKEN)).names;
    assert_eq!(
        draft(&good, Reuse::Signed(&served), &keys, NOW).work().kept,
        7
    );
    assert_eq!(draft(&good, Reuse::Signed(&old), &keys, NOW).work().kept, 6);
    // A stopped zone holds no signature.
    let old = served.stopped_from("x".into());
    assert_eq!(
        draft(&source, Reuse::Signed(&old), &keys, NOW).work().kept,
        0
    );
}

/// The hash name of an NSEC3 record is an owner that no source record has. The gate of a signed
/// zone takes none today, so the overlay is made by hand.
#[test]
fn a_change_at_an_owner_that_the_overlay_alone_has_is_seen() {
    let keys = [TestKey::csk(1)];
    let zone = first(&plain(5), &keys, 5);
    let hash = name("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example.test");
    let with = |signature: u8| {
        let mut signed: Signed = zone.signed().unwrap().clone();
        let mut record = signed.owners[&key_of(&zone.apex)][0].clone();
        record.name = hash.clone();
        let RData::Rrsig(rrsig) = &record.rdata else {
            panic!("no signature");
        };
        record.rdata = RData::Rrsig(Rrsig::new(
            rrsig.type_covered(),
            rrsig.algorithm(),
            3,
            300,
            1,
            1,
            1,
            name("example.test"),
            vec![signature; 64],
        ));
        signed.owners.insert(key_of(&hash), vec![record]);
        signed.owners
    };
    let (one, again, other) = (with(1), with(1), with(2));
    let judge = |before, after| {
        same_records(Shown::new(&zone, before), Shown::new(&zone, after), &|| {
            false
        })
    };
    let bare = &zone.signed().unwrap().owners;
    assert_eq!(judge(Some(&one), Some(&again)), Some(true));
    assert_eq!(judge(Some(&one), Some(&other)), Some(false));
    assert_eq!(judge(Some(&one), Some(bare)), Some(false));
    assert_eq!(judge(Some(bare), Some(&one)), Some(false));
}

/// Each run that asks `stop` k times is stopped at each of them, with no signature after it.
#[test]
fn a_run_stops_at_each_question() {
    let source = plain(5);
    let keys = [TestKey::csk(5), TestKey::twin(5)];
    let served = first(&source, &keys, 5);
    let next_source = read(6, "www IN A 192.0.2.81\n");
    for (source, reuse) in [(&source, true), (&next_source, true), (&next_source, false)] {
        let run = |stop: &dyn Fn() -> bool| -> Result<(), DraftError> {
            let limit = Limit { stop, ..FREE };
            let reuse = match reuse {
                true => Reuse::Signed(&served),
                false => Reuse::Nothing,
            };
            let draft = Draft::of(source.clone(), reuse, rules(30), &keys, at(NOW), &limit)?;
            match draft.judge(base(&served), &keys, &limit)? {
                Judged::Same(_) => Ok(()),
                Judged::Changed(changed) => {
                    changed.finish(Serial::new(6), &keys, &limit).map(|_| ())
                }
            }
        };
        let asked = Cell::new(0);
        run(&|| {
            asked.set(asked.get() + 1);
            false
        })
        .unwrap();
        let all = asked.get();
        assert!(all > 15, "{all}");
        for last in 1..=all {
            asked.set(0);
            let at_stop = Cell::new(0);
            let done = || made(&keys) + keys.iter().map(|key| key.checked.get()).sum::<usize>();
            let error = run(&|| {
                asked.set(asked.get() + 1);
                at_stop.set(done());
                asked.get() >= last
            })
            .unwrap_err();
            assert!(matches!(error, DraftError::Stopped(_)), "{error:?}");
            assert_eq!(asked.get(), last, "it asks no more");
            assert_eq!(at_stop.get(), done(), "it signs no more");
        }
    }
}

/// The test above holds each question that a run asks. This one holds that none is missing: before
/// each set and signature, at each owner that `judge` compares, and before the version is built.
#[test]
fn each_part_of_a_run_asks_whether_to_stop() {
    let keys = [TestKey::csk(1)];
    let source = plain(5);
    let served = first(&source, &keys, 5);
    let asked = Cell::new(0);
    let limit = Limit {
        stop: &|| {
            asked.set(asked.get() + 1);
            false
        },
        ..FREE
    };
    let new = |reuse: Reuse<'_>| {
        Draft::of(source.clone(), reuse, rules(30), &keys, at(NOW), &limit).unwrap()
    };
    // The builder of the chain, twice. Then NS, A, A, TXT, DNSKEY and three of the chain, each with
    // one signature.
    let draft = new(Reuse::Nothing);
    assert_eq!(asked.replace(0), 2 + 8 + 8);
    let changed = changed(draft.judge(Base::default(), &keys, &limit).unwrap());
    assert_eq!(asked.replace(0), 1 + 1, "there is nothing to compare");
    changed.finish(Serial::new(6), &keys, &limit).unwrap();
    assert_eq!(asked.replace(0), 1 + 1 + 1);
    let draft = new(Reuse::Signed(&served));
    assert_eq!(asked.replace(0), 2 + 8);
    same(draft.judge(base(&served), &keys, &limit).unwrap());
    // The start, the SOA, then the apex, `ns` and `www`, and the version.
    assert_eq!(asked.get(), 1 + 1 + 3 + 1);
}

/// The flag goes up while the last signature before the SOA is made, after the last question of
/// `of`. So `judge` has to ask by itself.
#[test]
fn a_stop_during_the_last_signature_of_a_draft_ends_the_judgement() {
    let mut key = TestKey::csk(1);
    key.raises = Some(RecordType::NSEC);
    let keys = [key];
    let limit = Limit {
        stop: &|| RAISED.get(),
        ..FREE
    };
    // One name, so its NSEC record is the last set of `of`.
    let text =
        "$TTL 300\n@ IN SOA ns.example.net. a 5 3600 600 604800 300\n@ IN NS ns.example.net.\n";
    let id = ZoneId::new("example-test").unwrap();
    let source = Arc::new(Zone::read(id, name("example.test"), text).unwrap());
    let run = Draft::of(
        source.clone(),
        Reuse::Nothing,
        rules(30),
        &keys,
        at(NOW),
        &limit,
    );
    let draft = run.unwrap();
    assert!(RAISED.get());
    let work = draft.work();
    let judged = draft.judge(Base::default(), &keys, &limit);
    assert_eq!(judged.unwrap_err(), DraftError::Stopped(work));
}

/// The flag goes up at each later moment of `judge`, on the way to a change that no walk finds.
#[test]
fn a_judgement_that_finds_a_change_asks_before_it_says_so() {
    let keys = [TestKey::csk(1)];
    let source = plain(5);
    let served = first(&source, &keys, 5);
    let no_digest = || Base {
        served: Some(served.clone()),
        row: Some(row(5, None)),
    };
    for (base, questions) in [
        (Base::default(), 2),
        // The start, the SOA, three owners, and the answer.
        (no_digest(), 1 + 1 + 3 + 1),
    ] {
        for last in 1..=questions + 1 {
            let asked = Cell::new(0);
            let stop = || {
                asked.set(asked.get() + 1);
                asked.get() >= last
            };
            let limit = Limit {
                stop: &stop,
                ..FREE
            };
            let judged = draft(&source, Reuse::Signed(&served), &keys, NOW).judge(
                base.clone(),
                &keys,
                &limit,
            );
            match last > questions {
                true => assert!(matches!(judged, Ok(Judged::Changed(_)))),
                false => assert!(matches!(judged, Err(DraftError::Stopped(_))), "{last}"),
            }
        }
    }
}

#[test]
fn a_run_ends_at_its_limit_and_not_before() {
    let source = plain(5);
    let served = first(&source, &[TestKey::csk(5), TestKey::twin(5)], 5);
    let run = |keys: &[TestKey], reuse: Reuse<'_>, base: Base, signatures: usize, octets: usize| {
        let limit = Limit {
            signatures,
            octets,
            ..FREE
        };
        let draft = Draft::of(source.clone(), reuse, rules(30), keys, at(NOW), &limit)?;
        match draft.judge(base, keys, &limit)? {
            Judged::Same(version) => Ok(version.work()),
            Judged::Changed(changed) => changed
                .finish(Serial::new(7), keys, &limit)
                .map(|version| version.work()),
        }
    };
    let above = |result: Result<Work, DraftError>| match result {
        Err(DraftError::AboveLimit(work)) => work,
        other => panic!("{other:?}"),
    };
    const MAX: usize = usize::MAX;
    // NS, A, A, TXT, DNSKEY, three of the chain, and SOA.
    for (keys, count) in [
        (vec![TestKey::csk(1)], 9),
        (vec![TestKey::csk(1), TestKey::csk(2)], 18),
    ] {
        let work = run(&keys, Reuse::Nothing, Base::default(), count, MAX).unwrap();
        assert_eq!(work.signatures, count);
        // The last one is the SOA.
        let short = above(run(&keys, Reuse::Nothing, Base::default(), count - 1, MAX));
        assert_eq!(short.signatures, count - 1);
        run(&keys, Reuse::Nothing, Base::default(), MAX, work.octets).unwrap();
        above(run(
            &keys,
            Reuse::Nothing,
            Base::default(),
            MAX,
            work.octets - 1,
        ));
    }
    // Two keys with one tag, where each kept signature costs a check: `judge` has the last ones.
    let keys = [TestKey::csk(5), TestKey::twin(5)];
    let reuse = || Reuse::Signed(&served);
    let work = run(&keys, reuse(), base(&served), MAX, MAX).unwrap();
    assert_eq!(work.kept, 18);
    assert_eq!(made(&keys), 0);
    let checks: usize = keys.iter().map(|key| key.checked.get()).sum();
    assert_eq!(work.signatures, checks);
    run(&keys, reuse(), base(&served), checks, work.octets).unwrap();
    above(run(&keys, reuse(), base(&served), checks - 1, MAX));
    above(run(&keys, reuse(), base(&served), MAX, work.octets - 1));
}

#[test]
fn a_key_that_gives_no_signature_ends_the_run_with_the_name_of_the_set() {
    let source = plain(5);
    for (rtype, owner) in [
        (RecordType::TXT, "www.example.test"),
        (RecordType::SOA, "example.test"),
    ] {
        let mut key = TestKey::csk(1);
        key.fails = Some(rtype);
        let keys = [key];
        let run = Draft::of(
            source.clone(),
            Reuse::Nothing,
            rules(30),
            &keys,
            at(NOW),
            &FREE,
        )
        .and_then(|draft| draft.judge(Base::default(), &keys, &FREE))
        .and_then(|judged| changed(judged).finish(Serial::new(6), &keys, &FREE));
        let expected = DraftError::NoSignature {
            name: name(owner),
            rtype,
        };
        assert_eq!(run.unwrap_err(), expected);
    }
}

/// A version with no file gets a new one with one new signature, also where nothing else changed and
/// the question for a change says so. A publish of it from the run gives the list of a generation.
/// Breaks: ask `judge`; leave out the look at the fence, or at the keys.
#[test]
fn a_run_with_no_question_for_a_change_signs_the_soa_alone() {
    let source = plain(5);
    let keys = [TestKey::csk(1)];
    let served = first(&source, &keys, 5);
    let drafted = || draft(&source, Reuse::Signed(&served), &keys, NOW);
    same(drafted().judge(base(&served), &keys, &FREE).unwrap());
    let count = made(&keys);
    let changed = drafted().changed(base(&served), &keys).unwrap();
    let version = changed.finish(Serial::new(6), &keys, &FREE).unwrap();
    assert_eq!(made(&keys), count + 1);
    let next = Arc::new(version.into_zone());
    assert_eq!(next.served_soa().serial, Serial::new(6));
    let soa = |record: &&Record<'static>| match &record.rdata {
        RData::Rrsig(rrsig) => rrsig.type_covered() != RecordType::SOA,
        _ => record.record_type() != RecordType::SOA,
    };
    let rest = |zone: &Zone| {
        let mut forms: Vec<_> = zone.served_records().filter(soa).map(wire_form).collect();
        forms.sort();
        forms
    };
    assert_eq!(rest(&next), rest(&served));

    let mut fenced = base(&served);
    let serial = Serial::new(5);
    let row = Witnessed::new(
        serial,
        serial,
        None,
        ContentDigest::VERSION,
        RowState::Fenced,
    );
    fenced.row = Some(row.unwrap());
    let refused = drafted().changed(fenced, &keys).unwrap_err();
    assert_eq!(refused, DraftError::Fenced);
    let other = drafted().changed(base(&served), &[TestKey::csk(2)]);
    assert_eq!(other.unwrap_err(), DraftError::Keys(KeysProblem::Changed));
}

/// The signed zone has the size that was worked out, and it keeps the count of all that it serves. Break:
/// the count leaves out what the signer made.
#[test]
fn the_size_worked_out_before_a_run_is_the_size_of_the_signed_zone() {
    let source = read(
        5,
        &format!(
            "www IN A 192.0.2.80\nwww IN A 192.0.2.81\n*.w IN MX 1 mail\nsub IN NS ns.sub\n\
             sub IN DS 1 13 2 {DIGEST}\nns.sub IN A 192.0.2.2\nself IN NS self\nself IN A 192.0.2.3\n\
             a.b.empty IN A 192.0.2.4\n"
        ),
    );
    let csk = TestKey::csk;
    for keys in [
        vec![csk(1)],
        vec![csk(1), csk(2)],
        vec![
            csk(1).answers(true, false),
            csk(2).answers(false, true),
            csk(3).answers(false, false),
        ],
        vec![
            csk(1).answers(true, false),
            csk(2).answers(true, false),
            csk(3).answers(false, true),
        ],
    ] {
        let shape = KeyShape {
            keys: keys.len(),
            sign_keys: keys.iter().filter(|key| key.keys).count(),
            sign_rest: keys.iter().filter(|key| key.rest).count(),
            signature: 40,
            public_key: 64,
        };
        for denial in [Denial::Nsec, Denial::Nsec3] {
            let size = source.signed_size(&shape, denial);
            let zone = first_of(&source, &keys, 6, denial);
            let expected = SignedSize {
                signatures: rrsigs(&zone).count(),
                records: zone.served_records().count(),
                octets: zone.transferable().iter().map(Vec::len).sum(),
                parts: zone.holding().parts,
            };
            assert_eq!(size, expected, "{denial:?}");
            assert_eq!(zone.served_count(), expected.records);
        }
    }
}

/// The due time is the second at which a run lets the signature go, and not the one before, also for an
/// odd number of days.
/// Breaks: the due time without the hour. Half of the days as whole days.
#[test]
fn a_signature_is_due_at_the_second_at_which_it_goes() {
    let (source, keys) = (plain(5), [TestKey::csk(1)]);
    for number in [14, 15, 30, 90] {
        let rules = rules(number);
        let draft = Draft::of(source.clone(), Reuse::Nothing, rules, &keys, at(NOW), &FREE);
        let changed = changed(draft.unwrap().judge(Base::default(), &keys, &FREE).unwrap());
        let version = changed.finish(Serial::new(6), &keys, &FREE).unwrap();
        let zone = version.into_zone();
        let end = zone.signature_times(at(NOW)).unwrap().earliest_end;
        let due = days(number).due_at(end);
        let half = u64::from(number) * 86_400 / 2;
        assert_eq!(due, at(NOW + half - 3_600), "{number}");
        for (now, is_kept) in [(due - Duration::from_secs(1), true), (due, false)] {
            let now = times::wire(now).unwrap();
            for (_, rrsig) in rrsigs(&zone) {
                assert_eq!(times::stays(rrsig, now, days(number)), is_kept, "{number}");
            }
        }
    }
}
