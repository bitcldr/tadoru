use std::path::Path;

use dns_proto::text::Word;
use dns_proto::{
    Algorithm, Class, Dnskey, DnskeyFlags, Nsec, Record, Rrsig, Serial, Soa, Ttl, TypeBitmap,
    Zonemd,
};

use super::*;
use crate::anchors::AnchorKey;
use crate::crypto::testing::Signer;
use crate::signature::{CryptoLimits, signature_for_test};
use crate::telemetry;

// The signed zone of RFC 8976 Appendix A.4, as a file of the tests of `zone`. Each test judges
// through `judge`, below.

/// 2021-01-25, inside the signatures of A.4, which run from 2021-01-20 to 2021-02-17.
const A4_DAY: u64 = 1_611_532_800;
/// 2021-03-01, past the expiration of every signature of A.4.
const A4_LATER: u64 = 1_614_556_800;
/// The tags of the two key signing keys of A.4, and of its zone signing key.
const A4_KSKS: [u16; 2] = [12670, 30577];
const A4_ZSK: u16 = 37444;

/// The words of one line, as the reader of the vectors in the tests of `zone` splits them: a
/// quoted word keeps its escapes and loses its quotes, and a bare word ends at a blank.
fn words_of(line: &str) -> Vec<Word> {
    let mut words = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&first) = chars.peek() {
        if first.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        let quoted = first == '"';
        if quoted {
            chars.next();
        }
        let mut text = String::new();
        while let Some(char) = chars.next() {
            match char {
                '"' if quoted => break,
                '\\' => {
                    text.push(char);
                    text.extend(chars.next());
                }
                blank if !quoted && blank.is_ascii_whitespace() => break,
                other => text.push(other),
            }
        }
        words.push(Word::new(text, quoted));
    }
    words
}

/// The records of A.4, in the order of its file.
fn a4() -> Vec<Record<'static>> {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../zone/tests/data/zonemd/a4-uri.arpa.zone");
    let text = std::fs::read_to_string(&path).expect("the file of A.4");
    let origin = name("uri.arpa.");
    text.lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with(';'))
        .map(|line| {
            let words = words_of(line);
            let [owner, ttl, class, rtype, data @ ..] = &words[..] else {
                panic!("an owner, a lifetime, a class and a type: {line}");
            };
            assert_eq!(class.text(), "IN", "{line}");
            let rtype = RecordType::parse(rtype.text()).expect("a type");
            let rdata = RData::from_text(rtype, data, &origin).expect("the data of a record");
            let ttl = Ttl::new(ttl.text().parse().expect("a lifetime")).expect("a lifetime");
            Record::new(name(owner.text()), Class::IN, ttl, rdata)
        })
        .collect()
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// The set of `rtype` at `owner` among `records`, with the RRSIG records there that cover it.
fn set_at(records: &[Record<'static>], owner: &Name<'_>, rtype: RecordType) -> Option<RecordSet> {
    let at = |record: &&Record<'static>| record.name == *owner;
    let data = records
        .iter()
        .filter(at)
        .filter(|record| record.record_type() == rtype)
        .cloned()
        .collect();
    let signatures = records
        .iter()
        .filter(at)
        .filter(
            |record| matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == rtype),
        )
        .cloned()
        .collect();
    RecordSet::new(data)?.with_signatures(signatures)
}

fn sets_of<'c>(records: &[Record<'static>], apex: &'c Name<'static>) -> ApexSets<'c> {
    ApexSets {
        apex,
        dnskey: set_at(records, apex, RecordType::DNSKEY),
        soa: set_at(records, apex, RecordType::SOA).expect("an apex SOA"),
        zonemd: set_at(records, apex, RecordType::ZONEMD),
        nsec: set_at(records, apex, RecordType::NSEC),
    }
}

/// The key of A.4 with this tag, as the one trust anchor.
fn a4_anchor(records: &[Record<'static>], tag: u16) -> TrustAnchors {
    let key = records
        .iter()
        .find_map(|record| match &record.rdata {
            RData::Dnskey(key) if key.key_tag() == tag => Some(key),
            _ => None,
        })
        .expect("a key of A.4 with this tag");
    TrustAnchors::keys(vec![AnchorKey::of(key)])
}

fn at(seconds: u64) -> SerialTime {
    SerialTime::from_unix(seconds)
}

/// A.4 with either of its own key signing keys as the anchor is Secure on a day inside its
/// signatures, under a clock that is checked or only unconfirmed.
#[test]
fn a4_with_its_own_key_signing_key_is_secure() {
    let records = a4();
    let apex = name("uri.arpa.");
    let sets = sets_of(&records, &apex);
    for tag in A4_KSKS {
        let anchors = a4_anchor(&records, tag);
        for wall in [Wall::Checked(at(A4_DAY)), Wall::Unconfirmed(at(A4_DAY))] {
            let found = judge(&sets, &anchors, wall);
            assert_eq!(found, Ok(ZonemdTrust::Secure), "{tag} {wall:?}");
        }
    }
}

/// The zone signing key of A.4 as the anchor matches a key, and no signature by it covers the
/// DNSKEY set: the anchors decide which keys sign that set.
#[test]
fn a4_with_its_zone_signing_key_as_the_anchor_is_refused() {
    let records = a4();
    let apex = name("uri.arpa.");
    let found = judge(
        &sets_of(&records, &apex),
        &a4_anchor(&records, A4_ZSK),
        Wall::Checked(at(A4_DAY)),
    );
    let why = Unverified::NoKey;
    assert_eq!(
        found,
        Err(ZonemdDistrust::Signature {
            rtype: RecordType::DNSKEY,
            why
        })
    );
}

/// A.4 with its ZONEMD set taken out: its apex NSEC still names ZONEMD, so the copy is refused as
/// the downgrade of RFC 8976 section 6.2.
#[test]
fn a4_without_its_zonemd_is_missing() {
    let records = a4();
    let apex = name("uri.arpa.");
    let sets = ApexSets {
        zonemd: None,
        ..sets_of(&records, &apex)
    };
    let anchors = a4_anchor(&records, A4_KSKS[0]);
    let found = judge(&sets, &anchors, Wall::Checked(at(A4_DAY)));
    assert_eq!(found, Err(ZonemdDistrust::Missing));
}

/// Past the expiration of A.4, the copy is refused by its signatures under a checked clock, and as
/// the clock's fault under an unconfirmed one. Before the inception, the same.
#[test]
fn a4_out_of_its_signatures_is_clock_or_signature() {
    let records = a4();
    let apex = name("uri.arpa.");
    let sets = sets_of(&records, &apex);
    let anchors = a4_anchor(&records, A4_KSKS[0]);
    let before = 1_609_459_200;
    for (seconds, why) in [
        (A4_LATER, Unverified::Expired),
        (before, Unverified::NotYetValid),
    ] {
        let checked = judge(&sets, &anchors, Wall::Checked(at(seconds)));
        let rtype = RecordType::DNSKEY;
        assert_eq!(checked, Err(ZonemdDistrust::Signature { rtype, why }));
        let unconfirmed = judge(&sets, &anchors, Wall::Unconfirmed(at(seconds)));
        assert_eq!(unconfirmed, Err(ZonemdDistrust::Clock));
    }
}

// A root signed with the Ed25519 keys of the tests.

/// The time the tests judge at, and the window of a good signature around it.
const NOW: u32 = 1_790_000_000;
const WINDOW: (u32, u32) = (NOW - 3_600, NOW + 86_400);

/// A key signing key and a zone signing key of the root.
struct Root {
    ksk: Signer,
    zsk: Signer,
    ksk_key: Dnskey<'static>,
    zsk_key: Dnskey<'static>,
    apex: Name<'static>,
}

fn record(owner: &Name<'static>, rdata: RData<'static>) -> Record<'static> {
    Record::new(owner.clone(), Class::IN, Ttl::new(86_400).unwrap(), rdata)
}

impl Root {
    fn new() -> Self {
        let (ksk, zsk) = (Signer::new(), Signer::new());
        let key = |flags, signer: &Signer| {
            let flags = DnskeyFlags::new(flags);
            Dnskey::new(
                flags,
                Dnskey::PROTOCOL,
                Algorithm::ED25519,
                signer.public_key(),
            )
        };
        Self {
            ksk_key: key(257, &ksk),
            zsk_key: key(256, &zsk),
            ksk,
            zsk,
            apex: Name::root(),
        }
    }

    /// The key signing key as the one anchor.
    fn anchors(&self) -> TrustAnchors {
        TrustAnchors::keys(vec![AnchorKey::of(&self.ksk_key)])
    }

    fn unsigned(&self, owner: &Name<'static>, rdata: Vec<RData<'static>>) -> RecordSet {
        RecordSet::new(
            rdata
                .into_iter()
                .map(|rdata| record(owner, rdata))
                .collect(),
        )
        .unwrap()
    }

    /// The DNSKEY set of both keys, signed by the key signing key.
    fn dnskey(&self) -> RecordSet {
        let keys = vec![
            RData::Dnskey(self.ksk_key.clone()),
            RData::Dnskey(self.zsk_key.clone()),
        ];
        let set = self.unsigned(&self.apex, keys);
        let signature = signature_for_test(
            &set,
            &self.ksk,
            self.ksk_key.key_tag(),
            &self.apex,
            WINDOW,
            86_400,
        );
        set.with_signatures(vec![signature]).unwrap()
    }

    /// A signature over `set` by the zone signing key, in `window`.
    fn signature(&self, set: &RecordSet, window: (u32, u32)) -> Record<'static> {
        signature_for_test(
            set,
            &self.zsk,
            self.zsk_key.key_tag(),
            &self.apex,
            window,
            86_400,
        )
    }

    /// `set` with one good signature by the zone signing key.
    fn signed(&self, set: RecordSet) -> RecordSet {
        let signature = self.signature(&set, WINDOW);
        set.with_signatures(vec![signature]).unwrap()
    }

    fn soa(&self) -> RecordSet {
        self.unsigned(
            &self.apex,
            vec![RData::Soa(Soa {
                mname: name("a.root-servers.net"),
                rname: name("nstld.verisign-grs.com"),
                serial: Serial::new(2_026_120_100),
                refresh: 1_800,
                retry: 900,
                expire: 604_800,
                minimum: 86_400,
            })],
        )
    }

    fn zonemd(&self, last: u8) -> RecordSet {
        let mut digest = vec![0x5a; 48];
        digest[47] = last;
        let zonemd = Zonemd::new(Serial::new(2_026_120_100), 1, 1, digest);
        self.unsigned(&self.apex, vec![RData::Zonemd(zonemd)])
    }

    /// The apex NSEC, whose bitmap names these types.
    fn nsec(&self, next: &str, types: &[RecordType]) -> RData<'static> {
        RData::Nsec(Nsec {
            next_domain_name: name(next),
            type_bit_maps: TypeBitmap::from_types(types),
        })
    }

    /// The apex of a good copy: each set signed, the ZONEMD set present, and an NSEC that names
    /// it.
    fn sets(&self) -> ApexSets<'_> {
        let named = [
            RecordType::NS,
            RecordType::SOA,
            RecordType::RRSIG,
            RecordType::NSEC,
            RecordType::DNSKEY,
            RecordType::ZONEMD,
        ];
        ApexSets {
            apex: &self.apex,
            dnskey: Some(self.dnskey()),
            soa: self.signed(self.soa()),
            zonemd: Some(self.signed(self.zonemd(0))),
            nsec: Some(self.signed(self.unsigned(&self.apex, vec![self.nsec("aaa.", &named)]))),
        }
    }

    /// The apex of a copy with no ZONEMD, and an NSEC that does not name it.
    fn without_zonemd(&self) -> ApexSets<'_> {
        let named = [
            RecordType::NS,
            RecordType::SOA,
            RecordType::RRSIG,
            RecordType::NSEC,
            RecordType::DNSKEY,
        ];
        let nsec = self.unsigned(&self.apex, vec![self.nsec("aaa.", &named)]);
        ApexSets {
            zonemd: None,
            nsec: Some(self.signed(nsec)),
            ..self.sets()
        }
    }
}

/// The signature of `record` with one octet of its signature changed, at `at`.
fn altered(record: &Record<'static>, at: usize) -> Record<'static> {
    let RData::Rrsig(rrsig) = &record.rdata else {
        panic!("an RRSIG record");
    };
    let mut signature = rrsig.signature().to_vec();
    signature[at] ^= 0x01;
    let rrsig = Rrsig::new(
        rrsig.type_covered(),
        rrsig.algorithm(),
        rrsig.labels(),
        rrsig.original_ttl(),
        rrsig.signature_expiration(),
        rrsig.signature_inception(),
        rrsig.key_tag(),
        rrsig.signer_name().clone(),
        signature,
    );
    Record::new(
        record.name.clone(),
        record.class,
        record.ttl,
        RData::Rrsig(rrsig),
    )
}

/// `authenticate_apex` with the budget that its caller passes: the bounds of one answer, uncounted.
fn judge(
    sets: &ApexSets<'_>,
    anchors: &TrustAnchors,
    wall: Wall,
) -> Result<ZonemdTrust, ZonemdDistrust> {
    let mut budget = CryptoBudget::uncounted(CryptoLimits::default());
    authenticate_apex(sets, anchors, wall, Support::default(), &mut budget)
}

fn checked() -> Wall {
    Wall::Checked(SerialTime::new(NOW))
}

fn unconfirmed() -> Wall {
    Wall::Unconfirmed(SerialTime::new(NOW))
}

/// The control of the root of the tests: Secure under both clocks.
#[test]
fn a_signed_root_is_secure() {
    let root = Root::new();
    assert_eq!(
        judge(&root.sets(), &root.anchors(), checked()),
        Ok(ZonemdTrust::Secure)
    );
    assert_eq!(
        judge(&root.sets(), &root.anchors(), unconfirmed()),
        Ok(ZonemdTrust::Secure)
    );
}

/// A ZONEMD whose signature changed, or whose digest changed under its old signature, is refused
/// by its signature, under either clock: it is no failure on the times.
#[test]
fn a_changed_zonemd_signature_is_refused() {
    let root = Root::new();
    let zonemd = root.zonemd(0);
    let good = root.signature(&zonemd, WINDOW);
    let changed = zonemd
        .clone()
        .with_signatures(vec![altered(&good, 10)])
        .unwrap();
    let other_digest = root.zonemd(1).with_signatures(vec![good]).unwrap();
    let invalid = ZonemdDistrust::Signature {
        rtype: RecordType::ZONEMD,
        why: Unverified::Invalid,
    };
    for zonemd in [changed, other_digest] {
        let sets = ApexSets {
            zonemd: Some(zonemd),
            ..root.sets()
        };
        assert_eq!(judge(&sets, &root.anchors(), checked()), Err(invalid));
        assert_eq!(judge(&sets, &root.anchors(), unconfirmed()), Err(invalid));
    }
    let unsigned = ApexSets {
        zonemd: Some(zonemd),
        ..root.sets()
    };
    let why = Unverified::NoSignature;
    let rtype = RecordType::ZONEMD;
    assert_eq!(
        judge(&unsigned, &root.anchors(), checked()),
        Err(ZonemdDistrust::Signature { rtype, why })
    );
}

/// The ZONEMD taken out: an apex NSEC that names it gives `Missing`, and one that does not gives
/// `ProvedAbsent`.
#[test]
fn the_zonemd_taken_out_is_missing_or_proved_absent() {
    let root = Root::new();
    let stripped = ApexSets {
        zonemd: None,
        ..root.sets()
    };
    assert_eq!(
        judge(&stripped, &root.anchors(), checked()),
        Err(ZonemdDistrust::Missing)
    );
    let absent = root.without_zonemd();
    assert_eq!(
        judge(&absent, &root.anchors(), checked()),
        Ok(ZonemdTrust::ProvedAbsent)
    );
}

/// Where the copy holds a ZONEMD set, its signature proves that the set exists, and the apex NSEC
/// is not read: an NSEC that does not name ZONEMD leaves the copy Secure, and the digest decides.
#[test]
fn a_signed_zonemd_is_secure_whatever_the_nsec_says() {
    let root = Root::new();
    let not_named = root.without_zonemd().nsec;
    let sets = ApexSets {
        nsec: not_named,
        ..root.sets()
    };
    assert_eq!(
        judge(&sets, &root.anchors(), checked()),
        Ok(ZonemdTrust::Secure)
    );
}

/// An apex NSEC that does not verify proves nothing either way.
#[test]
fn a_false_apex_nsec_is_refused_by_its_signature() {
    let root = Root::new();
    let absent = root.without_zonemd();
    let nsec = absent.nsec.clone().unwrap();
    let good = root.signature(&nsec, WINDOW);
    let false_nsec = nsec.with_signatures(vec![altered(&good, 0)]).unwrap();
    let sets = ApexSets {
        nsec: Some(false_nsec),
        ..absent
    };
    let (rtype, why) = (RecordType::NSEC, Unverified::Invalid);
    assert_eq!(
        judge(&sets, &root.anchors(), checked()),
        Err(ZonemdDistrust::Signature { rtype, why })
    );
}

/// No ZONEMD and no apex NSEC is `Unproved`, and so is an apex NSEC set of two records, whose
/// bitmaps do not give one answer.
#[test]
fn no_apex_nsec_is_unproved() {
    let root = Root::new();
    let bare = ApexSets {
        nsec: None,
        ..root.without_zonemd()
    };
    assert_eq!(
        judge(&bare, &root.anchors(), checked()),
        Err(ZonemdDistrust::Unproved)
    );
    let two = root.unsigned(
        &root.apex,
        vec![
            root.nsec("aaa.", &[RecordType::SOA]),
            root.nsec("bbb.", &[RecordType::SOA]),
        ],
    );
    let sets = ApexSets {
        nsec: Some(root.signed(two)),
        ..bare
    };
    assert_eq!(
        judge(&sets, &root.anchors(), checked()),
        Err(ZonemdDistrust::Unproved)
    );
}

/// Keys that no anchor matches are `Keys`: a copy whose DNSKEY set its own key signs proves
/// nothing, and neither does a copy with no DNSKEY set.
#[test]
fn keys_that_no_anchor_matches_are_keys() {
    let root = Root::new();
    let stranger = Root::new();
    let found = judge(&root.sets(), &stranger.anchors(), checked());
    assert_eq!(found, Err(ZonemdDistrust::Keys(Unmatched::NoKey)));
    let keyless = ApexSets {
        dnskey: None,
        ..root.sets()
    };
    let found = judge(&keyless, &root.anchors(), checked());
    assert_eq!(found, Err(ZonemdDistrust::Keys(Unmatched::NoKey)));
}

/// The key of the anchor with its Revoke flag set, signing the set itself, is no key to trust:
/// `Keys`, with the reason of the nearest miss.
#[test]
fn a_revoked_anchor_key_is_keys() {
    let root = Root::new();
    let revoked = Dnskey::new(
        DnskeyFlags::new(257 | 0x80),
        Dnskey::PROTOCOL,
        Algorithm::ED25519,
        root.ksk.public_key(),
    );
    let set = root.unsigned(
        &root.apex,
        vec![
            RData::Dnskey(revoked.clone()),
            RData::Dnskey(root.zsk_key.clone()),
        ],
    );
    let signature = signature_for_test(
        &set,
        &root.ksk,
        revoked.key_tag(),
        &root.apex,
        WINDOW,
        86_400,
    );
    let sets = ApexSets {
        dnskey: Some(set.with_signatures(vec![signature]).unwrap()),
        ..root.sets()
    };
    let found = judge(&sets, &root.anchors(), checked());
    assert_eq!(found, Err(ZonemdDistrust::Keys(Unmatched::Revoked)));
}

/// A DNSKEY set that a key of the anchor did not sign is refused by its signature.
#[test]
fn a_key_set_signed_by_another_key_is_refused() {
    let root = Root::new();
    let dnskey = root.dnskey();
    let by_zsk = root.signature(&dnskey, WINDOW);
    let sets = ApexSets {
        dnskey: Some(dnskey.with_signatures(vec![by_zsk]).unwrap()),
        ..root.sets()
    };
    let (rtype, why) = (RecordType::DNSKEY, Unverified::NoKey);
    assert_eq!(
        judge(&sets, &root.anchors(), checked()),
        Err(ZonemdDistrust::Signature { rtype, why })
    );
}

/// An SOA signature past its expiration, or before its inception: `Signature` under a checked
/// clock, and `Clock` under an unconfirmed one.
#[test]
fn past_the_expiration_is_clock_or_signature() {
    let root = Root::new();
    let windows = [
        ((NOW - 7_200, NOW - 3_600), Unverified::Expired),
        ((NOW + 3_600, NOW + 7_200), Unverified::NotYetValid),
    ];
    for (window, why) in windows {
        let soa = root.soa();
        let signature = root.signature(&soa, window);
        let sets = ApexSets {
            soa: soa.with_signatures(vec![signature]).unwrap(),
            ..root.sets()
        };
        let rtype = RecordType::SOA;
        assert_eq!(
            judge(&sets, &root.anchors(), checked()),
            Err(ZonemdDistrust::Signature { rtype, why })
        );
        assert_eq!(
            judge(&sets, &root.anchors(), unconfirmed()),
            Err(ZonemdDistrust::Clock)
        );
    }
}

/// An implausible clock judges nothing: `Clock`, for a good copy and for one with foreign keys.
#[test]
fn an_implausible_clock_is_clock() {
    let root = Root::new();
    assert_eq!(
        judge(&root.sets(), &root.anchors(), Wall::Implausible),
        Err(ZonemdDistrust::Clock)
    );
    let stranger = Root::new();
    let found = judge(&root.sets(), &stranger.anchors(), Wall::Implausible);
    assert_eq!(found, Err(ZonemdDistrust::Clock));
}

/// A set that does not stand at the apex, or that is not of the type of its field, fails closed,
/// though its signature by the apex keys is good.
#[test]
fn a_set_off_the_apex_fails_closed() {
    let root = Root::new();
    let below = name("aaa.");
    let soa = root.soa().to_records(Ttl::new(86_400).unwrap());
    let moved: Vec<Record<'static>> = soa
        .into_iter()
        .map(|record| Record::new(below.clone(), record.class, record.ttl, record.rdata))
        .collect();
    let moved = root.signed(RecordSet::new(moved).unwrap());
    let sets = ApexSets {
        soa: moved.clone(),
        ..root.sets()
    };
    let (rtype, why) = (RecordType::SOA, Unverified::Malformed);
    assert_eq!(
        judge(&sets, &root.anchors(), checked()),
        Err(ZonemdDistrust::Signature { rtype, why })
    );
    let swapped = ApexSets {
        zonemd: Some(root.signed(root.soa())),
        ..root.sets()
    };
    let rtype = RecordType::ZONEMD;
    assert_eq!(
        judge(&swapped, &root.anchors(), checked()),
        Err(ZonemdDistrust::Signature { rtype, why })
    );
    // The keys of the root at another owner, which signs its own key set there. The SOA of the
    // apex then has no key of its signer, but the refusal is of the keys, before any call.
    let keys = root.dnskey().to_records(Ttl::new(86_400).unwrap());
    let keys: Vec<Record<'static>> = keys
        .into_iter()
        .map(|record| Record::new(below.clone(), record.class, record.ttl, record.rdata))
        .collect();
    let keys = RecordSet::new(keys).unwrap();
    let tag = root.ksk_key.key_tag();
    let signature = signature_for_test(&keys, &root.ksk, tag, &below, WINDOW, 86_400);
    let keys_below = ApexSets {
        dnskey: Some(keys.with_signatures(vec![signature]).unwrap()),
        ..root.sets()
    };
    let found = judge(&keys_below, &root.anchors(), checked());
    assert_eq!(found, Err(ZonemdDistrust::Keys(Unmatched::NoKey)));
    // The NSEC of a name below the apex, such as a top-level domain, whose bitmap names no ZONEMD,
    // proves nothing of the apex. Taken as the apex NSEC, it would give `ProvedAbsent` where the
    // copy must be refused.
    let named = [RecordType::NS, RecordType::RRSIG, RecordType::NSEC];
    let nsec_below = root.unsigned(&below, vec![root.nsec("bbb.", &named)]);
    let nsec_below = ApexSets {
        nsec: Some(root.signed(nsec_below)),
        ..root.without_zonemd()
    };
    let (rtype, why) = (RecordType::NSEC, Unverified::Malformed);
    assert_eq!(
        judge(&nsec_below, &root.anchors(), checked()),
        Err(ZonemdDistrust::Signature { rtype, why })
    );
}

/// A trust point with no key, and one whose every anchor was revoked, trust no key of the copy:
/// `Keys`, which fails closed.
#[test]
fn a_trust_point_with_no_key_is_keys() {
    let root = Root::new();
    for anchors in [TrustAnchors::deleted(), TrustAnchors::keys(vec![])] {
        let found = judge(&root.sets(), &anchors, checked());
        assert_eq!(
            found,
            Err(ZonemdDistrust::Keys(Unmatched::NoKey)),
            "{anchors:?}"
        );
    }
}

/// The SOA set with `false_ones` false signatures by the zone signing key, and the good one last
/// where `good` holds.
fn soa_with(root: &Root, false_ones: usize, good: bool) -> RecordSet {
    let soa = root.soa();
    let signature = root.signature(&soa, WINDOW);
    let mut signatures: Vec<Record<'static>> =
        (0..false_ones).map(|at| altered(&signature, at)).collect();
    if good {
        signatures.push(signature);
    }
    soa.with_signatures(signatures).unwrap()
}

/// Nine false signatures over the SOA with the tag of the signing key reach the bound of one set:
/// `Budget`, and no count in the metric of the crypto limits. Eight false ones are a false
/// signature, and seven before the good one are Secure.
#[test]
fn nine_false_soa_signatures_spend_the_budget_uncounted() {
    let root = Root::new();
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    metrics::with_local_recorder(&recorder, || {
        let sets = ApexSets {
            soa: soa_with(&root, 9, true),
            ..root.sets()
        };
        let found = judge(&sets, &root.anchors(), checked());
        assert_eq!(found, Err(ZonemdDistrust::Budget(CryptoLimit::PerSet)));
        assert!(!handle.render().contains(telemetry::DNSSEC_CRYPTO_LIMITS));

        // The control: the same set under a counted budget counts, so the metric is read here.
        let candidates = CandidateKeys::new(&root.dnskey(), Support::default()).unwrap();
        let DsMatch::Matched(entry) = candidates.match_anchor(&root.anchors().dnskeys()) else {
            panic!("the anchor names the key signing key");
        };
        let mut counted = CryptoBudget::new(CryptoLimits::default());
        let (keys, _) = entry
            .authenticate(SerialTime::new(NOW), &mut counted)
            .unwrap();
        let spent = keys.verify(&sets.soa, SerialTime::new(NOW), &mut counted);
        assert_eq!(spent, Err(Unverified::Spent(CryptoLimit::PerSet)));
        let text = handle.render();
        assert!(
            text.contains(r#"dns_dnssec_crypto_limits_total{limit="per_set"} 1"#),
            "{text}"
        );
    });

    let eight = ApexSets {
        soa: soa_with(&root, 8, false),
        ..root.sets()
    };
    let (rtype, why) = (RecordType::SOA, Unverified::Invalid);
    assert_eq!(
        judge(&eight, &root.anchors(), checked()),
        Err(ZonemdDistrust::Signature { rtype, why })
    );
    let seven = ApexSets {
        soa: soa_with(&root, 7, true),
        ..root.sets()
    };
    assert_eq!(
        judge(&seven, &root.anchors(), checked()),
        Ok(ZonemdTrust::Secure)
    );
}

/// Each refusal reads as words for an operator, with no names of the code.
#[test]
fn each_refusal_reads_as_words() {
    let cases = [
        (
            ZonemdDistrust::Keys(Unmatched::NoKey),
            "no key of the apex DNSKEY set is a trust anchor",
        ),
        (
            ZonemdDistrust::Keys(Unmatched::KeySize(512)),
            "the key of the apex DNSKEY set that a trust anchor names has an RSA modulus of 512 bits",
        ),
        (
            ZonemdDistrust::Signature {
                rtype: RecordType::ZONEMD,
                why: Unverified::Expired,
            },
            "the ZONEMD set of the apex does not verify: its signatures expired",
        ),
        (
            ZonemdDistrust::Signature {
                rtype: RecordType::DNSKEY,
                why: Unverified::NoKey,
            },
            "the DNSKEY set of the apex does not verify: no signature is by the key that a trust \
             anchor names",
        ),
        (
            ZonemdDistrust::Signature {
                rtype: RecordType::SOA,
                why: Unverified::NoKey,
            },
            "the SOA set of the apex does not verify: no signature is by a key of the zone",
        ),
        (
            ZonemdDistrust::Missing,
            "the signed NSEC record of the apex names ZONEMD, and the copy holds no ZONEMD record",
        ),
        (
            ZonemdDistrust::Budget(CryptoLimit::PerSet),
            "the check of the signatures of the copy stopped at the work limit of this server: per_set",
        ),
    ];
    for (distrust, words) in cases {
        assert_eq!(distrust.to_string(), words);
    }
    assert_eq!(
        ZonemdDistrust::Unproved.to_string(),
        "the copy holds no ZONEMD record, and no signed NSEC record of the apex proves that the \
         zone has none"
    );
    assert_eq!(
        ZonemdDistrust::Clock.to_string(),
        "the clock of this server is not trusted, and the signatures of the copy cannot be judged \
         against it"
    );
}
