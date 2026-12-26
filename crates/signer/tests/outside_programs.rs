//! The files of signed zones for programs that share no code with this server.
//! `tools/differential/run.sh --signed-zone` runs the ignored test here, and then has
//! `dnssec-verify` and `ldns-verify-zone` judge each file.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use dns_proto::{Name, Record, RecordType, Serial};
use signer::{KeyFile, KeyMode, KeyRole, RolloverState, SigningAlgorithm, StoredKey};
use support::{ed25519, p256, rsa_key, stored};
use zone::sign::{Base, Draft, Judged, Limit, Reuse, SignatureDays, SigningRules, ZoneKey};
use zone::signed_file::{self, Change, Denial, Encoded, Made};
use zone::{ContentDigest, RowState, Witnessed, Zone, ZoneId};

const FREE: Limit<'static> = Limit {
    signatures: usize::MAX,
    octets: usize::MAX,
    stop: &|| false,
};

/// A zone with a name for each rule of the signing: a wildcard, an empty non-terminal, delegations
/// with and with no DS set, glue, aliases, a type that no build knows, one with no data, and names
/// in mixed case.
const ZONE: &str = r#"$TTL 300
@ IN SOA ns admin 5 3600 600 604800 300
@ IN NS ns
@ IN NS NS2.Example.Test.
@ IN MX 10 Mail
@ IN CAA 0 issue "ca.example"
ns IN A 192.0.2.1
NS2 IN A 192.0.2.2
Mail IN A 192.0.2.3
Mail IN AAAA 2001:db8::3
www 600 IN A 192.0.2.81
www 600 IN A 192.0.2.80
www IN HTTPS 1 . alpn=h2
*.w IN MX 10 Mail
*.w IN TXT "one" "Two"
leaf.deep IN A 192.0.2.4
_sip._tcp IN SRV 1 2 5060 Mail
alias IN CNAME WWW
tree IN DNAME example.net.
signed IN NS ns.signed
signed IN DS 12345 13 2 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20
ns.signed IN A 192.0.2.5
unsigned IN NS ns.unsigned
ns.unsigned IN A 192.0.2.6
private IN TYPE65280 \# 4 0a0b0c0d
private IN TYPE65281 \# 0
"#;

/// The serials of the two served versions. Neither is the one of the source.
const SERVED: [u32; 2] = [20, 21];

fn source(text: &str) -> Arc<Zone> {
    let id = ZoneId::new("example-test").unwrap();
    Arc::new(Zone::read(id, Name::from_text("example.test").unwrap(), text).unwrap())
}

fn row(zone: &Zone) -> Witnessed {
    let serial = zone.served_soa().serial;
    let version = ContentDigest::VERSION;
    Witnessed::new(
        serial,
        serial,
        Some(zone.digest()),
        version,
        RowState::Served,
    )
    .unwrap()
}

/// The next version of `source` after `served`. It keeps the signatures that still hold, which the
/// version of a day before made.
fn next(
    source: &Arc<Zone>,
    served: Option<&Arc<Zone>>,
    denial: Denial,
    keys: &[StoredKey],
) -> Zone {
    let rules = SigningRules {
        days: SignatureDays::new(30).unwrap(),
        denial,
    };
    let reuse = served.map_or(Reuse::Nothing, |zone| Reuse::Signed(zone));
    let base = Base {
        served: served.cloned(),
        row: served.map(|zone| row(zone)),
    };
    let now = match served {
        Some(_) => SystemTime::now(),
        None => SystemTime::now() - Duration::from_secs(86_400),
    };
    let draft = Draft::of(source.clone(), reuse, rules, keys, now, &FREE).unwrap();
    let serial = Serial::new(SERVED[usize::from(served.is_some())]);
    let version = match draft.judge(base, keys, &FREE).unwrap() {
        Judged::Changed(changed) => changed.finish(serial, keys, &FREE).unwrap(),
        Judged::Same(_) => panic!("the version is the same"),
    };
    assert_eq!(version.work().kept > 0, served.is_some());
    version.into_zone()
}

/// The records of `zone` that no signer made, but for the SOA. No outside program misses one that has
/// no signature, such as glue.
fn unsigned(zone: &Zone) -> Vec<Vec<u8>> {
    let mut forms = zone.transferable();
    forms.retain(|form| {
        let rtype = Record::parse(form, 0).unwrap().0.rdata.record_type();
        rtype != RecordType::SOA && !zone::made_by_a_signer(rtype)
    });
    forms
}

/// Writes `CASE-DENIAL-VERSION.signed` for each case into the directory of the variable, and prints
/// how many. The programs read the clock, so the signatures are those of now and of a day before.
#[test]
#[ignore = "writes files for tools/differential/run.sh, named by TADORU_SIGNED_ZONES"]
fn signed_zones_are_written_for_outside_programs() {
    let to = PathBuf::from(std::env::var_os("TADORU_SIGNED_ZONES").expect("TADORU_SIGNED_ZONES"));
    let one =
        |algorithm, file: &[u8]| vec![stored(algorithm, KeyRole::Csk, RolloverState::Active, file)];
    let more = |keys: &[(KeyRole, RolloverState)]| -> Vec<StoredKey> {
        let algorithm = SigningAlgorithm::Ed25519;
        (1..)
            .zip(keys)
            .map(|(number, (role, state))| stored(algorithm, *role, *state, &ed25519(number)))
            .collect()
    };
    let (ksk, zsk, csk) = (KeyRole::Ksk, KeyRole::Zsk, KeyRole::Csk);
    let (incoming, active) = (RolloverState::Incoming, RolloverState::Active);
    let outgoing = RolloverState::Outgoing;
    let cases = [
        ("p256-one", one(SigningAlgorithm::EcdsaP256Sha256, &p256())),
        ("ed25519-one", one(SigningAlgorithm::Ed25519, &ed25519(3))),
        (
            "rsa-one",
            one(SigningAlgorithm::RsaSha256, &rsa_key("rsa-2048").pkcs8),
        ),
        ("ed25519-two", more(&[(ksk, active), (zsk, active)])),
        ("csk-in", more(&[(csk, active), (csk, incoming)])),
        (
            "ksk-in",
            more(&[(ksk, active), (ksk, incoming), (zsk, active)]),
        ),
        (
            "zsk-in",
            more(&[(ksk, active), (zsk, active), (zsk, incoming)]),
        ),
        (
            "zsk-out",
            more(&[(ksk, active), (zsk, outgoing), (zsk, active)]),
        ),
    ];
    let first = source(ZONE);
    // An address changes, a name comes, and one goes with the empty non-terminal over it.
    let changed = ZONE
        .replace("192.0.2.80", "192.0.2.82")
        .replace("leaf.deep IN A 192.0.2.4", "added IN A 192.0.2.7");
    let second = source(&changed);
    for (zone, text) in [(&first, ZONE), (&second, changed.as_str())] {
        // Each line but the ones of $TTL and of the SOA record is one record.
        assert_eq!(unsigned(zone).len(), text.lines().count() - 2);
    }
    let mut written = 0;
    for (case, keys) in cases {
        // A key file refuses a set that no step of a rollover makes.
        let mode = match keys[0].key().role() {
            KeyRole::Csk => KeyMode::Csk,
            KeyRole::Ksk | KeyRole::Zsk => KeyMode::KskZsk,
        };
        let algorithm = keys[0].key().algorithm();
        let file = KeyFile::new(1, first.apex(), algorithm, mode, keys).unwrap();
        let keys = file.keys();
        for (denial, form) in [(Denial::Nsec, "nsec"), (Denial::Nsec3, "nsec3")] {
            let old = Arc::new(next(&first, None, denial, keys));
            let new = next(&second, Some(&old), denial, keys);
            for (version, zone, source) in [("first", &*old, &first), ("second", &new, &second)] {
                assert_eq!(unsigned(zone), unsigned(source), "{case} {form} {version}");
                let made = Made {
                    key: [7; 32],
                    policy: signed_file::Policy {
                        algorithm: keys[0].dnskey().algorithm(),
                        split_keys: file.mode() == KeyMode::KskZsk,
                        denial,
                        signature_days: 30,
                    },
                    base: signed_file::Base::NoRow,
                    change: Change::Renewal,
                };
                let path = to.join(format!("{case}-{form}-{version}.signed"));
                let mut file = std::fs::File::create_new(path).unwrap();
                Encoded::of(zone)
                    .unwrap()
                    .write_to(&made, &mut file)
                    .unwrap();
                written += 1;
            }
        }
    }
    println!("{written} signed zones");
}
