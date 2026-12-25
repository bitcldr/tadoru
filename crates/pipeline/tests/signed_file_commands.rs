//! The command of a header follows the grammar of an identifier of the command ledger. `zone`
//! holds that grammar itself, because it names no `core`, so this test holds the two together.
#![allow(clippy::expect_used)]

use dns_proto::{Algorithm, Class, Dnskey, DnskeyFlags, Name, RData, Record, RecordType, Ttl};
use tadoru_core::CommandId;
use zone::signed_file::{Base, Change, Denial, Encoded, Made, Policy};
use zone::{Zone, ZoneId};

fn version() -> Encoded {
    let apex = Name::from_text("example.test").expect("a name");
    let text = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns.example.net.\n";
    let id = ZoneId::new("example-test").expect("an id");
    let zone = Zone::read(id, apex.clone(), text).expect("a zone");
    let soa = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .expect("a SOA")
        .clone();
    let key = Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ECDSAP256SHA256,
        vec![1; 64],
    );
    let ttl = Ttl::new(3_600).expect("a ttl");
    let tag = key.key_tag();
    let mut overlay = vec![Record::new(apex, Class::IN, ttl, RData::Dnskey(key))];
    overlay.extend(zone::fixtures::signed_chain(&zone, tag, 2));
    Encoded::of(&zone.with_signed(soa, overlay).expect("a signed zone")).expect("a version")
}

/// Whether a header takes `command`.
fn written(encoded: &Encoded, command: &str) -> bool {
    let made = Made {
        key: [3; 32],
        policy: Policy {
            algorithm: Algorithm::ECDSAP256SHA256,
            split_keys: false,
            denial: Denial::Nsec,
            signature_days: 30,
        },
        base: Base::NoRow,
        change: Change::Decision {
            command: command.to_owned(),
        },
    };
    encoded.write_to(&made, &mut Vec::new()).is_ok()
}

/// Every text of up to five characters of an alphabet with each kind of character, and the
/// lengths at the limit.
#[test]
fn a_header_takes_the_commands_that_the_ledger_takes() {
    let encoded = version();
    let alphabet = ['a', 'Z', '7', '-', '_', '.', ':', '#', ' ', '/', '\n', 'é'];
    let mut texts = vec![String::new()];
    let mut from = 0;
    for _ in 0..5 {
        let to = texts.len();
        for at in from..to {
            for character in alphabet {
                let mut text = texts[at].clone();
                text.push(character);
                texts.push(text);
            }
        }
        from = to;
    }
    for length in [127, 128, 129] {
        texts.push("a".repeat(length));
        texts.push(format!("{}#1", "a".repeat(length - 2)));
    }
    for text in texts {
        assert_eq!(
            written(&encoded, &text),
            CommandId::new(text.clone()).is_some(),
            "{text:?}"
        );
    }
}
