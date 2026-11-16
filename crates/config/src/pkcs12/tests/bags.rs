//! The bags of a plain safe, which the preflight reads before the MAC: rules 4b and 6, the scheme
//! of each shrouded key, and the kinds of certificate. Each refusal runs no KDF. The key and the
//! certificate that a file of OpenSSL holds are held to `key.der` and `cert.der`, which OpenSSL
//! wrote (`testdata/pkcs12/make.sh`).

use ::pkcs12::pbe_params::EncryptedPrivateKeyInfo;
use der::asn1::{Ia5String, OctetString};
use der::{Decode, Encode};
use spki::AlgorithmIdentifierOwned;

use super::{
    AES_256_CBC, CERT_BAG, DES_EDE3_CBC, ENVELOPED_DATA, Edit, HMAC_SHA256, OPENSSL3, PBKDF2,
    SAFE_CONTENTS_BAG, SCRYPT, SDSI_CERTIFICATE, SECRET, SIGNED_DATA, X509_CERTIFICATE, bag,
    bag_value, left, opened, pbes2, plain_bags, refused_before_any_kdf, terminated, tlv,
    with_plain_bags,
};
use crate::pkcs12::{Aes, Bounds, Budget, Item, MAX_BAGS, Prf, Safe, Scheme, Unopened, preflight};

macro_rules! testdata {
    ($name:literal) => {
        include_bytes!(concat!("../../../testdata/pkcs12/", $name)).as_slice()
    };
}

const KEY_DER: &[u8] = include_bytes!("../../../testdata/pkcs12/key.der");
const CERT_DER: &[u8] = include_bytes!("../../../testdata/pkcs12/cert.der");
const KEY_BAG: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.1");
const SHROUDED_KEY_BAG: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.2");

/// The safes that the preflight of a file reads, within the bounds of a server.
fn safes_of(file: &[u8]) -> Vec<Safe<'_>> {
    preflight(file, &mut Budget::new(Bounds::FILE))
        .unwrap()
        .safes
}

/// The bags of the one plain safe of a file.
fn plain_items(safes: &[Safe<'_>]) -> Vec<String> {
    safes
        .iter()
        .flat_map(|safe| match safe {
            Safe::Plain(bags) => bags.iter().map(|bag| describe(&bag.item)).collect(),
            Safe::Encrypted(_) => vec!["encrypted safe".to_owned()],
        })
        .collect()
}

fn describe(item: &Item<'_>) -> String {
    match item {
        Item::Key(key) => format!("key {}", key.len()),
        Item::Shrouded(sealed) => match &sealed.scheme {
            Scheme::Pbes2 { prf, cipher, .. } => format!("shrouded {prf:?} {cipher:?}"),
            Scheme::Pbes1 { cipher, .. } => format!("shrouded {cipher:?}"),
        },
        Item::Certificate(der) => format!("certificate {}", der.len()),
        Item::OtherCertificate { kind } => format!("other certificate {kind}"),
        Item::Other { kind } => format!("other {kind}"),
    }
}

/// The file of OpenSSL 3 with its shrouded key under this algorithm, in a plain safe.
fn with_key_scheme(algorithm: AlgorithmIdentifierOwned) -> Vec<u8> {
    let edit = Edit::of(OPENSSL3);
    let bags = plain_bags(&edit);
    let mut info = EncryptedPrivateKeyInfo::from_der(&bag_value(&bags[0])).unwrap();
    info.encryption_algorithm = algorithm;
    with_plain_bags(edit, &[bag(SHROUDED_KEY_BAG, &info.to_der().unwrap())])
}

#[test]
fn the_plain_safe_of_openssl_3_holds_its_shrouded_key_checked_before_the_mac() {
    assert_eq!(
        plain_items(&safes_of(OPENSSL3)),
        ["encrypted safe", "shrouded HmacSha256 Aes256"]
    );
    let Safe::Plain(bags) = &safes_of(OPENSSL3)[1] else {
        panic!("a plain safe");
    };
    // OpenSSL writes a localKeyId on the bag of the key.
    assert!(bags[0].attributes.is_some_and(|set| set[0] == 0x31));
}

#[test]
fn a_clear_key_and_a_clear_certificate_are_the_ones_of_openssl() {
    let safes = safes_of(testdata!("openssl3-keybag.p12"));
    let Some(Safe::Plain(bags)) = safes.get(1) else {
        panic!("a plain safe second");
    };
    let [bag] = bags.as_slice() else {
        panic!("one bag");
    };
    let Item::Key(key) = bag.item else {
        panic!("a clear key bag");
    };
    assert_eq!(key, KEY_DER);
    let safes = safes_of(testdata!("openssl3-nocertpbe.p12"));
    let certificates: Vec<&[u8]> = safes
        .iter()
        .flat_map(|safe| match safe {
            Safe::Plain(bags) => bags.iter().collect::<Vec<_>>(),
            Safe::Encrypted(_) => Vec::new(),
        })
        .filter_map(|bag| match bag.item {
            Item::Certificate(der) => Some(der),
            _ => None,
        })
        .collect();
    assert_eq!(certificates, [CERT_DER]);
}

#[test]
fn a_key_under_rc2_in_the_clear_is_refused_before_any_kdf() {
    assert_eq!(
        refused_before_any_kdf(testdata!("openssl3-key-rc2.p12"), SECRET),
        Unopened::KeyUnderRc2
    );
    // RC2 with 128 bits is outside the set of rule 5.
    assert_eq!(
        refused_before_any_kdf(testdata!("openssl3-key-rc2-128.p12"), SECRET),
        Unopened::Scheme {
            oid: der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.1.5")
        }
    );
}

#[test]
fn the_key_in_the_clear_counts_against_the_budget_before_any_kdf() {
    // The MAC 100,000, the safe in RC2 2 × 100,000, the key in Triple DES 2 × 100,000: the IV of
    // the key asks for 100,000 with nothing left.
    assert_eq!(
        refused_before_any_kdf(testdata!("openssl3-legacy-iter-100000.p12"), SECRET),
        Unopened::OverBudget {
            asked: 100_000,
            left: 0,
            budget: 400_000
        }
    );
}

#[test]
fn a_safe_inside_a_plain_safe_is_refused() {
    let nested = bag(SAFE_CONTENTS_BAG, &tlv(0x30, &[]));
    let key = plain_bags(&Edit::of(OPENSSL3)).remove(0);
    for bags in [vec![nested.clone()], vec![key, nested]] {
        let file = with_plain_bags(Edit::of(OPENSSL3), &bags);
        assert_eq!(refused_before_any_kdf(&file, SECRET), Unopened::NestedSafe);
    }
}

#[test]
fn seventeen_bags_are_refused_and_sixteen_keys_each_pay_their_kdf() {
    let key = plain_bags(&Edit::of(OPENSSL3)).remove(0);
    let file = with_plain_bags(Edit::of(OPENSSL3), &vec![key.clone(); MAX_BAGS + 1]);
    assert_eq!(refused_before_any_kdf(&file, SECRET), Unopened::TooManyBags);
    let file = with_plain_bags(Edit::of(OPENSSL3), &vec![key; MAX_BAGS]);
    let (result, calls) = opened(&file, SECRET);
    // The MAC, the encrypted safe, and 16 keys of 2048 each.
    assert_eq!(
        (result.map(|opened| left(&opened)), calls),
        (Ok(400_000 - 18 * 2048), vec![2048])
    );
}

#[test]
fn the_scheme_of_a_key_in_the_clear_passes_the_check_of_a_safe() {
    let salt = [3; 8];
    for (name, algorithm, refusal) in [
        (
            "scrypt",
            pbes2(
                SCRYPT,
                &salt,
                2048,
                None,
                HMAC_SHA256,
                AES_256_CBC,
                &[7; 16],
            ),
            Unopened::Scheme { oid: SCRYPT },
        ),
        (
            "an IV of 15 bytes",
            pbes2(
                PBKDF2,
                &salt,
                2048,
                None,
                HMAC_SHA256,
                AES_256_CBC,
                &[7; 15],
            ),
            Unopened::Unreadable {
                reason: String::new(),
            },
        ),
        (
            "Triple DES of PBES2 with an IV of 3 bytes",
            pbes2(
                PBKDF2,
                &salt,
                2048,
                None,
                HMAC_SHA256,
                DES_EDE3_CBC,
                &[7; 3],
            ),
            Unopened::Scheme { oid: DES_EDE3_CBC },
        ),
        (
            "iterations past the bound",
            pbes2(
                PBKDF2,
                &salt,
                100_001,
                None,
                HMAC_SHA256,
                AES_256_CBC,
                &[7; 16],
            ),
            Unopened::Iterations {
                iterations: 100_001,
                bound: 100_000,
            },
        ),
        (
            "a key length that AES-256 does not take",
            pbes2(
                PBKDF2,
                &salt,
                2048,
                Some(16),
                HMAC_SHA256,
                AES_256_CBC,
                &[7; 16],
            ),
            Unopened::KeyLength {
                length: 16,
                takes: 32,
            },
        ),
    ] {
        let got = refused_before_any_kdf(&with_key_scheme(algorithm), SECRET);
        match (&got, &refusal) {
            (Unopened::Unreadable { .. }, Unopened::Unreadable { .. }) => {}
            _ => assert_eq!(got, refusal, "{name}"),
        }
    }
    // The control: the same rewrite with the scheme of the file passes the preflight.
    let algorithm = pbes2(
        PBKDF2,
        &salt,
        2048,
        None,
        HMAC_SHA256,
        AES_256_CBC,
        &[7; 16],
    );
    let file = with_key_scheme(algorithm);
    let safes = safes_of(&file);
    let Some(Safe::Plain(bags)) = safes.get(1) else {
        panic!("a plain safe second");
    };
    assert!(matches!(
        &bags[0].item,
        Item::Shrouded(sealed) if matches!(
            sealed.scheme,
            Scheme::Pbes2 { prf: Prf::HmacSha256, cipher: Aes::Aes256, .. }
        )
    ));
}

#[test]
fn a_certificate_of_another_kind_is_kept_as_its_kind_alone() {
    let sdsi = Ia5String::new("sdsi").unwrap().to_der().unwrap();
    let other = bag(
        CERT_BAG,
        &tlv(
            0x30,
            &[SDSI_CERTIFICATE.to_der().unwrap(), tlv(0xA0, &sdsi)].concat(),
        ),
    );
    let key = plain_bags(&Edit::of(OPENSSL3)).remove(0);
    let file = with_plain_bags(Edit::of(OPENSSL3), &[other, key.clone()]);
    assert_eq!(
        plain_items(&safes_of(&file)),
        [
            "encrypted safe",
            "other certificate 1.2.840.113549.1.9.22.2",
            "shrouded HmacSha256 Aes256"
        ]
    );
    assert!(opened(&file, SECRET).0.is_ok());
    // An X.509 certificate whose value is not an OCTET STRING does not read.
    let wrong = bag(
        CERT_BAG,
        &tlv(
            0x30,
            &[X509_CERTIFICATE.to_der().unwrap(), tlv(0xA0, &sdsi)].concat(),
        ),
    );
    let file = with_plain_bags(Edit::of(OPENSSL3), &[wrong, key]);
    assert!(matches!(
        refused_before_any_kdf(&file, SECRET),
        Unopened::Unreadable { .. }
    ));
}

#[test]
fn a_bag_that_does_not_read_is_refused_before_any_kdf() {
    let key = plain_bags(&Edit::of(OPENSSL3)).remove(0);
    let value = OctetString::new([1; 4]).unwrap().to_der().unwrap();
    // Attributes that are not a SET, a value not inside its [0], and a length not stated.
    // The value of the key of OpenSSL, so only its attributes are wrong.
    let not_a_set = tlv(
        0x30,
        &[
            SHROUDED_KEY_BAG.to_der().unwrap(),
            tlv(0xA0, &bag_value(&key)),
            tlv(0x30, &[]),
        ]
        .concat(),
    );
    let bare_value = tlv(0x30, &[SHROUDED_KEY_BAG.to_der().unwrap(), value].concat());
    let mut indefinite = vec![0x30, 0x80];
    indefinite.extend(&key[2..]);
    indefinite.extend([0, 0]);
    for (name, bags, ber) in [
        ("attributes not a SET", vec![not_a_set], false),
        ("a value not in its [0]", vec![bare_value], false),
        ("a length not stated", vec![indefinite], true),
    ] {
        let refusal = refused_before_any_kdf(&with_plain_bags(Edit::of(OPENSSL3), &bags), SECRET);
        assert_eq!(matches!(refusal, Unopened::Ber), ber, "{name}: {refusal:?}");
        assert!(
            matches!(refusal, Unopened::Ber | Unopened::Unreadable { .. }),
            "{name}: {refusal:?}"
        );
    }
    // An attribute inside the SET with a length that it does not state, and its control.
    let with_attributes = |attributes: &[u8]| {
        tlv(
            0x30,
            &[
                SHROUDED_KEY_BAG.to_der().unwrap(),
                tlv(0xA0, &bag_value(&key)),
                attributes.to_vec(),
            ]
            .concat(),
        )
    };
    let indefinite_inside = [
        0x31, 0x0d, 0x30, 0x80, 0x06, 0x02, 0x2a, 0x03, 0x31, 0x03, 0x04, 0x01, 0x00, 0x00, 0x00,
    ];
    let file = with_plain_bags(Edit::of(OPENSSL3), &[with_attributes(&indefinite_inside)]);
    assert_eq!(refused_before_any_kdf(&file, SECRET), Unopened::Ber);
    // The control: the same attribute of a definite length, with the OID of localKeyId, since
    // `der` reads the OID 1.2.3 of the case above as malformed.
    let definite = [
        0x31, 0x12, 0x30, 0x10, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x15,
        0x31, 0x03, 0x04, 0x01, 0x00,
    ];
    let file = with_plain_bags(Edit::of(OPENSSL3), &[with_attributes(&definite)]);
    let safes = safes_of(&file);
    let Some(Safe::Plain(bags)) = safes.get(1) else {
        panic!("a plain safe second");
    };
    assert_eq!(bags[0].attributes, Some(&definite[..]));
    // The control: the bag of the key as OpenSSL wrote it opens.
    assert!(
        opened(&with_plain_bags(Edit::of(OPENSSL3), &[key]), SECRET)
            .0
            .is_ok()
    );
    let _ = terminated;
}

#[test]
fn an_attribute_value_is_read_down_to_its_leaves() {
    let key = plain_bags(&Edit::of(OPENSSL3)).remove(0);
    // A bag of the key of OpenSSL with one attribute, localKeyId, that holds this value.
    let with_value = |value: &[u8]| {
        let local_key_id = [
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x15,
        ];
        let attributes = tlv(
            0x31,
            &tlv(0x30, &[&local_key_id[..], &tlv(0x31, value)].concat()),
        );
        let bag = tlv(
            0x30,
            &[
                SHROUDED_KEY_BAG.to_der().unwrap(),
                tlv(0xA0, &bag_value(&key)),
                attributes,
            ]
            .concat(),
        );
        with_plain_bags(Edit::of(OPENSSL3), &[bag])
    };
    // A child of a length that it does not state, inside a value of a definite length.
    assert_eq!(
        refused_before_any_kdf(&with_value(&[0x30, 0x04, 0x30, 0x80, 0x00, 0x00]), SECRET),
        Unopened::Ber
    );
    // A child that claims two bytes where its parent holds one.
    assert!(matches!(
        refused_before_any_kdf(&with_value(&[0x30, 0x03, 0x04, 0x02, 0x00]), SECRET),
        Unopened::Unreadable { .. }
    ));
    // Nesting past 32 levels, the bound of the walk.
    let mut deep = vec![0x04, 0x00];
    for _ in 0..33 {
        deep = tlv(0x30, &deep);
    }
    assert!(matches!(
        refused_before_any_kdf(&with_value(&deep), SECRET),
        Unopened::Unreadable { .. }
    ));
    // The controls: a valid nested value, and 16 levels, each read and kept whole: with the bag
    // and the attribute around them, they stay within the bound of the walk of the safe.
    let mut at_bound = vec![0x04, 0x00];
    for _ in 0..16 {
        at_bound = tlv(0x30, &at_bound);
    }
    for value in [vec![0x30, 0x05, 0x30, 0x03, 0x04, 0x01, 0x00], at_bound] {
        let file = with_value(&value);
        let safes = safes_of(&file);
        let Some(Safe::Plain(bags)) = safes.get(1) else {
            panic!("a plain safe second");
        };
        let kept = bags[0].attributes.unwrap();
        assert!(kept.ends_with(&value));
        assert!(opened(&file, SECRET).0.is_ok());
    }
}

/// A place in a safe that holds a value, and its name.
type Place<'p> = (&'static str, &'p dyn Fn(&[u8]) -> Vec<u8>);

/// A child of a length that it does not state, and a child that runs past its parent, each inside
/// a value of a definite length. And the valid nested value that is their control.
const INDEFINITE_CHILD: [u8; 6] = [0x30, 0x04, 0x30, 0x80, 0x00, 0x00];
const OVERRUNNING_CHILD: [u8; 5] = [0x30, 0x03, 0x04, 0x02, 0x00];
const NESTED: [u8; 7] = [0x30, 0x05, 0x30, 0x03, 0x04, 0x01, 0x00];

/// Each value that a read takes whole is walked first. A malformed child is refused before any
/// KDF, and the valid control passes the preflight.
#[test]
fn every_value_in_the_clear_is_walked_before_any_kdf() {
    let secret_bag = der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.5");
    let certificate_of = |kind: der::asn1::ObjectIdentifier, value: &[u8]| {
        bag(
            CERT_BAG,
            &tlv(0x30, &[kind.to_der().unwrap(), tlv(0xA0, value)].concat()),
        )
    };
    let places: [Place<'_>; 4] = [
        ("a clear key bag", &|value| bag(KEY_BAG, value)),
        ("an unknown bag", &|value| bag(secret_bag, value)),
        ("a certificate that is not X.509", &|value| {
            certificate_of(SDSI_CERTIFICATE, value)
        }),
        ("the DER inside an X.509 certificate bag", &|value| {
            certificate_of(
                X509_CERTIFICATE,
                &OctetString::new(value).unwrap().to_der().unwrap(),
            )
        }),
    ];
    for (name, place) in places {
        let file = |value: &[u8]| with_plain_bags(Edit::of(OPENSSL3), &[place(value)]);
        assert_eq!(
            refused_before_any_kdf(&file(&INDEFINITE_CHILD), SECRET),
            Unopened::Ber,
            "{name}"
        );
        assert!(
            matches!(
                refused_before_any_kdf(&file(&OVERRUNNING_CHILD), SECRET),
                Unopened::Unreadable { .. }
            ),
            "{name}"
        );
        let control = file(&NESTED);
        assert_eq!(safes_of(&control).len(), 2, "{name}");
    }
}

/// The walk of the file and of the authenticated safe comes before the rules that read them, so a
/// malformed child is BER where the reader would else refuse the type alone.
#[test]
fn the_file_and_the_authenticated_safe_are_walked_before_their_types() {
    // The content of an authenticated safe of type signedData: walked with the file.
    let mut edit = Edit::of(OPENSSL3);
    edit.pfx.auth_safe.content_type = SIGNED_DATA;
    edit.pfx.auth_safe.content =
        der::asn1::Any::new(der::Tag::Sequence, &INDEFINITE_CHILD[2..]).unwrap();
    let file = edit.pfx.to_der().unwrap();
    assert_eq!(refused_before_any_kdf(&file, SECRET), Unopened::Ber);
    // A safe of type envelopedData: walked with the authenticated safe.
    let mut edit = Edit::of(OPENSSL3);
    edit.safes[1].content_type = ENVELOPED_DATA;
    edit.safes[1].content =
        der::asn1::Any::new(der::Tag::Sequence, &INDEFINITE_CHILD[2..]).unwrap();
    let file = edit.write(&terminated(SECRET));
    assert_eq!(refused_before_any_kdf(&file, SECRET), Unopened::Ber);
    // The controls: the same types with a valid nested value give the refusal of their type.
    let mut edit = Edit::of(OPENSSL3);
    edit.safes[1].content_type = ENVELOPED_DATA;
    edit.safes[1].content = der::asn1::Any::new(der::Tag::Sequence, &NESTED[2..]).unwrap();
    assert_eq!(
        refused_before_any_kdf(&edit.write(&terminated(SECRET)), SECRET),
        Unopened::SafeType {
            oid: ENVELOPED_DATA
        }
    );
}
