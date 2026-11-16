//! The decryption of the safes and of the keys (task 12b), rule 8, and the budget across the keys
//! that only a decrypted safe shows. Every file that opens is held to `key.der` and `cert.der`,
//! which OpenSSL wrote. The sealer below writes only the cases that no exporter writes, and a test
//! built on it asserts a refusal, or a key that OpenSSL wrote.

use ::pkcs12::kdf::{Pkcs12KeyType, derive_key};
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockEncryptMut, InnerIvInit, KeyIvInit};
use cms::content_info::ContentInfo;
use der::asn1::{Any, ObjectIdentifier, OctetString};
use der::{Decode, Encode};
use rand::{Rng, SeedableRng};
use spki::AlgorithmIdentifierOwned;

use super::{
    AES_256_CBC, BARE_EMPTY, CERT_BAG, DES_EDE3_CBC, Edit, HMAC_SHA256, OPENSSL3, OPENSSL11,
    PBE_SHA1_3DES, PBKDF2, SAFE_CONTENTS_BAG, SCRYPT, SECRET, WIDE, X509_CERTIFICATE, bag, opened,
    opened_within, pbes1, pbes2, plain_bags, secret, terminated, tlv, trace, up_to_mac,
    with_plain_bags,
};
use crate::pkcs12::{
    Bounds, Content, DATA, ENCRYPTED_DATA, Form, Opened, Safe, Scheme, Unopened, open_within,
};

macro_rules! testdata {
    ($name:literal) => {
        include_bytes!(concat!("../../../testdata/pkcs12/", $name)).as_slice()
    };
}

const KEY_DER: &[u8] = testdata!("key.der");
const CERT_DER: &[u8] = testdata!("cert.der");
const KEY_BAG: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.1");
const SHROUDED_KEY_BAG: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.2");
const HMAC_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.7");
const PBE_SHA1_RC2_40: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.1.6");

/// The keys and the certificates of a file, in file order.
fn keys_and_certificates(opened: &Opened) -> (Vec<&[u8]>, Vec<&[u8]>) {
    let keys = opened
        .bags
        .iter()
        .filter_map(|found| match &found.content {
            Content::Key(key) => Some(key.as_slice()),
            _ => None,
        })
        .collect();
    let certificates = opened
        .bags
        .iter()
        .filter_map(|found| match &found.content {
            Content::Certificate(der) => Some(der.as_slice()),
            _ => None,
        })
        .collect();
    (keys, certificates)
}

/// The kind of each bag, in file order.
fn kinds(opened: &Opened) -> Vec<&'static str> {
    opened
        .bags
        .iter()
        .map(|found| match found.content {
            Content::Key(_) => "key",
            Content::Certificate(_) => "certificate",
            Content::OtherCertificate { .. } => "other certificate",
            Content::Other { .. } => "other",
        })
        .collect()
}

// ----- The sealer of the tests -----

/// A scheme that the sealer encrypts with.
#[derive(Clone, Copy)]
enum Seal {
    Aes256 { rounds: u32 },
    TripleDes { rounds: i32 },
    Rc2 { rounds: i32 },
}

const SALT: [u8; 8] = [9, 8, 7, 6, 5, 4, 3, 2];
const IV: [u8; 16] = [1; 16];

fn encrypt<E: BlockEncryptMut>(encryptor: E, plain: &[u8]) -> Vec<u8> {
    let mut buffer = plain.to_vec();
    buffer.resize(plain.len() + 16, 0);
    let length = encryptor
        .encrypt_padded_mut::<Pkcs7>(&mut buffer, plain.len())
        .unwrap()
        .len();
    buffer.truncate(length);
    buffer
}

/// The algorithm and the ciphertext of `plain` under `seal`, with `password`. The empty password
/// of PBES1 takes the form that `form` names.
fn sealed(
    seal: Seal,
    password: &str,
    form: Form,
    plain: &[u8],
) -> (AlgorithmIdentifierOwned, Vec<u8>) {
    let bytes = match form {
        Form::Terminated => terminated(password),
        Form::Bare => Vec::new(),
    };
    let pbes1_key = |rounds, length| {
        derive_key::<sha1::Sha1>(&bytes, &SALT, Pkcs12KeyType::EncryptionKey, rounds, length)
    };
    let pbes1_iv = |rounds| derive_key::<sha1::Sha1>(&bytes, &SALT, Pkcs12KeyType::Iv, rounds, 8);
    match seal {
        Seal::Aes256 { rounds } => {
            let mut key = [0; 32];
            ::pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), &SALT, rounds, &mut key);
            let encryptor = cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, &IV).unwrap();
            let algorithm = pbes2(PBKDF2, &SALT, rounds, None, HMAC_SHA256, AES_256_CBC, &IV);
            (algorithm, encrypt(encryptor, plain))
        }
        Seal::TripleDes { rounds } => {
            let encryptor = cbc::Encryptor::<des::TdesEde3>::new_from_slices(
                &pbes1_key(rounds, 24),
                &pbes1_iv(rounds),
            )
            .unwrap();
            (
                pbes1(PBE_SHA1_3DES, &SALT, rounds),
                encrypt(encryptor, plain),
            )
        }
        Seal::Rc2 { rounds } => {
            let cipher = rc2::Rc2::new_with_eff_key_len(&pbes1_key(rounds, 5), 40);
            let encryptor =
                cbc::Encryptor::<rc2::Rc2>::inner_iv_slice_init(cipher, &pbes1_iv(rounds)).unwrap();
            (
                pbes1(PBE_SHA1_RC2_40, &SALT, rounds),
                encrypt(encryptor, plain),
            )
        }
    }
}

/// An encrypted safe of these bags, written by hand: version 0, then the EncryptedContentInfo.
fn sealed_safe(seal: Seal, password: &str, form: Form, bags: &[Vec<u8>]) -> ContentInfo {
    let (algorithm, ciphertext) = sealed(seal, password, form, &tlv(0x30, &bags.concat()));
    sealed_with(&algorithm, &ciphertext)
}

fn sealed_with(algorithm: &AlgorithmIdentifierOwned, ciphertext: &[u8]) -> ContentInfo {
    let info = tlv(
        0x30,
        &[
            DATA.to_der().unwrap(),
            algorithm.to_der().unwrap(),
            tlv(0x80, ciphertext),
        ]
        .concat(),
    );
    let data = tlv(0x30, &[vec![0x02, 0x01, 0x00], info].concat());
    ContentInfo {
        content_type: ENCRYPTED_DATA,
        content: Any::from_der(&data).unwrap(),
    }
}

/// A bag of a shrouded key: the key of OpenSSL under `seal`.
fn shrouded(seal: Seal, password: &str, form: Form) -> Vec<u8> {
    let (algorithm, ciphertext) = sealed(seal, password, form, KEY_DER);
    shrouded_with(&algorithm, &ciphertext)
}

fn shrouded_with(algorithm: &AlgorithmIdentifierOwned, ciphertext: &[u8]) -> Vec<u8> {
    let info = tlv(
        0x30,
        &[
            algorithm.to_der().unwrap(),
            OctetString::new(ciphertext).unwrap().to_der().unwrap(),
        ]
        .concat(),
    );
    bag(SHROUDED_KEY_BAG, &info)
}

fn certificate_bag() -> Vec<u8> {
    let value = OctetString::new(CERT_DER).unwrap().to_der().unwrap();
    bag(
        CERT_BAG,
        &tlv(
            0x30,
            &[X509_CERTIFICATE.to_der().unwrap(), tlv(0xA0, &value)].concat(),
        ),
    )
}

/// A file of OpenSSL with these safes after its own, and its MAC computed again.
fn with_safes(base: &[u8], safes: Vec<ContentInfo>, mac_password: &[u8]) -> Vec<u8> {
    let mut edit = Edit::of(base);
    edit.safes.extend(safes);
    edit.write(mac_password)
}

// ----- The files of OpenSSL -----

#[test]
fn every_file_of_openssl_gives_its_key_and_its_certificate() {
    for (name, file, password) in [
        ("openssl3", OPENSSL3, SECRET),
        ("openssl11", OPENSSL11, SECRET),
        ("openssl10", testdata!("openssl10.p12"), SECRET),
        ("openssl3-legacy", testdata!("openssl3-legacy.p12"), SECRET),
        ("openssl3-empty", testdata!("openssl3-empty.p12"), ""),
        ("openssl11-empty", testdata!("openssl11-empty.p12"), ""),
        ("bare-empty", BARE_EMPTY, ""),
        ("bare-pbes1", testdata!("bare-pbes1.p12"), ""),
        ("openssl3-wide", testdata!("openssl3-wide.p12"), WIDE),
        (
            "openssl3-wide-pbes1",
            testdata!("openssl3-wide-pbes1.p12"),
            WIDE,
        ),
        ("openssl11-wide", testdata!("openssl11-wide.p12"), WIDE),
        (
            "openssl11-wide-aes",
            testdata!("openssl11-wide-aes.p12"),
            WIDE,
        ),
        (
            "openssl10-aes256",
            testdata!("openssl10-aes256.p12"),
            SECRET,
        ),
        (
            "openssl10-aes128",
            testdata!("openssl10-aes128.p12"),
            SECRET,
        ),
        ("openssl3-aes128", testdata!("openssl3-aes128.p12"), SECRET),
        ("openssl3-keybag", testdata!("openssl3-keybag.p12"), SECRET),
        (
            "openssl3-nocertpbe",
            testdata!("openssl3-nocertpbe.p12"),
            SECRET,
        ),
        ("openssl3-iter-8", testdata!("openssl3-iter-8.p12"), SECRET),
        (
            "openssl3-iter-100000",
            testdata!("openssl3-iter-100000.p12"),
            SECRET,
        ),
    ] {
        let (result, _) = opened(file, password);
        let opened = result.unwrap_or_else(|refusal| panic!("{name}: {refusal}"));
        assert_eq!(
            keys_and_certificates(&opened),
            (vec![KEY_DER], vec![CERT_DER]),
            "{name}"
        );
    }
}

#[test]
fn each_call_derives_its_length_for_its_purpose_and_a_key_in_the_clear_is_derived_once() {
    let trace_of = |file: &[u8], password: &str| {
        let (result, calls) = trace::every(|| open_within(file, &secret(password), Bounds::FILE));
        (result.map(|opened| opened.budget.left), calls)
    };
    // PBES2 of the safe, then PBES2 of the key: one call each.
    assert_eq!(
        trace_of(OPENSSL3, SECRET),
        (
            Ok(400_000 - 3 * 2048),
            vec![
                ("mac", 32, 2048),
                ("pbkdf2", 32, 2048),
                ("pbkdf2", 32, 2048)
            ]
        )
    );
    // RC2-40 of the safe, then Triple DES of the key: a key and an IV each.
    assert_eq!(
        trace_of(OPENSSL11, SECRET),
        (
            Ok(400_000 - 5 * 2048),
            vec![
                ("mac", 20, 2048),
                ("key", 5, 2048),
                ("iv", 8, 2048),
                ("key", 24, 2048),
                ("iv", 8, 2048)
            ]
        )
    );
    // AES-128 with HMAC-SHA-1, whose PRF the file leaves out.
    assert_eq!(
        trace_of(testdata!("openssl10-aes128.p12"), SECRET).1,
        vec![
            ("mac", 20, 2048),
            ("pbkdf2", 16, 2048),
            ("pbkdf2", 16, 2048)
        ]
    );
    // The bare form: both tries of the MAC, and then PBES1 with no bytes of password.
    assert_eq!(
        trace_of(testdata!("bare-pbes1.p12"), ""),
        (
            Ok(400_000 - 6 * 2048),
            vec![
                ("mac", 20, 2048),
                ("mac", 20, 2048),
                ("key", 24, 2048),
                ("iv", 8, 2048),
                ("key", 24, 2048),
                ("iv", 8, 2048)
            ]
        )
    );
    assert_eq!(
        up_to_mac(testdata!("bare-pbes1.p12"), "").map(|(_, _, form)| form),
        Ok(Form::Bare)
    );
}

#[test]
fn an_explicit_prf_of_sha1_decrypts_as_its_default() {
    let base = testdata!("openssl10-aes256.p12");
    let (safes, _, _) = up_to_mac(base, SECRET).unwrap();
    let Some(Safe::Encrypted(sealed)) = safes.first() else {
        panic!("an encrypted safe first");
    };
    let Scheme::Pbes2 {
        salt, rounds, iv, ..
    } = &sealed.scheme
    else {
        panic!("PBES2");
    };
    // The same scheme with its PRF written out: the ciphertext of OpenSSL decrypts the same way.
    let algorithm = pbes2(
        PBKDF2,
        salt,
        rounds.0.get(),
        None,
        HMAC_SHA1,
        AES_256_CBC,
        iv.as_slice(),
    );
    let file = Edit::of(base)
        .with_scheme(algorithm)
        .write(&terminated(SECRET));
    let oid = HMAC_SHA1.to_der().unwrap();
    assert!(file.windows(oid.len()).any(|window| window == oid));
    assert!(!base.windows(oid.len()).any(|window| window == oid));
    let opened = opened(&file, SECRET).0.unwrap();
    assert_eq!(
        keys_and_certificates(&opened),
        (vec![KEY_DER], vec![CERT_DER])
    );
}

// ----- Rule 8 and the bags of a decrypted safe -----

#[test]
fn a_key_inside_a_safe_of_rc2_is_refused_after_its_decryption() {
    let key_bag = bag(KEY_BAG, KEY_DER);
    let shrouded_key = shrouded(Seal::Aes256 { rounds: 2 }, SECRET, Form::Terminated);
    for (name, inside) in [("a clear key", key_bag), ("a shrouded key", shrouded_key)] {
        let safe = sealed_safe(Seal::Rc2 { rounds: 3 }, SECRET, Form::Terminated, &[inside]);
        let file = with_safes(OPENSSL3, vec![safe], &terminated(SECRET));
        let (result, calls) = trace::every(|| open_within(&file, &secret(SECRET), Bounds::FILE));
        assert_eq!(result.unwrap_err(), Unopened::KeyUnderRc2, "{name}");
        // The safe of the certificate and the key in the clear opened first, then the RC2 safe.
        assert_eq!(
            calls,
            vec![
                ("mac", 32, 2048),
                ("pbkdf2", 32, 2048),
                ("pbkdf2", 32, 2048),
                ("key", 5, 3),
                ("iv", 8, 3)
            ],
            "{name}"
        );
    }
    // The control: certificates alone in a safe of RC2 open, in file order.
    let safe = sealed_safe(
        Seal::Rc2 { rounds: 3 },
        SECRET,
        Form::Terminated,
        &[certificate_bag()],
    );
    let file = with_safes(OPENSSL3, vec![safe], &terminated(SECRET));
    let opened = opened(&file, SECRET).0.unwrap();
    assert_eq!(kinds(&opened), ["certificate", "key", "certificate"]);
}

#[test]
fn a_bag_inside_a_decrypted_safe_takes_the_rules_of_a_plain_one() {
    let seal = Seal::TripleDes { rounds: 2 };
    let nested = bag(SAFE_CONTENTS_BAG, &tlv(0x30, &[]));
    let rc2_key = {
        let (algorithm, ciphertext) =
            sealed(Seal::Rc2 { rounds: 1 }, SECRET, Form::Terminated, KEY_DER);
        shrouded_with(&algorithm, &ciphertext)
    };
    let short_iv = pbes2(PBKDF2, &SALT, 2, None, HMAC_SHA256, AES_256_CBC, &[7; 15]);
    let des_iv = pbes2(PBKDF2, &SALT, 2, None, HMAC_SHA256, DES_EDE3_CBC, &[7; 3]);
    let scrypt = pbes2(SCRYPT, &SALT, 2, None, HMAC_SHA256, AES_256_CBC, &IV);
    let wrong_certificate = bag(
        CERT_BAG,
        &tlv(
            0x30,
            &[
                X509_CERTIFICATE.to_der().unwrap(),
                tlv(
                    0xA0,
                    &der::asn1::Ia5String::new("x").unwrap().to_der().unwrap(),
                ),
            ]
            .concat(),
        ),
    );
    let cases: Vec<(&str, Vec<u8>, Option<Unopened>)> = vec![
        (
            "an X.509 bag with a value of another tag",
            wrong_certificate,
            None,
        ),
        ("a safe inside", nested, Some(Unopened::NestedSafe)),
        ("a key under RC2", rc2_key, Some(Unopened::KeyUnderRc2)),
        (
            "an IV of 15 bytes",
            shrouded_with(&short_iv, &[0; 16]),
            None,
        ),
        (
            "Triple DES of PBES2 with an IV of 3 bytes",
            shrouded_with(&des_iv, &[0; 16]),
            Some(Unopened::Scheme { oid: DES_EDE3_CBC }),
        ),
        (
            "scrypt",
            shrouded_with(&scrypt, &[0; 16]),
            Some(Unopened::Scheme { oid: SCRYPT }),
        ),
    ];
    for (name, inside, refusal) in cases {
        let safe = sealed_safe(seal, SECRET, Form::Terminated, &[inside]);
        let file = with_safes(OPENSSL3, vec![safe], &terminated(SECRET));
        let (result, calls) = trace::every(|| open_within(&file, &secret(SECRET), Bounds::FILE));
        let got = result.unwrap_err();
        match refusal {
            Some(refusal) => assert_eq!(got, refusal, "{name}"),
            None => assert!(
                matches!(&got, Unopened::Unreadable { reason } if reason.starts_with("a decrypted safe: ")),
                "{name}: {got:?}"
            ),
        }
        // No call of a KDF for the key inside: the last two calls decrypt the safe.
        assert_eq!(
            &calls[calls.len() - 2..],
            [("key", 24, 2), ("iv", 8, 2)],
            "{name}"
        );
    }
}

#[test]
fn a_decrypted_safe_that_does_not_read_says_where() {
    let (algorithm, ciphertext) = sealed(
        Seal::Aes256 { rounds: 2 },
        SECRET,
        Form::Terminated,
        &[0x04, 0x01, 0x00],
    );
    let file = with_safes(
        OPENSSL3,
        vec![sealed_with(&algorithm, &ciphertext)],
        &terminated(SECRET),
    );
    let refusal = opened(&file, SECRET).0.unwrap_err();
    assert!(
        matches!(&refusal, Unopened::Unreadable { reason } if reason.starts_with("a decrypted safe: ")),
        "{refusal:?}"
    );
    let mut indefinite = vec![0x30, 0x80];
    indefinite.extend(certificate_bag());
    indefinite.extend([0, 0]);
    let (algorithm, ciphertext) = sealed(
        Seal::Aes256 { rounds: 2 },
        SECRET,
        Form::Terminated,
        &indefinite,
    );
    let file = with_safes(
        OPENSSL3,
        vec![sealed_with(&algorithm, &ciphertext)],
        &terminated(SECRET),
    );
    assert_eq!(opened(&file, SECRET).0.unwrap_err(), Unopened::Ber);
}

// ----- The budget across late keys -----

/// The file of OpenSSL with `-iter 8`, a safe A of two hidden keys in PBES2, and a safe B of one
/// hidden key in Triple DES.
fn hidden_keys() -> Vec<u8> {
    let a = sealed_safe(
        Seal::Aes256 { rounds: 4 },
        SECRET,
        Form::Terminated,
        &[
            shrouded(Seal::Aes256 { rounds: 2 }, SECRET, Form::Terminated),
            shrouded(Seal::Aes256 { rounds: 3 }, SECRET, Form::Terminated),
        ],
    );
    let b = sealed_safe(
        Seal::TripleDes { rounds: 4 },
        SECRET,
        Form::Terminated,
        &[shrouded(
            Seal::TripleDes { rounds: 1 },
            SECRET,
            Form::Terminated,
        )],
    );
    with_safes(
        testdata!("openssl3-iter-8.p12"),
        vec![a, b],
        &terminated(SECRET),
    )
}

#[test]
fn the_budget_runs_on_across_the_keys_of_every_safe() {
    let file = hidden_keys();
    // By hand: the preflight charges the MAC 8, the safe of the certificate 8, the key in the
    // clear 8, safe A 4 and safe B 2 × 4: 36. Then the keys of A 2 + 3, and the key of B 2 × 1: 43.
    let within = |budget| {
        trace::every(|| {
            open_within(
                &file,
                &secret(SECRET),
                Bounds {
                    iterations: 16,
                    budget,
                },
            )
        })
    };
    let (result, calls) = within(43);
    let opened = result.unwrap();
    assert_eq!(opened.budget.left, 0);
    assert_eq!(kinds(&opened), ["certificate", "key", "key", "key", "key"]);
    assert_eq!(keys_and_certificates(&opened).0, vec![KEY_DER; 4]);
    assert_eq!(
        calls,
        vec![
            ("mac", 32, 8),
            ("pbkdf2", 32, 8),
            ("pbkdf2", 32, 8),
            ("pbkdf2", 32, 4),
            ("pbkdf2", 32, 2),
            ("pbkdf2", 32, 3),
            ("key", 24, 4),
            ("iv", 8, 4),
            ("key", 24, 1),
            ("iv", 8, 1)
        ]
    );
    // One iteration less: the IV of the key of B finds nothing left, and neither call of that key
    // runs.
    let (result, calls) = within(42);
    assert_eq!(
        result.unwrap_err(),
        Unopened::OverBudget {
            asked: 1,
            left: 0,
            budget: 42
        }
    );
    assert_eq!(calls.last(), Some(&("iv", 8, 4)));
    // Three less: the second key of A asks for 3 with 2 left, and no key of A is derived.
    let (result, calls) = within(40);
    assert_eq!(
        result.unwrap_err(),
        Unopened::OverBudget {
            asked: 3,
            left: 2,
            budget: 40
        }
    );
    assert_eq!(calls.last(), Some(&("pbkdf2", 32, 4)));
}

#[test]
fn the_two_tries_of_the_bare_password_come_before_the_late_keys() {
    let hidden = sealed_safe(
        Seal::Aes256 { rounds: 4 },
        "",
        Form::Bare,
        &[shrouded(Seal::Aes256 { rounds: 3 }, "", Form::Bare)],
    );
    let file = with_safes(BARE_EMPTY, vec![hidden], &[]);
    // The preflight: the MAC, the safe and the key in the clear, 3 × 2048, and the hidden safe 4.
    // Then the bare try of the MAC 2048, and the hidden key 3.
    let total = 4 * 2048 + 4 + 3;
    let within = |budget| {
        trace::every(|| {
            open_within(
                &file,
                &secret(""),
                Bounds {
                    iterations: 2048,
                    budget,
                },
            )
        })
    };
    let (result, _) = within(total);
    let opened = result.unwrap();
    assert_eq!((opened.form, opened.budget.left), (Form::Bare, 0));
    assert_eq!(keys_and_certificates(&opened).0, vec![KEY_DER; 2]);
    let (result, calls) = within(total - 1);
    assert_eq!(
        result.unwrap_err(),
        Unopened::OverBudget {
            asked: 3,
            left: 2,
            budget: total - 1
        }
    );
    assert_eq!(
        calls,
        vec![
            ("mac", 32, 2048),
            ("mac", 32, 2048),
            ("pbkdf2", 32, 2048),
            ("pbkdf2", 32, 2048),
            ("pbkdf2", 32, 4)
        ]
    );
}

// ----- Padding, two passwords -----

/// The file with the last byte of the block before the last of this ciphertext changed, so that
/// the last byte of the plaintext is past 16, which no PKCS #7 padding holds. Its MAC is computed
/// again.
fn with_bad_padding(file: &[u8], ciphertext: &[u8], block: usize) -> Vec<u8> {
    assert!(ciphertext.len() >= 2 * block);
    let at = ciphertext.as_ptr() as usize - file.as_ptr() as usize + ciphertext.len() - block - 1;
    let mut changed = file.to_vec();
    changed[at] ^= 0xFF;
    Edit::of(&changed).write(&terminated(SECRET))
}

#[test]
fn padding_that_fails_after_the_mac_is_undecrypted() {
    for (name, base, block) in [("AES", OPENSSL3, 16), ("PBES1", OPENSSL11, 8)] {
        let (safes, _, _) = up_to_mac(base, SECRET).unwrap();
        let [Safe::Encrypted(safe), Safe::Plain(bags)] = safes.as_slice() else {
            panic!("{name}: an encrypted safe, then a plain one");
        };
        let super::super::Item::Shrouded(key) = &bags[0].item else {
            panic!("{name}: a shrouded key");
        };
        for (what, ciphertext, calls) in [
            ("the safe", safe.ciphertext, 2),
            ("the key", key.ciphertext, 3),
        ] {
            let file = with_bad_padding(base, ciphertext, block);
            let (result, every) =
                trace::every(|| open_within(&file, &secret(SECRET), Bounds::FILE));
            assert_eq!(result.unwrap_err(), Unopened::Undecrypted, "{name}, {what}");
            // The MAC, then each scheme up to the one that fails. PBES1 makes two calls a scheme.
            let per_scheme = if block == 8 { 2 } else { 1 };
            assert_eq!(every.len(), 1 + (calls - 1) * per_scheme, "{name}, {what}");
        }
    }
}

#[test]
fn a_key_that_decrypts_to_anything_but_one_sequence_is_undecrypted() {
    let key = |plaintext: &[u8]| {
        let (algorithm, ciphertext) = sealed(
            Seal::Aes256 { rounds: 2 },
            SECRET,
            Form::Terminated,
            plaintext,
        );
        shrouded_with(&algorithm, &ciphertext)
    };
    let mut trailing = KEY_DER.to_vec();
    trailing.push(0);
    for (name, plaintext) in [
        ("empty", &b""[..]),
        ("not DER", &b"not a key at all"[..]),
        ("an OCTET STRING", &[0x04, 0x01, 0x00][..]),
        ("a key with a byte after it", &trailing[..]),
    ] {
        let file = with_plain_bags(Edit::of(OPENSSL3), &[key(plaintext)]);
        let (result, calls) = trace::every(|| open_within(&file, &secret(SECRET), Bounds::FILE));
        assert_eq!(result.unwrap_err(), Unopened::Undecrypted, "{name}");
        assert_eq!(calls.last(), Some(&("pbkdf2", 32, 2)), "{name}");
    }
    // A clear key bag that holds no SEQUENCE does not read.
    let file = with_plain_bags(Edit::of(OPENSSL3), &[bag(KEY_BAG, &[0x04, 0x01, 0x00])]);
    assert!(matches!(
        opened(&file, SECRET).0.unwrap_err(),
        Unopened::Unreadable { .. }
    ));
    // The same clear key bag inside an encrypted safe says where it is.
    let safe = sealed_safe(
        Seal::Aes256 { rounds: 2 },
        SECRET,
        Form::Terminated,
        &[bag(KEY_BAG, &[0x04, 0x01, 0x00])],
    );
    let file = with_safes(OPENSSL3, vec![safe], &terminated(SECRET));
    let refusal = opened(&file, SECRET).0.unwrap_err();
    assert!(
        matches!(&refusal, Unopened::Unreadable { reason } if reason.starts_with("a decrypted safe: ")),
        "{refusal:?}"
    );
    // The control: the key of OpenSSL, sealed the same way, opens.
    let file = with_plain_bags(Edit::of(OPENSSL3), &[key(KEY_DER)]);
    let opened = opened(&file, SECRET).0.unwrap();
    assert_eq!(keys_and_certificates(&opened).0, vec![KEY_DER]);
}

#[test]
fn a_file_of_two_passwords_passes_its_mac_and_does_not_decrypt() {
    let file = testdata!("two-passwords.p12");
    let (result, calls) = trace::every(|| open_within(file, &secret("other"), Bounds::FILE));
    assert_eq!(result.unwrap_err(), Unopened::Undecrypted);
    assert_eq!(
        calls,
        vec![("mac", 32, 2048), ("key", 24, 2048), ("iv", 8, 2048)]
    );
    assert_eq!(opened(file, SECRET).0.unwrap_err(), Unopened::Refused);
}

// ----- A property over generated contents -----

/// Contents built around a valid MAC: bags that the reader reads, with random changes, in a plain
/// safe or in an encrypted one, so the parse of the bags, the scheme of a key, the padding and the
/// refusals all run behind a MAC that passes. The reader never panics, and every key it hands out
/// is one that it decrypted or copied whole. A fixed seed keeps the run the same.
#[test]
fn generated_contents_behind_a_valid_mac_never_panic_the_reader() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x7ad0_12b0);
    let base = testdata!("openssl3-iter-8.p12");
    let bags = [
        certificate_bag(),
        bag(KEY_BAG, KEY_DER),
        shrouded(Seal::Aes256 { rounds: 1 }, SECRET, Form::Terminated),
        shrouded(Seal::TripleDes { rounds: 1 }, SECRET, Form::Terminated),
        plain_bags(&Edit::of(base)).remove(0),
    ];
    let mut outcomes = std::collections::BTreeMap::<String, usize>::new();
    for _ in 0..600 {
        let count = rng.random_range(1..=4);
        let mut contents = tlv(
            0x30,
            &(0..count)
                .map(|_| bags[rng.random_range(0..bags.len())].clone())
                .collect::<Vec<_>>()
                .concat(),
        );
        let changes = rng.random_range(0..=3);
        let mut changed = changes > 0;
        for _ in 0..changes {
            let at = rng.random_range(0..contents.len());
            match rng.random_range(0..4) {
                0 => contents[at] ^= 1 << rng.random_range(0..8),
                1 => contents.truncate(at.max(1)),
                2 => contents.insert(at, rng.random()),
                _ => contents[at] = rng.random(),
            }
        }
        let seal = match rng.random_range(0..3) {
            0 => None,
            1 => Some(Seal::Aes256 { rounds: 1 }),
            _ => Some(Seal::TripleDes { rounds: 1 }),
        };
        let file = match seal {
            None => {
                let mut edit = Edit::of(base);
                edit.safes[1].content =
                    Any::encode_from(&OctetString::new(contents.clone()).unwrap()).unwrap();
                edit.write(&terminated(SECRET))
            }
            Some(seal) => {
                let (algorithm, mut ciphertext) = sealed(seal, SECRET, Form::Terminated, &contents);
                if rng.random_bool(0.2) {
                    let at = rng.random_range(0..ciphertext.len());
                    ciphertext[at] ^= 0x80;
                    changed = true;
                }
                with_safes(
                    base,
                    vec![sealed_with(&algorithm, &ciphertext)],
                    &terminated(SECRET),
                )
            }
        };
        let outcome = match open_within(&file, &secret(SECRET), Bounds::FILE) {
            Ok(opened) => {
                // With nothing changed, a key is the one that OpenSSL wrote, decrypted, or a clear
                // key bag copied whole out of the contents. A changed byte under a MAC that passes
                // can decrypt to a key that is wrong but still one SEQUENCE: CBC garbles one block
                // and keeps the frame. The judge of task 15 refuses such a key.
                for key in keys_and_certificates(&opened).0 {
                    let copied = contents.windows(key.len()).any(|window| window == key);
                    if !changed {
                        assert!(key == KEY_DER || copied, "a key of {} bytes", key.len());
                    }
                    assert!(
                        der::asn1::AnyRef::from_der(key)
                            .is_ok_and(|any| der::Tagged::tag(&any) == der::Tag::Sequence),
                        "a key that is not one SEQUENCE"
                    );
                }
                "opened".to_owned()
            }
            Err(refusal) => format!("{refusal:?}")
                .split([' ', '{', '('])
                .next()
                .unwrap_or_default()
                .to_owned(),
        };
        *outcomes.entry(outcome).or_default() += 1;
    }
    // The run reaches the paths it is for: files that open, padding that fails, bags that do not
    // read, and keys that their checks refuse.
    for outcome in ["opened", "Undecrypted", "Unreadable"] {
        assert!(outcomes.contains_key(outcome), "{outcomes:?}");
    }
    let _ = (
        WIDE,
        with_plain_bags as fn(Edit, &[Vec<u8>]) -> Vec<u8>,
        opened_within,
    );
}

#[test]
fn the_attributes_and_the_kinds_of_bags_come_through_owned() {
    let opened_file = opened(OPENSSL3, SECRET).0.unwrap();
    // OpenSSL writes a localKeyId on each bag: a SET of attributes.
    for found in &opened_file.bags {
        assert!(found.attributes.as_ref().is_some_and(|set| set[0] == 0x31));
    }
    let crl_bag = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.4");
    let sdsi = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.22.2");
    let sdsi_value = der::asn1::Ia5String::new("sdsi").unwrap().to_der().unwrap();
    let other_certificate = bag(
        CERT_BAG,
        &tlv(
            0x30,
            &[sdsi.to_der().unwrap(), tlv(0xA0, &sdsi_value)].concat(),
        ),
    );
    let crl = bag(
        crl_bag,
        &OctetString::new([5; 3]).unwrap().to_der().unwrap(),
    );
    let key = plain_bags(&Edit::of(OPENSSL3)).remove(0);
    let file = with_plain_bags(Edit::of(OPENSSL3), &[other_certificate, crl, key]);
    let opened_file = opened(&file, SECRET).0.unwrap();
    let kinds: Vec<String> = opened_file
        .bags
        .iter()
        .map(|found| match &found.content {
            Content::Key(_) => "key".to_owned(),
            Content::Certificate(_) => "certificate".to_owned(),
            Content::OtherCertificate { kind } => format!("other certificate {kind}"),
            Content::Other { kind } => format!("other {kind}"),
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "certificate",
            "other certificate 1.2.840.113549.1.9.22.2",
            "other 1.2.840.113549.1.12.10.1.4",
            "key"
        ]
    );
    // The bags written by hand carry no attributes.
    assert!(opened_file.bags[1].attributes.is_none());
}

/// A place in a safe that holds a value, and its name.
type Place<'p> = (&'static str, &'p dyn Fn(&[u8]) -> Vec<u8>);

/// A child of a length that it does not state, and a child that runs past its parent, each inside
/// a value of a definite length. And the valid nested value that is their control.
const INDEFINITE_CHILD: [u8; 6] = [0x30, 0x04, 0x30, 0x80, 0x00, 0x00];
const OVERRUNNING_CHILD: [u8; 5] = [0x30, 0x03, 0x04, 0x02, 0x00];
const NESTED: [u8; 7] = [0x30, 0x05, 0x30, 0x03, 0x04, 0x01, 0x00];

/// A decrypted safe is walked as DER before any of its bags is read: a clear key bag, an unknown
/// bag and a certificate that is not X.509 with a malformed child are refused, after the KDF of
/// their safe and no other.
#[test]
fn a_decrypted_safe_is_walked_before_its_bags_are_read() {
    let secret_bag = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.5");
    let sdsi = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.22.2");
    let places: [Place<'_>; 3] = [
        ("a clear key bag", &|value| bag(KEY_BAG, value)),
        ("an unknown bag", &|value| bag(secret_bag, value)),
        ("a certificate that is not X.509", &|value| {
            bag(
                CERT_BAG,
                &tlv(0x30, &[sdsi.to_der().unwrap(), tlv(0xA0, value)].concat()),
            )
        }),
    ];
    for (name, place) in places {
        let file = |value: &[u8]| {
            let safe = sealed_safe(
                Seal::Aes256 { rounds: 2 },
                SECRET,
                Form::Terminated,
                &[place(value)],
            );
            with_safes(OPENSSL3, vec![safe], &terminated(SECRET))
        };
        let refused = |value: &[u8]| {
            let file = file(value);
            let (result, calls) =
                trace::every(|| open_within(&file, &secret(SECRET), Bounds::FILE));
            // The MAC, the safe of the certificate, the key in the clear, then the sealed safe.
            assert_eq!(calls.len(), 4, "{name}");
            assert_eq!(calls.last(), Some(&("pbkdf2", 32, 2)), "{name}");
            result.unwrap_err()
        };
        assert_eq!(refused(&INDEFINITE_CHILD), Unopened::Ber, "{name}");
        let refusal = refused(&OVERRUNNING_CHILD);
        assert!(
            matches!(&refusal, Unopened::Unreadable { reason } if reason.starts_with("a decrypted safe: ")),
            "{name}: {refusal:?}"
        );
        // The control: the valid nested value opens.
        assert!(opened(&file(&NESTED), SECRET).0.is_ok(), "{name}");
    }
}

/// A decrypted key is walked as DER before its frame is read.
#[test]
fn a_decrypted_key_with_a_malformed_child_is_undecrypted() {
    let key = |plaintext: &[u8]| {
        let (algorithm, ciphertext) = sealed(
            Seal::Aes256 { rounds: 2 },
            SECRET,
            Form::Terminated,
            plaintext,
        );
        shrouded_with(&algorithm, &ciphertext)
    };
    for plaintext in [&INDEFINITE_CHILD[..], &OVERRUNNING_CHILD[..]] {
        let file = with_plain_bags(Edit::of(OPENSSL3), &[key(plaintext)]);
        let (result, calls) = trace::every(|| open_within(&file, &secret(SECRET), Bounds::FILE));
        assert_eq!(
            result.unwrap_err(),
            Unopened::Undecrypted,
            "{plaintext:02x?}"
        );
        assert_eq!(calls.last(), Some(&("pbkdf2", 32, 2)));
    }
    // The control: a valid nested SEQUENCE is handed on whole.
    let file = with_plain_bags(Edit::of(OPENSSL3), &[key(&NESTED)]);
    let opened = opened(&file, SECRET).0.unwrap();
    assert_eq!(keys_and_certificates(&opened).0, vec![&NESTED[..]]);
}
