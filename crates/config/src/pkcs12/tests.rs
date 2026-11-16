//! The rules of the reader before the decryption, over files that OpenSSL 1.1.1w, 3.6.5 and 1.0.2k
//! wrote (`testdata/pkcs12/README.md`), and over files that the encoder below changes. Each
//! refusal of the preflight is held to make no call of a KDF.

use ::pkcs12::authenticated_safe::AuthenticatedSafe;
use ::pkcs12::pfx::Pfx;
use cms::encrypted_data::EncryptedData;
use der::asn1::{Any, ObjectIdentifier, OctetString};
use der::{Decode, Encode};
use spki::AlgorithmIdentifierOwned;
use tadoru_core::Secret;

use super::{
    Aes, Bounds, Budget, DATA, ENCRYPTED_DATA, Form, MAX_BAGS, MAX_FILE, Pbes1Cipher, Prf, Rounds,
    Safe, Scheme, Unopened, Unpacked, open, open_within, password_bytes, unpack_within,
};

mod bags;
mod chain;
mod decrypt;
mod files;
mod seeds;

/// Records each call of a KDF, as the reader makes it: its kind, the length it derives, and its
/// iterations. The kinds are "mac", "key" and "iv" of the KDF of PKCS #12, and "pbkdf2".
pub(super) mod trace {
    use std::cell::RefCell;

    pub(in crate::pkcs12) type Call = (&'static str, usize, u32);

    thread_local! {
        static CALLS: RefCell<Vec<Call>> = const { RefCell::new(Vec::new()) };
    }

    pub(in crate::pkcs12) fn record(kind: &'static str, length: usize, rounds: u32) {
        CALLS.with(|calls| calls.borrow_mut().push((kind, length, rounds)));
    }

    /// The result of `f`, and every call of a KDF that it made, in order.
    pub(in crate::pkcs12) fn every<T>(f: impl FnOnce() -> T) -> (T, Vec<Call>) {
        CALLS.with(|calls| calls.borrow_mut().clear());
        let result = f();
        (
            result,
            CALLS.with(|calls| std::mem::take(&mut *calls.borrow_mut())),
        )
    }

    /// The result of `f`, and the iterations of each try of the MAC that it made, in order.
    pub(super) fn calls<T>(f: impl FnOnce() -> T) -> (T, Vec<u32>) {
        let (result, every) = every(f);
        let tries = every
            .iter()
            .filter(|(kind, _, _)| *kind == "mac")
            .map(|(_, _, rounds)| *rounds)
            .collect();
        (result, tries)
    }
}

macro_rules! file {
    ($name:literal) => {
        include_bytes!(concat!("../../testdata/pkcs12/", $name)).as_slice()
    };
}

const OPENSSL3: &[u8] = file!("openssl3.p12");
const OPENSSL3_EMPTY: &[u8] = file!("openssl3-empty.p12");
const OPENSSL11: &[u8] = file!("openssl11.p12");
const BARE_EMPTY: &[u8] = file!("bare-empty.p12");

/// The password of every file but the empty and the wide ones.
const SECRET: &str = "secret";
/// A password that opens none of the files.
const WRONG: &str = "not-the-password-of-this-file";
/// The password outside ASCII, with a character outside the BMP.
const WIDE: &str = "pässwörd✓🔑";

const PBMAC1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.14");
const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const ENVELOPED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.3");
const SAFE_CONTENTS_BAG: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.6");
const SDSI_CERTIFICATE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.22.2");
const CRL_BAG: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.4");
const CERT_BAG: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.3");
const X509_CERTIFICATE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.22.1");
const SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const PBES2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.13");
const PBKDF2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.12");
const SCRYPT: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11591.4.11");
const HMAC_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.9");
const HMAC_MD5: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.5");
const HMAC_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.11");
const AES_256_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.42");
const AES_192_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.22");
const DES_EDE3_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.3.7");
const PBE_SHA1_3DES: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.1.3");
const PBE_SHA1_RC4_128: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.1.1");

fn secret(text: &str) -> Secret {
    Secret::new(text)
}

/// The file opened with its password, within the bounds of a server, and the calls of a KDF that
/// it took. So every test but the two of `open` itself passes in a fuzz build too.
fn opened(file: &[u8], password: &str) -> (Result<Unpacked, Unopened>, Vec<u32>) {
    opened_within(file, password, Bounds::FILE)
}

fn opened_within(
    file: &[u8],
    password: &str,
    bounds: Bounds,
) -> (Result<Unpacked, Unopened>, Vec<u32>) {
    trace::calls(|| unpack_within(file, &secret(password), bounds))
}

/// A refusal that the preflight gives: the variant, and no call of a KDF.
fn refused_before_any_kdf(file: &[u8], password: &str) -> Unopened {
    let (result, calls) = trace::every(|| unpack_within(file, &secret(password), Bounds::FILE));
    let refusal = result.expect_err("a refusal");
    assert_eq!(calls, Vec::new(), "{refusal:?} ran a KDF");
    refusal
}

/// The reader up to the MAC, with no decryption: the safes that the preflight read, the budget
/// left after the MAC, and the form that the MAC took.
fn up_to_mac<'a>(file: &'a [u8], password: &str) -> Result<(Vec<Safe<'a>>, u32, Form), Unopened> {
    let mut budget = Budget::new(Bounds::FILE);
    let preflight = super::preflight(file, &mut budget)?;
    let form = super::check_mac(&preflight, password, &mut budget)?;
    Ok((preflight.safes, budget.left, form))
}

/// The budget that a file left, after it opened.
fn left(opened: &Unpacked) -> u32 {
    opened.budget.left
}

// ----- The encoder of the tests -----

/// A file, decoded with the types of `pkcs12` and `cms`, to change and to write again.
struct Edit {
    pfx: Pfx,
    safes: AuthenticatedSafe<'static>,
}

impl Edit {
    fn of(file: &[u8]) -> Self {
        let pfx = Pfx::from_der(file).unwrap();
        let content = pfx.auth_safe.content.decode_as::<OctetString>().unwrap();
        let safes = AuthenticatedSafe::from_der(content.as_bytes()).unwrap();
        Self { pfx, safes }
    }

    /// The file, with its MAC computed again over the new content with these password bytes.
    fn write(self, password: &[u8]) -> Vec<u8> {
        let content = self.safes.to_der().unwrap();
        self.write_content(content, password)
    }

    /// The file with this content in place of the authenticated safe, and its MAC again.
    fn write_content(mut self, content: Vec<u8>, password: &[u8]) -> Vec<u8> {
        if let Some(mac_data) = self.pfx.mac_data.as_mut() {
            let digest = mac(
                mac_data.mac.algorithm.oid,
                password,
                mac_data.mac_salt.as_bytes(),
                mac_data.iterations,
                &content,
            );
            mac_data.mac.digest = OctetString::new(digest).unwrap();
        }
        self.pfx.auth_safe.content = Any::encode_from(&OctetString::new(content).unwrap()).unwrap();
        self.pfx.to_der().unwrap()
    }

    /// The index of the first encrypted safe.
    fn encrypted(&self) -> usize {
        self.safes
            .iter()
            .position(|safe| safe.content_type == ENCRYPTED_DATA)
            .unwrap()
    }

    /// The first encrypted safe with this algorithm in place of its scheme.
    fn with_scheme(mut self, algorithm: AlgorithmIdentifierOwned) -> Self {
        let index = self.encrypted();
        let mut data = self.safes[index]
            .content
            .decode_as::<EncryptedData>()
            .unwrap();
        data.enc_content_info.content_enc_alg = algorithm;
        self.safes[index].content = Any::encode_from(&data).unwrap();
        self
    }
}

/// The MAC of a content: the KDF of PKCS #12, then HMAC. Of the tests' own, from RFC 7292.
fn mac(
    oid: ObjectIdentifier,
    password: &[u8],
    salt: &[u8],
    iterations: i32,
    content: &[u8],
) -> Vec<u8> {
    use ::pkcs12::kdf::{Pkcs12KeyType, derive_key};
    use hmac::{Hmac, Mac};
    if oid == SHA1 {
        let key = derive_key::<sha1::Sha1>(password, salt, Pkcs12KeyType::Mac, iterations, 20);
        let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(&key).unwrap();
        mac.update(content);
        mac.finalize().into_bytes().to_vec()
    } else {
        let key = derive_key::<sha2::Sha256>(password, salt, Pkcs12KeyType::Mac, iterations, 32);
        let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&key).unwrap();
        mac.update(content);
        mac.finalize().into_bytes().to_vec()
    }
}

/// A password as UTF-16BE with its terminator, written here from RFC 7292 appendix B.1.
fn terminated(text: &str) -> Vec<u8> {
    let mut bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
    bytes.extend([0, 0]);
    bytes
}

fn any<T: der::EncodeValue + der::Tagged>(value: &T) -> Option<Any> {
    Some(Any::encode_from(value).unwrap())
}

/// An algorithm of PBES2, with each part that a test changes.
fn pbes2(
    kdf: ObjectIdentifier,
    salt: &[u8],
    iterations: u32,
    key_length: Option<u16>,
    prf: ObjectIdentifier,
    cipher: ObjectIdentifier,
    iv: &[u8],
) -> AlgorithmIdentifierOwned {
    let kdf_parameters = ::pkcs12::pbe_params::Pbkdf2Params {
        salt: OctetString::new(salt).unwrap(),
        iteration_count: iterations,
        key_length,
        prf: AlgorithmIdentifierOwned {
            oid: prf,
            parameters: Some(Any::null()),
        },
    };
    let parameters = ::pkcs12::pbe_params::Pbes2Params {
        kdf: AlgorithmIdentifierOwned {
            oid: kdf,
            parameters: any(&kdf_parameters),
        },
        encryption: AlgorithmIdentifierOwned {
            oid: cipher,
            parameters: any(&OctetString::new(iv).unwrap()),
        },
    };
    AlgorithmIdentifierOwned {
        oid: PBES2,
        parameters: any(&parameters),
    }
}

/// A valid algorithm of PBES2 with SHA-256 and AES-256-CBC, with these iterations and salt.
fn aes(salt: &[u8], iterations: u32) -> AlgorithmIdentifierOwned {
    pbes2(
        PBKDF2,
        salt,
        iterations,
        None,
        HMAC_SHA256,
        AES_256_CBC,
        &[7; 16],
    )
}

/// An algorithm of PBES1 of PKCS #12.
fn pbes1(oid: ObjectIdentifier, salt: &[u8], iterations: i32) -> AlgorithmIdentifierOwned {
    let parameters = ::pkcs12::pbe_params::Pkcs12PbeParams {
        salt: OctetString::new(salt).unwrap(),
        iterations,
    };
    AlgorithmIdentifierOwned {
        oid,
        parameters: any(&parameters),
    }
}

/// A TLV of DER, with a length in its short or long form.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag];
    let length = content.len();
    if length < 0x80 {
        bytes.push(length as u8);
    } else {
        let octets: Vec<u8> = length
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        bytes.push(0x80 | octets.len() as u8);
        bytes.extend(octets);
    }
    bytes.extend(content);
    bytes
}

/// An algorithm of PBES2 with AES-256-CBC, whose PBKDF2-params hold these fields, written by hand.
fn pbes2_by_hand(fields: &[u8]) -> AlgorithmIdentifierOwned {
    let kdf = tlv(
        0x30,
        &[PBKDF2.to_der().unwrap(), tlv(0x30, fields)].concat(),
    );
    let cipher = AlgorithmIdentifierOwned {
        oid: AES_256_CBC,
        parameters: any(&OctetString::new([7; 16]).unwrap()),
    };
    let parameters = tlv(0x30, &[kdf, cipher.to_der().unwrap()].concat());
    AlgorithmIdentifierOwned {
        oid: PBES2,
        parameters: Some(Any::from_der(&parameters).unwrap()),
    }
}

/// The first encrypted safe of `openssl3.p12` with its version written by hand.
fn with_safe_version(version: &[u8]) -> Vec<u8> {
    let mut edit = Edit::of(OPENSSL3);
    let index = edit.encrypted();
    let inner = edit.safes[index].content.value();
    // The INTEGER 0 of the version leads the SEQUENCE.
    assert_eq!(&inner[..3], &[0x02, 0x01, 0x00]);
    let inner = [version, &inner[3..]].concat();
    edit.safes[index].content = Any::new(der::Tag::Sequence, inner).unwrap();
    edit.write(&terminated(SECRET))
}

/// The DER of each bag of the plain safe of a file of OpenSSL, through the types of `pkcs12`.
fn plain_bags(edit: &Edit) -> Vec<Vec<u8>> {
    let index = edit
        .safes
        .iter()
        .position(|safe| safe.content_type == DATA)
        .unwrap();
    let contents = edit.safes[index]
        .content
        .decode_as::<OctetString>()
        .unwrap();
    // The TLV of each bag, through the reader of `der`. The SafeBag of `pkcs12` 0.1.0 does not
    // encode back what it decodes: it wraps its value in a second `[0]`.
    let mut reader = der::SliceReader::new(contents.as_bytes()).unwrap();
    let bags = der::Reader::sequence(&mut reader, |list| {
        let mut bags = Vec::new();
        while !der::Reader::is_finished(list) {
            bags.push(der::Reader::tlv_bytes(list)?.to_vec());
        }
        Ok(bags)
    })
    .unwrap();
    der::Reader::finish(reader, bags).unwrap()
}

/// The DER of the value inside the `[0]` of a bag.
fn bag_value(bag: &[u8]) -> Vec<u8> {
    let mut reader = der::SliceReader::new(bag).unwrap();
    let value = der::Reader::sequence(&mut reader, |fields| {
        ObjectIdentifier::decode(fields)?;
        let header = der::Header::decode(fields)?;
        let value = der::Reader::read_nested(fields, header.length, |inner| {
            Ok(der::Reader::tlv_bytes(inner)?.to_vec())
        })?;
        // The attributes, which the caller does not want.
        let rest = der::Reader::remaining_len(fields);
        der::Reader::read_slice(fields, rest)?;
        Ok(value)
    })
    .unwrap();
    der::Reader::finish(reader, value).unwrap()
}

/// The file with these bags in place of those of its plain safe, and its MAC computed again.
fn with_plain_bags(mut edit: Edit, bags: &[Vec<u8>]) -> Vec<u8> {
    let index = edit
        .safes
        .iter()
        .position(|safe| safe.content_type == DATA)
        .unwrap();
    let contents = tlv(0x30, &bags.concat());
    edit.safes[index].content = Any::encode_from(&OctetString::new(contents).unwrap()).unwrap();
    edit.write(&terminated(SECRET))
}

/// A bag, written by hand: its type, its `[0] EXPLICIT` value and no attributes.
fn bag(id: ObjectIdentifier, value: &[u8]) -> Vec<u8> {
    tlv(0x30, &[id.to_der().unwrap(), tlv(0xA0, value)].concat())
}

// ----- Files that open -----

#[test]
fn a_file_of_openssl_3_opens_with_its_two_safes_and_its_budget() {
    let (result, calls) = opened(OPENSSL3, SECRET);
    let opened = result.unwrap();
    assert_eq!(calls, vec![2048]);
    assert_eq!(opened.form, Form::Terminated);
    // The MAC, PBKDF2 of the encrypted safe, and PBKDF2 of the key in the plain safe.
    assert_eq!(left(&opened), 400_000 - 2048 - 2048 - 2048);
    let (safes, _, _) = up_to_mac(OPENSSL3, SECRET).unwrap();
    let [Safe::Encrypted(sealed), Safe::Plain(plain)] = safes.as_slice() else {
        panic!("an encrypted safe, then a plain one");
    };
    let Scheme::Pbes2 {
        prf,
        cipher,
        salt,
        rounds,
        ..
    } = &sealed.scheme
    else {
        panic!("PBES2");
    };
    assert_eq!(
        (*prf, *cipher, salt.len(), *rounds),
        (
            Prf::HmacSha256,
            Aes::Aes256,
            16,
            Rounds(2048.try_into().unwrap())
        )
    );
    assert!(!sealed.ciphertext.is_empty() && !plain.is_empty());
}

#[test]
fn a_file_of_openssl_1_1_opens_with_a_mac_of_sha1_and_rc2_on_its_certificates() {
    let (result, calls) = opened(OPENSSL11, SECRET);
    let opened = result.unwrap();
    assert_eq!(calls, vec![2048]);
    // A scheme of PBES1 pays twice, for the key and for the IV: the safe, then the key.
    assert_eq!(left(&opened), 400_000 - 2048 - 2 * 2048 - 2 * 2048);
    let (safes, _, _) = up_to_mac(OPENSSL11, SECRET).unwrap();
    let [Safe::Encrypted(sealed), Safe::Plain(_)] = safes.as_slice() else {
        panic!("an encrypted safe, then a plain one");
    };
    let Scheme::Pbes1 {
        cipher,
        salt,
        rounds,
    } = &sealed.scheme
    else {
        panic!("PBES1");
    };
    assert_eq!(
        (*cipher, salt.len(), rounds.as_i32()),
        (Pbes1Cipher::Rc2_40, 8, 2048)
    );
}

#[test]
fn the_other_writers_open_too() {
    for (name, file) in [
        ("openssl3-legacy", file!("openssl3-legacy.p12")),
        ("openssl10", file!("openssl10.p12")),
    ] {
        let (result, calls) = opened(file, SECRET);
        let opened = result.unwrap_or_else(|refusal| panic!("{name}: {refusal}"));
        assert_eq!(
            (calls, opened.form),
            (vec![2048], Form::Terminated),
            "{name}"
        );
    }
}

#[test]
fn the_empty_password_opens_in_each_form() {
    for (name, file) in [
        ("openssl3-empty", OPENSSL3_EMPTY),
        ("openssl11-empty", file!("openssl11-empty.p12")),
    ] {
        let (result, calls) = opened(file, "");
        assert_eq!(result.unwrap().form, Form::Terminated, "{name}");
        assert_eq!(calls, vec![2048], "{name}: the first form passes");
    }
    // The bare form: the first try fails, and the second is charged before it runs.
    let (result, calls) = opened(BARE_EMPTY, "");
    let opened = result.unwrap();
    assert_eq!((opened.form, calls), (Form::Bare, vec![2048, 2048]));
    // Two tries of the MAC, the safe and the key.
    assert_eq!(left(&opened), 400_000 - 4 * 2048);
    // OpenSSL 3 writes AES of PBES2 for the empty password too.
    assert!(matches!(
        up_to_mac(BARE_EMPTY, "").unwrap().0.as_slice(),
        [
            Safe::Encrypted(super::Sealed {
                scheme: Scheme::Pbes2 {
                    cipher: Aes::Aes256,
                    ..
                },
                ..
            }),
            Safe::Plain(_)
        ]
    ));
}

#[test]
fn a_password_outside_ascii_opens_files_of_pbes1_and_pbes2() {
    for (name, file, pbes2) in [
        ("openssl3-wide", file!("openssl3-wide.p12"), true),
        (
            "openssl3-wide-pbes1",
            file!("openssl3-wide-pbes1.p12"),
            false,
        ),
        ("openssl11-wide", file!("openssl11-wide.p12"), false),
        ("openssl11-wide-aes", file!("openssl11-wide-aes.p12"), true),
    ] {
        let (result, calls) = opened(file, WIDE);
        // PBES1 takes the password as UTF-16 with its pair, and PBES2 as UTF-8: each decrypts.
        result.unwrap_or_else(|refusal| panic!("{name}: {refusal}"));
        assert_eq!(calls, vec![2048], "{name}");
        let (safes, _, _) = up_to_mac(file, WIDE).unwrap();
        let Some(Safe::Encrypted(sealed)) = safes.first() else {
            panic!("{name}: an encrypted safe first");
        };
        assert_eq!(
            matches!(sealed.scheme, Scheme::Pbes2 { .. }),
            pbes2,
            "{name}"
        );
    }
}

#[test]
fn a_password_of_openssl_1_0_outside_ascii_does_not_open() {
    // OpenSSL 1.0 takes each byte of UTF-8 as one unit of UTF-16, which is not RFC 7292.
    let (result, calls) = opened(file!("openssl10-wide.p12"), WIDE);
    assert_eq!(
        (result.unwrap_err(), calls),
        (Unopened::Refused, vec![2048])
    );
}

#[test]
fn the_password_takes_its_final_size_before_its_bytes() {
    for (text, bytes) in [
        ("", vec![0x00, 0x00]),
        ("A", vec![0x00, 0x41, 0x00, 0x00]),
        ("é", vec![0x00, 0xE9, 0x00, 0x00]),
        ("✓", vec![0x27, 0x13, 0x00, 0x00]),
        ("🔑", vec![0xD8, 0x3D, 0xDD, 0x11, 0x00, 0x00]),
        ("a🔑", vec![0x00, 0x61, 0xD8, 0x3D, 0xDD, 0x11, 0x00, 0x00]),
    ] {
        let written = password_bytes(text, Form::Terminated);
        assert_eq!(*written, bytes, "{text:?}");
        assert_eq!(written.capacity(), bytes.len(), "{text:?}: no room to grow");
    }
    assert!(password_bytes("", Form::Bare).is_empty());
}

#[test]
fn the_mac_takes_both_digests_and_both_forms_of_its_parameters() {
    // NULL parameters, as OpenSSL writes them.
    assert!(opened(OPENSSL3, SECRET).0.is_ok());
    // Absent parameters.
    let mut edit = Edit::of(OPENSSL3);
    edit.pfx.mac_data.as_mut().unwrap().mac.algorithm.parameters = None;
    let file = edit.write(&terminated(SECRET));
    let (result, calls) = opened(&file, SECRET);
    assert_eq!(
        (result.map(|opened| (opened.form, left(&opened))), calls),
        (Ok((Form::Terminated, 400_000 - 3 * 2048)), vec![2048])
    );
    // Parameters that are not NULL.
    let mut edit = Edit::of(OPENSSL3);
    edit.pfx.mac_data.as_mut().unwrap().mac.algorithm.parameters = any(&SHA1);
    let file = edit.write(&terminated(SECRET));
    assert_eq!(
        refused_before_any_kdf(&file, SECRET),
        Unopened::MacAlgorithm
    );
}

#[test]
fn a_mac_of_one_iteration_and_no_salt_opens() {
    let mut edit = Edit::of(OPENSSL3);
    let mac_data = edit.pfx.mac_data.as_mut().unwrap();
    // One is the DEFAULT of the field, so DER leaves it out.
    mac_data.iterations = 1;
    mac_data.mac_salt = OctetString::new(Vec::new()).unwrap();
    let file = edit.write(&terminated(SECRET));
    let (result, calls) = opened(&file, SECRET);
    assert_eq!((result.unwrap().form, calls), (Form::Terminated, vec![1]));
}

#[test]
fn a_file_with_four_safes_opens() {
    let mut edit = Edit::of(OPENSSL3);
    edit.safes.extend(edit.safes.clone());
    let file = edit.write(&terminated(SECRET));
    let (result, calls) = opened(&file, SECRET);
    let opened = result.unwrap();
    assert_eq!(
        (up_to_mac(&file, SECRET).unwrap().0.len(), calls),
        (4, vec![2048])
    );
    // The MAC, two encrypted safes, and the key of each of the two plain safes.
    assert_eq!(left(&opened), 400_000 - 5 * 2048);
}

#[test]
fn a_file_of_exactly_64_kib_opens_and_one_byte_more_is_refused() {
    let at = |padding: usize| {
        let mut edit = Edit::of(OPENSSL3);
        // A safe of one CRL bag, which holds the padding.
        let mut plain = edit.safes[1].clone();
        let filler = bag(CRL_BAG, &tlv(0x04, &vec![0x5A; padding]));
        plain.content = Any::encode_from(&OctetString::new(tlv(0x30, &filler)).unwrap()).unwrap();
        edit.safes.push(plain);
        edit.write(&terminated(SECRET))
    };
    // The length of a length moves with the padding, so a few steps find the size.
    let mut padding = MAX_FILE - OPENSSL3.len();
    let mut file = at(padding);
    for _ in 0..8 {
        if file.len() == MAX_FILE {
            break;
        }
        padding = padding + MAX_FILE - file.len();
        file = at(padding);
    }
    assert_eq!(file.len(), MAX_FILE);
    assert!(opened(&file, SECRET).0.is_ok());
    assert_eq!(up_to_mac(&file, SECRET).unwrap().0.len(), 3);
    let file = at(padding + 1);
    assert_eq!(file.len(), MAX_FILE + 1);
    assert_eq!(
        refused_before_any_kdf(&file, SECRET),
        Unopened::TooLarge { size: MAX_FILE + 1 }
    );
}

// ----- Refusals that run no KDF -----

#[test]
fn a_file_past_64_kib_is_refused_before_its_parse() {
    let mut file = OPENSSL3.to_vec();
    file.resize(MAX_FILE + 1, 0);
    assert_eq!(
        refused_before_any_kdf(&file, SECRET),
        Unopened::TooLarge { size: 65_537 }
    );
    // The control: at the bound, the same bytes are read, and their padding is refused.
    file.truncate(MAX_FILE);
    assert!(matches!(
        refused_before_any_kdf(&file, SECRET),
        Unopened::Unreadable { .. }
    ));
}

#[test]
fn a_file_in_ber_is_refused_with_the_command() {
    let refusal = refused_before_any_kdf(file!("openssl3-ber.p12"), SECRET);
    assert_eq!(refusal, Unopened::Ber);
    let text = refusal.to_string();
    assert!(
        text.contains("openssl pkcs12 -in FILE -nodes | openssl pkcs12 -export -out NEW"),
        "{text}"
    );
}

#[test]
fn a_length_not_stated_inside_the_authenticated_safe_is_ber_too() {
    let edit = Edit::of(OPENSSL3);
    let safes: Vec<Vec<u8>> = edit
        .safes
        .iter()
        .map(|safe| safe.to_der().unwrap())
        .collect();
    // The SEQUENCE of the safes.
    let mut content = vec![0x30, 0x80];
    content.extend(safes.concat());
    content.extend([0, 0]);
    let file = Edit::of(OPENSSL3).write_content(content, &terminated(SECRET));
    assert_eq!(refused_before_any_kdf(&file, SECRET), Unopened::Ber);
    // The `[0] EXPLICIT` of the plain safe.
    let plain = edit.safes[1].content.decode_as::<OctetString>().unwrap();
    let mut wrapper = vec![0xA0, 0x80];
    wrapper.extend(tlv(0x04, plain.as_bytes()));
    wrapper.extend([0, 0]);
    let info = tlv(0x30, &[DATA.to_der().unwrap(), wrapper].concat());
    let content = tlv(0x30, &[safes[0].clone(), info].concat());
    let file = Edit::of(OPENSSL3).write_content(content, &terminated(SECRET));
    assert_eq!(refused_before_any_kdf(&file, SECRET), Unopened::Ber);
    // An OCTET STRING in pieces, as BER can write it, has a tag that DER does not know, which `der`
    // refuses before it reads the length. It is unreadable, and not BER (decision 642, Q3).
    let mut string = vec![0x24, 0x80];
    string.extend(tlv(0x04, plain.as_bytes()));
    string.extend([0, 0]);
    let info = tlv(0x30, &[DATA.to_der().unwrap(), tlv(0xA0, &string)].concat());
    let content = tlv(0x30, &[safes[0].clone(), info].concat());
    let file = Edit::of(OPENSSL3).write_content(content, &terminated(SECRET));
    assert!(matches!(
        refused_before_any_kdf(&file, SECRET),
        Unopened::Unreadable { .. }
    ));
}

#[test]
fn bytes_that_are_not_a_pfx_are_unreadable() {
    let mut trailing = OPENSSL3.to_vec();
    trailing.push(0);
    let mut version = OPENSSL3.to_vec();
    // 30 82 LL LL, then the INTEGER 3 of the version: 02 01 03.
    assert_eq!(&version[4..7], &[0x02, 0x01, 0x03]);
    version[6] = 2;
    for (name, file) in [
        ("empty", &[][..]),
        ("trailing", &trailing),
        ("version 2", &version),
        ("half", &OPENSSL3[..OPENSSL3.len() / 2]),
    ] {
        assert!(
            matches!(
                refused_before_any_kdf(file, SECRET),
                Unopened::Unreadable { .. }
            ),
            "{name}"
        );
    }
}

#[test]
fn an_authenticated_safe_signed_with_a_key_is_refused() {
    let mut edit = Edit::of(OPENSSL3);
    edit.pfx.auth_safe.content_type = SIGNED_DATA;
    let file = edit.write(&terminated(SECRET));
    assert_eq!(refused_before_any_kdf(&file, SECRET), Unopened::NotData);
}

#[test]
fn a_file_with_no_mac_is_refused() {
    assert_eq!(
        refused_before_any_kdf(file!("openssl3-nomac.p12"), SECRET),
        Unopened::NoMac
    );
}

#[test]
fn a_mac_past_its_bounds_is_refused_before_its_kdf() {
    assert_eq!(
        refused_before_any_kdf(file!("openssl3-iter-100001.p12"), SECRET),
        Unopened::Iterations {
            iterations: 100_001,
            bound: 100_000
        }
    );
    assert_eq!(
        refused_before_any_kdf(file!("openssl3-salt-65.p12"), SECRET),
        Unopened::Salt { length: 65 }
    );
    assert_eq!(
        refused_before_any_kdf(file!("openssl3-pbmac1.p12"), SECRET),
        Unopened::MacAlgorithm
    );
    // The control at both bounds: 100,000 iterations and a salt of 64 bytes.
    let (result, calls) = opened(file!("openssl3-iter-100000.p12"), SECRET);
    assert_eq!(
        (result.map(|opened| left(&opened)), calls),
        (Ok(400_000 - 300_000), vec![100_000])
    );
}

#[test]
fn a_mac_of_no_iteration_is_refused() {
    for iterations in [0, -1] {
        let mut edit = Edit::of(OPENSSL3);
        edit.pfx.mac_data.as_mut().unwrap().iterations = iterations;
        let file = edit.write(&[]);
        assert_eq!(
            refused_before_any_kdf(&file, SECRET),
            Unopened::Iterations {
                iterations: i128::from(iterations),
                bound: 100_000
            }
        );
    }
}

#[test]
fn a_mac_of_2_pow_31_iterations_is_refused_by_its_rule() {
    // `pkcs12` holds the count in an `i32`. The reader reads it wider, so a count past `i32` is a
    // count past its bound, and not a file that does not read. The MacData is written by hand: a
    // DigestInfo, the salt, and the INTEGER 2^31, 02 05 00 80 00 00 00.
    let edit = Edit::of(OPENSSL3);
    let mac_data = edit.pfx.mac_data.as_ref().unwrap();
    let mac = tlv(
        0x30,
        &[
            mac_data.mac.to_der().unwrap(),
            mac_data.mac_salt.to_der().unwrap(),
            vec![0x02, 0x05, 0x00, 0x80, 0x00, 0x00, 0x00],
        ]
        .concat(),
    );
    let file = tlv(
        0x30,
        &[
            vec![0x02, 0x01, 0x03],
            edit.pfx.auth_safe.to_der().unwrap(),
            mac,
        ]
        .concat(),
    );
    assert_eq!(
        refused_before_any_kdf(&file, SECRET),
        Unopened::Iterations {
            iterations: 2_147_483_648,
            bound: 100_000
        }
    );
}

#[test]
fn a_mac_of_the_wrong_length_is_refused() {
    for (file, length) in [(OPENSSL3, 19), (OPENSSL3, 33), (OPENSSL11, 32)] {
        let mut edit = Edit::of(file);
        edit.pfx.mac_data.as_mut().unwrap().mac.digest = OctetString::new(vec![1; length]).unwrap();
        let content = edit.safes.to_der().unwrap();
        edit.pfx.auth_safe.content = Any::encode_from(&OctetString::new(content).unwrap()).unwrap();
        let file = edit.pfx.to_der().unwrap();
        assert_eq!(
            refused_before_any_kdf(&file, SECRET),
            Unopened::MacLength { length }
        );
    }
    let mut edit = Edit::of(OPENSSL3);
    edit.pfx.mac_data.as_mut().unwrap().mac.algorithm.oid = PBMAC1;
    assert_eq!(
        refused_before_any_kdf(&edit.write(&[]), SECRET),
        Unopened::MacAlgorithm
    );
}

#[test]
fn five_safes_and_none_are_refused() {
    let mut edit = Edit::of(OPENSSL3);
    let first = edit.safes[0].clone();
    edit.safes.extend([first.clone(), first.clone(), first]);
    assert_eq!(
        refused_before_any_kdf(&edit.write(&terminated(SECRET)), SECRET),
        Unopened::TooManySafes { count: 5 }
    );
    let mut edit = Edit::of(OPENSSL3);
    edit.safes.clear();
    assert_eq!(
        refused_before_any_kdf(&edit.write(&terminated(SECRET)), SECRET),
        Unopened::NoSafe
    );
}

#[test]
fn a_safe_of_another_type_is_refused() {
    let mut edit = Edit::of(OPENSSL3);
    edit.safes[1].content_type = ENVELOPED_DATA;
    assert_eq!(
        refused_before_any_kdf(&edit.write(&terminated(SECRET)), SECRET),
        Unopened::SafeType {
            oid: ENVELOPED_DATA
        }
    );
    // An encrypted safe whose content is not data.
    let mut edit = Edit::of(OPENSSL3);
    let index = edit.encrypted();
    let mut data = edit.safes[index]
        .content
        .decode_as::<EncryptedData>()
        .unwrap();
    data.enc_content_info.content_type = SIGNED_DATA;
    edit.safes[index].content = Any::encode_from(&data).unwrap();
    assert_eq!(
        refused_before_any_kdf(&edit.write(&terminated(SECRET)), SECRET),
        Unopened::SafeType { oid: SIGNED_DATA }
    );
}

#[test]
fn a_scheme_outside_the_set_is_refused_before_the_mac() {
    let salt = [3; 8];
    for (name, algorithm, oid) in [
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
            SCRYPT,
        ),
        (
            "AES-192",
            pbes2(
                PBKDF2,
                &salt,
                2048,
                None,
                HMAC_SHA256,
                AES_192_CBC,
                &[7; 16],
            ),
            AES_192_CBC,
        ),
        (
            "SHA-512",
            pbes2(
                PBKDF2,
                &salt,
                2048,
                None,
                HMAC_SHA512,
                AES_256_CBC,
                &[7; 16],
            ),
            HMAC_SHA512,
        ),
        // `pkcs5` with its feature `3des`, which the build leaves off, slices the IV of Triple DES
        // without a check of its length, so a short IV there would panic. The reader refuses the
        // cipher before `pkcs5` reads it.
        (
            "Triple DES of PBES2",
            pbes2(
                PBKDF2,
                &salt,
                2048,
                None,
                HMAC_SHA256,
                DES_EDE3_CBC,
                &[7; 3],
            ),
            DES_EDE3_CBC,
        ),
        (
            "RC4",
            pbes1(PBE_SHA1_RC4_128, &salt, 2048),
            PBE_SHA1_RC4_128,
        ),
    ] {
        let file = Edit::of(OPENSSL3)
            .with_scheme(algorithm)
            .write(&terminated(SECRET));
        assert_eq!(
            refused_before_any_kdf(&file, SECRET),
            Unopened::Scheme { oid },
            "{name}"
        );
    }
    let algorithm = pbes2(
        PBKDF2,
        &salt,
        2048,
        Some(16),
        HMAC_SHA256,
        AES_256_CBC,
        &[7; 16],
    );
    let file = Edit::of(OPENSSL3)
        .with_scheme(algorithm)
        .write(&terminated(SECRET));
    assert_eq!(
        refused_before_any_kdf(&file, SECRET),
        Unopened::KeyLength {
            length: 16,
            takes: 32
        }
    );
    let algorithm = pbes2(
        PBKDF2,
        &salt,
        2048,
        None,
        HMAC_SHA256,
        AES_256_CBC,
        &[7; 15],
    );
    let file = Edit::of(OPENSSL3)
        .with_scheme(algorithm)
        .write(&terminated(SECRET));
    assert!(matches!(
        refused_before_any_kdf(&file, SECRET),
        Unopened::Unreadable { .. }
    ));
}

#[test]
fn a_prf_outside_the_set_or_with_no_parameters_is_a_scheme_outside_the_set() {
    let salt = OctetString::new([3; 8]).unwrap().to_der().unwrap();
    let count = 2048u32.to_der().unwrap();
    let prf = |oid, parameters| {
        AlgorithmIdentifierOwned { oid, parameters }
            .to_der()
            .unwrap()
    };
    for (name, fields, oid) in [
        (
            "HMAC-MD5",
            [
                salt.clone(),
                count.clone(),
                prf(HMAC_MD5, Some(Any::null())),
            ]
            .concat(),
            HMAC_MD5,
        ),
        (
            "HMAC-SHA-256 with no parameters",
            [salt.clone(), count.clone(), prf(HMAC_SHA256, None)].concat(),
            HMAC_SHA256,
        ),
        (
            "HMAC-SHA-256 with an OID as parameters",
            [salt.clone(), count.clone(), prf(HMAC_SHA256, any(&SHA1))].concat(),
            HMAC_SHA256,
        ),
    ] {
        let file = Edit::of(OPENSSL3)
            .with_scheme(pbes2_by_hand(&fields))
            .write(&terminated(SECRET));
        assert_eq!(
            refused_before_any_kdf(&file, SECRET),
            Unopened::Scheme { oid },
            "{name}"
        );
    }
    // The control: no PRF at all is HMAC-SHA-1, its DEFAULT.
    let fields = [salt, count].concat();
    let file = Edit::of(OPENSSL3)
        .with_scheme(pbes2_by_hand(&fields))
        .write(&terminated(SECRET));
    // The scheme changed and the ciphertext did not, so the check stops at the MAC.
    let (safes, _, _) = up_to_mac(&file, SECRET).unwrap();
    let Some(Safe::Encrypted(sealed)) = safes.first() else {
        panic!("an encrypted safe first");
    };
    assert!(matches!(
        sealed.scheme,
        Scheme::Pbes2 {
            prf: Prf::HmacSha1,
            ..
        }
    ));
}

#[test]
fn a_count_past_32_bits_in_a_safe_is_refused_by_its_rule() {
    let salt = OctetString::new([3; 8]).unwrap().to_der().unwrap();
    // PBKDF2 holds its count in a `u32` in `pkcs5`: 2^32 is 02 05 01 00 00 00 00.
    let fields = [salt.clone(), vec![0x02, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00]].concat();
    let file = Edit::of(OPENSSL3)
        .with_scheme(pbes2_by_hand(&fields))
        .write(&terminated(SECRET));
    assert_eq!(
        refused_before_any_kdf(&file, SECRET),
        Unopened::Iterations {
            iterations: 4_294_967_296,
            bound: 100_000
        }
    );
    // PBES1 holds it in an `i32` in `pkcs12`: 2^31 is 02 05 00 80 00 00 00.
    let parameters = tlv(
        0x30,
        &[salt, vec![0x02, 0x05, 0x00, 0x80, 0x00, 0x00, 0x00]].concat(),
    );
    let algorithm = AlgorithmIdentifierOwned {
        oid: PBE_SHA1_3DES,
        parameters: Some(Any::from_der(&parameters).unwrap()),
    };
    let file = Edit::of(OPENSSL3)
        .with_scheme(algorithm)
        .write(&terminated(SECRET));
    assert_eq!(
        refused_before_any_kdf(&file, SECRET),
        Unopened::Iterations {
            iterations: 2_147_483_648,
            bound: 100_000
        }
    );
}

#[test]
fn an_encrypted_safe_of_a_version_but_0_is_refused() {
    for version in [
        &[0x02, 0x01, 0x01][..],
        &[0x02, 0x01, 0x02],
        &[0x02, 0x02, 0x00, 0xFF],
    ] {
        let file = with_safe_version(version);
        assert!(
            matches!(
                refused_before_any_kdf(&file, SECRET),
                Unopened::Unreadable { .. }
            ),
            "{version:02x?}"
        );
    }
    // The control: the same file with the version 0 written the same way opens.
    let file = with_safe_version(&[0x02, 0x01, 0x00]);
    assert_eq!(opened(&file, SECRET).1, vec![2048]);
    assert!(opened(&file, SECRET).0.is_ok());
}

#[test]
fn a_safe_past_the_bounds_of_its_kdf_is_refused_before_the_mac() {
    for (name, algorithm, refusal) in [
        (
            "PBES2 salt",
            aes(&[3; 65], 2048),
            Unopened::Salt { length: 65 },
        ),
        (
            "PBES2 iterations",
            aes(&[3; 8], 100_001),
            Unopened::Iterations {
                iterations: 100_001,
                bound: 100_000,
            },
        ),
        (
            "PBES1 salt",
            pbes1(PBE_SHA1_3DES, &[3; 65], 2048),
            Unopened::Salt { length: 65 },
        ),
        (
            "PBES1 iterations",
            pbes1(PBE_SHA1_3DES, &[3; 8], 0),
            Unopened::Iterations {
                iterations: 0,
                bound: 100_000,
            },
        ),
    ] {
        let file = Edit::of(OPENSSL3)
            .with_scheme(algorithm)
            .write(&terminated(SECRET));
        assert_eq!(refused_before_any_kdf(&file, SECRET), refusal, "{name}");
    }
    // The control at the bounds: the scheme passes, and the MAC of the new content opens.
    let file = Edit::of(OPENSSL3)
        .with_scheme(aes(&[3; 64], 100_000))
        .write(&terminated(SECRET));
    // The scheme changed and the ciphertext did not, so the check stops at the MAC.
    let (safes, left_after_mac, _) = up_to_mac(&file, SECRET).unwrap();
    assert_eq!(left_after_mac, 400_000 - 2048 - 100_000 - 2048);
    let Some(Safe::Encrypted(sealed)) = safes.first() else {
        panic!("an encrypted safe first");
    };
    let Scheme::Pbes2 {
        salt, rounds, iv, ..
    } = &sealed.scheme
    else {
        panic!("PBES2");
    };
    assert_eq!(
        (*salt, rounds.as_i32(), *iv),
        (&[3; 64][..], 100_000, &[7; 16])
    );
    let file = Edit::of(OPENSSL3)
        .with_scheme(pbes1(PBE_SHA1_3DES, &[3; 64], 100_000))
        .write(&terminated(SECRET));
    assert_eq!(
        up_to_mac(&file, SECRET).map(|(_, left, _)| left),
        Ok(400_000 - 2048 - 200_000 - 2048)
    );
}

#[test]
fn the_kdfs_of_the_safes_are_charged_before_the_mac_runs() {
    let iter_8 = file!("openssl3-iter-8.p12");
    // The MAC takes 8 and leaves 4, and the safe asks for 8: refused, and the MAC never ran.
    let (result, calls) = opened_within(
        iter_8,
        SECRET,
        Bounds {
            iterations: 16,
            budget: 12,
        },
    );
    assert_eq!(
        result.unwrap_err(),
        Unopened::OverBudget {
            asked: 8,
            left: 4,
            budget: 12
        }
    );
    assert_eq!(calls, Vec::<u32>::new());
    // The control: two more iterations of budget than the MAC, the safe and the key take.
    let (result, calls) = opened_within(
        iter_8,
        SECRET,
        Bounds {
            iterations: 16,
            budget: 26,
        },
    );
    assert_eq!(
        (result.map(|opened| left(&opened)), calls),
        (Ok(2), vec![8])
    );
}

#[test]
fn the_bounds_of_a_fuzz_build_hold() {
    let (result, calls) = opened_within(OPENSSL3, SECRET, Bounds::FUZZ);
    assert_eq!(
        result.unwrap_err(),
        Unopened::Iterations {
            iterations: 2048,
            bound: 16
        }
    );
    assert_eq!(calls, Vec::<u32>::new());
    let (result, calls) = opened_within(file!("openssl3-iter-8.p12"), SECRET, Bounds::FUZZ);
    assert_eq!(
        (result.map(|opened| left(&opened)), calls),
        (Ok(64 - 24), vec![8])
    );
}

/// `open` takes the bounds of the build, so a fuzz build refuses a file of OpenSSL that a server
/// opens. Run with `RUSTFLAGS="--cfg fuzzing" cargo test -p config --lib pkcs12`.
#[cfg(fuzzing)]
#[test]
fn open_takes_the_bounds_of_a_fuzz_build() {
    assert_eq!(
        open(OPENSSL3, &secret(SECRET)).unwrap_err(),
        Unopened::Iterations {
            iterations: 2048,
            bound: 16
        }
    );
    assert!(open(file!("openssl3-iter-8.p12"), &secret(SECRET)).is_ok());
}

#[cfg(not(fuzzing))]
#[test]
fn open_takes_the_bounds_of_a_server() {
    assert!(open(OPENSSL3, &secret(SECRET)).is_ok());
    assert_eq!(
        open(file!("openssl3-iter-100001.p12"), &secret(SECRET)).unwrap_err(),
        Unopened::Iterations {
            iterations: 100_001,
            bound: 100_000
        }
    );
}

// ----- The MAC -----

#[test]
fn a_wrong_password_is_refused() {
    let (result, calls) = opened(OPENSSL3, WRONG);
    assert_eq!(
        (result.unwrap_err(), calls),
        (Unopened::Refused, vec![2048])
    );
    // The empty text on a file of a password: both forms are tried, and both fail.
    let (result, calls) = opened(OPENSSL3, "");
    assert_eq!(
        (result.unwrap_err(), calls),
        (Unopened::Refused, vec![2048, 2048])
    );
    // A password that is set never tries the bare form, even where the bare form opens the file.
    let (result, calls) = opened(BARE_EMPTY, SECRET);
    assert_eq!(
        (result.unwrap_err(), calls),
        (Unopened::Refused, vec![2048])
    );
}

#[test]
fn a_changed_byte_is_refused() {
    let (safes, _, _) = up_to_mac(OPENSSL3, SECRET).unwrap();
    let Some(Safe::Encrypted(sealed)) = safes.into_iter().next() else {
        panic!("an encrypted safe first");
    };
    // The place of the ciphertext in the file, from the slice that the preflight took of it.
    let at = sealed.ciphertext.as_ptr() as usize - OPENSSL3.as_ptr() as usize + 5;
    let mut file = OPENSSL3.to_vec();
    file[at] ^= 0x01;
    let (result, calls) = opened(&file, SECRET);
    assert_eq!(
        (result.unwrap_err(), calls),
        (Unopened::Refused, vec![2048])
    );
    // A byte of the MAC itself.
    let mut edit = Edit::of(OPENSSL3);
    let mac_data = edit.pfx.mac_data.as_mut().unwrap();
    let mut digest = mac_data.mac.digest.as_bytes().to_vec();
    digest[31] ^= 0x80;
    mac_data.mac.digest = OctetString::new(digest).unwrap();
    let file = edit.pfx.to_der().unwrap();
    let (result, calls) = opened(&file, SECRET);
    assert_eq!(
        (result.unwrap_err(), calls),
        (Unopened::Refused, vec![2048])
    );
}

#[test]
fn the_second_try_of_the_empty_password_stops_where_the_budget_ends() {
    // The MAC, the safe and the key take 3 × 2048, so the bare try needs 2048 more.
    let (result, calls) = opened_within(
        BARE_EMPTY,
        "",
        Bounds {
            iterations: 2048,
            budget: 4 * 2048 - 1,
        },
    );
    assert_eq!(
        result.unwrap_err(),
        Unopened::OverBudget {
            asked: 2048,
            left: 2047,
            budget: 4 * 2048 - 1
        }
    );
    assert_eq!(calls, vec![2048], "the bare try never ran");
    let (result, calls) = opened_within(
        BARE_EMPTY,
        "",
        Bounds {
            iterations: 2048,
            budget: 4 * 2048,
        },
    );
    assert_eq!(
        (result.map(|opened| (opened.form, left(&opened))), calls),
        (Ok((Form::Bare, 0)), vec![2048, 2048])
    );
}

// ----- The budget -----

#[test]
fn the_budget_charges_each_call_and_refuses_past_it() {
    let mut budget = Budget::new(Bounds::FILE);
    for _ in 0..4 {
        assert!(budget.charge(100_000).is_ok());
    }
    assert_eq!(
        budget.charge(1),
        Err(Unopened::OverBudget {
            asked: 1,
            left: 0,
            budget: 400_000
        })
    );
    let mut budget = Budget::new(Bounds::FILE);
    assert_eq!(
        budget.charge(100_001),
        Err(Unopened::Iterations {
            iterations: 100_001,
            bound: 100_000
        })
    );
    assert_eq!(
        budget.charge(i128::from(i32::MIN)),
        Err(Unopened::Iterations {
            iterations: -2_147_483_648,
            bound: 100_000
        })
    );
    // A refused call charges nothing.
    assert_eq!(budget.left, 400_000);
    assert_eq!(budget.charge(7).map(|rounds| rounds.as_i32()), Ok(7));
    assert_eq!(budget.left, 399_993);
}

// ----- What a refusal says -----

/// One refusal of each kind, made with this password. `kind` fails to compile when a kind is
/// added, so each new one joins the list.
fn every_refusal(password: &str) -> Vec<Unopened> {
    let edited = |change: &dyn Fn(&mut Edit)| {
        let mut edit = Edit::of(OPENSSL3);
        change(&mut edit);
        edit.write(&terminated(SECRET))
    };
    let mut large = OPENSSL3.to_vec();
    large.resize(MAX_FILE + 1, 0);
    let files: Vec<Vec<u8>> = vec![
        large,
        file!("openssl3-ber.p12").to_vec(),
        vec![0x30, 0x03, 0x02, 0x01, 0x02],
        edited(&|edit| edit.pfx.auth_safe.content_type = SIGNED_DATA),
        file!("openssl3-nomac.p12").to_vec(),
        file!("openssl3-pbmac1.p12").to_vec(),
        {
            // The MAC is not computed again, which would give it its right length.
            let mut edit = Edit::of(OPENSSL3);
            edit.pfx.mac_data.as_mut().unwrap().mac.digest = OctetString::new(vec![1; 19]).unwrap();
            edit.pfx.to_der().unwrap()
        },
        file!("openssl3-salt-65.p12").to_vec(),
        file!("openssl3-iter-100001.p12").to_vec(),
        OPENSSL3.to_vec(),
        edited(&|edit| edit.safes.clear()),
        edited(&|edit| {
            let first = edit.safes[0].clone();
            edit.safes.extend([first.clone(), first.clone(), first]);
        }),
        edited(&|edit| edit.safes[1].content_type = ENVELOPED_DATA),
    ];
    let mut refusals: Vec<Unopened> = files
        .iter()
        .map(|file| opened(file, password).0.unwrap_err())
        .collect();
    let tight = Bounds {
        iterations: 2048,
        budget: 2047,
    };
    refusals.push(opened_within(OPENSSL3, password, tight).0.unwrap_err());
    let nested = bag(SAFE_CONTENTS_BAG, &tlv(0x30, &[]));
    let mut many = plain_bags(&Edit::of(OPENSSL3));
    many.extend(std::iter::repeat_n(many[0].clone(), MAX_BAGS));
    for file in [
        with_plain_bags(Edit::of(OPENSSL3), &[nested]),
        with_plain_bags(Edit::of(OPENSSL3), &many),
        file!("openssl3-key-rc2.p12").to_vec(),
    ] {
        refusals.push(opened(&file, password).0.unwrap_err());
    }
    // The MAC of this file takes `other`, and its safes `secret`. Its text holds neither.
    let undecrypted = opened(file!("two-passwords.p12"), "other").0.unwrap_err();
    for word in ["other", "secret"] {
        assert!(!undecrypted.to_string().contains(word), "{undecrypted}");
    }
    refusals.push(undecrypted);
    for algorithm in [
        pbes2(
            SCRYPT,
            &[3; 8],
            2048,
            None,
            HMAC_SHA256,
            AES_256_CBC,
            &[7; 16],
        ),
        pbes2(
            PBKDF2,
            &[3; 8],
            2048,
            Some(16),
            HMAC_SHA256,
            AES_256_CBC,
            &[7; 16],
        ),
    ] {
        let file = Edit::of(OPENSSL3)
            .with_scheme(algorithm)
            .write(&terminated(SECRET));
        refusals.push(opened(&file, password).0.unwrap_err());
    }
    // The refusals of rules 9 to 11, behind a MAC that this password passes.
    for bags in chain::refusing_bags() {
        let file = chain::file_of(&bags, password);
        refusals.push(open_within(&file, &secret(password), Bounds::FILE).unwrap_err());
    }
    refusals
}

fn kind(refusal: &Unopened) -> usize {
    match refusal {
        Unopened::TooLarge { .. } => 0,
        Unopened::Ber => 1,
        Unopened::Unreadable { .. } => 2,
        Unopened::NotData => 3,
        Unopened::NoMac => 4,
        Unopened::MacAlgorithm => 5,
        Unopened::MacLength { .. } => 6,
        Unopened::Salt { .. } => 7,
        Unopened::Iterations { .. } => 8,
        Unopened::OverBudget { .. } => 9,
        Unopened::Refused => 10,
        Unopened::NoSafe => 11,
        Unopened::TooManySafes { .. } => 12,
        Unopened::SafeType { .. } => 13,
        Unopened::Scheme { .. } => 14,
        Unopened::KeyLength { .. } => 15,
        Unopened::NestedSafe => 16,
        Unopened::TooManyBags => 17,
        Unopened::KeyUnderRc2 => 18,
        Unopened::Undecrypted => 19,
        Unopened::BagType { .. } => 20,
        Unopened::CertificateType { .. } => 21,
        Unopened::NoKey => 22,
        Unopened::ManyKeys { .. } => 23,
        Unopened::NoCertificate => 24,
        Unopened::NoLeaf => 25,
        Unopened::TwoLeaves { .. } => 26,
        Unopened::OnePlace { .. } => 27,
        Unopened::Cycle { .. } => 28,
        Unopened::CertificateUnreadable { .. } => 29,
    }
}

/// The count of the kinds of `Unopened`.
const KINDS: usize = 30;

#[test]
fn no_refusal_holds_the_password_and_no_debug_holds_a_safe() {
    const MARKER: &str = "Tadoru-Leak-Marker-q7Z9";
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let utf8 = hex(MARKER.as_bytes());
    let utf16 = hex(&terminated(MARKER));
    let refusals = every_refusal(MARKER);
    let mut kinds: Vec<usize> = refusals.iter().map(kind).collect();
    kinds.sort_unstable();
    assert_eq!(kinds, (0..KINDS).collect::<Vec<_>>(), "{refusals:?}");
    for refusal in &refusals {
        for text in [refusal.to_string(), format!("{refusal:?}")] {
            for marker in [
                MARKER,
                &utf8,
                &utf8.to_uppercase(),
                &utf16,
                &utf16.to_uppercase(),
            ] {
                assert!(!text.contains(marker), "{text}");
            }
        }
    }
    let opened = opened(OPENSSL3, SECRET).0.unwrap();
    assert_eq!(
        format!("{opened:?}"),
        r#"Unpacked { bags: ["certificate", "key"], .. }"#
    );
}
