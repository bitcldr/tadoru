//! The DER that the ACME client writes and reads (X.690).
//!
//! It writes three structures: the certificate signing request of an order (RFC 2986), the
//! self-signed certificate of a TLS-ALPN-01 challenge (RFC 8737 section 3), and the self-signed
//! certificate of a node that `tls_self_signed` turns on. It reads four fields of an issued
//! certificate: the serial number, `notBefore`, `notAfter` and the key identifier of the Authority
//! Key Identifier extension (RFC 5280 section 4.2.1.1). Renewal needs the dates, and the
//! certificate ID of RFC 9773 needs the serial number and the key identifier.
//!
//! The reader takes bytes from an authority, so it never panics, and a length past the input is an
//! error.

use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use tadoru_core::retry::days_from_civil;

/// Why a structure could not be written or read.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DerError {
    /// The input ended inside an element.
    #[error("the DER ends inside an element at octet {at}")]
    Truncated { at: usize },
    /// An element has another tag than the structure has at that place.
    #[error("the DER holds tag {found:#04x} at octet {at}, where {expected:#04x} belongs")]
    UnexpectedTag { at: usize, expected: u8, found: u8 },
    /// A length in the indefinite form, longer than four octets, or not in its shortest form.
    #[error("the DER holds a length that is not definite, short and minimal at octet {at}")]
    BadLength { at: usize },
    /// Octets follow the last element of a structure.
    #[error("the DER holds octets past the end of a structure at octet {at}")]
    Trailing { at: usize },
    /// A time that is not `YYMMDDHHMMSSZ` or `YYYYMMDDHHMMSSZ`, or that names no real moment.
    #[error("the certificate holds a time that does not read")]
    BadTime,
    /// The key is not a P-256 key in PKCS #8.
    #[error("the certificate key is not a P-256 key in PKCS #8")]
    KeyRejected,
    /// A name that is not a host name of letters, digits and hyphens, in labels of 1 to 63
    /// octets, 253 octets at most.
    #[error("the name {0:?} cannot go in a certificate")]
    BadName(String),
    /// A certificate of the node with no name at all.
    #[error("the certificate names no name and no address")]
    NoName,
    /// ring could not make a key, a serial number or a signature.
    #[error("the system random source failed")]
    Unspecified,
}

/// The tags this file writes and reads.
mod tag {
    pub const BOOLEAN: u8 = 0x01;
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const OID: u8 = 0x06;
    pub const UTF8_STRING: u8 = 0x0c;
    pub const UTC_TIME: u8 = 0x17;
    pub const GENERALIZED_TIME: u8 = 0x18;
    pub const SEQUENCE: u8 = 0x30;
    pub const SET: u8 = 0x31;
    /// `[0]`, constructed: the version of a certificate, and the attributes of a request.
    pub const CONTEXT_0: u8 = 0xa0;
    /// `[3]`, constructed: the extensions of a certificate.
    pub const CONTEXT_3: u8 = 0xa3;
    /// `[0]`, primitive: the key identifier of the Authority Key Identifier.
    pub const KEY_IDENTIFIER: u8 = 0x80;
    /// `[2]`, primitive: a `dNSName` of a GeneralName.
    pub const DNS_NAME: u8 = 0x82;
    /// `[7]`, primitive: an `iPAddress` of a GeneralName.
    pub const IP_ADDRESS: u8 = 0x87;
}

/// The object identifiers this file writes and reads, as the content of their OID element.
mod oid {
    /// 1.2.840.10045.2.1, an elliptic curve public key.
    pub const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    /// 1.2.840.10045.3.1.7, the P-256 curve.
    pub const PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    /// 1.2.840.10045.4.3.2, ECDSA with SHA-256.
    pub const ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    /// 1.2.840.113549.1.9.14, the extension request of PKCS #9.
    pub const EXTENSION_REQUEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
    /// 2.5.29.17, the subject alternative name.
    pub const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
    /// 2.5.29.35, the Authority Key Identifier.
    pub const AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 0x23];
    /// 1.3.6.1.5.5.7.1.31, the `acmeIdentifier` of RFC 8737 section 6.1.
    pub const ACME_IDENTIFIER: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f];
    /// 2.5.4.3, the common name.
    pub const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
    /// 2.5.4.11, the organizational unit.
    pub const ORGANIZATIONAL_UNIT: &[u8] = &[0x55, 0x04, 0x0b];
    /// 2.5.29.19, the basic constraints.
    pub const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
    /// 2.5.29.15, the key usage.
    pub const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
    /// 2.5.29.37, the extended key usage.
    pub const EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
    /// 1.3.6.1.5.5.7.3.1, `id-kp-serverAuth`.
    pub const SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    /// 1.3.6.1.5.5.7.3.2, `id-kp-clientAuth`.
    pub const CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
}

/// The longest DNS name, in its text form (RFC 1035 section 2.3.4).
const MAX_NAME: usize = 253;

/// How long a challenge certificate is valid. The authority does not read it, so a week is only a
/// bound on a certificate that a test or a slow order keeps.
const CHALLENGE_VALIDITY: i64 = 7 * 24 * 60 * 60;

/// The key of one certificate: ECDSA on P-256. A certificate signing request is signed with it in
/// the ASN.1 form that X.509 uses (RFC 5758 section 3.2).
#[derive(Debug)]
pub struct CertificateKey {
    pair: EcdsaKeyPair,
    rng: SystemRandom,
}

impl CertificateKey {
    /// A new key, and its PKCS #8 document, which is what the store writes and rustls reads.
    pub fn generate() -> Result<(Self, Vec<u8>), DerError> {
        let rng = SystemRandom::new();
        let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| DerError::Unspecified)?;
        let pkcs8 = document.as_ref().to_vec();
        Ok((Self::from_pkcs8(&pkcs8)?, pkcs8))
    }

    /// The key of a PKCS #8 document.
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, DerError> {
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng)
            .map_err(|_| DerError::KeyRejected)?;
        Ok(Self { pair, rng })
    }

    /// The public key, as the uncompressed point that a certificate of it carries.
    pub fn public_key(&self) -> &[u8] {
        self.pair.public_key().as_ref()
    }

    /// The SubjectPublicKeyInfo of this key (RFC 5480 section 2).
    fn public_key_info(&self) -> Vec<u8> {
        let algorithm = sequence(&[
            &element(tag::OID, oid::EC_PUBLIC_KEY),
            &element(tag::OID, oid::PRIME256V1),
        ]);
        sequence(&[&algorithm, &bit_string(self.pair.public_key().as_ref())])
    }

    /// `content` signed by this key, as the signature algorithm and the BIT STRING that follow it.
    fn signed(&self, content: &[u8]) -> Result<Vec<u8>, DerError> {
        let signature = self
            .pair
            .sign(&self.rng, content)
            .map_err(|_| DerError::Unspecified)?;
        Ok(sequence(&[
            content,
            &signature_algorithm(),
            &bit_string(signature.as_ref()),
        ]))
    }
}

/// The certificate signing request of an order: no subject, the key, and one subject alternative
/// name per name of `names` (RFC 2986 section 4, RFC 8555 section 7.4). The authority reads the
/// names from the extension, so the subject stays empty.
pub fn csr(key: &CertificateKey, names: &[String]) -> Result<Vec<u8>, DerError> {
    let extensions = sequence(&[&extension(oid::SUBJECT_ALT_NAME, false, &dns_names(names)?)]);
    let request = sequence(&[
        &element(tag::OID, oid::EXTENSION_REQUEST),
        &element(tag::SET, &extensions),
    ]);
    let info = sequence(&[
        &integer(&[0]),
        &sequence(&[]),
        &key.public_key_info(),
        &element(tag::CONTEXT_0, &request),
    ]);
    key.signed(&info)
}

/// A self-signed certificate for the TLS-ALPN-01 challenge of `name`, valid for a week from `now`
/// (seconds since 1970), and the PKCS #8 document of its new key (RFC 8737 section 3). It holds one
/// `dNSName`, `name`, and the critical `acmeIdentifier` extension with the SHA-256 of
/// `key_authorization`.
pub fn challenge_certificate(
    name: &str,
    key_authorization: &str,
    now: i64,
) -> Result<(Vec<u8>, Vec<u8>), DerError> {
    let (key, pkcs8) = CertificateKey::generate()?;
    let digest = ring::digest::digest(&ring::digest::SHA256, key_authorization.as_bytes());
    let names = dns_names(&[name.to_owned()])?;
    let extensions = sequence(&[
        &extension(oid::SUBJECT_ALT_NAME, false, &names),
        &extension(
            oid::ACME_IDENTIFIER,
            true,
            &element(tag::OCTET_STRING, digest.as_ref()),
        ),
    ]);
    // A self-signed certificate names itself as the issuer, and RFC 5280 section 4.1.2.4 asks for
    // a name that is not empty.
    let subject = name_of(&[(oid::COMMON_NAME, "ACME TLS-ALPN-01 challenge")]);
    let until = now
        .checked_add(CHALLENGE_VALIDITY)
        .ok_or(DerError::BadTime)?;
    Ok((self_signed(&key, &subject, now, until, &extensions)?, pkcs8))
}

/// The organizational unit in the subject of a certificate of the node whose dates come from the
/// clock floor, because the clock gate did not trust the clock when it was made. The
/// server makes such a certificate again once the gate trusts the clock, and a restart or an
/// upgrade, whose floor differs, still finds the mark.
pub const FLOOR_MARK: &str = "dates from the clock floor";

/// The common name of a certificate of the node whose first name is an address alone, or is
/// longer than the bound of a common name.
pub const FALLBACK_NAME: &str = "Tadoru";

/// The longest common name (RFC 5280 appendix A, `ub-common-name`).
const COMMON_NAME_BOUND: usize = 64;

/// What the certificate of a node names and when it is valid. The caller checks the names, puts
/// them in their one order, and gives the dates.
#[derive(Debug, Clone, Copy)]
pub struct NodeCertificate<'a> {
    /// The `dNSName` entries, in order. The first is the common name where it fits.
    pub dns: &'a [String],
    /// The `iPAddress` entries, in order, after the DNS names.
    pub ips: &'a [std::net::IpAddr],
    /// `notBefore`, in seconds since 1970.
    pub not_before: i64,
    /// `notAfter`, in seconds since 1970.
    pub not_after: i64,
    /// Whether the dates come from the clock floor, which [`FLOOR_MARK`] says in the subject.
    pub from_floor: bool,
}

/// The certificate of a node, signed by `key`, which the caller gives so a renewal keeps it:
/// the names of `node` in `subjectAltName`, `basicConstraints` with no
/// authority, `keyUsage` for signatures alone, and `extKeyUsage` for a server (RFC 5280 sections
/// 4.2.1.3, 4.2.1.6, 4.2.1.9 and 4.2.1.12). A browser takes an exception only for a leaf that is
/// no authority.
pub fn node_certificate(
    key: &CertificateKey,
    node: &NodeCertificate<'_>,
) -> Result<Vec<u8>, DerError> {
    if node.dns.is_empty() && node.ips.is_empty() {
        return Err(DerError::NoName);
    }
    if node.not_after < node.not_before {
        return Err(DerError::BadTime);
    }
    let common = node
        .dns
        .first()
        .filter(|name| name.len() <= COMMON_NAME_BOUND)
        .map_or(FALLBACK_NAME, String::as_str);
    let subject = match node.from_floor {
        true => name_of(&[
            (oid::COMMON_NAME, common),
            (oid::ORGANIZATIONAL_UNIT, FLOOR_MARK),
        ]),
        false => name_of(&[(oid::COMMON_NAME, common)]),
    };
    let mut names = Vec::with_capacity(node.dns.len() + node.ips.len());
    for name in node.dns {
        if !is_host_name(name) {
            return Err(DerError::BadName(name.clone()));
        }
        names.push(element(tag::DNS_NAME, name.as_bytes()));
    }
    for address in node.ips {
        names.push(match address {
            std::net::IpAddr::V4(v4) => element(tag::IP_ADDRESS, &v4.octets()),
            std::net::IpAddr::V6(v6) => element(tag::IP_ADDRESS, &v6.octets()),
        });
    }
    let names: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    // `digitalSignature` is bit 0: one octet, seven unused bits, and 0x80, the one named bit
    // encoded with its trailing zeros removed (X.690 section 11.2.2).
    const DIGITAL_SIGNATURE: &[u8] = &[0x03, 0x02, 0x07, 0x80];
    let extensions = sequence(&[
        &extension(oid::BASIC_CONSTRAINTS, true, &sequence(&[])),
        &extension(oid::KEY_USAGE, true, DIGITAL_SIGNATURE),
        &extension(
            oid::EXTENDED_KEY_USAGE,
            false,
            &sequence(&[&element(tag::OID, oid::SERVER_AUTH)]),
        ),
        &extension(oid::SUBJECT_ALT_NAME, false, &sequence(&names)),
    ]);
    self_signed(key, &subject, node.not_before, node.not_after, &extensions)
}

/// What the certificate of a client names and when it is valid: the client identity of zone
/// transfers, which a primary judges by its key alone.
#[derive(Debug, Clone, Copy)]
pub struct ClientCertificate<'a> {
    /// The common name of the subject, 1 to 64 octets.
    pub common_name: &'a str,
    /// `notBefore`, in seconds since 1970.
    pub not_before: i64,
    /// `notAfter`, in seconds since 1970.
    pub not_after: i64,
}

/// The certificate of a client, signed by `key`: `basicConstraints` with no authority, `keyUsage`
/// for signatures alone, and `extKeyUsage` for a client alone, with no `subjectAltName` (RFC 5280
/// sections 4.2.1.3, 4.2.1.9 and 4.2.1.12). It carries no `id-kp-serverAuth`, so no client takes
/// it for a server.
pub fn client_certificate(
    key: &CertificateKey,
    client: &ClientCertificate<'_>,
) -> Result<Vec<u8>, DerError> {
    if client.common_name.is_empty() || client.common_name.len() > COMMON_NAME_BOUND {
        return Err(DerError::BadName(client.common_name.to_owned()));
    }
    if client.not_after < client.not_before {
        return Err(DerError::BadTime);
    }
    let subject = name_of(&[(oid::COMMON_NAME, client.common_name)]);
    // `digitalSignature` alone, as in the certificate of a node.
    const DIGITAL_SIGNATURE: &[u8] = &[0x03, 0x02, 0x07, 0x80];
    let extensions = sequence(&[
        &extension(oid::BASIC_CONSTRAINTS, true, &sequence(&[])),
        &extension(oid::KEY_USAGE, true, DIGITAL_SIGNATURE),
        &extension(
            oid::EXTENDED_KEY_USAGE,
            false,
            &sequence(&[&element(tag::OID, oid::CLIENT_AUTH)]),
        ),
    ]);
    self_signed(
        key,
        &subject,
        client.not_before,
        client.not_after,
        &extensions,
    )
}

/// A Name of one RelativeDistinguishedName for each attribute, each a UTF8String.
fn name_of(attributes: &[(&[u8], &str)]) -> Vec<u8> {
    let parts: Vec<Vec<u8>> = attributes
        .iter()
        .map(|(id, value)| {
            element(
                tag::SET,
                &sequence(&[
                    &element(tag::OID, id),
                    &element(tag::UTF8_STRING, value.as_bytes()),
                ]),
            )
        })
        .collect();
    let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    sequence(&parts)
}

/// A certificate that `key` signs, which names `subject` as its subject and its issuer, with a
/// serial number of 16 random octets, positive and with a first octet that is not zero, so it is
/// always 16 octets long (RFC 5280 section 4.1.2.2).
fn self_signed(
    key: &CertificateKey,
    subject: &[u8],
    not_before: i64,
    not_after: i64,
    extensions: &[u8],
) -> Result<Vec<u8>, DerError> {
    let mut serial = [0u8; 16];
    key.rng
        .fill(&mut serial)
        .map_err(|_| DerError::Unspecified)?;
    serial[0] = (serial[0] & 0x7f) | 0x01;
    let validity = sequence(&[&time(not_before)?, &time(not_after)?]);
    let certificate = sequence(&[
        &element(tag::CONTEXT_0, &integer(&[2])),
        &integer(&serial),
        &signature_algorithm(),
        subject,
        &validity,
        subject,
        &key.public_key_info(),
        &element(tag::CONTEXT_3, extensions),
    ]);
    key.signed(&certificate)
}

/// The four fields the client reads from an issued certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leaf {
    /// The content of the serial number, as the certificate encodes it, a leading zero included.
    pub serial: Vec<u8>,
    /// `notBefore`, in seconds since 1970.
    pub not_before: i64,
    /// `notAfter`, in seconds since 1970.
    pub not_after: i64,
    /// The key identifier of the Authority Key Identifier, where the certificate carries one.
    pub authority_key_id: Option<Vec<u8>>,
    /// The subject public key, the octets of its BIT STRING. For a P-256 key that is the
    /// uncompressed point, which the store compares with the key of the order.
    pub public_key: Vec<u8>,
    /// The `dNSName` entries of the subject alternative name, in the order of the certificate.
    pub dns_names: Vec<String>,
    /// How many entries of the subject alternative name are of another kind, such as an IP
    /// address. An order names DNS names alone, so the store refuses a leaf with any.
    pub other_names: usize,
}

/// Whether `der` is one X.509 certificate and no byte more, as `x509-parser` reads it. This is the
/// one rule for each certificate of a chain that the server sends: the judge of the listeners asks
/// it, and so does the store, so a stored chain that the listeners refuse never puts off an order.
///
/// The parser does not look at bytes inside the outer SEQUENCE after the signature. No wrong label
/// makes such a file, and a stricter reader can refuse a real certificate.
pub fn is_certificate(der: &[u8]) -> bool {
    x509_parser::parse_x509_certificate(der).is_ok_and(|(rest, _)| rest.is_empty())
}

/// Read the fields of a certificate that the client needs (RFC 5280 section 4.1): the four of the
/// renewal, and the key and the names that the store checks against the order.
pub fn read_leaf(certificate: &[u8]) -> Result<Leaf, DerError> {
    let mut outer = Reader::new(certificate);
    let mut whole = outer.enter(tag::SEQUENCE)?;
    outer.finish()?;
    let mut tbs = whole.enter(tag::SEQUENCE)?;
    if tbs.peek() == Some(tag::CONTEXT_0) {
        tbs.read(tag::CONTEXT_0)?;
    }
    let serial = tbs.read(tag::INTEGER)?.to_vec();
    tbs.read(tag::SEQUENCE)?; // signature
    tbs.read(tag::SEQUENCE)?; // issuer
    let mut validity = tbs.enter(tag::SEQUENCE)?;
    let not_before = validity.time()?;
    let not_after = validity.time()?;
    validity.finish()?;
    tbs.read(tag::SEQUENCE)?; // subject
    let mut key_info = tbs.enter(tag::SEQUENCE)?;
    key_info.read(tag::SEQUENCE)?; // the algorithm
    let public_key = match key_info.read(tag::BIT_STRING)? {
        // The first octet counts the unused bits of the last one, and a key is whole octets.
        [0, key @ ..] => key.to_vec(),
        _ => return Err(DerError::BadLength { at: key_info.base }),
    };
    key_info.finish()?;
    let mut authority_key_id = None;
    let mut dns_names = Vec::new();
    let mut other_names = 0;
    while let Some(next) = tbs.peek() {
        let content = tbs.read(next)?;
        if next != tag::CONTEXT_3 {
            continue; // issuerUniqueID or subjectUniqueID
        }
        let mut wrapper = Reader::new(content);
        let mut extensions = wrapper.enter(tag::SEQUENCE)?;
        wrapper.finish()?;
        while extensions.peek().is_some() {
            let mut extension = extensions.enter(tag::SEQUENCE)?;
            let id = extension.read(tag::OID)?;
            if extension.peek() == Some(tag::BOOLEAN) {
                extension.read(tag::BOOLEAN)?;
            }
            let value = extension.read(tag::OCTET_STRING)?;
            extension.finish()?;
            if id == oid::SUBJECT_ALT_NAME {
                let mut names = Reader::new(value).enter(tag::SEQUENCE)?;
                while let Some(kind) = names.peek() {
                    let name = names.read(kind)?;
                    // A `dNSName` is an IA5String, so ASCII. One that is not counts as another kind.
                    match (kind, std::str::from_utf8(name)) {
                        (tag::DNS_NAME, Ok(text)) if text.is_ascii() => {
                            dns_names.push(text.to_owned())
                        }
                        _ => other_names += 1,
                    }
                }
            }
            if id == oid::AUTHORITY_KEY_ID {
                let mut fields = Reader::new(value).enter(tag::SEQUENCE)?;
                while let Some(field) = fields.peek() {
                    let content = fields.read(field)?;
                    if field == tag::KEY_IDENTIFIER {
                        authority_key_id = Some(content.to_vec());
                    }
                }
            }
        }
    }
    // The signature algorithm and the signature close the certificate. The reader checks no
    // signature, and rustls is what judges a chain.
    whole.read(tag::SEQUENCE)?;
    whole.read(tag::BIT_STRING)?;
    whole.finish()?;
    Ok(Leaf {
        serial,
        not_before,
        not_after,
        authority_key_id,
        public_key,
        dns_names,
        other_names,
    })
}

/// A reader of DER elements, one after the other, inside `bytes`. `base` is where `bytes` starts in
/// the whole input, so an error names the octet of the input.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    base: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            pos: 0,
            base: 0,
        }
    }

    /// The tag of the next element, if one is left.
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    /// The content of the next element, which must have `expected` as its tag.
    fn read(&mut self, expected: u8) -> Result<&'a [u8], DerError> {
        let at = self.base + self.pos;
        let found = self.peek().ok_or(DerError::Truncated { at })?;
        if found != expected {
            return Err(DerError::UnexpectedTag {
                at,
                expected,
                found,
            });
        }
        let first = *self
            .bytes
            .get(self.pos + 1)
            .ok_or(DerError::Truncated { at: at + 1 })?;
        let (len, header) = match first {
            0..=0x7f => (usize::from(first), 2),
            0x81..=0x84 => {
                let count = usize::from(first & 0x7f);
                let octets = self
                    .bytes
                    .get(self.pos + 2..self.pos + 2 + count)
                    .ok_or(DerError::Truncated { at: at + 2 })?;
                let len = octets
                    .iter()
                    .fold(0usize, |len, octet| (len << 8) | usize::from(*octet));
                // DER asks for the shortest form: no leading zero octet, and the long form only
                // for a length of 128 or more (X.690 section 10.1).
                if octets[0] == 0 || len < 0x80 {
                    return Err(DerError::BadLength { at: at + 1 });
                }
                (len, 2 + count)
            }
            _ => return Err(DerError::BadLength { at: at + 1 }),
        };
        let start = self.pos + header;
        let end = start.checked_add(len).ok_or(DerError::BadLength { at })?;
        let content = self.bytes.get(start..end).ok_or(DerError::Truncated {
            at: self.base + start,
        })?;
        self.pos = end;
        Ok(content)
    }

    /// An error where octets are left after the last element read.
    fn finish(&self) -> Result<(), DerError> {
        match self.pos == self.bytes.len() {
            true => Ok(()),
            false => Err(DerError::Trailing {
                at: self.base + self.pos,
            }),
        }
    }

    /// A reader of the content of the next element, which must have `expected` as its tag.
    fn enter(&mut self, expected: u8) -> Result<Reader<'a>, DerError> {
        let before = self.pos;
        let content = self.read(expected)?;
        // The element ends at `pos`, and its content is its last octets.
        let header = self.pos - before - content.len();
        Ok(Reader {
            bytes: content,
            pos: 0,
            base: self.base + before + header,
        })
    }

    /// The next element as a time: UTCTime or GeneralizedTime, in seconds since 1970.
    fn time(&mut self) -> Result<i64, DerError> {
        match self.peek() {
            Some(tag::UTC_TIME) => {
                let text = self.read(tag::UTC_TIME)?;
                let [y1, y2, rest @ ..] = text else {
                    return Err(DerError::BadTime);
                };
                // RFC 5280 section 4.1.2.5.1: 50 to 99 are 19xx, and 00 to 49 are 20xx.
                let short = digits(&[*y1, *y2])?;
                let year = if short >= 50 {
                    1900 + short
                } else {
                    2000 + short
                };
                instant(year, rest)
            }
            Some(tag::GENERALIZED_TIME) => {
                let text = self.read(tag::GENERALIZED_TIME)?;
                let year = digits(text.get(..4).ok_or(DerError::BadTime)?)?;
                // A certificate writes a year before 2050 as UTCTime (RFC 5280 section
                // 4.1.2.5). A GeneralizedTime from 1950 on still reads, and an earlier one is not
                // a time that a certificate of today names.
                if year < 1950 {
                    return Err(DerError::BadTime);
                }
                instant(year, &text[4..])
            }
            Some(found) => Err(DerError::UnexpectedTag {
                at: self.base + self.pos,
                expected: tag::UTC_TIME,
                found,
            }),
            None => Err(DerError::Truncated {
                at: self.base + self.pos,
            }),
        }
    }
}

/// `MMDDHHMMSSZ` of `year`, in seconds since 1970.
fn instant(year: i64, rest: &[u8]) -> Result<i64, DerError> {
    let [m1, m2, d1, d2, h1, h2, n1, n2, s1, s2, b'Z'] = rest else {
        return Err(DerError::BadTime);
    };
    let month = digits(&[*m1, *m2])?;
    let day = digits(&[*d1, *d2])?;
    let hour = digits(&[*h1, *h2])?;
    let minute = digits(&[*n1, *n2])?;
    let second = digits(&[*s1, *s2])?;
    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(DerError::BadTime);
    }
    let days = days_from_civil(year, month, day).ok_or(DerError::BadTime)?;
    Ok(days * 86_400 + hour * 3600 + minute * 60 + second)
}

/// ASCII digits as a number.
fn digits(text: &[u8]) -> Result<i64, DerError> {
    text.iter().try_fold(0i64, |value, octet| match octet {
        b'0'..=b'9' => Ok(value * 10 + i64::from(octet - b'0')),
        _ => Err(DerError::BadTime),
    })
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The date of a day since 1970-01-01, the inverse of [`days_from_civil`].
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// A time element of `seconds` since 1970: UTCTime through 2049, and GeneralizedTime from 2050 on
/// (RFC 5280 section 4.1.2.5).
fn time(seconds: i64) -> Result<Vec<u8>, DerError> {
    let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
    let of_day = seconds.rem_euclid(86_400);
    let clock = format!(
        "{month:02}{day:02}{:02}{:02}{:02}Z",
        of_day / 3600,
        of_day % 3600 / 60,
        of_day % 60
    );
    match year {
        1950..=2049 => Ok(element(
            tag::UTC_TIME,
            format!("{:02}{clock}", year % 100).as_bytes(),
        )),
        2050..=9999 => Ok(element(
            tag::GENERALIZED_TIME,
            format!("{year:04}{clock}").as_bytes(),
        )),
        _ => Err(DerError::BadTime),
    }
}

/// The GeneralNames of a subject alternative name, one `dNSName` per name.
fn dns_names(names: &[String]) -> Result<Vec<u8>, DerError> {
    let mut parts = Vec::with_capacity(names.len());
    for name in names {
        if !is_host_name(name) {
            return Err(DerError::BadName(name.clone()));
        }
        parts.push(element(tag::DNS_NAME, name.as_bytes()));
    }
    let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    Ok(sequence(&parts))
}

/// Whether `name` is a host name: labels of letters, digits and hyphens, 1 to 63 octets each, no
/// hyphen at either end of a label, and 253 octets in all (RFC 1123 section 2.1). One leading `*.`
/// label makes the name a wildcard, which the certificate names as it is (RFC 8555 section 7.1.4).
/// The checked configuration refuses an address before a name gets here, and takes a wildcard with
/// dns-01 alone.
fn is_host_name(name: &str) -> bool {
    let host = name.strip_prefix("*.").unwrap_or(name);
    !host.is_empty()
        && name.len() <= MAX_NAME
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|octet| octet.is_ascii_alphanumeric() || octet == b'-')
        })
}

/// One extension: its OID, the critical flag where it is set, and its value in an OCTET STRING.
fn extension(id: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let id = element(tag::OID, id);
    let value = element(tag::OCTET_STRING, value);
    match critical {
        true => sequence(&[&id, &element(tag::BOOLEAN, &[0xff]), &value]),
        false => sequence(&[&id, &value]),
    }
}

/// The AlgorithmIdentifier of ECDSA with SHA-256, which has no parameters (RFC 5758 section 3.2).
fn signature_algorithm() -> Vec<u8> {
    sequence(&[&element(tag::OID, oid::ECDSA_WITH_SHA256)])
}

/// An INTEGER of the unsigned big-endian `value`.
fn integer(value: &[u8]) -> Vec<u8> {
    let start = value
        .iter()
        .position(|octet| *octet != 0)
        .unwrap_or(value.len().saturating_sub(1));
    let value = &value[start..];
    match value.first() {
        Some(first) if first & 0x80 != 0 => element(tag::INTEGER, &[&[0], value].concat()),
        Some(_) => element(tag::INTEGER, value),
        None => element(tag::INTEGER, &[0]),
    }
}

/// A BIT STRING of whole octets.
fn bit_string(octets: &[u8]) -> Vec<u8> {
    element(tag::BIT_STRING, &[&[0], octets].concat())
}

fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    element(tag::SEQUENCE, &parts.concat())
}

/// One element: the tag, the length in its shortest form, and the content (X.690 section 10.1).
fn element(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(len + 6);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let octets = len.to_be_bytes();
        let skip = octets.iter().take_while(|octet| **octet == 0).count();
        out.push(0x80 | (octets.len() - skip) as u8);
        out.extend_from_slice(&octets[skip..]);
    }
    out.extend_from_slice(content);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};

    /// The leaf of `letsencrypt.org` on 2026-10-04, as `openssl s_client` received it.
    const LEAF: &[u8] = include_bytes!("../tests/leaves/letsencrypt-org.der");

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    /// The four fields of the fixture, against what `openssl x509 -serial -startdate -enddate -ext
    /// authorityKeyIdentifier` printed for it.
    #[test]
    fn the_four_fields_of_a_real_leaf() {
        let leaf = read_leaf(LEAF).unwrap();
        assert_eq!(leaf.serial, hex("0543933be386b3a2b3add534f2103bc8b65f"));
        // Sep  4 14:34:32 2026 GMT and Dec  3 14:34:31 2026 GMT.
        assert_eq!(leaf.not_before, 1_788_532_472);
        assert_eq!(leaf.not_after, 1_796_308_471);
        assert_eq!(
            leaf.authority_key_id,
            Some(hex("b959f28ecf22f086d33748ff761418ba82d85587"))
        );
        assert!(
            leaf.dns_names.contains(&"letsencrypt.org".to_owned()),
            "{:?}",
            leaf.dns_names
        );
        assert!(!leaf.public_key.is_empty());
    }

    /// A length in a long form that DER does not allow, and octets past the certificate, fail.
    #[test]
    fn a_length_that_is_not_der_and_trailing_octets_fail() {
        assert_eq!(
            Reader::new(&[tag::INTEGER, 0x81, 0x01, 0x05]).read(tag::INTEGER),
            Err(DerError::BadLength { at: 1 })
        );
        let mut padded = vec![tag::INTEGER, 0x82, 0x00, 0x80];
        padded.extend([0; 0x80]);
        assert_eq!(
            Reader::new(&padded).read(tag::INTEGER),
            Err(DerError::BadLength { at: 1 })
        );
        let mut trailing = LEAF.to_vec();
        trailing.push(0);
        assert_eq!(
            read_leaf(&trailing),
            Err(DerError::Trailing { at: LEAF.len() })
        );
        assert_eq!(
            challenge_certificate("dns.example.net", "a.b", i64::MAX).unwrap_err(),
            DerError::BadTime
        );
    }

    /// Every cut of the fixture fails, and none panics.
    #[test]
    fn a_cut_leaf_fails() {
        for len in 0..LEAF.len() {
            assert!(read_leaf(&LEAF[..len]).is_err(), "a cut at {len}");
        }
    }

    /// Both forms of time read, and a date that does not exist does not.
    #[test]
    fn times_read_in_both_forms() {
        let read = |element: &[u8]| Reader::new(element).time();
        assert_eq!(read(&element(tag::UTC_TIME, b"700101000000Z")), Ok(0));
        assert_eq!(
            read(&element(tag::UTC_TIME, b"491231235959Z")),
            Ok(2_524_607_999)
        );
        assert_eq!(
            read(&element(tag::UTC_TIME, b"500101000000Z")),
            Ok(-631_152_000)
        );
        assert_eq!(
            read(&element(tag::GENERALIZED_TIME, b"20500101000000Z")),
            Ok(2_524_608_000)
        );
        for bad in [
            &b"260230000000Z"[..],
            b"261301000000Z",
            b"2601010000Z",
            b"26010100000aZ",
        ] {
            assert_eq!(read(&element(tag::UTC_TIME, bad)), Err(DerError::BadTime));
        }
        assert_eq!(
            read(&element(tag::GENERALIZED_TIME, b"19491231235959Z")),
            Err(DerError::BadTime)
        );
        for seconds in [
            0,
            1_788_532_472,
            2_524_607_999,
            2_524_608_000,
            4_102_444_800,
        ] {
            assert_eq!(read(&time(seconds).unwrap()), Ok(seconds), "{seconds}");
        }
    }

    /// The parts of a signed structure: the signed content and the signature.
    fn signed_parts(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut outer = Reader::new(der);
        let mut whole = outer.enter(tag::SEQUENCE).unwrap();
        let before = whole.pos;
        whole.read(tag::SEQUENCE).unwrap();
        let content = whole.bytes[before..whole.pos].to_vec();
        whole.read(tag::SEQUENCE).unwrap();
        let signature = whole.read(tag::BIT_STRING).unwrap()[1..].to_vec();
        (content, signature)
    }

    /// A CSR is signed by its own key, and the signature verifies over its content.
    #[test]
    fn a_csr_is_signed_by_its_key() {
        let (key, _) = CertificateKey::generate().unwrap();
        let names = ["dns.example.net".to_owned(), "doh.example.net".to_owned()];
        let request = csr(&key, &names).unwrap();
        let (content, signature) = signed_parts(&request);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key.pair.public_key().as_ref())
            .verify(&content, &signature)
            .expect("the CSR verifies");
        let long = format!("{}.example", "a".repeat(64));
        let bad = [
            "",
            "a..b",
            "-a.example",
            "a-.example",
            "a b.example",
            "a_b.example",
            "*",
            "*.",
            "*.*.example",
            "a.*.example",
            "*a.example",
        ];
        for bad in bad.iter().copied().chain([long.as_str()]) {
            assert_eq!(
                csr(&key, &[bad.to_owned()]).unwrap_err(),
                DerError::BadName(bad.to_owned()),
                "{bad}"
            );
        }
        // One leading `*.` label is a wildcard, which the certificate names as it is, beside the
        // name below it (RFC 8555 section 7.1.4).
        let wildcard = ["example.net".to_owned(), "*.example.net".to_owned()];
        let request = csr(&key, &wildcard).unwrap();
        assert!(
            request.windows(13).any(|window| window == b"*.example.net"),
            "the CSR names the wildcard"
        );
    }

    /// A challenge certificate is self-signed, valid for a week from `now`, and reads back.
    #[test]
    fn a_challenge_certificate_is_self_signed_for_a_week() {
        let now = 1_788_532_472;
        let (certificate, pkcs8) =
            challenge_certificate("dns.example.net", "token.thumbprint", now).unwrap();
        let key = CertificateKey::from_pkcs8(&pkcs8).unwrap();
        let (content, signature) = signed_parts(&certificate);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key.pair.public_key().as_ref())
            .verify(&content, &signature)
            .expect("the certificate verifies with its own key");
        let leaf = read_leaf(&certificate).unwrap();
        assert_eq!(leaf.dns_names, ["dns.example.net"]);
        assert_eq!(leaf.public_key, key.public_key());
        assert_eq!(leaf.not_before, now);
        assert_eq!(leaf.not_after, now + CHALLENGE_VALIDITY);
        assert_eq!(leaf.serial.len(), 16);
        assert_eq!(leaf.authority_key_id, None);
    }

    /// Runs `openssl` with `args` on `der`, and answers what it printed, or `None` where the
    /// machine has no `openssl`.
    fn openssl(args: &[&str], der: &[u8]) -> Option<String> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input.der");
        std::fs::write(&path, der).unwrap();
        let output = std::process::Command::new("openssl")
            .args(args)
            .arg("-in")
            .arg(&path)
            .output()
            .ok()?;
        assert!(
            output.status.success(),
            "openssl {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Some(format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ))
    }

    /// `openssl req` verifies the self-signature of a CSR and reads its two names.
    #[test]
    fn openssl_reads_the_csr() {
        let (key, _) = CertificateKey::generate().unwrap();
        let names = ["dns.example.net".to_owned(), "doh.example.net".to_owned()];
        let request = csr(&key, &names).unwrap();
        let Some(text) = openssl(
            &["req", "-inform", "DER", "-verify", "-noout", "-text"],
            &request,
        ) else {
            eprintln!("no openssl on this machine, so this test checked nothing");
            return;
        };
        assert!(text.contains("verify OK"), "{text}");
        assert!(
            text.contains("DNS:dns.example.net, DNS:doh.example.net"),
            "{text}"
        );
        assert!(text.contains("ASN1 OID: prime256v1"), "{text}");
    }

    /// `openssl x509` reads the challenge certificate: one `dNSName`, and the critical
    /// `acmeIdentifier` whose value is the OCTET STRING of the SHA-256 of the key authorization.
    #[test]
    fn openssl_reads_the_challenge_certificate() {
        let (certificate, _) =
            challenge_certificate("dns.example.net", "token.thumbprint", 1_788_532_472).unwrap();
        let Some(text) = openssl(&["x509", "-inform", "DER", "-noout", "-text"], &certificate)
        else {
            eprintln!("no openssl on this machine, so this test checked nothing");
            return;
        };
        assert!(text.contains("DNS:dns.example.net\n"), "{text}");
        assert!(text.contains("1.3.6.1.5.5.7.1.31: critical"), "{text}");
        assert!(
            text.contains("Not Before: Sep  4 14:34:32 2026 GMT"),
            "{text}"
        );
        assert!(
            text.contains("Not After : Sep 11 14:34:32 2026 GMT"),
            "{text}"
        );
        // The value: 04 20, then the digest.
        let digest = ring::digest::digest(&ring::digest::SHA256, b"token.thumbprint");
        let mut value = vec![0x04, 0x20];
        value.extend_from_slice(digest.as_ref());
        let start = certificate
            .windows(value.len())
            .position(|window| window == value.as_slice());
        assert!(start.is_some(), "the extension holds the digest");
    }

    fn node_with<'a>(
        dns: &'a [String],
        ips: &'a [std::net::IpAddr],
        from_floor: bool,
    ) -> NodeCertificate<'a> {
        NodeCertificate {
            dns,
            ips,
            not_before: 1_788_532_472,
            not_after: 1_788_532_472 + 397 * 86_400,
            from_floor,
        }
    }

    fn names_of(certificate: &[u8]) -> (Vec<String>, Vec<Vec<u8>>) {
        let (_, parsed) = x509_parser::parse_x509_certificate(certificate).unwrap();
        let mut dns = Vec::new();
        let mut ips = Vec::new();
        for name in &parsed
            .subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names
        {
            match name {
                x509_parser::extensions::GeneralName::DNSName(name) => dns.push((*name).to_owned()),
                x509_parser::extensions::GeneralName::IPAddress(octets) => {
                    ips.push(octets.to_vec())
                }
                other => panic!("a name of another kind: {other:?}"),
            }
        }
        (dns, ips)
    }

    /// The certificate of a node names each DNS name and each address in the order given, is no
    /// authority, signs alone, and serves. `x509-parser` reads each field.
    #[test]
    fn the_node_certificate_names_each_name_in_its_order() {
        let (key, _) = CertificateKey::generate().unwrap();
        let dns = ["dns.example.net".to_owned(), "localhost".to_owned()];
        let ips = [
            std::net::IpAddr::from([192, 0, 2, 1]),
            "2001:db8::1".parse().unwrap(),
        ];
        let certificate = node_certificate(&key, &node_with(&dns, &ips, false)).unwrap();
        let (found_dns, found_ips) = names_of(&certificate);
        assert_eq!(found_dns, dns);
        assert_eq!(
            found_ips,
            [
                vec![192, 0, 2, 1],
                "2001:db8::1"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets()
                    .to_vec()
            ]
        );
        let (_, parsed) = x509_parser::parse_x509_certificate(&certificate).unwrap();
        let constraints = parsed.basic_constraints().unwrap().unwrap();
        assert!(constraints.critical && !constraints.value.ca);
        let usage = parsed.key_usage().unwrap().unwrap();
        assert!(usage.critical && usage.value.digital_signature());
        assert_eq!(usage.value.flags, 1, "digitalSignature alone");
        assert!(
            parsed
                .extended_key_usage()
                .unwrap()
                .unwrap()
                .value
                .server_auth
        );
        let common: Vec<_> = parsed
            .subject()
            .iter_common_name()
            .map(|name| name.as_str().unwrap())
            .collect();
        assert_eq!(common, ["dns.example.net"]);
        assert_eq!(
            parsed.subject(),
            parsed.issuer(),
            "it names itself as its issuer"
        );
        assert_eq!(parsed.subject().iter_organizational_unit().count(), 0);
        assert_eq!(parsed.tbs_certificate.raw_serial().len(), 16);
    }

    /// `keyUsage` is the literal `03 02 07 80`: the one named bit with its trailing zeros removed.
    /// The writer of a BIT STRING of whole octets gives `03 02 00 80`.
    #[test]
    fn the_key_usage_of_the_node_certificate_is_in_its_canonical_form() {
        let (key, _) = CertificateKey::generate().unwrap();
        let dns = ["localhost".to_owned()];
        let certificate = node_certificate(&key, &node_with(&dns, &[], false)).unwrap();
        let value = [0x04, 0x04, 0x03, 0x02, 0x07, 0x80];
        assert!(
            certificate
                .windows(value.len())
                .any(|window| window == value),
            "the OCTET STRING of keyUsage holds 03 02 07 80"
        );
    }

    /// The dates read back as given, before 2050 in UTCTime and after it in GeneralizedTime, and a
    /// certificate that ends before it starts is refused.
    #[test]
    fn the_node_certificate_lasts_what_it_is_given() {
        let (key, _) = CertificateKey::generate().unwrap();
        let dns = ["localhost".to_owned()];
        for not_before in [1_788_532_472_i64, 2_556_144_000] {
            let not_after = not_before + 397 * 86_400;
            let node = NodeCertificate {
                not_before,
                not_after,
                ..node_with(&dns, &[], false)
            };
            let certificate = node_certificate(&key, &node).unwrap();
            let (_, parsed) = x509_parser::parse_x509_certificate(&certificate).unwrap();
            assert_eq!(parsed.validity().not_before.timestamp(), not_before);
            assert_eq!(parsed.validity().not_after.timestamp(), not_after);
        }
        let backwards = NodeCertificate {
            not_after: 1_788_532_471,
            ..node_with(&dns, &[], false)
        };
        assert_eq!(node_certificate(&key, &backwards), Err(DerError::BadTime));
    }

    /// Two certificates of one given key carry its public key, two serial numbers, and each
    /// verifies with that key.
    #[test]
    fn the_node_certificate_keeps_a_given_key() {
        let (_, pkcs8) = CertificateKey::generate().unwrap();
        let key = CertificateKey::from_pkcs8(&pkcs8).unwrap();
        let dns = ["localhost".to_owned()];
        let first = node_certificate(&key, &node_with(&dns, &[], false)).unwrap();
        let second = node_certificate(
            &CertificateKey::from_pkcs8(&pkcs8).unwrap(),
            &node_with(&dns, &[], true),
        )
        .unwrap();
        for certificate in [&first, &second] {
            let leaf = read_leaf(certificate).unwrap();
            assert_eq!(leaf.public_key, key.public_key());
            let (content, signature) = signed_parts(certificate);
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key.public_key())
                .verify(&content, &signature)
                .expect("the certificate verifies with its own key");
        }
        assert_ne!(
            read_leaf(&first).unwrap().serial,
            read_leaf(&second).unwrap().serial
        );
    }

    /// The floor mark is an organizational unit of the subject, and only where it is asked for.
    #[test]
    fn the_floor_mark_is_in_the_subject() {
        let (key, _) = CertificateKey::generate().unwrap();
        let dns = ["localhost".to_owned()];
        let certificate = node_certificate(&key, &node_with(&dns, &[], true)).unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&certificate).unwrap();
        let units: Vec<_> = parsed
            .subject()
            .iter_organizational_unit()
            .map(|unit| unit.as_str().unwrap())
            .collect();
        assert_eq!(units, [FLOOR_MARK]);
    }

    /// An address alone, or a valid host name of 200 octets, gives the short fixed common name,
    /// and the whole name stays in `subjectAltName`.
    #[test]
    fn a_name_that_cannot_be_the_common_name_gives_the_fixed_one() {
        let (key, _) = CertificateKey::generate().unwrap();
        let long = format!(
            "{}.example",
            ["a".repeat(63), "b".repeat(63), "c".repeat(63)].join(".")
        );
        assert!(long.len() > COMMON_NAME_BOUND && is_host_name(&long));
        let dns = [long.clone()];
        let ips = [std::net::IpAddr::from([192, 0, 2, 7])];
        for (dns, ips) in [(&dns[..], &[][..]), (&[][..], &ips[..])] {
            let certificate = node_certificate(&key, &node_with(dns, ips, false)).unwrap();
            let (_, parsed) = x509_parser::parse_x509_certificate(&certificate).unwrap();
            let common: Vec<_> = parsed
                .subject()
                .iter_common_name()
                .map(|name| name.as_str().unwrap())
                .collect();
            assert_eq!(common, [FALLBACK_NAME]);
            assert_eq!(names_of(&certificate).0, dns);
        }
    }

    /// No name at all, and a name that is not a host name, are refused.
    #[test]
    fn a_node_certificate_with_no_name_or_a_bad_one_is_refused() {
        let (key, _) = CertificateKey::generate().unwrap();
        assert_eq!(
            node_certificate(&key, &node_with(&[], &[], false)),
            Err(DerError::NoName)
        );
        let bad = ["not a name".to_owned()];
        assert_eq!(
            node_certificate(&key, &node_with(&bad, &[], false)),
            Err(DerError::BadName(bad[0].clone()))
        );
    }

    /// Five hundred sets of names from a fixed seed, from one name to sixty, so the lengths cross
    /// the short form, one octet and two octets: each reads back as written, in its order.
    #[test]
    fn random_sets_of_names_read_back_as_written() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % bound
        };
        let (key, _) = CertificateKey::generate().unwrap();
        for _ in 0..500 {
            let dns: Vec<String> = (0..next(30) + 1)
                .map(|_| {
                    (0..next(4) + 1)
                        .map(|_| {
                            (0..next(20) + 1)
                                .map(|_| {
                                    char::from(
                                        b"abcdefghijklmnopqrstuvwxyz0123456789"[next(36) as usize],
                                    )
                                })
                                .collect::<String>()
                        })
                        .collect::<Vec<_>>()
                        .join(".")
                })
                .collect();
            let ips: Vec<std::net::IpAddr> = (0..next(30))
                .map(|_| match next(2) {
                    0 => std::net::IpAddr::from(
                        u32::try_from(next(u64::from(u32::MAX)))
                            .unwrap()
                            .to_be_bytes(),
                    ),
                    _ => std::net::IpAddr::from(std::net::Ipv6Addr::from(
                        u128::from(next(u64::MAX)) << 64 | u128::from(next(u64::MAX)),
                    )),
                })
                .collect();
            let certificate = node_certificate(&key, &node_with(&dns, &ips, false)).unwrap();
            let (found_dns, found_ips) = names_of(&certificate);
            assert_eq!(found_dns, dns);
            let octets: Vec<Vec<u8>> = ips
                .iter()
                .map(|address| match address {
                    std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
                    std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
                })
                .collect();
            assert_eq!(found_ips, octets);
        }
    }

    /// `openssl x509` reads the certificate of a node: its names, no authority, its usages.
    #[test]
    fn openssl_reads_the_node_certificate() {
        let (key, _) = CertificateKey::generate().unwrap();
        let dns = ["dns.example.net".to_owned(), "localhost".to_owned()];
        let ips = [
            std::net::IpAddr::from([192, 0, 2, 1]),
            "2001:db8::1".parse().unwrap(),
        ];
        let certificate = node_certificate(&key, &node_with(&dns, &ips, true)).unwrap();
        let Some(text) = openssl(&["x509", "-inform", "DER", "-noout", "-text"], &certificate)
        else {
            eprintln!("no openssl on this machine, so this test checked nothing");
            return;
        };
        assert!(
            text.contains("DNS:dns.example.net, DNS:localhost, IP Address:192.0.2.1, IP Address:2001:DB8:0:0:0:0:0:1"),
            "{text}"
        );
        assert!(text.contains("CA:FALSE"), "{text}");
        assert!(text.contains("Digital Signature\n"), "{text}");
        assert!(text.contains("TLS Web Server Authentication"), "{text}");
        assert!(text.contains(FLOOR_MARK), "{text}");
        assert!(
            text.contains("Not Before: Sep  4 14:34:32 2026 GMT"),
            "{text}"
        );
        assert!(
            text.contains("Not After : Oct  6 14:34:32 2027 GMT"),
            "{text}"
        );
    }

    /// The certificate of a client is for a client alone: `extKeyUsage` holds `clientAuth` and
    /// not `serverAuth`, `keyUsage` is `digitalSignature`, it is no authority, it names no
    /// `subjectAltName`, and it carries the subject and the dates that it was given. Break: add
    /// `SERVER_AUTH` to the list, or drop the extension.
    #[test]
    fn the_client_certificate_is_for_a_client_alone() {
        use x509_parser::extensions::ParsedExtension;
        let (key, _) = CertificateKey::generate().unwrap();
        let not_before = 1_788_532_472;
        let not_after = not_before + 3650 * 86_400;
        let der = client_certificate(
            &key,
            &ClientCertificate {
                common_name: "lab transfer client",
                not_before,
                not_after,
            },
        )
        .unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).unwrap();
        assert_eq!(parsed.validity().not_before.timestamp(), not_before);
        assert_eq!(parsed.validity().not_after.timestamp(), not_after);
        assert_eq!(parsed.subject().to_string(), "CN=lab transfer client");
        assert_eq!(parsed.issuer(), parsed.subject());
        let usage = parsed.extended_key_usage().unwrap().unwrap();
        assert!(!usage.critical && usage.value.client_auth);
        assert!(!usage.value.server_auth);
        assert!(!usage.value.any && usage.value.other.is_empty());
        let key_usage = parsed.key_usage().unwrap().unwrap();
        assert!(key_usage.critical);
        assert!(key_usage.value.digital_signature());
        assert_eq!(key_usage.value.flags, 1, "digitalSignature alone");
        let basic = parsed.basic_constraints().unwrap().unwrap();
        assert!(basic.critical && !basic.value.ca);
        assert!(
            !parsed.extensions().iter().any(|extension| matches!(
                extension.parsed_extension(),
                ParsedExtension::SubjectAlternativeName(_)
            )),
            "a client certificate names no subjectAltName"
        );
        assert_eq!(
            parsed.public_key().subject_public_key.data.as_ref(),
            key.public_key()
        );
        let (tbs, signature) = signed_parts(&der);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key.public_key())
            .verify(&tbs, &signature)
            .unwrap();
    }

    /// `openssl x509` reads the client certificate as one for a client alone.
    #[test]
    fn openssl_reads_the_client_certificate() {
        let (key, _) = CertificateKey::generate().unwrap();
        let der = client_certificate(
            &key,
            &ClientCertificate {
                common_name: "Tadoru transfer client",
                not_before: 1_788_532_472,
                not_after: 1_788_532_472 + 3650 * 86_400,
            },
        )
        .unwrap();
        let Some(text) = openssl(&["x509", "-inform", "DER", "-noout", "-text"], &der) else {
            eprintln!("no openssl on this machine, so this test checked nothing");
            return;
        };
        assert!(text.contains("TLS Web Client Authentication"), "{text}");
        assert!(!text.contains("TLS Web Server Authentication"), "{text}");
        assert!(text.contains("CA:FALSE"), "{text}");
        assert!(!text.contains("Subject Alternative Name"), "{text}");
        assert!(
            text.contains("Subject: CN = Tadoru transfer client")
                || text.contains("Subject: CN=Tadoru transfer client"),
            "{text}"
        );
    }

    /// A common name past 64 octets, an empty one, and dates that end before they start are
    /// refused, each beside a control that passes. Break: `>=` for `>`, or no check of the dates.
    #[test]
    fn a_client_certificate_refuses_a_long_name_and_backwards_dates() {
        let (key, _) = CertificateKey::generate().unwrap();
        let of = |common_name: &str, not_after: i64| {
            client_certificate(
                &key,
                &ClientCertificate {
                    common_name,
                    not_before: 1_788_532_472,
                    not_after,
                },
            )
        };
        let sixty_four = "a".repeat(64);
        assert!(of(&sixty_four, 1_788_532_472).is_ok());
        let sixty_five = "a".repeat(65);
        assert_eq!(
            of(&sixty_five, 1_788_532_472),
            Err(DerError::BadName(sixty_five.clone()))
        );
        assert_eq!(of("", 1_788_532_472), Err(DerError::BadName(String::new())));
        assert_eq!(of("a", 1_788_532_471), Err(DerError::BadTime));
    }
}
