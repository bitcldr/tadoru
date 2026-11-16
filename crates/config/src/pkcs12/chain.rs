//! The judgment of the bags of a file, after the MAC and every decryption: no bag of another type
//! (rule 11), one key (rule 9), and the chain ordered by the names of its certificates (rule 10). No
//! signature is checked: the judge of `tadoru/src/certificates.rs` and the client do that.
//!
//! **The names.** Each certificate is read in place with the reader of `der`, and its issuer and its
//! subject are kept as the bytes of the file (decision 665). No SET of a name is decoded, sorted or
//! encoded again, so two names are the same only where their bytes are, as `webpki` reads them.
//!
//! **The places.** A certificate is named by its place: its rank among the certificates of the file,
//! from 1, in file order. Keys and other bags do not count.

use der::{Reader, SliceReader, Tag, TagNumber};
use zeroize::Zeroizing;

use super::{Content, Found, Unopened, Unpacked};

/// What a PKCS #12 file holds for the server: its chain, leaf first, and its one key.
pub struct Opened {
    chain: Vec<Vec<u8>>,
    places: Vec<usize>,
    left_out: Vec<LeftOut>,
    key: Zeroizing<Vec<u8>>,
}

impl Opened {
    /// The DER of each certificate of the chain: the leaf first, then each one whose subject is the
    /// issuer of the one before.
    pub fn chain(&self) -> &[Vec<u8>] {
        &self.chain
    }

    /// The place of each certificate of the chain, in the order of the chain.
    pub fn places(&self) -> &[usize] {
        &self.places
    }

    /// The certificates that are not on the chain, in the order of their places.
    pub fn left_out(&self) -> &[LeftOut] {
        &self.left_out
    }

    /// The DER of the one PKCS #8 `PrivateKeyInfo` of the file, borrowed from a buffer that is wiped
    /// when `Opened` drops. A caller wraps this borrow as it is, and keeps `Opened` alive while it
    /// builds a key from it, so no owned copy of the key outlives the buffer unwiped (PB-P-007).
    pub fn key(&self) -> &[u8] {
        &self.key
    }
}

/// The key never reaches a log through `Debug`.
impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opened")
            .field("places", &self.places)
            .field("left_out", &self.left_out)
            .finish_non_exhaustive()
    }
}

/// A certificate of the file that is not on the chain, with why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftOut {
    /// Its DER is byte for byte that of the certificate at `of`, which stands for both (decision 663).
    Copy { place: usize, of: usize },
    /// The walk from the leaf never reached it.
    OffChain { place: usize },
}

impl LeftOut {
    /// The place of the certificate that is left out.
    pub fn place(self) -> usize {
        match self {
            Self::Copy { place, .. } | Self::OffChain { place } => place,
        }
    }
}

/// The note that a caller logs after the path of the file.
impl std::fmt::Display for LeftOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Copy { place, of } => {
                write!(
                    f,
                    "certificate {place} is a copy of certificate {of}, and is left out"
                )
            }
            Self::OffChain { place } => {
                write!(
                    f,
                    "certificate {place} is not on the chain of the leaf, and is left out"
                )
            }
        }
    }
}

/// One certificate after the fold of copies: its place and its two names.
struct Certificate<'a> {
    place: usize,
    issuer: &'a [u8],
    subject: &'a [u8],
}

impl Certificate<'_> {
    /// A certificate whose issuer is its own subject: a root, or a leaf that signs itself.
    fn is_root(&self) -> bool {
        self.issuer == self.subject
    }
}

/// Rules 11, 9 and 10, in that order, over every bag of the file.
pub(super) fn judge(unpacked: Unpacked) -> Result<Opened, Unopened> {
    // Rule 11: the first bag of another type, before any count.
    for found in &unpacked.bags {
        match found.content {
            Content::Other { kind } => return Err(Unopened::BagType { kind }),
            Content::OtherCertificate { kind } => return Err(Unopened::CertificateType { kind }),
            Content::Key(_) | Content::Certificate(_) => {}
        }
    }
    let mut keys = Vec::new();
    let mut ders = Vec::new();
    for Found { content } in unpacked.bags {
        match content {
            Content::Key(key) => keys.push(key),
            Content::Certificate(der) => ders.push(der),
            Content::Other { .. } | Content::OtherCertificate { .. } => {}
        }
    }
    // Rule 9: every key bag counts.
    let key = match keys.len() {
        0 => return Err(Unopened::NoKey),
        1 => keys.remove(0),
        count => return Err(Unopened::ManyKeys { count }),
    };
    // Rule 10.
    let (order, left_out) = order(&ders)?;
    let places = order.iter().map(|&index| index + 1).collect();
    // Each certificate of the chain moves out of the list, in the order of the chain.
    let mut ders: Vec<Option<Vec<u8>>> = ders.into_iter().map(Some).collect();
    let chain = order
        .iter()
        .filter_map(|&index| ders.get_mut(index).and_then(Option::take))
        .collect();
    Ok(Opened {
        chain,
        places,
        left_out,
        key,
    })
}

/// Rule 10 over the DER of the certificates in file order: the index of each link of the chain, the
/// leaf first, and the certificates left out.
fn order(ders: &[Vec<u8>]) -> Result<(Vec<usize>, Vec<LeftOut>), Unopened> {
    if ders.is_empty() {
        return Err(Unopened::NoCertificate);
    }
    // The fold: a copy byte for byte of an earlier certificate stands for nothing of its own.
    let mut left_out = Vec::new();
    let mut certificates = Vec::new();
    for (index, der) in ders.iter().enumerate() {
        let place = index + 1;
        if let Some(of) = ders[..index].iter().position(|earlier| earlier == der) {
            left_out.push(LeftOut::Copy { place, of: of + 1 });
            continue;
        }
        // The walk of the safe read the certificate as DER already, so an error here is of its
        // layout, not of the container.
        let (issuer, subject) = names(der).map_err(|error| Unopened::CertificateUnreadable {
            place,
            reason: error.to_string(),
        })?;
        certificates.push(Certificate {
            place,
            issuer,
            subject,
        });
    }
    // The leaf: the certificate whose subject is the issuer of no other one.
    let issues_another = |at: usize| {
        certificates.iter().enumerate().any(|(other, certificate)| {
            other != at && certificate.issuer == certificates[at].subject
        })
    };
    let mut leaves = (0..certificates.len()).filter(|&at| !issues_another(at));
    let leaf = match (leaves.next(), leaves.next()) {
        (None, _) => return Err(Unopened::NoLeaf),
        (Some(first), Some(second)) => {
            return Err(Unopened::TwoLeaves {
                first: certificates[first].place,
                second: certificates[second].place,
            });
        }
        (Some(leaf), None) => leaf,
    };
    // The walk. A root stops it, and an issuer that the file does not hold, both before the search
    // for another link. It takes at most one step for each certificate.
    let mut chain = vec![leaf];
    let mut current = leaf;
    while !certificates[current].is_root() {
        let issuer = certificates[current].issuer;
        let mut fits = (0..certificates.len())
            .filter(|&other| other != current && certificates[other].subject == issuer);
        let next = match (fits.next(), fits.next()) {
            (None, _) => break,
            (Some(first), Some(second)) => {
                return Err(Unopened::OnePlace {
                    issued: certificates[current].place,
                    first: certificates[first].place,
                    second: certificates[second].place,
                });
            }
            (Some(next), None) => next,
        };
        if chain.contains(&next) {
            return Err(Unopened::Cycle {
                at: certificates[next].place,
            });
        }
        chain.push(next);
        current = next;
    }
    // Every other certificate is off the chain, a cycle among them too (decision 663).
    left_out.extend(
        (0..certificates.len())
            .filter(|at| !chain.contains(at))
            .map(|at| LeftOut::OffChain {
                place: certificates[at].place,
            }),
    );
    left_out.sort_by_key(|left| left.place());
    let indices = chain.iter().map(|&at| certificates[at].place - 1).collect();
    Ok((indices, left_out))
}

/// The issuer and the subject of an X.509 certificate, as the bytes of the file. The fields before
/// them and the fields of the signature are read by their tags. The serial is an INTEGER of any
/// length, as `webpki` reads it. The rest of the TBS, the key and the extensions, is the judge's.
fn names(der: &[u8]) -> der::Result<(&[u8], &[u8])> {
    let mut reader = SliceReader::new(der)?;
    let names = reader.sequence(|certificate| {
        let names = certificate.sequence(|tbs| {
            let version = Tag::ContextSpecific {
                constructed: true,
                number: TagNumber::N0,
            };
            if tbs.peek_tag()? == version {
                tbs.tlv_bytes()?;
            }
            field(tbs, Tag::Integer)?;
            field(tbs, Tag::Sequence)?;
            let issuer = field(tbs, Tag::Sequence)?;
            field(tbs, Tag::Sequence)?;
            let subject = field(tbs, Tag::Sequence)?;
            tbs.read_slice(tbs.remaining_len())?;
            Ok((issuer, subject))
        })?;
        field(certificate, Tag::Sequence)?;
        field(certificate, Tag::BitString)?;
        Ok(names)
    })?;
    reader.finish(names)
}

/// The TLV of the next field, which has this tag.
fn field<'a, R: Reader<'a>>(reader: &mut R, tag: Tag) -> der::Result<&'a [u8]> {
    let header = reader.peek_header()?;
    if header.tag != tag {
        return Err(header.tag.unexpected_error(Some(tag)));
    }
    reader.tlv_bytes()
}
