//! The octets that an RRSIG covers (RFC 4034 section 3.1.8.1).
//!
//! The signer and the validator both take them from here, so there is one definition of them.

use crate::class::Class;
use crate::dnssec::Rrsig;
use crate::error::ProtoError;
use crate::name::Name;
use crate::rdata::RData;
use crate::record_type::RecordType;

/// The records of one set in canonical form and order, for the signatures over the set.
///
/// It is built once for a set, however many signatures cover it.
#[derive(Debug)]
pub struct CanonicalSet<'a> {
    owner: &'a Name<'a>,
    class: Class,
    rtype: RecordType,
    /// In canonical form, sorted as byte strings, with no duplicate (RFC 4034 section 6.3).
    payloads: Vec<Vec<u8>>,
}

impl<'a> CanonicalSet<'a> {
    /// The set of the type `rtype` at `owner` that holds these payloads, in any order.
    ///
    /// Two payloads with one canonical form are one record. An error where there is no payload,
    /// where one is of another type or has no canonical form, or where one is longer than 65535
    /// octets.
    pub fn new<'r>(
        owner: &'a Name<'a>,
        class: Class,
        rtype: RecordType,
        rdata: impl IntoIterator<Item = &'r RData<'r>>,
    ) -> Result<Self, ProtoError> {
        let mut payloads = rdata
            .into_iter()
            .map(|rdata| {
                let found = rdata.record_type();
                if found != rtype {
                    return Err(ProtoError::MixedSet { rtype, found });
                }
                let mut payload = Vec::new();
                rdata.write_canonical(&mut payload)?;
                // Names written in full can make a payload longer than the 65535 bytes a length
                // field holds. Such a payload has no signed form.
                match payload.len() > usize::from(u16::MAX) {
                    true => Err(ProtoError::RdataTooLong { len: payload.len() }),
                    false => Ok(payload),
                }
            })
            .collect::<Result<Vec<Vec<u8>>, ProtoError>>()?;
        if payloads.is_empty() {
            return Err(ProtoError::EmptySet { rtype });
        }
        payloads.sort();
        payloads.dedup();
        Ok(Self {
            owner,
            class,
            rtype,
            payloads,
        })
    }

    /// Append the octets that `rrsig` covers: its fields without the signature, then each record with
    /// the owner, the type, the class, the original TTL of this RRSIG and the length. The Signature
    /// field is not read, so a signer passes an RRSIG with an empty one.
    ///
    /// The owner is in canonical form. Where the Labels field is below the label count of the owner,
    /// the owner is `*.` and the rightmost labels, as many as Labels says. That is the name that was
    /// signed before a wildcard made this owner (RFC 4035 section 5.3.2).
    ///
    /// An error where `rrsig` covers another type, where the owner is not at or below the Signer's
    /// Name, or where the Labels field is above [`Name::rrsig_label_count`] of the owner or below the
    /// label count of the Signer's Name. On an error, `out` is as it was.
    ///
    /// Nothing here knows which sets of a zone are signed. A caller that signs leaves out what has no
    /// signature, and an RRSIG set is never signed (RFC 4035 section 2.2).
    pub fn write_signed_data(
        &self,
        rrsig: &Rrsig<'_>,
        out: &mut Vec<u8>,
    ) -> Result<(), ProtoError> {
        if rrsig.type_covered() != self.rtype {
            return Err(ProtoError::SignatureOfAnotherType {
                rtype: self.rtype,
                covered: rrsig.type_covered(),
            });
        }
        let labels = usize::from(rrsig.labels());
        let count = self.owner.rrsig_label_count();
        if labels > count {
            return Err(ProtoError::SignatureLabels {
                labels: rrsig.labels(),
                owner: count,
            });
        }

        if !self.owner.is_subdomain_of(rrsig.signer_name()) {
            return Err(ProtoError::SignatureOutsideZone);
        }
        let signer = rrsig.signer_name().label_count();
        if labels < signer {
            return Err(ProtoError::SignatureLabelsAboveZone {
                labels: rrsig.labels(),
                signer,
            });
        }

        rrsig.write_signed_fields(out);
        let mut owner = Vec::new();
        if labels < count {
            owner.extend_from_slice(b"\x01*");
            self.owner.rightmost(labels).write_canonical(&mut owner);
        } else {
            self.owner.write_canonical(&mut owner);
        }
        for payload in &self.payloads {
            out.extend_from_slice(&owner);
            out.extend_from_slice(&self.rtype.value().to_be_bytes());
            out.extend_from_slice(&self.class.value().to_be_bytes());
            out.extend_from_slice(&rrsig.original_ttl().to_be_bytes());
            // `new` refused a payload past 65535 bytes.
            let length = u16::try_from(payload.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(&length.to_be_bytes());
            out.extend_from_slice(payload);
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::dnssec::Algorithm;
    use crate::nsec::{Nsec, TypeBitmap};
    use crate::rdata::UnknownRdata;

    /// A type of the private range, whose data no code here reads (RFC 6895 section 3.1).
    const PRIVATE: RecordType = RecordType::new(65280);
    /// AFSDB (RFC 1183 section 1): two octets and a name, which the canonical form folds.
    const AFSDB: RecordType = RecordType::new(18);

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn address(last: u8) -> RData<'static> {
        RData::A([192, 0, 2, last].into())
    }

    fn opaque(rtype: RecordType, data: &[u8]) -> RData<'_> {
        RData::Unknown(UnknownRdata::new(rtype, data).unwrap())
    }

    /// A signature by `Example.COM` with the times 100 and 50 and the tag 0x1234.
    fn rrsig(rtype: RecordType, labels: usize, original_ttl: u32) -> Rrsig<'static> {
        Rrsig::new(
            rtype,
            Algorithm::ED25519,
            u8::try_from(labels).unwrap(),
            original_ttl,
            100,
            50,
            0x1234,
            name("Example.COM"),
            vec![0xEE; 4],
        )
    }

    /// The same signature by the root.
    fn by_the_root(rtype: RecordType, labels: usize) -> Rrsig<'static> {
        rrsig(rtype, labels, 3600).with_signer_name(Name::root())
    }

    /// The octets of `rrsig` over a set of class IN.
    fn signed(owner: &str, rdata: &[RData<'_>], rrsig: &Rrsig<'_>) -> Vec<u8> {
        let owner = name(owner);
        let set = CanonicalSet::new(&owner, Class::IN, rrsig.type_covered(), rdata).unwrap();
        let mut out = Vec::new();
        set.write_signed_data(rrsig, &mut out).unwrap();
        out
    }

    /// The octets after the fields of the RRSIG and its signer: 18 octets and `example.com`.
    fn records(signed: &[u8]) -> &[u8] {
        assert_eq!(&signed[18..31], b"\x07example\x03com\x00");
        &signed[31..]
    }

    /// Two addresses, given in the wrong order, with the octets in front that the caller had.
    #[test]
    fn two_records_are_signed_in_order_and_without_the_signature() {
        let owner = name("Example.COM");
        let rdata = [address(2), address(1)];
        let set = CanonicalSet::new(&owner, Class::IN, RecordType::A, &rdata).unwrap();
        let mut out = b"before".to_vec();
        set.write_signed_data(&rrsig(RecordType::A, 2, 3600), &mut out)
            .unwrap();
        let expected: &[u8] = b"before\
            \x00\x01\x0f\x02\x00\x00\x0e\x10\x00\x00\x00\x64\x00\x00\x00\x32\x12\x34\
            \x07example\x03com\x00\
            \x07example\x03com\x00\x00\x01\x00\x01\x00\x00\x0e\x10\x00\x04\xc0\x00\x02\x01\
            \x07example\x03com\x00\x00\x01\x00\x01\x00\x00\x0e\x10\x00\x04\xc0\x00\x02\x02";
        assert_eq!(out, expected);
    }

    /// Labels below the count of the owner signs `*.` and the rightmost labels.
    #[test]
    fn a_wildcard_owner_signs_the_star() {
        let out = signed(
            "a.B.Example.COM",
            &[address(1)],
            &rrsig(RecordType::A, 2, 3600),
        );
        let expected: &[u8] = b"\x01*\x07example\x03com\x00\
            \x00\x01\x00\x01\x00\x00\x0e\x10\x00\x04\xc0\x00\x02\x01";
        assert_eq!(records(&out), expected);
    }

    /// An owner that is a wildcard is signed as it is, and Labels leaves its `*` out (RFC 4034
    /// section 3.1.3).
    #[test]
    fn a_literal_star_owner_is_signed_with_a_count_of_two() {
        let labels = name("*.example.com").rrsig_label_count();
        let out = signed(
            "*.example.com",
            &[address(1)],
            &rrsig(RecordType::A, labels, 3600),
        );
        assert_eq!(out[3], 2, "the Labels field");
        assert!(records(&out).starts_with(b"\x01*\x07example\x03com\x00\x00\x01"));
    }

    /// The root has no label, and a wildcard can stand right under it.
    #[test]
    fn labels_of_zero_is_the_root_or_a_wildcard_under_it() {
        let at_root = signed(".", &[address(1)], &by_the_root(RecordType::A, 0));
        assert!(at_root[18..].starts_with(b"\x00\x00\x00\x01\x00\x01"));
        let below = signed("com", &[address(1)], &by_the_root(RecordType::A, 0));
        assert!(below[18..].starts_with(b"\x00\x01*\x00\x00\x01\x00\x01"));
    }

    /// The next name of an NSEC keeps its case, and the owner and the signer do not (RFC 6840
    /// section 5.1). The target of an NS record goes to lower case.
    #[test]
    fn the_next_name_of_an_nsec_keeps_its_case() {
        let nsec = Nsec {
            next_domain_name: name("Host.Example.COM"),
            type_bit_maps: TypeBitmap::from_types(&[RecordType::A]),
        };
        let out = signed(
            "WWW.Example.COM",
            &[RData::Nsec(nsec)],
            &rrsig(RecordType::NSEC, 3, 300),
        );
        let expected: &[u8] = b"\x03www\x07example\x03com\x00\
            \x00\x2f\x00\x01\x00\x00\x01\x2c\x00\x15\
            \x04Host\x07Example\x03COM\x00\x00\x01\x40";
        assert_eq!(records(&out), expected);

        let out = signed(
            "WWW.Example.COM",
            &[RData::Ns(name("Host.Example.COM"))],
            &rrsig(RecordType::NS, 3, 300),
        );
        assert!(out.ends_with(b"\x00\x12\x04host\x07example\x03com\x00"));
    }

    /// Two payloads with one canonical form are one record (RFC 4034 section 6.3), and two that
    /// differ in one more octet are two.
    #[test]
    fn a_duplicate_is_signed_once() {
        let lower = opaque(AFSDB, b"\x00\x01\x02db\x00");
        let upper = opaque(AFSDB, b"\x00\x01\x02DB\x00");
        let other = opaque(AFSDB, b"\x00\x02\x02DB\x00");
        let rrsig = rrsig(AFSDB, 2, 0);
        let head = b"\x07example\x03com\x00\x00\x12\x00\x01\x00\x00\x00\x00\x00\x06";
        let one = [head, &b"\x00\x01\x02db\x00"[..]].concat();
        let two = [&one[..], head, b"\x00\x02\x02db\x00"].concat();

        let out = signed("example.com", &[upper.clone(), lower.clone()], &rrsig);
        assert_eq!(records(&out), one);
        let out = signed("example.com", &[other, lower, upper], &rrsig);
        assert_eq!(records(&out), two);
    }

    /// The payloads sort as unsigned octets, and the end of one sorts before a zero octet. The data of
    /// an unknown type keeps its case, also where it looks like a name (RFC 3597 section 7).
    #[test]
    fn unknown_data_sorts_by_octet_and_keeps_its_case() {
        let sorted: [&[u8]; 7] = [
            b"",
            b"\x02DB",
            b"\x02DB\x00",
            b"\x02Db\x00",
            b"\x02db\x00",
            b"\x7f",
            b"\x80",
        ];
        let rdata: Vec<_> = [6, 2, 0, 5, 4, 1, 3]
            .iter()
            .map(|&at| opaque(PRIVATE, sorted[at]))
            .collect();
        let out = signed("example.com", &rdata, &rrsig(PRIVATE, 2, 0));
        let mut expected = Vec::new();
        for data in sorted {
            expected.extend_from_slice(b"\x07example\x03com\x00\xff\x00\x00\x01\x00\x00\x00\x00");
            expected.extend_from_slice(&[0, u8::try_from(data.len()).unwrap()]);
            expected.extend_from_slice(data);
        }
        assert_eq!(records(&out), expected);
    }

    /// The length field holds 65535 octets, and a longer payload has no signed form.
    #[test]
    fn a_payload_past_the_length_field_is_refused() {
        let data = vec![0xAB; 65536];
        let out = signed(
            "example.com",
            &[opaque(PRIVATE, &data[..65535])],
            &rrsig(PRIVATE, 2, 0),
        );
        assert_eq!(records(&out)[21..23], [0xFF, 0xFF]);
        assert_eq!(records(&out).len(), 23 + 65535);

        let owner = name("example.com");
        let set = CanonicalSet::new(&owner, Class::IN, PRIVATE, &[opaque(PRIVATE, &data)]);
        assert_eq!(set.unwrap_err(), ProtoError::RdataTooLong { len: 65536 });
    }

    /// Each record holds the original TTL of the signature as the signer wrote it, also with its high
    /// bit set.
    #[test]
    fn the_original_ttl_is_written_raw() {
        let out = signed(
            "example.com",
            &[address(1)],
            &rrsig(RecordType::A, 2, 0x8000_0001),
        );
        assert_eq!(out[4..8], [0x80, 0, 0, 1]);
        assert_eq!(records(&out)[17..21], [0x80, 0, 0, 1]);
    }

    /// Each record holds the class of the set.
    #[test]
    fn the_class_of_the_set_is_written() {
        let owner = name("example.com");
        let rdata = [opaque(PRIVATE, b"x")];
        let set = CanonicalSet::new(&owner, Class::CH, PRIVATE, &rdata).unwrap();
        let mut out = Vec::new();
        set.write_signed_data(&rrsig(PRIVATE, 2, 0), &mut out)
            .unwrap();
        let expected: &[u8] = b"\x07example\x03com\x00\xff\x00\x00\x03\x00\x00\x00\x00\x00\x01x";
        assert_eq!(records(&out), expected);
    }

    /// A set of no record or of two types has no octets to sign.
    #[test]
    fn an_empty_or_mixed_set_is_refused() {
        let owner = name("example.com");
        let (rtype, found) = (RecordType::MX, RecordType::A);
        let empty = CanonicalSet::new(&owner, Class::IN, rtype, []);
        assert_eq!(empty.unwrap_err(), ProtoError::EmptySet { rtype });
        let mail = RData::Mx {
            preference: 1,
            exchange: name("example.com"),
        };
        let mixed = CanonicalSet::new(&owner, Class::IN, rtype, &[mail, address(1)]);
        assert_eq!(mixed.unwrap_err(), ProtoError::MixedSet { rtype, found });
    }

    /// A signature of another type, by a zone that does not hold the owner, or with a label count
    /// outside the range from the signer to the owner is refused, and the caller's buffer stays as it
    /// was.
    #[test]
    fn a_signature_that_does_not_fit_the_set_is_refused() {
        let owner = name("*.example.com");
        let rdata = [address(1)];
        let set = CanonicalSet::new(&owner, Class::IN, RecordType::A, &rdata).unwrap();
        let mut out = b"before".to_vec();
        assert_eq!(
            set.write_signed_data(&rrsig(RecordType::MX, 2, 0), &mut out),
            Err(ProtoError::SignatureOfAnotherType {
                rtype: RecordType::A,
                covered: RecordType::MX,
            })
        );
        assert_eq!(
            set.write_signed_data(&rrsig(RecordType::A, 3, 0), &mut out),
            Err(ProtoError::SignatureLabels {
                labels: 3,
                owner: 2,
            })
        );
        let elsewhere = rrsig(RecordType::A, 2, 0).with_signer_name(name("ample.com"));
        assert_eq!(
            set.write_signed_data(&elsewhere, &mut out),
            Err(ProtoError::SignatureOutsideZone)
        );
        let below = rrsig(RecordType::A, 2, 0).with_signer_name(name("a.example.com"));
        assert_eq!(
            set.write_signed_data(&below, &mut out),
            Err(ProtoError::SignatureOutsideZone)
        );
        assert_eq!(
            set.write_signed_data(&rrsig(RecordType::A, 1, 0), &mut out),
            Err(ProtoError::SignatureLabelsAboveZone {
                labels: 1,
                signer: 2,
            })
        );
        assert_eq!(out, b"before");
    }
}
