//! The canonical form and the canonical order of RFC 4034 section 6.
//!
//! A signature is over bytes, so the signer and the validator must write a record the same way.
//! Section 6 says how: every name in full, every ASCII letter of the owner and of some payload
//! names in lowercase, and the records of a set in one order. This is wire format with no crypto,
//! so it lives here. [`CanonicalSet`](crate::CanonicalSet) puts the records of one set together, for
//! signing and for validation.

use core::cmp::Ordering;

use crate::error::ProtoError;
use crate::name::Name;
use crate::rdata::{RData, Reader, UnknownRdata, legacy_layout, walk_legacy};
use crate::record_type::RecordType;

impl Name<'_> {
    /// The name with every ASCII letter in lowercase, written in full (RFC 4034 section 6.2).
    ///
    /// The length bytes go through the same fold and come out as they went in. A label is at most
    /// 63 bytes long, and the fold changes only the bytes `A` to `Z`, 65 to 90.
    pub fn write_canonical(&self, out: &mut Vec<u8>) {
        out.extend(self.wire().iter().map(u8::to_ascii_lowercase));
    }

    /// The canonical order of RFC 4034 section 6.1.
    ///
    /// The labels are compared from the right, each one as a string of bytes with its ASCII letters
    /// in lowercase. A label that is a prefix of another sorts first, and so does a name whose labels
    /// are the rightmost labels of another. Two names are `Equal` exactly where `==` says they are
    /// the same name. No allocation for bytes that read as labels, which
    /// the bytes of every `Name` do: the label starts sit in an array on the stack.
    pub fn canonical_cmp(&self, other: &Name<'_>) -> Ordering {
        let fold = |wire: &[u8]| wire.iter().map(u8::to_ascii_lowercase).collect::<Vec<u8>>();
        let (Some(mine), Some(theirs)) = (Starts::of(self.wire()), Starts::of(other.wire())) else {
            // A `Name` is validated when it is built, so its bytes always read as labels. Where
            // they do not, the folded bytes decide. That order is wrong for DNSSEC, but it agrees
            // with `==` still, and it cannot panic.
            return fold(self.wire()).cmp(&fold(other.wire()));
        };
        for (at, from) in mine.rightmost_first().zip(theirs.rightmost_first()) {
            let label = mine.label(at).iter().map(u8::to_ascii_lowercase);
            let against = theirs.label(from).iter().map(u8::to_ascii_lowercase);
            match label.cmp(against) {
                Ordering::Equal => {}
                unequal => return unequal,
            }
        }
        mine.count.cmp(&theirs.count)
    }
}

impl RData<'_> {
    /// The payload in canonical form (RFC 4034 section 6.2): every name in full, and the names of the
    /// listed types in lowercase.
    ///
    /// The list is the one RFC 6840 section 5.1 corrects. NS, CNAME, PTR, SOA, MX, MINFO, SRV, the
    /// mail types, the legacy types of RFC 3597 section 4, DNAME, A6 and RRSIG fold their names.
    /// NSEC and HINFO are off the list. A type off the list writes its bytes as they arrived (RFC
    /// 3597 section 7). DNSKEY and DS hold no name.
    ///
    /// An error where a payload on the list does not read by its layout. The check then reports the
    /// signature as malformed rather than guessing. On an error, `out` is as it was.
    pub fn write_canonical(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        match self {
            Self::A(address) => out.extend_from_slice(&address.octets()),
            Self::Aaaa(address) => out.extend_from_slice(&address.octets()),
            // DNAME folds its target: it is on the list of RFC 4034 section 6.2, which RFC 6840
            // section 5.1 keeps.
            Self::Ns(name) | Self::Cname(name) | Self::Ptr(name) | Self::Dname(name) => {
                name.write_canonical(out)
            }
            Self::Soa(soa) => {
                soa.mname.write_canonical(out);
                soa.rname.write_canonical(out);
                for field in [
                    soa.serial.value(),
                    soa.refresh,
                    soa.retry,
                    soa.expire,
                    soa.minimum,
                ] {
                    out.extend_from_slice(&field.to_be_bytes());
                }
            }
            Self::Mx {
                preference,
                exchange,
            } => {
                out.extend_from_slice(&preference.to_be_bytes());
                exchange.write_canonical(out);
            }
            Self::Txt(txt) => out.extend_from_slice(txt.as_bytes()),
            Self::MailName(mail) => mail.name().write_canonical(out),
            Self::Minfo { rmailbx, emailbx } => {
                rmailbx.write_canonical(out);
                emailbx.write_canonical(out);
            }
            Self::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                for field in [priority, weight, port] {
                    out.extend_from_slice(&field.to_be_bytes());
                }
                target.write_canonical(out);
            }
            Self::Dnskey(key) => key.write(out),
            Self::Rrsig(rrsig) => rrsig.write_canonical(out),
            Self::Ds(ds) => ds.write(out),
            // The Next Domain Name keeps its case: RFC 6840 section 5.1 took NSEC off the list.
            Self::Nsec(nsec) => nsec.write(out),
            Self::Nsec3(nsec3) => nsec3.write(out),
            Self::Nsec3Param(param) => param.write(out),
            Self::Dhcid(dhcid) => out.extend_from_slice(dhcid.data()),
            // The target of SVCB and HTTPS is off the list of RFC 4034 section 6.2, so it keeps its
            // case, as it did while the types had no variant. ZONEMD holds no name, so its canonical
            // data is its octets as they came, as while it had no variant.
            Self::Hinfo(_)
            | Self::Apl(_)
            | Self::Caa(_)
            | Self::Tlsa(_)
            | Self::Sshfp(_)
            | Self::Svcb(_)
            | Self::Https(_)
            | Self::Uri(_)
            | Self::Zonemd(_) => self.write(out),
            // RP folds both names: it is on the list of RFC 4034 section 6.2, which RFC 6840
            // section 5.1 keeps.
            Self::Rp(rp) => {
                rp.mailbox.write_canonical(out);
                rp.text.write_canonical(out);
            }
            // NAPTR folds its replacement, which is on the list of RFC 4034 section 6.2.
            Self::Naptr(naptr) => naptr.write(out, |name, out| name.write_canonical(out)),
            Self::Unknown(unknown) => {
                let start = out.len();
                if let Err(error) = write_unknown(unknown, out) {
                    out.truncate(start);
                    return Err(error);
                }
            }
        }
        Ok(())
    }
}

/// The opaque types whose names fold, besides the types of `legacy_layout`. `RData::parse` keeps a
/// DNAME opaque only where its payload is not one name, which then has no canonical form.
/// `Message::parse_keeping_classes` keeps a DNAME of a class other than IN opaque with its target
/// written out in full, which folds as the target of the typed DNAME does.
const DNAME: RecordType = RecordType::DNAME;
const A6: RecordType = RecordType::new(38);

/// An opaque payload in canonical form: read by its layout where the type is on the list, and as it
/// arrived otherwise. Each name is read from the payload alone, so a name must be in full.
fn write_unknown(unknown: &UnknownRdata<'_>, out: &mut Vec<u8>) -> Result<(), ProtoError> {
    let data = unknown.data();
    let rtype = unknown.record_type();
    if legacy_layout(rtype).is_none() && rtype != DNAME && rtype != A6 {
        out.extend_from_slice(data);
        return Ok(());
    }
    let mut reader = Reader::new(data, 0..data.len())?;
    match legacy_layout(rtype) {
        Some(layout) => walk_legacy(layout, &mut reader, out, |reader, out| {
            reader.full_name()?.write_canonical(out);
            Ok(())
        })?,
        None if rtype == DNAME => reader.full_name()?.write_canonical(out),
        // A6 (RFC 2874 section 3.1): a prefix length, the address bits the prefix leaves, and the
        // name of the prefix where there is one.
        None => {
            let prefix = reader.take(1)?[0];
            if prefix > 128 {
                return Err(ProtoError::A6PrefixTooLong { prefix });
            }
            out.push(prefix);
            out.extend_from_slice(reader.take(usize::from(128 - prefix).div_ceil(8))?);
            if prefix > 0 {
                reader.full_name()?.write_canonical(out);
            }
        }
    }
    reader.finish(0)
}

/// Where each label of one name starts, so the labels can be read from the right.
///
/// A name is at most 255 bytes, and each label takes two at least, so 127 starts hold any name.
struct Starts<'a> {
    wire: &'a [u8],
    at: [u8; 127],
    count: usize,
}

impl<'a> Starts<'a> {
    /// The starts of each label, or `None` where the bytes do not read as a name: a label runs
    /// past the end, the root byte is missing, or there are more labels than a name can hold.
    fn of(wire: &'a [u8]) -> Option<Self> {
        let mut starts = Self {
            wire,
            at: [0; 127],
            count: 0,
        };
        let mut pos = 0;
        loop {
            let length = usize::from(*wire.get(pos)?);
            if length == 0 {
                return (pos + 1 == wire.len()).then_some(starts);
            }
            if pos + 1 + length > wire.len() {
                return None;
            }
            *starts.at.get_mut(starts.count)? = u8::try_from(pos).ok()?;
            starts.count += 1;
            pos += 1 + length;
        }
    }

    /// The label starts, the rightmost label first.
    fn rightmost_first(&self) -> impl Iterator<Item = usize> + '_ {
        self.at[..self.count]
            .iter()
            .rev()
            .map(|&start| usize::from(start))
    }

    /// The label at `start`, without its length byte. `of` proved that every label fits.
    fn label(&self, start: usize) -> &'a [u8] {
        let length = self
            .wire
            .get(start)
            .map_or(0, |&length| usize::from(length));
        self.wire
            .get(start + 1..start + 1 + length)
            .unwrap_or_default()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).expect("a name this test wrote")
    }

    /// The example order of RFC 4034 section 6.1, as the RFC prints it.
    const ORDER: [&str; 9] = [
        "example",
        "a.example",
        "yljkjljk.a.example",
        "Z.a.example",
        "zABC.a.EXAMPLE",
        "z.example",
        "\\001.z.example",
        "*.z.example",
        "\\200.z.example",
    ];

    #[test]
    fn the_example_order_of_rfc_4034() {
        let names: Vec<Name<'static>> = ORDER.iter().map(|text| name(text)).collect();
        for (i, one) in names.iter().enumerate() {
            for (j, other) in names.iter().enumerate() {
                assert_eq!(one.canonical_cmp(other), i.cmp(&j), "{one} against {other}");
            }
        }
        let mut shuffled = names.clone();
        shuffled.reverse();
        shuffled.sort_by(Name::canonical_cmp);
        assert!(shuffled.iter().zip(&names).all(|(a, b)| a.eq_exact(b)));
    }

    /// The order agrees with equality: `Equal` exactly where `==` holds, whatever the case.
    #[test]
    fn the_order_agrees_with_equality() {
        let pairs = [
            ("Example.COM", "example.com", true),
            ("example.com", "example.com.", true),
            ("a.example.com", "example.com", false),
            ("example.com", "example.org", false),
            (".", ".", true),
            ("ab.example", "a.example", false),
        ];
        for (one, other, same) in pairs {
            let (one, other) = (name(one), name(other));
            assert_eq!(
                one.canonical_cmp(&other) == Ordering::Equal,
                same,
                "{one} {other}"
            );
            assert_eq!(one == other, same);
        }
    }

    /// The root sorts before every other name, and a name before the names below it.
    #[test]
    fn a_name_sorts_before_the_names_below_it() {
        assert_eq!(name(".").canonical_cmp(&name("com")), Ordering::Less);
        assert_eq!(name("com").canonical_cmp(&name("a.com")), Ordering::Less);
        assert_eq!(
            name("b.com").canonical_cmp(&name("a.a.com")),
            Ordering::Greater
        );
    }

    /// Only the letters fold. A byte above the ASCII range compares as it is, so `\200` sorts after
    /// `z`. The bytes `[` and `_` sit between the two cases. Unfolded, `_` sorts after `A`. Folded,
    /// `A` is `a`, and `_` sorts before it.
    #[test]
    fn only_ascii_letters_fold() {
        assert_eq!(name("\\200").canonical_cmp(&name("z")), Ordering::Greater);
        assert_eq!(name("_tcp").canonical_cmp(&name("A")), Ordering::Less);
        assert_eq!(name("[").canonical_cmp(&name("Z")), Ordering::Less);
        assert_eq!(name("\\065").canonical_cmp(&name("\\097")), Ordering::Equal);
        assert_eq!(
            name("\\192").canonical_cmp(&name("\\224")),
            Ordering::Less,
            "no fold above ASCII"
        );
    }

    /// Over the seeds of the `name_parse` fuzz target, the example names and a case variant of each,
    /// `Equal` holds exactly where `==` does, and the order is a total order: each pair compares
    /// the opposite way round.
    #[test]
    fn the_order_agrees_with_equality_over_the_seeds() {
        let seeds = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/seeds/name_parse");
        let mut names: Vec<Name<'static>> = std::fs::read_dir(seeds)
            .expect("the seed directory")
            .filter_map(|entry| std::fs::read(entry.ok()?.path()).ok())
            .filter_map(|bytes| Some(Name::parse(&bytes, 0).ok()?.0.into_owned()))
            .collect();
        assert!(!names.is_empty(), "no seed parsed");
        names.extend(ORDER.iter().map(|text| name(text)));
        let upper: Vec<Name<'static>> = names
            .iter()
            .map(|one| name(&one.to_string().to_ascii_uppercase()))
            .collect();
        names.extend(upper);
        for one in &names {
            for other in &names {
                let order = one.canonical_cmp(other);
                assert_eq!(
                    order == Ordering::Equal,
                    one == other,
                    "{one} against {other}"
                );
                assert_eq!(
                    order,
                    other.canonical_cmp(one).reverse(),
                    "{one} against {other}"
                );
            }
        }
    }

    /// Bytes that do not read as a name fall back to the folded bytes, which still agree with `==`.
    #[test]
    fn broken_bytes_read_as_no_labels() {
        assert!(Starts::of(b"\x03www\x00").is_some());
        assert!(Starts::of(b"\x05www\x00").is_none(), "a label past the end");
        assert!(Starts::of(b"\x03www").is_none(), "no root byte");
        assert!(
            Starts::of(b"\x03www\x00\x00").is_none(),
            "bytes after the root"
        );
        assert!(Starts::of(b"").is_none());
    }

    #[test]
    fn the_canonical_name_is_in_lowercase_and_in_full() {
        let mut out = Vec::new();
        name("WWW.Example.COM").write_canonical(&mut out);
        assert_eq!(out, b"\x03www\x07example\x03com\x00");
        out.clear();
        name("\\200Z.\\065").write_canonical(&mut out);
        assert_eq!(
            out, b"\x02\xc8z\x01a\x00",
            "a byte above ASCII stays as it is"
        );
    }

    fn canonical(rdata: &RData<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        rdata
            .write_canonical(&mut out)
            .expect("a payload that reads by its layout");
        out
    }

    fn opaque(rtype: u16, data: &[u8]) -> RData<'_> {
        RData::Unknown(UnknownRdata::new(RecordType::new(rtype), data).expect("an opaque type"))
    }

    /// A DNAME as the parser reads it: typed where the payload is one name, and opaque
    /// otherwise. Only the parser makes an opaque DNAME, so the test reads one off the wire.
    fn dname(data: &[u8]) -> RData<'static> {
        let mut bytes = vec![0];
        bytes.extend_from_slice(&RecordType::DNAME.value().to_be_bytes());
        bytes.extend_from_slice(&[0, 1, 0, 0, 1, 44]);
        let length = u16::try_from(data.len()).expect("a payload this test wrote");
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(data);
        let (record, _) = crate::Record::parse(&bytes, 0).expect("a record this test wrote");
        record.rdata.into_owned()
    }

    fn wire(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        name(text).write(&mut out);
        out
    }

    /// The typed variants with a name write the same bytes in either case, in lowercase.
    #[test]
    fn the_listed_typed_names_fold() {
        let pairs = [
            (
                RData::Mx {
                    preference: 10,
                    exchange: name("MAIL.Example.COM"),
                },
                RData::Mx {
                    preference: 10,
                    exchange: name("mail.example.com"),
                },
            ),
            (
                RData::Srv {
                    priority: 1,
                    weight: 2,
                    port: 443,
                    target: name("WEB.EXAMPLE"),
                },
                RData::Srv {
                    priority: 1,
                    weight: 2,
                    port: 443,
                    target: name("web.example"),
                },
            ),
            (
                RData::Ns(name("NS1.Example")),
                RData::Ns(name("ns1.example")),
            ),
            (
                RData::Cname(name("CDN.Example")),
                RData::Cname(name("cdn.example")),
            ),
            (
                RData::Ptr(name("HOST.Example")),
                RData::Ptr(name("host.example")),
            ),
        ];
        for (upper, lower) in pairs {
            assert_eq!(canonical(&upper), canonical(&lower), "{upper}");
            let mut plain = Vec::new();
            lower.write(&mut plain);
            assert_eq!(
                canonical(&lower),
                plain,
                "{lower} in lowercase is its wire form"
            );
        }
    }

    #[test]
    fn an_soa_folds_both_names_and_keeps_its_numbers() {
        let soa = |mname: &str, rname: &str| {
            RData::Soa(crate::rdata::Soa {
                mname: name(mname),
                rname: name(rname),
                serial: crate::Serial::new(2_026_092_701),
                refresh: 7200,
                retry: 3600,
                expire: 1_209_600,
                minimum: 300,
            })
        };
        let upper = canonical(&soa("NS.Example", "Admin.Example"));
        assert_eq!(upper, canonical(&soa("ns.example", "admin.example")));
        assert!(upper.ends_with(&300u32.to_be_bytes()));
    }

    /// Each legacy type of RFC 3597 section 4 folds the names its layout holds, and keeps the rest.
    #[test]
    fn the_legacy_names_fold() {
        let join = |parts: &[&[u8]]| parts.concat();
        let cases: [(u16, Vec<u8>, Vec<u8>); 6] = [
            (
                18,
                join(&[&[0, 1], &wire("DB.Example")]),
                join(&[&[0, 1], &wire("db.example")]),
            ),
            (
                21,
                join(&[&[0, 2], &wire("RT.Example")]),
                join(&[&[0, 2], &wire("rt.example")]),
            ),
            (
                36,
                join(&[&[0, 3], &wire("KX.Example")]),
                join(&[&[0, 3], &wire("kx.example")]),
            ),
            (
                26,
                join(&[&[0, 4], &wire("A.Example"), &wire("B.Example")]),
                join(&[&[0, 4], &wire("a.example"), &wire("b.example")]),
            ),
            (
                24,
                join(&[&[7; 18], &wire("Signer.Example"), b"SIG"]),
                join(&[&[7; 18], &wire("signer.example"), b"SIG"]),
            ),
            (
                30,
                join(&[&wire("Next.Example"), &[0x40, 0x01]]),
                join(&[&wire("next.example"), &[0x40, 0x01]]),
            ),
        ];
        for (rtype, upper, lower) in cases {
            assert_eq!(canonical(&opaque(rtype, &upper)), lower, "type {rtype}");
        }
    }

    /// RP is on the list and folds its two names (RFC 4034 section 6.2), and it is typed now
    /// rather than read by its legacy layout.
    #[test]
    fn rp_folds_its_two_names() {
        let rp = RData::Rp(crate::Rp {
            mailbox: Name::from_text("Box.Example").unwrap(),
            text: Name::from_text("TXT.Example").unwrap(),
        });
        assert_eq!(
            canonical(&rp),
            [wire("box.example"), wire("txt.example")].concat()
        );
    }

    /// NAPTR is on the list and folds its replacement, and keeps the case of its strings (RFC 4034
    /// section 6.2). It is typed now rather than read by its legacy layout.
    #[test]
    fn naptr_folds_its_replacement_and_keeps_its_strings() {
        let naptr = crate::Naptr::new(
            1,
            2,
            b"U".to_vec(),
            b"E2U".to_vec(),
            Vec::new(),
            Name::from_text("Rep.Example").unwrap(),
        )
        .unwrap();
        assert_eq!(
            canonical(&RData::Naptr(naptr)),
            [&[0, 1, 0, 2][..], b"\x01U\x03E2U\x00", &wire("rep.example")].concat()
        );
    }

    /// The types off the list keep their bytes, whatever their case: TXT, HINFO (RFC 6840 section
    /// 5.1) and a type this crate knows nothing about.
    #[test]
    fn the_others_keep_their_bytes() {
        let text = crate::rdata::TxtData::new(b"\x05HeLLo").unwrap();
        assert_eq!(canonical(&RData::Txt(text)), b"\x05HeLLo");
        let hinfo = crate::Hinfo::new(b"PC1".to_vec(), b"LINUX".to_vec()).unwrap();
        assert_eq!(canonical(&RData::Hinfo(hinfo)), b"\x03PC1\x05LINUX");
        let private = wire("Upper.Case");
        assert_eq!(canonical(&opaque(65280, &private)), private);
    }

    /// DNAME and A6 have no layout in the parser, and the canonical writer reads both.
    #[test]
    fn dname_and_a6_fold_their_names() {
        assert_eq!(
            canonical(&dname(&wire("Target.Example"))),
            wire("target.example")
        );

        let whole = [&[0u8][..], &[0x20; 16]].concat();
        assert_eq!(
            canonical(&opaque(38, &whole)),
            whole,
            "a prefix of 0 bits has no name"
        );
        let upper = [&[64u8][..], &[0x20; 8], &wire("Prefix.Example")].concat();
        let lower = [&[64u8][..], &[0x20; 8], &wire("prefix.example")].concat();
        assert_eq!(canonical(&opaque(38, &upper)), lower);
        let odd = [&[65u8][..], &[0x20; 8], &wire("P.Example")].concat();
        assert_eq!(
            canonical(&opaque(38, &odd))[9..],
            wire("p.example")[..],
            "63 bits take 8 bytes"
        );
    }

    /// A payload that does not read by its layout is an error, and leaves the buffer as it was.
    #[test]
    fn a_payload_that_does_not_read_is_an_error() {
        let mut out = vec![0xEE];
        // A legacy payload that does not match its layout cannot be built: `UnknownRdata::new`
        // refuses it. DNAME and A6 have no layout there, so they are the payloads that reach here.
        let trailing = [&wire("a.example")[..], &[0]].concat();
        let broken = [
            dname(b"\x05ab"),
            opaque(38, &[129]),
            opaque(38, &[64, 0x20]),
            dname(&trailing),
        ];
        for rdata in broken.iter() {
            assert!(rdata.write_canonical(&mut out).is_err(), "{rdata:?}");
            assert_eq!(out, [0xEE], "the buffer is as it was");
        }
        assert_eq!(
            opaque(38, &[129]).write_canonical(&mut out),
            Err(ProtoError::A6PrefixTooLong { prefix: 129 })
        );
    }

    /// A pointer in a payload kept apart from its message aims at the payload itself. The A6 below
    /// points back at its own address byte, which is zero, and so reads the root: a name the sender
    /// never wrote. A DNAME with a pointer that does not read never parses, so none reaches here.
    #[test]
    fn a_pointer_in_a_kept_payload_is_refused() {
        let mut out = Vec::new();
        assert_eq!(
            opaque(38, &[120, 0x00, 0xC0, 0x01]).write_canonical(&mut out),
            Err(ProtoError::PointerInPayload { offset: 2 })
        );
        assert!(out.is_empty());
    }

    /// The mail types and MINFO fold their names. DNSKEY and DS hold none, and write as they are.
    #[test]
    fn every_other_variant_writes_its_exact_bytes() {
        let md = crate::MailName::new(RecordType::new(3), name("Mail.Example")).unwrap();
        assert_eq!(canonical(&RData::MailName(md)), wire("mail.example"));
        let minfo = RData::Minfo {
            rmailbx: name("List.Example"),
            emailbx: name("Errors.Example"),
        };
        assert_eq!(
            canonical(&minfo),
            [wire("list.example"), wire("errors.example")].concat()
        );

        let key = crate::Dnskey::new(
            crate::DnskeyFlags::new(0x0101),
            crate::Dnskey::PROTOCOL,
            crate::Algorithm::ED25519,
            vec![0xAB, 0xCD],
        );
        assert_eq!(
            canonical(&RData::Dnskey(key)),
            [0x01, 0x01, 3, 15, 0xAB, 0xCD]
        );
        let ds = crate::Ds::new(
            20326,
            crate::Algorithm::RSASHA256,
            crate::DigestType::SHA256,
            vec![0xEF],
        );
        assert_eq!(canonical(&RData::Ds(ds)), [0x4F, 0x66, 8, 2, 0xEF]);
        let address = RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(canonical(&address), [192, 0, 2, 1]);
    }

    /// The signed fields are the canonical payload less its signature.
    #[test]
    fn the_signed_fields_are_the_payload_less_the_signature() {
        let rrsig = crate::Rrsig::new(
            RecordType::A,
            crate::Algorithm::ED25519,
            2,
            300,
            2,
            1,
            7,
            name("Example.COM"),
            vec![0xAB; 8],
        );
        let mut fields = Vec::new();
        rrsig.write_signed_fields(&mut fields);
        let whole = canonical(&RData::Rrsig(rrsig));
        assert_eq!(fields, whole[..whole.len() - 8]);
        assert!(fields.ends_with(&wire("example.com")));
    }

    /// An RRSIG writes its Signer's Name in lowercase, and everything else as it is.
    #[test]
    fn an_rrsig_folds_its_signer() {
        let rrsig = |signer: &str| {
            RData::Rrsig(crate::Rrsig::new(
                RecordType::A,
                crate::Algorithm::ED25519,
                2,
                300,
                2,
                1,
                7,
                name(signer),
                vec![0xAB; 8],
            ))
        };
        let upper = canonical(&rrsig("Example.COM"));
        assert_eq!(upper, canonical(&rrsig("example.com")));
        let mut plain = Vec::new();
        rrsig("example.com").write(&mut plain);
        assert_eq!(upper, plain);
    }

    /// An NS target that arrived as a pointer writes in full.
    #[test]
    fn a_compressed_name_writes_in_full() {
        let mut message = wire("Example.COM");
        let at = message.len();
        message.extend_from_slice(b"\x03NS1\xC0\x00");
        let (target, _) = Name::parse(&message, at).unwrap();
        let out = canonical(&RData::Ns(target));
        assert_eq!(out, wire("ns1.example.com"));
    }

    /// The longest name there is: 127 labels of one byte and the root.
    #[test]
    fn the_longest_name_orders() {
        let long = vec!["a"; 127].join(".");
        let longer_label = format!("b.{}", vec!["a"; 126].join("."));
        assert_eq!(name(&long).canonical_cmp(&name(&long)), Ordering::Equal);
        assert_eq!(
            name(&long).canonical_cmp(&name(&longer_label)),
            Ordering::Less
        );
    }
}
