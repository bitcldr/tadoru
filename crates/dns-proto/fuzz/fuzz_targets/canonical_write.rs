//! Fuzz the canonical form of a payload, the bytes a DNSSEC signature covers.
//!
//! The first two bytes of each input choose the record type, and the rest is the payload. Checks
//! the properties of `docs/07-dnssec-validation/02-signature-validation.md`:
//! - writing the canonical form never panics, for any type and any payload;
//! - the canonical form of a parsed canonical form is the same bytes, so the form is stable;
//! - two payloads that differ only in the case of a listed name write the same bytes;
//! - the canonical form is the plain form of the payload with its names in lowercase, and a type
//!   off the list writes its bytes as they arrived. Without this, a writer that wrote zeros, or
//!   uppercase, passes the two properties above.

#![no_main]

use dns_proto::{Name, RData, RecordType, Soa};
use libfuzzer_sys::fuzz_target;

/// The types whose opaque payloads fold their names: the legacy types of RFC 3597 section 4, A6,
/// and a DNAME whose payload is not one name, which stays opaque. Every other opaque type
/// writes its bytes as they arrived.
const LISTED_OPAQUE: [u16; 10] = [17, 18, 21, 24, 26, 30, 35, 36, 38, 39];

fuzz_target!(|data: &[u8]| {
    let (control, payload) = if data.len() >= 2 {
        (&data[..2], &data[2..])
    } else {
        (&[0u8, 0][..], data)
    };
    let rtype = RecordType::new(u16::from_be_bytes([control[0], control[1]]));
    let Ok(rdata) = RData::parse(payload, rtype, 0..payload.len()) else {
        return;
    };

    let mut first = Vec::new();
    if rdata.write_canonical(&mut first).is_err() {
        assert!(first.is_empty(), "an error leaves the buffer as it was");
        return;
    }

    let again = RData::parse(&first, rtype, 0..first.len())
        .expect("a canonical form parses as its own type");
    let mut second = Vec::new();
    again
        .write_canonical(&mut second)
        .expect("a canonical form writes again");
    assert_eq!(first, second, "the canonical form is not stable");

    match (&rdata, recased(&rdata, u8::to_ascii_lowercase)) {
        (_, Some(lower)) => {
            let mut plain = Vec::new();
            lower.write(&mut plain);
            assert_eq!(
                first, plain,
                "the canonical form is not the payload in lowercase"
            );
        }
        (RData::Unknown(unknown), None) if !LISTED_OPAQUE.contains(&rtype.value()) => {
            assert_eq!(
                first,
                unknown.data(),
                "a type off the list changed its bytes"
            );
        }
        _ => {}
    }

    if let Some(shouted) = recased(&rdata, u8::to_ascii_uppercase) {
        let mut loud = Vec::new();
        shouted
            .write_canonical(&mut loud)
            .expect("the same payload in another case");
        assert_eq!(
            first, loud,
            "the case of a listed name changed the canonical form"
        );
    }
});

/// The name with `case` applied to each byte. A length byte is 63 at most, so neither case changes
/// it.
fn recase(name: &Name<'_>, case: fn(&u8) -> u8) -> Name<'static> {
    let wire: Vec<u8> = name.wire().iter().map(case).collect();
    let (name, _) = Name::parse(&wire, 0).expect("the same name in another case");
    name.into_owned()
}

/// The same payload with `case` applied to each listed name of a typed variant, and a typed variant
/// with no name as it is. `None` for an opaque payload, whose names this cannot reach. The unit
/// tests hold those.
fn recased(rdata: &RData<'_>, case: fn(&u8) -> u8) -> Option<RData<'static>> {
    let name = |name: &Name<'_>| recase(name, case);
    Some(match rdata {
        RData::Ns(target) => RData::Ns(name(target)),
        RData::Cname(target) => RData::Cname(name(target)),
        RData::Ptr(target) => RData::Ptr(name(target)),
        RData::Dname(target) => RData::Dname(name(target)),
        RData::Soa(soa) => RData::Soa(Soa {
            mname: name(&soa.mname),
            rname: name(&soa.rname),
            ..soa.clone().into_owned()
        }),
        RData::Mx {
            preference,
            exchange,
        } => RData::Mx {
            preference: *preference,
            exchange: name(exchange),
        },
        RData::Minfo { rmailbx, emailbx } => RData::Minfo {
            rmailbx: name(rmailbx),
            emailbx: name(emailbx),
        },
        RData::Srv {
            priority,
            weight,
            port,
            target,
        } => RData::Srv {
            priority: *priority,
            weight: *weight,
            port: *port,
            target: name(target),
        },
        RData::MailName(mail) => RData::MailName(
            dns_proto::MailName::new(mail.record_type(), name(mail.name()))
                .expect("the same mail type"),
        ),
        RData::Rrsig(rrsig) => RData::Rrsig(
            rrsig
                .clone()
                .into_owned()
                .with_signer_name(name(rrsig.signer_name())),
        ),
        RData::Rp(rp) => RData::Rp(dns_proto::Rp {
            mailbox: name(&rp.mailbox),
            text: name(&rp.text),
        }),
        RData::Naptr(naptr) => RData::Naptr(
            naptr
                .clone()
                .into_owned()
                .with_replacement(name(naptr.replacement())),
        ),
        RData::Unknown(_) => return None,
        // No name, or a name that the canonical form keeps: NSEC, which RFC 6840 section 5.1 took
        // off the list. Named one by one rather than by a wildcard, so a variant added to `RData`
        // fails to compile here until it says which kind it is. Review found RP falling through
        // a wildcard, which held its names to their original case.
        RData::A(_)
        | RData::Aaaa(_)
        | RData::Txt(_)
        | RData::Dnskey(_)
        | RData::Ds(_)
        | RData::Nsec(_)
        | RData::Nsec3(_)
        | RData::Nsec3Param(_)
        | RData::Dhcid(_)
        | RData::Hinfo(_)
        | RData::Apl(_)
        | RData::Caa(_)
        | RData::Tlsa(_)
        | RData::Sshfp(_)
        | RData::Svcb(_)
        | RData::Https(_)
        | RData::Uri(_) => rdata.clone().into_owned(),
    })
}
