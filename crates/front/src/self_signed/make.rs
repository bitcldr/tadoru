//! A new certificate of the node: its dates from the clock gate, the key it keeps, the reason for
//! it, and its fingerprints.
//!
//! While the gate does not trust the clock, the dates start at the floor, and the subject carries
//! [`acme::der::FLOOR_MARK`]. Once the gate trusts the clock, the leaf with the mark is made again
//! with the dates of the clock. A renewal comes 30 days before the end, and only where its new end
//! is later than the old one: with a clock that the gate does not trust, the floor dates cannot
//! move, so the leaf stays and the health says why.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::pki_types::pem::PemObject as _;
use sha2::{Digest as _, Sha256};

use super::names::Names;
use crate::certificates;

/// How long a certificate of the node is valid: 397 days, the most that a browser takes for one
/// of a public authority.
pub(crate) const VALIDITY: Duration = Duration::from_secs(397 * 24 * 60 * 60);

/// How long before its end the server makes a new certificate.
pub(crate) const RENEW_BEFORE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// The dates of a new certificate, in seconds since 1970, and whether they come from the floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Dates {
    pub(crate) not_before: i64,
    pub(crate) not_after: i64,
    pub(crate) from_floor: bool,
}

impl Dates {
    /// The dates of a certificate made at `wall` by the system clock and `now` by the monotonic
    /// one: from the wall clock where the gate trusts it (`Synchronized` or `Assumed`), and from
    /// the floor of the gate otherwise.
    pub(crate) fn at(gate: &tadoru_core::ClockGate, wall: SystemTime, now: Instant) -> Self {
        let report = gate.report(wall, now);
        let from_floor = report.clock.grace();
        let start = match from_floor {
            true => report.floor,
            false => wall,
        };
        let not_before = seconds(start);
        Self {
            not_before,
            not_after: not_before.saturating_add(seconds_of(VALIDITY)),
            from_floor,
        }
    }
}

/// What the store's leaf says, for the choice of a new one.
#[derive(Debug, Clone)]
pub(crate) struct Leaf {
    /// Its names, or `None` where they do not read as names of the node.
    pub(crate) names: Option<Names>,
    pub(crate) not_after: i64,
    /// Whether its subject carries [`acme::der::FLOOR_MARK`].
    pub(crate) from_floor: bool,
    pub(crate) fingerprints: tadoru_core::Fingerprints,
}

impl Leaf {
    /// Read the leaf `der` with `x509-parser`. A leaf that does not parse gives fixed words.
    pub(crate) fn read(der: &[u8]) -> Result<Self, String> {
        let (_, parsed) = x509_parser::parse_x509_certificate(der)
            .map_err(|_| String::from(certificates::LEAF_UNPARSED))?;
        let from_floor = parsed
            .subject()
            .iter_organizational_unit()
            .any(|unit| unit.as_str() == Ok(acme::der::FLOOR_MARK));
        Ok(Self {
            names: Names::of_leaf(der),
            not_after: parsed.validity().not_after.timestamp(),
            from_floor,
            fingerprints: tadoru_core::Fingerprints {
                certificate: Sha256::digest(der).into(),
                public_key: Sha256::digest(parsed.tbs_certificate.subject_pki.raw).into(),
            },
        })
    }
}

/// Why the server makes a new certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Due {
    /// No certificate serves.
    First,
    /// The names of the leaf that serves differ from those of the revision.
    Names,
    /// The leaf that serves has the dates of the floor, and the gate trusts the clock now.
    Clock,
    /// The leaf that serves ends within 30 days, and a new one ends later.
    End,
}

impl Due {
    /// The words of the log line of a new certificate.
    pub(crate) fn words(self) -> &'static str {
        match self {
            Self::First => "the first one",
            Self::Names => "the names changed",
            Self::Clock => "the clock is now trusted",
            Self::End => "the old one ends within 30 days",
        }
    }
}

/// What to do about the leaf that serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Make a new certificate, for this reason.
    Make(Due),
    /// The leaf ends at `ends`, within 30 days or before now, and no new one can end later until
    /// the gate trusts the clock.
    Blocked { ends: i64 },
    /// The leaf serves as it is.
    Fine,
}

/// The verdict on `serving`, the leaf that serves, for the names `wanted`, with `dates`, the
/// dates that a new certificate gets now, at `now`, the later of the wall clock and the floor,
/// in seconds since 1970.
pub(crate) fn verdict(serving: Option<&Leaf>, wanted: &Names, dates: &Dates, now: i64) -> Verdict {
    let Some(leaf) = serving else {
        return Verdict::Make(Due::First);
    };
    if leaf.names.as_ref() != Some(wanted) {
        return Verdict::Make(Due::Names);
    }
    if leaf.from_floor && !dates.from_floor {
        return Verdict::Make(Due::Clock);
    }
    if now >= leaf.not_after.saturating_sub(seconds_of(RENEW_BEFORE)) {
        return match dates.not_after > leaf.not_after {
            true => Verdict::Make(Due::End),
            false => Verdict::Blocked {
                ends: leaf.not_after,
            },
        };
    }
    Verdict::Fine
}

/// A certificate made and judged, not yet stored.
#[derive(Debug)]
pub(crate) struct Made {
    /// The key, PKCS #8 PEM, as the store writes it.
    pub(crate) key: zeroize::Zeroizing<Vec<u8>>,
    /// The certificate, PEM.
    pub(crate) chain: Vec<u8>,
    /// The key and the chain as the TLS listeners take them, judged as every source is.
    pub(crate) loaded: certificates::Loaded,
    pub(crate) leaf: Leaf,
}

/// Make the certificate of `names` with `dates`, signed by `key` where it is given, the PKCS #8
/// PEM of the certificate that serves, so a renewal keeps it, and by a new key otherwise.
pub(crate) fn make(names: &Names, key: Option<&[u8]>, dates: &Dates) -> Result<Made, String> {
    let (signer, pkcs8) = match key {
        Some(pem) => {
            let der = PrivatePkcs8KeyDer::from_pem_slice(pem).map_err(|error| {
                format!(
                    "the key of the certificate is not PKCS #8 PEM: {}",
                    certificates::pem_fault(&error)
                )
            })?;
            let pkcs8 = zeroize::Zeroizing::new(der.secret_pkcs8_der().to_vec());
            let signer =
                acme::der::CertificateKey::from_pkcs8(&pkcs8).map_err(|error| error.to_string())?;
            (signer, pkcs8)
        }
        None => {
            let (signer, pkcs8) =
                acme::der::CertificateKey::generate().map_err(|error| error.to_string())?;
            (signer, zeroize::Zeroizing::new(pkcs8))
        }
    };
    let der = acme::der::node_certificate(
        &signer,
        &acme::der::NodeCertificate {
            dns: &names.dns(),
            ips: &names.ips(),
            not_before: dates.not_before,
            not_after: dates.not_after,
            from_floor: dates.from_floor,
        },
    )
    .map_err(|error| error.to_string())?;
    let chain = pem("CERTIFICATE", &der);
    let loaded = certificates::issued(&chain, &pkcs8)?;
    Ok(Made {
        key: zeroize::Zeroizing::new(pem("PRIVATE KEY", &pkcs8)),
        chain,
        loaded,
        leaf: Leaf::read(&der)?,
    })
}

/// `der` as PEM with `label`: base64 in lines of 64 (RFC 7468 section 2).
pub(crate) fn pem(label: &str, der: &[u8]) -> Vec<u8> {
    use base64::Engine as _;
    let text = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in text.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(line));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out.into_bytes()
}

/// `time` in whole seconds since 1970, and 0 for a time before.
pub(crate) fn seconds(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH).map_or(0, seconds_of)
}

fn seconds_of(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const FLOOR: u64 = 1_788_000_000;
    const DAY: i64 = 24 * 60 * 60;

    fn floor() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(FLOOR)
    }

    /// A gate with a grace window of an hour from `started`.
    fn gate(started: Instant) -> tadoru_core::ClockGate {
        tadoru_core::ClockGate::new(floor(), started, Duration::from_secs(3600))
    }

    fn names() -> Names {
        Names::of_parts(
            Some("dns.example.net"),
            [std::net::IpAddr::from([192, 0, 2, 1])],
        )
    }

    /// The dates come from the floor while the gate does not trust the clock, `Wrong` or
    /// `Unconfirmed`, and from the clock once it does, `Synchronized` or `Assumed`. Break: the wall
    /// clock always, or the floor always.
    #[test]
    fn the_dates_follow_the_trust_of_the_gate() {
        let started = Instant::now();
        let later = floor() + Duration::from_secs(5_000_000);
        let wrong = Dates::at(&gate(started), floor() - Duration::from_secs(1), started);
        let unconfirmed = Dates::at(&gate(started), later, started);
        for dates in [wrong, unconfirmed] {
            assert_eq!(dates.not_before, i64::try_from(FLOOR).unwrap());
            assert!(dates.from_floor);
        }
        let witnessed = gate(started);
        witnessed.witness();
        let assumed = gate(started);
        let after = started + Duration::from_secs(3601);
        for dates in [
            Dates::at(&witnessed, later, started),
            Dates::at(&assumed, later, after),
        ] {
            assert_eq!(dates.not_before, seconds(later));
            assert!(!dates.from_floor);
            assert_eq!(dates.not_after - dates.not_before, 397 * DAY);
        }
    }

    fn leaf(names: Names, not_after: i64, from_floor: bool) -> Leaf {
        Leaf {
            names: Some(names),
            not_after,
            from_floor,
            fingerprints: tadoru_core::Fingerprints {
                certificate: [0; 32],
                public_key: [0; 32],
            },
        }
    }

    /// Each reason at its boundary: `End` from 30 days before the end and not a second before it,
    /// `Clock` only with a leaf of the floor and dates that are not, `Names` and `First`, and
    /// `Blocked` where the new end is not later. Break: `>` for `>=`, `Clock`
    /// with no check of the trust, or `End` with no check that the end moves.
    #[test]
    fn each_reason_at_its_boundary() {
        let end = 2_000_000_000;
        let trusted = Dates {
            not_before: end - 29 * DAY,
            not_after: end - 29 * DAY + 397 * DAY,
            from_floor: false,
        };
        let renew = end - 30 * DAY;
        let fine = leaf(names(), end, false);
        assert_eq!(
            verdict(None, &names(), &trusted, 0),
            Verdict::Make(Due::First)
        );
        assert_eq!(
            verdict(Some(&fine), &names(), &trusted, renew - 1),
            Verdict::Fine
        );
        assert_eq!(
            verdict(Some(&fine), &names(), &trusted, renew),
            Verdict::Make(Due::End)
        );
        let other = Names::of_parts(None, []);
        assert_eq!(
            verdict(Some(&fine), &other, &trusted, 0),
            Verdict::Make(Due::Names)
        );
        let floored = leaf(names(), end, true);
        assert_eq!(
            verdict(Some(&floored), &names(), &trusted, 0),
            Verdict::Make(Due::Clock)
        );
        let untrusted = Dates {
            not_before: end - 397 * DAY,
            not_after: end,
            from_floor: true,
        };
        assert_eq!(
            verdict(Some(&floored), &names(), &untrusted, 0),
            Verdict::Fine
        );
        for now in [renew, end, end + 100 * DAY] {
            assert_eq!(
                verdict(Some(&floored), &names(), &untrusted, now),
                Verdict::Blocked { ends: end },
                "a floor leaf cannot be made to end later with the floor dates"
            );
        }
        // A trusted clock that reads the floor makes a leaf with no mark, so the reason ends.
        let at_floor = Dates {
            from_floor: false,
            ..untrusted
        };
        assert_eq!(
            verdict(Some(&floored), &names(), &at_floor, 0),
            Verdict::Make(Due::Clock)
        );
        assert_eq!(
            verdict(Some(&leaf(names(), end, false)), &names(), &at_floor, 0),
            Verdict::Fine
        );
        let words: std::collections::BTreeSet<_> = [Due::First, Due::Names, Due::Clock, Due::End]
            .into_iter()
            .map(Due::words)
            .collect();
        assert_eq!(words.len(), 4, "each reason has its own words in the log");
    }

    /// A made certificate carries the names, the dates and the mark it was given, keeps a given
    /// key, and its fingerprints are SHA-256 of the leaf and of its `SubjectPublicKeyInfo`,
    /// computed apart here. Break: a new key in `make`, or the fingerprint of the PEM.
    #[test]
    fn a_made_certificate_keeps_its_key_and_its_fingerprints_hold() {
        let started = Instant::now();
        let dates = Dates::at(&gate(started), floor() + Duration::from_secs(10), started);
        let first = make(&names(), None, &dates).unwrap();
        assert!(first.leaf.from_floor);
        assert_eq!(first.leaf.names, Some(names()));
        let witnessed = gate(started);
        witnessed.witness();
        let trusted = Dates::at(&witnessed, floor() + Duration::from_secs(10), started);
        let second = make(&names(), Some(&first.key), &trusted).unwrap();
        assert!(!second.leaf.from_floor);
        assert_eq!(
            second.leaf.fingerprints.public_key, first.leaf.fingerprints.public_key,
            "a renewal keeps the key"
        );
        assert_ne!(
            second.leaf.fingerprints.certificate,
            first.leaf.fingerprints.certificate
        );
        let der = second.loaded.leaf();
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).unwrap();
        assert_eq!(
            second.leaf.fingerprints.certificate,
            <[u8; 32]>::from(Sha256::digest(der.as_ref()))
        );
        assert_eq!(
            second.leaf.fingerprints.public_key,
            <[u8; 32]>::from(Sha256::digest(parsed.public_key().raw))
        );
        assert_eq!(parsed.validity().not_before.timestamp(), trusted.not_before);
        // The store reads the PEM that it writes.
        let key = PrivatePkcs8KeyDer::from_pem_slice(&second.key).unwrap();
        certificates::issued(&second.chain, key.secret_pkcs8_der()).unwrap();
    }

    /// A key of the store that does not read is refused in fixed words, with no byte of it in any form.
    /// Break: the words of the PEM parser in `make`.
    #[test]
    fn a_key_that_does_not_read_is_refused_without_its_bytes() {
        let started = Instant::now();
        let dates = Dates::at(&gate(started), floor() + Duration::from_secs(10), started);
        for (damaged, fault) in certificates::tests::damaged() {
            let refused = make(&names(), Some(damaged.as_bytes()), &dates).unwrap_err();
            assert_eq!(
                refused,
                format!("the key of the certificate is not PKCS #8 PEM: {fault}")
            );
        }
    }

    /// A leaf that does not parse gives fixed words. Break: the words of the parser in `Leaf::read`.
    #[test]
    fn a_leaf_that_does_not_parse_gives_fixed_words() {
        let refused = Leaf::read(certificates::tests::BODY.as_bytes()).unwrap_err();
        assert_eq!(refused, "the leaf does not parse as a certificate");
    }
}
