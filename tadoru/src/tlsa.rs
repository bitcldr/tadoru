//! `tadoru zone tlsa`: the TLSA record that matches a certificate (RFC 6698), so that nobody
//! computes the hash by hand.
//!
//! A wrong hash in a TLSA record makes a DANE client refuse the server, and the hash of the
//! SubjectPublicKeyInfo is easy to take over the wrong bytes. The command reads the PEM with the
//! reader the listeners use, finds the SubjectPublicKeyInfo with `x509-parser`, and hashes with
//! ring.

use dns_proto::{Name, RData, Tlsa};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

/// How a client uses the record, by the names of RFC 7218.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Usage {
    PkixTa,
    PkixEe,
    DaneTa,
    DaneEe,
}

/// What the data stands for: the whole certificate, or its SubjectPublicKeyInfo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Selector {
    Cert,
    Spki,
}

/// How the data is made: as it is, or as a hash of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Matching {
    Full,
    #[value(name = "sha2-256")]
    Sha256,
    #[value(name = "sha2-512")]
    Sha512,
}

/// The transport of the service, which names the second label of the owner (RFC 6698 section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Protocol {
    Tcp,
    Udp,
    Sctp,
}

/// What the command is asked for, besides the certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub usage: Usage,
    pub selector: Selector,
    pub matching: Matching,
    pub port: u16,
    pub protocol: Protocol,
    /// The host the record is for. Without it the owner is the two labels alone, which a zone
    /// file completes with its origin.
    pub name: Option<String>,
}

/// The first certificate of `pem`. A file that does not read is refused in fixed words, because the
/// words of a parser can hold a line of it, and a file named by mistake can be a private key.
///
/// The certificate is read here too, so bytes that are no certificate are refused rather than hashed.
pub fn certificate(pem: &[u8]) -> Result<CertificateDer<'static>, String> {
    let certificate = CertificateDer::pem_slice_iter(pem)
        .next()
        .ok_or_else(|| String::from("the file holds no certificate in PEM"))?
        .map_err(|error| {
            let fault = front::certificates::pem_fault(&error);
            format!("the file is not PEM: {fault}")
        })?;
    parsed(&certificate)?;
    Ok(certificate)
}

fn parsed<'a>(
    certificate: &'a CertificateDer<'_>,
) -> Result<x509_parser::certificate::X509Certificate<'a>, String> {
    x509_parser::parse_x509_certificate(certificate)
        .map(|(_, parsed)| parsed)
        .map_err(|_| String::from("the certificate does not read"))
}

/// One line of the master file for `certificate`: the owner, the class, the type and the data.
pub fn line(certificate: &CertificateDer<'_>, request: &Request) -> Result<String, String> {
    let selected: Vec<u8> = match request.selector {
        Selector::Cert => certificate.to_vec(),
        Selector::Spki => parsed(certificate)?
            .tbs_certificate
            .subject_pki
            .raw
            .to_vec(),
    };
    let data = match request.matching {
        Matching::Full => selected,
        Matching::Sha256 => ring::digest::digest(&ring::digest::SHA256, &selected)
            .as_ref()
            .to_vec(),
        Matching::Sha512 => ring::digest::digest(&ring::digest::SHA512, &selected)
            .as_ref()
            .to_vec(),
    };
    let usage = match request.usage {
        Usage::PkixTa => 0,
        Usage::PkixEe => 1,
        Usage::DaneTa => 2,
        Usage::DaneEe => 3,
    };
    let selector = match request.selector {
        Selector::Cert => 0,
        Selector::Spki => 1,
    };
    let matching = match request.matching {
        Matching::Full => 0,
        Matching::Sha256 => 1,
        Matching::Sha512 => 2,
    };
    let protocol = match request.protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        Protocol::Sctp => "sctp",
    };
    let labels = format!("_{}._{protocol}", request.port);
    let owner = match &request.name {
        None => labels,
        Some(text) => {
            let name =
                Name::from_text(text).ok_or_else(|| format!("{text} is not a domain name"))?;
            let owner = match name.is_root() {
                true => format!("{labels}."),
                false => format!("{labels}.{name}"),
            };
            // The two labels in front can take a name past 255 octets.
            Name::from_text(&owner)
                .ok_or_else(|| format!("{owner} is longer than a domain name can be"))?;
            owner
        }
    };
    let rdata = RData::Tlsa(Tlsa::new(usage, selector, matching, data));
    Ok(format!("{owner} IN TLSA {rdata}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A certificate that `openssl req -x509 -newkey ec` made for this test, for `dns.example.test`.
    const CERTIFICATE: &[u8] = include_bytes!("../tests/fixtures/tlsa/certificate.pem");

    /// The line of the first certificate of `pem`.
    fn line(pem: &[u8], request: &Request) -> Result<String, String> {
        super::line(&certificate(pem)?, request)
    }

    fn request() -> Request {
        Request {
            usage: Usage::DaneEe,
            selector: Selector::Spki,
            matching: Matching::Sha256,
            port: 443,
            protocol: Protocol::Tcp,
            name: None,
        }
    }

    /// The defaults give the hash that `openssl x509 -pubkey | openssl pkey -pubin -outform DER |
    /// sha256sum` gives for the same certificate, and the other choices give theirs.
    #[test]
    fn the_record_matches_a_known_certificate() {
        assert_eq!(
            line(CERTIFICATE, &request()).unwrap(),
            "_443._tcp IN TLSA 3 1 1 \
             DD6D23ED338B24A325764C9639D762089DC276A9E83FEF2D74E9042BCADA9A77"
        );
        let whole = Request {
            selector: Selector::Cert,
            ..request()
        };
        assert_eq!(
            line(CERTIFICATE, &whole).unwrap(),
            "_443._tcp IN TLSA 3 0 1 \
             AA190D6C4E9291858FB3D1576E638697FC98A46D8C126E4772913EB50E935ADF"
        );
        let longer = Request {
            matching: Matching::Sha512,
            ..request()
        };
        assert!(line(CERTIFICATE, &longer).unwrap().ends_with(
            "3 1 2 F3AC40A3A07C62C197DCEF487136D53A74877575FEB810D45E94DB3DC541FCC25B8ED15BBC872935BA1C8DC5917B3A5A993A6F15608145BA9F3D38BAA7D9C41D"
        ));
    }

    /// The printed line reads in a zone, owner and all, as the record the command computed: with
    /// a name, and without one, where the zone completes the owner with its own name.
    #[test]
    fn the_printed_line_reads_in_a_zone() {
        let apex = Name::from_text("dns.example.test").unwrap();
        let named = Request {
            name: Some(String::from("dns.example.test")),
            ..request()
        };
        for asked in [request(), named] {
            let printed = line(CERTIFICATE, &asked).unwrap();
            let text = format!(
                "$TTL 300\n@ IN SOA ns.example.org. admin.example.org. ( 1 3600 600 604800 300 )\n\
                 @ IN NS ns.example.org.\n{printed}\n"
            );
            let zone = zone::Zone::read(zone::ZoneId::new("dns").unwrap(), apex.clone(), &text)
                .unwrap_or_else(|error| panic!("{printed}: {error}"));
            let owner = Name::from_text("_443._tcp.dns.example.test").unwrap();
            let zone::Found::Data(records) = zone.look_up(&owner, dns_proto::RecordType::TLSA)
            else {
                panic!("{printed} is not at {owner}");
            };
            let data = printed.split(" IN TLSA ").nth(1).unwrap();
            assert_eq!(records[0].rdata.to_string(), data);
        }
    }

    /// The owner takes the port, the protocol and the name, and the full form reads back.
    #[test]
    fn the_line_names_its_owner_and_reads_back() {
        let named = Request {
            usage: Usage::DaneTa,
            port: 853,
            protocol: Protocol::Udp,
            name: Some(String::from("dns.example.test")),
            ..request()
        };
        let text = line(CERTIFICATE, &named).unwrap();
        assert!(
            text.starts_with("_853._udp.dns.example.test. IN TLSA 2 1 1 "),
            "{text}"
        );
        let full = Request {
            matching: Matching::Full,
            ..request()
        };
        let text = line(CERTIFICATE, &full).unwrap();
        let data: Vec<dns_proto::text::Word> = text
            .split(' ')
            .skip(3)
            .map(|word| dns_proto::text::Word::new(word, false))
            .collect();
        let read = RData::from_text(dns_proto::RecordType::TLSA, &data, &Name::root()).unwrap();
        assert!(
            matches!(read, RData::Tlsa(tlsa) if tlsa.matching() == 0 && !tlsa.data().is_empty())
        );
    }

    /// A file with no certificate, and a name that does not read, are refused with the reason.
    #[test]
    fn a_file_with_no_certificate_is_refused() {
        assert!(
            line(b"not a certificate", &request())
                .unwrap_err()
                .contains("no certificate")
        );
        let bad = Request {
            name: Some(String::from("a..b")),
            ..request()
        };
        assert!(
            line(CERTIFICATE, &bad)
                .unwrap_err()
                .contains("not a domain name")
        );
        // A name that fits alone and not behind the two labels of the port.
        let long = vec!["a".repeat(63); 3].join(".") + "." + &"b".repeat(61);
        assert!(Name::from_text(&long).is_some());
        let past = Request {
            name: Some(long),
            ..request()
        };
        assert!(
            line(CERTIFICATE, &past)
                .unwrap_err()
                .contains("longer than")
        );
        // A CERTIFICATE block whose bytes are no certificate, for either selector.
        let junk = b"-----BEGIN CERTIFICATE-----\nAAECAwQF\n-----END CERTIFICATE-----\n";
        for selector in [Selector::Cert, Selector::Spki] {
            let asked = Request {
                selector,
                ..request()
            };
            assert!(line(junk, &asked).unwrap_err().contains("does not read"));
        }
    }
}
