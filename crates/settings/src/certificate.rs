//! Where the certificate of the encrypted listeners comes from: two PEM files the operator names,
//! a PKCS #12 file the operator names, or an ACME authority that the server orders it from.
//!
//! One certificate serves every name and every encrypted listener, so it comes from one source.
//! The checked type makes that one value: no code holds two at once.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use crate::check;
use crate::error::ConfigError;
use crate::node::TlsFiles;

/// The production directory of Let's Encrypt.
pub const LETSENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
/// The staging directory of Let's Encrypt, with higher limits and a root no trust store holds.
pub const LETSENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

/// The most names one certificate holds at Let's Encrypt.
pub const MAX_NAMES: usize = 100;

/// The port HTTP-01 is answered on when an address names none (RFC 8555 section 8.3).
pub const HTTP_01_PORT: u16 = 80;

/// The longest DNS name, in its text form (RFC 1035 section 2.3.4).
const MAX_NAME: usize = 253;

/// The labels before a name in the owner of its dns-01 record (RFC 8555 section 8.4).
const DNS01_OWNER: &str = "_acme-challenge.";

/// Where the certificate of the encrypted listeners comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateSource<'a> {
    /// Two PEM files the operator names.
    Files(&'a TlsFiles),
    /// A PKCS #12 file the operator names, which holds the chain and its key. Its password is a
    /// secret of the node, which the binary reads.
    Pkcs12(&'a Path),
    /// An ACME authority, which the server orders the certificate from and renews it with.
    Acme(&'a Acme),
    /// A certificate that the server makes and keeps itself (`tls_self_signed`).
    SelfSigned,
}

/// [`CertificateSource`] with the value inside, which a [`crate::Node`] keeps. One value holds one
/// source, so a node cannot hold two.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OwnedSource {
    /// Two PEM files the operator names.
    Files(crate::TlsFiles),
    /// A PKCS #12 file the operator names.
    Pkcs12(std::path::PathBuf),
    /// An ACME authority.
    Acme(Acme),
    /// A certificate that the server makes and keeps itself.
    SelfSigned,
}

impl OwnedSource {
    /// The one source of the four parts of the file, or `None` where it names none. A second
    /// source is refused here as the last guard: the reader has refused each pair before, with the
    /// words of the pair, so this one names no pair.
    pub(crate) fn of(
        file: &Path,
        files: Option<crate::TlsFiles>,
        pkcs12: Option<std::path::PathBuf>,
        acme: Option<Acme>,
        self_signed: bool,
    ) -> Result<Option<Self>, ConfigError> {
        let mut named = files
            .map(Self::Files)
            .into_iter()
            .chain(pkcs12.map(Self::Pkcs12))
            .chain(acme.map(Self::Acme))
            .chain(self_signed.then_some(Self::SelfSigned));
        let first = named.next();
        match named.next() {
            None => Ok(first),
            Some(_) => Err(ConfigError::invalid(
                file,
                "tls_certificate_file",
                "names more than one source of the certificate. One certificate serves every \
                 name, so name one source",
            )),
        }
    }

    /// The source, borrowed.
    pub(crate) fn source(&self) -> CertificateSource<'_> {
        match self {
            Self::Files(files) => CertificateSource::Files(files),
            Self::Pkcs12(file) => CertificateSource::Pkcs12(file),
            Self::Acme(acme) => CertificateSource::Acme(acme),
            Self::SelfSigned => CertificateSource::SelfSigned,
        }
    }
}

/// The ACME entries of `node.toml` as the file writes them, each checked on its own. They are kept
/// while `acme_names` is empty, so `tadoru config get` prints what the file says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeSettings {
    pub(crate) names: Vec<String>,
    /// As written: `letsencrypt`, `letsencrypt-staging` or a URL.
    pub(crate) directory: String,
    pub(crate) terms_agreed: bool,
    pub(crate) contact: Vec<String>,
    pub(crate) challenge: ChallengeKind,
    pub(crate) http_listen: Vec<SocketAddr>,
    pub(crate) dns01_skip: Vec<IpAddr>,
}

impl Default for AcmeSettings {
    fn default() -> Self {
        Self {
            names: Vec::new(),
            directory: String::from("letsencrypt"),
            terms_agreed: false,
            contact: Vec::new(),
            challenge: ChallengeKind::Http01,
            http_listen: Vec::new(),
            dns01_skip: Vec::new(),
        }
    }
}

/// The challenge as `acme_challenge` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeKind {
    Http01,
    TlsAlpn01,
    Dns01,
}

impl ChallengeKind {
    /// The word of the file.
    pub fn word(self) -> &'static str {
        match self {
            Self::Http01 => "http-01",
            Self::TlsAlpn01 => "tls-alpn-01",
            Self::Dns01 => "dns-01",
        }
    }
}

/// The ACME entries of `node.toml`, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acme {
    names: Vec<String>,
    directory: String,
    contact: Vec<String>,
    challenge: AcmeChallenge,
}

impl Acme {
    /// The names on the certificate, in lower case and without a final dot, in the order written.
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// The URL of the directory of the authority.
    pub fn directory(&self) -> &str {
        &self.directory
    }

    /// The `mailto:` addresses of the account.
    pub fn contact(&self) -> &[String] {
        &self.contact
    }

    /// How the authority checks the names.
    pub fn challenge(&self) -> &AcmeChallenge {
        &self.challenge
    }
}

/// How the authority checks that the names belong to this server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeChallenge {
    /// HTTP-01, answered on these addresses, which are never empty.
    Http01 { listen: Vec<SocketAddr> },
    /// TLS-ALPN-01, answered on the TLS listeners.
    TlsAlpn01,
    /// DNS-01, answered by a TXT record in a zone of this server.
    /// The wait for the name servers asks no address
    /// of `skip`.
    Dns01 { skip: Vec<IpAddr> },
}

/// The raw ACME entries of `node.toml`.
#[derive(Debug, Default)]
pub(crate) struct RawAcme {
    pub names: Option<Vec<String>>,
    pub directory: Option<String>,
    pub terms_agreed: Option<bool>,
    pub contact: Option<Vec<String>>,
    pub challenge: Option<String>,
    pub http_listen: Option<Vec<String>>,
    pub dns01_skip: Option<Vec<String>>,
}

/// The listeners that the ACME entries are checked against.
pub(crate) struct Listeners {
    /// Whether `tls_listen` or `https_listen` names an address, which TLS-ALPN-01 needs.
    pub tls_over_tcp: bool,
    /// Whether any encrypted listener names an address, the two doors of the API included.
    pub any_tls: bool,
    /// An address of `console_listen` or `api_listen` on port 443, where the authority asks a
    /// TLS-ALPN-01 challenge that no door answers.
    pub door_on_443: Option<SocketAddr>,
}

/// The ACME entries, each checked on its own. Every entry is read even while ACME is off, so a
/// typo in one is found at once rather than on the day the names are added.
pub(crate) fn settings(
    file: &Path,
    raw: RawAcme,
    tcp: &[(&str, &[SocketAddr])],
) -> Result<AcmeSettings, ConfigError> {
    let defaults = AcmeSettings::default();
    let directory = raw.directory.unwrap_or(defaults.directory);
    directory_url(file, &directory)?;
    // Before the names, because a wildcard name needs dns-01.
    let challenge = match raw.challenge.as_deref() {
        None | Some("http-01") => ChallengeKind::Http01,
        Some("tls-alpn-01") => ChallengeKind::TlsAlpn01,
        Some("dns-01") => ChallengeKind::Dns01,
        Some(other) => {
            return Err(ConfigError::invalid(
                file,
                "acme_challenge",
                format!(
                    "{other:?} is not a challenge. Write \"http-01\", \"tls-alpn-01\" or \"dns-01\""
                ),
            ));
        }
    };
    Ok(AcmeSettings {
        names: acme_names(file, &raw.names.unwrap_or_default(), challenge)?,
        directory,
        terms_agreed: raw.terms_agreed.unwrap_or(defaults.terms_agreed),
        contact: contact(file, raw.contact.unwrap_or_default())?,
        challenge,
        http_listen: match raw.http_listen {
            None => Vec::new(),
            Some(entries) => http_addresses(file, &entries, tcp)?,
        },
        dns01_skip: dns01_skip(file, &raw.dns01_skip.unwrap_or_default(), challenge)?,
    })
}

/// The most addresses `acme_dns01_skip` names. A home network has one public address or two.
pub const MAX_DNS01_SKIP: usize = 16;

/// `acme_dns01_skip`, checked: IP addresses with no port, none twice, no wildcard, 16 at most, and
/// only with dns-01, because no other challenge waits for a name server.
fn dns01_skip(
    file: &Path,
    entries: &[String],
    challenge: ChallengeKind,
) -> Result<Vec<IpAddr>, ConfigError> {
    let refuse = |why: String| ConfigError::invalid(file, "acme_dns01_skip", why);
    if !entries.is_empty() && challenge != ChallengeKind::Dns01 {
        return Err(refuse(format!(
            "names addresses for the wait of dns-01, and acme_challenge is {:?}. Set \
             acme_challenge = \"dns-01\", or empty the list",
            challenge.word()
        )));
    }
    if entries.len() > MAX_DNS01_SKIP {
        return Err(refuse(format!(
            "names {} addresses, and it takes {MAX_DNS01_SKIP} at most",
            entries.len()
        )));
    }
    let mut skip: Vec<IpAddr> = Vec::with_capacity(entries.len());
    for entry in entries {
        let Ok(address) = entry.parse::<IpAddr>() else {
            return Err(refuse(format!(
                "{entry:?} is not an IP address. Write the address alone, with no port"
            )));
        };
        let address = address.to_canonical();
        if address.is_unspecified() {
            return Err(refuse(format!(
                "{entry:?} is every address rather than one. Name the address the wait skips"
            )));
        }
        if skip.contains(&address) {
            return Err(refuse(format!("{entry:?} is named twice")));
        }
        skip.push(address);
    }
    Ok(skip)
}

/// The checked ACME source where `acme_names` names a name, after the rules that read more than one
/// entry. `None` where ACME is off.
pub(crate) fn active(
    file: &Path,
    settings: &AcmeSettings,
    files: Option<&'static str>,
    listeners: &Listeners,
) -> Result<Option<Acme>, ConfigError> {
    if settings.names.is_empty() {
        return Ok(None);
    }
    // The setting that names a file of the certificate, `tls_certificate_file` or
    // `tls_pkcs12_file`.
    if let Some(named) = files {
        return Err(ConfigError::invalid(
            file,
            "acme_names",
            format!(
                "names a certificate to order, and {named} names one to read. One certificate \
                 serves every name, so name the files or acme_names, not both"
            ),
        ));
    }
    if !settings.terms_agreed {
        return Err(ConfigError::invalid(
            file,
            "acme_terms_agreed",
            "is not true, and an order needs it. Read the terms of the authority, and set \
             acme_terms_agreed = true if you agree to them",
        ));
    }
    if !listeners.any_tls {
        return Err(ConfigError::invalid(
            file,
            "acme_names",
            "names a certificate, and no encrypted listener would serve it. Name an address in \
             tls_listen, https_listen, quic_listen, http3_listen, console_listen or api_listen",
        ));
    }
    let challenge = match settings.challenge {
        ChallengeKind::Http01 if settings.http_listen.is_empty() => {
            return Err(ConfigError::invalid(
                file,
                "acme_http_listen",
                "is empty, and the http-01 challenge is answered there. Name an address, such as \
                 \"192.168.1.2\" for port 80, or set acme_challenge = \"tls-alpn-01\"",
            ));
        }
        ChallengeKind::Http01 => AcmeChallenge::Http01 {
            listen: settings.http_listen.clone(),
        },
        ChallengeKind::TlsAlpn01 if !listeners.tls_over_tcp => {
            return Err(ConfigError::invalid(
                file,
                "acme_challenge",
                "is \"tls-alpn-01\", and the authority checks it over TCP. tls_listen and \
                 https_listen are empty, and quic_listen and http3_listen use UDP, so nothing \
                 answers it",
            ));
        }
        ChallengeKind::TlsAlpn01 => match listeners.door_on_443 {
            // The authority asks on port 443, and a door of the API answers no challenge.
            Some(door) => {
                return Err(ConfigError::invalid(
                    file,
                    "acme_challenge",
                    format!(
                        "is \"tls-alpn-01\", and the authority asks it on port 443, where {door} \
                         is a door of the API that answers no challenge. Move the door to another \
                         port, or set acme_challenge = \"http-01\" or \"dns-01\""
                    ),
                ));
            }
            None => AcmeChallenge::TlsAlpn01,
        },
        // The record goes into a zone, so no listener of its own is needed. The check against the
        // zones needs them, and they are not in this file.
        ChallengeKind::Dns01 => AcmeChallenge::Dns01 {
            skip: settings.dns01_skip.clone(),
        },
    };
    Ok(Some(Acme {
        names: settings.names.clone(),
        directory: directory_url(file, &settings.directory)?,
        contact: settings.contact.clone(),
        challenge,
    }))
}

/// `acme_names`, checked: host names in lower case without a final dot, none twice, 100 at most.
/// A wildcard is one leading `*.` label before a host name, and only `challenge` dns-01 takes one,
/// because an authority proves a wildcard through DNS-01 alone.
fn acme_names(
    file: &Path,
    entries: &[String],
    challenge: ChallengeKind,
) -> Result<Vec<String>, ConfigError> {
    if entries.len() > MAX_NAMES {
        return Err(ConfigError::invalid(
            file,
            "acme_names",
            format!(
                "names {} names, and one certificate holds {MAX_NAMES} at most",
                entries.len()
            ),
        ));
    }
    let mut names: Vec<String> = Vec::with_capacity(entries.len());
    for entry in entries {
        let name = entry
            .strip_suffix('.')
            .unwrap_or(entry)
            .to_ascii_lowercase();
        // The name below a wildcard, or the name itself. The rules of a name hold for it first, so
        // `*.*.example.net` reads as no host name under any challenge. Review asked for that order.
        let wildcard = name.strip_prefix("*.");
        let host = wildcard.unwrap_or(&name);
        if host.parse::<std::net::IpAddr>().is_ok() {
            return Err(ConfigError::invalid(
                file,
                "acme_names",
                format!(
                    "{entry:?} is an IP address, or a wildcard over one, and this server orders a \
                     certificate for names alone"
                ),
            ));
        }
        if name.len() > MAX_NAME || !is_host_name(host) {
            return Err(ConfigError::invalid(
                file,
                "acme_names",
                format!(
                    "{entry:?} is not a host name: labels of letters, digits and hyphens, 1 to 63 \
                     characters each, no hyphen at either end, and {MAX_NAME} characters in all"
                ),
            ));
        }
        // The record of dns-01 stands at `_acme-challenge.` and the name, which is a name too and
        // holds 253 characters at most. Found by review.
        if challenge == ChallengeKind::Dns01 && DNS01_OWNER.len() + host.len() > MAX_NAME {
            return Err(ConfigError::invalid(
                file,
                "acme_names",
                format!(
                    "{entry:?} is too long for dns-01. Its record {DNS01_OWNER}{host} exceeds \
                     the {MAX_NAME} characters of a name, so the base name without *. holds {} \
                     at most",
                    MAX_NAME - DNS01_OWNER.len()
                ),
            ));
        }
        if wildcard.is_some() && challenge != ChallengeKind::Dns01 {
            return Err(ConfigError::invalid(
                file,
                "acme_names",
                format!(
                    "{entry:?} is a wildcard, and an authority proves a wildcard through the \
                     dns-01 challenge alone. Set acme_challenge = \"dns-01\""
                ),
            ));
        }
        if names.contains(&name) {
            return Err(ConfigError::invalid(
                file,
                "acme_names",
                format!("{entry:?} is named twice, and a certificate names it once"),
            ));
        }
        names.push(name);
    }
    Ok(names)
}

/// Whether `name` is a host name of at least two labels (RFC 1123 section 2.1). An authority
/// issues for no name of one label.
pub(crate) fn is_host_name(name: &str) -> bool {
    name.len() <= MAX_NAME
        && name.contains('.')
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|octet| octet.is_ascii_alphanumeric() || octet == b'-')
        })
}

/// The URL of `acme_directory`: one of the two names, or an `https://` URL (RFC 8555 section 6.1).
fn directory_url(file: &Path, text: &str) -> Result<String, ConfigError> {
    match text {
        "letsencrypt" => Ok(LETSENCRYPT.to_owned()),
        "letsencrypt-staging" => Ok(LETSENCRYPT_STAGING.to_owned()),
        url if url.starts_with("https://")
            && url
                .trim_start_matches("https://")
                .split(['/', '?', '#'])
                .next()
                .is_some_and(|authority| authority.contains('@')) =>
        {
            Err(ConfigError::invalid(
                file,
                "acme_directory",
                "names a URL with a user or a password in it, and configuration holds no secrets",
            ))
        }
        url if url.len() > "https://".len()
            && url.starts_with("https://")
            && !url.contains(char::is_whitespace) =>
        {
            Ok(url.to_owned())
        }
        other => Err(ConfigError::invalid(
            file,
            "acme_directory",
            format!(
                "names {}, which is not \"letsencrypt\", \"letsencrypt-staging\" or an https:// \
                 URL. An ACME authority speaks HTTPS alone",
                tadoru_core::redact::shown(other)
            ),
        )),
    }
}

/// `acme_contact`, checked: `mailto:` addresses, none twice.
fn contact(file: &Path, entries: Vec<String>) -> Result<Vec<String>, ConfigError> {
    let mut contact: Vec<String> = Vec::with_capacity(entries.len());
    for entry in entries {
        let address = entry.strip_prefix("mailto:").unwrap_or_default();
        let shaped = address
            .split_once('@')
            .is_some_and(|(user, host)| !user.is_empty() && host.contains('.'));
        if !shaped || entry.contains(char::is_whitespace) || entry.contains(',') {
            return Err(ConfigError::invalid(
                file,
                "acme_contact",
                format!("{entry:?} is not a mailto: address, such as \"mailto:admin@example.net\""),
            ));
        }
        if contact.contains(&entry) {
            return Err(ConfigError::invalid(
                file,
                "acme_contact",
                format!("{entry:?} is named twice"),
            ));
        }
        contact.push(entry);
    }
    Ok(contact)
}

/// `acme_http_listen`, checked by the rules of `tls_listen`, against the other TCP listeners.
fn http_addresses(
    file: &Path,
    entries: &[String],
    taken: &[(&str, &[SocketAddr])],
) -> Result<Vec<SocketAddr>, ConfigError> {
    let setting = "acme_http_listen";
    let mut addresses = Vec::with_capacity(entries.len());
    for entry in entries {
        let address = check::address(file, setting, entry, HTTP_01_PORT)?;
        check::not_a_wildcard(file, setting, address)?;
        check::not_mapped_ipv4(file, setting, address)?;
        check::not_port_zero(file, setting, address)?;
        if let Some((other, _)) = taken.iter().find(|(_, held)| held.contains(&address)) {
            return Err(ConfigError::invalid(
                file,
                setting,
                format!("{address} is also in {other}, and one TCP port serves one protocol"),
            ));
        }
        if addresses.contains(&address) {
            return Err(ConfigError::invalid(
                file,
                setting,
                format!("{address} is named twice, and it can be bound once"),
            ));
        }
        addresses.push(address);
    }
    Ok(addresses)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod url_tests {
    use super::*;

    /// `acme_directory` refuses a URL with a user or a password, and a refused directory shows its
    /// scheme and host alone. A directory with a query reads, as before. Breaks: a userinfo read;
    /// the refused value quoted whole.
    #[test]
    fn a_directory_shows_its_scheme_and_host_alone() {
        let file = Path::new("/etc/tadoru/node.toml");
        let refused = directory_url(file, "https://user:hunter2@acme.example/dir")
            .unwrap_err()
            .to_string();
        assert!(refused.contains("a user or a password"), "{refused}");
        assert!(!refused.contains("hunter2"), "{refused}");
        let refused = directory_url(file, "ftp://acme.example/hunter2?k=hunter2")
            .unwrap_err()
            .to_string();
        assert!(refused.contains("names ftp://acme.example,"), "{refused}");
        assert!(!refused.contains("hunter2"), "{refused}");
        assert_eq!(
            directory_url(file, "https://acme.example/dir?k=v").unwrap(),
            "https://acme.example/dir?k=v"
        );
    }
}
