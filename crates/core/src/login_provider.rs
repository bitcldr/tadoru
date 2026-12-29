//! What the settings of a provider of logins can say: its addresses, its name, and the client that this
//! server is there. The check of the settings and the requests both read them here, so a setting that is
//! saved is one that a request can use.

use std::fmt;
use std::net::IpAddr;

use crate::PeerName;

/// Why a text is no address that this server takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UrlProblem {
    #[error("it is longer than 2,048 characters")]
    TooLong,
    #[error("it does not start with https://")]
    NotHttps,
    #[error("it holds a character that a URL cannot hold")]
    Character,
    #[error("it has a % with no two hexadecimal digits after it")]
    Escape,
    #[error("it has a fragment, the part after a #")]
    Fragment,
    #[error("it has a query, the part after a ?")]
    Query,
    #[error("it names a user")]
    User,
    #[error("its host is no host name and no IP address, or it ends with a dot")]
    Host,
    #[error("its port is not a number from 1 to 65535")]
    Port,
    #[error("its path has a segment of one or two dots")]
    DotSegment,
}

/// An `https` URL with a host, and with no user and no fragment. It keeps its text as it came.
///
/// The rules are strict, because a browser and this server read the same address, and must reach
/// the same host.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpsUrl {
    text: String,
    peer: PeerName,
    port: u16,
    /// Where the path, or a query with no path, starts in `text`.
    path_at: usize,
}

impl HttpsUrl {
    /// The most octets of an address.
    pub const TEXT_MAX: usize = 2048;

    const SCHEME: &str = "https://";

    /// Read an address. The scheme is in lower case.
    pub fn parse(text: &str) -> Result<Self, UrlProblem> {
        if text.len() > Self::TEXT_MAX {
            return Err(UrlProblem::TooLong);
        }
        let rest = text
            .strip_prefix(Self::SCHEME)
            .ok_or(UrlProblem::NotHttps)?;
        // A browser reads `\` as `/`, so an address with one can have two hosts.
        if !rest
            .bytes()
            .all(|octet| octet.is_ascii_graphic() && !matches!(octet, b'\\' | b'"' | b'<' | b'>'))
        {
            return Err(UrlProblem::Character);
        }
        if rest.contains('#') {
            return Err(UrlProblem::Fragment);
        }
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..end];
        if authority.contains('@') {
            return Err(UrlProblem::User);
        }
        let (host, port) = match authority.strip_prefix('[') {
            Some(inner) => {
                let (host, after) = inner.split_once(']').ok_or(UrlProblem::Host)?;
                let port = match after {
                    "" => None,
                    after => Some(after.strip_prefix(':').ok_or(UrlProblem::Host)?),
                };
                (host, port)
            }
            None => match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            },
        };
        let peer = PeerName::parse(host).ok_or(UrlProblem::Host)?;
        // An IPv6 address stands in brackets, and nothing else does.
        let bracketed = authority.starts_with('[');
        if bracketed != matches!(peer, PeerName::Address(address) if address.is_ipv6()) {
            return Err(UrlProblem::Host);
        }
        // `PeerName` takes a dot at the end off, so the text and the peer have two spellings.
        if host.ends_with('.') {
            return Err(UrlProblem::Host);
        }
        // `PeerName` refuses a last label of digits alone, which a browser reads as a number too.
        if ends_in_hexadecimal(host) {
            return Err(UrlProblem::Host);
        }
        let path = rest[end..].split('?').next().unwrap_or_default();
        if path.split('/').any(is_dot_segment) {
            return Err(UrlProblem::DotSegment);
        }
        check_target(&rest[end..])?;
        Ok(Self {
            text: text.to_owned(),
            peer,
            port: port.map_or(Ok(443), read_port)?,
            path_at: Self::SCHEME.len() + end,
        })
    }

    /// The address as it came.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The host that the certificate has to name.
    pub fn peer(&self) -> &PeerName {
        &self.peer
    }

    /// The port, 443 where the address names none.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The path and the query for the line of a request. It always starts with `/`.
    pub fn target(&self) -> String {
        let rest = &self.text[self.path_at..];
        match rest.starts_with('/') {
            true => rest.to_owned(),
            false => format!("/{rest}"),
        }
    }

    /// The host and the port, as the header `Host` has them: an IPv6 address in brackets, and the port
    /// where it is not 443.
    pub fn authority(&self) -> String {
        let host = match &self.peer {
            PeerName::Address(address @ IpAddr::V6(_)) => format!("[{address}]"),
            peer => peer.to_string(),
        };
        match self.port {
            443 => host,
            port => format!("{host}:{port}"),
        }
    }

    /// The scheme, the host and the port as a browser writes them, with the port where it is not 443. An
    /// IPv6 address has no part in dots, not even one that holds an IPv4 address.
    pub fn origin(&self) -> String {
        let mapped = match &self.peer {
            PeerName::Address(IpAddr::V6(address)) => address.to_ipv4_mapped(),
            _ => None,
        };
        let Some(address) = mapped else {
            return format!("{}{}", Self::SCHEME, self.authority());
        };
        let [a, b, c, d] = address.octets().map(u16::from);
        let host = format!("[::ffff:{:x}:{:x}]", a << 8 | b, c << 8 | d);
        match self.port {
            443 => format!("{}{host}", Self::SCHEME),
            port => format!("{}{host}:{port}", Self::SCHEME),
        }
    }

    fn has_query(&self) -> bool {
        self.text.contains('?')
    }

    /// The address on the same host and port with `end` after its path, with one `/` at the end of
    /// the path taken off first. The address has no query.
    fn below(&self, end: &str) -> Self {
        let (origin, path) = self.text.split_at(self.path_at);
        let path = path.strip_suffix('/').unwrap_or(path);
        Self {
            text: format!("{origin}{path}{end}"),
            ..self.clone()
        }
    }
}

/// The name of a provider: an `https` address with no query and no fragment.
///
/// It keeps its text as it came, because a provider and its tokens have to name it with the same
/// octets, the `/` at the end too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issuer(HttpsUrl);

impl Issuer {
    /// Read the issuer that somebody set.
    pub fn parse(text: &str) -> Result<Self, UrlProblem> {
        let url = HttpsUrl::parse(text)?;
        if url.has_query() {
            return Err(UrlProblem::Query);
        }
        Ok(Self(url))
    }

    /// The issuer as it was set.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The standard address of the metadata (OpenID Connect Discovery section 4.1): a `/` at the end of
    /// the path goes before the rest is added.
    pub fn metadata_url(&self) -> HttpsUrl {
        self.0.below("/.well-known/openid-configuration")
    }
}

/// How the client proves itself at the token endpoint (OpenID Connect Core section 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuth {
    /// The id and the secret in the header of HTTP Basic.
    Basic,
    /// The id and the secret in the body.
    Post,
}

/// Who gets an account at the first login at the provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignUp {
    /// A person in a group that a group of this server is mapped to.
    Mapped,
    /// Nobody: an admin links each account.
    Off,
    /// Each person that the provider lets in.
    All,
}

/// The most octets of the unchanging id of a person at a provider, the `sub` (OpenID Connect Core section 2).
pub const SUBJECT_MAX: usize = 255;
/// The most octets of the id of a client.
pub const CLIENT_ID_MAX: usize = 1024;
/// The most scopes, and the most octets of one.
pub const SCOPES_MAX: usize = 32;
pub const SCOPE_MAX: usize = 256;
/// The scope that makes a login one of OpenID Connect.
pub const OPENID: &str = "openid";

/// Whether `id` can be the id of a client.
pub fn is_client_id(id: &str) -> bool {
    (1..=CLIENT_ID_MAX).contains(&id.len()) && id.bytes().all(is_printable)
}

/// `VSCHAR` of RFC 6749 appendix A: ASCII with no control character.
pub const fn is_printable(octet: u8) -> bool {
    octet == b' ' || octet.is_ascii_graphic()
}

/// Whether `scope` is one scope (RFC 6749 section 3.3).
pub fn is_scope(scope: &str) -> bool {
    (1..=SCOPE_MAX).contains(&scope.len())
        && scope
            .bytes()
            .all(|octet| octet.is_ascii_graphic() && octet != b'"' && octet != b'\\')
}

/// Whether a login can ask for `scopes`: not too many, each one a scope, and `openid` among them.
pub fn are_scopes(scopes: &[String]) -> bool {
    scopes.len() <= SCOPES_MAX
        && scopes.iter().all(|scope| is_scope(scope))
        && scopes.iter().any(|scope| scope == OPENID)
}

/// Check a path and a query by RFC 3986, sections 3.3 and 3.4. A client of HTTP refuses some of what
/// is outside of it, and a browser escapes some of it, so the two would ask for two addresses.
fn check_target(target: &str) -> Result<(), UrlProblem> {
    let octets = target.as_bytes();
    for (at, octet) in octets.iter().enumerate() {
        match octet {
            b'%' => {
                let digits = octets.get(at + 1..at + 3).unwrap_or_default();
                if digits.len() != 2 || !digits.iter().all(u8::is_ascii_hexdigit) {
                    return Err(UrlProblem::Escape);
                }
            }
            b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+'
            | b',' | b';' | b'=' | b':' | b'@' | b'/' | b'?' => {}
            octet if octet.is_ascii_alphanumeric() => {}
            _ => return Err(UrlProblem::Character),
        }
    }
    Ok(())
}

/// The host alone: a query can hold a value that no log line may hold.
impl fmt::Debug for HttpsUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpsUrl")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

/// Whether a browser reads a segment of a path as `.` or `..`. It takes the segment out before it
/// sends the request, and this server sends the path as it stands. A dot can be written as `%2e`.
fn is_dot_segment(segment: &str) -> bool {
    let segment = segment.to_ascii_lowercase().replace("%2e", ".");
    segment == "." || segment == ".."
}

/// Whether the last label of a host is `0x` with any count of hexadecimal digits. A browser reads
/// such a host as an IPv4 address.
fn ends_in_hexadecimal(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or(host);
    last.strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|digits| digits.bytes().all(|octet| octet.is_ascii_hexdigit()))
}

/// A port of digits alone: `parse` of the standard library also takes a `+`.
fn read_port(text: &str) -> Result<u16, UrlProblem> {
    if !text.bytes().all(|octet| octet.is_ascii_digit()) {
        return Err(UrlProblem::Port);
    }
    match text.parse() {
        Ok(port) if port != 0 => Ok(port),
        _ => Err(UrlProblem::Port),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
