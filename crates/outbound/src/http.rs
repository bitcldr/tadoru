//! The request of `CONNECT` that an HTTP proxy gets, and the reader of the head of its answer
//! ([RFC 9112](https://datatracker.ietf.org/doc/html/rfc9112) sections 2 to 5,
//! [RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110) section 9.3.6, and
//! [RFC 7617](https://datatracker.ietf.org/doc/html/rfc7617) for the user and the password).
//!
//! No IO and no async code, the same rule as [`crate::socks`]. [`Request::new`] checks the user and
//! the password before any byte exists to write. Decision 483 chose a reader of our
//! own over the client of `hyper`, for one narrow job: find where the head ends, within 8 KiB, and
//! give its status. The client reads into a buffer of [`LONGEST`] bytes and never past it, so a
//! head that does not end there is refused, and the bytes after a head that ends are the
//! tunnel's.
//!
//! The reader is strict. Each line ends with CR LF. The status line is `HTTP/1.0` or `HTTP/1.1`,
//! a space, three digits from 100 to 599, and a reason phrase after a space where there is one.
//! Each field line is a name of token characters, a colon, and a value. A reason phrase and a value
//! hold visible characters, spaces, tabs and the bytes from 0x80 to 0xFF, the `obs-text` of RFC
//! 9110 section 5.5. A line that starts with a space or a tab, the obsolete line folding, is
//! refused. The reader never reads a field: the client sends no request body, and a 2xx answer to
//! `CONNECT` has no content (RFC 9110 section 9.3.6). An answer of 1xx other than 101 is an
//! interim answer, and the reader goes on to the next head (RFC 9110 section 15.2).
//!
//! The reader refuses at the first byte after which no valid head can follow, so a proxy that is
//! not HTTP is refused at once and not at the bound. A rule of a whole line, such as the colon of
//! a field line, refuses at the CR that ends the line.

use std::fmt;
use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tadoru_core::secret::REDACTED;
use tadoru_core::{Destination, Secret};

use crate::Problem;

/// The bound of the heads of an answer: every interim head and the final one together.
pub const LONGEST: usize = 8 * 1024;

/// The bytes of the status line up to the status code, and the end of its three digits.
mod wire {
    pub(super) const VERSION: &[u8; 7] = b"HTTP/1.";
    /// The minor version digit, after `HTTP/1.`.
    pub(super) const MINOR: usize = 7;
    /// The space after the version.
    pub(super) const VERSION_END: usize = 8;
    /// The first digit of the status code, from 1 to 5.
    pub(super) const CODE: usize = 9;
    /// The two digits after it.
    pub(super) const CODE_TENS: usize = 10;
    /// The byte after the status code: a space, or the end of the line.
    pub(super) const CODE_END: usize = 12;
}

/// The user and the password of Basic (RFC 7617). Its `Debug` prints neither.
#[derive(Clone, Copy)]
pub struct Login<'a> {
    /// The user of `outbound_proxy_user`.
    pub user: &'a str,
    /// The password of the node secret `outbound_proxy_password`, or an empty one where none is
    /// stored.
    pub password: &'a Secret,
}

impl fmt::Debug for Login<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Login")
            .field("user", &format_args!("{REDACTED}"))
            .field("password", &format_args!("{REDACTED}"))
            .finish()
    }
}

/// The bytes of the request of `CONNECT`, checked whole before the first one can go out:
/// `CONNECT host:port HTTP/1.1`, `Host: host:port`, and `Proxy-Authorization: Basic` where a login
/// is set. Nothing else.
///
/// It holds the credential, so it has no `PartialEq`, and its `Debug` prints the authority and
/// whether a login is set, never the bytes.
#[derive(Clone)]
pub struct Request {
    authority: String,
    login: bool,
    bytes: Vec<u8>,
}

impl Request {
    /// The request to `CONNECT` to `destination`, with the Basic credential of `login` where one
    /// is set. It refuses a user that holds a colon or a control character, and a password that
    /// holds a control character, because Basic does not carry them (RFC 7617 section 2).
    pub fn new(destination: &Destination, login: Option<Login<'_>>) -> Result<Self, Problem> {
        let authority = authority(destination);
        let mut bytes = Vec::with_capacity(64 + 2 * authority.len());
        bytes.extend(b"CONNECT ");
        bytes.extend(authority.as_bytes());
        bytes.extend(b" HTTP/1.1\r\nHost: ");
        bytes.extend(authority.as_bytes());
        bytes.extend(b"\r\n");
        if let Some(login) = login {
            let credential = basic(login)?;
            bytes.extend(b"Proxy-Authorization: Basic ");
            bytes.extend(credential.expose().as_bytes());
            bytes.extend(b"\r\n");
        }
        bytes.extend(b"\r\n");
        Ok(Self {
            authority,
            login: login.is_some(),
            bytes,
        })
    }

    /// Every byte of the request, the credential among them.
    ///
    /// Named `expose` as [`Secret::expose`] is: the call site says that the credential leaves the
    /// type.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.bytes
    }
}

/// The authority and whether a login is set. Never the credential.
impl fmt::Debug for Request {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Request")
            .field("authority", &self.authority)
            .field("login", &self.login.then_some("set"))
            .finish()
    }
}

/// The authority form of `destination` (RFC 9112 section 3.2.3): `host:port`, `192.0.2.1:853`, or
/// `[2001:db8::1]:853`. An IPv4-mapped IPv6 address is written in its IPv4 form, and the scope of
/// an IPv6 address is dropped, because the authority has no place for it. A host of a
/// [`Destination`] is letters, digits, hyphens and dots alone, so it needs no escape.
fn authority(destination: &Destination) -> String {
    match destination {
        Destination::Name { host, port } => format!("{}:{port}", host.as_str()),
        Destination::Address(address) => {
            let ip = match address.ip() {
                IpAddr::V6(six) => six.to_ipv4_mapped().map_or(IpAddr::V6(six), IpAddr::V4),
                four => four,
            };
            match ip {
                IpAddr::V4(four) => format!("{four}:{}", address.port()),
                IpAddr::V6(six) => format!("[{six}]:{}", address.port()),
            }
        }
    }
}

/// The base64 of `user:password` (RFC 7617 section 2), in a [`Secret`] at each step. The user and
/// the password leave their types by `expose` alone, and no step formats them (review OC-P-006).
fn basic(login: Login<'_>) -> Result<Secret, Problem> {
    if login.user.contains(':') || login.user.chars().any(char::is_control) {
        return Err(Problem::BasicUser);
    }
    let password = login.password.expose();
    if password.chars().any(char::is_control) {
        return Err(Problem::BasicPassword);
    }
    let mut pair = String::with_capacity(login.user.len() + 1 + password.len());
    pair.push_str(login.user);
    pair.push(':');
    pair.push_str(password);
    let pair = Secret::new(pair);
    Ok(Secret::new(STANDARD.encode(pair.expose())))
}

/// A status code, from 100 to 599 (RFC 9110 section 15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Status(u16);

impl Status {
    /// The status of `value`, or `None` outside 100 to 599.
    #[must_use]
    pub const fn new(value: u16) -> Option<Self> {
        match value {
            100..=599 => Some(Self(value)),
            _ => None,
        }
    }

    /// The code as a number.
    #[must_use]
    pub const fn value(self) -> u16 {
        self.0
    }

    /// A code of 2xx, which opens the tunnel.
    #[must_use]
    pub const fn is_success(self) -> bool {
        matches!(self.0, 200..=299)
    }

    /// A code of 1xx other than 101: an interim answer, before the final one.
    const fn is_interim(self) -> bool {
        matches!(self.0, 100..=199) && self.0 != 101
    }
}

impl fmt::Display for Status {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}", self.0)
    }
}

/// How far the reader got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Read {
    /// No final head ends in the input yet. Read more, up to [`LONGEST`] bytes in all.
    Incomplete,
    /// The final head ends after `length` bytes of the input. The rest is the tunnel's.
    Complete {
        /// The length of every head, the interim ones and the final one.
        length: usize,
        /// The status of the final head.
        status: Status,
    },
}

/// Read the heads of an answer from the start of `input`, which holds every byte read so far.
///
/// Only the first [`LONGEST`] bytes count. Where they hold no end of a final head, and the input
/// is that long, the head is refused as too large. The reader allocates nothing.
pub fn read(input: &[u8]) -> Result<Read, Problem> {
    let window = input.get(..LONGEST).unwrap_or(input);
    let mut start = 0;
    loop {
        match head(window, start)? {
            Some((end, status)) if status.is_interim() => start = end,
            Some((length, status)) => return Ok(Read::Complete { length, status }),
            None if input.len() >= LONGEST => return Err(Problem::HeadTooLarge),
            None => return Ok(Read::Incomplete),
        }
    }
}

/// One head from `start`: its end and its status, `None` where it does not end in `input`, or the
/// refusal at the first byte that breaks it.
///
/// A line is checked as far as it goes. Once the CR at its end has come, the rules of the whole
/// line run, and refuse at that CR. A CR inside a line refuses at the byte after it, and a bare LF
/// at the LF. So each refusal names the first byte after which no valid head can follow, and the
/// bytes up to it give the same refusal (review OH-A-001).
fn head(input: &[u8], start: usize) -> Result<Option<(usize, Status)>, Problem> {
    let mut at = start;
    let mut status = None;
    loop {
        let rest = input.get(at..).unwrap_or_default();
        let feed = rest.iter().position(|byte| *byte == b'\n');
        let line = match feed {
            Some(feed) => rest.get(..feed).unwrap_or_default(),
            None => rest,
        };
        // The CR that ends the line, where it has come.
        let (text, end) = match line.strip_suffix(b"\r") {
            Some(text) => (text, Some(at + text.len())),
            None => (line, None),
        };
        let found = match status {
            None => status_line(text, at, end)?,
            Some(_) if text.is_empty() => None,
            Some(_) => {
                field_line(text, at, end)?;
                None
            }
        };
        let Some(feed) = feed else {
            return Ok(None);
        };
        if end.is_none() {
            // A bare LF. A byte before it that breaks the line came first, above (found by the
            // fuzz target `proxy_head`).
            return Err(Problem::HeadUnreadable { at: at + feed });
        }
        match (status, found) {
            (None, found) => status = found,
            (Some(final_status), None) if text.is_empty() => {
                return Ok(Some((at + feed + 1, final_status)));
            }
            (Some(_), _) => {}
        }
        at += feed + 1;
    }
}

/// The status line `text`, which starts at `at`, and whose CR is at `end` where it has come. Gives
/// the status once the three digits are there. The first digit is 1 to 5, so a code outside 100 to
/// 599 is refused at its first digit (review OH-001).
fn status_line(text: &[u8], at: usize, end: Option<usize>) -> Result<Option<Status>, Problem> {
    let mut status = None;
    for (place, &byte) in text.iter().enumerate() {
        let valid = match place {
            0..wire::MINOR => wire::VERSION.get(place) == Some(&byte),
            wire::MINOR => byte == b'0' || byte == b'1',
            wire::VERSION_END | wire::CODE_END => byte == b' ',
            wire::CODE => matches!(byte, b'1'..=b'5'),
            wire::CODE_TENS..wire::CODE_END => byte.is_ascii_digit(),
            _ => is_text(byte),
        };
        if !valid {
            // The line cut at this byte has its status where the code is whole.
            return Err(refused(text, at, place, place >= wire::CODE_END));
        }
        // The first digit holds the range, so this always gives a status.
        if place == wire::CODE_END - 1 {
            let code = text
                .get(wire::CODE..wire::CODE_END)
                .unwrap_or_default()
                .iter()
                .fold(0u16, |code, digit| code * 10 + u16::from(digit - b'0'));
            status = Some(Status::new(code).ok_or(Problem::HeadUnreadable { at: at + place })?);
        }
    }
    match (status, end) {
        (None, Some(end)) => Err(Problem::HeadUnreadable { at: end }),
        (status, _) => Ok(status),
    }
}

/// The field line `text`, which starts at `at`, and whose CR is at `end` where it has come: a name
/// of token characters, a colon, and a value. No space before the colon (RFC 9112 section 5.1),
/// and no space or tab at the start of a line.
fn field_line(text: &[u8], at: usize, end: Option<usize>) -> Result<(), Problem> {
    let colon = text.iter().position(|byte| *byte == b':');
    for (place, &byte) in text.iter().enumerate() {
        let valid = match colon {
            Some(0) => false,
            Some(colon) if place == colon => true,
            Some(colon) if place > colon => is_text(byte),
            _ => is_token(byte),
        };
        if !valid {
            // The line cut at this byte is the empty line, or holds its colon.
            let whole = place == 0 || colon.is_some_and(|colon| colon < place);
            return Err(refused(text, at, place, whole));
        }
    }
    match (colon, end) {
        (None, Some(end)) => Err(Problem::HeadUnreadable { at: end }),
        _ => Ok(()),
    }
}

/// The refusal of the byte at `place` of a line.
///
/// A CR could end the line, so the bytes up to it are judged as a whole line, ended there. Where
/// that whole line breaks a rule, as a status line too short does, the refusal names the CR. Where
/// it passes, which `whole` says, the CR is wrong only because the byte after it is not LF, so the
/// refusal names that byte. Where the CR is the last byte of `text`, as in `OK\r\r\n`, the byte
/// after it is the CR that the caller took off as the end of the line. Each way, the bytes up to
/// the byte named give the same refusal (found by the fuzz target `proxy_head`).
fn refused(text: &[u8], at: usize, place: usize, whole: bool) -> Problem {
    let after = match (text.get(place), whole) {
        (Some(b'\r'), true) => 1,
        _ => 0,
    };
    Problem::HeadUnreadable {
        at: at + place + after,
    }
}

/// A byte of a reason phrase or of a field value: a tab, a space, a visible character, or a byte
/// of `obs-text` (RFC 9110 section 5.5).
fn is_text(byte: u8) -> bool {
    matches!(byte, b'\t' | b' ' | 0x21..=0x7E | 0x80..=0xFF)
}

/// A character of a token, the name of a field (RFC 9110 section 5.6.2).
fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

#[cfg(any(test, fuzzing))]
pub mod oracle;
#[cfg(test)]
mod tests;
