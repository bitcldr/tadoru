//! The codec of a SOCKS5 client: the bytes that it writes, and the replies of the proxy that it
//! reads ([RFC 1928](https://datatracker.ietf.org/doc/html/rfc1928) and
//! [RFC 1929](https://datatracker.ietf.org/doc/html/rfc1929)).
//!
//! No IO and no async code, the same rule as `dns-proto`. The client offers one method, writes the
//! user and the password where the proxy chose that method, and sends `CONNECT`. [`Request::new`]
//! checks every field before any byte exists to write. [`read`] reads one reply and never asks for
//! a byte past it, so the first byte of the tunnel stays in the socket for the caller
//! (`11-console-parity/08-outbound-proxy.md`, "The codec of SOCKS5").

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use tadoru_core::Destination;
use tadoru_core::Secret;
use tadoru_core::secret::REDACTED;

use crate::Problem;

/// The longest reply: 4 bytes of head, a length byte, 255 bytes of a domain, and 2 of port.
pub const LONGEST: usize = 262;

/// The values of the wire, by the names of RFC 1928 and RFC 1929.
mod wire {
    /// VER of every message of RFC 1928.
    pub(super) const VERSION: u8 = 5;
    /// VER of the user and password messages of RFC 1929.
    pub(super) const LOGIN_VERSION: u8 = 1;
    /// CMD `CONNECT`.
    pub(super) const CONNECT: u8 = 1;
    /// RSV.
    pub(super) const RESERVED: u8 = 0;
    /// STATUS of a login that the proxy took.
    pub(super) const LOGIN_TAKEN: u8 = 0;
    /// ATYP of an IPv4 address.
    pub(super) const IPV4: u8 = 1;
    /// ATYP of a domain name, after a byte of length.
    pub(super) const DOMAIN: u8 = 3;
    /// ATYP of an IPv6 address.
    pub(super) const IPV6: u8 = 4;
    /// METHOD X'FF': the proxy accepts none of the methods offered.
    pub(super) const NO_ACCEPTABLE: u8 = 0xFF;
    /// The fixed head of the reply of `CONNECT`: VER, REP, RSV and ATYP.
    pub(super) const HEAD: usize = 4;
    /// BND.PORT.
    pub(super) const PORT: usize = 2;
}

/// The method of authentication that the client offers. It offers exactly one: the user and the
/// password where a user is set, and none where no user is set. So a proxy cannot skip a
/// credential that the operator wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// X'00', NO AUTHENTICATION REQUIRED.
    NoAuthentication,
    /// X'02', USERNAME/PASSWORD of RFC 1929.
    UsernamePassword,
}

impl Method {
    const fn to_wire(self) -> u8 {
        match self {
            Self::NoAuthentication => 0x00,
            Self::UsernamePassword => 0x02,
        }
    }
}

/// The destination of `CONNECT`, as SOCKS5 writes it.
///
/// A [`Destination`] converts to it. Its host is at most 253 bytes, by `PeerName::parse`, so the
/// bound of 255 bytes of the codec is reached only through `Address::Domain` with a host of its
/// own. The codec keeps that bound itself, because the length is one byte on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Address<'a> {
    /// An IP address and a port. An IPv4-mapped IPv6 address is written in its IPv4 form. The
    /// wire has no place for the scope of an IPv6 address, so it is dropped.
    Ip(SocketAddr),
    /// A host name, which the proxy resolves, and a port.
    Domain {
        /// The host, 1 to 255 bytes.
        host: &'a str,
        /// The port.
        port: u16,
    },
}

impl<'a> From<&'a Destination> for Address<'a> {
    fn from(destination: &'a Destination) -> Self {
        match destination {
            Destination::Address(address) => Self::Ip(*address),
            Destination::Name { host, port } => Self::Domain {
                host: host.as_str(),
                port: *port,
            },
        }
    }
}

/// The user and the password of RFC 1929. Its `Debug` prints neither.
#[derive(Clone, Copy)]
pub struct Login<'a> {
    /// The user of `outbound_proxy_user`, 1 to 255 bytes.
    pub user: &'a str,
    /// The password of the node secret `outbound_proxy_password`, 1 to 255 bytes.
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

/// Every byte that the client writes, checked whole before the first one can go out.
///
/// The caller writes [`Request::offer`] and reads [`Reply::Method`]. Where the method is
/// [`Method::UsernamePassword`], it writes [`Request::expose_login`] and reads [`Reply::Login`].
/// Then it writes [`Request::connect`] and reads [`Reply::Connect`].
///
/// It holds the password, so it has no `PartialEq`: a comparison of its bytes would not be constant
/// in time, as the comparison of a [`Secret`] is.
#[derive(Clone)]
pub struct Request {
    method: Method,
    login: Option<Vec<u8>>,
    connect: Vec<u8>,
}

impl Request {
    /// The request to `CONNECT` to `address`, with the user and the password of `login` where one
    /// is set. It refuses a domain, a user or a password that is empty or longer than 255 bytes,
    /// so a value that SOCKS5 cannot carry fails before any byte is written. It never cuts a
    /// value.
    pub fn new(address: Address<'_>, login: Option<Login<'_>>) -> Result<Self, Problem> {
        let connect = connect(address)?;
        let login = login.map(login_bytes).transpose()?;
        let method = match login {
            Some(_) => Method::UsernamePassword,
            None => Method::NoAuthentication,
        };
        Ok(Self {
            method,
            login,
            connect,
        })
    }

    /// The one method that [`Request::offer`] names.
    #[must_use]
    pub fn method(&self) -> Method {
        self.method
    }

    /// The method offer: VER, NMETHODS of 1, and the method.
    #[must_use]
    pub fn offer(&self) -> [u8; 3] {
        [wire::VERSION, 1, self.method.to_wire()]
    }

    /// The request of RFC 1929, where a login is set: VER of 1, ULEN, UNAME, PLEN and PASSWD.
    ///
    /// Named `expose` as [`Secret::expose`] is: the call site says that the password leaves the
    /// type.
    #[must_use]
    pub fn expose_login(&self) -> Option<&[u8]> {
        self.login.as_deref()
    }

    /// The request of `CONNECT`: VER, CMD, RSV, ATYP, DST.ADDR and DST.PORT.
    #[must_use]
    pub fn connect(&self) -> &[u8] {
        &self.connect
    }
}

/// The method, whether a login is set, and the request of `CONNECT`, whose destination is not
/// secret. Never the user or the password.
impl fmt::Debug for Request {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Request")
            .field("method", &self.method)
            .field("login", &self.login.as_ref().map(|_| "set"))
            .field("connect", &self.connect)
            .finish()
    }
}

/// The length byte of a field of 1 to 255 bytes, or `empty` or `long`.
fn length(value: &str, empty: Problem, long: Problem) -> Result<u8, Problem> {
    match u8::try_from(value.len()) {
        Ok(0) => Err(empty),
        Ok(length) => Ok(length),
        Err(_) => Err(long),
    }
}

fn connect(address: Address<'_>) -> Result<Vec<u8>, Problem> {
    let mut out = vec![wire::VERSION, wire::CONNECT, wire::RESERVED];
    let port = match address {
        Address::Ip(socket) => {
            let ip = match socket.ip() {
                IpAddr::V6(six) => six.to_ipv4_mapped().map_or(IpAddr::V6(six), IpAddr::V4),
                four => four,
            };
            match ip {
                IpAddr::V4(four) => {
                    out.push(wire::IPV4);
                    out.extend(four.octets());
                }
                IpAddr::V6(six) => {
                    out.push(wire::IPV6);
                    out.extend(six.octets());
                }
            }
            socket.port()
        }
        Address::Domain { host, port } => {
            let size = length(host, Problem::NameEmpty, Problem::NameTooLong)?;
            out.extend([wire::DOMAIN, size]);
            out.extend(host.as_bytes());
            port
        }
    };
    out.extend(port.to_be_bytes());
    Ok(out)
}

fn login_bytes(login: Login<'_>) -> Result<Vec<u8>, Problem> {
    let user = length(login.user, Problem::UserEmpty, Problem::UserTooLong)?;
    let password = login.password.expose();
    let size = length(password, Problem::PasswordEmpty, Problem::PasswordTooLong)?;
    let mut out = Vec::with_capacity(3 + login.user.len() + password.len());
    out.extend([wire::LOGIN_VERSION, user]);
    out.extend(login.user.as_bytes());
    out.push(size);
    out.extend(password.as_bytes());
    Ok(out)
}

/// Which reply the caller reads next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// The method that the proxy chose: VER and METHOD. It holds the method that the client
    /// offered, the one that the proxy can choose.
    Method(Method),
    /// The answer to the user and the password: VER and STATUS.
    Login,
    /// The reply of `CONNECT`: VER, REP, RSV, ATYP, BND.ADDR and BND.PORT.
    Connect,
}

/// How far the reader got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Read {
    /// The reply is not complete. Read exactly `more` bytes, then call again.
    Incomplete {
        /// The bytes up to the next field that the reader checks. Never past the reply.
        more: usize,
    },
    /// The reply is complete and took `length` bytes of the input. The rest is the tunnel's.
    Complete {
        /// The length of the reply.
        length: usize,
    },
}

/// Read one reply of kind `reply` from the start of `input`, which holds every byte read so far.
///
/// The reader checks each field as soon as its byte is present, in the order of the wire, and only
/// then looks at the next. Where every byte present passes and the reply is not complete, it asks
/// for the bytes up to the next field that it checks. The reply of `CONNECT` is read as VER and
/// REP, then RSV and ATYP, then the address and the port, so a reply code that is not 0 refuses
/// after 2 bytes. The bound address is thrown away. The reader allocates nothing.
pub fn read(input: &[u8], reply: Reply) -> Result<Read, Problem> {
    match reply {
        Reply::Method(offered) => method(input, offered),
        Reply::Login => login(input),
        Reply::Connect => connect_reply(input),
    }
}

/// The ask for the bytes from the end of `input` to `point`, the end of the next group of fields.
fn ask(input: &[u8], point: usize) -> Read {
    Read::Incomplete {
        more: point.saturating_sub(input.len()),
    }
}

fn method(input: &[u8], offered: Method) -> Result<Read, Problem> {
    let Some(&version) = input.first() else {
        return Ok(ask(input, 2));
    };
    if version != wire::VERSION {
        return Err(Problem::Version {
            expected: wire::VERSION,
            found: version,
        });
    }
    let Some(&chosen) = input.get(1) else {
        return Ok(ask(input, 2));
    };
    if chosen == wire::NO_ACCEPTABLE {
        return Err(Problem::NoAcceptableMethod { offered });
    }
    if chosen != offered.to_wire() {
        return Err(Problem::MethodNotOffered { method: chosen });
    }
    Ok(Read::Complete { length: 2 })
}

fn login(input: &[u8]) -> Result<Read, Problem> {
    let Some(&version) = input.first() else {
        return Ok(ask(input, 2));
    };
    if version != wire::LOGIN_VERSION {
        return Err(Problem::Version {
            expected: wire::LOGIN_VERSION,
            found: version,
        });
    }
    let Some(&status) = input.get(1) else {
        return Ok(ask(input, 2));
    };
    if status != wire::LOGIN_TAKEN {
        return Err(Problem::LoginRefused { status });
    }
    Ok(Read::Complete { length: 2 })
}

fn connect_reply(input: &[u8]) -> Result<Read, Problem> {
    let Some(&version) = input.first() else {
        return Ok(ask(input, 2));
    };
    if version != wire::VERSION {
        return Err(Problem::Version {
            expected: wire::VERSION,
            found: version,
        });
    }
    let Some(&code) = input.get(1) else {
        return Ok(ask(input, 2));
    };
    if let Some(code) = ReplyCode::new(code) {
        return Err(Problem::Refused(code));
    }
    let Some(&reserved) = input.get(2) else {
        return Ok(ask(input, wire::HEAD));
    };
    if reserved != wire::RESERVED {
        return Err(Problem::Reserved { found: reserved });
    }
    let Some(&atyp) = input.get(3) else {
        return Ok(ask(input, wire::HEAD));
    };
    let length = match atyp {
        wire::IPV4 => wire::HEAD + 4 + wire::PORT,
        wire::IPV6 => wire::HEAD + 16 + wire::PORT,
        wire::DOMAIN => {
            let Some(&size) = input.get(wire::HEAD) else {
                return Ok(ask(input, wire::HEAD + 1));
            };
            if size == 0 {
                return Err(Problem::EmptyDomain);
            }
            wire::HEAD + 1 + usize::from(size) + wire::PORT
        }
        found => return Err(Problem::AddressType { found }),
    };
    Ok(match input.len() < length {
        true => ask(input, length),
        false => Read::Complete { length },
    })
}

/// The reply code of a refusal, REP of RFC 1928 section 6, from 1 to 255.
///
/// A newtype, not an enum: codes 9 to 255 are unassigned, and Tor answers with codes from X'F0'
/// to X'F6'. Code 0 is success, so [`ReplyCode::new`] makes no code of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReplyCode(u8);

impl ReplyCode {
    /// X'01'.
    pub const GENERAL_FAILURE: Self = Self(1);
    /// X'02'.
    pub const NOT_ALLOWED: Self = Self(2);
    /// X'03'.
    pub const NETWORK_UNREACHABLE: Self = Self(3);
    /// X'04'.
    pub const HOST_UNREACHABLE: Self = Self(4);
    /// X'05'.
    pub const CONNECTION_REFUSED: Self = Self(5);
    /// X'06'.
    pub const TTL_EXPIRED: Self = Self(6);
    /// X'07'.
    pub const COMMAND_NOT_SUPPORTED: Self = Self(7);
    /// X'08'.
    pub const ADDRESS_TYPE_NOT_SUPPORTED: Self = Self(8);

    /// The code of `value`, or `None` for 0, which is success.
    #[must_use]
    pub const fn new(value: u8) -> Option<Self> {
        match value {
            0 => None,
            code => Some(Self(code)),
        }
    }

    /// The code as a number.
    #[must_use]
    pub const fn value(self) -> u8 {
        self.0
    }
}

/// Codes 1 to 8 by their names of RFC 1928 section 6, and every other code by its number in
/// hexadecimal, as `reply code 0xF0`.
impl fmt::Display for ReplyCode {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match *self {
            Self::GENERAL_FAILURE => "general SOCKS server failure",
            Self::NOT_ALLOWED => "connection not allowed by ruleset",
            Self::NETWORK_UNREACHABLE => "network unreachable",
            Self::HOST_UNREACHABLE => "host unreachable",
            Self::CONNECTION_REFUSED => "connection refused",
            Self::TTL_EXPIRED => "TTL expired",
            Self::COMMAND_NOT_SUPPORTED => "command not supported",
            Self::ADDRESS_TYPE_NOT_SUPPORTED => "address type not supported",
            Self(code) => return write!(out, "reply code 0x{code:02X}"),
        };
        out.write_str(name)
    }
}

#[cfg(test)]
mod oracle;
#[cfg(any(test, fuzzing))]
pub mod properties;
#[cfg(test)]
mod tests;
