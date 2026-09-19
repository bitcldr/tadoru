//! What this server answers for a name a rule blocks.
//!
//! One value, checked where `blocking.toml` is read and rendered where the answer is built. No
//! DNS type is here: this says which addresses, and `pipeline` writes the records
//! (`04-blocking-and-first-deploy/04-blocking-responses.md`).

/// What this server answers for a name a rule blocks.
///
/// Variants rather than a mode beside optional addresses, so "NXDOMAIN with an address configured"
/// and "an address mode with no address" are not states anything has to explain
/// (`04-blocking-and-first-deploy/04-blocking-responses.md`).
///
/// In `core` because both `config`, which checks the setting where the file is read, and
/// `pipeline`, which turns the value into records, need the same shape, and neither may depend
/// on the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Blocked {
    /// The null address for A and AAAA, and an empty answer for every other type.
    ///
    /// The default, because it is the shape that keeps a client talking to this server. A browser
    /// with an encrypted resolver of its own reads NXDOMAIN as a broken resolver and goes looking
    /// for another one.
    #[default]
    Zero,
    /// An empty answer for every type, including the address types.
    ///
    /// What a blocker rule can ask for with `;reply=NODATA`, so an operator moving from one keeps
    /// what their old server answered.
    NoData,
    /// NXDOMAIN for every type.
    ///
    /// It blocks harder and breaks harder: a resolver may take it as "and nothing under it exists
    /// either" (RFC 8020), so one blocked name can take a name under it that nobody blocked.
    NxDomain,
    /// This address for A, and an empty answer for AAAA.
    V4(std::net::Ipv4Addr),
    /// This address for AAAA, and an empty answer for A.
    V6(std::net::Ipv6Addr),
    /// One of each.
    Both(std::net::Ipv4Addr, std::net::Ipv6Addr),
}

impl Blocked {
    /// The word a file writes for this answer: `zero`, `nodata`, `nxdomain` or `address`.
    ///
    /// Here rather than in each reader, because two readers that spell one value differently
    /// make an operator compare a file against an answer and find no relation. `config` renders
    /// `blocking.toml` back to text with it, and the management API answers a group's mode with
    /// it.
    ///
    /// Three variants answer `address`. The word says which shape the file wrote, and
    /// [`v4`](Self::v4) and [`v6`](Self::v6) say which addresses came with it.
    #[must_use]
    pub fn mode(&self) -> &'static str {
        match self {
            Self::Zero => "zero",
            Self::NoData => "nodata",
            Self::NxDomain => "nxdomain",
            Self::V4(_) | Self::V6(_) | Self::Both(..) => "address",
        }
    }

    /// The IPv4 address this answers with, where it answers with one.
    #[must_use]
    pub fn v4(&self) -> Option<std::net::Ipv4Addr> {
        match self {
            Self::V4(four) | Self::Both(four, _) => Some(*four),
            Self::Zero | Self::NoData | Self::NxDomain | Self::V6(_) => None,
        }
    }

    /// The IPv6 address this answers with, where it answers with one.
    #[must_use]
    pub fn v6(&self) -> Option<std::net::Ipv6Addr> {
        match self {
            Self::V6(six) | Self::Both(_, six) => Some(*six),
            Self::Zero | Self::NoData | Self::NxDomain | Self::V4(_) => None,
        }
    }
}
