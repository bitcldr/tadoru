//! The lists of a node that let in more of the internet than an operator likely meant, found from
//! the listeners and the lists alone. Each one is a warning and no refusal, because an operator can
//! mean it.
//!
//! Two cases. A listener of plain DNS at a global address, where `allow_recursion` allows a range
//! that is not global: a datagram needs no handshake, so a machine of the internet can forge a
//! source of that range. The server answers such a source over UDP as a stranger there, unless
//! `recursion_private_on_global` is on, and then it resolves for it. And a list that holds every
//! public address of a family: `allow_recursion` with a listener of that family at a global
//! address, which makes an open resolver, and `rate_bypass`, which makes a server with no limits.
//!
//! In `core` because the binary logs these at each start and each revision, and `api` lists them
//! in its health report, from the same lists.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use dns_proto::IpNet;

use crate::access::Sign;
use crate::address::{holds_every_public_address, holds_non_global, is_global};
use crate::listen_entry::ListenEntry;
use crate::recursion::Recursion;

/// The setting of `node.toml` that a warning is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExposedSetting {
    /// `allow_recursion`, the recursion list of plain DNS.
    AllowRecursion,
    /// `rate_bypass`, the clients that no rate limit holds.
    RateBypass,
}

impl ExposedSetting {
    /// The name of the setting in `node.toml`.
    #[must_use]
    pub fn setting(self) -> &'static str {
        match self {
            Self::AllowRecursion => "allow_recursion",
            Self::RateBypass => "rate_bypass",
        }
    }
}

/// Why a list is named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExposureReason {
    /// The list allows a range that holds an address that is not global, such as a private range,
    /// and a listener of its family is at a global address.
    PrivateRange,
    /// The list holds every public address of a family.
    EveryPublicAddress,
}

/// One list that lets in more of the internet than an operator likely meant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exposure {
    /// `allow_recursion` allows `range`, which holds an address that is not global, and
    /// `listener`, an entry of `listen` of the family of `range`, is at a global address.
    PrivateRange { listener: ListenEntry, range: IpNet },
    /// `allow_recursion` holds every public address of `family`, `0.0.0.0/0` or `::/0`, and
    /// `listener`, an entry of `listen` of that family, is at a global address.
    OpenRecursion {
        listener: ListenEntry,
        family: IpNet,
    },
    /// `rate_bypass` holds every public address of `family`, `0.0.0.0/0` or `::/0`. It holds on
    /// every listener, so it names none.
    OpenBypass { family: IpNet },
}

impl Exposure {
    /// The setting that the warning is about.
    #[must_use]
    pub fn setting(&self) -> ExposedSetting {
        match self {
            Self::PrivateRange { .. } | Self::OpenRecursion { .. } => {
                ExposedSetting::AllowRecursion
            }
            Self::OpenBypass { .. } => ExposedSetting::RateBypass,
        }
    }

    /// Why the setting is named.
    #[must_use]
    pub fn reason(&self) -> ExposureReason {
        match self {
            Self::PrivateRange { .. } => ExposureReason::PrivateRange,
            Self::OpenRecursion { .. } | Self::OpenBypass { .. } => {
                ExposureReason::EveryPublicAddress
            }
        }
    }

    /// The entry of `listen` at a global address, or `None` for `rate_bypass`.
    #[must_use]
    pub fn listener(&self) -> Option<&ListenEntry> {
        match self {
            Self::PrivateRange { listener, .. } | Self::OpenRecursion { listener, .. } => {
                Some(listener)
            }
            Self::OpenBypass { .. } => None,
        }
    }

    /// The allow entry of a private range, or the whole family of a list that holds every public
    /// address of it.
    #[must_use]
    pub fn range(&self) -> IpNet {
        match self {
            Self::PrivateRange { range, .. } => *range,
            Self::OpenRecursion { family, .. } | Self::OpenBypass { family } => *family,
        }
    }
}

/// Each exposure of a node whose `listen` is `listen`, whose `allow_recursion` is `recursion`, and
/// whose `rate_bypass` is `bypass`, in the order of the listeners and then of the list.
///
/// For each listener at a global address, as [`is_global`] reads it: one exposure where the allow
/// entries of `recursion` hold every public address of its family, and otherwise one for each
/// allow entry of its family that holds an address that is not global. A list that lets in the
/// whole internet lets in each private source too, so the one warning says all. A listener at an
/// address that is not global gets none: a home server at `192.168.1.2` is meant to answer the
/// house. Then one for each family of which `bypass` holds every public address, whatever the
/// listeners are.
///
/// The check reads the allow entries alone, with no deny entry applied, as the refusals of a list
/// of proxies read them.
#[must_use]
pub fn exposures(listen: &[ListenEntry], recursion: &Recursion, bypass: &[IpNet]) -> Vec<Exposure> {
    let allowed: Vec<IpNet> = recursion
        .entries()
        .iter()
        .filter(|entry| entry.sign == Sign::Allow)
        .map(|entry| entry.net)
        .collect();
    let mut found = Vec::new();
    for listener in listen {
        let address = listener.address().ip();
        if !is_global(address) {
            continue;
        }
        let v4 = address.to_canonical().is_ipv4();
        if holds_every_public_address(&allowed, v4) {
            found.extend(family(v4).map(|family| Exposure::OpenRecursion {
                listener: listener.clone(),
                family,
            }));
            continue;
        }
        for range in &allowed {
            if range.address().is_ipv4() == v4 && holds_non_global(*range) {
                found.push(Exposure::PrivateRange {
                    listener: listener.clone(),
                    range: *range,
                });
            }
        }
    }
    for v4 in [true, false] {
        if holds_every_public_address(bypass, v4) {
            found.extend(family(v4).map(|family| Exposure::OpenBypass { family }));
        }
    }
    found
}

/// The whole family, IPv4 where `v4` holds. A prefix of zero bits from the unspecified address is
/// always a range, so this is never `None`.
fn family(v4: bool) -> Option<IpNet> {
    let start = match v4 {
        true => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        false => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    IpNet::new(start, 0)
}
