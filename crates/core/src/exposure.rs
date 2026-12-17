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

    /// The words of the warning, on a node whose `recursion_private_on_global` is
    /// `private_on_global`: the line of the log at each start and each revision.
    #[must_use]
    pub fn line(&self, private_on_global: bool) -> String {
        let setting = self.setting().setting();
        let family = match self.range().address().is_ipv4() {
            true => "IPv4",
            false => "IPv6",
        };
        match self {
            Self::PrivateRange { listener, range } if private_on_global => format!(
                "{setting} allows {range}, which holds addresses that are not global, and \
                 {listener} is a global address. With recursion_private_on_global = true, a \
                 machine of the internet can forge such a source over UDP and get recursion. Drop \
                 UDP to port {port} from the addresses of {range} that are not global on the \
                 outside interface, as \"A listener at a global address\" in \
                 manual/server/configuration.md shows",
                port = listener.address().port(),
            ),
            Self::PrivateRange { listener, range } => format!(
                "{setting} allows {range}, which holds addresses that are not global, and \
                 {listener} is a global address. Over UDP, such a source of {range} gets no \
                 recursion there, because a machine of the internet can forge it. Where your own \
                 clients ask {listener} from such a source, as over a VPN, set \
                 recursion_private_on_global = true and drop UDP to port {port} from those \
                 addresses on the outside interface, as \"A listener at a global address\" in \
                 manual/server/configuration.md shows",
                port = listener.address().port(),
            ),
            Self::OpenRecursion { listener, .. } => format!(
                "{setting} holds every public {family} address, and {listener} is a global \
                 address, so this server resolves for any machine of the internet there. Name \
                 your own networks in {setting}"
            ),
            Self::OpenBypass { .. } => format!(
                "{setting} holds every public {family} address, so no rate limit holds any \
                 client. Name the machines that need no limit in {setting}"
            ),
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn at(text: &str) -> ListenEntry {
        ListenEntry::new(text.parse().unwrap(), None)
    }

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
    }

    /// The words of each case are those that the binary logs, with no node to read: the two texts
    /// of a private range, one for each value of `recursion_private_on_global`, an open resolver
    /// with the family of its listener, and a bypass of every address with no listener. Breaks:
    /// swap the two texts of a private range, name the wrong family, or name a listener for the
    /// bypass.
    #[test]
    fn each_case_has_its_words() {
        let private = Exposure::PrivateRange {
            listener: at("1.2.3.4:53"),
            range: net("10.0.0.0/8"),
        };
        assert_eq!(
            private.line(false),
            "allow_recursion allows 10.0.0.0/8, which holds addresses that are not global, and \
             1.2.3.4:53 is a global address. Over UDP, such a source of 10.0.0.0/8 gets no \
             recursion there, because a machine of the internet can forge it. Where your own \
             clients ask 1.2.3.4:53 from such a source, as over a VPN, set \
             recursion_private_on_global = true and drop UDP to port 53 from those addresses on \
             the outside interface, as \"A listener at a global address\" in \
             manual/server/configuration.md shows"
        );
        assert_eq!(
            private.line(true),
            "allow_recursion allows 10.0.0.0/8, which holds addresses that are not global, and \
             1.2.3.4:53 is a global address. With recursion_private_on_global = true, a machine \
             of the internet can forge such a source over UDP and get recursion. Drop UDP to port \
             53 from the addresses of 10.0.0.0/8 that are not global on the outside interface, as \
             \"A listener at a global address\" in manual/server/configuration.md shows"
        );
        let open = Exposure::OpenRecursion {
            listener: at("[2606:4700::1]:53"),
            family: net("::/0"),
        };
        assert_eq!(
            open.line(false),
            "allow_recursion holds every public IPv6 address, and [2606:4700::1]:53 is a global \
             address, so this server resolves for any machine of the internet there. Name your \
             own networks in allow_recursion"
        );
        let bypass = Exposure::OpenBypass {
            family: net("0.0.0.0/0"),
        };
        assert_eq!(
            bypass.line(true),
            "rate_bypass holds every public IPv4 address, so no rate limit holds any client. Name \
             the machines that need no limit in rate_bypass"
        );
    }
}
