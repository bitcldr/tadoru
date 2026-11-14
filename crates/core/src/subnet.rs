//! What this server does with the EDNS Client Subnet option (RFC 7871).

use std::net::IpAddr;

use dns_proto::IpNet;

/// How many bits of a client's address this server sends, per family.
///
/// Also the most it caches answers for, which section 11.3 ties to the number sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendBits {
    pub v4: u8,
    pub v6: u8,
}

/// The networks that an operator declares in place of the address of a client, at most one of
/// each family: `ecs_network` (ADR-341 point 6).
///
/// A query of a client that sent no option carries the network of its family, where the outbound
/// direction is on. Two networks of one family cannot be held, so the type has no way to say which
/// of two goes out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeclaredNetwork {
    v4: Option<IpNet>,
    v6: Option<IpNet>,
}

impl DeclaredNetwork {
    /// The declaration of `networks`, or `None` where two are of one family. An empty list
    /// declares nothing.
    #[must_use]
    pub fn of(networks: &[IpNet]) -> Option<Self> {
        let mut declared = Self::default();
        for network in networks {
            let slot = match network.address() {
                IpAddr::V4(_) => &mut declared.v4,
                IpAddr::V6(_) => &mut declared.v6,
            };
            if slot.replace(*network).is_some() {
                return None;
            }
        }
        Some(declared)
    }

    /// The network that stands in for `client`, or `None` where none of its family is declared.
    /// An IPv4 client that arrives written as IPv6 (`::ffff:192.0.2.1`) takes the IPv4 network.
    #[must_use]
    pub fn for_client(&self, client: IpAddr) -> Option<IpNet> {
        match client.to_canonical() {
            IpAddr::V4(_) => self.v4,
            IpAddr::V6(_) => self.v6,
        }
    }

    /// The declared networks, IPv4 first.
    pub fn networks(&self) -> impl Iterator<Item = IpNet> + '_ {
        self.v4.iter().chain(self.v6.iter()).copied()
    }

    /// Whether no network is declared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.v4.is_none() && self.v6.is_none()
    }
}

/// Both directions of the option, both off by default (RFC 7871 sections 11.1 and 12.1).
///
/// Outbound is this server telling an authoritative server where its client is. Inbound is a
/// sender telling this server where its own client is, which counts only where the sender is
/// trusted. In `core` for the reason [`crate::Recursion`] is: `config` reads it from two files,
/// `pipeline` and `resolver` act on it, and neither may depend on `config`
/// (`05-recursive-resolver/08-ecs.md`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubnetPolicy {
    /// The bits sent, or `None` where no option is ever added.
    send: Option<SendBits>,
    /// Whether an option from a trusted sender is honoured.
    accept_trusted: bool,
    /// The senders whose option is honoured, where `accept_trusted` is on.
    trust: Vec<IpNet>,
    /// The networks that stand in for a client that sent no option, empty by default.
    network: DeclaredNetwork,
}

impl SubnetPolicy {
    /// Send `send` bits where it is `Some`, and honour an option from `trust` where
    /// `accept_trusted` is on.
    #[must_use]
    pub fn new(send: Option<SendBits>, accept_trusted: bool, trust: Vec<IpNet>) -> Self {
        Self {
            send,
            accept_trusted,
            trust,
            network: DeclaredNetwork::default(),
        }
    }

    /// The same policy, with `network` standing in for a client that sent no option.
    #[must_use]
    pub fn with_network(self, network: DeclaredNetwork) -> Self {
        Self { network, ..self }
    }

    /// The networks that stand in for a client that sent no option.
    #[must_use]
    pub fn network(&self) -> DeclaredNetwork {
        self.network
    }

    /// The bits sent, or `None` where the outbound direction is off.
    #[must_use]
    pub fn send(&self) -> Option<SendBits> {
        self.send
    }

    /// The most bits this server sends and caches for an address of this family, or `None`
    /// where the outbound direction is off.
    #[must_use]
    pub fn bits_for(&self, address: IpAddr) -> Option<u8> {
        self.send.map(|bits| match address {
            IpAddr::V4(_) => bits.v4,
            IpAddr::V6(_) => bits.v6,
        })
    }

    /// Whether an option from `sender` is honoured: the inbound direction is on and the sender is
    /// in the trust list.
    #[must_use]
    pub fn trusts(&self, sender: IpAddr) -> bool {
        self.accept_trusted && self.trust.iter().any(|range| range.contains(sender))
    }

    /// Whether an option from a trusted sender is honoured at all.
    #[must_use]
    pub fn accepts_trusted(&self) -> bool {
        self.accept_trusted
    }

    /// The trusted senders, in the order they were written.
    #[must_use]
    pub fn trust(&self) -> &[IpNet] {
        &self.trust
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn off_by_default() {
        let policy = SubnetPolicy::default();
        assert_eq!(policy.bits_for("192.0.2.1".parse().unwrap()), None);
        assert!(!policy.trusts("10.0.0.5".parse().unwrap()));
    }

    #[test]
    fn a_sender_is_trusted_only_where_accepting_is_on() {
        let trust = vec![IpNet::parse("10.0.0.5").unwrap()];
        assert!(!SubnetPolicy::new(None, false, trust.clone()).trusts("10.0.0.5".parse().unwrap()));
        let on = SubnetPolicy::new(Some(SendBits { v4: 24, v6: 56 }), true, trust);
        assert!(on.trusts("10.0.0.5".parse().unwrap()));
        assert!(!on.trusts("10.0.0.6".parse().unwrap()));
        assert_eq!(on.bits_for("2001:db8::1".parse().unwrap()), Some(56));
    }

    /// One network of each family is held, two of one family are refused, and a client takes the
    /// network of its family. An IPv4 client written as IPv6 takes the IPv4 one. Break: read the
    /// family of the client without `to_canonical`.
    #[test]
    fn a_declaration_holds_one_network_of_each_family() {
        let net = |text: &str| IpNet::parse(text).unwrap();
        let both = DeclaredNetwork::of(&[net("2a00:1450::/32"), net("93.184.216.0/24")]).unwrap();
        assert_eq!(
            both.networks().collect::<Vec<_>>(),
            vec![net("93.184.216.0/24"), net("2a00:1450::/32")]
        );
        assert_eq!(
            both.for_client("::ffff:10.0.0.7".parse().unwrap()),
            Some(net("93.184.216.0/24"))
        );
        assert_eq!(
            both.for_client("fd00::7".parse().unwrap()),
            Some(net("2a00:1450::/32"))
        );
        assert_eq!(
            DeclaredNetwork::of(&[net("93.184.216.0/24"), net("9.9.9.0/24")]),
            None
        );
        let four = DeclaredNetwork::of(&[net("93.184.216.0/24")]).unwrap();
        assert_eq!(four.for_client("fd00::7".parse().unwrap()), None);
        assert!(DeclaredNetwork::of(&[]).unwrap().is_empty());
        assert!(!four.is_empty());
    }
}
