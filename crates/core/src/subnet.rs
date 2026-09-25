//! What this server does with the EDNS Client Subnet option (RFC 7871).

use std::net::IpAddr;

use crate::ip_net::IpNet;

/// How many bits of a client's address this server sends, per family.
///
/// Also the most it caches answers for, which section 11.3 ties to the number sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendBits {
    pub v4: u8,
    pub v6: u8,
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
        }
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
}
