//! The secondaries that a zone notifies when its serial changes (`docs/12-zone-replication/04-notify.md`,
//! ADR-313).
//!
//! The list lives here rather than in `config` for the reason the rules of a transfer do: `config`
//! checks it as it reads a revision, and the task that sends NOTIFY reads it from the zones of the
//! live set. Both reach `zone` (ADR-073).

use std::net::{SocketAddr, SocketAddrV6};

/// The notify list of a zone, or of `[zones]`: the addresses of the secondaries to notify, each
/// once, in the order of the file. Each address is canonical ([`NotifyTargets::canonical`]), so an
/// IPv4 address written in its mapped IPv6 form is the IPv4 address, and a link-local address keeps
/// the link that it is on. No entry notifies nobody, which is the default.
///
/// The list holds addresses, and never names, so no record of a zone chooses where this server
/// sends a datagram (ADR-313). `config` refuses an entry that is no target, such as a multicast
/// address, before it builds one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NotifyTargets {
    targets: Vec<SocketAddr>,
}

impl NotifyTargets {
    /// The most targets that one list holds (ADR-313). More than any homelab has secondaries, and
    /// 200 zones of 16 make 3,200 rounds at most.
    pub const MAX_TARGETS: usize = 16;

    /// These targets, each made canonical, or `None` past [`NotifyTargets::MAX_TARGETS`] or where
    /// one target is there twice after that. `192.0.2.53:53` and `[::ffff:192.0.2.53]:53` are one
    /// target, and `[fe80::53%2]:53` and `[fe80::53%3]:53` are two.
    pub fn new(targets: Vec<SocketAddr>) -> Option<Self> {
        if targets.len() > Self::MAX_TARGETS {
            return None;
        }
        let mut canonical: Vec<SocketAddr> = Vec::with_capacity(targets.len());
        for target in targets {
            let target = Self::canonical(target);
            if canonical.contains(&target) {
                return None;
            }
            canonical.push(target);
        }
        Some(Self { targets: canonical })
    }

    /// `target` as a list holds it, so two targets are one where they hold the same address, port
    /// and scope. An IPv4 address in its mapped IPv6 form is the IPv4 address. An IPv6 address keeps
    /// its scope where it is unicast link-local, because `fe80::53%2` and `fe80::53%3` are one
    /// address on two links, which are two machines (RFC 4007 section 6). Every other IPv6 address
    /// drops its scope and its flow label, which name nothing for it. `config` compares two
    /// endpoints of its files the same way.
    pub fn canonical(target: SocketAddr) -> SocketAddr {
        let SocketAddr::V6(six) = target else {
            return target;
        };
        let ip = *six.ip();
        if let Some(four) = ip.to_ipv4_mapped() {
            return SocketAddr::new(four.into(), six.port());
        }
        let scope = match ip.is_unicast_link_local() {
            true => six.scope_id(),
            false => 0,
        };
        SocketAddr::V6(SocketAddrV6::new(ip, six.port(), 0, scope))
    }

    /// The targets, in the order of the file.
    pub fn targets(&self) -> &[SocketAddr] {
        &self.targets
    }

    pub fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    /// The octets that the list holds on the heap, for [`crate::Zone::footprint`].
    pub(crate) fn heap_bound(&self) -> usize {
        crate::footprint::items::<SocketAddr>(self.targets.capacity())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    /// Sixteen targets make a list, and seventeen do not.
    #[test]
    fn a_list_holds_sixteen_targets() {
        let many: Vec<SocketAddr> = (1..=17u8)
            .map(|n| SocketAddr::new([192, 0, 2, n].into(), 53))
            .collect();
        let sixteen = NotifyTargets::new(many[..16].to_vec()).unwrap();
        assert_eq!(sixteen.targets(), &many[..16]);
        assert_eq!(NotifyTargets::new(many), None);
    }

    /// One address twice is refused, also where one of the two is the IPv6 form of the other. The
    /// control: the same address on another port is another target.
    #[test]
    fn an_address_twice_is_refused_in_either_form() {
        assert_eq!(
            NotifyTargets::new(vec![at("192.0.2.53:53"), at("192.0.2.53:53")]),
            None
        );
        assert_eq!(
            NotifyTargets::new(vec![at("192.0.2.53:53"), at("[::ffff:192.0.2.53]:53")]),
            None
        );
        let two = NotifyTargets::new(vec![at("192.0.2.53:53"), at("192.0.2.53:5300")]).unwrap();
        assert_eq!(two.targets(), &[at("192.0.2.53:53"), at("192.0.2.53:5300")]);
    }

    /// A link-local address keeps its scope, so one address on two links is two targets, and the
    /// same address on one link twice is one. The control: a global IPv6 address drops its scope,
    /// so `%2` and no scope are one target.
    #[test]
    fn a_link_local_target_keeps_its_link() {
        let two = NotifyTargets::new(vec![at("[fe80::53%2]:53"), at("[fe80::53%3]:53")]).unwrap();
        assert_eq!(
            two.targets()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["[fe80::53%2]:53", "[fe80::53%3]:53"]
        );
        assert_eq!(
            NotifyTargets::new(vec![at("[fe80::53%2]:53"), at("[fe80::53%2]:53")]),
            None
        );
        assert_eq!(
            NotifyTargets::new(vec![at("[2001:db8::53%2]:53"), at("[2001:db8::53]:53")]),
            None
        );
        assert_eq!(
            NotifyTargets::canonical(at("[2001:db8::53%2]:53")).to_string(),
            "[2001:db8::53]:53"
        );
    }

    /// An IPv4 address in its IPv6 form is held as the IPv4 address, and an IPv6 address stays.
    #[test]
    fn a_target_is_held_canonical() {
        let list = NotifyTargets::new(vec![
            at("[::ffff:192.0.2.53]:5300"),
            at("[2001:db8::53]:53"),
        ])
        .unwrap();
        assert_eq!(
            list.targets(),
            &[at("192.0.2.53:5300"), at("[2001:db8::53]:53")]
        );
    }
}
