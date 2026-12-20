//! The secondaries that a zone notifies when its serial changes, and who can notify a secondary
//! zone of this server.
//!
//! Both live here rather than in `config` for the reason the rules of a transfer do: `config`
//! checks them as it reads a revision, and the task that sends NOTIFY and the query path that
//! answers one read them from the zones of the live set. Each of them reaches `zone`.

use std::net::{IpAddr, SocketAddr, SocketAddrV6};

use dns_proto::{IpNet, Name};

/// The notify list of a zone, or of `[zones]`: the addresses of the secondaries to notify, each
/// once, in the order of the file. Each address is canonical ([`NotifyTargets::canonical`]), so an
/// IPv4 address written in its mapped IPv6 form is the IPv4 address, and a link-local address keeps
/// the link that it is on. No entry notifies nobody, which is the default.
///
/// The list holds addresses, and never names, so no record of a zone chooses where this server
/// sends a datagram. `config` refuses an entry that is no target, such as a multicast
/// address, before it builds one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NotifyTargets {
    targets: Vec<SocketAddr>,
}

impl NotifyTargets {
    /// The most targets that one list holds. More than any homelab has secondaries, and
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

/// Who can notify a secondary zone: the addresses of its primaries, in the order of its
/// `zone.toml`, and the networks of its own `notify_from`, or `None` where the file names none, so
/// the `notify_from` of `[zones]` decides. A zone of an operator whose
/// [`crate::Overrides::notifiers`] holds one is a secondary, and no other zone holds one, so it is
/// also the mark of a secondary in a set.
///
/// The primaries can always notify their zone, whatever `notify_from` says. An address proves a
/// network and no sender, so the networks bound the reach of a forged NOTIFY rather than close it.
/// The proof is a signature: a zone that names a TSIG key for its primaries takes a NOTIFY only
/// where that key signed it, from a sender that the addresses allow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notifiers {
    primaries: Vec<SocketAddr>,
    from: Option<Vec<IpNet>>,
    /// The name of the TSIG key that must sign each NOTIFY of the zone, in lower case, or `None`
    /// where the zone names none. Always the key of the zone's own `zone.toml`.
    key: Option<Name<'static>>,
    /// Whether the zone takes its copy over TLS or QUIC alone, from encrypted primaries. The
    /// addresses above are theirs, and no update of the zone goes to them over plain DNS.
    encrypted: bool,
}

/// Who the sender of a NOTIFY is to a secondary zone ([`Notifiers::sender`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifySender {
    /// The first primary of the zone, in the order of its `zone.toml`, at the address of the sender.
    Primary(SocketAddr),
    /// A host inside the `notify_from` in force, and no primary.
    Inside,
    /// Neither.
    Stranger,
}

impl Notifiers {
    /// The most networks of one `notify_from`.
    pub const MAX_FROM: usize = 64;

    /// The notifiers of a secondary, with each primary made canonical
    /// ([`NotifyTargets::canonical`]), or `None` where it names no primary, or more than
    /// [`Notifiers::MAX_FROM`] networks.
    pub fn new(primaries: Vec<SocketAddr>, from: Option<Vec<IpNet>>) -> Option<Self> {
        if primaries.is_empty()
            || from
                .as_ref()
                .is_some_and(|from| from.len() > Self::MAX_FROM)
        {
            return None;
        }
        let primaries = primaries
            .into_iter()
            .map(NotifyTargets::canonical)
            .collect();
        Some(Self {
            primaries,
            from,
            key: None,
            encrypted: false,
        })
    }

    /// These notifiers with the mark `encrypted`: the primaries are encrypted, over TLS or QUIC
    /// alone, so no update of the zone is forwarded to them over plain DNS.
    #[must_use]
    pub fn with_encrypted(self, encrypted: bool) -> Self {
        Self { encrypted, ..self }
    }

    /// Whether the primaries are encrypted ([`Notifiers::with_encrypted`]).
    pub fn encrypted(&self) -> bool {
        self.encrypted
    }

    /// These notifiers with `key` as the TSIG key that must sign each NOTIFY of the zone, or with
    /// none where `key` is `None`.
    #[must_use]
    pub fn with_key(self, key: Option<Name<'static>>) -> Self {
        Self { key, ..self }
    }

    /// The primaries, in the order of the file.
    pub fn primaries(&self) -> &[SocketAddr] {
        &self.primaries
    }

    /// The networks of the zone's own `notify_from`, or `None` where its `zone.toml` names none.
    pub fn from(&self) -> Option<&[IpNet]> {
        self.from.as_deref()
    }

    /// The TSIG key that must sign each NOTIFY of the zone, or `None` where any signature that
    /// passed, and none, will do.
    pub fn key(&self) -> Option<&Name<'static>> {
        self.key.as_ref()
    }

    /// Who `sender` is to the zone. A primary is matched by its address, whatever the port and the
    /// flow label: a primary sends a NOTIFY from any port (RFC 1996 section 3.10 names the host).
    /// A link-local primary is matched only by a sender on its link, with the same scope id, and
    /// never by a sender with no scope id, such as a client that a proxy names: `fe80::53%2` and
    /// `fe80::53%3` are two machines (RFC 4007 section 6). Where two primaries share the address,
    /// the first in the file is the one. Else the networks of the zone decide, or `defaults`, the
    /// `notify_from` of `[zones]`, where the zone names none. An IPv4 address in its mapped IPv6
    /// form is the IPv4 address.
    pub fn sender(&self, sender: SocketAddr, defaults: &[IpNet]) -> NotifySender {
        let sender = NotifyTargets::canonical(sender);
        let host = |at: &SocketAddr| match at {
            SocketAddr::V4(four) => (IpAddr::V4(*four.ip()), 0),
            SocketAddr::V6(six) => (IpAddr::V6(*six.ip()), six.scope_id()),
        };
        let (ip, scope) = host(&sender);
        let linked = |at: IpAddr| matches!(at, IpAddr::V6(six) if six.is_unicast_link_local());
        let found = self
            .primaries
            .iter()
            .find(|primary| host(primary) == (ip, scope) && !(linked(ip) && scope == 0));
        if let Some(primary) = found {
            return NotifySender::Primary(*primary);
        }
        match self
            .from()
            .unwrap_or(defaults)
            .iter()
            .any(|net| net.contains(ip))
        {
            true => NotifySender::Inside,
            false => NotifySender::Stranger,
        }
    }

    /// The octets that the two lists hold on the heap, for [`crate::Zone::footprint`].
    pub(crate) fn heap_bound(&self) -> usize {
        let primaries = crate::footprint::items::<SocketAddr>(self.primaries.capacity());
        let from = self
            .from
            .as_ref()
            .map_or(0, |from| crate::footprint::items::<IpNet>(from.capacity()));
        let key = self.key.as_ref().map_or(0, Name::heap_bound);
        crate::footprint::sum([primaries, from, key])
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

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
    }

    /// A secondary names one primary at least, and 64 networks at most. The control: one
    /// primary and 64 networks make notifiers.
    #[test]
    fn notifiers_take_one_primary_at_least_and_64_networks_at_most() {
        let nets = |count: u8| -> Vec<IpNet> {
            (0..count)
                .map(|n| IpNet::new([10, 0, 0, n].into(), 32).unwrap())
                .collect()
        };
        assert_eq!(Notifiers::new(Vec::new(), None), None);
        assert_eq!(Notifiers::new(Vec::new(), Some(nets(1))), None);
        assert_eq!(
            Notifiers::new(vec![at("192.0.2.53:53")], Some(nets(65))),
            None
        );
        let held = Notifiers::new(vec![at("192.0.2.53:53")], Some(nets(64))).unwrap();
        assert_eq!(held.from().map(<[IpNet]>::len), Some(64));
        assert_eq!(held.primaries(), &[at("192.0.2.53:53")]);
    }

    /// A primary is its address, whatever the port of the NOTIFY. Where two primaries share one
    /// address, the first of the file is the sender. An IPv4 sender in its mapped form meets its
    /// primary, and a primary written in the mapped form is the IPv4 address.
    #[test]
    fn a_sender_is_a_primary_by_its_address_whatever_its_port() {
        let notifiers = Notifiers::new(
            vec![
                at("192.0.2.1:5300"),
                at("192.0.2.1:53"),
                at("[::ffff:192.0.2.2]:53"),
            ],
            None,
        )
        .unwrap();
        assert_eq!(
            notifiers.sender(at("192.0.2.1:40000"), &[]),
            NotifySender::Primary(at("192.0.2.1:5300"))
        );
        assert_eq!(
            notifiers.sender(at("[::ffff:192.0.2.1]:40000"), &[]),
            NotifySender::Primary(at("192.0.2.1:5300"))
        );
        assert_eq!(
            notifiers.sender(at("192.0.2.2:40000"), &[]),
            NotifySender::Primary(at("192.0.2.2:53"))
        );
        assert_eq!(
            notifiers.sender(at("192.0.2.3:40000"), &[]),
            NotifySender::Stranger
        );
    }

    /// A link-local primary is a sender only on its own link: the same address with another scope
    /// id, or with none, as a client that a proxy names has, is no primary. Its port and its flow
    /// label do not count. An address that is not link-local drops its scope id.
    #[test]
    fn a_link_local_primary_is_a_sender_only_on_its_link() {
        let six = |text: &str, flow: u32, scope: u32| {
            let at: SocketAddrV6 = text.parse().unwrap();
            SocketAddr::V6(SocketAddrV6::new(*at.ip(), at.port(), flow, scope))
        };
        let primary = six("[fe80::53]:53", 0, 2);
        let notifiers = Notifiers::new(vec![primary, at("[2001:db8::53]:53")], None).unwrap();
        assert_eq!(
            notifiers.sender(six("[fe80::53]:40000", 7, 2), &[]),
            NotifySender::Primary(primary)
        );
        for stranger in [six("[fe80::53]:40000", 0, 3), six("[fe80::53]:0", 0, 0)] {
            assert_eq!(notifiers.sender(stranger, &[]), NotifySender::Stranger);
        }
        assert_eq!(
            notifiers.sender(six("[2001:db8::53]:40000", 0, 9), &[]),
            NotifySender::Primary(at("[2001:db8::53]:53"))
        );
        let unscoped = Notifiers::new(vec![six("[fe80::53]:53", 0, 0)], None).unwrap();
        assert_eq!(
            unscoped.sender(six("[fe80::53]:0", 0, 0), &[]),
            NotifySender::Stranger
        );
    }

    /// The networks of the zone replace those of `[zones]` whole: an empty list of the zone lets
    /// in no host of the defaults, and no list of the zone takes the defaults. The primaries stay
    /// in under either.
    #[test]
    fn the_networks_of_the_zone_replace_those_of_zones_whole() {
        let defaults = [net("198.51.100.0/24")];
        let host = at("198.51.100.7:40000");
        let primary = at("192.0.2.1:40000");
        let taking = Notifiers::new(vec![at("192.0.2.1:53")], None).unwrap();
        assert_eq!(taking.sender(host, &defaults), NotifySender::Inside);
        let closed = Notifiers::new(vec![at("192.0.2.1:53")], Some(Vec::new())).unwrap();
        assert_eq!(closed.sender(host, &defaults), NotifySender::Stranger);
        assert!(matches!(
            closed.sender(primary, &defaults),
            NotifySender::Primary(_)
        ));
        let own =
            Notifiers::new(vec![at("192.0.2.1:53")], Some(vec![net("203.0.113.0/24")])).unwrap();
        assert_eq!(own.sender(host, &defaults), NotifySender::Stranger);
        assert_eq!(
            own.sender(at("203.0.113.9:40000"), &defaults),
            NotifySender::Inside
        );
    }
}
