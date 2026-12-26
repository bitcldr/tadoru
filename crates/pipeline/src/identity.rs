//! The configuration a cached answer depends on, as a value.
//!
//! `Generation` is a counter in memory, and every start begins it again, so the number an entry
//! carries says nothing about which configuration stored it. A snapshot carries this instead, and
//! a load compares it byte for byte with the running one. `Policy::cache_generation_after` compares
//! the same value, so the snapshot and the live rule read one list of settings.

use std::net::IpAddr;

use dns_proto::IpNet;
use tadoru_core::{
    DeclaredNetwork, Forwarder, RequestKind, Route, RouteProblem, Routes, SendBits, Target,
};

use crate::Settings;

/// The number of the byte form. A later build that adds a field writes another number, and the
/// comparison refuses the file. Form 7 adds no field: it refuses each file of a build before it,
/// which could store an answer that a published stop of a primary shaped, and which a lift of the
/// stop does not drop. Form 8 adds no field either: a build before it could store the chain of an
/// upstream into a name of a `[[forward]]`, with the data of the upstream at that name, which the
/// cache would then answer in place of the forward. Form 9 adds no field: a build before it could
/// store the chain that the walk from the root followed into a name of a `[[forward]]`, with the
/// data of the public tree at that name. Each costs one cold start of the cache at the upgrade.
const FORM: u8 = 9;

/// Each setting that decides whether a cached answer is still an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AnswerIdentity {
    /// The upstreams, in the order the live rule compares them.
    upstreams: Vec<String>,
    /// The bits of a client's address that go out, and the
    /// networks that stand in for a client that sent no option, where the bits go out at all.
    send: Option<(SendBits, DeclaredNetwork)>,
    /// The walk: whether it serves the stub zones alone, the hints in written order, the
    /// minimisation mode, and the suffixes that never hear a client's subnet, sorted and
    /// lowercase. The walk for the stub zones alone shapes the answers of a stub as the walk from
    /// the root shapes the rest, so both count. Review found the first left out.
    walk: Option<(bool, Vec<IpAddr>, String, Vec<String>)>,
    /// The `[[forward]]` map: suffix, destinations, `rebind_protection` and the `dnssec` word,
    /// sorted by suffix. The word decides whether an answer of that suffix was validated, so an
    /// answer stored under `insecure` carries no state that `validate` can serve. Found by review.
    /// Each destination carries the route that it selected where that is a proxy, as each upstream
    /// of the ordinary list does ([`destination`]).
    forwards: Vec<(String, Vec<String>, bool, &'static str)>,
    /// Each stub zone that is on: its apex, where its servers come from, its `rebind_protection`
    /// and its `dnssec` word, sorted by apex. Another server, another rule, or a stub turned on or
    /// off moves the identity, so no answer, tailored answer, stale entry, failure hold or span of
    /// the stub as it was answers for it as it is.
    stubs: Vec<(String, String, bool, &'static str)>,
    /// The rebinding switch, and the two lists that decide what it refuses.
    rebinding: bool,
    /// Whether answers are validated, and where they are, the `dnssec_sha1` word. An answer stored
    /// under one of the two is not an answer under the other: one carries signatures and a state,
    /// and the other carries neither. The word decides
    /// the state of a zone signed with SHA-1, so a Secure answer stored under `validate` is never
    /// served under `insecure`.
    dnssec: Option<&'static str>,
    inside: Vec<IpNet>,
    nat64: Vec<IpNet>,
    /// The route of the DS question above each validating `[[forward]]`, and above each route it
    /// goes to, by name: a zone of this server, nobody, or the route that answers, with the servers
    /// of a stub. An answer that a forward proved under one route above is no proof under another.
    /// The running server moves the trust epoch of the forward where this changes, and a snapshot
    /// of other routes above does not load. Empty in the identity of settings alone, because only
    /// the routes built show it (`Policy::routes_above`). Review found a snapshot of the old route
    /// accepted.
    above: Vec<(String, String)>,
    /// The apexes of the secondaries with a published stop, a copy that is not loaded included.
    /// The zones of a stopped secondary hold no cut, so an answer judged under the stop rests on
    /// routes that its recovery changes. A snapshot taken under other stops does not load.
    stopped: Vec<String>,
}

/// A destination of a `[[forward]]` in the identity: its text as the file writes it, and the route
/// that it selects where that is a proxy, by the selector that builds its upstreams
/// (`resolver::Upstream::routed`).
///
/// An answer or a failure that came through one proxy is no answer of the direct route or of
/// another proxy: a proxy that refused leaves failures that hold for `failure_ttl`, and a plain
/// answer through a proxy is the proxy's to change. So a change of the route of a forward moves the
/// generation of every part, as one of the ordinary list does, and a snapshot of the old route does
/// not load. A direct destination writes its text alone, the bytes of before, so the routes of the
/// lists, of ACME and of the update check move no identity. `Route`'s `Debug` says whether a user
/// is set and never the user: a user added or taken away moves the identity, and another user or
/// another password does not. A destination that no route takes, which the check of a revision
/// refuses, writes its problem.
fn destination(entry: &Forwarder, routes: &Routes) -> String {
    match routes.select(RequestKind::Forwarders, &Target::forwarder(entry)) {
        Ok(Route::Direct) | Err(RouteProblem::OnionDirect(_)) => entry.to_string(),
        Ok(route) => format!("{entry} through {route:?}"),
        Err(problem) => format!("{entry} with no route: {problem}"),
    }
}

impl AnswerIdentity {
    /// The identity of `settings`.
    ///
    /// The destructure names every field and has no `..`. A field added to `Settings` then fails
    /// to compile here until somebody decides whether it decides an answer, which is the one guard
    /// against the snapshot and the live rule drifting apart. The fields left out, and why:
    /// deadlines, lifetimes and limits change when an answer is fetched, not what it is; blocking,
    /// client groups and clients run on each answer as a query arrives, because the cache is
    /// policy-neutral; local zones answer before the cache is read, apart from the stops of the
    /// secondaries, which change the routes past their cuts (`stopped`), and so do
    /// `zone_query_from` and `built_in_zones`, which say who may ask them; and nothing stored
    /// depends on the log settings, on `recursion`, which says who may ask, or on
    /// `proxy_protocol_from`, which says who names the client. The designation is built into each
    /// answer at `_dns.resolver.arpa` as the query arrives, and the cache never holds it. The
    /// negative trust anchors are left out because the flushes do the work: each start, end and
    /// change of an entry flushes its tree, and the snapshot load drops that tree. Moving the
    /// generation empties the whole cache for one name.
    pub(crate) fn of(settings: &Settings) -> Self {
        let Settings {
            deadline: _,
            walk,
            // Only the looks at the parents of the signed zones start at them, and no cached answer
            // comes from a look. The hints of the walk are in the identity with the walk.
            root_hints: _,
            failure_ttl: _,
            stale_wait: _,
            stale_reset_ttl: _,
            prefetch: _,
            forwarding,
            privacy: _,
            sample: _,
            blocking: _,
            recursion: _,
            // Whether a source that is not global gets recursion at a global listener over UDP,
            // which says who may ask, as `recursion` does.
            recursion_private_on_global: _,
            encrypted_recursion: _,
            // Whether an encrypted listener reads that list says who may ask, as `recursion`
            // does. No cached answer depends on it: the lookup of an ANAME reads it after the
            // answer, for the set alone.
            encrypted_listener: _,
            rates: _,
            // The window of the rate limits, which no answer depends on.
            rate_window: _,
            // The grouping of the rate limits, which no answer depends on either.
            rate_prefix: _,
            // The size of an answer over UDP. An answer is cut at its write, so no cached answer
            // depends on it.
            edns_answer_payload: _,
            subnets,
            max_resolutions: _,
            forwards,
            rebinding,
            clients: _,
            groups: _,
            zones,
            stubs,
            stub_rules,
            zone_query_from: _,
            // Who may notify a secondary. No cached answer depends on it.
            zone_notify_from: _,
            // Who may transfer a zone, as `zone_query_from` says who may ask it. No cached answer
            // depends on it.
            zone_transfer: _,
            // How an IXFR is answered. A transfer is never cached.
            ixfr: _,
            built_in_zones: _,
            dnssec,
            negative_anchors: _,
            proxy_protocol_from: _,
            http_trust: _,
            http_client_header: _,
            designation: _,
            certificate_serves: _,
        } = settings;
        let upstreams = forwarding
            .upstreams
            .iter()
            .map(|upstream| format!("{upstream:?}"))
            .collect();
        let walk = walk.as_ref().map(|walk| {
            let (stubs_alone, walk) = match walk {
                crate::WalkBase::Root(walk) => (false, walk),
                crate::WalkBase::Stubs(walk) => (true, walk),
            };
            let mut excluded: Vec<String> = walk
                .subnet_exclusions()
                .iter()
                .map(|suffix| suffix.to_string().to_ascii_lowercase())
                .collect();
            excluded.sort();
            (
                stubs_alone,
                walk.hints().to_vec(),
                format!("{:?}", walk.minimiser()),
                excluded,
            )
        });
        // The map rather than the list, so writing the same entries in another order keeps the
        // cache. A route is decided by the longest matching suffix, which no order changes.
        // The note is left out. It says why a suffix is insecure, and it changes no stored answer.
        // Each destination as the file writes it, its protocol, name and path included, so a
        // forward that moves from plain to encrypted keeps no answer that came in plain text.
        let mut forwards: Vec<(String, Vec<String>, bool, &'static str)> = forwards
            .iter()
            .map(|forward| {
                (
                    forward.suffix().to_string().to_ascii_lowercase(),
                    forward
                        .to()
                        .map(|entry| destination(entry, &forwarding.routes))
                        .collect(),
                    forward.rebind_protection(),
                    forward.dnssec().as_str(),
                )
            })
            .collect();
        forwards.sort();
        // A stub with no rule takes the defaults of a `[[forward]]`: protection on, and validated.
        // A stub that is off answers nothing, so it is left out. Its servers as they are written,
        // each with its addresses, sorted, or the primaries of a learned stub, sorted.
        let mut stub_routes: Vec<(String, String, bool, &'static str)> = stubs
            .iter()
            .filter(|stub| stub.enabled())
            .map(|stub| {
                let rule = stub_rules.iter().find(|rule| rule.apex() == stub.apex());
                let source = match stub.source() {
                    zone::StubSource::Static(servers) => {
                        let mut servers: Vec<String> = servers
                            .servers()
                            .iter()
                            .map(|server| {
                                let mut addresses: Vec<String> =
                                    server.addresses().iter().map(ToString::to_string).collect();
                                addresses.sort();
                                let owner = server.name().to_string().to_ascii_lowercase();
                                format!("{owner} {}", addresses.join(","))
                            })
                            .collect();
                        servers.sort();
                        format!("static {}", servers.join(" "))
                    }
                    zone::StubSource::Learned { primaries } => {
                        let mut primaries: Vec<String> =
                            primaries.iter().map(ToString::to_string).collect();
                        primaries.sort();
                        format!("learned {}", primaries.join(" "))
                    }
                };
                (
                    stub.apex().to_string().to_ascii_lowercase(),
                    source,
                    rule.is_none_or(tadoru_core::StubRule::rebind_protection),
                    rule.map_or("validate", |rule| rule.dnssec().as_str()),
                )
            })
            .collect();
        stub_routes.sort();
        Self {
            upstreams,
            // A network with the direction off sends nothing, so it decides no answer.
            send: subnets.send().map(|bits| (bits, subnets.network())),
            walk,
            forwards,
            stubs: stub_routes,
            rebinding: rebinding.is_on(),
            dnssec: dnssec
                .as_ref()
                .map(|validator| validator.support.sha1().as_str()),
            inside: rebinding.inside().to_vec(),
            nat64: rebinding.nat64().to_vec(),
            above: Vec::new(),
            stopped: crate::stop::stopped_secondaries(zones),
        }
    }

    /// The same identity, with `above` as the routes above the validating forwards.
    pub(crate) fn with_routes_above(self, above: Vec<(String, String)>) -> Self {
        Self { above, ..self }
    }

    /// Whether two identities decide the same answers, leaving out the rebinding switch. Turning
    /// the check off stores nothing a server with it on would refuse, so the live rule moves no
    /// generation for it. Turning it on does, and the caller tests that apart.
    pub(crate) fn answers_as(&self, other: &Self) -> bool {
        self.upstreams == other.upstreams
            && self.send == other.send
            && self.walk == other.walk
            && self.forwards == other.forwards
            && self.stubs == other.stubs
            && self.dnssec == other.dnssec
            && self.inside == other.inside
            && self.nat64 == other.nat64
            && self.above == other.above
            && self.stopped == other.stopped
    }

    /// Whether `self` turns the rebinding check on where `before` had it off.
    pub(crate) fn protection_arrived_after(&self, before: &Self) -> bool {
        self.rebinding && !before.rebinding
    }

    /// The canonical bytes: the number of the form, then each field in the order above. Every text
    /// and list is written with its length in front, so no two identities write the same bytes.
    /// The switch is in the bytes, so a load is stricter than the live rule: a file written with
    /// the check off is refused with it on, and the reverse, which costs one cold start after a
    /// rare edit.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![FORM];
        let text = |out: &mut Vec<u8>, text: &str| {
            out.extend_from_slice(&(text.len() as u32).to_le_bytes());
            out.extend_from_slice(text.as_bytes());
        };
        let count = |out: &mut Vec<u8>, n: usize| out.extend_from_slice(&(n as u32).to_le_bytes());
        count(&mut out, self.upstreams.len());
        for upstream in &self.upstreams {
            text(&mut out, upstream);
        }
        // One for the bits alone, which is the byte of every form before `ecs_network`, so a file
        // of today keeps its bytes. Two for the bits and the declared networks, IPv4 first.
        match &self.send {
            None => out.push(0),
            Some((bits, network)) if network.is_empty() => {
                out.extend_from_slice(&[1, bits.v4, bits.v6]);
            }
            Some((bits, network)) => {
                out.extend_from_slice(&[2, bits.v4, bits.v6]);
                let networks: Vec<String> = network.networks().map(|net| net.to_string()).collect();
                count(&mut out, networks.len());
                for net in &networks {
                    text(&mut out, net);
                }
            }
        }
        // One for the walk from the root, which is the byte of the form before the walk for the stub
        // zones alone, and two for that walk.
        match &self.walk {
            None => out.push(0),
            Some((stubs_alone, hints, minimiser, excluded)) => {
                out.push(1 + u8::from(*stubs_alone));
                count(&mut out, hints.len());
                for hint in hints {
                    text(&mut out, &hint.to_string());
                }
                text(&mut out, minimiser);
                count(&mut out, excluded.len());
                for suffix in excluded {
                    text(&mut out, suffix);
                }
            }
        }
        count(&mut out, self.forwards.len());
        for (suffix, to, protected, dnssec) in &self.forwards {
            text(&mut out, suffix);
            count(&mut out, to.len());
            for destination in to {
                text(&mut out, &destination.to_string());
            }
            out.push(u8::from(*protected));
            text(&mut out, dnssec);
        }
        // The stubs, which form 5 added.
        count(&mut out, self.stubs.len());
        for (apex, source, protected, dnssec) in &self.stubs {
            text(&mut out, apex);
            text(&mut out, source);
            out.push(u8::from(*protected));
            text(&mut out, dnssec);
        }
        out.push(u8::from(self.rebinding));
        // The validation switch. A snapshot written with validation on holds signatures and states,
        // and one written without holds neither. The `dnssec_sha1` word follows the switch where it
        // is on.
        match self.dnssec {
            None => out.push(0),
            Some(sha1) => {
                out.push(1);
                text(&mut out, sha1);
            }
        }
        for list in [&self.inside, &self.nat64] {
            count(&mut out, list.len());
            for net in list {
                text(&mut out, &net.to_string());
            }
        }
        // The routes above the validating forwards, which form 6 added.
        count(&mut out, self.above.len());
        for (suffix, route) in &self.above {
            text(&mut out, suffix);
            text(&mut out, route);
        }
        // The stopped secondaries, last, and only where there is one, so a server with none writes
        // the bytes of before.
        if !self.stopped.is_empty() {
            count(&mut out, self.stopped.len());
            for apex in &self.stopped {
                text(&mut out, apex);
            }
        }
        out
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tadoru_core::{Bypass, Dnssec, Forward, Forwards, Proxy, ProxyKind, SubnetPolicy};

    fn bytes(subnets: SubnetPolicy) -> Vec<u8> {
        AnswerIdentity::of(&Settings {
            subnets,
            ..Settings::default()
        })
        .to_bytes()
    }

    fn sending() -> SubnetPolicy {
        SubnetPolicy::new(Some(SendBits { v4: 24, v6: 56 }), false, Vec::new())
    }

    fn declared(networks: &[&str]) -> DeclaredNetwork {
        let networks: Vec<IpNet> = networks
            .iter()
            .map(|text| IpNet::parse(text).unwrap())
            .collect();
        DeclaredNetwork::of(&networks).unwrap()
    }

    /// The bytes of the settings of today, with the subnet off and with `ecs_send = "24/56"`,
    /// against the form as it is written: form 9, no upstream, the subnet slot, no walk, no
    /// forward, no stub, the rebinding switch on, no validation, two empty lists and no route
    /// above. An empty declared network writes the bytes of no network, so the declaration adds
    /// nothing to the identity of a server that sets none. Breaks: write the slot of a set network
    /// for an empty one, or keep the form 8.
    #[test]
    fn the_settings_of_today_keep_the_bytes_of_today() {
        // No walk (1 byte), no forward and no stub (4 each), the rebinding switch on, which is
        // the default, no validation, and three empty lists (4 each).
        let tail = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let off: Vec<u8> = [9, 0, 0, 0, 0, 0].iter().chain(&tail).copied().collect();
        assert_eq!(bytes(SubnetPolicy::default()), off);
        let on: Vec<u8> = [9, 0, 0, 0, 0, 1, 24, 56]
            .iter()
            .chain(&tail)
            .copied()
            .collect();
        assert_eq!(bytes(sending()), on);
        assert_eq!(
            bytes(sending().with_network(DeclaredNetwork::default())),
            on,
            "an empty declaration is the identity of today"
        );
    }

    /// A declared network writes the slot 2, its count and each network, so a revision that sets,
    /// changes or clears it moves the identity, and the same network written again does not. A
    /// network with the direction off decides nothing. Break: leave the network out of the bytes,
    /// or out of `answers_as`.
    #[test]
    fn a_declared_network_is_part_of_the_identity() {
        let one = sending().with_network(declared(&["93.184.216.0/24"]));
        let mut want: Vec<u8> = vec![9, 0, 0, 0, 0, 2, 24, 56, 1, 0, 0, 0, 15, 0, 0, 0];
        want.extend_from_slice(b"93.184.216.0/24");
        assert_eq!(bytes(one.clone())[..want.len()], want[..]);
        let identity = |subnets: SubnetPolicy| {
            AnswerIdentity::of(&Settings {
                subnets,
                ..Settings::default()
            })
        };
        let base = identity(one.clone());
        assert!(base.answers_as(&identity(one.clone())), "the same network");
        for (other, why) in [
            (sending(), "cleared"),
            (
                sending().with_network(declared(&["93.184.217.0/24"])),
                "changed",
            ),
            (
                sending().with_network(declared(&["93.184.216.0/24", "2a00:1450::/32"])),
                "a second family",
            ),
        ] {
            assert!(!base.answers_as(&identity(other.clone())), "{why}");
            assert_ne!(bytes(other), bytes(one.clone()), "{why}");
        }
        let off =
            SubnetPolicy::new(None, false, Vec::new()).with_network(declared(&["93.184.216.0/24"]));
        assert_eq!(bytes(off), bytes(SubnetPolicy::default()));
    }

    /// Routes through a SOCKS5 proxy for `kinds`, with `user`.
    fn socks(kinds: &[RequestKind], user: Option<&str>) -> Routes {
        let proxy = Proxy::new(ProxyKind::Socks5, "127.0.0.1:9050".parse().unwrap());
        Routes::new(proxy, kinds.to_vec(), Vec::new(), user.map(str::to_owned)).unwrap()
    }

    /// The identity of a server whose ordinary list and `[[forward]]` of `lab.example` both hold
    /// `entry`, on `routes`, as the binary builds them.
    fn on(routes: &Routes, entry: &str) -> AnswerIdentity {
        let entry = Forwarder::parse(entry).unwrap();
        let mut settings = Settings::default();
        settings.forwarding.upstreams = resolver::Upstream::routed(&entry, routes);
        settings.forwarding.routes = routes.clone();
        let suffix = dns_proto::Name::from_text("lab.example").unwrap();
        settings.forwards = Forwards::of(vec![Forward::new(
            suffix,
            entry,
            Vec::new(),
            Dnssec::Insecure { note: None },
            true,
        )]);
        AnswerIdentity::of(&settings)
    }

    /// The routes of the lists, of ACME and of the update check move no identity: their proxy
    /// carries no answer. The route of the forwarders does, for the ordinary list and for a
    /// `[[forward]]` alike, and so does a user set or taken away. Another user does not, and no
    /// password is in the settings. A destination that the bypass list sends
    /// direct writes the bytes of a direct one. Break: leave the route out of [`destination`], or
    /// write it for a direct destination.
    #[test]
    fn the_route_of_a_forwarder_is_in_the_identity_and_no_other() {
        let entry = "tls://dns.example (192.0.2.53)";
        let direct = on(&Routes::direct(), entry);
        let lists = socks(
            &[
                RequestKind::Blocklists,
                RequestKind::Acme,
                RequestKind::Updates,
            ],
            Some("a"),
        );
        assert_eq!(on(&lists, entry), direct, "the lists, ACME and updates");
        assert_eq!(on(&lists, entry).to_bytes(), direct.to_bytes());
        let forwarders = socks(&[RequestKind::Forwarders], None);
        assert!(
            !on(&forwarders, entry).answers_as(&direct),
            "the forwarders"
        );
        let user = socks(&[RequestKind::Forwarders], Some("a"));
        assert!(
            !on(&user, entry).answers_as(&on(&forwarders, entry)),
            "a user"
        );
        let other = socks(&[RequestKind::Forwarders], Some("b"));
        assert_eq!(on(&other, entry), on(&user, entry), "another user");
        let bypassed = Routes::new(
            forwarders.proxy().copied(),
            vec![RequestKind::Forwarders],
            vec![Bypass::parse("example").unwrap()],
            None,
        )
        .unwrap();
        assert_eq!(on(&bypassed, entry).to_bytes(), direct.to_bytes());
        // The forward alone, with no ordinary list: its destination moves the identity.
        let alone = |routes: &Routes| {
            let mut settings = Settings::default();
            settings.forwarding.routes = routes.clone();
            settings.forwards = Forwards::of(vec![Forward::new(
                dns_proto::Name::from_text("lab.example").unwrap(),
                Forwarder::parse(entry).unwrap(),
                Vec::new(),
                Dnssec::Insecure { note: None },
                true,
            )]);
            AnswerIdentity::of(&settings)
        };
        assert!(
            !alone(&forwarders).answers_as(&alone(&Routes::direct())),
            "the route of a forward alone"
        );
        assert_eq!(alone(&lists), alone(&Routes::direct()));
    }
}
