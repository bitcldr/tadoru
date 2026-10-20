//! The stub zones of one revision, beside the zones of the set, and the rules between the two
//! (`09-authoritative-zones/07-zone-types.md`, ADR-067, ADR-072).
//!
//! A stub zone holds no data. It names the servers that a walk starts at, so the set of stubs is
//! apart from [`Zones`], whose zones answer from their records. The route of a name reads both and
//! takes the longest apex. Pure, as the rest of the crate: `config` reads the files and builds it.

use core::fmt;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use dns_proto::Name;

use crate::stub::StubServers;
use crate::{Origin, ZoneId, Zones, key_of, reserved_apex};

/// How many stub zones one revision holds. A stub is a private domain of a house, such as an
/// Active Directory domain or a lab, and each one costs a store of delegations of its own.
pub const MAX_STUBS: usize = 32;

/// One stub zone: its id, its apex, whether it is on, and where its servers come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubZone {
    id: ZoneId,
    apex: Name<'static>,
    enabled: bool,
    source: StubSource,
}

/// Where the servers of a stub zone come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StubSource {
    /// The NS set and the addresses that the operator wrote in `records.zone`.
    Static(StubServers),
    /// Learned from these primaries. What a refresh learned is not part of the set: the refresh
    /// task publishes it, and a start loads it from `stub.zone`, so it has one source.
    Learned { primaries: Vec<SocketAddr> },
}

impl StubZone {
    /// The stub zone `id` at `apex`, on where `enabled`, with its servers from `source`.
    ///
    /// Refused: the root, whose stub would hold every name and has no walk to start; a name that
    /// this server keeps for itself ([`reserved_apex`]); and static servers read for another apex
    /// than `apex`, which would send the questions of one zone to the servers of another.
    pub fn new(
        id: ZoneId,
        apex: Name<'static>,
        enabled: bool,
        source: StubSource,
    ) -> Result<Self, StubSetError> {
        if apex.is_root() {
            return Err(StubSetError::Root { id });
        }
        if let Some(reserved) = reserved_apex(&apex) {
            return Err(StubSetError::Reserved {
                id,
                name: apex,
                reserved,
            });
        }
        if let StubSource::Static(servers) = &source
            && *servers.apex() != apex
        {
            return Err(StubSetError::OtherApex {
                id,
                apex,
                servers: servers.apex().clone(),
            });
        }
        Ok(Self {
            id,
            apex,
            enabled,
            source,
        })
    }

    /// The id of the stub zone, the name of its directory.
    pub fn id(&self) -> &ZoneId {
        &self.id
    }

    /// The apex of the stub zone.
    pub fn apex(&self) -> &Name<'static> {
        &self.apex
    }

    /// `false` for a stub zone that is checked and not served.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Where the servers of the stub zone come from.
    pub fn source(&self) -> &StubSource {
        &self.source
    }
}

/// Why a set of stub zones does not go with the zones of a revision.
///
/// A detail enum beside the crate error, [`crate::ZoneError`], as [`crate::ReplayError`] is
/// (`06-rust-style.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StubSetError {
    /// A stub zone at the root.
    Root { id: ZoneId },
    /// A stub zone at a name that this server keeps for itself, or under one.
    Reserved {
        id: ZoneId,
        name: Name<'static>,
        reserved: &'static str,
    },
    /// Servers read for another apex than the stub zone's own.
    OtherApex {
        id: ZoneId,
        apex: Name<'static>,
        servers: Name<'static>,
    },
    /// Two stub zones at one apex.
    TwoStubs {
        id: ZoneId,
        twin: ZoneId,
        name: Name<'static>,
    },
    /// A stub zone at the apex of a zone of an operator, which holds that name as data.
    AtZone {
        id: ZoneId,
        zone: ZoneId,
        name: Name<'static>,
    },
    /// A stub zone inside a zone of an operator, at no cut of it. The zone answers that name
    /// itself, so a stub for it is a second answer (ADR-067).
    InZone {
        id: ZoneId,
        zone: ZoneId,
        name: Name<'static>,
        apex: Name<'static>,
    },
    /// More stub zones than this build holds.
    TooManyStubs { stubs: usize, limit: usize },
}

impl fmt::Display for StubSetError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Root { id } => write!(
                out,
                "stub zone {id} is the root, which holds every name. Name the zone the stub is for"
            ),
            Self::Reserved { id, name, reserved } => write!(
                out,
                "stub zone {id} is called {name}, and this server answers {reserved} and every \
                 name under it itself"
            ),
            Self::OtherApex { id, apex, servers } => write!(
                out,
                "stub zone {id} is called {apex}, and its servers are those of {servers}"
            ),
            Self::TwoStubs { id, twin, name } => write!(
                out,
                "stub zones {id} and {twin} are both called {name}, and one name has one answer"
            ),
            Self::AtZone { id, zone, name } => write!(
                out,
                "stub zone {id} is called {name}, the name of the zone {zone}, which this server \
                 holds records for. A stub and a zone cannot both answer one name"
            ),
            Self::InZone {
                id,
                zone,
                name,
                apex,
            } => write!(
                out,
                "stub zone {id} is called {name}, inside the zone {zone}, whose name is {apex}. \
                 The zone answers that name itself, so a stub for it is a second answer. Put a \
                 cut in the zone at the name of the stub, or delete the stub"
            ),
            Self::TooManyStubs { stubs, limit } => {
                write!(out, "{stubs} stub zones, and this build holds {limit}")
            }
        }
    }
}

impl std::error::Error for StubSetError {}

impl StubSetError {
    /// The stub zone the refusal is about, or `None` where it is about the whole set.
    pub fn id(&self) -> Option<&ZoneId> {
        match self {
            Self::Root { id }
            | Self::Reserved { id, .. }
            | Self::OtherApex { id, .. }
            | Self::TwoStubs { id, .. }
            | Self::AtZone { id, .. }
            | Self::InZone { id, .. } => Some(id),
            Self::TooManyStubs { .. } => None,
        }
    }
}

/// The stub zones of one revision, matched longest apex first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stubs {
    /// Each stub zone behind an `Arc`, so a revision that keeps a stub shares it.
    stubs: Vec<Arc<StubZone>>,
    /// Every apex of a stub zone that is on, as lowercased wire bytes, to its place in `stubs`. The
    /// lookup walks the suffixes of the lowered wire bytes of a name, as `Zones` does, and takes
    /// no allocation.
    by_apex: HashMap<Vec<u8>, usize>,
}

impl Stubs {
    /// The set of `stubs`, checked against `zones`, the zones of the same revision: the rules of
    /// [`Stubs::without_zones`], then those of [`Stubs::check_against`].
    pub fn new(stubs: Vec<StubZone>, zones: &Zones) -> Result<Self, StubSetError> {
        let set = Self::without_zones(stubs)?;
        set.check_against(zones)?;
        Ok(set)
    }

    /// The set of `stubs`, checked against each other alone: more than [`MAX_STUBS`], and two stubs
    /// at one apex, are refused. The checks against the zones wait for the zones as they are
    /// served, with their journals replayed, because an update can add or remove a cut
    /// (`09-authoritative-zones/07-zone-types.md`).
    pub fn without_zones(stubs: Vec<StubZone>) -> Result<Self, StubSetError> {
        if stubs.len() > MAX_STUBS {
            return Err(StubSetError::TooManyStubs {
                stubs: stubs.len(),
                limit: MAX_STUBS,
            });
        }
        let mut seen: HashMap<Vec<u8>, &ZoneId> = HashMap::with_capacity(stubs.len());
        for stub in &stubs {
            if let Some(twin) = seen.insert(key_of(&stub.apex), &stub.id) {
                return Err(StubSetError::TwoStubs {
                    id: stub.id.clone(),
                    twin: twin.clone(),
                    name: stub.apex.clone(),
                });
            }
        }
        let stubs: Vec<Arc<StubZone>> = stubs.into_iter().map(Arc::new).collect();
        let by_apex = stubs
            .iter()
            .enumerate()
            .filter(|(_, stub)| stub.enabled)
            .map(|(at, stub)| (stub.apex.wire().to_ascii_lowercase(), at))
            .collect();
        Ok(Self { stubs, by_apex })
    }

    /// Check each stub against `zones`. Refused: a stub at the apex of a zone of an operator, and a
    /// stub inside such a zone at no cut of it (ADR-067). A stub at or below a cut of a zone is
    /// allowed, because the zone delegates the name. A stopped zone is held to its name alone, as a
    /// forward reads it: a stub at its name is refused, and one inside it is not, because its files
    /// can lack a cut that its journal holds. A stub that is off is checked as any stub, and kept
    /// out of [`Stubs::covering`].
    pub fn check_against(&self, zones: &Zones) -> Result<(), StubSetError> {
        for stub in self.iter() {
            let Some(zone) = zones.covering_in(&stub.apex, Origin::Operator) else {
                continue;
            };
            if zone.apex() == &stub.apex {
                return Err(StubSetError::AtZone {
                    id: stub.id.clone(),
                    zone: zone.id().clone(),
                    name: stub.apex.clone(),
                });
            }
            if zone.cut_at_or_above(&stub.apex).is_none() && zone.stopped().is_none() {
                return Err(StubSetError::InZone {
                    id: stub.id.clone(),
                    zone: zone.id().clone(),
                    name: stub.apex.clone(),
                    apex: zone.apex().clone(),
                });
            }
        }
        Ok(())
    }

    /// The stub zone with the longest apex at or above `name` that is on, or `None`.
    pub fn covering(&self, name: &Name<'_>) -> Option<&StubZone> {
        if self.by_apex.is_empty() {
            return None;
        }
        // A name is 255 octets at most, so its lowered wire bytes fit here.
        let mut lowered = [0u8; 255];
        let wire = name.wire();
        let lowered = lowered.get_mut(..wire.len())?;
        lowered.copy_from_slice(wire);
        lowered.make_ascii_lowercase();
        // Each suffix starts at a length octet, from the whole name to the root.
        let mut at = 0;
        while let Some(&length) = lowered.get(at) {
            if let Some(stub) = lowered
                .get(at..)
                .and_then(|suffix| self.by_apex.get(suffix))
                .and_then(|place| self.stubs.get(*place))
            {
                return Some(stub);
            }
            if length == 0 {
                return None;
            }
            at += 1 + usize::from(length);
        }
        None
    }

    /// Every stub zone of the set, those that are off included, in the order given.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &StubZone> {
        self.stubs.iter().map(|stub| &**stub)
    }

    /// Whether the set holds no stub zone.
    pub fn is_empty(&self) -> bool {
        self.stubs.is_empty()
    }
}

/// The stub zones whose routes the query path has in force, as it built them, for a reader beside
/// it: the zone routes of the API (`09-authoritative-zones/07-zone-types.md`). A plain value, which
/// the query path publishes with each policy that it puts in force.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StubsInForce {
    /// The revision of the configuration that the routes come from.
    pub revision: u64,
    /// Each stub zone that is on, by its id. A stub that is off has no route, so it is not here.
    pub stubs: std::collections::BTreeMap<ZoneId, StubInForce>,
}

/// The route of one stub zone in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubInForce {
    /// The apex of the stub.
    pub apex: Name<'static>,
    /// What a stub that learns its servers starts at: its last refresh, `None` before the first.
    /// `None` for a static stub, whose servers are in its `records.zone`.
    pub learned: Option<Arc<crate::LearnedStub>>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{Served, Zone};

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).expect("a name this test wrote")
    }

    fn id(text: &str) -> ZoneId {
        ZoneId::new(text).expect("an id this test wrote")
    }

    /// The servers of a stub at `apex`, with one server outside the zone.
    fn servers(apex: &str) -> StubSource {
        StubSource::Static(
            StubServers::read(&name(apex), "$TTL 300\n@ IN NS ns.elsewhere.example.\n")
                .expect("the servers of a stub"),
        )
    }

    fn stub(id_text: &str, apex: &str) -> StubZone {
        StubZone::new(id(id_text), name(apex), true, servers(apex)).expect("a stub zone")
    }

    /// The zones of these tests: `home.arpa` with a cut at `lab.home.arpa`.
    fn zones() -> Zones {
        let text = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                    ns IN A 192.168.1.2\nnas IN A 192.168.1.10\nlab IN NS ns.lab\n\
                    ns.lab IN A 192.168.5.2\n";
        let zone = Zone::read(id("home-arpa"), name("home.arpa"), text).expect("a zone");
        Zones::new(vec![zone], Served::Upstream).expect("a set")
    }

    /// A stub outside every zone, and one at or below a cut of a zone, are taken. The longest apex
    /// covers a name, a stub that is off covers none, and a name under no stub has none.
    #[test]
    fn a_stub_covers_the_names_below_its_apex() {
        let mut off = stub("off", "off.example");
        off.enabled = false;
        let stubs = Stubs::new(
            vec![
                stub("corp", "corp.example"),
                stub("dc", "dc.corp.example"),
                stub("lab", "lab.home.arpa"),
                stub("deep", "x.lab.home.arpa"),
                off,
            ],
            &zones(),
        )
        .expect("a set of stubs");
        let covering = |text: &str| {
            stubs
                .covering(&name(text))
                .map(|stub| stub.id().to_string())
        };
        assert_eq!(covering("www.corp.example").as_deref(), Some("corp"));
        assert_eq!(covering("CORP.example").as_deref(), Some("corp"));
        assert_eq!(covering("a.dc.corp.example").as_deref(), Some("dc"));
        assert_eq!(covering("host.lab.home.arpa").as_deref(), Some("lab"));
        assert_eq!(covering("y.x.lab.home.arpa").as_deref(), Some("deep"));
        assert_eq!(covering("www.off.example"), None);
        assert_eq!(covering("example"), None);
        assert_eq!(covering("nas.home.arpa"), None);
        assert_eq!(stubs.iter().len(), 5);
    }

    /// Two stubs at one apex, a stub at the apex of a zone, a stub inside a zone at no cut, and more
    /// stubs than the bound are refused, each with what it names.
    #[test]
    fn a_stub_that_a_zone_answers_is_refused() {
        let refused = |stubs: Vec<StubZone>| Stubs::new(stubs, &zones()).expect_err("a refusal");
        assert_eq!(
            refused(vec![stub("a", "corp.example"), stub("b", "CORP.example")]),
            StubSetError::TwoStubs {
                id: id("b"),
                twin: id("a"),
                name: name("CORP.example")
            }
        );
        assert_eq!(
            refused(vec![stub("home", "home.arpa")]),
            StubSetError::AtZone {
                id: id("home"),
                zone: id("home-arpa"),
                name: name("home.arpa")
            }
        );
        assert_eq!(
            refused(vec![stub("iot", "iot.home.arpa")]),
            StubSetError::InZone {
                id: id("iot"),
                zone: id("home-arpa"),
                name: name("iot.home.arpa"),
                apex: name("home.arpa")
            }
        );
        let many: Vec<StubZone> = (0..=MAX_STUBS)
            .map(|at| stub(&format!("s{at}"), &format!("s{at}.example")))
            .collect();
        assert_eq!(
            refused(many),
            StubSetError::TooManyStubs {
                stubs: 33,
                limit: 32
            }
        );
        let said = StubSetError::InZone {
            id: id("iot"),
            zone: id("home-arpa"),
            name: name("iot.home.arpa"),
            apex: name("home.arpa"),
        }
        .to_string();
        assert!(said.contains("Put a cut in the zone"), "{said}");
    }

    /// A stopped zone is held to its name alone, as a forward reads it: a stub inside it is taken
    /// and covers its names, and one at its name is refused.
    #[test]
    fn a_stopped_zone_holds_its_name_alone() {
        let stopped = zones().with_stopped(&[(id("home-arpa"), Arc::from("a test"))]);
        let stubs = Stubs::new(vec![stub("iot", "iot.home.arpa")], &stopped).expect("a stub");
        let covering = stubs.covering(&name("cam.iot.home.arpa"));
        assert_eq!(covering.map(StubZone::id), Some(&id("iot")));
        assert_eq!(
            Stubs::new(vec![stub("home", "home.arpa")], &stopped),
            Err(StubSetError::AtZone {
                id: id("home"),
                zone: id("home-arpa"),
                name: name("home.arpa")
            })
        );
    }

    /// A stub that is off inside a stub that is on leaves its names to the outer one.
    #[test]
    fn a_stub_that_is_off_leaves_its_names_to_the_one_above() {
        let inner = StubZone::new(
            id("dc"),
            name("dc.corp.example"),
            false,
            servers("dc.corp.example"),
        )
        .expect("a stub zone");
        let stubs = Stubs::new(vec![stub("corp", "corp.example"), inner], &zones()).expect("a set");
        let covering = stubs.covering(&name("a.dc.corp.example"));
        assert_eq!(covering.map(StubZone::id), Some(&id("corp")));
    }

    /// A stub zone at the root, at a name that this server keeps for itself, or with static servers
    /// read for another apex, is refused when it is made. Review found the root and a mismatched
    /// apex taken.
    #[test]
    fn a_stub_zone_is_one_that_a_walk_can_start_from() {
        assert_eq!(
            StubZone::new(id("root"), Name::root(), true, servers("corp.example")),
            Err(StubSetError::Root { id: id("root") })
        );
        for (text, reserved) in [
            ("localhost", "localhost"),
            ("db.localhost", "localhost"),
            ("resolver.arpa", "resolver.arpa"),
            ("x.onion", "onion"),
        ] {
            assert_eq!(
                StubZone::new(id("kept"), name(text), true, servers(text)),
                Err(StubSetError::Reserved {
                    id: id("kept"),
                    name: name(text),
                    reserved
                }),
                "{text}"
            );
        }
        assert_eq!(
            StubZone::new(
                id("corp"),
                name("corp.example"),
                true,
                servers("lab.example")
            ),
            Err(StubSetError::OtherApex {
                id: id("corp"),
                apex: name("corp.example"),
                servers: name("lab.example")
            })
        );
        let learned = StubSource::Learned {
            primaries: vec!["10.0.0.53:53".parse().expect("an address")],
        };
        assert!(StubZone::new(id("corp"), name("corp.example"), true, learned).is_ok());
    }
}
