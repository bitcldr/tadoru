//! The stub zones of one revision, beside the zones of the set, and the rules between the two
//! (`09-authoritative-zones/07-zone-types.md`, ADR-067, ADR-072).
//!
//! A stub zone holds no data. It names the servers that a walk starts at, so the set of stubs is
//! apart from [`Zones`], whose zones answer from their records. The route of a name reads both and
//! takes the longest apex. Pure, as the rest of the crate: `config` reads the files and builds it.

use core::fmt;
use std::net::SocketAddr;

use dns_proto::Name;

use crate::stub::StubServers;
use crate::{ZoneId, reserved_apex};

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
        }
    }
}

impl std::error::Error for StubSetError {}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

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
