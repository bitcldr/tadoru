//! The zone of a secondary that holds no copy yet: a zone stopped with the reason
//! [`Zone::UNLOADED`], which answers SERVFAIL for every name, and whose SOA is a stand-in.
//!
//! The answer path reads the SOA of every zone, so the zone keeps one. No reader of a serial
//! outside it may take that SOA for one that the zone served: the API, the serial witness and the
//! NOTIFY task read [`Zone::held_soa`], which gives `None` for it, and skip the zone.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use dns_proto::{Name, Serial, Soa, Ttl};

use crate::counts::Counts;
use crate::{Origin, Overrides, Shape, Zone, ZoneId};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

impl Zone {
    /// The reason of the stop of a zone with no copy, as [`Zone::stopped`] gives it.
    pub const UNLOADED: &str = "unloaded";

    /// The zone `id` at `apex` of a secondary that holds no copy: stopped with the reason
    /// [`Zone::UNLOADED`], with no record, and with a stand-in SOA at the apex, serial 0 and every
    /// timer 0, that [`Zone::held_soa`] never gives.
    pub fn unloaded(id: ZoneId, apex: Name<'static>) -> Self {
        let soa = Soa {
            mname: apex.clone(),
            rname: apex.clone(),
            serial: Serial::new(0),
            refresh: 0,
            retry: 0,
            expire: 0,
            minimum: 0,
        };
        Self {
            id,
            apex,
            soa,
            signed: None,
            counts: Counts::default(),
            soa_ttl: Ttl::ZERO,
            names: HashMap::new(),
            empty: HashSet::new(),
            cuts: HashMap::new(),
            dnames: HashMap::new(),
            glue: HashMap::new(),
            warnings: Vec::new(),
            shape: Shape::Written,
            origin: Origin::Operator,
            anames: HashMap::new(),
            policy: None,
            stopped: Some(Arc::from(Self::UNLOADED)),
            frozen: None,
            enabled: true,
            off: Vec::new(),
            overrides: Overrides::default(),
            split: false,
            record_expiry: false,
            times: HashMap::new(),
            notes: HashMap::new(),
            soa_comment: None,
            unloaded: true,
            copied: false,
            deadline: None,
            stamp: None,
        }
    }

    /// The SOA that the zone serves ([`Zone::served_soa`]), or `None` for a secondary that holds no copy ([`Zone::unloaded`]),
    /// whose SOA is a stand-in. A zone that is stopped for another reason keeps its own SOA, and
    /// gives it. Each reader of the serial of a zone outside the answer path reads this, and skips
    /// a zone that gives `None`.
    pub fn held_soa(&self) -> Option<&Soa<'static>> {
        (!self.unloaded).then(|| self.served_soa())
    }
}
