//! The stop of a zone: the zone that the query path answers SERVFAIL for, which keeps its name and
//! the state of the copy that it held, and no record.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::Zone;
use crate::counts::Counts;

impl Zone {
    /// The zone stopped with `reason`: the query path answers SERVFAIL for every name in it.
    ///
    /// A stopped zone keeps its name alone: its id, apex, SOA, shape, origin and policy, and the
    /// stamp of its copy where it holds one. Its records, its names, its ANAMEs and its warnings
    /// go, so [`Zone::records`] and [`Zone::names`] give 0. It never holds records again:
    /// [`Zone::update`] and [`Zone::replay`] refuse it. A stopped zone at its files could
    /// otherwise double the memory of a set.
    pub fn with_stopped(self, reason: Arc<str>) -> Self {
        self.stopped_from(reason)
    }

    /// [`Zone::with_stopped`] from a shared zone, which copies none of its records.
    pub fn stopped_from(&self, reason: Arc<str>) -> Self {
        Self {
            id: self.id.clone(),
            apex: self.apex.clone(),
            soa: self.soa.clone(),
            signed: self.signed.as_ref().map(|signed| Arc::new(signed.headed())),
            counts: Counts::default(),
            soa_ttl: self.soa_ttl,
            names: HashMap::new(),
            empty: HashSet::new(),
            cuts: HashMap::new(),
            dnames: HashMap::new(),
            glue: HashMap::new(),
            warnings: Vec::new(),
            shape: self.shape,
            origin: self.origin,
            anames: HashMap::new(),
            policy: self.policy.clone(),
            stopped: Some(reason),
            frozen: None,
            enabled: self.enabled,
            off: Vec::new(),
            overrides: self.overrides.clone(),
            split: self.split,
            record_expiry: self.record_expiry,
            // A stopped zone holds no record, so it holds no time and no note.
            times: HashMap::new(),
            notes: HashMap::new(),
            soa_comment: None,
            unloaded: self.unloaded,
            copied: self.copied,
            // A stopped zone answers nothing, so it carries no deadline to answer by.
            deadline: None,
            // A stopped copy is still the copy of its primary, so its stamp stays, as its serial
            // does.
            stamp: self.stamp.clone(),
        }
    }
}
