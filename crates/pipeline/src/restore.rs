//! The snapshot of the answer cache and its restore.

#[cfg(test)]
use crate::tests;
use crate::{DnsService, Kept};
use dns_proto::{Name, RecordType};
use metrics::counter;
use std::sync::PoisonError;
use std::time::Instant;
use tadoru_core::cached;

/// What a restore of the answer cache did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheRestore {
    pub restored: cache::Restored,
    /// Denials of a whole name left out in the recursive mode.
    pub denials_dropped: usize,
    /// Names left out because they are at or below a `[[negative_trust_anchor]]` of the file.
    pub negative_dropped: usize,
    /// Names left out because the part of the cache that a query of them reads rests on a stop: a
    /// name past a cut of a copy, which reads its deadline, and a name of a zone with a published
    /// stop, which holds no cut until a publish lifts the stop.
    pub stop_dropped: usize,
}

/// Why a snapshot of the answer cache was not restored. Each one is a cold start and a log line.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RestoreProblem {
    /// The file does not read.
    #[error("the file {0}")]
    Unreadable(cache::snapshot::SnapshotProblem),
    /// The file was written under a configuration that answers differently.
    #[error("the file was written under another configuration of what an answer depends on")]
    OtherConfiguration,
    /// The file was written under other trust anchors.
    #[error("the file was written under other trust anchors")]
    OtherAnchors,
    /// The wall clock reads earlier than the write.
    #[error("the clock reads earlier than the moment the file was written")]
    ClockBehind,
}

impl DnsService {
    /// The bytes of a snapshot of the answer cache, under the configuration identity of the policy
    /// running now.
    ///
    /// One load of the policy gives the generation and the identity, so the two cannot disagree.
    ///
    /// `None` while `store_names` is off, because the file holds the names the house asked. `None`
    /// also while a policy that ran with it off is still held, because a fetch that policy started
    /// can still store an answer. After that, the snapshot leaves out every answer that arrived
    /// before the first snapshot that found them all gone.
    ///
    /// `None` also where a flush or a change of the trust anchors ran during the copy, or where a
    /// change of the anchors runs as it starts. Such a copy can hold what the flush removed, or
    /// answers the old anchors proved under the new anchors. The next snapshot runs at its usual
    /// time.
    pub fn cache_snapshot(&self) -> Option<Vec<u8>> {
        let mut names = self
            .inner
            .names
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let policy = self.inner.policy.load();
        if !policy.settings.privacy.store_names {
            return None;
        }
        let Kept::From(since) = names.settle(Instant::now()) else {
            return None;
        };
        let identity = policy.identity().to_bytes();
        let seen = self.inner.flushes.seen();
        let forwards = policy.forward_parts();
        let copy = |anchors: Vec<u8>| {
            self.inner.cache.write_snapshot(
                policy.cache_generation,
                &forwards,
                identity,
                anchors,
                since,
            )
        };
        let bytes = match policy.settings.dnssec.as_deref() {
            Some(validator) => validator
                .anchors
                .unchanged(|anchors| copy(anchors.to_bytes()))?,
            None => copy(Vec::new()),
        };
        if self.inner.flushes.since(seen) {
            return None;
        }
        Some(bytes)
    }

    /// How many times a reload turned `store_names` off in this run. A snapshot task that sees it
    /// move deletes the file, even where the switch is on again by the time it looks.
    pub fn names_turned_off(&self) -> u64 {
        self.inner
            .names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .turned_off
    }

    /// Remove what `flush` asks for from every store: the answer cache and its spans, the tailored
    /// answers, the zone cuts of the walk in force and of the walk of each stub, and the links of
    /// the chains of trust.
    ///
    /// One load of the policy, because only the policy knows which delegation store is current: the
    /// binary replaces it where its budget or its hints change. The forwarding mode has no walk from
    /// the root, so it flushes the cuts of the stubs alone. Each store counts what it removed, and
    /// the counters take the counts.
    pub fn flush(&self, flush: &cached::Flush) -> cached::Flushed {
        // Before anything goes, so a write the resolutions in flight still make lands before the
        // removal and goes with it. The flush runs until this drops, below, and a resolution that
        // starts in between stores nothing.
        let running = self.inner.flushes.begin();
        let policy = self.inner.policy.load();
        #[cfg(test)]
        tests::in_flush(tests::InFlush::BeforeRemovals);
        // The cache holds the answers and the spans, and it counts both.
        let removed = self.inner.cache.flush(flush);
        let flushed = cached::Flushed {
            answers: removed.answers,
            spans: removed.spans,
            tailored: self.inner.scoped.flush(flush),
            delegations: policy
                .delegation_stores()
                .map(|store| store.flush(flush))
                .sum(),
            // Every store: the ordinary route's, and the one each `[[forward]]` proves its own
            // links in.
            links: resolver::Chain::flush_all(policy.chain_stores(), flush),
        };
        let reach = match flush {
            cached::Flush::Name(_) => cache::telemetry::REACH_NAME,
            cached::Flush::Below(_) => cache::telemetry::REACH_BELOW,
            cached::Flush::All => cache::telemetry::REACH_ALL,
        };
        counter!(cache::telemetry::FLUSHES, "reach" => reach).increment(1);
        for (store, count) in [
            (cache::telemetry::STORE_ANSWERS, flushed.answers),
            (cache::telemetry::STORE_TAILORED, flushed.tailored),
            (cache::telemetry::STORE_DELEGATIONS, flushed.delegations),
            (cache::telemetry::STORE_LINKS, flushed.links),
            (cache::telemetry::STORE_SPANS, flushed.spans),
        ] {
            counter!(cache::telemetry::FLUSHED, "store" => store).increment(count as u64);
        }
        // A resolution that started while the removal ran can have read a cut the removal had not
        // reached yet, and its count does not hold. The end moves the count before it ends the
        // mark, so a read that saw the count during the flush and no mark after it is dropped too.
        // One that starts after this reads only what the flush left.
        #[cfg(test)]
        tests::in_flush(tests::InFlush::AfterRemovals);
        drop(running);
        flushed
    }

    /// What the three stores hold at `name`, and one page of the labels below it.
    ///
    /// One load of the policy gives the generation, the walk and both privacy switches, the same
    /// reading a query row takes. With `store_names` off no label below is listed, because a browse
    /// never names a name the caller did not send. With `store_clients` off no tailored answer
    /// names its network, because that network comes from a client's address. The totals count
    /// the span store as well, which holds nothing at one name that a browse can list.
    ///
    /// The name is read in the part of the cache of its route, as a query reads it, and a name at
    /// or below a cut of a zone of this server is routed past the cut, as `route_kind` does. Each
    /// entry names its part: the part of a stub where a stub routes the name, the part of a
    /// forward where one forwards it, and for DS the part of the route of a DS
    /// question, which at the apex of a stub is the route above it. The cut comes from the store of
    /// the walk of the route of the name. The names below and the totals read the shared part and
    /// the part of each stub and of each forward at its trust epoch, and the cuts of
    /// every walk, each owner and each cut name counted once.
    /// With `store_names` off, the apex of the stub and the servers of the cut are left out too,
    /// because they are names the caller did not send.
    pub fn survey(&self, name: &Name<'_>, page: &cached::Page, now: Instant) -> cached::Survey {
        let policy = self.inner.policy.load();
        let settings = &policy.settings;
        let mut counted = cached::BelowNames::new();
        let mut below = settings.privacy.store_names.then_some(&mut counted);
        // The clock of the survey: a copy past its deadline holds no cut, as a query reads it now.
        let clock = crate::stop::Clock::new();
        let stub = policy.stub_of(name, RecordType::A, &clock);
        let part = policy.part_of(name, RecordType::A, &clock);
        let ds_part = policy.part_of(name, RecordType::DS, &clock);
        let parts = crate::held_names::parts_of(&policy);
        let shown = cache::Shown::new(&parts);
        let mut answers =
            self.inner
                .cache
                .survey_within(name, &part, &shown, now, below.as_deref_mut());
        // A DS question for the name reads another part where the route of DS differs, as at the
        // apex of a stub. Its entry comes from there, and the DS entry of the part of the name,
        // which no query reads, is left out.
        if ds_part != part {
            answers
                .entries
                .retain(|entry| entry.rtype != RecordType::DS);
            let (ds, ds_denied) = self.inner.cache.entries_within(name, &ds_part, now);
            let mut ds: Vec<cached::Entry> = ds
                .into_iter()
                .filter(|entry| entry.rtype == RecordType::DS)
                .collect();
            // A denial of the whole name that a DS question cached in its part answers DS alone,
            // so it is an entry of type DS, marked with its part, and not `does_not_exist`.
            if let Some(denied) = ds_denied.filter(|_| ds.is_empty()) {
                ds.push(cached::Entry {
                    rtype: RecordType::DS,
                    kind: cached::Kind::NoName { soa: denied.soa },
                    ttl: denied.ttl,
                    stale: denied.stale,
                    validation: denied.validation,
                    stub: ds_part.route.stub().map(|apex| apex.clone().into_owned()),
                    forward: ds_part
                        .route
                        .forward()
                        .map(|suffix| suffix.clone().into_owned()),
                });
            }
            answers.entries.extend(ds);
            answers.entries.sort_by_key(|entry| entry.rtype.value());
        }
        let (mut tailored, tailored_totals) =
            self.inner
                .scoped
                .survey(name, &part, &parts, now, below.as_deref_mut());
        if !settings.privacy.store_clients {
            for answer in &mut tailored {
                answer.network = None;
            }
        }
        // The cut at the name from the store of the walk of its route, and the cuts below from
        // every store. A cut name that several stores hold counts once.
        let route_store = match stub {
            Some(stub) => stub.delegations(),
            None => settings.recurse().map(|walk| &**walk.delegations()),
        };
        let mut delegation = None;
        let mut delegation_totals = cached::CutTotals::default();
        let mut cut_names = std::collections::HashSet::new();
        for store in policy.delegation_stores() {
            let (cut, totals) = store.survey(name, now, below.as_deref_mut());
            if route_store.is_some_and(|route| std::ptr::eq(route, store)) {
                delegation = cut;
            }
            store.each_cut(|apex| {
                cut_names.insert(apex.clone());
            });
            delegation_totals.bytes += totals.bytes;
        }
        delegation_totals.cuts = cut_names.len();
        // A denial above answers this name only where a walk answers the name: the walk from the
        // root, not under a `[[forward]]`, or the walk of its stub. The walk reads the reach up to
        // the first cut it knows (RFC 8020), and so does this. The walk of a stub holds its apex as
        // a cut, so a denial at the apex answers no name below it, as the walk reads it
        // (`resolver::assemble`).
        let walked = match stub {
            Some(_) => route_store,
            None => route_store.filter(|_| policy.forward_for(name).is_none()),
        };
        let denied_by = walked.and_then(|delegations| {
            let denier = answers.denied_by?;
            let mut at = Some(name.clone().into_owned());
            while let Some(here) = at {
                if delegations.is_cut(&here) {
                    return None;
                }
                if here == denier {
                    return Some(denier);
                }
                at = here.parent().map(Name::into_owned);
            }
            None
        });
        let (mut below, more) = counted.page(page);
        let names = settings.privacy.store_names;
        // The names with a state to count, and the names directly below, whose states the list
        // says. A browse that lists no name keeps the first alone.
        let held = self.held_names(&policy, &parts, now, &mut |at, held| {
            held.is_troubled() || (names && at.parent().is_some_and(|above| above == *name))
        });
        let mut states = cached::HeldCounts::default();
        let mut directly = std::collections::HashMap::new();
        for (at, held) in held {
            states.add(&held);
            if at.parent().is_some_and(|above| above == *name)
                && let Some(label) = at.labels().next().and_then(cached::Label::new)
            {
                directly.insert(label, held);
            }
        }
        for label in &mut below {
            label.held = directly.remove(&label.label).unwrap_or_default();
        }
        if !names {
            for entry in &mut answers.entries {
                entry.stub = None;
                entry.forward = None;
            }
        }
        cached::Survey {
            name: name.clone().into_owned(),
            stub: stub.filter(|_| names).map(|stub| stub.apex.clone()),
            forward: part
                .route
                .forward()
                .filter(|_| names)
                .map(|suffix| suffix.clone().into_owned()),
            entries: answers.entries,
            does_not_exist: answers.does_not_exist,
            denied_by: denied_by.filter(|_| names),
            tailored,
            delegation: delegation.map(|mut cut| {
                if !names {
                    cut.servers.clear();
                }
                cut
            }),
            below,
            labels: counted.labels(),
            more,
            names_hidden: !names,
            totals: cached::Totals {
                answers: answers.totals,
                states,
                tailored: tailored_totals,
                delegations: delegation_totals,
                spans: self.inner.cache.span_totals_within(&shown),
            },
        }
    }

    /// File a snapshot's names into the answer cache, where it was written under the configuration
    /// running now.
    ///
    /// One load of the policy gives the identity and the generation. The file's identity is compared
    /// byte for byte, and not as a hash, because two configurations that collide would share their
    /// answers. In the recursive mode every denial of a whole name is dropped, because the
    /// store of zone cuts starts empty, and a restored NXDOMAIN would then reach below a cut the
    /// walk no longer knows.
    ///
    /// The file's trust anchors are compared with the running ones in the same way. A file written
    /// before a revocation holds answers the revoked key proved, and the running anchors no longer
    /// trust that key. A change of the anchors that
    /// runs refuses the file as well, because the anchors it ends with are not known yet. A change
    /// that begins after the comparison flushes what the restore filed, and the flush stops the
    /// restore. With validation off, both sides are empty, and the identity already refuses a file
    /// of the other setting.
    ///
    /// The restore stops before the next name where `going` answers false, or where a flush ran
    /// since it began. A name a flush removed then never comes back from the file.
    ///
    /// A name whose place in the cache rests on a stop is left out: a name past a cut of a copy,
    /// which reads its deadline, and a name of a zone with a published stop, which holds no cut
    /// until a publish lifts the stop. Each name reads its place at a flight of one clock of the
    /// restore, and either read marks it. The place of a name reads the cell only where the name
    /// meets a cut of a copy, so a name of a copy above its cuts is restored. The deadline moves
    /// with no publish, and the lift of the stop of a primary moves no generation, so a place can
    /// be another by the time a query reads it.
    ///
    /// The bytes of the file go once they are decoded, before the restore fills the cache.
    pub fn restore_cache(
        &self,
        bytes: Vec<u8>,
        mut going: impl FnMut() -> bool,
    ) -> Result<CacheRestore, RestoreProblem> {
        let seen = self.inner.flushes.seen();
        let policy = self.inner.policy.load();
        let read = cache::snapshot::decode(&bytes);
        drop(bytes);
        let mut read = read.map_err(RestoreProblem::Unreadable)?;
        if read.identity != policy.identity().to_bytes() {
            return Err(RestoreProblem::OtherConfiguration);
        }
        let anchors = match policy.settings.dnssec.as_deref() {
            Some(validator) => validator
                .anchors
                .unchanged(resolver::TrustAnchors::to_bytes),
            None => Some(Vec::new()),
        };
        if anchors.as_ref() != Some(&read.anchors) {
            return Err(RestoreProblem::OtherAnchors);
        }
        let mut dropped = 0;
        if policy.settings.recurse().is_some() {
            for block in &mut read.blocks {
                let before = block.values.len();
                block
                    .values
                    .retain(|saved| !matches!(saved.held, cache::snapshot::Held::NoName { .. }));
                dropped += before - block.values.len();
            }
            read.blocks.retain(|block| !block.values.is_empty());
        }
        // Every entry of the file, active or not. A snapshot written while an NTA acted holds
        // answers nothing proved, and a load after the NTA ended serves them with no code 33.
        let before = read.blocks.len();
        let negative = &policy.settings.negative_anchors;
        read.blocks.retain(|block| {
            !negative
                .iter()
                .any(|entry| block.name.is_subdomain_of(entry.suffix()))
        });
        let negative_dropped = before - read.blocks.len();
        let clock = crate::stop::Clock::new();
        let before = read.blocks.len();
        read.blocks.retain(|block| {
            let flight = clock.for_flight();
            let _ = policy.part_of(&block.name, RecordType::A, &flight);
            let _ = policy.part_of(&block.name, RecordType::DS, &flight);
            !flight.touched()
        });
        let stop_dropped = before - read.blocks.len();
        let forwards = policy.forward_parts();
        let restored = self
            .inner
            .cache
            .restore(read, policy.cache_generation, &forwards, || {
                going() && !self.inner.flushes.since(seen)
            })
            .map_err(|_| RestoreProblem::ClockBehind)?;
        Ok(CacheRestore {
            restored,
            denials_dropped: dropped,
            negative_dropped,
            stop_dropped,
        })
    }
}
