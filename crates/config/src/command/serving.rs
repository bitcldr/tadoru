//! The steps after the flip of a generation: the set of the clients, and then the configuration root.
//!
//! A save runs them right after its flip, and a change of signed zones once its end is proven.

use std::sync::Arc;

use zone::ZoneId;

use crate::command::{Carried, Flipped, Locked, Overwrite, UnmovedLines, hooks, witness};
use crate::generation::{ConfigGeneration, ThawRecord};

impl UnmovedLines {
    pub(super) fn log(&self) {
        for (zone, before, after) in &self.unmoved {
            tracing::warn!(
                zone = %zone,
                serial = after.value(),
                before = before.value(),
                "the records of the zone changed and its serial did not move forward, so a \
                 secondary keeps the old records. Raise the serial in the SOA record"
            );
        }
        for zone in &self.expiring {
            zone.log();
        }
        self.salted
            .iter()
            .for_each(settings::zones::SaltedMember::log);
    }
}

impl Locked<'_> {
    /// Serve `flipped`, whose pointer moved, from the command that arrived at `now`. `thaw` is the
    /// thaw that this generation commits and whose frame is not in the journal yet.
    pub(super) fn serve_generation(
        &self,
        flipped: Flipped,
        thaw: Option<(&ZoneId, &ThawRecord)>,
        now: i64,
    ) {
        let Flipped {
            generation,
            mut snapshot,
            replay,
            gate,
            compared,
            fresh,
            ..
        } = flipped;
        // The view before this generation, for the versions that say which zones it kept.
        // Built only where the times are written.
        let view_before = self.times_ready().then(|| self.built_view()).flatten();
        // The waits and the stops of the serve gate, before the stops of the process are
        // kept on the snapshot, which publishes them.
        self.hold_generation_gate(gate);
        // The thaw goes into the journal after the flip and before the publish. A zone
        // whose thaw could not be appended is stopped, which `keep_stops` below publishes.
        if let Some((zone, thaw)) = thaw {
            self.finish_thaw(zone, thaw, &generation);
        }
        // A zone that this process stopped stays stopped, though the check of this
        // generation read its journal.
        self.keep_stops(&mut snapshot);
        // Served before the row is written, and before the config root
        // is. The pointer has moved, so this generation is what the
        // server runs, and a failure to write the audit row must not
        // leave the server answering under the generation before it.
        // The row stays at `staged`, which recovery finishes.
        // Found by review.
        //
        // The commit runs before the publish, so a reader that sees the
        // published revision sees one the query path is already using.
        // The other order let `/health` report a revision the pipeline
        // had not loaded yet. Both are inside the lock, so no other
        // command interleaves either way. Found by review.
        //
        // And both inside `publish_after`, which holds the publishing
        // lock over the pair. The query path starts answering under the
        // new revision inside the commit, so a second writer reading
        // `Live` between the commit and the swap read a revision that
        // was already over.
        // Found by review.
        // The snapshot that this generation replaces, for the zones whose update policy
        // it takes away.
        let before = self.live.as_ref().map(|live| live.snapshot());
        // The list of each zone, decided against the zones that serve now, after the
        // stops of the process took the zones that they hold (`command/witness/lists.rs`).
        let mut emptied = witness::lists::EmptiedLists::default();
        let listed = compared.and_then(|compared| {
            let how = witness::lists::PublishedAs::Versions(&compared, &fresh);
            self.with_lists(&snapshot.zones, how)
        });
        if let Some(listed) = listed {
            snapshot.zones = Arc::new(listed.zones);
            emptied = listed.emptied;
        }
        // A try whose zone this generation asks its primaries another way, or holds no
        // more, stops at its next send, before the query path takes the generation.
        let publishing = crate::command::journal::book::Publishing::start(
            self.zone_book(),
            self.live.as_deref(),
            &snapshot,
        );
        match (&self.commit, &self.live) {
            (commit, Some(live)) => {
                live.publish_after(snapshot.clone(), |snapshot| {
                    publishing.enter();
                    if let Some(commit) = commit {
                        commit.commit(snapshot);
                    }
                });
            }
            (Some(commit), None) => {
                publishing.enter();
                commit.commit(&snapshot);
            }
            (None, None) => {}
        }
        // The lists that started empty, now that the generation serves.
        emptied.log(*self);

        // The head of the journal of a zone that this generation no longer holds goes
        // with the zone, so a zone made again is another zone (`command/journal/updates.rs`).
        // After the publish: a commit hook that panics leaves the snapshot before served,
        // and the heads of its zones must stay. Review found the heads dropped before the
        // publish, and a missing journal of a zone still served made again at zero. The
        // stops and the reasons at the files go the same way.
        self.forget_gone_zones(&snapshot);
        publishing.done();
        self.note_quiet_zones(before.as_deref(), &snapshot);
        self.heads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|id, _| {
                snapshot
                    .zones
                    .iter()
                    .any(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
            });
        // The zones that the check replayed are served at the head of this generation.
        self.settle_generation(&replay);
        // What the generation did to the times of the records, at `received_at` of its
        // command, which `record_attempt` wrote from `now`. The pointer moved, so this is
        // after the commit.
        if self.times_ready() {
            let view_after = self.built_view();
            self.times_queue_generation(
                (before.as_deref(), &snapshot),
                (view_before.as_deref(), view_after.as_deref()),
                now,
            );
        }
    }

    /// Write the running `generation` into the configuration root, and delete the generations that
    /// nothing reaches. `carried` holds the files of the other commands of a pass, and `overwrite` says
    /// what an edit in the root gets.
    pub(super) fn follow_generation(
        &self,
        generation: &ConfigGeneration,
        carried: Carried<'_>,
        overwrite: Overwrite,
    ) {
        // A command that is no part of a pass spends the lists that a pass owes, which the
        // ledger says from its row. Where the record of them cannot be used, its projection
        // leaves every file that can be such a list.
        let carried = match carried.files {
            None if self.owed_lists_held(generation.revision) => Carried {
                held: true,
                ..carried
            },
            _ => carried,
        };

        // The config root follows the generation. A failure here leaves
        // the two out of step and does not fail the command: the
        // generation is what the server runs, and the copy a person
        // reads is caught up by the next reconcile.
        hooks::crash_before_in_tests(hooks::CrashBefore::Projection);
        match self.project_carrying(generation, overwrite, carried) {
            Ok(projected) if !projected.is_empty() => tracing::debug!(
                written = projected.written.len(),
                removed = projected.removed.len(),
                rescued = projected.rescued.len(),
                left = projected.left.len(),
                carried = projected.carried.len(),
                "projected the running configuration into the config root"
            ),
            Ok(_) => {}
            Err(error) => tracing::error!(
                %error,
                "could not write the running configuration into the config \
                 root; the two are out of step until the next reconcile"
            ),
        }

        self.prune(generation.revision);
    }
}
