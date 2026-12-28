//! A zone that a start stopped because the disk took no write for its proof, brought back with no
//! restart.
//!
//! No writer changes such a zone. So the running server judges it again by the rule of the start, one
//! zone at a time, and gives the clients the set that they have with this zone in it. No other zone is
//! read for a write or changed.

use std::sync::Arc;

use dns_proto::Name;
use settings::live::Live;
use state::StoreError;
use tadoru_core::{Revision, UnixSeconds};
use zone::ZoneId;

use super::guard::Candidate;
use super::release::Seen;
use super::renew::{End, Filed, shared, waits};
use super::source::{Again, NoSource};
use super::start::{Judged, STOP_FILES};
use super::unsettled::Open;
use super::version::NamedFile;
use crate::command::Locked;
use crate::command::journal::updates::{Head, Source};

/// A zone whose proof waits for the disk.
#[derive(Debug, Clone)]
pub(super) struct Unproven {
    /// The apex, because the id can come back at another one.
    pub(super) apex: Name<'static>,
    /// What the start proved of its journal. Nothing writes to the journal of a stopped zone.
    pub(super) source: Source,
}

/// What a try came to.
enum Tried {
    /// The clients have the zone, or something else has to bring it back.
    Done,
    /// It cannot serve for this reason, which no later try takes away.
    Stops(String),
}

impl Locked<'_> {
    /// Try each zone that waits for the disk once. A change that bars every writer goes first.
    pub(super) fn retry_unproven(&self, now: UnixSeconds) {
        for (id, unproven) in self.unsettled().unproven() {
            if self.owner().bar().is_some() {
                return;
            }
            match self.try_unproven(&id, &unproven, now) {
                Ok(Tried::Done) => {}
                Ok(Tried::Stops(why)) => self.stop_zone(&id, &why),
                Err(end) => {
                    let problem = match end {
                        End::Waits(problem) => problem,
                        End::Refused(why) => why.to_string(),
                    };
                    tracing::warn!(
                        zone = id.as_str(),
                        problem,
                        "a zone is stopped, because the disk takes no write for its proof. A later pass \
                         tries it again"
                    );
                    continue;
                }
            }
            self.unsettled().put_unproven(&id, None);
        }
    }

    /// Judge the zone `id` once more, and give it to the clients.
    ///
    /// # Errors
    ///
    /// The disk still takes no write, or a read failed, so nothing is known. The zone stays stopped.
    fn try_unproven(
        &self,
        id: &ZoneId,
        unproven: &Unproven,
        now: UnixSeconds,
    ) -> Result<Tried, End> {
        let Some(live) = &self.live else {
            return Ok(Tried::Done);
        };
        let published = live.snapshot();
        let zone = shared(&published, id).filter(|zone| *zone.apex() == unproven.apex);
        let Some(zone) = zone.filter(|_| self.is_stopped_for_files(id)) else {
            tracing::info!(
                zone = id.as_str(),
                "a zone that waited for the disk is gone, or another cause stops it"
            );
            return Ok(Tried::Done);
        };
        let withheld = {
            let held = self.witness_lock();
            let Some(held) = held.as_ref().filter(|held| !held.is_behind()) else {
                return waits("the serial witness was not read after its last write");
            };
            let facts = held.protected();
            if !facts.knows_each_name() || !facts.is_settled(zone.apex()) {
                return waits("a change of its signing is not at its end, or the zone is held");
            }
            facts.withheld()
        };
        let active = self.generations.current()?;
        if active != Some(published.revision) {
            return waits("another revision serves than the one that the pointer names");
        }
        if self.unsettled().of(id).is_some() {
            return waits("a write of the zone has no known end yet");
        }
        // The proof comes before each read that rests on the row, and it reads the rows again.
        self.proven_row(zone.apex(), active)?;
        let (again, end) = match self.source_with_end(id) {
            Ok(read) => read,
            Err(NoSource::Unknown(why)) => return waits(why),
            Err(NoSource::Wrong { problem, .. }) => return Ok(cannot_serve(&problem)),
        };
        // A change took its policy meanwhile, and the end of that change gives the zone to the clients.
        if !Candidate::Zone(&again.zone).is_signed() {
            return Ok(Tried::Done);
        }
        let is_same = match &unproven.source {
            Source::Accepted {
                journal,
                end: of_start,
                ..
            } => end.is_some_and(|end| {
                end.journal == *journal
                    && end.sequence == of_start.sequence
                    && of_start
                        .last
                        .is_none_or(|last| last.checksum == end.checksum)
            }),
            Source::NoJournal { .. } => end.is_none(),
            Source::Unknown => true,
        };
        if !is_same {
            return Ok(cannot_serve(
                "its journal is not the one that the start read",
            ));
        }
        let source = match &unproven.source {
            Source::Accepted {
                journal,
                end: of_start,
                ..
            } => Source::Accepted {
                journal: *journal,
                end: *of_start,
                source: again.zone.source_digest(),
            },
            Source::NoJournal { .. } => Source::NoJournal {
                source: again.zone.source_digest(),
            },
            Source::Unknown => Source::Unknown,
        };
        let mut judged = self.judge_again(&again.zone, &source, published.revision);
        if let Some(why) = judged.waits() {
            return waits(why);
        }
        if let Some(why) = judged.stop.take() {
            return Ok(Tried::Stops(why));
        }
        if let Some(why) = self.move_to(&judged, active, now)? {
            return Ok(Tried::Stops(why));
        }
        self.serve_judged(live, (&published, &withheld), &again, &judged)?;
        Ok(Tried::Done)
    }

    /// Move the row to the version of `judged`, where only the journal names it. It gives the refusal of
    /// the store.
    fn move_to(
        &self,
        judged: &Judged,
        active: Option<Revision>,
        now: UnixSeconds,
    ) -> Result<Option<String>, End> {
        let version = judged.version.as_ref();
        let Some(moves) = version.and_then(|version| version.moves.clone()) else {
            return Ok(None);
        };
        let moves = [moves];
        if let Some(refused) = self.refusal_of(&moves, active, now)? {
            return Ok(Some(refused_by(&refused)));
        }
        self.on_store(active, |store, basis| {
            store.serve_signed(&moves, basis, now)
        })?;
        Ok(None)
    }

    /// Give the clients the zone as `judged` says, on the records of `again`. A zone with no version
    /// waits for the next renewal.
    fn serve_judged(
        &self,
        live: &Live,
        (published, withheld): Seen<'_>,
        again: &Again,
        judged: &Judged,
    ) -> Result<(), End> {
        let (id, apex) = (again.zone.id(), again.zone.apex());
        let version = judged.version.as_ref().map(|version| {
            let file = NamedFile {
                header: version.header.clone(),
                placed: None,
            };
            (Arc::new(version.zone.clone()), Arc::new(file))
        });
        if version.is_none() && self.protected().was_served_signed(apex) {
            self.lose(id, apex)?;
        }
        // A damaged file goes aside first, because the version gets its name here.
        self.finish_files(judged);
        let filed = match &version {
            Some((version, file)) => self.rename_next(version, file)?,
            None => Filed::Lost,
        };
        let next = match (&version, &filed) {
            (Some((version, _)), Filed::Named | Filed::Waits) => version,
            _ => &again.zone,
        };
        let file = version.as_ref().filter(|_| filed == Filed::Waits);
        let open = file.map(|(_, file)| Open::Rename(Arc::clone(file)));
        self.publish_again(
            live,
            (published, withheld),
            again,
            (next, filed, open),
            None,
        )?;
        self.renew_head(id, again);
        Ok(())
    }

    /// Take the place of the zone `id` in its journal from the new read `again`, where the one that this
    /// process has is of an earlier revision. It is the same place, and the next update asks for the
    /// running revision. A place that is not settled stays so.
    fn renew_head(&self, id: &ZoneId, again: &Again) {
        let (Some(Head::At { revision: old, .. }), Some(now)) = (self.head(id), again.head) else {
            return;
        };
        if matches!(now, Head::At { revision, .. } if revision > old) {
            self.set_head(id, now);
        }
    }
}

fn refused_by(error: &StoreError) -> String {
    format!(
        "{STOP_FILES}: its signed version cannot be served: {error}. Correct that cause, then restart the \
         server"
    )
}

fn cannot_serve(problem: &str) -> Tried {
    Tried::Stops(format!(
        "the disk works again, and the records of the zone cannot serve: {problem}. Correct that, then \
         restart the server"
    ))
}
