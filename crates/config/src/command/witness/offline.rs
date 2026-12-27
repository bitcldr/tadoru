//! The serial witness as a command with the server stopped reads it.
//!
//! Such a command holds the lock of the state root and no witness. It never writes one: the rows
//! change at the next start, which judges each zone that it serves. The end of a hold is the one
//! exception ([`ConfigManager::hold_witness_stopped`]). The serve gate of a generation
//! judges each zone that the generation lists as unmarked by this read, because the start cannot
//! move the serial of a zone whose journal has no anchor.

use std::sync::Arc;

use dns_proto::Name;
use state::{SerialWitness, StoreError, WitnessLook, WitnessRow};

use super::way_out::PrintedCommand;
use super::{Held, Known, Stop, apex_key, hooks, witnessed};
use crate::command::signing::guard::{Candidate, Protected};
use crate::command::{CommandError, ConfigManager};

/// What a read of the witness found, with the server stopped.
enum Offline {
    /// No start made a witness here, so nothing says which serial a zone served.
    NotMade,
    Read(Known),
    /// The witness is there and does not read, or a start has to migrate it first.
    Unread {
        why: String,
        way_out: WayOut,
    },
}

/// The way out of a witness that does not read.
#[derive(Clone, Copy)]
enum WayOut {
    /// A start can open it. The start opens the witness before it looks at the running revision, so a
    /// revision that ends the start does not take this way out away.
    Start,
    /// It is lost. The start makes one with no row, and the row of the zone has to come before the
    /// rollback: `accept` takes the serial of the running revision, and after the rollback it would
    /// take the one of the old revision. No command writes a row where the running revision does not
    /// read, so the row comes after the rollback there, and a checkpoint lets the start move the
    /// serial past it.
    Lost,
    /// A newer build wrote it.
    NewerBuild,
}

impl WayOut {
    /// The words of the way out, for the zone `id` at `apex`.
    fn words(self, id: &zone::ZoneId, apex: &str) -> String {
        match self {
            Self::Start => String::from(
                "Start the server once, which makes the serial witness ready also where it then \
                 ends at the running revision. Stop the server, and run this again",
            ),
            Self::Lost => {
                let raise = PrintedCommand::raise(apex);
                format!(
                    "Start the server once, which makes the serial witness again with a lost \
                     history, also where it then ends at the running revision. Stop the server. \
                     Where the running revision reads, give the zone its row, then run this again: \
                     `tadoru zone witness accept`, or `{raise}` where a secondary can hold a serial \
                     ahead of the one that the zone serves. Where that revision does not read, run \
                     this again first, then `{raise}` and `tadoru zone checkpoint {id}`, and start \
                     the server. As <serial>, give the highest one that a secondary holds"
                )
            }
            Self::NewerBuild => String::from("Run this again with the build that wrote it"),
        }
    }
}

/// What the witness says of one apex.
pub(in crate::command) struct AtApex {
    pub(in crate::command) protected: Arc<Protected>,
    /// The good row.
    pub(in crate::command) row: Option<WitnessRow>,
    /// The stop that the row gives, or that its absence gives after a lost history.
    pub(in crate::command) stop: Option<String>,
}

impl AtApex {
    fn of(known: &Known, name: &Name<'static>, zone: Option<&zone::Zone>) -> Self {
        let candidate = zone.map_or(Candidate::Nothing, Candidate::Zone);
        let stop = known.row_stop_at(name, candidate).map(|stop| match stop {
            Stop::Lasting(reason)
            | Stop::Spent(reason)
            | Stop::Signing(reason)
            | Stop::Waits(reason) => reason,
        });
        Self {
            protected: Arc::clone(&known.signing),
            row: known.rows.get(&apex_key(name)).cloned(),
            stop,
        }
    }
}

impl ConfigManager {
    /// What the witness says of the apex `name`, where `zone` stands: the one that this process
    /// holds, else the one of its file.
    ///
    /// # Errors
    ///
    /// Why nothing says it now.
    pub(in crate::command) fn witness_at(
        &self,
        name: &Name<'static>,
        zone: Option<&zone::Zone>,
    ) -> Result<AtApex, String> {
        if let Some(held) = self.witness_lock().as_ref() {
            return match held.is_behind() {
                true => Err(String::from(
                    "the rows of the serial witness were not read after their last write",
                )),
                false => Ok(AtApex::of(held, name, zone)),
            };
        }
        match self.witness_offline() {
            Offline::Read(known) => Ok(AtApex::of(&known, name, zone)),
            Offline::NotMade => Err(String::from("no start made the serial witness yet")),
            Offline::Unread { why, .. } => Err(format!("the serial witness does not read: {why}")),
        }
    }

    /// Hold the witness of a stopped server from here on, for a command that writes it by the way of a
    /// running one. It settles nothing and makes no part: a start does both. A process that holds it
    /// already keeps it.
    ///
    /// # Errors
    ///
    /// [`state::StoreError`], and then the process holds none.
    pub(in crate::command) fn hold_witness_stopped(&self) -> Result<(), state::StoreError> {
        let mut own = self.witness_lock();
        if own.is_some() {
            return Ok(());
        }
        let store = SerialWitness::open_existing(&self.roots.state.path)?;
        let lost = store.file()?.history_lost.is_some();
        let rows = store.read_all()?;
        let known = Known::of(
            (rows.rows, rows.past_bound),
            lost,
            Protected::of(&rows.signing),
        );
        let held = Held {
            store,
            stored: Arc::clone(&known.signing),
            known,
            rekey_pending: rows.rekey_pending.into_iter().collect(),
            at: self.wall_now(),
            waits_published: false,
            behind: false,
            // No start ran here, so no hold of one waits for its write.
            run_holds: std::collections::BTreeSet::new(),
            unproven: std::collections::BTreeMap::new(),
            leaving: std::collections::BTreeSet::new(),
            serials: Arc::clone(&self.witness_serials),
            hooks: hooks::seed(),
        };
        held.publish_serials();
        *own = Some(held);
        Ok(())
    }

    /// The witness as a read of it gives it now, for a command with the server stopped, which holds
    /// the lock of the state root. It writes no page of it.
    fn witness_offline(&self) -> Offline {
        let unread = |why: String, way_out| Offline::Unread { why, way_out };
        match SerialWitness::look(&self.roots.state.path) {
            Ok(WitnessLook::Store { file, rows }) => {
                let signing = Protected::of(&rows.signing);
                Offline::Read(Known::of(
                    (rows.rows, rows.past_bound),
                    file.history_lost.is_some(),
                    signing,
                ))
            }
            Ok(WitnessLook::Absent) => Offline::NotMade,
            Ok(WitnessLook::Orphans) => unread(
                String::from(
                    "the state file is gone, and a side file of it stands beside its name",
                ),
                WayOut::Lost,
            ),
            Ok(WitnessLook::Older { version }) => unread(
                format!("it has version {version} of an older build, which a start brings forward"),
                WayOut::Start,
            ),
            Ok(WitnessLook::Damaged { problem }) => unread(problem, WayOut::Lost),
            Err(error @ StoreError::PartFromTheFuture { .. }) => {
                unread(error.to_string(), WayOut::NewerBuild)
            }
            Err(error) => unread(error.to_string(), WayOut::Start),
        }
    }

    /// The witness to judge the zones of `zones` that `asked` names, with the server stopped: `None`
    /// where it names none that the witness covers, or no start made a witness.
    ///
    /// # Errors
    ///
    /// A witness that does not read. The next start cannot move the serial of such a zone, so a
    /// generation over it could stop the zone, and nothing would say so now.
    pub(super) fn witness_for(
        &self,
        zones: &zone::Zones,
        asked: &dyn Fn(&zone::ZoneId) -> bool,
    ) -> Result<Option<Known>, CommandError> {
        let mut covered = zones
            .iter()
            .filter(|zone| witnessed(zone) && asked(zone.id()));
        let Some(zone) = covered.next() else {
            return Ok(None);
        };
        match self.witness_offline() {
            Offline::Read(known) => Ok(Some(known)),
            Offline::NotMade => Ok(None),
            Offline::Unread { why, way_out } => {
                let id = zone.id();
                Err(super::generation::refused(
                    self,
                    id,
                    format!(
                        "the serial witness does not read ({why}), so nothing says which serial \
                         {} served, and zone {id} could stop at the next start. Nothing changed. \
                         {}",
                        zone.apex(),
                        way_out.words(id, &zone.apex().to_string())
                    ),
                ))
            }
        }
    }
}
