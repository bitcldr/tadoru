//! A check of the copy of a secondary zone that worked, and the expiry of a copy whose deadline
//! passed, each under the lock of the applier.

use std::sync::Arc;
use std::time::SystemTime;
use tadoru_core::UnixSeconds;

use dns_proto::Serial;
use zone::copy::{Copy, CopyDeadline};
use zone::{Fresh, ZoneId};
use zone_store::secondary_copies::{Checked, PlaceError};

use super::hooks;
use super::{
    Committed, LoadRefused, STOP_EXPIRED, STOP_SETTINGS_UNREAD, answering_at, expire_of,
    seconds_until, served_zone, serving_under_lock, set_refused, with_served_values,
};
use crate::command::applying::Purpose;
use crate::command::journal::updates::Writing;
use crate::command::witness::copies::{CopyJudged, CopyRow};
use crate::command::witness::lists::PublishedAs;
use crate::command::{Shut, ZonesHandle};

/// What a check that worked did ([`ZonesHandle::checked`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckDone {
    /// `secondary.checked` holds the check, and the deadline moved.
    Checked,
    /// The zone was stopped `expired`, and serves the copy again.
    ServesAgain,
}

/// Why a check that worked was not taken.
#[derive(Debug, thiserror::Error)]
pub enum CheckRefused {
    #[error("the server is stopping, so the check is not taken")]
    Stopping,
    /// The zone holds no copy, or a copy of another serial than the check.
    #[error("secondary zone {id} holds no copy at serial {serial}, so the check is not taken")]
    NotHeld { id: ZoneId, serial: Serial },
    #[error("the check of the copy could not be written: {0}")]
    Write(PlaceError),
    /// The row of the serial witness, which the check raises before it writes the check, could not
    /// be written.
    #[error("the serial witness could not be written, so the check is not taken: {0}")]
    Row(state::StoreError),
    /// The copy of an expired zone did not pass the serve gate again.
    #[error("the copy does not serve again: {0}")]
    Refused(LoadRefused),
}

impl From<Shut> for CheckRefused {
    fn from(shut: Shut) -> Self {
        match shut {
            Shut::Stopping => Self::Stopping,
            Shut::NotSettled { .. } => Self::Refused(shut.into()),
        }
    }
}

/// What [`ZonesHandle::expire_copy`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyExpired {
    /// The zone is stopped `expired`.
    Stopped,
    /// The deadline moved since the caller read it: a check landed first, and the zone serves on.
    Moved,
    /// The zone holds no copy, or the revision holds no such secondary.
    NotHeld,
}

impl ZonesHandle<'_> {
    /// Take a check of the copy of zone `id` that worked, `checked`, at `now`. The check passes
    /// step 1 of a load first: the revision in force holds the secondary at the apex of the copy,
    /// and its primaries name the primary that answered. The witness judges the copy before
    /// anything is written. Where the zone in force serves the copy, the check raises the largest
    /// EXPIRE of the row where the clamps or the deadline of the check need more, then writes
    /// `secondary.checked`, then moves the deadline of the copy in memory to its `expires`. Where
    /// the zone does not serve it and is stopped `expired` or not stopped, the copy in memory serves
    /// again through the checks of a set, and the same writes come before its publish. A zone that
    /// another stop holds, such as one of the start, keeps its stop, and the check moves its
    /// deadline alone. The digest of the zone in force is the one read before the lock, where the
    /// lock finds the very same zone.
    ///
    /// # Errors
    ///
    /// A refusal writes nothing: no copy at the serial of the check, a zone or a primary that the
    /// revision no longer holds, a refusal of the witness or of the set, or other records that the
    /// zone in force serves at the serial, or a copy of a secondary catalog zone over TLS or QUIC
    /// that no whole transfer over its channel proved ([`LoadRefused::Unencrypted`]). A failed
    /// write of the row writes nothing more, and a failed write of the check moves no deadline.
    pub fn checked(
        self,
        id: &ZoneId,
        checked: &Checked,
        now: UnixSeconds,
    ) -> Result<CheckDone, CheckRefused> {
        self.checked_by(
            id,
            checked.serial(),
            checked.from(),
            None,
            || now,
            |_, _| checked.clone(),
        )
        .map(|committed| committed.into_parts().0)
    }

    /// The steps of a check of the copy of zone `id` at `serial` from the primary `from`, where
    /// `make` gives the check under the lock, from the copy that the book holds and the secondary
    /// of the revision in force. Where `ask` is some, the lock asks it first whether the try
    /// holds, and the check is refused as [`LoadRefused::Changed`] where the `zonemd` of the try
    /// is not the one in force. The lock reads `now`, after every wait. The answer holds the copy that the book holds after the check.
    pub(super) fn checked_by(
        self,
        id: &ZoneId,
        serial: Serial,
        from: std::net::SocketAddr,
        ask: Option<(&super::CopyAsk, settings::zones::ZonemdPolicy)>,
        now: impl FnOnce() -> UnixSeconds,
        make: impl FnOnce(&super::HeldCopy, &settings::zones::SecondaryZone) -> Checked,
    ) -> Result<Committed<CheckDone>, CheckRefused> {
        let manager = self.manager;
        // Before the lock, the digest of the zone in force at the serial of the check, which costs
        // a pass over the zone.
        let early = manager.live.as_ref().map(|live| live.snapshot());
        let early_serving = early
            .as_deref()
            .and_then(|early| answering_at(early, id, serial))
            .map(zone::Zone::digest);
        hooks::before_lock(manager);
        let applying = manager
            .hold_for(Purpose::Write)
            .map_err(CheckRefused::from)?;
        let locked = applying.locked();
        let now = now().value();
        if let Some((ask, _)) = ask {
            ask.refusal().map_err(CheckRefused::Refused)?;
        }
        let not_held = || CheckRefused::NotHeld {
            id: id.clone(),
            serial,
        };
        let (Some(held), Some(live)) = (locked.held_copy(id), manager.live.as_ref()) else {
            return Err(not_held());
        };
        if held.copy.zone().soa().serial != serial {
            return Err(not_held());
        }
        let published = live.snapshot();
        if let Some((ask, _)) = ask {
            ask.generation_refusal(&locked, &published, id)
                .map_err(CheckRefused::Refused)?;
        }
        let copy = held.copy.zone();
        let secondary = locked
            .asks(&published, id, copy.apex(), from)
            .map_err(CheckRefused::Refused)?;
        // A try of another `zonemd` than the one in force moves no deadline: the revision that
        // changed it asks for a try of its own.
        if let Some((_, zonemd)) = ask
            && secondary.zonemd() != zonemd
        {
            return Err(CheckRefused::Refused(LoadRefused::Changed {
                verified: zonemd,
                in_force: secondary.zonemd(),
            }));
        }
        if let Some((ask, _)) = ask {
            ask.role_refusal(&secondary)
                .map_err(CheckRefused::Refused)?;
        }
        if secondary.is_catalog() && super::holds_signed(Some(&held)) {
            return Err(CheckRefused::Refused(LoadRefused::SignedCatalog));
        }
        // A try under another key than the one in force moves no deadline either.
        if let Some((ask, _)) = ask {
            ask.key_refusal(&secondary, locked.zone_book().key_turn_of(&published, id))
                .map_err(CheckRefused::Refused)?;
            ask.channel_refusal(locked.zone_book().channel_turn_of(&published, id).0)
                .map_err(CheckRefused::Refused)?;
            if super::unproven(secondary.primary_key(), Some(&held)) {
                return Err(CheckRefused::Refused(LoadRefused::Unproven));
            }
            let stop = served_zone(&published, id).and_then(zone::Zone::stopped);
            let at = crate::command::witness::system_time(now);
            let ran_out = stop == Some(STOP_EXPIRED) || held.deadline.expired(at);
            if held.waits_for_parent(secondary.zonemd(), ran_out) {
                return Err(CheckRefused::Refused(LoadRefused::ParentUnasked));
            }
        }
        // A copy of a catalog over TLS or QUIC with no proof of its channel moves no deadline, on
        // either path of a check: only a whole transfer over that channel proves it.
        let turn = locked.zone_book().channel_turn_of(&published, id).0;
        if super::unencrypted(&published, id, turn, Some(&held)) {
            return Err(CheckRefused::Refused(LoadRefused::Unencrypted));
        }
        let checked = &make(&held, &secondary);
        let expire =
            expire_of(&secondary, copy).max(seconds_until(checked.checked(), checked.expires()));
        let judged = locked
            .judge_copy(copy, held.digest, expire, now)
            .map_err(CheckRefused::Refused)?;
        let row = match judged {
            CopyJudged::Unjudged | CopyJudged::Same { expire: None } => None,
            CopyJudged::Same { expire: Some(row) } | CopyJudged::Row(row) => Some(row),
        };
        let refused = |refused: LoadRefused| CheckRefused::Refused(refused);
        // The row first, then the check, then the deadline and the last check in memory: a
        // failure leaves no time that the disk does not hold. A reader between the two moves sees
        // the deadline of this check beside the last check before it.
        let write = |row: Option<&CopyRow>| -> Result<(), CheckRefused> {
            if let Some(row) = row {
                locked.write_copy_row(id, row).map_err(CheckRefused::Row)?;
            }
            zone_store::secondary_copies::write_checked(&manager.roots.state.path, id, checked)
                .map_err(CheckRefused::Write)?;
            // A check can bring the deadline earlier, where a revision lowered the bounds. No
            // publish follows the move of the cell, so the count of the zones moves for it.
            let before = held.deadline.at();
            held.deadline.set(checked.expires());
            if held.deadline.at() < before {
                locked.moved_deadline();
            }
            held.stamp.set_checked(checked.checked());
            Ok(())
        };
        match serving_under_lock(&published, early.as_deref(), early_serving, id, serial) {
            Some(served) if served == held.digest => {
                write(row.as_ref())?;
                return Ok(Committed::new(CheckDone::Checked, held.clone()));
            }
            // One serial never names two contents, so the copy does not replace them.
            Some(_) => return Err(refused(LoadRefused::SameSerial { serial })),
            None => {}
        }
        // Only a zone stopped `expired` or for settings that did not read at the start, which the
        // check read again in step 1, or not stopped, serves again. Another stop, such as one of
        // the start, keeps its reason, which every generation puts back: the check moves the
        // deadline alone.
        let stop = served_zone(&published, id).and_then(zone::Zone::stopped);
        if stop.is_some_and(|reason| reason != STOP_EXPIRED && !settings_unread(reason)) {
            write(row.as_ref())?;
            return Ok(Committed::new(CheckDone::Checked, held.clone()));
        }
        // The copy of the book with the values of the revision in force: the same zone where they
        // did not change, and else a new zone that the book takes with the set, so the two hold
        // one zone still.
        let serving = with_served_values(&published, id, Copy::clone(&held.copy));
        let replays = manager
            .held_replays(&applying, Writing::Load, id)
            .map_err(|error| refused(LoadRefused::Held(error)))?;
        let zones = manager
            .set_with_held(&published, replays, Arc::clone(serving.shared_zone()))
            .map_err(|error| refused(set_refused(error)))?;
        let fresh = PublishedAs::Fresh {
            id,
            fresh: Fresh::ServedNothing,
        };
        let (zones, emptied) = locked.listed(zones, fresh);
        write(row.as_ref())?;
        locked.publish_copy_zones(zones);
        let held = match Arc::ptr_eq(serving.shared_zone(), held.copy.shared_zone()) {
            true => held,
            false => {
                let held = held.with_copy(Arc::new(serving));
                locked.zone_book().keep_copy(id, held.clone());
                held
            }
        };
        emptied.log(locked);
        tracing::info!(
            zone = %id,
            serial = serial.value(),
            "a check of the primary worked, so the copy of a secondary zone serves again"
        );
        Ok(Committed::new(CheckDone::ServesAgain, held))
    }

    /// Stop zone `id` with the reason [`STOP_EXPIRED`], where its copy in memory still serves to
    /// `deadline`. A check that moved the deadline first wins, and the zone serves on. A zone that
    /// is stopped for another reason, such as a stop of the serial witness, keeps that reason.
    pub fn expire_copy(self, id: &ZoneId, deadline: SystemTime) -> CopyExpired {
        let manager = self.manager;
        let Ok(applying) = manager.hold_for(Purpose::Stop) else {
            return CopyExpired::NotHeld;
        };
        let locked = applying.locked();
        let (Some(held), Some(live)) = (locked.held_copy(id), manager.live.as_ref()) else {
            return CopyExpired::NotHeld;
        };
        if held.deadline.at() != CopyDeadline::new(deadline).at() {
            return CopyExpired::Moved;
        }
        let published = live.snapshot();
        let Some(served) = served_zone(&published, id) else {
            return CopyExpired::NotHeld;
        };
        if !published.secondaries.contains(id) || served.held_soa().is_none() {
            return CopyExpired::NotHeld;
        }
        // A zone that is stopped already answers no name, and its reason stays.
        if served.stopped().is_none() {
            let stops = [(id.clone(), Arc::from(STOP_EXPIRED))];
            locked.publish_copy_zones(published.zones.with_stopped(&stops));
            tracing::warn!(zone = %id, serial = served.soa().serial.value(), "the copy of a secondary zone passed its deadline with no check of its primaries that worked, so the zone answers no name");
        }
        CopyExpired::Stopped
    }
}

/// Whether `reason` is the stop of a copy whose settings did not read at a start.
fn settings_unread(reason: &str) -> bool {
    reason
        .strip_prefix(STOP_SETTINGS_UNREAD)
        .is_some_and(|rest| rest.starts_with(':'))
}
