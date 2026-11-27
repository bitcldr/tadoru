//! The old paths of the methods that moved behind the handles, for the callers of the command line
//! until they move. Each calls the handle and does nothing else.

use std::sync::Arc;

use tadoru_core::{ChangeOrigin, CommandId};
use zone::ZoneId;
use zone_store::zone_clock::SharedClock;

use super::record_change::RecordSubmission;
use super::record_submit::RecordChangeOutcome;
use super::{
    Checkpointed, Command, CommandError, ConfigManager, ExpiryOutcome, Freeze, Replayed, Thaw,
    ThawSerial, UpdateDone, UpdateFailed, ZoneState,
};
use crate::live::Snapshot;

impl ConfigManager {
    /// The old path of [`super::ZonesHandle::replay_and_publish`].
    pub fn replay_and_publish<E: From<CommandError>>(
        &self,
        unserved: crate::Unserved,
        publish: impl FnOnce(Snapshot) -> Result<(), E>,
    ) -> Result<Replayed, E> {
        self.zones().replay_and_publish(unserved, publish)
    }

    /// The old path of [`super::ZonesHandle::submit_record_change`].
    pub fn submit_record_change(
        &self,
        submission: &RecordSubmission,
        clock: &dyn Fn() -> i64,
        wanted: &dyn Fn() -> bool,
        serial_now: &dyn Fn() -> i64,
    ) -> RecordChangeOutcome {
        self.zones()
            .submit_record_change(submission, clock, wanted, serial_now)
    }

    /// The old path of [`super::ZonesHandle::submit_record_expiry`].
    pub fn submit_record_expiry(
        &self,
        id: &ZoneId,
        clock: &SharedClock,
        now: i64,
    ) -> ExpiryOutcome {
        self.zones().submit_record_expiry(id, clock, now)
    }

    /// The old path of [`super::ZonesHandle::submit_update`].
    pub fn submit_update(&self, command: Command, now: i64) -> Result<UpdateDone, UpdateFailed> {
        self.zones().submit_update(command, now)
    }

    /// The old path of [`super::ZonesHandle::zone_states`].
    pub fn zone_states(&self, snapshot: &Snapshot) -> Vec<(ZoneId, ZoneState, Arc<str>)> {
        self.zones().zone_states(snapshot)
    }

    /// The old path of [`super::ZonesHandle::checkpoint`].
    pub fn checkpoint(
        &self,
        zone: &ZoneId,
        origin: ChangeOrigin,
        now: i64,
    ) -> Result<Checkpointed, CommandError> {
        self.zones().checkpoint(zone, origin, now)
    }

    /// The old path of [`super::ZonesHandle::freeze`].
    pub fn freeze(
        &self,
        zone: &ZoneId,
        id: CommandId,
        origin: ChangeOrigin,
        now: i64,
    ) -> Result<Freeze, CommandError> {
        self.zones().freeze(zone, id, origin, now)
    }

    /// The old path of [`super::ZonesHandle::thaw`].
    pub fn thaw(
        &self,
        zone: &ZoneId,
        id: CommandId,
        origin: ChangeOrigin,
        now: i64,
        serial: ThawSerial,
    ) -> Result<Thaw, CommandError> {
        self.zones().thaw(zone, id, origin, now, serial)
    }

    /// The old path of [`super::ZonesHandle::waiting_thaw`].
    pub fn waiting_thaw(&self) -> Result<Option<(ZoneId, String)>, CommandError> {
        self.zones().waiting_thaw()
    }
}
