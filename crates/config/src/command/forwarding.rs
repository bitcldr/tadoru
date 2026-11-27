//! The old paths of the methods that moved behind the handles, for the callers of the command line
//! until they move. Each calls the handle and does nothing else.

use std::sync::Arc;

use dns_proto::Serial;
use tadoru_core::{ChangeOrigin, CommandId};
use zone::ZoneId;
use zone_store::zone_clock::SharedClock;

use super::record_change::RecordSubmission;
use super::record_submit::RecordChangeOutcome;
use super::{
    Checkpointed, Command, CommandError, ConfigManager, ExpiryOutcome, Freeze, Replayed, Thaw,
    ThawSerial, UpdateDone, UpdateFailed, WitnessAccepted, WitnessCommandDone, WitnessCommandError,
    WitnessStartError, WitnessStarted, ZoneState,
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

    /// The old path of [`super::WitnessHandle::open_witness`].
    pub fn open_witness(&self, now: i64) -> Result<WitnessStarted, WitnessStartError> {
        self.witness().open_witness(now)
    }

    /// The old path of [`super::WitnessHandle::reset_witness`].
    pub fn reset_witness(
        &self,
        apex: &str,
        actor: &str,
        now: i64,
    ) -> Result<WitnessCommandDone, WitnessCommandError> {
        self.witness().reset_witness(apex, actor, now)
    }

    /// The old path of [`super::WitnessHandle::raise_witness`].
    pub fn raise_witness(
        &self,
        apex: &str,
        serial: Serial,
        max_expire: Option<u32>,
        old_serials: Option<state::OldSerials>,
        actor: &str,
        now: i64,
    ) -> Result<WitnessCommandDone, WitnessCommandError> {
        self.witness()
            .raise_witness(apex, serial, max_expire, old_serials, actor, now)
    }

    /// The old path of [`super::WitnessHandle::accept_witness`].
    pub fn accept_witness(
        &self,
        max_expire: Option<u32>,
        actor: &str,
        now: i64,
    ) -> Result<WitnessAccepted, WitnessCommandError> {
        self.witness().accept_witness(max_expire, actor, now)
    }
}
