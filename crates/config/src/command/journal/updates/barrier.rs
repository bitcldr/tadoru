//! The barrier of an update and of the record of an ACME challenge, right after the lock of the
//! applier and before `wanted`, any read and any row.

use dns_proto::Rcode;

use super::UpdateFailed;
use crate::command::ConfigManager;
use crate::command::applying::Applying;
use crate::command::journal::record_submit::Barrier;

impl ConfigManager {
    /// The barrier of an update of zone `zone`, or of the record of an ACME challenge where
    /// `acme`: the try of what the zone owes. A zone that still owes a result, or that the try
    /// stopped, takes no change of its journal, and the record of a challenge waits for a later
    /// try. A secondary zone takes none for as long as it is one: an update is REFUSED, and the
    /// record of a challenge is refused for good (`AcmeOutcome::RefusedFinal`), because no later
    /// try can place it. Each refusal keeps no row.
    pub(super) fn update_barrier(
        &self,
        applying: &Applying<'_>,
        zone: &zone::ZoneId,
        acme: bool,
    ) -> Result<(), UpdateFailed> {
        // Each other writer of a journal keeps the bar of a signed zone.
        if !acme && self.signing_bar(zone).is_some() {
            return applying.locked().takes_an_update(zone);
        }
        let refusal = |reason: String| match acme {
            true => UpdateFailed::Waits { reason },
            false => UpdateFailed::failed(reason),
        };
        match applying.locked().tried_barrier(zone, &|| self.wall_now()) {
            Barrier::Open => Ok(()),
            Barrier::Owed { reason, .. } => Err(refusal(reason)),
            // A zone that the try stopped answers as a stopped zone answers in the update.
            Barrier::Stopped { reason } => Err(refusal(format!(
                "zone {zone} is stopped, and takes no update in this process: {reason}"
            ))),
            Barrier::Kind { reason } => Err(UpdateFailed::refused(Rcode::REFUSED, reason)),
        }
    }
}
