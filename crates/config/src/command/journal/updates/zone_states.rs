//! The states of the zones that the health report names.

use std::sync::Arc;

use zone::ZoneId;

use super::{MarkedAtHead, ZoneState, marked_at_head};
use crate::command::ZonesHandle;
use settings::live::Snapshot;

impl ZonesHandle<'_> {
    /// Whether a change that did not settle holds every zone, so the reason of each zone can name a
    /// command of another one.
    pub fn held_whole(self) -> bool {
        self.manager.owes_for_every_zone()
    }

    /// Each operator's zone of `snapshot` that takes no update as its journal says, with what it
    /// answers and why, in the order of the zone ids. The health report names them.
    ///
    /// A zone turned off is [`ZoneState::Off`]. A zone that `snapshot` holds stopped is
    /// [`ZoneState::Stopped`]. A zone is
    /// [`ZoneState::AtFiles`] where the revision of `snapshot` lists it as unmarked and it has no
    /// anchor, where the
    /// replay of the start left it at its files, where the check of a remake read its missing
    /// journal as lost or the remake failed, or where it holds a head of an earlier
    /// revision than the one of `snapshot`, from an update of this process or from the replay of the
    /// start, and that revision does not mark it at that head as base and head. After such a head
    /// a generation served the zone from its files, and the zone takes no update until the next
    /// start replays its journal. Marks at the head, as after a checkpoint or a thaw, say that the
    /// files hold every transaction, so the zone takes updates and is not named. A zone whose
    /// append or publish did not settle is [`ZoneState::Unsettled`]. The first source that names a zone gives its reason, in
    /// that order. A record that cannot be read names no listed zone, and the log says so. A zone
    /// that `bound` accepts, or whose check of a remake passes, leaves the reasons of the start and
    /// of a remake.
    pub fn zone_states(self, snapshot: &Snapshot) -> Vec<(ZoneId, ZoneState, Arc<str>)> {
        // A record that cannot be read names no listed zone and is logged, so the health report
        // still answers. It is read once, for the listing and for the marks at the heads, and one
        // that does not read marks no zone at its head, the safe side.
        let read = self
            .manager
            .recorded_generation(snapshot.revision)
            .and_then(|record| {
                record
                    .map(|record| {
                        let listed =
                            self.manager
                                .listed_in(&record, snapshot.revision.value(), false)?;
                        Ok((listed, marked_at_head(&record)))
                    })
                    .transpose()
            });
        let (listed, at_head) = match read {
            Ok(Some(read)) => read,
            Ok(None) => (Vec::new(), MarkedAtHead::new()),
            Err(error) => {
                tracing::warn!(
                    error = %error.logged(),
                    revision = snapshot.revision.value(),
                    "the record of the revision cannot be read, so the health report names no \
                     zone that it lists"
                );
                (Vec::new(), MarkedAtHead::new())
            }
        };
        self.manager.states_of(snapshot, &listed, &at_head)
    }
}
