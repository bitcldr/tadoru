//! What each way to a first signature of a zone asks: a save, a hand edit, a change of keys and a
//! renewal.
//!
//! A zone that this server never served signed, or whose signing a person ended, can still have a DS
//! record at its parent. Where a person ended the signing, the ledger has a row of it. While no later
//! row clears that one, a new key would make the zone wrong for each resolver that checks signatures.

use dns_proto::Name;
use state::OpenEnds;
use zone::{Zone, ZoneId};
use zone_store::secondary_copies::PlaceError;
use zone_store::signed_zones::can_sign_here;

use super::renew::{End, NotRenewed, refused, waits};
use super::serial_room::Signs;
use super::turn::Turn;
use super::version::NotMade;
use crate::command::ConfigManager;
use crate::command::witness::apex_key;

/// The words of a refusal for the rows `ends` of `apex`.
pub(super) fn says_old_ds(apex: &Name<'_>, ends: &OpenEnds) -> String {
    let acts: Vec<String> = ends
        .rows
        .iter()
        .map(|row| format!("{} by command {}", row.asked.word(), row.command))
        .collect();
    format!(
        "the signing of {apex} ended before ({}), and nothing says that its old DS record left the \
         parent zone and each cache. With such a record, resolvers that check signatures refuse a zone \
         with a new key. The mark of these ends is {}",
        acts.join(", "),
        ends.mark
    )
}

impl ConfigManager {
    /// Refuse a signature of the zone at `apex` where it is the first one, or the first one after an
    /// end of its signing that nothing cleared, or where its serial leaves too few for a signed zone.
    /// `zone` is the source of the version, and `signs` says what signs it after a refusal.
    ///
    /// The caller holds the lock of the applier.
    pub(super) fn may_sign_first(&self, zone: &Zone, signs: Signs) -> Result<(), End> {
        let apex = zone.apex();
        if self.protected().was_served_signed(apex) {
            return Ok(());
        }
        if let Some(short) = self.serials_short(apex, Some(zone.soa().serial)) {
            return refused(NotRenewed::NoSerials(short.says(apex, signs)));
        }
        match self.control.open_ends(&apex_key(apex)) {
            Ok(None) => Ok(()),
            Ok(Some(ends)) => refused(NotRenewed::OldDs(says_old_ds(apex, &ends))),
            Err(error) => waits(format!(
                "nothing says whether its signing ended before: {error}"
            )),
        }
    }

    /// `end` of a first signature, with the command that gives `zone` its key where the key file is
    /// missing or is one of other keys.
    pub(super) fn names_the_command(&self, zone: &Zone, end: End) -> End {
        let why = match end {
            End::Refused(
                why @ (NotRenewed::NoKeys
                | NotRenewed::NotMade(NotMade::OtherAlgorithm | NotMade::OtherMode)),
            ) if !self.protected().was_served_signed(zone.apex()) => why,
            end => return end,
        };
        End::Refused(NotRenewed::File(format!(
            "{why}. To turn signing on with a key for the zone, run tadoru zone signing on {}",
            zone.id()
        )))
    }

    /// Prove that the directory of the zone `id` at `apex` can take a signed version, where the zone
    /// has none and `turn` has no such proof yet. It writes and deletes two empty files, so a dry run
    /// does not call it.
    pub(super) fn prove_the_place(
        &self,
        id: &ZoneId,
        apex: &Name<'_>,
        turn: &Turn<'_>,
    ) -> Result<(), End> {
        if self.protected().was_served_signed(apex) || turn.has_place(id) {
            return Ok(());
        }
        match can_sign_here(&self.roots.state.path, id) {
            Ok(()) => {
                turn.found_place(id);
                Ok(())
            }
            Err(error @ PlaceError::NoExclusiveRename(_)) => refused(NotRenewed::File(format!(
                "{error}. NFS and older ZFS are such file systems. Move the state root to a local \
                     disk"
            ))),
            Err(error @ PlaceError::NoBeneath(_)) => refused(NotRenewed::File(error.to_string())),
            Err(error) => waits(format!("no signed version can be written: {error}")),
        }
    }
}
