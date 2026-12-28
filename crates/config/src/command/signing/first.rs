//! What each way to a first signature of a zone asks: a save, a hand edit, a change of keys and a
//! renewal.
//!
//! A zone that this server never served signed, or whose signing a person ended, can still have a DS
//! record at its parent. Where a person ended the signing, the ledger has a row of it. While no later
//! row clears that one, a new key would make the zone wrong for each resolver that checks signatures.

use dns_proto::Name;
use state::{OpenEnds, OverrideRow};
use zone::{Zone, ZoneId};
use zone_store::secondary_copies::PlaceError;
use zone_store::signed_zones::can_sign_here;

use super::preview::moment;
use super::renew::{End, NotRenewed, refused, waits};
use super::serial_room::Signs;
use super::turn::{OldDsGone, Turn};
use super::version::NotMade;
use crate::command::ConfigManager;
use crate::command::witness::apex_key;

/// How many ends of a signing a text names. It counts each other one.
pub const NAMED_ENDS: usize = 10;

/// What a person has to know before they say that each old DS record is gone.
pub(super) const OLD_DS_IS_GONE: &str = "Give this answer only when no server of the parent zone has \
    the DS record of an old key, and 7 days went by since the last one dropped it. If the TTL of that \
    record and 3 days are longer, wait that time. This server cannot see what a cache still has. If \
    one has the old record, resolvers that check signatures refuse the zone.";

/// The way on after a refusal for an old DS record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OldDsWay {
    /// The caller can give the answer.
    Answer,
    /// The caller gave the answer for other ends than the ones that stand.
    AnswerAgain,
    /// The caller can turn signing on and is no admin.
    AskAnAdmin,
    /// The change is another one than turning signing on.
    TurnOn,
    /// The change brings a key into a zone that waits for its first signature.
    ImportFirst,
}

/// The ends of `rows` in words: the first ones, and the count of the rest.
pub(super) fn says_ends(rows: &[OverrideRow]) -> String {
    let mut ends: Vec<String> = rows
        .iter()
        .take(NAMED_ENDS)
        .map(|row| {
            let (act, at) = (row.asked.word(), moment(row.received_at));
            format!("{act} at {at} by command {}", row.command)
        })
        .collect();
    let rest = rows.len().saturating_sub(NAMED_ENDS);
    if rest > 0 {
        ends.push(format!("and {rest} more"));
    }
    ends.join(", ")
}

/// The words of a refusal for the rows `ends` of `apex`, the name of the zone `id`.
pub(super) fn says_old_ds(id: &ZoneId, apex: &Name<'_>, ends: &OpenEnds, way: OldDsWay) -> String {
    let mark = &ends.mark;
    let on = format!("tadoru zone signing on {id}");
    let way = match way {
        OldDsWay::Answer => format!("{OLD_DS_IS_GONE} Then add --old-ds-is-gone {mark}"),
        OldDsWay::AnswerAgain => format!(
            "The mark that you gave is for other ends than these. {OLD_DS_IS_GONE} Then use \
             --old-ds-is-gone {mark}"
        ),
        OldDsWay::AskAnAdmin => {
            format!("An admin has to say that these records are gone, with {on}")
        }
        OldDsWay::TurnOn => format!("To go on, run {on}, which says what to look at first"),
        OldDsWay::ImportFirst => format!(
            "To go on, take [signing] out of zones/{id}/zone.toml, import the key, and then run {on}, \
             which says what to look at first"
        ),
    };
    format!(
        "the signing of {apex} ended before ({}), and nothing says that the DS record of each old key \
         left the parent zone and each cache. With such a record, resolvers that check signatures \
         refuse a zone with a new key. {way}",
        says_ends(&ends.rows)
    )
}

impl ConfigManager {
    /// Refuse a signature of the zone at `apex` where it is the first one, or the first one after an
    /// end of its signing that nothing cleared, or where its serial leaves too few for a signed zone.
    /// `zone` is the source of the version, and `signs` says what signs it after a refusal. `gone` is
    /// the word of the person who asked for this command, and it counts for its own name and for the
    /// ends that this person saw alone.
    ///
    /// The caller holds the lock of the applier.
    pub(super) fn may_sign_first(
        &self,
        zone: &Zone,
        signs: Signs,
        gone: Option<&OldDsGone>,
    ) -> Result<(), End> {
        let apex = zone.apex();
        if self.protected().was_served_signed(apex) {
            return Ok(());
        }
        if let Some(short) = self.serials_short(apex, Some(zone.soa().serial)) {
            return refused(NotRenewed::NoSerials(short.says(apex, signs)));
        }
        match self.control.open_ends(&apex_key(apex)) {
            Ok(None) => Ok(()),
            Ok(Some(ends)) => {
                let is_answer = |gone: &OldDsGone| gone.apex == *apex && gone.mark == ends.mark;
                match gone.is_some_and(is_answer) {
                    true => Ok(()),
                    false => refused(NotRenewed::OldDs(says_old_ds(
                        zone.id(),
                        apex,
                        &ends,
                        OldDsWay::TurnOn,
                    ))),
                }
            }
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
