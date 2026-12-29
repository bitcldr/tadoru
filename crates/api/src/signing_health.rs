//! The signing in the health report: the zones whose signatures need a look, the names that the server
//! holds back while no zone that is on is there, and the clock that the signing waits for.
//!
//! The health answers with no credential on the socket. So each reason here is a fixed text for a
//! word of the report: it names no path, no time and no serial.

use serde::Serialize;
use tadoru_core::signing_report::judge;
use tadoru_core::{
    RenewalFault, RolloverWait, SigningLooks, SigningReport, SigningTask, SigningTrouble, StepLook,
    UnixSeconds, ZoneSigningReport,
};
use zone_store::zone_clock::ClockSnapshot;

use crate::routes::{ZoneHealth, ZoneHealthState};
use crate::zone_signing::{RolloverSideCode, SigningStopCode, side_of};

/// How long the change of a key that the parent names can run before the report has it, in seconds. Its
/// waits need at least ten days, and a person takes part.
const LONG: i64 = 14 * 24 * 60 * 60;

/// Why the change of a key that the parent zone names needs a person. Where there is more than one cause, the
/// first of these stands. A later server can add a value, so a client accepts one that it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum KeyChangeCode {
    /// The last tries of the step failed, two in a row or more. The log of the server says why.
    Failing,
    /// Nobody chose which of the two keys stays.
    Goal,
    /// After two weeks, the DS records at the parent zone are not right yet.
    ParentEdit,
    /// After two weeks, a name server of the zone does not confirm.
    ZoneServer,
    /// After two weeks, a name server of the parent zone does not confirm.
    ParentServer,
    /// After two weeks, a wait is not over, and nothing else is missing.
    Waits,
}

/// A name that gives no answer, with no zone that is on there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct WithheldName {
    /// The name, with its final dot.
    pub name: String,
    /// Why the server gives no answer for it.
    pub reason: SigningStopCode,
}

/// The clock of the signing, where it needs a person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SigningClockHealth {
    pub state: SigningClockState,
    /// What to do, in the words of this server.
    pub way_out: String,
}

/// Why the clock of the signing needs a person. A later server can add a value, so a client accepts
/// one that it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SigningClockState {
    /// No time client set the clock of the host, and nobody said that it is right.
    NoTimeWitness,
}

/// What `report` knows of the version that `zone` serves now. An entry of another version says nothing
/// of it, for example after a save that signed the zone, and neither does one of an earlier zone with
/// this id at another apex. An entry with no serial fits a zone with no signed version.
fn entry_of<'a>(zone: &zone::Zone, report: &'a SigningReport) -> Option<&'a ZoneSigningReport> {
    let entry = report.zones.get(zone.id().as_str())?;
    let served = zone.signed().map(|_| zone.served_soa().serial.value());
    (entry.serial == served && entry.apex == zone.apex().to_string()).then_some(entry)
}

/// Why the change of a key of `zone` does not go on at `now`, as the last look of the task that runs said. A
/// look at an earlier zone with this id at another apex says nothing. A frozen zone takes no step, and the
/// report names the freeze.
fn rollover_of(
    zone: &zone::Zone,
    looks: &SigningLooks,
    now: UnixSeconds,
) -> Option<(ZoneHealthState, String, Option<KeyChangeCode>)> {
    let is_judged = looks.task == SigningTask::Running && zone.frozen().is_none();
    let look = looks.zones.get(zone.id().as_str()).filter(|_| is_judged)?;
    if zone.signed().is_none() || look.apex != zone.apex().to_string() {
        return None;
    }
    match &look.step {
        Some(step) if step.is_of_parent => {
            let why = key_change_of(step, now)?;
            let words = key_change_words(why).to_owned();
            Some((ZoneHealthState::KeyChangeWaits, words, Some(why)))
        }
        _ => {
            let words = rollover_words(look.rollover?).to_owned();
            Some((ZoneHealthState::RolloverWaits, words, None))
        }
    }
}

/// The entries of each zone of `zones` that this server is to sign and that needs a look at `now`. A
/// zone can have more than one. A stopped zone has none, because the report names its stop, and it
/// keeps the serial of a version that it does not serve. `looks` is what the task that asks the name
/// servers published. `views_every_zone` says whether the reader can read a count over all zones.
pub(crate) fn zones_of(
    zones: &zone::Zones,
    report: &SigningReport,
    looks: Option<&SigningLooks>,
    now: UnixSeconds,
    views_every_zone: bool,
) -> Vec<ZoneHealth> {
    let signed = zones.iter().filter(|zone| {
        zone.origin() == zone::Origin::Operator
            && zone.enabled()
            && zone.overrides().signing().is_some()
            && zone.explicit_stop().is_none()
    });
    let mut listed = Vec::new();
    for zone in signed {
        let entry = entry_of(zone, report);
        let row = |state, reason: String, key_change| ZoneHealth {
            zone: zone.id().to_string(),
            state,
            reason,
            witness_stop: None,
            key_change,
            note: None,
        };
        let trouble = judge(entry, report, now);
        if let Some(trouble) = trouble {
            let fault = entry.and_then(|entry| entry.last_try);
            let (state, reason) = words_of(trouble, fault);
            listed.push(row(state, reason.to_owned(), None));
        }
        // The words of a rollover say that the answers stay valid, which is not so here.
        let is_refused = matches!(
            trouble,
            Some(SigningTrouble::Ended | SigningTrouble::FromTheFuture)
        );
        let rollover = looks.and_then(|looks| rollover_of(zone, looks, now));
        if let Some((state, reason, key_change)) = rollover.filter(|_| !is_refused) {
            listed.push(row(state, reason, key_change));
        }
        let Some(entry) = entry else {
            continue;
        };
        if entry.long_expire.is_some() {
            listed.push(row(
                ZoneHealthState::ExpireTooLong,
                String::from(
                    "the EXPIRE of its SOA record is too long for its signature_days, so a \
                     secondary with no contact can serve signatures that ended. Make EXPIRE \
                     shorter, or signature_days longer",
                ),
                None,
            ));
        }
        if let Some((records, most)) = entry.rollover {
            let counts = match views_every_zone {
                true => format!(": {records} records, and a server holds {most} at most"),
                false => String::new(),
            };
            listed.push(row(
                ZoneHealthState::NoRoomForRollover,
                format!(
                    "the server has no room for a change of the key of this zone, because each \
                     signature is there twice for a time{counts}. Take records out of a zone"
                ),
                None,
            ));
        }
    }
    listed
}

/// Why the change of a key that the parent names needs a person, `None` where it does not at `now`. A cause that a
/// person ends comes before one that somebody else ends.
fn key_change_of(step: &StepLook, now: UnixSeconds) -> Option<KeyChangeCode> {
    if step.failing {
        return Some(KeyChangeCode::Failing);
    }
    let Some(chosen) = step.chosen_at else {
        return Some(KeyChangeCode::Goal);
    };
    if now.value().saturating_sub(chosen.value()) <= LONG {
        return None;
    }
    let is_missing = |side| step.missing.iter().any(|one| side_of(one.doubt) == side);
    // Where nobody saw the parent, it can be right already, and its servers are what is missing.
    let has_edit = step.edits.as_ref().is_some_and(|edits| edits.parent_seen);
    if has_edit {
        Some(KeyChangeCode::ParentEdit)
    } else if is_missing(RolloverSideCode::Zone) {
        Some(KeyChangeCode::ZoneServer)
    } else if is_missing(RolloverSideCode::Parent) {
        Some(KeyChangeCode::ParentServer)
    } else {
        // With each wait over, the server does the step at one of its next looks, and nobody has to act.
        let is_open = step.waits.iter().any(|wait| !wait.is_over);
        is_open.then_some(KeyChangeCode::Waits)
    }
}

/// What a person reads for `why`. It names no server, because more people read this report than the zone.
fn key_change_words(why: KeyChangeCode) -> &'static str {
    match why {
        KeyChangeCode::Failing => {
            "the server cannot do the next step of the change of the key of the zone, and the log of the \
             server says why. The zone keeps both keys, its answers stay valid, and the server tries it \
             again"
        }
        KeyChangeCode::Goal => {
            "the zone has two keys that its parent can name, and at the last look nobody had chosen which \
             one stays. The answers of the zone stay valid. Choose whether the change of the key goes on or \
             is canceled. The server looks at the zone once an hour, so this entry can stay for an hour \
             after the choice"
        }
        KeyChangeCode::ParentEdit => {
            "the change of the key of the zone runs for more than two weeks, and at the last look the DS \
             records at its parent zone were not right yet. The answers of the zone stay valid. The signing \
             of the zone says what to change at the parent zone"
        }
        KeyChangeCode::ZoneServer => {
            "the change of the key of the zone runs for more than two weeks, and at the last look a name \
             server of the zone did not confirm it. The answers of the zone stay valid. Make sure that each \
             name server of the zone answers and has the newest version of the zone. The signing of the \
             zone says which one is missing"
        }
        KeyChangeCode::ParentServer => {
            "the change of the key of the zone runs for more than two weeks, and at the last look a name \
             server of its parent zone did not confirm it. The answers of the zone stay valid. Make sure \
             that this server can ask each name server of the parent zone. The signing of the zone says \
             what is missing"
        }
        KeyChangeCode::Waits => {
            "the change of the key of the zone runs for more than two weeks, and at the last look its waits \
             were not over. The answers of the zone stay valid. The signing of the zone says how long each \
             wait takes"
        }
    }
}

/// Why the ZSK of a zone does not change, and what a person can do.
fn rollover_words(why: RolloverWait) -> &'static str {
    match why {
        RolloverWait::NoRsaKey => {
            "the ZSK of the zone is due for a change, and this server makes no RSA key. The zone \
             keeps its ZSK, and its answers stay valid"
        }
        RolloverWait::FirstDs => {
            "the ZSK of the zone is due for a change, but the wait for its first DS record is not \
             over. The answers of the zone stay valid. The server changes the ZSK after that wait. \
             The signing of the zone says what the wait needs"
        }
        RolloverWait::Failing => {
            "the server cannot change the ZSK of the zone, and the log of the server says why. The \
             zone keeps its keys, its answers stay valid, and the server tries it again"
        }
        RolloverWait::Long => {
            "the change of the ZSK of the zone took no step for more than two weeks. The answers of \
             the zone stay valid. Make sure that each name server of the zone answers and has the \
             newest version of the zone. Also make sure that this server can ask the parent zone for \
             the name servers of the zone"
        }
    }
}

/// The state of `trouble` with its reason. `fault` is why the last try to renew gave nothing.
fn words_of(
    trouble: SigningTrouble,
    fault: Option<RenewalFault>,
) -> (ZoneHealthState, &'static str) {
    match trouble {
        SigningTrouble::Ended => (
            ZoneHealthState::ZoneSignaturesEnded,
            "a signature of the zone ended, so a resolver that validates refuses its answers. The \
             log of the server says why the zone got no new signatures",
        ),
        SigningTrouble::FromTheFuture => (
            ZoneHealthState::SignaturesFromTheFuture,
            "a signature of the zone begins later than now, so a resolver that validates refuses it. \
             Make sure that the clock of the host is right. The server then makes new signatures. If \
             no time client sets the clock, also run `tadoru zone clock resume`",
        ),
        SigningTrouble::RenewalFailing => (
            ZoneHealthState::RenewalFailing,
            match fault {
                None => {
                    "the zone is late with its new signatures. The old ones still hold. Read the \
                     log of the server"
                }
                Some(RenewalFault::Clock) => {
                    "the clock of the host allows no new signature. The old ones still hold. Set \
                     the clock, or read `clock` and `signing_clock` of this report"
                }
                Some(RenewalFault::NoKey) => {
                    "the zone has no key file, so it gets no new signatures. The old ones still \
                     hold. Put its key file back"
                }
                Some(RenewalFault::KeyUnreadable) => {
                    "its key file does not read, so it gets no new signatures. The old ones still \
                     hold. Read the log of the server for the file"
                }
                Some(RenewalFault::KeyChanged) => {
                    "its key file is not the one that signed last, so it gets no new signatures. \
                     The old ones still hold. Put that key file back"
                }
                Some(RenewalFault::NoRoom) => {
                    "the server has no room for a new signed version of the zone. The old \
                     signatures still hold. Take records out of a zone"
                }
                Some(RenewalFault::Disk) => {
                    "a read or a write in the state root failed, so the zone gets no new \
                     signatures. The old ones still hold. Look at the disk and at the log of the \
                     server"
                }
                Some(RenewalFault::NotSettled) => {
                    "a change of its signing did not end, so it gets no new signatures. The old \
                     ones still hold. Read the log of the server"
                }
                Some(RenewalFault::Busy) => {
                    "the zone or the server has too many changes at once, so the zone gets no new \
                     signatures. The old ones still hold. The server tries it again"
                }
                Some(RenewalFault::FileLost) => {
                    "the file of its new version was lost. The old signatures still hold. The \
                     server tries it again, and the log has more"
                }
                Some(RenewalFault::Other) => {
                    "the zone gets no new signatures, and the log of the server says why. The old \
                     ones still hold"
                }
            },
        ),
        SigningTrouble::NotRenewed => (
            ZoneHealthState::NotRenewed,
            "nothing makes new signatures for this zone, because the task for it ended or cannot \
             look at the zones. Read the log of the server. If the state is still there after a few \
             minutes, restart the server",
        ),
    }
}

/// Each name that the server gives no answer for and at which no zone that is on stands. The name of a
/// signed zone that is turned off is here, because the name answers SERVFAIL while the zone is off.
pub(crate) fn withheld_of(zones: &zone::Zones) -> Vec<WithheldName> {
    let withheld = zones.withheld_alone();
    withheld
        .map(|(name, reason)| WithheldName {
            name: name.to_string(),
            reason: config::SigningStop::of(reason).into(),
        })
        .collect()
}

/// The clock of the signing, where only a person can prove the time and a zone of `zones` is to be
/// signed.
pub(crate) fn clock_of(clock: ClockSnapshot, zones: &zone::Zones) -> Option<SigningClockHealth> {
    let needs_a_person = clock.no_time_witness() && clock.needs_resume();
    let signs = || {
        zones
            .iter()
            .any(|zone| zone.enabled() && zone.overrides().signing().is_some())
    };
    (needs_a_person && signs()).then(|| SigningClockHealth {
        state: SigningClockState::NoTimeWitness,
        way_out: String::from(
            "no time client set the clock of the host, so no wait of the signing ends. Make sure \
             that the date of the host is right, then run `tadoru zone clock resume`",
        ),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
