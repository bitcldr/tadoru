//! The signing of one zone through the API: `GET /api/zones/{id}/signing`. [`change`] turns it on.
//!
//! It shows what a person has to know before and after the DS record goes to the parent zone. It
//! writes nothing and makes no key. The answer has the public part of each key alone. A stop and a
//! key file that does not read are a code, because the words of both can name a file of the secrets,
//! and one of another zone. The retired key files are a count for the same reason.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::IntoResponse as _;
use config::{
    DsState, DsWait, KeyFaultKind, ParentKind, PublicKey, ShowError, ShownState, SignWarning,
    SigningShown, SigningStop, StopReason,
};
use serde::Serialize;
use tadoru_core::rights::Level;
use tadoru_core::{RenewalFault, SigningReport, UnixSeconds, ZoneSigningReport};
use zone::PolicyAlgorithm;
use zone::signed_file::Denial;

use crate::guard::Needs;
use crate::problem::Problem;
use crate::routes::now_seconds;
use crate::{ApiState, auth};

pub mod change;
pub mod import;
mod last_look;
pub mod rollover;
mod rollover_shown;

pub use last_look::{LastLookRow, ServerDoubtCode, ServerOriginCode, UnconfirmedRow};
pub(crate) use rollover_shown::side_of;
pub use rollover_shown::{
    ParentActionCode, ParentEditsRow, ParentStepRow, RolloverActionCode, RolloverFactCode,
    RolloverFactRow, RolloverGoalCode, RolloverLookCode, RolloverMissingCode, RolloverMissingRow,
    RolloverNextCode, RolloverRow, RolloverSideCode, RolloverStageCode, RolloverWaitCode,
    RolloverWaitRow,
};

/// The signing of one zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ZoneSigning {
    /// The id of the zone.
    pub zone: String,
    /// The apex of the zone, with its final dot.
    pub name: String,
    pub state: SigningState,
    /// Why the zone gives no signed answer. Present with `waits` and `stopped` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub stop: Option<SigningStopCode>,
    /// The hold of the name. Where `warnings` has `facts_unknown`, an absent hold does not say that
    /// none is there.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub hold: Option<SigningHoldRow>,
    /// The public part of each key, in the order of the key file.
    pub keys: Vec<ZoneKeyRow>,
    /// Why the key file gave no key. Absent where the file read, and where none is there.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub key_fault: Option<KeyFaultCode>,
    /// The DS records for the parent zone.
    pub ds: Vec<DsRow>,
    /// The serial that the server serves. Absent where no signed version serves.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub serial: Option<u32>,
    /// The serial of the records before they were signed. Absent where `serial` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub source_serial: Option<u32>,
    /// When the first signature of the zone ends, in seconds since 1970. Absent where no signed version
    /// serves, where the server is stopped, and for a moment after a change of the zone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>, nullable = false)]
    pub signatures_end: Option<UnixSeconds>,
    /// The next new signatures. Absent where `signatures_end` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub renewal: Option<RenewalRow>,
    /// How many old key files stay on the disk of the server. Absent where the list of them failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub retired_keys: Option<usize>,
    /// What needs a look and stops nothing.
    pub warnings: Vec<SigningWarningRow>,
    /// Which parent the zone has for the looks of the server: `public`, `local_use`, a name of
    /// private use with no parent to ask, or `routed`, where a `[[forward]]` or a stub covers the
    /// name or its parent. A private name such as `corp.lan` reads as `public`. Present for a
    /// primary zone while the server runs. A client accepts a value that it does not know.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, example = "public")]
    pub parent_kind: Option<&'static str>,
    /// What the parent showed at the last look at this zone and this key file. Absent until a look
    /// ran since the start of the server. Also absent for a held name and where the key file does not
    /// read, and an absent one then says nothing of the parent.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub parent: Option<ParentRow>,
    /// The algorithm that `[signing]` of `zone.toml` asks for, with the default filled in, also
    /// where it asks for no signature. Present for a primary zone, as `denial` and `signature_days`.
    /// The three are absent where `zone.toml` does not read.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, example = "ecdsap256sha256")]
    pub algorithm: Option<&'static str>,
    /// How `[signing]` proves that a name is not there: `nsec` or `nsec3`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, example = "nsec")]
    pub denial: Option<&'static str>,
    /// How many days a signature holds by `[signing]`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, example = 30)]
    pub signature_days: Option<u16>,
    /// Where a change that ends the signing stands, judged as that change is. The read asks for no
    /// look at the parent. Present while the server runs, for a zone that asks for a signature and
    /// whose name was served signed or is held. Also absent while a change of the signing is open and
    /// where the facts of the signing are not known. A client reads an absent one as a wait that is
    /// not over.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub stop_wait: Option<StopWaitRow>,
    /// The mark of the key file, 32 hex digits. The start of a change of a key sends it back. It says
    /// nothing of a key. Absent while such a change runs, and where no key file reads.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, example = "3f1c0a9b5d7e42886a01c4e29b7d5f60")]
    pub key_file: Option<String>,
    /// The change of a key that runs. Absent where none runs. Each DS record of `ds` waits while the key of a
    /// DS record changes, and `rollover.parent_edits` alone says what to do at the parent then.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub rollover: Option<RolloverRow>,
}

/// What the servers of the parent showed at one look.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ParentRow {
    /// When the look ended, in seconds since 1970. It can be a day old.
    #[schema(value_type = i64)]
    pub at: UnixSeconds,
    /// What they showed, one of the words of `ParentSeenCode`.
    pub seen: ParentSeenCode,
    /// The tags of the keys whose whole DS record each server of the parent showed. Present with
    /// `this_key` alone, and it can be left out there. A record of `ds` is in place only where its
    /// tag is in this list: during a change of a key, the parent can show the record of one key
    /// and not yet that of the other. A tag that two keys share is there only where the records of
    /// both are.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<u16>,
}

/// What the parent showed of the keys of a zone. A later server can add a value, so a client treats one
/// that it does not know as `unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ParentSeenCode {
    /// Each server of the parent showed a DS record of a key of this zone. `tags` says which ones.
    ThisKey,
    /// A server of the parent showed DS records, and none is of a key of this zone. Resolvers that
    /// ask it refuse the signed zone.
    Other,
    /// Each server of the parent said that there is no DS record.
    None,
    /// The look does not tell, or the server asks no parent for this name.
    Unknown,
}

/// Where a change that sets `enabled` of `[signing]` to false stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct StopWaitRow {
    /// What the change meets now, one of the words of `StopWaitCode`. `over` is no promise: the
    /// change is judged again, and the last look can be too old by then.
    pub reason: StopWaitCode,
    /// How much of the wait at the parent is over, in seconds. Present where the wait of this signing
    /// is begun, together with `needed_seconds`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub proved_seconds: Option<u64>,
    /// How long the whole wait is, in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub needed_seconds: Option<u64>,
}

/// What a change that ends the signing meets now. A later server can add a value. A client that does
/// not know a value treats it as one that does not permit the change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StopWaitCode {
    /// The wait is over and the server permits the change at this moment. It is no promise: the
    /// change is judged again, and the last look can be too old by then.
    Over,
    /// No wait is begun, so no look saw that the parent has no DS record.
    NotSeen,
    /// The wait runs.
    Running,
    /// The wait is not over, and no time counts now, because the last look did not show that the
    /// parent has no DS record.
    Standing,
    /// A `[[forward]]` or a stub covers the name or its parent, so no look asks the parent and no
    /// wait runs.
    ParentRouted,
    /// The wait is over, and the last look did not show that the parent has no DS record.
    NotLast,
    /// The wait is over, and the last look is too old. The change itself asks for a new look.
    OldLook,
    /// A look saw a DS record again, so the wait begins again.
    SeenAgain,
    /// The wait is over, and the clock of the server lets no wait end now.
    Clock,
    /// The server cannot read the facts of the signing now.
    FactsUnknown,
    /// A name of local use, which has no parent to ask. The change does not take it.
    LocalUse,
    /// The zone is frozen, so the change is refused until a thaw.
    Frozen,
}

impl From<StopReason> for StopWaitCode {
    fn from(reason: StopReason) -> Self {
        match reason {
            StopReason::Over => Self::Over,
            StopReason::NotSeen => Self::NotSeen,
            StopReason::Running => Self::Running,
            StopReason::Standing => Self::Standing,
            StopReason::ParentRouted => Self::ParentRouted,
            StopReason::NotLast => Self::NotLast,
            StopReason::OldLook => Self::OldLook,
            StopReason::SeenAgain => Self::SeenAgain,
            StopReason::Clock => Self::Clock,
            StopReason::FactsUnknown => Self::FactsUnknown,
            StopReason::LocalUse => Self::LocalUse,
            StopReason::Frozen => Self::Frozen,
        }
    }
}

/// Where the signing of a zone stands. A later server can add a value, so a client accepts one that it
/// does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SigningState {
    /// The zone asks for no signature, and no key of it reads.
    NotSigned,
    /// The key is in its place, and the zone asks for no signature.
    KeyReady,
    /// The zone asks for a signature and serves none.
    Waits,
    /// The zone asks for no signature and answers nothing.
    Stopped,
    Signed,
    /// The name is held until a person acts, whatever else is true of the zone.
    Held,
}

/// Why a zone gives no signed answer. A later server can add a value, so a client accepts one that it
/// does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SigningStopCode {
    /// The name is held.
    SigningHeld,
    /// The name was served signed, and no signed zone is there now.
    SignedBefore,
    /// Nothing says which names were served signed.
    SigningLost,
    /// A step of the signing did not end.
    SigningOwed,
    /// A file of a signed version is in the way.
    SigningFiles,
    /// No signature was made yet.
    WaitsForSignature,
    /// The server does not serve the zone now, or it is stopped.
    NotServed,
    /// Something else than the signing stops the zone.
    Other,
}

/// Why the key file of a zone gave no key. A later server can add a value, so a client accepts one
/// that it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum KeyFaultCode {
    /// The read failed, so nothing is known of the file.
    Unreadable,
    /// The file or its directory has the wrong kind, owner, mode or name.
    Refused,
    /// The file is damaged.
    Damaged,
    /// A later build wrote it.
    LaterForm,
    /// It is the key file of another zone.
    OtherZone,
}

/// The hold of the name of a zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SigningHoldRow {
    /// When it began, in seconds since 1970.
    #[schema(value_type = u64)]
    pub since: UnixSeconds,
    /// The key file that the held zone has: `node`, the one of this server, `archive`, one of a
    /// backup, or `none`. A client accepts a value that it does not know.
    #[schema(example = "node")]
    pub key_file: &'static str,
    /// What made the hold: `start` or `restore`. A client accepts a value that it does not know.
    #[schema(example = "restore")]
    pub by: &'static str,
}

/// The public part of a key of a zone. A client accepts a value of `algorithm`, `role` and `state` that
/// it does not know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ZoneKeyRow {
    /// The key tag.
    pub tag: u16,
    /// `rsasha256`, `ecdsap256sha256` or `ed25519`.
    #[schema(example = "ecdsap256sha256")]
    pub algorithm: &'static str,
    /// `csk`, one key for everything, `ksk`, which signs the key set alone, or `zsk`, which signs the
    /// rest.
    #[schema(example = "csk")]
    pub role: &'static str,
    /// `active`, or `incoming` and `outgoing` while a new key takes the place of an old one.
    #[schema(example = "active")]
    pub state: &'static str,
    /// The data of the DNSKEY record in its text form, for a registrar that asks for the key.
    pub dnskey: String,
}

/// One DS record for the parent zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct DsRow {
    /// The tag of the key that it names.
    pub tag: u16,
    /// The data of the DS record in its text form.
    pub record: String,
    pub state: DsStateCode,
    /// What is missing before the record can go to the parent zone. Present with `wait` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub wait: Option<DsWaitRow>,
}

/// What is missing before a DS record can go to the parent zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct DsWaitRow {
    pub reason: DsWaitCode,
    /// How much of the wait is over, in seconds, as the last look at the servers of the zone wrote
    /// it. Present with `caches`, and with `servers` where the wait is begun. It counts only while each
    /// server shows the signed zone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub proved_seconds: Option<u64>,
    /// How long the whole wait is, in seconds. Present where `proved_seconds` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub needed_seconds: Option<u64>,
    /// The last look at the servers of the zone. Present with `servers` and `server_list` alone, where
    /// a look ended since the start of the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub last_look: Option<LastLookRow>,
}

/// Why a DS record must wait. A later server can add a value, so a client accepts one that it does
/// not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DsWaitCode {
    /// The facts of the signing are lost or do not read.
    FactsUnknown,
    /// The zone gives no signed answer now.
    NotServed,
    /// The key file is not there or is not the one that signed last.
    OtherKeyFile,
    /// A change of a key of the zone runs.
    KeyChange,
    /// A `[[forward]]` or a stub zone covers the parent zone, so the server does not ask the parent
    /// zone and cannot say when the record can go. No server of the zone has a fault.
    ParentRouted,
    /// The last look did not show that each server of the zone has the signed zone, or no look ran
    /// yet. A name that no parent zone delegates, such as `corp.lan`, keeps this reason.
    Servers,
    /// The server does not know each name server that the parent zone names.
    ServerList,
    /// What was proved is about another key of the zone.
    OtherKey,
    /// The last look showed the signed zone on each server, and old answers must still leave each
    /// cache.
    Caches,
}

/// Whether a DS record can go to the parent zone. A later server can add a value. A client that does
/// not know a value treats it as `wait`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DsStateCode {
    /// Do not add the record yet. Nothing proved that each server and each cache has the signed zone.
    Wait,
    /// Add the record to the parent zone now. The state stays after the parent zone has the record,
    /// and it goes back to `wait` if a server of the zone shows an older copy.
    AddNow,
}

/// One warning about the signing of a zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SigningWarningRow {
    pub code: SigningWarningCode,
    /// The EXPIRE of the SOA record in seconds. Present with `expire_too_long` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub expire: Option<u32>,
    /// The longest EXPIRE that is safe, in seconds. Present with `expire_too_long` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub at_most: Option<u32>,
}

/// What a warning is about. A later server can add a value, so a client accepts one that it does not
/// know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SigningWarningCode {
    /// Nothing says which names were served signed or are held, so this one can be.
    FactsUnknown,
    /// The host has no proof of its time and no person resumed the clock since the start, so no wait
    /// ends before one does.
    NoProofOfTime,
    /// A secondary with no contact can serve signatures that ended.
    ExpireTooLong,
    /// Old key files stay on the disk of the server with no end, and no backup has them.
    RetiredKeys,
    /// The key file is not there or is not the one that signed last, so the server makes no new signed
    /// version.
    OtherKeyFile,
    /// The table `[signing]` asks for other keys than the key file has, so the server makes no new
    /// signed version.
    OtherPolicy,
    /// The server holds a key file of the zone, so a backup needs a passphrase.
    BackupNeedsPassphrase,
}

impl From<SigningStop> for SigningStopCode {
    fn from(stop: SigningStop) -> Self {
        match stop {
            SigningStop::Held => Self::SigningHeld,
            SigningStop::SignedBefore => Self::SignedBefore,
            SigningStop::Lost => Self::SigningLost,
            SigningStop::Owed => Self::SigningOwed,
            SigningStop::Files => Self::SigningFiles,
            SigningStop::WaitsForSignature => Self::WaitsForSignature,
            SigningStop::NotServed => Self::NotServed,
            SigningStop::Other => Self::Other,
        }
    }
}

/// The next new signatures of a zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct RenewalRow {
    /// When the zone is due for new signatures, in seconds since 1970. Absent where the server can
    /// make none in the state of the zone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>, nullable = false)]
    pub due_at: Option<UnixSeconds>,
    /// Why the last try gave no signatures. Absent where it gave some, and where no try ran since the
    /// state of the zone changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub fault: Option<RenewalFaultCode>,
}

/// Why a try to renew the signatures of a zone gave nothing. The log has the reason in full. A later
/// server can add a value, so a client accepts one that it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RenewalFaultCode {
    /// The clock of the host allows no signature.
    Clock,
    /// The zone has no key file.
    NoKey,
    /// The key file does not read.
    KeyUnreadable,
    /// The key file is not the one that signed last.
    KeyChanged,
    /// The server has no room for the new version.
    NoRoom,
    /// A read or a write in the state root failed.
    Disk,
    /// A change of the signing did not end, or its facts are lost.
    NotSettled,
    /// Too many changes at once. The server tries it again.
    Busy,
    /// The file of the new version was lost. The server tries it again.
    FileLost,
    /// Another reason.
    Other,
}

impl From<RenewalFault> for RenewalFaultCode {
    fn from(fault: RenewalFault) -> Self {
        match fault {
            RenewalFault::Clock => Self::Clock,
            RenewalFault::NoKey => Self::NoKey,
            RenewalFault::KeyUnreadable => Self::KeyUnreadable,
            RenewalFault::KeyChanged => Self::KeyChanged,
            RenewalFault::NoRoom => Self::NoRoom,
            RenewalFault::Disk => Self::Disk,
            RenewalFault::NotSettled => Self::NotSettled,
            RenewalFault::Busy => Self::Busy,
            RenewalFault::FileLost => Self::FileLost,
            RenewalFault::Other => Self::Other,
        }
    }
}

impl ZoneSigning {
    /// This answer with what `report` knows of the version that the zone serves. An entry of another
    /// version, or of an earlier zone with this id at another apex, says nothing of it.
    #[must_use]
    pub fn with_renewal(mut self, report: &SigningReport) -> Self {
        let entry = report.zones.get(&self.zone);
        let fits = |entry: &&ZoneSigningReport| {
            self.serial.is_some() && entry.serial == self.serial && entry.apex == self.name
        };
        if let Some(entry) = entry.filter(fits) {
            self.signatures_end = entry.first_end;
            self.renewal = Some(RenewalRow {
                due_at: entry.due_at,
                fault: entry.last_try.map(RenewalFaultCode::from),
            });
        }
        self
    }

    /// The answer for `shown`, the signing of the zone `id`.
    pub fn of(id: &zone::ZoneId, shown: &SigningShown) -> Self {
        Self {
            zone: id.to_string(),
            name: shown.apex.to_string(),
            state: match shown.state {
                ShownState::NotSigned => SigningState::NotSigned,
                ShownState::KeyReady => SigningState::KeyReady,
                ShownState::Waits(_) => SigningState::Waits,
                ShownState::Stopped(_) => SigningState::Stopped,
                ShownState::Signed => SigningState::Signed,
                ShownState::Held => SigningState::Held,
            },
            stop: shown.state.stop().map(SigningStopCode::from),
            hold: shown.hold.as_ref().map(|hold| SigningHoldRow {
                since: hold.since,
                key_file: hold.word.word(),
                by: match hold.restore {
                    Some(_) => "restore",
                    None => "start",
                },
            }),
            keys: shown.keys.iter().map(key_row).collect(),
            key_fault: shown.key_fault.map(|fault| match KeyFaultKind::of(fault) {
                KeyFaultKind::Unreadable => KeyFaultCode::Unreadable,
                KeyFaultKind::Refused => KeyFaultCode::Refused,
                KeyFaultKind::Damaged => KeyFaultCode::Damaged,
                KeyFaultKind::LaterForm => KeyFaultCode::LaterForm,
                KeyFaultKind::OtherZone => KeyFaultCode::OtherZone,
            }),
            ds: shown
                .ds
                .iter()
                .map(|(ds, state)| DsRow {
                    tag: ds.key_tag(),
                    record: ds.to_string(),
                    state: match state {
                        DsState::Wait(_) => DsStateCode::Wait,
                        DsState::AddNow => DsStateCode::AddNow,
                    },
                    wait: match *state {
                        DsState::Wait(wait) => Some(wait_row(wait)),
                        DsState::AddNow => None,
                    },
                })
                .collect(),
            serial: shown.serials.map(|(served, _)| served.value()),
            source_serial: shown.serials.map(|(_, source)| source.value()),
            signatures_end: None,
            renewal: None,
            retired_keys: shown.retired.as_ref().ok().map(|retired| retired.total),
            warnings: shown
                .warnings
                .iter()
                .map(warning_row)
                .chain(shown.key_file.map(|_| SigningWarningRow {
                    code: SigningWarningCode::BackupNeedsPassphrase,
                    expire: None,
                    at_most: None,
                }))
                .collect(),
            parent: None,
            parent_kind: shown.parent_kind.map(|kind| match kind {
                ParentKind::Public => "public",
                ParentKind::LocalUse => "local_use",
                ParentKind::Routed => "routed",
            }),
            algorithm: shown
                .declared
                .as_ref()
                .map(|policy| match policy.algorithm() {
                    PolicyAlgorithm::RsaSha256 => "rsasha256",
                    PolicyAlgorithm::EcdsaP256Sha256 => "ecdsap256sha256",
                    PolicyAlgorithm::Ed25519 => "ed25519",
                }),
            denial: shown.declared.as_ref().map(|policy| match policy.denial() {
                Denial::Nsec => "nsec",
                Denial::Nsec3 => "nsec3",
            }),
            signature_days: shown
                .declared
                .as_ref()
                .map(zone::SigningPolicy::signature_days),
            stop_wait: shown.stop_wait.map(|wait| StopWaitRow {
                reason: wait.reason.into(),
                proved_seconds: wait.times.map(|times| times.proved),
                needed_seconds: wait.times.map(|times| times.needed),
            }),
            key_file: None,
            rollover: None,
        }
    }
}

fn wait_row(wait: DsWait) -> DsWaitRow {
    let (reason, times) = match wait {
        DsWait::FactsUnknown => (DsWaitCode::FactsUnknown, None),
        DsWait::NotServed => (DsWaitCode::NotServed, None),
        DsWait::OtherKeyFile => (DsWaitCode::OtherKeyFile, None),
        DsWait::KeyChange => (DsWaitCode::KeyChange, None),
        DsWait::ParentRouted => (DsWaitCode::ParentRouted, None),
        DsWait::Servers(times) => (DsWaitCode::Servers, times),
        DsWait::ServerList => (DsWaitCode::ServerList, None),
        DsWait::OtherKey => (DsWaitCode::OtherKey, None),
        DsWait::Caches(times) => (DsWaitCode::Caches, Some(times)),
    };
    DsWaitRow {
        reason,
        proved_seconds: times.map(|times| times.proved),
        needed_seconds: times.map(|times| times.needed),
        last_look: None,
    }
}

fn key_row(key: &PublicKey) -> ZoneKeyRow {
    ZoneKeyRow {
        tag: key.dnskey.key_tag(),
        algorithm: key.algorithm_word(),
        role: key.role_word(),
        state: key.state_word(),
        dnskey: key.dnskey.to_string(),
    }
}

fn warning_row(warning: &SignWarning) -> SigningWarningRow {
    let plain = |code| SigningWarningRow {
        code,
        expire: None,
        at_most: None,
    };
    match *warning {
        SignWarning::FactsUnknown => plain(SigningWarningCode::FactsUnknown),
        SignWarning::NoProofOfTime => plain(SigningWarningCode::NoProofOfTime),
        SignWarning::RetiredKeys => plain(SigningWarningCode::RetiredKeys),
        SignWarning::OtherKeyFile => plain(SigningWarningCode::OtherKeyFile),
        SignWarning::OtherPolicy => plain(SigningWarningCode::OtherPolicy),
        SignWarning::ExpireTooLong { expire, at_most } => SigningWarningRow {
            code: SigningWarningCode::ExpireTooLong,
            expire: Some(expire),
            at_most: Some(at_most),
        },
    }
}

/// How long a read waits for its place, for the lock of the write path and for the key files, together.
const LOOK: Duration = Duration::from_secs(2);

/// The signing of one zone: its state, its public keys and the DS records for the parent zone.
///
/// It changes nothing. The answer has no private key and no name of a key file. A client accepts a
/// value that it does not know in each field that is a code, and it treats an unknown state of a DS
/// record as `wait`.
///
/// `stop_wait` says where the end of the signing stands, and the read asks for no look at the parent.
/// Its reason `over` is no promise: the change that ends the signing is judged again, and the last
/// look can be too old by then.
///
/// While a key changes, `rollover` says how far that is, what a person can do, and what to change at the
/// parent zone. Read it again right before each change there.
///
/// `parent` says what the parent zone showed of the keys of the zone at the last look. A DS record of
/// `ds` is at the parent only where its tag is in `parent.tags`.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `zones` or on this zone, or the server's own uid or root on the socket.
#[utoipa::path(
    get,
    path = "/api/zones/{id}/signing",
    tag = "zones",
    params(("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`")),
    responses(
        (
            status = 200,
            body = ZoneSigning,
            description = "The signing of the zone. A key that does not apply is absent, never null. A secondary and a catalog zone read as `not_signed`, because this server does not sign them, unless the name is held or the signing stops the zone",
            headers(("cache-control" = String, description = "`no-store`, because the state moves with no new revision")),
            example = json!({"zone": "example-org", "name": "example.org.", "state": "signed", "keys": [{"tag": 60485, "algorithm": "ecdsap256sha256", "role": "csk", "state": "active", "dnskey": "257 3 13 oJMRESz5E4gYzS/q6XDrvU1qMPYIjCWz"}], "ds": [{"tag": 60485, "record": "60485 13 2 D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A", "state": "wait", "wait": {"reason": "caches", "proved_seconds": 172800, "needed_seconds": 604800}}], "serial": 2026122501, "source_serial": 2026122500, "signatures_end": 1769644800, "renewal": {"due_at": 1768345200}, "retired_keys": 0, "warnings": [], "parent_kind": "public", "algorithm": "ecdsap256sha256", "denial": "nsec", "signature_days": 30}),
        ),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone: lower-case letters, digits and hyphens, 40 at most"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account has no right to view this (`forbidden`)"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id, or the id is that of a stub zone or of the local root, which this route does not serve. A zone that the account cannot view answers the same"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "A key gave no DS record, or the read broke (`signing-unread`). The log has the reason"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet, or the server is stopping. Or a change holds the zones for longer than 2 seconds, or other reads of this kind keep every place for as long (`signing-busy`), with `Retry-After: 1`"),
    ),
)]
pub async fn show(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
) -> axum::response::Response {
    let need = Needs::Zone(Level::View);
    let caller =
        match auth::reader_or_socket(&state, &headers, local, client, need, now_seconds).await {
            Ok(caller) => caller,
            Err(problem) => return problem.into_response(),
        };
    let id = match crate::zones::zone_for(&state, &caller, path, need) {
        Ok(id) => id,
        Err(problem) => return problem.into_response(),
    };
    let read = |config: &config::ConfigManager, id: &zone::ZoneId, gate, until| {
        config.zones().signing().shown(id, gate, Some(until))
    };
    match shown_to(&state, &caller, &id, read).await {
        Ok(shown) => {
            let now = UnixSeconds::new(now_seconds());
            let answer = match answered(&state, &caller, (&id, &shown), now) {
                Ok(answer) => answer,
                Err(refused) => return refused.into_response(),
            };
            ([(header::CACHE_CONTROL, "no-store")], Json(answer)).into_response()
        }
        Err(refused) => refused.into_response(),
    }
}

/// The answer of `shown`, the signing of the zone `id`, for `caller` at `now`, with what the two tasks of
/// the signing last knew.
fn answered(
    state: &ApiState,
    caller: &auth::Caller,
    (id, shown): (&zone::ZoneId, &SigningShown),
    now: UnixSeconds,
) -> Result<ZoneSigning, Problem> {
    let answer = ZoneSigning::of(id, shown);
    let answer = match &state.signing {
        Some(report) => answer.with_renewal(&report.load()),
        None => answer,
    };
    let answer = answer.with_last_look(state, caller, id, shown.key_file)?;
    answer.with_rollover(state, caller, (id, shown), now)
}

/// The signing of the zone `id` for `caller`, as `read` gives it on a blocking thread, or the answer that
/// says why there is none.
async fn shown_to(
    state: &ApiState,
    caller: &auth::Caller,
    id: &zone::ZoneId,
    read: impl FnOnce(
        &config::ConfigManager,
        &zone::ZoneId,
        tadoru_core::Clock,
        Instant,
    ) -> Result<SigningShown, ShowError>
    + Send
    + 'static,
) -> Result<SigningShown, axum::response::Response> {
    let view = crate::zones::seen_by(state, caller, id).map_err(refusal)?;
    let mut zones = view.snapshot.zones.iter();
    if !zones.any(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id) {
        return Err(crate::zones::no_zone(&view.snapshot, id).into_response());
    }
    let until = Instant::now() + LOOK;
    // The read keeps its place until it ends, past its time too.
    let place = Arc::clone(&state.signing_reads).acquire_owned();
    let place = match tokio::time::timeout_at(until.into(), place).await {
        Ok(Ok(place)) => place,
        Ok(Err(_)) | Err(_) => return Err(busy()),
    };
    let gate = state
        .clock
        .as_ref()
        .map_or(tadoru_core::Clock::Assumed, |gate| {
            gate.clock(SystemTime::now(), Instant::now())
        });
    let (config, zone) = (Arc::clone(&state.config), id.clone());
    let read = tokio::task::spawn_blocking(move || {
        let _place = place;
        read(&config, &zone, gate, until)
    });
    let shown = match tokio::time::timeout_at(until.into(), read).await {
        Ok(Ok(shown)) => shown,
        Ok(Err(_)) => return Err(unread(id, "the read ended with no answer")),
        Err(_) => return Err(busy()),
    };
    let shown = shown.map_err(|error| match error {
        ShowError::NoZone { .. } => crate::zones::absent(id).into_response(),
        ShowError::NotOpen | ShowError::Stopping => {
            Problem::unavailable(error.to_string()).into_response()
        }
        ShowError::Late => busy(),
        ShowError::Ds(_) | ShowError::NotReadable(_) => unread(id, &error.to_string()),
    })?;
    // The zone can have got another name while the read waited.
    match caller.views_name(&shown.apex) {
        true => Ok(shown),
        false => Err(crate::zones::absent(id).into_response()),
    }
}

fn refusal(problem: Problem) -> axum::response::Response {
    problem.into_response()
}

pub(crate) fn busy() -> axum::response::Response {
    let mut response = Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "signing-busy",
        "The signing of the zone cannot be read now",
        "a change holds the zones, or other reads of the signing wait. Try again in a second",
    )
    .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

fn unread(id: &zone::ZoneId, error: &str) -> axum::response::Response {
    tracing::error!(
        zone = id.as_str(),
        error,
        "the signing of a zone was not read"
    );
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "signing-unread",
        "The signing of the zone was not read",
        "the log of the server has the reason",
    )
    .into_response()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests;
