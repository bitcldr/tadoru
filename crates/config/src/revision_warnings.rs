//! The warnings of a revision as one list: each with the file that it is about, a code of a closed
//! list, and the words of its line in the log.
//!
//! A revision that passes can still hold a fault that an operator wants to know, such as a rule of
//! transfers that holds every address of IPv4. The log of each new revision writes them
//! ([`crate::transfer::log_revision_warnings`]), and the answers of a check and of a save list
//! them. Both read the list of [`revision_warnings`], so the two cannot say different things.
//!
//! The list has three parts. The warnings of a TSIG key that the key set does not hold come first,
//! because a missing key fails closed with no other sign, and a cap must never drop them for the
//! sake of another line. The warnings that depend on the revision alone come next. The warnings of
//! a key that a rule of `[[update.forward]]` names and the set holds come last: they tell of a
//! policy that the primary cannot split, and nothing fails closed, so they never push another line
//! out of the cap. The first and the last parts depend on the key set of the moment, which changes
//! with no new revision.

use std::path::PathBuf;

use crate::notify::NotifyWarning;
use crate::transfer::{CatalogWarning, LOGGED_WARNINGS, TransferWarning};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// One warning of a revision.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
pub struct RevisionWarning {
    /// The file that the warning is about, relative to the config root, such as `server.toml` or
    /// `zones/home/zone.toml`.
    #[schema(value_type = String)]
    pub file: PathBuf,
    /// What kind of warning it is.
    pub code: WarningCode,
    /// The words of the warning, which are those of its line in the log.
    pub detail: String,
}

/// The kind of a warning of a revision. The list is closed: one code for each case of the
/// warnings of transfers, of catalog zones, of NOTIFY and of the forwarding of updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WarningCode {
    /// The rules of a zone hold every address of a family.
    TransferWholeFamily,
    /// A network of a rule is wider than a `/8` of IPv4 or a `/16` of IPv6.
    TransferWideNetwork,
    /// `query_from` of the zone refuses part of the networks of its rules.
    TransferPastQueryFrom,
    /// Zones below the zone refuse part of the networks of its rules.
    TransferPastDescendants,
    /// The zone holds an ANAME, so no transfer carries it.
    TransferAname,
    /// A record of the zone is too large for a message of a transfer.
    TransferOversized,
    /// A rule names a TSIG key that this server does not hold.
    TransferUnheldKey,
    /// `notify_key` names a TSIG key that this server does not hold.
    TransferUnheldNotifyKey,
    /// The rules of a member refuse a network that can read its catalog zone.
    CatalogRefuses,
    /// A member with no rule of its own holds an ANAME.
    CatalogAname,
    /// A catalog zone has no transfer rule, so no consumer can read it.
    CatalogUnread,
    /// A catalog zone has another name than in the revision in force before.
    CatalogRenamed,
    /// Targets of the NOTIFY of a zone that its rules or its `query_from` refuse.
    NotifyRefused,
    /// The zone holds an ANAME, so it sends no NOTIFY.
    NotifyAname,
    /// Targets of a family that `outbound_addresses` names no address of.
    NotifyNoSource,
    /// `notify_from` of a secondary holds a wide network.
    NotifyWide,
    /// A rule of `[[update.forward]]` names a TSIG key that this server holds, so the primary sees
    /// every client of that key as one.
    ForwardHeldKey,
}

impl RevisionWarning {
    /// The warning about `file` of `code`, in the words of `detail`.
    fn of(file: PathBuf, code: WarningCode, detail: &impl std::fmt::Display) -> Self {
        Self {
            file,
            code,
            detail: detail.to_string(),
        }
    }
}

/// The warnings of `snapshot` about a TSIG key that `keys` does not hold
/// ([`crate::transfer::key_warnings`]). None where no key set is given.
pub fn key_revision_warnings(
    snapshot: &crate::Snapshot,
    keys: Option<&tadoru_core::TsigKeys>,
) -> Vec<RevisionWarning> {
    let Some(keys) = keys else {
        return Vec::new();
    };
    crate::transfer::key_warnings(snapshot.server.zone_defaults(), &snapshot.zones, keys)
        .into_iter()
        .map(|(file, warning)| RevisionWarning::of(file, warning.code(), &warning))
        .collect()
}

/// The warnings of `snapshot` about each TSIG key that a rule of `[[update.forward]]` names and
/// `keys` holds ([`crate::zones::update_forward::warnings`]). None where no key set is given.
pub fn held_revision_warnings(
    snapshot: &crate::Snapshot,
    keys: Option<&tadoru_core::TsigKeys>,
) -> Vec<RevisionWarning> {
    let Some(keys) = keys else {
        return Vec::new();
    };
    crate::zones::update_forward::warnings(&snapshot.zones, keys)
        .into_iter()
        .map(|(file, warning)| RevisionWarning::of(file, warning.code(), &warning))
        .collect()
}

/// The warnings of `snapshot` that name no key: those of its transfers, then of its catalog zones,
/// then of its NOTIFY. `before` is the revision in force before it, where there is one, which a
/// catalog zone with another name reads.
pub fn unkeyed_revision_warnings(
    before: Option<&crate::Snapshot>,
    snapshot: &crate::Snapshot,
) -> Vec<RevisionWarning> {
    let defaults = snapshot.server.zone_defaults();
    let transfers = crate::transfer::warnings(defaults, &snapshot.zones)
        .into_iter()
        .map(|(file, warning)| RevisionWarning::of(file, warning.code(), &warning));
    let catalogs = crate::transfer::catalog_warnings(snapshot, before)
        .into_iter()
        .map(|(file, warning)| RevisionWarning::of(file, warning.code(), &warning));
    let notifies = crate::notify::warnings(defaults, &snapshot.node, &snapshot.zones)
        .into_iter()
        .map(|(file, warning)| RevisionWarning::of(file, warning.code(), &warning));
    transfers.chain(catalogs).chain(notifies).collect()
}

/// The warnings of `snapshot` after `before`, in the order of the log: those of a key that `keys`
/// does not hold first ([`key_revision_warnings`]), then those that name no key
/// ([`unkeyed_revision_warnings`]), then those of a key of a forward that `keys` holds
/// ([`held_revision_warnings`]).
pub fn revision_warnings(
    before: Option<&crate::Snapshot>,
    snapshot: &crate::Snapshot,
    keys: Option<&tadoru_core::TsigKeys>,
) -> Vec<RevisionWarning> {
    let mut out = key_revision_warnings(snapshot, keys);
    out.extend(unkeyed_revision_warnings(before, snapshot));
    out.extend(held_revision_warnings(snapshot, keys));
    out
}

/// A list of warnings cut at [`LOGGED_WARNINGS`]: the first ones, and how many there were. Its
/// fields are private, so [`CappedWarnings::of`] is its one maker, and the count is never below
/// the warnings shown.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CappedWarnings {
    /// The first [`LOGGED_WARNINGS`] of the list, in its order.
    shown: Vec<RevisionWarning>,
    /// The count of the whole list.
    total: usize,
}

impl CappedWarnings {
    /// The first [`LOGGED_WARNINGS`] of `list`, and its count.
    pub fn of(mut list: Vec<RevisionWarning>) -> Self {
        let total = list.len();
        list.truncate(LOGGED_WARNINGS);
        Self { shown: list, total }
    }

    /// The first [`LOGGED_WARNINGS`] of the list, in its order.
    pub fn shown(&self) -> &[RevisionWarning] {
        &self.shown
    }

    /// The count of the whole list.
    pub fn total(&self) -> usize {
        self.total
    }

    /// How many of the list are not in [`CappedWarnings::shown`].
    pub fn rest(&self) -> usize {
        self.total.saturating_sub(self.shown.len())
    }
}

impl TransferWarning {
    /// The code of this case.
    pub fn code(&self) -> WarningCode {
        match self {
            Self::WholeFamily { .. } => WarningCode::TransferWholeFamily,
            Self::WideNetwork { .. } => WarningCode::TransferWideNetwork,
            Self::PastQueryFrom { .. } => WarningCode::TransferPastQueryFrom,
            Self::PastDescendants { .. } => WarningCode::TransferPastDescendants,
            Self::Aname { .. } => WarningCode::TransferAname,
            Self::Oversized { .. } => WarningCode::TransferOversized,
            Self::UnheldKey { .. } => WarningCode::TransferUnheldKey,
            Self::UnheldNotifyKey { .. } => WarningCode::TransferUnheldNotifyKey,
        }
    }
}

impl CatalogWarning {
    /// The code of this case.
    pub fn code(&self) -> WarningCode {
        match self {
            Self::Refuses { .. } => WarningCode::CatalogRefuses,
            Self::Aname { .. } => WarningCode::CatalogAname,
            Self::Unread { .. } => WarningCode::CatalogUnread,
            Self::Renamed { .. } => WarningCode::CatalogRenamed,
        }
    }
}

impl NotifyWarning {
    /// The code of this case.
    pub fn code(&self) -> WarningCode {
        match self {
            Self::Refused { .. } => WarningCode::NotifyRefused,
            Self::Aname { .. } => WarningCode::NotifyAname,
            Self::NoSource { .. } => WarningCode::NotifyNoSource,
            Self::Wide { .. } => WarningCode::NotifyWide,
        }
    }
}
