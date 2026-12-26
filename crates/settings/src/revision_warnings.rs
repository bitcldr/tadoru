//! The warnings of a revision as one list: each with the file that it is about, a code of a closed
//! list, and the words of its line in the log.
//!
//! A revision that passes can still hold a fault that an operator wants to know, such as a rule of
//! transfers that holds every address of IPv4. The log of each new revision writes them
//! ([`crate::transfer::log_revision_warnings`]), and the answers of a check and of a save list
//! them ([`crate::Live::warnings`]). Both read the parts of [`revision_warnings`], so the two
//! cannot say different things.
//!
//! An answer adds three kinds that the log of a revision does not write: an entry `more` that
//! counts the warnings past the cap, the zones that take the default of `query_from`
//! ([`crate::zone_reach`]), and the exposures of the node ([`Exposure`]). The binary logs the last
//! two apart, with no cap ([`answer_list`]).
//!
//! The list has three parts. The warnings of a TSIG key that the key set does not hold come first,
//! because a missing key fails closed with no other sign, and a cap must never drop them for the
//! sake of another line. The warnings that depend on the revision alone come next. The warnings of
//! a key that a rule of `[[update.forward]]` names and the set holds come last: they tell of a
//! policy that the primary cannot split, and nothing fails closed, so they never push another line
//! out of the cap. The first and the last parts depend on the key set of the moment, which changes
//! with no new revision.

use std::path::PathBuf;

use tadoru_core::Exposure;
use tadoru_core::rights::Section;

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
/// warnings of transfers, of catalog zones, of NOTIFY, of the forwarding of updates, of the zones
/// below a signed one, of the zones that take the default of `query_from` and of the exposures of
/// the node, and one for the entry that counts the warnings past the cap.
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
    /// `primary_key` of a secondary names a TSIG key that this server does not hold.
    TransferUnheldPrimaryKey,
    /// The rules of a member refuse a network that can read its catalog zone.
    CatalogRefuses,
    /// A member with no rule of its own holds an ANAME.
    CatalogAname,
    /// A catalog zone has no transfer rule, so no consumer can read it.
    CatalogUnread,
    /// A catalog zone has another name than in the revision in force before.
    CatalogRenamed,
    /// A secondary catalog zone names no `primary_key`, so a forged copy can add or remove members.
    CatalogUnsigned,
    /// A secondary catalog zone names a `primary_key`, and its `[member]` names none, so a member
    /// with no key of its own and none of its profile transfers unsigned.
    CatalogMembersUnsigned,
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
    /// A transfer rule of the zone needs TLS or QUIC, and another takes plain TCP.
    TransferMixedChannels,
    /// A transfer rule of the zone needs TLS or QUIC, names no client certificate, and not both an
    /// address and a key.
    TransferUnprovenClient,
    /// A secondary zone takes its copy over TLS or QUIC, and a transfer rule of it takes plain TCP.
    TransferPlainCopy,
    /// A transfer rule of the zone needs TLS or QUIC, and this node has no TLS or QUIC listener.
    TransferNoEncryptedListener,
    /// The zone is below a signed zone of this server that has no NS records for it, or that has a DS
    /// record for it while this server does not sign it.
    BelowSigned,
    /// Zones of the operator take the default of `query_from`, which holds the private and local
    /// ranges alone, and more of them than in the revision before, or no revision ran before.
    ZoneReachDefault,
    /// A network of `allow_recursion`, or of `encrypted_allow_recursion` where an encrypted listener
    /// reads it, that the default of `query_from` leaves out, while zones take that default.
    ZoneReachUncovered,
    /// `allow_recursion` allows a range that is not global, and a listener is at a global address.
    ExposurePrivateRange,
    /// `allow_recursion` holds every public address of a family, and a listener of that family is
    /// at a global address.
    ExposureOpenRecursion,
    /// `rate_bypass` holds every public address of a family.
    ExposureOpenBypass,
    /// The count of the warnings past the cap, which the answer does not list one by one.
    More,
}

impl WarningCode {
    /// Every code, in the order of the enum, which is the order of the schema.
    pub const ALL: &[Self] = &[
        Self::TransferWholeFamily,
        Self::TransferWideNetwork,
        Self::TransferPastQueryFrom,
        Self::TransferPastDescendants,
        Self::TransferAname,
        Self::TransferOversized,
        Self::TransferUnheldKey,
        Self::TransferUnheldNotifyKey,
        Self::TransferUnheldPrimaryKey,
        Self::CatalogRefuses,
        Self::CatalogAname,
        Self::CatalogUnread,
        Self::CatalogRenamed,
        Self::CatalogUnsigned,
        Self::CatalogMembersUnsigned,
        Self::NotifyRefused,
        Self::NotifyAname,
        Self::NotifyNoSource,
        Self::NotifyWide,
        Self::ForwardHeldKey,
        Self::TransferMixedChannels,
        Self::TransferUnprovenClient,
        Self::TransferPlainCopy,
        Self::TransferNoEncryptedListener,
        Self::BelowSigned,
        Self::ZoneReachDefault,
        Self::ZoneReachUncovered,
        Self::ExposurePrivateRange,
        Self::ExposureOpenRecursion,
        Self::ExposureOpenBypass,
        Self::More,
    ];

    /// The sections that the words of this code can come from beside the part of the file of the
    /// warning. Each code is named, so a new one says here whether it names another zone or counts
    /// zones.
    pub const fn reads_beside(self) -> &'static [Section] {
        match self {
            // One zone and its own rules, or one setting of the node.
            Self::TransferWholeFamily
            | Self::TransferWideNetwork
            | Self::TransferPastQueryFrom
            | Self::TransferAname
            | Self::TransferOversized
            | Self::TransferUnheldKey
            | Self::TransferUnheldNotifyKey
            | Self::TransferUnheldPrimaryKey
            | Self::CatalogUnread
            | Self::CatalogRenamed
            | Self::CatalogUnsigned
            | Self::CatalogMembersUnsigned
            | Self::NotifyRefused
            | Self::NotifyAname
            | Self::NotifyWide
            | Self::ForwardHeldKey
            | Self::TransferMixedChannels
            | Self::TransferUnprovenClient
            | Self::TransferPlainCopy
            | Self::ExposurePrivateRange
            | Self::ExposureOpenRecursion
            | Self::ExposureOpenBypass => &[],
            // What the node listens on.
            Self::TransferNoEncryptedListener => &[Section::Node],
            // What the node sends from, and the targets, which can come from `[zones]`.
            Self::NotifyNoSource => &[Section::Node, Section::Resolver],
            // The rules of the catalog zone, which can come from `[zones]`.
            Self::CatalogRefuses => &[Section::Zones, Section::Resolver],
            // Another zone, or a count of zones.
            Self::TransferPastDescendants
            | Self::CatalogAname
            | Self::BelowSigned
            | Self::ZoneReachDefault
            | Self::ZoneReachUncovered
            | Self::More => &[Section::Zones],
        }
    }

    /// The code of the exposure `found`.
    pub fn of(found: &Exposure) -> Self {
        match found {
            Exposure::PrivateRange { .. } => Self::ExposurePrivateRange,
            Exposure::OpenRecursion { .. } => Self::ExposureOpenRecursion,
            Exposure::OpenBypass { .. } => Self::ExposureOpenBypass,
        }
    }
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
    crate::transfer::key_warnings(
        snapshot.server.zone_defaults(),
        &snapshot.zones,
        &snapshot.secondary_catalogs,
        keys,
    )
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

/// The warnings of `snapshot` that name no key: those of the catalogs whose transfers no key signs,
/// then of the zones below a signed one, then of its transfers, then of the channel of its
/// transfers, then of its catalog zones, then of its NOTIFY. `before` is the revision in force
/// before it, where there is one, which a catalog zone with another name reads.
pub fn unkeyed_revision_warnings(
    before: Option<&crate::Snapshot>,
    snapshot: &crate::Snapshot,
) -> Vec<RevisionWarning> {
    let defaults = snapshot.server.zone_defaults();
    // The catalogs whose members come over a transfer that no key signs come first, so only the
    // warnings of a missing key come before them under the cap.
    let unsigned = crate::transfer::unsigned_catalog_warnings(snapshot)
        .into_iter()
        .map(|(file, warning)| RevisionWarning::of(file, warning.code(), &warning));
    let transfers = crate::transfer::warnings(defaults, &snapshot.zones)
        .into_iter()
        .map(|(file, warning)| RevisionWarning::of(file, warning.code(), &warning));
    let channels = crate::transfer::channel_warnings(
        defaults,
        &snapshot.node,
        &snapshot.zones,
        &snapshot.encrypted_secondaries,
    )
    .into_iter()
    .map(|(file, warning)| RevisionWarning::of(file, warning.code(), &warning));
    let catalogs = crate::transfer::catalog_warnings(snapshot, before)
        .into_iter()
        .map(|(file, warning)| RevisionWarning::of(file, warning.code(), &warning));
    let notifies = crate::notify::warnings(defaults, &snapshot.node, &snapshot.zones)
        .into_iter()
        .map(|(file, warning)| RevisionWarning::of(file, warning.code(), &warning));
    // A resolver refuses each answer of such a zone, and nothing of this server fails with it, so it
    // comes before the rules of a transfer.
    let below = crate::below_signed::warnings(&snapshot.zones)
        .into_iter()
        .map(|(file, found)| RevisionWarning::of(file, WarningCode::BelowSigned, &found));
    unsigned
        .chain(below)
        .chain(transfers)
        .chain(channels)
        .chain(catalogs)
        .chain(notifies)
        .collect()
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
/// fields are private, so [`CappedWarnings::of`] and [`CappedWarnings::joined`] are its makers, and
/// the count is never below the warnings shown.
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

    /// The list of `keys`, then the list that `rest` cut, then the list of `held`, cut again: what
    /// [`CappedWarnings::of`] gives for the three whole lists joined. The keys and the held keys
    /// come whole, because they follow the key set of the moment. Where `rest` was cut, it held
    /// [`LOGGED_WARNINGS`] at least, so the first of the join are the keys and the first of
    /// `rest`, and neither the part of `rest` past its cut nor `held` is needed. Where it was not
    /// cut, it holds its whole list.
    pub fn joined(
        mut keys: Vec<RevisionWarning>,
        rest: &CappedWarnings,
        held: Vec<RevisionWarning>,
    ) -> Self {
        let total = keys.len() + rest.total + held.len();
        keys.extend(rest.shown.iter().cloned());
        if rest.rest() == 0 {
            keys.extend(held);
        }
        keys.truncate(LOGGED_WARNINGS);
        Self { shown: keys, total }
    }

    /// How many of the list are not in [`CappedWarnings::shown`].
    pub fn rest(&self) -> usize {
        self.total.saturating_sub(self.shown.len())
    }
}

/// The words of the warnings past the cap, `rest` of them, which are `said` not one by one:
/// "logged" in the log, "listed" in an answer.
pub(crate) fn rest_words(rest: usize, said: &str) -> String {
    format!(
        "{rest} more warnings about zone transfers, catalog zones, NOTIFY and forwarded updates are \
         not {said} one by one. Fix the ones above first"
    )
}

/// The warnings of the exposures of `node`, in the order of [`tadoru_core::exposure::exposures`],
/// each about `node.toml`, in the words that the binary logs.
pub fn exposure_warnings(node: &crate::Node) -> Vec<RevisionWarning> {
    let private_on_global = node.recursion_private_on_global();
    tadoru_core::exposure::exposures(node.listen(), node.recursion(), node.rate_bypass())
        .iter()
        .map(|found| RevisionWarning {
            file: PathBuf::from(crate::node::FILE),
            code: WarningCode::of(found),
            detail: found.line(private_on_global),
        })
        .collect()
}

/// The list of an answer of the API: the warnings that `capped` shows, then an entry
/// [`WarningCode::More`] that counts the rest where some are left, then `reach`, the entries of the
/// zones that take the default of `query_from` ([`crate::zone_reach::reach_warnings`]), then the
/// exposures of `node`. `reach` and the exposures come after the cap and do not count in it.
pub fn answer_list(
    capped: &CappedWarnings,
    reach: &[RevisionWarning],
    node: &crate::Node,
) -> Vec<RevisionWarning> {
    let mut out = capped.shown.clone();
    let rest = capped.rest();
    if rest > 0 {
        out.push(RevisionWarning {
            file: PathBuf::from(crate::server::FILE),
            code: WarningCode::More,
            detail: rest_words(rest, "listed"),
        });
    }
    out.extend(reach.iter().cloned());
    out.extend(exposure_warnings(node));
    out
}

/// The list of an answer for `snapshot` after `before`, with the key set `keys`, built whole:
/// [`revision_warnings`] cut, then [`answer_list`] with the entries of
/// [`crate::zone_reach::reach_warnings`] and the node of `snapshot`.
pub fn answer_of(
    before: Option<&crate::Snapshot>,
    snapshot: &crate::Snapshot,
    keys: Option<&tadoru_core::TsigKeys>,
) -> Vec<RevisionWarning> {
    answer_list(
        &CappedWarnings::of(revision_warnings(before, snapshot, keys)),
        &crate::zone_reach::reach_warnings(before, snapshot),
        &snapshot.node,
    )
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
            Self::UnheldKey { .. } | Self::UnheldRuleKey { .. } => WarningCode::TransferUnheldKey,
            Self::UnheldNotifyKey { .. } => WarningCode::TransferUnheldNotifyKey,
            Self::UnheldPrimaryKey { .. } => WarningCode::TransferUnheldPrimaryKey,
            // The code of the kind of the setting, so a reader of the codes knows what stops.
            Self::UnheldMemberKey { setting, .. } => match setting.rsplit('.').next() {
                Some("primary_key") => WarningCode::TransferUnheldPrimaryKey,
                Some("notify_key") => WarningCode::TransferUnheldNotifyKey,
                _ => WarningCode::TransferUnheldKey,
            },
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
            Self::Unsigned { .. } => WarningCode::CatalogUnsigned,
            Self::MembersUnsigned { .. } => WarningCode::CatalogMembersUnsigned,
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
