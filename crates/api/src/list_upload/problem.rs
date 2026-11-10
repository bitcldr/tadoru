//! The answer to a list that the check refuses (`11-console-parity/02-allow-and-block-lists.md`, "A
//! malformed file" and "A smaller list").
//!
//! A gate that says the list is no list this server can use is `422 list-unusable`, and the
//! continuity gate alone is `409 list-shrinks`, because the operator can take a smaller list with
//! its checksum. Each problem carries the numbers of its gate as members, flat beside the members of
//! RFC 9457, and `detail` holds the words of `last_attempt.problem` for the same refusal. A keyed
//! retry of a refused upload keeps those words alone, and answers `409 already-refused`, as every
//! keyed refusal of the API does.

use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use blocklist::gate::Refusal;
use serde::Serialize;

use super::check::{Counted, Refused};
use crate::problem::Problem;
use crate::routes::UnreadCounts;

/// The gate that refuses a list as unusable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnusableGate {
    /// The list is past the `max_source_bytes` of its source.
    TooLarge,
    /// More of its lines are not names than `max_invalid_percent` allows.
    NotAList,
    /// It holds fewer rules of the action of its source than `min_rules`.
    TooFew,
    /// Its compiled set is past `max_compiled_bytes`.
    TooBig,
    /// It holds fewer lines than its header declares, by more than `max_count_drift_percent`.
    Drifted,
}

/// What the reader made of a refused list.
///
/// The counts of a source report, with the three that the sort makes optional: a gate that refuses
/// the list before the sort leaves them unknown, and they are then absent rather than 0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ListCounts {
    /// Lines in the list, which is what `wc -l` says.
    pub lines: u32,
    /// Lines the reader was meant to make a rule of.
    pub candidates: u32,
    /// Comments, blank lines and real hosts mappings.
    pub ignored: u32,
    /// Lines in a syntax this build does not read.
    pub unsupported: u32,
    /// Lines that look like a rule and hold no usable name.
    pub invalid: u32,
    /// Which shapes the unsupported lines were.
    pub unread: UnreadCounts,
    /// Lines whose rule was already there. Absent where the list was refused before the sort.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub duplicates: Option<u32>,
    /// Rules a `$badfilter` line in the same list took out. Absent where the list was refused
    /// before the sort.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub cancelled: Option<u32>,
    /// Cancellations that matched no rule in this list. Absent where the list was refused before
    /// the sort.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub cancels_unmatched: Option<u32>,
}

impl ListCounts {
    /// `counted` as the answer gives it.
    fn of(counted: &Counted) -> Self {
        Self {
            lines: counted.lines,
            candidates: counted.candidates,
            ignored: counted.ignored,
            unsupported: counted.unsupported,
            invalid: counted.invalid,
            unread: UnreadCounts::of(&counted.unread),
            duplicates: counted.sorted.map(|sorted| sorted.duplicates),
            cancelled: counted.sorted.map(|sorted| sorted.cancelled),
            cancels_unmatched: counted.sorted.map(|sorted| sorted.cancels_unmatched),
        }
    }
}

/// `422 list-unusable`: a gate refuses the list as one this server cannot use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ListUnusable {
    /// `/problems/list-unusable`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The same sentence for every list of this kind.
    pub title: String,
    /// 422.
    pub status: u16,
    /// The gate and its numbers, in the words of `last_attempt.problem` for the same refusal.
    pub detail: String,
    /// The gate that refuses the list. The members below that the gate fills are present, and the
    /// others are absent.
    pub gate: UnusableGate,
    /// `too_large`: the bytes of the list. `too_big`: the bytes of its compiled set.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub bytes: Option<u64>,
    /// The bound of the gate. Bytes for `too_large` and `too_big`, and a percentage for
    /// `not_a_list` and `drifted`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub limit: Option<u64>,
    /// `not_a_list`: the lines that are not names.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub invalid: Option<u32>,
    /// `not_a_list`: the lines that were meant to be rules.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub candidates: Option<u32>,
    /// `too_few`: the rules of the action of the source that the list holds.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub rules: Option<u32>,
    /// `too_few`: the fewest rules the source is allowed.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub floor: Option<u32>,
    /// `drifted`: the count of entries that the header of the list declares.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub declared: Option<u32>,
    /// `drifted`: the lines that were meant to be rules, which the declared count is held to.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub read: Option<u32>,
    /// `drifted`: how far `read` is below `declared`, as a percentage.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub short: Option<u32>,
    /// What the reader made of the list. Absent for `too_large`, which refuses the list before it
    /// is read. A gate that refuses before the sort, `not_a_list`, leaves out the numbers of the
    /// sort.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub counts: Option<ListCounts>,
}

/// `409 list-shrinks`: the list keeps fewer of the rules that serve now than `min_share_percent`
/// asks. The same request with `accept` set to `checksum` takes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ListShrinks {
    /// `/problems/list-shrinks`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The same sentence for every list of this kind.
    pub title: String,
    /// 409.
    pub status: u16,
    /// The numbers of the gate, in the words of `last_attempt.problem` for the same refusal.
    pub detail: String,
    /// The rules of the action of the source that the list holds.
    pub rules: u32,
    /// The rules of the set that serves now.
    pub before: u32,
    /// How many of `before` the list still holds.
    pub retained: u32,
    /// `retained` as a percentage of `before`.
    pub kept: u32,
    /// The percentage that the source must keep.
    pub share: u32,
    /// The blake3 checksum of the list, 64 hexadecimal digits, the form of
    /// `last_attempt.refused`.
    pub checksum: String,
    /// What the reader made of the list, with the numbers of the sort.
    pub counts: ListCounts,
}

/// The answer to a list that the check refuses.
#[derive(Debug, Clone)]
pub enum ListProblem {
    /// `422 list-unusable`.
    Unusable(ListUnusable),
    /// `409 list-shrinks`.
    Shrinks(ListShrinks),
    /// `500 internal`: a refusal that the check cannot make, which is a defect of this build.
    Internal(Problem),
}

impl ListProblem {
    /// The answer to `refused`.
    #[must_use]
    pub fn of(refused: &Refused) -> Self {
        let detail = refused.why.to_string();
        let counts = refused.counts.as_ref().map(ListCounts::of);
        let unusable = |gate| ListUnusable {
            kind: String::from("/problems/list-unusable"),
            title: String::from("That list is not one this server can use"),
            status: StatusCode::UNPROCESSABLE_ENTITY.as_u16(),
            detail: detail.clone(),
            gate,
            bytes: None,
            limit: None,
            invalid: None,
            candidates: None,
            rules: None,
            floor: None,
            declared: None,
            read: None,
            short: None,
            counts: counts.clone(),
        };
        match refused.why {
            Refusal::TooLarge { bytes, limit } => Self::Unusable(ListUnusable {
                bytes: Some(bytes),
                limit: Some(limit),
                ..unusable(UnusableGate::TooLarge)
            }),
            Refusal::NotAList {
                invalid,
                candidates,
                limit,
            } => Self::Unusable(ListUnusable {
                invalid: Some(invalid),
                candidates: Some(candidates),
                limit: Some(u64::from(limit)),
                ..unusable(UnusableGate::NotAList)
            }),
            Refusal::TooFew { rules, floor, .. } => Self::Unusable(ListUnusable {
                rules: Some(rules),
                floor: Some(floor),
                ..unusable(UnusableGate::TooFew)
            }),
            Refusal::TooBig { bytes, limit } => Self::Unusable(ListUnusable {
                bytes: Some(u64::try_from(bytes).unwrap_or(u64::MAX)),
                limit: Some(u64::try_from(limit).unwrap_or(u64::MAX)),
                ..unusable(UnusableGate::TooBig)
            }),
            Refusal::Drifted {
                declared,
                rules,
                short,
                limit,
            } => Self::Unusable(ListUnusable {
                declared: Some(declared),
                read: Some(rules),
                short: Some(short),
                limit: Some(u64::from(limit)),
                ..unusable(UnusableGate::Drifted)
            }),
            Refusal::Shrank {
                rules,
                before,
                retained,
                kept,
                share,
            } => match (refused.checksum, counts) {
                (Some(checksum), Some(counts)) => Self::Shrinks(ListShrinks {
                    kind: String::from("/problems/list-shrinks"),
                    title: String::from("That list is much smaller than the one it replaces"),
                    status: StatusCode::CONFLICT.as_u16(),
                    detail,
                    rules,
                    before,
                    retained,
                    kept,
                    share,
                    checksum: checksum.to_string(),
                    counts,
                }),
                // The check reads the whole list before the continuity gate, so it always has both.
                _ => Self::Internal(defect(&detail)),
            },
            // The check reads the whole body and names no accepted body, so it makes neither.
            Refusal::TooLargeToRead { .. } | Refusal::Changed { .. } => {
                Self::Internal(defect(&detail))
            }
        }
    }

    /// The words of the answer, which the record of a keyed refusal keeps.
    #[must_use]
    pub fn detail(&self) -> &str {
        match self {
            Self::Unusable(problem) => &problem.detail,
            Self::Shrinks(problem) => &problem.detail,
            Self::Internal(problem) => &problem.detail,
        }
    }
}

/// The `500` of a refusal that the check cannot make.
fn defect(detail: &str) -> Problem {
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        "The list could not be checked",
        format!(
            "the check of the list gave a refusal it cannot make, a defect of this build: {detail}"
        ),
    )
}

/// `body` as a problem document with `status`.
fn answer(status: StatusCode, body: &impl Serialize) -> Response {
    match serde_json::to_string(body) {
        Ok(body) => (
            status,
            [(header::CONTENT_TYPE, "application/problem+json")],
            body,
        )
            .into_response(),
        // Strings and numbers alone, so this does not fail. The fallback is here because the
        // alternative is `expect`, which the lints deny outside tests.
        Err(error) => defect(&error.to_string()).into_response(),
    }
}

impl IntoResponse for ListProblem {
    fn into_response(self) -> Response {
        match self {
            Self::Unusable(problem) => answer(StatusCode::UNPROCESSABLE_ENTITY, &problem),
            Self::Shrinks(problem) => answer(StatusCode::CONFLICT, &problem),
            Self::Internal(problem) => problem.into_response(),
        }
    }
}

#[cfg(test)]
#[path = "problem_tests.rs"]
mod tests;
