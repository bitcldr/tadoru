//! The kinds of zone that take no write of their records: a catalog zone, whose records the
//! server builds from the zones that name it, and a secondary zone, whose records come from its
//! primaries. A route that writes the records of a zone, or freezes, thaws or checkpoints it,
//! answers `409 zone-kind` for either, before it submits anything, as the view holds the zone.

use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};

use crate::ApiState;
use crate::problem::Problem;

/// The title of each `409 zone-kind`.
pub(crate) const TITLE: &str = "The kind of this zone does not take this route";

/// The words of a refusal of a route that changes the records of the secondary zone `id`.
pub(crate) fn secondary_words(id: &zone::ZoneId) -> String {
    format!(
        "zone {id} is a secondary zone, which takes its records from its primaries, so no route \
         changes them. Change them on its primary"
    )
}

/// The words of the refusal of zone `id` where `snapshot` holds it as a catalog or a secondary
/// zone, and `None` for every other zone.
fn words_of(snapshot: &config::Snapshot, id: &zone::ZoneId) -> Option<String> {
    if crate::zone_catalog::is_catalog(snapshot, id) {
        return Some(crate::zone_catalog::kind_words(id));
    }
    snapshot
        .secondaries
        .contains(id)
        .then(|| secondary_words(id))
}

/// The `409 zone-kind` of a route that changes the records of zone `id`, where `snapshot` holds it
/// as a catalog or a secondary zone, with the setting `kind`.
pub(crate) fn refused(snapshot: &config::Snapshot, id: &zone::ZoneId) -> Option<Problem> {
    words_of(snapshot, id).map(|words| Problem {
        setting: Some(String::from("kind")),
        ..Problem::new(StatusCode::CONFLICT, "zone-kind", TITLE, words)
    })
}

/// The `409 zone-kind` of a change of the records of zone `id` where the view holds it as a
/// catalog or a secondary zone, with the `rule` `kind`. The route asks after the settled lookup of
/// its key, so a key that landed before keeps its answer. No key keeps this one. A zone that turns
/// into one of these kinds after the view meets the rule `kind` of the applier, a `422` that its
/// key keeps.
pub(crate) fn record_refused(state: &ApiState, id: &zone::ZoneId) -> Option<Response> {
    let view = state.config.zones().zone_view()?;
    words_of(&view.snapshot, id).map(|words| {
        crate::zone_records::RecordProblem {
            rule: Some(String::from("kind")),
            ..crate::zone_records::RecordProblem::new(
                StatusCode::CONFLICT,
                "zone-kind",
                TITLE,
                words,
            )
        }
        .into_response()
    })
}

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
