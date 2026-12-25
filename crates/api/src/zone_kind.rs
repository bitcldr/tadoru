//! The kinds of zone that take no write of their records: a catalog zone, whose records the
//! server builds from the zones that name it, a secondary zone, whose records come from its
//! primaries, and the local root, a copy of the root zone that no route reads or writes. A route
//! that writes the records of a zone, or freezes, thaws or checkpoints it, answers `409 zone-kind`
//! for each, before it submits anything, as the view holds the zone. The read of the records and
//! the export answer it for the local root too.

use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use tadoru_core::rights::Level;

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

/// The words of a refusal of a route of the records of the local root `id`.
pub(crate) fn local_root_words(id: &zone::ZoneId) -> String {
    format!(
        "zone {id} is the local root, a copy of the root zone for the walk of this server alone, \
         so no route reads or changes its records. The root zone is published by IANA"
    )
}

/// The words of a refusal of a route that changes the records of the secondary catalog zone `id`.
pub(crate) fn secondary_catalog_words(id: &zone::ZoneId) -> String {
    format!(
        "zone {id} is a secondary catalog zone, which holds the records that its primaries send, \
         so no route changes them. Change them on its primary"
    )
}

/// The words of the refusal of zone `id` where `snapshot` holds it as a catalog, a secondary
/// catalog or a secondary zone or as the local root, and `None` for every other zone.
fn words_of(snapshot: &settings::Snapshot, id: &zone::ZoneId) -> Option<String> {
    if crate::zone_local_root::is_local_root(snapshot, id) {
        return Some(local_root_words(id));
    }
    if crate::zone_catalog::is_catalog(snapshot, id) {
        return Some(crate::zone_catalog::kind_words(id));
    }
    if crate::zone_consumer::is_secondary_catalog(snapshot, id) {
        return Some(secondary_catalog_words(id));
    }
    snapshot
        .secondaries
        .contains(id)
        .then(|| secondary_words(id))
}

/// The `409 zone-kind` of a route that changes the records of zone `id`, where `snapshot` holds it
/// as a catalog, a secondary catalog or a secondary zone or as the local root, with the setting
/// `kind`.
pub(crate) fn refused(snapshot: &settings::Snapshot, id: &zone::ZoneId) -> Option<Problem> {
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
///
/// `caller` is asked for the zone first, as the view holds it, so a caller without the right hears
/// nothing of the zone. `Ok` gives the view of the question, or `None` where none is published, and the
/// route reads what else it needs of the zone from it.
pub(crate) fn record_refused(
    state: &ApiState,
    caller: &crate::auth::Caller,
    id: &zone::ZoneId,
) -> Result<Option<std::sync::Arc<config::command::view::ZoneView>>, Response> {
    let Some(view) = state.config.zones().zone_view() else {
        return Ok(None);
    };
    if let Err(refused) = caller.may_change(state, &view.snapshot, id) {
        if let Err(hidden) = caller.zone(state, id, crate::guard::Needs::Zone(Level::Modify)) {
            return Err(hidden.into_response());
        }
        return Err(crate::zone_records::RecordProblem::not_permitted(&refused).into_response());
    }
    match words_of(&view.snapshot, id) {
        None => Ok(Some(view)),
        Some(words) => Err(crate::zone_records::RecordProblem {
            rule: Some(String::from("kind")),
            ..crate::zone_records::RecordProblem::new(
                StatusCode::CONFLICT,
                "zone-kind",
                TITLE,
                words,
            )
        }
        .into_response()),
    }
}

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod local_root_tests;
