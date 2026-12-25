//! The search over every cached name.
//!
//! It walks the whole cache, as a browse does, so the two share one permit.

use super::{CacheAsk, ask, busy, name_of, nobody_answers};
use crate::guard::Needs;
use crate::problem::Problem;
use crate::{ApiState, auth};
use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::IntoResponse as _;
use dns_proto::Name;
use serde::Serialize;
use std::sync::Arc;
use tadoru_core::cached::{Found, Held, HeldState, Page, Search, SearchText, Trouble};
use tadoru_core::rights::Section;
use tokio::sync::{OwnedSemaphorePermit, oneshot};

/// A search over the cached names, for the task that answers the cache routes.
#[derive(Debug)]
pub struct SearchAsk {
    pub search: Search,
    pub reply: oneshot::Sender<Found>,
    /// Held until the search ends, and dropped then.
    pub permit: OwnedSemaphorePermit,
}

/// What `GET /api/cache/names` asks for.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct FindNames {
    /// The text to find anywhere in a name, in any case. A name ends in a dot, so `example.com.`
    /// finds the names that end so. ASCII with no space, and 253 characters at most. Every name
    /// where it is left out.
    #[param(example = "example")]
    pub text: Option<String>,
    /// Only the names with a type in this state. For `stale`, a stale denial of the whole name
    /// counts too.
    #[param(value_type = Option<TroubleState>, example = "failed")]
    pub state: Option<String>,
    /// The most names of a page, from 1 to 1000, and 100 by default.
    #[param(value_type = Option<u32>, example = 100)]
    pub limit: Option<String>,
    /// List the names after this one, which is the `more` of the page before.
    #[param(example = "www.example.com.")]
    pub after: Option<String>,
}

/// The state that a search can keep to.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum TroubleState {
    Failed,
    Stale,
}

/// The state of one type at a name, or of the denial of a whole name.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum NameState {
    /// Inside the time to live.
    Live,
    /// Past the time to live, and kept to answer while the upstreams do not.
    Stale,
    /// Asking did not work, and no stale value stands in for it.
    Failed,
}

impl From<HeldState> for NameState {
    fn from(state: HeldState) -> Self {
        match state {
            HeldState::Live => Self::Live,
            HeldState::Stale => Self::Stale,
            HeldState::Failed => Self::Failed,
        }
    }
}

/// One record type at a name, and its state.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TypeState {
    /// The record type, such as `A` or `TYPE65280`.
    #[serde(rename = "type")]
    pub rtype: String,
    pub state: NameState,
}

/// The types that the answer cache holds at one name, in the order of their numbers, and the state
/// of its denial of the whole name.
pub(super) fn states_of(held: Held) -> (Vec<TypeState>, Option<NameState>) {
    let types = held
        .types
        .into_iter()
        .map(|held| TypeState {
            rtype: held.rtype.to_string(),
            state: held.state.into(),
        })
        .collect();
    (types, held.does_not_exist.map(NameState::from))
}

/// One cached name.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CachedName {
    pub name: String,
    /// What the answer cache holds at the name, one per type. Empty where only the answers for
    /// client networks or the zone cuts hold the name.
    pub types: Vec<TypeState>,
    /// The state of the denial of the whole name, `live` or `stale`, and `null` where the cache
    /// holds none.
    pub does_not_exist: Option<NameState>,
}

/// The names that a search found.
#[derive(Debug, Default, Serialize, utoipa::ToSchema)]
pub struct CachedNames {
    /// One page of the names, in canonical order, so the names of one zone stand together.
    pub names: Vec<CachedName>,
    /// The `after` of the next page, or `null` on the last page.
    pub more: Option<String>,
    /// How many names the text finds and the state keeps, over every page.
    pub total: usize,
    /// How many of the names that the text finds have a type that failed, whatever `state` is.
    pub failed: usize,
    /// How many of the names that the text finds hold something stale, whatever `state` is.
    pub stale: usize,
    /// `true` where `store_names` is off. Then the rest is empty and the counts are 0, because a
    /// count would say whether a text is in a name.
    pub names_hidden: bool,
}

/// Find a text in every cached name, and keep to the names with a failed or a stale type.
///
/// A reader's credentials, because the cache holds the same kind of fact as the query log: which
/// names this network asked. It walks the whole cache, as `GET /api/cache` does, so one of the two
/// runs at a time.
#[utoipa::path(
    get,
    path = "/api/cache/names",
    tag = "cache",
    params(FindNames),
    responses(
        (status = 200, body = CachedNames, description = "The names, each with its types and their states"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "`text` holds a character that no name does or is too long, `state` is not a state, `after` is not a name, or `limit` is outside 1 to 1000"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or credentials this server does not accept"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Another browse or search is running. The answer carries `Retry-After: 1`"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Nothing answers cache requests, or the search outlasted the wait"),
    ),
)]
pub(crate) async fn find(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    axum::extract::Query(asked): axum::extract::Query<FindNames>,
) -> axum::response::Response {
    if let Err(problem) = auth::reader(
        &state,
        &headers,
        client,
        Needs::view(Section::Cache),
        crate::routes::now_seconds,
    )
    .await
    {
        return problem.into_response();
    }
    let Some(control) = state.cache.clone() else {
        return nobody_answers().into_response();
    };
    let search = match search_of(asked) {
        Ok(search) => search,
        Err(detail) => return Problem::bad_request(detail).into_response(),
    };
    let Ok(permit) = Arc::clone(&control.browsing).try_acquire_owned() else {
        return busy("another browse is running");
    };
    let (reply, answer) = oneshot::channel();
    let asked = CacheAsk::Search(SearchAsk {
        search,
        reply,
        permit,
    });
    let Some(found) = ask(&control, asked, answer).await else {
        return Problem::unavailable("the search outlasted the wait, and nothing answered")
            .into_response();
    };
    // The switch read again from what is running, as the browse reads it: turned off while a slow
    // search ran, it still hides what the search found.
    let hidden = found.names_hidden || !state.live.snapshot().server.store_names();
    Json(names_of(found, hidden)).into_response()
}

/// The search that the parameters ask for, or why they ask for none.
fn search_of(asked: FindNames) -> Result<Search, String> {
    let text = asked.text.unwrap_or_default();
    let text = SearchText::new(&text).ok_or_else(|| {
        format!(
            "text: {text:?} is in no name. A name is ASCII with no space, and a text has {} \
             characters at most",
            SearchText::LONGEST
        )
    })?;
    let state = match asked.state.as_deref() {
        None => None,
        Some("failed") => Some(Trouble::Failed),
        Some("stale") => Some(Trouble::Stale),
        Some(other) => return Err(format!("state: {other:?} is not `failed` or `stale`")),
    };
    let limit = super::limit_of(asked.limit.as_deref())?;
    let after: Option<Name<'static>> = match asked.after.as_deref() {
        None => None,
        Some(text) => Some(name_of(text).ok_or_else(|| format!("after: {text:?} is not a name"))?),
    };
    Search::new(text, state, limit, after)
        .ok_or_else(|| format!("limit: {limit} is outside 1 to {}", Page::MOST))
}

/// The answer of a search, and an empty one where the names are hidden.
fn names_of(found: Found, hidden: bool) -> CachedNames {
    if hidden {
        return CachedNames {
            names_hidden: true,
            ..CachedNames::default()
        };
    }
    CachedNames {
        names: found
            .names
            .into_iter()
            .map(|found| {
                let (types, does_not_exist) = states_of(found.held);
                CachedName {
                    name: found.name.to_string(),
                    types,
                    does_not_exist,
                }
            })
            .collect(),
        more: found.more.map(|name| name.to_string()),
        total: found.total,
        failed: found.counts.failed,
        stale: found.counts.stale,
        names_hidden: false,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "names_tests.rs"]
mod tests;
