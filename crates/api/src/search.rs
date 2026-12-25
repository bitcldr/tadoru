//! The blocking search: what the blocking test does with one name for one client.
//!
//! The answer must be what the query path does, and `api` must not depend on `pipeline`. So a
//! search travels over a channel to a task of the binary, as the cache routes do, and this module
//! holds the API's end: the control, the ask, and the answer as the route writes it.

use crate::guard::Needs;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tadoru_core::rights::Section;

use blocklist::{Action, Effect};
use dns_proto::{Name, RecordType};
use query_log::{BlockOrigin, PolicyState};
use serde::{Serialize, Serializer};
use tadoru_core::ClientName;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};

use crate::problem::Problem;
use crate::routes::{QueryBlockOrigin, QueryPolicy, SearchEffect, SourceAction};
use crate::{ApiState, WRITE_TIMEOUT, auth};

/// The API's end of the channel to the task that searches.
///
/// One search at a time. The permit travels inside the ask until the search ends, so a caller
/// who gave up at the wait does not free it while the search still runs, and a second search is
/// refused rather than queued.
#[derive(Debug, Clone)]
pub struct SearchControl {
    asks: mpsc::Sender<SearchAsk>,
    searching: Arc<Semaphore>,
    /// How long a caller waits for its answer.
    wait: Duration,
}

/// One search, for the task of the binary.
#[derive(Debug)]
pub struct SearchAsk {
    pub name: Name<'static>,
    pub qtype: RecordType,
    pub client: SearchFor,
    pub reply: oneshot::Sender<Searched>,
    /// Held until the search ends, and dropped then.
    pub permit: OwnedSemaphorePermit,
}

/// How a search names its client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchFor {
    /// An address in its one form: an IPv4 address written as IPv6 reads as IPv4.
    Address(IpAddr),
    /// A client of `clients.toml`, or `default`.
    Name(ClientName),
}

/// What the task answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Searched {
    Found(Search),
    /// A client name that the running revision does not name.
    NoClient,
}

/// Why a search got no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unanswered {
    /// Another search runs, and holds the one permit.
    Busy,
    /// Nothing receives the asks: the task that answers them has stopped.
    Gone,
    /// The task dropped the answer: the search failed, and the server log says why.
    Failed,
    /// No answer within the wait.
    Late,
}

impl SearchControl {
    /// The API's end and the task's end of a new channel.
    pub fn channel() -> (Self, mpsc::Receiver<SearchAsk>) {
        // Room for one ask, which is all the permit lets in at once.
        let (asks, received) = mpsc::channel(1);
        let control = Self {
            asks,
            searching: Arc::new(Semaphore::new(1)),
            wait: WRITE_TIMEOUT,
        };
        (control, received)
    }

    /// How many searches may start now: one, or none while a search runs.
    #[cfg(test)]
    pub(crate) fn free(&self) -> usize {
        self.searching.available_permits()
    }

    /// The same, waiting `wait` for an answer. For the tests of a search that outlasts it.
    #[cfg(test)]
    pub(crate) fn with_wait(mut self, wait: Duration) -> Self {
        self.wait = wait;
        self
    }

    /// Ask the task, and wait for its answer at most the wait.
    pub async fn search(
        &self,
        name: Name<'static>,
        qtype: RecordType,
        client: SearchFor,
    ) -> Result<Searched, Unanswered> {
        let Ok(permit) = Arc::clone(&self.searching).try_acquire_owned() else {
            return Err(Unanswered::Busy);
        };
        let (reply, answer) = oneshot::channel();
        let asked = SearchAsk {
            name,
            qtype,
            client,
            reply,
            permit,
        };
        let waited = tokio::time::timeout(self.wait, async {
            self.asks.send(asked).await.map_err(|_| Unanswered::Gone)?;
            answer.await.map_err(|_| Unanswered::Failed)
        })
        .await;
        waited.unwrap_or(Err(Unanswered::Late))
    }
}

/// What the blocking test does with the name for this client.
///
/// The search tests the rules alone. It does not resolve the name, so a block that a CNAME target
/// causes is not here: the query log row of such a query holds `block_name` and `chain`. It does
/// not apply the recursion access list, the decision of a zone transfer (`AXFR` and `IXFR`), or the
/// answers the server gives of its own before the rules, such as under `resolver.arpa`. An address does not
/// read an `arrived_on` selector, which needs the listener that a query came to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Search {
    /// The name, as the server read it.
    #[schema(example = "ads.example.com.")]
    pub name: String,
    /// The type, as its number.
    #[schema(example = 1)]
    pub qtype: u16,
    /// The client, and `default` where no selector picks one. The word `hidden`, here and in `group`,
    /// where the account cannot view `clients`. Such an answer has no `rule` for an entry of the group.
    pub client: String,
    /// The group of that client.
    pub group: String,
    /// Whether the address is in `bypass`: `listed`, `not-listed`, or `not-tested` for a search
    /// by `client_name`.
    pub bypass: SearchBypass,
    /// What a query gets now, in the words of the query log: `applied`, `bypassed`, `disabled`
    /// or `group-off`.
    #[serde(serialize_with = "policy_word")]
    #[schema(value_type = QueryPolicy)]
    pub policy: PolicyState,
    // Private, and set with `by` by `Search::new`, so the two cannot disagree.
    /// What the rules answer, even where `policy` says that they did not run.
    decision: SearchDecision,
    /// The rule that decided. Absent for `unlisted`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    by: Option<SearchRule>,
    /// The rules that cover the name, in the order of the test: for each tier and each source of
    /// the group, the allow rule and the block rule that the set finds, then the first pattern
    /// rule of each action. Exactly one `decides` where `decision` is not `unlisted`.
    pub matches: Vec<SearchMatch>,
}

/// What the rules answer, with the rule that decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decided {
    Blocked(SearchRule),
    Allowed(SearchRule),
    Unlisted,
}

impl Search {
    /// This answer for an account that cannot view `clients.toml`: no client, no group, and no entry of
    /// the group, which are names of that file.
    fn with_no_client(self) -> Self {
        let own = |origin: BlockOrigin| origin == BlockOrigin::Group;
        Self {
            client: String::from("hidden"),
            group: String::from("hidden"),
            by: self.by.map(|by| SearchRule {
                rule: by.rule.filter(|_| !own(by.origin)),
                ..by
            }),
            matches: self
                .matches
                .into_iter()
                .map(|one| SearchMatch {
                    rule: one.rule.filter(|_| !own(one.origin)),
                    ..one
                })
                .collect(),
            ..self
        }
    }

    /// The answer, with `decision` and `by` both from `decided`. The action of `by` follows the
    /// decision: `block` for `blocked` and `allow` for `allowed`.
    #[allow(clippy::too_many_arguments)] // One per field of the answer, each a different type.
    pub fn new(
        name: String,
        qtype: u16,
        client: String,
        group: String,
        bypass: SearchBypass,
        policy: PolicyState,
        decided: Decided,
        matches: Vec<SearchMatch>,
    ) -> Self {
        let (decision, by) = match decided {
            Decided::Blocked(rule) => (
                SearchDecision::Blocked,
                Some(SearchRule {
                    action: Action::Block,
                    ..rule
                }),
            ),
            Decided::Allowed(rule) => (
                SearchDecision::Allowed,
                Some(SearchRule {
                    action: Action::Allow,
                    ..rule
                }),
            ),
            Decided::Unlisted => (SearchDecision::Unlisted, None),
        };
        Self {
            name,
            qtype,
            client,
            group,
            bypass,
            policy,
            decision,
            by,
            matches,
        }
    }
}

/// Whether the address of the search is in `bypass`. `not-tested` for a search by `client_name`,
/// which has no address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SearchBypass {
    Listed,
    NotListed,
    NotTested,
}

/// What the rules answer, even where `policy` says that they did not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SearchDecision {
    Blocked,
    Allowed,
    Unlisted,
}

/// One rule.
///
/// `rule` is never the line a list publisher wrote. For a list or an entry it is `name` or
/// `*.name` as this server compiled it, for a pattern it is the pattern as written, and a built-in
/// answer has none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SearchRule {
    /// `allow` or `block`.
    #[serde(serialize_with = "action_word")]
    #[schema(value_type = SourceAction)]
    pub action: Action,
    /// The words of `block_origin`: `source`, `baseline`, `group`, `regex`, `canary` or
    /// `private-relay`.
    #[serde(serialize_with = "origin_word")]
    #[schema(value_type = QueryBlockOrigin)]
    pub origin: BlockOrigin,
    /// The source that holds the rule. Absent for an entry of your own, a pattern and a built-in.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub list: Option<String>,
    /// The rule. Absent for `canary` and `private-relay`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, example = "*.ads.example.com")]
    pub rule: Option<String>,
}

/// One rule that covers the name, and what it did in the test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SearchMatch {
    /// `allow` or `block`.
    #[serde(serialize_with = "action_word")]
    #[schema(value_type = SourceAction)]
    pub action: Action,
    /// The words of `block_origin`, as in `SearchRule`.
    #[serde(serialize_with = "origin_word")]
    #[schema(value_type = QueryBlockOrigin)]
    pub origin: BlockOrigin,
    /// The source that holds the rule. Absent for an entry of your own, a pattern and a built-in.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub list: Option<String>,
    /// The rule, as in `SearchRule`. Absent for `canary` and `private-relay`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, example = "*.ads.example.com")]
    pub rule: Option<String>,
    /// `decides`: this rule is `by`. `cancelled`: a block that an allow of its own source cancels.
    /// `cancels`: an allow that cancels the block of its own source. `unused`: it changes nothing.
    #[serde(serialize_with = "effect_word")]
    #[schema(value_type = SearchEffect)]
    pub effect: Effect,
}

impl SearchMatch {
    /// The entry of `rule`, with what it did.
    pub fn new(rule: SearchRule, effect: Effect) -> Self {
        let SearchRule {
            action,
            origin,
            list,
            rule,
        } = rule;
        Self {
            action,
            origin,
            list,
            rule,
            effect,
        }
    }
}

// Each writes the word through the enum of the schema, so the answer and the document have one
// list of words.
fn policy_word<S: Serializer>(policy: &PolicyState, out: S) -> Result<S::Ok, S::Error> {
    QueryPolicy::from(*policy).serialize(out)
}

fn origin_word<S: Serializer>(origin: &BlockOrigin, out: S) -> Result<S::Ok, S::Error> {
    QueryBlockOrigin::from(*origin).serialize(out)
}

fn action_word<S: Serializer>(action: &Action, out: S) -> Result<S::Ok, S::Error> {
    SourceAction::from(*action).serialize(out)
}

fn effect_word<S: Serializer>(effect: &Effect, out: S) -> Result<S::Ok, S::Error> {
    SearchEffect::from(*effect).serialize(out)
}

/// What `GET /api/blocking/search` asks for.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SearchQuery {
    /// The name, in ASCII, and required. An internationalized name is sent as its A-label.
    #[param(example = "ads.example.com", required = true)]
    pub name: Option<String>,
    /// An address, which picks the client as a query from it does: its exact addresses, then its
    /// subnets, and not an `arrived_on` selector. An IPv4 address written as IPv6
    /// (`::ffff:192.0.2.1`) reads as plain IPv4, as on the query path, so it picks the client whose
    /// selector names `192.0.2.1`. `clients.toml` refuses a selector in the `::ffff:` form, so
    /// none names it that way. The compatible form `::192.0.2.1`, a zone id and a
    /// port are refused. Give this or `client_name`, not both.
    #[param(example = "192.0.2.10")]
    pub client: Option<String>,
    /// A client of `clients.toml`, or `default`. It has no address, so `bypass` is not tested.
    pub client_name: Option<String>,
    /// A type by name, as `TYPE` and its number, or by number: `A` by default. Any type from 0 to
    /// 65535 is read, a transfer type too. A pattern rule reads it.
    #[param(example = "AAAA")]
    pub qtype: Option<String>,
}

/// What the blocking test does with one name for one client: which rule decides, in which list,
/// for which group, and the other rules that cover the name.
///
/// A reader's credentials. The socket's word counts for nothing here. It writes
/// nothing: no counter, no log row, no switch.
#[utoipa::path(
    get,
    path = "/api/blocking/search",
    tag = "blocking",
    params(SearchQuery),
    responses(
        (status = 200, body = Search, description = "What the blocking test does with the name for this client"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A parameter that this cannot read, or both or neither of `client` and `client_name` (`bad-request`)"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "`client_name` names no client of the running revision (`no-client`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Another search is running (`search-busy`). The answer carries `Retry-After: 1`"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Nothing answers searches, the search failed, or it did not answer in time (`search-unavailable`)"),
    ),
)]
pub(crate) async fn search(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    asked: Result<Query<SearchQuery>, QueryRejection>,
) -> Response {
    let read = auth::reader(
        &state,
        &headers,
        client,
        Needs::view(Section::Blocking),
        crate::routes::now_seconds,
    )
    .await;
    let caller = match read {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let views_clients = caller.covers(Needs::view(Section::Clients));
    let Ok(Query(asked)) = asked else {
        return Problem::bad_request(
            "the search is asked with `name`, `client` or `client_name`, and `qtype`, each once",
        )
        .into_response();
    };
    let (name, qtype, whom) = match asked_of(&asked) {
        Ok(read) => read,
        Err(detail) => return Problem::bad_request(detail).into_response(),
    };
    // One answer for a name that is there and one that is not.
    if !views_clients && matches!(whom, SearchFor::Name(_)) {
        caller.refused(&state, "the right `view` on `clients`");
        return Problem::forbidden(
            "a search by `client_name` needs the right `view` on `clients`. Search by an address",
        )
        .into_response();
    }
    let Some(control) = state.search.as_ref() else {
        return unavailable("nothing answers searches on this server").into_response();
    };
    match control.search(name, qtype, whom).await {
        Ok(Searched::Found(found)) => Json(match views_clients {
            true => found,
            false => found.with_no_client(),
        })
        .into_response(),
        Ok(Searched::NoClient) => Problem::new(
            StatusCode::NOT_FOUND,
            "no-client",
            "No client of that name",
            format!(
                "client_name: the running revision names no client {:?}",
                asked.client_name.unwrap_or_default()
            ),
        )
        .into_response(),
        Err(Unanswered::Busy) => {
            let mut response = Problem::new(
                StatusCode::TOO_MANY_REQUESTS,
                "search-busy",
                "Another search is running",
                "one search runs at a time. Try again in a second",
            )
            .into_response();
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            response
        }
        Err(Unanswered::Gone) => {
            tracing::error!("the task that answers blocking searches has stopped");
            unavailable(
                "the task that answers searches has stopped. The server log says why. A restart \
                 starts it again",
            )
            .into_response()
        }
        Err(Unanswered::Failed) => {
            unavailable("the search failed. The server log says why").into_response()
        }
        Err(Unanswered::Late) => unavailable(format!(
            "the search did not answer in {} seconds",
            control.wait.as_secs()
        ))
        .into_response(),
    }
}

fn unavailable(detail: impl Into<String>) -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "search-unavailable",
        "The search did not answer",
        detail,
    )
}

/// The name, the type and the client of a search, or the detail of its 400.
fn asked_of(asked: &SearchQuery) -> Result<(Name<'static>, RecordType, SearchFor), String> {
    let name = match asked.name.as_deref() {
        None => return Err(String::from("name: the name is required")),
        Some(text) => crate::cache::name_of(text).ok_or(format!("name: {text:?} is not a name"))?,
    };
    let whom = match (asked.client.as_deref(), asked.client_name.as_deref()) {
        (Some(_), Some(_)) => {
            return Err(String::from("give one of client and client_name, not both"));
        }
        (None, None) => return Err(String::from("give one of client and client_name")),
        (Some(text), None) => SearchFor::Address(
            address_of(text).ok_or(format!("client: {text:?} is not an address a client has"))?,
        ),
        (None, Some(text)) => SearchFor::Name(
            ClientName::new(text).map_err(|problem| format!("client_name: {text:?}: {problem}"))?,
        ),
    };
    let qtype = match asked.qtype.as_deref() {
        None => RecordType::A,
        Some(text) => qtype_of(text).ok_or(format!("qtype: {text:?} is not a type"))?,
    };
    Ok((name, qtype, whom))
}

/// An address in the one form that a client rule can name, as the query path reads an address
/// that a proxy names (`QueryContext::with_client_address`): an IPv4 address written as IPv6 is
/// IPv4, and the compatible form, which no rule can name, is refused.
fn address_of(text: &str) -> Option<IpAddr> {
    let address = text.parse::<IpAddr>().ok()?.to_canonical();
    (!dns_proto::ip_net::embeds_ipv4_address(address)).then_some(address)
}

/// A type by its name, as `TYPE` and its number, or by its number alone.
pub(crate) fn qtype_of(text: &str) -> Option<RecordType> {
    RecordType::parse(text).or_else(|| {
        // `u16::from_str` takes a leading `+`, and `+1` is not a type.
        let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
        digits
            .then(|| text.parse().ok().map(RecordType::new))
            .flatten()
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rule(
        action: Action,
        origin: BlockOrigin,
        list: Option<&str>,
        text: Option<&str>,
    ) -> SearchRule {
        SearchRule {
            action,
            origin,
            list: list.map(str::to_owned),
            rule: text.map(str::to_owned),
        }
    }

    fn found(decided: Decided, matches: Vec<SearchMatch>) -> Search {
        Search::new(
            String::from("ads.example.com."),
            28,
            String::from("kids"),
            String::from("strict"),
            SearchBypass::NotTested,
            PolicyState::GroupOff,
            decided,
            matches,
        )
    }

    /// An answer for who cannot view `clients.toml` has no client, no group and no entry of the group,
    /// and keeps each rule of a list. Break: keep the rule of an entry of the group.
    #[test]
    fn an_answer_with_no_client_names_nothing_of_the_clients() {
        let entry = rule(
            Action::Allow,
            BlockOrigin::Group,
            None,
            Some("secret.example"),
        );
        let list = rule(
            Action::Block,
            BlockOrigin::Source,
            Some("b"),
            Some("*.example"),
        );
        let search = found(
            Decided::Allowed(entry.clone()),
            vec![
                SearchMatch::new(entry, Effect::Decides),
                SearchMatch::new(list, Effect::Unused),
            ],
        );
        let answer = serde_json::to_value(search.with_no_client()).unwrap();
        for hidden in ["secret", "kids", "strict"] {
            assert!(!answer.to_string().contains(hidden), "{answer}");
        }
        assert_eq!(answer["by"]["origin"], "group", "{answer}");
        assert_eq!(answer["matches"][1]["rule"], "*.example", "{answer}");
    }

    /// A scoped search, a pattern and a built-in, with every field in its words.
    /// Break: swap two effect words, write an absent `list` as `null`, or drop `skip_serializing_if`
    /// on `SearchMatch::rule` (the canary entry gains `"rule": null`).
    #[test]
    fn a_blocked_answer_has_every_field_in_its_words() {
        let b = rule(
            Action::Block,
            BlockOrigin::Source,
            Some("b"),
            Some("*.example.com"),
        );
        let entry = SearchMatch::new;
        let search = found(
            Decided::Blocked(b.clone()),
            vec![
                entry(
                    rule(
                        Action::Allow,
                        BlockOrigin::Source,
                        Some("a"),
                        Some("ads.example.com"),
                    ),
                    Effect::Cancels,
                ),
                entry(
                    rule(
                        Action::Block,
                        BlockOrigin::Source,
                        Some("a"),
                        Some("*.example.com"),
                    ),
                    Effect::Cancelled,
                ),
                entry(b, Effect::Decides),
                entry(
                    rule(Action::Block, BlockOrigin::Regex, None, Some("^ads\\.")),
                    Effect::Unused,
                ),
                entry(
                    rule(Action::Block, BlockOrigin::Canary, None, None),
                    Effect::Unused,
                ),
            ],
        );
        let source = |action, list, rule, effect| json!({"action": action, "origin": "source", "list": list, "rule": rule, "effect": effect});
        assert_eq!(
            serde_json::to_value(&search).unwrap(),
            json!({
                "name": "ads.example.com.", "qtype": 28, "client": "kids", "group": "strict",
                "bypass": "not-tested", "policy": "group-off", "decision": "blocked",
                "by": {"action": "block", "origin": "source", "list": "b", "rule": "*.example.com"},
                "matches": [
                    source("allow", "a", "ads.example.com", "cancels"),
                    source("block", "a", "*.example.com", "cancelled"),
                    source("block", "b", "*.example.com", "decides"),
                    {"action": "block", "origin": "regex", "rule": "^ads\\.", "effect": "unused"},
                    {"action": "block", "origin": "canary", "effect": "unused"},
                ],
            })
        );
    }

    /// An unlisted name has no `by`, and an allow writes its own words. Break: drop
    /// `skip_serializing_if` on `by`, or spell `not-listed` as `not_listed`.
    #[test]
    fn an_unlisted_answer_has_no_by() {
        let mut search = found(Decided::Unlisted, Vec::new());
        search.bypass = SearchBypass::NotListed;
        search.policy = PolicyState::Applied;
        let value = serde_json::to_value(&search).unwrap();
        assert_eq!(value["decision"], "unlisted");
        assert_eq!(value["bypass"], "not-listed");
        assert_eq!(value["policy"], "applied");
        assert!(value.get("by").is_none(), "{value}");

        let allowed = rule(
            Action::Allow,
            BlockOrigin::Group,
            None,
            Some("ads.example.com"),
        );
        let search = found(Decided::Allowed(allowed), Vec::new());
        let value = serde_json::to_value(&search).unwrap();
        assert_eq!(value["decision"], "allowed");
        assert_eq!(
            value["by"],
            json!({"action": "allow", "origin": "group", "rule": "ads.example.com"})
        );
    }

    /// The text of a pattern is data: quotes, backslashes, markup and control characters come
    /// back as they went. Break: write the rule into the body by hand.
    #[test]
    fn rule_text_is_carried_as_data() {
        let text = "^a\"b\\c</script>\u{7}";
        let by = rule(Action::Block, BlockOrigin::Regex, None, Some(text));
        let body = serde_json::to_string(&found(Decided::Blocked(by), Vec::new())).unwrap();
        assert!(body.contains(r#"^a\"b\\c</script>\u0007"#), "{body}");
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(read["by"]["rule"], text);
    }

    fn ask(control: &SearchControl) -> impl Future<Output = Result<Searched, Unanswered>> + '_ {
        let name = Name::from_text("ads.example.com").expect("a name");
        control.search(name, RecordType::A, SearchFor::Name(ClientName::fallback()))
    }

    /// The permit is taken while the task holds the ask and free once it answers, so the next
    /// search runs. Break: take the permit outside the ask and drop it when the send succeeds
    /// (one is free while the task holds the ask), or keep it past the answer.
    #[tokio::test]
    async fn an_answered_search_frees_its_permit() {
        let (control, mut asks) = SearchControl::channel();
        let (held, mut holding) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(asked) = asks.recv().await {
                let _ = held.send(asked);
            }
        });
        for _ in 0..2 {
            let asking = tokio::spawn({
                let control = control.clone();
                async move { ask(&control).await }
            });
            let asked: SearchAsk = holding.recv().await.expect("an ask");
            assert_eq!(asked.client, SearchFor::Name(ClientName::fallback()));
            assert_eq!(control.free(), 0, "the ask holds the permit");
            drop(asked.permit);
            let _ = asked.reply.send(Searched::NoClient);
            assert_eq!(asking.await.unwrap(), Ok(Searched::NoClient));
            assert_eq!(control.free(), 1, "the answer freed the permit");
        }
    }

    /// The other words of `bypass`, `policy` and `origin`, and a blocked answer's `by` takes
    /// `block` whatever action it came with. Break: spell `private-relay` as `private_relay`, or
    /// keep the action of the rule in `by`.
    #[test]
    fn the_other_words_and_a_decision_that_names_its_action() {
        let relay = rule(Action::Allow, BlockOrigin::PrivateRelay, None, None);
        let mut search = found(Decided::Blocked(relay), Vec::new());
        search.bypass = SearchBypass::Listed;
        search.policy = PolicyState::Bypassed;
        let value = serde_json::to_value(&search).unwrap();
        assert_eq!(value["bypass"], "listed");
        assert_eq!(value["policy"], "bypassed");
        assert_eq!(value["decision"], "blocked");
        assert_eq!(
            value["by"],
            json!({"action": "block", "origin": "private-relay"})
        );
        search.policy = PolicyState::Disabled;
        assert_eq!(serde_json::to_value(&search).unwrap()["policy"], "disabled");

        let entry = rule(
            Action::Block,
            BlockOrigin::Baseline,
            None,
            Some("ads.example.com"),
        );
        let value = serde_json::to_value(found(Decided::Allowed(entry), Vec::new())).unwrap();
        assert_eq!(value["decision"], "allowed");
        assert_eq!(value["by"]["action"], "allow");
    }

    /// The `name` parameter is required in the document, though the field stays an `Option` so a
    /// missing name is a 400 Problem. Break: drop `required = true` from `SearchQuery::name`.
    #[test]
    fn the_name_parameter_is_required() {
        use utoipa::IntoParams as _;
        let parameters = serde_json::to_value(SearchQuery::into_params(|| None)).unwrap();
        let find = |wanted: &str| {
            parameters
                .as_array()
                .unwrap()
                .iter()
                .find(|parameter| parameter["name"] == wanted)
                .unwrap_or_else(|| panic!("no parameter {wanted}: {parameters}"))
                .clone()
        };
        assert_eq!(find("name")["required"], true, "{parameters}");
        for optional in ["client", "client_name", "qtype"] {
            assert_ne!(find(optional)["required"], true, "{optional} is required");
        }
    }

    /// Each field that holds a word of a closed set names an enum of the schema, and each value of
    /// its type writes its literal, which that enum lists in this order. Break: drop one
    /// `value_type`, name the enum of another field, or write two words crosswise.
    #[test]
    fn each_word_of_the_search_is_an_enum_of_the_schema() {
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
        let schemas = &document["components"]["schemas"];
        // The words that `schema.field` can hold, through the one `$ref` of its property.
        let listed = |schema: &str, field: &str| {
            let property = &schemas[schema]["properties"][field];
            let name = property["$ref"]
                .as_str()
                .and_then(|path| path.strip_prefix("#/components/schemas/"))
                .unwrap_or_else(|| panic!("{schema}.{field} names no schema: {property}"));
            schemas[name]["enum"].clone()
        };
        let blank = || rule(Action::Block, BlockOrigin::Source, None, None);
        let entry = |change: &dyn Fn(&mut SearchMatch)| {
            let mut entry = SearchMatch::new(blank(), Effect::Unused);
            change(&mut entry);
            serde_json::to_value(entry).unwrap()
        };
        let by = |change: &dyn Fn(&mut SearchRule)| {
            let mut by = blank();
            change(&mut by);
            serde_json::to_value(by).unwrap()
        };

        let actions = [(Action::Block, "block"), (Action::Allow, "allow")];
        assert_eq!(actions.map(|(value, _)| value), Action::ALL);
        for (value, literal) in actions {
            assert_eq!(by(&|rule| rule.action = value)["action"], literal);
            assert_eq!(entry(&|rule| rule.action = value)["action"], literal);
        }
        let words = json!(actions.map(|(_, word)| word));
        assert_eq!(listed("SearchRule", "action"), words);
        assert_eq!(listed("SearchMatch", "action"), words);

        let origins = [
            (BlockOrigin::Source, "source"),
            (BlockOrigin::Baseline, "baseline"),
            (BlockOrigin::Group, "group"),
            (BlockOrigin::Regex, "regex"),
            (BlockOrigin::Canary, "canary"),
            (BlockOrigin::PrivateRelay, "private-relay"),
        ];
        for (value, literal) in origins {
            assert_eq!(by(&|rule| rule.origin = value)["origin"], literal);
            assert_eq!(entry(&|rule| rule.origin = value)["origin"], literal);
        }
        let words = json!(origins.map(|(_, word)| word));
        assert_eq!(listed("SearchRule", "origin"), words);
        assert_eq!(listed("SearchMatch", "origin"), words);

        let effects = [
            (Effect::Decides, "decides"),
            (Effect::Cancelled, "cancelled"),
            (Effect::Cancels, "cancels"),
            (Effect::Unused, "unused"),
        ];
        assert_eq!(effects.map(|(value, _)| value), Effect::ALL);
        for (value, literal) in effects {
            assert_eq!(entry(&|rule| rule.effect = value)["effect"], literal);
        }
        assert_eq!(
            listed("SearchMatch", "effect"),
            json!(effects.map(|(_, word)| word))
        );

        let policies = [
            (PolicyState::Applied, "applied"),
            (PolicyState::Bypassed, "bypassed"),
            (PolicyState::Disabled, "disabled"),
            (PolicyState::GroupOff, "group-off"),
        ];
        assert_eq!(policies.map(|(value, _)| value), PolicyState::ALL);
        for (value, literal) in policies {
            let mut search = found(Decided::Unlisted, Vec::new());
            search.policy = value;
            assert_eq!(serde_json::to_value(search).unwrap()["policy"], literal);
        }
        assert_eq!(
            listed("Search", "policy"),
            json!(policies.map(|(_, word)| word))
        );
    }

    /// An absent field is left out, never `null`, and is not required. Break: drop one
    /// `nullable = false`.
    #[test]
    fn the_optional_fields_are_never_null() {
        use utoipa::PartialSchema as _;
        for (schema, fields) in [
            (serde_json::to_value(Search::schema()).unwrap(), &["by"][..]),
            (
                serde_json::to_value(SearchRule::schema()).unwrap(),
                &["list", "rule"],
            ),
            (
                serde_json::to_value(SearchMatch::schema()).unwrap(),
                &["list", "rule"],
            ),
        ] {
            let required = schema["required"].as_array().unwrap();
            for field in fields {
                assert!(!required.contains(&json!(field)), "{field} is required");
                let property = &schema["properties"][field];
                assert!(property.is_object(), "{field}: {schema}");
                assert!(
                    !property.to_string().contains("null"),
                    "{field} is nullable: {property}"
                );
            }
        }
    }

    /// A second search is refused at once while the first holds the permit, and a search that
    /// outlasts the wait keeps it with the work. Break: wait for the permit with `acquire_owned`,
    /// or drop it when the caller stops waiting.
    #[tokio::test]
    async fn a_second_search_is_refused_and_not_queued() {
        let (control, mut asks) = SearchControl::channel();
        let control = control.with_wait(Duration::from_millis(50));
        let (held, mut holding) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(asked) = asks.recv().await {
                let _ = held.send(asked);
            }
        });
        assert_eq!(ask(&control).await, Err(Unanswered::Late));
        let quick = Duration::from_secs(1);
        assert_eq!(
            tokio::time::timeout(quick, ask(&control)).await,
            Ok(Err(Unanswered::Busy))
        );
        drop(holding.recv().await);
        assert_eq!(ask(&control).await, Err(Unanswered::Late));
    }

    /// A task that is gone and a task that drops the answer each say so at once, not after the
    /// wait. Break: map every failure to `Late`, or `expect` on the send.
    #[tokio::test]
    async fn a_search_that_nothing_answers_says_why() {
        let (control, asks) = SearchControl::channel();
        drop(asks);
        let quick = Duration::from_secs(1);
        assert_eq!(
            tokio::time::timeout(quick, ask(&control)).await,
            Ok(Err(Unanswered::Gone))
        );

        let (control, mut asks) = SearchControl::channel();
        tokio::spawn(async move { while asks.recv().await.is_some() {} });
        assert_eq!(
            tokio::time::timeout(quick, ask(&control)).await,
            Ok(Err(Unanswered::Failed))
        );
    }

    /// What the task of the route tests does with an ask.
    #[derive(Clone, Copy)]
    enum Fake {
        /// Echo the ask back, or `NoClient` for the client `nobody`.
        Echo,
        /// Hold the ask and its permit.
        Hold,
        /// Drop the reply, as a search that panics does.
        Drop,
    }

    /// A router for a caller of `role`, whose searches a fake task answers. The asks that it got
    /// come back on the receiver, as `(address or name, qtype)`.
    fn routed(
        role: tadoru_core::Role,
        fake: Fake,
        wait: Duration,
    ) -> (
        tempfile::TempDir,
        axum::Router,
        String,
        mpsc::UnboundedReceiver<(SearchFor, u16)>,
    ) {
        let (dir, mut state, _manager, token) = crate::testing::served_as(role);
        let (control, mut asks) = SearchControl::channel();
        state.search = Some(control.with_wait(wait));
        let (seen, seeing) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Some(asked) = asks.recv().await {
                let _ = seen.send((asked.client.clone(), asked.qtype.value()));
                let answer = match &asked.client {
                    SearchFor::Name(name) if name.as_str() == "nobody" => Searched::NoClient,
                    whom => Searched::Found(Search::new(
                        asked.name.to_string(),
                        asked.qtype.value(),
                        format!("{whom:?}"),
                        String::from("default"),
                        SearchBypass::NotListed,
                        PolicyState::Applied,
                        Decided::Unlisted,
                        Vec::new(),
                    )),
                };
                match fake {
                    Fake::Echo => {
                        drop(asked.permit);
                        let _ = asked.reply.send(answer);
                    }
                    Fake::Hold => held.push(asked),
                    Fake::Drop => drop(asked),
                }
            }
        });
        let router = crate::testing::router(state, crate::Door::Socket);
        (dir, router, token, seeing)
    }

    async fn get(
        router: &axum::Router,
        token: Option<&str>,
        query: &str,
    ) -> (axum::http::StatusCode, HeaderMap, serde_json::Value) {
        use tower::ServiceExt as _;
        let mut request =
            axum::http::Request::builder().uri(format!("/api/blocking/search{query}"));
        request = match token {
            Some(token) => request.header("authorization", format!("Bearer {token}")),
            None => request.extension(crate::Local {
                uid: 998,
                pid: None,
            }),
        };
        let request = request.body(axum::body::Body::empty()).unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        let (status, headers) = (response.status(), response.headers().clone());
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            headers,
            serde_json::from_slice(&body).unwrap_or_default(),
        )
    }

    /// A viewer gets the answer of the task for a mapped address and a type by its word. Break:
    /// `auth::writer` (403), or drop `to_canonical` (the task gets the IPv6 form).
    #[tokio::test]
    async fn a_viewer_searches() {
        let (_dir, router, token, mut seen) =
            routed(tadoru_core::Role::Viewer, Fake::Echo, WRITE_TIMEOUT);
        let query = "?name=ads.example.com&client=::ffff:192.0.2.1&qtype=aaaa";
        let (status, _, body) = get(&router, Some(&token), query).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["qtype"], 28);
        assert_eq!(body["decision"], "unlisted");
        let address = "192.0.2.1".parse().unwrap();
        assert_eq!(seen.recv().await, Some((SearchFor::Address(address), 28)));
    }

    /// The socket's word counts for nothing here. Break: the row with
    /// `socket: true` and `reader_or_socket` in the handler.
    #[tokio::test]
    async fn the_socket_alone_is_refused() {
        let (_dir, router, _token, _seen) =
            routed(tadoru_core::Role::Viewer, Fake::Echo, WRITE_TIMEOUT);
        let (status, _, body) = get(&router, None, "?name=a.example&client_name=default").await;
        assert_eq!(status, 401, "{body}");
    }

    /// Each parameter reads as the query path reads it. Break: drop the refusal of the compatible
    /// form, take a `+`, or default to another type.
    #[test]
    fn each_parameter_reads_as_the_query_path_does() {
        let asked = |client: Option<&str>, client_name: Option<&str>, qtype: Option<&str>| {
            asked_of(&SearchQuery {
                name: Some(String::from("ads.example.com")),
                client: client.map(str::to_owned),
                client_name: client_name.map(str::to_owned),
                qtype: qtype.map(str::to_owned),
            })
        };
        let address = |text: &str| asked(Some(text), None, None).map(|(_, _, whom)| whom);
        let to = |text: &str| Ok(SearchFor::Address(text.parse().unwrap()));
        for (text, read) in [
            ("192.0.2.1", to("192.0.2.1")),
            ("::ffff:192.0.2.1", to("192.0.2.1")),
            ("::", to("::")),
            ("::1", to("::1")),
            ("2001:DB8::1", to("2001:db8::1")),
            ("2001:0db8:0:0:0:0:0:1", to("2001:db8::1")),
            ("64:ff9b::192.0.2.1", to("64:ff9b::c000:201")),
        ] {
            assert_eq!(address(text), read, "{text}");
        }
        for text in [
            "::192.0.2.1",
            "fe80::1%eth0",
            "[::1]",
            "192.0.2.1:53",
            "1.2.3",
            "01.2.3.4",
            " 1.2.3.4",
            "",
        ] {
            assert!(address(text).is_err(), "{text}");
        }
        let qtype = |text| asked(None, Some("default"), text).map(|(_, qtype, _)| qtype.value());
        for (text, read) in [
            (None, 1),
            (Some("0"), 0),
            (Some("TYPE0"), 0),
            (Some("65535"), 65535),
            (Some("TYPE65535"), 65535),
            (Some("aaaa"), 28),
            (Some("AAAA"), 28),
            (Some("28"), 28),
        ] {
            assert_eq!(qtype(text), Ok(read), "{text:?}");
        }
        for text in ["65536", "TYPE65536", "", "+1", "-1", " 1", "NOPE"] {
            assert!(qtype(Some(text)).is_err(), "{text}");
        }
        assert!(asked(Some("192.0.2.1"), Some("default"), None).is_err());
        assert!(asked(None, None, None).is_err());
        assert!(asked(None, Some("Bad_Name"), None).is_err());
        for name in [None, Some(""), Some("äds.example")] {
            let query = SearchQuery {
                name: name.map(str::to_owned),
                client: None,
                client_name: Some(String::from("default")),
                qtype: None,
            };
            assert!(asked_of(&query).is_err(), "{name:?}");
        }
    }

    /// A refusal of a parameter is a 400 before any ask, and a name the revision does not hold is
    /// a 404. Break: take `Query` without its rejection (a text 400), or answer `NoClient` 200.
    #[tokio::test]
    async fn a_search_this_cannot_run_is_refused() {
        let (_dir, router, token, mut seen) =
            routed(tadoru_core::Role::Viewer, Fake::Echo, WRITE_TIMEOUT);
        for query in [
            "",
            "?client_name=default",
            "?name=a.example",
            "?name=a.example&name=b.example&client_name=default",
        ] {
            let (status, headers, body) = get(&router, Some(&token), query).await;
            assert_eq!(status, 400, "{query}: {body}");
            assert_eq!(headers[header::CONTENT_TYPE], "application/problem+json");
            assert_eq!(
                body["type"].as_str().unwrap().rsplit('/').next(),
                Some("bad-request")
            );
        }
        assert!(seen.try_recv().is_err(), "a refused search asked the task");
        let (status, _, body) =
            get(&router, Some(&token), "?name=a.example&client_name=nobody").await;
        assert_eq!(status, 404, "{body}");
        assert!(
            body["type"].as_str().unwrap().ends_with("no-client"),
            "{body}"
        );
    }

    /// A second search is 429 with `Retry-After: 1`. Break: drop the header.
    #[tokio::test]
    async fn a_second_search_is_busy() {
        let (_dir, router, token, mut seen) =
            routed(tadoru_core::Role::Viewer, Fake::Hold, WRITE_TIMEOUT);
        let first = tokio::spawn({
            let (router, token) = (router.clone(), token.clone());
            async move { get(&router, Some(&token), "?name=a.example&client_name=default").await }
        });
        seen.recv().await.unwrap();
        let (status, headers, body) =
            get(&router, Some(&token), "?name=a.example&client_name=default").await;
        assert_eq!(status, 429, "{body}");
        assert_eq!(headers[header::RETRY_AFTER], "1");
        assert!(
            body["type"].as_str().unwrap().ends_with("search-busy"),
            "{body}"
        );
        first.abort();
    }

    /// Each way to get no answer is a 503 `search-unavailable` that says which. Break: one detail
    /// for all of them.
    #[tokio::test]
    async fn each_search_with_no_answer_says_why() {
        let query = "?name=a.example&client_name=default";
        let detail = |body: &serde_json::Value| {
            assert!(
                body["type"]
                    .as_str()
                    .unwrap()
                    .ends_with("search-unavailable"),
                "{body}"
            );
            body["detail"].as_str().unwrap().to_owned()
        };
        let (_dir, mut state, _manager, token) =
            crate::testing::served_as(tadoru_core::Role::Viewer);
        let router = crate::testing::router(state.clone(), crate::Door::Socket);
        let (status, _, body) = get(&router, Some(&token), query).await;
        assert_eq!(status, 503);
        assert!(detail(&body).contains("nothing answers"), "{body}");
        let (control, asks) = SearchControl::channel();
        drop(asks);
        state.search = Some(control);
        let router = crate::testing::router(state, crate::Door::Socket);
        let (status, _, body) = get(&router, Some(&token), query).await;
        assert_eq!(status, 503);
        assert!(detail(&body).contains("has stopped"), "{body}");

        let (_dir, router, token, _seen) =
            routed(tadoru_core::Role::Viewer, Fake::Drop, WRITE_TIMEOUT);
        let (status, _, body) = get(&router, Some(&token), query).await;
        assert_eq!(status, 503);
        assert!(detail(&body).contains("failed"), "{body}");
        let (_dir, router, token, _seen) = routed(
            tadoru_core::Role::Viewer,
            Fake::Hold,
            Duration::from_millis(50),
        );
        let (status, _, body) = get(&router, Some(&token), query).await;
        assert_eq!(status, 503);
        assert!(detail(&body).contains("did not answer"), "{body}");
    }
}
