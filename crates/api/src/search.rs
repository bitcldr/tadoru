//! The blocking search: what the blocking test does with one name for one client
//! (`10-web-console/05-blocking-and-clients.md`).
//!
//! The answer must be what the query path does, and `api` must not depend on `pipeline`. So a
//! search travels over a channel to a task of the binary, as the cache routes do, and this module
//! holds the API's end: the control, the ask, and the answer as the route writes it.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use blocklist::{Action, Effect};
use dns_proto::{Name, RecordType};
use serde::{Serialize, Serializer};
use state::telemetry::{Origin, Policy};
use tadoru_core::ClientName;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use crate::WRITE_TIMEOUT;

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
/// not apply the recursion access list, the refusal of `AXFR` and `IXFR`, or the answers the
/// server gives of its own before the rules, such as under `resolver.arpa`. An address does not
/// read an `arrived_on` selector, which needs the listener that a query came to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Search {
    /// The name, as the server read it.
    #[schema(example = "ads.example.com.")]
    pub name: String,
    /// The type, as its number.
    #[schema(example = 1)]
    pub qtype: u16,
    /// The client, and `default` where no selector picks one.
    pub client: String,
    /// The group of that client.
    pub group: String,
    pub bypass: SearchBypass,
    /// What a query gets now, in the words of the query log: `applied`, `bypassed`, `disabled`
    /// or `group-off`.
    #[serde(serialize_with = "policy_word")]
    #[schema(value_type = String, example = "applied")]
    pub policy: Policy,
    /// Private, and set with `by` by [`Search::new`], so the two cannot disagree.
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
    /// The answer, with `decision` and `by` both from `decided`. The action of `by` follows the
    /// decision: `block` for `blocked` and `allow` for `allowed`.
    #[allow(clippy::too_many_arguments)] // One per field of the answer, each a different type.
    pub fn new(
        name: String,
        qtype: u16,
        client: String,
        group: String,
        bypass: SearchBypass,
        policy: Policy,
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
    #[schema(value_type = String, example = "block")]
    pub action: Action,
    /// The words of `block_origin`: `source`, `baseline`, `group`, `regex`, `canary` or
    /// `private-relay`.
    #[serde(serialize_with = "origin_word")]
    #[schema(value_type = String, example = "source")]
    pub origin: Origin,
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
    #[schema(value_type = String, example = "block")]
    pub action: Action,
    /// The words of `block_origin`, as in `SearchRule`.
    #[serde(serialize_with = "origin_word")]
    #[schema(value_type = String, example = "source")]
    pub origin: Origin,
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
    #[schema(value_type = String, example = "decides")]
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

fn policy_word<S: Serializer>(policy: &Policy, out: S) -> Result<S::Ok, S::Error> {
    out.serialize_str(policy.label())
}

fn origin_word<S: Serializer>(origin: &Origin, out: S) -> Result<S::Ok, S::Error> {
    out.serialize_str(origin.label())
}

fn action_word<S: Serializer>(action: &Action, out: S) -> Result<S::Ok, S::Error> {
    out.serialize_str(action.word())
}

fn effect_word<S: Serializer>(effect: &Effect, out: S) -> Result<S::Ok, S::Error> {
    out.serialize_str(effect.word())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rule(action: Action, origin: Origin, list: Option<&str>, text: Option<&str>) -> SearchRule {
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
            Policy::GroupOff,
            decided,
            matches,
        )
    }

    /// The scoped example of the design, a pattern and a built-in, in the words of the design.
    /// Break: swap two effect words, write an absent `list` as `null`, or drop `skip_serializing_if`
    /// on `SearchMatch::rule` (the canary entry gains `"rule": null`).
    #[test]
    fn a_blocked_answer_has_every_field_in_its_words() {
        let b = rule(
            Action::Block,
            Origin::Source,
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
                        Origin::Source,
                        Some("a"),
                        Some("ads.example.com"),
                    ),
                    Effect::Cancels,
                ),
                entry(
                    rule(
                        Action::Block,
                        Origin::Source,
                        Some("a"),
                        Some("*.example.com"),
                    ),
                    Effect::Cancelled,
                ),
                entry(b, Effect::Decides),
                entry(
                    rule(Action::Block, Origin::Regex, None, Some("^ads\\.")),
                    Effect::Unused,
                ),
                entry(
                    rule(Action::Block, Origin::Canary, None, None),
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
        search.policy = Policy::Applied;
        let value = serde_json::to_value(&search).unwrap();
        assert_eq!(value["decision"], "unlisted");
        assert_eq!(value["bypass"], "not-listed");
        assert_eq!(value["policy"], "applied");
        assert!(value.get("by").is_none(), "{value}");

        let allowed = rule(Action::Allow, Origin::Group, None, Some("ads.example.com"));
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
        let by = rule(Action::Block, Origin::Regex, None, Some(text));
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
        let relay = rule(Action::Allow, Origin::PrivateRelay, None, None);
        let mut search = found(Decided::Blocked(relay), Vec::new());
        search.bypass = SearchBypass::Listed;
        search.policy = Policy::Bypassed;
        let value = serde_json::to_value(&search).unwrap();
        assert_eq!(value["bypass"], "listed");
        assert_eq!(value["policy"], "bypassed");
        assert_eq!(value["decision"], "blocked");
        assert_eq!(
            value["by"],
            json!({"action": "block", "origin": "private-relay"})
        );
        search.policy = Policy::Disabled;
        assert_eq!(serde_json::to_value(&search).unwrap()["policy"], "disabled");

        let entry = rule(
            Action::Block,
            Origin::Baseline,
            None,
            Some("ads.example.com"),
        );
        let value = serde_json::to_value(found(Decided::Allowed(entry), Vec::new())).unwrap();
        assert_eq!(value["decision"], "allowed");
        assert_eq!(value["by"]["action"], "allow");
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
}
