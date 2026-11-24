//! The task that answers the blocking search of the API.
//!
//! The API holds one end of a channel and the query path is at the other, as for the cache routes.
//! Each search runs on a blocking thread, so a search that panics is logged, frees its permit and
//! drops its answer, which the route reads as 503, and the next search still runs. The loop holds
//! no step that can fail, and it ends when the API's end of the channel is gone, at a stop.

use api::search::{Decided, SearchAsk, SearchFor, SearchMatch, SearchRule};
use blocklist::Action;
use tokio::sync::mpsc;

/// Answer each search from the query path until the API's end of the channel is gone.
pub(crate) async fn answer(service: pipeline::DnsService, asks: mpsc::Receiver<SearchAsk>) {
    answer_with(asks, move |ask: &pipeline::SearchAsk| service.search(ask)).await;
}

/// The same, with the search given, so a test can give one that panics.
async fn answer_with<F>(mut asks: mpsc::Receiver<SearchAsk>, search: F)
where
    F: Fn(&pipeline::SearchAsk) -> pipeline::Searched + Clone + Send + 'static,
{
    while let Some(asked) = asks.recv().await {
        let search = search.clone();
        tokio::spawn(async move {
            let SearchAsk {
                name,
                qtype,
                client,
                reply,
                permit,
            } = asked;
            let client = match client {
                SearchFor::Address(address) => pipeline::SearchClient::Address(address),
                SearchFor::Name(name) => pipeline::SearchClient::Name(name),
            };
            let ask = pipeline::SearchAsk {
                name,
                qtype,
                client,
            };
            let searched = tokio::task::spawn_blocking(move || search(&ask)).await;
            // The permit goes before the answer, so a caller who asks again the moment it is
            // answered is not refused as though this search still ran.
            drop(permit);
            match searched {
                Ok(searched) => {
                    // An error is a caller that stopped waiting, and there is nothing to tell it.
                    let _ = reply.send(reply_of(searched));
                }
                Err(error) => {
                    tracing::error!(error = %crate::ended(&error), "a blocking search failed")
                }
            }
        });
    }
    tracing::debug!("the task that answers blocking searches stopped");
}

/// The answer of the query path, as the API writes it.
fn reply_of(searched: pipeline::Searched) -> api::search::Searched {
    let found = match searched {
        pipeline::Searched::NoClient => return api::search::Searched::NoClient,
        pipeline::Searched::Found(found) => found,
    };
    let decided = match found.decision {
        pipeline::Decision::Blocked(rule) => Decided::Blocked(rule_of(Action::Block, rule)),
        pipeline::Decision::Allowed(rule) => Decided::Allowed(rule_of(Action::Allow, rule)),
        pipeline::Decision::Unlisted => Decided::Unlisted,
    };
    let bypass = match found.bypass {
        pipeline::Bypass::Listed => api::search::SearchBypass::Listed,
        pipeline::Bypass::NotListed => api::search::SearchBypass::NotListed,
        pipeline::Bypass::NotTested => api::search::SearchBypass::NotTested,
    };
    let matches = found
        .matches
        .into_iter()
        .map(|entry| SearchMatch::new(rule_of(entry.action, entry.rule), entry.effect))
        .collect();
    api::search::Searched::Found(api::search::Search::new(
        found.name.to_string(),
        found.qtype.value(),
        found.client.to_string(),
        found.group.to_string(),
        bypass,
        found.policy,
        decided,
        matches,
    ))
}

fn rule_of(action: Action, rule: pipeline::SearchRule) -> SearchRule {
    SearchRule {
        action,
        origin: rule.origin,
        list: rule.list,
        rule: rule.text,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    use blocklist::Effect;
    use dns_proto::{Name, RecordType};
    use query_log::{BlockOrigin, PolicyState};
    use serde_json::json;
    use tadoru_core::{ClientName, GroupName};
    use tokio::sync::{Semaphore, oneshot};

    fn rule(origin: BlockOrigin, list: Option<&str>, text: Option<&str>) -> pipeline::SearchRule {
        pipeline::SearchRule {
            origin,
            list: list.map(str::to_owned),
            text: text.map(str::to_owned),
        }
    }

    fn found(decision: pipeline::Decision, bypass: pipeline::Bypass) -> pipeline::Searched {
        let entry = |action, rule, effect| pipeline::SearchMatch {
            action,
            rule,
            effect,
        };
        pipeline::Searched::Found(pipeline::Search {
            name: Name::from_text("ads.example.com").unwrap(),
            qtype: RecordType::new(28),
            client: ClientName::new("kids").unwrap(),
            group: GroupName::new("strict").unwrap(),
            bypass,
            policy: PolicyState::Applied,
            decision,
            matches: vec![
                entry(
                    Action::Block,
                    rule(BlockOrigin::Canary, None, None),
                    Effect::Unused,
                ),
                entry(
                    Action::Block,
                    rule(BlockOrigin::PrivateRelay, None, None),
                    Effect::Unused,
                ),
                entry(
                    Action::Allow,
                    rule(BlockOrigin::Group, None, Some("ads.example.com")),
                    Effect::Unused,
                ),
                entry(
                    Action::Block,
                    rule(BlockOrigin::Baseline, None, Some("*.example.com")),
                    Effect::Cancelled,
                ),
                entry(
                    Action::Allow,
                    rule(BlockOrigin::Source, Some("a"), Some("ads.example.com")),
                    Effect::Cancels,
                ),
                entry(
                    Action::Block,
                    rule(BlockOrigin::Regex, None, Some("^ads\\.")),
                    Effect::Decides,
                ),
            ],
        })
    }

    fn json_of(searched: pipeline::Searched) -> serde_json::Value {
        match reply_of(searched) {
            api::search::Searched::Found(search) => serde_json::to_value(search).unwrap(),
            api::search::Searched::NoClient => serde_json::Value::Null,
        }
    }

    /// Every field, every origin and every effect keeps its value, and `by` follows the
    /// decision. Break: give a pattern a list, write the rule of a built-in as `""`, or map
    /// `NotTested` to `not-listed`.
    #[test]
    fn the_answer_keeps_each_field_of_the_query_path() {
        let decided = pipeline::Decision::Blocked(rule(BlockOrigin::Regex, None, Some("^ads\\.")));
        assert_eq!(
            json_of(found(decided, pipeline::Bypass::NotTested)),
            json!({
                "name": "ads.example.com.", "qtype": 28, "client": "kids", "group": "strict",
                "bypass": "not-tested", "policy": "applied", "decision": "blocked",
                "by": {"action": "block", "origin": "regex", "rule": "^ads\\."},
                "matches": [
                    {"action": "block", "origin": "canary", "effect": "unused"},
                    {"action": "block", "origin": "private-relay", "effect": "unused"},
                    {"action": "allow", "origin": "group", "rule": "ads.example.com", "effect": "unused"},
                    {"action": "block", "origin": "baseline", "rule": "*.example.com", "effect": "cancelled"},
                    {"action": "allow", "origin": "source", "list": "a", "rule": "ads.example.com", "effect": "cancels"},
                    {"action": "block", "origin": "regex", "rule": "^ads\\.", "effect": "decides"},
                ],
            })
        );
    }

    /// Each decision and each bypass word. Break: map `Allowed` to `Blocked`, keep a `by` for
    /// `Unlisted`, or answer `NoClient` as found.
    #[test]
    fn each_decision_becomes_its_own() {
        let source = rule(BlockOrigin::Source, Some("a"), Some("*.example.com"));
        let allowed = json_of(found(
            pipeline::Decision::Allowed(source),
            pipeline::Bypass::Listed,
        ));
        assert_eq!(allowed["decision"], "allowed");
        assert_eq!(allowed["bypass"], "listed");
        assert_eq!(
            allowed["by"],
            json!({"action": "allow", "origin": "source", "list": "a", "rule": "*.example.com"})
        );
        let unlisted = json_of(found(
            pipeline::Decision::Unlisted,
            pipeline::Bypass::NotListed,
        ));
        assert_eq!(unlisted["decision"], "unlisted");
        assert_eq!(unlisted["bypass"], "not-listed");
        assert!(unlisted.get("by").is_none(), "{unlisted}");
        assert_eq!(
            reply_of(pipeline::Searched::NoClient),
            api::search::Searched::NoClient
        );
    }

    /// One ask on a channel, with a permit of its own, and the end that receives the answer.
    async fn send(
        asks: &mpsc::Sender<SearchAsk>,
        permits: &Arc<Semaphore>,
        name: &str,
        client: SearchFor,
    ) -> oneshot::Receiver<api::search::Searched> {
        let (reply, answer) = oneshot::channel();
        let ask = SearchAsk {
            name: Name::from_text(name).unwrap(),
            qtype: RecordType::A,
            client,
            reply,
            permit: Arc::clone(permits).try_acquire_owned().unwrap(),
        };
        asks.send(ask).await.unwrap();
        answer
    }

    /// At most five seconds for what a test waits for, so a break fails rather than hangs.
    async fn within<T>(waited: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), waited)
            .await
            .expect("an answer within five seconds")
    }

    /// The answer, read by a loop that spins rather than sleeps, so it sees the answer the moment
    /// it is sent, before anything that the task does after the send. At most five seconds.
    fn spun<T>(mut answer: oneshot::Receiver<T>) -> Result<T, oneshot::error::TryRecvError> {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            match answer.try_recv() {
                Err(oneshot::error::TryRecvError::Empty) => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "no answer in five seconds"
                    );
                    std::hint::spin_loop();
                }
                read => return read,
            }
        }
    }

    /// A search that panics drops its answer and frees its permit first, and the next search is
    /// answered. On two threads, with the answer read by a loop that spins. Break: call the search in
    /// the loop rather than on its own thread (the panic ends the loop and the next ask is never
    /// answered), or drop the reply before the permit.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_search_that_panics_leaves_the_task_running() {
        let (asks, received) = mpsc::channel(1);
        tokio::spawn(answer_with(received, |ask: &pipeline::SearchAsk| {
            assert!(
                ask.name.to_string() != "panic.example.",
                "a search that panics"
            );
            pipeline::Searched::NoClient
        }));
        let permits = Arc::new(Semaphore::new(1));
        let fallback = || SearchFor::Name(ClientName::fallback());
        for _ in 0..20 {
            let answer = within(send(&asks, &permits, "panic.example", fallback())).await;
            assert!(spun(answer).is_err(), "a panic dropped the answer");
            assert_eq!(
                permits.available_permits(),
                1,
                "the permit outlived the answer"
            );
            let answer = within(send(&asks, &permits, "ads.example", fallback())).await;
            assert_eq!(spun(answer).unwrap(), api::search::Searched::NoClient);
            assert_eq!(
                permits.available_permits(),
                1,
                "the permit outlived the answer"
            );
        }
    }

    /// The task ends once the API's end of the channel is gone. Break: a loop that does not end on
    /// `None`.
    #[tokio::test]
    async fn the_task_ends_with_the_channel() {
        let (asks, received) = mpsc::channel(1);
        let task = tokio::spawn(answer(pipeline::DnsService::new(), received));
        drop(asks);
        within(task).await.unwrap();
    }

    /// The query path answers through the task, and the permit is free the moment the answer
    /// arrives. On two threads, a hundred times, with the answer read by a loop that spins. Break:
    /// send the reply before the permit goes (a caller finds it still taken), or give `NoClient`
    /// for every search.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_query_path_answers_and_frees_the_permit() {
        let (asks, received) = mpsc::channel(1);
        tokio::spawn(answer(pipeline::DnsService::new(), received));
        let permits = Arc::new(Semaphore::new(1));
        for _ in 0..100 {
            let address = SearchFor::Address("192.0.2.1".parse().unwrap());
            let answer = within(send(&asks, &permits, "ads.example.com", address)).await;
            let answered = spun(answer).unwrap();
            assert_eq!(
                permits.available_permits(),
                1,
                "the permit outlived the answer"
            );
            let api::search::Searched::Found(search) = answered else {
                panic!("no answer for an address: {answered:?}");
            };
            let value = serde_json::to_value(search).unwrap();
            assert_eq!(value["client"], "default", "{value}");
            assert_eq!(value["decision"], "unlisted", "{value}");
        }
        let nobody = SearchFor::Name(ClientName::new("nobody").unwrap());
        let answer = within(send(&asks, &permits, "ads.example.com", nobody)).await;
        assert_eq!(
            within(answer).await.unwrap(),
            api::search::Searched::NoClient
        );
    }
}
