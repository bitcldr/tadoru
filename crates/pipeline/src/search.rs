//! The blocking search: what the blocking test does with one name for one client
//! (`10-web-console/05-blocking-and-clients.md`).
//!
//! It asks the functions of the query path, so a search and a query cannot disagree. It writes
//! nothing: no counter, no log row, and no switch.

use std::net::IpAddr;
use std::time::Instant;

use blocklist::{Action, Effect};
use dns_proto::{Name, RecordType};
use state::telemetry::{Origin, Policy as Standing};
use tadoru_core::{ClientName, GroupName};

use crate::{BuiltIn, DnsService, Group, Hit, Judged, built_in, judged};

/// What a search asks: a name, a type, and the client it is asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchAsk {
    pub name: Name<'static>,
    pub qtype: RecordType,
    pub client: SearchClient,
}

/// How a search names its client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchClient {
    /// An address, which picks the client by its exact addresses and its subnets and is tested
    /// against `bypass`.
    Address(IpAddr),
    /// A client of `clients.toml`, or `default`. It has no address, so `bypass` is not tested.
    Name(ClientName),
}

/// The answer of a search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Searched {
    Found(Search),
    /// A client name that the running revision does not name.
    NoClient,
}

/// What the blocking test does with the name for this client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Search {
    pub name: Name<'static>,
    pub qtype: RecordType,
    /// The client, and `default` where no selector picks one.
    pub client: ClientName,
    pub group: GroupName,
    pub bypass: Bypass,
    /// What a query gets now, in the words of the query log.
    pub policy: Standing,
    /// What the rules answer, even where `policy` says that they did not run.
    pub decision: Decision,
    /// The rules that cover the name, in the order of the test.
    pub matches: Vec<SearchMatch>,
}

/// Whether the address of the search is in `bypass`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bypass {
    Listed,
    NotListed,
    /// The search named the client, so it has no address to test.
    NotTested,
}

/// What the rules answer, with the rule that decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Blocked(SearchRule),
    Allowed(SearchRule),
    Unlisted,
}

/// One rule, with the three columns that a blocked query log row carries for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchRule {
    /// The `block_origin` word.
    pub origin: Origin,
    /// The source that holds it, the `block_list` column.
    pub list: Option<String>,
    /// The rule as an operator reads it, the `block_rule` column. `None` for a built-in answer,
    /// which no operator wrote.
    pub text: Option<String>,
}

/// One rule that covers the name, and what it did in the test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchMatch {
    pub action: Action,
    pub rule: SearchRule,
    pub effect: Effect,
}

impl SearchRule {
    fn of(hit: &Hit<'_>) -> Self {
        Self {
            origin: hit.origin(),
            list: hit.list().map(str::to_owned),
            text: Some(hit.rule()),
        }
    }

    const fn built_in(kind: BuiltIn) -> Self {
        Self {
            origin: kind.origin(),
            list: None,
            text: None,
        }
    }
}

impl DnsService {
    /// What the blocking test does with one name for one client, by the steps of
    /// [`DnsService::blocked`] in its order: the setting `enabled` and the switch, `bypass`
    /// where the search has an address, the group switch `blocking`, the built-in names, then
    /// [`judged`].
    ///
    /// The two are read with `blocking_off_at`, and not with `blocking_off`, which writes an
    /// expired timed disable back to `On`. A search writes nothing. The policy and the compiled
    /// sets are read once, from the pointers that a query reads.
    pub fn search(&self, ask: &SearchAsk) -> Searched {
        let policy = self.policy.load();
        let held = self.sources.load();
        let settings = &policy.settings;
        let blocking = &settings.blocking;

        let (client, bypass) = match &ask.client {
            SearchClient::Address(address) => {
                let listed = blocking.bypass.iter().any(|net| net.contains(*address));
                (
                    settings.clients.of_address(*address).unwrap_or_default(),
                    if listed {
                        Bypass::Listed
                    } else {
                        Bypass::NotListed
                    },
                )
            }
            SearchClient::Name(name) => {
                match settings.clients.rows().find(|(_, held, _)| *held == name) {
                    Some((id, _, _)) => (id, Bypass::NotTested),
                    None => return Searched::NoClient,
                }
            }
        };
        let group = settings.group_of(client);
        let standing = if self.blocking_off_at(blocking, Instant::now()) {
            Standing::Disabled
        } else if bypass == Bypass::Listed {
            Standing::Bypassed
        } else if !group.blocking {
            Standing::GroupOff
        } else {
            Standing::Applied
        };
        let (decision, matches) = tested(&ask.name, ask.qtype, group, blocking, &held);

        Searched::Found(Search {
            name: ask.name.clone(),
            qtype: ask.qtype,
            client: settings
                .clients
                .name(client)
                .cloned()
                .unwrap_or_else(ClientName::fallback),
            group: group.name.clone(),
            bypass,
            policy: standing,
            decision,
            matches,
        })
    }
}

/// The rules of the test for one name, whatever the setting `enabled`, the switch, `bypass` and the
/// group switch say.
///
/// The decision comes from [`judged`], which the query path calls, and the built-in names before
/// it. The entries of the sets come from `blocklist::matches`, and the two pattern entries are
/// added here. Where a built-in name or a pattern decides, the entry that `matches` marked
/// `decides` becomes `unused`, so exactly one entry decides and it is the decision.
///
/// `tests_nothing` is not asked. It is a fast path of the query path, and where it holds,
/// `judged` finds no block either.
fn tested(
    name: &Name<'_>,
    qtype: RecordType,
    group: &Group,
    blocking: &crate::Blocking,
    held: &blocklist::Sources,
) -> (Decision, Vec<SearchMatch>) {
    let built = built_in(name, group);
    let judged = judged(name, qtype, group, blocking, held);
    let mut matches = Vec::new();
    if let Some(kind) = built {
        matches.push(SearchMatch {
            action: Action::Block,
            rule: SearchRule::built_in(kind),
            effect: Effect::Decides,
        });
    }

    if let Some(key) = blocklist::Key::new(name.labels()) {
        // The same tiers and sources, in the same order, as `judged` gives `decide`.
        let named = group
            .sources
            .iter()
            .filter_map(|key| held.get(key))
            .map(std::sync::Arc::as_ref);
        // Whether the entry that `matches` marks `decides` is the decision: not where a
        // built-in name answered first, and not where a pattern decided after it.
        let by_name = built.is_none()
            && matches!(
                judged,
                Judged::Blocked(Hit::Name(_)) | Judged::Allowed(Hit::Name(_))
            );
        for found in blocklist::matches(
            &[
                (blocklist::Origin::Group, &group.entries),
                (blocklist::Origin::Baseline, &blocking.entries),
            ],
            named,
            &key,
        ) {
            matches.push(SearchMatch {
                action: found.action,
                rule: SearchRule::of(&Hit::Name(found.hit)),
                effect: match found.effect {
                    Effect::Decides if !by_name => Effect::Unused,
                    effect => effect,
                },
            });
        }

        if !group.patterns.is_empty() {
            let searched = group.patterns.search(&key.escaped_text());
            let decides = |action| match (built, judged) {
                (None, Judged::Allowed(Hit::Pattern(_))) => action == Action::Allow,
                (None, Judged::Blocked(Hit::Pattern(_))) => action == Action::Block,
                _ => false,
            };
            for (action, rule) in [
                (Action::Allow, searched.allow(qtype)),
                (Action::Block, searched.block(qtype)),
            ] {
                if let Some(rule) = rule {
                    matches.push(SearchMatch {
                        action,
                        rule: SearchRule::of(&Hit::Pattern(rule)),
                        effect: if decides(action) {
                            Effect::Decides
                        } else {
                            Effect::Unused
                        },
                    });
                }
            }
        }
    }

    let decision = match (built, judged) {
        (Some(kind), _) => Decision::Blocked(SearchRule::built_in(kind)),
        (None, Judged::Blocked(hit)) => Decision::Blocked(SearchRule::of(&hit)),
        (None, Judged::Allowed(hit)) => Decision::Allowed(SearchRule::of(&hit)),
        (None, Judged::Unlisted) => Decision::Unlisted,
    };
    (decision, matches)
}
