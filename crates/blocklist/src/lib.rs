//! Reads a published list of names and compiles it into a set the query path tests one
//! name against.
//!
//! This crate is pure. It holds the checked types, the line reader, the compiler, the
//! matcher and the decision. No HTTP, no filesystem, no timer, and no async: the fetch and
//! the refresh task are `blocklist-sources`, which nothing on the request path depends on, so
//! the crates a query goes through carry no socket (ADR-029).
//!
//! It never panics on input, which is the rule `dns-proto` follows for the same reason. A
//! source is a megabyte of text from a host somebody else runs.
//!
//! ```
//! use blocklist::{Compiler, Decision, Key, Name, Origin, Reading};
//!
//! let mut compiler = Compiler::new(Reading::default());
//! compiler.read_body(b"# a list\n0.0.0.0 ads.example.com\n").unwrap();
//! let (rules, counts) = compiler.finish();
//!
//! assert_eq!(counts.rules, 1);
//! // The origin is what a hit says it came from, and these are one file's own entries.
//! let key = Key::new([b"img".as_slice(), b"ads", b"example", b"com"]).unwrap();
//! assert!(matches!(rules.decide(Origin::Baseline, &key), Decision::Blocked(_)));
//!
//! let elsewhere = Key::from(&Name::new(b"adsnot.example.com").unwrap());
//! assert_eq!(rules.decide(Origin::Baseline, &elsewhere), Decision::Unlisted);
//! ```
//!
//! See `docs/04-blocking-and-first-deploy/01-blocklist-engine.md`.

pub mod artifact;
mod compile;
pub mod gate;
pub mod header;
mod line;
mod name;
pub mod pattern;
pub mod record;
mod set;
pub mod telemetry;

pub use compile::{
    Checksum, Compiled, Compiler, Counts, Decision, Effect, Exceptions, IdProblem, Match, Matched,
    Origin, READER_VERSION, Rules, SourceId, SourceKey, Sources,
};
pub use line::{Format, Invalid, Line, MAX_LINE, Reading, UnreadCounts, read_each, read_line};
pub use name::{EscapedText, Key, Labels, Name, NameProblem, escaped_text_of, labels, text_of};
pub use pattern::{Action, GroupPatterns, PatternProblem, Patterns, Programs, RegexRule, Search};
pub use set::Names;

/// The type of a question, which a pattern rule can restrict itself to.
///
/// Re-exported so that a reader of a configuration file does not depend on `dns-proto` for
/// one type. `config` says it knows nothing about DNS, and the rules it reads are this
/// crate's (`01-architecture.md`).
pub use dns_proto::RecordType;

/// What can go wrong turning configuration or a body into a set of names.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlocklistError {
    /// A name in a source or in the configuration is not a name to look up.
    #[error("{text} is not a name this server can block: {problem}")]
    Name { text: String, problem: NameProblem },

    /// A source id is not one that can name a file and a log column.
    #[error("{text} is not a source id: {problem}")]
    SourceId { text: String, problem: IdProblem },

    /// An artifact on disk is not one this build can read.
    ///
    /// Not a reason to stop: the body beside it is compiled again, which costs a sort and no
    /// network request (`02-atomic-list-compilation.md`).
    #[error("this artifact does not read: {problem}")]
    Artifact { problem: artifact::ArtifactProblem },

    /// One set of names outgrew the offsets that address it.
    ///
    /// A gate refuses a source long before this (`02-atomic-list-compilation.md`). It is
    /// here so that the type cannot fail quietly at the edge instead.
    #[error("this source compiles to {bytes} bytes of names, and one set addresses {limit}")]
    TooManyBytes { bytes: usize, limit: usize },

    /// A pattern rule is not one this server can match names against.
    ///
    /// Reported while a revision is checked, so a pattern that does not compile is a refused
    /// revision rather than a query that fails (`07-regex-rules.md`).
    #[error("{pattern} is not a pattern this server can match: {problem}")]
    Pattern {
        pattern: String,
        problem: pattern::PatternProblem,
    },

    /// The patterns of a revision build a program the engine refuses as too large.
    ///
    /// The whole set rather than a pattern in it, because every pattern of it compiles on its
    /// own. The engine reports the limit it stopped at and no size, so this carries the limit
    /// and how many patterns were in the set (`07-regex-rules.md`). One pattern that is too
    /// large alone is [`Self::Pattern`] with [`PatternProblem::TooLarge`] instead.
    #[error("these {patterns} patterns build a program over the {limit} byte limit: {problem}")]
    PatternSet {
        patterns: usize,
        limit: usize,
        problem: String,
    },
}

impl BlocklistError {
    /// One name, checked, with the text in the message where it is not one.
    ///
    /// The reader counts a bad line rather than reporting it, so this is for the paths where
    /// somebody is waiting for an answer: a configuration file and
    /// `tadoru blocklist import`.
    pub fn name(text: &[u8]) -> Result<Name, Self> {
        Name::new(text).map_err(|problem| Self::Name {
            text: String::from_utf8_lossy(text).into_owned(),
            problem,
        })
    }

    /// One source id, checked, with the text in the message where it is not one.
    pub fn source_id(text: &str) -> Result<SourceId, Self> {
        SourceId::new(text).map_err(|problem| Self::SourceId {
            text: String::from(text),
            problem,
        })
    }
}

/// What some tiers of entries and their sources say about one name.
///
/// The order is the one `01-blocklist-engine.md` sets and `06-client-groups.md` extends:
///
/// 1. Every allow rule that is not scoped to one source: each tier's own, narrowest tier
///    first, and any source whose exceptions are global. A hit here ends the test.
/// 2. The block rules of each tier, narrowest first, and then each source in the order the
///    configuration names them. A source answers for itself, so its own allow rules cancel
///    its own block rules and nothing else.
///
/// So a name blocked by a malware list and allowed by a tier is still answered, and a name
/// blocked by a malware list and allowed by an advertising list is still blocked.
///
/// `entries` is narrowest first, which is what makes a group allow beat a baseline block:
/// every allow is read before any block. The first version took one `Rules`, and the group
/// tier of `06-client-groups.md` is the second one. The switch and the bypass list stay
/// outside, around the call.
///
/// Each tier carries its own `Origin`, because a hit has to say which tier answered and the
/// four sets of a `Rules` cannot. That is the `block_origin` column of the log row
/// (`06-client-groups.md`), and it is why the caller states the origin rather than this
/// function counting positions.
///
/// The patterns of `07-regex-rules.md` stay outside, in `pipeline::DnsService::blocked`. This
/// comment predicted a pattern tier in here, on the ground that an allow pattern is read before
/// every block. What that feature found is that the order comes out the same either way: an
/// allow beats a block wherever the two are found, so the caller asks its allow patterns after
/// a `Blocked` and answers with the block only if none matched. This function takes a `Key` and
/// knows nothing of the text a pattern reads or of the query type, and giving it both to keep
/// the tier here bought nothing.
pub fn decide<'a>(
    entries: &[(Origin<'a>, &'a Rules)],
    sources: impl IntoIterator<Item = &'a Compiled>,
    key: &Key,
) -> Decision<'a> {
    for (origin, tier) in entries {
        if let Some(hit) = tier.allows(*origin, key) {
            return Decision::Allowed(hit);
        }
    }

    // The first block found, kept while the walk goes on. A global allow in a later source
    // cancels it, so this cannot answer until every source has been asked.
    let mut blocked = entries
        .iter()
        .find_map(|(origin, tier)| tier.blocks(*origin, key));
    for source in sources {
        // A source whose exceptions are global has its allow rules read here, so what follows
        // asks for a block rule rather than for a decision: `decide` reads the allow rules again,
        // and this source was searched twice for every query. Found by review.
        if source.scope == Exceptions::Global {
            if let Some(hit) = source.allows(key) {
                return Decision::Allowed(hit);
            }
            if blocked.is_none() {
                blocked = source.blocks(key);
            }
            continue;
        }
        if blocked.is_none()
            && let Decision::Blocked(hit) = source.decide(key)
        {
            blocked = Some(hit);
        }
    }

    match blocked {
        Some(hit) => Decision::Blocked(hit),
        None => Decision::Unlisted,
    }
}

/// Every rule of these tiers and sources that covers the name, each with what it did.
///
/// It walks the sets in the order of [`decide`]: the allow rule of each tier, the block rule
/// of each tier, and then the allow rule and the block rule of each source. Each set gives the
/// one rule that it answers, so the answer holds at most two entries for each tier and each
/// source. Unlike `decide`, it reads every set, and does not stop at the hit.
///
/// The effect of each entry follows the rules of `decide`. The first allow of a tier decides,
/// and else the first allow of a source whose exceptions are global. Where no allow decides,
/// the first block of a tier decides, and else the first block of a source that its own allow
/// does not cancel. The allow and the block of one source cancel each other whatever the scope
/// of the source. So exactly one entry decides where `decide` answers a hit, and it is that hit.
///
/// The patterns are outside, as they are for `decide`. The caller adds them
/// (`10-web-console/05-blocking-and-clients.md`).
pub fn matches<'a>(
    entries: &[(Origin<'a>, &'a Rules)],
    sources: impl IntoIterator<Item = &'a Compiled>,
    key: &Key,
) -> Vec<Match<'a>> {
    let mut found = Vec::new();
    let mut entry = |action, hit, effect| {
        found.push(Match {
            action,
            hit,
            effect,
        });
        found.len() - 1
    };
    // The positions of the allow and of the block that `decide` would answer.
    let mut allowed = None;
    let mut blocked = None;

    for (origin, tier) in entries {
        if let Some(hit) = tier.allows(*origin, key) {
            let at = entry(Action::Allow, hit, Effect::Unused);
            allowed = allowed.or(Some(at));
        }
    }
    for (origin, tier) in entries {
        if let Some(hit) = tier.blocks(*origin, key) {
            let at = entry(Action::Block, hit, Effect::Unused);
            blocked = blocked.or(Some(at));
        }
    }
    for source in sources {
        let allow = source.allows(key);
        let block = source.blocks(key);
        let cancelled = allow.is_some() && block.is_some();
        if let Some(hit) = allow {
            let effect = if cancelled {
                Effect::Cancels
            } else {
                Effect::Unused
            };
            let at = entry(Action::Allow, hit, effect);
            if source.scope == Exceptions::Global {
                allowed = allowed.or(Some(at));
            }
        }
        if let Some(hit) = block {
            let effect = if cancelled {
                Effect::Cancelled
            } else {
                Effect::Unused
            };
            let at = entry(Action::Block, hit, effect);
            if !cancelled {
                blocked = blocked.or(Some(at));
            }
        }
    }

    if let Some(at) = allowed.or(blocked)
        && let Some(by) = found.get_mut(at)
    {
        by.effect = Effect::Decides;
    }
    found
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn source(id: &str, body: &str, scope: Exceptions) -> Compiled {
        let mut compiler = Compiler::new(Reading::default());
        compiler.read_body(body.as_bytes()).expect("room for it");
        let (rules, counts) = compiler.finish();
        Compiled {
            id: SourceId::new(id).expect("an id"),
            rules,
            scope,
            counts,
            inputs: Checksum::default(),
        }
    }

    fn manual(block: &[&str], allow: &[&str]) -> Rules {
        let mut compiler = Compiler::new(Reading::default());
        for text in block {
            compiler
                .add(Line::Block {
                    name: Name::new(text.as_bytes()).expect("a name"),
                    subtree: true,
                })
                .expect("room for it");
        }
        for text in allow {
            compiler
                .add(Line::Allow {
                    name: Name::new(text.as_bytes()).expect("a name"),
                    subtree: true,
                })
                .expect("room for it");
        }
        compiler.finish().0
    }

    fn key(text: &str) -> Key {
        Key::from(&Name::new(text.as_bytes()).expect("a name"))
    }

    /// A name the operator allowed is answered whatever any list says.
    #[test]
    fn an_operators_allow_entry_cancels_every_block() {
        let malware = source("malware", "clicks.example.com\n", Exceptions::Source);
        let rules = manual(&[], &["clicks.example.com"]);

        let answer = decide(
            &[(Origin::Baseline, &rules)],
            [&malware],
            &key("clicks.example.com"),
        );
        let Decision::Allowed(hit) = answer else {
            panic!("{answer:?}");
        };
        assert_eq!(hit.origin, Origin::Baseline);
        assert_eq!(hit.origin.list(), None, "the baseline names no source");
    }

    /// The narrowest tier's allow rule beats a wider tier's block rule.
    ///
    /// The group tier of `06-client-groups.md` against the baseline tier of `blocking.toml`.
    /// Every allow is read before any block, so the order of the two tiers cannot make a
    /// block win.
    #[test]
    fn a_narrow_allow_entry_beats_a_wide_block_entry() {
        let group = manual(&[], &["clicks.example.com"]);
        let baseline = manual(&["clicks.example.com"], &[]);

        let answer = decide(
            &[(Origin::Group, &group), (Origin::Baseline, &baseline)],
            [],
            &key("clicks.example.com"),
        );
        assert!(matches!(answer, Decision::Allowed(_)), "{answer:?}");
    }

    /// A wider tier still blocks a name the narrower one says nothing about.
    #[test]
    fn a_wide_block_entry_holds_where_the_narrow_tier_is_silent() {
        let group = manual(&[], &["ads.example.net"]);
        let baseline = manual(&["clicks.example.com"], &[]);

        let answer = decide(
            &[(Origin::Group, &group), (Origin::Baseline, &baseline)],
            [],
            &key("clicks.example.com"),
        );
        let Decision::Blocked(hit) = answer else {
            panic!("{answer:?}");
        };
        assert_eq!(hit.rule(), "*.clicks.example.com");
    }

    /// A source's own exception stays in that source unless the configuration makes it
    /// global. A malware list keeps blocking what an advertising list allows.
    #[test]
    fn a_scoped_exception_does_not_cancel_another_source() {
        let mut ads = source("ads", "clicks.example.com\n", Exceptions::Source);
        let (allowing, counts) = {
            let mut compiler = Compiler::new(Reading::default());
            compiler
                .add(Line::Allow {
                    name: Name::new(b"clicks.example.com").unwrap(),
                    subtree: true,
                })
                .expect("room for it");
            compiler.finish()
        };
        ads.rules = allowing;
        ads.counts = counts;
        let malware = source("malware", "clicks.example.com\n", Exceptions::Source);

        let none = Rules::empty();
        let answer = decide(
            &[(Origin::Baseline, &none)],
            [&ads, &malware],
            &key("clicks.example.com"),
        );
        let Decision::Blocked(hit) = answer else {
            panic!("{answer:?}");
        };
        assert_eq!(hit.origin.list().map(SourceId::as_str), Some("malware"));
    }

    /// A source whose exceptions are global cancels a block in another source, even one
    /// named before it.
    #[test]
    fn a_global_exception_cancels_a_block_from_an_earlier_source() {
        let malware = source("malware", "clicks.example.com\n", Exceptions::Source);
        let mut trusted = source("trusted", "", Exceptions::Global);
        let (allowing, counts) = {
            let mut compiler = Compiler::new(Reading::default());
            compiler
                .add(Line::Allow {
                    name: Name::new(b"clicks.example.com").unwrap(),
                    subtree: true,
                })
                .expect("room for it");
            compiler.finish()
        };
        trusted.rules = allowing;
        trusted.counts = counts;

        let none = Rules::empty();
        let answer = decide(
            &[(Origin::Baseline, &none)],
            [&malware, &trusted],
            &key("clicks.example.com"),
        );
        let Decision::Allowed(hit) = answer else {
            panic!("{answer:?}");
        };
        assert_eq!(hit.origin.list().map(SourceId::as_str), Some("trusted"));
    }

    /// The first source that names the rule is the one reported, because that is the order
    /// the configuration set.
    #[test]
    fn the_first_source_in_order_answers() {
        let first = source("first", "ads.example.com\n", Exceptions::Source);
        let second = source("second", "ads.example.com\n", Exceptions::Source);

        let none = Rules::empty();
        let answer = decide(
            &[(Origin::Baseline, &none)],
            [&first, &second],
            &key("img.ads.example.com"),
        );
        let Decision::Blocked(hit) = answer else {
            panic!("{answer:?}");
        };
        assert_eq!(hit.origin.list().map(SourceId::as_str), Some("first"));
        assert_eq!(hit.rule(), "*.ads.example.com");
    }

    /// A name nobody listed is unlisted, over every source.
    #[test]
    fn a_name_nobody_listed_is_unlisted() {
        let ads = source("ads", "ads.example.com\n", Exceptions::Source);
        let malware = source("malware", "bad.example.net\n", Exceptions::Source);
        assert_eq!(
            decide(
                &[(Origin::Baseline, &Rules::empty())],
                [&ads, &malware],
                &key("example.org")
            ),
            Decision::Unlisted
        );
    }

    fn listed(id: &str, block: &[&str], allow: &[&str], scope: Exceptions) -> Compiled {
        let rules = manual(block, allow);
        Compiled {
            id: SourceId::new(id).expect("an id"),
            counts: Counts::default(),
            rules,
            scope,
            inputs: Checksum::default(),
        }
    }

    /// Each entry as a row of the table in `05-blocking-and-clients.md`.
    fn table(found: &[Match<'_>]) -> Vec<(Action, Option<String>, String, Effect)> {
        found
            .iter()
            .map(|each| {
                let list = each.hit.origin.list().map(|id| String::from(id.as_str()));
                (each.action, list, each.hit.rule(), each.effect)
            })
            .collect()
    }

    /// The scoped example of `05-blocking-and-clients.md`: source A allows and blocks the name
    /// with source scope, and source B blocks it. B decides, A's pair cancels itself, and a
    /// block of a source read after B is unused. The control makes A's exceptions global, and
    /// then A's allow decides.
    #[test]
    fn a_scoped_exception_is_named_in_the_matches() {
        let name = "clicks.example.com";
        let rule = String::from("*.clicks.example.com");
        let none = Rules::empty();
        let b = listed("b", &[name], &[], Exceptions::Source);
        let c = listed("c", &[name], &[], Exceptions::Source);
        let row =
            |action, list: &str, effect| (action, Some(String::from(list)), rule.clone(), effect);

        let a = listed("a", &[name], &[name], Exceptions::Source);
        let found = matches(&[(Origin::Baseline, &none)], [&a, &b, &c], &key(name));
        assert_eq!(
            table(&found),
            [
                row(Action::Allow, "a", Effect::Cancels),
                row(Action::Block, "a", Effect::Cancelled),
                row(Action::Block, "b", Effect::Decides),
                row(Action::Block, "c", Effect::Unused),
            ]
        );

        let a = listed("a", &[name], &[name], Exceptions::Global);
        let found = matches(&[(Origin::Baseline, &none)], [&a, &b, &c], &key(name));
        assert_eq!(
            table(&found),
            [
                row(Action::Allow, "a", Effect::Decides),
                row(Action::Block, "a", Effect::Cancelled),
                row(Action::Block, "b", Effect::Unused),
                row(Action::Block, "c", Effect::Unused),
            ]
        );
    }

    /// Where a tier allows the name, its allow decides and every block that no allow of its
    /// own source cancels is unused, the block of a tier among them.
    #[test]
    fn a_tier_allow_leaves_every_block_unused() {
        let name = "clicks.example.com";
        let group = manual(&[], &[name]);
        let baseline = manual(&[name], &[]);
        let a = listed("a", &[name], &[], Exceptions::Source);

        let found = matches(
            &[(Origin::Group, &group), (Origin::Baseline, &baseline)],
            [&a],
            &key(name),
        );
        let effects: Vec<_> = found
            .iter()
            .map(|each| (each.action, each.effect))
            .collect();
        assert_eq!(
            effects,
            [
                (Action::Allow, Effect::Decides),
                (Action::Block, Effect::Unused),
                (Action::Block, Effect::Unused),
            ]
        );
        assert_eq!(found[0].hit.origin, Origin::Group);
    }

    /// A generator of the property test, xorshift, so each seed gives one run.
    struct Draws(u64);

    impl Draws {
        fn below(&mut self, bound: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % bound
        }
    }

    /// The names of the property test: a chain of ancestors, so exact and subtree rules of
    /// one set cover one key, and a name apart from the chain.
    const DRAWN: [&str; 4] = [
        "example.com",
        "ads.example.com",
        "img.ads.example.com",
        "example.net",
    ];

    /// A set of rules: each name of `DRAWN` blocked, allowed, both or neither, each rule exact
    /// or over its subtree.
    fn drawn_rules(draws: &mut Draws) -> Rules {
        let mut compiler = Compiler::new(Reading::default());
        for text in DRAWN {
            let name = || Name::new(text.as_bytes()).expect("a name");
            if draws.below(4) == 0 {
                let subtree = draws.below(2) == 0;
                compiler
                    .add(Line::Block {
                        name: name(),
                        subtree,
                    })
                    .expect("room for it");
            }
            if draws.below(5) == 0 {
                let subtree = draws.below(2) == 0;
                compiler
                    .add(Line::Allow {
                        name: name(),
                        subtree,
                    })
                    .expect("room for it");
            }
        }
        compiler.finish().0
    }

    /// For random tiers, sources, scopes and names, the entries are what each set answers, in
    /// the order of the walk. The entry that decides is the hit of `decide`, and there is one
    /// exactly where `decide` answers a hit. Every other entry has the effect of the first row
    /// of the table that holds for it. Each kind of answer and each effect turns up, so the
    /// draws reach every rule.
    #[test]
    fn the_entry_that_decides_is_the_hit_of_decide() {
        let ids: Vec<SourceId> = ["a", "b", "c"]
            .map(|id| SourceId::new(id).expect("an id"))
            .into();
        let mut seen = std::collections::HashSet::new();
        for seed in 1..=4000_u64 {
            let mut draws = Draws(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let tiers: Vec<Rules> = (0..draws.below(3))
                .map(|_| drawn_rules(&mut draws))
                .collect();
            let entries: Vec<(Origin<'_>, &Rules)> = tiers
                .iter()
                .zip([Origin::Group, Origin::Baseline])
                .map(|(rules, origin)| (origin, rules))
                .collect();
            let sources: Vec<Compiled> = ids[..draws.below(4) as usize]
                .iter()
                .map(|id| Compiled {
                    id: id.clone(),
                    rules: drawn_rules(&mut draws),
                    scope: match draws.below(3) {
                        0 => Exceptions::Global,
                        _ => Exceptions::Source,
                    },
                    counts: Counts::default(),
                    inputs: Checksum::default(),
                })
                .collect();
            let key = key(match draws.below(5) {
                4 => "x.img.ads.example.com",
                at => DRAWN[at as usize],
            });

            let decision = decide(&entries, &sources, &key);
            let found = matches(&entries, &sources, &key);
            let hit = match decision {
                Decision::Allowed(hit) => Some((Action::Allow, hit)),
                Decision::Blocked(hit) => Some((Action::Block, hit)),
                Decision::Unlisted => None,
            };

            // The walk, from each set on its own: the allow of each tier, the block of each
            // tier, then the allow and the block of each source. Its origins are apart, so this
            // also holds at most one allow and one block for each origin.
            let tier_allows = entries
                .iter()
                .map(|(origin, tier)| (Action::Allow, tier.allows(*origin, &key)));
            let tier_blocks = entries
                .iter()
                .map(|(origin, tier)| (Action::Block, tier.blocks(*origin, &key)));
            let each_source = sources.iter().flat_map(|source| {
                [
                    (Action::Allow, source.allows(&key)),
                    (Action::Block, source.blocks(&key)),
                ]
            });
            let walk: Vec<_> = tier_allows
                .chain(tier_blocks)
                .chain(each_source)
                .filter_map(|(action, hit)| Some((action, hit?)))
                .collect();
            let listed: Vec<_> = found.iter().map(|each| (each.action, each.hit)).collect();
            assert_eq!(listed, walk, "seed {seed}");

            // The effect of each entry, by the first row of the table that holds for it.
            let holds = |action, origin| {
                found
                    .iter()
                    .any(|other| other.action == action && other.hit.origin == origin)
            };
            for each in &found {
                let expected = if hit == Some((each.action, each.hit)) {
                    Effect::Decides
                } else if matches!(each.hit.origin, Origin::Source(_))
                    && holds(Action::Allow, each.hit.origin)
                    && holds(Action::Block, each.hit.origin)
                {
                    match each.action {
                        Action::Block => Effect::Cancelled,
                        Action::Allow => Effect::Cancels,
                    }
                } else {
                    Effect::Unused
                };
                assert_eq!(each.effect, expected, "seed {seed}: {found:?}");
            }
            let deciding = found
                .iter()
                .filter(|each| each.effect == Effect::Decides)
                .count();
            assert_eq!(
                deciding,
                usize::from(hit.is_some()),
                "seed {seed}: {found:?}"
            );
            seen.insert(format!("{:?}", std::mem::discriminant(&decision)));
            seen.extend(found.iter().map(|each| format!("{:?}", each.effect)));
        }
        assert_eq!(seen.len(), 3 + 4, "{seen:?}");
    }

    /// The message a caller shows names the text it refused.
    #[test]
    fn a_refusal_carries_the_text_it_is_about() {
        let problem = BlocklistError::name(b"ads..example.com").expect_err("not a name");
        let said = problem.to_string();
        assert!(said.contains("ads..example.com"), "{said}");
        assert!(said.contains("empty label"), "{said}");

        let problem = BlocklistError::source_id("../../etc").expect_err("not an id");
        let said = problem.to_string();
        assert!(said.contains("../../etc"), "{said}");
    }
}
