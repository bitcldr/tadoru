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
    Checksum, Compiled, Compiler, Counts, Decision, Exceptions, IdProblem, Matched, Origin,
    READER_VERSION, Rules, SourceId, SourceKey, Sources,
};
pub use line::{Format, Invalid, Line, MAX_LINE, Reading, read_each, read_line};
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
    /// `ariadne blocklist import`.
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
