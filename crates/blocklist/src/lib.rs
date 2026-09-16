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
//! use blocklist::{Compiler, Decision, Key, Name, Reading};
//!
//! let mut compiler = Compiler::new(Reading::default());
//! compiler.read_body(b"# a list\n0.0.0.0 ads.example.com\n").unwrap();
//! let (rules, counts) = compiler.finish();
//!
//! assert_eq!(counts.rules, 1);
//! let key = Key::new([b"img".as_slice(), b"ads", b"example", b"com"]).unwrap();
//! assert!(matches!(rules.decide(&key), Decision::Blocked(_)));
//!
//! let elsewhere = Key::from(&Name::new(b"adsnot.example.com").unwrap());
//! assert_eq!(rules.decide(&elsewhere), Decision::Unlisted);
//! ```
//!
//! See `docs/04-blocking-and-first-deploy/01-blocklist-engine.md`.

pub mod artifact;
mod compile;
pub mod gate;
pub mod header;
mod line;
mod name;
pub mod record;
mod set;
pub mod telemetry;

pub use compile::{
    Checksum, Compiled, Compiler, Counts, Decision, Exceptions, IdProblem, Matched, READER_VERSION,
    Rules, SourceId, SourceKey, Sources,
};
pub use line::{Format, Invalid, Line, MAX_LINE, Reading, read_each, read_line};
pub use name::{Key, Labels, Name, NameProblem, labels, text_of};
pub use set::Names;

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

/// What one rule set and its sources say about one name.
///
/// The order is the one `01-blocklist-engine.md` sets, over one tier of entries and its
/// sources:
///
/// 1. Every allow rule that is not scoped to one source: the tier's own, and any source
///    whose exceptions are global. A hit here ends the test.
/// 2. The tier's own block rules, and then each source in the order the configuration names
///    them. A source answers for itself, so its own allow rules cancel its own block rules
///    and nothing else.
///
/// So a name blocked by a malware list and allowed by an advertising list is still blocked,
/// and a name allowed by the tier is answered whatever any list says.
///
/// This is one tier. `06-client-groups.md` runs a group tier and a baseline tier, and puts
/// the disable switch, the bypass list and the patterns of `07-regex-rules.md` around them.
/// A group allow beats a baseline block, which this cannot express with one `manual` set, so
/// that composition calls the primitives (`Rules::allows`, `Rules::blocks`, `Compiled`)
/// rather than this function. This is here for a single tier: the pipeline blocking test and
/// the benchmark.
pub fn decide<'a>(
    manual: &'a Rules,
    sources: impl IntoIterator<Item = &'a Compiled>,
    key: &Key,
) -> Decision<'a> {
    if let Some(hit) = manual.allows(key) {
        return Decision::Allowed(hit);
    }

    // The first block found, kept while the walk goes on. A global allow in a later source
    // cancels it, so this cannot answer until every source has been asked.
    let mut blocked = manual.blocks(key);
    for source in sources {
        if source.scope == Exceptions::Global
            && let Some(hit) = source.allows(key)
        {
            return Decision::Allowed(hit);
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

        let answer = decide(&rules, [&malware], &key("clicks.example.com"));
        let Decision::Allowed(hit) = answer else {
            panic!("{answer:?}");
        };
        assert_eq!(hit.id, None, "the operator's own entry names no source");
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
        let answer = decide(&none, [&ads, &malware], &key("clicks.example.com"));
        let Decision::Blocked(hit) = answer else {
            panic!("{answer:?}");
        };
        assert_eq!(hit.id.map(SourceId::as_str), Some("malware"));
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
        let answer = decide(&none, [&malware, &trusted], &key("clicks.example.com"));
        let Decision::Allowed(hit) = answer else {
            panic!("{answer:?}");
        };
        assert_eq!(hit.id.map(SourceId::as_str), Some("trusted"));
    }

    /// The first source that names the rule is the one reported, because that is the order
    /// the configuration set.
    #[test]
    fn the_first_source_in_order_answers() {
        let first = source("first", "ads.example.com\n", Exceptions::Source);
        let second = source("second", "ads.example.com\n", Exceptions::Source);

        let none = Rules::empty();
        let answer = decide(&none, [&first, &second], &key("img.ads.example.com"));
        let Decision::Blocked(hit) = answer else {
            panic!("{answer:?}");
        };
        assert_eq!(hit.id.map(SourceId::as_str), Some("first"));
        assert_eq!(hit.rule(), "*.ads.example.com");
    }

    /// A name nobody listed is unlisted, over every source.
    #[test]
    fn a_name_nobody_listed_is_unlisted() {
        let ads = source("ads", "ads.example.com\n", Exceptions::Source);
        let malware = source("malware", "bad.example.net\n", Exceptions::Source);
        assert_eq!(
            decide(&Rules::empty(), [&ads, &malware], &key("example.org")),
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
