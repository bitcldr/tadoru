//! Whether a body that arrived is worth serving.
//!
//! Six gates, each with its numbers, from `04-blocking-and-first-deploy/02-atomic-list-compilation.md`.
//! What they exist for is the failure nothing else notices: a source that answers with a
//! maintenance page, a list that lost most of its names overnight, a download a proxy cut short.
//! Each of those compiles into a set that blocks less than it should, and a name that is not in a
//! set is a name this server forwards. Nobody finds out until the advertising comes back.
//!
//! A function of its arguments and nothing else, so every gate is a unit test with no filesystem
//! and no server.
//!
//! A refused source keeps the content it had. That is the point of gating after the compile and
//! before the swap: what is refused is a new version, never the source.

use crate::Action;
use crate::compile::{Compiled, Counts, Rules};

/// What a source is allowed to be.
///
/// The defaults are the ones the design argues for. Every one of them is a number an operator can
/// set per source as well, because a publisher who lists forty names is real and their floor is
/// their own business.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most decoded bytes a body may hold.
    pub bytes: u64,
    /// The most of a body's candidate lines that may be unreadable, as a percentage.
    pub invalid_percent: u32,
    /// The fewest unique rules of the action of the source a body may compile to: block rules for
    /// a block source, allow rules for an allow source.
    pub rules: u32,
    /// The fewest of the rules it had before that a new body must still hold, as a percentage.
    pub share_percent: u32,
    /// The most bytes a compiled set may take.
    pub compiled_bytes: usize,
    /// How far below the count a publisher declares a body may read, as a percentage.
    pub drift_percent: u32,
}

impl Limits {
    /// The most decoded bytes one source may hold.
    ///
    /// The biggest list on offer is HaGeZi's threat feed at about 46 megabytes of text, so this is
    /// room for it and a bound on what a source can ask this machine to hold.
    pub const BYTES: u64 = 64 * 1024 * 1024;

    /// The most of a body's candidate lines that may be invalid, as a percentage.
    ///
    /// An HTML error page from a proxy reads as thousands of invalid lines.
    pub const INVALID_PERCENT: u32 = 20;

    /// The fewest rules a published source may compile to.
    ///
    /// An empty body, or a maintenance page, compiles into a set that blocks nothing and says
    /// nothing.
    pub const RULES: u32 = 100;

    /// The fewest rules a file in the config root may compile to.
    ///
    /// A file there is a list the operator wrote, and three names they typed are three names they
    /// meant. What a local file does do is get truncated, so zero rules is still refused. Found by
    /// running the server against a file of one name.
    pub const RULES_FROM_A_FILE: u32 = 1;

    /// The fewest of the previous rules a new body must still hold, as a percentage.
    ///
    /// A list that lost half its names overnight is a broken publisher rather than an edit.
    pub const SHARE_PERCENT: u32 = 50;

    /// The most bytes a compiled set may take.
    ///
    /// At the 23.1 bytes per name measured in `01-blocklist-engine.md`, the 2.4 million entry feed
    /// compiles to about 55 megabytes. So this holds it with room, and the offsets are `u32`.
    pub const COMPILED_BYTES: usize = 256 * 1024 * 1024;

    /// How far below a declared count a body may read, as a percentage.
    ///
    /// Our reader drops names the publisher counted, so a small difference is ordinary. A body cut
    /// short by a proxy or a full disk is the case this catches, and it passes every other gate.
    pub const DRIFT_PERCENT: u32 = 5;

    /// The most decoded bytes an operator may allow one source to hold.
    ///
    /// Twice the default, which is twice the biggest list published. It is also what `store` reads a
    /// stored body back at, because a body this server wrote and then would not read is a source
    /// that refetches at every start and says nothing about why. Found by review of a ceiling set
    /// without that number in mind.
    pub const BYTES_CEILING: u64 = 2 * Self::BYTES;

    /// The most bytes an operator may allow one compiled set to take.
    ///
    /// The artifact reader reads a quarter more than this and no further
    /// (`crate::artifact::MAX_BYTES`), and the artifact holds the compiled set. So a set past this
    /// is one this build writes and then cannot read, which costs a fetch of that source at every
    /// start. The number is derived from the reader's own bound rather than written twice.
    ///
    /// It is the default as well, so this setting lowers the limit rather than raising it. Lowering
    /// is what a small machine wants, and raising it wants a bigger artifact reader first.
    pub const COMPILED_BYTES_CEILING: usize = (crate::artifact::MAX_BYTES as usize) * 4 / 5;

    /// The most rules an operator may ask a floor for.
    ///
    /// The biggest list published holds about 2.4 million names, so a floor past ten million is a
    /// gate nothing passes.
    pub const RULES_CEILING: u32 = 10_000_000;

    /// The fewest bytes an operator may allow, for either byte limit.
    ///
    /// A limit of no bytes is a source that can never arrive. A kilobyte is the smallest list
    /// anybody means.
    pub const BYTES_FLOOR: u64 = 1024;

    /// The limits for a published list.
    #[must_use]
    pub fn published() -> Self {
        Self {
            bytes: Self::BYTES,
            invalid_percent: Self::INVALID_PERCENT,
            rules: Self::RULES,
            share_percent: Self::SHARE_PERCENT,
            compiled_bytes: Self::COMPILED_BYTES,
            drift_percent: Self::DRIFT_PERCENT,
        }
    }

    /// The limits for a body an operator accepted, which is the four content gates turned off.
    ///
    /// An operator who says "serve this one" has read the numbers the gate refused it with, so
    /// asking those questions again would refuse what they answered. The two byte limits stay: they
    /// are what this machine can hold and read back, and no answer to a question about content
    /// changes that. The body is also held to the checksum the record named, so what gets published
    /// is the body they looked at rather than whatever the publisher serves next
    /// (`04-blocking-and-first-deploy/02-atomic-list-compilation.md`).
    #[must_use]
    pub fn accepted(self) -> Self {
        Self {
            invalid_percent: 100,
            rules: 0,
            share_percent: 0,
            drift_percent: 100,
            ..self
        }
    }

    /// The limits for a file in the config root, which differ only in the floor.
    #[must_use]
    pub fn from_a_file() -> Self {
        Self {
            rules: Self::RULES_FROM_A_FILE,
            ..Self::published()
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::published()
    }
}

/// Why a compiled set was not made current.
///
/// Every one carries its numbers, so a log line and an API field say "3 rules, and the floor is
/// 100" rather than "refused".
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, serde::Serialize, serde::Deserialize)]
// Kebab-case, because `attempts.toml` is a file a person reads and `not-a-list` is a phrase where
// `notalist` is a puzzle.
#[serde(rename_all = "kebab-case", tag = "gate")]
pub enum Refusal {
    /// The decoded body is bigger than a source may be, and this server read the whole of it.
    ///
    /// A body already on disk, or a file in the config root, whose size is known exactly.
    #[error("its body is {bytes} bytes decoded, and one source holds {limit}")]
    TooLarge { bytes: u64, limit: u64 },

    /// The read stopped because the body passed the limit while it was arriving.
    ///
    /// A different answer from `TooLarge`, and not because of where it came from. Nobody here knows
    /// how big the body is: the read stopped, so `read` is how much arrived rather than the size of
    /// the thing. A refusal that reported it as the size would name a number the publisher's file
    /// does not have, and a compressed body can be far bigger than the bytes that arrived. Nothing
    /// carries a checksum or a declared expiry either, because neither exists for half a body. Found
    /// by review.
    #[error("its body passed the {limit} bytes one source holds, and this read {read} of it")]
    TooLargeToRead { read: u64, limit: u64 },

    /// Too many of its lines are not names, which is what an error page reads as.
    #[error(
        "{invalid} of its {candidates} rule lines are not names, and a list is allowed \
         {limit} percent"
    )]
    NotAList {
        invalid: u32,
        candidates: u32,
        limit: u32,
    },

    /// It holds fewer rules of its action than a list of this kind may.
    ///
    /// `action` is absent from a record of a block source, so a record of today reads back as one,
    /// and a block source writes the bytes it wrote before a source could allow.
    #[error(
        "it holds {rules} {} rules, and the fewest this source is allowed is {floor}",
        .action.word()
    )]
    TooFew {
        rules: u32,
        floor: u32,
        #[serde(default = "block", skip_serializing_if = "blocks")]
        action: Action,
    },

    /// It lost too many of the rules it had before.
    #[error(
        "it holds {retained} of the {before} rules it had, which is {kept} percent, and the \
         least this source may keep is {share} percent"
    )]
    Shrank {
        /// How many rules the new body holds.
        rules: u32,
        /// How many the current set holds.
        before: u32,
        /// How many of those the new body still holds.
        retained: u32,
        /// That as a percentage of `before`.
        kept: u32,
        /// The percentage this source has to keep.
        share: u32,
    },

    /// The body that arrived is not the body an operator accepted.
    ///
    /// An accept names one body, by the checksum the record carries. A publisher who changes their
    /// file between the operator reading the number and this server fetching it gets the ordinary
    /// gates rather than a pass into the set: what was accepted was that body and not that address.
    #[error(
        "the body accepted was {asked} and the body that arrived is {arrived}, so it is a body \
         nobody has looked at"
    )]
    Changed {
        asked: crate::Checksum,
        arrived: crate::Checksum,
    },

    /// The compiled set is bigger than one may be.
    #[error("it compiles to {bytes} bytes, and one set is allowed {limit}")]
    TooBig { bytes: usize, limit: usize },

    /// It reads as fewer rules than the publisher declared, by more than the drift allows.
    #[error(
        "the publisher declares {declared} entries and this read {rules} rules, which is \
         {short} percent short, and {limit} percent is allowed"
    )]
    Drifted {
        declared: u32,
        rules: u32,
        /// How far below the declared count this is, as a percentage.
        short: u32,
        limit: u32,
    },
}

/// The cheap gates: what the counts alone say about a body.
///
/// These run before the compile, so an HTML error page never reaches a sort. Running them after
/// the compile paid for the sort of every body that was never going to be used.
pub fn readable(counts: &Counts, bytes: u64, limits: &Limits) -> Result<(), Refusal> {
    if bytes > limits.bytes {
        return Err(Refusal::TooLarge {
            bytes,
            limit: limits.bytes,
        });
    }
    // A body with no candidate lines divides by nothing, so the share is skipped and the floor
    // below refuses it for holding no rules.
    if counts.candidates == 0 {
        return Ok(());
    }
    // Multiplied rather than divided. `21 * 100 / 101` is 20, so a fifth and a bit passed a gate
    // set at a fifth. Found by review.
    if u64::from(counts.invalid) * 100
        > u64::from(counts.candidates) * u64::from(limits.invalid_percent)
    {
        return Err(Refusal::NotAList {
            invalid: counts.invalid,
            candidates: counts.candidates,
            limit: limits.invalid_percent,
        });
    }
    Ok(())
}

/// Whether a set already on disk is one this configuration would still serve.
///
/// The gates a stored artifact can be held to, which is every content gate except the continuity
/// share: there is nothing serving to compare it with at a start, and the numbers it needs are the
/// ones the artifact carries. What it is for is a limit an operator lowered while the server was
/// stopped, and a pass that published under a revision that is over: without it, an artifact gated
/// under looser numbers keeps being served, and a 304 keeps it there. Found by review.
///
/// The decoded size of the body is not checked, because the artifact does not record it. The read
/// that loads the artifact is bounded on its own (`crate::artifact::MAX_BYTES`).
///
/// `action` is the action of the source as the configuration names it, as for `admissible`.
pub fn admissible_stored(
    counts: &Counts,
    compiled: &Compiled,
    action: Action,
    declared: Option<u32>,
    limits: &Limits,
) -> Result<(), Refusal> {
    // Zero bytes rather than the body's size, which nothing here knows. The size gate compares
    // greater-than, so zero passes it and every other gate runs.
    admissible(counts, compiled, action, None, declared, 0, limits)
}

/// Every gate, over what a read produced and what is current.
///
/// `current` is the set this source is serving now, and `None` on the first pass of a fresh state
/// root. Without that the continuity gate would refuse every first fetch.
///
/// `declared` is the count the publisher wrote in the body's own header, where it wrote one.
///
/// `action` is the action of the source, which the floor counts the rules of. It comes from the
/// configuration, as the scope does, because the compiled set does not carry it: the fingerprint
/// is what says the set was compiled under the action that a revision names.
pub fn admissible(
    counts: &Counts,
    compiled: &Compiled,
    action: Action,
    current: Option<&Rules>,
    declared: Option<u32>,
    bytes: u64,
    limits: &Limits,
) -> Result<(), Refusal> {
    readable(counts, bytes, limits)?;

    // The floor counts the unique rules of the action. For a block source that is its **block**
    // rules: a block source of nothing but allow rules blocks nothing, and counting every rule let
    // one pass. Found by review. An allow source has no block rule, so it counts its allow rules
    // (`11-console-parity/02-allow-and-block-lists.md`).
    let rules = u32::try_from(compiled.rules.rules_of(action)).unwrap_or(u32::MAX);
    if rules < limits.rules {
        return Err(Refusal::TooFew {
            rules,
            floor: limits.rules,
            action,
        });
    }

    let bytes_now = compiled.rules.bytes();
    if bytes_now > limits.compiled_bytes {
        return Err(Refusal::TooBig {
            bytes: bytes_now,
            limit: limits.compiled_bytes,
        });
    }

    // The declared count, against the **candidate** lines rather than the rules. A candidate is
    // everything the reader was meant to make a rule of, so this measures how much of the file
    // arrived. Comparing the rules instead punishes a publisher for their own duplicates: a body
    // of 1000 entries where 60 are repeats reads as 940 rules, which is six percent short of a
    // count that is perfectly honest. It would also refuse a list for the exceptions in it once
    // `03-abp-syntax.md` reads them, because an exception is an entry the publisher counted.
    // Truncation, which is what this gate is for, takes lines away and so takes candidates away.
    // Found by review.
    //
    // It assumes a publisher counts names. Both this crate is built against do, one per line. A
    // publisher who counted lines while writing several names per line would read as more than
    // they declared, which is not a refusal.
    let read = counts.candidates;
    if let Some(declared) = declared.filter(|declared| *declared > 0)
        && read < declared
    {
        let missing = declared.saturating_sub(read);
        // Multiplied rather than divided, the same way the invalid share is. `95` of `101` is 5.94
        // percent short, and integer division calls that 5 and lets it through. Found by review.
        let over = u64::from(missing) * 100 > u64::from(declared) * u64::from(limits.drift_percent);
        if over {
            return Err(Refusal::Drifted {
                declared,
                rules: read,
                short: percent(missing, declared),
                limit: limits.drift_percent,
            });
        }
    }

    // The continuity gate, which compares the **rules** rather than the count. A rule is its shape
    // and its name together, so an exact rule and a subtree rule for one name are two rules. A
    // count comparison passes a body that replaced every name with a different name, which is what
    // a hijacked source looks like, and one that turned every subtree rule into an exact one, which
    // blocks far less while counting the same. Found by review.
    if let Some(current) = current {
        let before = u32::try_from(current.len()).unwrap_or(u32::MAX);
        if before > 0 {
            let retained = u32::try_from(compiled.rules.overlap(current)).unwrap_or(u32::MAX);
            let kept = percent(retained, before);
            // Below the setting, not at it. At exactly half, the list is kept, so a default of 50
            // means "losing more than half is refused".
            if kept < limits.share_percent {
                return Err(Refusal::Shrank {
                    rules,
                    before,
                    retained,
                    kept,
                    share: limits.share_percent,
                });
            }
        }
    }

    Ok(())
}

/// The action of a refusal whose record names none, which is a record of a block source.
fn block() -> Action {
    Action::Block
}

/// Whether a refusal is of a block source, whose record names no action.
fn blocks(action: &Action) -> bool {
    *action == Action::Block
}

/// `part` as a percentage of `whole`, rounded down, without dividing by nothing.
fn percent(part: u32, whole: u32) -> u32 {
    match whole {
        0 => 0,
        whole => u32::try_from(u64::from(part) * 100 / u64::from(whole)).unwrap_or(u32::MAX),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::compile::{Checksum, Compiler, Exceptions, SourceId};
    use crate::line::Reading;
    use crate::{Line, Name};

    /// Counts as a body of this shape produces them.
    fn counts(lines: u32, candidates: u32, rules: u32, invalid: u32) -> Counts {
        Counts {
            lines,
            candidates,
            rules,
            duplicates: 0,
            ignored: lines.saturating_sub(candidates),
            unsupported: 0,
            invalid,
            ..Counts::default()
        }
    }

    /// A compiled set of these names, blocked as subtrees.
    fn compiled(names: &[String]) -> Compiled {
        let mut compiler = Compiler::new(Reading::default());
        for name in names {
            compiler
                .add(Line::Block {
                    name: Name::new(name.as_bytes()).unwrap(),
                    subtree: true,
                })
                .unwrap();
        }
        let (rules, counts) = compiler.finish();
        Compiled {
            id: SourceId::new("ours").unwrap(),
            rules,
            scope: Exceptions::Source,
            counts,
            inputs: Checksum::default(),
        }
    }

    /// `count` generated names, starting at `from`.
    fn names(from: usize, count: usize) -> Vec<String> {
        (from..from + count)
            .map(|at| format!("n{at}.example.com"))
            .collect()
    }

    /// A real list passes every gate.
    #[test]
    fn a_real_list_passes() {
        let set = compiled(&names(0, 200));
        let counts = counts(223_233, 223_220, 200, 0);
        assert_eq!(
            admissible(
                &counts,
                &set,
                Action::Block,
                None,
                Some(200),
                40 * 1024 * 1024,
                &Limits::published()
            ),
            Ok(())
        );
    }

    /// A body past the byte limit is refused before anything is read.
    #[test]
    fn a_body_too_large_is_refused_with_both_numbers() {
        let limits = Limits::published();
        let refused = readable(&counts(10, 10, 10, 0), limits.bytes + 1, &limits)
            .expect_err("past the limit");
        assert_eq!(
            refused,
            Refusal::TooLarge {
                bytes: limits.bytes + 1,
                limit: limits.bytes
            }
        );
        assert!(refused.to_string().contains(&limits.bytes.to_string()));
    }

    /// An error page reads as invalid lines, and the share is what says so.
    #[test]
    fn a_body_that_is_not_a_list_is_refused() {
        let limits = Limits::published();
        let refused =
            readable(&counts(1000, 1000, 200, 800), 5000, &limits).expect_err("not a list");
        assert!(matches!(refused, Refusal::NotAList { invalid: 800, .. }));
        assert!(refused.to_string().contains("800"));
        assert!(refused.to_string().contains("20 percent"));

        // And the share is not rounded in the publisher's favour: 21 of 101 is over a fifth.
        let refused = readable(&counts(101, 101, 80, 21), 500, &limits).expect_err("over a fifth");
        assert!(matches!(refused, Refusal::NotAList { .. }));
        // Exactly a fifth is allowed.
        assert_eq!(readable(&counts(100, 100, 80, 20), 500, &limits), Ok(()));
    }

    /// A body of nothing but comments divides by nothing and the floor refuses it.
    #[test]
    fn a_body_of_comments_reaches_the_floor() {
        let set = compiled(&[]);
        let refused = admissible(
            &counts(500, 0, 0, 0),
            &set,
            Action::Block,
            None,
            None,
            5000,
            &Limits::published(),
        )
        .expect_err("no rules at all");
        assert_eq!(
            refused,
            Refusal::TooFew {
                rules: 0,
                floor: Limits::RULES,
                action: Action::Block,
            }
        );
    }

    /// A file source holds as few names as the operator wrote, and zero is still refused.
    #[test]
    fn a_file_holds_as_few_names_as_somebody_typed() {
        let one = compiled(&names(0, 1));
        assert_eq!(
            admissible(
                &counts(1, 1, 1, 0),
                &one,
                Action::Block,
                None,
                None,
                20,
                &Limits::from_a_file()
            ),
            Ok(())
        );

        let none = compiled(&[]);
        assert!(matches!(
            admissible(
                &counts(0, 0, 0, 0),
                &none,
                Action::Block,
                None,
                None,
                0,
                &Limits::from_a_file()
            ),
            Err(Refusal::TooFew { floor: 1, .. })
        ));

        // The same one name is refused for a published list, where a hundred is the floor.
        assert!(matches!(
            admissible(
                &counts(1, 1, 1, 0),
                &one,
                Action::Block,
                None,
                None,
                20,
                &Limits::published()
            ),
            Err(Refusal::TooFew { floor: 100, .. })
        ));
    }

    /// A list that lost more than half its rules is refused, and one that lost half is kept.
    ///
    /// The numbers are 40 and 60 rather than 50, because the gate is about being **below** the
    /// setting and a test at the boundary says nothing about which side it falls on.
    #[test]
    fn a_list_that_lost_too_many_rules_is_refused() {
        let before = compiled(&names(0, 100));
        let limits = Limits::published();

        // 40 of the old names, and 60 new ones. The count is the same and the rules are not.
        let mut mixed = names(0, 40);
        mixed.extend(names(1000, 60));
        let after = compiled(&mixed);
        let refused = admissible(
            &counts(100, 100, 100, 0),
            &after,
            Action::Block,
            Some(&before.rules),
            None,
            5000,
            &limits,
        )
        .expect_err("it kept 40 percent");
        let Refusal::Shrank {
            retained,
            before: was,
            kept,
            ..
        } = refused
        else {
            panic!("{refused:?}");
        };
        assert_eq!((retained, was, kept), (40, 100, 40));
        assert!(refused.to_string().contains("40 percent"), "{refused}");

        // 60 of the old names is above the setting, so it is kept.
        let mut mostly = names(0, 60);
        mostly.extend(names(1000, 40));
        let after = compiled(&mostly);
        assert_eq!(
            admissible(
                &counts(100, 100, 100, 0),
                &after,
                Action::Block,
                Some(&before.rules),
                None,
                5000,
                &limits
            ),
            Ok(())
        );
    }

    /// The continuity gate compares rules, so a body that replaced every name is refused.
    ///
    /// A count comparison passes this, and it is what a hijacked or misconfigured source looks
    /// like: the same number of names, none of them the ones it had.
    #[test]
    fn a_list_whose_names_all_changed_is_refused() {
        let before = compiled(&names(0, 200));
        let after = compiled(&names(1000, 200));
        let refused = admissible(
            &counts(200, 200, 200, 0),
            &after,
            Action::Block,
            Some(&before.rules),
            None,
            5000,
            &Limits::published(),
        )
        .expect_err("nothing was retained");
        assert!(
            matches!(
                refused,
                Refusal::Shrank {
                    retained: 0,
                    kept: 0,
                    ..
                }
            ),
            "{refused:?}"
        );
    }

    /// A body that turned every subtree rule into an exact one is refused.
    ///
    /// The names are the same and the count is the same. What changed is what each rule covers,
    /// which is most of what a blocklist does.
    #[test]
    fn a_list_that_narrowed_every_rule_is_refused() {
        let held = names(0, 200);
        let before = compiled(&held);

        let mut compiler = Compiler::new(Reading::default());
        for name in &held {
            compiler
                .add(Line::Block {
                    name: Name::new(name.as_bytes()).unwrap(),
                    subtree: false,
                })
                .unwrap();
        }
        let (rules, counts_now) = compiler.finish();
        let after = Compiled {
            id: SourceId::new("ours").unwrap(),
            rules,
            scope: Exceptions::Source,
            counts: counts_now,
            inputs: Checksum::default(),
        };

        let refused = admissible(
            &counts(200, 200, 200, 0),
            &after,
            Action::Block,
            Some(&before.rules),
            None,
            5000,
            &Limits::published(),
        )
        .expect_err("every rule narrowed");
        assert!(
            matches!(refused, Refusal::Shrank { retained: 0, .. }),
            "{refused:?}"
        );
    }

    /// The first pass of a fresh state root has nothing to compare against.
    #[test]
    fn a_first_pass_is_not_held_to_a_share_of_nothing() {
        let set = compiled(&names(0, 200));
        assert_eq!(
            admissible(
                &counts(200, 200, 200, 0),
                &set,
                Action::Block,
                None,
                None,
                5000,
                &Limits::published()
            ),
            Ok(())
        );
        // And an empty current set is the same case: there is nothing to have lost.
        let empty = compiled(&[]);
        assert_eq!(
            admissible(
                &counts(200, 200, 200, 0),
                &set,
                Action::Block,
                Some(&empty.rules),
                None,
                5000,
                &Limits::published()
            ),
            Ok(())
        );
    }

    /// A list whose entries include exceptions is measured against all of them.
    ///
    /// A publisher counts entries, and an entry can be an exception. Comparing the declared count
    /// against the block rules alone would refuse such a list for the exceptions in it. Nothing a
    /// source ships today compiles to an allow rule, so this is the gate holding its shape for
    /// `03-abp-syntax.md` rather than a case in front of us. Found by review.
    #[test]
    fn a_declared_count_is_measured_against_every_rule() {
        let mut compiler = Compiler::new(Reading::default());
        for name in names(0, 150) {
            compiler
                .add(Line::Block {
                    name: Name::new(name.as_bytes()).unwrap(),
                    subtree: true,
                })
                .unwrap();
        }
        for name in names(500, 50) {
            compiler
                .add(Line::Allow {
                    name: Name::new(name.as_bytes()).unwrap(),
                    subtree: true,
                })
                .unwrap();
        }
        let (rules, counts_now) = compiler.finish();
        let set = Compiled {
            id: SourceId::new("ours").unwrap(),
            rules,
            scope: Exceptions::Source,
            counts: counts_now,
            inputs: Checksum::default(),
        };

        // 200 entries: 150 blocks and 50 exceptions. The publisher counted all of them.
        assert_eq!(
            admissible(
                &counts(200, 200, 200, 0),
                &set,
                Action::Block,
                None,
                Some(200),
                5000,
                &Limits::published()
            ),
            Ok(()),
            "the exceptions count towards the declared entries"
        );
    }

    /// A body cut short reads as fewer rules than the publisher declared.
    ///
    /// This is the gate the floor and the continuity gate both pass where the truncation is small.
    #[test]
    fn a_body_short_of_its_declared_count_is_refused() {
        let limits = Limits::published();

        // 900 rules against a declared 1000 is ten percent short.
        let cut = compiled(&names(0, 900));
        let refused = admissible(
            &counts(900, 900, 900, 0),
            &cut,
            Action::Block,
            None,
            Some(1000),
            5000,
            &limits,
        )
        .expect_err("ten percent short");
        assert_eq!(
            refused,
            Refusal::Drifted {
                declared: 1000,
                rules: 900,
                short: 10,
                limit: 5
            }
        );
        assert!(refused.to_string().contains("1000"), "{refused}");

        // Inside the drift is ordinary: our reader drops names a publisher counted.
        let most = compiled(&names(0, 970));
        assert_eq!(
            admissible(
                &counts(970, 970, 970, 0),
                &most,
                Action::Block,
                None,
                Some(1000),
                5000,
                &limits
            ),
            Ok(())
        );

        // More rules than declared is not a refusal at all.
        let more = compiled(&names(0, 1100));
        assert_eq!(
            admissible(
                &counts(1100, 1100, 1100, 0),
                &more,
                Action::Block,
                None,
                Some(1000),
                5000,
                &limits
            ),
            Ok(())
        );

        // A header that declared nothing skips the gate.
        assert_eq!(
            admissible(
                &counts(900, 900, 900, 0),
                &cut,
                Action::Block,
                None,
                None,
                5000,
                &limits
            ),
            Ok(())
        );

        // The share is not rounded in the publisher's favour either. 60 of 1010 missing is 5.94
        // percent, which is more than 5, and integer division called it 5. The numbers are above
        // the floor, so this is the drift gate answering and not that one. Found by review.
        let almost = compiled(&names(0, 950));
        assert!(
            matches!(
                admissible(
                    &counts(950, 950, 950, 0),
                    &almost,
                    Action::Block,
                    None,
                    Some(1010),
                    5000,
                    &limits
                ),
                Err(Refusal::Drifted { .. })
            ),
            "5.94 percent short passed a gate set at 5"
        );
        // And exactly the limit is allowed: 50 of 1000 missing is 5 percent.
        assert_eq!(
            admissible(
                &counts(950, 950, 950, 0),
                &almost,
                Action::Block,
                None,
                Some(1000),
                5000,
                &limits
            ),
            Ok(())
        );
    }

    /// A publisher's own duplicates do not read as a body that lost something.
    ///
    /// A count over the rules punishes a publisher for repeating themselves: 1000 entries with 60
    /// repeats reads as 940 rules, which is six percent short of a count that is honest. The gate
    /// measures the candidate lines instead, which is how much of the file arrived. Found by
    /// review.
    #[test]
    fn a_publishers_own_repeats_are_not_a_body_cut_short() {
        let set = compiled(&names(0, 940));
        assert_eq!(
            admissible(
                &counts(1000, 1000, 940, 0),
                &set,
                Action::Block,
                None,
                Some(1000),
                5000,
                &Limits::published()
            ),
            Ok(()),
            "every line arrived, and sixty of them were repeats"
        );
    }

    /// A compiled set past the byte limit is refused with both numbers.
    #[test]
    fn a_set_too_big_to_hold_is_refused() {
        let set = compiled(&names(0, 200));
        let limits = Limits {
            compiled_bytes: 10,
            ..Limits::published()
        };
        let refused = admissible(
            &counts(200, 200, 200, 0),
            &set,
            Action::Block,
            None,
            None,
            5000,
            &limits,
        )
        .expect_err("past the compiled limit");
        assert!(
            matches!(refused, Refusal::TooBig { limit: 10, .. }),
            "{refused:?}"
        );
    }

    /// A set of these blocks and these allows, compiled with the action given.
    fn compiled_as(action: Action, block: &[String], allow: &[String]) -> Compiled {
        let mut compiler = Compiler::new(Reading {
            action,
            ..Reading::default()
        });
        for (names, line) in [(block, false), (allow, true)] {
            for name in names {
                let name = Name::new(name.as_bytes()).unwrap();
                let read = match line {
                    true => Line::Allow {
                        name,
                        subtree: true,
                    },
                    false => Line::Block {
                        name,
                        subtree: true,
                    },
                };
                compiler.add(read).unwrap();
            }
        }
        let (rules, counts) = compiler.finish();
        Compiled {
            id: SourceId::new("ours").unwrap(),
            rules,
            scope: Exceptions::Global,
            counts,
            inputs: Checksum::default(),
        }
    }

    /// An allow source is held to its allow rules, and the refusal says so in its words. Break: a
    /// floor that counts the block rules of every source, or a `TooFew` that says "block".
    #[test]
    fn the_floor_of_an_allow_source_counts_its_allow_rules() {
        let limits = Limits::from_a_file();
        let none = compiled_as(Action::Allow, &[], &[]);
        let refused = admissible(
            &counts(1, 0, 0, 0),
            &none,
            Action::Allow,
            None,
            None,
            10,
            &limits,
        )
        .expect_err("no rules at all");
        assert_eq!(
            refused,
            Refusal::TooFew {
                rules: 0,
                floor: 1,
                action: Action::Allow,
            }
        );
        assert_eq!(
            refused.to_string(),
            "it holds 0 allow rules, and the fewest this source is allowed is 1"
        );
        // A stored set takes the same floor.
        assert_eq!(
            admissible_stored(&counts(1, 0, 0, 0), &none, Action::Allow, None, &limits),
            Err(refused)
        );

        // Three names to allow pass a floor of one, at a start too. A floor of block rules
        // refused them, because an allow source holds none.
        let three = compiled_as(Action::Allow, &names(0, 2), &names(10, 1));
        let held = counts(3, 3, 3, 0);
        assert_eq!(
            admissible(&held, &three, Action::Allow, None, None, 60, &limits),
            Ok(())
        );
        assert_eq!(
            admissible_stored(&held, &three, Action::Allow, None, &limits),
            Ok(())
        );
    }

    /// Control: a block source of nothing but `@@` lines is held to its block rules, as before, in
    /// the words of before. Break: a floor that counts every rule.
    #[test]
    fn the_floor_of_a_block_source_counts_its_block_rules() {
        let only_allows = compiled_as(Action::Block, &[], &names(0, 3));
        let refused = admissible_stored(
            &counts(3, 3, 3, 0),
            &only_allows,
            Action::Block,
            None,
            &Limits::from_a_file(),
        )
        .expect_err("it blocks nothing");
        assert_eq!(
            refused,
            Refusal::TooFew {
                rules: 0,
                floor: 1,
                action: Action::Block,
            }
        );
        assert_eq!(
            refused.to_string(),
            "it holds 0 block rules, and the fewest this source is allowed is 1"
        );
    }

    /// Control: a block source with `@@` lines gets the numbers of `Shrank` of before. `rules` is
    /// its block rules, and `before` and `retained` are over all four sets. An allow source of the
    /// same names is held to all of them as allow rules. Break: a `Shrank` whose `rules` counts
    /// every rule.
    #[test]
    fn the_continuity_gate_keeps_its_numbers_for_each_action() {
        // The floor of a file, so that 60 block rules pass it and the share answers.
        let limits = Limits::from_a_file();
        for (action, rules) in [(Action::Block, 60), (Action::Allow, 80)] {
            let before = compiled_as(action, &names(0, 100), &names(1000, 100));
            let after = compiled_as(action, &names(0, 60), &names(1000, 20));
            let refused = admissible(
                &counts(80, 80, 80, 0),
                &after,
                action,
                Some(&before.rules),
                None,
                5000,
                &limits,
            )
            .expect_err("it kept 40 percent");
            assert_eq!(
                refused,
                Refusal::Shrank {
                    rules,
                    before: 200,
                    retained: 80,
                    kept: 40,
                    share: 50,
                },
                "{action:?}"
            );
        }
    }

    /// The gates run in the order the design sets, so the cheapest refusal is the one reported.
    #[test]
    fn the_cheapest_refusal_is_the_one_reported() {
        let set = compiled(&[]);
        let limits = Limits::published();
        // A body that is too large and is also not a list and also holds no rules.
        let refused = admissible(
            &counts(1000, 1000, 0, 900),
            &set,
            Action::Block,
            None,
            None,
            limits.bytes + 1,
            &limits,
        )
        .expect_err("three gates at once");
        assert!(
            matches!(refused, Refusal::TooLarge { .. }),
            "the size is the one that costs nothing to check: {refused:?}"
        );
    }
}
