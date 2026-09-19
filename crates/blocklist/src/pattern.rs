//! Rules that match a name by pattern rather than by name.
//!
//! A pattern is the answer to "block every host that starts with `ads`", which a list of
//! names cannot express. A pattern runs after the sorted sets of `01-blocklist-engine.md` in
//! its own stage, so an allow pattern still decides for a name a block list holds
//! (`04-blocking-and-first-deploy/07-regex-rules.md`).
//!
//! The engine is the `regex` crate, which matches in time linear in the length of the name
//! whatever the pattern. A backtracking engine takes exponential time on a pattern like
//! `(a+)+b`, and a server that compiles a pattern out of a configuration file is then a
//! server one line of TOML stops.
//!
//! Compiling happens while a revision is checked, so a pattern that will not compile is a
//! refused revision rather than a query that fails.

use crate::{BlocklistError, EscapedText};
use ariadne_core::{Blocked, GroupName};
use dns_proto::RecordType;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// The most patterns one revision can hold.
///
/// A homelab writes tens of them. A thousand is a list in the wrong shape, and each one
/// costs at match time for every name no list decided.
pub const MAX_PATTERNS: usize = 200;

/// The most inverted rules one group can hold.
///
/// Each one is a match of its own, because a set answers which patterns matched and an
/// inverted rule fires where its pattern did not. So these are the rules that cost per
/// query, and they are counted apart from the rest.
pub const MAX_INVERTED: usize = 8;

/// The most bytes one pattern can be.
///
/// A longer pattern is generated, and generated rules belong in a list.
pub const MAX_PATTERN_BYTES: usize = 1024;

/// The most query types one rule can name.
///
/// A rule for every type names none, so a long list of types is a rule written the hard way.
/// The bound is what stops a rule from compiling into a set per type: one pattern naming a
/// thousand types is a thousand sets, and the type is a `u16`, so nothing else stops it.
/// Review found that.
pub const MAX_TYPES: usize = 16;

/// The most bytes the program one set compiles to can take.
///
/// The `regex` crate's own builder takes this number and refuses a pattern past it, so what
/// bounds the program is the crate rather than a measurement of ours. Ten megabytes is far
/// above what tens of host patterns build and far below what a machine notices.
pub const SET_BYTES: usize = 10 * 1024 * 1024;

/// What a rule does with the names it matches.
///
/// The two stages of the order in `06-client-groups.md` run separately, so this decides
/// which set a rule compiles into rather than what happens after a match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// The name is blocked, unless the allow half already answered.
    Block,
    /// The name is answered normally, whatever a block rule says.
    Allow,
}

impl Action {
    /// The word a file writes for this action: `block` or `allow`.
    ///
    /// Here rather than in each reader. Two readers that spell one value differently make an
    /// operator compare a file against an answer and find no relation.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Allow => "allow",
        }
    }
}

/// One rule, as the configuration wrote it.
///
/// Typed fields rather than a common blocker's modifiers inside the pattern string. A dialect inside
/// a string is three decisions hidden in one line: the API cannot check them one at a time,
/// and a typo in the middle is a rule that quietly means something else
/// (`07-regex-rules.md`).
///
/// Public fields, because this is the checked form of what a file wrote and every field is
/// already a checked type. The pattern is the exception and it is checked by compiling: a
/// [`Patterns`] that built is a pattern the engine accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegexRule {
    /// Where the file wrote it, counting from zero, which decides which of two matches wins.
    ///
    /// A field rather than a position in a `Vec`. A rule keeps the number the file gave it
    /// after the rules are split across the sets of a group.
    ///
    /// The reader gives each rule the position it read it at, so two rules of one revision
    /// hold two numbers. Nothing here refuses a caller that repeats a number, and then which
    /// of the two wins is the one the sets reach first. It is not identity: what counts the
    /// rules is the count [`Patterns::compile`] took, rather than the numbers it saw. Review
    /// found a count that read two rules sharing a number as one rule.
    pub order: u32,
    /// The expression, matched against the name in lower case with no trailing dot.
    pub pattern: String,
    /// Whether a match blocks the name or allows it.
    pub action: Action,
    /// The query types this rule applies to, or `None` for every type.
    ///
    /// `qtype` is the key the configuration file writes, so the field carries the same word.
    /// One name for one thing, even where the word is short (`06-rust-style.md`).
    ///
    /// An empty list is refused rather than read as every type. A rule that can match nothing
    /// is a rule somebody wrote by mistake.
    pub qtype: Option<Vec<RecordType>>,
    /// Whether the rule fires for the names the pattern does **not** match.
    ///
    /// An inverted block rule blocks the whole internet apart from what the pattern matches.
    /// That is a real policy for one machine in a walled garden, and a disaster by accident,
    /// so nothing here refuses it and `ariadne regex-test` is what shows an operator what it
    /// does (`07-regex-rules.md`).
    pub invert: bool,
    /// What a blocked answer is for this rule, or `None` for the group's answer.
    pub mode: Option<Blocked>,
    /// The groups this rule applies to, or `None` for every group.
    pub groups: Option<Vec<GroupName>>,
    /// Why, where somebody wrote a reason. Nothing reads it.
    pub note: Option<String>,
}

impl RegexRule {
    /// A block rule for every type and every group, which is what one line of a blocker
    /// list is.
    ///
    /// The other fields are what the import and the configuration reader set on top.
    #[must_use]
    pub fn new(order: u32, pattern: String, action: Action) -> Self {
        Self {
            order,
            pattern,
            action,
            qtype: None,
            invert: false,
            mode: None,
            groups: None,
            note: None,
        }
    }

    /// Whether this rule applies to a query of this type.
    ///
    /// True where the rule named no type. A rule that named types applies to those and to
    /// nothing else, including `ANY`: a question for every type is not a question for the
    /// one type the rule names.
    #[must_use]
    pub fn applies_to(&self, qtype: RecordType) -> bool {
        match &self.qtype {
            None => true,
            Some(types) => types.contains(&qtype),
        }
    }

    /// The query types this rule needs a set for, or `None` for every type.
    ///
    /// The set rather than the list the file wrote, because a type named twice is one set. That
    /// is also what [`MAX_TYPES`] counts: a list of seventeen copies of `A` is one type, and an
    /// earlier version read it as seventeen and refused the rule. Review found that.
    fn buckets(&self) -> Option<BTreeSet<RecordType>> {
        self.qtype
            .as_ref()
            .map(|types| types.iter().copied().collect())
    }

    /// Whether this rule applies to this group.
    ///
    /// True where the rule named no group, which is the common case: a pattern is usually
    /// the whole household's policy.
    #[must_use]
    pub fn in_group(&self, group: &GroupName) -> bool {
        match &self.groups {
            None => true,
            Some(groups) => groups.iter().any(|named| named == group),
        }
    }

    /// This rule, as far as one rule can be checked on its own.
    ///
    /// Everything that makes a rule one this server cannot use: an empty pattern, a pattern past
    /// the length limit, an empty list of groups, an empty or oversized list of query types, an
    /// answer on an allow rule, and a pattern the engine refuses. The pattern is checked by
    /// compiling it, which is the only check of a pattern that means anything.
    ///
    /// The configuration reader is the caller. It holds every `[[regex]]` entry to this as it
    /// reads the entry, so a refusal names the file and the entry rather than a group the entry
    /// does not mention. That is once per rule per revision.
    ///
    /// Every check is here rather than half here and half in the reader. A rule the reader never
    /// saw reaches [`Patterns::compile`] from a test and from a later caller, and a check the
    /// reader owned alone let that rule through. Review found two of them. The reader still
    /// refuses an empty pattern and an answer on an allow rule before it builds the rule, because
    /// it can name the key and this cannot.
    ///
    /// [`Patterns::compile`] calls [`Self::check_fields`] and lets the set build check the
    /// pattern, because a set build compiles every pattern it takes anyway.
    pub fn check(&self) -> Result<(), BlocklistError> {
        self.check_fields()?;
        expression(&self.pattern, SET_BYTES).map(|_| ())
    }

    /// The same, without compiling the pattern.
    ///
    /// For [`Patterns::compile`], which reads every rule of a revision and then builds a set out
    /// of the ones its stage takes. The set build compiles each of those patterns, so a compile
    /// here as well is the same work twice: sixty-four groups, two actions and two hundred rules
    /// is up to 25,600 compiles nothing reads. What the set build cannot answer for is a rule the stage
    /// drops, and a rule that names an empty list of groups is dropped by every stage, so the
    /// field checks stay in front of the filter.
    fn check_fields(&self) -> Result<(), BlocklistError> {
        let refuse = |problem| {
            Err(BlocklistError::Pattern {
                pattern: self.pattern.clone(),
                problem,
            })
        };
        if self.pattern.is_empty() {
            return refuse(PatternProblem::Empty);
        }
        if self.action == Action::Allow && self.mode.is_some() {
            return refuse(PatternProblem::AnswerOnAllow);
        }
        if self.pattern.len() > MAX_PATTERN_BYTES {
            return refuse(PatternProblem::TooLong {
                bytes: self.pattern.len(),
                limit: MAX_PATTERN_BYTES,
            });
        }
        if self.groups.as_ref().is_some_and(Vec::is_empty) {
            return refuse(PatternProblem::NoGroups);
        }
        match self.buckets() {
            None => {}
            Some(types) if types.is_empty() => return refuse(PatternProblem::NoTypes),
            Some(types) if types.len() > MAX_TYPES => {
                return refuse(PatternProblem::TooManyTypes {
                    types: types.len(),
                    limit: MAX_TYPES,
                });
            }
            Some(_) => {}
        }
        Ok(())
    }
}

/// What can go wrong turning one pattern into something that matches.
///
/// Carried by [`BlocklistError::Pattern`] with the pattern beside it, the same way a name
/// problem is carried with the text that was not a name. A set of patterns that is too large
/// for the engine is [`BlocklistError::PatternSet`] instead, because that failure belongs to
/// no one pattern.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PatternProblem {
    /// Longer than [`MAX_PATTERN_BYTES`].
    #[error("it is {bytes} bytes long, and the limit is {limit}")]
    TooLong { bytes: usize, limit: usize },

    /// The engine did not accept it. The text names the position it stopped at.
    #[error("the engine refused it: {problem}")]
    NotValid { problem: String },

    /// The engine accepted the syntax and the program it builds is over the limit.
    ///
    /// The limit alone, because the crate reports no size. A pattern this large is a pattern
    /// with a repetition somebody wrote by mistake, such as `(a{1000}){1000}`.
    #[error("the program it builds is over the {limit} byte limit")]
    TooLarge { limit: usize },

    /// The rule named no query type, and an empty list matches nothing.
    #[error("its list of query types is empty, and a rule for every type names none")]
    NoTypes,

    /// The rule named more query types than [`MAX_TYPES`].
    #[error("it names {types} query types, and the limit is {limit}")]
    TooManyTypes { types: usize, limit: usize },

    /// The rule named no group, and an empty list applies to nothing.
    ///
    /// A rule nothing compiles is also a rule nothing checks, so refusing it is what keeps the
    /// pattern of a rule somebody wrote from reaching a revision unread. Review found that.
    #[error("its list of groups is empty, and a rule for every group names none")]
    NoGroups,

    /// The pattern is empty, which the engine accepts and every name matches.
    ///
    /// A rule nobody meant, because it blocks or allows everything. The engine compiles it, so
    /// this is the only thing that stops it. Review found that the type accepted one.
    #[error("it is empty, and an empty pattern matches every name")]
    Empty,

    /// An allow rule carried an answer, and an allow rule answers nothing.
    ///
    /// Refused rather than ignored: a rule that carries a setting nothing reads is a rule an
    /// operator trusts wrongly. Review found that the type accepted one.
    #[error("it is an allow rule with an answer, and an allow rule answers nothing")]
    AnswerOnAllow,
}

/// One `RegexSet` and the rules its indexes mean.
///
/// Every set carries its own rules, because a set answers with indexes into itself. Two sets
/// therefore answer in two index spaces, and comparing a match from one against a match from
/// the other needs both mapped back to rules first.
#[derive(Debug, Clone)]
struct Compiled {
    set: regex::RegexSet,
    rules: Vec<Arc<RegexRule>>,
}

impl Compiled {
    /// An empty set, which is what a group with no patterns of a kind holds.
    fn empty() -> Self {
        Self {
            set: regex::RegexSet::empty(),
            rules: Vec::new(),
        }
    }

    /// One set out of these rules, in the order they arrived.
    ///
    /// The engine's size limit is an argument rather than [`SET_BYTES`], so that a test can
    /// reach the refusal with a pattern somebody writes. Ten megabytes needs a pattern nobody
    /// writes, and a test that builds one tests the pattern rather than the refusal.
    fn build_within(rules: Vec<Arc<RegexRule>>, size_limit: usize) -> Result<Self, BlocklistError> {
        let set = set_within(rules.iter().map(|rule| rule.pattern.as_str()), size_limit)
            .map_err(|error| set_problem(&rules, size_limit, error))?;
        Ok(Self { set, rules })
    }

    /// The matching rule with the lowest order, or `None`.
    fn matched(&self, name: &str) -> Option<&Arc<RegexRule>> {
        self.set
            .matches(name)
            .into_iter()
            .filter_map(|index| self.rules.get(index))
            .min_by_key(|rule| rule.order)
    }
}

/// One inverted rule, with the pattern it fires where it does not match.
///
/// A rule of its own rather than a member of a set. `07-regex-rules.md` sketched a list of
/// rules here, and a rule carries the pattern as text, so matching one needs the compiled
/// expression beside it.
#[derive(Debug, Clone)]
struct Inverted {
    expression: regex::Regex,
    rule: Arc<RegexRule>,
}

/// The rules of one group and one action, compiled for one pass per query.
///
/// One set for the rules with no type restriction and one per type that a rule named, so a
/// query does at most two searches: the set for every type, and the set for its own type.
///
/// Equality compares the rules rather than the compiled programs, because the programs are
/// a function of the rules and a `RegexSet` does not compare. A snapshot that holds one of
/// these is compared field by field, so the type has to answer.
#[derive(Debug, Clone)]
pub struct Patterns {
    /// Rules with no type restriction.
    any: Compiled,
    /// Rules restricted to a type, one set per type.
    ///
    /// A `BTreeMap` rather than a hash map, because this is built once per revision and read
    /// with a type that is one `u16`. The order also makes two of these compare the same way
    /// twice.
    by_type: BTreeMap<RecordType, Compiled>,
    /// Rules evaluated one at a time, because a set cannot express "did not match".
    inverted: Vec<Inverted>,
    /// How many rules [`Patterns::compile`] took, which is what a limit counts.
    ///
    /// Stored rather than counted back out of the sets. A rule that names two types is in two
    /// sets, and counting the sets would read it twice. Counting the `order` values instead
    /// reads two rules that share a number as one rule, which is how a revision of 201 rules
    /// passed a limit of 200 in the first version. Review found it.
    count: usize,
}

impl Default for Patterns {
    /// No patterns, which is what most groups hold.
    fn default() -> Self {
        Self {
            any: Compiled::empty(),
            by_type: BTreeMap::new(),
            inverted: Vec::new(),
            count: 0,
        }
    }
}

impl PartialEq for Patterns {
    fn eq(&self, other: &Self) -> bool {
        self.any.rules == other.any.rules
            && self.count == other.count
            && self.inverted.len() == other.inverted.len()
            && self
                .inverted
                .iter()
                .zip(other.inverted.iter())
                .all(|(one, two)| one.rule == two.rule)
            && self.by_type.len() == other.by_type.len()
            && self
                .by_type
                .iter()
                .zip(other.by_type.iter())
                .all(|((one, set), (two, theirs))| one == two && set.rules == theirs.rules)
    }
}

impl Eq for Patterns {}

impl Patterns {
    /// The rules of one group and one action, compiled into the sets one query reads.
    ///
    /// The whole revision's rules go in, and this takes the ones that carry `action` and apply
    /// to `group`. The type chooses them itself rather than trusting a caller to have filtered,
    /// because a `Patterns` that holds an allow rule in the block stage is a policy nobody
    /// wrote. The two stages are separate steps in `06-client-groups.md`, and a set holding
    /// both actions cannot serve either.
    ///
    /// A rule this server cannot use is an error here, so a revision carries only what it can
    /// match. [`RegexRule::check`] is the list of them. A set of patterns the engine calls too
    /// large is [`BlocklistError::PatternSet`] instead, because that failure belongs to no one
    /// rule.
    ///
    /// Every rule that arrives has its fields checked, rather than the ones this stage takes. A
    /// rule the filter drops is a rule this call does not hold, and a rule that names no group is
    /// dropped by every call, so checking after the filter left it unread.
    ///
    /// The pattern is checked by the set build rather than a second time per rule. A set compiles
    /// every pattern it takes, and `config::patterns` calls this twice per group, so a compile per
    /// rule per call was up to 25,600 compiles that nothing read. So the caller owes one thing:
    /// every rule that arrives here has been through [`RegexRule::check`] already. The
    /// configuration reader does that as it reads each rule, once per revision, and it is what
    /// answers for the pattern of a rule every stage drops (`07-regex-rules.md`).
    pub fn compile(
        rules: impl IntoIterator<Item = Arc<RegexRule>>,
        action: Action,
        group: &GroupName,
    ) -> Result<Self, BlocklistError> {
        Self::compile_within(rules, action, group, SET_BYTES)
    }

    /// The same, with the engine's size limit as an argument, for the test of the refusal.
    fn compile_within(
        rules: impl IntoIterator<Item = Arc<RegexRule>>,
        action: Action,
        group: &GroupName,
        size_limit: usize,
    ) -> Result<Self, BlocklistError> {
        let mut any = Vec::new();
        let mut by_type: BTreeMap<RecordType, Vec<Arc<RegexRule>>> = BTreeMap::new();
        let mut inverted = Vec::new();
        let mut count = 0;

        for rule in rules {
            // Before the filter, so that a rule this stage does not take is still read. A rule
            // with an empty list of groups belongs to no stage, and a filter first left its
            // fields unchecked by every one of them. Review found that.
            //
            // The fields alone. The pattern of a rule this stage takes is compiled by the set
            // build below, and the pattern of a rule it drops was compiled by the configuration
            // reader.
            rule.check_fields()?;
            if rule.action != action || !rule.in_group(group) {
                continue;
            }
            count += 1;
            if rule.invert {
                inverted.push(Inverted {
                    expression: expression(&rule.pattern, size_limit)?,
                    rule,
                });
                continue;
            }
            // One entry per type the rule needs a set for. A rule for A and AAAA is in both
            // sets, so a query of either type finds it with one search. A type named twice is
            // one entry, because a set that holds one rule twice reports it twice
            // (`07-regex-rules.md`).
            let buckets = rule.buckets();
            match buckets {
                None => any.push(rule),
                Some(types) => {
                    for qtype in types {
                        by_type.entry(qtype).or_default().push(Arc::clone(&rule));
                    }
                }
            }
        }

        let mut sets = BTreeMap::new();
        for (qtype, rules) in by_type {
            sets.insert(qtype, Compiled::build_within(rules, size_limit)?);
        }
        Ok(Self {
            any: Compiled::build_within(any, size_limit)?,
            by_type: sets,
            inverted,
            count,
        })
    }

    /// The matching rule with the lowest configuration order, or `None`.
    ///
    /// `name` is the name as [`Key::escaped_text`](crate::Key::escaped_text) writes it:
    /// outermost label first, dots between, lower case, and escaped. That is what an operator
    /// writes a pattern against, so `^ads\.` and `\.example\.com$` both mean what they look
    /// like (`07-regex-rules.md`).
    ///
    /// The escaping is the argument's type rather than a rule the caller remembers. A label off
    /// the wire can hold a dot, and `text_of` writes the dot as it is, so the two labels
    /// `ads.example` and `com` read as the three labels `ads`, `example` and `com`. A pattern
    /// for one name then answers for the other. Review found the gap, and found a test helper
    /// passing `text_of` output after the first fix, so the text carries its own type.
    ///
    /// A pattern here matches without regard to case, by the Unicode rules the `regex` crate
    /// folds with. The text is ASCII, so the only rule that reaches an operator is that a capital
    /// letter in a pattern matches the lower case name. A letter that folds to ASCII matches it
    /// too: `ſ` matches `s`. That costs nothing, because such a letter is one an operator typed.
    ///
    /// Three places can answer: the set for every type, the set for this type, and the
    /// inverted rules. Each answers in its own index space, so every answer is a rule before
    /// anything compares them.
    #[must_use]
    pub fn matched(&self, name: &EscapedText, qtype: RecordType) -> Option<&RegexRule> {
        let name = name.as_str();
        let of_type = self.by_type.get(&qtype).and_then(|set| set.matched(name));
        let inverted = self
            .inverted
            .iter()
            .filter(|held| held.rule.applies_to(qtype))
            .filter(|held| !held.expression.is_match(name))
            .map(|held| &held.rule)
            .min_by_key(|rule| rule.order);

        [self.any.matched(name), of_type, inverted]
            .into_iter()
            .flatten()
            .min_by_key(|rule| rule.order)
            .map(Arc::as_ref)
    }

    /// How many rules these sets hold, the inverted ones included.
    ///
    /// A rule for two types is counted once, because what this counts is the rules somebody
    /// wrote. Two rules that share an `order` count as two, because they are two rules.
    ///
    /// This is one group and one action. [`MAX_PATTERNS`] counts a whole revision, so whoever
    /// checks that limit counts the revision's rules rather than adding these numbers up: a
    /// rule for every group would otherwise be counted once per group.
    #[must_use]
    pub fn len(&self) -> usize {
        self.count
    }

    /// Whether anything here can match.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// How many inverted rules these sets hold, which is the cost [`MAX_INVERTED`] bounds.
    ///
    /// One group and one action, and the limit is per group, so a group's number is the allow
    /// stage plus the block stage. Each of these costs a match of its own per query, which is
    /// why they are counted apart from the rest.
    ///
    /// Named the way [`Counts::block_rules`](crate::Counts::block_rules) is named, because both
    /// answer how many rules of one kind a compiled thing holds.
    #[must_use]
    pub fn inverted_rules(&self) -> usize {
        self.inverted.len()
    }
}

/// The two compiled sets of one group: the allow rules and the block rules.
///
/// Two fields rather than a map from action, because there are two actions and a query reads
/// both of them in a fixed order. The allow stage runs first, and a group built out of this
/// cannot be missing one half.
///
/// Here rather than in `config`, because `config` builds one of these per group while a revision
/// is validated and the query path reads it. Neither of those crates can name a type of the
/// other, and both name this one (`01-architecture.md`).
///
/// An `Arc` per set, so two groups whose rules are the same list hold the same sets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupPatterns {
    /// The rules that let a name through.
    pub allow: Arc<Patterns>,
    /// The rules that block a name.
    pub block: Arc<Patterns>,
}

impl GroupPatterns {
    /// Whether this group has no pattern rule of either kind.
    ///
    /// The query path asks before it builds the text a pattern is matched against, because that
    /// text allocates and most groups hold no pattern (`07-regex-rules.md`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.block.is_empty()
    }
}

/// One pattern, compiled on its own, for an inverted rule.
fn expression(pattern: &str, size_limit: usize) -> Result<regex::Regex, BlocklistError> {
    regex::RegexBuilder::new(pattern)
        .case_insensitive(true)
        .size_limit(size_limit)
        .build()
        .map_err(|error| one_problem(pattern, size_limit, error))
}

/// One set, with the flags every set here is built with.
///
/// One function for both the build and the diagnosis of a failed build. A `RegexSet` and a
/// `Regex` do not compile a pattern to the same program, so asking a `Regex` which pattern a
/// set refused reads a size that is not the set's, and a two-pattern failure then named one
/// pattern. Review found that.
fn set_within<'a>(
    patterns: impl IntoIterator<Item = &'a str>,
    size_limit: usize,
) -> Result<regex::RegexSet, regex::Error> {
    regex::RegexSetBuilder::new(patterns)
        .case_insensitive(true)
        .size_limit(size_limit)
        .build()
}

/// Which pattern a set's build failed on.
///
/// The crate reports one error for the whole set, so this asks it again per pattern and names
/// the first pattern that fails as a set of one. Naming the set's first pattern instead accuses
/// a rule that is not the problem, which review found.
///
/// A set whose patterns each compile alone failed on its size, and that failure belongs to the
/// set rather than to a pattern in it.
fn set_problem(rules: &[Arc<RegexRule>], size_limit: usize, error: regex::Error) -> BlocklistError {
    for rule in rules {
        if let Err(problem) = set_within([rule.pattern.as_str()], size_limit) {
            return one_problem(&rule.pattern, size_limit, problem);
        }
    }
    BlocklistError::PatternSet {
        patterns: rules.len(),
        limit: size_limit,
        problem: error.to_string(),
    }
}

/// One pattern's own failure, as this crate's error.
///
/// A size failure is this pattern's, rather than the set's. One pattern the engine calls too
/// large is a pattern an operator can edit, and an inverted rule has no set at all, so reading
/// it as a set of one was an error that named a set nobody wrote. Review found that.
fn one_problem(pattern: &str, size_limit: usize, error: regex::Error) -> BlocklistError {
    let problem = match error {
        regex::Error::CompiledTooBig(_) => PatternProblem::TooLarge { limit: size_limit },
        other => PatternProblem::NotValid {
            problem: other.to_string(),
        },
    };
    BlocklistError::Pattern {
        pattern: String::from(pattern),
        problem,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// One rule, as a file would write it.
    fn rule(order: u32, pattern: &str, action: Action) -> Arc<RegexRule> {
        Arc::new(RegexRule::new(order, String::from(pattern), action))
    }

    /// The block rules of the default group, which is what most of these tests ask about.
    fn compile(
        rules: impl IntoIterator<Item = Arc<RegexRule>>,
    ) -> Result<Patterns, BlocklistError> {
        Patterns::compile(rules, Action::Block, &GroupName::default_group())
    }

    /// A name as the query path writes it, through the type the query path holds.
    ///
    /// Not the literal text. What a pattern is tested against is the escaped form, and a test
    /// that wrote its own string would pass while the two disagreed. This helper called
    /// `text_of` until the escaped text became a type, which is the mistake review predicted.
    fn name(text: &str) -> EscapedText {
        let held = crate::Name::new(text.as_bytes()).expect("a name");
        crate::escaped_text_of(held.encoded())
    }

    /// A pattern blocks a family of names, which is what a list of names cannot express.
    #[test]
    fn a_pattern_blocks_a_family() {
        let patterns = compile([rule(0, r"^ad[sx]?[0-9]*\.", Action::Block)]).unwrap();
        assert!(
            patterns
                .matched(&name("ads.example.com"), RecordType::A)
                .is_some()
        );
        assert!(
            patterns
                .matched(&name("adx3.example.com"), RecordType::A)
                .is_some()
        );
        assert!(
            patterns
                .matched(&name("advice.example.com"), RecordType::A)
                .is_none(),
            "the pattern needs a dot after the digits"
        );
    }

    /// Unanchored means unanchored, which is what a common blocker's lists are written against.
    #[test]
    fn a_pattern_matches_anywhere_in_the_name_unless_it_is_anchored() {
        let loose = compile([rule(0, r"ads\.", Action::Block)]).unwrap();
        assert!(
            loose
                .matched(&name("img.ads.example.com"), RecordType::A)
                .is_some()
        );

        let anchored = compile([rule(0, r"^ads\.", Action::Block)]).unwrap();
        assert!(
            anchored
                .matched(&name("img.ads.example.com"), RecordType::A)
                .is_none()
        );
    }

    /// A rule restricted to a type answers for that type and leaves the others alone.
    #[test]
    fn a_type_restriction_is_honored() {
        let mut only_v6 = RegexRule::new(0, String::from(r"^ads\."), Action::Block);
        only_v6.qtype = Some(vec![RecordType::AAAA]);
        let patterns = compile([Arc::new(only_v6)]).unwrap();

        assert!(
            patterns
                .matched(&name("ads.example.com"), RecordType::AAAA)
                .is_some()
        );
        assert!(
            patterns
                .matched(&name("ads.example.com"), RecordType::A)
                .is_none(),
            "an A query is not what this rule is about"
        );
        assert!(
            patterns
                .matched(&name("ads.example.com"), RecordType::ANY)
                .is_none(),
            "a question for every type is not a question for this one"
        );
    }

    /// A rule for two types is in both sets, so either query finds it with one search.
    #[test]
    fn a_rule_naming_two_types_answers_for_both() {
        let mut both = RegexRule::new(0, String::from(r"^ads\."), Action::Block);
        both.qtype = Some(vec![RecordType::A, RecordType::AAAA]);
        let patterns = compile([Arc::new(both)]).unwrap();

        for qtype in [RecordType::A, RecordType::AAAA] {
            assert!(
                patterns.matched(&name("ads.example.com"), qtype).is_some(),
                "{qtype}"
            );
        }
        // Counted once, because the limit is about the rules a file wrote.
        assert_eq!(patterns.len(), 1);
    }

    /// An inverted rule fires for the names its pattern does not match.
    #[test]
    fn inversion_turns_a_rule_inside_out() {
        let mut walled = RegexRule::new(0, String::from(r"\.example\.org$"), Action::Block);
        walled.invert = true;
        let patterns = compile([Arc::new(walled)]).unwrap();

        assert!(
            patterns
                .matched(&name("ads.example.com"), RecordType::A)
                .is_some(),
            "everything outside the garden is blocked"
        );
        assert!(
            patterns
                .matched(&name("school.example.org"), RecordType::A)
                .is_none(),
            "and what the pattern matches is not"
        );
        assert_eq!(patterns.inverted_rules(), 1);
    }

    /// An inverted rule with a type keeps the type restriction, which applies before the
    /// inversion.
    #[test]
    fn an_inverted_rule_keeps_its_type() {
        let mut walled = RegexRule::new(0, String::from(r"\.example\.org$"), Action::Block);
        walled.invert = true;
        walled.qtype = Some(vec![RecordType::AAAA]);
        let patterns = compile([Arc::new(walled)]).unwrap();

        assert!(
            patterns
                .matched(&name("ads.example.com"), RecordType::AAAA)
                .is_some()
        );
        assert!(
            patterns
                .matched(&name("ads.example.com"), RecordType::A)
                .is_none(),
            "the rule is about AAAA, inverted or not"
        );
    }

    /// Two matches report the earlier rule, including across the sets.
    #[test]
    fn the_lowest_configuration_order_wins() {
        let mut typed = RegexRule::new(1, String::from(r"example"), Action::Block);
        typed.qtype = Some(vec![RecordType::A]);
        let patterns = compile([rule(2, r"^ads\.", Action::Block), Arc::new(typed)]).unwrap();
        let matched = patterns
            .matched(&name("ads.example.com"), RecordType::A)
            .expect("one of them matched");
        assert_eq!(matched.order, 1, "the type set holds the earlier rule");

        let mut typed = RegexRule::new(3, String::from(r"example"), Action::Block);
        typed.qtype = Some(vec![RecordType::A]);
        let patterns = compile([rule(2, r"^ads\.", Action::Block), Arc::new(typed)]).unwrap();
        let matched = patterns
            .matched(&name("ads.example.com"), RecordType::A)
            .expect("one of them matched");
        assert_eq!(matched.order, 2, "and now the any set does");
    }

    /// An inverted rule is compared by order with the rest rather than answering after them.
    #[test]
    fn an_inverted_rule_is_compared_by_order_too() {
        let mut walled = RegexRule::new(0, String::from(r"^never\."), Action::Block);
        walled.invert = true;
        let patterns = compile([Arc::new(walled), rule(1, r"^ads\.", Action::Block)]).unwrap();
        let matched = patterns
            .matched(&name("ads.example.com"), RecordType::A)
            .expect("both of them match");
        assert_eq!(matched.order, 0);
    }

    /// A pattern with a capital letter matches a name, because the name is lower case and
    /// the patterns compile case-insensitively.
    #[test]
    fn a_pattern_with_a_capital_letter_matches() {
        let patterns = compile([rule(0, r"^ADS\.", Action::Block)]).unwrap();
        assert!(
            patterns
                .matched(&name("ads.example.com"), RecordType::A)
                .is_some()
        );
    }

    /// A letter outside ASCII that folds into ASCII matches, because the engine folds by the
    /// Unicode rules.
    ///
    /// `ſ` is the long s, and Unicode folds it to `s`. So a pattern holding it matches a name
    /// holding `s`. That reaches only a character an operator typed, because the escaped text is
    /// ASCII and no name in it can hold one. The doc comment of `matched` says so, and review
    /// asked for the test behind the sentence.
    #[test]
    fn a_letter_that_folds_into_ascii_matches() {
        let patterns = compile([rule(0, "^adſ\\.", Action::Block)]).unwrap();
        assert!(
            patterns
                .matched(&name("ads.example.com"), RecordType::A)
                .is_some(),
            "the long s did not fold to s"
        );
        assert!(
            patterns
                .matched(&name("adx.example.com"), RecordType::A)
                .is_none(),
            "the fold reached a letter it does not name"
        );
    }

    /// A pattern longer than the limit is refused, with both numbers in the message.
    #[test]
    fn a_pattern_over_the_length_limit_is_refused() {
        let long = "a".repeat(MAX_PATTERN_BYTES + 1);
        let error = compile([rule(0, &long, Action::Block)]).expect_err("too long");
        let text = error.to_string();
        assert!(text.contains("1025"), "{text}");
        assert!(text.contains("1024"), "{text}");
    }

    /// A pattern the engine refuses is refused here, and the message carries what it said.
    #[test]
    fn a_pattern_that_does_not_compile_is_refused() {
        let error = compile([rule(0, r"^ad[s", Action::Block)]).expect_err("not valid");
        let text = error.to_string();
        assert!(text.contains("^ad[s"), "{text}");
        assert!(text.contains("unclosed"), "{text}");
    }

    /// A pattern that takes exponential time in a backtracking engine answers at once here.
    ///
    /// The property the engine choice buys: a configuration file cannot hold a pattern that
    /// stops the server on one name (`07-regex-rules.md`).
    #[test]
    fn a_catastrophic_pattern_is_not_catastrophic() {
        let patterns = compile([rule(0, r"(a+)+b", Action::Block)]).unwrap();
        // The longest name a query can carry, in labels of the length one label can be.
        let label = "a".repeat(60);
        let long = format!("{label}.{label}.{label}.example.com");
        let started = std::time::Instant::now();
        assert!(patterns.matched(&name(&long), RecordType::A).is_none());
        assert!(
            started.elapsed() < std::time::Duration::from_millis(100),
            "a linear engine answers a 253 byte name at once"
        );
    }

    /// Two sets built from the same rules are equal, and a different rule makes them differ.
    #[test]
    fn equality_compares_the_rules() {
        let one = compile([rule(0, r"^ads\.", Action::Block)]).unwrap();
        let two = compile([rule(0, r"^ads\.", Action::Block)]).unwrap();
        assert_eq!(one, two);

        let other = compile([rule(0, r"^adx\.", Action::Block)]).unwrap();
        assert_ne!(one, other);
        assert_ne!(one, Patterns::default());
    }

    /// The empty sets match nothing and say so.
    #[test]
    fn no_patterns_match_nothing() {
        let patterns = Patterns::default();
        assert!(patterns.is_empty());
        assert_eq!(patterns.len(), 0);
        assert!(
            patterns
                .matched(&name("ads.example.com"), RecordType::A)
                .is_none()
        );
    }

    /// A rule says which groups it is for, and `None` is every group.
    #[test]
    fn a_rule_without_groups_is_in_every_group() {
        let kids = GroupName::new("kids").expect("a group name");
        let mut one = RegexRule::new(0, String::from(r"^ads\."), Action::Block);
        assert!(one.in_group(&kids));
        one.groups = Some(vec![GroupName::default_group()]);
        assert!(!one.in_group(&kids));
    }

    /// Only the rules of this action and this group are compiled.
    ///
    /// Found by review: the first version took whatever the caller passed, so a block stage
    /// could hold an allow rule, or another group's rule, and nothing said so.
    #[test]
    fn another_action_and_another_group_are_left_out() {
        let kids = GroupName::new("kids").expect("a group name");
        let mut theirs = RegexRule::new(1, String::from(r"^ads\."), Action::Block);
        theirs.groups = Some(vec![kids.clone()]);

        let rules = [
            rule(0, r"^ads\.", Action::Allow),
            Arc::new(theirs),
            rule(2, r"^ads\.", Action::Block),
        ];
        let blocking = Patterns::compile(rules.clone(), Action::Block, &kids).unwrap();
        assert_eq!(
            blocking.len(),
            2,
            "the kids' rule and the rule for everyone"
        );

        let allowing =
            Patterns::compile(rules.clone(), Action::Allow, &GroupName::default_group()).unwrap();
        assert_eq!(allowing.len(), 1);
        let matched = allowing
            .matched(&name("ads.example.com"), RecordType::A)
            .expect("the allow rule");
        assert_eq!(matched.order, 0);

        let default = Patterns::compile(rules, Action::Block, &GroupName::default_group()).unwrap();
        assert_eq!(default.len(), 1, "the kids' rule is not this group's");
        assert_eq!(
            default
                .matched(&name("ads.example.com"), RecordType::A)
                .map(|rule| rule.order),
            Some(2)
        );
    }

    /// Two rules that share an `order` count as two rules.
    ///
    /// Found by review: the first count read the `order` values of the typed sets, so two rules
    /// numbered the same read as one, and 201 rules passed a limit of 200.
    #[test]
    fn two_rules_sharing_an_order_count_as_two() {
        let mut one = RegexRule::new(0, String::from(r"^ads\."), Action::Block);
        one.qtype = Some(vec![RecordType::A]);
        let mut two = RegexRule::new(0, String::from(r"^adx\."), Action::Block);
        two.qtype = Some(vec![RecordType::A]);

        let patterns = compile([Arc::new(one), Arc::new(two)]).unwrap();
        assert_eq!(patterns.len(), 2);
    }

    /// An empty list of query types is refused rather than read as every type.
    ///
    /// Found by review: such a rule went into no set, so its pattern was never compiled and an
    /// invalid one passed validation.
    #[test]
    fn an_empty_list_of_query_types_is_refused() {
        let mut nothing = RegexRule::new(0, String::from(r"^ad[s"), Action::Block);
        nothing.qtype = Some(Vec::new());
        let error = compile([Arc::new(nothing)]).expect_err("no types");
        assert!(error.to_string().contains("empty"), "{error}");
    }

    /// A rule naming more types than the limit is refused, with both numbers in the message.
    ///
    /// Found by review: a type is a `u16`, so a rule naming thousands of them compiled into
    /// thousands of sets and no limit said no.
    #[test]
    fn a_rule_naming_too_many_types_is_refused() {
        let many: Vec<RecordType> = (0..=u16::try_from(MAX_TYPES).unwrap())
            .map(RecordType::new)
            .collect();
        let mut greedy = RegexRule::new(0, String::from(r"^ads\."), Action::Block);
        greedy.qtype = Some(many);
        let error = compile([Arc::new(greedy)]).expect_err("too many types");
        let text = error.to_string();
        assert!(text.contains("17"), "{text}");
        assert!(text.contains("16"), "{text}");
    }

    /// One type named twice is one entry in one set.
    ///
    /// The set is read directly, because a match answers the same either way: a set that holds
    /// one rule twice reports it twice and the lowest order is still that rule. What the
    /// duplicate costs is the program, so the count in the set is what says it went.
    #[test]
    fn a_type_named_twice_is_one_entry() {
        let mut twice = RegexRule::new(0, String::from(r"^ads\."), Action::Block);
        twice.qtype = Some(vec![RecordType::A, RecordType::A]);
        let patterns = compile([Arc::new(twice)]).unwrap();
        assert_eq!(patterns.len(), 1);
        assert_eq!(patterns.by_type.len(), 1, "one type, so one set");
        let held = patterns.by_type.get(&RecordType::A).expect("a set for A");
        assert_eq!(held.rules.len(), 1, "the rule once rather than twice");
        assert!(
            patterns
                .matched(&name("ads.example.com"), RecordType::A)
                .is_some()
        );
    }

    /// A rule that names an empty list of groups is refused.
    ///
    /// Found by review. Such a rule applies to no group, so no stage compiles it, and a check
    /// that ran after the filter never read it. An operator who writes `groups = []` means a
    /// rule for nobody, and a rule nothing reads is worse than a refusal.
    #[test]
    fn a_rule_that_names_no_group_is_refused() {
        let mut nobody = RegexRule::new(0, String::from(r"^ad[s"), Action::Block);
        nobody.groups = Some(Vec::new());
        let error = compile([Arc::new(nobody)]).expect_err("a rule for nobody");
        let text = error.to_string();
        assert!(text.contains("groups is empty"), "{text}");
    }

    /// An empty pattern is refused, although the engine compiles one.
    ///
    /// An empty expression matches every name, so such a rule blocks or allows everything. The
    /// configuration reader refuses it first with the key in the message. This is the check for
    /// every other caller, because a rule the reader never saw still reaches here. Review found
    /// that the type accepted one.
    #[test]
    fn an_empty_pattern_is_refused() {
        let error = compile([rule(0, "", Action::Block)]).expect_err("an empty pattern");
        let text = error.to_string();
        assert!(text.contains("matches every name"), "{text}");
    }

    /// An allow rule that carries an answer is refused.
    ///
    /// An allow rule answers nothing, so a mode on one is a setting nothing reads. The allow
    /// stage is what compiles it, so that is the stage this asks. Review found that the type
    /// accepted one.
    #[test]
    fn an_allow_rule_that_answers_is_refused() {
        let mut answering = RegexRule::new(0, String::from(r"^ads\."), Action::Allow);
        answering.mode = Some(ariadne_core::Blocked::NxDomain);
        let error = Patterns::compile(
            [Arc::new(answering)],
            Action::Allow,
            &GroupName::default_group(),
        )
        .expect_err("an allow rule with an answer");
        let text = error.to_string();
        assert!(text.contains("answers nothing"), "{text}");
    }

    /// A rule this stage does not take is still checked.
    ///
    /// The allow rule here is wrong, and the block stage refuses the whole list. The revision
    /// is refused either way, so refusing it at the first stage that reads the rule is the
    /// same answer sooner.
    #[test]
    fn a_rule_of_another_action_is_still_checked() {
        let mut empty = RegexRule::new(0, String::from(r"^ads\."), Action::Allow);
        empty.qtype = Some(Vec::new());
        let error = compile([rule(1, r"^adv\.", Action::Block), Arc::new(empty)])
            .expect_err("the allow rule");
        let text = error.to_string();
        assert!(text.contains("query types is empty"), "{text}");
    }

    /// The pattern of a rule this stage drops is not compiled here.
    ///
    /// Deliberate, and the fields of such a rule are still read. A set build compiles every
    /// pattern it takes, so a compile per rule per call was the same work twice: up to 25,600 of
    /// them at the limits, once `config::patterns` calls this twice per group. What answers for the pattern
    /// of a rule every stage drops is the configuration reader, which compiles each rule of a
    /// revision once.
    #[test]
    fn the_pattern_of_a_rule_of_another_action_is_left_to_the_reader() {
        let patterns = compile([
            rule(0, r"^ads\.", Action::Block),
            rule(1, r"^ad[s", Action::Allow),
        ])
        .expect("the block half takes neither the allow rule nor its pattern");
        assert_eq!(patterns.len(), 1);
    }

    /// The refusal names the pattern that does not compile rather than the first of the set.
    ///
    /// Found by review: naming the first pattern accused a rule that was not the problem.
    #[test]
    fn the_refusal_names_the_pattern_that_failed() {
        let error = compile([
            rule(0, r"^ads\.", Action::Block),
            rule(1, r"^ad[s", Action::Block),
        ])
        .expect_err("the second one");
        let text = error.to_string();
        assert!(text.contains("^ad[s"), "{text}");
        assert!(!text.contains(r"^ads\."), "{text}");
    }

    /// Whether the engine builds a set of these patterns under this limit.
    ///
    /// The engine directly rather than through [`set_within`]. A test that asks the same helper
    /// the code asks cannot see that helper ignore the limit, which review found.
    fn fits(patterns: &[&str], size_limit: usize) -> bool {
        regex::RegexSetBuilder::new(patterns)
            .case_insensitive(true)
            .size_limit(size_limit)
            .build()
            .is_ok()
    }

    /// A set of patterns over the engine's size limit is refused as a set.
    ///
    /// The limit is an argument here, because reaching ten megabytes needs a pattern nobody
    /// writes. The crossing point is searched for rather than written down: it is an engine
    /// internal, and a number here would pass for the wrong reason after the crate changed. What
    /// the search wants is a limit that takes each pattern alone and not the two together, which
    /// is where the failure belongs to the set rather than to either rule.
    #[test]
    fn a_set_too_large_for_the_engine_is_refused_as_a_set() {
        const ONE: &str = r"^ad[sx]?[0-9]*\.";
        const TWO: &str = r"^adv[0-9]?\.";

        let tight = (64..=64 * 1024)
            .step_by(64)
            .find(|&limit| fits(&[ONE], limit) && fits(&[TWO], limit) && !fits(&[ONE, TWO], limit))
            .expect("a limit that takes each alone and not both");

        let rules = [rule(0, ONE, Action::Block), rule(1, TWO, Action::Block)];
        let error =
            Patterns::compile_within(rules, Action::Block, &GroupName::default_group(), tight)
                .expect_err("over the limit");
        let BlocklistError::PatternSet {
            patterns, limit, ..
        } = &error
        else {
            panic!("{error}");
        };
        assert_eq!(*patterns, 2, "the set rather than a pattern in it");
        assert_eq!(*limit, tight);
    }

    /// One pattern the engine calls too large names that pattern.
    ///
    /// Found by review: it read as a set of one, and the message then named a set the operator
    /// did not write. The pattern is what an operator can edit, so the pattern is what the
    /// refusal names.
    #[test]
    fn a_pattern_too_large_for_the_engine_names_the_pattern() {
        const TIGHT: usize = 64;
        const ONE: &str = r"^ad[sx]?[0-9]*\.";
        assert!(!fits(&[ONE], TIGHT), "the engine moved");

        let rules = [rule(0, ONE, Action::Block)];
        let error =
            Patterns::compile_within(rules, Action::Block, &GroupName::default_group(), TIGHT)
                .expect_err("over the limit");
        let BlocklistError::Pattern { pattern, problem } = &error else {
            panic!("{error}");
        };
        assert_eq!(pattern, ONE);
        assert_eq!(*problem, PatternProblem::TooLarge { limit: TIGHT });
    }

    /// An inverted rule over the limit names its pattern too, because it has no set.
    #[test]
    fn an_inverted_pattern_too_large_names_the_pattern() {
        const TIGHT: usize = 64;
        const ONE: &str = r"^ad[sx]?[0-9]*\.";

        let mut inside_out = RegexRule::new(0, String::from(ONE), Action::Block);
        inside_out.invert = true;
        let error = Patterns::compile_within(
            [Arc::new(inside_out)],
            Action::Block,
            &GroupName::default_group(),
            TIGHT,
        )
        .expect_err("over the limit");
        let BlocklistError::Pattern { pattern, problem } = &error else {
            panic!("{error}");
        };
        assert_eq!(pattern, ONE);
        assert_eq!(*problem, PatternProblem::TooLarge { limit: TIGHT });
    }
}
