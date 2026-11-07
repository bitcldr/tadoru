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
//!
//! Every pattern of a revision compiles into one program, and a query searches it once.
//! [`Programs`] is that program, [`Patterns`] is the rules of one group and one action, and
//! [`GroupPatterns`] holds the two together. [`Search`] is one answer, which both halves of a group
//! read. One program is also what bounds the size of a revision, because the engine's limit is per
//! program (ADR-034).

use crate::{BlocklistError, EscapedText};
use dns_proto::RecordType;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tadoru_core::{Blocked, GroupName};

/// The most patterns one revision can hold.
///
/// A homelab writes tens of them. A thousand is a list in the wrong shape, and each one
/// costs at match time for every name no list decided.
pub const MAX_PATTERNS: usize = 200;

// A limit of eight inverted rules per group stood here. Each inverted rule held an expression
// of its own and cost a match of its own, so those were the rules that cost per query. One
// program per revision took that cost away: the set answers which of its patterns matched, and
// an inverted rule reads the same answer the other way round. An inverted rule now costs what
// any other rule costs, and `MAX_PATTERNS` bounds it with the rest (ADR-034).

/// The most bytes one pattern can be.
///
/// A longer pattern is generated, and generated rules belong in a list.
pub const MAX_PATTERN_BYTES: usize = 1024;

/// The most query types one rule can name.
///
/// A rule for every type names none, so a long list of types is a rule written the hard way.
/// Each type a rule names costs a read per query, and the type is a `u16`, so nothing else
/// bounds the list. The first design compiled a set per type, and the bound was what stopped
/// one pattern naming a thousand types from becoming a thousand sets. Review found that.
pub const MAX_TYPES: usize = 16;

/// The number the `regex` builder is given as the size limit of a revision's one program.
///
/// The crate refuses a build that goes past it, so what stops a revision is the crate rather than
/// a measurement of ours. Every pattern of a revision goes into that one program, so this number
/// is what a revision is held to (ADR-034).
///
/// Thirty-two megabytes is far above what two hundred host patterns build, which measures at
/// about 600 kilobytes, and far below what a machine notices.
///
/// The crate applies the number to each automaton it builds, and calls it approximate. A set
/// builds more than one automaton, so the program of a revision can hold more than this number of
/// bytes. It is not a bound on the memory a match uses either: the cache a search fills is bounded
/// by a number of the crate's own, and the number of revisions alive is bounded by nothing here,
/// because a query holds the policy it started with and a reload keeps the old program until the
/// last such query ends. Review found this comment claiming a pair of revisions was the high point,
/// and then found it reading the limit as one number for the whole program.
pub const REVISION_BYTES: usize = 32 * 1024 * 1024;

/// What a rule does with the names it matches.
///
/// The two stages of the order in `06-client-groups.md` run separately, so this decides
/// which rule list a rule lands in rather than what happens after a match.
///
/// A refusal of the floor gate names it too, in the record of a source (`gate::Refusal`), with the
/// word of `word`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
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
    /// wherever its pattern sits in the revision's program.
    ///
    /// The reader gives each rule the position it read it at, so two rules of one revision
    /// hold two numbers. Nothing here refuses a caller that repeats a number, and then which
    /// of the two wins is the one the walk reaches first. It is not identity: what counts the
    /// rules is how many [`Patterns::of`] took, rather than the numbers it saw. Review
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
    /// so nothing here refuses it and `tadoru regex-test` is what shows an operator what it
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

    /// The query types this rule names, each one once, or `None` for every type.
    ///
    /// A set rather than the list the file wrote, because a type named twice is one type. That
    /// is what [`MAX_TYPES`] counts: a list of seventeen copies of `A` is one type, and an
    /// earlier version read it as seventeen and refused the rule. Review found that.
    fn distinct_types(&self) -> Option<BTreeSet<RecordType>> {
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
    /// saw reaches [`Patterns::of`] from a test and from a later caller, and a check the reader
    /// owned alone let that rule through. Review found two of them. The reader still refuses an
    /// empty pattern and an answer on an allow rule before it builds the rule, because it can name
    /// the key and this cannot.
    ///
    /// [`Patterns::of`] calls [`Self::check_fields`] alone, because the pattern of every rule of
    /// the revision is compiled by [`Programs::compile`].
    ///
    /// So a revision of two hundred rules compiles two hundred patterns here and one program there.
    /// The compile here is what names the rule an operator has to edit, and a program failure names
    /// no rule. Review counted the work: a refused revision can add up to two hundred more, because
    /// `set_problem` takes each pattern alone to find out whether the size belonged to one of them.
    /// All of it happens on a write, and none of it on a query.
    pub fn check(&self) -> Result<(), BlocklistError> {
        self.check_fields()?;
        set_within([self.pattern.as_str()], REVISION_BYTES)
            .map(|_| ())
            .map_err(|error| one_problem(&self.pattern, REVISION_BYTES, error))
    }

    /// The same, without compiling the pattern.
    ///
    /// For [`Patterns::of`], which reads every rule of a revision and keeps the ones its stage
    /// takes. The revision's program compiled each of those patterns already, so a compile here as
    /// well is the same work twice: sixty-four groups, two actions and two hundred rules is up to
    /// 25,600 compiles nothing reads. What the program cannot answer for is a rule no stage takes,
    /// and a rule that names an empty list of groups is dropped by every stage, so the field checks
    /// stay in front of the filter.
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
        match self.distinct_types() {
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

    /// The revision's program does not hold this pattern.
    ///
    /// Nothing an operator wrote does this. It says that a caller built [`Patterns`] against a
    /// program built out of other rules, which is a mistake in this server. An error rather than a
    /// silent drop, because a dropped rule is a policy that stops working quietly.
    #[error("the revision's compiled program does not hold it")]
    Uncompiled,

    /// The rule carries one position and the program holds its pattern at another.
    ///
    /// Nothing an operator wrote does this either. It says that [`GroupPatterns::new`] was given a
    /// rule list built against another program, so the rule would read another pattern's answer.
    /// [`GroupPatterns`] refuses to exist in that state, because the query path cannot tell a
    /// wrong answer from a right one.
    #[error("the revision's compiled program holds it at another position")]
    Displaced,

    /// The rule is in the half of the other action.
    ///
    /// Nothing an operator wrote does this either. [`Patterns::of`] takes one action, so a list it
    /// built carries one action, and this says the two lists reached [`GroupPatterns::new`] the
    /// wrong way round. A block rule read as an allow rule lets a name through that the operator
    /// wrote a rule to block, and review found that the position check alone did not catch it.
    #[error("it is in the {half} half of the group and does not carry that action")]
    WrongHalf { half: String },
}

/// Every distinct pattern of one revision, compiled into one program.
///
/// One program per revision rather than one per group and action and query type. The `regex`
/// crate bounds the program it builds and reports no size, so the only bound available is the
/// one it takes at build time. A program per bucket left that bound per bucket: sixty-four
/// groups, two actions and sixteen types is over two thousand programs, each allowed its own
/// ten megabytes, and nothing bounded the sum. One program makes the crate's own limit the
/// revision's limit (ADR-034).
///
/// A set answers which of its patterns matched, by index. So a rule finds its own answer by the
/// index its pattern sits at, and an inverted rule reads the same answer the other way round.
/// That is what took the separate expression away from the inverted rules.
///
/// The distinct patterns, because two rules that write one pattern are one program entry. Two
/// groups that hold the same rule is the common case.
#[derive(Debug, Clone, Default)]
pub struct Programs {
    /// The program itself, over the patterns of `at` in the order `at` gave them.
    set: regex::RegexSet,
    /// Where each pattern sits in the set, so a rule can find its own answer.
    ///
    /// A `BTreeMap` rather than a hash map: this is read once per rule while a revision is
    /// checked, never on the query path, and the order makes two of these compare the same way
    /// twice.
    at: BTreeMap<String, usize>,
}

impl PartialEq for Programs {
    /// Equal where the patterns and their positions are equal.
    ///
    /// The program is a function of the patterns, and a `RegexSet` does not compare. A snapshot
    /// that holds one of these is compared field by field, so the type has to answer.
    fn eq(&self, other: &Self) -> bool {
        self.at == other.at
    }
}

impl Eq for Programs {}

impl Programs {
    /// One program out of every pattern of a revision.
    ///
    /// A pattern the engine refuses is [`BlocklistError::Pattern`] naming that pattern. A set of
    /// patterns the engine calls too large is [`BlocklistError::PatternSet`], because that
    /// failure belongs to no one pattern.
    ///
    /// This builds the one program the server matches with, and [`Patterns::of`] then reads
    /// positions out of it. So a pattern is in one program whatever the number of groups that
    /// take it. [`RegexRule::check`] compiles a pattern once more, on its own, while the
    /// configuration reader reads the file: that compile names the rule that fails, and this one
    /// cannot, because a program failure belongs to no single rule. A revision refused for its
    /// size therefore pays for both, which happens on a write and never on a query.
    pub fn compile<'a>(
        patterns: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, BlocklistError> {
        Self::compile_within(patterns, REVISION_BYTES)
    }

    /// The same, with the engine's size limit as an argument, for the test of the refusal.
    ///
    /// The limit is an argument so that a test can reach the refusal with a pattern somebody
    /// writes. Thirty-two megabytes needs a pattern nobody writes, and a test that builds one
    /// tests the pattern rather than the refusal.
    fn compile_within<'a>(
        patterns: impl IntoIterator<Item = &'a str>,
        size_limit: usize,
    ) -> Result<Self, BlocklistError> {
        let mut at = BTreeMap::new();
        let mut distinct: Vec<&str> = Vec::new();
        for pattern in patterns {
            if let std::collections::btree_map::Entry::Vacant(slot) =
                at.entry(String::from(pattern))
            {
                slot.insert(distinct.len());
                distinct.push(pattern);
            }
        }
        let set = set_within(distinct.iter().copied(), size_limit)
            .map_err(|error| set_problem(&distinct, size_limit, error))?;
        Ok(Self { set, at })
    }

    /// Where this pattern sits in the program, or `None` where the program does not hold it.
    fn at(&self, pattern: &str) -> Option<usize> {
        self.at.get(pattern).copied()
    }

    /// Which patterns of the revision this name matches.
    ///
    /// One search per query, whatever the number of rules and groups. Every rule then reads a
    /// own pattern's answer out of it.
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
    /// Private, because a [`Found`] means nothing away from the rules that read it.
    /// [`GroupPatterns::search`] is the way in, and it hands back an answer that carries the rules.
    fn matches(&self, name: &EscapedText) -> Found {
        Found(self.set.matches(name.as_str()))
    }

    /// How many distinct patterns the program holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.at.len()
    }

    /// Whether the program holds no pattern at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.at.is_empty()
    }
}

/// Which patterns of a revision one name matched.
///
/// The answer of one search, read by every rule of the query's group. Private, and reachable only
/// inside a [`Search`], which carries the rules that read it. Review asked for that: a value a
/// caller can pass to another revision's rules is a value that reads another pattern's answer,
/// and no guard inside this type can tell the two apart.
#[derive(Debug, Clone)]
struct Found(regex::SetMatches);

impl Found {
    /// Whether the pattern at this position matched.
    ///
    /// Out of range is `false`, which nothing reaches: [`GroupPatterns::new`] refuses a rule whose
    /// position the program does not hold, and only [`GroupPatterns::search`] makes one of these.
    /// The comparison stays because a panic on the query path costs more than it does.
    fn holds(&self, at: usize) -> bool {
        at < self.0.len() && self.0.matched(at)
    }
}

/// The rules of one group and one action, in the order the file wrote them.
///
/// The rules alone. What matches is the revision's one program, and each rule here carries the
/// position of its own pattern in it (ADR-034).
///
/// A flat list rather than a list per query type. The type filter is a field read and the pattern
/// answer is one boolean read, over a list [`MAX_PATTERNS`] bounds at two hundred. What the earlier
/// design saved was not a search: one search reads the name once whatever the number of patterns,
/// because the engine builds one automaton for the lot. What a group with one rule pays now is a
/// larger automaton, and no measurement here says which design runs faster. The reason for the
/// change is the size bound, which a program per bucket did not give (ADR-034).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Patterns {
    /// Each rule this group and action takes, once, with where its pattern sits.
    held: Vec<Held>,
}

/// One rule, beside the position of its pattern in the revision's program.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    /// The position of `rule.pattern` in the program.
    at: usize,
    /// The rule as the file wrote it.
    rule: Arc<RegexRule>,
}

impl Patterns {
    /// The rules of one group and one action, out of every rule of the revision.
    ///
    /// The whole revision's rules go in, and this takes the ones that carry `action` and apply
    /// to `group`. The type chooses them itself rather than trusting a caller to have filtered,
    /// because a `Patterns` that holds an allow rule in the block stage is a policy nobody
    /// wrote. The two stages are separate steps in `06-client-groups.md`, and a list holding
    /// both actions cannot serve either.
    ///
    /// A rule this server cannot use is an error here, so a revision carries only what it can
    /// match. [`RegexRule::check`] is the list of them.
    ///
    /// Every rule that arrives has its fields checked, rather than the ones this stage takes. A
    /// rule the filter drops is a rule this call does not hold, and a rule that names no group is
    /// dropped by every call, so checking after the filter left it unread.
    ///
    /// The caller owes one thing: `programs` holds the pattern of every rule this call takes. A
    /// pattern it does not hold is [`PatternProblem::Uncompiled`], which is a wiring mistake in
    /// this server rather than something an operator wrote. `config::patterns` builds the program
    /// out of the same rules it passes here.
    ///
    /// A rule the filter drops is not read against the program, so this alone does not say that
    /// the program holds the revision. [`GroupPatterns::new`] is where the pair and the program are
    /// held to each other, and that is what a query reads. Review asked for the split to be said
    /// rather than implied.
    pub fn of(
        rules: impl IntoIterator<Item = Arc<RegexRule>>,
        action: Action,
        group: &GroupName,
        programs: &Programs,
    ) -> Result<Self, BlocklistError> {
        let mut held = Vec::new();
        for rule in rules {
            // Before the filter, so that a rule this stage does not take is still read. A rule
            // with an empty list of groups belongs to no stage, and a filter first left its
            // fields unchecked by every one of them. Review found that.
            //
            // The fields alone. The pattern of every rule of the revision is compiled by
            // [`Programs::compile`], whether a stage takes the rule or not.
            rule.check_fields()?;
            if rule.action != action || !rule.in_group(group) {
                continue;
            }
            let Some(at) = programs.at(&rule.pattern) else {
                return Err(BlocklistError::Pattern {
                    pattern: rule.pattern.clone(),
                    problem: PatternProblem::Uncompiled,
                });
            };
            held.push(Held { at, rule });
        }
        Ok(Self { held })
    }

    /// The matching rule with the lowest configuration order, or `None`.
    ///
    /// `found` is the answer of [`Programs::matches`] for the name, and the program it came from
    /// is the one [`Self::of`] read the positions out of. [`Search`] is what holds those two
    /// together, and it is the only caller, which is why this is private.
    ///
    /// An inverted rule fires where its pattern did not match, which is the same boolean read the
    /// other way round.
    fn matched(&self, found: &Found, qtype: RecordType) -> Option<&RegexRule> {
        self.held
            .iter()
            .filter(|held| held.rule.applies_to(qtype))
            .filter(|held| found.holds(held.at) != held.rule.invert)
            .min_by_key(|held| held.rule.order)
            .map(|held| held.rule.as_ref())
    }

    /// How many rules this holds, the inverted ones included.
    ///
    /// A rule for two types is counted once, because what this counts is the rules somebody
    /// wrote. Two rules that share an `order` count as two, because they are two rules.
    ///
    /// This is one group and one action. [`MAX_PATTERNS`] counts a whole revision, so whoever
    /// checks that limit counts the revision's rules rather than adding these numbers up: a
    /// rule for every group would otherwise be counted once per group.
    #[must_use]
    pub fn len(&self) -> usize {
        self.held.len()
    }

    /// Whether anything here can match.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// Whether any rule here is about this query type.
    ///
    /// A rule with no `qtype` is about every type, so a list of ordinary rules answers `true` at
    /// the first one. The query path asks before it refuses an answer it could not walk: a group
    /// whose only block rules are about AAAA blocks nothing in an A query, and refusing that
    /// query would be a refusal with no rule behind it
    /// (`04-blocking-and-first-deploy/08-cname-cloaking.md`). Found by review.
    #[must_use]
    pub fn any_applies(&self, qtype: RecordType) -> bool {
        self.held.iter().any(|held| held.rule.applies_to(qtype))
    }
}

/// One group's pattern rules, beside the program of their revision.
///
/// Two lists rather than a map from action, because there are two actions and a query reads
/// both of them in a fixed order. The allow stage runs first, and a group built out of this
/// cannot be missing one half.
///
/// The program is here rather than a level up, so that a rule and the answer it reads come from one
/// place. Every group of a revision holds the same `Arc`, so the program is one program however
/// many groups point at it.
///
/// Here rather than in `config`, because `config` builds one of these per group while a revision
/// is validated and the query path reads it. Neither of those crates can name a type of the
/// other, and both name this one (`01-architecture.md`).
///
/// An `Arc` per list, so two groups whose rules are the same list hold the same list.
///
/// The fields are private and [`Self::new`] is the only way to fill them. A pair of lists beside a
/// program that holds their patterns elsewhere is a value that reads the wrong answers, and review
/// found that public fields let a caller build one. What [`Self::new`] holds is each rule against
/// the program. It does not say that the three parts came out of one revision.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupPatterns {
    /// Every distinct pattern of the revision, compiled once.
    programs: Arc<Programs>,
    /// The rules that let a name through.
    allow: Arc<Patterns>,
    /// The rules that block a name.
    block: Arc<Patterns>,
}

impl GroupPatterns {
    /// One group's two rule lists beside the program they read, held to each other.
    ///
    /// Every rule of both lists must sit in `programs` at the position it carries, or this is
    /// [`PatternProblem::Displaced`]. After that check, a rule's position is a position in this
    /// program, so [`Found::holds`] reads the answer of the rule's own pattern and not another
    /// pattern's. A pattern the program does not hold at all is [`PatternProblem::Uncompiled`], the
    /// same as in [`Patterns::of`].
    ///
    /// Every rule must also carry the action of the half it is in, or this is
    /// [`PatternProblem::WrongHalf`]. Review found that the position check alone accepted the two
    /// lists the wrong way round, which reads a block rule as an allow rule.
    ///
    /// What this does not prove is common origin. Three revisions whose programs hold the same
    /// patterns at the same positions pass, because then every rule still reads its own pattern.
    /// The claim is that a rule cannot read another pattern's answer, rather than that the parts
    /// came from one place. Review asked for the weaker claim, which is the one the code makes.
    ///
    /// All of these are wiring mistakes in this server rather than configuration.
    ///
    /// The walk is one pass over the rules of the group, which [`MAX_PATTERNS`] bounds, and each
    /// step is one lookup in a `BTreeMap`. It happens while a revision is validated, and nothing on
    /// the query path pays for it.
    pub fn new(
        programs: Arc<Programs>,
        allow: Arc<Patterns>,
        block: Arc<Patterns>,
    ) -> Result<Self, BlocklistError> {
        for (action, half) in [(Action::Allow, &allow), (Action::Block, &block)] {
            for held in &half.held {
                let problem = if held.rule.action != action {
                    PatternProblem::WrongHalf {
                        half: String::from(action.word()),
                    }
                } else {
                    match programs.at(&held.rule.pattern) {
                        None => PatternProblem::Uncompiled,
                        Some(at) if at != held.at => PatternProblem::Displaced,
                        Some(_) => continue,
                    }
                };
                return Err(BlocklistError::Pattern {
                    pattern: held.rule.pattern.clone(),
                    problem,
                });
            }
        }
        Ok(Self {
            programs,
            allow,
            block,
        })
    }

    /// One search of the revision's program, which both halves then read.
    ///
    /// One call per query. The allow half and the block half run at different points of the order
    /// in `06-client-groups.md`, and a second search for the second half would be the same work
    /// twice.
    #[must_use]
    pub fn search(&self, name: &EscapedText) -> Search<'_> {
        Search {
            patterns: self,
            found: self.programs.matches(name),
        }
    }

    /// The rules that let a name through.
    #[must_use]
    pub fn allow(&self) -> &Arc<Patterns> {
        &self.allow
    }

    /// The rules that block a name.
    #[must_use]
    pub fn block(&self) -> &Arc<Patterns> {
        &self.block
    }

    /// Every distinct pattern of the revision, compiled once.
    #[must_use]
    pub fn programs(&self) -> &Arc<Programs> {
        &self.programs
    }

    /// Whether this group has no pattern rule of either kind.
    ///
    /// The query path asks before it builds the text a pattern is matched against, because that
    /// text allocates and most groups hold no pattern (`07-regex-rules.md`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.block.is_empty()
    }
}

/// What one name matched in one group, ready for either half to read.
///
/// The answer of the search beside the rules that read it, so the two cannot come apart. A borrow
/// of the group rather than a copy of it: this lives for one query, inside the call that made it.
///
/// Both halves read the same answer. Which one a query asks first is the order in
/// `06-client-groups.md`, not something this type decides.
#[derive(Debug)]
pub struct Search<'a> {
    /// The group whose program answered.
    patterns: &'a GroupPatterns,
    /// Which patterns of the revision the name matched.
    found: Found,
}

impl<'a> Search<'a> {
    /// The allow rule with the lowest configuration order that matched, or `None`.
    ///
    /// The rule outlives this borrow, because it belongs to the group rather than to the search.
    /// A caller that keeps the rule and drops the search is the query path.
    #[must_use]
    pub fn allow(&self, qtype: RecordType) -> Option<&'a RegexRule> {
        self.patterns.allow.matched(&self.found, qtype)
    }

    /// The block rule with the lowest configuration order that matched, or `None`.
    #[must_use]
    pub fn block(&self, qtype: RecordType) -> Option<&'a RegexRule> {
        self.patterns.block.matched(&self.found, qtype)
    }
}

/// One set, with the flags every set here is built with.
///
/// The one place a pattern is compiled: the revision's program, the diagnosis of a failed build,
/// and the per-rule check in [`RegexRule::check`], which builds a set of one. A `RegexSet` and a
/// `Regex` do not compile a pattern to the same program, so a `Regex` answers for a program nothing
/// here matches with. Review found a diagnosis reading a `Regex` size that was not the set's, and
/// then found the per-rule check building a `Regex` as well.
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
fn set_problem(patterns: &[&str], size_limit: usize, error: regex::Error) -> BlocklistError {
    for pattern in patterns {
        if let Err(problem) = set_within([*pattern], size_limit) {
            return one_problem(pattern, size_limit, problem);
        }
    }
    BlocklistError::PatternSet {
        patterns: patterns.len(),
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

    /// One group of one revision, as `config::patterns` builds it, with one action filled.
    ///
    /// A whole [`GroupPatterns`] rather than a program beside a rule list. Every read here then
    /// goes through [`GroupPatterns::search`], which is what the query path calls. Review found
    /// these tests reading [`Patterns::matched`] straight, so a mistake in the two public wrappers
    /// passed them all.
    #[derive(Debug)]
    struct Built {
        /// Which half `patterns` and `matched` answer for.
        action: Action,
        group: GroupPatterns,
    }

    impl Built {
        /// The matching rule for this name and this query type, through one search of the group.
        fn matched(&self, name: &EscapedText, qtype: RecordType) -> Option<&RegexRule> {
            let found = self.group.search(name);
            match self.action {
                Action::Allow => found.allow(qtype),
                Action::Block => found.block(qtype),
            }
        }

        /// The half this was built for. The other half is empty.
        fn patterns(&self) -> &Patterns {
            match self.action {
                Action::Allow => self.group.allow(),
                Action::Block => self.group.block(),
            }
        }

        fn programs(&self) -> &Programs {
            self.group.programs()
        }

        fn len(&self) -> usize {
            self.patterns().len()
        }
    }

    /// The rules of one action and one group, with a program of the whole list.
    fn built(
        rules: impl IntoIterator<Item = Arc<RegexRule>>,
        action: Action,
        group: &GroupName,
    ) -> Result<Built, BlocklistError> {
        let held: Vec<Arc<RegexRule>> = rules.into_iter().collect();
        let programs = Arc::new(Programs::compile(
            held.iter().map(|rule| rule.pattern.as_str()),
        )?);
        let patterns = Arc::new(Patterns::of(held, action, group, &programs)?);
        let (allow, block) = match action {
            Action::Allow => (patterns, Arc::default()),
            Action::Block => (Arc::default(), patterns),
        };
        Ok(Built {
            action,
            group: GroupPatterns::new(programs, allow, block)?,
        })
    }

    /// The block rules of the default group, which is what most of these tests ask about.
    fn compile(rules: impl IntoIterator<Item = Arc<RegexRule>>) -> Result<Built, BlocklistError> {
        built(rules, Action::Block, &GroupName::default_group())
    }

    /// The refusal of the field checks, against a program that holds nothing.
    ///
    /// A rule the field checks refuse never reaches the program, so the program can be empty.
    /// That is what these tests say: the check reads the fields and compiles nothing.
    fn checked(rules: impl IntoIterator<Item = Arc<RegexRule>>, action: Action) -> BlocklistError {
        Patterns::of(
            rules,
            action,
            &GroupName::default_group(),
            &Programs::default(),
        )
        .expect_err("a rule this server cannot use")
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

    /// A rule for two types answers for either query.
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
        assert_eq!(
            patterns.programs().len(),
            1,
            "an inverted rule needs no program of its own: the set answers which patterns matched, \
             and this reads that answer the other way round"
        );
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

    /// Two matches report the earlier rule, whether it names a query type or not.
    #[test]
    fn the_lowest_configuration_order_wins() {
        let mut typed = RegexRule::new(1, String::from(r"example"), Action::Block);
        typed.qtype = Some(vec![RecordType::A]);
        let patterns = compile([rule(2, r"^ads\.", Action::Block), Arc::new(typed)]).unwrap();
        let matched = patterns
            .matched(&name("ads.example.com"), RecordType::A)
            .expect("one of them matched");
        assert_eq!(matched.order, 1, "the rule that names A is the earlier one");

        let mut typed = RegexRule::new(3, String::from(r"example"), Action::Block);
        typed.qtype = Some(vec![RecordType::A]);
        let patterns = compile([rule(2, r"^ads\.", Action::Block), Arc::new(typed)]).unwrap();
        let matched = patterns
            .matched(&name("ads.example.com"), RecordType::A)
            .expect("one of them matched");
        assert_eq!(matched.order, 2, "and now the rule for every type is");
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

    /// Two builds from the same rules are equal, and a different rule makes them differ.
    ///
    /// Both halves compare: the rules, and the program the rules built. A `RegexSet` does not
    /// compare, so the program compares by its patterns and their positions.
    #[test]
    fn equality_compares_the_rules() {
        let one = compile([rule(0, r"^ads\.", Action::Block)]).unwrap();
        let two = compile([rule(0, r"^ads\.", Action::Block)]).unwrap();
        assert_eq!(one.patterns(), two.patterns());
        assert_eq!(one.programs(), two.programs());

        let other = compile([rule(0, r"^adx\.", Action::Block)]).unwrap();
        assert_ne!(one.patterns(), other.patterns());
        assert_ne!(one.programs(), other.programs());
        assert_ne!(one.patterns(), &Patterns::default());
    }

    /// No rules and no program match nothing and say so.
    #[test]
    fn no_patterns_match_nothing() {
        let patterns = Patterns::default();
        let programs = Programs::default();
        assert!(patterns.is_empty());
        assert_eq!(patterns.len(), 0);
        assert!(programs.is_empty());
        assert_eq!(programs.len(), 0);
        assert!(
            patterns
                .matched(&programs.matches(&name("ads.example.com")), RecordType::A)
                .is_none()
        );
    }

    /// A rule whose pattern the program does not hold is refused rather than dropped.
    ///
    /// Nothing an operator writes reaches this. It says that the two halves have to come from one
    /// revision, and a caller that mixes them hears about it rather than losing a rule quietly.
    #[test]
    fn a_rule_the_program_does_not_hold_is_refused() {
        let error = checked([rule(0, r"^ads\.", Action::Block)], Action::Block);
        let BlocklistError::Pattern { pattern, problem } = &error else {
            panic!("{error}");
        };
        assert_eq!(pattern, r"^ads\.");
        assert_eq!(*problem, PatternProblem::Uncompiled);
    }

    /// The program holds the pattern of every rule of the revision, whichever stage takes it.
    ///
    /// One program per revision, so the allow rules and the other groups' rules are in it as well.
    /// That is what makes the engine's size limit a limit on the revision (ADR-034).
    #[test]
    fn the_program_holds_the_pattern_of_every_rule() {
        let held = [
            rule(0, r"^ads\.", Action::Block),
            rule(1, r"^adv\.", Action::Allow),
        ];
        let programs =
            Programs::compile(held.iter().map(|rule| rule.pattern.as_str())).expect("both compile");
        assert_eq!(programs.len(), 2, "the allow rule's pattern is in it too");

        let block = Patterns::of(
            held.iter().cloned(),
            Action::Block,
            &GroupName::default_group(),
            &programs,
        )
        .expect("the block half");
        assert_eq!(block.len(), 1, "and this half takes one of the two rules");
    }

    /// One pattern written by two rules is one entry in the program.
    ///
    /// The common case is two groups that take the same rule. It is also what keeps a revision of
    /// two hundred rules from building a program per group.
    #[test]
    fn one_pattern_written_twice_is_one_entry() {
        let programs =
            Programs::compile([r"^ads\.", r"^ads\.", r"^adv\."]).expect("three patterns");
        assert_eq!(programs.len(), 2);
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
        let blocking = built(rules.clone(), Action::Block, &kids).unwrap();
        assert_eq!(
            blocking.len(),
            2,
            "the kids' rule and the rule for everyone"
        );

        let allowing = built(rules.clone(), Action::Allow, &GroupName::default_group()).unwrap();
        assert_eq!(allowing.len(), 1);
        let matched = allowing
            .matched(&name("ads.example.com"), RecordType::A)
            .expect("the allow rule");
        assert_eq!(matched.order, 0);

        let default = built(rules, Action::Block, &GroupName::default_group()).unwrap();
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
        let mut nothing = RegexRule::new(0, String::from(r"^ads\."), Action::Block);
        nothing.qtype = Some(Vec::new());
        let error = checked([Arc::new(nothing)], Action::Block);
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
        let error = checked([Arc::new(greedy)], Action::Block);
        let text = error.to_string();
        assert!(text.contains("17"), "{text}");
        assert!(text.contains("16"), "{text}");
    }

    /// One type named twice is one type, which is what the type limit counts.
    ///
    /// A rule is held once whatever it names, so nothing here is read twice. What the duplicate
    /// reaches is [`MAX_TYPES`], and `a_rule_naming_too_many_types_is_refused` is that limit.
    #[test]
    fn a_type_named_twice_is_one_type() {
        let mut twice = RegexRule::new(0, String::from(r"^ads\."), Action::Block);
        twice.qtype = Some(vec![RecordType::A, RecordType::A]);
        assert_eq!(
            twice.distinct_types().map(|types| types.len()),
            Some(1),
            "one type, counted once"
        );
        let patterns = compile([Arc::new(twice)]).unwrap();
        assert_eq!(patterns.len(), 1);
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
        let mut nobody = RegexRule::new(0, String::from(r"^ads\."), Action::Block);
        nobody.groups = Some(Vec::new());
        let error = checked([Arc::new(nobody)], Action::Block);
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
        let error = checked([rule(0, "", Action::Block)], Action::Block);
        let text = error.to_string();
        assert!(text.contains("matches every name"), "{text}");
    }

    /// An allow rule that carries an answer is refused.
    ///
    /// An allow rule answers nothing, so a mode on one is a setting nothing reads. The allow
    /// stage is what takes it, so that is the stage this asks. Review found that the type
    /// accepted one.
    #[test]
    fn an_allow_rule_that_answers_is_refused() {
        let mut answering = RegexRule::new(0, String::from(r"^ads\."), Action::Allow);
        answering.mode = Some(tadoru_core::Blocked::NxDomain);
        let error = checked([Arc::new(answering)], Action::Allow);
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

    /// Every rule reads the position of its own pattern, after a duplicate shortened the program.
    ///
    /// The program holds distinct patterns, so a rule's position is where its pattern sits rather
    /// than where the rule sits in the file. The third rule of this test is the second pattern, and
    /// a list that handed out rule numbers would read past the program and match nothing. Review
    /// asked for an assertion on the answer, because a count of rules passes either way.
    #[test]
    fn a_rule_reads_the_position_of_its_own_pattern() {
        let held = [
            rule(0, r"^ads\.", Action::Block),
            rule(1, r"^ads\.", Action::Block),
            rule(2, r"^news\.", Action::Block),
        ];
        let built = compile(held.iter().cloned()).expect("three rules, two patterns");
        assert_eq!(
            built.programs().len(),
            2,
            "the duplicate is one program entry"
        );
        assert_eq!(built.len(), 3, "and the three rules are all held");

        let ads = built
            .matched(&name("ads.example.com"), RecordType::A)
            .expect("the first rule matches");
        assert_eq!(ads.order, 0, "a rule read another pattern's answer");
        let news = built
            .matched(&name("news.example.com"), RecordType::A)
            .expect("the third rule matches");
        assert_eq!(news.order, 2, "a rule read another pattern's answer");
        assert!(
            built
                .matched(&name("other.example.com"), RecordType::A)
                .is_none()
        );
    }

    /// A rule list built against another program is refused rather than matched.
    ///
    /// The other revision here holds the same four patterns with two of them swapped. So every
    /// position is in range, and a group that took the pair would answer with the wrong rule rather
    /// than panicking or matching nothing. Review found that public fields let a caller build one.
    ///
    /// Both halves hold two rules, and the pattern that moved is the second rule of the allow half.
    /// So a constructor that read one rule, or one half, passes the first assertion and fails this
    /// one. Review found a version of this test with an empty allow half.
    #[test]
    fn a_group_whose_rules_came_from_another_program_is_refused() {
        let held = [
            rule(0, r"^ads\.", Action::Allow),
            rule(1, r"^news\.", Action::Allow),
            rule(2, r"^shop\.", Action::Block),
            rule(3, r"^cdn\.", Action::Block),
        ];
        let halves = |programs: &Programs| {
            let half = |action| {
                Arc::new(
                    Patterns::of(
                        held.iter().cloned(),
                        action,
                        &GroupName::default_group(),
                        programs,
                    )
                    .expect("a half"),
                )
            };
            (half(Action::Allow), half(Action::Block))
        };
        let mine = Arc::new(
            Programs::compile([r"^ads\.", r"^news\.", r"^shop\.", r"^cdn\."])
                .expect("four patterns"),
        );
        let (allow, block) = halves(&mine);
        assert!(
            GroupPatterns::new(Arc::clone(&mine), Arc::clone(&allow), Arc::clone(&block)).is_ok()
        );

        // `^news\.` moves from position one to position two, and `^shop\.` takes its place.
        let other = Arc::new(
            Programs::compile([r"^ads\.", r"^shop\.", r"^news\.", r"^cdn\."])
                .expect("the other order"),
        );
        let error = GroupPatterns::new(other, Arc::clone(&allow), Arc::clone(&block))
            .expect_err("the positions belong to the other program");
        let BlocklistError::Pattern { pattern, problem } = &error else {
            panic!("{error}");
        };
        assert_eq!(pattern, r"^news\.", "the first rule of the half was fine");
        assert_eq!(*problem, PatternProblem::Displaced);

        // The allow half is right and the block half is not: positions zero and one are where the
        // allow rules say, and the two block patterns are swapped. So a check that walked the allow
        // half alone takes this pair.
        let block_moved = Arc::new(
            Programs::compile([r"^ads\.", r"^news\.", r"^cdn\.", r"^shop\."])
                .expect("the block patterns swapped"),
        );
        let error = GroupPatterns::new(block_moved, Arc::clone(&allow), Arc::clone(&block))
            .expect_err("the block half belongs to the other program");
        let BlocklistError::Pattern { pattern, problem } = &error else {
            panic!("{error}");
        };
        assert_eq!(pattern, r"^shop\.", "the allow half was fine");
        assert_eq!(*problem, PatternProblem::Displaced);

        let short = Arc::new(Programs::compile([r"^ads\."]).expect("one pattern"));
        let error = GroupPatterns::new(short, allow, block)
            .expect_err("the program does not hold the pattern");
        let BlocklistError::Pattern { pattern, problem } = &error else {
            panic!("{error}");
        };
        assert_eq!(pattern, r"^news\.");
        assert_eq!(*problem, PatternProblem::Uncompiled);
    }

    /// The two halves the other way round are refused rather than read.
    ///
    /// Every position is right, because the two lists came from this program. What is wrong is the
    /// half each list is in, and reading a block rule as an allow rule lets a name through that an
    /// operator wrote a rule to block. Review found that the position check alone took this pair.
    #[test]
    fn a_group_whose_halves_are_the_wrong_way_round_is_refused() {
        let held = [
            rule(0, r"^ads\.", Action::Block),
            rule(1, r"^news\.", Action::Allow),
        ];
        let programs = Arc::new(
            Programs::compile(held.iter().map(|rule| rule.pattern.as_str())).expect("two patterns"),
        );
        let half = |action| {
            Arc::new(
                Patterns::of(
                    held.iter().cloned(),
                    action,
                    &GroupName::default_group(),
                    &programs,
                )
                .expect("a half"),
            )
        };
        let (allow, block) = (half(Action::Allow), half(Action::Block));
        assert!(
            GroupPatterns::new(
                Arc::clone(&programs),
                Arc::clone(&allow),
                Arc::clone(&block)
            )
            .is_ok()
        );

        let error = GroupPatterns::new(Arc::clone(&programs), block, Arc::clone(&allow))
            .expect_err("the halves are the wrong way round");
        let BlocklistError::Pattern { pattern, problem } = &error else {
            panic!("{error}");
        };
        assert_eq!(pattern, r"^ads\.", "the block rule in the allow half");
        assert_eq!(
            *problem,
            PatternProblem::WrongHalf {
                half: String::from("allow")
            }
        );

        // The allow list in both halves, so the allow half is right and the block half is not. A
        // check that walked the allow half alone takes this pair.
        let error = GroupPatterns::new(programs, Arc::clone(&allow), allow)
            .expect_err("the block half holds allow rules");
        let BlocklistError::Pattern { pattern, problem } = &error else {
            panic!("{error}");
        };
        assert_eq!(pattern, r"^news\.", "the allow rule in the block half");
        assert_eq!(
            *problem,
            PatternProblem::WrongHalf {
                half: String::from("block")
            }
        );
    }

    /// One search, and each half answers out of its own rules.
    ///
    /// The allow half and the block half read one answer, so a group that crossed them would
    /// answer an allow rule where a block rule matched. Review found a test that compared the
    /// lengths of the two halves, which a swap passes.
    #[test]
    fn a_group_searches_once_and_each_half_answers_for_itself() {
        let held = [
            rule(0, r"^ads\.", Action::Block),
            rule(1, r"^news\.", Action::Allow),
        ];
        let programs = Arc::new(
            Programs::compile(held.iter().map(|rule| rule.pattern.as_str())).expect("two patterns"),
        );
        let half = |action| {
            Arc::new(
                Patterns::of(
                    held.iter().cloned(),
                    action,
                    &GroupName::default_group(),
                    &programs,
                )
                .expect("a half"),
            )
        };
        let (allow, block) = (half(Action::Allow), half(Action::Block));
        let group = GroupPatterns::new(programs, allow, block).expect("one revision");

        let blocked = group.search(&name("ads.example.com"));
        assert_eq!(blocked.block(RecordType::A).map(|rule| rule.order), Some(0));
        assert!(blocked.allow(RecordType::A).is_none());

        let allowed = group.search(&name("news.example.com"));
        assert_eq!(allowed.allow(RecordType::A).map(|rule| rule.order), Some(1));
        assert!(allowed.block(RecordType::A).is_none());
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

    /// A revision's patterns over the engine's size limit are refused together.
    ///
    /// The limit is an argument here, because reaching thirty-two megabytes needs a pattern nobody
    /// writes. The crossing point is searched for rather than written down: it is an engine
    /// internal, and a number here would pass for the wrong reason after the crate changed. What
    /// the search wants is a limit that takes each pattern alone and not the two together, which
    /// is where the failure belongs to the program rather than to either pattern.
    #[test]
    fn a_program_too_large_for_the_engine_is_refused_as_a_set() {
        const ONE: &str = r"^ad[sx]?[0-9]*\.";
        const TWO: &str = r"^adv[0-9]?\.";

        let tight = (64..=64 * 1024)
            .step_by(64)
            .find(|&limit| fits(&[ONE], limit) && fits(&[TWO], limit) && !fits(&[ONE, TWO], limit))
            .expect("a limit that takes each alone and not both");

        let error = Programs::compile_within([ONE, TWO], tight).expect_err("over the limit");
        let BlocklistError::PatternSet {
            patterns, limit, ..
        } = &error
        else {
            panic!("{error}");
        };
        assert_eq!(*patterns, 2, "the program rather than a pattern in it");
        assert_eq!(*limit, tight);
    }

    /// A full revision of patterns nobody would call small fits the real limit.
    ///
    /// The refusal above uses a limit of its own, so nothing there says the shipped number is
    /// usable. This is the other half of the claim in ADR-034: [`MAX_PATTERNS`] patterns of a
    /// thousand repetitions each build one program under [`REVISION_BYTES`]. A thousand is far past
    /// what a host pattern needs, so an operator who writes rules does not meet the limit. Review
    /// asked for the accepting case, because a test of the refusal alone permits a limit of zero.
    #[test]
    fn a_full_revision_of_heavy_patterns_fits_the_real_limit() {
        let heavy: Vec<String> = (0..MAX_PATTERNS)
            .map(|at| format!("^a{{1000}}b{at}$"))
            .collect();
        let programs = Programs::compile(heavy.iter().map(String::as_str))
            .expect("two hundred heavy patterns fit thirty-two megabytes");
        assert_eq!(programs.len(), MAX_PATTERNS);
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

        let error = Programs::compile_within([ONE], TIGHT).expect_err("over the limit");
        let BlocklistError::Pattern { pattern, problem } = &error else {
            panic!("{error}");
        };
        assert_eq!(pattern, ONE);
        assert_eq!(*problem, PatternProblem::TooLarge { limit: TIGHT });
    }

    /// The pattern of an inverted rule is in the one program with the rest.
    ///
    /// It held a compiled expression of its own until one program per revision, which is what took
    /// the limit of eight inverted rules per group away (ADR-034). So its size is bounded by the
    /// same number every other pattern is.
    #[test]
    fn an_inverted_rule_is_in_the_one_program() {
        const TIGHT: usize = 64;
        const ONE: &str = r"^ad[sx]?[0-9]*\.";

        let mut inside_out = RegexRule::new(0, String::from(ONE), Action::Block);
        inside_out.invert = true;
        let held = [Arc::new(inside_out)];
        let error = Programs::compile_within(held.iter().map(|rule| rule.pattern.as_str()), TIGHT)
            .expect_err("over the limit");
        let BlocklistError::Pattern { pattern, problem } = &error else {
            panic!("{error}");
        };
        assert_eq!(pattern, ONE);
        assert_eq!(*problem, PatternProblem::TooLarge { limit: TIGHT });

        let programs = Arc::new(Programs::compile([ONE]).expect("the real limit takes it"));
        let patterns = Arc::new(
            Patterns::of(held, Action::Block, &GroupName::default_group(), &programs)
                .expect("the block half"),
        );
        assert_eq!(programs.len(), 1, "one program entry, not one program each");
        assert_eq!(patterns.len(), 1);

        // And it reads that one entry the other way round. Review found this test passing
        // whatever `invert` held, because it asked only where the pattern went.
        let group = GroupPatterns::new(programs, Arc::default(), patterns).expect("one revision");
        assert!(
            group
                .search(&name("ads.example.com"))
                .block(RecordType::A)
                .is_none(),
            "the pattern matched, so the inverted rule does not fire"
        );
        assert_eq!(
            group
                .search(&name("news.example.com"))
                .block(RecordType::A)
                .map(|rule| rule.order),
            Some(0),
            "the pattern did not match, so the inverted rule fires"
        );
    }
}
