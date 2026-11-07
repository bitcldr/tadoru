//! A body in, four sets and six counts out, and what those sets say about one name.
//!
//! Four sets rather than two, because an exception carries the same two shapes a block
//! does: `block_exact`, `block_subtree`, `allow_exact`, `allow_subtree`.
//!
//! The decision is three answers rather than an `Option`. A per-source loop that returns a
//! block on the first hit cannot honor an allow rule in a later source, and a loop that
//! returns nothing cannot tell "allowed here" from "not listed here".
//!
//! See `docs/04-blocking-and-first-deploy/01-blocklist-engine.md`.

use crate::line::{Line, Reading};
use crate::name::{Key, text_of};
use crate::set::{Building, Names};
use crate::{Action, BlocklistError, Name};

/// Why some text is not a source id.
///
/// A detail enum, not the crate error, which is `BlocklistError` (`06-rust-style.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdProblem {
    Empty,
    TooLong { bytes: usize, limit: usize },
    Character { byte: u8 },
}

impl core::fmt::Display for IdProblem {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => write!(out, "it is empty"),
            Self::TooLong { bytes, limit } => {
                write!(out, "it is {bytes} bytes, and an id holds {limit}")
            }
            Self::Character { byte } => write!(
                out,
                "it holds the byte {byte:#04x}, and an id holds lower case letters, digits and -"
            ),
        }
    }
}

/// What a source is called.
///
/// It names three things: the files the content is written to, the `block_list` column of a
/// blocked query's log row, and the source in every report. So it is checked like a name
/// rather than kept as a string. Without the check a source called `../../etc` decides
/// where a file is written.
///
/// No word is reserved. A blocked row says in its own column what kind of rule matched
/// (`06-client-groups.md`), so a source called `manual` or `regex` is a source like any
/// other.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceId(String);

impl serde::Serialize for SourceId {
    fn serialize<S: serde::Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        out.serialize_str(self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for SourceId {
    /// Through the same check a configuration file goes through, because an id names a file. A
    /// record somebody edited by hand can hold anything, and `../../etc` as an id would decide
    /// where a file is written.
    fn deserialize<D: serde::Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;

        let text = String::deserialize(from)?;
        Self::new(&text)
            .map_err(|problem| D::Error::custom(format!("{text} is not an id: {problem}")))
    }
}

impl SourceId {
    /// The longest id, in bytes.
    pub const MAX: usize = 40;

    /// Read one id.
    ///
    /// Uniqueness is not checked here. One file holds the sources, and the file is what
    /// knows whether an id is in it twice.
    pub fn new(text: &str) -> Result<Self, IdProblem> {
        if text.is_empty() {
            return Err(IdProblem::Empty);
        }
        if text.len() > Self::MAX {
            return Err(IdProblem::TooLong {
                bytes: text.len(),
                limit: Self::MAX,
            });
        }
        for byte in text.bytes() {
            let allowed = byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
            if !allowed {
                return Err(IdProblem::Character { byte });
            }
        }
        Ok(Self(String::from(text)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Display for SourceId {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str(&self.0)
    }
}

/// Whose blocks a source's own allow rules cancel.
///
/// `Source` is the default, and the reason is the publisher. An Adblock-style list ships
/// thousands of exceptions, and a global one from one publisher quietly turns off a malware
/// list somebody else maintains.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Exceptions {
    /// This source only.
    #[default]
    Source,
    /// Every source, the way an operator's own allow entry works.
    Global,
}

/// What one pass over a source produced.
///
/// `rules` is the number an operator compares against the count the publisher declares. It
/// is taken after de-duplication, because a list holding one name twice holds one rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Lines in the body.
    pub lines: u32,
    /// Unique names accepted, over all four sets.
    pub rules: u32,
    /// Accepted lines whose name was already there.
    pub duplicates: u32,
    /// What was meant to be a rule: everything a body held except the ignored.
    ///
    /// Per rule, the same as the counts beside it. A hosts line of one address and three names
    /// is three candidates, because it is three rules somebody wrote. Counting it as one line
    /// made the invalid share a number over a smaller number, and a hosts line with one bad
    /// name in it read as 200 percent invalid. Found by review, twice.
    ///
    /// It is the denominator of the invalid share
    /// (`04-blocking-and-first-deploy/02-atomic-list-compilation.md`), and it counts before
    /// de-duplication, so it is not `rules` plus the rest.
    pub candidates: u32,
    /// Comments, blank lines, real hosts mappings, and the machine's own names.
    pub ignored: u32,
    /// Lines this build does not read, which is Adblock Plus and dnsmasq today.
    pub unsupported: u32,
    /// Lines that look like a rule and are not a usable name.
    pub invalid: u32,
    /// Which shapes the unsupported lines were.
    ///
    /// The same total as `unsupported`, broken down. A source of Adblock rules and a source of
    /// element-hiding rules both read as "unsupported" without this, and one of them is a list this
    /// server can never use (`03-abp-syntax.md`).
    pub unread: crate::line::UnreadCounts,
    /// Rules a `$badfilter` line took out of this source.
    ///
    /// Beside the counts of what arrived, because a cancellation is a line the publisher wrote that
    /// removes another line they wrote. A cancellation that matched nothing is in
    /// `cancels_unmatched`.
    pub cancelled: u32,
    /// Cancellations that matched no rule in this source.
    ///
    /// A publisher cancelling a rule they took out already, or a rule in another list. It is counted
    /// rather than refused: the list is still a list (`03-abp-syntax.md`).
    pub cancels_unmatched: u32,
}

/// Where the rule that answered came from.
///
/// It is the `block_origin` column of a blocked query's log row
/// (`04-blocking-and-first-deploy/06-client-groups.md`). A typed value rather than a source id
/// and a word in one field: a source called `baseline` collides with a word, and two sets of an
/// operator's own entries are the same type in two places. The sets cannot say which of the two
/// they are, so whoever puts a set in a tier says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin<'a> {
    /// A blocklist source, by the id `blocking.toml` gave it.
    Source(&'a SourceId),
    /// A top-level entry of `blocking.toml`, which every group that tests anything reads.
    Baseline,
    /// An entry of the client's own group in `clients.toml`.
    Group,
}

impl<'a> Origin<'a> {
    /// The word the log row carries.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Source(_) => "source",
            Self::Baseline => "baseline",
            Self::Group => "group",
        }
    }

    /// The source id, for the origin that has one.
    ///
    /// It is the `block_list` column and the `source` label of the blocked counter. An
    /// operator's own entry belongs to no list, so it answers `None` here and the caller says
    /// what it writes in place of a name.
    pub const fn list(self) -> Option<&'a SourceId> {
        match self {
            Self::Source(id) => Some(id),
            Self::Baseline | Self::Group => None,
        }
    }
}

/// Which rule answered, and where it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Matched<'a> {
    /// The source, the baseline entries or the group's entries.
    pub origin: Origin<'a>,
    /// The rule as this server holds it, encoded.
    pub name: &'a [u8],
    /// Whether the rule covers the names under it.
    pub subtree: bool,
}

impl Matched<'_> {
    /// The rule as an operator reads it: `name`, or `*.name` where it covers the subtree.
    ///
    /// This is the `block_rule` column of a blocked query's log row. It is the rule this
    /// server compiled rather than the bytes the publisher wrote.
    pub fn rule(&self) -> String {
        let name = text_of(self.name);
        match self.subtree {
            true => format!("*.{name}"),
            false => name,
        }
    }
}

/// What a set of rules says about one name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision<'a> {
    /// An allow rule answered, so the query is answered normally.
    Allowed(Matched<'a>),
    /// A block rule answered, and no allow rule cancelled it.
    Blocked(Matched<'a>),
    /// Nothing here is about this name.
    Unlisted,
}

/// One rule that covers a name, and what it did in the test of [`crate::decide`].
///
/// What [`crate::matches`] answers, for the blocking search of
/// `10-web-console/05-blocking-and-clients.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Match<'a> {
    /// Whether the rule allows the name or blocks it.
    pub action: crate::Action,
    /// The rule, and the tier or the source it came from.
    pub hit: Matched<'a>,
    /// What the rule did.
    pub effect: Effect,
}

/// What one rule did in the test, by the first of these that holds for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// This rule is the hit of the [`Decision`].
    Decides,
    /// A block that an allow of its own source cancels.
    Cancelled,
    /// An allow of one source that cancels the block of that source.
    Cancels,
    /// The test reads it, and it changes nothing.
    Unused,
}

impl Effect {
    /// The word of the blocking search for this effect: `decides`, `cancelled`, `cancels` or
    /// `unused` (`10-web-console/05-blocking-and-clients.md`).
    ///
    /// Here, as [`crate::Action::word`] is, so that every reader spells an effect the same way.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Decides => "decides",
            Self::Cancelled => "cancelled",
            Self::Cancels => "cancels",
            Self::Unused => "unused",
        }
    }
}

/// Four sets of names, and nothing about where they came from.
///
/// A source has one of these, and so does an operator's own list of entries. Keeping the
/// sets apart from the identity is what lets a group hold entries without pretending to be
/// a source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    block_exact: Names,
    block_subtree: Names,
    allow_exact: Names,
    allow_subtree: Names,
}

impl Default for Rules {
    /// Rules about nothing. The same as `empty`, for a caller that holds a `Rules` in a
    /// type of its own and derives its default.
    fn default() -> Self {
        Self::empty()
    }
}

impl Rules {
    /// Rules about nothing, which is what a source with no entries compiles to.
    pub fn empty() -> Self {
        Self {
            block_exact: Names::empty(),
            block_subtree: Names::empty(),
            allow_exact: Names::empty(),
            allow_subtree: Names::empty(),
        }
    }

    /// The block rules that cover the name and nothing under it.
    ///
    /// Four accessors rather than one list, because a caller outside this crate wants one of
    /// them by name. A fuzz target walks a set that loaded from disk and holds it to what the
    /// matcher needs, and a report over a source's own rules is the other reader.
    pub fn blocks_exact(&self) -> &Names {
        &self.block_exact
    }

    /// The block rules that cover the name and everything under it.
    pub fn blocks_subtree(&self) -> &Names {
        &self.block_subtree
    }

    /// The allow rules that cover the name and nothing under it.
    pub fn allows_exact(&self) -> &Names {
        &self.allow_exact
    }

    /// The allow rules that cover the name and everything under it.
    pub fn allows_subtree(&self) -> &Names {
        &self.allow_subtree
    }

    /// The four sets, in the order the artifact writes them.
    ///
    /// `pub(crate)` for the same reason as `Names::parts`: which four sets there are and in what
    /// order is this crate's business.
    pub(crate) fn sets(&self) -> [&Names; 4] {
        [
            &self.block_exact,
            &self.block_subtree,
            &self.allow_exact,
            &self.allow_subtree,
        ]
    }

    /// Four sets, in that same order, as one value.
    pub(crate) fn from_sets(
        block_exact: Names,
        block_subtree: Names,
        allow_exact: Names,
        allow_subtree: Names,
    ) -> Self {
        Self {
            block_exact,
            block_subtree,
            allow_exact,
            allow_subtree,
        }
    }

    /// How many rules these two hold in common.
    ///
    /// Set by set, because a rule is its shape and its name together: the same name as an exact
    /// rule here and a subtree rule there is not the same rule. A count comparison misses that,
    /// and so does one that ignores the shape (`02-atomic-list-compilation.md`).
    pub fn overlap(&self, other: &Self) -> usize {
        self.block_exact.overlap(&other.block_exact)
            + self.block_subtree.overlap(&other.block_subtree)
            + self.allow_exact.overlap(&other.allow_exact)
            + self.allow_subtree.overlap(&other.allow_subtree)
    }

    /// How many block rules there are, over the exact set and the subtree set.
    ///
    /// The floor gate counts these rather than every rule. A source of nothing but allow rules
    /// blocks nothing, and counting them let it pass
    /// (`04-blocking-and-first-deploy/02-atomic-list-compilation.md`).
    pub fn block_rules(&self) -> usize {
        self.block_exact.len() + self.block_subtree.len()
    }

    /// How many allow rules there are.
    pub fn allow_rules(&self) -> usize {
        self.allow_exact.len() + self.allow_subtree.len()
    }

    /// How many rules of this action there are: `block_rules` or `allow_rules`.
    ///
    /// What the floor gate counts, with the action of the source. A block source is held to its
    /// block rules, as before. An allow source has no block rule, so it is held to its allow
    /// rules (`11-console-parity/02-allow-and-block-lists.md`).
    pub fn rules_of(&self, action: Action) -> usize {
        match action {
            Action::Block => self.block_rules(),
            Action::Allow => self.allow_rules(),
        }
    }

    /// How many rules there are, over the four sets.
    pub fn len(&self) -> usize {
        self.block_exact.len()
            + self.block_subtree.len()
            + self.allow_exact.len()
            + self.allow_subtree.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// How many bytes the four sets hold, for the report an operator reads.
    pub fn bytes(&self) -> usize {
        self.block_exact.bytes()
            + self.block_subtree.bytes()
            + self.allow_exact.bytes()
            + self.allow_subtree.bytes()
    }

    /// What these rules say, with the allow rules cancelling the block rules.
    ///
    /// The caller says what a hit here is called, because these four sets do not know. The same
    /// type holds a source's rules, the baseline entries and one group's entries, and the log
    /// row has to tell the three apart (`04-blocking-and-first-deploy/06-client-groups.md`).
    pub fn decide<'a>(&'a self, origin: Origin<'a>, key: &Key) -> Decision<'a> {
        if let Some(hit) = self.allows(origin, key) {
            return Decision::Allowed(hit);
        }
        match self.blocks(origin, key) {
            Some(hit) => Decision::Blocked(hit),
            None => Decision::Unlisted,
        }
    }

    /// The allow rule that answers for this name, if one does.
    pub fn allows<'a>(&'a self, origin: Origin<'a>, key: &Key) -> Option<Matched<'a>> {
        found(origin, &self.allow_exact, &self.allow_subtree, key)
    }

    /// The block rule that answers for this name, if one does.
    pub fn blocks<'a>(&'a self, origin: Origin<'a>, key: &Key) -> Option<Matched<'a>> {
        found(origin, &self.block_exact, &self.block_subtree, key)
    }
}

/// The rule that answers for `key`, from one exact set and one subtree set.
///
/// The exact set answers one search of the whole name. The subtree set answers one search
/// per ancestor, from the whole name down to the first label, so the most specific rule is
/// the one reported. One search cannot answer the subtree question: a name sorts between
/// two entries that are not its ancestors.
fn found<'a>(
    origin: Origin<'a>,
    exact: &'a Names,
    subtree: &'a Names,
    key: &Key,
) -> Option<Matched<'a>> {
    if let Some(at) = exact.find(key.encoded()) {
        return Some(Matched {
            origin,
            // The bytes of the rule are the bytes of the name it matched.
            name: exact.get(at)?,
            subtree: false,
        });
    }
    for ancestor in key.ancestors() {
        if let Some(at) = subtree.find(ancestor) {
            return Some(Matched {
                origin,
                name: subtree.get(at)?,
                subtree: true,
            });
        }
    }
    None
}

/// What this build's reader and encoding are, for the fingerprint of a compiled set.
///
/// Bump it when the reader, the name rules or the encoding change. A set compiled by an older
/// reader is a set built under rules nobody is running, and the fingerprint is what says so
/// (`02-atomic-list-compilation.md`). `config` puts this in the hash, because `config` is what
/// hashes the rest of the inputs.
/// Version 2 reads the Adblock Plus forms, which version 1 counted as unsupported
/// (`03-abp-syntax.md`). A body compiled by version 1 holds none of those rules, so a set from it is
/// not the set this build would make of the same bytes. Found by review.
pub const READER_VERSION: u32 = 2;

/// A fingerprint of the inputs a compiled set was made from.
///
/// Two of them are equal where the settings that decide the compiled bytes are equal: the
/// format, the `subtree` rule, the `exceptions` scope and the reader's own version. Not where
/// the body came from: an operator who corrects a typo in an address must keep serving what
/// that source last held, and a fingerprint over the address empties it instead. A request
/// compares the one on a compiled set with the one its own revision names, so it never reads a
/// set built for settings nobody is running (`02-atomic-list-compilation.md`).
///
/// The bytes come from the caller. Hashing them is `config`'s job, because `config` is what
/// knows the settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Checksum([u8; 32]);

impl Checksum {
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// One from the hexadecimal a record shows, or `None` where the text is not that.
    ///
    /// What a caller naming a body sends: `tadoru blocklist accept` and the route behind it. It is
    /// here rather than in either of them, because the spelling belongs to the type.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() != 64 {
            return None;
        }
        let mut bytes = [0u8; 32];
        for (at, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(text.get(at * 2..at * 2 + 2)?, 16).ok()?;
        }
        Some(Self(bytes))
    }
}

impl serde::Serialize for Checksum {
    /// Hexadecimal, which is what a record on disk carries and what an operator copies into
    /// `tadoru blocklist accept`.
    fn serialize<S: serde::Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        out.serialize_str(&self.to_string())
    }
}

impl<'de> serde::Deserialize<'de> for Checksum {
    /// The same hexadecimal, back. Anything else is a refusal rather than a checksum of zeroes: a
    /// wrong one would say a body this server never saw is the one it refused.
    fn deserialize<D: serde::Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;

        let text = String::deserialize(from)?;
        if text.len() != 64 {
            return Err(D::Error::custom(format!(
                "a checksum is 64 hexadecimal characters, and this is {}",
                text.len()
            )));
        }
        let mut bytes = [0u8; 32];
        for (at, byte) in bytes.iter_mut().enumerate() {
            let piece = text
                .get(at * 2..at * 2 + 2)
                .ok_or_else(|| D::Error::custom("a checksum is 64 hexadecimal characters"))?;
            *byte = u8::from_str_radix(piece, 16)
                .map_err(|_| D::Error::custom(format!("{piece} is not hexadecimal")))?;
        }
        Ok(Self(bytes))
    }
}

impl core::fmt::Display for Checksum {
    /// Hexadecimal, which is what a record and a log line carry.
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for byte in &self.0 {
            write!(out, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// One compiled source, shared by every group that uses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compiled {
    pub id: SourceId,
    pub rules: Rules,
    pub scope: Exceptions,
    pub counts: Counts,
    /// What this set was compiled from, so a revision can tell whether it is the set that
    /// revision asked for.
    pub inputs: Checksum,
}

impl Compiled {
    /// What this source says about the name.
    ///
    /// Its own allow rules cancel its own block rules, whatever its `Exceptions` scope
    /// says. The scope decides whether they cancel another source's blocks, which is the
    /// group evaluation in `crate::decide`.
    pub fn decide(&self, key: &Key) -> Decision<'_> {
        self.rules.decide(Origin::Source(&self.id), key)
    }

    /// The allow rule that answers for this name, if one does.
    pub fn allows(&self, key: &Key) -> Option<Matched<'_>> {
        self.rules.allows(Origin::Source(&self.id), key)
    }

    /// The block rule that answers for this name, if one does, with no allow rule read.
    ///
    /// For a caller that read the allow rules already: `decide` reads them again, and a source
    /// whose exceptions are global was searched twice for every query. The two rule sets are
    /// sorted and searched by bisection, so the second search is cheap and not free. Found by
    /// review.
    pub fn blocks(&self, key: &Key) -> Option<Matched<'_>> {
        self.rules.blocks(Origin::Source(&self.id), key)
    }
}

/// What a revision names, and what the map of compiled sets answers to.
///
/// The id **and** the fingerprint. Keying by the id alone serves a set compiled under settings
/// nobody is running: a pass that finishes between a revision landing and a request arriving
/// would replace the entry that request was going to read
/// (`02-atomic-list-compilation.md`). With both in the key, the two sets sit side by side for
/// the moment a change takes, and each request finds the one its own revision asked for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceKey {
    pub id: SourceId,
    pub inputs: Checksum,
}

impl SourceKey {
    pub fn new(id: SourceId, inputs: Checksum) -> Self {
        Self { id, inputs }
    }

    /// The key one compiled set answers to.
    pub fn of(compiled: &Compiled) -> Self {
        Self {
            id: compiled.id.clone(),
            inputs: compiled.inputs,
        }
    }
}

/// The compiled sets the query path reads.
///
/// The refresh task owns one of these behind a swap, and a request reads it once. Nothing
/// merges the sets per group: a merged set per group holds the big list once per group, and a
/// house with a kids group and a trusted group then pays for it twice
/// (`01-blocklist-engine.md`).
///
/// Written by copying: a pass that finishes one source builds the next map from this one and
/// the new entry. A map of a few `Arc` values is cheap to copy, and copying is what lets a
/// request read without a lock.
#[derive(Debug, Clone, Default)]
pub struct Sources {
    by_key: std::collections::BTreeMap<SourceKey, std::sync::Arc<Compiled>>,
}

impl Sources {
    /// No sources, which is what a server starts with.
    pub fn empty() -> Self {
        Self::default()
    }

    /// The set a revision asked for, where this map holds it.
    pub fn get(&self, key: &SourceKey) -> Option<&std::sync::Arc<Compiled>> {
        self.by_key.get(key)
    }

    /// This map and one more compiled set, under its own key.
    #[must_use]
    pub fn with(&self, compiled: std::sync::Arc<Compiled>) -> Self {
        let mut by_key = self.by_key.clone();
        by_key.insert(SourceKey::of(&compiled), compiled);
        Self { by_key }
    }

    /// This map with nothing but the sets these keys name.
    ///
    /// What a pass calls at its end, so a source the configuration no longer names stops
    /// answering, and so does a set compiled under settings a revision moved away from
    /// (`02-atomic-list-compilation.md`). At the end rather than at the start: narrowing first
    /// takes the old set away before the new one exists.
    #[must_use]
    pub fn only(&self, named: &[SourceKey]) -> Self {
        let by_key = self
            .by_key
            .iter()
            .filter(|(key, _)| named.contains(key))
            .map(|(key, compiled)| (key.clone(), std::sync::Arc::clone(compiled)))
            .collect();
        Self { by_key }
    }

    pub fn len(&self) -> usize {
        self.by_key.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }

    /// Every set in it, by key.
    pub fn keys(&self) -> impl Iterator<Item = &SourceKey> {
        self.by_key.keys()
    }

    /// Every set in it.
    ///
    /// What a report of what each source holds reads. The key carries the id as well, and this
    /// answers with the set, which is what the numbers come from.
    pub fn sets(&self) -> impl Iterator<Item = &std::sync::Arc<Compiled>> {
        self.by_key.values()
    }
}

/// A body on its way to four sets.
///
/// It appends into one arena per set rather than allocating per name, and sorts at the end.
/// A body of two million lines is two million pushes and four sorts.
#[derive(Debug)]
pub struct Compiler {
    reading: Reading,
    block_exact: Building,
    block_subtree: Building,
    allow_exact: Building,
    allow_subtree: Building,
    counts: Counts,
    /// The rules a `$badfilter` line takes out of this source, kept until the sets are built.
    ///
    /// A cancellation is not a rule and not a line to ignore, so it cannot go into a set and be
    /// removed later: the sets are sorted arenas. It waits here, and `finish` builds each set without
    /// the names it names (`03-abp-syntax.md`).
    cancels: Vec<(Name, bool, bool)>,
}

/// The cancellations of one kind, sorted, to look a name up in.
///
/// Two of them because a cancellation says whether it covers the names under the name, the same as
/// the rule it cancels. A duplicate cancellation is dropped by the sort, and the count of what was
/// cut comes from the sets rather than from here.
fn sorted_names(cancels: &[(Name, bool, bool)], subtree: bool, allow: bool) -> Names {
    let wanted: Vec<&[u8]> = cancels
        .iter()
        .filter(|(_, covers, side)| *covers == subtree && *side == allow)
        .map(|(name, _, _)| name.encoded())
        .collect();
    Names::sorted(wanted).unwrap_or_else(|_| Names::empty())
}

impl Compiler {
    pub fn new(reading: Reading) -> Self {
        Self {
            reading,
            block_exact: Building::new(),
            block_subtree: Building::new(),
            allow_exact: Building::new(),
            allow_subtree: Building::new(),
            cancels: Vec::new(),
            counts: Counts::default(),
        }
    }

    /// Read a whole body, one line at a time.
    ///
    /// A line ends at `\n`, and a `\r` before it goes with it. A file written on Windows is
    /// a file somebody points this server at.
    pub fn read_body(&mut self, body: &[u8]) -> Result<(), BlocklistError> {
        // The newline that ends the last line is not an empty line after it, and `wc -l` is
        // what an operator compares `lines` against. Splitting the raw body counted one
        // line too many for every file that ends the way files do.
        let body = body.strip_suffix(b"\n").unwrap_or(body);
        let body = body.strip_suffix(b"\r").unwrap_or(body);
        if body.is_empty() {
            return Ok(());
        }
        for line in body.split(|byte| *byte == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            self.read(line)?;
        }
        Ok(())
    }

    /// Read one line of a body and count it.
    ///
    /// One line can hold several rules: a hosts line is one address and one or more names.
    /// `lines` counts the line once, and the rules it holds are counted as each is added.
    pub fn read(&mut self, line: &[u8]) -> Result<(), BlocklistError> {
        self.counts.lines = self.counts.lines.saturating_add(1);
        let reading = self.reading;
        let mut refused = None;
        crate::line::read_each(line, reading, |read| {
            if refused.is_none()
                && let Err(error) = self.add(read)
            {
                refused = Some(error);
            }
        });
        match refused {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// What the counts hold so far.
    ///
    /// Before `finish`, so a gate that needs only the counts runs before the sort does. An
    /// HTML error page is refused without being compiled
    /// (`04-blocking-and-first-deploy/02-atomic-list-compilation.md`). `rules` and
    /// `duplicates` are zero until `finish` knows them.
    pub fn counts(&self) -> Counts {
        self.counts
    }

    /// Add a line somebody else read.
    ///
    /// This is how an operator's own entries and another dialect's reader
    /// (`03-abp-syntax.md`) reach the sets. It counts the answer and not the line, because
    /// an entry in a configuration file is not a line of a body.
    ///
    /// The action of the reading decides the side of each rule, as for a line of a body.
    pub fn add(&mut self, line: Line) -> Result<(), BlocklistError> {
        // Anything that is not ignored was meant to be a rule, whether it became one or not.
        if !matches!(line, Line::Ignored) {
            self.counts.candidates = self.counts.candidates.saturating_add(1);
        }
        match line {
            Line::Block { name, subtree } => self.push(&name, subtree, self.side(Action::Block)),
            Line::Allow { name, subtree } => self.push(&name, subtree, self.side(Action::Allow)),
            Line::Ignored => {
                self.counts.ignored = self.counts.ignored.saturating_add(1);
                Ok(())
            }
            Line::Unsupported(shape) => {
                self.counts.unsupported = self.counts.unsupported.saturating_add(1);
                // And which shape it was, because "nine modifier rules and 22 regular expressions"
                // is the answer an operator needs (`03-abp-syntax.md`).
                self.counts.unread.saw(shape);
                Ok(())
            }
            // A `$badfilter` rule, which is not a rule. It is kept until the sets are built, and
            // then it takes the matching block out of this source. In an allow compile every rule
            // is an allow rule, so a cancellation of either side takes out the allow rule of its
            // name.
            Line::Cancel {
                name,
                subtree,
                allow,
            } => {
                let side = self.side(match allow {
                    true => Action::Allow,
                    false => Action::Block,
                });
                self.cancels.push((name, subtree, side == Action::Allow));
                Ok(())
            }
            Line::Invalid(_) => {
                self.counts.invalid = self.counts.invalid.saturating_add(1);
                Ok(())
            }
        }
    }

    /// The four sets and the counts.
    ///
    /// `rules` and `duplicates` are known here rather than while reading, because
    /// de-duplication happens when the sets are sorted.
    pub fn finish(self) -> (Rules, Counts) {
        // The cancellations, as two sorted sets to look a name up in. A `$badfilter` cancels a block
        // inside its own source, which is the scope the modifier has (`03-abp-syntax.md`).
        let block_exact_cancels = sorted_names(&self.cancels, false, false);
        let block_subtree_cancels = sorted_names(&self.cancels, true, false);
        let allow_exact_cancels = sorted_names(&self.cancels, false, true);
        let allow_subtree_cancels = sorted_names(&self.cancels, true, true);

        let (block_exact, first, cut_one) = self.block_exact.build_without(&block_exact_cancels);
        let (block_subtree, second, cut_two) =
            self.block_subtree.build_without(&block_subtree_cancels);
        // An exception a `$badfilter` cancelled goes the same way. Taking an exception out can only
        // make this server block more, which is the safe direction, and leaving it in kept allowing a
        // name the publisher had cancelled. Found by review.
        let (allow_exact, third, cut_three) = self.allow_exact.build_without(&allow_exact_cancels);
        let (allow_subtree, fourth, cut_four) =
            self.allow_subtree.build_without(&allow_subtree_cancels);

        let rules = Rules {
            block_exact,
            block_subtree,
            allow_exact,
            allow_subtree,
        };
        let mut counts = self.counts;
        counts.cancelled = cut_one
            .saturating_add(cut_two)
            .saturating_add(cut_three)
            .saturating_add(cut_four);
        // A cancellation that took nothing out. The publisher cancelled a rule they had already
        // removed, or one another list holds.
        //
        // Counted over the cancellations as a set rather than as lines. A list that writes the same
        // `$badfilter` twice cancels one rule, and counting the lines said one of the two matched
        // nothing. Found by review.
        let asked = u32::try_from(
            block_exact_cancels
                .len()
                .saturating_add(block_subtree_cancels.len())
                .saturating_add(allow_exact_cancels.len())
                .saturating_add(allow_subtree_cancels.len()),
        )
        .unwrap_or(u32::MAX);
        counts.cancels_unmatched = asked.saturating_sub(counts.cancelled);
        counts.rules = u32::try_from(rules.len()).unwrap_or(u32::MAX);
        counts.duplicates = first
            .saturating_add(second)
            .saturating_add(third)
            .saturating_add(fourth);
        (rules, counts)
    }

    /// The side a rule lands on, from the side its line wrote.
    ///
    /// A block compile keeps the side of the line, as every compile did before a source could
    /// allow. An allow compile puts every rule on the allow side: a plain name, a hosts line,
    /// `||name^` and `@@||name^` alike, so its two block sets stay empty
    /// (`11-console-parity/02-allow-and-block-lists.md`).
    fn side(&self, written: Action) -> Action {
        match self.reading.action {
            Action::Block => written,
            Action::Allow => Action::Allow,
        }
    }

    /// One accepted name into the set it belongs to.
    fn push(&mut self, name: &Name, subtree: bool, side: Action) -> Result<(), BlocklistError> {
        let set = match (side, subtree) {
            (Action::Block, false) => &mut self.block_exact,
            (Action::Block, true) => &mut self.block_subtree,
            (Action::Allow, false) => &mut self.allow_exact,
            (Action::Allow, true) => &mut self.allow_subtree,
        };
        set.add(name.encoded())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn compiled(body: &str, reading: Reading) -> (Rules, Counts) {
        let mut compiler = Compiler::new(reading);
        compiler.read_body(body.as_bytes()).expect("room for it");
        compiler.finish()
    }

    fn key(text: &str) -> Key {
        Key::from(&Name::new(text.as_bytes()).expect("a name"))
    }

    fn blocked(rules: &Rules, text: &str) -> bool {
        matches!(
            rules.decide(Origin::Baseline, &key(text)),
            Decision::Blocked(_)
        )
    }

    #[test]
    fn a_source_id_is_checked_like_a_name() {
        assert_eq!(
            SourceId::new("hagezi-pro").map(|id| id.to_string()),
            Ok(String::from("hagezi-pro"))
        );
        assert_eq!(SourceId::new(""), Err(IdProblem::Empty));
        assert_eq!(
            SourceId::new("../../etc"),
            Err(IdProblem::Character { byte: b'.' })
        );
        assert_eq!(
            SourceId::new("Hagezi"),
            Err(IdProblem::Character { byte: b'H' })
        );
        assert_eq!(
            SourceId::new(&"a".repeat(SourceId::MAX + 1)),
            Err(IdProblem::TooLong {
                bytes: SourceId::MAX + 1,
                limit: SourceId::MAX
            })
        );
        assert!(SourceId::new("manual").is_ok(), "no word is reserved");
    }

    /// The publishers' own promise: an entry for `example.com` blocks `example.com` and
    /// `subdomain.example.com`, and does not block `thiseexample.com`.
    #[test]
    fn the_subtree_rule_is_a_label_boundary() {
        let (rules, _) = compiled("example.com\n", Reading::default());
        assert!(blocked(&rules, "example.com"));
        assert!(blocked(&rules, "subdomain.example.com"));
        assert!(!blocked(&rules, "thiseexample.com"));
    }

    /// `adsnot.example.com` is the name that matters. Its reversed form has the rule as a
    /// byte prefix, so a prefix test without the boundary rule blocks it.
    #[test]
    fn a_prefix_of_the_encoded_form_is_not_a_subdomain() {
        let (rules, _) = compiled("ads.example.com\n", Reading::default());
        assert!(blocked(&rules, "img.ads.example.com"));
        assert!(!blocked(&rules, "adsnot.example.com"));
        assert!(!blocked(&rules, "notads.example.com"));
    }

    /// This is the case one binary search gets wrong: the entry beside the query is a
    /// deeper name, and the ancestor is elsewhere in the set.
    #[test]
    fn an_ancestor_deeper_in_the_set_does_not_hide_a_shallower_rule() {
        let (rules, _) = compiled("ads.example.com\naaa.ads.example.com\n", Reading::default());
        assert!(blocked(&rules, "zzz.ads.example.com"));
        assert!(blocked(&rules, "ads.example.com"));
    }

    /// With `subtree = false` a rule is about its own name and nothing under it.
    #[test]
    fn an_exact_rule_blocks_itself_only() {
        let (rules, _) = compiled(
            "ads.example.com\n",
            Reading {
                subtree: false,
                ..Reading::default()
            },
        );
        assert!(blocked(&rules, "ads.example.com"));
        assert!(!blocked(&rules, "img.ads.example.com"));
    }

    /// A hosts line and a plain name are one rule, and the second one is a duplicate.
    #[test]
    fn one_name_twice_is_one_rule_and_one_duplicate() {
        let (rules, counts) = compiled(
            "0.0.0.0 ads.example.com\nads.example.com\n",
            Reading::default(),
        );
        assert_eq!(rules.len(), 1);
        assert_eq!(counts.rules, 1);
        assert_eq!(counts.duplicates, 1);
    }

    /// Every count is reported, from a body holding one of each.
    /// A `$badfilter` line takes the rule it names out of this source.
    ///
    /// The publisher wrote both lines. Reading the cancellation as a block would turn it into the
    /// thing it was cancelling, and ignoring it would leave the rule they meant to remove
    /// (`03-abp-syntax.md`).
    #[test]
    fn a_cancellation_removes_the_rule_it_names() {
        let body = "\
||one.example.com^
||two.example.com^
||two.example.com^$badfilter
||nothing.example.com^$badfilter
";
        let (rules, counts) = compiled(body, Reading::default());
        assert_eq!(counts.rules, 1, "the cancelled rule is not in the set");
        assert_eq!(counts.cancelled, 1);
        assert_eq!(
            counts.cancels_unmatched, 1,
            "a cancellation for a rule this source never held"
        );
        assert!(matches!(
            rules.decide(Origin::Baseline, &key("one.example.com")),
            Decision::Blocked(_)
        ));
        assert!(matches!(
            rules.decide(Origin::Baseline, &key("two.example.com")),
            Decision::Unlisted
        ));
        // And the cancellation is not a rule of its own: nothing under it is blocked either.
        assert!(matches!(
            rules.decide(Origin::Baseline, &key("under.two.example.com")),
            Decision::Unlisted
        ));
    }

    /// A cancellation takes one rule out however many times the list wrote it.
    #[test]
    fn a_cancellation_covers_the_repeats_of_a_rule() {
        let body = "\
||two.example.com^
||two.example.com^
||two.example.com^$badfilter
";
        let (rules, counts) = compiled(body, Reading::default());
        assert_eq!(counts.rules, 0);
        assert_eq!(counts.duplicates, 1, "the list wrote the rule twice");
        assert_eq!(counts.cancelled, 1, "and one rule left the set");
        assert_eq!(counts.cancels_unmatched, 0);
        assert!(matches!(
            rules.decide(Origin::Baseline, &key("two.example.com")),
            Decision::Unlisted
        ));
    }

    /// The breakdown of what was not read, per shape.
    #[test]
    fn the_shapes_not_read_are_counted_apart() {
        let body = "\
||ads.example.com^$important
/^ads[0-9]+\\.example\\.com/
||ads.*.example.com^
.ads.example.com^
example.com##.ad
|http://ads.example.com/x
local=/ads.example.com/
";
        let (_, counts) = compiled(body, Reading::default());
        assert_eq!(counts.unsupported, 7);
        assert_eq!(counts.unread.modifier, 1);
        assert_eq!(counts.unread.regex, 1);
        assert_eq!(counts.unread.wildcard, 1);
        assert_eq!(counts.unread.leading_dot, 1);
        assert_eq!(counts.unread.cosmetic, 1);
        assert_eq!(counts.unread.url, 1);
        assert_eq!(counts.unread.other, 1);
        assert_eq!(
            counts.unread.total(),
            counts.unsupported,
            "the shapes add up to the total"
        );
    }

    #[test]
    fn every_count_is_reported() {
        let body = "\
# a comment

ads.example.com
ads.example.com
192.0.2.10 printer.example.com
||abp.example.com^
not a rule at all
";
        let (_, counts) = compiled(body, Reading::default());
        assert_eq!(counts.lines, 7, "what `wc -l` says about the same body");
        assert_eq!(
            counts.candidates, 4,
            "two names, an Adblock rule and a line that is not a rule"
        );
        assert_eq!(
            counts.rules, 2,
            "the name and the Adblock rule, which `03-abp-syntax.md` reads"
        );
        assert_eq!(counts.duplicates, 1);
        assert_eq!(
            counts.ignored, 3,
            "the comment, the blank line and the mapping"
        );
        assert_eq!(counts.unsupported, 0);
        assert_eq!(counts.invalid, 1);
    }

    /// A body written on Windows reads the same.
    #[test]
    fn a_carriage_return_before_the_newline_goes() {
        let (rules, counts) = compiled("ads.example.com\r\nexample.net\r\n", Reading::default());
        assert_eq!(counts.rules, 2);
        assert!(blocked(&rules, "ads.example.com"));
        assert!(blocked(&rules, "example.net"));
    }

    /// An allow rule in the same set cancels a block rule in it.
    #[test]
    fn an_allow_rule_cancels_a_block_rule() {
        let mut compiler = Compiler::new(Reading::default());
        compiler.read(b"ads.example.com").expect("room for it");
        compiler
            .add(Line::Allow {
                name: Name::new(b"good.ads.example.com").unwrap(),
                subtree: true,
            })
            .expect("room for it");
        let (rules, counts) = compiler.finish();

        assert_eq!(counts.rules, 2);
        assert!(matches!(
            rules.decide(Origin::Baseline, &key("good.ads.example.com")),
            Decision::Allowed(_)
        ));
        assert!(matches!(
            rules.decide(Origin::Baseline, &key("bad.ads.example.com")),
            Decision::Blocked(_)
        ));
    }

    /// A name nobody listed is not blocked, and the answer says so rather than saying
    /// "allowed".
    #[test]
    fn a_name_nobody_listed_is_unlisted() {
        let (rules, _) = compiled("ads.example.com\n", Reading::default());
        assert_eq!(
            rules.decide(Origin::Baseline, &key("example.org")),
            Decision::Unlisted
        );
    }

    /// The matched rule reads back as the operator wrote it, which is the log column.
    #[test]
    fn a_matched_rule_prints_itself() {
        let (rules, _) = compiled(
            "ads.example.com\nexact.example.net\n",
            Reading {
                subtree: true,
                ..Reading::default()
            },
        );
        let Decision::Blocked(hit) = rules.decide(Origin::Baseline, &key("img.ads.example.com"))
        else {
            panic!("not blocked");
        };
        assert_eq!(hit.rule(), "*.ads.example.com");
        assert_eq!(
            hit.origin,
            Origin::Baseline,
            "a set with no source is not one"
        );
    }

    /// A compiled source puts its own name on the answer, for the log row.
    #[test]
    fn a_compiled_source_names_itself_in_the_answer() {
        let (rules, counts) = compiled("ads.example.com\n", Reading::default());
        let source = Compiled {
            id: SourceId::new("hagezi-pro").unwrap(),
            rules,
            scope: Exceptions::Source,
            counts,
            inputs: Checksum::default(),
        };
        let Decision::Blocked(hit) = source.decide(&key("ads.example.com")) else {
            panic!("not blocked");
        };
        assert_eq!(hit.origin.list().map(SourceId::as_str), Some("hagezi-pro"));
    }

    /// An exact rule and a subtree rule for one name are two rules in two sets, and the
    /// exact one answers first.
    #[test]
    fn an_exact_rule_answers_before_a_subtree_rule() {
        let mut compiler = Compiler::new(Reading::default());
        compiler
            .add(Line::Block {
                name: Name::new(b"ads.example.com").unwrap(),
                subtree: false,
            })
            .expect("room for it");
        compiler
            .add(Line::Block {
                name: Name::new(b"ads.example.com").unwrap(),
                subtree: true,
            })
            .expect("room for it");
        let (rules, counts) = compiler.finish();
        assert_eq!(counts.rules, 2, "two sets hold one name each");
        assert_eq!(counts.duplicates, 0);

        let Decision::Blocked(hit) = rules.decide(Origin::Baseline, &key("ads.example.com")) else {
            panic!("not blocked");
        };
        assert!(!hit.subtree, "the exact set answers for the name itself");
    }

    /// A candidate is counted per rule, the same as the numbers beside it. A hosts line of
    /// three names is three of both, so a share of one over the other is a share of like over
    /// like. Counting the line once made a bad name in such a line read as 200 percent.
    #[test]
    fn a_candidate_is_counted_per_rule() {
        let (rules, counts) = compiled(
            "0.0.0.0 a.example.com b.example.com c.example.com\n# a comment\n",
            Reading::default(),
        );
        assert_eq!(counts.lines, 2);
        assert_eq!(counts.candidates, 3);
        assert_eq!(counts.rules, 3);
        assert_eq!(rules.block_rules(), 3);
        assert_eq!(rules.allow_rules(), 0);

        // One line, one good name and one bad one: half of what was meant as a rule is
        // invalid, and neither number is over the other's unit.
        let (_, counts) = compiled(
            "0.0.0.0 good.example.com bad..example.com\n",
            Reading::default(),
        );
        assert_eq!(counts.candidates, 2);
        assert_eq!(counts.invalid, 1);

        // A real mapping and the machine's own names are not candidates: nobody meant them as
        // a rule.
        let (_, counts) = compiled(
            "192.0.2.10 printer.example.com\n::1 localhost ip6-localhost\n",
            Reading::default(),
        );
        assert_eq!(counts.candidates, 0);
        assert_eq!(counts.ignored, 3);
    }

    /// A source of nothing but allow rules blocks nothing, and the floor gate has to see that.
    #[test]
    fn allow_rules_are_counted_apart_from_block_rules() {
        let mut compiler = Compiler::new(Reading::default());
        compiler
            .add(Line::Allow {
                name: Name::new(b"clicks.example.com").unwrap(),
                subtree: true,
            })
            .expect("room for it");
        let (rules, counts) = compiler.finish();
        assert_eq!(counts.rules, 1);
        assert_eq!(rules.block_rules(), 0);
        assert_eq!(rules.allow_rules(), 1);
    }

    /// The counts are readable before the sort, so a gate can refuse a body without paying for
    /// the compile.
    #[test]
    fn the_counts_are_readable_before_the_sort() {
        let mut compiler = Compiler::new(Reading::default());
        compiler
            .read_body(b"# a comment\nads.example.com\nnot a rule at all\n")
            .expect("room for it");
        let so_far = compiler.counts();
        assert_eq!(so_far.lines, 3);
        assert_eq!(so_far.candidates, 2);
        assert_eq!(so_far.invalid, 1);
        assert_eq!(
            so_far.rules, 0,
            "the rules are known when the sets are sorted"
        );

        let (_, counts) = compiler.finish();
        assert_eq!(counts.rules, 1);
    }

    #[test]
    fn the_bytes_and_the_length_are_reported() {
        let (rules, _) = compiled("a.com\nb.com\n", Reading::default());
        assert_eq!(rules.len(), 2);
        assert!(rules.bytes() > 0);
        assert!(Rules::empty().is_empty());
    }

    /// A reading of plain names as exact rules, with the action given.
    fn exact(action: Action) -> Reading {
        Reading {
            subtree: false,
            action,
            ..Reading::default()
        }
    }

    /// The names of one set as text, sorted, to compare with a literal.
    fn texts(names: &Names) -> Vec<String> {
        let mut texts: Vec<String> = names.iter().map(text_of).collect();
        texts.sort();
        texts
    }

    /// The four sets as text, in the order block exact, block subtree, allow exact, allow subtree.
    fn four(rules: &Rules) -> [Vec<String>; 4] {
        rules.sets().map(texts)
    }

    fn names(texts: &[&str]) -> Vec<String> {
        texts.iter().map(|text| String::from(*text)).collect()
    }

    /// Every form of rule that the reader reads, in one body, for the two tests below.
    const FORMS: &str = "\
# names to allow
plain.example.com
0.0.0.0 hosts.example.com other.example.com
||abp.example.com^
@@||exception.example.com^
plain.example.com
";

    /// An allow compile puts every rule into the allow sets: a plain name, a hosts line,
    /// `||name^` and `@@||name^` alike. Each keeps its shape, and the block sets stay empty.
    /// Breaks: an allow compile that drops every rule, and one that keeps the block sets.
    #[test]
    fn an_allow_compile_puts_every_rule_into_the_allow_sets() {
        let (rules, counts) = compiled(FORMS, exact(Action::Allow));
        assert_eq!(
            four(&rules),
            [
                Vec::<String>::new(),
                Vec::new(),
                names(&[
                    "hosts.example.com",
                    "other.example.com",
                    "plain.example.com"
                ]),
                names(&["abp.example.com", "exception.example.com"]),
            ]
        );
        assert_eq!(counts.rules, 5);
        assert_eq!(counts.duplicates, 1, "the plain name twice");
        assert_eq!((counts.lines, counts.candidates, counts.ignored), (6, 6, 1));
        assert_eq!((rules.block_rules(), rules.allow_rules()), (0, 5));
        assert_eq!(
            (rules.rules_of(Action::Block), rules.rules_of(Action::Allow)),
            (0, 5)
        );
        assert!(matches!(
            rules.decide(Origin::Baseline, &key("plain.example.com")),
            Decision::Allowed(_)
        ));
        assert!(matches!(
            rules.decide(Origin::Baseline, &key("img.abp.example.com")),
            Decision::Allowed(_)
        ));
    }

    /// Control: the block compile of the same body gives the sets it gave before a source could
    /// allow. Each line keeps the side it wrote. The reading names no action, so this is the
    /// compile of every caller of today. Break: a default of `Allow`.
    #[test]
    fn a_block_compile_keeps_the_side_of_each_line() {
        let reading = Reading {
            subtree: false,
            ..Reading::default()
        };
        let (rules, counts) = compiled(FORMS, reading);
        assert_eq!(
            four(&rules),
            [
                names(&[
                    "hosts.example.com",
                    "other.example.com",
                    "plain.example.com"
                ]),
                names(&["abp.example.com"]),
                Vec::new(),
                names(&["exception.example.com"]),
            ]
        );
        assert_eq!((counts.rules, counts.duplicates), (5, 1));
        assert_eq!(
            (rules.rules_of(Action::Block), rules.rules_of(Action::Allow)),
            (4, 1)
        );
    }

    /// Two cancellations that cross sides, a rule beside them, and one that matches nothing. And
    /// an exact rule with a cancellation of the subtree of its name, which is another rule. Read
    /// with plain names as exact rules.
    const CANCELS: &str = "\
||one.example.com^
||two.example.com^
@@||three.example.com^
||four.example.com^
exact.example.com
@@||one.example.com^$badfilter
||three.example.com^$badfilter
||exact.example.com^$badfilter
||nothing.example.com^$badfilter
";

    /// In an allow source a `$badfilter` line cancels the rule of its name, whichever side it
    /// names, and only in its own shape. Breaks: a cancellation that keeps the side its line
    /// wrote, and one that takes out the other shape too.
    #[test]
    fn a_cancellation_in_an_allow_compile_takes_out_either_side() {
        let (rules, counts) = compiled(CANCELS, exact(Action::Allow));
        assert_eq!(
            four(&rules),
            [
                Vec::<String>::new(),
                Vec::new(),
                names(&["exact.example.com"]),
                names(&["four.example.com", "two.example.com"]),
            ]
        );
        assert_eq!(counts.rules, 3);
        assert_eq!((counts.cancelled, counts.cancels_unmatched), (2, 2));
    }

    /// Control: in a block source the same lines cancel only the side and the shape they name, as
    /// before. So both cancellations that cross sides match nothing.
    #[test]
    fn a_cancellation_in_a_block_compile_takes_out_its_own_side() {
        let (rules, counts) = compiled(CANCELS, exact(Action::Block));
        assert_eq!(
            four(&rules),
            [
                names(&["exact.example.com"]),
                names(&["four.example.com", "one.example.com", "two.example.com"]),
                Vec::new(),
                names(&["three.example.com"]),
            ]
        );
        assert_eq!((counts.cancelled, counts.cancels_unmatched), (0, 4));
    }

    /// An entry that somebody else read takes the action of the compile too, so an operator's own
    /// entries, which compile as block, keep the side they name. Break: `add` that ignores the
    /// action.
    #[test]
    fn an_added_line_takes_the_action_of_the_compile() {
        let line = || Line::Block {
            name: Name::new(b"ads.example.com").unwrap(),
            subtree: true,
        };
        let mut allow = Compiler::new(Reading {
            action: Action::Allow,
            ..Reading::default()
        });
        allow.add(line()).expect("room for it");
        let (rules, _) = allow.finish();
        assert_eq!((rules.block_rules(), rules.allow_rules()), (0, 1));

        let mut block = Compiler::new(Reading::default());
        block.add(line()).expect("room for it");
        let (rules, _) = block.finish();
        assert_eq!((rules.block_rules(), rules.allow_rules()), (1, 0));
    }

    /// The four words of the effect table of the search, one each. Break: swap two words.
    #[test]
    fn each_effect_has_its_word() {
        let words = [
            Effect::Decides,
            Effect::Cancelled,
            Effect::Cancels,
            Effect::Unused,
        ]
        .map(Effect::word);
        assert_eq!(words, ["decides", "cancelled", "cancels", "unused"]);
    }
}
