# Regular Expression Rules

Tracked in [#38](https://github.com/bitcldr/ariadne/issues/38).

## What

A rule that matches a name by pattern rather than by name. It is a set of typed fields rather
than a line of dialect:

```toml
[[regex]]
pattern = "^ad[sx]?[0-9]*\\."
action = "block"
```

The optional fields are a query type to restrict it to, an inversion, a response mode of its
own, and the groups it applies to. A blocker regex list with `;querytype=`, `;reply=` and
`;invert` modifiers is an import format that maps onto those fields.

`ariadne regex-test` says what a pattern does before it becomes a revision.

## Why

An exact list cannot express "every host that starts with `ads`". A publisher chasing one
advertiser adds a thousand names a month, and a pattern catches the family they belong to.
Users of a common blocker arrive with a `regex.list` and expect it to keep working.

The fields are typed because a common blocker's modifiers are a dialect inside a string, and a
dialect inside a string is a parser nobody asked for.
`pattern;querytype=AAAA;reply=NXDOMAIN` is three decisions hidden in one line: the API
cannot validate them one at a time and an editor cannot complete them. A typo in the
middle is a rule that silently means something else. The same three decisions as three
fields are a revision that either passes or names the field that failed.

## Spec

No RFC. The pattern syntax is the
[`regex` crate's](https://docs.rs/regex/latest/regex/#syntax), which is a subset of Perl's with
no backtracking.

### Which part of that syntax is built in

Not all of it. The crate's Unicode tables are optional features, and a DNS name is ASCII, so the
build takes two of them and leaves the rest out. What that means for a pattern:

| Written                             | Works | Because                                            |
| ----------------------------------- | ----- | -------------------------------------------------- |
| `\w`, `\d`, `\s`, `\b`              | Yes   | The `unicode-perl` feature is on                   |
| `(?i)` and `(?-i)`                  | Yes   | The `unicode-case` feature is on                   |
| `\p{Letter}`, `\p{Greek}`, `\p{Lu}` | No    | The general category and script tables are left out |
| `\b{g}`                             | No    | The segmentation tables are left out               |

A pattern that uses one of the last two is a refused revision, with the crate's own message. It
is not a rule that quietly means something else. That is the point of leaving the tables
out rather than accepting a class nobody needs against a name of ASCII letters and digits.

One inline flag is worth knowing about. Patterns are compiled case-insensitively, and `(?-i)`
inside a pattern turns that off for the rest of it. The name a rule is matched against is lower
case already, so `(?-i)ADS\.` matches nothing at all. Review found the gap between what this
file promised and what the build enables.

### The engine matters more than the syntax

The `regex` crate matches in time linear in the length of the name, whatever the pattern. A
backtracking engine does not: a pattern like `(a+)+b` against a long name takes exponential time.
A DNS server that compiles a pattern from a configuration file is then a server somebody stops
with one line of TOML.

The cost still depends on the patterns. The guarantee is linear in the length of the name **and**
in the size of the compiled program, so 200 patterns cost more than one. What the guarantee rules
out is a pattern whose cost explodes on a name, which is the failure a configuration file can
otherwise cause. Review found the first draft claiming 200 patterns cost about what one costs,
which is not what the crate promises.

So the engine is the one ADR-001 already allows for this kind of work, and this file names the
reason rather than the crate's popularity. It also means an operator cannot write a pattern that
hurts the server by being clever. They can only write one that matches too much, and `regex-test`
is the answer to that.

Patterns are compiled case-insensitively, which is what a common blocker does. The name is lower case
already, so this only matters for a pattern somebody wrote with a capital letter in it.

The `regex` crate folds case by the Unicode rules, and the text it matches is ASCII. So a letter
outside ASCII that folds into ASCII matches: `ſ` in a pattern matches `s` in a name. That reaches
only a character an operator typed, because no name in the text can hold one.

### The fields

| Field      | Holds                                                                        |
| ---------- | ---------------------------------------------------------------------------- |
| `pattern`  | The expression, matched against the name in lower case with no trailing dot  |
| `action`   | `block` or `allow`, and `block` where the key is absent                      |
| `qtype`    | Query types this rule applies to, or every type where it is absent           |
| `invert`   | The rule matches the names the pattern does **not** match                    |
| `mode`     | `zero`, `nodata`, `nxdomain` or `address` for this rule, or the group's mode |
| `block_v4` | The IPv4 address for `mode = "address"`                                      |
| `block_v6` | The IPv6 address for `mode = "address"`                                      |
| `groups`   | The groups this rule applies to, or every group where it is absent           |
| `note`     | For whoever reads the file in a year                                         |

The address is two keys rather than one. `blocking.toml` and a `[[group]]` already write
`block_v4` and `block_v6`, and one function reads all three. This file first called the field
`address`, which was a third spelling of one setting for an operator to learn.

`action` defaults to `block`. Every published regex list is a list of things to block, so an allow
rule is the exception somebody writes on purpose.

A `mode` on an allow rule is refused. An allow rule answers nothing, so the three answer keys mean
nothing on one. A file that carries a setting nothing reads is a file an operator trusts wrongly.
Review found this.

A pattern is matched unanchored, so `ads\.` matches `ads.example.com` and
`img.ads.example.com`. `^` and `$` work, and a pattern that means "this exact name" is a name
in the block list rather than a pattern.

### Inversion is the sharp one

`invert = true` turns the rule inside out: it matches every name the pattern does not.
With `action = "block"` it blocks the whole internet apart from what the pattern allows.
That is the point for somebody building a walled garden for one machine, and a disaster by
accident.

Three things make it survivable. It is off unless it is written. `regex-test` shows an operator
what a rule does against names they choose. And the record of the revision names it, so "what
changed before everything broke" has an answer.

Nothing here refuses it. A rule that blocks everything except a list is a real policy. A
server that refuses to express it sends its operator to a worse tool.

### Where a regex rule is tested

The sorted sets of `01-blocklist-engine.md` answer first, because a binary search over a buffer
is cheaper than a pattern match. So the patterns are the last step of each half of the order
`06-client-groups.md` fixes:

- In the allow half, after the group's own entries, the baseline entries and the global
  exceptions of the group's sources.
- In the block half, after the group's own entries, the baseline entries and the group's
  sources.

Each half answers for itself, and saying it once for both halves gets it wrong. A name on an
allow list is answered, so it reaches no pattern at all. A name a block list blocks still
reaches the allow patterns, because the whole allow half runs before any block list does. What
it does not reach is a block pattern, because the answer is already a block by then.

Review found the earlier wording here, which said a blocked name reaches no pattern. That
reading contradicts `06-client-groups.md`, where an allow pattern is the last chance to cancel
a block. So the block patterns are what answer for the names nobody listed, and the allow
patterns are what rescue a name a list caught.

### One program per revision, one search per query

Every pattern of a revision compiles into one `regex::RegexSet`, and a query searches it once
(ADR-034). The set holds each distinct pattern once, whatever the number of groups and actions
that take it. A rule holds the position of its pattern in the set.

A search answers with one boolean per pattern. So reading the answer for a rule is one boolean, and
an inverted rule reads that boolean the other way round. An inverted rule needs no expression of its
own, and it costs what any other rule costs.

A group and an action hold their rules in one list. The query walks that list and skips a rule whose
`qtype` list does not hold the query type. Of the rules that are left, it takes the matching rule
with the lowest configuration order. At most two hundred rules, each a type test and one boolean.

The first design split the rules into sets per group, per action, and per query type, to keep each
search small. One search reads the name once whatever the number of patterns, because the engine
builds one automaton for the lot. So the walk replaces a search per bucket rather than a cheaper
search, and a group with one rule pays a larger automaton instead. No measurement here says which
design runs faster. What the split left wrong is the size limit, which was per bucket and is now per
revision (ADR-034).

The allow half and the block half read the same search. They stay separate lists, because the order
in `06-client-groups.md` runs the allow rules in one stage and the block rules in another.

The compiled set lives in the published snapshot with the rest of the policy, beside the two rule
lists of each group. It sits there rather than on its own, so a query reads one program and the
rules built against it. A request reads one revision's patterns, and a change is a revision.

### The limits, and why each one is there

| Limit                     | Default | Because                                                                |
| ------------------------- | ------- | ---------------------------------------------------------------------- |
| Patterns per revision     | 200     | A homelab writes tens. A thousand is a list in the wrong shape         |
| Pattern length            | 1024    | A longer one is generated, and generated rules belong in a list        |
| Query types per rule      | 16      | Each type a rule names costs a read per query, and the type is a `u16` |
| Builder size per revision | 32 MiB  | The `regex` crate's own size limit, per automaton it builds             |

There is no limit on inverted rules. An earlier version allowed eight per group, because each one
held an expression of its own. One program per revision took that cost away, so the pattern limit
bounds an inverted rule with the rest (ADR-034).

The type limit counts the types, not the entries. A list that names `A` three times is one type, so
it counts as one. An earlier version counted the entries, and review found it.

A revision past one of the first three limits is refused with the number and the limit. The size
limit is the one the crate's builder takes, so what refuses a program is the crate rather than a
measurement of our own. The crate applies the number to each automaton it builds, and calls the
number approximate. A set builds more than one, so a program can hold more bytes than the number
says. It counts no byte this server can report, which review was right to point out.

So the size refusal reads differently from the other three. The crate says it stopped at the limit
and reports no size. The message therefore names the limit and how many patterns the revision held.
It names no pattern either, because every pattern of such a program compiles on its own and the
size belongs to all of them together. Review found an earlier draft here promising a size the
engine never reports.

One pattern that is too large on its own is that pattern's refusal, and it names the pattern. It is
the program refusal only where the patterns each fit and their program does not. An earlier version
reported one pattern as a set of one, which named a set nobody wrote. Review found it.

Thirty-two megabytes rather than the ten a set was allowed. The number now covers a whole revision
rather than one bucket of it. It is not a high point for the process. A query holds the policy it
started with, so a reload keeps the old program until the last such query ends. Nothing here counts
how many programs that leaves alive. Review found an earlier claim of sixty-four megabytes
here, which assumed two. What the number does is refuse the revision an operator writes.

The check happens by building the set during validation, which is where every other expensive
check already happens (`03-config-store-and-api/07-hot-reload.md`).

Validation reads every rule of the revision, rather than the rules one stage takes. A rule that
names an empty list of groups belongs to no group, so no stage compiles it. A check that ran
after the filter never saw it. Such a rule is refused: `groups = []` means a rule for nobody.
Review found the gap.

### Importing a blocker regex list

```bash
ariadne blocklist import regex ./regex.list
```

Each line becomes one `[[regex]]` entry:

| Blocker line            | Becomes                                              |
| ----------------------- | ---------------------------------------------------- |
| `^ads\.`                | `pattern`, `action = "block"`                        |
| `^ads\.;querytype=AAAA` | plus `qtype = ["AAAA"]`                              |
| `^ads\.;reply=NXDOMAIN` | plus `mode = "nxdomain"`                             |
| `^ads\.;reply=NODATA`   | plus `mode = "nodata"`                               |
| `^ads\.;reply=IP`       | plus `mode = "address"` and the file's own addresses |
| `^ads\.;invert`         | plus `invert = true`                                 |

`reply=NODATA` needs a mode of its own. Ariadne's `zero` mode answers an address for A and
AAAA, and NODATA answers no records at all. Mapping one onto the other changes what a rule
does. Review found that, and `nodata` is the fourth mode in `04-blocking-responses.md`
because of it.

`reply=IP` carries no address. It means the address that server answers with, and a rule here
names its own: `blocked_of` refuses `mode = "address"` with neither `block_v4` nor `block_v6`
beside it. So the import copies the two keys `blocking.toml` itself holds onto the rule, and it
says which address the added rules answer with. Where the file names neither address, the import
refuses and says to write one. Writing the mode alone builds a file the configuration check then
refuses, with a message about a key the operator never typed. Found while implementing the table
above, which promised "the address" without saying whose.

Three blocker constructs are refused on import rather than approximated. A negated query
type, which a common blocker writes as `;querytype=!A`, has no field here. Any `reply=` value
beyond the three above. And a `;querytype=` word this build does not name, which covers two
different things: `HTTPS` is a query type and the `TYPE65` form takes it, and `OTHER` is a
blocker class rather than a type. One message names both ways out, because the line cannot say
which it meant. A refused import names the line and changes nothing. That is
better than a rule meaning less than the operator's old server made it mean.

A modifier this reader does not know is refused for the same reason, and so is a second
`;querytype=` or `;reply=` on one line. Two of one modifier is a line whose meaning this
cannot decide, and deciding it silently is the approximation the paragraph above refuses.

A rule the file already holds is counted rather than added, so a second run of the same list
changes nothing. What makes two rules the same is every field a rule acts on. That is the
pattern, the action, the query types as a set, the groups as a set, `invert`, the mode and its
addresses. A missing key counts as its default, because a file that writes `action = "block"` and
a file that leaves it out say the same thing. The note is not part of it: nothing reads a note.

The groups are in that list, and leaving them out costs something. An imported rule names no
group, so it covers the house, and a rule the file holds for one group is a different rule.
Without the groups the import counts the narrow rule as this one, reports that nothing changed,
and leaves every other group uncovered. Review found it. An address is compared as an address
rather than as text, so `::1` and `0:0:0:0:0:0:0:1` are one address and not two rules.

The bound on the rules of one revision is checked while the file is read, before a pattern
compiles. The bound on the body is 4 mebibytes, which is two million lines. Compiling two million
patterns under the state root's lock is a long wait for a refusal the first line already decided.
A line the file holds twice is the same rule. It is skipped before it compiles, and it does not
count toward the bound. The count of what the file already holds is of its entries rather than of
the distinct rules among them. That is what the revision carries.

A `regex` key that is neither a list of rules nor absent is refused. The configuration refuses
such a file anyway, and writing over it passes the check and takes away what somebody typed.

The import is one revision through the write path, all or nothing, like the other imports in
`01-blocklist-engine.md`.

### A pattern in a source file is not this feature

`03-abp-syntax.md` counts a regular expression inside a downloaded list as unsupported and points
here. What it points at is the syntax rather than the plumbing.

A pattern this feature reads comes from a revision: it is written in `blocking.toml`,
checked while the generation is checked, and it lives in the published snapshot. A pattern
inside a source file is content the refresh task owns, with an artifact, a fingerprint and
gates (`02-atomic-list-compilation.md`). Compiling one into a group's set puts
refresh-owned content inside a revision-owned value, which is the mixing
`06-client-groups.md` keeps apart.

So a source's regex lines stay counted, and reading them needs the artifact to carry compiled
patterns and the group to hold them by key. That is a feature of its own, and this paragraph is
what stops somebody adding half of it here. Review found the gap between the two files.

### `ariadne regex-test`

```bash
# Does this pattern match these names?
ariadne regex-test '^ad[sx]?[0-9]*\.' ads.example.com img.example.com

# What do the rules of the running configuration say about a name?
ariadne regex-test --running www.example.com
```

The first form takes a pattern that is not in the configuration yet, which is the form an
operator uses before writing a rule. The second asks the revision the pointer names and answers
with the rule that matched, the group it belongs to, and what that rule answers.

Both are read-only, so neither needs the state root's lock and neither is a revision. The first
form reads no file at all, not even `bootstrap.toml`: a damaged bootstrap file stopping a
question about a pattern is the mistake `config validate` made once. The second reads the
pointer and the generation directory the way `config show` does.

Two options the plan did not name came out of building it. `--type` is one, because the matcher
takes a query type and a rule that names types applies to those and to nothing else. It
defaults to `A`. `--invert` is the other, and it is the whole reason this command exists: an
inverted block rule blocks the internet apart from what it matches, and nothing refuses such a
rule. An operator who cannot preview one finds out from the household. `--invert` is refused
beside `--running`, where the rules carry their own `invert`.

The first form compiles the pattern into a real rule and puts each name through
`GroupPatterns::search`. So a pattern this refuses is a pattern the configuration refuses. A name
this matches is a name the same rule matches in the server. The rule is what the two share.
Whether a query loses the name is a longer question: the kill switch, a `bypass` client and an
allow pattern each cancel a block. A version that compared the two texts here answers about
this command rather than about the server.

The second form answers for one query type, because the answer depends on it. A mode carries an
address per family, so an IPv4-only rule answers an AAAA question with an empty answer rather
than with that address. A transfer is refused whatever the mode says, and `block_report` answers
a TXT question ahead of the mode. The report repeats that order from `pipeline`, which is the
only place that builds the answer for real. Two copies of one order can differ, so a change
there needs a change here. Review found the first version reporting an address for every type.

The second form also honors `blocking = false`. A group that tests nothing reaches no rule, so
naming a rule that matches says something the server does not do. That group's line says that
nothing is tested and why.

The answer the second form names is the rule's own, rather than the server's. The block patterns run after the lists.
A name a list blocked keeps the list's answer, because a list entry carries no mode of its own. So the line reads "block rule X matches, and its answer is Y". It
says what the rule is, and it leaves the decision to the tier that wins. Review read two earlier
versions of this line and found a claim in each.

Reading every tier here is possible, and it is a bigger command than this one. The two files
hold the entries an operator wrote, and `blocklist_sources::store::stored` reads a compiled
artifact of a published list from the state root. So nothing about the data stops it. The reason
to stop at the patterns is the name of the command and the line at the top of the report. A
report of three tiers out of four is more wrong than a report of one tier that names the tier it
read. A running server answers the whole question already. A TXT query about a
blocked name says the list and the rule that blocked it (`04-blocking-responses.md`).

Both forms build the whole report before anything prints, which is what lets a test read what
an operator reads. The report of the second form says once that it covers the pattern rules
alone. A name list or a published list blocks names no rule here matches. A reader who takes
`no pattern rule matches` for the whole decision reads it wrong.

The second form reads the configuration root for one thing: a `path` source in `blocking.toml` is tested
against it while the file is read. So an operator who puts a symbolic link in the configuration
root gets a refusal here while the server keeps answering from its snapshot. The refusal is true about
the checkout, and the next revision hears the same one. Passing a directory that holds nothing
hides it, at the cost of a refusal that names a root nobody has.

The second form reads the revision the pointer names. That is the revision the server commits
to rather than the one it answers from this instant. A reload takes a moment, so a report taken
inside that moment describes the next answer rather than the last one. `config show` reads the
pointer the same way.

### What the log row carries

`block_origin` is `regex`, and `block_rule` is the pattern as it was written. `block_list`
is empty, because a pattern belongs to a revision rather than to a published list
(`06-client-groups.md`).

`store_names = false` clears the pattern as well, because a pattern is often a name with a
character escaped (`03-config-store-and-api/12-privacy-levels.md`).

The rule column holds a whole pattern. `state::telemetry::MAX_RULE_TEXT` is 1024 bytes, which is
`MAX_PATTERN_BYTES`, and the other text columns keep the 512 of a name. The column cut at the name
limit first, so two patterns sharing their first 512 bytes wrote one row that names neither. Review
found that. `state` cannot read `blocklist`, so `pipeline` holds the two numbers together in a
`const` assertion that fails the build.

## Design

Crate `blocklist` holds the rule type and the compiled sets, and `config` turns the TOML into it
during validation.

```rust
/// One rule, as the configuration wrote it.
pub struct RegexRule {
    /// Configuration order, which decides which of two matches is reported.
    pub order: u32,
    pub pattern: String,
    pub action: Action,
    pub qtype: Option<Vec<RecordType>>,
    pub invert: bool,
    pub mode: Option<Blocked>,
    pub groups: Option<Vec<GroupName>>,
}

/// Every pattern of a revision, in one program, with the position of each.
pub struct Programs {
    set: RegexSet,
    at: BTreeMap<String, usize>,
}

/// What one search of a revision's program found. Private to the crate.
struct Found(regex::SetMatches);

/// The rules of one group and one action, each holding a position in the program.
pub struct Patterns {
    held: Vec<Held>,
}

struct Held {
    at: usize,
    rule: Arc<RegexRule>,
}

/// The program of a revision, and the two rule lists of one group reading it.
pub struct GroupPatterns {
    programs: Arc<Programs>,
    allow: Arc<Patterns>,
    block: Arc<Patterns>,
}

impl GroupPatterns {
    /// The three parts, refused where a rule's position or action is not the one it must be.
    pub fn new(
        programs: Arc<Programs>,
        allow: Arc<Patterns>,
        block: Arc<Patterns>,
    ) -> Result<Self, BlocklistError>;

    /// One search of the revision's program, which both halves then read.
    pub fn search(&self, name: &EscapedText) -> Search<'_>;
}

/// One search answer, beside the group whose rules read it.
pub struct Search<'a> {
    patterns: &'a GroupPatterns,
    found: Found,
}

impl<'a> Search<'a> {
    /// The matching rule with the lowest configuration order, or `None`.
    pub fn allow(&self, qtype: RecordType) -> Option<&'a RegexRule>;
    pub fn block(&self, qtype: RecordType) -> Option<&'a RegexRule>;
}
```

A rule holds a position rather than the program holding rules, because one program serves every
group and action. A position is meaningful only inside the program it came from. So the fields of
`GroupPatterns` are private, and `new` reads every rule of both halves against the program. It
refuses a rule the program does not hold, a rule it holds elsewhere, and a half of the other action.
A search answer is reachable only inside a `Search`, which carries the group. So no rule reads
another pattern's answer, and no caller reads a search of one group against the rules of another.

What `new` cannot prove is that the three parts came from one revision. Parts of three revisions
whose programs agree on every position pass the check, and each rule there reads its own pattern
anyway. Review asked for that weaker claim, because it is the one the code makes.

`Programs::at` maps a pattern to its position, which is what `Patterns::of` reads while it takes the
rules of one group and action. A pattern the program does not hold is a wiring error inside this
server, and `Patterns::of` refuses it rather than dropping the rule.

`order` is a field rather than a position in a `Vec`. A rule keeps the number the file gave it
wherever its pattern sits in the program.

`Patterns` exists twice per group, once for the allow stage and once for the block stage. The two
stages are separate steps in `06-client-groups.md`, and one list holding both actions cannot serve
them.

The compile happens while a revision is validated, not while it is committed. Building the program
can fail at the size limit even where every pattern of it compiled alone. The commit hook returns
nothing, because what can fail ran before it (`03-generations.md`). A compile inside it has no way
to refuse. Validation is also where `blocking.toml` and `clients.toml` are both in front of one
function, which is what a per-group rule list needs. So `config::patterns` builds the program and
the lists. The binary copies them into `pipeline::Group` with the pipeline step of the task list
below. Review found this, after a first plan that built them in the binary.

The compile is a value the revision carries, not a check that throws its work away. `Config` holds
one `GroupPatterns` per group, under the group's name, and so does the `Snapshot` a start publishes.
The name is the key rather than the group's position, because a position is right only while both
lists are read together. A first version kept only the refusal, and review named that a defect.
Validating is building what the server will run, so a version that drops the program makes the next
step compile again inside a path that cannot refuse.

One function reads the map: `config::patterns::of`, which takes the map, the group name and the
revision. A name the map does not hold is a wiring error inside this server. So it logs at error
with the revision and the group, and answers with empty lists, which run no pattern that
operator wrote. That can block more as well as less: the allow patterns go with the block ones, and
a name an allow pattern cancelled stays blocked by a list. Review found this file calling the empty
pair the safer answer. There is no safe answer to a wiring error. The alternative is to refuse the
query, and that turns one missing entry into an outage for a whole group. A lookup at each reader
answered a
miss with an empty pair and no line in the log. A group that tests nothing then looked like a group
with no rules. Review named that a defect.

The same reason moved the whole `Snapshot` into `build_groups` and `build_settings`. A caller that
pairs the blocking of one revision with the patterns of another cannot write that call any more.

Two groups whose rules are the same list share one `Arc`. The group name is read only to filter, so
a revision whose rules name no group gives every group the same pair. Sixty-four groups then build
two lists rather than a hundred and twenty-eight. The key is the action and the `order` numbers of
the rules the filter took. Every group shares the one program besides.

`Patterns::of` compiles nothing. It reads a position out of the program for each rule it takes, and
the program compiled each distinct pattern of the revision once. A pattern two groups take is
therefore one program entry and two positions.

`RegexRule::check` does compile, because a refusal that names one rule needs one rule compiled. It
builds a `RegexSet` of one pattern rather than a `Regex`, with the flags the revision's program is
built with. A `Regex` and a `RegexSet` do not build the same automaton, so a `Regex` there answered
for a program this server never matches with. Review found that.

The name is matched as text. The query path holds the name as wire bytes. So this is one
conversion per request that reaches a pattern step. The text is built once for both halves, and
only where a half will read it. A group with no pattern pays nothing. Neither does a name a list
already blocked, in a group whose allow half is empty. The text has the shape
`blocklist::text_of` writes: outermost label first, dots between, lower case, and no trailing dot.
That is the form somebody writes a pattern against.

`text_of` itself is not that text, and the step that builds it owes two things more. It must
write a dot inside a label as an escape. It must do the same for a byte that is not printable
ASCII. `text_of` writes such a byte as it is and replaces one that is not valid UTF-8, so
two names can arrive as one text. `blocklist::escaped_text_of` is that text. The query path calls
`Key::escaped_text`, because the key already holds the name in lower case.

The escape is percent-encoding rather than the backslash of RFC 1035 section 5.1. Every byte that
is not `a-z`, `0-9`, `-` or `_` becomes `%` and two lower case hex digits. So the two labels
`ads.example` and `com` read as `ads%2eexample.com`. A regular expression does not read a
backslash in its subject as an escape, because it walks characters. It can start a match after the
backslash. The RFC form `ads\.example.com` still holds the substring `.example.com`, so
`\.example\.com$` matched a name that is not under `example.com`. Review found that, and the first
implementation was the RFC form.

The one rule the text keeps is that every `.` in it is a label boundary and nothing else is. The
encoding is injective, because `%` is not a name byte and so encodes to `%25`. Two names are never
one text, and the output is always ASCII, so no name arrives with a replacement character in it.
The cost is an escape an operator writes for a name that holds such a byte, and nobody registers
such a name.

The escaped text is a type and not a `String`. `blocklist::EscapedText` comes out of
`escaped_text_of` and out of `Key::escaped_text`, and `GroupPatterns::search` takes it. `text_of` gives
a `String`, and the two read the same for every ordinary name. A caller that passed the wrong one
saw nothing wrong until a label held a dot. The first fix wrote the rule in the doc comment of the
search. Review then found a test helper in `blocklist` passing `text_of` output, which is the
same mistake the comment warned against. So the text carries its own type (ADR-011).

Injectivity is the only claim, and one more does not follow from it. An escape puts hex digits in
the text, so `%ad` holds the characters `a` and `d`. A pattern spelling `ad` matches that escape as
well as the letters. No readable escape avoids this, because its characters come from the alphabet
of the text. What holds is the boundary: the match stays inside the label that holds the byte, and
`\.example\.com$` still means a name under `example.com`. Review found the claim that injectivity
ruled such a match out, and a test now pins what is true.

### The step runs in the pipeline, not inside `blocklist::decide`

`decide`'s own comment predicted a pattern tier inside it, on the ground that an allow pattern
has to be read before every block. The implementation put the step in
`pipeline::DnsService::blocked` instead, around the call to `decide`. The order that comes out is
the one this file fixes.

Two reasons. `decide` takes a `Key` and knows neither the escaped text nor the query type. A tier
in there needs both, and nothing else in that function reads either. The second reason is that the
answer is the same either way, because an allow beats a block wherever the two are found.

So `blocked` holds a `Blocked` from `decide` rather than answering with it. Then it asks the allow
patterns. It answers with the block only where no allow pattern matched. A name an allow rule
answered returns before any pattern runs, which is what this file asks for.

The carrier for the answer is a `pipeline::Hit`, which is either a `blocklist::Matched` or a
`&RegexRule`. `Matched` holds encoded name bytes and an origin over the three tiers of sorted
sets, so it cannot carry a pattern. `Matched::rule()` runs those bytes through `text_of`, which
mangles a pattern. `Hit` is one place for the five things a blocked answer needs: the log origin,
the list, the rule text, the counter label, and the mode a rule can override.

`blocklist::Origin` gains nothing, because it names the tiers of sorted sets. A pattern is in none
of them. `state::telemetry::Origin` gains `Regex`, which needs no migration: the column stores the
word rather than a number.

### Two things the code does that the sketch above did not say

An inverted rule is in the one program with the rest, and it is compared by `order` with the rest.
A search says which patterns matched, so an inverted rule reads its own boolean the other way. An
operator reads one rule list with one order. So the rule that wins is the earliest rule that
matched, inverted or not.

`Programs` compares by its `at` map. A `RegexSet` does not compare, and two revisions have to
compare the same way twice for `PartialEq`. The map holds every pattern of the revision with its
position, and the set is a function of that map.

## Tasks

- [x] `RegexRule` in `blocklist`, with every field of the table above.
- [x] `[[regex]]` in `blocking.toml` with every field, each with its row in
      `manual/configuration.md`.
- [x] The `regex` crate as a workspace dependency, with the reason in the manifest comment, and
      patterns compiled case-insensitively.
- [x] `Patterns` per group and per action, holding a position in the revision's program per rule,
      and `matched` comparing by `order`. The first version held a set per type bucket, with its own
      rules per set. The revision-wide program of ADR-034 replaced the buckets with one list.
- [x] Inverted rules in the one program with the rest, each reading its own boolean the other way
      round. The first version gave each one an expression of its own.
- [x] `nodata` as a mode in `04-blocking-responses.md`, and `address` with its address field. One
      field carries both: `mode` is an `Option<Blocked>`, and the address rides inside the
      `Blocked` value rather than in a field of its own.
- [x] The four limits, checked during validation, with the numbers in the refusal. Three are in
      `config::blocking`: the rules of a revision, the length of a pattern, and the query types of
      a rule. The fourth is in `config::patterns`, which builds the program: the size of that
      program. It is a fact about the revision rather than about one rule. A fifth limit stood here,
      on the inverted rules of a group, and ADR-034 deleted it.
- [x] Every group a `[[regex]]` rule names is a group `clients.toml` declares, checked in
      `config::cross_file`. A typo in `groups` is otherwise a rule that applies nowhere, which
      nothing else can report.
- [x] The regex step in the pipeline, in both the allow and the block stage, after the sorted
      sets. `manual/configuration.md` says that this build does not match a query against these
      rules, and that sentence comes out with this task.
- [x] The text the step matches against percent-encodes every byte that is not a name byte. A dot
      inside a label is the plain case: the two labels `ads.example` and `com` read as three
      labels, so one pattern answers for two different names. A byte that is not valid UTF-8 is
      the other case, because `text_of` replaces it and two names then arrive as one text. Review
      found both, and `Programs::matches` names the whole of it as the caller's part. Review then
      found the backslash of RFC 1035 section 5.1 no protection here. A pattern can start a match
      after it, so the escape became `%2e`.
- [x] `ariadne blocklist import regex`, with the five mappings, and a refusal for a negated query
      type or an unknown `reply=` value. Its row goes in `manual/cli.md`. The six mappings: the
      table above counts the bare line as one. `reply=IP` takes the addresses the file holds,
      because a rule with `mode = "address"` and no address of its own is refused. Review then
      found the groups missing from what makes two rules the same. A rule for one group counted
      as the house rule the operator was importing.
- [x] `ariadne regex-test`, both forms, read-only, with its row in `manual/cli.md`. Two options
      came out of building it: `--type`, because the matcher takes a query type, and `--invert`,
      because an inverted rule is the hazard this command is for. The first form reads no file,
      so a damaged `bootstrap.toml` cannot stop a question about a pattern. Review then found the
      second form reporting one answer for every query type, and reporting a rule for a group that
      sets `blocking = false`. Both now follow the order `pipeline` answers in.
- [x] `block_origin = "regex"` and the pattern in `block_rule`, cleared with `store_names`.
- [x] `manual/blocking.md` gains a section on patterns, the inversion hazard, `regex-test`, and
      what an import refuses. It names no key and no limit of its own. `manual/configuration.md`
      holds the keys and `manual/cli.md` holds the options. A number on two pages is two numbers to
      keep together. The section says instead where a pattern sits in the order, which is the thing
      an operator gets wrong. Review then found four false claims in it. Every allow rule read
      before every block rule. The second form of `regex-test` reading what the server runs. Every
      line of an import becoming a rule. And nothing bounding an inverted rule. It also found the
      refusal list naming the modifiers alone. A pattern this engine cannot compile and a file
      holding no rule are refused as well.
- [x] The compiled patterns of one revision bounded together, rather than one set at a time. The
      10 MiB limit was per set, and a revision whose groups take different rules held one set per
      group and action. Sixty-four groups are a hundred and twenty-eight of those. Each one then
      split by query type, which is up to seventeen more. So a revision held thousands of sets, each
      allowed 10 MiB. The shared `Arc` removed the common case and not this one. Review found the
      gap, then found this line counting the halves and not the types. The fix is one program per
      revision, built with a 32 MiB limit, which ADR-034 records. The per-group sets, the per-type
      buckets and the per-group inverted limit all came out with it.
- [x] A rule and the program it reads held to each other by `GroupPatterns`. Its fields are
      private, `new` reads every rule of both halves against the program, and a search answer is
      reachable only inside a `Search` that carries the group. Review found public fields letting a
      caller pair one revision's rules with another revision's program. It then found the position
      check alone taking the two halves the wrong way round.
- [x] `ariadne config validate blocking.toml` builds the program the file's rules build, so it
      refuses the size the write path refuses. Review found the command accepting such a file.

## Testing

- **A pattern blocks a family.** `^ad[sx]?[0-9]*\.` blocks `ads.example.com` and
  `adx3.example.com` and leaves `advice.example.com` alone.
- **Unanchored means unanchored.** `ads\.` matches `img.ads.example.com`, and `^ads\.` does
  not.
- **A type restriction is honored.** A rule for AAAA leaves an A query alone and blocks the
  AAAA query for the same name.
- **Inversion works both ways.** An inverted block rule blocks a name the pattern does not
  match, and an inverted allow rule allows one.
- **The lowest configuration order wins.** Two patterns matching one name report the earlier one,
  including where one names a query type and the other names none.
- **An allow pattern does not answer in the block stage**, which is what the split by action is
  for.
- **A list beats a pattern to the answer.** A name on a block list is reported with the list
  rather than with a pattern that also matches it.
- **An allow list stops the pattern step.** A name on an allow list is answered even where a
  block pattern matches it.
- **A rule for another group is not in this group's lists**, and neither is a rule of the other
  action, which is what makes the two stages separate.
- **Two rules that share an `order` count as two rules**, so a revision cannot get past the
  limit by numbering rules the same.
- **A query type named twice is one type**, so the limit counts it once.
- **One pattern written twice is one program entry**, and both rules read the same position.
- **A rule that names an empty list of groups is refused**, because no stage compiles such a rule
  and nothing reads its pattern.
- **A rule of the other action is checked too**, so the refusal arrives at the first stage that
  reads the rule rather than at the second.
- **One pattern too large names the pattern**, rather than reading it as a set of one.
- **Each limit refuses a revision** with its number in the message: too many patterns, a
  pattern too long, and a compiled size too large.
- **An empty list of query types is refused**, rather than read as every type. Such a rule went
  into no set in the first version, so its pattern was never compiled.
- **A rule naming more types than the limit is refused**, with both numbers in the message.
- **A program too large names the revision**, with the limit and how many patterns there were, and
  names no pattern. Every pattern of such a program compiles on its own.
- **A rule whose pattern the program does not hold is refused**, because a position it cannot read
  is a wiring error rather than a rule to drop.
- **A rule the program holds at another position is refused**, and so is a pair of halves the wrong
  way round. Both are wiring errors, and each one reads a rule an operator did not write.
- **A pattern that is not valid is a refused revision**, and the message names the pattern and
  the position the parser stopped at. The pattern named is the one that failed, whatever its
  place in the program.
- **A catastrophic pattern is not catastrophic.** `(a+)+b` against a 253 byte name answers in
  microseconds, which is the property the engine choice buys.
- **A blocker list imports.** The five mappings, and a refusal for `;querytype=!A` and for an
  unknown `reply=` value, each naming the line.
- **`reply=NODATA` is not `zero`.** The imported rule answers no records for A, where a `zero`
  rule answers `0.0.0.0`.
- **A pattern with a capital letter matches**, which is what case-insensitive compilation is for.
- **`regex-test` answers without a server** for a pattern given on the command line, and
  against the running revision with `--running`.
- **The log names the pattern**, and with `store_names = false` it names neither the pattern nor
  the name.

## References

- `01-blocklist-engine.md` - the sorted sets that answer before a pattern does, and the import
  shape this follows.
- `04-blocking-responses.md` - the modes a per-rule `mode` chooses from.
- `06-client-groups.md` - the groups a rule applies to, and the order it joins.
- `03-config-store-and-api/07-hot-reload.md` - where a pattern is compiled and refused.
- `03-config-store-and-api/12-privacy-levels.md` - why a pattern is not stored where a name is
  not.
- [The `regex` crate's syntax](https://docs.rs/regex/latest/regex/#syntax) - what a pattern is.
- The regex documentation of a common blocker - the modifiers the import
  reads.
