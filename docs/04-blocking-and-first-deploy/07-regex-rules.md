# Regular Expression Rules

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

### The fields

| Field     | Holds                                                                 |
| --------- | --------------------------------------------------------------------- |
| `pattern` | The expression, matched against the name in lower case with no trailing dot |
| `action`  | `block` or `allow`                                                    |
| `qtype`   | Query types this rule applies to, or every type where it is absent     |
| `invert`  | The rule matches the names the pattern does **not** match              |
| `mode`    | `zero`, `nodata`, `nxdomain` or `address` for this rule, or the group's mode |
| `address` | The address for `mode = "address"`, of either family or both            |
| `groups`  | The groups this rule applies to, or every group where it is absent      |
| `note`    | For whoever reads the file in a year                                   |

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

So a name on an allow list never reaches a pattern, and a name a list already blocks never
reaches one either. The patterns are what answer for the names nobody listed.

### One pass per action, per type

The rules of one group compile into sets, and the split is what the order needs. One set per
action and per type bucket:

| Set                | Holds                                            |
| ------------------ | ------------------------------------------------ |
| `allow_any`        | Allow rules with no `qtype`                       |
| `allow_by_type`    | Allow rules restricted to a type, one set per type |
| `block_any`        | Block rules with no `qtype`                       |
| `block_by_type`    | Block rules restricted to a type, one set per type |

Two reasons for the split, and review found both. A mixed set cannot serve the order in
`06-client-groups.md`, where allow rules run in one stage and block rules in another. And a set
answers with its own indexes, so two sets need their rules mapped back before anything compares
them by configuration order.

A query therefore does at most two searches per stage: the set for every type, and the set for its
own type. Each search reports the indexes that matched, each index maps to a rule, and the rule
with the lowest configuration order wins.

Inverted rules are not in the sets. A set says which patterns matched, and an inverted
rule fires where its pattern did **not**, which a set cannot express as a member. They are
a short list evaluated one at a time after the sets. That costs one match per inverted
rule, which is why the limits below count them separately.

The compiled sets live in the published snapshot with the rest of the policy. A request reads one
revision's patterns, and a change is a revision.

### The limits, and why each one is there

| Limit                    | Default | Because                                              |
| ------------------------ | ------- | ---------------------------------------------------- |
| Patterns per revision    | 200     | A homelab writes tens. A thousand is a list in the wrong shape |
| Inverted rules per group | 8       | Each one is a match of its own, so these are the ones that cost per query |
| Pattern length           | 1024    | A longer one is generated, and generated rules belong in a list |
| Builder size per set     | 10 MB   | The `regex` crate's own size limit, which bounds the program it builds |

A revision past a limit is refused with the number and the limit. The size limit is the
one the crate's builder takes, so what refuses a pattern is the crate rather than a
measurement of our own. It bounds the program the crate builds rather than counting bytes
this server can report, which review was right to point out. The check happens by building
the set during validation, which is where every other expensive check already happens
(`03-config-store-and-api/07-hot-reload.md`).

### Importing a blocker regex list

```bash
ariadne blocklist import regex ./regex.list
```

Each line becomes one `[[regex]]` entry:

| Blocker line                              | Becomes                            |
| ----------------------------------------- | ---------------------------------- |
| `^ads\.`                                  | `pattern`, `action = "block"`       |
| `^ads\.;querytype=AAAA`                   | plus `qtype = ["AAAA"]`            |
| `^ads\.;reply=NXDOMAIN`                   | plus `mode = "nxdomain"`           |
| `^ads\.;reply=NODATA`                     | plus `mode = "nodata"`             |
| `^ads\.;reply=IP`                         | plus `mode = "address"` and the address |
| `^ads\.;invert`                           | plus `invert = true`               |

`reply=NODATA` needs a mode of its own. Ariadne's `zero` mode answers an address for A and
AAAA, and NODATA answers no records at all. Mapping one onto the other changes what a rule
does. Review found that, and `nodata` is the fourth mode in `04-blocking-responses.md`
because of it.

Two blocker constructs are refused on import rather than approximated. A negated query
type, which a common blocker writes as `;querytype=!A`, has no field here. And any `reply=` value
beyond the three above. A refused import names the line and changes nothing. That is
better than a rule meaning less than the operator's old server made it mean.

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
operator uses before writing a rule. The second asks the running revision and answers with the
rule that matched, the group it belongs to, and what the answer becomes.

Both are read-only, so neither needs the state root's lock and neither is a revision.

### What the log row carries

`block_origin` is `regex`, and `block_rule` is the pattern as it was written. `block_list`
is empty, because a pattern belongs to a revision rather than to a published list
(`06-client-groups.md`).

`store_names = false` clears the pattern as well, because a pattern is often a name with a
character escaped (`03-config-store-and-api/12-privacy-levels.md`).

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

/// The rules of one group and one action, compiled for one pass per query.
pub struct Patterns {
    /// Rules with no type restriction.
    any: Compiled,
    /// Rules restricted to a type, one entry per type.
    by_type: HashMap<RecordType, Compiled>,
    /// Rules evaluated one at a time, because a set cannot express "did not match".
    inverted: Vec<Arc<RegexRule>>,
}

/// One `RegexSet` and the rules its indexes mean.
struct Compiled {
    set: RegexSet,
    rules: Vec<Arc<RegexRule>>,
}

impl Patterns {
    /// The matching rule with the lowest configuration order, or `None`.
    pub fn matched(&self, name: &str, qtype: RecordType) -> Option<&RegexRule>;
}
```

Every set carries its own rules, because a `RegexSet` answers with indexes into itself.
Two sets therefore answer two index spaces, and `matched` maps both back to rules before
it compares them by `order`. Review found the first draft treating one index space as the
whole of them.

`order` is a field rather than a position in a `Vec`. A rule keeps the number the file
gave it even after the rules are split across four sets.

`Patterns` exists twice per group, once for the allow stage and once for the block stage. The two
stages are separate steps in `06-client-groups.md`, and a set holding both actions cannot serve
them.

The name is matched as a `&str`. The query path holds the name as wire bytes. So this is one
conversion per request that reaches the pattern step, and that step runs only where a set lookup
found nothing.

## Tasks

- [ ] `RegexRule` in `blocklist`, and `[[regex]]` in `blocking.toml` with every field, each with
      its row in `manual/configuration.md`.
- [ ] The `regex` crate as a workspace dependency, with the reason in the manifest comment, and
      patterns compiled case-insensitively.
- [ ] `Patterns` per group and per action, with a set per type bucket, each set carrying its own
      rules, and `matched` comparing by `order`.
- [ ] Inverted rules evaluated one at a time after the sets, with their own limit.
- [ ] `nodata` as a mode in `04-blocking-responses.md`, and `address` with its address field.
- [ ] The four limits, checked during validation, with the numbers in the refusal.
- [ ] The regex step in the pipeline, in both the allow and the block stage, after the sorted
      sets.
- [ ] `ariadne blocklist import regex`, with the five mappings, and a refusal for a negated query
      type or an unknown `reply=` value. Its row goes in `manual/cli.md`.
- [ ] `ariadne regex-test`, both forms, read-only, with its row in `manual/cli.md`.
- [ ] `block_origin = "regex"` and the pattern in `block_rule`, cleared with `store_names`.
- [ ] `manual/blocking.md` gains a section on patterns, the inversion hazard, `regex-test`, and
      what an import refuses.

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
  including where one is in the any-type set and the other in a type set.
- **An allow pattern does not answer in the block stage**, which is what the split by action is
  for.
- **A list beats a pattern to the answer.** A name on a block list is reported with the list
  rather than with a pattern that also matches it.
- **An allow list stops the pattern step.** A name on an allow list is answered even where a
  block pattern matches it.
- **Each limit refuses a revision** with its number in the message: too many patterns, a
  pattern too long, and a compiled size too large.
- **A pattern that is not valid is a refused revision**, and the message names the pattern and
  the position the parser stopped at.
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
