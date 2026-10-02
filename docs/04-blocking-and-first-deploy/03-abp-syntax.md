# Adblock Plus Syntax, the DNS Part

Tracked in [#34](https://github.com/bitcldr/ariadne/issues/34).

## What

The lists most people point a DNS blocker at are published in Adblock Plus syntax. This
feature reads the part of that syntax a DNS server can act on, which is three forms:

```
||ads.example.com^          block the name and every name under it
||ads.example.com           the same, with no separator character
@@||good.example.com^       an exception: do not block that name or the names under it
```

Everything else in the syntax is counted and named rather than read. A name lookup cannot
honor a rule about a URL path, a cosmetic rule about an element on a page, or a regular
expression.

## Why

Two of the three publishers Ariadne is built against ship this form as their default. OISD
serves Adblock Plus at its plain URL, and Hagezi's `adblock/` folder is the same list in the
same syntax. The AdGuard DNS filter has no other form at all.

Without this feature an operator has to find the domains-only variant of every list they
want. Those exist for Hagezi and OISD, and they do not exist for AdGuard's own filter, so
"paste the URL your blocker's documentation gives you" fails.

`01-blocklist-engine.md` counts every one of these lines as unsupported today. That count is
what this feature turns into rules.

## Spec

No RFC. The syntax is
[the Adblock Plus filter language](https://help.adblockplus.org/hc/en-us/articles/360062733293),
and AdGuard's DNS-specific additions are
[documented separately](https://adguard-dns.io/kb/general/dns-filtering-syntax/).

### What the real lists hold

Measured on the three lists, on 2026-09-14:

| List                                    | Rules   | `\|\|name^` | `@@` exceptions | Modifiers | Regex | Other |
| --------------------------------------- | ------- | ----------- | --------------- | --------- | ----- | ----- |
| OISD small, at `https://small.oisd.nl/` | 56,081  | 100%        | 0               | 0         | 0     | 0     |
| Hagezi `adblock/pro.txt`                | 223,220 | 100%        | 0               | 0         | 0     | 0     |
| AdGuard DNS filter, `filter_1.txt`      | 179,401 | 99.72%      | 207             | 9         | 22    | 107   |

So the first form carries the lists. The rest is a rounding error by count and it is not a
rounding error by effect: the 207 exceptions in the AdGuard filter are names somebody found
broken by their own list, and 186 of them are plain `@@||name^`.

The nine modifier lines are the two kinds this file cares about. Five are `$badfilter`, which
cancels a rule somewhere else, and four are `$important`, which raises a rule above
exceptions.

### The three forms this feature reads

A rule is read where its pattern is a name and nothing else.

| Form                  | Compiles to                                    |
| --------------------- | ---------------------------------------------- |
| `\|\|name^`           | A subtree block on `name`                      |
| `\|\|name`            | A subtree block on `name`                      |
| `\|\|name^\|`          | The same. The trailing `\|` is the end anchor   |
| `@@\|\|name^`         | A subtree allow on `name`                      |
| `@@\|\|name`          | A subtree allow on `name`                      |
| `@@\|\|name^\|`        | The same                                       |
| `\|\|name^$badfilter` | Cancels the rule for `name` inside this source |

The end anchor was not in this table until the fixtures were read. `|` at the end of a pattern says
the address ends there, and for a name lookup that is the same statement the caret makes about the
host. 194 of the AdGuard DNS filter's 207 exceptions are written `@@||name^|`, and a reader without
this counted every one of them as a rule about a URL. So the measurement below, which says 186 are
plain, was counting `^|` as something else.

`||` anchors the pattern at a name boundary, which is what makes the rule about a name
rather than about a substring. `^` is the separator character, and at the end of a host
pattern it says the host ends there.

Without the caret the syntax means more than this server does. `||example.com` is a prefix
match, so in a browser it also matches a host like `example.com.evil.test`. This server reads
it as a rule about `example.com` and the names under it, and nothing else. That is narrower
than the syntax allows, and narrower is the safe direction: blocking a stranger's name
because a list mentioned a prefix of it is a rule nobody wrote. The AdGuard filter carries
165 lines without the caret, and every one of them is a name its publisher meant to block.
Review found that the two spellings are not the same thing, which the first draft of this
file claimed.

Subtree rather than exact, because that is what the syntax means. `||example.com^` matches
`example.com` and every name under it. That is why the domains-only variants of these lists
sit in the folders their publishers call wildcard.

The name inside the pattern goes through the same rules as any other source name in
`01-blocklist-engine.md`: length, characters, ASCII, lower case, and the ignored names. A
pattern holding a wildcard, a path, a port or a scheme is not a name, so it is not read.

### What is counted and not read

| Construct                          | Example                          | Counted as  | Goes to             |
| ---------------------------------- | -------------------------------- | ----------- | ------------------- |
| A modifier other than `$badfilter` | `\|\|ads.example.com^$important` | unsupported | nothing yet         |
| A regular expression               | `/^ads[0-9]+\\.example\\.com/`   | unsupported | `07-regex-rules.md` |
| A pattern with a wildcard          | `\|\|ads.*.example.com^`         | unsupported | `07-regex-rules.md` |
| A leading-dot pattern              | `.ads.example.com^`              | unsupported | a later feature     |
| A cosmetic rule                    | `example.com##.ad-banner`        | unsupported | nothing, ever       |
| A rule about a URL                 | `\|http://ads.example.com/x`     | unsupported | nothing, ever       |

Two of those are shapes a DNS server can express and this build cannot. A leading dot means
the names under a name and not the name itself, and the four sets in
`01-blocklist-engine.md` have no place for it. A wildcard in the middle is a pattern over
labels, which is what `07-regex-rules.md` builds. Both are deferred rather than impossible,
and the first draft of this file called them browser rules, which review was right to
correct.

The last two are rules for a browser. A name lookup cannot honor them however the code is
written. Their count is what tells an operator that the list they pointed at is a browser
list.

### A modifier means the rule is not read, and `$badfilter` cancels

`||ads.example.com^$important` is a block, and this build does not read it. Reading the name
and ignoring the modifier looks harmless, and it is not, because the next line in the same
list is `||pl.ua^$badfilter`. That one cancels a rule elsewhere. Reading it as a block turns
a cancellation into the thing it was cancelling.

So `$badfilter` is read as what it is. A line carrying it produces a cancellation rather
than a rule. The compile applies a source's cancellations after reading it and before it
builds the sets. A cancellation removes the matching rule inside the same source, which is
the scope the modifier has. Where it matches nothing, it is counted and says so.

Ignoring `$badfilter` was the first draft's answer, and review was right that it fails
quietly: the rule the publisher meant to cancel stays in the set, and nobody can see why.

Every other modifier means the rule is not read. `$important` raises a rule above exceptions, and
`$dnstype` limits it to a query type. `$client` limits it to a client, and `$denyallow` carves
names out of it. None of those is a shape the four sets can hold, and a rule this
build half understands is worse than a rule it counts.

An exception with a modifier is not read either. The first draft read it, on the grounds that
over-allowing is the safe error for an exception. Review took that apart, and it was right.
`@@||x.example.com^$dnstype=AAAA` allows one type, and reading it as a plain exception allows
A as well. `@@||x^$client=192.168.1.5` allows one machine, and reading it as a plain exception
allows the whole house. `@@||x^$badfilter` cancels an exception, and reading it as an
exception inverts it. A malware name allowed for everybody is worse than an advertisement
somebody still sees, so a modified exception is counted and not applied.

The 186 exceptions in the AdGuard filter carry no modifiers, so nothing an operator uses today
is lost by this.

### What an exception cancels

An exception cancels blocks inside its own source, and nothing else. That is the rule
`01-blocklist-engine.md` sets for every allow entry, and this feature does not change it. An
Adblock list's 207 exceptions are that publisher's opinion about that publisher's list.

An operator who wants a list's exceptions to hold everywhere writes `exceptions = "global"`
on that source. An operator who wants one name allowed everywhere writes it in the manual
allow entries, which are global by definition.

### The metadata header

An Adblock list starts with a bracket line and comment lines that begin with `!`:

```
[Adblock Plus]
! Title: oisd small
! Entries: 56081
! Expires: 1 hours
```

`01-blocklist-engine.md` ignores the bracket line and the `!` comments, and
`02-atomic-list-compilation.md` reads the count and the expiry out of them. Both spellings of
the count are read, `! Entries:` here and `# Number of entries:` in Hagezi's files.

### The format setting

`format = "abp"` on a source reads only these forms and counts everything else. `format =
"auto"`, which is the default, classifies each line on its own and therefore reads an Adblock
list without being told. A list mixing hosts lines and Adblock rules is real, and `auto` is
what reads it.

What `auto` decides is the form of a line, not the dialect of the file. A plain name is a
plain name in every dialect, and what it means is the source's `subtree` setting
(`01-blocklist-engine.md`). An Adblock rule says its own shape, so `||name^` is a subtree
rule whatever `subtree` says. Review asked whether one line can identify its dialect, and it
cannot, which is why that setting exists.

Naming the format is still worth doing for a source an operator knows. With `format =
"abp"` a hosts line in the middle of an Adblock list is counted as invalid rather than read.
That is how somebody notices a list changed shape.

## Design

Crate `blocklist`, inside the reader. A rule from an Adblock list is a rule like any other,
so the compiled sets, the gates and the query path do not change. Two things do, and the first
draft of this file claimed otherwise.

`Line` gains a cancellation, because `$badfilter` is not a rule and not a line to ignore. The
compiler therefore reads a source in two steps: rules and cancellations first, then the
cancellations applied, then the sets built.

Three things about a cancellation are narrower or wider than the Adblock language, and each is
deliberate. It cancels **inside its own source**, which is the scope an exception has here as well:
one publisher's opinion about another publisher's list is not something to apply silently, and an
operator who wants a name allowed everywhere writes it in their own entries. It cancels a rule
**about that name**, whatever line wrote it, rather than a filter with matching text: the four sets
hold names and not the text a publisher typed, and inside one source `||x^` and `*.x` are the same
statement about x. And it cancels an **exception** as well as a block, which the first draft of this
file left out: a cancelled exception that keeps allowing a name is the failure that matters, and
taking an exception out can only make this server block more. Review named all three.

`Counts` gains the breakdown of what was not read, and so does the artifact
(`02-atomic-list-compilation.md`). One number called `unsupported` cannot answer "nine
modifier rules and 22 regular expressions", which is the answer an operator needs. The
artifact format version covers the change, and no released build reads the old shape.

```rust
/// The Adblock forms this build reads, as one function over one line.
fn read_abp(line: &[u8]) -> Line;

/// `Line` gains this, beside the block, allow, ignored, unsupported and invalid answers of
/// `01-blocklist-engine.md`.
pub enum Line {
    // ...
    /// A `$badfilter` line: remove this rule from this source before building the sets. `allow`
    /// says which side it cancels, so `@@||name^$badfilter` takes out the exception.
    Cancel { name: Name, subtree: bool, allow: bool },
    /// A line this build does not read, and which shape it was.
    Unsupported(Unread),
}

/// What a line was, for the counts an operator reads.
pub enum Unread {
    Modifier,
    Regex,
    Wildcard,
    LeadingDot,
    Cosmetic,
    Url,
    Other,
}
```

`Unread` is a shape rather than a string, so the counts are a fixed set and the API answers
the same fields for every source.

The parse is a scan rather than a split. A line is at most 1024 bytes
(`01-blocklist-engine.md`). The fast path asks three questions: does it start with `||`, does
it end with `^`, and are the bytes between them name characters. That is one pass over about
25 bytes.

## Tasks

- [x] `read_abp` for the forms in the table, with the name going through the same checks
      every source name goes through. It is one function over one line, and the classifier hands a
      line to it where the line carries a mark of that syntax: those marks are not name characters,
      so nothing else holds them.
- [x] Any modifier other than `$badfilter` means the line is counted, whether it is a block
      or an exception. `$badfilter` beside another modifier is counted as well: two modifiers, and
      the second one is not read, so the line is not either. The spelling is the syntax's own, so
      `$BADFILTER` is a modifier this build does not know rather than a cancellation.
- [x] `$badfilter` produces a cancellation, and the compile applies a source's cancellations
      before it builds the sets. A cancellation that matches nothing is counted, over the
      cancellations as a set: a list that writes the same one twice cancels one rule, and counting
      lines said one of the two matched nothing. Found by review.
      A cancellation waits in the compiler until the sets are built, because a set is a sorted arena
      and a name cannot leave one afterwards. `Building::build_without` drops the cancelled names
      during the one sort it already does, and says how many left. One name written twice is
      cancelled once, so the count is of rules rather than of lines.
- [x] `Counts` and the artifact carry the `Unread` breakdown, with the format version bumped
      in `02-atomic-list-compilation.md`. The artifact already wrote seven unread counts, so the
      breakdown needed no new field there: what the bump to version 2 adds is the two cancellation
      counts. `Unread` is the shape of one line and `UnreadCounts` is the tally of them, and the
      artifact uses the reader's own tally rather than a second struct holding the same seven
      numbers. The pass writes the tally the reader counted: a version of it wrote zeros there, so
      the breakdown lived until the next start and no further. Found by review.
      `READER_VERSION` moves with this, because `auto` reads lines it used to count. A set compiled
      by the reader before it is not the set this build makes of the same bytes, and the fingerprint
      is what says so.
- [x] The `Unread` shapes and their counts, reported per source through
      `GET /api/blocking/sources`, inside the counts of the body that is serving, beside the two
      cancellation counts.
- [x] `format = "abp"`, and `auto` reading these forms without being told. It is a key on a
      source, with its row in `manual/configuration.md`, and it is in the fingerprint a compiled set
      is keyed by: a source read as Adblock is not the set read as names.
- [x] Fixtures from the three real lists, with their headers, and a test that each one
      compiles to the numbers it holds. `crates/blocklist/tests/adblock_lists.rs`, over samples in
      `tests/lists/`: oisd small at its plain URL, HaGeZi's `adblock/pro.txt`, and the AdGuard DNS
      filter. The AdGuard sample keeps every line that is not a plain block, because a sample of one
      in two hundred would hold none of the shapes this feature is about.
      A test cannot compare a sample against the count its header declares: the header counts the
      whole list. So the sample tests count what the sample holds, and the nightly workflow fetches
      the whole files and holds the reader to those: nothing invalid, under one percent unread, and a
      rule count that says the list arrived. Both numbers were counted twice, once by the reader and
      once by a script written from this file, and the disagreement is what found the end anchor.
      The whole-file test passed against the three lists as published on 2026-09-16: 55,907 rules
      from oisd, 226,255 from HaGeZi and 179,851 from AdGuard.
- [x] The fuzz target for `read_line` gains Adblock seeds, and its settings byte now chooses the
      dialect as well as the `subtree` rule, so both readers meet the fuzzer. A cancellation's name is
      held to the same rules as a rule's name.
- [x] `manual/blocking.md` says which forms are read, which are counted and why, and that the
      answer to a browser list is a DNS list from the same publisher. `manual/configuration.md` has
      `format`.

## Testing

- **The three lists compile to the numbers measured here.** OISD small to 56,081 rules and
  Hagezi `adblock/pro.txt` to 223,220, both equal to their declared counts. The AdGuard DNS
  filter to 179,056 block rules and 186 exceptions, with 159 lines counted as unsupported:
  9 modifier rules, 22 regular expressions, 21 exceptions whose pattern is not a name, and
  107 rules about a URL or an element.
- **Both spellings agree.** `||ads.example.com^` and `||ads.example.com` compile to one rule,
  and the set holds one entry rather than two.
- **A subtree rule from an Adblock list behaves like one from a wildcard list.**
  `||ads.example.com^` blocks `img.ads.example.com` and does not block `adsnot.example.com`.
- **An exception cancels its own source and not another.** Two sources, one blocking a name
  and one allowing it, and the name stays blocked while `exceptions = "source"`.
- **`$badfilter` cancels the rule it names.** A source holding `||pl.ua^` and
  `||pl.ua^$badfilter` compiles to a set without `pl.ua`, and the rule count says one rule
  fewer rather than two rules.
- **A cancellation reaches its own source only.** Two sources, one blocking a name and one
  cancelling it, and the name stays blocked.
- **A cancellation that matches nothing is counted**, rather than being silent.
- **`$important` is not read as a block**, and the count says so.
- **An exception with a modifier is not read.** `@@||good.example.com^$dnstype=AAAA` leaves
  the name blocked, and the count records the modifier. Reading it allows every type, which is more than the
  publisher wrote.
- **Every unread shape lands in its own count.** One line of each kind in the table produces
  one of each count.
- **A cosmetic list is refused as a whole.** Point a source at a browser list of element
  rules and assert the pass is refused. The gate that refuses it is the floor. Cosmetic lines are
  counted as unsupported rather than invalid, so a body of them compiles to no rules at all. Review found that the first version of this test named the wrong gate.
- **`format = "abp"` refuses a hosts line.** The line is counted as invalid, and `auto` reads
  the same line.

## References

- `01-blocklist-engine.md` - the name rules, the compiled sets, the counts, and the
  precedence an exception takes part in.
- `02-atomic-list-compilation.md` - the gates the counts feed, and the record an operator
  reads.
- `07-regex-rules.md` - the regular expressions this feature counts and does not read.
- [The Adblock Plus filter language](https://help.adblockplus.org/hc/en-us/articles/360062733293) -
  the syntax this reads a part of.
- [AdGuard DNS filtering syntax](https://adguard-dns.io/kb/general/dns-filtering-syntax/) -
  the DNS additions, including the modifiers this counts.
- [Hagezi](https://github.com/hagezi/dns-blocklists) and [OISD](https://oisd.nl/) - the two
  publishers whose Adblock files are fixtures here.
