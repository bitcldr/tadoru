# Zone Files

Tracked in [#187](https://github.com/bitcldr/tadoru/issues/187).

## What

The RFC 1035 master file, read in full and written back. `records.zone` is the source of truth of a
primary zone (ADR-012), so the reader takes the whole grammar that other servers write: `$ORIGIN`,
`$TTL`, `$INCLUDE`, a lifetime and a class in either order, parentheses, comments, escapes, and the
generic form of RFC 3597. Three writers produce text:

- The export writes a zone as clean text that any server reads: `tadoru zone export`.
- The import reads a file from another server and makes a zone of it: `tadoru zone import`.
- The checkpoint of a journal changes the lines of the records that changed, and leaves every other
  line of the file as it was (`05-dynamic-updates.md`).

## Why

The third exit criterion of the phase is a zone that goes in and out in RFC 1035 format. A domain
moves here from BIND, from the reference server or from a registrar's export, and it moves out the same way.
The reader of phase 04 takes the part of the grammar that a homelab writes, and a file from another
server uses the rest.

The writer matters as much as the reader. A server that rewrites a file that a person also edits
must keep their comments and their order. A rewrite that turns a commented file into a dump of
records teaches the operator never to edit the file again. Then the file is no longer the source of
truth.

## Spec

### The grammar (RFC 1035 section 5.1)

- An entry is one line, or several lines inside parentheses.
- A comment starts at `;` outside a quoted string and runs to the end of the line.
- `$ORIGIN <name>` sets the name that relative names end in.
- `$INCLUDE <file> [<origin>]` reads another file in place. An origin given here applies to the
  included file alone. After it, the origin of the including file is what it was (section 5.1).
- `$TTL <lifetime>` sets the default lifetime of the records after it
  ([RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) section 4).
- A record line is `<owner> [<ttl>] [<class>] <type> <data>`, and the lifetime and the class can
  come in either order.
- A line that starts with a space or a tab takes the owner of the entry before it. So does an
  entry whose `(` stands at the start of a line with a blank, a tab, a comment or a CR after it,
  where its first word is a lifetime, a class or a type. Where that first word names an owner, it
  is the owner, as BIND reads it. The words of a type are a list frozen in the zone crate, so a
  type that a later build learns does not change how a file reads.
- `@` is the origin.
- `\X` is the character `X`, and `\DDD` is the octet with that decimal value.
- A backslash at the very end of a file, with no line end after it, escapes nothing. A new text
  is refused for it, and a file that runs reads as before, with a warning (below, ADR-173).
- A backslash right before a CRLF line end escapes the CR (carriage return) of the line end. A new
  text is refused for it, as for a backslash before an LF (line feed), and a file that runs reads as
  before, with the CR in the word and a warning (below, ADR-174).
- `\# <length> <hex>` is the data of any type in the generic form
  ([RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) section 5).

### Lifetimes with units

BIND, Knot and the reference server write lifetimes such as `1h30m` and `2d`. No RFC defines the units, and
every common server reads them, so the reader takes them: `w`, `d`, `h`, `m` and `s`, in any case.
The numbers add up in any order, as BIND reads them, so `30m1h` is 5400. The plan was each unit at
most once and the largest first, and a file that BIND loads was then refused here for nothing. The
last number carries its unit, so `1h30` is refused, as BIND refuses it. The writer writes seconds.

The same units hold in the four timer fields of the SOA: REFRESH, RETRY, EXPIRE and MINIMUM, as in
`( 2024010101 1d 2h 4w 1h )`. The SOA is read by `RData::from_text` in `dns-proto`. So the reader of
units lives there, in `dns_proto::text`, and `zone` calls it for the lifetime column.

### What stays refused

- `$GENERATE` and every other directive that is not in RFC 1035 or RFC 2308. The message names the
  directive. A file that uses `$GENERATE` is expanded first, with
  `named-compilezone -o - <zone> <file>`.
- A class other than IN. Phase 04 refuses it, and nothing in this phase needs another class.
- Two identical records in one set. RFC 2181 section 5 says that a set holds no duplicates. A
  duplicate in a file is a mistake, and it makes the line of a record ambiguous for the checkpoint.
- The rules of phase 04 for the shape of a line: a quoted owner name, a quoted string that does not
  end on its line, two words with no space between them, and a line of more words than any record
  takes. One form is not two words: a bare word that ends in `=`, followed at once by a quoted
  string. That is a value of an SVCB or HTTPS key, such as `alpn="h3,h2"`. RFC 9460 section 2.1
  allows it, and BIND and `dig` print it. The tokenizer reads it as one word, and `Word` keeps the
  part that was quoted. These are the limits of "the whole grammar" above. The quoted string across lines is the
  one that a file from another server can meet. Phase 04 refuses it on purpose, because one missing
  quote then turns the rest of the file into one string that still reads. BIND refuses it as well.
  A long TXT value is written as several strings inside parentheses instead.

### A backslash at the end of a file

A backslash escapes the character after it. At the very end of a file, with no line end after it,
it escapes nothing. Every build before ADR-173 dropped it with no word: `abc\` read as `abc`, and a
lone `\` read as an empty word. So a file that runs can hold one, and the rule splits a new text
from a text that runs.

- The reader reads such a file as before. The cut marks the end where `bare` meets the backslash,
  also in an included file and on a last `;off` line. The zone warns with
  `ZoneWarning::DanglingEscape`, which names the file and the line. A stub warns with
  `StubWarning::DanglingEscape`, which names `records.zone` of a static stub or `stub.zone` of a
  stub that learns its servers. An update keeps the warning, because it is about the files.
- `Zone::check_new_text` reads the last line of one text by the rules of `bare`, in a lexical pass of
  its own, and refuses it with `Problem::DanglingEscape` where the line ends in such a backslash. A
  comment or a quoted string at the end does not count. An error of the text before its end hides
  nothing, because no escape, quoted string or comment runs past a line end, and a line that opens
  with `;off ` holds a record. Where the cut reads the whole text, the pass agrees with its mark.
- The write path checks each `.zone` file that a command writes, read by the zone or not yet, and
  each file that a written file makes the zone read for the first time. A file that the command does
  not write is old where the reading of its zone in the running generation warns for it.
- Everything else that holds such a file is old, and loads with the warning: a start, the recovery
  of a staged generation, a rollback, a restore, a first boot, and a command that writes no `.zone`
  file of the zone. A file that the zone already reads and that the command does not write never
  blocks an edit of another file.
- The check runs before every answer of no change and in every dry run: in the applier, in
  `tadoru config apply` and in the import. `tadoru config validate` of a zone directory checks
  every `.zone` file in it. `tadoru config edit` is the one exception: where the editor saves the
  running bytes untouched, it answers that the file is unchanged and sends nothing, because no text
  comes in from outside.
- The refusal names the file and the line: "the file ends in a backslash that escapes nothing.
  Remove it if it was not meant, or write "" for an empty word or \\ for a backslash". `""` keeps an
  empty word, and `\\` keeps one backslash.

### A backslash before a CRLF line end

The reader takes an LF as the line end and a CR as a blank, so a file with CRLF line ends reads as a
file with LF line ends. A backslash right before an LF is refused (`EscapedLineEnd`). Right before a
CRLF line end, the backslash escapes the CR instead: `x IN TXT a\` with a CRLF line end reads the
string `a` and a CR. Every build before ADR-174 read it so, with no word. So a file that runs can
hold one, and the rule of ADR-173 splits a new text from a text that runs. RFC 1035 section 5.1 does
not settle the case. This is the stricter reading of this server.

- The case is a backslash that escapes a CR with an LF right after it, in a bare word: an odd run of
  backslashes, outside a quoted string and a comment, on any line, inside parentheses too, and in
  the record of an `;off` line. A backslash before a CR with no LF right after it escapes a blank,
  as `\ ` does, and stays as it is: mid-word, before another CR, and at the very end of a file. In
  a quoted string, the LF ends the line inside the string, which the reader refuses already.
- The reader reads such a file as before, and the word keeps the CR. The cut marks the case where
  `bare` meets it, and keeps the first line of each file and the count, with no list of lines. The
  zone warns with `ZoneWarning::EscapedCrlf`, and a stub with `StubWarning::EscapedCrlf`, once for
  each file, with the file, the first line and the count. An update keeps the warning.
- `Zone::check_new_text` reads every line of a text in a lexical pass of its own, by the rules of
  `bare`. It refuses the first line that ends in a backslash right before its line end, an LF or a
  CRLF, in the order of the lines, with `Problem::EscapedLineEnd`, before the check of the end of
  the file. So a file with both line ends names its first such line (reviews REC-001 and
  RECA-002), and a file that no `$INCLUDE` reads is held to a backslash before an LF too. Only the parentheses that the lines above leave open carry from line to line, as
  in the check of the end. Where the cut reads the whole text, the first line and the count of the
  pass are those of its mark.
- The write path, the shortcuts and the old texts are those of the backslash at the end of a file
  (above). A thaw with `--serial-bump` checks the files that the operator wrote before it moves the
  serial, because the move rewrites `records.zone`.
- `Document::apply` runs the same pass over the text that it builds, and writes the backslash of
  each such escape as `\013`, in place: `a\` and a CRLF become `a\013` and the CRLF. The word keeps
  byte 13, and every other byte of the file stays. So a checkpoint, a freeze that checkpoints the
  zone, the serial move of a rollback and the bump of a thaw keep the comments and the layout, and
  the warning goes. A freeze with no update past the base of its journal writes no file, and the
  warning stays (review RECA-004). Plan 1
  wrote the zone whole there, and review ECP-001 found that it dropped every comment and refused a
  thaw with `--serial-bump`.
- The refusal names the file and the line: "a backslash escapes the end of the line", the words of
  the refusal before an LF line end. The warning says "the file records.zone has a backslash right
  before a CRLF line end on line 12, and on 2 more lines, so the server keeps the CR in the word.
  Remove the backslash if it was not meant, or write \013 for a CR. A new text of the file that
  keeps it is refused".

### The mark `;refreshed=`

A comment that starts with the exact text `;refreshed=` holds the time of the record of its line
(ADR-069, ADR-156). The time is `YYYY-MM-DDTHH:MM:SSZ` in UTC, from 1970-01-01T00:00:01Z to
9999-12-31T23:59:59Z, and it ends at a blank or at the end of the line. The rest of the comment
follows it. Any other comment is a comment, such as `; refreshed=` and `;REFRESHED=`.

- The mark stands in the comment of the line where a record ends, outside parentheses.
- The reader refuses at the line of the mark:
  - a time of another form, with an offset, of 0, or a day that the month lacks
  - a second mark: `;refreshed=` right after the time, or at the start of a later word of the
    comment, a word that blanks delimit. `note;refreshed=x`, `\;refreshed=x` and a URL that holds
    the text are comment.
  - a mark on a line of its own, inside parentheses, or on a directive
  - a mark on an `;off` line, on the SOA, or on an ANAME. A record turned off has no time, the
    SOA never ages, and an ANAME has no record on the wire, so it never ages either. An
    `;off ;refreshed=` line gives the refusal of a mark on an `;off` line.
- A zone that is not a primary refuses a mark in the check of the configuration.

### The comment of a record

The comment on the line where a record ends, after its mark, is the comment of the record (ADR-334
point 1). The reader keeps it for a served record and for the record of an `;off` line, with the
blanks at both ends removed, and of any length. A comment on a line of its own, inside the
parentheses of a record of several lines, on a directive or on an ANAME line belongs to no record.
`Zone` holds the comments as `Notes` by the identity of each record, and the comment of the SOA
apart, because each move of the serial gives the SOA another identity. A note is no data of a
record: no answer, transfer, serial or digest reads it. Each change of records keeps the notes of
the records that stay, served or off, and carries the comment of the SOA to the new SOA. A record
that leaves the zone loses its notes. A fold of the journal drops the notes of a record that leaves
in one transaction and comes back in a later one, as the replay one by one does, and it looks only
at the identities that hold notes. The journal carries the notes in a section of each frame
(`11-console-parity/01-zone-editing.md`, "The notes in the journal"). A checkpoint gives
`Document::apply` the notes of each record whose notes the head changed (`Zone::noted_to`), and
`apply` writes them in place (rule 11). It takes its kept text only where it reads back with the
notes of the zone at the head and the comment of its SOA. A text that cannot hold a note, such as
a comment with a word of a mark after the time of its record, gives way to the export. The
checkpoint keeps the bound of the zone that its text reads back as.

### The mark `;expires=`

The mark `;expires=<time>` gives a record its expiry time, in a zone with `record_expiry` alone
(ADR-334 points 1 and 2). The reader reads it where `Files::with_record_expiry` says the zone has
the key, and the zone keeps the key as `Zone::record_expiry`. `config` sets it from
`record_expiry` of `zone.toml` for every read of the zone, the read of the checkpoint included
(task 10 of `11-console-parity/01-zone-editing.md`). In any other zone the text is comment text,
as in every build before, a time in the past included. The time has the form and the range of
`;refreshed=`.

- The mark is the first word of the comment of the line where a record ends, or the word right
  after the blanks after a `;refreshed=` mark. The comment of the record follows both marks.
- An `;off` line takes the mark. The record turned off keeps its expiry time, as `Notes` by its
  identity, beside its comment.
- In a zone with the key, the reader refuses at the line of the mark:
  - a time of another form, with an offset, of 0, or past the range (`ExpiresForm`)
  - a second mark after the time: inside its word, or at the start of a later word
    (`ExpiresTwice`)
  - a mark on a line of its own, inside parentheses, or on a directive, and a later word that
    starts `;expires=` after a `;refreshed=` mark with no `;expires=` mark in its place
    (`ExpiresPlace`)
  - a word that starts `;refreshed=` after the `;expires=` mark (`ExpiresBeforeRefreshed`)
  - a mark on the SOA (`ExpiresSoa`) or on an ANAME (`ExpiresAname`)
- So a comment that opens with a mark holds no later word that starts a mark. A comment that opens
  with no mark holds none, and its words are comment, as for `;refreshed=`: `; note ;expires=<time>`
  is a comment, and so is `;EXPIRES=` or `; expires=`.
- The bound of ADR-094 counts 32 octets for each record with an expiry time.
- A checkpoint that keeps the layout keeps the mark where `Document::apply` sets, clears or moves
  the `;refreshed=` mark before it, and where it turns the record off or on. The `;refreshed=` mark
  goes before the `;expires=` mark, and a clear takes it with the blanks after it. In a zone with the
  key, a comment with no mark and a word that starts `;expires=` takes no `;refreshed=` mark in
  place: in front of it, the word would read as a mark or be refused, so the rewrite gives way to
  the export. `Document::apply` sets, moves and clears the `;expires=` mark itself in place, by
  rule 11.
- The reader judges no time against the clock. A time in the past reads. The check of the key at the
  head of a zone is task 10 of `11-console-parity/01-zone-editing.md`.

### `$INCLUDE`

- The file named by `$INCLUDE` is a file of the same zone directory, with a name that ends in
  `.zone`. A path, an absolute path, and a name that starts with a dot are refused. The name holds
  letters, digits, `-`, `_` and `.` alone. Those are the characters that a bare word of a line
  carries as they are, so `config` accepts no file in a zone directory that no line can name.
- Includes nest four deep at most, and one zone reads 64 files at most. `records.zone` is level 0.
- A file included twice in one chain is a loop, and it is refused. One file included twice side by
  side is no loop: a template read at two origins.
- The bytes of all files of one zone together count against one limit. The count and the bytes
  count each include, so a file read twice counts twice. If the limit counted each file once, a file
  of 16 MiB included 63 times reads about 1 GiB of text.
- An included file reads against the origin its line names, or the origin in force where the line
  names none. It starts with the owner in force, so an indented first line takes it, as BIND reads
  it. The origin and the owner of the including file come back after it. `$TTL` and the last
  lifetime a record stated carry on across files, as BIND keeps them for the whole load.
- A `*.zone` file of the directory that no `$INCLUDE` reaches is no refusal. The zone warns about
  it (`ZoneWarning::Unread`), because its records are not served. A refusal would refuse the
  revision that saves a new file before the edit that includes it.
- A zone that takes dynamic updates or record changes through the API is one file. `$INCLUDE` there
  is refused, because the checkpoint rewrites the zone. A record in another file makes that rewrite
  touch a file that the operator did not expect.

### The limits of the text

| Limit                               | Value  | Because                                                    |
| ----------------------------------- | ------ | ---------------------------------------------------------- |
| One master file (`*.zone`)          | 16 MiB | Room for 100,000 records with comments                     |
| All files of one zone               | 32 MiB | Includes cannot multiply the first limit                    |
| Files of one zone                   | 64     | A zone split by subdomain, with room                        |
| Depth of `$INCLUDE`                 | 4      | Deeper nesting is a layout nobody edits by hand            |

The limits of records and names are in `01-zone-lookup.md`.

`MAX_FILE_BYTES` in `crates/config/src/lib.rs` bounds every configuration file at 4 MiB,
`MAX_ZONE_FILE_BYTES` bounds the master file of a zone at 16 MiB, and `MAX_LIST_FILE_BYTES` bounds a
list file under `blocklists/` at 16 MiB (ADR-337). `max_bytes_of` gives the bound of a file by its
path, so the walk of a config root, the check of a command, a restore and the reader of a zone use
one rule. The command path bounds a whole generation at 256 MiB. No reader holds two whole sets:
a pass of the watcher takes the digests of the running set from the recorded manifest and reads the
config root one file at a time, and the check of a generation, an adoption, the check that a command
already runs, the API read of a file and the held zones of an update read one file or one zone at a
time. The stage step links an unchanged master file of a zone or list file, so the kept generations
share a zone or a list that did not change. A zone that changes in each revision is still one copy
per revision, and the configuration files, 4 MiB each at most, are copied. One million records of about 50 octets each fit in 256 MiB, with room for
the rest of the configuration. The API bounds a request body at 8 MiB. The import of a master file
over the API, `PUT /api/zones/{id}/import`, takes one master file, 16 MiB, on its route alone
(ADR-150). The record change of `07-zone-types.md` is still to come, with a limit of its own.

## Design

### `config` reads the files, and `zone` reads the text

`zone` never opens a file (`00-project/01-architecture.md`). `config` reads every `*.zone` file of a
zone directory into memory while it checks a generation. It opens each file without following a
symbolic link, and it refuses one that is not a regular file. So no path is checked at one moment and
opened at another. `zone` gets the files as a map:

```rust
/// The files of one zone, by file name. `records.zone` is the one the reader starts from.
pub struct Files<'a> {
    files: BTreeMap<&'a str, &'a str>,
}

impl Files<'_> {
    pub const START: &'static str = "records.zone";
    /// A name that an `$INCLUDE` can give.
    pub fn is_file_name(name: &str) -> bool;
}

impl Zone {
    /// A zone of one file, `records.zone`.
    pub fn read(id: ZoneId, apex: Name<'static>, text: &str) -> Result<Self, ZoneError>;
    pub fn read_files(id: ZoneId, apex: Name<'static>, files: &Files<'_>)
        -> Result<Self, ZoneError>;
}
```

The plan was one `Zone::read` that takes `&Files`. Fifty-five callers read a zone of one text, the
zones this server serves itself among them, so `Zone::read` keeps the text and calls
`Zone::read_files` with `Files::one`. A map always holds `records.zone`, because `Files::one` is the
only way to make one.

An `$INCLUDE` looks its file up in the map. A name that the map does not hold is a refusal that names
the line. `placement_of` in `crates/config/src/zones.rs` accepts a file beside `zone.toml` whose name
`Files::is_file_name` accepts, as `Part::Included`, so an included file is part of the generation
like `records.zone`. One rule decides both the files a zone directory holds and the names an include
can give. `ZoneError::Line` names the file of the line, and the refusal of `config` names that file
beside `records.zone`.

### The document keeps the text

The reader can build, beside the records, a `Document`: the source text of `records.zone`, with the
span of each entry and the record that each entry made. It builds one only on request
(`master::read_document`), because a document holds the text and a second copy of every record.
`Zone::read_files`, which every generation runs, builds none. Only the entries of `records.zone` are
entries of it, and it notes whether the text has an `$INCLUDE` line. The span of an entry starts at
the line of its first word, or at the line of a `(` that opens the entry before its owner. The
types stay inside the crate until `apply` uses them. `Held::Off` holds each `;off` line. A change
turns it on in place, removes it, or adds one (rule 9). It passes no owner and no lifetime on, and
an added record goes beside the served records. An ANAME is held as the `Aname` the reader makes.

```rust
/// A master file as it was written, with each record mapped to the lines that hold it.
pub struct Document {
    text: String,
    entries: Vec<Entry>,
}

struct Entry {
    /// The byte range of the entry, from the start of its first line to the end of its last.
    span: Range<usize>,
    /// Whether the entry named its owner, or took the owner of the entry before it.
    owner_written: bool,
    held: Held,
}

/// What one entry of the file holds.
enum Held {
    /// A record that the zone serves.
    Record(Record<'static>),
    /// A record turned off: an `;off` line (`07-zone-types.md`).
    Off(Record<'static>),
    /// An ANAME, which has no wire form (`03-aname.md`).
    Aname { owner: Name<'static>, ttl: Ttl, target: Name<'static> },
}

impl Document {
    /// Apply a change and return the new text. Untouched lines come back byte for byte, but for
    /// rule 10.
    pub fn apply(&self, change: &Change) -> Result<String, Rewrite>;
}
```

`apply` follows eleven rules:

1. A removed record loses its entry: the lines of its span go. A comment on a line of its own above
   the entry stays, because it can describe the next entry as well.
2. An entry that took its owner from the removed entry gets the owner written out. Otherwise the next
   record moves to another owner at the moment the line above it goes.
3. An added record goes after the last entry of its owner and type, or after the last entry of its
   owner, or at the end of the file. Its owner is written relative to the origin in force at that
   place. The data of a type in the text list of the reader is written in the text form of the
   `Display` of `RData`. The data of every other type is written in the generic form, its wire bytes
   in hex, as the export writes it. `Display` has no origin, so the names inside the data are
   absolute. Every reader reads an absolute name the same way.
4. A changed SOA serial changes the serial word in place, inside its parentheses. `apply` reads
   it from the change as a removed SOA and an added one that differ in the serial alone, compared
   by their wire bytes, so a change of case in a name is a new SOA. A SOA in the generic form has
   no serial word, so it is removed and added.
5. The `;refreshed=` mark of a record follows its time (ADR-156 point 5). A change of the time of
   a record is the form of the frames: an add alone of the record that an entry holds exactly, its
   lifetime included, with its time in `Change.times` for a set and none for a clear. Rule 5 takes
   that add before rule 3, so it never writes a second line: the entry stays, and only its mark
   changes. A removal and an add again of the same record, with the same lifetime, is read the same
   way, and keeps the lifetime as written. A new lifetime (rule 6) and a record turned on in place
   (rule 9) take the time of their added record, and lose the mark of the line where
   `Change.times` gives none, because the checkpoint gives every time of the zone at its head
   (A2b-4 of `10-dynamic-updates-later.md`). An added record (rule 3) with a time ends its line
   with the mark. The edit, by what the line has:
   - a mark: its time changes in place, or a clear takes it away as rule 9 does, the rest of the
     comment kept byte for byte;
   - a comment with no mark: `refreshed=<time>` goes right after the `;`. A blank goes after the
     time only where the rest of the comment is not empty and starts with no blank (a space, a tab
     or a CR), so `;` becomes `;refreshed=<time>` and `;note` becomes `;refreshed=<time> note`;
   - no comment: ` ;refreshed=<time>` goes right after the last word, `(` or `)` of the last line
     of the entry, before the blanks and the line end after it. An escaped blank, a quoted word and
     a `;` inside quotes are part of their word.

   Some times give `Rewrite::Canonical`: a time of a record that the change does not add, a time
   on the SOA, and a time past 9999-12-31T23:59:59Z. So does a time for a comment with no mark that
   has a later word starting `;refreshed=`. The words of a comment are those of the reader, which a
   space, a tab or a CR delimit, and a mark in front of such a word would make it a second mark.
   The reader and `apply` share that one rule. A zone holds no time past the range: the setter of a
   time in a zone refuses it, and so does the replay of a journal.
6. A new lifetime of a set changes the lifetime word of each entry of the set. An entry that took
   its lifetime from `$TTL` or from the line above gets one written after its owner. `apply` reads
   it from the change as a removed record and an added one that differ in the lifetime alone, so
   `Change` needs no kind of its own for it.
7. A file without `$TTL` gives a record without a lifetime the last lifetime that a record stated
   (RFC 2308 section 4). So an entry that rules 1, 3 or 6 add, remove or change can move the lifetime
   of the entries after it. Before it applies such a change, `apply` writes the inherited lifetime
   out on each later entry that takes it from the changed place, where the lifetime before it now
   differs. It stops at the next entry that
   states one. An added record always states its own lifetime. A line turned off by `;off` follows the same
   rule, because the reader skips it as it counts lifetimes.
8. An `;off` entry never passes its owner on. BIND reads a line that starts with a space as the owner
   of the record above it, skips blank and comment lines on the way, and reads `;off` as a comment.
   So the next record entry after an `;off` line names its owner, whatever blank and comment lines
   come between. The reader refuses an inherited owner there. `apply` writes the owner out on that
   entry whenever it turns a record off, as rule 2 does for a removal.
9. A record that the change turns off, written on one line with no parenthesis, takes the mark
   `;off ` at the start of its line. The rest of the line stays: its comment less a `;refreshed=`
   mark, its names as written, and a lifetime that it takes from `$TTL`. Where it took its owner
   from the line above, the owner is written after the mark, and where rule 7 asks, its lifetime. A
   record turned on loses the mark and the blanks before it in the same way. A record turned off
   loses its `;refreshed=` mark, because an off record has no time (ADR-156). A comment that is the
   mark alone goes with the blanks before it, back to the end of the last word. Otherwise the `;`
   and the rest of the comment stay. The record is the one of the list by the identity of a record
   of a set: its owner in any case, its type and its canonical data, and not its lifetime. Where the
   record turned off or on is not the one of the text as written, or spans
   parentheses, its entry goes and a line of the record goes in its place, written as an added
   record is. A record removed off alone loses its line, and one added off alone goes after the
   last entry of its owner, or at the end of the text. A record removed off that no `;off` line
   holds does not map. After a checkpoint, the order of a set and of the records turned off is the
   order of the file. It can differ from the order that the replay served, which puts a record
   turned on at the end of its set and a record turned off at the end of the list.
10. Each backslash right before a CRLF line end, which escapes the CR, is written as `\013` in the
    text that `apply` gives, on a line that the change touches or not (ADR-174 point 5). The word
    keeps byte 13, so the text reads as the same records. Every other byte stays.
11. The notes of a record follow `Change.notes` (ADR-334 point 4), which `Change::with_notes` sets
    and `Transaction::change` writes as the notes of its frame. Each note states the whole notes of
    its record after the change, by its identity, or none for a clear. The line that holds the
    record after the change, served or `;off`, takes them in place, after its time mark:
    - where the time and the expiry time stay, a new comment takes the place of the old one, and
      the blanks around it stay. Right after a `;`, a comment that starts `refreshed=` or
      `expires=` takes a blank before it, or it would read as a mark;
    - where the time and the comment stay, a new expiry time changes the time word of its mark;
    - otherwise the comment of the line is written anew from its `;`, as the export writes it: the
      `;refreshed=` mark, the `;expires=` mark, then the comment, or `; <comment>` with no mark.
      The blanks before the `;` stay. A line left with nothing loses its comment back to the end of
      its last word, and a line with no comment takes the new one after one blank.

    A line that the change writes for a record, by rules 3 and 9, ends the same way, with the notes
    of its note, or else those of the line of the same identity that the change takes out. So a
    record turned on in another case, or a record of several lines turned off, keeps its comment,
    as the replay keeps the notes of its identity. A SOA that rule 3 writes anew, as a SOA in the
    generic form at a new serial, keeps the comment of the SOA line that went. Where a comment of a
    note ends in a backslash on the last line of a text with no line end, that line takes its line
    end, so a later `apply` takes the text. A note of the SOA, a note of a record that the
    text does not hold after the change, an expiry time in a text of a zone without
    `record_expiry`, and a comment with a word that would read as a mark on a line with a mark give
    `Rewrite::Canonical`. The export writes such a word as `; refreshed=` and warns (decision 269).

A backslash right before a CRLF line end is no reason for `Canonical`: `apply` writes it as `\013` in
place (above). A change that `apply` cannot map returns `Rewrite::Canonical`: a removed record with
no entry, a zone that `$INCLUDE` splits, and a text whose last byte is a lone backslash with no line
end. That
is a backslash that escapes nothing, which the reader drops with a warning, and also a comment that
ends in a backslash, which gives no warning and loses nothing. An added line takes the line end of the first line of the text, so a CRLF file
stays CRLF. The caller then writes the zone with the export writer and logs a warning that the
layout of the file was not kept. Duplicates are refused, so each record of a checked zone has one
entry. An ANAME is the exception: a target written twice at one owner is one ANAME of the zone and
two entries, so a removal takes every entry of it. The fallback is for a file that `$INCLUDE`
reaches, and a dynamic zone cannot use `$INCLUDE`.

### The export writer

`Zone::export` writes text that BIND and Knot read without a warning, for a zone without ANAME.
ANAME is a type of this server alone (`03-aname.md`). The export of a zone that holds one writes the
ANAME lines, which this server reads back. `tadoru zone export` prints a warning that names them,
from `Zone::anames`, because another server refuses them. `zone` prints nothing. The comparison with
BIND covers zones without ANAME. The rest of the export:

- `$ORIGIN` the apex, then `$TTL` with the most common lifetime of the zone.
- The SOA first, in parentheses with one field per line, then the NS set of the apex.
- Every other name in the canonical order of RFC 4034 section 6.1, with its records grouped by
  type.
- Owners relative to the apex where they are below it, and absolute otherwise. The names inside the
  data are absolute, as `Display` writes them.
- A lifetime written only where it differs from `$TTL`.
- The generic form for every type outside the text list of the reader, a type that `dns-proto`
  decodes as a variant included, such as MB or AFSDB. The `Display` of such a variant writes a text
  form that the reader refuses, so the export writes the bytes instead, and the zone reads back.
- The disabled records of `07-zone-types.md` as `;off` lines, and the refresh times of
  `05-dynamic-updates.md` as comments (ADR-069).
- The comment of each record at the end of the line where it ends: after its mark, as `; <comment>`
  on a line with no mark, on an `;off` line too, and after the `)` of the SOA (ADR-334 point 1).
  After a mark, a comment with a word that starts `;refreshed=` would read as a second mark, so the
  export writes each such word as `; refreshed=` and keeps the comment on the line of the record
  (decision 269, `Zone::comment_as_written`). It reads back as text of the same comment, and a
  checkpoint compares each comment in that form. A zone with no comment exports as before.
- The `;expires=` mark of each record with an expiry time, served or off, after its `;refreshed=`
  mark and before its comment (ADR-334 point 1). In a zone with `record_expiry`, a word of the
  comment that starts `;expires=` goes out as `; expires=` on a line with a mark, as a word
  `;refreshed=` does. In a zone without the key such a word is comment wherever it stands, so it
  goes out as it is.

The writer is `crates/zone/src/export.rs`. It writes every record that `Zone::holds` gives and every
ANAME set, sorted by owner in the canonical order and, within an owner, SOA, then NS, then the other
types by number, then ANAME. The sort is stable, so the records of one type keep the order the zone
holds them in, and a second export of an imported export is the same text. A tie of two lifetimes
for `$TTL` takes the smaller. The numbers of the SOA carry their names in comments. An owner keeps
the case of its record. A zone keeps one lifetime per ANAME owner, the smallest of its lines, so
each ANAME line of an owner goes out with that one.

A served record with a time ends its line with ` ;refreshed=<time>`, its own time by its line
(`Zone::time_of`), so the export reads back with every time of the zone (ADR-156 point 5). The SOA,
an ANAME line and an `;off` line have no time and no mark. Every time of a zone is in the range of
a mark, so the export writes each, and the bound of the text counts 32 octets for each mark. Each
disabled record goes out as an `;off` line after the records of its owner and
type, with its data on that one line, and `$TTL` counts the served records alone.

The export reads back into the same zone where it fits the bounds of the reader. It can be larger
than the files it came from, because the names inside the data are absolute, the columns are padded,
and the generic form writes two hex digits for each byte. So the export of a zone near 32 MiB of
text can pass that bound, and one file of it can pass the 16 MiB of one file. The import refuses
such a file with the message of the bound.

### The commands

- `tadoru zone export <zone-id>` writes the zone at its head, with the journal applied, to standard
  output.
- `tadoru zone import <zone-id> --name <apex> <file>` reads a file, checks it as a zone, and sends a
  `Batch` that creates `zone.toml` and `records.zone` together (`04-command-write-path.md`). The file
  must hold all its records: an `$INCLUDE` in it is refused, because the files it names are on
  another machine.
- `tadoru zone import <zone-id> --replace <file>` replaces the records of an existing zone. It follows
  the rule of `06-freeze-thaw.md` for a zone with a journal.

Both commands run against the running server through the socket, as `tadoru config edit` does
(ADR-025). `/api/zones/{id}/export` serves the same text (`07-zone-types.md`).

What is built until the zone routes of `07-zone-types.md` exist:

- `zone export` asks a running server first. It reads `GET /api/zones/{id}/export` over the
  socket, which admits the user of the server and root (ADR-087), and prints the zone at its head
  as the server serves it, with every update that the server accepted. A refusal of the server is
  the refusal of the command, with its answer: 404 for a zone that it does not hold, 503 for a zone
  that it stops. Nothing else is read then.
- With no server, `zone export` takes the lock of the state root before it reads any state, so no
  append, no command and no restore lands while it reads, and a start in that moment fails.
  Standard error says that it holds the lock. It opens the lock file with no create
  (`Owner::take_existing`), because a lock file that root made would be root's, and the user of the
  server could not take it again. A state root with no lock file is refused. A state root that a
  restore did not finish is refused. A lock that is held while no server answers is another command
  line, and the export refuses.
- Under the lock, the export gives the zone that the next start serves
  (`config::command::export::zone_at_head`). It holds every file of the revision to its record
  (`verified_base`), as the start does, because the rules of the set and the checks across the
  files read every zone, so a damaged file of any zone stops it, as it stops the start. It builds
  the start's snapshot, and replays the journal of every zone as the check of a generation replays
  it, which writes nothing, with the rules of the set and the checks across the files. A zone that
  the start stops, for its journal or for the set, is refused with the reason. A command that the
  last run left unfinished, and a thaw that waits for its append, are decided by the next start, so
  the export refuses with the advice to start the server once. A torn append is read up to and not
  cut, and standard error says so. A frozen zone gives the zone at its freeze, because the freeze
  made a checkpoint first and changes no record. An edit of its files in the config root is not in
  it until the thaw.
- The export with no server writes no file of the state root and makes none. It reads
  `control.sqlite` as a file that nothing changes (`ControlStore::open_read_only`, `immutable=1`),
  so a missing database is refused and stays missing. A `-wal` that is not empty is a log that the
  last run left, which only an owner folds in, and it is refused with the advice to start the
  server once. The ledger is read whole, so the schema must be the newest of the build, and an
  older one is refused with the advice to restart the server with this build.
- `zone export` runs as the user of the server or as root, as the maintainer chose on 2026-10-19,
  because the socket, `control.sqlite` and the lock admit them alone. A user who cannot take the
  lock gets a refusal that names the user to run as.
- The ANAME warning and every note go to standard error, so standard output is the file alone.
  The owners of the warning come from the lines of the export, so an export past the bound of the
  reader of a zone keeps its warning.
- `zone import` asks a running server first, and sends `PUT /api/zones/{id}/import` over the
  socket (ADR-150). `--name` sends no `If-Match`. `--replace` reads the zone first and sends the
  entity tag of that read as `If-Match`.
- Each run makes one random `Idempotency-Key`, and sends the import with it, with the same body and
  the same `If-Match`, at each try. Where an answer is lost, or is a 503, it tries again, up to four
  times, a second apart, and it does not read the zone again. A try after one that landed gets the
  answer of that one, so no retry writes over a change that landed after it, and a zone that exists
  for `--name` is never one this run made. The client waits 40 seconds for an answer, past the 35
  seconds that the server gives a request. Review found a retry that read the zone again and wrote
  an import whose answer was lost over a newer change. A run that ends between two tries takes its
  key with it, so the next run is a new import, which reads the zone again.
- A frozen zone, and a zone that takes updates, take no import. The refusal names the way: the
  freeze, a copy of the file to `records.zone` in the configuration root, and the thaw.
- With no server, `zone import` takes the lock of the state root, as `tadoru blocklist import`
  does, and sends its change through the command write path. A lock held with no server answering
  is another command, and the import says to wait for it.
- `PUT /api/zones/{id}/import` takes the text of the file as its body (ADR-150). With the query
  `name`, it makes the zone, and with none it replaces its records. It sends the `Batch` that the
  command sends, which `config::zone_import` builds for both, and so it gives the same refusals:
  an `$INCLUDE` line, a line that does not read, a text that is no zone of its apex, a zone that
  exists for `name` and one that is not there without it. The rules of a revision hold, so a frozen
  zone is a 409 and a hand edit of a zone that takes updates a 422. The kernel's word on the socket
  proves an operator, and on a TCP door an account alone does.
- The route makes the cheap checks first: the headers, the name, whether the zone is there, and an
  `If-Match` that does not name the revision of the view, which is a 409 before the master file is
  parsed. The guard still reads the whole body first, as it reads every body. The route then
  parses the text once, on a blocking thread, by the deadline of the change, and again only where
  a revision that moved changed the apex. Review found the text parsed on a worker of the runtime,
  up to three times.
- The digest of the text names it in the command, in place of the text, so the route holds the
  text once. The files of the zone, and the digest of its `records.zone`, come from the record of
  the revision (`ConfigManager::recorded_digests`), not from its generation. So the same text tells
  itself from the file without a read, and a generation pruned between the view and that read is a
  revision that moved, not a 500.
- Without an `Idempotency-Key`, the same text again is no change, and records no row. It still
  meets the rules of a frozen zone and of a hand edit first, under the lock of the applier
  (`ConfigManager::check_zone_edit_on`), because the applier answers no change before them. With a
  key, every request is recorded, as for every change with a key, so the same text again is a
  revision of its own. A request with a key that is sent again gets the answer of its first try,
  whatever landed after it.
- The body is read as UTF-8 text, whatever its `Content-Type` says, as `PUT /api/server` reads its
  file, so `curl --data-binary` works and no answer is a 415.
- `--name` makes `zone.toml` with that name and the kind `primary`, and sends one `Batch` of two
  `CreateFile`. A zone that exists is refused, and the message names `--replace`.
- `--replace` sends `ReplaceFile` for `records.zone` and `DeleteFile` for each other master file of
  the zone, in one `Batch`. The imported file holds every record, so a file it does not include is a
  file nobody reads. The same text again with no other file is no change, and makes no revision,
  with the server stopped. Against a running server, the key of the run makes it a revision of its
  own, with the same files.
- The file keeps its text, comments included. It is read to 16 MiB, the bound of one master file.
  An `$INCLUDE` in it is refused with its own message.
- What runs is the active generation, or the config root before the first one, which is the base
  the write path takes then. The files of the zone in the config root must be what runs. Where they
  differ, the root holds an edit that the server has not applied, or misses a revision that the
  server has not written into it, and the import refuses, as `blocklist import` does for
  `blocking.toml`. The start settles the two. The comparison reads the directory of the zone alone
  (`config::zones::parts_in_root`), so a file elsewhere in the root does not stop it.

### Large files and generations

A generation stages the whole configuration (ADR-013), and phase 04 zones were small. A zone of
16 MiB staged for each change of `server.toml` costs a copy of 16 MiB. The stage step makes a hard
link to the file of the parent generation where the file is a master file of a zone or a list file
under `blocklists/`, and its bytes are unchanged. A file of a generation is never written after it is staged, so a link shares nothing
that changes. A link also costs no `fsync` of its own, where a copy costs one per file.

- The stage compares the bytes of the parent file, not the hash in the record of the parent. So a
  parent file damaged on the disk is written fresh rather than linked, and the read-back of the
  stage checks every file either way.
- A link makes one file of two generations. A file damaged on the disk after both were staged is
  damaged in each kept generation that links it, and a rollback to any of them is refused, because
  none verifies. So the rule is by kind (`links_between_generations` in
  `crates/config/src/generation.rs`). The master files of zones are what made a stage costly, 200
  zones of 16 MiB each, and they share. A list file holds 16 MiB too and changes less often than the
  settings beside it, so it shares as well, and ten kept generations hold one copy of a list that did
  not change (ADR-337, `11-console-parity/02-allow-and-block-lists.md`). Each configuration file
  stays a copy of its own, a few of 4 MiB at most, which a rollback can reach where one is damaged. The plan was to link every unchanged file. A first version linked a file of
  1 MiB or more, and review found that nothing changes at any one size.
- A link that cannot be made, such as on another filesystem, is a copy, and the log says why at the
  level `debug`. The directory of the parent and every level of the path of its file must be a plain
  directory, or the link would reach a file outside the store. The stage holds the lock of the state
  root, in directories this server made, so a swap between that look and the link needs the server's
  own user, as the walk of a config root takes it.
- A link shares the inode, so a parent file whose mode or owner differs from what a copy gets is
  copied. A mode widened after the stage would otherwise reach the next generation. On Linux, a
  parent file with an access ACL is copied too, because the mode bits do not show its named
  entries. So is a file whose new directory has a default ACL, which a copy takes and a link does
  not. Elsewhere the store reads the mode alone.
- Pruning the parent removes one name of the file. The child keeps the other, and its file.
- A backup and a restore carry each generation's files as copies. The sharing comes back with the
  next stage.

## Tasks

- [x] The cap of a `*.zone` file at 16 MiB, with a test at its edge.
- [x] A pass of the watcher that does not hold the running set and the set on disk whole. It
      judges the running set by the digests of the recorded manifest and reads the config root
      one file at a time.
- [x] The check of a generation keeps its file names alone, and an adoption drops its set before
      its command, so each holds one file or one set, not two.
- [x] The check that a command is already running compares the paths that its payload touches,
      rather than two copies of the running set.
- [x] The API reads the one file that a request asks for, rather than the whole running
      generation for each request.
- [x] The commands of the command line read a running file as it was recorded, one file at a
      time, and a running revision with no `node.toml` is refused rather than read from the
      config root. Review found both while it read the API task.
- [x] A dynamic update that holds zones reads the files of those zones alone, rather than the
      whole running set.
- [x] `tadoru zone export` holds every file that it reads to the recorded manifest, rather than
      reading the active generation unchecked. The plan was to read the files of its zone
      alone, and it changed. Beside a running server the export reads through the server's
      own view (`GET /api/zones/{id}/export`). With no server it reads as the start reads,
      under the lock: every file of the revision held to its record, because the rules of the
      set and the checks across the files need them. So a damaged file of another zone stops
      it, as it stops the start. A reader of one zone alone had no caller left, so it went.
- [x] The cap of a generation at 256 MiB, with a test at its edge. It waits for the three tasks
      above, which review found: at 256 MiB each of them held a whole set or two for each command,
      request or update. The `sha2` crate builds optimized in a debug build, so the test hashes
      256 MiB in seconds.
- [x] A body of 16 MiB on `PUT /api/zones/{id}/import`, the bound of one master file, with a test
      at its edge, on that route alone (ADR-150). A valid zone padded to 16 MiB lands, and one byte
      more is a 413, with a declared length and streamed. The guard checks the credential before
      it reads the body (ZW1-06 of `03-config-store-and-api/09-http-api.md`), so a large body with
      no credential gets 401, not 413, which a test holds. Every other route keeps its limit, and
      `MAX_BODY` stays 8 MiB. The plan said 32 MiB for the zone routes. The route that carries a
      master file took the bound of one, and the record change takes its own limit when it comes.
- [x] One large body at a time: a body that its row lets take more than half of its budget takes
      the one place of the large bodies before it reads a byte, and a second waits 1 second, then
      answers 503 `busy`. Its place and its bytes go with a `Charge` that each blocking task
      holding the text keeps, so they stay taken until the last one ends. A declared length is
      taken whole at the first part. Review found a second import waiting in the budget ahead of
      every small body, and a change that answered `still-writing` holding its text outside every
      budget.
- [x] Lifetimes with units, read in any case and written as seconds, in the lifetime column and in the
      four timer fields of the SOA, through one reader in `dns_proto::text`.
- [x] The tokenizer reads `key="value"` as one word, and `Word` keeps the quoted part.
- [x] The lifetime and the class in either order.
- [x] `\DDD` and `\X` in every word, the owner included, through `Name::from_text` and
      `RData::from_text`.
- [x] The generic form in the reader (with `02-record-catalog.md`). A type with no text form here
      reads from the generic form alone, as its bytes or as the variant that `dns-proto` decodes,
      and its text form is refused with a message that names the generic form (ADR-066).
- [x] Two identical records in one set refused. `ZoneError::Duplicate` compares the canonical form
      of RFC 4034 section 6.2, so a name that the canonical form folds, as in MX, NS, CNAME, PTR or
      SRV, is the same record in another case. ANAME is no record set: a target written twice at
      one owner is folded into one, as `03-aname.md` reads it.
- [x] `$GENERATE` and every unknown directive refused by name.
- [x] `Files`, and `$INCLUDE` with its origin, its depth, its count, its loop check and the limit of
      all files together.
- [x] `config` reads every `*.zone` file of a zone directory without following a link, and
      `placement_of` accepts them.
- [x] The reader builds `Document`: the span of each entry, whether the entry wrote its owner, and
      the record that it holds.
- [x] `apply` with rules 1 to 3: a removed record loses its entry, an entry that took its owner
      from it gets the owner written out, and an added record goes after its owner and type.
- [x] `apply` with rules 4, 6 and 7: the serial in place, a new lifetime of a set, and the
      inherited lifetime written out.
- [x] The canonical fallback, `Rewrite::Canonical`, for a zone that `$INCLUDE` splits.
- [x] `apply` with rule 8 for a removal: the first kept entry after an `;off` line names its owner.
      Rule 7 covers an `;off` line too: `apply` writes the inherited lifetime out on it. Turning a
      record off or on through the journal is rule 9.
- [x] `apply` with rule 5, the `;refreshed=` comment: before an existing comment, at the end of the
      line, or taken away for a clear (aging A2b of `10-dynamic-updates-later.md`, ADR-156).
- [x] `apply` with rule 9 that drops the `;refreshed=` mark of a record turned off (aging A2a3 of
      `10-dynamic-updates-later.md`, ADR-156).
- [x] The reader reads an entry that opens with `(` as BIND does wherever it refused that entry
      before, and reads every file that it read before the same way. A probe,
      `differential/layouts.sh`, reads 93 layouts with BIND and with this server: 52 read the same,
      21 are refused by both, 16 differ, and 4 are refused by BIND alone. The 16 and the 4 keep the
      reading of this server, because a file that loads must keep its meaning. There, a `(` at the
      start of a line followed by a blank takes the owner above where its first word is a lifetime,
      a class or a type, while RFC 1035 section 5.1 and BIND make that word the owner. Tests: a
      table of all 93 layouts, with the exact message of each refusal, and a guard that fails when
      the display table of types names a type that the frozen list lacks.
- [x] `Zone::export`.
- [x] `Zone::export` writes the `;off` lines.
- [x] `Zone::export` writes the `;refreshed=` comments (aging A2b-3 of `10-dynamic-updates-later.md`,
      ADR-156).
- [x] `tadoru zone export` and `tadoru zone import`, with `manual/cli.md`.
- [x] `tadoru zone import` against a running server, through `PUT /api/zones/{id}/import`
      (ADR-150), with one key for each run, and `manual/cli.md`.
- [x] `tadoru zone export` with no server writes the zone at its head: it takes the lock of the
      state root with no create and gives the zone that the next start serves, with the
      journals applied and nothing written (`config::command::export::zone_at_head`).
- [x] `tadoru zone export` beside a running server writes the zone at its head through
      `GET /api/zones/{id}/export` over the socket (ADR-087).
- [x] The differential test serves BIND the export of each zone, so `named` reads the export and
      answers each question the same way (needs `tadoru zone export`).
- [x] The stage step of `03-config-store-and-api/03-generations.md` links an unchanged file.
- [x] The fuzz target `zone_read` takes several files and `$INCLUDE`. Each of the first three NUL
      bytes ends a file: the first is `records.zone`, and the rest are `a.zone`, `b.zone` and
      `c.zone`, which a line can include. A refusal names a file that the input gave, and so does a
      warning about a file that no include reads.
- [x] A new fuzz target `zone_rewrite` holds `apply` to the rule that the result reads as the
      changed zone (needs `Document` and `apply`).
- [x] `manual/zones.md`: the directives, the units, the includes, the limits and the commands. Its
      tests hold it to the lists of the reader.

## Testing

- **An HTTPS record as `dig` prints it imports.** `@ HTTPS 1 . alpn="h3,h2" ipv4hint=192.0.2.1`
  reads.
- **A SOA with units reads.** `( 2024010101 1d 2h 4w 1h )` gives 86400, 7200, 2419200 and 3600.
- **A file from BIND reads.** The example zone of the BIND manual, with `$TTL 1h`, parentheses and a
  class before a lifetime, reads into the same records as its canonical form.
- **An include reads with its own origin**, and the origin of the including file comes back after it.
- **An include loop is refused**, and so are a fifth level, a path with a `/`, and a name that starts
  with a dot.
- **The export reads in BIND.** `named-checkzone` accepts the export of every zone in the test set,
  and `named` answers each question of the differential test the same way. `differential/run.sh
  --exports` serves BIND the exports. The fixture has delegations with no glue on purpose, and
  `named-checkzone` warns about those in the file itself, so the run refuses a warning about the
  export that the file does not have.
- **The export of a zone with an ANAME warns**, and this server imports it back.
- **A round trip is stable.** Export, import and export again give the same text, an unknown type
  and a decoded type outside the text list, such as MB, included.
- **A removed record leaves the rest of the file.** A file with comments and blank lines loses the
  lines of one record, and every other byte stays.
- **A removed owner line moves its owner down.** Removing the first record of a name whose next line
  starts with a space gives that line the owner.
- **An added record lands beside its owner**, with a relative name.
- **A serial change keeps the parentheses** and the comments of the SOA.
- **Turning a record off writes the owner of the next entry**, also where a comment line sits between
  them.
- **A refresh moves the comment** of one record and adds no line, and the file reads.
- **A new lifetime changes every entry of the set**, an entry without its own lifetime included.
- **A change keeps the lifetime of the entries after it.** In a file without `$TTL`, with
  `nas 60 IN A` above `printer IN A`, an added `nas 300 TXT`, the removal of `nas`, and a new
  lifetime for `nas` each leave `printer` at 60.
- **A checkpoint keeps an ANAME and an `;off` line.** An update in a zone that holds both writes its
  record, and the two lines stay as they were.
- **A zone with a journal and an `$INCLUDE` is refused.**
- **An import with an `$INCLUDE` is refused**, and one without makes a zone in one revision.
- **An unchanged zone file is linked.** Two generations that differ in `server.toml` share the inode
  of `records.zone`, and a configuration file is a copy in each, whatever its size.

## References

- `04-blocking-and-first-deploy/10-local-zone-lite.md` - the reader of phase 04 and its refusals.
- `03-config-store-and-api/03-generations.md` - staging, which learns to link.
- `03-config-store-and-api/04-command-write-path.md` - `Batch`, which makes a zone in one revision.
- `05-dynamic-updates.md` - the checkpoint, which calls `apply`.
- [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 5 - the master file.
- [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) section 4 - `$TTL`.
- [RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) section 5 - the generic form.
- [RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) section 6.1 - the canonical order of
  names.
