# Fields for Each Record Type

> This design is a draft for the review of the maintainer. It extends the dialog of "Add record"
> and "Edit" of `01-zones.md`, and it reuses its code.

## What

The dialog of "Add record" and "Edit" gives fields for the data of each of its 21 types. They
replace the one Data field of free text. An MX record gets Preference and Mail server. An SRV
record gets Priority, Weight, Port and Target. An HTTPS record gets its parameters as rows. The form builds
the same line of text that the dialog sends today, so the server needs no change. An edit reads the
text of the record back into the fields. Where the fields cannot hold a value, the dialog opens the
data as text, and the user can always switch to the text.

## Why

A user who adds a record now must know the text form of its type, such as `0 issue
"letsencrypt.org"` for CAA or `1 . alpn=h3,h2` for HTTPS. One wrong word gives a refusal of the
server, after the review. Fields name each part, give its range, and find most mistakes before the
review. A TLSA record also needs a hash of a certificate, which a user now makes outside the
console.

## Routes

No new route. The dialog puts a line in the draft of the page. The review sends the draft with
`POST /api/zones/{id}/records`, as `01-zones.md` says under "Change the records". The server reads
the text form of every type of the dialog. `manual/zones.md` of the server lists them under "The
types you can write". The server checks every rule of each type again.

Two needs of this feature wait for the server. Each has a row in
`docs/99-reference/server-requests.md`:

- "A comment and an expiry time of a record (11.01)". The dialog has a Comment field, and the
  field of an expiry time waits for the sweep of the server. "Replace the records of this name
  and type" has its route. `05-replace-and-notes.md` designs the three.
- "ipv4hint and ipv6hint of SVCB and HTTPS from the A and AAAA of the target". The dialog offers no automatic hints. The user writes each hint as a parameter.

## Design

### The dialog

The dialog keeps Name, Type and TTL as they are. Under them, the data part shows the fields of the
type. Under the fields, two things follow:

- The line that the dialog puts in the draft, under the words "The line of this record:", with a
  label on each part. It changes as the user types, and it shows once Name has a value.
- The button "Write the data as text". It replaces the fields with the Data field of today, filled
  with the data that the fields build, so the user sees the text form there. In the text, the
  button reads "Use the fields".

```
+---------------------------------------------------+
| Add a record                                      |
|                                                   |
| Name      [ _443._tcp.www                       ] |
| Type      [ TLSA                              v ] |
| TTL       [                                     ] |
|                                                   |
| Certificate usage [ DANE-EE (3): the certif... v] |
| Selector          [ SPKI (1): the public key  v ] |
| Matching type     [ SHA2-256 (1): a SHA-256   v ] |
| Certificate data                                  |
| [ -----BEGIN CERTIFICATE-----                   ] |
| [ MIIDdzCCAl+gAwIBAgIE...                       ] |
| The console makes this data from the certificate: |
| 2BB183AF...4A3C                                   |
|                                                   |
| The line of this record:                          |
| Name _443._tcp.www.home.arpa.  Type TLSA          |
| Data 3 1 1 2BB1...3C                              |
| [Write the data as text]                          |
|                                   [Cancel] [Add to changes] |
+---------------------------------------------------+
```

The state of the dialog is `Entry` of `features/zones/record-forms.ts`: the fields,
`{ kind: "fields"; form: RecordForm }`, or the text, `{ kind: "text" }`, and a note. `RecordFields`
keeps `name`, `type`, `ttl` and `data`, and in the text the Data field edits `data` as today. Three
pure functions give each change of the entry, so a test reaches every path:

- `entryOnOpen`: "Add record" opens in the fields, with the empty form of A. "Edit" reads the data
  of the row with `formOf`. If it reads, the dialog opens in the fields. Else it opens in the
  text, with the note `zones.fields.openedAsText`.
- `entryAfterType`: a new type in the fields starts the empty form of that type, and what the user
  typed for the old type goes. Text that a type without fields left, and empty text, also start
  the empty form of the new type. So A, then TXT, then MX ends in the fields of MX. Other text
  stays, as today. A new type clears the note.
- `entryAfterSwitch`: "Write the data as text" puts `formData(form)` in `data`, also for a form
  with errors, and switches to the text. "Use the fields" reads `data` with `formOf`, and empty
  text gives the empty form. If it reads, the dialog switches to the fields. If it does not, the
  dialog stays in the text, with the note "The fields cannot hold this data. Change it as text."
- "Add to changes" takes the data from `formData(form)` in the fields, and from `data` in the
  text. The rest of the path stays: `newRecordLine`, `onRowEdit`, `editOfRow` and `sameData`.

### The fields of each type

The fields of each type are one component in its own file of `features/zones/fields/`, such as
`mx.tsx` with `MxFields`. Types that share one form share one file: `address.tsx` for A and AAAA,
and `name.tsx` for CNAME, DNAME, PTR and NS. `parts.tsx` holds the pieces that more than one type
uses, such as `RecordInput`, `HexInput` and the select of a registry.
`features/zones/record-fields.tsx` holds only the switch over the type. So a new type adds one
file and one case, and no file grows with each type.

Each field shows its name, its help text and its error, in that order (`03-design-system.md`). A
number field takes digits only, and starts empty unless the table gives a value. A select of
numbers shows the name of the registry and the number, such as `ECDSAP256SHA256 (13)`. A name of a
registry is data, as a record type is, so it is not a key of `common.json`. A select with "Pick
one" starts on it, and "Add to changes" asks for a value. A name field reads as the Name field
does. `@` is the zone, and a name with no final dot goes under the zone. Where a name already ends
with the zone, the note `zones.form.nameDoubled` shows. An optional name field that is empty writes `.`.
The help of each name field in the data ends with `zones.fields.dataNameHelp`, which says this
rule. A name that ends with one backslash, which escapes nothing, gets the error
`zones.fields.nameEscape`. The maintainer chose it on 2026-10-26.

| Type  | Fields, in order                                                                                                                                                                                                                                                           | The data that the fields build                            |
| ----- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------- |
| A     | IPv4 address                                                                                                                                                                                                                                                               | `192.168.1.10`                                            |
| AAAA  | IPv6 address                                                                                                                                                                                                                                                               | `2001:db8::10`                                            |
| CNAME | Target, a name                                                                                                                                                                                                                                                             | `nas.home.arpa.`                                          |
| DNAME | Target, a name                                                                                                                                                                                                                                                             | `lab.example.`                                            |
| PTR   | Target, a name                                                                                                                                                                                                                                                             | `nas.home.arpa.`                                          |
| NS    | Name server, a name                                                                                                                                                                                                                                                        | `ns.home.arpa.`                                           |
| MX    | Preference, 0 to 65535, starts at 10. Mail server, a name                                                                                                                                                                                                                  | `10 mail.home.arpa.`                                      |
| TXT   | Rows of strings, one row to start, a text box each. "Add a string". With two or more rows, each row has a remove button                                                                                                                                                    | `"v=spf1 -all"`, each string quoted, in the order of rows |
| HINFO | Hardware, a string. Operating system, a string                                                                                                                                                                                                                             | `"ARM" "Linux"`                                           |
| RP    | Mailbox, an email address or a name, optional. Text name, a name, optional                                                                                                                                                                                                 | `admin.home.arpa. info.home.arpa.`                        |
| SRV   | Priority, 0 to 65535, starts at 0. Weight, 0 to 65535, starts at 0. Port, 0 to 65535. Target, a name                                                                                                                                                                       | `0 5 5060 sip.home.arpa.`                                 |
| NAPTR | Order, 0 to 65535, starts at 100. Preference, 0 to 65535, starts at 10. Flags, Service and Regular expression, strings, optional. Replacement, a name, optional                                                                                                            | `100 10 "S" "SIP+D2U" "" _sip._udp.home.arpa.`            |
| APL   | Rows of networks, one row to start: Network, such as `192.168.0.0/16`, and the check box "Leave this network out". "Add a network". With two or more rows, each row has a remove button                                                                                    | `1:192.168.0.0/16 !1:192.168.1.0/24`                      |
| CAA   | The check box "Critical", off. Tag, a select of `issue`, `issuewild`, `iodef`, `issuemail` and "Another tag", which adds Tag name. Value, a string, whose name and help follow the tag                                                                                     | `0 issue "letsencrypt.org"`, with 128 for "Critical"      |
| DS    | Key tag, 0 to 65535. Algorithm, a select of the DNSSEC algorithms 1, 3, 5, 6, 7, 8, 10, 12, 13, 14, 15, 16, 17 and 23, with "Pick one". Digest type, a select of 1 SHA-1, 2 SHA-256, 3 GOST R 34.11-94, 4 SHA-384, 5 GOST R 34.11-2012 and 6 SM3, starts at 2. Digest, hex | `12345 13 2 3E8A...5566`                                  |
| SSHFP | Algorithm, a select of 1 RSA, 2 DSA, 3 ECDSA, 4 Ed25519 and 6 Ed448, with "Pick one". Fingerprint type, a select of 1 SHA-1 and 2 SHA-256, starts at 2. Fingerprint, hex                                                                                                   | `4 2 9D3E11F6...B2E1`                                     |
| TLSA  | Certificate usage, a select of 0 to 3, starts at 3. Selector, a select of 0 and 1, starts at 1. Matching type, a select of 0 to 2, starts at 1. Certificate data, a text box of hex or PEM                                                                                 | `3 1 1 2BB183AF...4A3C`                                   |
| SVCB  | Priority, 0 to 65535, starts at 1. Target, a name, where `.` is the name of the record itself. Parameters, rows of a key and a value, none to start, with "Add a parameter"                                                                                                | `1 svc.example.com. alpn=h2 port=8443`                    |
| HTTPS | The fields of SVCB                                                                                                                                                                                                                                                         | `1 . alpn=h3,h2 ipv4hint=192.0.2.1`                       |
| URI   | Priority, 0 to 65535, starts at 10. Weight, 0 to 65535, starts at 1. URI, a string                                                                                                                                                                                         | `10 1 "ftp://ftp1.example.com/public"`                    |
| DHCID | DHCP identity, a text box of base64                                                                                                                                                                                                                                        | `AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=`        |

The maintainer chose the starting values on 2026-10-26. TLSA starts at 3 1 1, the DS digest
type at 2, and the SSHFP fingerprint type at 2. The algorithms of DS and SSHFP start on "Pick one". A wrong algorithm
breaks the record with no error, so the user picks it.

Some fields need more than the table says:

- The help of Name follows the type. SRV gets `zones.fields.nameSrv`, TLSA gets
  `zones.fields.nameTlsa`, SVCB and HTTPS get `zones.fields.nameSvcb`, and DS gets
  `zones.fields.nameDs`. The other types keep `zones.form.nameHelp`.
- MX with preference 0 and the mail server `.` is a null MX, a name that takes no mail. The help of
  Mail server says so. SRV with the target `.` is a service that this name does not offer.
- RP: a Mailbox with `@` becomes a name. The part before `@` is the first label, with each dot in
  it written `\.`, and the part after it is the rest. So `first.last@home.arpa` writes
  `first\.last.home.arpa.`. The part after `@` is a whole domain, so it needs no final dot. A
  Mailbox with no `@` reads as a name. The read back writes the mailbox as an email address. A
  mailbox of one label, or whose first label holds an escape other than `\.` and `\\`, shows as a
  name.
- CAA: the tags `issue`, `issuewild` and `issuemail` name the Value "Authority". The tag `iodef`
  names it "Report address". "Another tag" names it "Value". Flags other than 0 and 128 open as
  text.
- DS, SSHFP and TLSA: a hex field takes spaces, tabs, colons and line ends, and leaves them out.
  The line writes the hex in capitals, as the server does. Hex that the text splits into words
  reads into one field, because the server joins the words. An algorithm written by its name, such
  as `ECDSAP256SHA256`, opens as text, because the server writes the number.
- DS and SSHFP: the digest types and the fingerprint types of the select each fix a length, so an
  empty digest or fingerprint gets `zones.fields.empty`.
- TLSA: the matching types SHA2-256 and SHA2-512 fix 32 and 64 bytes. Full holds the data itself,
  of any length but none, so empty data gets `zones.fields.empty` for each matching type. A usage,
  a selector or a matching type that the selects lack, such as 255, opens as text, as does a name
  such as `DANE-EE`. The server takes both.
- APL: each row needs a network, so an APL record with no networks opens as text. The family
  follows the address: 2 for an address with a colon, else 1. The line writes the network as the
  user typed it, after the family, with `!` for a network left out. A family written in another
  way, such as `01`, opens as text. This was decided on 2026-10-27, because the dialog cannot send
  an APL record with no networks.
- DHCID: the help says that a DHCP server writes this record, and that a user changes it only to
  fix such a record. The field takes spaces, tabs and line ends, and leaves them out. Base64 that
  the text splits into words reads into one field, because the server joins the words. The check
  is that of the server: whole groups of four, at most two `=` and only at the end, and zero in the
  bits that the `=` pad. The last rule has its own error, `zones.fields.base64Pad`, such as for
  `Zh==`.

### The parameters of SVCB and HTTPS

Each row of Parameters has Key, a select, and Value, a text box, with a remove button. The rows
follow the pattern of the servers of a static stub (`features/zones/stub-servers.tsx`). Key
offers the eight keys that the server reads by name, and "Another key", which adds Key number.
Key shows the name of each key, in the mono face, as the record writes it. The help under Value
says what the key does, so the select stays narrow. `no-default-alpn` says it in its line, which
the select names in `aria-describedby`. "Add a parameter" adds a row with the first of `alpn`,
`port`, `no-default-alpn`, `mandatory`, `ipv4hint`, `ipv6hint`, `ech` and `dohpath` that no row
holds. With a row of each of them, the new row is "Another key", so the button always shows.
Key number of "Another key" sits under Key, and Value beside the two from the `sm` width.
`svc-params.ts` holds the rules of the rows, and `fields/svcb.tsx` the rows.

| Key               | Value                                                                   | Written as                     |
| ----------------- | ----------------------------------------------------------------------- | ------------------------------ |
| `mandatory`       | Keys with a comma between them, by name or as `keyNNNNN`                | `mandatory=alpn,port`          |
| `alpn`            | Protocols with a comma between them, such as `h3,h2`                    | `alpn=h3,h2`                   |
| `no-default-alpn` | No value. The row shows the line of `zones.fields.noValue` in its place | `no-default-alpn`              |
| `port`            | A port, 0 to 65535                                                      | `port=8443`                    |
| `ipv4hint`        | IPv4 addresses with a comma between them                                | `ipv4hint=192.0.2.1,192.0.2.2` |
| `ech`             | The configuration of Encrypted Client Hello, in base64                  | `ech=AEj+DQBE...`              |
| `ipv6hint`        | IPv6 addresses with a comma between them                                | `ipv6hint=2001:db8::1`         |
| `dohpath`         | A URI template, such as `/dns-query{?dns}`                              | `dohpath="/dns-query{?dns}"`   |
| Another key       | Key number, 8 to 65534, and a text value, which can be empty            | `key65000="value"`             |

The rules are those of `crates/dns-proto/src/svcb.rs` of the server:

- The line writes the parameters in the order of their key numbers, as the server writes them
  back. So an edit with no change gives the same line, and `sameData` finds no change.
- Each key stands once. A second row of a key gets the error `zones.fields.keyTwice`.
- `mandatory` names each key once, and never itself. A key name that the server does not read
  gets `zones.fields.mandatoryBad`. The line writes the keys of `mandatory` in the order of their
  numbers, by name, as the server writes them back. So `port,alpn` writes `mandatory=alpn,port`.
- A priority of 1 or more is a service. Then each key that `mandatory` names needs its own row
  (`zones.fields.mandatoryRow`), and `no-default-alpn` needs `alpn` (`zones.fields.noAlpn`).
- A priority of 0 is an alias. Clients ignore its parameters, and the server serves them with a
  warning in its log. With a row, the dialog shows the note `zones.fields.aliasParams` in ochre.
  It does not refuse the row, because the server takes it.
- A protocol of `alpn` holds 1 to 255 bytes, else `zones.fields.alpnBad`. Spaces around each
  protocol of the list are left out. The line writes the list bare where each protocol can stand
  bare: printable ASCII with no quote, backslash, `;`, `(` or `)` (`reads_bare` of the server).
  Else it writes the list in quotes, as the server does. The list escapes each backslash, and the
  quotes escape each backslash and quote once more, so `h\2` writes `alpn="h\\\\2"`. A record
  with such a list opens as text, because the fields read no quoted value. The browser never
  refuses such a protocol, because the server takes it. Zeus chose this on 2026-11-02.
- A port that reads is written as a number, so `08443` writes `port=8443`.
- `port`, `ipv4hint`, `ipv6hint` and `mandatory` take no escape, so their fields take no backslash.
- An address of `ipv4hint` reads as the address of an A record. An address of `ipv6hint` is
  written in the form of the server: the form of RFC 5952, with an IPv4-mapped address in dots,
  such as `::ffff:192.0.2.1`. Each list loses the spaces around its items.
- `ech` is base64, as the server reads it, with the errors of DHCID. The server takes an empty
  `ech`, and so does the field. It writes `ech=`. An empty `ech` gets the note
  `zones.fields.echEmpty` in ochre under its value, from `paramNotes`, and no error.
- A `dohpath` starts with `/`, closes each `{` with a `}`, and one of its expressions holds the
  variable `dns`, such as `{?dns}`. The server checks this in every SVCB and HTTPS record, an alias
  too (`dohpath_fault`), and the field gives `zones.fields.dohpathSlash`,
  `zones.fields.dohpathBrace` or `zones.fields.dohpathDns`. The line writes the path in quotes, as
  it is, as the server does.
- Key number of another key is 8 to 65534, else `zones.fields.number`. A smaller number names a
  key with a name, and the server refuses key65535. The line writes the key as `keyNNNNN`, with no
  leading zero. An empty value writes the key alone, and another value goes in quotes, with the
  escapes of the server. `mandatory` can name such a key, and a service then needs its row.
- The fields read a key and a quoted value as one word, such as `dohpath="/dns-query{?dns}"`, as
  the server does in SVCB and HTTPS (`dataWords` with `paired`). Only `dohpath` and another key
  read a quoted value, because the server writes the other keys bare. A value of bytes that are
  not UTF-8 text opens as text, and so does `keyNNNNN` for a key with a name. A word is paired only
  where `dataWords` makes it so (`paired`, as `Word::paired` of the server), so an escaped quote
  makes no pair. The bare part of a paired word before its quote keeps the rule of a plain word:
  no `\`, `"`, `;`, `(` or `)`.
- A value of `dohpath` or another key with a control or invisible character (`\p{Cc}` or
  `\p{Cf}`) opens as text, as the strings of TXT do, because a text box cannot hold it.
- Key number of another key stands once. A second row of a number gets `zones.fields.keyTwice` on
  its Key number.
- `strictIpv4`, `ipv6` and `base64Error` live in `value-checks.ts`, which imports no file of the
  feature, so `svc-params.ts`, `record-forms.ts` and `records-draft.ts` import it with no loop.

### Strings, names and the escapes of the server

`features/zones/record-text.ts` holds the text form, as the server writes it. Task 1 adds
`dataWords`, and task 2 adds `quoted` and `stringBytes`, with the first type that writes a string:

- `quoted(text)` writes a string in quotes. It takes the UTF-8 bytes of the text. It writes `"` as
  `\"` and `\` as `\\`, keeps each printable ASCII byte and the space, and writes each other byte
  as `\DDD`. This is the `write_quoted` of the server, so a line built here is the line that the
  server writes back.
- `stringBytes(text)` counts the UTF-8 bytes of a string. A string holds 255 bytes at most.
- `dataWords(data)` splits data into words. It reads a quoted string as one word, reads its
  escapes, and gives each word as text, or null where the bytes are not UTF-8.
- A name in the data is absolute in the line, by `absoluteName`. The read back shows it relative to
  the zone, by `relativeOwner`, so `mail.home.arpa.` shows as `mail`.

A TXT string of more than 255 bytes gets the error `zones.fields.stringLong`, with the button
"Split into strings of 255 bytes". The button replaces the row with rows of 255 bytes at most. It
never cuts the bytes of a character in two. A DKIM key, a long value of TXT, needs this split.

### The line and its read back

`features/zones/record-forms.ts` holds one form type for each record type, as a union with a tag:

```ts
export type RecordForm =
  | { type: "A" | "AAAA"; address: string }
  | { type: "CNAME" | "DNAME" | "PTR" | "NS"; target: string }
  | { type: "MX"; preference: string; exchange: string }
  | { type: "TXT"; strings: string[] }
// and one member for each other type
```

Four functions work on it:

- `emptyForm(type)` gives the form of a new record, with the starting values of the table.
- `formData(form, apex)` gives the data of the line, in the form that the server writes back.
- `formOf(type, data, apex)` reads the data of a line into a form, or gives null.
- `formErrors(form)` gives a `Phrase` for each field with an error, by the path of the
  field, such as `strings.2` or `params.1.value`.

`formOf` gives null where the form cannot hold the data exactly:

- The generic form of RFC 3597, such as `\# 4 C0A8010A`.
- A number that a select does not offer, such as a TLSA usage of 4, or CAA flags of 1.
- A string whose bytes are not UTF-8 text.
- A string with a control byte, 0x00 to 0x1F or 0x7F, such as a tab or a line end. A text box can
  change such a byte, or hide it, so the record opens as text.
- A name with no final dot. The server writes every name in full, so such data comes only from
  the text of the user, where the rule of the final dot holds.
- A name whose final dot, or whose last label before the zone, follows a backslash that escapes
  it, such as `a\.home.arpa.`. That name is not under the zone.
- A protocol of `alpn` that the field cannot write.
- Data with more words or fewer words than its type has.

The rule that holds the two functions together: for each line that the server writes,
`formData(formOf(type, data, apex), apex)` gives `data` back, up to the case of names. A test
holds it, byte for byte, for an example of each type in small letters, and holds `sameData` for an
example with capitals.

The case of names matters, because `relativeOwner` writes the zone part of a name in the case of
the zone. `sameData` compares the names of NS, CNAME, DNAME, PTR, MX and SRV without regard to
case. So an unchanged edit of these types stays no change. Each later task that adds a type with
names in its data adds the places of those names to `sameData`, with a test. These types are RP,
NAPTR, SVCB and HTTPS. `sameData` compares the hex of DS, SSHFP and TLSA joined across its words
and without regard to case, as the server reads it, and their numbers by value, so `03` is `3`. A
number written as a name, such as `DANE-EE`, compares as written. Only text that the user typed
holds a name, because the server writes the number, so such an edit shows as a change.

### Checks in the browser and on the server

The server checks every rule of each type, and its 400 or 422 names the line, as today. The browser
checks a field only by a rule that the server applies too. So the browser never refuses a record
that the server takes. The browser checks these rules:

- A required field has a value, and a select is not on "Pick one".
- A number is a whole number in the range of its field.
- An IPv4 address, an IPv6 address, a name with no space, hex, and base64 read. An IPv4 address
  has no number with a leading zero, as the server reads it (`strictIpv4`).
- A string holds at most 255 bytes. An empty string is no error, because the server takes a TXT
  record of one `""` and an HINFO record of `"" ""`, so such a record opens and saves in the fields.
- A DS digest, a TLSA hash and an SSHFP fingerprint have the length that their type fixes, by
  `digest_len` and `rule_broken` of the server.
- The flags of NAPTR hold letters and digits. NAPTR has a regular expression or a replacement, not
  both.
- An APL network has no bits set past its prefix. The error gives the network to write, such as
  `192.168.1.0/24`.
- A CAA tag holds letters and digits. The value of `iodef` is a `mailto:`, `http:` or `https:`
  URL. A URI starts with a scheme and a colon.
- The parameters of SVCB and HTTPS follow the rules of the section above.

The server alone checks the rest, such as the value of `issue`, a CNAME beside other data, and a
null MX beside another MX. The first field with an error takes the focus, as today.

In the text, the checks of today stay: `recordFieldErrors` asks for data, and for the final dot of
a name in the data of NS, CNAME, DNAME, PTR, MX and SRV. In the fields, a name with no final dot
goes under the zone instead, with the note of `nameHint`.

### A TLSA record from a certificate

Certificate data takes hex, or a certificate in PEM form, or a public key in PEM form. The PEM text
never leaves the browser. Only the data that the console makes from it goes in the line.
`features/zones/certificate.ts` makes the data:

1. `pemBlocks(text)` finds each block between `-----BEGIN` and `-----END`, and reads its base64
   into DER bytes.
2. A block of `CERTIFICATE` is a certificate. A block of `PUBLIC KEY` is a SubjectPublicKeyInfo
   (SPKI), the public key with the name of its algorithm. A block of `PRIVATE KEY`, or of any key
   with `PRIVATE` in its label, is refused. Nothing of it goes anywhere.
3. With the selector 1, `spkiOf(der)` walks the DER of the certificate to its SubjectPublicKeyInfo,
   the seventh part of `tbsCertificate`, or the sixth where the certificate has no version. The
   walk reads short and long lengths, and gives null for bytes that do not have that shape. With a
   public key in PEM form, the block is the SPKI already.
4. With the matching type 0, Full, the data is the DER of the certificate or of the SPKI, in hex.
   With 1 it is the SHA-256 of those bytes, and with 2 the SHA-512, through
   `crypto.subtle.digest`.

`associationData(text, selector, matching, digest)` gives `{ kind: "data"; hex }` or
`{ kind: "problem"; phrase }`. `digest` is `globalThis.crypto?.subtle`, so a test gives its own.
The field runs it in the callback of a change of the text, the selector or the matching type, not
in an effect. The result shows under the field: "The console made these 32 bytes from the PEM
text:", with the hex under it. It says "PEM text", because the text can be a public key. The result
is `made` of the form of TLSA, so a switch to the text and back keeps nothing that a remount loses.
`withMade` puts a newer result in the form only where its inputs are still the inputs of the
field. The line of the record holds the data that the console made, and never the PEM text. A
problem shows under the field as the user types, and after "Add to changes" it is the error of the
field.

"Add to changes" waits for a result that is still to come, and adds the record when that result
comes and applies to the field. A change of the fields, of the type or of the view drops the wait,
and the user adds the record again. While the result is still to come, "Write the data as text"
does nothing, so the paste is not lost.

The text is PEM where it holds `-----BEGIN `. Each block needs its `-----END` line with the same
label, and base64 with `=` only at the end. The DER walk reads only short tags, and a length of one
to four bytes in the shortest form, as DER writes it. A certificate has nothing after its
SEQUENCE, and a SubjectPublicKeyInfo holds a SEQUENCE and a BIT STRING and nothing more. Text
outside the blocks is left out, such as the subject line that openssl prints. A text of more than
64 KiB (`PEM_LIMIT`) gets `zones.fields.pemBad` before the walk. A digest that the browser refuses
gives `zones.fields.noHash`, so the field never waits for ever.

Web Crypto gives `crypto.subtle` only in a secure context: a page over HTTPS, or on `localhost`.
The server serves the console over plain HTTP until it gets TLS (the first row of
`server-requests.md`). Over plain HTTP, Full still works, because it needs no hash. A hash from a
PEM gets the error `zones.fields.noHash`. It says that a hash needs HTTPS, and it points to the hex
data and to `tadoru zone tlsa`, which prints the record on the server. The console has no hash code
of its own and adds no library for it. The maintainer chose this on 2026-10-26.

The console takes the first block of `CERTIFICATE`, as the server does: `tadoru zone tlsa` reads
the first certificate of its file, and leaves out blocks of other labels. In a chain, the first
certificate is the certificate of the server, which usage 1 and 3 need. For usage 0 and 2, the
user pastes the certificate of the authority alone. A text with no certificate gives its first
block of `PUBLIC KEY`. A private key anywhere in the text is still refused. The maintainer chose
the first certificate in place of a refusal of a chain. A public key with the selector 0 is refused
with `zones.fields.pemKey`, because a key has no whole certificate.

### Layout at 360 px

- The form is one column, in the order of the table. A number field is narrow (`max-w-32`), and
  left-aligned. A name, a string, hex, base64 and PEM fill the width, in the mono face.
- Hex, PEM, base64 and a TXT string use a text box that wraps with `wrap-anywhere`. A long value
  never scrolls the dialog sideways.
- A row of TXT, APL or Parameters is a group, as a server of a stub is. Under the `sm` width, Key
  sits on its own line beside the remove button, and Value under it. From `sm`, Key, Value and the
  button share one line.
- The line of the record labels each part, "Name", "TTL", "Type" and "Data", as
  `03-design-system.md` asks (`LabeledRecord`, `newRecordParts`). An empty TTL or empty data has
  no label. The parts wrap, and each value wraps with `wrap-anywhere`. The dialog keeps its height
  limit and scrolls inside, as today.

### Accessibility

- Each field has a label. Its help and its error are in `aria-describedby`, as `RecordInput`
  does.
- Each row is a group with a name, such as "Parameter 2". Its remove button has a name with the
  number, such as "Remove parameter 2". After an add or a remove, the focus goes to the first field
  of a row, as in the servers of a stub.
- "Write the data as text" and "Use the fields" move the focus to the first field of the new view.
  The notes under the switch and under a name field are in an element with `role="status"`. It
  stays mounted, and it is empty while there is no note, so a screen reader reads each new note.
- The phrase of the data that the console makes from PEM text, with its count of bytes, and its
  problem, are in an element with `aria-live="polite"`, because the result comes after the user
  types. The hex shows under that element, outside it and outside `aria-describedby`, so a screen
  reader does not read 64 digits on each change. The line of the record is
  not live, because it changes with each key.
- A select is the native select, so the keyboard and the screen reader of the system work.

### Words on the screen

Each task adds the keys that its fields use to this table, in the commit of its code. The words
test holds `common.json` to the table, so a key comes with its first use. The keys of
`01-zones.md` stay as they are. Name, Type and TTL keep their keys. A name field reuses
`zones.form.nameSpace` and `zones.form.nameDoubled`. The names of registries in the selects, such
as `DANE-EE` and `ECDSAP256SHA256`, are data, and not keys.

| Key                            | Text                                                                                                                 |
| ------------------------------ | -------------------------------------------------------------------------------------------------------------------- |
| `zones.fields.asText`          | Write the data as text                                                                                               |
| `zones.fields.asFields`        | Use the fields                                                                                                       |
| `zones.fields.cannotHold`      | The fields cannot hold this data. Change it as text.                                                                 |
| `zones.fields.openedAsText`    | The fields cannot show this data, so it opens as text.                                                               |
| `zones.fields.line`            | The line of this record:                                                                                             |
| `zones.fields.empty`           | Enter a value.                                                                                                       |
| `zones.fields.number`          | Enter a whole number from {{min}} to {{max}}.                                                                        |
| `zones.fields.dataNameHelp`    | A name with no final dot goes under the zone, so mail becomes mail.{{zone}}. End a name outside the zone with a dot. |
| `zones.fields.ipv4`            | IPv4 address                                                                                                         |
| `zones.fields.ipv4Help`        | An address such as 192.168.1.10.                                                                                     |
| `zones.fields.ipv4Bad`         | Enter an IPv4 address, such as 192.168.1.10.                                                                         |
| `zones.fields.ipv6`            | IPv6 address                                                                                                         |
| `zones.fields.ipv6Help`        | An address such as 2001:db8::10.                                                                                     |
| `zones.fields.ipv6Bad`         | Enter an IPv6 address, such as 2001:db8::10.                                                                         |
| `zones.fields.target`          | Target                                                                                                               |
| `zones.fields.nameServer`      | Name server                                                                                                          |
| `zones.fields.nameServerHelp`  | A server that answers for this name. Add its address as an A or AAAA record where it is in the zone.                 |
| `zones.fields.preference`      | Preference                                                                                                           |
| `zones.fields.mailServer`      | Mail server                                                                                                          |
| `zones.fields.mailServerHelp`  | The host that takes mail for this name. A preference of 0 with the mail server "." says that the name takes no mail. |
| `zones.fields.nameEscape`      | A name cannot end with a single backslash. Write `\\` for a backslash.                                               |
| `zones.fields.string`          | String {{number}}                                                                                                    |
| `zones.fields.stringHelp`      | A string holds at most 255 bytes. A long value, such as a DKIM key, takes more than one string.                      |
| `zones.fields.addString`       | Add a string                                                                                                         |
| `zones.fields.removeString`    | Remove string {{number}}                                                                                             |
| `zones.fields.stringLong`      | This string has {{bytes}} bytes, and a string holds at most 255.                                                     |
| `zones.fields.split`           | Split into strings of 255 bytes                                                                                      |
| `zones.fields.hardware`        | Hardware                                                                                                             |
| `zones.fields.system`          | Operating system                                                                                                     |
| `zones.fields.nameSrv`         | Write the service and the protocol, such as _sip._udp, or a whole name with a final dot.                             |
| `zones.fields.nameTlsa`        | Write the port, the protocol and the host, such as _443._tcp.www, or a whole name with a final dot.                  |
| `zones.fields.nameSvcb`        | Write @ or a name in the zone. For a port other than the default, write it first, such as _8443._https.www.          |
| `zones.fields.nameDs`          | Write the name of a delegated zone, such as lab.                                                                     |
| `zones.fields.mailbox`         | Mailbox                                                                                                              |
| `zones.fields.mailboxHelp`     | An email address, such as admin@home.arpa. The part after the @ is a whole domain. Leave it empty for none.          |
| `zones.fields.textName`        | Text name                                                                                                            |
| `zones.fields.textNameHelp`    | A name with TXT records about the person. Leave it empty for none.                                                   |
| `zones.fields.priority`        | Priority                                                                                                             |
| `zones.fields.weight`          | Weight                                                                                                               |
| `zones.fields.port`            | Port                                                                                                                 |
| `zones.fields.srvTargetHelp`   | The host of the service. Write "." to say that this name does not offer the service.                                 |
| `zones.fields.order`           | Order                                                                                                                |
| `zones.fields.flags`           | Flags                                                                                                                |
| `zones.fields.flagsBad`        | Flags hold letters and digits only.                                                                                  |
| `zones.fields.service`         | Service                                                                                                              |
| `zones.fields.regexp`          | Regular expression                                                                                                   |
| `zones.fields.replacement`     | Replacement                                                                                                          |
| `zones.fields.naptrBoth`       | Write a regular expression or a replacement, not both.                                                               |
| `zones.fields.critical`        | Critical                                                                                                             |
| `zones.fields.criticalHelp`    | A certificate authority that does not know the tag must not issue.                                                   |
| `zones.fields.tag`             | Tag                                                                                                                  |
| `zones.fields.tagIssue`        | issue: who can issue certificates                                                                                    |
| `zones.fields.tagIssuewild`    | issuewild: who can issue wildcard certificates                                                                       |
| `zones.fields.tagIodef`        | iodef: where to report a refused request                                                                             |
| `zones.fields.tagIssuemail`    | issuemail: who can issue email certificates                                                                          |
| `zones.fields.tagOther`        | Another tag                                                                                                          |
| `zones.fields.tagName`         | Tag name                                                                                                             |
| `zones.fields.tagBad`          | A tag holds letters and digits only.                                                                                 |
| `zones.fields.authority`       | Authority                                                                                                            |
| `zones.fields.authorityHelp`   | The domain name of a certificate authority, such as letsencrypt.org. Write ";" alone to let no authority issue.      |
| `zones.fields.report`          | Report address                                                                                                       |
| `zones.fields.reportBad`       | Enter a URL that starts with mailto:, http:// or https://.                                                           |
| `zones.fields.value`           | Value                                                                                                                |
| `zones.fields.uri`             | URI                                                                                                                  |
| `zones.fields.uriBad`          | A URI starts with a scheme and a colon, such as https:.                                                              |
| `zones.fields.pick`            | Pick one                                                                                                             |
| `zones.fields.pickEmpty`       | Pick a value.                                                                                                        |
| `zones.fields.keyTag`          | Key tag                                                                                                              |
| `zones.fields.algorithm`       | Algorithm                                                                                                            |
| `zones.fields.digestType`      | Digest type                                                                                                          |
| `zones.fields.digest`          | Digest                                                                                                               |
| `zones.fields.hexBad`          | Enter hex: the digits 0 to 9 and the letters A to F, two for each byte.                                              |
| `zones.fields.hexLength`       | This needs {{bytes}} bytes, which is {{digits}} hex digits. It has {{entered}}.                                      |
| `zones.fields.fingerprintType` | Fingerprint type                                                                                                     |
| `zones.fields.fingerprint`     | Fingerprint                                                                                                          |
| `zones.fields.fingerprintHelp` | In hex. On the SSH server, ssh-keygen -r and the host name print the records of its keys.                            |
| `zones.fields.network`         | Network {{number}}                                                                                                   |
| `zones.fields.networkHelp`     | An IPv4 or IPv6 network with its prefix, such as 192.168.0.0/16 or 2001:db8::/32.                                    |
| `zones.fields.networkBad`      | Enter a network with its prefix, such as 192.168.0.0/16.                                                             |
| `zones.fields.prefixLong`      | The prefix of this address is at most {{max}}.                                                                       |
| `zones.fields.networkBits`     | The address has bits set past the prefix. Write {{network}}.                                                         |
| `zones.fields.leaveOut`        | Leave this network out                                                                                               |
| `zones.fields.addNetwork`      | Add a network                                                                                                        |
| `zones.fields.removeNetwork`   | Remove network {{number}}                                                                                            |
| `zones.fields.dhcid`           | DHCP identity                                                                                                        |
| `zones.fields.dhcidHelp`       | In base64. A DHCP server writes this record, so change it only to fix such a record.                                 |
| `zones.fields.base64Bad`       | Enter base64: groups of four of the letters, the digits, + and /, with = only at the end.                            |
| `zones.fields.base64Pad`       | The last character before = is not one that an encoder writes.                                                       |
| `zones.fields.usage`           | Certificate usage                                                                                                    |
| `zones.fields.selector`        | Selector                                                                                                             |
| `zones.fields.matching`        | Matching type                                                                                                        |
| `zones.fields.association`     | Certificate data                                                                                                     |
| `zones.fields.made`            | The console made these {{bytes}} bytes from the PEM text:                                                            |
| `zones.fields.pemBad`          | Paste one whole CERTIFICATE or PUBLIC KEY block, from its BEGIN line to its END line. This text is not one.          |
| `zones.fields.pemPrivate`      | The text holds a private key. The console sends none of it. Paste the certificate or the public key.                 |
| `zones.fields.pemKey`          | A public key has no whole certificate. Choose the selector SPKI (1), or paste the certificate.                       |
| `zones.fields.noHash`          | A hash needs HTTPS or localhost. Choose Full (0), enter the hash in hex, or run tadoru zone tlsa on the server.      |
| `zones.fields.svcPriorityHelp` | 0 makes this record an alias of the target. From 1, the record names a service, and a lower priority is tried first. |
| `zones.fields.svcTargetHelp`   | The host of the service, or the name that an alias points to. In a service, "." is the name of this record itself.   |
| `zones.fields.params`          | Parameters                                                                                                           |
| `zones.fields.paramsHelp`      | Keys that tell a client how to reach the service. Each key stands once.                                              |
| `zones.fields.param`           | Parameter {{number}}                                                                                                 |
| `zones.fields.key`             | Key                                                                                                                  |
| `zones.fields.mandatoryHelp`   | The keys that a client must know, with a comma between them, such as alpn,port. Each key needs its own row.          |
| `zones.fields.alpnHelp`        | The protocols of the service, with a comma between them, such as h3,h2.                                              |
| `zones.fields.portHelp`        | The port of the service, from 0 to 65535, where it is not the default port of the protocol.                          |
| `zones.fields.ipv4hintHelp`    | IPv4 addresses of the target, with a comma between them, such as 192.0.2.1,192.0.2.2. A client can skip a lookup.    |
| `zones.fields.ipv6hintHelp`    | IPv6 addresses of the target, with a comma between them, such as 2001:db8::1. A client can skip a lookup.            |
| `zones.fields.dohpathHelp`     | The path of DNS over HTTPS, as a URI template with the variable dns, such as /dns-query{?dns}.                       |
| `zones.fields.anotherKey`      | Another key                                                                                                          |
| `zones.fields.keyNumber`       | Key number                                                                                                           |
| `zones.fields.anotherHelp`     | Any text, or nothing. The record holds it in quotes.                                                                 |
| `zones.fields.noValue`         | This key takes no value. A client uses only the protocols of alpn.                                                   |
| `zones.fields.addParam`        | Add a parameter                                                                                                      |
| `zones.fields.removeParam`     | Remove parameter {{number}}                                                                                          |
| `zones.fields.keyTwice`        | Each key stands once, and an earlier row has this key.                                                               |
| `zones.fields.noAlpn`          | no-default-alpn needs a row of alpn.                                                                                 |
| `zones.fields.alpnBad`         | Enter protocols with a comma between them, such as h3,h2. Each protocol has 1 to 255 bytes.                          |
| `zones.fields.mandatoryBad`    | Enter key names with a comma between them, such as alpn,port.                                                        |
| `zones.fields.mandatorySelf`   | mandatory cannot name itself.                                                                                        |
| `zones.fields.mandatoryTwice`  | This list names {{key}} twice.                                                                                       |
| `zones.fields.mandatoryRow`    | mandatory names {{key}}, so the record needs a row of {{key}}.                                                       |
| `zones.fields.ipv4hintBad`     | Enter IPv4 addresses with a comma between them, such as 192.0.2.1,192.0.2.2.                                         |
| `zones.fields.ipv6hintBad`     | Enter IPv6 addresses with a comma between them, such as 2001:db8::1,2001:db8::2.                                     |
| `zones.fields.dohpathSlash`    | Start the path with /, such as /dns-query{?dns}.                                                                     |
| `zones.fields.dohpathBrace`    | Close each { with a }, and open none inside another.                                                                 |
| `zones.fields.dohpathDns`      | Put the variable dns in the path, such as {?dns}.                                                                    |
| `zones.fields.echEmpty`        | An empty ech holds no configuration. The server takes it, but a client cannot use it.                                |
| `zones.fields.aliasParams`     | A priority of 0 makes an alias, and clients ignore its parameters. The server keeps them, and logs a warning.        |

Each help of the table below says what its field means for a user who does not know DNS well, and
ends with an example where that helps (decision 241).

| Key                            | Text                                                                                                                                                                                                                                                                                                                                                                                                        |
| ------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `zones.fields.cnameHelp`       | The name that this name is an alias for. A device that asks for this name gets the records of the target too, and this name holds no other record. For example, files with the target nas answers with the address of nas.                                                                                                                                                                                  |
| `zones.fields.dnameHelp`       | Each name below this name maps to the same name below the target. This name itself keeps its own records. For example, old with the target new maps nas.old.home.arpa to nas.new.home.arpa.                                                                                                                                                                                                                 |
| `zones.fields.ptrHelp`         | The name of the host at this address, for a reverse lookup: a question that turns an address into a name. For example, 10.1.168.192.in-addr.arpa names the host of the address 192.168.1.10, nas.home.arpa, which you write with a final dot.                                                                                                                                                               |
| `zones.fields.preferenceHelp`  | Lower is tried first. For example, a record with 10 is tried before a record with 20, which is then a backup.                                                                                                                                                                                                                                                                                               |
| `zones.fields.weightHelp`      | Among records of the same priority, a higher weight gets more of the clients. For example, weights 60 and 40 split the clients about 60 to 40.                                                                                                                                                                                                                                                              |
| `zones.fields.orderHelp`       | A NAPTR record is a rule that rewrites a string, such as a phone number, into a name or a URI. A phone that calls over the internet can read it. Lower order is used first, and preference orders the rules of the same order. For example, a rule of order 100 is used before a rule of order 200.                                                                                                         |
| `zones.fields.flagsHelp`       | What the next step is. S: the next name of the rule has SRV records. A: it has A or AAAA records. U: the regular expression gives a URI. P: the service says what comes next. Leave it empty for a rule that leads to more NAPTR rules.                                                                                                                                                                     |
| `zones.fields.replacementHelp` | A name to look up next, such as _sip._udp. A rule takes a replacement or a regular expression, a pattern that rewrites the string, not both. With a regular expression, leave this empty.                                                                                                                                                                                                                   |
| `zones.fields.reportHelp`      | Where a certificate authority can report a request for a certificate that this record refused. A mailto:, http:// or https:// URL, such as mailto:security@example.com.                                                                                                                                                                                                                                     |
| `zones.fields.digestHelp`      | The hash of the key that signs the delegated zone, the zone at this name that another server answers for. It is in hex. Whoever runs that zone gives you these values as a DS record, such as 12345 13 2 and the digest.                                                                                                                                                                                    |
| `zones.fields.associationHelp` | The certificate of the server, its public key, or a hash of one. "Selector" picks the certificate or the key, and "Matching type" picks the whole data or its hash. Write it in hex, or paste a certificate or a public key in PEM form, and the console makes the data. SHA2-256 makes 32 bytes, SHA2-512 makes 64. For example, with DANE-EE, SPKI and SHA2-256, paste the certificate of the web server. |
| `zones.fields.echHelp`         | Encrypted Client Hello hides the name of the site in the first message of a TLS connection, so that the network cannot read it. This is its configuration, in base64, as the TLS server of the service gives it. For example, a browser that reads it in the HTTPS record of www sends the name of the site hidden.                                                                                         |
| `zones.fields.keyNumberHelp`   | A key with no name of its own, such as a key that a newer standard adds, as a number from 8 to 65534. For example, 65280 to 65534 are for private use, such as a test between your own programs.                                                                                                                                                                                                            |

### What this feature does not do

- No comment, expiry time or replace of the records of a name and type. `05-replace-and-notes.md`
  designs them, and the field of an expiry time waits for the row "A comment and an expiry time of
  a record (11.01)".
- No automatic `ipv4hint` and `ipv6hint`. The server cannot fill or update them yet. The row
  "ipv4hint and ipv6hint of SVCB and HTTPS from the A and AAAA of the target" asks for it. It waits for a decision of the server.
- No PTR record that an A or AAAA record adds by itself, and no reverse zone that it makes.
- No DS record from a DNSKEY, and no SSHFP record from a public key of SSH.
- No field for the SOA, an ANAME, or the types that signing makes, because the route refuses them
  (ADR-038).
- No change of the name or the type in "Edit", as ADR-038 point 4 says.

## Tasks

Each task is about 400 changed lines, tests included, in one commit or a few. Each one leaves a
dialog that works: a type without its fields yet opens in the text, as today, and has no "Use the
fields". Each task adds its words to the table above.

- [x] Write `features/zones/record-text.ts` (`dataWords`) and `features/zones/record-forms.ts` with the
      forms of A, AAAA, CNAME, DNAME, PTR, NS and MX, `strictIpv4` and the three entry functions,
      with their tests. Add the fields and the text to the dialog in
      `features/zones/record-dialog.tsx` and `features/zones/record-fields.tsx`: the switch,
      the line of the record, and the read back of an edit. Add the words and extend
      `tests/features/zones/words.test.ts` to this table. Update the dialog in `01-zones.md` and
      `manual/zones.md`. About 700 lines, in three commits: the design, the lib, the dialog.
- [x] Add `quoted` and `stringBytes` to `features/zones/record-text.ts`, and the forms of TXT and
      HINFO, with the rows of strings, the error of a long string and
      "Split into strings of 255 bytes", with their tests. Update `manual/zones.md`. About 350
      lines.
- [x] Add the forms of SRV, URI and RP, and the help of Name by type, with their tests. Update
      `manual/zones.md`. About 490 lines.
- [x] Add the forms of NAPTR and CAA, with their tests. Update `manual/zones.md`. About 610
      lines.
- [x] Add the forms of DS and SSHFP, with the selects of their registries, the hex check and its
      length by type, with their tests. Update `manual/zones.md`. About 350 lines.
- [x] Add the forms of APL and DHCID, with the rows of networks and the base64 check, with their
      tests. Update `manual/zones.md`. About 350 lines.
- [x] Add the form of TLSA with data in hex, and its length checks, with their tests. Update
      `manual/zones.md`. About 250 lines.
- [x] Write `features/zones/certificate.ts` (`pemBlocks`, `spkiOf`, `associationData`) with a test
      certificate and the hashes that `openssl` gives for it, and a test with no Web Crypto. Add
      the PEM path to the TLSA field. Update `manual/zones.md`. About 350 lines.
- [x] Add the forms of SVCB and HTTPS: Priority, Target, and Parameters with `mandatory`, `alpn`,
      `no-default-alpn` and `port`, with the rules of a service and the note of an alias, with their
      tests. A record with another key opens in the text. Update `manual/zones.md`. About 400
      lines.
- [x] Add `ipv4hint`, `ipv6hint`, `ech` and `dohpath` to Parameters, and the reading of a quoted
      value of a key, with their tests. Update `manual/zones.md`. About 400 lines.
- [x] Add "Another key" to Parameters, a key number from 8 to 65534 with its value, with its
      tests. Update `manual/zones.md`. About 300 lines.
- [x] Check the dialog in Chrome against a scratch Tadoru, with screenshots before and after in
      both themes and at 360 px. Read `manual/zones.md` whole against the screens, and write what
      the check found under Testing. About 80 lines.
- [x] Write an AAAA address in the form the server writes, lower case with the longest run of
      zeros as `::`, so a line the dialog builds equals the line the server keeps. The check in
      Chrome found `2001:DB8:0::10` kept as typed. About 60 lines.
- [x] Give the helps of the record fields an example or a definition each: an alias, a mapped
      subtree, a reverse lookup, a backup by preference, a split by weight, what a NAPTR rule and
      its flags are, the report of CAA, where a DS digest comes from, the data of TLSA, Encrypted
      Client Hello and a key with no name (the maintainer, 2026-11-06, decision 241).

## Testing

- `tests/features/zones/record-text.test.ts`: `quoted` of a plain word, of a space, of `"` and `\`, of
  a tab, and of `café`, which writes `caf\195\169`. `dataWords` reads each of them back.
  `dataWords` of a word with an escape of a byte that is not UTF-8 gives null. `stringBytes` of
  ASCII and of text with two-byte and four-byte characters.
- `tests/features/zones/record-forms.test.ts`, for each type:
  - `emptyForm` gives the starting values of the table.
  - `formData` of a filled form gives the line of the table.
  - The round trip: for the example of each type in "The types you can write" of the server
    manual, `formData(formOf(type, data, apex), apex)` gives `data`. The examples are copied into
    the test with their source named.
  - `formOf` gives null for the generic form, for a number that a select does not offer, for CAA
    flags of 1, and for too many or too few words. It gives null for a name with no final dot,
    and for a name whose zone follows an escaping backslash. A TXT, HINFO, NAPTR or URI string with a tab, a line end or
    another control byte gives null too.
  - A mixed-case example reads back to data that `sameData` takes as the same.
  - `entryOnOpen`, `entryAfterType` and `entryAfterSwitch`: A, then TXT, then MX ends in the fields
    of MX. "Use the fields" on empty text gives the empty form. Text that the fields cannot hold
    stays, with the note, and a new type clears the note.
  - `strictIpv4` refuses `192.168.01.10`.
  - `formErrors` gives each error of the section on checks, and none for a form that the server
    takes. A name with no final dot goes under the zone.
  - TXT: a string of 256 bytes has an error, and the split gives strings of 255 bytes at most, with
    no character cut in two.
  - RP: `first.last@home.arpa` writes `first\.last.home.arpa.`, and reads back as the same address.
  - SVCB and HTTPS: the parameters write in the order of their keys, a key twice has an error, a
    service needs the keys that `mandatory` names, `no-default-alpn` needs `alpn`, and an alias
    with a parameter has the note and no error. Each `dohpath` rule.
- `tests/features/zones/certificate.test.ts`: a test certificate in PEM form gives the hex of Full, and
  the SHA-256 and the SHA-512 of the certificate and of its SPKI, each equal to the value that
  `openssl` gives. A certificate with no version field gives its SPKI. A public key in PEM form
  with the selector 1 works, and with 0 gives `pemKey`. From a chain, the first certificate gives
  the data, and a block of another label before it is left out. A private key anywhere gives
  `pemPrivate`. Broken base64 or DER, or a text of more than 64 KiB, gives `pemBad`. With no
  `digest`, Full works and a hash gives `noHash`, and so does a digest that the browser refuses.
- `tests/features/zones/words.test.ts`: holds `common.json` to the table of this file, and finds no key
  in two tables.
- By hand, against a scratch Tadoru: add a record of each type through the fields, and save. Edit
  each one, and see that an edit with no change adds nothing to the draft. Edit a record that the
  server writes in the generic form, and see it open in the text. Make a TLSA record from a
  certificate on `localhost`, and see the error of a hash over plain HTTP. Each type at 360 px and
  wide, in both themes, and with the keyboard only.

### The check in Chrome

The check ran on 2026-11-02, in headless Chrome. The console was at the commit of the last task,
`7834e67`. The scratch server was built from `main` of the server, `85f62c7d`, with one zone,
`home.arpa`. The console ran in the dev server on `127.0.0.1`, and as the build in `out/`
through `pnpm serve:csp`. The "before" screens come from `main` of the console (`86d42c2`), where
SVCB and HTTPS have no fields and TLSA takes hex alone.

What passed:

- The fields added 22 records of the 21 types, two of them CAA. One save sent them all. For each
  record, the line of the dialog was the line that the server wrote back, byte for byte. The one
  exception was AAAA. Its line keeps the address as the user typed it, such as `2001:DB8:0::10`,
  and the server writes `2001:db8::10`. The server takes both forms, and the edit reads the form of
  the server.
- The escapes of a TXT string (`café`, `"` and `\`), an RP mailbox with a dot, hex with colons and
  spaces, and the SVCB keys in another order all gave the line of the server.
- The TLSA data from a certificate in PEM form was the hash that `tadoru zone tlsa` printed for the
  same file. Full (0) with SPKI (1) gave the DER that `openssl` gives for the public key.
- An edit of each of the 22 records opened in the fields, showed the same line, and added no
  change to the draft. An edit that changed the MX preference counted one change and saved.
- An HTTPS record with `alpn="a;b"`, written as text: "Use the fields" kept the text with the note,
  the server took the record, and its edit opened as text with the note.
- A DS digest of 2 bytes got the length error before the review. An alias with a parameter got the
  ochre note.
- On a page under a host name other than `localhost`, over plain HTTP, a hash from PEM text gave
  `zones.fields.noHash`, and Full (0) still made the data. The build gave no report of the
  Content Security Policy.
- With the keyboard only, the focus went Name, Type, TTL, then the fields in order. Enter in a
  field added the record. "Add a parameter" moved the focus to Key of the new row, and "Write the
  data as text" to Data.
- At 360 px and at 1280 px, in both themes, no type made the page or the dialog scroll sideways.
  The dialog scrolls inside. Key and Value of a parameter sit on their own lines at 360 px.

What the check changed: `manual/zones.md` said that the types without fields have one Data field.
Each type that the dialog offers now has fields, so the sentence now says that, and says what
"Write the data as text" gives.

What the check found and left: the note of `zones.form.nameDoubled` ends with two dots, as in
"This name becomes www.home.arpa.home.arpa.. End it with a dot", because the name ends with its
final dot. The key belongs to `01-zones.md`. This is fixed: the name in the note has no final dot,
so the dot of the sentence ends it.

The check also found that the line of an AAAA record kept the address as typed, such as
`2001:DB8:0::10`, where the server writes `2001:db8::10`. This is fixed: the line writes the
address in the form of the server.
