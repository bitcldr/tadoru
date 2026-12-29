# The Zones

The Zones page lists the local zones of the server, and adds and removes them. The page of one zone turns
it off and on, freezes it, thaws it, replaces its records from a file and removes it. A local zone is a
name that the server answers for itself, such as `home.arpa` for the machines of a house. For each zone,
the page shows its kind, its state, how many records it holds and its serial. To open the page, click
"Zones" in the sidebar, under "Serve". An administrator, an operator and a viewer see every zone. An
account with a right on some zones sees those zones alone. If it opens the address of another zone, the
page says "No zone has the id office-example.", with the id of that zone.

The page reads the list at two times: when you open it, and after a click on "Read again". It does
not read again by itself. A freeze or a change that somebody made on the server shows at the next
read.

## The header

The header says "Zones" and what the page is for. On the right is "Read
again". Click it to read the list again. A person with the right `modify` on `zones` also
sees "Add zone" beside it.
Another person sees no "Add zone".

### What each right gives

An account can have a right on `zones`, for every zone, or on one zone alone. The page shows a button only
where the account has its right. An operator and an administrator have `delete` on `zones`, so they see every
button. A viewer has `view` on `zones`, and sees no button that changes a zone.

| Right    | On one zone                                                       | On `zones`                                                                    |
| -------- | ----------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| `view`   | See the zone, its records and its settings, and download its file | The same, for every zone                                                      |
| `modify` | Change, import and replace the records, freeze, thaw and refresh  | The same, and "Add zone", each "Edit", the turn off and on, and "Change kind" |
| `delete` | The same, and "Remove zone"                                       | The same, and "Remove zone"                                                   |

The removal of a secondary catalog also removes each zone that it made. So an account with rights on single
zones needs `delete` on the catalog and on each of these zones. It then finds "Remove zone" on the page of the
catalog, and not in the list of the zones.

A setting of a zone can reach past its records. So the server changes the settings only for an account with
`modify` on `zones`. On this page, "a person who can change the zone" has `modify` on the zone or on `zones`, and
"a person who can change the settings" has it on `zones`. The rights and their groups are in
[Accounts](accounts.md).

Some settings of a zone take their value from the DNS settings. An account that cannot see the DNS settings reads
"This account cannot see this list." in place of that value.

## Held names

A box over the list has the title "Held names" while the server gives no answer for a name because of its
signing, and no zone that is on has this name. A resolver that checks DNSSEC signatures refuses an answer
with no signature. So for a name that was signed, no answer is safer than an answer with no signature.
On a normal day, there is no box.

Each name has a line that says why, and a gray line that says what to do:

| The name                             | What to do                                                                                               |
| ------------------------------------ | -------------------------------------------------------------------------------------------------------- |
| A zone with it is turned off         | Click the name to open the zone, and turn the zone on. It needs no decision about the signing            |
| No zone has it                       | An administrator brings the zone back, or gives the name up                                              |
| A stub zone or the local root has it | The server still holds the name back, and an administrator decides                                       |
| A step of its signing did not end    | Nothing at first, because the server tries again. If the line stays, read the log and restart the server |

A missing zone is often an accident, for example after a restore. If you still want the zone, bring it back
with its `[signing]` table and its key file, for example from a revision or a backup. Do not delete its DS
record then. If the name still gives no answer after that, the page of the zone says why.

To give the name up, first delete its DS record at the parent zone, and each trust anchor for it in your
resolvers. A private name, such as one below `home.arpa`, has only the trust anchors. From the moment when no
server of the parent has the DS record, wait 7 days, or its longest TTL and 3 days where that is longer. If
you do not wait, each resolver that still has the record refuses the name. Then an administrator clicks "Decide"
on the line of the name. [Decide about a held name](#decide-about-a-held-name) describes the form. If it is not
known if a decision was done, its line stays in the box and says so, with "Decide" to ask again.
[Signed zones](../server/signing.md#a-held-zone) has more about a held name.

The box needs `view` on `node` and on `zones`. "Read again" reads it too. If the list of the zones does not
load, the box shows each name with its reason alone, because the page cannot say if a zone has the name. If
the page says "The server did not say if it holds names back", it shows no name. Click "Read again".

## Find a zone

Type a part of a name in "Find a zone". The list follows while you type. Under the field, each kind of the
list has a button with the count of its zones. Click one, such as "Primary", to see only the zones of this
kind. Click it again to see every kind.

"Need attention" shows when a zone has a problem: a frozen zone, a zone that is not served as usual, or a
secondary zone with no copy. Click it to see only those zones. A zone that somebody turned off is not one of
them.

A line says how many zones match. "Show all zones" clears the text and the buttons.

## The table

The table has one row for each zone, sorted by name. The sort ignores capital letters. Click the name of a
column to sort by it, and click it again to turn the order round. "State" starts with the worst state, and
"Records" and "Serial" start with the largest number. A list of more than 25 zones has pages, with "Rows per
page" under the table. The address keeps the search, the buttons and the sort.

- "Name": the name of the zone, without its last dot. The root zone shows as ".". The name shows
  in a monospace font. Click it to open the page of the zone.
- "Kind": "Primary", "Secondary", "Stub", "Catalog", "Secondary catalog" or "Local root". A primary zone holds its own records. A stub
  zone takes its names from other servers and holds no records here. A catalog zone lists other
  zones of this server, and the server builds its records from that list. A secondary server that
  reads the catalog copies each zone of the list. A secondary zone is a copy of a zone of
  another server, and a secondary catalog is a copy of a catalog zone. A local root is a copy of the root zone that the
  resolver reads in place of the root servers ([A local root](#a-local-root)). Another word is a
  kind that a newer server sent.
- "State": what the zone does now.
  - "Takes updates" in green: the zone answers from its records, and the server accepts changes to
    them.
  - "Serves its files" in green: the zone answers from its files.
  - "Serves its copy" in green: the secondary zone answers from the copy that it holds.
  - "No copy yet" in yellow-brown, or "Copy expired" in red: the secondary zone has no copy to answer from.
  - "Frozen for 2 days" in yellow-brown: somebody froze the zone. The server takes no change to it
    until somebody thaws it.
  - "Stub" in gray: the zone is a stub.
  - "Built from its members" in gray: the zone is a catalog zone. It is never frozen.
  - "In use" in green: the zone is the local root, and the resolver reads its copy now. Its other
    words are in [A local root](#a-local-root).
  - "Off" in gray: somebody turned the zone off. The server keeps its records and answers no name
    from it.
  - "Stopped" or "Journal failed" in red: the server did not use the journal of the zone. The
    zone is not served as usual.
  - "Unsettled" in yellow-brown: the server is not sure about the zone yet.
  - A zone that is off, stopped, failed or unsettled and also frozen shows both, such as "Off,
    frozen for 2 days".
  - Another word in yellow-brown: a newer server sent a state that this console does not know.
  - The mark "Signed" stands beside the state of a zone that answers with DNSSEC signatures now. This
    server makes them for a primary zone ([Signing](#signing)). For a secondary zone, its primary
    server makes them. A zone that is off, or that gives no answer, has no mark.
- "Records": how many records the zone holds, such as "14". A catalog zone shows the records
  that the server built. A zone with some records turned off
  shows "9, 1 off". A dash means the server gives no count. A stopped zone has no count until the
  server starts again.
- "Serial": the version number of the zone. A dash means the zone has none, as a stub has none.

When the server says why a zone is not served as usual, the words of the server show under the row.

A zone that is frozen for more than 24 hours shows one more line under its row: "A forgotten
freeze refuses every update of the zone." The page counts the 24 hours at the time of the read. So
the line shows after the page reads the list. Thaw the zone, or it keeps refusing changes.

On a phone, the first line of each row gives the name and the menu of the row. The second line
gives the state. The lines after it give the kind, the records and the serial, each with its
label. These values wrap where the row is narrow.

## When the list does not load

If the page cannot read the list, it shows the words of the server and "Try again". Click "Try
again" to read the list again. Did the list load before? Then the page keeps it and shows the
error above it.

If the server has no zone yet, the page says "No zones yet. A zone holds the names of your network,
such as home.arpa."

## Add a zone

A person with the right `modify` on `zones` clicks "Add zone". A panel opens at the right side of the page, beside the
list. On a phone, it rises from the bottom. The buttons stay at the bottom of the panel, and the
fields scroll above them. The panel starts with a "Kind" bar of six parts, "Primary", "Stub",
"Secondary", "Catalog", "Secondary catalog" and "Local root". It starts on "Primary". Use the arrow keys to change the
part. Then fill in the fields of the kind that you chose. A field that the chosen kind hides keeps
what you typed, but the panel does not send it.

These fields are for each kind:

- "Name": the name of the zone, such as `home.arpa`. The server checks it. For a catalog zone,
  use a name that nobody asks for, such as `catalog.invalid`. The catalog cannot list a zone at
  its own name or below it.
- "Id": the name of the folder of the zone on the server. It fills in as you type the name. For
  `home.arpa` it is `home-arpa`. You can change it. If you edit the id, the name stops filling
  it. If the name of the zone changes later, the id stays the same.

These fields are for a primary zone:

- "Records": where the records of the new zone come from. Pick one of two choices.
  - "Start with an SOA and an NS record": the server makes a zone with these two records. The
    fields "Name server" and "Addresses of the name server" show.
  - "From a zone file": you give the records in a file. Those two fields hide, and the panel does
    not send them. The field "Zone file" shows.
- "Zone file": click "Choose a file", then pick a zone file on your computer: a text file with
  every record of the zone, such as the line `nas 300 IN A 192.168.1.10`. It is the kind of
  file that "Download zone file" saves. The file must hold every record of the zone, the SOA and
  NS records too. It must be UTF-8 text with no `$INCLUDE` line. It can be 16 MiB at most. The
  panel shows the name and the size of the file, such as `home.arpa.zone, 12 KiB`. Does the name
  of the file end with `.zone`? Then the panel fills "Name" with the rest, such as `home.arpa`.
  Did you type a name before? Then the panel keeps it. When you click "Add zone", the panel
  reads the file. It sends the file to this server and nowhere else.
- "Name server": the name of the main name server of the zone, such as `ns1.home.arpa`, for the NS
  record of the new zone. Write a name, not an address. Leave it empty to use "Primary name
  server" of the DNS settings.
- "Addresses of the name server": one address on each line, 16 at most. If "Name server" is empty
  or inside the zone, this field shows. An example is `ns.home.arpa` in `home.arpa`. A name server
  inside the zone needs its addresses on the server, because a resolver must reach the server
  before it can ask it anything. A name server outside the zone needs none, so leave the field
  empty.
- "Serial number scheme": how the server changes the serial number of the zone at each change.
  Pick one of four choices. Each choice has a line under it that says what it does.
  - "The scheme of the DNS settings": the zone uses "Serial number scheme" of the DNS settings.
    When you change that setting later, the zone follows it. This is the first choice.
  - `increment`: the server adds one at each change.
  - `unixtime`: the serial number is the time of the change, in seconds since 1 January 1970. If
    that number is not higher than the old one, the server adds one to the old one.
  - `date`: the serial number is the date of the change in UTC (Coordinated Universal Time), then
    two digits, such as `2026110600`. If that number is not higher than the old one, such as at a
    second change on the same day, the server adds one to the old one. For a zone with more than a
    hundred changes a day, pick `increment`, because the number of `date` then runs ahead of the
    calendar.

  The server keeps any other choice in the files of the zone, and the setting of the DNS settings
  then does not act on the zone. A zone that starts with an SOA and an NS record gets its first
  serial number from its scheme: 1 under `increment`, the date of today under `date`, and the time
  under `unixtime`. A zone from a file keeps the serial number of the SOA record of the file until
  its first change.

These fields are for a stub zone:

- "Source": how the stub finds its servers. Pick one of two choices. The fields below change with
  the choice, and the other choice keeps what you typed.
  - "Learned from its primaries": the primaries are the servers that hold the zone, such as the
    DNS servers of an office domain. This server asks them for the servers of the zone. It asks
    again at each refresh, so it learns a new server of the office at the next refresh. The field
    "Primaries" shows.
  - "Servers that you list": you write the servers. This server keeps them in the files of the
    zone. The page of the zone then says "From its files". The rows of the servers show.
- "Primaries": the addresses of the servers that the stub asks. Write one address on each line, such
  as `192.168.1.2` or `192.168.1.2:5353`. An address with no port uses port 53. Write one to eight.
  The server checks the addresses.
- "Server 1": the full name of a server that you list, such as `dc1.corp.example`. The first row
  starts empty. Click "Add a server" for each other server, up to eight. When there are two or
  more rows, each row has a button to remove it, such as "Remove server 2". The last row keeps no
  such button. A row with an empty name is not sent.
- "Addresses", under a server: one address on each line, eight at most. This field shows for a
  name inside the zone, such as `dc1.corp.example` in `corp.example`. A name such as
  `mycorp.example` is not inside `corp.example`. A server outside the zone needs no address, and the
  panel does not send one.

A name must be a full name. Say you write `dc1` alone. The server reads it as the name `dc1.` at the
root. It is not a server of your zone. The row then says so in yellow-brown and shows the name to
write, such as `dc1.corp.example`. The hint does not stop you from adding the zone.

A server inside the zone must have an address. Say you leave "Addresses" empty. The panel then
sends nothing and moves the focus to the field. Under the field, it shows this line:

> dc1.corp.example is inside the zone, so it needs an address.

If no server can be reached, the server refuses a static stub.

A new stub tests its answers with DNSSEC, and it refuses answers with private addresses, such as
`10.0.0.53`. The dialog cannot set that, and the page of the stub shows the two settings after you add it.
To change them, edit `rebind_protection` and `dnssec` in the `zone.toml` of the zone on the server.

A secondary zone is a copy of a zone that another server holds, its primary. This server takes the
records from the primaries, checks them for changes, and answers from the copy. Until the first copy
loads, the zone answers with a server failure (SERVFAIL). A gray line under the bar says so. These
fields are for a secondary zone:

- "Primaries": the servers that hold the zone, one on each line, such as `10.0.0.53` or
  `[2001:db8::53]:5300`. An address with no port uses port 53. Write one to eight. For a copy over
  TLS or QUIC, start the line with `tls://` or `quic://`. Then write the name in the certificate of
  the primary and its address, such as `tls://ns1.corp.example (10.0.0.53)`, or the address alone,
  such as `tls://10.0.0.53`. The port is then 853. Encrypt every line or none: the server refuses a
  list that mixes the two.
- "Shared key of the primaries": the name of the key that signs the requests to the primaries, with
  TSIG, such as `xfr.corp.example`. Write it for primaries that take signed requests only. The field
  takes the name and never the secret. The [Shared keys](shared-keys.md) page lists the keys of this
  server. If this server does not hold the key, it takes the zone, but the zone copies nothing until
  you add the key on that page. Leave the field empty to send the requests unsigned.
- "ZONEMD check": what a copy needs of its ZONEMD record before it loads. This record holds a check
  value of all the records of the zone. Pick one of four choices. Each choice has a line under it
  that says what it does.
  - "The check of the DNS settings": the zone uses "ZONEMD check of a secondary zone" of the DNS
    settings, also after a change of that setting. This is the first choice.
  - `verify`: a copy with a ZONEMD record that the server can check must match it. A copy with no
    ZONEMD record loads. If the copy has DNSSEC signatures, the server also asks the parent zone, as
    for `require`.
  - `require`: only a copy that matches its ZONEMD record loads. The server also asks the parent zone,
    the zone above this one, which keys must sign the copy. If DNSSEC does not prove the answer, no
    copy loads. If the parent zone proves that this zone has no keys, the ZONEMD record alone decides.
    If the parent zone has DS records for this zone, take the zone from a primary that has its signed
    form. [The parent of the zone](../server/configuration.md#the-parent-of-the-zone) gives each case.
  - `off`: the server checks nothing.
- "Certificate pins of the primaries": the pins of the certificates of primaries over TLS or QUIC,
  one on each line, 8 at most. A pin is the SHA-256 of the public key of a certificate in base64, 44
  characters. With pins, the key of a primary must match one of them. The server then does not check
  the name, the dates or the issuer of the certificate. Use pins for a primary whose certificate
  signs itself. Leave the field empty to check the certificate against the trusted authorities of
  the machine.
- "Show a client certificate to the primaries": turn it on for primaries over TLS or QUIC that ask
  for a client certificate. The server shows its transfer identity, and makes one where it has none.

The server refuses pins and a client certificate beside primaries without TLS or QUIC. The words
under the field then say so.

A catalog zone has only "Name" and "Id". Under the bar, a gray line says: "The server builds the
records of a catalog zone from the zones that you add to it. A secondary that reads it copies
each of those zones." The new catalog lists no zone. Open its page to add its members.

A secondary catalog is a copy of a catalog zone that another server holds. This server reads the
list in the copy and makes a secondary zone, a member, for each zone of the list. It deletes the
member when the zone leaves the list. A gray line under the bar says so. Write the name of the
catalog zone of the primary in "Name", such as `catalog.partner.example`. The panel has each field
of a secondary zone, and these two fields before them:

- "Member names": the catalog makes a member only at one of these names or below it. Write one name
  on each line, such as `partner.example`, 1 to 64. A line with one dot, `.`, takes every name. The
  primary can then add any zone that no zone and no forward of this server covers, so use it only
  for a primary that you trust.
- "Most members": the most members that the catalog makes, 1 to 200. Leave it empty for 50. If a
  change of the list needs more members than this, no member changes. If the text is not a whole number, the
  panel sends nothing and says so under the field.

A member copies its records from the primaries of the catalog, with the same pins and the same
client certificate. The shared key signs the requests for the catalog alone. Without
a shared key or TLS, a forged copy of the catalog could add or remove members, so use one of them
where the primary takes it. If the primaries also
want signed requests for the members, write `primary_key` in the table `[member]` of the `zone.toml`
of the catalog on the server
([A secondary catalog zone](../server/configuration.md#a-secondary-catalog-zone)). The console
cannot set the settings of the members yet.

A local root is a copy of the root zone for the resolver of this server ([A local root](#a-local-root)).
Its panel has no "Name", because the name of a local root is always ".". It has these fields:

- "Id": it starts as `root`. You can change it. If you typed an id before, the panel keeps it.
- "Sources": the servers that the copy comes from, one address on each line, such as
  `192.0.32.132` or `[2620:0:2d0:202::132]:53`. An address with no port uses port 53. Write 1 to
  16 addresses, or leave the field empty. An empty field uses the built-in list: 16 addresses of
  8 servers that offer the root zone to anybody.

Under the bar, a gray line says: "A copy of the root zone for the resolver of this server. The
resolver reads it in place of the root servers while it walks from the root and checks DNSSEC. Its
name is always "."." A server holds one local root. If the server forwards its questions, or does
not check DNSSEC, the new local root is idle, and its page says so.

Click "Add zone" in the panel. The page then shows the toast "Zone home.arpa added" with "Show in
Audit", closes the panel and reads the list again. For a local root, the toast says "Local root
added".

If the server warns of something in the new zone, the toast has the yellow-brown mark of a warning,
stays 10 seconds and says what it is. The zone is there, and it works. For example, a secondary
catalog with no shared key, whose primaries are not all over TLS or QUIC, says "No shared key signs
the copy of the catalog, so a forged copy can add or remove members." Most other warnings show in the words of the server.

The field "Zone file" refuses these cases with a red line under it, and moves the focus to "Choose
a file". The panel sends nothing:

- You did not choose a file: "Choose a zone file."
- The file is over 16 MiB: the line gives its size and the limit. Choose a smaller file.
- The file is not UTF-8 text. A file saved as UTF-16 is not. Save it as UTF-8, then choose it
  again.
- The browser cannot read the file. Choose it again.

The server can find an error in the file. Then the panel shows its words above the fields, with the
name of the file, such as "home.arpa.zone: line 7: ...". Fix the file, then choose it again. A large
file over a slow link can end in a time-out. Then run `tadoru zone import` on the server.

If the id is in use or not valid, the words of the server show under "Id". If the name is not valid,
such as a name with `*` or a name that is too long, its words show under "Name". For a primary zone
that starts empty, the words also show under "Name server" and "Addresses of the name server". For a
stub with servers that you list, the words about the name or an address of a server show in the row
of that server, until you edit the panel. For a secondary zone, the words also show under "Primaries",
"Shared key of the primaries", "ZONEMD check", "Certificate pins of the primaries" and "Show a client
certificate to the primaries". For a secondary catalog, they also show under "Member names" and "Most
members". If the server refuses something else, its words show above the fields. For one line of a
list, such as an address, the words give its number, such as "Entry 2 is not an IP address." Empty lines
do not count. If you set pins or a client certificate, the server repeats no part of what you sent, so
its words can be general.

A server holds one local root, so the server refuses a second one. The server checks the id first.
If the second local root also takes the id `root`, the words of the server show under "Id", because
a zone holds that id. With another id, the words of the server show above the fields, and they name
the local root that the server holds. A refusal of a source, such as an address that does not read,
also shows above the fields. The panel stays open,
and you can fix the field and click "Add zone" again.

If the server does not say whether it added the zone, the panel stays open and says so. Click
"Add zone" again to send it again. The same request cannot add the zone twice.

"Cancel" closes the panel. Escape, a click outside the panel, the close button at the top and a
swipe close it too. If you changed the form, the panel does not close at once. "Cancel" turns red
and says "Discard changes", and a line beside it says "Click again to close without your
changes." Click it again, or press Escape again, to close the panel and drop what you typed. To
keep the form, click a field: the button says "Cancel" again. A choice counts as a change, such
as "Stub" or a file. While the console sends the zone, "Cancel" is off and the panel stays open.
The back gesture of a phone still closes the panel then. The request still goes to the server,
and if it adds the zone, the toast shows as usual. Open "Add zone" again before the answer
comes, and the panel waits for it before it sends.

## Remove a zone

A person with the right `delete` on a zone sees a menu button at the end of its row. This holds for each primary zone, each
secondary zone, each catalog zone and each secondary catalog. Its name for a screen
reader is "More actions for home.arpa". Click it, then click "Remove zone".

- A stub zone has no menu.
- A frozen zone shows the line "Thaw the zone first." in its menu, and no "Remove zone".
- A zone that a secondary catalog made shows the line "Its catalog made it. Remove it at the primary of
  the catalog." The server refuses to remove such a zone alone, because the catalog would make it
  again. The other way is to remove the catalog, which removes all its members.

The page first reads the zone, so that the question is about the zone you saw. Then it asks "Remove
the zone
home.arpa?" The server stops answering for the zone. It deletes the files of the zone and keeps
its journal, the file where it writes the changes of the zone. Click "Remove zone" to go on, or
"Cancel".

A secondary zone goes with its copy. The primaries keep their zone, and the question says so. To get
the zone back, add it again: the server then takes a new copy.

If a catalog zone of this server lists the zone, the question also says that each secondary that reads
the catalog zone deletes its copy ([A catalog zone](#a-catalog-zone)). The console does not know which
secondaries read it.

A secondary catalog goes with each member that it made, in one change. The question gives their
count, such as "The server stops answering for catalog.partner.example and for the 12 zones that it
made." To keep the members, turn the catalog off instead ([Change a zone](#change-a-zone)).

After the removal, the page shows the toast "Zone home.arpa removed" with "Show in Audit", and
reads the list again.

The server can stop a zone that is frozen, for example where its journal does not read. Such a zone shows
"Stopped". It takes no thaw, so you can remove it. Its freeze goes with it, and so does each edit of its files
that waited for a thaw. The question cannot say this, because the server does not say that a stopped zone
was frozen before. The toast says it after the removal, with the serial of the freeze: "It was frozen at
serial 2026102103 before it stopped." The server keeps a copy of each edited file in the directory
`overwritten` of the state root.

If the server is not certain that such a zone was frozen, it keeps the zone. The toast shows the words of the
server, which say what to do on the server first.

- If somebody else removed the zone first, the page shows "home.arpa is gone. Another change
  removed it." and reads the list again.
- If somebody changed the zone after the page read it, the question closes and the page reads the
  list again. Look at the zone, then remove it again.
- If the server does not say whether it removed the zone, the page shows a toast with the words of
  the server. Click "Remove zone" again to send the same request. It cannot remove the zone twice.
- If the zone is frozen, the toast shows "Thaw the zone first."
- If the zone is a catalog zone that still lists zones, the server keeps it. The toast names
  the first three of them, such as "Zones are members of catalog.invalid: example.com,
  example.org, lab.example and 2 more zones. Take each zone out of the catalog first." With one
  member, the toast says "A zone is a member of catalog.invalid: example.com. Take it out of the
  catalog first." A zone that the page does not know shows its id. The page reads the list again.

## The page of one zone

Click the name of a zone in the list. The page shows the name in a monospace font, and under it one
line, such as "Primary. Takes updates. Serial 2026102103. 14 records." A zone with some records
turned off says "9 records, 1 off." A stopped zone gives no count, so the line has none. The address of
the page is `/zones/home-arpa/`, with the id of the zone, so you can keep it as a bookmark. A
bookmark of the older form, `/zones/zone/?id=home-arpa`, opens the same page at the new address.
The page is not in the sidebar, and "Zones" stays marked there while you read it. The top bar
names the zone, such as "Serve > Zones > home.arpa". Click "Zones" there to go back to the list.

A zone that takes expiry times ([Expiry times](#expiry-times)) shows one more line under it, about
the records that leave at their expiry time:

- "Next expiry time" in gray, in the time of your computer, such as `2026-12-01 00:00`. A zone
  with no expiry time has no line.
- In gray, a line that a record is past its expiry time and leaves soon. The server looks at a
  zone after each change and at least once a minute.
- In yellow-brown, why records past their expiry time stay in the zone: the clock of this machine is
  wrong or not yet set, the zone clock holds or the task that removes them does not run, their time
  came while the server was stopped, or the zone is frozen, off, stopped or at its files. The line
  says when they leave. Where they stay, the command `tadoru health` on the server says why.
- In red, a removal that broke a rule of the zone or a check across the files of the
  configuration, or that failed, and the time of the next try. The log of the server names the
  rule or the cause. Change the expiry times, or the records that the rule names.

[When a record leaves](../server/zones.md#when-a-record-leaves) says more. Where the zone clock
holds, or the records wait after a stop of the server, a person who can change the settings sees "Resume the
zone clock" under the line. Click it, then "Resume the zone clock" in the question. The server then
trusts the clock of this machine as it reads now, for every zone of this server. Resume only if the
clock of this machine is right. The page reads the zone again, and a green line says "The zone
clock runs from" and the time that the clock took. It stands in place of the line and the button
until "Read again", because the server says that the clock holds until it looks at the zones
again. The records past their expiry time leave at that look. If the server refuses, for example because the clock of this machine reads earlier than
the build of the server, its words show in red. "Read again" clears the line.

The header has these buttons:

- "Read again" reads the zone and its records from the first page again. The page does not read
  again by itself.
- "Download zone file" saves the zone as a text file named after the zone, such as `home.arpa.zone`.
  If the server refuses, a toast shows its words.
- A person who can change the zone or its settings also sees a menu button there. [Change a zone](#change-a-zone) describes it.

The page of a primary zone has these tabs under the header:

- "Records" shows the records, with a search and "Add record" ([The records](#the-records)). The page
  opens on this tab.
- "Settings" has the panels "Transfers and NOTIFY", "Dynamic updates", "Zone defaults" and
  "Expiry times".
- "Signing" says how far the DNSSEC signing of the zone is ([Signing](#signing)). It is there only on a
  server that can sign zones. No release can do that yet, so you do not see the tab.

The address keeps the open tab and the search, so you can send a link or keep a bookmark.

A secondary zone has the header, such as "Secondary. Serves its copy. Serial 1. 3 records.", the
panel of its copy ([A secondary zone](#a-secondary-zone)), the panel "Connection to the primaries"
([Connection to the primaries](#connection-to-the-primaries)), the panel "Transfers and NOTIFY"
([Transfers and NOTIFY](#transfers-and-notify)), and its records below. Nobody can change its
records here, because they come from its primaries. A secondary catalog has the same header and the same panel of its copy, then the tabs
"Members" and "Records" ([A secondary catalog](#a-secondary-catalog)). A stub zone has the header, such as "Stub,
learned from its primaries.", and the panel below. It has no records and no download. A person who can change the settings sees the menu button with one item,
"Change kind" ([Change the kind of a zone](#change-the-kind-of-a-zone)). A catalog zone has the tabs "Members" and "Records"
([A catalog zone](#a-catalog-zone)). A local root has the header, its panel, the gray line of its
kind, and "Read again" alone ([A local root](#a-local-root)).

## A stub zone

A stub zone sends the questions under its name to other servers. This server knows the names of
those servers. The panel shows:

- "Source": "Learned from its primaries" means the server asks other servers for the list. "From
  its files" means the list is in the files of the zone.
- "Primaries": the addresses that a learned stub asks. A stub from its files has none, so the row
  is not there.
- "Servers": the name of each server, and after "Addresses", the addresses that this server
  holds for it. A server
  outside the zone has no addresses here. If there is no server yet, the panel says "No servers
  yet."
- "Last refresh": the date and time of the last refresh that worked, or "Not yet". A stub that
  takes its servers from its files never refreshes, so it has no such row.
- "State": where the last refresh stands. If the server gives no state, the row is not there.
  - "Fresh" in green: the servers are good.
  - "Due for refresh" in yellow-brown: it is time to ask again, and the servers are still used.
  - "Expired" in red: the last refresh that worked is too old. The server does not use the servers,
    and a name under the stub gets a server failure (SERVFAIL) until a refresh works.
  - "Not learned yet" in red: no refresh worked yet, so a name under the stub gets a server
    failure (SERVFAIL).
  - "Pending" in yellow-brown: the server is changing its settings. Read the zone again.
  - Another word in yellow-brown: a newer server sent a state that this console does not know.
- "Timers": how long the stub waits to "Refresh" and to "Retry" after a refresh that failed, and how
  long the servers stay good ("Expire") without a refresh that works. Each shows in minutes, hours
  or days.
- "DNSSEC setting": "Validate" or "Insecure". It is the setting in `zone.toml` of the zone, and
  "Validate" is the default where the file sets none. It is a setting, not the whole effect. It has
  effect only while "Check DNSSEC signatures" is on in the DNS settings, and an entry of
  "Forwarding by name" with DNSSEC set to insecure, or an insecure stub, above this stub turns
  validation off for the names below it. "Insecure" shows in yellow-brown. A value that this
  console does not know shows as it comes, in yellow-brown.
- "Rebinding protection setting": "On" or "Off". It is the setting in `zone.toml` of the zone, and
  "On" is the default where the file sets none. It has effect only while "Refuse private addresses
  from outside" is on in the DNS settings. "Off" shows in yellow-brown.

The console only reads the two settings. To change them, edit `dnssec` and `rebind_protection` in
the `zone.toml` of the zone on the server.

A stub that learns its servers, and that is on, also shows these rows. The server keeps them in
memory, so after a restart they start again:

- "Last try": the date and time when the last try to ask the primaries ended, "Worked" in green or
  "Failed" in red, and under it the words of the server. They name the primary that answered and
  the servers that it gave, or each primary and why it failed, such as a refusal or a timeout.
  Before the first try after a start of the server, the row says "Not yet in this run of the
  server".
- "Refresh runs": a try runs now. Click "Read again" a moment later for its result.
- "Refresh now works from": the time from which "Refresh now" can start a try. The server starts
  at most one try a minute, whatever started the last one: the timers, a change of the zone, or a
  click. The row is there only while that time is ahead.

### Refresh a stub now

A person who can change the zone sees "Refresh now" at the end of the panel of a stub that learns its
servers and that is on. It asks the primaries at once, before the timers say so. Use it after the
servers of the other domain changed, or to see why the last refresh failed. The page then reads the
zone once, and a line under the button says what the server did:

- "The refresh started": click "Read again" in a moment to see the result in "Last try".
- "A refresh runs already": the same, for the try that runs.
- "A try started less than a minute ago, so nothing started. Ask again from 14:03:20.": the
  server starts at most one try a minute. Click again after that time.
- "The refresh waits for a free place": the server runs a few refreshes at once, and this one
  starts at the next free place.
- "The server does not follow this stub yet": a change of the zone is still taking effect. Ask
  again in a moment.
- "The server is busy, and nothing started": ask again.
- "No task refreshes the stubs" (in red): the part of the server that refreshes the stubs stopped.
  The server log says why, and a restart starts it again.

The line stays until you click "Read again" or change the zone. A stub that is off and a stub with
servers that you list have no "Refresh now", because they have nothing to refresh. Another person sees the
rows and no button.

## A secondary zone

A secondary zone is a copy of a zone of another server, its primary. This server asks its
primaries for the zone, answers from the copy, and asks again on the timers of the copy. A
secondary catalog shows the same panel. The panel under the header shows where the copy stands,
for each role:

- "Primaries": the servers that the zone copies from, each with its port, such as
  `10.0.0.53:53`. A primary over TLS or QUIC shows as `zone.toml` writes it, such as
  `tls://ns1.corp.example (10.0.0.53)`.
- "State": where the copy stands. A zone that is off has no such row.
  - "Fresh" in green: the copy is current.
  - "Due for a check" in yellow-brown: it is time to ask the primaries again. The copy still
    answers.
  - "Retrying: the last try failed" in yellow-brown: the last try failed with each primary. The
    server tries again after the retry time, and the copy answers until it expires. "Last try"
    says why each primary failed.
  - "No copy yet" in yellow-brown: no copy loaded yet, so each name of the zone gets a server failure
    (SERVFAIL).
  - "Expired" in red: no check worked before the deadline of the copy, so each name of the zone gets
    a server failure (SERVFAIL) until a check works or a new copy loads.
  - "Waiting for the refresh task" in yellow-brown: a change of the zone is still taking effect.
    Read the zone again in a moment.
  - Another word in yellow-brown: a newer server sent a state that this console does not know.
- "Serial of the copy": the serial of the SOA record of the copy, or "No copy yet".
- "Sent by": the primary that sent the copy.
- "Copied": the date and time when the transfer of the copy ended.
- "Found current": the last check of the primaries that found the copy current.
- "Copy expires": the deadline of the copy. Each check of the primaries that works moves it. Past
  it, the zone answers each name with a server failure (SERVFAIL) until a check works or a new copy
  loads. An expired copy has no such row. A zone that is off has none either. No check runs for it,
  but its deadline goes on: see [Change a zone](#change-a-zone).
- "Timers": how long the copy stays fresh before a check ("Refresh"), how long the server waits
  after a try that failed ("Retry"), and how long the copy answers with no check that works
  ("Expire"). They come from the SOA record of the copy, inside the limits of its `zone.toml` or
  of the DNS settings.
- "Next check": when the timers start the next try. If that time passed, the try waits for a free
  place. The row is not there while a try runs.

The server keeps its tries in memory, so after a restart they start again. A zone that is off, or
that waits for the refresh task, has no tries, so these rows are not there:

- "Last try": the date and time when the last try ended. "New copy loaded" and "Copy is current"
  show in green, and "Failed" in red. Under it are the words of the server, such as the primary
  and the serial, or why each primary failed. Before the first try after a start of the server,
  the row says "Not yet in this run of the server".
- "Refresh runs": a try runs now. Click "Read again" a moment later for its result.
- "Refresh now works from": the time from which "Refresh now" can start a try. The row is there
  only while that time is ahead.
- "ZONEMD check": the last check of a copy against its ZONEMD record. A ZONEMD record holds a
  digest of the whole zone, from its publisher. The row shows what the check decided:
  - "Matches its ZONEMD record" in green: the copy is the zone that its publisher hashed.
  - "No ZONEMD record": the copy has none, and the setting lets it load.
  - "Not checked: this server cannot check its ZONEMD records" in yellow-brown: the records use a
    scheme or an algorithm that this server does not check, and the setting lets the copy load.
  - "Refused" in red, with the reason, such as "Refused: the digest does not match the records".
    The zone keeps the copy that it had. Some refusals come from the DNSSEC check of the copy, such
    as "Refused: the parent zone did not prove which keys must sign the copy". For these, a gray line
    under the words of the server says what to do. [A copy fails its ZONEMD
    verification](../server/troubleshooting.md#a-copy-fails-its-zonemd-verification) says what to
    do for each reason.
  - "Off: no copy is checked": the setting in force is Off.
  - "No check yet in this run of the server": no copy was checked since the server started.

  Under it are the serial of the copy that it checked, the time of the check, and the words of the
  server. The last line names the setting in force: "Verify" checks a copy that has a ZONEMD
  record. "Require" refuses a copy without one that matches, and asks the parent zone which keys
  must sign the copy. "Off" checks nothing. The line
  says whether it comes from `zone.toml` of the zone or from the DNS settings.

### Refresh a secondary zone now

A person who can change the zone sees "Refresh now" at the end of the panel of a secondary zone that is on.
It asks the primaries for the serial at once, and copies the zone if the serial is newer. Use it
after a change on the primary, or to see why the last try failed. The page then reads the zone
once, and a line under the button says what the server did:

- "The refresh started": click "Read again" in a moment to see the result in "Last try".
- "A refresh runs already": the same, for the try that runs.
- "A try started less than a minute ago, so nothing started. Ask again from 14:03:20.": the
  server starts at most one try a minute, whatever started the last one. Click again after that
  time.
- "The refresh waits for a free place": the server runs a few refreshes at once, and this one
  starts at the next free place.
- "The server does not follow this zone yet": a change of the zone is still taking effect. Ask
  again in a moment.
- "The server is busy, and nothing started": ask again.
- "No task refreshes the copies of the zones" (in red): the part of the server that refreshes the
  zones stopped. The server log says why, and a restart starts it again.

The line stays until you click "Read again" or change the zone. A zone that is off has no "Refresh
now". Another person sees the
rows and no button.

### Transfer the whole zone again

"Refresh now" copies only a newer serial, and an IXFR can bring only the changes. A whole transfer
asks for every record, with no check of the serial first. A person who can change the zone sees "Transfer
the whole zone" beside "Refresh now". Click it, then "Transfer the whole zone" in the question.

- If the records are the same, the zone keeps its copy, and "Found current" and "Copy expires"
  move.
- If the primary changed its records and kept its serial, the server refuses the new records,
  because one serial never names two contents. "Last try" says so. Use the button to find such a
  primary, then raise the serial on the primary, so that the next try copies the records.
- If the transfer fails, nothing changes for the zone.

The line under the buttons says what the server did, as for "Refresh now", with three lines of its
own:

- "The whole transfer started": click "Read again" in a moment to see the result in "Last try".
- "The whole transfer waits for a free place": it starts at the next free place.
- "A refresh runs already, so the whole transfer did not start": the server does not keep the ask
  for later. Click again when the refresh ends.

### Connection to the primaries

A secondary zone takes its copy from its primaries over plain DNS, DNS over TLS or DNS over QUIC. The
panel "Connection to the primaries" under the panel of the copy shows how the server checks them. A
secondary catalog shows the same panel. Its settings are for its own copy, and also for each member that
has no `primaries` in its own `zone.toml`, in its profile or in `[member]` of the catalog.

- "Certificate pins of the primaries": the pins that the key of a primary must match, one on each
  line. A pin is the SHA-256 of the public key of a certificate in base64. With no pin, the server
  checks the certificate of each primary against the trusted authorities of the machine. Plain DNS has
  no certificate, so there the server checks nothing.
- "Show a client certificate to the primaries": "On" or "Off". If it is on, this server shows its
  transfer identity to a primary that asks for a certificate.

A person who can change the settings sees "Edit", which opens "Primaries" and both settings at the
right. Another person sees the rows alone. To save a change:

1. Change the primaries or the pins, one on each line, or the switch. "Primaries" takes the same lines as
   in "Add zone", such as `10.0.0.53` or `tls://ns1.corp.example (10.0.0.53)`.
2. Click "Review". The panel shows the old and the new value of each setting that changes, and the
   answer of the server to a check of the change, as in [Transfers and NOTIFY](#transfers-and-notify).
3. Click "Save changes".

One save sends the primaries, the pins and the certificate setting together, so the server never uses new
primaries with old pins. A zone takes 1 to 8 primaries and 8 pins at most. Every primary uses TLS or QUIC,
or none does. If you take all pins out, the server checks the certificates against the trusted
authorities.

To move a zone from TLS or QUIC to plain DNS, also empty the pins and turn the switch off, because plain
DNS takes neither. The review then says that anyone on the way
can read the records, and change them, unless a shared key signs the transfers. To move a
zone to TLS or QUIC, write the new primaries and their pins in the same save. The server forwards no
update of a zone with primaries over TLS or QUIC, as
[A secondary over TLS or QUIC](../server/configuration.md#a-secondary-over-tls-or-quic) says. If the zone has
a rule that forwards updates, the review of such a move says that they stop.

If the server refuses a value, its words show under the field. If the primaries use TLS
or QUIC before or after the save, the server does not say which primary is wrong, and its words show above
the fields. Then compare each line of "Primaries" with that section. If you move a secondary catalog
between plain DNS and TLS or QUIC, the lines can be correct and the server can still refuse the save. It can
do so while a member of the catalog, a profile or `[member]` of it, or another secondary catalog of the server
has primaries of the other kind. The review of such a move says this.

A member of a secondary catalog takes its primaries, its pins and its certificate setting from that
catalog, and a line in the panel says so. A save writes all three into the member itself. After
that, a change in the catalog, such as a new pin, no longer reaches the member. So if a primary
gets a new key, change the pins in the `zone.toml` of the catalog, beside the `primaries` that the
member takes: in its profile, in `[member]`, or in the own keys of the catalog. The panel on the page
of the catalog changes its own keys alone. Such a member cannot take out all the pins that it has
from its catalog, and the form says so. Each member also keeps the transport of its catalog: if the catalog
uses TLS or QUIC, so must the primaries of the member, and the form says so.

A member with its own primaries has its own pins and certificate setting too, and a line in the panel
says so. For a member with plain primaries, the line names the primaries alone. To make the member take
the settings of its catalog again, a person who can change the settings does this:

1. Click "Give back to catalog" under the line. A question names what changes.
2. Click "Give back to catalog" in the question.

The console takes `primaries`, `primary_pins` and `primary_client_certificate` out of the `zone.toml`
of the member. The member then takes all three from one place of its catalog: from its profile if the
profile has `primaries`, else from `[member]`, else from the own keys of the catalog. A later change
there reaches the member. If the catalog has pins that do not fit its primaries, the transfers of the
member fail until you correct them in the catalog. A return can also weaken the check of the
certificates: if the member has pins and the catalog has none, the server checks the certificates
against the trusted authorities of the machine. The question says so. The member answers from the copy that it has until that copy
expires. A shared key (`primary_key`) in the `zone.toml` of the member stays there, and the question
names it. The other settings of the member stay too.

A save on a secondary catalog also changes how the server asks the primaries for each member that has
no `primaries` in its own `zone.toml`, in its profile or in `[member]`. If a pin is
wrong, the transfers of all these members fail. If its primaries use TLS or
QUIC after the save, the catalog needs a new full copy. Until that copy loads, the catalog adds, changes and removes no member, and its members stay as they
are. The form and the review say this before you save.

## A catalog zone

A catalog zone lists other zones of this server. These zones are its members. The server builds the
records of the catalog from that list, as RFC 9432 says. A secondary server that reads the catalog
then copies each member, and it stops copying a zone that leaves the list. So you add a zone to
each secondary server with one change here, and not one change on each secondary.

The header says, for example, "Catalog. 3 members. Serial 2026120401. 6 records." The buttons are
"Download zone file", "Read again" and the menu. The menu has "Turn off" or "Turn on", and "Remove
zone". A catalog has no "Add record", no "Freeze", no import and no "Change kind", because the server
builds its records.

The tab "Members" has the panels "Members" and "Transfers and NOTIFY". The panel "Members" shows the count of the members beside its title, and one row for each member,
in the order of their labels. "Find a member" shows the members whose name, id or group holds the
text. A list of more than 25 members has pages. The columns are:

- "Zone": the name of the member. Click it to open the page of the member. If the id of the zone
  is not the id that its name gives, the id shows under the name in gray.
- "Groups": the groups of the member, one under the other, or a dash. A secondary server can give
  the members of one group their own settings.
- "Label": the name of the member inside the catalog, in a monospace font. Click the title of the
  column to read what it means. A new label makes each secondary server copy the zone again.

Two marks can show under the name of a member:

- An ochre line such as "Its label has a salt, because without one it meets the label of
  m1335177.example." Two names can give the same label, so the server adds a salt to one of them.
  Click the line to read when the label moves: the zone that it meets leaves the catalog, or a new
  member whose name comes first meets it. Each secondary server then copies the zone again.
- A gray line such as "Moving to catalog2.invalid.": the `zone.toml` of the member names this
  catalog in `catalog_leaving` and catalog2.invalid in `catalog`, so the zone moves to that catalog. A gray line such as "Moving here
  from catalog1.invalid." says that another catalog moves the zone here. To move a zone between two
  catalogs, edit its `zone.toml` on the server
  ([Catalog zones](../server/zones.md#catalog-zones)).

If the catalog has no member, the panel says "No zone is a member yet. A secondary that reads this
catalog copies each member." If the catalog is off, a line in the panel says "The catalog is off,
so no secondary can read it. Its members stay in its list." If it is stopped, the line says "The
catalog is stopped, so no secondary can read it now. The line above says why." The members show in
both cases. On a phone, each member is a block, with a label before each value.

The panel "Transfers and NOTIFY" of a catalog is the same as for a primary zone
([Transfers and NOTIFY](#transfers-and-notify)). A secondary server needs a transfer rule to read the
catalog. If "Who can transfer" says "Nobody", or it takes the rules of the DNS settings and they
hold none, an ochre line says "No secondary can read this catalog. Add a transfer rule." A line
under it gives the `query_from` of the `zone.toml` of the catalog. A secondary server must also be
inside `query_from` to transfer the catalog:

- If the file names no `query_from`, a gray line says that the catalog answers only this host.
- If the file names networks, a gray line names them, such as "Its zone.toml names query_from:
  192.0.2.0/24, 2001:db8::/48."
- If the file names an empty `query_from`, an ochre line says that the catalog answers no host,
  and that no secondary can read it.

The console cannot set `query_from` yet. Edit the `zone.toml` of the catalog on the server.

The records of the catalog show in the tab "Records", with the gray line "The server builds these
records from the members of the catalog." They have no menu, and the DNS client cannot add records
to a catalog.

"Remove zone" asks as for a primary zone, and the question adds "Each secondary that reads the
catalog stops following its list, and keeps each copy that it still has." The server keeps a catalog
that still lists zones ([Remove a zone](#remove-a-zone)). So first take each member out, and wait until
the secondaries delete their copies. Then remove the catalog.

### Add a member

A person who can change the settings sees "Add member" beside the title of the panel "Members". The page first
reads the list of the zones and each other catalog zone. The list says which catalog lists each
zone. The other catalog zones say which members move here from another catalog. While these reads
run, the rows have no menu. If one of them fails, the panel says "The other
catalog zones did not load. Until they do, no member can change." with the words of the server and
"Try again". Another person sees neither the button nor the menus, and the page makes none of
these reads.

Click "Add member". The panel "Add a member to catalog.invalid" opens at the right side of the
page. On a phone, it rises from the bottom. It has two fields:

- "Zone": pick the zone that joins the catalog. The list holds each primary zone that is not
  frozen, that no catalog lists, and whose name is not the name of the catalog or below it. A zone
  that another catalog lists is not in the list, because it would leave that catalog, and each
  secondary of that catalog would delete its copy. While the reads run, a gray line shows in place
  of the list. If a read fails, its words and "Try again" show there. If no zone is free, the field
  says so, and "Review and save" moves the focus to that line.
- "Groups": the groups of the member, one on each line, up to 8. Leave it empty for no group. A
  secondary server can give the members of one group their own settings. The console sets the
  groups only here.

Click "Review and save". The panel shows the change, such as "Add example.org to
catalog.invalid", with the zone, the catalog and the groups, and the line "Each secondary that
reads this catalog copies example.org. That secondary also needs the right to transfer
example.org." Click "Add member". The console sends the change to the zone of the member, with
the revision of the read of the catalog. The toast says "example.org added to catalog.invalid."
with "Show in Audit", and the catalog reads again.

- If the server refuses the groups, its words show under "Groups", with the focus there.
- If the server refuses something else, its words show above the fields.
- If the zone is frozen, the panel says "Thaw example.org first." above the fields.
- If the zone is gone, the panel says so above the fields, and the list reads again.
- If another change came first, the review says "Another change came first, and the catalog read
  again. Look at the change, then save it again." Click "Add member" again to send it with the new
  revision.
- If the console cannot read the other catalog zones again after an answer, the review stays on
  your zone and says so, and "Add member" is off. Click "Back", then "Try again". When the reads
  work, the field still holds your zone. If a new catalog zone has no answer yet, "Add member"
  waits, and turns on by itself when the console has read it.
- If the server does not say whether it added the member, the review says so. Click "Add member"
  again to send the same change. It cannot add the zone twice. If you close the panel instead, it
  opens empty the next time. Look for the zone in the table first. If it is there, the change landed.
  If the page is not up to date and you add the zone again, the review says "Another change came
  first", and nothing changes twice.

### Remove a member

A person who can change the settings sees a menu button at the end of each row. Click it, then click
"Remove from catalog". The question "Take example.com out of catalog.invalid?" says "Each secondary that
reads the catalog deletes its copy of example.com. The zone stays on this server." Click "Remove
from catalog" to go on, or "Cancel".

The console takes each catalog key out of the `zone.toml` of the member. After the removal, the
toast says "example.com taken out of catalog.invalid." with "Show in Audit". The catalog reads
again, and the focus goes to the title of the panel.

- If another change came first, the question stays and says "Another change came first. Read the
  catalog, then ask again." The catalog reads again, so click "Remove from catalog" again.
- If the server does not say whether it took the zone out, the question stays and says so. Click
  "Remove from catalog" again to send the same change.
- If the zone is frozen, the question closes with the toast "Thaw example.com first.", and the
  focus goes back to the menu of the row.
- If the server refuses for another reason, the question stays with its words.

A member that moves between two catalogs has no menu: a row that says "Moving to ..." or "Moving
here from ...". A removal there would also take out the key of the move. Edit the `zone.toml` of the
zone on the server instead.

## A secondary catalog

A secondary catalog is a copy of a catalog zone of another server, its primary. This server makes a
member, a secondary zone, for each zone that the catalog lists inside "Member names". It deletes the
member when the zone leaves the list. The panel under the header shows the copy of the catalog, as
for [a secondary zone](#a-secondary-zone). Under it are the tabs "Members" and "Records". The tab
"Members" has the panels "Members" and "Transfers and NOTIFY"
([Transfers and NOTIFY](#transfers-and-notify)).

Each person who can view the zone sees the panel "Members", with the count of the members beside its title.
Nobody can change a member here, because the primary decides the list. To add or remove a member, change the catalog on
its primary. A person who can change the settings can release a change that waits, and change "Member names" and
"Most members" with "Edit". The panel starts with these
rows:

- "State of the catalog": where the catalog stands. The words of the server show under it in gray
  where it gives some.
  - "In step with its list" in green: the members follow the list, but for the zones under "Refused".
  - "A change of the members waits for you" in yellow-brown: read the row "Change that waits".
  - "Waiting for the time of its next sync" in yellow-brown: the catalog made its syncs of
    the day, or the server does not trust its clock yet. A sync is one change of the members.
  - "No copy that it can use yet, so no member changes" in yellow-brown: the first copy of the
    catalog did not load, or the copy waits for a whole transfer that is signed or encrypted. The panel of the copy says more.
  - "Waiting for the refresh task" in yellow-brown: a change is still taking effect, such as
    just after somebody turned the catalog on. Click "Read again" in a moment.
  - "Over the limit, so no member changes" in red: the new list needs more members than "Most
    members", or this server would hold more than 200 zones. The words of the server give the two
    numbers. The server makes none of the new members, so it does not say which are too many.
  - "Not a valid catalog, so no member changes" in red: the primary sent a zone that is not a
    catalog.
  - "The copy expired, so no member changes" in red: no primary answered before the deadline of the
    copy.
  - "Stopped, so no member changes" and "A problem with its sync" in red: the words of the server
    say why.
  - "Off, so no member changes": somebody turned the catalog off.
  - Another word in yellow-brown: a newer server sent a state that this console does not know.

  In each state, the members that the catalog made before stay and answer as they are.

- "Change that waits": why the server waits for you, how many members the change adds, removes and
  changes, and how many there are now. The server waits when the change removes at least 3 members
  and more than half of them, or when the members changed by another way, such as a rollback. The
  change waits until somebody releases it, or until the list changes again: the server then looks at
  the new list. Look at the catalog on its primary first. Then click "Release change" ([Release a
  change that waits](#release-a-change-that-waits)). The row is there only while a change waits.
- "Next sync from": the time from which the next sync can run, while the syncs of the day are used
  up.
- "Member names" and "Most members": the names and the limit of the `zone.toml` of the catalog. To
  change them, see [Change the member names or the limit](#change-the-member-names-or-the-limit).
- "Last sync": the date and time of the last sync, and what came of it. A sync that changed the
  members gives how many it added, removed and changed. A later check of the list that finds nothing
  to change keeps this row as it is. The server forgets the last sync when it stops, so after a
  restart the row says "No sync since the server started".

Then comes one row for each member, in the order of their labels, with the same search and the same
pages as for [a catalog zone](#a-catalog-zone):

- "Zone": the name of the member. Click it to open the page of the member. The id shows under
  the name in gray, because the server makes it from the name and the label. A gray line such as "Moving
  to other.invalid." says that the primary moves the member to another catalog.
- "Groups": the groups of the member that have settings in the `zone.toml` of the catalog, or a dash.
- "Settings from": the group that gives the member its settings. A dash means that the member takes
  the settings that the catalog gives each member.
- "Label": the name of the member inside the catalog. If the primary gives the member a new label,
  this server makes the zone again.

If the catalog made no member, the panel says "The catalog made no member yet."

"Refused" shows the zones that the last plan of the catalog refused, each with the reason. A plan is
what the next sync would change. A refused zone can still be a member in the list above, such as
after you narrow "Member names". That member goes when the change applies. "Refused" is there only
where the server refused a zone. "Find a refused zone" searches their
names. The server gives the first 100, and a line counts the rest. The reasons are:

- The name is the root, a name that the server keeps for itself, such as `localhost`, or a name
  inside the catalog.
- The name is outside "Member names", or the member would take names from a zone of this server.
- The group of the zone has `take = false` in the `zone.toml` of the catalog.
- Another zone of this server has the name or the id, or the name is below a zone of this server.
- A forward or a stub covers the name, or is below it.
- The name is at or below a DNAME record of another zone.
- The zone waits, because the server takes 200 new names a day at most.

"Read again" reads the members again. The page does not follow them by itself.

The menu of the page has "Turn off" or "Turn on", and "Remove zone". [Change a zone](#change-a-zone)
says what each one does to the members.

### Change the member names or the limit

1. Click "Edit" beside the title "Members". The panel "Member names and limit of
   catalog.partner.example" opens.
2. Change "Member names", one name on each line, or "Most members". The fields take the same values as
   in [Add a zone](#add-a-zone). If you leave "Most members" empty, the limit is 50.
3. Click "Review". The panel shows the old and the new value of each setting that changes, and the
   answer of the server to a check of the change, as in [Transfers and NOTIFY](#transfers-and-notify).
4. Click "Save changes".

The review also says in yellow-brown what the change does to the members of now:

- The new names leave out some members. If the catalog then stays within its limit, its next sync
  deletes them: the server stops answering for each one and deletes its files. The line gives their
  count, from the members of now. The server decides at the sync. A sync that would end over the limit
  with more members than now changes nothing, so it deletes none of them either.
- The new names leave out at least 3 members, and more than half of them. The sync then waits until
  somebody releases it ([Release a change that waits](#release-a-change-that-waits)).
- The limit is lower than the count of the members that stay. The limit deletes no member. While the
  catalog is over the limit, a sync that would give it more members than it has changes nothing.
- One line of the names is a dot. The catalog then takes every name that no zone and no forward of
  this server covers.

This server can answer some zones itself, such as `10.in-addr.arpa` for a private address range and
`home.arpa`. To keep a member in such a zone, write the name of the member or of that zone in "Member
names". A dot, or a name above the zone, does not keep it. A member above such a zone always goes. That
is the same with `local_zones = false` in `server.toml`. The review counts these members too, and a line
names one such zone.

### Release a change that waits

A person who can change the settings sees the button "Release change" in the row "Change that waits". Click it.
The question "Release the change of catalog.partner.example?" gives the counts of the change: how
many members it adds, removes and changes, and how many there are now. The server gives no names. If
the change removes members, the server stops answering for each of them and deletes its files. A
member with a new label counts as removed and as added: it answers again when its new copy loads.

Click "Release change" to go on. The server applies the change at once. The toast says what it did,
such as "Change of catalog.partner.example released: 0 added, 12 removed, 1 changed", with "Show in
Audit".

- If another change waits by then, the server releases nothing. The question stays, says so and shows
  the new counts. Click "Release change" again only if you want that change.
- If no change waits any more, the question closes and a toast says so.
- If the server refuses the release, such as when the syncs of the day are used up, its words show in
  the question. Try again later.
- If the server does not say whether it released the change, the question stays and says so. Read
  "Last sync" on the page. If the change still waits, click "Release change" again. The server never
  releases it twice.

On the server, `tadoru zone catalog release <zone-id>` does the same
([Catalog zones](../server/zones.md#catalog-zones)).

## A local root

A local root is a copy of the root zone, the zone at the top of DNS. The server copies it from the
servers that offer it, and the resolver reads the copy in place of the root servers. So the root
servers do not see the names that your network asks for. When the copy is not in use, the resolver
asks the root servers, as it does with no local root. "Add zone" makes a local root
([Add a zone](#add-a-zone)). The server manual says more, in
[A local copy of the root](../server/zones.md#a-local-copy-of-the-root).

The name of a local root is ".". Its page shows the header, such as "Local root. In use. Serial 2026121801. 22541 records.", and the gray line "A copy of the root zone. The resolver reads it in
place of the root servers, and asks the root servers while the copy is not in use. Its records do
not show here." The page has "Read again" alone. It does not read the records, which no route of the
server gives, and it has no download, no menu and no "Change kind".

The state of a local root, in the table and in the header, says whether the resolver reads the copy:

- "In use" in green: the resolver reads the copy now.
- "Off" in gray: `zone.toml` turns the zone off.
- "Idle: the resolver forwards" in gray: the resolver sends its questions to upstream servers, so
  it does not ask the root.
- "Idle: the resolver does not check DNSSEC" in gray: the resolver reads a copy only when it checks
  each answer by DNSSEC.
- "Waiting for the refresh task" in yellow-brown: a change made the zone a moment ago, and the
  refresh task does not follow it yet.
- "No copy yet" in yellow-brown: no copy loaded yet.
- "Copy expired" in yellow-brown: the copy passed its deadline or the end of its signatures.
- "Copy withdrawn" in yellow-brown: an answer of the copy failed its DNSSEC check, so the resolver
  stopped reading it until a new copy loads.
- "No trust anchor" in yellow-brown: the resolver holds no key of the root, so it cannot check the copy.
- "Clock not trusted" in yellow-brown: the server does not trust its clock, so an old copy could
  look current.
- "Not in use", or another word, in yellow-brown: the server gave no reason, or a reason that this
  console does not know.

When the copy is out of use for more than 15 minutes for a fault, the status icon of the overview
says "The resolver does not use its local copy of the root zone", with the words of the server.

The panel under the header shows where the copy comes from, and how the last try to copy it went.
Each role sees the same panel, and nobody can change it there. It shows these rows:

- "Sources": "The built-in list: 16 addresses of 8 servers that offer the root zone to anybody", or
  "The addresses that you list", for the `primaries` of `zone.toml`. Another word, in yellow-brown,
  comes from a newer server.
- "Addresses": the address of each source, with its port.
- "Serial in the resolver": the serial of the copy that the resolver reads, or of the copy that it
  withdrew. With neither, it is the serial of the copy that the server holds. With no copy, the row
  says "No copy yet". The header gives the serial of the copy that the server holds, so the two
  serials can differ.
- "Withdrawn": the date and time when the resolver withdrew the copy, and under it the words of
  the server. They name the set of the root that failed and why. The row is there only after a
  withdraw, until a new copy loads.
- "Last try": the date and time when the last try to copy the root zone ended, and how it ended.
  "New copy loaded" and "Copy is current" show in green, and "Failed" in red. Under it are the words
  of the server, such as the source that answered or why each source failed. Before the first try
  after a start of the server, the row says "Not yet in this run of the server".
- "Refresh runs": a try runs now. Click "Read again" a moment later for its result.

The server keeps the tries in memory, so after a restart they start again. A local root that is off
or idle, and one that waits for the refresh task, has no tries, so these two rows are not there.

## Transfers and NOTIFY

A zone transfer copies the whole zone to a secondary server, which then answers for it too. NOTIFY is a
short message that tells a secondary server that the zone changed, so that it asks for the new version at
once. Click the title of the panel to read both meanings. Each person who can view the zone reads the
panel. A person who can change the settings changes both with "Edit" ([Change the transfers of a
zone](#change-the-transfers-of-a-zone)). On the server, they are in the file `zones/<zone-id>/zone.toml`
of the [config root](../server/glossary.md#config-root), the directory that holds the settings files of
the server.

A primary zone has the panel in its tab "Settings", and a catalog zone beside its members. A
secondary zone has it under the panel of its copy, and a secondary catalog beside its members,
because they can pass their copy on to other secondary servers. A secondary catalog also shows the two lines of a catalog
under the rows: the ochre line when no secondary can read it, and the line of its `query_from`
([A catalog zone](#a-catalog-zone)). With no `query_from`, it answers only this host, as a catalog
does. A member of a secondary catalog has no panel: a rule that its own `zone.toml` does not write
comes from its catalog, not from the DNS page.

A line of the box "Not removed" on the [Shared keys](shared-keys.md#remove-a-key) page opens the
page of a zone at this panel. The page scrolls to the panel, gives it the focus and marks it for a
moment.

The panel has four rows. Each of the first two rows starts with where its value comes from:

- "Who can transfer":
  - "The rules of the DNS settings": the zone takes the rules of "Who can transfer the zones" on
    the DNS page. Each rule shows under it, such as "From 192.0.2.53, 2001:db8::53", "Signed with
    the key xfr.example.com", or "From 198.51.100.0/28, signed with the key xfr.example.com". If
    the DNS page has no rule, the row says "Nobody".
  - "Nobody": the zone has its own empty list of rules, so no secondary server can transfer it,
    whatever the DNS page says.
  - "Only these rules": the zone names its own rules, one on each line under it, in place of those
    of the DNS page. A rule with a key says so, such as "Signed with the key xfr.example.com": a
    transfer must be signed with that key, from any address unless the rule names networks too. A
    rule with pins says "With a client certificate of the pin" and the pin. A rule with "Only over
    TLS or QUIC" turned on ends with "only over TLS or QUIC". A rule with pins takes TLS or QUIC
    alone too.
- "Servers to notify":
  - "The list of the DNS settings": the zone tells the servers of "Servers to notify" on the DNS
    page. Each server shows under it, such as `192.0.2.53:53`. If that list is empty, the row
    says "Nobody".
  - "Nobody": the zone tells no secondary server, whatever the DNS page says.
  - "Only these servers": the zone tells its own servers, one on each line under it.
- "Last serial served": the last serial that a zone of this name served, such as 2026102104, also an
  earlier zone of the same name. The zone never serves a serial below it, because a secondary server
  takes a new copy only when the serial is higher. A secondary server is up to date when it holds
  the serial in the header of the page.
- "First serial": the serial where the history of this name starts, also for an earlier zone of the
  same name. Every serial of the zone stays less than 2^31 (2147483648) ahead of it, because a
  secondary server cannot compare two serials further apart. Few zones ever reach it: with the
  scheme `unixtime` from the first serial on, it takes about 68 years. At that point the zone stops,
  until a command on the server starts a new history.

Click the label of a serial row to read what it means. The server keeps both serials in its serial
witness, the record of the serials that each zone served, so that a serial never goes back. If the
witness has no serials for the zone, such as a zone that never served, both rows show a dash. The
last serial served can be ahead of the serial in the header while the server serves a new serial,
and for as long as the zone is stopped. Both rows can also lag for a moment behind a change that
the server is still writing, because the server copies its record after each write. Click "Read
again" to read them again.

A row that takes the value of the DNS page has the link "DNS settings" under it. The link opens
the "Zones" tab of the DNS page. While the page reads the DNS settings, the row shows a gray line.
An account that cannot see
them reads "This account cannot see this list.". If the read fails, the row says "The DNS settings did not load." Click "Try again" under it. If a
later read fails, the row keeps the values of the read before, and shows the same line under them.
"Read again" in the header reads the DNS settings again too.

A line under the rows says when the server does not transfer the zone:

- "The zone is off. It transfers to nobody and sends no NOTIFY."
- "The zone is stopped. A transfer gets SERVFAIL, the answer that says that the server failed,
  and the zone sends no NOTIFY."
- "The zone serves no copy, so a transfer fails until it serves one.": a secondary zone with no
  copy yet, or whose copy expired.
- "This zone holds ANAME records. No transfer carries them, so the server refuses every transfer
  of it and sends no NOTIFY."

The first one that is true shows. A server that does not know a row gives no row, and a server
that knows none of the four rows gives no panel. If the console cannot read what the server knows, it shows
no panel. On a phone, each row has two lines: the label, then the value.

### Change the transfers of a zone

A person who can change the settings clicks "Edit" beside the title of the panel. The panel "Transfers and
NOTIFY of home.arpa" opens at the right side of the page. On a phone, it rises from the bottom.
A frozen zone has no "Edit", because the server does not change a frozen zone. The panel says
"Thaw the zone first." in its place. Another person gets neither. A zone that is off keeps "Edit".

Each setting is a group of three choices. The Tab key moves to a group, and the arrow keys move
between its choices. The form opens with the choices that the zone has now.

- "Who can transfer this zone": "The rules of the DNS settings", "Nobody" or "Only these rules".
  Under "Only these rules", each rule has "Networks": one address or network on each line, such
  as `192.0.2.53` or `198.51.100.0/28`. It also has "Keys": the names of the shared keys that sign
  a transfer, one on each line, such as `xfr.example.com`. The Shared keys page lists the keys of
  the server. It also has "Client certificate pins": one pin on each line. A pin is the SHA-256 of
  the public key of the certificate that a secondary server shows over TLS or QUIC, in base64,
  such as `mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8=`. [Zone transfers over TLS and
  QUIC](../server/zones.md#zone-transfers-over-tls-and-quic) shows how to print the pin of a
  certificate. A rule needs networks, keys, pins, or more than one. A transfer must match each
  condition that the rule names. With keys or pins and no network, a transfer can come from any
  address. A rule with pins takes transfers over TLS or QUIC alone. The switch "Only over TLS or
  QUIC" asks for DNS over TLS with TLS 1.3, or DNS over QUIC, for a rule of networks or keys too.
  The node needs "DNS over TLS addresses" or "DNS over QUIC addresses" on the page This node, and
  a certificate. The switch alone is no rule. "Remove rule" takes a rule out, and "Add a rule"
  adds one, up to the limit of the server. A rule that has other conditions says "This rule has
  more conditions, which the console does not show." The save keeps those conditions.
- "Servers to notify": "The list of the DNS settings", "Nobody" or "Only these servers". Under
  "Only these servers", "Servers" takes one server on each line, such as `192.0.2.53` or
  `[2001:db8::53]:5300`. Without a port, the server uses port 53.

A switch to another choice keeps what you typed until the panel closes. The save sends only the
choice that shows. "Review" is off while the form holds no change. Click "Review". The panel
first looks for a rule with no network, no key and no pin, "Only these rules" with no rule, "Only
these servers" with no server, and a count over the limit of the server, such as more than 8 keys
or 8 pins in a rule. Each problem shows under its field. The server checks the form of each
address, network, key name and pin.

The review takes the place of the form. It lists each setting that you changed, with its "Old
value" and its "New value". Where the setting is a list, the rows "Added" and "Removed" name each entry
that the save brings and each one that it takes out. "Back" returns to the form with what you typed.
"Cancel" stays in the review.

The server checks the change at once, and saves nothing. The answer shows above the list, with the
words of [The check before the save](settings.md#the-check-before-the-save) of the settings:

- The server accepts the change. If it warns of something in this zone, such as a rule that holds
  every address of IPv4, a line gives the count, and "Warnings of the server" lists the warnings
  under the changes.
- The server refuses the change. Its words show under the setting, or above the list if they name no
  setting of the form. "Back" moves them to the field, and the focus goes there.
- Another change came first. The form comes back and says so, as after a save.
- The server did not finish the check, or the check failed. The cause shows above the list.

No answer of the check stops "Save changes". Click "Save changes":

- The save works. The panel closes with the toast "Transfers of home.arpa saved as [revision](../server/glossary.md#revision)
  45", with "Show in Audit".
- Another change came first. The form stays and says "Another change came first. The review now
  compares your values with revision 46." A setting that you did not change takes the value of
  the other change. A setting that you changed keeps your value, and the review shows the value
  of the other change as its old value. For a list, read "Added" and "Removed" again. For example, a
  rule that the other change took out shows under "Added" if your list still has it. The next
  "Save changes" then writes your value over the other change. Nothing writes over it before the check
  or the save says that it came first, also where the page read the other change before your click.
- The zone is frozen. The panel closes with the toast "Thaw the zone first." The line "Thaw the
  zone first." takes the place of "Edit", and the focus goes to it.
- The zone is gone. The toast says "home.arpa is gone. Another change removed it.", and the page
  goes back to the list.
- The server refuses a value. The form comes back, with the words of the server under the
  "Networks", the "Keys" or the "Client certificate pins" of the rule, under "Servers", or above
  the fields.
- The server does not say whether it saved. The review stays and says so. Click "Save changes"
  again to ask: it sends the same change again, and the server gives its first answer. The same
  change cannot apply twice. If something stops the next try, such as a right that you lost, the words
  of the server show under that line. If it did not land and another change came since, the server refuses it,
  and the form says that another change came first.

"Cancel" and the other ways to close work as in "Add zone": with a change, the first one turns
"Cancel" into "Discard changes". While the save sends, nothing closes the panel. When the panel
closes, the focus goes back to "Edit".

## Dynamic updates

A dynamic update is a DNS message that adds or removes records of a zone. A DHCP server sends one, for
example, to register the name of a laptop. The panel "Dynamic updates" of a primary zone shows who can
send one. Each person who can view the zone reads the panel. Other kinds of zone have no such panel. On
the server, the rules are `[[update.allow]]` in the file `zones/<zone-id>/zone.toml`.

The panel has one block for each rule. The server takes an update where one rule matches the sender
in every condition, and where rules that match the sender cover each record of the update:

- "Who can update": the networks of the sender, the shared key that signs the update, or both. A
  rule with a key and no network says "from any address", because the key alone proves the sender.
  In each case, the address of the sender must also be in `query_from` of the zone, the networks that
  can ask it. A sender outside them gets REFUSED, whatever its key. By default, `query_from` holds
  private networks only.
- "Names": the names that the sender can change. `*.dhcp.home.arpa` covers every name under
  `dhcp.home.arpa`, and not that name itself.
- "Types": the types of record that the sender can change, or "Every type". Only a rule with a key
  can change the SOA record and the name servers of the zone itself. Such a rule says so in a gray
  line. Give its key to an administrator alone.
- "Over UDP": whether the rule takes an update over UDP. A sender can forge its address over UDP, so
  a rule with no key takes UDP only where the file says so. A rule with a key takes UDP unless the
  file says no.

A zone with no rule says "This zone takes no updates." If the server did not read the rules, the
panel says so in red. It does not mean that the zone takes no updates. Click "Read again", and read
the log of the server if the line stays. A rule that says "This rule has more parts, which the
console does not show." comes from a server that is newer than the console, and so does a panel that
says "The update settings of this zone have more parts". Where such a rule
names no network and no key, "Who can update" says that the console cannot tell. "Aging" says the same
if the server gave no aging that the console knows. Read the file on the server then.

"Aging" is for the removal of old records that updates added. It is "On" where the file of the zone
has the table `[update.aging]`. Two times then show, as the file writes them, such as `36h`, or
"7 days, the default of the server":

- "No-refresh interval": how long after a refresh a further refresh of the record changes nothing.
- "Refresh interval": how long after that a record that nobody refreshed stays.

This version of the server checks these times and does not use them yet: it gives no record a time and
removes none.

### Change who can update a zone

A person who can change the settings clicks "Edit" beside the title of the panel. The panel "Dynamic updates of
home.arpa" opens. A frozen zone has no "Edit". The panel says "Thaw the zone first." in its place. Another person gets neither. If the server did not read the rules, or they have parts that the console does
not know, there is no "Edit" either, and a line says so. Change `zone.toml` on the server then.

The form has one group for each rule. "Add a rule" adds one, and "Remove rule" takes one out. A new
rule has no choice made, so it lets nobody in until you pick. Each rule has:

- "Who can update": "These networks", "These keys", or "These networks, signed with these keys". A
  sender must meet each part of the choice. Write one network or the name of one shared key on each
  line. The Shared keys page lists the keys of the server.
- "Names": one name on each line, such as `laptop.home.arpa` or `*.dhcp.home.arpa`.
- "Types": "Only these types", with one type on each line, or "Every type".
- "Take updates over UDP". If you take the keys out of a rule, the switch goes off and a line says so,
  because a sender can forge its address over UDP. If you pick keys again, the switch goes back to what
  it was.

If a rule has a part that the console does not know, its group has no fields. Keep the rule as it is,
or remove it. The save changes no part of a rule that you keep.

"Remove old records that updates added" turns the aging on, with its two times. Write a time as the
file does, such as `7d` or `36h`. One of the two can stay empty. The server then takes 7 days for it.
If you remove the last rule, the aging goes with it.

Click "Review". A problem, such as a rule with no name, shows under its field. The review lists every
rule that the zone has after the save, each with "New", "Changed", "Not changed" or "Removed", so you
see who can change the zone. If a rule gets another number, its title says both, such as "Rule 1, was
rule 2". Read the lines in yellow-brown before you save:

- If the server writes the rules of the zone again, comments inside a rule in `zone.toml` are lost. It
  does so where a rule changes what it lets in. A change of the aging alone keeps them.
- After the first rule of a zone, the server refuses an edit of `records.zone` by hand until you
  freeze the zone.
- A new or changed rule can let more senders in, or let them change more. The line says what: the key
  alone or the address alone is enough, a sender can forge its address, or the sender can change every
  type, the SOA record or the name servers of the zone.
- "New in this rule" lists each value that a changed rule has and the old rule did not have: each
  network, key, name and type, and updates over UDP. The console does not compare ranges. For example, it
  lists `10.0.0.0/8` in place of `10.0.0.2`, and it does not say that the new network is wider. Compare
  the old and the new rule.

The server checks the change at once, as in
[Change the transfers of a zone](#change-the-transfers-of-a-zone). It warns, for example, of a key that
it does not hold. Such a key lets nobody in. "Save changes" is off until the server answers the check, or
until the check fails or takes too long. If the server refuses the change, the form comes back with the
words of the server at the field. Click "Save changes". The toast of a save that works is
"Dynamic updates of home.arpa saved as revision 45". The other answers are those of the transfers,
with these differences. If another change of these rules or of the aging came first, your change cannot
go, because it can bring back a rule that somebody took out. Your text stays on the page, so you can
copy it. Click "Start from the current rules" to go on. If the server did not say whether it saved an
earlier try, the other change can be your own, and the form says so. If somebody freezes the zone while the
panel is open, the panel stays and says "Thaw the zone first.", at the latest after the next check or
save. Nothing can go until the thaw. Your text stays until you close the panel.

## Zone defaults

The panel "Zone defaults" of a primary zone shows what the server does where a record or a change does
not say it. On the server, the settings are in the file `zones/<zone-id>/zone.toml`. Other kinds of
zone have no such panel. The panel has three rows:

- "Default time to live" is the time to live of a record that somebody adds without one, where the
  zone has no record of that name and type yet. A record that joins others of its name and type takes
  theirs. The time to live, or lifetime, is how long other servers keep a copy of a record. The
  setting is `default_ttl`. The records that the zone already has keep theirs.
- "Lifetime of the NS records" is the lifetime of a new set of NS records. An NS record names a name
  server of a zone: a server that answers for the names of the zone. The setting is `ns_ttl`.
- "Serial number scheme" is how the server changes the serial number of the zone at each change:
  `increment`, `unixtime` or `date` ([Add a zone](#add-a-zone) says what each one does). The setting
  is `serial`.

The lifetime of the NS records acts on the NS records that you add without a lifetime at a name that
has no NS records yet, such as a delegation to a child zone. A new NS record beside the NS records of
its name takes their lifetime. That is true for the name of the zone itself too. The NS records that
the zone already has keep their lifetimes.

Each row has two lines:

- The value of the zone, such as "3600 seconds" or `date`, or "Not set".
- "In force" is the value that the server uses now. "From this zone" means that the zone sets it.
  "From the DNS settings" means that the zone inherits it from "Zone defaults" of the DNS page. For
  the NS records, "from the DNS settings or the default time to live of the zone" names two places:
  the server takes "Lifetime of the NS records" of the DNS page. If that is not set, it takes the
  default time to live of the zone, or else "Default time to live" of the DNS page.

While the zone inherits a value, the link "DNS settings" opens the "Zones" tab of the DNS page. Click
a label to read what the setting does.

### Change the zone defaults

A person who can change the settings clicks "Edit" beside the title of the panel. The panel "Zone defaults of
home.arpa" opens. A frozen zone has no "Edit". The panel says "Thaw the zone first." in its place. Another person gets neither.

1. Type a lifetime in seconds, such as `86400` for one day. The range of the server shows under the
   help.
2. To let the zone inherit a lifetime again, click "Use the inherited value". The field then says
   "Not set", and the line "The save takes this setting out, so the zone inherits the value."
   shows.
3. Pick a "Serial number scheme". "The scheme of the DNS settings" lets the zone inherit it again.
4. Click "Review". If a text is not a whole number, or is outside the range, the problem shows
   under its field.
5. The review shows the "Old value" and the "New value" of each setting that you changed. Click "Save
   changes".

If the zone gets another serial number scheme than the one in force, the review says in yellow-brown
what that does. It also says so where the zone inherits the scheme again and the console could not read
the scheme of the DNS settings. Read it before you save, because nobody can undo a jump of the serial:

- The save does not move the serial. The next change of the zone uses the new scheme.
- If the new scheme gives a higher number, the serial jumps to it. A serial never goes back. For
  example, a zone at serial 45 that goes from `increment` to `date` jumps to a number such as
  `2026122300`.
- If the serial is already higher, each change adds one. For example, a zone that goes from `date` to
  `unixtime` adds one at each change for years, because its serial is above the number of the time.
- Every serial of the zone stays less than 2^31 (2147483648) ahead of its "First serial"
  ([Transfers and NOTIFY](#transfers-and-notify)). A jump to `date` or `unixtime` can use most of that
  room. At its end, the zone stops until a command on the server starts a new history.

The answers of the save are those of
[Change the transfers of a zone](#change-the-transfers-of-a-zone). The toast of a save that works is
"Zone defaults of home.arpa saved as revision 45". If the server refuses a value, its words show
under the field of the setting, or above the fields.

## Expiry times

The panel "Expiry times" of a primary zone says whether the records of the zone can have an expiry
time. With "On", the server removes each record of the zone at its expiry time, and the record
dialogs show the field "Expiry time" ([Change the records](#change-the-records)). With "Off", no
record of the zone has an expiry time, and the text `;expires=` in the zone file is only a comment.
On the server, the setting is `record_expiry` in the file `zones/<zone-id>/zone.toml`. Click the
label to read what the setting does. Other kinds of zone have no such panel.

### Turn expiry times on or off

A person who can change the settings clicks "Edit" beside the title of the panel. The panel "Expiry times of
home.arpa" opens. A frozen zone has no "Edit". The panel says "Thaw the zone first." in its place.
Another person gets neither.

1. Turn the switch "Expiry times" on or off.
2. Click "Review". The review shows the "Old value" and the "New value".
3. Click "Save changes".

The answers of the save are those of
[Change the transfers of a zone](#change-the-transfers-of-a-zone). The toast of a save that works is
"Expiry times of home.arpa saved as revision 45". The server refuses two changes, and the panel
names them under the switch. The words of the server under them name the records.

- A turn on, where a record of the zone has an expiry time that has passed. Such a record would
  leave the zone at once. With expiry times off, the record dialogs have no "Expiry time", and
  "Comment" takes no word that starts with `;expires=`. So remove the record, or give its mark
  `;expires=` a later time in a zone file, with "Replace records from a file"
  ([Change a zone](#change-a-zone)). Then turn expiry times on. The zone file and the changes that
  the server keeps both count.
- A turn off, where a record of the zone still has an expiry time. Clear the expiry time of each
  such record, then turn expiry times off. This way, no old expiry time comes back when you turn
  expiry times on again.

The server also refuses a turn on while it does not trust the clock of this machine, or while the
zone is stopped. Each refusal of the setting shows under the switch, with the words of the server
for these. A refusal of another setting, such as the NS records of the apex, shows above the
switch, and so does a refusal that the server gives again for a save that it already took.

## Signing

DNSSEC puts a signature on each answer of a zone. The signature proves to a resolver that the answer is
real and that nobody changed it on the way. This server signs a primary zone by itself, with a key that
stays on the server. A secondary zone and a catalog zone have no tab "Signing", because this server does
not sign them.

No release can sign zones yet, so the tab is not there. This section says what it shows on a server that
can.

The page reads the signing when you open the tab, and on "Read again". Each account that can view the zone
sees the whole tab. "Sign zone" and "Stop signing" need the right `modify` on `zones`. Only an administrator has
"Decide" and "Stop now".

The first line is the state:

| State                            | What it means                                                                                |
| -------------------------------- | -------------------------------------------------------------------------------------------- |
| "This zone is not signed"        | The zone answers with no signatures                                                          |
| "Not signed, with a key"         | A key is in place, and the zone asks for no signature                                        |
| "Waits for its first signatures" | The zone asks for signatures and has none yet, so it gives no answer. The next line says why |
| "Turned off"                     | Somebody turned the zone off, so it gives no answer                                          |
| "Signed"                         | The zone answers with signatures. The next line says when the first one ends                 |
| "Held"                           | The server does not know which key the parent zone names, so the name gives no answer        |
| "Stopped"                        | The zone gives no answer. The next line says why                                             |

The server makes new signatures before the first one ends. If its last try failed, a line in yellow-brown
says why, and the server tries again by itself. If the first signature ended, the line is red: a resolver
that checks signatures then refuses the answers. If the server cannot read the key file of the zone, a line
says so.

An administrator decides about a held name with "Decide", which
[Decide about a held name](#decide-about-a-held-name) describes. If the held zone is turned off, the line says
"Turn on the zone first." for each account.

"Clients see 2026122501. Your records have 2026122500." gives two serials. The signed zone has a serial of
its own. It also grows when the server makes new signatures and no record changed.

A warning is a line in yellow-brown that says what to do. For example, a backup needs a passphrase once the
server has a key of a zone, and an EXPIRE of the SOA record can be too long for the signatures.

### Sign a zone

"Sign zone" is there for a zone that is not signed, for one that has a key and asks for no signature, and for
one that waits for its first signatures. If the zone is frozen or turned off, a line says what comes first. The
button is not there where the server refuses each start: for a zone that the server stopped, and for a key file
that it cannot use. Correct what the line under the state says first.

1. Click "Sign zone". The form says what happens.
2. To change a setting, open "Advanced". The form starts with the values of `zone.toml`, or with the defaults.
3. Read "Before you go on". If the parent zone has a DS record for the name already, do not make a new key.
4. Click "Sign zone" in the form.

| Setting                            | What it does                                                                                                                                          |
| ---------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| "Algorithm"                        | The kind of the key. Each resolver knows ECDSA P-256, the default. The server makes no RSA key, so an RSA key comes from `tadoru zone signing import` |
| "Proof that a name does not exist" | With NSEC, the default, anybody can list the names of the zone. NSEC3 makes that harder, and the answers get larger                                   |
| "Days that a signature lasts"      | From 14 to 90, and 30 is the default. The server makes new signatures before they end                                                                 |

The first two cannot change while the zone is signed.

If all of it worked, a message says "Signed" with the name of the zone, and the form closes. In every other case
the form stays open and says what happened:

- The server refuses the change: the form shows its words. Nothing changed.
- "It is not known yet if the change came.": click "Sign zone" again. The console sends the same request, and it
  cannot apply twice. The fields are off until the server gives an answer. If you close the form, it opens again
  in this state. If you leave the page of the zone, the console asks first, because it then forgets the request.
- "The server did not do all of this.": the line under it has the reason. The key can be in place with no
  signature, so look at the state of the tab.

If the signing of the name ended before, the parent zone or a cache can still have a DS record of an old key.
Resolvers that check signatures then refuse the zone with its new key. The form lists each earlier end, and an
administrator has to answer. Look at each server of the parent zone. Select the box only when none of them has
an old DS record, and 7 days went by since the last one dropped it. If the TTL of that record and 3 days are
longer, wait that time. The server cannot see what a cache still has, so it cannot make sure of this for you. If
the list changes, the box is off again. Another account sees the list and no box.

### Make a new key

The form has the switch "Make a new key" for an administrator, where a key is in place and the zone asks for no
signature, or where the key file is damaged. No other account has it. A damaged file stops "Sign zone", so
another account reads that an administrator can put the file back or make a new key.

If the key file is damaged, first look for a backup of it. A good copy is the safer way where the parent zone
names that key. If you have none, turn on "Make a new key". Until then, "Sign zone" is off in the form.

The old key file stays on the server under another name, such as `keys.retired-1.toml` or `keys.toml.damaged-1`.
After the change, the form shows that name once. No backup has that file. If the parent zone names its key, copy
the file to a safe place yourself.

If the form says that it is not known if the change came, "Sign zone" sends the same request again and makes no
second key. After an answer that says what happened, the switch is off, because the new key can be in place
already.

A signed zone has no such switch, because a new key there is a change of its key. With a damaged file, put the
file back before the signatures end. A stopped zone that was signed before has no switch either: the parent zone
can still name its key, so put the file back. A held name takes a new key with `tadoru zone signing on <zone-id> --new-key`
on the server. [Signed zones](../server/signing.md) describes it.

### Stop signing

"Stop signing" is there for a signed zone. Its steps have an order, because a resolver that still has the DS
record refuses a zone with no signatures:

1. Delete the DS record at the parent zone. If a resolver has the key of the zone as a trust anchor, remove it
   there too. The tab goes on to show the record until the signing ends, so tell each person who manages the
   zone not to add it again. A line says what the parent zone had at the last look of the server.
2. Wait. The server looks at the parent zone at least once a day, and each hour after it sees that the record is
   gone. "The wait is at 2 of 7 days." says how far it is. The wait is longer where the server does not know the
   TTL of the record, or where that TTL is long. "Read again" asks the server.
3. When the wait is over, a box and the red "Stop signing" show. Look at the parent zone once more. Select the
   box only if it has no DS record and nobody added one today. Then click "Stop signing".

The last step is there only after the whole wait. The second step says what the server knows:

| What the page says                                       | What to do                                                                 |
| -------------------------------------------------------- | -------------------------------------------------------------------------- |
| The server did not see yet that the DS record is gone    | Make sure that you deleted it, and wait for the next look                  |
| The last look did not show that the record is gone       | Correct the server of the parent zone that does not answer                 |
| The server saw a DS record again                         | Delete that record too. The wait starts again                              |
| The last look at the parent zone is too old or not clear | Do the last step. If the server refuses, try once more in about 10 minutes |
| The server does not trust its clock                      | Correct the date of the machine, then run `tadoru zone clock resume` there |
| The server cannot say how far the wait is                | Read the log of the server                                                 |
| The server does not say now how far the wait is          | Click "Read again" in a moment. A change of the signing can be open        |
| Thaw the zone first                                      | Thaw it, then click "Read again"                                           |

The box is off each time that the form opens and after each new read. The server judges the stop again. If it
refuses, the form shows its words, and the zone stays signed. After the wait, the server looks at the parent zone
only once a day. A last look can be 1 hour old at most, so the first "Stop signing" often gets a refusal. The
server then looks again at once. Click "Read again" about 10 minutes later, select the box, and click "Stop
signing" once more. If "Read again" fails, the box and the button are off until it works. After a success, a
message says "Stopped the signing of" with the name of the zone, and the tab says "This zone is not signed". The
key file stays on the server under another name.

For a name of local use, such as one below `home.arpa`, the server cannot see a trust anchor. Where a forwarder
or a stub zone covers the parent zone, the server cannot see a DS record. It counts no wait for the two, so the
form has no box. It says what to remove and how long to wait by hand. After that, an administrator clicks "Stop
now" in the last step, and the form of [Decide about a held name](#decide-about-a-held-name) opens. If they use
it earlier, each resolver that still has the DS record or the trust anchor refuses the zone.
[Signed zones](../server/signing.md) describes both.

For every other name, an administrator has the link "Stop now, without the wait". The server does not make sure
that the DS record is gone then, so the wait of "Stop signing" is the safe way.

### Decide about a held name

A held name gives no answer, because the server does not know which key the parent zone names. An administrator
says what happens to it. "Decide" is on the tab of a zone that is held or stopped, and in the box
[Held names](#held-names) for a name with no zone. A zone that is turned off has no "Decide": turn it on first.
A wrong decision makes the name fail for each resolver that checks signatures, so look at the parent zone first.

1. Click "Decide". The form shows what stands at the name. It changes nothing.
2. Compare the DS records in the form with the ones at the parent zone.
3. Choose what happens to the name. Under each way, the server says what the risk is.
4. Type the name, then click the red button.

| The way                                      | When to choose it                                                                                               |
| -------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| "Answer again, signed with the key in place" | The parent zone has a DS record of this key, or no DS record at all                                             |
| "Answer with no signature"                   | The DS record is gone from the parent zone and from each cache, and no resolver has a trust anchor for the name |
| "Delete the zone with its files"             | The same, for a signed zone whose records do not read. The records of the zone go too                           |

A way that the server does not offer now is gray, with its reason. After the second and the third way, an
administrator has to say that the old DS records are gone before somebody signs the name again.

What the form shows is good for one decision and for 30 minutes. If something changed since then, the server does
nothing. The form then says so and shows what stands now, and you choose again.

If all of it worked, a message says what was done, and the form closes. If the form says "It is not known yet if
this was done", click the red button again. The console sends the same decision, and the server does not act twice.
You cannot change the choice or the name until the server gives an answer. If you close the form, the page keeps a
red line with "Decide", which opens the form in this state. If you leave the page, the console asks first, because
it then forgets the decision. It asks while a decision is on its way too. The [Audit](audit.md) page says what
became of it.

If the form says "An earlier try of this decision can have worked", the server refused the second try and did not say
what became of the first one. Look at the Audit page and at what stands now before you choose again.

The form gives a name no new key. That stays a command on the server, which the end of
[Make a new key](#make-a-new-key) names.

### The DS record

The DS record is the record with which the parent zone names your key. With it, a resolver that checks signatures
knows that your zone is signed. If the record goes to the parent zone too early, such a resolver refuses the
zone. So wait until the page says "Add the DS record at the parent zone".

Until then, the title is "Do not add the DS record yet", and the line under it says why:

| What the page says                                     | What to do                                                        |
| ------------------------------------------------------ | ----------------------------------------------------------------- |
| Old answers must leave each cache first                | Wait. "The wait is at 2 of 7 days" says how far it is             |
| The server did not look at the servers of the zone yet | Wait for the first look, then click "Read again"                  |
| The zone is not signed yet                             | Sign the zone first                                               |
| A server of the zone does not show the signatures yet  | Correct the servers in the list. The wait stands still until then |
| The server does not know each name server              | Look at the name servers that the parent zone names               |
| A forwarder or a stub zone covers the parent zone      | Nothing for a private name. The server cannot ask such a parent   |
| The zone gives no signed answer now                    | Correct the state of the zone first                               |
| The key file is not the one that signed the zone last  | Put that key file back                                            |
| The wait for this key did not begin yet                | Wait                                                              |
| The server cannot read how far the record is           | Read the log of the server                                        |

While a key changes, its DS record is not here. [The key changes](#the-key-changes) says what the parent zone needs.
While the key that signs the records changes, the DS record of the other key can still wait. It stays here then, and
its reason says that it waits until that change ends.

If you added the record already, leave it there, whatever the reason is. Another reason comes from a newer server,
and the record must wait then too. This does not hold while somebody stops the signing of the zone. Then follow the
steps of [Stop signing](#stop-signing), which delete the record.

The list has each server that did not confirm the signatures at the last look, the worst first. "Named by" says
where the server found it, and "Answer" says what is wrong. Lines under the list say what the list leaves out:
more servers, or servers that your account cannot see. If the look did not judge each server, a server in the
list can be healthy.

"Compare with the parent zone" opens the record, for a person who added it before. It has no "Copy". Where the
server can never end the wait of a private name, it has a box. Select the box to say that no public parent has the
name, that each server of the zone has the signed zone, and that the wait is over since then. Then you get
"Copy". No other wait has a box, because it ends by itself or something needs a correction first. Never give a
parent zone the record of a key that does not sign the zone.

When the record can go to the parent zone, the page shows it in the four parts that most registrars ask for:
"Key tag", "Algorithm", "Digest type" and "Digest". "Copy" takes the whole line. If you lowered a TTL of more
than 4 days right before you signed the zone, wait until that TTL is over.

If the signatures of the zone ended, the page asks for no DS record and has no "Copy", because a resolver that
checks signatures refuses the zone then. First the zone needs new signatures.

A line says what the parent zone had at the last look of the server, which can be a day old:

- It has this record: the title is "The DS record is in place". Nobody has to add anything.
- It has no DS record: add this one. If somebody is stopping the signing, do not add it, and delete one that is
  there. The page says how far the wait before a stop is, and a new DS record starts that wait again.
- It has a DS record of another key, in red: resolvers can refuse the zone. Add this record first, and then
  delete the other one.
- It has the record of another key of this zone: add this one too.
- The server does not know: look at the parent zone yourself.

A private name has no public parent zone. For a name of local use, such as one below `home.arpa`, the title is
"Give the DS record to your resolvers". Give it to each resolver that checks the zone, as a trust anchor, which is
a key that a resolver trusts with no parent zone. If somebody is stopping the signing, do not give it: the steps of
"Stop signing" remove it. The server cannot tell another private name, such as `corp.lan`, from a public one, so
its record stays at "Do not add the DS record yet". Make sure that each server has the signed zone, and wait 7
days. Then open "Compare with the parent zone", select the box, and give the record to your resolvers. [Signed
zones](../server/signing.md) has more about both.

### Change the key

A new key takes the place of an old one, for example because somebody can know the old one. "Change the key" stands
under the table "Keys" of a zone that is signed, while no key changes. A zone with two keys has one button for each:
"Change the key that signs the keys" and "Change the key that signs the records".

If the zone has one key, or for the key that signs the keys, only an administrator has the button, because the parent
zone names that key. For the key that signs the records, each account that can change the zone has it. If the key
cannot change now, a line in the place of the button says why:

- The zone is turned off or frozen.
- The DS record of the zone is not ready. Its section says why, for example because its first wait is not over.
- The zone has an RSA key. This server makes no such key.

If the server cannot read the key file, the tab shows no key and no button. A line at the top says it.

The form says what comes. Click "Change the key" in it, and the server makes a new key beside the old one. Do not
give the new DS record to the parent zone yet. If a resolver has the old key as a trust anchor, give it the new key
before the last step.

If the form says "The change started." with a reason, the change goes on, but the server could not make the first
version with the new key at once. If it says "It is not known yet if this was done.", click "Change the key" again.
This sends the same request, and it never makes a second key. If you close the form instead, the tab reads the zone
again and says that the end is not known. Open the form again to send the same request. When the block "The key
changes" shows, the change started.

### The key changes

A signed zone gets a new key in steps, so that no resolver refuses it on the way. While a key changes, the block "The
key changes" stands above the DS records. Each account that can view the zone sees it. [Choose which key
stays](#choose-which-key-stays) says how to go back to the old key.

The first line names the key that comes and the key that goes. Under it stand the steps. "Now:" is before the
step of now, and "Done:" before each step that the server knows to be done. A step before the present one with no
word is one that the server cannot tell, for example because a server of the parent zone did not answer. If no step
has "Now:", a line under the list says why. For example, the zone is frozen, the last look of the server is too old,
or nobody chose which key stays. While a line says "Do not change the DS records at the parent zone before that",
leave the parent zone as it is.

Then the block says what the step needs:

- A change at the parent zone. If somebody is stopping the signing, follow [Stop signing](#stop-signing) instead.
  Do the numbered parts in their order. In another order, the parent zone can be
  without a good DS record, and each resolver that checks signatures then refuses the zone. Click "Read the steps
  again" right before you change something.
- Time. "The wait for the old key set is at 2 of 7 days" says how far a wait is. A wait stands still until each
  server confirms the step. In a frozen zone, no step comes before the thaw.
- A server. "Who does not confirm this step" has each server with its answer. Correct these servers.

Only a DS record that you add has "Copy". A record that you delete has none, so that nobody adds it by accident.
Before you delete a record, make sure that each server of the parent zone shows the new one. If the server did not
judge each DS record at the parent zone, the page gives no record to delete. It says how to find the records by hand.

The page shows your change after the next look of the server, within an hour. If the server cannot reach the parent
zone, for example because of a firewall, an administrator has to state the change. For a private name, and where a
forwarder or a stub zone covers the parent zone, the server cannot see the change. The time of the DS record that
goes counts only after an administrator states the change. [State what the server cannot
see](#state-what-the-server-cannot-see) says how. For a name of local use, the steps speak of
the trust anchors of your resolvers in place of the parent zone.

If the page says that it does not know an edit, do nothing more at the parent zone. Use a console of the version of
the server first.

The key that signs the records alone changes with no work at the parent zone, so its steps name none.

### State what the server cannot see

A step waits for each server to confirm it. If a server does not answer here, you can look at it yourself and state
what you saw. The console offers this only where the server takes such a statement now:

- "State that it is current" stands in the row of a silent server in "Who does not confirm this step".
- "State what the parent zone has" stands under the changes at the parent zone. For a name of local use, it is "State
  which trust anchors your resolvers have".

The form shows the words of the server. They say what to look at first, and what you say with this statement. Do each
of these looks before you go on. After a wrong statement, a wait can end too early, and then each resolver that checks
signatures refuses the zone. To send the statement, type the name of the zone and click "State this".

An administrator can state each of the two. For the key that signs the records alone, each account that can change the
zone can state that a server is current.

After that, the page says when somebody stated it. The next look of the server says what is still missing. A statement
holds for the present step alone. If a server gives an answer that is against it, the answer counts.

If the form says "The step moved on. Read it again.", click "Show the step of now", read the new words, and type the
name again. If it says "It is not known yet if this was done.", click the same button again. This sends the same
request, and the server never does it twice. If you close the form instead, the tab says that the end is not known.
Open the form again to send the same request.

### Choose which key stays

"Change the key" sets the change to end with the new key. Until the last step, you can choose again under the steps:

- "Go back to the old key" keeps the old key, for example because a server of the zone cannot use the new one. If
  the parent zone has the new DS record already, do not delete it at once. The steps say when.
- "Go on to the new key" is there after you went back, or while nobody chose a key.
- "Start the waits again" is in the menu of the block. Use it if a server of the zone was wrong for some time and
  you do not trust the waits any more. The choice stays as it is, and the question names the key that stays.

Each of the three starts every wait of the step again from zero. What an administrator stated about the step goes too.
An account needs the same right as for "Change the key". For the key that signs the records alone, you can choose only
until the new key signs. After that, start a new change.

The form belongs to the step that you read. If it says "The step moved on. Read it again.", click "Show the step of
now" and read the text again before you click the last button. If it says "It is not known yet if this was done.", click
the same button again. This sends the same request, and the server never does it twice. If you close the form instead,
the tab says that the end is not known. Open the form again to send the same request. If the message then says "The
server kept this choice. The steps show what stands now.", look at the steps, because another person can have chosen
since.

### The keys

The table "Keys" shows each key of the zone:

- "Tag" is the number that names the key.
- "Algorithm" is the kind of the key.
- "Job" says what the key signs: everything, the keys alone, or the records alone.
- "State" says "In use", or "Comes" and "Goes" while a new key takes the place of an old one. A key of a
  zone that is not served signed is "In place", and so is a key while the server cannot read what it knows of
  the signing. A key that is not the one that signed the zone last says "Does not sign".

Click a key to see its DNSKEY record, the public part of the key. Some registrars take this record in place of
the DS record. So the panel has "Copy" only when the
server says that the DS record can go to the parent zone. Before that, do not give the key to the parent
zone. A resolver that checks signatures can then refuse the zone. While the key changes, the panel sends you to the
steps of the change.

If a change holds the zones for a moment, the page reads the signing once more. If the server is still busy,
the tab shows its words and "Try again".

## ANAME records

An ANAME record gives a name the addresses of another name. Only this server reads it. A zone that
has ANAME records shows a table under its records, with one row for each name:

- "Name": the name, relative to the zone. `@` is the zone itself.
- "State": "Fresh" in green, "Stale" and "Pending" in yellow-brown, "Missing" in red. "Stale" means
  that the last lookup failed, and the name answers with the old addresses for up to a day.
  "Missing" means that the name has no addresses to answer with. "Pending" means that the server
  is changing its settings. Another word in yellow-brown is a state that this console does
  not know.
- "Last looked at": the date and time of the last check.
- "Last found": the date and time of the last lookup that worked. It counts from the start of the
  server, or from the last change of the ANAME records of that name.

A dash in either time column means the server has no time. On a phone, each row has two lines: the
name and the state, then the two times with their labels. The table does not scroll sideways.

## The records

The table has one row for each record, in the order of the zone:

- "Name": the name of the record, relative to the zone. `@` is the zone itself, and `ns` is
  `ns.home.arpa` in `home.arpa`. A name outside the zone shows in full.
- "Type": the type of the record, such as `A` or `SOA`. A type with a dotted line under it has
  a short description: tap it, click it, or press Enter on it. "TTL" in the header opens its
  description in the same way. A record of a class other than `IN`
  shows the class too, such as `CH TXT`.
- "TTL": how many seconds a resolver keeps the record, with a short form after it, such as
  `3600 (1h)`.
- "Data": the rest of the record. Long data wraps to more lines. For some types, the data shows
  as named parts:
  - SOA: "Primary name server", "Responsible person", "Serial", "Refresh", "Retry", "Expire" and
    "Minimum". The responsible person shows as an email address, such as
    `hostmaster@home.arpa`. Each time has its short form after it, such as `900 (15m)`.
  - NS: "Name server". MX: "Preference" and "Mail server". SRV: "Priority", "Weight", "Port" and
    "Target". CAA: "Flags", "Tag" and "Value". HINFO: "Hardware" and "Operating system".
  - CNAME, DNAME, PTR and ANAME show the name alone.

  A name in the data shows in full, without its final dot. Other types, and data that does not
  fit its type, show as the server wrote it.

  Under the data, a record with an expiry time shows "Expiry time", in the time of your computer,
  such as `2026-12-01 00:00`. Tap, click or press Enter on the time to see it in UTC, as the zone
  file writes it, such as `2026-12-01T00:00:00Z`. The server removes the record at that time, or
  later while it holds removals, such as for a zone that is frozen or off. A time that has come
  shows "Past its expiry time" after it while the record is still in the zone. [When a record
  leaves](../server/zones.md#when-a-record-leaves) says when the server holds removals. A record with a comment shows "Comment" and its
  words, such as `the NAS in the hall`. A record with neither shows nothing more.

- "Changed": when the record last changed on this server, in the time of your computer, such as
  `2026-12-01 09:30`. Tap, click or press Enter on the time to see it in UTC. The time moves when the
  record is added, gets another TTL, or is turned off or on. New data makes a new record, so the time
  moves then too. The cell is empty where the server does not know the time, such as after a restore.
  [The change times of the server](../server/zones.md#the-time-a-record-last-changed) have more cases. The column shows only
  on a wide screen, of 1536 pixels or more.

A record that is turned off shows in gray, with the word "Off" at the end of its row. On a phone, each record has two lines: the name and the type, then the TTL and the data.
The type, the TTL and the data each have a label. The page does not scroll sideways. The label
"TTL" of each record opens its description, as the header does on a wider screen.

The table shows 25 records at a time. If the zone has more, the pager under the table has "Rows per
page" at the left. At the right, it says where you are, such as "26–50 of 230", with the buttons
"Previous" and "Next". On the first page "Previous" is gray, and on the last page "Next" is gray.
Click "Next" to see the next records. If you scrolled down past the top of the table, the page
scrolls back to it. To see more records at a time, pick 50 or 100 in "Rows per page". The record
at the top of the table stays on the page that shows. The page keeps the choice until you leave the
page.

The server sends at most 1000 records at a time. If the zone has more, the pager says "loaded", such
as "1–25 of 1000 loaded". The button "Load the next 1000 records" then shows under the table. Click
it to add the next records, then click "Next" to see them. If the records change while they load,
the page says "The records changed while they loaded. They are read again from the start." and
starts again at the first page. If one page fails, the page keeps the records it has and shows the
words of the server above the button. Click the button again to ask for the same page.

### Find a record

Type a part of a name, of the data or of a comment in the field over the table, for example `nas` or
`192.0.2.`. The table follows while you type. A name counts as the table shows it, without the name of
the zone. To find a whole name, type it with the name of the zone, such as `nas.home.arpa`.

Under the field, each type of the zone has a button with the count of its records. Click one, such as
"AAAA", to see only the records of this type. Click it again to see every type. The line above the
table says how many records match. To clear the search and the type, click "Show all records".

If the page holds only a part of a large zone, a search first reads the rest. The line then says "The
page reads the rest of the zone." until the search is complete.

A search can hide a record that you changed and did not save. A line in yellow-brown then says how many
such records the list leaves out. The review still shows every change.

## Change the records

A person who can change the zone can change the records of a primary zone. Your changes stay on the page
until you save them, and the server saves them all as one change. The serial of the zone moves
forward once.

"Add to a zone" of the DNS client opens the page of a zone with the records that you picked under
"New records" ([Add records to a zone](dns-client.md#add-records-to-a-zone)). Review and save them
as any other change.

To add a record:

1. Click "Add record". A panel opens at the right side of the page. On a phone, it rises from the
   bottom. The buttons stay at the bottom of the panel, and the fields scroll above them.
2. In "Name", write `@` for the zone itself, a name in the zone such as `www`, or a whole name
   with a final dot. If you write `www.home.arpa` with no final dot, the panel says that it
   becomes `www.home.arpa.home.arpa.`.
3. Pick the "Type", such as `A` or `MX`. To find a type fast, open the list and type its name,
   such as `mx`, then press Enter.
4. Leave "TTL" empty to use the TTL of the other records of the same name and type. A new name
   and type gets the default TTL of the zone. A TTL is a whole number of seconds.
5. To put this record in the place of the records of the same name and type, turn on "Replace the
   records of this name and type". For example, with the name `www` and the type `A`, a save
   removes the old addresses of `www` and keeps the new address. A record of that name and type
   that is off stays off. Every record of the name and type then takes the TTL of the new record.
   With an empty TTL, it takes the new TTL that "Edit" gives the name and type, else the TTL of
   another new record of it, else it keeps the TTL that the zone serves now, or the default of the
   zone. When your changes replace that name and type already, the panel says so in place of the
   box, and the record joins the new records.
6. Fill in the fields of the type. An A record has "IPv4 address", and an MX record has
   "Preference" and "Mail server". A name in a field with no final dot goes under the zone, so
   `mail` becomes `mail.home.arpa.`. An IPv6 address goes in the form that the server writes, so
   `2001:DB8:0::10` becomes `2001:db8::10`. Under the fields, "The line of this record" shows the
   record that goes into your changes. Each part has its label: "Name", "TTL", "Type" and "Data".
7. In "Comment", write why the record exists, if you like, such as `the printer in the hall`. A
   comment is for people: it goes into no answer, and it does not move the serial. It holds at
   most 1024 bytes, and no tab or line end. A word of it cannot start with `;refreshed=` or
   `;expires=`, because the zone file reads such a word as a time.
8. In a zone that takes expiry times, pick the time at which the record leaves the zone in
   "Expiry time", in the time of your computer, if you like. The server can remove it later,
   while it holds removals. Use it for a record that you need for
   a short time, such as a test or a guest, and give such a record a short TTL: other servers can
   keep a copy until its TTL ends. The time must be still to come, before the year 10000, and whole: a field with a part
   missing, or a time that a clock change skips, shows its problem under the field.
   Leave it empty for a record that stays.
9. Click "Add to changes". The record shows under "New records", above the table, with the same
   labels.

"Cancel" closes the panel. Escape, a click outside the panel, the close button at the top and a
swipe down on a phone close it too. If you changed the form, the panel does not close at once.
"Cancel" turns red and says "Discard changes", and a line beside it says "Click again to close
without your changes." Click it again, or press Escape again, to close the panel and drop what you
typed. To keep the form, click a field: the button says "Cancel" again. The back gesture of an
Android phone closes the panel at once.

Each type that "Type" offers has fields. To write the data as text, click
"Write the data as text". The fields give way to one "Data" field, filled with the data of the
fields. Write the data as in a zone file, with a final dot after each name, such as
`nas.home.arpa.`. "Use the fields" goes back. If the fields cannot hold the text, the panel says so
and keeps the text.

A TXT record has one or more strings, and each string has its own row, "String 1", "String 2" and
so on. Click "Add a string" for one more row. With two or more rows, each row has a remove button.
A string holds at most 255 bytes. A letter with an accent takes two bytes or more. A longer value,
such as a DKIM key, takes more than one string, and a client joins them in the order of the rows.
If a string is too long, the panel says how many bytes it has, and shows the button "Split into
strings of 255 bytes". The button puts the string in rows of 255 bytes at most, and it never cuts
the bytes of a character in two. The fields cannot hold a line end, so the panel drops each line
end that you type or paste. To write one, use the text, as `\010`.

An HINFO record has "Hardware" and "Operating system", one string each.

The help of "Name" follows the type. For SRV, write the service and the protocol, such as
`_sip._udp`. For TLSA, write the port, the protocol and the host, such as `_443._tcp.www`. For SVCB
and HTTPS, write `@` or a name in the zone. For DS, write the name of a delegated zone, such as
`lab`.

An SRV record has "Priority", "Weight", "Port" and "Target". Priority and Weight start at 0. A
lower priority is tried first, so a record with 20 is a backup of one with 10. Among records of the
same priority, a higher weight gets more of the clients: weights 60 and 40 split the clients about
60 to 40. Each number is from 0 to 65535. The target `.` says that this name does not offer the
service.

A URI record has "Priority", which starts at 10, "Weight", which starts at 1, and "URI". The URI
starts with a scheme and a colon, such as `https:`.

An RP record names the person responsible for a name. "Mailbox" takes an email address, such as
`first.last@home.arpa`. The panel writes it as a name: the part before the `@` becomes the first
label, with each dot written `\.`, so the address becomes `first\.last.home.arpa.`. The part after
the `@` is a whole domain, so it needs no final dot. An edit shows the name as an email address
again. "Text name" is a name with TXT records about the person. Leave a field empty for none, and
the panel writes `.`.

A NAPTR record is a rule that rewrites a string into a name or a URI. It has "Order", which starts
at 100, and "Preference", which starts at 10. "Flags", "Service" and "Regular expression" are
strings, and each can be empty. The flags hold letters and digits only. `S` says that the
next name of the rule has SRV records, `A` that it has A or AAAA records, `U` that the regular
expression gives a URI, and `P` that the service says what comes next. Empty flags lead to more
NAPTR rules. "Replacement" is a name.
Leave it empty for the root. A record has a regular expression or a replacement, not both.

A CAA record names the certificate authorities that can issue certificates for a name. "Critical"
starts off. "Tag" offers `issue`, `issuewild`, `iodef`, `issuemail` and "Another tag". "Another tag"
adds "Tag name", which holds letters and digits only. For `issue`, `issuewild` and `issuemail`, the
value is "Authority", such as `letsencrypt.org`. For `iodef` it is "Report address", a `mailto:`,
`http://` or `https://` URL, such as `mailto:security@example.com`. A certificate authority can
report there a request for a certificate that the record refused. A record with flags other than 0
and 128 opens as text. The server checks the authority.

A DS record holds a digest of the key of a delegated zone. It has "Key tag", "Algorithm", "Digest
type" and "Digest". "Algorithm" starts on "Pick one", because a wrong algorithm breaks the record
with no error. "Digest type" starts at SHA-256 (2). Each choice shows its name and its number, such
as `ECDSAP256SHA256 (13)`. Whoever runs the delegated zone gives you these values as a DS record,
such as `12345 13 2` and the digest.

An SSHFP record holds the fingerprint of a key of an SSH server. It has "Algorithm", which starts on
"Pick one", "Fingerprint type", which starts at SHA-256 (2), and "Fingerprint". On the SSH server,
`ssh-keygen -r` and the host name print the records of its keys.

A TLSA record holds the certificate of a TLS server, or its public key, for DANE. It has
"Certificate usage", which starts at DANE-EE (3), "Selector", which starts at SPKI (1), "Matching
type", which starts at SHA2-256 (1), and "Certificate data". The selector says if the data is the
whole certificate or only its public key. The matching type says if the data is in full or a hash.
DANE-EE (3) matches the certificate or key of the server itself. DANE-TA (2) matches an authority
that signed it. PKIX-EE (1) and PKIX-TA (0) are the same, but the client also checks the certificate
against a public authority. On the server, `tadoru zone tlsa` prints the record of a certificate.

"Digest", "Fingerprint" and "Certificate data" take hex. The panel leaves out spaces, tabs, colons
and line ends, and writes the hex in capitals, as the server does. Each digest type, fingerprint
type and matching type of a hash fixes a length: SHA-1 makes 20 bytes, SHA-384 makes 48, SHA2-512
makes 64, and the others make 32. If the hex has another length, the panel says how many bytes it
needs. Full takes data of any length, but not none. A record opens as text if one of its numbers is
not in the list, such as a TLSA usage of 255, or if a number is written as a name, such as
`ECDSAP256SHA256` or `DANE-EE`. An edit that changes only the case of the hex is no change.

"Certificate data" also takes a certificate or a public key in PEM form: the text from a line
`-----BEGIN CERTIFICATE-----` or `-----BEGIN PUBLIC KEY-----` to its END line. Paste the text of
the file, and the console makes the hex from it, with the selector and the matching type that you
chose. The hex shows under the field, and the line of the record holds the hex. The PEM text does
not leave the browser. Text around the block, such as the subject line that `openssl` prints, is
left out. From a chain, the console uses the first certificate, which is the certificate of the
server, as the server does. Blocks of other labels, such as `EC PARAMETERS`, are left out too. For
DANE-TA (2) or PKIX-TA (0), paste the certificate of the authority alone. A text with no
certificate gives its public key. The console refuses these texts, and says why under the field:

- A private key, alone or beside other blocks. The console sends none of it.
- A public key with the selector Cert (0), because a key has no whole certificate.
- A text with no certificate and no public key, a block with no END line, or a block whose content
  is broken.
- A text of more than 64 KiB.

A hash of PEM text needs Web Crypto, which the browser gives only over HTTPS or on `localhost`.
If you open the console over plain HTTP from another machine, Full (0) still works, but SHA2-256
and SHA2-512 give an error. Then enter the hash in hex, or run `tadoru zone tlsa` on the server.
"Add to changes" waits for the hash, and then adds the record.

An APL record holds a list of networks. Each network has its own row, "Network 1", "Network 2" and
so on, with a check box "Leave this network out". Write each network with its prefix, such as
`192.168.0.0/16` or `2001:db8::/32`. The panel writes the family, 1 for IPv4 and 2 for IPv6, and
a `!` before a network that is left out, so the rows give `1:192.168.0.0/16 !1:192.168.1.0/24`.
"Add a network" adds a row. With two or more rows, each row has a button that removes it. Each row
needs a network. If the address has bits set past the prefix, the panel gives the network to
write, such as `192.168.1.0/24` for `192.168.1.1/24`. An APL record with no networks opens as text.

A DHCID record holds what a DHCP server keeps beside a name that it set. Its one field, "DHCP
identity", takes base64. A DHCP server writes this record, so change it only to fix such a record.
The panel leaves out spaces, tabs and line ends. Base64 comes in groups of four characters, with
`=` only at the end. The last character before `=` must be one that an encoder writes, so `Zg==`
reads, and `Zh==` gets an error.

An SVCB or HTTPS record tells a client where and how to reach a service. It has "Priority", which
starts at 1, "Target" and "Parameters". A priority of 0 makes the record an alias: the client looks
up the target in its place. From 1, the record names a service, and a lower priority is tried
first. In a service, the target `.` is the name of the record itself. "Parameters" starts with no
rows. "Add a parameter" adds a row of "Key" and "Value", and each row has a button that removes it.
"Key" offers these keys:

- `mandatory`: the keys that a client must know to use the record, with a comma between them, such
  as `alpn,port`.
- `alpn`: the protocols of the service, with a comma between them, such as `h3,h2`. A protocol has
  1 to 255 bytes. A list with a space, a quote, a backslash, a semicolon, a parenthesis or a letter
  outside ASCII in a protocol goes in quotes, as the server writes it.
- `no-default-alpn`: the client uses only the protocols of `alpn`. This key takes no value.
- `port`: a port from 0 to 65535, where the service does not use the default port.
- `ipv4hint` and `ipv6hint`: addresses of the target, with a comma between them, such as
  `192.0.2.1,192.0.2.2`. A client can use them before it looks up the target. The panel writes an
  IPv6 address in its short form, as the server writes it, so `2001:DB8:0::1` becomes
  `2001:db8::1`. The panel does not fill the hints from the A and AAAA records of the target.
- `ech`: the configuration of Encrypted Client Hello, in base64, as the TLS server of the service
  gives it. Encrypted Client Hello hides the name of the site in the first message of a TLS
  connection, so that the network cannot read it. An empty `ech` gets a note: the server takes it,
  but a client cannot use it.
- `dohpath`: the path of a DNS over HTTPS service, as a URI template, such as `/dns-query{?dns}`.
  The path starts with `/`, closes each `{` with a `}`, and holds the variable `dns` in braces. The
  server checks this in every SVCB and HTTPS record. The panel writes the path in quotes.
- "Another key": a key with no name, for a use that the list does not hold, such as a key that a
  newer standard adds. The numbers from 65280 to 65534 are for private use. Write its number,
  from 8 to 65534, in "Key number", and any text, or nothing, in "Value". The panel writes the key
  as `key65000="value"`, or as `key65000` with no value.

Each key stands once. The panel writes the keys in the order of their numbers, as the server
writes them back, so `port=8443 alpn=h2` becomes `alpn=h2 port=8443`. `mandatory` names each key
once, and never itself. In a service, each key that `mandatory` names needs its own row, and
`no-default-alpn` needs `alpn`. In an alias, clients ignore the parameters. The panel says so in
a note, and the server keeps them and logs a warning. With a row of each key that has a name,
"Add a parameter" adds "Another key". These records open as text:

- A record with a protocol of `alpn` in quotes.
- A record with a value in quotes for a key that the server writes bare, such as `ipv4hint`.
- A record with a key that has a name, written by its number, such as `key1`.
- A record whose `dohpath` or "Another key" holds a tab, another control character, or a character
  that does not show, such as a zero-width space.
- A record whose "Another key" holds bytes that are not UTF-8 text, such as `key667="\210"`.

Write such a record as text, with a final dot after each name.

The panel writes each string in quotes, as the server writes it. A quotation mark becomes `\"`, a
backslash becomes `\\`, and a letter outside ASCII becomes its bytes, so `café` becomes
`"caf\195\169"`. This holds for the strings of TXT, HINFO and NAPTR, the URI of URI, the value
of CAA, and the values of `dohpath` and "Another key". A record whose strings hold a tab, another
control character, or a character that does not show, such as a zero-width space, opens as text.

Each record has a menu button at the end of its row. Its name for a screen reader is "More
actions for www A". The menu has these items:

- "Edit" opens the same panel, with the name and the type fixed. A click on the row of the record does the same. It shows the data in the fields of
  the type. Data that the fields cannot show opens as text, with a line that says so. Change the
  data, the TTL, or both, and click "Add to changes". A new TTL applies to every record of the same
  name and type. Each of their rows shows it. It also shows under "New TTLs" with the labels
  "Name", "TTL" and "Type", such as "Name www TTL 300 Type A", and its own "Undo".
  Type the old TTL again to drop it. To change a name or a type, remove the record and add a new
  one. A record that is off has no "Edit". Turn it on first.

  "Comment" shows the comment of the record. Change it, or empty it to take the comment away. In
  a zone that takes expiry times, "Expiry time" shows the time of the record in the time of your
  computer, to the minute. Pick another time, or click "Clear the expiry time" so that the record
  stays. A record with new data keeps its comment and its expiry time, because the panel sends
  them with the new data. If the expiry time is in the past, the panel says so, and you pick a
  later time or clear it before you add the change. A comment that the zone file holds and that the
  panel cannot send, such as one with a tab, shows its problem under "Comment" too. A record that
  leaves with a replace of its name and type takes no comment, and the panel says so.

- "Turn off" keeps the record in the zone, and the server stops serving it. "Turn on" serves it
  again.
- "Edit comment", for a record that is off, or a click on its row, opens the panel "Edit the comment of a record". It
  shows the record, which you cannot change there, and "Comment". A record that is off keeps its
  comment, such as `before the move`. In a zone that takes expiry times, the item is "Edit comment
  and expiry time", and the panel "Edit the comment and expiry time of a record" shows "Expiry
  time" too. A record that is off leaves at its expiry time as well.
- "Remove" deletes the record.

A record that you changed shows a word at the end of its row: "Removed", "Changed", "Turning off"
or "Turning on". An edited record shows its old value struck through, with the new value under it.
A new comment or a cleared expiry time shows the same way, under the data: the old value struck
through, then the new one, or "No comment" and "No expiry time" for a clear. A new record shows
its comment under it in "New records".
Click "Undo" to drop one change. Do other pages of the table hold records that you changed, or
records that a replace removes? Then a line under the table says "Changes on pages", with the
number of each such page. Click a number to
go to that page. The SOA record, an ANAME record and the records that signing makes
have no menu. Change them in the zone file on the server.

A record that you add with "Replace the records of this name and type" puts its name and type
under "Names and types to replace", above "New records", such as "Name www Type A". Each record of
that name and type that the zone serves shows "Replaced" at the end of its row, struck through,
because it leaves when you save. Some rows of the name and type stay:

- A row that is off shows "Off" and no other word, because it stays off.
- A row that you remove, turn off or edit keeps its own word.
- A row with the same data as a new record stays. Where the new record has a TTL, the row shows it
  under its old TTL, because the replace gives every record of the name and type that TTL.

To keep the old records, click "Undo" beside the name and type, or "Undo" in a row that shows
"Replaced". Both take back the replace and keep the new records. A new record must have the TTL of
the other records of its name and type, unless it replaces them. If the TTL of a new record
differs from theirs, a line under it in "New records" says: This record must have the TTL of the
other records of this name and type, else the save is refused. Undo it, and add it again with an
empty TTL or their TTL.

The bar at the bottom of the page counts your changes, such as "3 changes". "Discard" drops them
all, after a question. If you leave the page with changes, the console asks first. If the zone
freezes or goes off, your changes stay, and the bar says that they wait. Thaw the zone or turn it
on, then save them. If somebody else turns off a record that you edited, the page drops your edit of
it, and the review says so. The page drops a change of the comment or the expiry time of a record
that is gone from the zone, or that leaves with a replace of its name and type, and the review
says so too. A new TTL needs one record of its name and type that stays. If you
remove or turn off all of them, the page says so under "New TTLs" and waits: undo the TTL or a
removal. One save sends at most 1000 lines. An edit of a record takes two, and three where it
keeps a comment or an expiry time. A replace of a name and type takes one, and so does each change
of the comment or the expiry time of a record.

Click "Review and save" to see the list of your changes. It opens in a panel at the right side of
the page, beside the records. On a phone, it rises from the bottom. Each change shows its record
with a label on each part. A replace says "Replace the records of", with the name and the type, and
lists the records that leave under "These records leave:". If no record that the page loaded
leaves, the review says "The zone serves no other record of this name and type now.", or "No
loaded record of this name and type leaves." where the records stay by changes of their own. If the
zone has more records than the page loaded, the list can miss some of them, and the review says
"Records of this name and type on pages that are not loaded can leave too." A change of a comment
alone says "Change the comment of", with the record and "New comment:", or "No comment" where you
emptied it. A clear of an expiry time says "Change the expiry time of" and "No expiry time". A new
record shows its comment under it, and a record with new data shows the comment only where you
changed it.

Click "Back" to close the panel: your changes stay on the page. Click "Save changes" to send them.
The panel stays open until the server answers. The toast says "Changes saved to home.arpa, serial
2026102104", and the page reads the zone again. A comment and an expiry time do not move the
serial. So where only they change, the toast says "Changes saved to home.arpa. The serial stays at
2026102104." If the zone already had every change, the toast says "home.arpa already had these
records. Nothing changed."

When the server refuses the changes:

- If it refuses one record, the review stays open, and the words of the server show under that
  change. Click "Back", undo or fix the change, then save again.
- If somebody changed the records after the page read them, the review closes and the page reads
  the records again. It says: The records changed since you read them. They are read again. Check
  your changes, then save again. Your changes stay.
- If the zone was frozen, the toast says "Thaw the zone first." and the page reads the zone again.
- If the server does not answer, the review and the bar say so. Click "Save changes" to ask
  again. The same request cannot apply twice. If you click "Discard" instead, the page reads the
  records again, because the changes can have landed.

A zone that is off shows its records, and you cannot change them. The page says "Turn the zone on
to change its records." Click "Turn on" beside it. A person who cannot
change the settings does not see this line. A frozen zone and a stub zone have no controls
for their records, and so does a zone that the person cannot change.

## When the zone does not load

If no zone has the id in the address, the page says "No zone has the id home-arpa." and shows the
link "Back to zones". If somebody removes the zone while you read it, the same happens. If the
address has no id, the page says
"Open a zone from the list of zones." and shows the same link. Another failure shows the words of
the server and "Try again".

## Change a zone

A person who can change the zone sees a menu button after "Read again" on the page of a zone. Its name for a
screen reader is "More actions for home.arpa". It holds the items that the
right of the person gives ([What each right gives](#what-each-right-gives)). With no such item, the page has no
menu. The menu of a stub zone has
"Change kind" alone. The menu of a catalog zone and of a secondary catalog has "Turn off" or "Turn
on", and "Remove zone". The menu of a secondary zone has these and "Change kind". A zone that a
secondary catalog made has "Turn off" or "Turn on" alone, with a line that says where to remove the zone.
After each change that works, the page reads the zone and its records again. The menu button is
off while a change or a read is in progress, so you cannot send two changes at once.

- "Turn off" asks "Turn off home.arpa?" The server stops answering for the zone and keeps its
  records. The names go to the next zone or to the upstream. Click "Turn off" to go on. The page
  shows the toast "Zone home.arpa turned off" with "Show in Audit".

  For a secondary zone, the server also stops copying the zone. It keeps the copy that it has,
  with its deadline. If that time passes while the zone is off, the zone answers each name with a server
  failure (SERVFAIL) after you turn it on, until a check of its primaries works or a new copy loads.

  For a secondary catalog, the question says what happens to its members. They stay: each one answers
  and copies its records as before. The server stops copying the catalog, so a change of the list
  reaches no member until you turn the catalog on again.

- "Turn on" turns the zone on at once, with no question. The server checks the zone against the
  other zones first. If it refuses, a toast shows its words. On success, the toast says "Zone
  home.arpa turned on" with "Show in Audit". A secondary zone answers from the copy that it
  kept, and the server asks the primaries for a newer one. The members of a secondary catalog follow the
  list again. If you turned a member off, its catalog does not turn it on again.
- "Freeze" asks "Freeze home.arpa?" The server writes the updates of the zone into its files, and
  refuses updates and changes from this console until you thaw it. An update is a change that a
  program sends over DNS, such as a DHCP server that adds the name of a new laptop. The zone still
  answers questions. Use this to edit the files of the zone on the server. The
  toast says "Zone home.arpa frozen at serial 2026102103".
- "Thaw" opens a dialog. The server reads the files of the zone again and serves them. The
  dialog has one box, "Move the serial forward". When you changed the records in the files and not
  the serial of the SOA record, turn it on. A secondary server copies the zone again only when the
  serial is higher. The server then moves the serial by the scheme of the zone. It keeps the rest
  of the file as you wrote it. Click "Thaw". The toast says "Zone home.arpa thawed as revision
  44" with "Show in Audit". If the server refuses the files, the dialog stays open and the focus
  moves to the words. It shows the words of the server, which name the file and the line. The zone
  stays frozen. Fix the file and click "Thaw" again.
- "Import records from a file" adds the records of a zone file to the zone, as one change of its
  records. A zone that takes updates has it too. A zone that is off has none: turn the zone on
  first. The item opens a panel with "Zone file" and the box "Replace the records of each name and
  type in the file".
  - The file is UTF-8 text, up to 1 MiB and about 10,000 records. A name with no final dot is
    under the zone, so `nas 300 IN A 192.168.1.10` adds `nas.home.arpa.`. Each record needs a TTL:
    its own, the TTL of a `$TTL` line, or the TTL of the record before it. An `$INCLUDE` line is
    refused. The file that "Download zone file" saves works too.
  - The zone keeps its own SOA record, so the server skips the SOA of the file. It also skips each
    record that is off in the file. The serial moves by the serial number scheme of the zone.
  - Without the box, the import only adds records. Each record of the zone keeps its TTL, comment
    and expiry time. A record of the file must have the TTL that the zone serves for its name and
    type, else the server refuses the file.
  - With the box, the zone keeps only the records of the file at each name and type that the file
    adds to. They take the TTL, the comments and the expiry times of the file. For example, with
    the line `www 300 IN A 192.0.2.20` in the file, the other addresses of `www` go. Records that
    are off stay off. A name and type that the file does not add to keeps its records. The panel
    then offers "Download zone file", so you can keep a copy first.
  - Click "Review and save". The panel shows "Review your changes": the file, what happens to the
    records of the same name and type, the records in the zone now and the serial now. The console
    does not read the file, so the review does not list its records. Click "Import records". With
    the box, the button is red, because records can leave.
  - The toast says "Records imported into home.arpa, serial 2026102104", with the counts under it:
    "Added", "Removed" with the box, "Already in the zone" and "Skipped". If only comments and expiry
    times changed, the serial stays, and the toast says so. If the zone already held every record,
    the toast says "Nothing changed". The page reads the zone and its records again.
  - If the server refuses the file, the review stays and shows its words. For a record of the file,
    it also shows "Line", the line where the record starts, and "Text of the line". Click "Back":
    the words show under "Zone file". Fix the file, choose it again, and click "Review and save".
  - If another change came after the page read the records, the review says: The records of
    home.arpa changed after the page read them. Look at them, then click "Import records" again.
  - The import waits while the page holds your changes to the records, and while the records load.
    A line in the panel says why. Save or discard your changes first.
  - If the server does not say whether the import worked, the review says so. Click "Import
    records" again: the console sends the same request, and it cannot apply twice. This holds also
    after you close the panel, until you leave the page. If the panel closed during the send, a
    toast says so: open "Import records from a file" again, with the same file and box.
  - The import waits too while the records do not load. The panel says so, with "Read again". In
    the review, click "Back" first.
  - A frozen zone has no "Import records from a file". If the zone froze after the page read it,
    the toast says "Thaw the zone first."
- "Replace records from a file" opens a panel at the right side of the page, or from the bottom on
  a phone. It asks "Replace the records of home.arpa?" The server deletes every record of the
  zone, also the records that are off, and serves the records of your file in their place. The serial comes from the file. The panel offers "Download zone
  file" first, so you can keep a copy. Click "Choose a file", pick a zone file, and click "Replace
  records". The file must be UTF-8 text, up to 16 MiB. The toast says "Records of home.arpa
  replaced" with "Show in Audit", and the page reads the zone and its records again. If the
  server refuses the file, the panel stays open with your file, and the focus moves to the words
  of the server. They name the file and the line. Fix the file, choose it again, and click
  "Replace records". A file over the limit (413), a slow link (408) or a busy server (503) shows a
  toast with the words of the server. The panel stays open with your file. A zone that is off
  stays off with its new records. A frozen zone has no "Replace records from a file".
  "Cancel" closes the panel. After you choose a file, the first "Cancel", Escape or click outside
  turns "Cancel" into "Discard changes", and a second one closes the panel and drops the file.
  "Discard changes" keeps its outline here, with red text, so it does not look like "Replace
  records". While the console reads or sends the file, "Cancel" is off and the panel stays open.
  The back gesture of a phone still closes it then. The request still goes to the server, and if
  it replaces the records, the toast shows as usual.
- "Takes updates: replace its records on the server." is a disabled line. A zone with an update
  rule takes changes from other programs, so the console cannot replace its records. To replace
  them, freeze the zone, copy the file to its `records.zone` on the server, and thaw the zone.
- "Change kind" changes a primary zone into a stub, or a stub into a primary zone or into a stub
  with the other source of its servers. [Change the kind of a zone](#change-the-kind-of-a-zone)
  says how.
- "Remove zone" asks the same question as the list. A secondary catalog goes with its members. After
  the removal, the page goes back to the list.

A frozen zone shows "Thaw" and the disabled line "Thaw the zone first." It has no "Turn off",
"Turn on", "Change kind" or "Remove zone". The server refuses them for a frozen zone.

Somebody else can change the zone at the same time. Then the page says so and reads the zone again:

- If the zone froze after the page read it, "Turn off", "Turn on" and "Remove zone" show "Thaw the
  zone first." and the page reads the zone again.
- If the zone changed after the page read it, the page reads the zone again. A turn or a removal
  closes the question. Look at the zone, then try again. "Replace records" keeps the panel and
  your file. It says: home.arpa changed after the page read it. Look at its records. Then click
  "Replace records" again.
- "Another change froze home.arpa first" and "Another change thawed home.arpa first" say that the
  zone was already in the state you asked for.
- If somebody removed the zone, the page shows "home.arpa is gone. Another change removed it." and
  goes back to the list.

If the server does not say whether a change worked, a toast shows the words of the server. Click
the same item again to send the same request. It cannot apply twice. The Thaw dialog says so in
its own lines and stays open. The Replace panel does the same, with its own line: The server did
not say whether it replaced the records. Click "Replace records" to ask again. The same request
cannot apply twice.

## Change the kind of a zone

"Change kind" in the menu of the page of a zone changes the kind of the zone in one step. The zone
keeps its name, and it does not stop answering in between. One case differs: a zone that becomes a
secondary zone answers with a server failure (SERVFAIL) until its first copy loads. A secondary
server of the zone never sees its serial go back. A zone that is off stays off. A frozen zone has no
"Change kind": thaw it first.

The item opens a panel at the right side of the page, or from the bottom on a phone. "Kind now"
names what the zone is. Under "New kind", choose one of the three other kinds:

| Kind now                            | New kind                                                                       |
| ----------------------------------- | ------------------------------------------------------------------------------ |
| Primary                             | "Stub, learned from its primaries", "Stub, servers that you list", "Secondary" |
| Stub, learned from its primaries    | "Primary", "Stub, servers that you list", "Secondary"                          |
| Stub, with its servers in its files | "Primary", "Stub, learned from its primaries", "Secondary"                     |
| Secondary                           | "Primary", "Stub, learned from its primaries", "Stub, servers that you list"   |

A secondary zone that a secondary
catalog made has no "Change kind", because the server refuses it for a member of such a catalog.

Each new kind has the fields of "Add zone":

- "Primary": "Name server", "Addresses of the name server" where the server needs them, and "Serial
  number scheme". The server writes an SOA and an NS record from the DNS settings, as for a new zone.
  A stub with its servers in its files loses the records of its servers.
- "Stub, learned from its primaries": "Primaries", one address on each line.
- "Stub, servers that you list": the rows of the servers. For a stub that learned its servers, the
  rows start with those servers, so you can keep them as they are.
- "Secondary": "Primaries", as in "Add zone". For a stub that learned its servers, the field starts
  with the primaries of the stub. A change of kind cannot set a shared key, certificate pins or a
  client certificate, and the panel says so. For primaries over TLS or QUIC, set
  pins and a client certificate after the change in the panel "Connection to the primaries" of the zone.
  Set a shared key as `primary_key` in the `zone.toml` of the zone on the server.

A secondary zone that becomes a primary zone keeps the records of its copy, and you can then change
them. So its form has no "Name server" and no "Addresses of the name server". The server takes out a
ZONEMD record at the name of the zone, because it no longer matches. A copy that expired also works,
so you can use this change where the primary is gone. A zone with no copy cannot become a primary
zone: the review shows the words of the server.

A secondary zone that becomes a stub loses its copy. "Primaries" starts with its primaries. If they
use TLS or QUIC, the field starts empty, because a stub asks over plain DNS alone. A secondary zone
that a catalog zone of this server lists cannot become a stub, and the review shows the words of the
server.

A primary zone that becomes a stub or a secondary zone loses its records. The panel says how many,
and offers "Download zone file" first, so you can keep a copy. A new stub made of a primary or a
secondary zone tests its answers with DNSSEC and refuses private addresses, as a new stub of "Add
zone" does. A stub that changes the source of its servers keeps its DNSSEC setting and its rebinding
protection setting.

The server keeps the last serial that it served for each zone name. If it served the zone before a
change to a secondary zone, it refuses two kinds of copy: a copy whose serial is behind that serial,
and a copy with that same serial and other records. The form and the review say so. The zone then
answers with a server failure, and "Last try" on its page says why. Before the change, compare the
serial of the zone here with its serial on the primaries. If the primaries are behind, move their
serial past the serial of this server. If you cannot, start the history of the name again after the
change. To do that, stop the server, run `tadoru zone witness reset <apex>` with the name of the zone, and
start the server. Each secondary server that copies the zone from this server then needs a fresh
transfer of the whole zone. The server manual says more about
[this command](../server/cli.md#the-serial-witness).

"Id" holds the id of the zone. Type a new id to move the zone to it. Some ids hold a journal: the
changes that a primary zone took, the rows of that journal in the server, or a freeze state that the
server keeps. A new zone at such an id takes what the journal holds, so the server refuses a
change of kind that keeps it. Where the server says that the id can hold a journal, the panel says
so in yellow-brown under "Id", and offers a free id such as `home-arpa-2`. The button beside the line
gives the details. The server also says this where it did not finish its look. You can type the old id back:
the review then tells you whether the server takes it. After a move, the journal stays under the old
id, and the page of the new id opens.

Click "Review and save". The panel shows "Review your changes", and asks the server to check the change
first, which changes nothing. Its line says "Checking the change with the server", then "The server
checked the change." The review names the change, "Id after", the fields of the new kind, and what
happens to "Records". After the check, it lists each setting of the `zone.toml` of the zone that
goes over to the new kind, under "Goes over", and each one that the new kind does not take, under
"Dropped", such as `update` for the rules of dynamic updates or `transfer` for who can transfer the
zone. If the server refuses the change, the review says "The server refuses this change." with its
words. Click "Back", and the words show under the field that they name, such as "Id" or
"Primaries".

Click "Change kind". The button is red where the zone loses its records. The toast says, for example,
"home.arpa is now a stub that learns its servers from its primaries, as revision 413", with "Show in
Audit" and the settings that were dropped. The page reads the zone again and shows the new kind.

If the server refuses the change, the panel goes back to the form, with the words of the server under
the field, or above the fields. Fix it, and click "Review and save" again. Other answers:

- "Thaw the zone first.": another change froze the zone. The panel closes.
- The zone changed after the page read it: the review says so. The page reads the zone again, and
  the server checks the change again. Look at the review, then click "Change kind" again.
- The server did not say whether it changed the kind: the review says so. Click "Read again" to ask
  the server, or "Change kind" to send the same request again. It cannot apply twice. If the change
  moved the zone, the page of the new id opens as soon as the server says that the change landed.
- Another change came first and changed the kind while the panel was open: the panel goes back to the
  form with a line that says so, and offers the kinds of the zone as it is now.
- The panel waits while the page holds your changes to the records, or saves them. A line says so.
  Save or discard those changes first.

[Troubleshooting](../server/troubleshooting.md#a-convert-of-a-zone-that-the-api-refuses) explains
each refusal of the server.
