# Signed zones

This server can sign a primary zone of yours with DNSSEC (the DNS Security Extensions). A resolver that
checks signatures can then prove that each answer of the zone is yours. Signing is not open in a release
yet. A release refuses `tadoru zone signing on`, `tadoru zone signing import` and `enabled = true` in
`[signing]`. This page says how signing works once a release opens it.

The server signs the records itself. It keeps the key in the state root, in
`secrets/dnssec/<zone id>/keys.toml`. The zone above yours, the parent, holds a DS record that names your key.
You add that record there yourself, for example at your registrar.

## Before you sign a zone

- Give the host a [time client](install.md#the-time-client). The server does not sign with a clock that it
  cannot trust. On a host with no proof of its time, run `tadoru zone clock resume` after each start, or no
  wait of the signing ends.
- Set the EXPIRE of the SOA record to at most half of `signature_days` less one day. That is 14 days for the
  default of 30. A longer one gives a warning only.
- Remove each ANAME and ZONEMD record, each CDS or CDNSKEY record at the apex, and each TTL above 4 days.
- Add the NS records of each zone of this server that is below yours.
- Make your backups with a passphrase. Once the server has a key, it refuses a backup with no passphrase.

## Turn signing on

The server must run, because it makes the signatures. Run the command as the user of the server or as root:

```bash
tadoru zone signing on home-arpa
```

The server makes one ECDSA P-256 key, writes `[signing]` into `zone.toml`, and serves the signed zone.
`--algorithm ed25519` gives an Ed25519 key. If `zone.toml` has `split_keys = true` in `[signing]`, the server
makes two keys, and it replaces the second one by itself.
[Signing: `[signing]`](configuration.md#signing-signing) lists each key of that table.

To use a key of your own, import it first and then turn signing on:

```bash
tadoru zone signing import home-arpa --key-file key.pem
```

For a key of Ed25519 or RSA, give `--algorithm ed25519` or `--algorithm rsasha256` to both commands. The
server makes no RSA key, so a zone with RSA needs an import.

An import brings one key, so do not import a key for a zone with `split_keys = true`. If the table also has
`enabled = true`, the import is refused. With `enabled = false`, the key comes into its place, and
`tadoru zone signing on` then refuses the number of keys.

[`tadoru zone`](cli.md#tadoru-zone) says what forms of a key the command takes, and what it does for each
state of a zone.

## Add the DS record

Run `tadoru zone signing show <zone-id>`. While a DS record has the state `wait`, do not add it to the parent.
Each server of your zone must have the signed zone first, and old answers must leave each cache. That second
wait is always 7 days. When the state is `add now`, add the record. The command says what each wait lacks.

If you lowered a TTL of more than 4 days right before you signed the zone, wait until that old TTL is over too.

A name at or below `internal`, `home.arpa`, `test` or `local`, and a reverse zone of private or link-local
addresses, has no public parent. When the state is `add now`, give its DS record to the resolvers that check
the zone, as a trust anchor.

Another private name, such as `corp.lan`, stays in `wait`, because the server cannot know all servers of the
zone. There, make sure that each server has the signed zone. Then wait 7 days, and give the record to the
resolvers. The 7 days are the longest time that a resolver keeps an answer.

The server cannot see a trust anchor. Before you end the signing or give the zone a new key, change each
anchor yourself.

## Keep the zone signed

The server renews the signatures by itself. `tadoru health` reports `renewal_failing` where a renewal is late,
and `expire_too_long` where the EXPIRE of the zone is too long. Keep the time client running.

This version does not change the `algorithm`, `split_keys` or `denial` of a signed zone. It also refuses a record
with a TTL above 4 days.

## Change the key of a zone

Change the key if somebody else can have it, or if your rules ask for a new one. The zone stays signed the whole
time. The change of the key that the parent names takes about 2 weeks or more, and you must change the DS records in
between.

1. Start the change. For a zone with `split_keys = true`, use `--role ksk`:

   ```bash
   tadoru zone signing rollover start home-arpa --role csk
   ```

2. Run `tadoru zone signing show <zone-id>` each day. While `next` says to wait, change nothing at the parent.
3. When it prints steps for the parent zone, do the first one. Before each later step, run the command again. Do
   the steps in their order. A step that takes a DS record out has a condition, so make sure of that first.
4. Wait until the old key goes. The server takes that last step by itself. The lines on the change are then gone.

If a resolver has the old key as a trust anchor, give it the new key before the last step.

To go back, run `tadoru zone signing rollover cancel <zone-id>`. You can do that until the last step. The new key
then goes, and `show` says what to change at the parent. To go on after all, run
`tadoru zone signing rollover finish <zone-id>`.

If a server gives no answer, `show` can offer a command with `rollover confirm`. Run it only after you looked at
that server yourself. [`tadoru zone`](cli.md#tadoru-zone) has each of these commands.

The server refuses a start in these cases:

- The zone is held, stopped or frozen.
- The first DS record of the zone is not ready. `show` then gives it the state `wait`.
- The zone has RSA keys, because the server makes no RSA key.
- The zone has more than 650,000 records with both keys. Take records out of the zone first.

The server replaces the zone signing key (ZSK) of a zone with `split_keys = true` by itself. To replace it earlier,
use `--role zsk`. No DS record changes then, so you do nothing at the parent.

## Change the records of a signed zone

A signed zone takes the same changes as any other zone: an update of a DNS client, a change in the console or
the API, the record of a certificate order, and the removal of a record at its expiry time. A hand edit needs
a freeze first.

### What a change does

The server does these steps in their order. The client gets the answer NOERROR only after the last one:

1. It applies the change, and it makes new signatures for the sets of records that changed.
2. It writes the whole signed zone to a file, and waits for the disk.
3. It writes the change to the journal, which decides that the change is made.
4. It serves the new version, with the next serial.
5. It writes the result to the ledger.

So no client sees a new record without its signature. A change that alters no record makes no new version.

The answer SERVFAIL says that this update changed nothing, also where it comes late. If the server does not
know the result, for example after a fault of the disk, it sends no answer. A secondary that forwards updates
then answers SERVFAIL itself. In each case, send the same update again. An add of a record that is there
already changes nothing and gets NOERROR.
[Signing: `[signing]`](configuration.md#signing-signing) says what each fault does and how it ends.

### What a change costs

The cost grows with the size of the zone, and not with the size of the change. For each change, the server
goes through all records of the zone and writes the whole signed zone. A zone with no signature writes only
the change. A signed zone also waits for the disk more often: for the signed file and its directory, and then
for the journal, the serial witness and the ledger. So one update takes longer, and a card or a disk that
wears out gets more writes.

To keep the cost low:

- Send many records in one update. The server makes one version for all of them. One update holds at most
  1,000 records.
- Put names that change often into a zone of their own, for example the names of your DHCP server. A small
  zone costs less for each change. If that zone is below the signed zone, first add its NS records to the
  signed zone.

If the signatures of a large zone take longer than a client waits, the client gets no answer, and the update
is still made. The other zones go on in that time.

### The checkpoint

From time to time the server writes the changes in the journal into `records.zone`, as for any zone.
[The checkpoint](zones.md#the-checkpoint) says when. The file then has your records alone, with a serial of
their own. That serial is not the one that a query shows, because each new signature moves the served serial.
Do not copy the served serial into the file. A checkpoint makes no signature, and it changes no answer.

To make a checkpoint now, run the command while the server runs. With the server stopped, a signed zone takes
no checkpoint:

```bash
tadoru zone checkpoint home-arpa
```

### Edit the file by hand

Let the server run, and freeze the zone:

```bash
tadoru zone freeze home-arpa
# Edit the files under zones/home-arpa/ in the configuration root.
tadoru zone thaw home-arpa --serial-bump
```

The freeze waits for the updates that came before it. If the server still makes signatures for the zone, it
refuses the freeze with code 409. Send it again.

While the zone is frozen, it answers as before, and the server renews its signatures. It answers REFUSED to
each update. You cannot end the signing before the thaw.

The thaw signs your edit and serves it. The serial in the file must be ahead of the serial of the freeze,
and `--serial-bump` moves it for you. A thaw with no edit keeps the served version, and it needs no
`--serial-bump`.
[Editing a zone that takes updates](zones.md#editing-a-zone-that-takes-updates) has the rest of the rules.

### The limits

- The server makes the DNSKEY, RRSIG, NSEC, NSEC3 and NSEC3PARAM records itself. An update that adds or
  deletes one is REFUSED, and so is one with a record that a signed zone does not take, such as a TTL above 4
  days.
- The updates of one zone wait in their order, 64 at most. The server works on the updates of at most 8 signed
  zones at once.
- An update can set the serial of the zone. A serial that leaves too few serials for later signatures is
  REFUSED. [An update that is refused](troubleshooting.md#an-update-that-is-refused) has the number.
- The records that the server makes count against the room of all zones.
  [Signing: `[signing]`](configuration.md#signing-signing) says how many names fit.
- With a clock that the server does not trust, or with no key that reads, a signed zone takes no change. The
  update gets SERVFAIL.

## Back up the keys

A backup takes the key of each signed zone, sealed with your passphrase
([The keys of signed zones](backup.md#the-keys-of-signed-zones)). A backup that a timer runs needs the
passphrase file too. Exit code 3 means that it wrote no keys, so treat it as a failed backup. Make a backup
after each new key, because an older archive holds the older key or none.

A new key moves the key file of before to `keys.retired-<number>.toml`. No backup has that file. While the
parent can still name its key, copy it to a safe place yourself.

## A held zone

The server holds a name where nothing says which key the parent names. A held name answers SERVFAIL, and so
does each name below it. A restore causes a hold, and so does a start that finds the key file or the facts of
the signing lost. A hold never ends by time. The server ends it by itself only where it can prove the key.
[Signing: `[signing]`](configuration.md#signing-signing) has the whole rule.

`zone signing import` and `zone signing on --new-key` need `[signing]` with `enabled = true` in the
`zone.toml` of a held zone. Where it is not there, no command writes it. While the server runs, send
`PATCH /api/zones/<zone-id>` with `signing.enabled = true`, as [API](api.md) says. For a key that you import,
send `signing.algorithm` too, with its algorithm. If a key file with another algorithm or another `split_keys`
is in its place, the server refuses this. First move that file to a safe place, and keep it.

You can end a hold by hand. Start the server, and run the command below. It prints DS records. Compare them
with the ones of the parent:

```bash
tadoru zone signing override example.org --serve
```

Go on only if the parent has a DS record of this key file, or no DS record. Then type the name. If the parent
has only other DS records, type nothing. Put the right key file back, or give the zone a new key.

With the server stopped, `--serve` works only for a zone that has a signed version on disk. The command has
two more ways. `--leave` ends the signing. `--delete-zone` deletes a signed zone whose records do not read,
with its files. Without a terminal, give the name in `--confirm`.

Before `--delete-zone`, copy the files of the zone. If a backup has the journal of the zone, restore that file
first, with the server stopped, because you can then possibly keep the zone. If you make the zone again, give
it another ID.

A key file from a backup can be older than the DS record of the parent. Resolvers then refuse the zone. Where
the name has no key file, restore again with the passphrase. If the archive has no key, give the zone a new one
with `tadoru zone signing import` or `tadoru zone signing on <zone-id> --new-key`.

For a new key, first delete the old DS record at the parent and wait. Follow the five steps below the table in
[Troubleshooting](troubleshooting.md#a-zone-that-the-serial-witness-stops), in their order. The new DS record
comes last.

## Restore on the same machine

A restore keeps the key files of the machine. Each zone that was served signed is held. Do the steps that the
restore prints, and see the section above.

## Restore on a new machine

A new machine does not know which serials your secondaries have, so each restored zone stops. For a signed
zone, only `tadoru zone witness raise` ends the stop.

1. Restore the archive with its passphrase. The output names the commands.
2. Ask each secondary for its SOA record, such as with `dig soa @secondary <apex>`.
3. Choose the serial. Take the higher of two numbers: the serial that the restore names, and the highest
   serial of a secondary. Where no secondary answers, use the serial of the restore.
4. With the server stopped, run `tadoru zone witness raise <apex> <serial>`.
5. Start the server, and end the hold as above.
6. Ask each secondary again. Each one must have a serial past the one that it had.

[The serial witness](backup.md#the-serial-witness) has the rest of the rules.

## Turn signing off

A resolver that still has the DS record refuses an unsigned answer. So the DS record goes first.

1. Remove each DS record of the zone at the parent, and each trust anchor.
2. Run `tadoru zone signing off <zone-id>` while the server runs. It sets `enabled = false` in `[signing]`.
   The server refuses this while the parent can still have the record, and says what is missing. The wait is at
   least 7 days, or 10 days where the server never saw the TTL of the DS record. It is longer for a long TTL.
   When the server sees each server of the parent without the record, the wait begins.
3. Run the command again after the wait. The server then serves the zone unsigned.

For a name of local use, such as one below `home.arpa`, the server cannot look at the parent. Remove each
trust anchor, and run `tadoru zone signing override <apex> --leave`. For another private name, such as
`corp.lan`, the steps above work.

Where a `[[forward]]` or a stub covers the name or its parent, the server cannot look at the parent either.
There, the server counts no wait, so count it yourself. From the moment when no server of the parent has the
record, wait 7 days, or the largest TTL that the record had and 3 days where that is longer. Then run
`tadoru zone signing override <apex> --leave`. If you run it earlier, each resolver that still has the DS
record refuses the zone.

You can also run `--leave` to end the signing now. Resolvers that still have the DS record then refuse the
zone.

`enabled = false` at the top of `zone.toml` turns off the whole zone, and each name answers SERVFAIL.

### Sign the name again

After `--leave` or `--delete-zone`, the server does not sign the same name again at once. An administrator
must first say that the old DS records are gone. With an old DS record at the parent or in a cache,
resolvers that check signatures refuse the zone with its new key.

1. If you removed the zone, add it again.
2. Make sure that no server of the parent zone has the DS record of an old key.
3. From the moment when the last server dropped it, wait 7 days. If the TTL of that record and 3 days are
   longer, wait that time.
4. Run `tadoru zone signing on <zone-id>`. The server refuses it, and the refusal gives a mark.
5. Run `tadoru zone signing on <zone-id> --old-ds-is-gone <mark>`.

[`tadoru zone`](cli.md#tadoru-zone) says more about the mark.

## Go back to an older build

Do not run an older build on the state root of this build. Some builds refuse it, and some start and serve old
files. An older build also refuses `[signing]`. So for each signed zone:

1. Turn signing off with this build, and remove the `[signing]` table from `zone.toml`.
2. Ask each secondary for its SOA record and its DNSKEY records. When each one has the unsigned zone, go on.
   Write down the highest serial.
3. Follow [Going back to an older build](backup.md#going-back-to-an-older-build), and raise each zone to that
   serial.
