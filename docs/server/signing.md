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
`--algorithm ed25519` gives an Ed25519 key. [Signing: `[signing]`](configuration.md#signing-signing) lists each
key of that table.

To use a key of your own, import it first and then turn signing on:

```bash
tadoru zone signing import home-arpa --key-file key.pem
```

The server makes no RSA key, so a zone with RSA needs an import. [`tadoru zone`](cli.md#tadoru-zone) says
what forms of a key the command takes, and what it does for each state of a zone.

## Add the DS record

Run `tadoru zone signing show <zone-id>`. While a DS record has the state `wait`, do not add it to the parent.
Each server of your zone must have the signed zone first, and old answers must leave each cache. That second
wait is always 7 days. When the state is `add now`, add the record. The command says what each wait lacks.

If you lowered a TTL of more than 4 days right before you signed the zone, wait until that old TTL is over too.

A private name, such as `corp.lan` or a name below `home.arpa`, has no public parent. Give its DS record to
the resolvers that check the zone, as a trust anchor. The server cannot see such an anchor. Before you end the
signing or give the zone a new key, change each anchor yourself.

## Keep the zone signed

The server renews the signatures by itself. `tadoru health` reports `renewal_failing` where a renewal is late,
and `expire_too_long` where the EXPIRE of the zone is too long. Keep the time client running.

This version does not change the key of a signed zone, and it does not change its `algorithm`, `split_keys`
or `denial`. It also refuses a record with a TTL above 4 days.

## Back up the keys

A backup takes the key of each signed zone, sealed with your passphrase
([The keys of signed zones](backup.md#the-keys-of-signed-zones)). A backup that a timer runs needs the
passphrase file too. Exit code 3 means that it wrote no keys, so treat it as a failed backup. Make a backup
after each new key, because an older archive holds the older key or none.

## A held zone

The server holds a name where nothing says which key the parent names. A held name answers SERVFAIL, and so
does each name below it. A restore causes a hold, and so does a start that finds the key file or the facts of
the signing lost. A hold never ends by time. The server ends it by itself only where it can prove the key.
[Signing: `[signing]`](configuration.md#signing-signing) has the whole rule.

You can end a hold by hand. Start the server, and run the command below. It prints DS records. Compare them
with the ones of the parent, and only then type the name:

```bash
tadoru zone signing override example.org --serve
```

With the server stopped, `--serve` works only for a zone that has a signed version on disk. The command has
two more ways. `--leave` ends the signing. `--delete-zone` deletes a signed zone whose records do not read,
with its files. Without a terminal, give the name in `--confirm`.

A key file from a backup can be older than the DS record of the parent. Resolvers then refuse the zone. Where
the name has no key file, restore again with the passphrase. If the archive has no key, give the zone a new one
with `tadoru zone signing import` or `tadoru zone signing on <zone-id> --new-key`, then run `--serve`. A new
key needs a new DS record. [Troubleshooting](troubleshooting.md#a-zone-that-the-serial-witness-stops) gives the
waits under `signing-held:`. Follow them, or resolvers refuse the zone.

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
2. Set `enabled = false` in `[signing]`, with `tadoru config edit zones/<zone-id>/zone.toml`. The server
   refuses this while the parent can still have the record, and says what is missing. The wait is at least 7
   days, and longer for a long TTL. When the server sees each server of the parent without the record, the
   wait begins.
3. Send the change again after the wait. The server then serves the zone unsigned.

For a private name, and where a `[[forward]]` or a stub covers the parent, the server cannot look at the
parent. There, and to end the signing now, run `tadoru zone signing override <apex> --leave`. Resolvers that
still have the DS record then refuse the zone. After `--leave` or `--delete-zone`, this version refuses to
sign the same name again.

`enabled = false` at the top of `zone.toml` turns off the whole zone, and each name answers SERVFAIL.

## Go back to an older build

An older build refuses the state root and the archives of this build, and it refuses `[signing]`. So for each
signed zone:

1. Turn signing off with this build, and remove the `[signing]` table from `zone.toml`.
2. Ask each secondary for its SOA record and its DNSKEY records. When each one has the unsigned zone, go on.
   Write down the highest serial.
3. Follow [Going back to an older build](backup.md#going-back-to-an-older-build), and raise each zone to that
   serial.
