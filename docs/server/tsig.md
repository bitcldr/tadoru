# TSIG keys

A TSIG key (transaction signature, [RFC 8945](https://datatracker.ietf.org/doc/html/rfc8945)) is a
name, an algorithm and a secret that this server shares with a peer. A message signed by the key
proves that its sender holds the secret. An address proves no sender, so a key is the way to know
who sent a transfer request, an update or a NOTIFY.

The server uses a key for these messages:

- A zone transfer that a rule of `[[transfer.allow]]` or `[[zones.transfer.allow]]` with `key`
  takes ([Transfers: `[[transfer.allow]]`](configuration.md#transfers-transferallow)).
- An update that a rule of `[[update.allow]]` with `key` takes ([Updates:
  `[[update.allow]]`](configuration.md#updates-updateallow)).
- The NOTIFY that a zone sends, with `notify_key` or `zones.notify_key` ([NOTIFY:
  `notify`](configuration.md#notify-notify)).
- The NOTIFY that a secondary takes, and each check of the serial and each transfer that it asks
  for, with `primary_key` ([The TSIG key of the
  primaries](configuration.md#the-tsig-key-of-the-primaries)).

Any other request that a key of this server signs gets a signed answer too, such as a query of
`dig -y`.

## A key

A key has three parts:

- The name is a domain name of at most 128 octets, such as `xfr.example.com`. The server compares
  names in any case, so it holds one key of each name.
- The algorithm is one of the nine below. `hmac-sha256` is the default.
- The secret is 16 to 512 octets. A secret that the server makes is as long as the output of the
  hash, 32 octets for `hmac-sha256`.

| Algorithm         | MAC octets | Hash    |
| ----------------- | ---------- | ------- |
| `hmac-sha1`       | 20         | SHA-1   |
| `hmac-sha1-96`    | 12         | SHA-1   |
| `hmac-sha224`     | 28         | SHA-224 |
| `hmac-sha256`     | 32         | SHA-256 |
| `hmac-sha256-128` | 16         | SHA-256 |
| `hmac-sha384`     | 48         | SHA-384 |
| `hmac-sha384-192` | 24         | SHA-384 |
| `hmac-sha512`     | 64         | SHA-512 |
| `hmac-sha512-256` | 32         | SHA-512 |

A name with a number after the hash sends a MAC cut to that many bits. `hmac-sha1` and
`hmac-sha1-96` are there for an old peer, so the server makes no secret for them: give the secret
of the peer.

The server holds 256 keys at most. They are in one file, `secrets/tsig/keys.toml` under the state
root, of mode 0600 in directories of mode 0700. The server writes the file while it runs, and
`tadoru tsig` writes it while the server is stopped. A file that does not
read gives the server no key at all: each signed request then gets BADKEY, and each rule by key
allows nobody. `tsig_keys` of the health report names the fault by a word of
[`TsigKeysReason`](api.md#schema-tsigkeysreason).

## Make a key

Make a key in one of three ways:

- `tadoru tsig add xfr.example.com` on the command line ([`tadoru tsig`](cli.md#tadoru-tsig)).
- `POST /api/tsig-keys` as an admin ([POST /api/tsig-keys](api.md#post-apitsig-keys)).
- The Shared keys page of the console ([Shared Keys](../console/shared-keys.md)).

With no secret given, the server makes one, and shows it once: in the answer of the creation, or
on the standard output of `tadoru tsig add`. No later answer, list or log line shows it. To use the
secret of a peer, give it in a file: `tadoru tsig add old.example.com --algorithm hmac-sha1
--secret-file old.key`.

## Give the key to a peer

`tadoru tsig add` prints a made secret as a `key` clause, which BIND and many other servers read:

```
key "xfr.example.com" {
    algorithm hmac-sha256;
    secret "<base64>";
};
```

Save it, as in `tadoru tsig add xfr.example.com > xfr.key`, and give the file to the peer over a
channel that you trust. A peer of BIND reads it with `include "xfr.key";`. The peer must hold the
same name, algorithm and secret.

## Name the key in a zone

A setting names a key by its name. The key itself is not configuration, so the name in a file and
the key in the key file are apart.

| Setting                                          | What the key does there                                     | Read more                                                         |
| ------------------------------------------------ | ----------------------------------------------------------- | ----------------------------------------------------------------- |
| `key` of `[[transfer.allow]]`                    | A transfer request signed by the key is allowed             | [Transfers](configuration.md#transfers-transferallow)              |
| `key` of `[[zones.transfer.allow]]`              | The same, for each zone with no rules of its own            | [Defaults of a zone](configuration.md#defaults-of-a-zone)          |
| `key` of `[[update.allow]]`                      | An update signed by the key is allowed                      | [Updates](configuration.md#updates-updateallow)                    |
| `notify_key`, `zones.notify_key`                 | The key signs each NOTIFY that the zone sends               | [NOTIFY](configuration.md#notify-notify)                           |
| `primary_key`                                    | The key signs the checks and the transfers of a secondary, and each NOTIFY that it takes | [The TSIG key of the primaries](configuration.md#the-tsig-key-of-the-primaries) |
| `key` of `[[update.forward]]`                    | A secondary forwards an update signed by the key to its primaries: signed again by `primary_key` where the server holds the key, and as it came where it does not | [Forwarding updates](configuration.md#forwarding-updates-updateforward) |

Three rules hold for each of them:

- A name that the key set does not hold allows nobody and signs nothing. The server warns of it
  each time a revision starts to run. A rule of `[[update.forward]]` with `from` is the one
  exception. It reads such a name as the key of a client, and warns of nothing.
- A key that a setting names cannot be removed. `DELETE /api/tsig-keys/{name}` answers 409
  `tsig-key-in-use`, and `tadoru tsig remove` refuses it. Take the name out of each setting first.
- A change of the key set needs no revision. The next request reads the new set. A NOTIFY round
  and a try of a secondary keep the key that they started with.

A primary zone that a secondary with the key can transfer, and whose NOTIFY the key signs:

```toml
# zones/example-com/zone.toml
name = "example.com"
notify = ["192.0.2.53"]
notify_key = "xfr.example.com"

[[transfer.allow]]
key = ["xfr.example.com"]
```

A secondary zone whose checks, transfers and NOTIFY one key signs:

```toml
# zones/corp-example/zone.toml
name = "corp.example"
kind = "secondary"
primaries = ["10.0.0.53"]
primary_key = "xfr.corp.example"
```

## What a signed request gets

A request signed by a key of this server, whose checks pass, gets an answer signed by that key.
The checks run in this order, and the first that fails gives the answer:

| The check that fails                                                         | The answer         | Signed |
| ---------------------------------------------------------------------------- | ------------------ | ------ |
| The TSIG record does not read, or is not the last record of the message      | FORMERR, no record | No     |
| The server holds no key of that name and algorithm                          | NOTAUTH, BADKEY    | No     |
| The MAC is shorter than half the hash or than 10 octets, or longer than the hash | FORMERR, no record | No |
| The MAC does not match                                                       | NOTAUTH, BADSIG    | No     |
| The time lies further from the clock here than the fudge of the request      | NOTAUTH, BADTIME   | Yes    |
| An AXFR, an IXFR off UDP or an update that came before, inside its window    | NOTAUTH, BADTIME   | Yes    |
| Such a request, while the book of replays is full                            | SERVFAIL           | Yes    |
| The MAC is shorter than the MAC of the key                                   | NOTAUTH, BADTRUNC  | Yes    |

An update of a secondary that a rule of `[[update.forward]]` forwards gets the answer of the
primary in place of BADKEY, where the server does not hold its key. The primary checks the key,
and the client checks the answer ([Forwarding updates](configuration.md#forwarding-updates-updateforward)).

An unsigned refusal carries the TSIG record of the request with the error and no MAC. Over UDP, an
unsigned refusal that comes out longer than its request gets no answer. A NOTIFY over UDP gets no
unsigned refusal. Each path names its own refusals: [An update that is
refused](troubleshooting.md#an-update-that-is-refused), [A zone transfer that is
refused](troubleshooting.md#a-zone-transfer-that-is-refused) and [A secondary does not hear of a
change](troubleshooting.md#a-secondary-does-not-hear-of-a-change).

## The clocks

The server signs each answer with a fudge of 300 seconds. It checks the time of a request against
the fudge that the request carries. A BADTIME answer carries the fudge of the request and the time
of this server. Keep the clocks of both servers right ([The time client](install.md#the-time-client)).

## Replays

The server keeps the MAC of each signed AXFR, IXFR off UDP and update until its window ends: 65,536
in all, and 8,192 for one key. A copy of one of them gets BADTIME. A full book answers SERVFAIL,
signed, until entries leave at the end of their windows. A restart empties the book, so a copy of a
request from before the restart passes inside its window.

The book also keeps the latest time that it saw. A clock can jump forward by more than the fudge
and then go back. A signed transfer or update whose window ends before that time then gets BADTIME.
This lasts until the clock passes that time, or until a restart.

## A secondary with a key

A secondary with `primary_key` signs each check of the serial and each transfer with the key. It
takes an answer only where the key signed it. It takes a NOTIFY only where the key signed it.
`last_try` of the zone names the reason of a failure, such as `tsig-badsig`. [A secondary whose
primaries fail the TSIG check](troubleshooting.md#a-secondary-whose-primaries-fail-the-tsig-check)
says what each reason means.

After a change of the key, the next try is a whole transfer under the new key. So is the next
try where the key in force did not sign the copy. [The TSIG key of the
primaries](configuration.md#the-tsig-key-of-the-primaries) says what that does to the copy and to
its own secondaries.

## Logs and metrics

These lines of the log are about TSIG:

| Line                                                                                                  | Level | Target                          |
| ----------------------------------------------------------------------------------------------------- | ----- | ------------------------------- |
| `refused a signed request`                                                                            | warn for a refusal of a key that the server holds, but FORMERR, once a minute at most for each key, with a count. debug for a FORMERR and for a name that the server does not hold | `pipeline` |
| `could not sign an answer`                                                                            | warn  | `pipeline`                      |
| `could not write the TC answer of a signed request`                                                   | warn  | `pipeline`                      |
| `could not sign a message of a zone transfer`                                                         | warn  | `server::tcp`, `server::doq`    |
| `a peer answered without a valid signature`                                                           | warn, or debug while the peer says the same | `tadoru::notify::task`, `tadoru::secondary` |
| `the TSIG key file does not read, so the server holds no TSIG key`                                    | warn  | `tadoru::secrets::tsig::served` |
| `a change of the TSIG keys is in place, and the sync after it failed, so a crash can still lose it`   | warn  | `tadoru::secrets::tsig::served` |
| `a change of the TSIG keys was not written`                                                           | warn  | `tadoru::secrets`               |
| `a change of the TSIG keys ended in a state that is not known, so no TSIG key serves`                 | warn  | `tadoru::secrets`               |
| `a change of the TSIG keys ended without its answer`                                                  | error | `tadoru::secrets`               |
| `a change of a TSIG key ended before it was logged`                                                   | error | `tadoru::secrets::tsig::routes` |
| `the task of the routes of the TSIG keys did not stop cleanly`                                        | error | `tadoru::secrets::tsig::routes` |

[Lines to look for](observability.md#lines-to-look-for) says what to do about each. A FORMERR, and a refusal for a
name that the server does not hold, log at `debug`. Anybody can send such a request with a name
that it makes up. To see those lines for one investigation, set `TADORU_LOG=info,pipeline=debug`. That
level also logs each query, so set it back after.

Three metrics count TSIG: `dns_tsig_requests_total`, `dns_tsig_replies_total` and
`dns_tsig_keys` ([Queries and answers](observability.md#queries-and-answers)).

## Backup and restore

The key file goes into an archive only sealed by the passphrase. So once the file exists, a backup
with no passphrase is refused. A restore with no passphrase leaves the keys of this server as they
are. [The passphrase](backup.md#the-passphrase) has the rest.

## What TSIG here does not do

- No TKEY ([RFC 2930](https://datatracker.ietf.org/doc/html/rfc2930)): each key is made by hand.
- No GSS-TSIG ([RFC 3645](https://datatracker.ietf.org/doc/html/rfc3645)) and no SIG(0) ([RFC
  2931](https://datatracker.ietf.org/doc/html/rfc2931)).
- No HMAC-MD5, which RFC 8945 forbids.
- No signed query to a forwarder or to the servers of the walk. A key is between this server and
  its peers of zones and updates.
- No key name in the query log. The row of a TSIG refusal holds its code and no key.
