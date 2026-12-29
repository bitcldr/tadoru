# The differential test against BIND

This server and BIND serve the same zones, and both answer the same list of questions. Each
answer must agree in its response code, its AA, TC and RA bits, and the records of each section,
in any order. The test holds the zone lookup that [the zones page of the manual](../../docs/server/zones.md)
describes: cuts, glue, DS at a cut, wildcards and DNAME.

One more pair of forms compares this server with Unbound, where both resolve and validate:
[Validation against Unbound](#validation-against-unbound).

One pair of forms starts no server and has two outside programs judge the signed zones of this one:
[The signed zones under two outside programs](#the-signed-zones-under-two-outside-programs).

One pair of forms has BIND hold the parent of zones that this server signs:
[The zones that this server signs](#the-zones-that-this-server-signs).

BIND runs in a container, so `cargo test` does not run it. `scheduled.yml` runs it each Sunday, and a run by hand
selects the `differential` or `all` suite. `tadoru/tests/differential.rs` holds the fixture under `cargo test`: every file
validates, the zones read as one set, and every question reads.

## Run it

You need `docker`, `dig` and `python3`. The forms with BIND as the primary also need `nsupdate` and `curl`,
`--bind-zonemd` and `--bind-signed` need `curl` alone of those two, and the
forms of catalog zones need `curl`, and `--catalog-producer` also needs `nsupdate`. `--xot` needs `curl`, `nsupdate`, `openssl` and a `dig` with `+tls` (BIND 9.18 or later). `--tsig` needs `curl`, and runs
nsupdate and faketime in the container of BIND. The forms with Unbound need `curl`.

```bash
cargo build --release --bin tadoru
./tools/differential/run.sh
```

The script starts this server on 127.0.0.1:5300 and BIND on 127.0.0.1:5301, asks both every
question over UDP, prints one line per question, and stops both. It refuses to start where
something already answers on either port, so it never compares one server with itself, and it refuses two forms in one
run. The exit status is 0 where every answer
agrees. `--ours` and `--theirs` move the ports, `--binary` names another build, and `--base`
names another image to install BIND on.

`--exports` serves BIND what `tadoru zone export` prints for each zone, rather than the files. Once
BIND answers, and before the questions, `named-checkzone` reads each export and the file it came
from. A line about the export that the file does not get stops the run. The fixture has
delegations with no glue on purpose, and `named-checkzone` warns about those in both. So the run
holds the export writer to two things: BIND reads its text, and the zone that BIND serves from it
answers each question as this server does. The workflow runs every form of this page.

## BIND as a secondary

```bash
./tools/differential/run.sh --secondary
./tools/differential/run.sh --control
./tools/differential/run.sh --notify-control
```

`--secondary` makes BIND a secondary of every zone of the fixture, the zone with an ANAME included.
BIND gets no zone file. It takes each zone over AXFR from this server, as a secondary on another
machine would. Each `zone.toml` of the fixture has a rule that lets 127.0.0.1 transfer the zone.

- BIND runs in the network of the host, so it reaches this server on 127.0.0.1, and this server
  sees the address that the rules name. No port is published. `named.conf` binds BIND to
  127.0.0.1 on the port of `--theirs` alone, with no control channel and no NOTIFY, and `-4` keeps
  it to IPv4.
- The run waits up to 30 seconds for BIND to load each zone that must load. A zone has loaded when
  BIND answers its SOA with AA set. A zone that has not loaded stops the run, and the message names
  it.
- The zone with an ANAME must not load: no transfer carries an ANAME. The run checks that BIND
  logged the refusal of its transfer, and that BIND does not hold it.
- `sockets.py` reads the open sockets of BIND and of this server, and stops the run where either
  listens beyond loopback. BIND gets `SYS_PTRACE` in its container for this, because named runs as
  another user, and root in the container reads its open files only with it.
- The NOTIFY. The run gives `example.test` a REFRESH of one day and the notify list
  `127.0.0.1:` and the port of `--theirs`, in its copy of the fixture. It sets
  `outbound_addresses = ["127.0.0.1"]`, so the NOTIFY comes from the address that BIND knows as
  the primary, and no socket of this server is bound beyond loopback. Then `tadoru zone change`
  adds a record and moves the serial. BIND must hold the new serial within 10 seconds, log the
  NOTIFY of that serial, and answer the new record. A refresh of a day cannot do that, so the
  NOTIFY did.
- Then both servers answer every question, as in the other forms, at the new serial.

`--notify-control` checks that the NOTIFY is what moves BIND. The zone gets no notify list, and the
rest is the same. This server must serve the new serial, and BIND must keep the old one for the
10 seconds and log no NOTIFY. The exit status is 0 where it does, and no question is asked.

`--control` checks that the run can fail. It drops the transfer rule of `sub.example.test`, and
BIND must then load every other zone that it can serve, and not that one, within the 30 seconds,
and log the refusal. The exit status is 0 where it does, and no question is asked.

### IXFR over plain TCP

An incremental zone transfer (IXFR, [RFC 1995](https://datatracker.ietf.org/doc/html/rfc1995)) carries the changes of a
zone alone.

```bash
./tools/differential/run.sh --secondary-ixfr
./tools/differential/run.sh --secondary-ixfr-control
```

`--secondary-ixfr` is `--secondary` with `request-ixfr yes` in the options of BIND. BIND runs with `-d 3`, because it
says at the debug level 3 alone whether a response is incremental. It holds no zone at its start, so each first copy
still comes by AXFR. The other checks and the questions are those of `--secondary`. After the change of `example.test`:

- BIND must log that it asked for IXFR from the old serial, got an incremental response, and transferred the new serial.
- BIND logs the request and the response before it applies the response. Where it rejects the response, it takes the
  change by AXFR at once. So after its request, BIND must log one transfer status, which is `success`, and no AXFR.
- This server must log that it sent an `ixfr-incremental` answer from the old serial over `tcp`. It must log one AXFR
  of the zone alone, which is the first copy.

`--secondary-ixfr-control` checks that those lines can be absent. BIND asks for AXFR only, as in `--secondary`, and takes
the same change. Neither log may show an IXFR, and this server must log a second AXFR of the zone. The exit status is 0
where it does, and no question is asked.

## BIND as the primary

```bash
./tools/differential/run.sh --bind-primary
./tools/differential/run.sh --bind-notify-control
./tools/differential/run.sh --bind-control
```

`--bind-primary` turns the other forms round: BIND serves each zone of the fixture from a copy of its
files, and this server is a secondary of each, with `primaries` set to BIND on 127.0.0.1 and the port
of `--theirs`. The zone with an ANAME is left out, as in the other forms. Both servers and a second
BIND run on loopback. The second BIND listens on the port of `--second` (5302), in its own container,
and `sockets.py` holds all three to loopback. `nsupdate` changes the zones of BIND, and this server
answers over its API socket, which takes the user of the server as an operator, so `curl` is needed
too. A run takes about four minutes. Each step stops the run at its first failure and prints the
logs of all three.

- The first copy. Each zone loads from BIND by AXFR, and its serial is BIND's.
- The change. `example.test` has a REFRESH of a day, so only a NOTIFY moves it. A record added on BIND
  arrives within 10 seconds of the update, with the NOTIFY in the log of BIND. The log of BIND must
  show an IXFR from the old serial to the new one, and not an AXFR-style IXFR, because this server
  asks for IXFR and BIND can answer with the whole zone. The same change reaches the second BIND
  through this server, which holds `example.test` from this server with a REFRESH of a day too and
  logs its NOTIFY. One clock serves both: each server has 10 seconds from the update, and the run prints the seconds that
  each took. One change serves both checks: this
  server sends to one address a burst of two NOTIFY, then one in 15 seconds, and the start of the
  server has used the first.
- The answers. Both servers answer every question of `questions.txt`, as in the other forms.
- BIND stopped. `sub.example.test` has a REFRESH of 60 seconds, a RETRY of 10 and an EXPIRE of 100,
  the shortest timers that the bounds of a secondary allow. With BIND stopped, the copy must go
  through `retrying` and then `expired`, and this server must answer SERVFAIL. With BIND started,
  the copy serves again.
- EDNS EXPIRE. BIND 9.20 as a primary sends the option in the answer to a check, and not in the first
  message of a transfer. The EXPIRE of the SOA of BIND goes to 40, below the 70 seconds that this
  server holds as the least, and the run waits until the copy is loaded and its row says so. The
  load takes 70, which the run checks. The next check finds the same serial, and must set the
  deadline 40 seconds from the check, which is what BIND sent, and not 70. Then the EXPIRE goes
  back to 100. The run does not test the other side, where this server sends the option to a BIND.
- A primary behind the copy. BIND starts again with `sub.example.test` at serial 1, behind the copy.
  This server must fail the check with `behind`, keep the copy and go on serving it. The second BIND
  follows the same primary. BIND holds a refresh to 300 seconds at the least by default, so its
  options set `min-refresh-time 60` and `min-retry-time 10`. The run waits for both of its lines at
  the level info: the NOTIFY taken as up to date, and at its refresh the serial of the primary
  behind its own. BIND keeps its copy and serves it. The run reads the log of the second BIND from
  the start of the step only, and checks that this server is `retrying` with its deadline unmoved.
  It does not observe the expire timer of the second BIND.

`--bind-notify-control` is the control of the chain. `example.test` has no notify list on this
server. This server must still follow BIND, and the second BIND must keep its old serial for 10
seconds and log no NOTIFY. `--bind-control` is the control of the run. BIND does not let this server
transfer `sub.example.test`. The copy must stay unloaded with its last try naming the refusal, the
other zone must load, and BIND must log the denial. Neither control asks a question.

## ZONEMD of a zone of BIND

```bash
./tools/differential/run.sh --bind-zonemd
./tools/differential/run.sh --bind-zonemd-control
```

A ZONEMD record holds a digest of a whole zone ([RFC 8976](https://datatracker.ietf.org/doc/html/rfc8976)).
`--bind-zonemd` holds the check of that record by a secondary zone to a digest that this server did not make.
`zonemd/make.py` writes two small zones, `right.zonemd.test` and `wrong.zonemd.test`. Each has one ZONEMD record of
SIMPLE and SHA-384, with a digest that dnspython computes. In the second zone, the script changes one digit of the
digest. dnspython must then accept the first file and refuse the second. It runs with no network in the image of
`tsig-record/`, which `--tsig` builds too. BIND serves both zones on 127.0.0.1:5301. This server is a secondary of both,
with no `zonemd` key, so `zones.zonemd` holds.

- `right.zonemd.test` loads at the serial of BIND, and `secondary.verification.outcome` in its row is `verified`.
- `wrong.zonemd.test` stays unloaded. Its verification is `refused` with the reason `digest`, its last try says
  `zonemd: digest`, and this server answers SERVFAIL. BIND logs the AXFR that it sent, so the content was refused.

`--bind-zonemd-control` sets `zonemd = "off"` in both zones. `wrong.zonemd.test` must then load, with no verification,
so nothing but the ZONEMD check kept it out. The exit status is 0 where it does.

## A signed zone of BIND

```bash
./tools/differential/run.sh --bind-signed
./tools/differential/run.sh --bind-signed-control
```

`--bind-signed` holds the copy of a zone that another server signs to the signer and the validator of BIND. It runs in
the image of `tsig-record/`, which `--tsig` builds too. `dnssec-signzone` signs the records of `signed/body.zone`
twice: `nsec.signed.example` with a chain of NSEC, and `nsec3.signed.example` with one of NSEC3. BIND serves both
on 127.0.0.1:5301. This server holds `signed.example` as primary, with the DS record of each zone. It is a secondary of
both, with no `zonemd` key, so it asks that parent. A second BIND on 127.0.0.1:5302 is a secondary of this server.

- All three have the first serial, and `secondary.copy.denial` in the row of each zone names its chain.
- BIND gets a version with new signatures and the next serial, and no other change. NOTIFY brings it to this server and
  from there to the second BIND. Each leg is a real IXFR by the log of its primary, and its differences hold SOA and
  RRSIG records alone. This server spaces its NOTIFY to one address, so the second leg can take 30 seconds.
- This server starts again with the first BIND stopped, so it answers from its files. `delv` has the key of the zone as
  its one trust anchor. It must take an address, a wildcard, a name that does not exist and a type that does not exist.
- This server and each BIND give the same answer to each question of `signed/questions.txt`, most of them with DO.

`--bind-signed-control` takes the NSEC record of one name, and its signature, out of the first zone. BIND serves the
zone all the same. This server must refuse it for its chain and load the other zone. The exit status is 0 where it does.

## The zones that this server signs

```bash
cargo build -p tadoru --features settings/test-support
./tools/differential/run.sh --signing-gate
./tools/differential/run.sh --signing-gate-control
```

`--signing-gate` holds the signing of this server to the validator of BIND. No user can turn signing on yet. So the
run takes a debug binary with the hooks of the tests, `target/debug/tadoru` by default, and starts it with
`TADORU_TEST_SIGNING=1`. A binary that does not open that switch ends the run. It needs cargo too.

- A test of `signer` writes a key file for each of six zones below `gate.example`: RSA, P-256 and Ed25519, each
  with NSEC and with NSEC3. The keys are test keys. This server signs the zones on 127.0.0.1:5300.
- `dnssec-signzone` signs `gate.example`, with the DS records that `tadoru zone signing show` prints. One BIND
  serves it on 127.0.0.1:5301.
- A second BIND on 127.0.0.1:5302 forwards each name to the server of its zone and validates nothing. No query
  leaves the host.
- `delv` asks that BIND and has the key of `gate.example` as its one trust anchor, so it takes a child only through
  its delegation. For each zone it must validate an address, a wildcard answer, a name that does not exist, a type
  that does not exist, an empty non-terminal, a CNAME, a DNAME, a delegation with no DS record and the DNSKEY set
  with the algorithm of the zone. Each denial of this server must use the chain that the zone names.

Then BIND, which holds the parent, takes 100 updates of `ed-nsec` and 100 of `p256-nsec3`, as a secondary of
both:

- `nsupdate` sends one update after the other: new names, a name that goes, a lifetime, a wildcard, and a cut above
  a name, which the next update takes away. Each update must move the served serial by one. Each twentieth has an SOA
  that asks for a serial 1000 ahead, and the zone must serve exactly that one.
- The run keeps a copy of the zone at each serial, and `dnssec-verify` must take all 100 copies of each zone. It must
  refuse a copy with one changed address.
- BIND takes the updates in groups of at most 20, after a NOTIFY of the run, because this server starts six transfers
  a minute for one address. Each group but the last one ends with a cut in place. BIND must then hold the same records
  as this server. The log of this server must name one transfer for each group, from the serial before it, with one
  difference for each update, and no whole transfer after the first copy.
- The run does not compare BIND at each serial, so it does not show two wrong differences of one group that cancel each
  other. A test of the crate `config` applies each difference strictly.

BIND is also a secondary of two more zones, `p256-nsec` and `ed-nsec3`. The run
goes on with a renewal of their signatures and no other change:

- BIND takes each zone by AXFR. With this server stopped, `delv` must validate the same nine answers from the copy.
- A signature is due when half of its days are over, and these two zones ask for 14 days. So BIND, the resolver,
  `delv` and then this server start again with a clock 10 days forward, with faketime in the container of the BIND
  tools. All of them need that clock: a new signature starts in the future of the true time. The clock cannot go
  back instead, because this server refuses to sign where its clock reads earlier than its build. faketime moves
  the wall clock alone: with the monotonic clock forward too, a timed wait of this server would end days later.
- The server renews the signatures. NOTIFY brings the new serial to BIND, which must take it by IXFR or AXFR. The run
  prints which. The server spaces its NOTIFY to one address, so this can take 30 seconds.
- The difference from the old serial must hold SOA and RRSIG records alone, and the new signatures must end later.
  The server keeps a difference only where it is smaller than the whole zone, so these two zones have more data than
  signatures.
- `delv` must validate the nine answers from the renewed copy of BIND, with this server stopped again.

The run ends with the restore of a backup, with BIND as a secondary of `p256-nsec` that is ahead of the new
server:

- This server writes a backup before the renewal, with a passphrase for the key files. After the backup it takes
  the source serial 50000 and one new record, and BIND takes that version.
- `tadoru restore` puts the backup into empty roots. The zone answers SERVFAIL, and `tadoru zone signing override
  --serve` is refused until `tadoru zone witness raise` ran with the serial that the restore names.
- That serial is below the one of BIND, so BIND keeps its copy and logs the two serials.
- After a raise to the serial of BIND, BIND must take the next serial. The DS records of the zone are the same as
  before the backup, and `delv` must validate the nine answers from that copy.

`--signing-gate-control` changes one digit of one DS record. That zone must then fail each question, and the other
five must pass. Then `delv` gets the anchor of another key, and each zone must fail. Then this server starts again
with the clock one day forward, so no signature is due, and it and BIND must keep each serial. The exit status is 0
where all of it holds.

## The rollover gate

```bash
cargo build -p tadoru --features config/test-support
./tools/differential/run.sh --rollover-gate
./tools/differential/run.sh --rollover-gate-control
```

`--rollover-gate` has this server replace the ZSK of a zone, while real software asks for the zone each second. No
answer may fail. Then the signing of the zone ends. A run takes about 13 minutes and the control about 7. Both need
cargo, and a debug binary with two switches of the tests: `TADORU_TEST_SIGNING=1` opens signing, and
`TADORU_TEST_SIGNING_PACE=1` makes each day of a wait 10 seconds. No release build has them.

Each program has an address of its own on an internal Docker network, 192.0.2.0/24, with no port published and no
route out. The looks of this server ask port 53 at an address that is not loopback, so loopback does not fit. The
run stops where a network of Docker already has these addresses, so it does not run beside `--local-root` or
`--unbound-scratch`.

| Address    | Program     | Role                                                                     |
| ---------- | ----------- | ------------------------------------------------------------------------ |
| 192.0.2.1  | BIND        | The root and the parent `gate.example`, both signed                      |
| 192.0.2.3  | this server | The primary of `split.gate.example`, with a KSK and a ZSK                |
| 192.0.2.4  | BIND        | The secondary, which is late once                                        |
| 192.0.2.10 | BIND        | `full`, a resolver that validates                                        |
| 192.0.2.11 | BIND        | A cache that does not validate                                           |
| 192.0.2.12 | BIND        | `below`, a resolver that validates, keeps nothing and asks that cache    |
| 192.0.2.20 | Python      | The asker, `rollover-asker.py`                                           |

`below` gets an old signature from the cache with a new DNSKEY set, or the reverse. A resolver with one cache hides
many of these mixes.

The lifetime of a record is real time. This server gives a DNSKEY set an hour, and its wait is 31 seconds here. So
each cache of the run keeps a record for 25 seconds at most, below the shortest wait. The run fails where a resolver
gives a DNSKEY set a longer lifetime. So the run proves the order of the steps and that each wait is kept. It does
not prove that the true lengths fit the true lifetimes.

The steps, with their waits at this pace:

- The parent names a third server, which does not have the zone. The answer of the API names it as the one that did not
  confirm. The parent drops it, and it must hold the DS record back for 70 seconds more, the 7 days that such a
  server stays in the list.
- The DS record is ready after 70 seconds more. The run puts it into the parent, and then the asker starts.
- The ZSK is due after 300 seconds, the least age that a zone can ask for. First an old key file has the
  last number that a key file can have, so the start fails. It must fail three times. The run then deletes the file, and
  the start must work, so a later try also comes at the pace.
- The new ZSK is published. The secondary still has the version of before, because the run gave it the address of a
  primary that does not answer. For 62 seconds, twice the wait, this server must not go on. The run then gives the
  secondary its primary back. The new ZSK must sign 31 seconds after the secondary has the new version, and
  not earlier.
- The old ZSK must go 70 seconds after the secondary has the new signatures, and not earlier.

Each second the asker asks both resolvers for a new name below a wildcard, a fixed name, a new name that does not
exist and the DNSKEY set. An answer is good with the expected code, the expected data and the AD bit, in 3 seconds, and
there is no second try. The judge ends with "no result" where more than 2 seconds went by between two rounds, where
a stage has fewer than 10 rounds, or where an answer has no line. Each kind of answer must show both ZSKs in the run and
the new one alone at the end. At each stage the zone of this server and of the secondary must be the same, and
`dnssec-verify` must take both copies.

Then the signing ends, in the order that the [page of the signing](../../docs/server/signing.md) gives. The asker
starts again for it:

- `PATCH /api/zones/{id}` sets `signing.enabled` to `false` while the parent has the DS record. This server must
  refuse that, and the refusal must say to remove the record first. The zone does not change.
- The parent drops the DS record. The run sends the same change every few seconds. Once a look saw the change of the
  parent, each refusal must say that the wait is not over. The change must be taken 70 seconds after the parent
  changed, the 7 days of the DS record, and not earlier.
- The zone then has no record of DNSSEC and a later serial, and the secondary takes it. No resolver may fail at any time.
  Before the parent changed, each answer has the AD bit. At the end none has a signature.
- The key file is not in its place. This server starts again with no table `[signing]` and keeps the serial, so the zone
  is ready for the way back to an older build. The tests of `tadoru/tests/downgrade.rs` have the rest of that way.

`--rollover-gate-control` lets the caches keep the DNSKEY set for its hour. `below` must then fail for new names once
the new ZSK signs, and no answer may fail before that. This shows that the run sees a wait that is too short. Then the
resolvers start again with empty caches, and `tadoru zone signing override --leave` ends the signing with the DS record
at the parent. Both resolvers must then fail for new names, and no answer may fail before. This shows that the run sees
a signing that ends too early.

The run does not reach the time between two looks at a held name. A test of the crate `tasks` has it.

## The local root

```bash
cargo build -p tadoru --example local_root_replies
cargo build --release --bin tadoru
./tools/differential/run.sh --local-root
```

The tool builds in the dev profile. The release profile of the workspace has thin LTO and one
codegen unit, which costs minutes, and the tool needs none of its speed. From an empty target
folder the dev build took 92 seconds here, on 32 cores.

`--local-root` holds the replies that the walk reads from a local copy of the root (RFC 8806) to
those of BIND as the authority of the same root. The walk never puts those replies on the wire, so
the example `local_root_replies` of the binary crate does it for the run. It makes a scratch root
signed by a new key of `test-signing`, with a ZONEMD record of SIMPLE and SHA-384. It writes the
zone for BIND, one record to a line, and the trust anchor file of a state root that trusts the key.
Then it answers on 127.0.0.1:5300 from the index of a copy of the same records, with the reply of
`RootIndex::reply` and the ID of the query. No reader of a zone file stands between the two sides.
`--replies` names another build of the tool.

The scratch root holds the apex with two root servers, `com` with a DS set, and `net` without one.
The SOA set has a lifetime of 7,200 seconds and a MINIMUM of 3,600, so the SOA of each denial shows
the lesser of the two (RFC 2308 section 3). Each NSEC set has 3,600, as RFC 9077 asks of a signer.
The glue of the root servers is 192.0.2.1 and 192.0.2.2, and every other address is in
192.0.2.0/24 or 2001:db8::/32.

- Before BIND serves the root, `dnssec-verify -z` of the image of BIND checks its signatures and its
  NSEC chain. `-z` lets the one key with the SEP bit sign every set.
- BIND runs in the network of the host, on 127.0.0.1:5301 alone, as a primary of `.` that lets
  127.0.0.1 transfer it. `sockets.py` holds BIND and the tool to loopback.
- `compare.py --local-root` asks both the questions of `local-root/questions.txt`, each over TCP with
  DO set, so no reply is cut to a size. Every record is compared with its lifetime, the SOA of each
  denial too.

BIND serves each NSEC at the lifetime that the zone holds. A copy gives an NSEC no more than the
lifetime of the SOA of a denial (RFC 9077 section 3), so a root signed with longer NSEC sets would
differ. The fixture is signed as RFC 9077 asks, so the two agree.

Then this server runs with that BIND as the one source of its local root, and the copy expires:

- The fake root servers are two more containers of the image of BIND, at 192.0.2.1 and 192.0.2.2,
  the addresses of the glue of the two root servers. Each serves the same root and logs each query.
  The walk asks a root server only at an address that is not loopback, on port 53, so they run on
  a Docker network of their own, `--internal`, with no port published: only this host and that
  network reach them. The run stops where a network of Docker already holds 192.0.2.0/24, and
  where this host gets no answer from either of them. It counts only the `query:` lines of a log.
- This server gets `resolution = "recurse"`, `ipv6 = "disabled"`, the two fake root servers as
  `root_hints`, the key of the scratch root as its one trust anchor, a local root whose
  `primaries` is BIND, the least timers of `[zones]` (`min_refresh = 60`, `min_retry = 10`), and
  its metrics on 127.0.0.1:5303.
- The copy goes in force within 30 seconds, at the serial of BIND. One query of the run to
  192.0.2.1 must raise its count by one, which shows that a count can move. The run then waits
  until no try of the copy runs and the next is 15 seconds away at least, and checks afterwards
  that no try ended in the window. In that window a TLD that does not exist gets NXDOMAIN with AD, and
  `com. DS` gets its DS set with AD, each asked once, because a second time the cache answers.
  Neither count moves, nor do `dns_upstream_queries_total` and `dns_local_root_fallbacks_total`,
  which counts each question of the root that the walk sends to the root servers.
  `dns_below_root_queries_total` does not move either, so the copy answered with no query at all.
  A query counts when its exchange ends. So the window starts only once that counter held still
  for 3 seconds, before the check that no try of the copy runs, and the window keeps its 15
  seconds. The last check of that counter waits 3 seconds too, so it sees the late count of a
  query that an answer did not wait for. `dns_local_root_answers_total` rises by two at least.
- The control of `dns_below_root_queries_total` comes after the window. `www.net. A` takes the
  referral to `net` from the copy, and the walk asks `ns.net` at 192.0.2.20, where no server
  answers. That query leaves, so the counter must rise within 10 seconds. A wrong name of the
  counter in the script then fails the run, rather than reading as 0 before and after the window.
- BIND stops. The SOA has a refresh of 60, a retry of 10 and an expire of 70, so the copy expires
  within 120 seconds, and its row says `in_use` false with the reason `expired`. After
  `POST /api/cache/flush`, another TLD that does not exist gets NXDOMAIN with AD, now from the fake
  root servers, which logged the question, and `dns_local_root_fallbacks_total` with the reason
  `expired` rises.

## BIND as a consumer of a catalog

```bash
./tools/differential/run.sh --catalog-consumer
./tools/differential/run.sh --catalog-control
```

`--catalog-consumer` makes this server the producer of two catalog zones (RFC 9432), `catalog.invalid` and
`catalog2.invalid`, and BIND their consumer. `example.test` and `sub.example.test` are the members of the first, and the
`named.conf` of BIND names no member: it has the two catalogs as secondaries of 127.0.0.1, and a `catalog-zones` block with
`default-primaries` of this server and `in-memory yes`. BIND runs in the network of the host with `-d 3`, because it logs
the change of ownership of a member at the debug level 3 alone. This server starts first, and BIND when this server
answers. Each catalog notifies BIND from 127.0.0.1. `curl` changes this server over its API socket with `PATCH
/api/zones/{id}`. A run takes about 2 and a half minutes, and the control half a minute.

This server gives one address two places for its NOTIFY, and a round that a reply ended holds one of them for 30 seconds,
with one round each 15 seconds past a burst of two. So each step waits 33 seconds after the last change, or after the start
of BIND, before its first change, and its NOTIFY goes out at once. The move makes three changes, and two of them send a
NOTIFY, which the burst of two takes.

- The members. Within 30 seconds, BIND answers the SOA of each member with AA set, and logs its transfer from this server.
- The join. `joined.test` joins the first catalog. Within 10 seconds, BIND answers its SOA with AA set, and logs the
  NOTIFY of the new serial of the catalog. The REFRESH of a catalog is longer than the run, so the NOTIFY brought it.
- The leave. `joined.test` leaves the catalog. Within 10 seconds, BIND answers its SOA with REFUSED, while its container
  runs, and logs the delete of the zone.
- The move. `example.test` moves to the second catalog with `catalog_leaving`, so the first lists it with a `coo`. The
  second catalog notifies nobody until BIND has merged the serial of the first that holds the `coo`, so BIND reads the two
  in that order. Then the second gets its notify list back, and its start round brings its new serial. The run asks for
  these lines of BIND, in this order: the change of ownership, the delete of the zone from the first catalog, its add from
  the second, and its transfer from this server. So BIND 9.20 serves no copy for a moment, and the run asks for the answer
  with AA at the end of the step.
- The epoch. A new `catalog_epoch` gives `sub.example.test` a new label. The run asks for these lines of BIND, in
  this order: the reset of the zone because its label changed, its delete, its add, and its transfer from this server.
  Then BIND answers its SOA with AA.
- Both servers listen on loopback alone.

`--catalog-control` gives the first catalog no transfer rule. BIND must log the refusal of its transfer, and answer the
SOA of each member with REFUSED for 30 seconds. The exit status is 0 where it does, and no question is asked.

## This server as a consumer of a catalog of BIND

```bash
./tools/differential/run.sh --catalog-producer
./tools/differential/run.sh --catalog-producer-control
./tools/differential/run.sh --catalog-cross
```

`--catalog-producer` turns `--catalog-consumer` round. BIND is the primary of two catalog zone files of the scratch,
`catalog.invalid` and `catalog2.invalid`, and of their members: `example.test` and `sub.example.test` from the fixture,
and two small zones of the scratch, `added.test` and `moved.test`. The catalogs have a REFRESH of a day, so only a NOTIFY
brings a change soon. BIND notifies this server of each change with `notify-delay 0`, takes the updates of `nsupdate` from
127.0.0.1, and writes their journal beside the files. This server copies `config/.` alone, so it holds no zone of the
fixture, and it has two zones of the kind `secondary_catalog`, `catalog-bind` and `catalog2-bind`, with `member_names`
`example.test`, `added.test`, `moved.test` and `bulk.test`. Its `node.toml` sets `clock_grace_minutes = 0`, because no
sync runs before the clock gate trusts the clock. A run takes about 4 and a half minutes, and the control a few seconds.

This server makes at most one sync of a catalog in 60 seconds. So before each change of a catalog, the run reads the last
sync of that catalog over the API socket, and where it applied, or its outcome is not known, it waits for the end of 61
seconds from it.

- The members. Within 30 seconds, each member of `catalog.invalid` appears here, with the label of the catalog of BIND,
  and answers its SOA with AA set. Then both servers answer every question, as in the other forms.
- The add. `nsupdate` adds `added.test` to `catalog.invalid`, and BIND logs that it sends the NOTIFY of the new serial.
  Within 10 seconds of the update, `added.test` appears here and answers with AA.
- The removal. `nsupdate` removes it. Within 10 seconds, its row is gone, and this server answers its SOA with no AA.
  The names are under `test.`, which this server answers itself with NXDOMAIN, as a name of special use.
- The new label. One update moves `sub.example.test` to a new label. Within 10 seconds, the member has the new label and
  a new id, and the row of the old id is gone. Then it answers with AA again.
- Two version records. A second `version` TXT breaks the catalog. Within 10 seconds, the copy of this server holds the new
  serial, the state of the catalog is `broken` with the reason of two TXT records, and the set of ids and labels does not
  change. A broken catalog makes no plan, so the serial of the report stays. When the second record goes, the plan reads
  the new serial, the state is `valid`, and the set is the same.
- Too many members. 60 more PTR records, against the `max_members` of 50, give the state `over-limit` at the new serial,
  with the same set. When they go, the state is `valid` again with the same set.
- The move. `nsupdate` adds a `coo` of `moved.test` to `catalog2.invalid`. Within 10 seconds, the member is `leaving_to`
  `catalog2.invalid.`. Then `nsupdate` adds `moved.test` to the second catalog with the same label. Within 30 seconds, it
  is made by `catalog2-bind`, with the same id and the same serial and time of its copy, and it answers with AA at each
  poll of the move. When the old PTR goes, the member stays in `catalog2-bind`, and `catalog-bind` refuses nothing.
- Both servers listen on loopback alone.

`--catalog-producer-control` lists `outside.test` in `catalog.invalid` too, outside `member_names`. This server must make
the three members in scope, not `outside.test`, and name it in `refused` as `out-of-scope`. The exit status is 0 where it
does.

`--catalog-cross` is the cross-check of the two sides. This server is the producer of `catalog.invalid`, as in
`--catalog-consumer`, and it makes no second catalog, so one catalog alone notifies. BIND consumes it on
127.0.0.1:THEIRS, and a second scratch server consumes it on 127.0.0.1:SECOND, 5302, with a secondary catalog zone of
`member_names` `example.test` and `joined.test`. The second server copies `config/.` alone, and its `node.toml` sets
`outbound_addresses` and `clock_grace_minutes = 0`. `member_names` is not `.`, because `.` takes no name that this server
covers already, and it answers the names under `test.` itself, as a name of special use. The catalog notifies both
consumers. Both are judged the same way, by AA for the SOA of a name. Within 30 seconds, both answer each member. Before
the join, BIND refuses `joined.test`, and the second server answers it with no AA. The join waits 33 seconds after the last
round of NOTIFY of this server, and 61 seconds after the last sync of the second server. Within 10 seconds of the join,
both answer `joined.test`. All three servers listen on loopback alone. A run takes about a minute.

## TSIG against BIND

```bash
./tools/differential/run.sh --tsig
```

`--tsig` holds the TSIG keys of this server (RFC 8945) to BIND 9.20, for each of the nine algorithms of this server:
`hmac-sha1`, `hmac-sha1-96`, `hmac-sha224`, `hmac-sha256`, `hmac-sha256-128`, `hmac-sha384`, `hmac-sha384-192`,
`hmac-sha512` and `hmac-sha512-256`. BIND runs from the image of `tsig-record/`, which adds dig, nsupdate, faketime and
dnspython of the same release to the image of `bind/`, in the network of the host, on 127.0.0.1:5301 alone. Every tool
of the run runs in that container, as the user of the run. The zones are small zones of the scratch, each with 200 TXT
records, so a transfer takes several messages. BIND gets `transfer-message-size 4096`.

- The keys. `tsig-keygen` of the image makes a secret for each algorithm, of the length of its hash, and BIND holds
  each key. `tsig-keygen` takes no truncated name, so `hmac-sha256-128` takes the secret of `hmac-sha256`. This server
  starts, and `tadoru tsig add --secret-file -` gives it each secret over its socket. So this server reads the base64
  of `tsig-keygen`, which ends in its padding. The run checks the padding of the secrets of 20, 32 and 64 octets.
- The escaped names. `tadoru tsig add` makes the keys `a\032b.key.test` and `a\"b.key.test`, and prints the `key`
  clause of each. BIND gets the clauses as printed, and its zone takes the key name from the clause.
- The loads. For each algorithm, BIND is a secondary of a zone of this server, and this server a secondary of a zone
  of BIND with `primary_key`, both under the key of the algorithm. Within 30 seconds each zone loads, at the serial of
  its primary. BIND logs each transfer in with its TSIG key and two messages or more, and each AXFR out with the key.
  This server gives one address 6 starts of a transfer a minute, so each secondary zone of BIND sends from an address
  of its own, `127.0.N.1`, and the rules of this server take `127.0.0.0/8` with the key. This server sends from
  `outbound_addresses = ["127.0.0.1"]`.
- The escaped zones load in BIND too, and its log names each key as `a\032b.key.test` and `a\"b.key.test`. BIND
  signs with the name that it read, and this server takes only the name that it holds, so the two read one name.
- The wrong key. `wrong.key.test` has one secret here and another in BIND. Once every other zone is in, neither zone
  of that key is: BIND logs the TSIG failure of its refresh, and the last try of this server says `tsig-badsig`.
- Both servers listen on loopback alone.

Then, for each algorithm, the tools of BIND against this server, the denials first. A check of the output of dig asks
for its lines: the status, AA, and the TSIG record with its algorithm name, its MAC Size and its error. dig and nsupdate
wait 2 seconds for an answer, and each tool runs under `timeout 30`.

- A query by `dig -y`: NOERROR with AA, signed as the name of the hash, such as `hmac-sha256.` for `hmac-sha256-128`,
  with the MAC that the key sends, 16 octets there.
- The AXFR. `tsig/tool.py axfr` asks with no key and under the key of the next algorithm, and each gets REFUSED, the
  second one signed by that key. Then `dig -y` gets the zone from SOA to SOA, every record, in two messages or more.
- An update. `nsupdate` with no key gets REFUSED, and `nsupdate -y` adds a record, which this server then answers.
- BADSIG and BADKEY: `dig -y` with another secret of the key, and with a key that nobody holds. NOTAUTH, with no MAC.
- BADTIME. `dig -y` under `faketime -f -200` gets a signed answer, inside the fudge of 300 seconds. Under `faketime -f
  -3600` it gets NOTAUTH and BADTIME, signed, with its own Time Signed and the time of this server in Other Data. The
  run sets `FAKETIME_DONT_FAKE_MONOTONIC=1`, so the timeouts of dig still hold.
- BADTRUNC. For each truncated form, `dig -y` sends its short MAC to the full key of the same hash, and gets NOTAUTH
  and BADTRUNC, with the whole output of the hash as its MAC Size. dig takes no BADTRUNC, so `tsig/tool.py trunc`
  sends the same short MAC and checks the MAC of the answer: signed by the full key, under the algorithm name of the
  request.

dig checks the MAC and the time of an answer before its TSIG error, so for each error it prints one line, which the run
asks for whole:

| Answer | The words of dig 9.20 |
| ------ | ---------------------- |
| BADSIG, BADKEY | `;; Couldn't verify signature: tsig indicates error` |
| BADTIME | `;; Couldn't verify signature: clocks are unsynchronized` |
| BADTRUNC | `;; Couldn't verify signature: tsig verify failure` |

A MAC that does not check gives `tsig verify failure`, which fails the run, for every answer but BADTRUNC. dig 9.20
prints those words for every BADTRUNC, also for the BADTRUNC of BIND 9.20, which BIND sends with no MAC. So for
BADTRUNC the run asks dig for those words, and `tool.py trunc` checks the MAC. `tool.py trunc` also sends the short MAC
to BIND, whose BADTRUNC must come with no MAC, and a change fails the run.

- The replay. `tsig/tool.py relay` listens on 127.0.0.1:5302 alone, passes each datagram to this server and back, and
  prints the first query or update that passed. `sockets.py --udp-only` holds it to loopback while it waits. A signed
  query is captured first, then an update that adds a record. Then the record is deleted. The captured update, sent
  again, gets NOTAUTH and BADTIME, signed, and so do its octets with another header ID: the replay book of this server
  holds its MAC. The record stays deleted. The older query, sent again, gets its answer, because a query meets the
  window of its time alone. `tool.py` checks each MAC itself, by RFC 8945 section 4.3, because dnspython checks only a
  MAC whose algorithm name is that of its key.
- NOTIFY in. An update of each zone of BIND brings this server the new serial within 10 seconds, by the NOTIFY of BIND
  signed by the key and an IXFR. The REFRESH is a day, so the NOTIFY brought it.
- NOTIFY out. The zone of `hmac-sha512-256` notifies BIND, signed by its `notify_key`. This server spaces its NOTIFY to
  one address, so it alone notifies, and the run waits for the end of its first round before its update. BIND holds
  the new serial within 10 seconds of the update, and logs the NOTIFY with the key.
- The wire name of the truncated forms. dig against BIND gets each answer signed as the name of the hash with the short
  MAC, as from this server. `tsig/tool.py probe` signs a query as dnspython names the form, such as `hmac-sha256-128`:
  this server answers it, signed under that name, and BIND answers BADKEY with no MAC. So this server signs as the name of the
  hash, the one name that both take. A change of the answer of BIND fails the run.

A run took 44 seconds here with the release build, and 59 with a dev build. The build of the image of the tools takes
about a minute the first time.

## Zone transfers over TLS (XoT)

```bash
./tools/differential/run.sh --xot
```

`--xot` carries AXFR and IXFR over TLS between this server and BIND 9.20 (RFC 9103), on loopback, in the network of the
host. This server answers plain DNS on 127.0.0.1:5300 and DNS over TLS on 127.0.0.1:5303 (`--tls-ours`). BIND answers on
127.0.0.1:5301, over TLS on 5304 (`--tls-theirs`) and, with a client certificate asked for, on 5305. A refusal of BIND, or a
refusal of this server for another reason than the one named, fails the run with status 1: no case is chosen while it runs.
`openssl` makes the certificate of BIND and one that is wrong on purpose, into the scratch, for two days. The certificate
of this server is its own, from `tls_self_signed = true` and `tls_server_name = "ns1.xot.test"`, a leaf that signs itself.
The run copies its `chain.pem` out of the private state root, where `pki/self-signed/current` names the directory, and BIND
takes that file as its authority (`ca-file`, with `remote-hostname`). Each zone is a revision of its own. The run takes two
phases, each with a server of its own and a state root of its own.

**Phase A: this server is the primary, BIND is the secondary.** Every rule is `from = ["127.0.0.0/8"]` with
`encrypted = true`, and each zone of BIND has a `transfer-source` of its own (127.0.1.1 and on), because one address starts
6 transfers a minute.

- The first copy. BIND takes `example.test` and `sub.example.test` over TLS, and `xotkey.test` under a TSIG key over TLS.
  The rule of `sub.example.test` names the pin of the key that BIND shows (`client_certificate`, mutual TLS), and BIND
  shows it from its `tls` block. This server logs the pin as `client_key`, and every transfer it logs has `transport` `tls`.
- A change. `tadoru zone change` adds a record to `example.test`. BIND must hold the new serial within 10 seconds, log the
  NOTIFY, answer the record, and this server must log an IXFR. The refresh is an hour, and the SOA query of BIND goes over
  TLS too, so nothing but the NOTIFY moves it.
- The answers to `questions.txt` agree.
- The denials, beside each pass. `dig +tls` with the client certificate of BIND gets NOERROR for `sub.example.test`, with
  the wrong one and with none REFUSED. A plain IXFR of `example.test` is REFUSED with `this zone transfers over TLS or QUIC
  alone`. A BIND that checks this server against the wrong authority logs `TLS peer certificate verification failed` and
  loads nothing. A BIND with no client certificate gets REFUSED for `sub.example.test`. A BIND with the wrong secret of the
  key gets REFUSED for `xotkey.test`. A BIND that asks for a plain AXFR of `example.test` gets REFUSED, and so does one that
  asks for `xotkey.test` over TLS with no key. For each, this server logs no transfer to the address that BIND sends from.

**Phase B: BIND is the primary, this server is the secondary.** BIND answers on its plain port for the questions and the
updates, on 5304 over TLS with `allow-transfer port 5304 transport tls`, and on 5305 with `ca-file` set to the certificate
of the client identity of this node, which the route `/api/node/transfer-identity` gives as `certificate`.

- The first copy by AXFR of `example.test`, with `primary_pins` and no name, and of `sub.example.test` over 5305 with
  `primary_client_certificate = true`, and of `xotkey.test` with `primary_key`. BIND logs the key of the transfer.
- A change on BIND by `nsupdate` arrives by IXFR within 10 seconds, brought by the NOTIFY of BIND. The answers agree.
- A plain IXFR from the plain port of BIND is REFUSED.
- The zones that must not load, each with its reason in `last_try.detail`. `wrongpin.test` with a wrong pin: `tls-pin`.
  `nocert.test` over 5305 with no client certificate: `tls-client-certificate`. `badkey.test` with another secret:
  `tsig-badsig`, and BIND logs the BADSIG.
- No clear text. A tripwire, `xot-tripwire.py`, holds UDP on both TLS ports of BIND for the whole phase and must see no
  datagram. Then BIND stops, the tripwire takes its TCP port, and a new zone makes a try: the first octet of the connection
  must be `0x16`, a TLS handshake. Port 53 needs a privilege and is not safe on a shared host, so the test of a plain
  listener on port 53 stays with the tests of the server, and this run holds the TLS ports.

BIND has no DoQ, so there is no case of QUIC here. `sockets.py` stops the run where either server listens beyond loopback,
and with `--expect-tcp` it asks for each TLS port. The run takes about 20 seconds.

## Validation against Unbound

```bash
./tools/differential/run.sh --unbound-scratch
./tools/differential/run.sh --unbound-control
```

`--unbound-scratch` runs this server and Unbound as validating resolvers. Both trust the same root key
and answer the same names. The two must agree in the response code and the AD bit of each answer. No
record is compared.

The run makes the tree that both walk, with new keys and at the time of the run. So no signature in it
goes stale, and no query leaves the host:

- `unbound/zones.sh` signs a root, the top-level domains `com`, `net` and `org`, and the zones below
  them. It runs in the container of Unbound with no network, and the keys stay there. `ldns-signzone`
  signs all of them but `org`, because it signs with more than 50 iterations of NSEC3, and
  `dnssec-signzone` does not. `dnssec-signzone` signs `org`, because it leaves the delegations with no
  DS record out of an opt-out range, and `ldns-signzone` does not. The top-level domain `test` is not
  there, because Unbound answers it by itself.
- Three containers of BIND serve the tree, one for each level, at 192.0.2.1, 192.0.2.2 and 192.0.2.3.
  They and Unbound, at 192.0.2.10, run on an internal Docker network with no port published and no
  route out. The run stops where a network of Docker already holds 192.0.2.0/24.
- This server runs on the host and listens on loopback alone, which `sockets.py` checks. It walks from
  192.0.2.1.
- One file, `anchor.key`, is the `trust-anchor-file` of Unbound. `unbound/anchors.py` makes the
  `trust-anchors.toml` of this server from the same file. It writes the built-in keys of the real root as
  removed, because a start adds each built-in key that the file does not name. The run stops where the
  health report of this server names other keys than that file.
- `unbound/compare.py` asks both servers each question of `unbound/scratch-names.txt`, in two passes. The
  second pass reads what each cache kept. Each line has the outcome that both must give, so two servers
  that both fail do not pass. No answer is a difference.
- The query log of the lowest level must show a question for a `www` name from each server.

A difference that has a reason goes in `unbound/scratch-known.txt`, with both outcomes. The line covers
that pair alone, and its question has no outcome in `scratch-names.txt`. Once the two servers agree, the
line fails the run as `STALE`, so it cannot outlive its reason.

`--unbound-control` checks that the comparison can fail. Its Unbound does not validate two zones. In
`ed25519.org`, which is sound, only the AD bit then differs. In `expired.com`, whose signatures are old,
the response code differs. The exit status is 0 where the comparison fails on exactly the lines of
`unbound/control.txt`.

### The names of the Internet

```bash
./tools/differential/run.sh --unbound --popular LIST.csv --record outcomes.txt
```

`--unbound` compares the two servers in the same way on the DNS of the Internet. It needs a host that can
send DNS queries out over IPv4. It asks a root server first, and stops where none answers. No workflow runs
it, because its result depends on zones that other people change.

- Both servers walk from their built-in root hints and trust the two keys of `unbound/root-anchors.txt`.
  Both use IPv4 alone.
- Unbound runs on a Docker network of its own. Its port is published on `127.0.0.1` alone, and the run
  stops where Docker shows another address. This server listens on loopback alone.
- The names are those of `unbound/live-names.txt`: signed zones, broken zones, and one zone for each
  algorithm. The differences with a reason are in `unbound/live-known.txt`.
- `--popular FILE` adds the A records of the first 1000 names of a popularity list, or of the first `--top`.
  Each line is `DOMAIN` or `RANK,DOMAIN`. You bring the list, because the repository holds no copy of one. The
  report gives the SHA-256 of the file, so a later run can use the same one. These names have no expected
  outcome, so the two servers only have to agree.
- Two servers with no network agree on SERVFAIL. So a SERVFAIL of both on a line with no expected outcome
  is `UNKNOWN`, which neither passes nor fails. The run says nothing where more than 5% of the popular names end
  so in a pass, or where no root server answers after the comparison.
- A server of the Internet can fail for a moment. So both servers are asked again, up to three times, where
  a server gave no answer, or SERVFAIL where an answer was due. Any other failure stands at once: a
  different AD bit, or an answer from a zone that must fail.
- The wait between two tries is 65 seconds. Unbound holds a failed key set for 60 seconds, which no option
  changes, and both servers hold a failed answer for 60 seconds by default. A failure that a server holds for
  longer can still outlast the three tries.
- The report has both outcomes of each try that failed, and lists each answer that passed on a later try
  alone. Read that list. A server that always fails on its first answer looks the same as a zone that failed
  for a moment.
- `--record FILE` keeps the outcomes of each try.

The exit status is 0 where no answer fails, 1 where one does, and 2 where the run could not compare or says
nothing.

`compare.py --record FILE` keeps the outcomes of a run, and `--replay FILE` judges such a file and asks
nobody. The last line of the file is `whole` and the number of passes. A file with no such line, or in which
a pass lacks a question, is refused, because that run stopped early.
`tadoru/tests/differential.rs` tests the comparison that way.

## The signed zones under two outside programs

```bash
./tools/differential/run.sh --signed-zone
./tools/differential/run.sh --signed-zone-control
```

`dnssec-verify` of BIND and `ldns-verify-zone` of ldns judge the signed zones of this server. They share
no code with it. No server starts here, and the run needs `cargo`, `docker` and `python3`.

- The ignored test of `crates/signer/tests/outside_programs.rs` signs the zones and writes each one as
  the server writes `signed.zone`. There are 32: P-256, Ed25519 and RSA with one key, Ed25519 with two
  keys, and four steps of a rollover, each with NSEC and with NSEC3. In a step, a CSK, a KSK or
  a ZSK comes in beside the active one, or the old ZSK goes out.
- Each has a first version of a day before, and a second one after a change. In the change, an address is
  another one, a name comes, and a name goes with the empty non-terminal over it. The test fails where the
  second version kept no old signature.
- No signature covers glue, so no program misses it. The test compares each record that the signer did not
  make with those of the source.
- Where the test wrote no file, too few or too many, the run fails and names the difference.
- Neither program reads a `signed.zone`. So `signed-zone.py` writes it as text, with one generic line of
  RFC 3597 for each record. It is a second reader of the format, and shares no code with the server. It
  does not prove the checksum and the digests, which need BLAKE3.
- Both programs run in the image of Unbound, with no network. Where one is not in the image, the run
  fails and names it.
- `dnssec-verify` gets `-z` for a zone where one key signs every set. Without it, it asks for a second key.

`--signed-zone-control` puts one fault at a time in a zone with NSEC and in one with NSEC3. The programs
do not find the same faults:

| The fault | `dnssec-verify` | `ldns-verify-zone` 1.8.4 |
| --------- | --------------- | ------------------------ |
| A signature is gone, or its last octet is another | refuses | refuses |
| An address is another | refuses | refuses |
| A record of the chain is gone, with its signature | refuses | refuses |
| The DNSKEY set is gone, with its signature | refuses | refuses |
| A TTL is not the one that was signed | refuses | accepts |
| The NSEC3PARAM record is gone, with its signature | refuses | accepts |

The control fails where a program accepts a fault that it must refuse. For the last two rows it prints
what `ldns-verify-zone` says and does not judge it.

The server itself does not sign a zone here, and nothing compares the file with the zone that a transfer
gives. That needs a command that signs a zone, which no build has yet.

## The zone with an ANAME

`zones/aname-test` holds an ANAME, which BIND reads in no file and which no transfer carries. So
BIND never serves it. `run.sh` leaves it out of `named.conf` as a primary, and makes BIND a
secondary of it with `--secondary`, to see the refusal. `compare.py --leave-out aname.test` asks
neither server the questions of that zone, and the report names each one it left out. It stops
where BIND answers the SOA of a zone left out with AA, which says that BIND serves it after all.
`run.sh` finds such a zone by a line of its records file that holds the type ANAME.
`tadoru/tests/differential.rs` reads the pattern of that `grep` out of `run.sh`, runs it on each
records file, and holds it to what the zone reader finds.

## The files

| File            | Holds                                                                     |
| --------------- | ------------------------------------------------------------------------- |
| `zones/`        | The zones, as a config root holds them. BIND reads the same `records.zone` |
| `config/`       | The configuration of this server, which resolves nothing                  |
| `questions.txt` | The questions: a name, a type, `rd` for the recursion bit, `noedns` for 512 bytes |
| `bind/`         | The image BIND runs in                                                    |
| `run.sh`        | Starts both servers, writes `named.conf`, and runs the comparison         |
| `compare.py`    | Asks both servers with `dig` and compares the answers                     |
| `bind-zonemd.sh` | The steps of `--bind-zonemd`, which `run.sh` reads with the helpers of `bind-primary.sh` |
| `zonemd/make.py` | The two zones of `--bind-zonemd` and their ZONEMD digests, on dnspython in the container |
| `bind-signed.sh` | The steps of `--bind-signed`, which `run.sh` reads with the helpers of `bind-primary.sh` |
| `signed/`       | The records and the questions of `--bind-signed`                          |
| `bind-primary.sh` | The steps of the forms with BIND as the primary, which `run.sh` reads    |
| `sockets.py`    | Reads where a server listens, for `--secondary`, `--bind-primary`, `--bind-signed`, the catalog forms, `--tsig`, `--xot` and the forms with Unbound, and refuses beyond loopback |
| `local-root.sh` | The steps of `--local-root`, which `run.sh` reads with the helpers of `bind-primary.sh` |
| `catalog-consumer.sh` | The steps of the forms with BIND as a consumer of catalog zones, which `run.sh` reads with the helpers of `bind-primary.sh` |
| `tsig.sh`       | The keys and the loads of `--tsig`, which `run.sh` reads with the helpers of `bind-primary.sh` |
| `tsig-checks.sh` | The checks of `--tsig` after the loads, which `run.sh` reads after `tsig.sh` |
| `xot.sh`        | The steps of `--xot`, which `run.sh` reads with the helpers of `bind-primary.sh` |
| `xot-tripwire.py` | A listener of TCP and UDP that records the first octet of each connection and each datagram, for `--xot` |
| `tsig/tool.py`  | The relay, the replay, the AXFR, the probe and the short MAC (`trunc`) of `--tsig`, on dnspython in the container of BIND |
| `catalog-producer.sh` | The steps of the forms with BIND as the producer of catalog zones, which `run.sh` reads with the helpers of `bind-primary.sh` and `catalog-consumer.sh` |
| `unbound.sh`    | The steps of the forms with Unbound, which `run.sh` reads with the helpers of `bind-primary.sh` and the network of `local-root.sh` |
| `signed-zone.sh` | The steps of `--signed-zone` and its control, which `run.sh` reads |
| `signed-zone.py` | Writes a `signed.zone` as a zone file of generic lines, with one fault for the control |
| `unbound/Dockerfile` | The image of Unbound, with the tools that sign the scratch tree. The base image is pinned by its digest and the packages by a time of the snapshot archive |
| `unbound/zones.sh` | Makes and signs the scratch tree |
| `unbound/anchors.py` | Makes the trust anchor file of this server from DNSKEY lines          |
| `unbound/root-anchors.txt` | The keys of the real root that are built into this server       |
| `unbound/compare.py` | Asks both servers and compares the response code and the AD bit      |
| `unbound/scratch-names.txt`, `unbound/scratch-known.txt` | The questions, and the differences with a reason |
| `unbound/live-names.txt`, `unbound/live-known.txt` | The same for `--unbound` |
| `unbound/control.txt` | The lines that must fail in `--unbound-control`                     |
| `local-root/questions.txt` | The questions of `--local-root`: absolute names, each with `do tcp` |

## The policy of both servers

BIND runs with `recursion no;` and `minimal-responses no-auth;`. This server has no forwarders,
so it resolves nothing either. A positive answer then carries no NS set in its authority section,
and the additional section keeps the addresses of the servers that an answer names. That is the
policy of this server, so the two answers can agree.

## The differences allowed

The first two differences are choices of this server, each for a text of an RFC, and `compare.py`
allows each one only in its narrow shape. The report names each question it allowed and why. Any other
difference fails.

In a referral, with or without aliases in front of it, this server also adds the addresses of a
server outside the cut that the zone holds as its own data. RFC 1034 section 4.3.2 step 3b asks for
"whatever addresses are available", and those addresses save a resolver a query. BIND adds the
glue alone. `compare.py` sets such a record aside where BIND's answer does not carry it and BIND
answers that same record as data when asked for it, so a wrong address still fails. The report
says `agree   lab.example.test. A, apart from 2 addresses outside the cut`.

Where the in-domain glue of a referral does not fit, RFC 9471 section 3 says that the server must
set TC. This server does. BIND puts one address per server, leaves the rest out, and sets no TC.
`compare.py` allows that where both answers carry the same code and NS set, BIND's answer lacks
in-domain glue, and the two agree when the question is asked again over TCP. The question
`www.big A noedns` holds it, with thirteen servers in both families in 512 bytes.

The third difference is a choice of BIND, and only `compare.py --local-root` allows it. For RRSIG at
a cut of the root, BIND 9.20 answers with the referral to the cut. The copy answers with AA and the
RRSIG records that the parent holds at the cut, over its DS and NSEC sets (RFC 4035 section 3.1.4).
`compare.py` reads both shapes from the same two servers in the same run. The answer of the copy
must hold exactly the RRSIG records of the cut that its own answers to DS and NSEC there carry. The
answer of BIND must be exactly its answer to NS at the cut. Any other pair fails, and no allowance
covers a lifetime.

## Why Debian's BIND

The image starts from Debian 13, pulled from the public mirror of Amazon, and installs the `bind9`
package from the archive of Debian. The image of ISC comes from Docker Hub, which limits the pulls
of an address, and a shared runner shares its address. The package is BIND 9.20, the version that
the run prints at the top. BIND 9.18 of Ubuntu 24.04 answers the same:
`--base public.ecr.aws/docker/library/ubuntu:24.04` runs it.

## Add a case

Add the records to a zone under `zones/`, and the questions to `questions.txt` beside the group they
belong to. Both servers must read the zone. Run the test, and read every new `DIFFER`. A difference
is a defect of this server, a defect of the fixture, or a choice of the design. A choice belongs in
the design file and in this file before `compare.py` allows it.

## The probe of a `(` that opens an entry

`layouts.sh` asks a narrower question than `run.sh`: how each reader reads a file, rather than how
each server answers. It decides the rule of an entry that opens with `(` on a line before its
first word (see [the zones page of the manual](../../docs/server/zones.md)). Some of those files are refused by one
reader, so they cannot be zones of `run.sh`, which needs both servers to read every zone.

```bash
./tools/differential/layouts.sh
```

`layouts/cases.py` writes 93 small zones. Each holds the record `above`, then one AAAA record in an
entry that opens with `(`. The cases cross what follows the `(`, where it stands, what the next line
starts with, and LF or CRLF. The example `master_dump` of the zone crate prints what this server
reads, and `named-checkzone -D` in the image of `bind/` prints what BIND reads. `layouts/compare.py`
prints one line per case: where the AAAA record lands on each side, or which side refuses the file.
The probe decides nothing, and its exit status is 0 where both readers ran on every case. A status
other than a reading or a refusal stops it. `--keep` leaves the cases and the readings in the
scratch directory. BIND runs with no network. `paren_cases` in `crates/zone/src/master.rs` builds
the same cases in the same order, for the table test that holds the reading decided for each.

## The record of the TSIG fixtures

`tsig-record.sh` records signed exchanges between tools that this server did not write, as test
data of `tadoru-core`. The tests of TSIG there read them with no network, each at the time it was
signed, so the code never checks a MAC only against itself.

```bash
./tools/differential/tsig-record.sh
```

It builds the image of `bind/`, then the image of `tsig-record/`, which adds dig and nsupdate of the
same Debian release, faketime and dnspython. One container runs with no network: named listens on
its loopback alone, on port 5301. `tsig-record/record.py` relays 127.0.0.1:5300 to it, and keeps
each message that passes, in each direction, as its octets. No port of the machine is published,
and the container is removed at the end.

There is one key per algorithm of this server, with a random secret as long as the output of its
hash, and BIND holds each one. Each key has a fixture in `crates/core/tests/fixtures/tsig/`, named
after the algorithm, with six cases:

| Case      | The tool and what BIND answers                                                      |
| --------- | ----------------------------------------------------------------------------------- |
| `query`   | `dig -y` asks for the SOA over UDP. A signed answer                                  |
| `axfr`    | `dig -y` asks for the zone over TCP. Several messages, each signed in the chain     |
| `update`  | `nsupdate -y` adds a record. A signed NOERROR                                        |
| `badtime` | `dig -y` under faketime signs an hour back. A signed BADTIME with the time of BIND   |
| `badsig`  | `dig -y` signs with another secret under the same name. BADSIG with no MAC           |
| `badkey`  | `dig -y` signs with a name that BIND holds no key for. BADKEY with no MAC            |

dig, nsupdate and BIND write a key name in full. dnspython writes it as a pointer where it ends in
the name of the question, so the fixture `pointer` holds a query of dnspython signed by the key
`xfr.example.test.`, whose name is a pointer into the question, and the signed answer of BIND.

Each fixture holds its key, with the secret in hex, the versions of the tools, the fudge, and for
each case the time at which it ran and each message in hex. A record makes new secrets and new
times, so every fixture changes. Record again only where a case is added or a tool must change.
`crates/core/tests/tsig_fixtures.rs` holds each fixture to its form, and checks each MAC under the
key that made it.
