# ACME DNS-01

Tracked in [#192](https://github.com/bitcldr/tadoru/issues/192).

## What

The ACME client of `08-encrypted-transports/06-acme.md` proves control of a name with a TXT record
in a zone that this server holds. `acme_challenge = "dns-01"` in `node.toml` turns it on. The server
writes the record, waits until the name servers of the zone answer it, asks the authority to check
it, and removes it after. No port 80 and no port 443 have to be open to the authority.

DNS-01 also brings wildcard names, such as `*.example.com`. An authority issues a wildcard name only
through DNS-01.

## Why

A goal of the phase, held by a live check of `00-phase.md`, is a certificate issued through a zone
that this server hosts. HTTP-01 and TLS-ALPN-01 need the authority to reach this machine on port 80
or 443. A homelab behind a router with no forwarded port cannot meet either. A cluster of two nodes
behind one name meets them on one node alone (`06-acme.md`, "A cluster"). DNS-01 needs only the
zone, which this server already serves to the internet.

## Spec

### The challenge ([RFC 8555](https://datatracker.ietf.org/doc/html/rfc8555) section 8.4)

- The record is a TXT record at `_acme-challenge.<name>`. For a wildcard name `*.example.com`, the
  name is `_acme-challenge.example.com`, because the authorization names the base name with the
  `wildcard` field (sections 7.1.4 and 8.4).
- Its value is the base64url encoding, without padding, of the SHA-256 digest of the key
  authorization. The key authorization is the token, a dot, and the thumbprint of the account key
  (section 8.1).
- The client tells the authority that the record is ready with a POST of `{}` to the URL of the
  challenge. The authority then queries the name through the DNS, from several places.
- An authority issues a wildcard name only through DNS-01. That rule comes from the Baseline
  Requirements of the CA/Browser Forum and from the policy of each authority, such as Let's Encrypt,
  not from RFC 8555.
- The name and its wildcard share one record name. Both TXT records stand there at the same time, one
  value per authorization.

### What the authority sees

The authority asks the name servers of the zone through the public DNS. So the record must be on
every name server of the zone before the POST, and the zone must answer the public internet. A
lifetime of 60 seconds keeps a resolver from holding a stale value of an earlier attempt.

## Design

### Configuration

`acme_challenge` takes a third value, `dns-01`. The binary checks the pair of `node.toml` and the
zones in the preflight of each revision, against the zones of the snapshot it is about to serve:

- Each name of `acme_names`, or the name below a wildcard, must sit in a primary zone of this server.
  A name elsewhere is refused, and the message names it.
- `_acme-challenge.<name>` can be a CNAME in that zone to a name in another primary zone of this
  server. The server writes the record at the target, because the authority follows the alias. This
  is the common way to keep a challenge out of a zone that changes rarely.
- The zone that receives the record must answer every address: its `query_from` holds every address
  (`08-zone-defaults.md`). With a CNAME, the zone that holds the alias must answer every address as
  well, because the authority reads the alias first. A zone narrowed to a network cannot answer the authority. Without this check the
  order fails after ten minutes rather than at once.
- A zone with `$INCLUDE` cannot take the record (`04-zone-files.md`), and is refused here.
- A zone with `enabled = false` answers nothing (`07-zone-types.md`), so it is refused as well, for
  the zone of the name and for the zone of the alias.
- The owner of the record, after the CNAME where there is one, must be a name that the zone can hold
  as data. An owner at or below a cut, or below a DNAME owner, is refused (`01-zone-lookup.md`). So is
  an owner that holds a CNAME other than the alias of the rule above, and one that holds data of
  another type than TXT.
- An owner whose TXT set has another lifetime than 60 seconds is refused. A set has one lifetime,
  so the record of the challenge cannot join it without changing the others (ADR-082). A set of 60
  seconds takes the record.
- A node that is not the primary of its cluster refuses dns-01 in its preflight, until phase 14
  decides how a cluster answers it (ADR-082).
- A wildcard name with `http-01` or `tls-alpn-01` is refused.
- `dns-01` on a server with no forwarders and no recursion is refused where the server finds no
  address for a name server of the zone. The wait resolves the address of each name server through
  the ordinary path. Such a server finds one only as an A or AAAA record of a zone of its own, or
  through a `[[forward]]` that the query for the name reaches.

The plan put this check in the validation of a generation. It runs in the preflight instead,
because `node.toml` is the file of one node and a generation is shared by every node. A generation
cannot be refused for what the `node.toml` of one node says. The preflight runs after the generation
is validated and before it becomes current on this node. `node_refusals` runs there, for
`console_listen` and for a forward that points at this node. The `tadoru` command line runs it too,
before it activates a revision while the server is stopped. No ADR places the check, so this needs
no new one. The wildcard rule needs `node.toml` alone, so `config` holds it where it reads the file.

The preflight sees the zones of one revision. A dynamic update can add a cut, a DNAME or a CNAME at
an owner later, with no new revision. So the five steps meet such a change where the record is
written. The add of step 2 refuses an owner that the zone cannot hold, and the order fails with a
problem that names the owner. A test adds a cut at the owner after the revision, and the order
fails at step 2.

As built, the first step reads `dns-01` and the wildcard names, and `acme::order::dns01_record`
gives the owner and the value of the record. The base name of a name for dns-01, without `*.`, holds
237 characters at most, because its owner `_acme-challenge.<base>` is a name of 253 at most. Until
the five steps landed, the preflight refused `dns-01` with "this build checks dns-01 and does not
answer it yet". So no order spent a limit of the authority on a challenge that nothing answered.
The preflight no longer refuses it. It keeps the checks of the list above, so a name whose record
has no place is still refused before any order.

As built, `config::cross_file::acme_dns01` holds the rules of the list above, and `node_refusals`
calls it with the zones of the snapshot. The zone of a name is
the zone that the query path answers it from, `Zones::covering_query`, and it must be a zone of an
operator. A built-in zone does not count, because the server writes no record into it. So a zone
of yours at `arpa` does not take a record under `resolver.arpa`, which the built-in zone answers
first, and the refusal names that built-in zone. A zone turned off below an enabled zone leaves the
name to the zone above, as a query does. Where no zone answers, a zone turned off with the longest
apex above the owner names the reason.

The owner is looked up as a TXT question. A referral is an owner at or below a cut, and a DNAME
rewrite is an owner below a DNAME. A CNAME at the owner sends the checks to its target, and a target
that is a CNAME too is refused. Then the owner is read as an ANY question, with the records turned
off at it. Data of another type than TXT is refused, and so is an ANAME of the owner itself. The
apex of a zone of its own for the challenge keeps its SOA and NS records.

Two cases pass on purpose. TXT records at the owner pass, because the five steps add one record to
the set and remove that one record with class NONE. A wildcard that answers the owner passes too,
even a wildcard CNAME or ANAME. The record that the five steps write makes the owner a name of its
own, and a wildcard answers only a name that does not exist (RFC 4592 section 3.3.1). So no alias
and no chain is served once the record stands. Review asked for a wildcard CNAME to be refused, and
the test `a_wildcard_at_the_owner_or_the_target_is_no_alias` holds why it is not.

`Zone::split` tells a zone that `$INCLUDE` splits, from the reader of its files. A zone stopped for
its journal is not refused here, because a stop clears at the next start.

A server has no route where it does not recurse and its forwarders are empty. On such a server, the
rule of the name servers reads the NS set at the apex of each zone on the way. It follows the query
path of the A and the AAAA question for each name server: a zone of an operator first, then a
`[[forward]]`, then a built-in zone. An A or AAAA record of the zone that answers is an address, and
so is one that a wildcard makes, because the query path answers with it. Any other answer of that
zone is none. A referral goes on to a `[[forward]]` at or below the cut, and glue alone does not
count, because such a server does not follow its own referral. A zone turned off answers nothing,
so the zone above answers in its place. The built-in zone of `resolver.arpa` answers ahead of a
forward and holds no address of a server. A zone refuses an NS name that is an alias or below a
DNAME itself.

### The responder

`ChallengeKind` in `crates/acme/src/order.rs` gains `Dns01`. A challenge is a token and a key
authorization, whatever the proof (`06-acme.md`). The order machine changes in one place. Today
`on_authorization` answers one authorization, polls it until it is valid, and only then reads the
next. A name and its wildcard share one record name. Answered in turn, the second value appears while
a resolver of the authority can still hold the first set for its 60 seconds. The second challenge
then fails with "incorrect TXT record". So for DNS-01 the machine first reads every authorization of
the order and adds every record. It waits for the name servers once, and then posts each challenge.
It removes every record at the end of the order, whatever the result.

As built, the machine gives `Step::Publish { challenges, then }` once every authorization is read.
Each challenge keeps the name of the plan, `*.` included, and `dns01_record` gives its owner and its
value. An authorization that is valid already adds no record. After the answer to the first check,
the machine asks for each other check in turn, and then polls the authorizations from the first
that was pending. `Run::order` then runs the five steps below for each record.

The task of `acme` cannot write a zone, because the command applier of `config` owns the journal. It
hands the challenge to the binary through a closure of `Sinks`. The binary asks `config` for a
request, `Payload::AcmeRecord`, with the origin `ChangeOrigin::Acme { zone }` (ADR-082). Only
`config` makes one, from the live `node.toml`, a name of its `acme_names` and the value. The binary
submits it through `ConfigManager::submit_acme_record`, the one entry point of the payload.

The request is not an update of RFC 2136, so no update policy applies. Turning on dns-01 is the
authorization. The applier builds one TXT record of class IN, so the command cannot change another
name, type or value. An add writes the record with a lifetime of 60 seconds. A removal matches the
value, whatever the lifetime of the set, and deletes that one record, as class NONE does in
[Dynamic updates](05-dynamic-updates.md). So two values at one name come and go one at a time. The
transaction of a removal records the record as the zone holds it, because a replay compares its
lifetime. The journal, the serial and the freeze apply as they do to an update.

The add places its owner again under the lock of the applier, with the function that the preflight
calls. The removal proves itself by the row of its add, which the ledger keeps until the removal
settles, and does not place again. A removal of a record that is gone succeeds, and writes nothing.

The order of the steps for one order:

1. Choose the id of the add. Write the name, the zone, the owner, the value, the digest of the
   placement and that id into `pki/acme/challenges.toml`, and sync it. An order in progress has no
   certificate directory yet, because `Store::write_certificate` makes that directory after the
   issue. So the pending challenges get a file of their own.
2. Add the record through the command with that id, and wait for its outcome. Where no outcome
   comes, send the same id again, after a restart too.
3. Wait until every name server of the zone answers it (below).
4. POST to the challenge, and poll the authorization as for HTTP-01.
5. Remove the record through a command, whatever the result. Each try chooses a new id for the
   removal and writes it into the line before the command goes. Remove the line only after the
   outcome settles as applied, gone or final.

The wait of step 3 is a check of propagation to the name servers. It proves nothing about the cache
of a resolver that the authority uses. A resolver that asked before the record existed can hold the
denial for the negative lifetime of the zone (RFC 2308 section 5). So a retry after a failed
challenge waits at least that lifetime before it adds the next record, and the warning says so.

Each outcome of the command is typed, as the table of ADR-082 lists. An unsettled outcome keeps the
line, and the task sends the same id again. A removal refused for a frozen zone, a zone stopped for
its journal or a zone turned off keeps the line too. The task tries it again every 10 minutes, and a
start tries every line of `challenges.toml`, whatever became of the order. A removal of a zone that
is not held, or that its add does not prove, is final. The line then goes, with one line in the
log.

As built, `Run` takes the publish step of the order machine. For each challenge it asks the binary
for the placement (`Sinks::place_dns01`). It writes and syncs the line with the name, the zone, the
owner, the value, the digest of the placement and a new add id, and then it sends the add. The
digest of the placement is the SHA-256, in hex, of the name of `acme_names`, the id of the zone and
the owner in lower case, each with its length first. The add carries the zone and the owner of its
line. The binary answers a known id from its row first, and it refuses an add for good where the
name now places elsewhere.

A command that does not settle is sent 3 times in all, 1 second apart: the add with its one id, and
a removal with a new id for each try. A refused add drops its line and fails the order with the
reason. An add that did not settle keeps its line, and so does an add refused after a try that did
not settle. Each try runs as a task of its own, and the removals wait for every try that still runs.
After the order, whatever its result and after its timeout too, the record of each add that went to
the applier is removed, within a deadline of 60 seconds of its own. Every line gets one try before
any pause.

An applied, gone or final removal drops the line, and one refused for now, or never settled, keeps
it. A removal whose add is held but not yet activated does not settle, so its line stays.
`make_dir` syncs the parent of each directory on the way to `challenges.toml`, at each call. The file
is written atomically, with a strict sync of its directory.

As built, `Run::sweep_dns01` reads every line of `challenges.toml` and removes its record by the
rules of step 5. The task sweeps at its first turn after a start, and every 10 minutes while lines
stay (`SWEEP_EVERY`). A sweep waits behind the clock gate, runs before the order of its turn, and
has a deadline of 60 seconds. It never takes the line of an add try that still runs. A kept line
warns at its first refusal and logs at debug after that.

A backup holds `challenges.toml` with the rest of `pki/`, and the ledger, and no journal. At its
end, `tadoru restore` gives each row of an add that no line names a line, so the task removes its
record. It drops a line whose add the restored ledger does not hold, and lists that record as a
candidate. It also lists a TXT record at the owner of a name of `acme_names` that no line names,
such as one that a checkpoint wrote. A candidate can be a record of the operator or of another
client, so the list says to check each one, and not to delete one on its word.

As built, the ledger keeps each ACME command in words beside its digest: the zone, the owner and the
value (migration 8 of `control.sqlite`). `ControlStore::held_adds` gives each add that is held,
whatever the state of its command, with that state. `pki/acme/challenges.toml` holds one
`[[challenge]]` table for each line. The table holds the name where it is known, the zone, the
owner, the value, the digest of the placement, the id of the add, and the id of the removal once one
is chosen.

At its end, `tadoru restore` keeps a line only where a held add has its id and the same zone, owner
and value, one line for each add. It gives each held add with no line a line without a name. It
drops every other line and lists its record. The add of a command that is not activated still gets
its line, but its record is listed too, because its removal proves nothing if the recovery fails the
add.

The candidates are the TXT records at the owner of a name of `acme_names` in the restored files.
A record that a line of an activated add names is no candidate. The report prints each candidate in
the form of a zone file. A held add with no words gets no line, and the report names its id. The
step runs before the mark of the restore goes, so a second run finishes it, and then it does nothing
more. It reads the restored files and not the journal of a zone.

A frozen zone refuses the command (`06-freeze-thaw.md`). The order then fails with a problem that
names the freeze, and the next attempt follows the timer of `06-acme.md`.

As built, the record of a challenge goes through `ConfigManager::submit_acme_record(record, id,
now)`, which makes the whole command and gives an `AcmeOutcome`: `Applied`, `Gone`, `Unsettled`,
`RefusedRetry` or `RefusedFinal`. The id is `acme:` and 32 hex digits. Under the lock of the
applier, an id that the ledger holds for another record, or for a command of another kind, is
refused for good. The applier builds the update at the apex that the zone has then. An add places
its owner with `cross_file::dns01_place`, which holds the TXT set at the owner to 60 seconds, and
refuses a value that stands. A removal is made from the data of its line, and needs no zone
served. The task of `acme` reaches it through `Sinks::submit_dns01`, which runs each try on a
blocking thread.

The ledger keeps one entry for each command in the table `acme_records` of `control.sqlite`:
whether it adds or removes, a SHA-256 of the zone, the owner and the value, and the add that a
removal removes. The entry is written with the row. The proof of a removal compares that digest
with the entry of its add. The digest in the transaction binds the id to that digest, so the
recovery of a start finds a transaction by the id and the record together. A command of origin
`acme` without its entry is a ledger that cannot be read, and the start refuses.

An add stays held from its row until a removal of it settles. A removal that finishes applied or
gone lets its add go in a trigger, in the commit of its state. A removal refused for good, which
its add proves, lets it go through `ControlStore::fail_releasing`. An add known to have written
nothing, because it was refused before its append or because the recovery found no transaction,
lets itself go through `ControlStore::fail_unwritten`. Any other failure keeps it held, such as a
transaction that the recovery finds at the place of another command.

A zone that is turned off, stopped or frozen refuses the record for now, as
`UpdateFailed::Waits`. The row records that refusal as `rcode 5 for now`, so a repeat of the same
id gets the same answer. A client update never meets this refusal. Every other refusal is final.
A failure of the server, such as an unsettled head, is `RefusedRetry`. Where the ledger takes only
the place of an add, the add is `Unsettled`, because its row waits for the recovery.

### The wait for the name servers

With a CNAME of `_acme-challenge`, the step runs twice. It first asks the name servers of the zone
that holds the alias for the CNAME, because the authority reads the alias before the record. It then
asks the name servers of the zone that holds the record for the TXT. A server of the first zone that
still answers an old alias, or none, fails the wait like a server that lacks the record.

A server often cannot reach its own public address. A router without NAT loopback, which is also
called hairpinning, drops a query from inside to its public address. `acme_dns01_skip` in `node.toml`
lists addresses that the wait does not ask, for that case. The default is empty, and the warning of a
wait that timed out on an address of this network names NAT loopback as a cause.

As built, `acme_dns01_skip` holds up to 16 IP addresses with no port, and `AcmeChallenge::Dns01`
carries them as `skip`. An IPv4 address written as an IPv6 one is read as the IPv4 address, so the
two spellings of one address are one entry. A wildcard address is refused, and so is a list beside
another challenge, because nothing else waits for a name server. The warning comes with the wait.

The step asks each name server of the NS set at the apex of the zone:

1. Resolve the addresses of the server name through the ordinary path.
2. Ask each address with RD clear, over UDP, with a retry over TCP for a truncated answer. The step
   asks a server of the alias's zone for the CNAME of `_acme-challenge.<name>`. It asks a server of
   the record's zone for the TXT records of the record name.
3. An address passes where its answer has AA set and holds what the step expects: the CNAME with the
   exact target, or a TXT record with the exact value at the exact owner. An answer without AA comes
   from a resolver rather than from the zone, and it does not pass. An address of this server is asked like any other.
   The authority asks the address that the NS set names. So the check proves that the address answers
   on port 53, and not only that the record is in memory.
4. Ask again every 10 seconds until every address passes, for at most 5 minutes. Past that, the
   authorization fails, the record goes, and the warning names the servers that never answered.

In phase 09 the server is the only name server of most zones, and the wait ends at once. Phase 12
brings secondaries, and the wait then covers NOTIFY and the transfer.

The step does not check the NS set of the parent zone. A parent that names other servers than the zone
does is a broken delegation, and the authority's failure says so.

As built, the wait asks every address of every name server every 10 seconds (`DNS01_WAIT_EVERY`),
for at most 5 minutes (`DNS01_WAIT_LIMIT`). That limit also bounds each lookup of the name servers
and each probe. A round sends up to 16 probes at once, and each probe goes out with the outbound
addresses, the excluded ports, the case marks and the socket budget of the server. An address
passes only on an answer with AA set, in class IN, that holds the exact data. A TXT value is read
as its strings joined together.

The lookups of the NS names go through the internal path of the ANAME flattening, so they make no
query-log row. The resolved addresses are put in canonical form before `acme_dns01_skip` removes
its addresses, and the skip list is part of the order plan. A retry after an order that failed once
its challenge POST may have gone waits the later of the backoff and the negative lifetime of the
zone of the record. That lifetime is the lower of the TTL of its SOA record and its MINIMUM field
(RFC 2308 section 5). The task logs a warning when the lifetime is the longer. This wait lives in
memory, as the backoff does, so a restart forgets both.

### What the operator sees

- `dns_acme_orders_total` keeps its labels. A failed DNS-01 wait counts as `failed`.
- The warning of a failed order names the record, the zone and the servers that did not answer.
- The audit log has one row for each record that ACME adds and removes, with the origin `acme`.

## Tasks

- [x] `dns-01` in `acme_challenge`, and the checks of the pair of `node.toml` and the zones.
- [x] Wildcard names in `acme_names`, refused without `dns-01`.
- [x] `acme_dns01_skip` in `node.toml`, with `manual/configuration.md`.
- [x] `ChallengeKind::Dns01` and the record value of section 8.4.
- [x] The order machine answers DNS-01 per order rather than per authorization: every record added,
      one wait, then each challenge posted. `06-acme.md` says the machine changes.
- [x] Wildcard names in the order machine: `on_authorization` in `crates/acme/src/order.rs` reads the
      `wildcard` field and matches `*.example.com` in the plan against the base name, and
      `der::is_host_name` accepts a leading `*.` label in the CSR.
- [x] `ChangeOrigin::Acme { zone }`, the opaque `Payload::AcmeRecord` and its one entry point
      `ConfigManager::submit_acme_record` (ADR-082), with the refusal of the payload at every other
      entry point, and the closure from the task of `acme` to the binary.
- [x] The row of an add kept in the ledger until a removal of it settles, past a prune.
- [x] The rule of the 60-second lifetime of a TXT set at the owner, in `cross_file::acme_dns01`
      and at the add.
- [ ] The refusal of dns-01 in the preflight of a node that is not the primary of its cluster
      (needs cluster membership from phase 14).
- [ ] The ACME run retries an add that the applier answers `RefusedRetry`, rather than failing
      the order: it keeps the line of the challenge, waits, and sends the add again under a
      fresh id while the order lives. A full set (ADR-094) and a frozen zone answer `Waits`,
      and `publish_dns01` in `crates/acme/src/run.rs` fails the order on both today. (Parked on
      2026-10-20: the maintainer kept the rule of ADR-082 that a refused add fails the order,
      with a problem that names the zone, the reason and the way out, the task below. The
      draft ADR of the retry is parked with it.)
- [x] An add refused for a frozen zone or a full set fails its order with a problem that names
      the zone, the reason and the way out. A frozen zone says to thaw it with `tadoru zone thaw
      <zone-id>`. A full set (ADR-094) names the zones that free room and how, as a refusal of a
      generation does: the zones noted due at their checkpoint, a frozen zone after its thaw, and a
      zone that counts a whole master file once its journal binds again, as the problem names. Each says that
      the next order puts the record in. The problem reads `the record of <name> cannot go in
      now`, and the log line, the health report and `manual/troubleshooting.md` carry it. The
      other reasons of a refusal for now, a stopped zone, a zone turned off and a failure of the
      server, keep their text.
- [x] At the end of `tadoru restore`, the lines and the rows of adds held to each other, and the list
      of candidate records, with `manual/backup.md`.
- [x] The CNAME of `_acme-challenge` into another zone of this server.
- [x] The five steps, with the record in `pki/acme/challenges.toml` before it is added, and a row for
      that file in `docs/00-project/05-storage-layout.md`. The add and the removal of the record
      each move the serial by the scheme of the zone (`08-zone-defaults.md`). An order whose record
      falls in a frozen zone fails and names the freeze (`06-freeze-thaw.md`).
- [x] The removal at the start of every record that an unfinished order still names.
- [x] The wait for the name servers, with its interval, its limit, and the warning that names NAT
      loopback.
- [x] `manual/configuration.md`: the third value of `acme_challenge`, the wildcard names, and the
      refusals of the preflight.
- [x] `manual/encrypted-dns.md`: DNS-01, wildcard names, and the zone that must answer the internet.
- [x] `dns-01` in force: the preflight no longer refuses it and keeps the checks of the zones, with a
      test on the path that puts a revision in force, and the manual and troubleshooting pages that
      say so.
- [x] `docs/00-project/03-rfc-index.md`: RFC 8555 stays `partial`, and `06-acme.md` moves DNS-01 and
      wildcard names from "not built" to "built".
      `manual/rfcs.md` gets the same change for the operator.
- [ ] The live check: a certificate for a name and its wildcard from the staging directory of Let's
      Encrypt, through a public zone that this server hosts
      (a manual test of the maintainer, on a machine with a public address; the steps are in
      "Live checks" of `00-phase.md`. It does not hold the end of the phase. Parked until Tadoru
      serves the homelab, 2026-10-22).

## Testing

- **The value matches section 8.4.** A fixed token and account key give the digest that the test vector
  of the order tests gives.
- **The record name of a wildcard** is the name below it.
- **A name and its wildcard keep two records** at one name, and the removal of one leaves the other.
- **A name outside every zone is refused** while the generation is checked.
- **A zone that is turned off is refused** for `dns-01`.
- **A zone narrowed by `query_from` is refused**, and so is a narrowed zone that holds only the CNAME
  of the challenge.
- **A challenge owner below a cut is refused**, and so is one below a DNAME owner.
- **A CNAME of `_acme-challenge` sends the record** to its target.
- **A retry after a failed challenge waits the negative lifetime** of the zone.
- **A line for a deleted zone goes** at the next attempt, with one line in the log.
- **A refused removal is tried again.** Freeze the zone during an order, thaw it, and the record goes
  at the next attempt.
- **A crash after the add leaves no record.** A test stops the task after step 2, starts again, and the
  record is gone.
- **A lagging server of the alias's zone fails the wait**, though every server of the record's zone
  answers the TXT.
- **An address in `acme_dns01_skip` is not asked**, and the wait passes on the other addresses.
- **The wait passes on the first query** for a zone whose only name server is this server.
- **The wait fails for an address of this server that does not answer on port 53**, such as a name
  server whose address has no listener.
- **The wait fails after its limit** for a name server that never answers, and the record goes.
- **A frozen zone fails the order** with a problem that names the freeze.
- **A name and its wildcard post their challenges after both records stand.** The test holds the
  order of the requests, because Pebble caches nothing and cannot show the failure.
- **An order against Pebble issues a wildcard certificate**, with the DNS of Pebble's validator pointed
  at this server.

## References

- `08-encrypted-transports/06-acme.md` - the ACME client, and its section "What phase 09 adds".
- [Dynamic updates](05-dynamic-updates.md) - the journal, the transaction and class NONE, which the
  record of a challenge shares.
- `06-freeze-thaw.md` - the freeze that refuses it.
- `08-zone-defaults.md` - `query_from`.
- [RFC 8555](https://datatracker.ietf.org/doc/html/rfc8555) sections 7.1.4, 8.1 and 8.4 - wildcard
  names, the key authorization and DNS-01.
- [Pebble](https://github.com/letsencrypt/pebble) - the test authority of Let's Encrypt.
