# Manual Tests

Tests that need a machine or a tool that the development machine does not have. The maintainer
runs them by hand, on a host of the home network or another machine, when the tool is at hand.
Each entry says what it checks, the tool it needs, how to run it, and the task line it closes. A
task line that moved here is ticked, and its entry here stays open until a run passes.

## The differential test of IXFR against a BIND secondary

From task 17 of `12-zone-replication/03-ixfr.md`. It needs BIND 9 (`named` and `rndc`) on the
host that runs `differential/run.sh`.

- [ ] Run `differential/run.sh --secondary`. After the first transfer, the run sends updates to a
      dynamic zone of the fixture and edits a static zone by hand, and it calls `rndc refresh`
      for each.
- [ ] BIND logs each transfer as incremental, at the debug level of the category `xfer-in`. Then
      both servers answer every question of `questions.txt` alike.
- [ ] A difference that holds only its two SOA records, from a change of a record held off, is
      taken by BIND.
- [ ] A restart of this server, then one more update, gives BIND one whole zone and then
      differences again.

## The cost of the serial witness on an SD card

From task 20 of `12-zone-replication/01-serial-witness.md`. It needs a machine that keeps its
state on an SD card, such as a Raspberry Pi of the home network. The figures of an EBS volume
built on SSDs are in `benchmarks.md`, and they stand for the SSD part (decision 153).

- [ ] Run the ignored benchmark tests of task 20 on that machine, and add the figures to
      `benchmarks.md` with the commit hash: the update path at the 50th and the 99th percentile
      and its rate, with and without the sync of the witness, and a start with a store of
      100,000 rows.
- [ ] Run the same tests on a machine whose state root is on a local SSD, and add its figures
      beside those of the EBS volume.
- [ ] On both machines, time a cold start with a store of 100,000 rows: reboot, or drop the page
      cache, before the start, so the read of `serials.sqlite` comes from the device.

## The console release 0.1.0-alpha.2 in a browser

From `10-web-console/`. A read of the code of the release found the routes in use. This check
holds them in a browser. It needs a build with the `console` feature, and Firefox and Chrome. The
pin `0.1.0-alpha.2` went with ADR-351, so a build from `just build-all` serves the console of its
checkout.

- [ ] Each page of the page map loads with no violation of the policy in the developer console.
- [ ] A reload of a page keeps the session. Before a login, the network panel shows no call that
      needs a session, except `GET /api/session`.
- [ ] Setup or login follows `GET /api/setup`, and the top bar shows the name of the node.
- [ ] A settings form sends its `check` first, and "Use the default" sends `null`.
- [ ] History reads the difference before a rollback, and "Load older revisions" reads more.

## The live checks of the authoritative zones

From `09-authoritative-zones/00-phase.md`, "Live checks", which holds the steps of each. They need a
machine with a public address and a domain whose delegation points at it.

- [ ] Check 1: a real public domain is served by Tadoru with correct SOA, NS and glue.
- [ ] Check 2: ACME DNS-01 issues a certificate through our own hosted zone. Pass check 1 first.
