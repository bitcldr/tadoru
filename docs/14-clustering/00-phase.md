# Phase 14: Clustering

Milestone: [14 Clustering](https://github.com/bitcldr/tadoru/milestone/12). Its checklist is tracked in [#141](https://github.com/bitcldr/tadoru/issues/141).

## Goal

Two or more Tadoru nodes behave as one server: shared configuration, independent
caches, fast purge propagation.

## Exit criteria

- [ ] Initialize cluster on node A, join node B; cluster-scope settings converge.
- [ ] Node B answers no management request until it holds A's accounts. An API token made
      on A then works on B, and a browser session from A does not.
- [ ] API write on B transparently proxies to primary A and both nodes reflect it.
- [ ] Promote B to primary while A is down; A rejoins as secondary cleanly.
- [ ] A node that is not the primary takes no change of records from any caller, an account or the
      socket. It refuses or forwards it. A socket caller there is refused on every zone route of
      ADR-087, on the import of a zone (ADR-150) and on the checkpoint of a zone (ADR-095 Decision
      8, ADR-098).
- [ ] A blocklist change purges relevant cache entries on all nodes within seconds
      (gossip), and would still converge correctly with gossip disabled (generations).
- [ ] Each route of this phase is in the OpenAPI document, and the console uses it.

## Features

1. `01-cluster-membership.md` - node identity, initialize/join/leave/promote,
   node health, update node addresses (API surface from the audit of the reference server).
2. `02-config-replication.md` - config generations ship to secondaries (ADR-013):
   pull-based "everything newer than revision N", each generation staged, validated,
   fsynced, then activated by pointer flip. Idempotent replay, conflict-free because
   there is a single writer. Node-local files (`node.toml`, `bootstrap.toml`) never
   replicate; replicated files carry a generated header warning that local edits will
   be overwritten.
3. `03-write-proxying.md` - secondaries proxy writes to the primary with loop
   prevention (ADR-005; no 307 redirects).
4. `04-gossip-purge.md` - purge hints tied to committed revisions; optimization only
   (ADR-004).
5. `05-failover.md` - manual promote first, then optional automatic failover with
   fencing rules; split-brain analysis.
6. `06-cluster-scope-settings.md` - the final cluster/node partition. For the config
   files it is a file partition (see `docs/00-project/05-storage-layout.md`).
   `auth.sqlite` is the one file that carries both scopes (ADR-023). DHCP explicitly
   reported non-HA (review finding).
7. `07-restore-fencing.md` - restoring a backup onto a cluster node requires a new
   cluster epoch so a restored stale node cannot resume as primary (review finding).
   The archive's accounts are stale for the same reason, so the node joins again and
   takes the cluster's snapshot (ADR-023).
8. `08-auth-replication.md` - how the accounts reach a node, which ADR-023 leaves to this
   phase. The snapshot a joining node takes before its management API answers, and the
   position in the ordered stream that snapshot was taken at, so a change committed
   between the snapshot and the node's first command is not lost. The ordered secret
   commands that carry later changes, in their own channel because a secret never goes
   into the config root (ADR-012 rule 5). A join in one direction only: the cluster's
   accounts replace the joining node's, and the join says what it discards first. A
   removal that deletes that account's sessions on the node applying it, so one delete
   ends every session everywhere without a session ever leaving the node that issued it.
   Sessions stay node-local. A node in a cluster writes no setup token and redeems none
   until it is synchronized.
9. `09-node-routes.md` - a request to one node that names another node of the cluster, which the
   first node forwards there as the same account. The node selector of the web console needs it
   (console ADR-005). An API token works on every node. A session works only on the node that issued
   it, so that node forwards the request. Issue #342.

## Carried in from earlier phases

- [ ] The rule of an ANAME behind a `[[forward]]` or a stub reads `node.toml`, which each node keeps
      for itself (`09-authoritative-zones/03-aname.md`), so one node can accept a generation of the
      shared `server.toml` and zones that another node refuses for its own recursion lists or
      listeners. Decide before replication how a generation is judged: a preflight against every
      node, a rule that reads no node-local file for shared content, or a node that stops the
      owner zone rather than the generation. Test two nodes with different `allow_recursion`.
- [ ] Which node of a cluster sends NOTIFY (`12-zone-replication/04-notify.md`, ADR-313 point 9).
      Until this phase decides, each node notifies the lists of its own revision, from the source
      that its own `outbound_addresses` gives (the system picks where the list is empty). Every node
      that sends multiplies the traffic, and a secondary refuses a NOTIFY from a node address that
      it does not know as a primary. Decide one sender, or every node with each address a known
      primary. Test two nodes and one secondary: one change sends the NOTIFY that the decision
      names, and the secondary takes it.

## Key design notes

- **Two channels carry cluster state, not one** (ADR-023). Config generations carry the
  files a node writes into its config root. Secret commands carry the accounts and the
  zone signing keys, because a secret never goes into that root (ADR-012 rule 5). So a
  node is current on one channel and behind on the other. The management API waits for
  the accounts rather than for the configuration alone.

- Everything here rides the generation and command machinery built in phase 03; if
  that design is right, this phase is plumbing, not surgery.
- Raft replaces the primary/secondary replication behind the same trait in phase 18.
- A move of a serial past the serial witness depends on inputs of one node. So each replicated zone
  change carries its chosen apex, serial and digest, or the witness becomes shared
  (`12-zone-replication/01-serial-witness.md`).
- Incremental zone transfers are for one node (ADR-195). A cluster keeps `pipeline::Settings::ixfr`
  at `Whole`, so every IXFR gets the whole zone. This phase opens `Incremental` for a cluster only
  once each replicated zone change carries its apex, serial and digest. The whole-zone time of each
  apex, the quarantine rows of `serials.sqlite`, then travels with the witness. A test moves a
  secondary between two nodes and holds its copy to one served version
  (`12-zone-replication/03-ixfr.md`).
