# Phase 12: Clustering

## Goal

Two or more Ariadne nodes behave as one server: shared configuration, independent
caches, fast purge propagation.

## Exit criteria

- Initialize cluster on node A, join node B; cluster-scope settings converge.
- API write on B transparently proxies to primary A and both nodes reflect it.
- Promote B to primary while A is down; A rejoins as secondary cleanly.
- A blocklist change purges relevant cache entries on all nodes within seconds
  (gossip), and would still converge correctly with gossip disabled (generations).

## Features

1. `01-cluster-membership.md` - node identity, initialize/join/leave/promote,
   node health, update node addresses (API surface from the audit of the reference server).
2. `02-config-replication.md` - the command log ships to secondaries: pull-based
   "everything newer than revision N", idempotent replay, conflict-free because
   single writer.
3. `03-write-proxying.md` - secondaries proxy writes to the primary with loop
   prevention (ADR-005; no 307 redirects).
4. `04-gossip-purge.md` - purge hints tied to committed revisions; optimization only
   (ADR-004).
5. `05-failover.md` - manual promote first, then optional automatic failover with
   fencing rules; split-brain analysis.
6. `06-cluster-scope-settings.md` - the final cluster/node partition table for every
   setting; DHCP explicitly reported non-HA (review finding).

## Key design notes

- Everything here rides the command log built in phase 03; if that abstraction is
  right, this phase is plumbing, not surgery.
- Raft replaces the primary/secondary replication behind the same trait in phase 16.
