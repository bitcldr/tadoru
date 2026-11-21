# Phase 05: Cluster

## Goal

The user logs in to one node and sees every node of the cluster from there (ADR-005). An
administrator starts a cluster and adds nodes to it.

This phase waits for the clustering of the server, its phase 14. The node selector waits for the
routes that forward a request to another node (`14-clustering/09-node-routes.md`). The Cluster
page waits for the routes of membership (`14-clustering/01-cluster-membership.md`).

## Exit criteria

- [ ] The node selector appears on a server with more than one node, and per-node pages follow it.
- [ ] The overview has a cluster choice that adds up every node.
- [ ] The Cluster page under Settings starts a cluster, joins a node, promotes a node and removes
      one. It shows each node, its address and its health.

## Features

Written at the start of the phase.

## Tasks known now

- [ ] With the node selector, each key of a per-node read in `lib/api/keys.ts` names the node: the statistics
      (`hourly`, `latency`, `top`, `topBlocked`, `logDevices`), the query log (`queryPage`), the server log
      (`logPage`), the cache (`cacheName`), `health`, `info`, the settings of `node.toml` and `nodeSecrets`. A
      read without the node in its key can show the data of one node under another for one render. Tests: a
      read of each family for two nodes gives two keys. (Console audit of 2026-11-20, UI-16)
