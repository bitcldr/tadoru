# Phase 16: Ops Polish and Stretch Goals

## Goal

Round out operational features and take on the deferred learning projects.

## Exit criteria

- One-line install works on a fresh Raspberry Pi and a fresh macOS machine.
- Published multi-arch Docker images with health checks.
- Benchmark results published against the reference server on identical hardware.
- Raft experiment replicates cluster config behind the existing replication trait.

## Features

1. `01-packaging-final.md` - polished install script, Homebrew formula, Debian
   package, systemd hardening (seccomp, capabilities), release automation.
2. `02-benchmarks-final.md` - full comparison vs the reference server and Unbound: qps, latency
   percentiles, memory; publish methodology and results.
3. `03-proxy-support.md` - HTTP and SOCKS5 outbound proxy with bypass list; DNS over
   Tor; Cloudflare hidden resolver.
4. `04-dnsbl-hosting.md` - host DNSBL/RBL block lists (RFC 5782).
5. `05-idn.md` - Internationalized Domain Names (RFC 5891) in API and logs.
6. `06-local-root.md` - RFC 8806 local root zone copy.
7. `07-dns-client.md` - built-in DNS client API (resolve + import responses to local
   zones), the `ariadne dig` subcommand.
8. `08-update-check.md` - version check against GitHub releases (opt-in).
9. `09-raft-experiment.md` - the distributed-systems learning phase: Raft (hand-rolled
   or openraft) behind the replication trait from phase 12; leader election replaces
   manual promote.
10. `10-dhcp-lease-replication.md` - design doc for DHCP high availability (deferred
    hard problem; likely split scopes first, then failover protocol).

## Key design notes

- Nothing in this phase should require architectural change - if it does, the earlier
  phase docs were wrong and must be updated first.
