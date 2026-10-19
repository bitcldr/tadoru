# Phase 17: Ops Polish and Stretch Goals

Milestone: [17 Ops polish and stretch goals](https://github.com/bitcldr/tadoru/milestone/16). Its checklist is tracked in [#145](https://github.com/bitcldr/tadoru/issues/145).

## Goal

Round out operational features and take on the deferred learning projects.

## Exit criteria

- [ ] One-line install works on a fresh Raspberry Pi and a fresh macOS machine.
- [ ] Published multi-arch Docker images with health checks.
- [ ] Benchmark results published against the reference server on identical hardware.
- [ ] Raft experiment replicates cluster config behind the existing replication trait.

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
   zones), the `tadoru dig` subcommand.
8. `08-update-check.md` - version check against GitHub releases (opt-in).
9. `09-debug-bundle.md` - `tadoru debug-bundle`: a redacted archive with versions,
   effective config, health, recent errors, and counters for bug reports. Redaction is
   mandatory: no secrets, and query data only with explicit opt-in.
10. `10-neighbor-enrichment.md` - optional MAC-to-name enrichment from the system
    neighbor table (ARP/NDP) for the dashboard. Treated as **untrusted hints only** -
    never an input to policy decisions.
11. `11-optional-ntp-server.md` - reconsider serving NTP (Network Time Protocol) to the
    LAN, which a common blocker added. Serving time is defensible; the rejected part
    was Tadoru setting the host clock (see phase 07). Decide with a fresh ADR.
12. `12-raft-experiment.md` - the distributed-systems learning phase: Raft
    (hand-rolled or openraft) behind the replication interface from phase 13; leader
    election replaces manual promote.
13. `13-dhcp-lease-replication.md` - design doc for DHCP high availability (deferred
    hard problem; likely split scopes first, then failover protocol).
14. `14-upstream-latency-view.md` - show the latency of each upstream to the operator.
    The measurement exists. `dns_upstream_duration_seconds` is a histogram per upstream
    address and protocol. The query, answer, failure and rejection counters sit next to
    it in `crates/resolver/src/telemetry.rs`. What is missing is the view. Give the stats
    API a latency figure per upstream. Write a `manual/` page that names every metric the
    server exports, so an operator reads the numbers without the source.
15. `15-integration-tests.md` - integration tests of the whole server, asked for by the
    maintainer on 2026-10-02. Each test starts the built binary on its own config root and asks
    it over real sockets, so it holds what the unit tests of each crate cannot: that the crates
    work together the way an operator runs them. Resolving: the forward mode against a fake
    upstream, the recursive mode against a fake root and the zones below it, and DNSSEC answers
    that validate and that fail. Blocking: a list served by a local HTTP server, an operator's
    own entries, client groups, the bypass list, each blocked answer mode, and the switch that
    turns blocking off. Each runs over the plain and the encrypted transports where they differ.
    The fakes live in the tests and answer from fixtures, so no test reaches the internet.

## Key design notes

- Nothing in this phase should require architectural change - if it does, the earlier
  phase docs were wrong and must be updated first.
