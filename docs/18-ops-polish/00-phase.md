# Phase 18: Ops Polish and Stretch Goals

Milestone: [18 Ops polish and stretch goals](https://github.com/bitcldr/tadoru/milestone/16). Its checklist is tracked in [#145](https://github.com/bitcldr/tadoru/issues/145).

## Goal

Round out operational features and take on the deferred learning projects.

## Exit criteria

- [ ] One-line install works on a fresh Raspberry Pi and a fresh macOS machine.
- [ ] Published multi-arch Docker images with health checks.
- [ ] Benchmark results published against the reference server on identical hardware.
- [ ] Raft experiment replicates cluster config behind the existing replication trait.

## Features

1. `01-packaging-final.md` - release automation first. `release.yml` builds two Linux
   archives and one image for amd64 and arm64 once. It tests those bytes and publishes them
   to GitHub Releases and GHCR, the GitHub Container Registry (ADR-358, ADR-359). Later in the same file: an install script,
   a Homebrew formula, a Debian package and a seccomp profile.
2. `02-benchmarks-final.md` - full comparison vs the reference server and Unbound: qps, latency
   percentiles, memory; publish methodology and results.
3. `03-dnsbl-hosting.md` - host DNSBL/RBL block lists (RFC 5782).
4. `04-idn.md` - Internationalized Domain Names (RFC 5891) in API and logs.
5. `05-debug-bundle.md` - `tadoru debug-bundle`: a redacted archive with versions,
   effective config, health, recent errors, and counters for bug reports. Redaction is
   mandatory: no secrets, and query data only with explicit opt-in.
6. `06-neighbor-enrichment.md` - optional MAC-to-name enrichment from the system
   neighbor table (ARP/NDP) for the dashboard. Treated as **untrusted hints only** -
   never an input to policy decisions.
7. `07-optional-ntp-server.md` - reconsider serving NTP (Network Time Protocol) to the
   LAN, which a common blocker added. Serving time is defensible; the rejected part
   was Tadoru setting the host clock (see phase 07). Decide with a fresh ADR.
8. `08-raft-experiment.md` - the distributed-systems learning phase: Raft
   (hand-rolled or openraft) behind the replication interface from phase 14; leader
   election replaces manual promote.
9. `09-dhcp-lease-replication.md` - design doc for DHCP high availability (deferred
   hard problem; likely split scopes first, then failover protocol).
10. `10-upstream-latency-view.md` - show the latency of each upstream to the operator.
    The measurement exists. `dns_upstream_duration_seconds` is a histogram per upstream
    address and protocol. The query, answer, failure and rejection counters sit next to
    it in `crates/resolver/src/telemetry.rs`. What is missing is the view. Give the stats
    API a latency figure per upstream. Write a `manual/` page that names every metric the
    server exports, so an operator reads the numbers without the source.
11. `11-integration-tests.md` - integration tests of the whole server, asked for by the
    maintainer on 2026-10-02. Each test starts the built binary on its own config root and asks
    it over real sockets, so it holds what the unit tests of each crate cannot: that the crates
    work together the way an operator runs them. Resolving: the forward mode against a fake
    upstream, the recursive mode against a fake root and the zones below it, and DNSSEC answers
    that validate and that fail. Blocking: a list served by a local HTTP server, an operator's
    own entries, client groups, the bypass list, each blocked answer mode, and the switch that
    turns blocking off. Each runs over the plain and the encrypted transports where they differ.
    The fakes live in the tests and answer from fixtures, so no test reaches the internet.
12. `12-onion-resolver.md` - the profile of the hidden resolver, an encrypted forwarder that is an
    onion service, in the catalog of public forwarders, with `needs: "socks5"`. It moved here from
    task 16 of `11-console-parity/08-outbound-proxy.md` (decision 830), whose design it keeps. It
    waits for the evidence of the operator and a check of TLS through Tor. The route of the catalog
    marks it, and `manual/encrypted-dns.md` gains its example. [about 100]

## Key design notes

- The proxy for outbound requests, the local root zone, the DNS client and the check for an
  update were features 03, 06, 07 and 08 of this phase. ADR-101 moved the local root zone to
  `12-zone-replication/` and the other three to `11-console-parity/`.

- Nothing in this phase should require architectural change - if it does, the earlier
  phase docs were wrong and must be updated first.
