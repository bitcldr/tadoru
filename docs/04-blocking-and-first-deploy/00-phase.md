# Phase 04: Blocking, Client Groups, Local Records, First Homelab Deploy

Milestone: [04 Blocking, client groups, local records, first homelab deploy](https://github.com/bitcldr/tadoru/milestone/4). Its checklist is tracked in [#133](https://github.com/bitcldr/tadoru/issues/133).

## Goal

Tadoru replaces a common blocker: ad and malware blocking with per-client group policies, plus
local name records, deployed for real in the homelab with basic packaging and a
benchmark baseline.

## Exit criteria

- [ ] Blocklists download, compile, and refresh on an interval; ads are blocked on the LAN. The
      lists this is proved against are Hagezi's `wildcard/pro-onlydomains.txt` and
      `wildcard/pro.plus-onlydomains.txt`, which are the form the reference server consumes
      (`01-blocklist-engine.md`). The code and the nightly check of the lists are done. A `dig`
      against the server on the LAN is not recorded yet, so this waits on the homelab deploy.
- [x] Two client groups behave differently (for example a "kids" group with stricter lists
      and a "trusted" group that bypasses blocking).
- [x] `nas.home.arpa` and friends resolve from a local zone.
- [x] A blocked query's log entry names the group, the list, and the rule that blocked it.
- [ ] Docker image and systemd unit exist, and the server never runs as root. It takes
      `CAP_NET_BIND_SERVICE` from systemd or from the container rather than dropping privileges
      itself, which `13-packaging-basics.md` argues and an ADR records. This criterion said
      "drops privileges after binding port 53" until that design was written. Both exist and a workflow
      runs them. A container answers on the host's network namespace. One on a bridge network cannot name
      its listener yet, which is the open task of that file.
- [ ] Benchmark harness runs and the first numbers are recorded in
      `docs/99-reference/benchmarks.md`. It is written, and the serving side of it is
      run. The loading side needs `dnsperf`, and the numbers need the hardware the targets name: two
      machines on one switch, and eight cores. So this criterion waits on a run rather than on code
      (`14-benchmark-harness.md`).
- [ ] Tadoru is the primary DNS server for the homelab (waits on the homelab deploy).

## Features

1. `01-blocklist-engine.md` - read source URLs and local files, parse the hosts and
   domain-list formats, compile each source into one buffer of reversed names, and refresh
   on an interval. Manual allow and block entries with import and export.
2. `02-atomic-list-compilation.md` - compile off the serving path, validate, swap in
   atomically, keep the last known good compiled set if a fetch or parse fails
   (external review finding). Per-source provenance: fetch status, checksum, last
   success, and counts of accepted, ignored, and invalid lines.
3. `03-abp-syntax.md` - the DNS-relevant subset of Adblock Plus syntax
   (`||example.com^`, exception rules) used by widely deployed lists such as OISD and
   Hagezi. Unsupported constructs are counted and reported, never silently dropped.
4. `04-blocking-responses.md` - response modes: `0.0.0.0` (default), NXDOMAIN, custom
   address; blocking answer TTL; TXT blocking report; bypass list by client address;
   temporary disable with an auto re-enable timer.
5. `05-client-identity.md` - the logical client identity model (ADR-015, ADR-033):
   selectors by IP address, subnet, and the address a query arrived on now; observed,
   delegated and derived evidence kept as separate fields so MAC addresses (phase 14),
   trusted EDNS Client Subnet (phase 05), and PROXY protocol identity (phase 08) can
   extend it without a rewrite.
6. `06-client-groups.md` - clients map to groups; lists, rules, and blocking settings
   attach to groups. Evaluation happens per request against the shared,
   policy-neutral cache, so ADR-004 holds.
7. `07-regex-rules.md` - regular expression rules as typed fields, not a string
   dialect: pattern plus optional query-type restriction, action, and negation.
   A common blocker's `;querytype=`, `;reply=`, `;invert` modifiers are supported as an
   **import format** that maps onto those fields. Includes `tadoru regex-test`.
8. `08-cname-cloaking.md` - block domains whose CNAME chain resolves to a blocked
   name, recording the full chain in the decision log.
9. `09-bypass-prevention.md` - answer the Mozilla DoH canary domain
   (`use-application-dns.net`) so browsers respect local DNS, and optionally block
   iCloud Private Relay discovery. Deliberately excludes `_esni` (obsolete).
   Discovery of Designated Resolvers (`resolver.arpa`) is handled properly in
   phase 08 by advertising our own encrypted endpoints, not by blocking.
10. `10-local-zone-lite.md` - a minimal but honest authoritative core: AA bit, SOA,
    NXDOMAIN semantics, CNAME handling, local CNAME records. Explicitly zone data in
    an RFC 1035 master file, not policy rewrites, so phase 09 extends it instead of
    replacing it.
11. `11-first-deploy-safety.md` - safe listening defaults, a basic recursion ACL,
    DNS rebinding protection, and private reverse zone handling pulled forward from
    phase 05 (external review finding): a box on the LAN should be safe on day one.
12. `12-reverse-forwarding.md` - conditional forwarding of a domain suffix and the
    private reverse zones to the router, so LAN hostnames resolve before Tadoru runs
    DHCP in phase 14. **Stretch:** may slip to phase 05.
13. `13-packaging-basics.md` - Dockerfile (multi-arch amd64 and arm64), systemd unit,
    `CAP_NET_BIND_SERVICE` rather than privilege dropping, an `tadoru health` command for a
    container health check, and a draft installer that verifies a checksum rather than a piped
    one-liner.
14. `14-benchmark-harness.md` - dnsperf workload, flamegraph workflow, the 100k qps
    target defined as cached UDP responses by packet size, core count, hit ratio, and
    platform.

## Scope control

This phase absorbed several findings from the gap analysis against a common blocker and risks bloating.
The exit criteria above are fixed. If time runs long, these are the designated
spillovers, in order: reverse forwarding (12), regex rule modifiers beyond plain
patterns (07), and group selectors beyond IP and subnet (05, since MAC selectors need
phase 14 anyway).

## Key design notes

- This is the first deployment milestone, so crash-safety, packaging, and privilege
  dropping belong here, not in phase 17.
- Every blocking decision is explainable: group, list, rule, and CNAME chain are
  recorded in the query log written in phase 03.
- Local-zone-lite is the seed of the phase 09 zone engine. Its lookup semantics must
  be correct from the start even though its feature set is tiny.
