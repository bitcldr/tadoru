# Phase 05: Recursive Resolver

Milestone: [05 Recursive resolver](https://github.com/bitcldr/tadoru/milestone/5). Its checklist is tracked in [#134](https://github.com/bitcldr/tadoru/issues/134).

## Goal

Full iterative resolution from the root servers, no upstream needed. Data structures
are DNSSEC-aware from the start (ADR-009), even though validation lands in phase 07.

## Exit criteria

- [x] With forwarders removed, Tadoru resolves arbitrary public names by walking from the
      root.
- [x] QNAME minimization and 0x20 case randomization observable in packet captures.
- [x] Recursion ACL denies by default; only allowed networks can recurse.
- [x] A misbehaving zone (dead name servers) resolves or fails within the client timeout
      budget without resource exhaustion.
- [x] Documented stance: not production-recursive until phase 07 completes; recommended
      interim mode is forwarding to a validating upstream.

## Features

1. `01-iterative-resolution.md` - the resolver state machine: referrals, glue,
   CNAME chasing, work budget per query (max steps, max depth).
2. `02-root-priming.md` - RFC 9609 priming queries, root hints management.
3. `03-qname-minimization.md` - RFC 9156.
4. `04-case-randomization.md` - 0x20 (draft-vixie-dnsext-dns0x20), plus RFC 5452
   resilience: port randomization, UDP socket pool with excluded ports. DNS cookies
   (RFC 7873) are the stronger answer to the same attack and no file here owns them.
   `01-wire-format-and-transports/04-edns.md` lists them as possible hardening for this
   phase, and that decision is still open.
5. `05-ns-selection.md` - latency-based name server selection, concurrency,
   RFC 4697 misbehavior avoidance.
6. `06-recursion-acl.md` - deny/allow/private-only/ACL modes. The locally served zones of
   RFC 6303 and RFC 6761 landed in phase 04
   (`04-blocking-and-first-deploy/11-first-deploy-safety.md`). Phase 04 also brought `home.arpa`
   (RFC 8375) and the shared address space of RFC 7793, so nothing on this list is left here.
7. `07-rate-limiting.md` - per-prefix QPM (queries per minute) limits, bypass list.
   Note from review: TC-truncation as a limiter response is an authoritative RRL
   technique; for recursion prefer dropping abusive prefixes, TC only for borderline
   cases, because TCP retries can amplify load.
8. `08-ecs.md` - EDNS Client Subnet (RFC 7871): prefix lengths, overrides, cache key
   interaction. Also the inbound direction: a trusted DNS proxy claims a client
   subnet, which fills the `delegated` field of the client model (ADR-033, which
   renamed what ADR-015 called asserted identity). Untrusted sources are ignored,
   and nothing is trusted by default.
9. `09-outbound-network.md` - source address selection (multi-homed hosts), IPv6 mode
   (disabled/enabled/preferred), max concurrent resolutions.

## Key design notes

- Cache entries carry a validation-state field (Unvalidated for now) and negative-proof
  slots. See ADR-009.
- Resolver depends on cache; cache never depends on resolver.
- Differential testing against Unbound/BIND/Hickory starts here (same query, compare
  outcomes) - this is the correctness net for a from-scratch resolver.
