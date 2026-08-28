# Ariadne Documentation

Directory names sort in work order. Start at `00-project/00-vision.md`.

| Directory | Contents |
|---|---|
| `00-project/` | Vision, architecture, decision log (ADRs), RFC index, doc style guide, storage layout |
| `01-wire-format-and-transports/` | Phase 01: DNS wire format, UDP + TCP, EDNS, fuzzing |
| `02-forwarder-and-cache/` | Phase 02: upstream forwarding, bounded L1 cache, negative caching |
| `03-config-store-and-api/` | Phase 03: TOML config files, generations, SQLite state stores, HTTP API, query log |
| `04-blocking-and-first-deploy/` | Phase 04: blocklists, client groups, local zone lite, packaging, benchmarks - first homelab deploy |
| `05-recursive-resolver/` | Phase 05: iterative resolution, QNAME minimization, ACLs, rate limiting |
| `06-advanced-cache/` | Phase 06: serve stale, prefetch, persistent cache |
| `07-dnssec-validation/` | Phase 07: chain of trust, NSEC/NSEC3, trust anchors |
| `08-encrypted-transports/` | Phase 08: DoT, DoH, DoQ, ACME, PROXY protocol |
| `09-authoritative-zones/` | Phase 09: full zone engine, record catalog, dynamic updates |
| `10-zone-replication/` | Phase 10: AXFR/IXFR, NOTIFY, TSIG, XoT, catalog zones |
| `11-dnssec-signing/` | Phase 11: signed zones, key management, rollovers |
| `12-clustering/` | Phase 12: config replication, write proxying, gossip purges |
| `13-dhcp/` | Phase 13: DHCP server, scopes, leases, DNS integration |
| `14-authn-authz/` | Phase 14: RBAC, 2FA, OIDC, audit log |
| `15-plugins/` | Phase 15: WASM plugin system |
| `16-ops-polish/` | Phase 16: packaging polish, benchmarks, Raft experiment |
| `99-reference/` | Glossary, benchmark methodology and results |

Each phase directory has a `00-phase.md` with the phase goal, exit criteria, and the
ordered list of feature files. Feature files are written when the phase starts, using
the template in `00-project/04-doc-style.md`.
