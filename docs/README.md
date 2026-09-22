# Ariadne Documentation

This tree is the design: what to build, why, and in what order. Directory names sort in
work order. Start at `00-project/00-vision.md`.

A page that tells an operator what to do is not in this tree. It belongs to the manual,
which the repository's own `README.md` links (ADR-024). Nothing here links into the manual,
because a design page that depends on an operator page has the direction backwards. A task
that says to write or update a manual page is the exception, and it names the file.

## Status

One row per phase. Status values: `not started`, `docs written`, `in progress`,
`done`. Update this table when a phase changes state (see the doc-maintenance
rules in `AGENTS.md`). "Docs written" means the feature files exist; "done"
means the phase's exit criteria in its `00-phase.md` are met.

| Phase                                    | Status      | Notes                                                                                                                                                                                          |
| ---------------------------------------- | ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 01 wire format and transports            | done        | All four exit criteria met 2026-09-06. Open tasks remain in the feature files; they are phase 02 work or later                                                                                 |
| 02 forwarder and cache                   | done        | All four exit criteria met 2026-09-08. Open tasks remain in the feature files; they wait on configuration in phase 03                                                                          |
| 03 config files, state stores, API       | done        | All eight exit criteria met 2026-09-13. The last two were a bad file not taking DNS down while the server runs, and `config edit` reaching a running server through the socket (ADR-025). Open tasks remain in the feature files, waiting on phases 04, 08, 09, 12 and 13 |
| 04 blocking, client groups, first deploy | in progress  | First homelab deployment milestone. All fourteen feature docs written 2026-09-14, each reviewed by Codex before it landed. Features 01 to 04 are done. A query is answered from a compiled list. The lists are fetched on their own intervals and gated on six numbers, and each keeps its compiled set on disk. An operator reads, refreshes and accepts one over the API or the command line. A blocked name answers in the mode the operator picks, a client in `bypass` is never blocked, and blocking turns off for a bounded time. Feature 05 is done. A client has a name from its address, its subnet or the door it used. Every query log row carries that name, and `manual/clients.md` says so. Feature 06 reads a group out of `clients.toml`, with its sources, its lists and its blocked answer. It refuses a file that says a group wrong. It also refuses a group naming a source `blocking.toml` does not define. That is the first check to read two files. A request now runs under its client's group: the group's own sources and entries, its own blocked answer, and `blocking = false` for a group that tests nothing. Two groups answer one name differently, which is an exit criterion of this phase. A blocked row names the group. Feature 07 is done. A pattern rule matches a name by expression, in the last step of each half of the order. Every pattern of a revision compiles into one program, which is what bounds their size (ADR-034). `ariadne regex-test` says what a pattern does before it becomes a revision, and `ariadne blocklist import regex` reads a Pi-hole list into rules. Feature 08 is done. The server tests the names inside an answer as well as the name asked for. So a tracker behind an alias of the site is blocked. The walk follows CNAME owners, stops at 16 hops, and refuses a longer chain. A blocked row names the name that matched and the whole chain. `cname_blocking` is per group, so one group tolerates one vendor's aliases while the rest keep the test Feature 09 is done. The Mozilla canary name answers NXDOMAIN, so Firefox keeps the resolver it was given. An Apple Private Relay refusal and a block page address are the two switches beside it. Feature 10 is done. The server holds zones of its own, read from an RFC 1035 master file. A name the zone does not hold gets NXDOMAIN and that zone's SOA. Feature 11 is done. A wildcard listener is refused. Recursion is offered to named networks alone. An answer that points at a private address is dropped. So is one whose alias leads into this network, which is the same attack arriving one query later. What counts as inside is one method, so both halves agree. An operator adds the global prefix their provider delegated with `rebind_inside`. A NAT64 prefix goes in `rebind_nat64`, where the address a translated one carries decides. The private reverse zones are served here, and that part grew to the 103 zones RFC 6303, RFC 7793 and RFC 6761 name. The four of those names that resolve nowhere answer NXDOMAIN for every question, their own apex included. Feature 12 is done. A suffix goes to a resolver the operator picks, with its own DNSSEC and rebinding rules. One routing function decides between an operator zone, a forward, a served zone and the upstream list. Feature 13 has the systemd unit and the container image in `packaging/`, with an example compose file and a draft installer. A workflow runs them rather than only reading them: it starts the image, asks `ariadne health` inside it, and installs the unit on a real systemd. Two things in it stay open. A container on a bridge network still cannot name its listener, and a checksum test needs a release to check. Feature 14 delivers the measuring tools rather than the numbers. The `bench/` directory holds a query generator, the fixture, a two-sided run script and a profile script. A test holds that fixture to the configuration reader, and the record block to the record. The runs need two machines on one switch. So those numbers are what this phase still owes. One measurement did land. A plain query spends 616 ns walking the zone set, which is 1.7 times what the whole blocking test costs. A map from an apex to its zone does it in 83 ns. `benchmarks.md` holds the numbers, and the index landed with feature 11 |
| 05 recursive resolver                    | in progress | Feature docs are being written before any code, the way phase 04 worked. `01-iterative-resolution.md` landed 2026-09-22. It holds the state machine, the four referral rules that refuse a hostile delegation, and the bailiwick rule for glue. It also holds the five bounds one resolution spends, and why the delegations live in `resolver` rather than in the answer cache. `02-root-priming.md` landed the same day: the priming query of RFC 9609, where the hints come from, and what a root server's answer is ranked as. `03-qname-minimization.md` followed: the algorithm of RFC 9156, a fixed query type that leaks nothing, the label schedule, and the three modes with what each one costs. It also taught feature 01's reader that a shortened query is read by different rules. `04-case-randomization.md` came next: the 0x20 encoding, what of RFC 5452 is already built, and a mark for a server that rewrites the case. A mismatch over TCP is what proves it, because an off-path attacker cannot forge one. `05-ns-selection.md` owns which server to ask and what is remembered about each, and RFC 9520 section 3.3 replaced the RFC 4697 rule it first cited. Four feature files to go |
| 06 advanced cache                        | not started |                                                                                                                                                                                                |
| 07 DNSSEC validation                     | not started |                                                                                                                                                                                                |
| 08 encrypted transports                  | not started |                                                                                                                                                                                                |
| 09 authoritative zones                   | not started |                                                                                                                                                                                                |
| 10 zone replication                      | not started |                                                                                                                                                                                                |
| 11 DNSSEC signing                        | not started |                                                                                                                                                                                                |
| 12 clustering                            | not started |                                                                                                                                                                                                |
| 13 DHCP                                  | not started | Deferred on purpose. The work order goes past it to phase 14, because the project stays on DNS. Its own `00-phase.md` says what stays undone while it waits, and no DNS phase waits for it     |
| 14 authentication and authorization      | not started |                                                                                                                                                                                                |
| 15 WASM plugins                          | not started | Narrowed by ADR-015                                                                                                                                                                            |
| 16 ops polish and stretch goals          | not started |                                                                                                                                                                                                |

## Map

| Directory                        | Contents                                                                                           |
| -------------------------------- | -------------------------------------------------------------------------------------------------- |
| `00-project/`                    | Vision, architecture, decision log (ADRs), RFC index, doc style guide, storage layout, Rust style  |
| `01-wire-format-and-transports/` | Phase 01: DNS wire format, UDP + TCP, EDNS, fuzzing                                                |
| `02-forwarder-and-cache/`        | Phase 02: upstream forwarding, bounded L1 cache, negative caching                                  |
| `03-config-store-and-api/`       | Phase 03: TOML config files, generations, SQLite state stores, HTTP API, query log |
| `04-blocking-and-first-deploy/`  | Phase 04: blocklists, client groups, local zone lite, packaging, benchmarks - first homelab deploy |
| `05-recursive-resolver/`         | Phase 05: iterative resolution, QNAME minimization, ACLs, rate limiting                            |
| `06-advanced-cache/`             | Phase 06: serve stale, prefetch, persistent cache                                                  |
| `07-dnssec-validation/`          | Phase 07: chain of trust, NSEC/NSEC3, trust anchors                                                |
| `08-encrypted-transports/`       | Phase 08: DoT, DoH, DoQ, ACME, PROXY protocol                                                      |
| `09-authoritative-zones/`        | Phase 09: full zone engine, record catalog, dynamic updates                                        |
| `10-zone-replication/`           | Phase 10: AXFR/IXFR, NOTIFY, TSIG, XoT, catalog zones                                              |
| `11-dnssec-signing/`             | Phase 11: signed zones, key management, rollovers                                                  |
| `12-clustering/`                 | Phase 12: config replication, write proxying, gossip purges                                        |
| `13-dhcp/`                       | Phase 13: DHCP server, scopes, leases, DNS integration                                             |
| `14-authn-authz/`                | Phase 14: RBAC, 2FA, OIDC, audit log                                                               |
| `15-plugins/`                    | Phase 15: WASM plugin system                                                                       |
| `16-ops-polish/`                 | Phase 16: packaging polish, benchmarks, Raft experiment                                            |
| `99-reference/`                  | Glossary, benchmark methodology and results                                                        |

## How the levels fit together

| Level                | Answers                                                                  | Written                |
| -------------------- | ------------------------------------------------------------------------ | ---------------------- |
| This file            | Where am I, what is the work order                                       | Kept current           |
| `NN-*/00-phase.md`   | What are the steps of this phase, in order, and when is it done          | Up front, all 16 exist |
| `NN-*/NN-feature.md` | What exactly do I build, which spec rules apply, what is the Rust design | At phase start         |

Feature files are written when the phase starts, using the template in
`00-project/04-doc-style.md`. They are deliberately not written in advance:
decisions made in earlier phases change later designs, and pre-written detail
goes stale before anyone reads it.
