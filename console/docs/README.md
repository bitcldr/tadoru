# Tadoru Console Documentation

This tree is the design of the console: what to build, why, and in what order. Directory names sort
in work order. A phase that waits for the server does not stop the next one (ADR-028). Start at `00-project/00-vision.md`.

A page that tells a user how to do something in the console is not in this tree. It belongs to the
manual in `manual/`. Nothing here links into the manual, and the manual does not link here
(ADR-011). A task that says to write or update a manual page is the exception, and it names the
file.

## Status

One row per phase. The status values are `not started`, `docs written`, `in progress` and `done`.
When a phase changes state, update this table. "Docs written" means that the feature files exist.
"Done" means that the exit criteria in the `00-phase.md` of the phase are met.

| Phase         | Status      | Notes                                                                                                                            |
| ------------- | ----------- | -------------------------------------------------------------------------------------------------------------------------------- |
| 01 foundation | in progress | One open task: the sources of Tailwind (06-single-page-app.md). The release workflow went with ADR-071                           |
| 02 monitor    | done        | Exit criteria met. The cache design waits                                                                                        |
| 03 filter     | done        | Exit criteria met. The edits of `blocking.toml` and `clients.toml` are done, ADR-040 and ADR-062                                 |
| 04 server     | done        | Exit criteria met. The history and accounts designs wait for the maintainer                                                      |
| 05 cluster    | not started | Waits for clustering in the server (its phase 14)                                                                                |
| 06 serve      | in progress | Zones and records done. Transfers and NOTIFY designed. DHCP and the rest wait                                                    |
| 07 parity     | in progress | Search lists done ahead of the rest (decision 175). Features 01 to 03 and 05 designed. The rest waits for phase 11 of the server |

## Map

| Directory        | Contents                                                                                  |
| ---------------- | ----------------------------------------------------------------------------------------- |
| `00-project/`    | Vision, architecture, decision log (ADRs), design system, doc style, page map, code style |
| `01-foundation/` | Phase 01: the shell, the session, the API client, the build that Tadoru embeds            |
| `02-monitor/`    | Phase 02: overview, query log, cache                                                      |
| `03-filter/`     | Phase 03: the blocking switch, blocklists, devices and groups                             |
| `04-server/`     | Phase 04: settings, resolution, revisions, accounts                                       |
| `05-cluster/`    | Phase 05: the node selector, and the cluster view of the overview                         |
| `06-serve/`      | Phase 06: zones and DHCP                                                                  |
| `07-parity/`     | Phase 07: the functions of the reference server, the Tools group and the server log       |
| `99-reference/`  | What the console needs from the server, and the products this design learned from         |

## How the levels fit together

| Level                | Answers                                                            | Written        |
| -------------------- | ------------------------------------------------------------------ | -------------- |
| This file            | Where am I, and what is the work order                             | Kept current   |
| `NN-*/00-phase.md`   | What are the steps of this phase, in order, and what ends it       | Up front       |
| `NN-*/NN-feature.md` | What exactly do I build, which routes it calls, and how to test it | At phase start |

At the start of a phase, its feature files are written from the template in
`00-project/04-doc-style.md`. A decision in an earlier phase changes a later design. So detail that
is written early goes stale before anybody reads it.
