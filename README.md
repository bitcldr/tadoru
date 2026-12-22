# Tadoru

[![CI](https://github.com/bitcldr/tadoru/actions/workflows/ci.yml/badge.svg)](https://github.com/bitcldr/tadoru/actions/workflows/ci.yml) [![Coverage Status](https://coveralls.io/repos/github/bitcldr/tadoru/badge.svg?branch=main)](https://coveralls.io/github/bitcldr/tadoru?branch=main)

**[tadorudns.com](https://tadorudns.com)** · [Manual](manual/) · [Cookbook](cookbook/)

A DNS (Domain Name System) server for a home network, written in Rust. 辿る (tadoru) is Japanese for following a path
step by step, which is what a recursive resolver does from the root down to the answer.

## Overview

Tadoru is one binary. It answers DNS queries for the devices on your network. It blocks the names you do not want, and
it serves the names that you write yourself. It is built for a homelab, and it is small enough to read.

Tadoru parses and builds every byte of the DNS wire format itself, with no protocol library. Proven libraries carry the
runtime, TLS, QUIC and HTTP.

- Configuration is TOML text that you can edit over SSH. Every change is a revision with an audit trail, and a bad edit
  never takes DNS down.
- A management API runs on a local socket, and over TLS on the addresses of `api_listen`, with an OpenAPI schema, API
  tokens and three roles.
- A Prometheus metrics endpoint is built in.

Tadoru is early. A release is a Linux binary for amd64 and arm64, a macOS binary for Apple silicon, an image and a
Homebrew formula. The macOS binary and the formula come with 0.1.0-alpha.2 and later.
[Install and run](manual/server/install.md) says where a release is, or how to build it from source.

The web console lives in the `console/` directory of this repository. [Tadoru Console](console/README.md) describes it.

## Features

- Forwarding to a list of upstream resolvers over UDP and TCP, with failover and retries.
- Recursion from the root, as an alternative to forwarding.
- DNSSEC validation of every answer, with the root keys kept up to date and negative trust anchors.
- DNS over TLS, DNS over HTTPS, DNS over HTTP/3 and DNS over QUIC.
- Certificates from files, or ordered and renewed through ACME (Automatic Certificate Management Environment).
- A bounded in-memory cache with negative caching, stale answers, and one upstream query for many clients that ask the
  same question at once.
- Blocking with published lists, allow entries, pattern rules and per-client groups.
- Local zones that this server answers itself, from a master file.
- Dynamic updates of those zones (RFC 2136) from the networks that a rule names, kept in a journal on the disk.
- Zone transfers of those zones to a secondary server (RFC 5936), over plain TCP, DNS over TLS or DNS over QUIC, to the clients that a rule names.
- NOTIFY of those zones to the secondary servers of a list (RFC 1996), at each change of the serial.
- TSIG keys (RFC 8945) that sign and check zone transfers and NOTIFY, and check updates, with rules by key.
- A query log in files of its own, with hourly aggregates and redaction decided at write time.
- Configuration that changes while the server runs, with no restart.
- Accounts with three roles, API tokens and session cookies.
- Backup and restore, with a checksum for every file and the secrets encrypted under a passphrase.
- A container image and a systemd unit.

Not built yet: the changes of a zone kept across a restart. After a restart, an incremental zone transfer sends the whole zone once.

## Supported RFCs

Tadoru implements 104 RFCs (Requests for Comments) and 2 drafts, in full or in part. [Supported RFCs](manual/server/rfcs.md) lists each one
with a link, what it defines, and its state.

## Installation

You run Tadoru from a container, a systemd unit, or a checkout. [Install and run](manual/server/install.md) has the
steps for each, the first start, and where every file lands. `packaging/` holds the container image, the systemd unit
and an example compose file.

## Build Instructions

Tadoru builds with `cargo` on a recent stable Rust. [Build and test from source](manual/server/building.md) has the
toolchain, the tests, the lints and the fuzz targets. [The crates](manual/server/crates.md) says what each crate holds.
The console has its own build in `console/`.
[Building and Testing the Console from Its Source](manual/console/building.md) has its steps.

## Documentation

[The Tadoru Manual](manual/README.md) has a server part and a [console part](manual/README.md#the-console).

| Page                                         | Read it for                                                     |
| -------------------------------------------- | --------------------------------------------------------------- |
| [Install and run][install]                   | A container, the systemd unit, a checkout, and where files land |
| [Configuration][configuration]               | Every setting, its default and its range                        |
| [The command line][cli]                      | Every command and flag                                          |
| [Accounts][accounts]                         | Roles, the setup token, passwords, tokens and sessions          |
| [Console and remote API][console]            | The API over TLS for a script on another host, and a proxy      |
| [Tadoru Console][console-readme]             | The web console: what it shows, and how to build it             |
| [API Reference][api]                         | Every route, with a call you can run                            |
| [Blocking][blocking]                         | Name a blocklist, allow a name, and read the counts             |
| [Clients][clients]                           | Name a client, and which entry wins                             |
| [Local Zones][zones]                         | Write a zone this server answers itself                         |
| [TSIG keys][tsig]                            | Sign and check transfers and NOTIFY, and check updates, with a key shared with a peer |
| [The DNS client][dns-client]                 | Ask any DNS server a question, and copy an answer into a zone   |
| [DNSSEC][dnssec]                             | What AD, CD and a failed signature mean to a client             |
| [Encrypted DNS][encrypted-dns]               | DNS over TLS and HTTPS, a certificate, and a reverse proxy      |
| [The query log][query-log]                   | Reading the query log, privacy and retention                    |
| [Logs and metrics][observability]            | Read the log, choose what it holds, and every metric            |
| [Backup and restore][backup]                 | Backup, restore, and what a restore replaces                    |
| [The databases][databases]                   | What each file of the state holds, and what a backup does       |
| [Measure how fast it answers][benchmarks]    | Measure how fast your own hardware answers                      |
| [Troubleshooting][troubleshooting]           | Find a problem by its symptom, and what to do about it          |
| [Supported RFCs][rfcs]                       | Every RFC that the server follows, and how much of it           |
| [Build and test from source][building]       | Build from source, tests, lints and fuzzing                     |
| [The crates][crates]                         | What each crate of the workspace holds                          |

[install]: manual/server/install.md
[configuration]: manual/server/configuration.md
[cli]: manual/server/cli.md
[accounts]: manual/server/accounts.md
[console]: manual/server/console.md
[console-readme]: console/README.md
[api]: manual/server/api.md
[blocking]: manual/server/blocking.md
[clients]: manual/server/clients.md
[zones]: manual/server/zones.md
[tsig]: manual/server/tsig.md
[dns-client]: manual/server/dns-client.md
[dnssec]: manual/server/dnssec.md
[encrypted-dns]: manual/server/encrypted-dns.md
[query-log]: manual/server/query-log.md
[observability]: manual/server/observability.md
[backup]: manual/server/backup.md
[databases]: manual/server/databases.md
[benchmarks]: manual/server/benchmarks.md
[troubleshooting]: manual/server/troubleshooting.md
[rfcs]: manual/server/rfcs.md
[building]: manual/server/building.md
[crates]: manual/server/crates.md

[The Tadoru Cookbook](cookbook/README.md) has recipes, with their scripts, that put the server to work on one kind of
machine. The first one runs it on a Raspberry Pi that updates itself each night after a backup.

## Help and bug reports

[Troubleshooting][troubleshooting] finds a problem by its symptom. To report a bug or ask for a feature, open an issue
with one of its forms. To report a vulnerability, do not open an issue: follow [the security policy](SECURITY.md).

## Contributing

[Contributing to Tadoru](CONTRIBUTING.md) has the checks that a change must pass and the form of a commit message.
Read [the manual](manual/README.md) before you change the code: [building] says how to build and test, and [crates]
maps the code. A change to behavior that an operator sees ships with its manual page in the same commit. Everyone who
takes part follows [the code of conduct](CODE_OF_CONDUCT.md).

## License

Tadoru is licensed under the [Apache License 2.0](LICENSE).
