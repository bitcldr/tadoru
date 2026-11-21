# Tadoru

[![CI](https://github.com/bitcldr/tadoru/actions/workflows/ci.yml/badge.svg)](https://github.com/bitcldr/tadoru/actions/workflows/ci.yml)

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
- DHCP (Dynamic Host Configuration Protocol) is planned.

Tadoru is early. A release is a Linux binary for amd64 and arm64, and an image, but no package yet.
[Install and run](manual/install.md) says where a release is, or how to build it from source.

The web console lives in the `console/` directory of this repository. [Tadoru Console](console/README.md) describes it.

The web site is at [tadorudns.com](https://tadorudns.com). Its source is in
[tadoru-site](https://github.com/Tadoru-DNS/tadoru-site).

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
- Zone transfers of those zones to a secondary server (RFC 5936), over plain TCP, to the networks that a rule names.
- NOTIFY of those zones to the secondary servers of a list (RFC 1996), at each change of the serial.
- A query log in SQLite, with hourly aggregates and redaction decided at write time.
- Configuration that changes while the server runs, with no restart.
- Accounts with three roles, API tokens and session cookies.
- Backup and restore, with a checksum for every file and the secrets encrypted under a passphrase.
- A container image and a systemd unit.

Not built yet: secondary zones, incremental zone transfers, TSIG and DHCP.

## Supported RFCs

Tadoru implements 97 RFCs (Requests for Comments) and 2 drafts, in full or in part. [Supported RFCs](manual/rfcs.md) lists each one
with a link, what it defines, and its state.

## Installation

You run Tadoru from a container, a systemd unit, or a checkout. [Install and run](manual/install.md) has the steps for
each, the first start, and where every file lands. `packaging/` holds the container image, the systemd unit and an
example compose file.

## Build Instructions

Tadoru builds with `cargo` on a recent stable Rust. [Build and test from source](manual/building.md) has the toolchain,
the tests, the lints and the fuzz targets. [The crates](manual/crates.md) says what each crate holds. The console has
its own build in `console/`. [Building and Testing the Console from Its Source](console/manual/building.md) has its
steps.

## Documentation

[The Tadoru Manual](manual/README.md) covers everything about running the server.

| Page                                                   | Read it for                                                     |
| ------------------------------------------------------ | --------------------------------------------------------------- |
| [Install and run](manual/install.md)                   | A container, the systemd unit, a checkout, and where files land |
| [Configuration](manual/configuration.md)               | Every setting, its default and its range                        |
| [The command line](manual/cli.md)                      | Every command and flag                                          |
| [Accounts](manual/accounts.md)                         | Roles, the setup token, passwords, tokens and sessions          |
| [Console and remote API](manual/console.md)            | The API over TLS for a script on another host, and a proxy      |
| [Tadoru Console](console/README.md)                    | The web console: what it shows, and how to build it             |
| [API Reference](manual/api.md)                         | Every route, with a call you can run                            |
| [Blocking](manual/blocking.md)                         | Name a blocklist, allow a name, and read the counts             |
| [Clients](manual/clients.md)                           | Name a client, and which entry wins                             |
| [Local Zones](manual/zones.md)                         | Write a zone this server answers itself                         |
| [The DNS client](manual/dns-client.md)                 | Ask any DNS server a question, and copy an answer into a zone   |
| [DNSSEC](manual/dnssec.md)                             | What AD, CD and a failed signature mean to a client             |
| [Encrypted DNS](manual/encrypted-dns.md)               | DNS over TLS and HTTPS, a certificate, and a reverse proxy      |
| [The query log](manual/query-log.md)                   | Reading the query log, privacy and retention                    |
| [Logs and metrics](manual/observability.md)            | Read the log, choose what it holds, and every metric            |
| [Backup and restore](manual/backup.md)                 | Backup, restore, and what a restore replaces                    |
| [The databases](manual/databases.md)                   | What each SQLite file holds, its tables, and what a backup does |
| [Measure how fast it answers](manual/benchmarks.md)    | Measure how fast your own hardware answers                      |
| [When something is refused](manual/troubleshooting.md) | What a refusal means, and what to do                            |
| [Supported RFCs](manual/rfcs.md)                       | Every RFC that the server follows, and how much of it           |
| [Build and test from source](manual/building.md)       | Build from source, tests, lints and fuzzing                     |
| [The crates](manual/crates.md)                         | What each crate of the workspace holds                          |

[The Tadoru Cookbook](cookbook/README.md) has recipes, with their scripts, that put the server to work on one kind of
machine. The first one runs it on a Raspberry Pi that updates itself each night after a backup.

## Contributing

Whoever changes the code reads [Tadoru Documentation](docs/README.md) first. It maps the design, the decisions and the
work order. A change to behavior that an operator sees ships with its manual page in the same commit.
