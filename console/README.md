# Tadoru Console

The web console of [Tadoru](../README.md), a DNS (Domain Name System) server
for a home network. You use it in a browser to see what the server answers and to change its
settings. The console lives in the `console/` directory of the Tadoru repository, beside the server.

## Overview

The console is a single-page app: one page and the code that draws each screen in the browser. The
Tadoru server holds a copy of a pinned build and serves
it. The server owns every rule, every write and every store, and the console only calls its
management API. So the console has no database and no server process of its own.

You log in with an account of the server. The role of the account decides what you can do:

- A `viewer` reads every page but the accounts.
- An `operator` also changes the settings and the blocking.
- An `admin` also manages the accounts.

The console is early, and so is the server. A server that you build with the feature `console`
serves the console on the addresses of `console_listen`, over TLS. [Console and remote API](../manual/console.md)
says how to turn it on. To work on the console, you run it from its source against a local server.
[Running the Console from Its Source](manual/local-development.md) has the steps.

## Features

- An overview of the server: its health, the queries per hour, and its top lists, for a time
  range that you choose.
- The query log, with filters by time and by device.
- The cache of one name and the names below it.
- A switch that turns the blocking on and off for the whole server.
- The blocklists and the devices with their groups. An operator or an admin adds and changes them.
- The local zones of the server. An operator or an admin adds and removes a zone, and changes the records of a zone
  that the server lets you edit.
- Forms for the DNS settings and the settings of this node. A save shows the changes first. If
  another person changed the same file, the form keeps your changes on top of theirs.
- The history of every revision of the settings, with a rollback to an earlier one.
- The accounts of the server, with their roles, passwords and tokens.
- Your own password and your own API tokens.
- A light theme and a dark theme, and a layout that works on a phone.

## Installation

The console comes with the Tadoru server, so you do not install it on its own. A release of the
console is a zip of the build with its SHA-256 sum, for a build of the server to embed.
[Build and test from source](../manual/building.md#build-with-the-web-console) says how to build
a server with the console. The published releases are in the old console repository, and the
server build still reads them from there. The workflow that made them does not run in this
repository yet, so a tag does not publish a release for now.

## Build Instructions

The console builds with Node and pnpm, in the versions that `mise.toml` pins.
[Building and Testing the Console from Its Source](manual/building.md) has the tools, the checks,
the build and the release. Run its commands in this folder, `console/`. [Running the Console from Its Source](manual/local-development.md) runs
the console against a local server while you change it.

## Documentation

[The Tadoru Console Manual](manual/README.md) covers every page of the console.

| Page                                                                   | Read it for                                                         |
| ---------------------------------------------------------------------- | ------------------------------------------------------------------- |
| [Setting Up the First Administrator](manual/setup.md)                  | The first account of a new server, with its setup token             |
| [Logging In and Out](manual/logging-in.md)                             | Log in, log out, and the end of a session                           |
| [Moving Around the Console](manual/the-console.md)                     | The sidebar, the top bar, the blocking switch, the theme and errors |
| [The Overview](manual/overview.md)                                     | The health of the server and the counts of the queries              |
| [The Query Log](manual/query-log.md)                                   | The queries that the server answered, and their filters             |
| [The Cache](manual/cache.md)                                           | What the server keeps in its cache for one name                     |
| [The Blocklists](manual/blocklists.md)                                 | Each blocklist, its state, its rules and its last read              |
| [The Devices](manual/devices.md)                                       | Each device, its group, and what each group blocks                  |
| [The Zones](manual/zones.md)                                           | The local zones of the server, with their state and records         |
| [The Settings](manual/settings.md)                                     | The settings forms, a save, and changes made by another person      |
| [The History](manual/history.md)                                       | Every revision of the settings, and a rollback                      |
| [The Accounts](manual/accounts.md)                                     | Make, change and remove accounts, and their tokens                  |
| [Your Account](manual/your-account.md)                                 | Your own password and your own tokens                               |
| [Running the Console from Its Source](manual/local-development.md)     | Run the console on your computer against a local server             |
| [Building and Testing the Console from Its Source](manual/building.md) | The tools, the checks, the build and the release                    |

The manual of the server is [The Tadoru Manual](../manual/README.md). Its
[API Reference](../manual/api.md) lists every route that the console calls.

## Contributing

Whoever changes the code reads [Tadoru Console Documentation](docs/README.md) first. It maps the
design, the decisions and the work order. A change that a user sees ships with its manual page in
the same commit.
