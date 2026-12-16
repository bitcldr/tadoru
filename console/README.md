# Tadoru Console

The web console of [Tadoru](../README.md), a DNS (Domain Name System) server
for a home network. You use it in a browser to see what the server answers and to change its
settings. The console lives in the `console/` directory of the Tadoru repository, beside the server.

## Overview

The console is a single-page app: one page and the code that draws each screen in the browser. A
build of the Tadoru server with the console holds the build of this folder and serves it. The server owns every rule, every write and every store, and the console only calls its
management API. So the console has no database and no server process of its own.

You log in with an account of the server. The role of the account decides what you can do:

- A `viewer` reads every page but the accounts.
- An `operator` also changes the settings and the blocking.
- An `admin` also manages the accounts.

The console is early, and so is the server. A server that you build with the feature `console`
serves the console on the addresses of `console_listen`, over TLS. [Console and remote API](../manual/server/console.md)
says how to turn it on. To work on the console, you run it from its source against a local server.
[Running the Console from Its Source](../manual/console/local-development.md) has the steps.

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

The console comes with the Tadoru server, so you do not install it on its own. `cargo xtask build-all` at
the root of the repository builds this folder, then a server that embeds `out/`. A build of the
server alone never builds this folder: it embeds what `out/` holds.
[Build with the web console](../manual/server/building.md#build-with-the-web-console) in the server manual
says how.

## Build Instructions

The console builds with Node and pnpm, in the versions that `mise.toml` at the root of the
repository pins.
[Building and Testing the Console from Its Source](../manual/console/building.md) has the tools, the checks,
and the build. Run its commands in this folder, `console/`. [Running the Console from Its Source](../manual/console/local-development.md) runs
the console against a local server while you change it.

## Documentation

[The Tadoru Manual](../manual/README.md) covers the server and the console. Its part
[The console](../manual/README.md#the-console) covers every page of the console. Its
[API Reference](../manual/server/api.md) lists every route that the console calls.

## Contributing

Read [the manual of the console](../manual/console/building.md) before you change the code: it says how to build and test,
and [local development](../manual/console/local-development.md) says how to run the console against a server. A change
that a user sees ships with its manual page in the same commit.
