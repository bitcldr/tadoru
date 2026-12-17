# Glossary

This page defines the words that the manual uses in its own way. Many pages link a word to its entry at its first use.
The words are in alphabetical order.

## Client

An entry of `clients.toml`: a name, the addresses that pick it, and a group. The query log shows the name beside the
address. The console calls it a [device](#device).

## Clock gate

The check that decides how far the server trusts the clock of the host. DNSSEC reads it to judge the times of a
signature, and the expiry of a record reads it too. Its states are `wrong` (earlier than this build), `unconfirmed`
(no time client has set the clock yet, within the grace window after the start), `synchronized` (a time client set the
clock) and `assumed` (the grace window ended, and the server takes the clock as right).

## Config root

The directory that holds your settings files and your lists, such as `node.toml`, `blocking.toml` and `clients.toml`.
It is `/data/config` in the container image, where `/data` is the directory that you mount, `/etc/tadoru` with the
systemd unit and by default on Linux, and `/usr/local/etc/tadoru` by default on macOS. With `--data-dir ./data`, as in a
checkout, it is `./data/config`. A hand edit there becomes a [revision](#revision), and the server writes each revision
that it applies back into it.

## Device

The word the console uses for a [client](#client). A device of the console is an entry of `clients.toml`. A device
of an address in `node.toml` is something else: the network device that a listener binds to.

## Door

One way into the management API: its socket, an address of `api_listen`, or an address of `console_listen`. A door on
a TCP address is a TCP door. An address of `console_listen` has a UDP door too, for HTTP/3. The socket gives its owner more trust than a TCP door gives a caller. On the DNS pages,
the door of a query is the listen address that it arrived on.

## Fold

To merge the changes that wait beside a file into the file. A fold of the write-ahead log of a database merges it back
into the file of the database. An older build also folded the rows of the query log into hourly counts. This build
counts each hour in the rollups of the query log, and folds no row.

## Group

A blocking policy with a name, which a [client](#client) joins. It says which names this server blocks or allows for
that client.

## Ledger

The part `control` of `state.sqlite` in the [state root](#state-root). It records each command, applied or refused, in the
order that it ran, with the [revision](#revision) that it made, if it made one.

## Pass

One run of a task that repeats, from its start to its end. A pass of a backup copies one database. A pass of the writer
of the query log appends what waits every 60 seconds, and sooner at 4,096 rows or 4 MiB, with one sync. A pass over a
list reads and checks it.

## Revision

A numbered, saved copy of the whole [config root](#config-root). Each change of a setting, a list or a zone file makes
a new revision, and a rollback writes one of the last ten as a new revision. The [ledger](#ledger) records which command made it.

## Runtime root

The directory for sockets and for the query log when it lives in memory. It is `/run/tadoru` with the systemd unit,
where a reboot empties it. It is `/usr/local/var/run/tadoru` by default on macOS, where it stays over a reboot.

## Serial witness

The record of the serials that each zone has served, in the part `serials` of `state.sqlite` in the [state root](#state-root). The server
checks each change of a zone against it, so that a serial does not go back unless an operator resets the apex.

## Source

One blocklist that somebody publishes, with an id that you choose. A source is a `[[source]]` block of
`blocking.toml`, with a `url` or a `path`.

## State root

The directory where the server keeps what it writes: the revisions, the databases, the logs and the secrets. It is
`/data/state` in the container image, `/var/lib/tadoru` with the systemd unit and by default on Linux, and
`/usr/local/var/lib/tadoru` by default on macOS. With `--data-dir ./data`, as in a checkout, it is `./data/state`. The
setup token is a file here.

## Walk

How the server answers a question without a forwarder: it starts at the root servers and follows each referral to the
zone that holds the name ([Configuration](configuration.md#walking-from-the-root-instead)). In
[Blocking](blocking.md), the walk of a chain is the check of each name of a CNAME chain.

## Watcher

The part of the server that watches the [config root](#config-root). When a file changes and is valid, it makes the
next [revision](#revision).

## Zone clock

The clock that decides when a record of a zone with an expiry time leaves. It follows the clock of the host, but a
step of the wall clock holds it, and so does a drift of more than 5 minutes, and so does a start after a stop. While
it holds, no record expires. One quiet hour with the [clock gate](#clock-gate) `synchronized` ends most holds, so run
`tadoru zone clock resume` only where a hold stays.
