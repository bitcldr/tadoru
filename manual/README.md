# The Tadoru Manual

This is the manual for running Tadoru. It says what the settings mean, what the commands do, what the HTTP API answers,
and what to do about a refusal. It assumes you have a server to run and questions about it.

This is not the design. The design tree of this repository is for whoever changes the code, and it holds the decisions,
what was rejected, and what each phase of the work adds. This manual does not link into it. Two trees, two readers, and
neither one pretends to be the other.

## The pages

| Page                                            | Read it for                                                     |
| ----------------------------------------------- | --------------------------------------------------------------- |
| [Install and run](install.md)                   | A container, the systemd unit, a checkout, and where files land |
| [Configuration](configuration.md)               | Every setting, its default and its range                        |
| [The command line](cli.md)                      | Every command and flag                                          |
| [Accounts](accounts.md)                         | Roles, the setup token, passwords, tokens and sessions          |
| [Console and remote API](console.md)            | The API over TLS for a script on another host, and a proxy      |
| [API Reference](api.md)                         | Every route, with a call you can run                            |
| [Blocking](blocking.md)                         | Name a blocklist, allow a name, and read the counts             |
| [Clients](clients.md)                           | Name a client, and which entry wins                             |
| [Local Zones](zones.md)                         | Write a zone this server answers itself                         |
| [The DNS client](dns-client.md)                 | Ask any DNS server a question, and copy an answer into a zone   |
| [DNSSEC](dnssec.md)                             | What AD, CD and a failed signature mean to a client             |
| [Encrypted DNS](encrypted-dns.md)               | DNS over TLS and HTTPS, a certificate, and a reverse proxy      |
| [The query log](query-log.md)                   | Reading the query log, privacy and retention                    |
| [Logs and metrics](observability.md)            | Read the log, choose what it holds, and every metric            |
| [Backup and restore](backup.md)                 | Backup, restore, and what a restore replaces                    |
| [The databases](databases.md)                   | What each SQLite file holds, its tables, and what a backup does |
| [When something is refused](troubleshooting.md) | What a refusal means, and what to do                            |

These pages are for whoever builds, measures or changes the server:

| Page                                         | Read it for                                           |
| -------------------------------------------- | ----------------------------------------------------- |
| [Build and test from source](building.md)    | Build from source, tests, lints and fuzzing           |
| [The crates](crates.md)                      | What each crate of the workspace holds                |
| [Measure how fast it answers](benchmarks.md) | Measure how fast your own hardware answers            |
| [Supported RFCs](rfcs.md)                    | Every RFC that the server follows, and how much of it |

Start at [Install and run](install.md). It ends where [Configuration](configuration.md) begins.

The web console has its own manual, in [Tadoru Console](../console/manual/README.md). It covers each page of the console.

## What is generated

Some pages are rendered from the code rather than written beside it. `api.md` is one. It comes from the schema document
the server serves at `/api/openapi.json`, and the handlers produce that document themselves. If the page here is not
what the build renders, a test fails.

What that buys is narrow, and worth stating. Every route, parameter, field and status the page lists is one this build
declares, because the handlers are where the list comes from. The words next to them are the doc comments of those
handlers, so they are as true as the comments are. Nothing machine-checks a description against what a handler does, and
nothing proves a handler declared every answer it can give. A script has walked every route against its handler once,
and found 54 answers that were missing.

A generated page says so at the top. Do not edit it by hand, and do not let a formatter touch it. A plain test run fails
on an edit rather than undoing it, and the fix belongs in the code the page comes from.

Some written pages are held to the code by tests. Each test holds a part of a page, and no test holds a whole page:

| Page                 | What a test holds                                                                          |
| -------------------- | ------------------------------------------------------------------------------------------ |
| `configuration.md`   | Every setting of the configuration files, with the default that the code uses              |
| `cli.md`             | Every command, every flag under its command, and each example of `tadoru dig`              |
| `crates.md`          | A row for each crate of `crates/`, and the count of the crates                             |
| `databases.md`       | Every store and every table, and the journal, the sync and the delete of each store        |
| `observability.md`   | Every metric that the server records                                                       |
| `zones.md`           | The record types, directives and limits, the layout, and each `tadoru zone` command it names |
| `backup.md`          | The backup boundary, a downgrade, a pending change in an archive, and a frozen journal     |
| `benchmarks.md`      | Each command and flag of `bench/run.sh` that an operator runs                              |
| `troubleshooting.md` | The words of some refusals, where a test makes the refusal and compares them               |
| `rfcs.md`            | The count of its rows, which the `README.md` of the repository says                        |
| `query-log.md`       | Every source label that a row of the query log can hold                                    |

A setting, a command or a crate that arrives without its row fails the build. Tests read every page too: no page links
into the design tree or names a decision, and every relative link and anchor of both manuals leads somewhere. No test
holds the rest of `install.md`, `accounts.md`, `console.md`, `blocking.md`, `clients.md`, `dns-client.md`,
`dnssec.md`, `encrypted-dns.md` or `building.md`.

What no test checks is the prose: a range, a unit, or a sentence about what a setting changes is as true as somebody
made it. The list is the code's, and the words are ours.

## Reading a page

Every page follows the same rules:

- A command you can copy is a command that ran. Every example in `api.md` ran against a release build.
- An example stands alone rather than continuing the one above it. Two of them can both answer with revision 2.
- A value in an example is real in shape rather than real in fact. An identifier in a path has the length and the
  alphabet of a real one, and it names nothing on your server. Such an example answers 404 until you put your own
  identifier in, and the setup token works the same way.
- A default named on a page is the default the code uses. A value outside a named range is refused, with a message
  naming the setting.
- A path in an example is the one the commands in `install.md` set up, under `./data`. With no flags your paths are the
  platform ones, which `install.md` also lists.
