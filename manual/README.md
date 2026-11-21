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
| [Measure how fast it answers](benchmarks.md)    | Measure how fast your own hardware answers                      |
| [When something is refused](troubleshooting.md) | What a refusal means, and what to do                            |
| [Supported RFCs](rfcs.md)                       | Every RFC that the server follows, and how much of it           |
| [Build and test from source](building.md)       | Build from source, tests, lints and fuzzing                     |
| [The crates](crates.md)                         | What each crate of the workspace holds                          |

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

Two written pages are held to the code by a test of their own. What the test does and does not do is worth knowing.
`configuration.md` has to name every setting the two configuration files carry, and the default in each row has to be
the default the code uses. `cli.md` has to name every command, and every flag under the command it belongs to. A setting
or a command that arrives without its page entry fails the build.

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
