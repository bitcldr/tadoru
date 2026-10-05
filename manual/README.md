# The Tadoru Manual

This is the manual for running Tadoru. It says what the settings mean, what the commands
do, what the HTTP API answers, and what to do about a refusal. It assumes you have a
server to run and questions about it.

This is not the design. The design tree of this repository is for whoever changes the code,
and it holds the decisions, what was rejected, and what each phase of the work adds. This
manual does not link into it. Two trees, two readers, and neither one pretends to be the
other.

## The pages

| Page                                     | Holds                                                                          |
| ---------------------------------------- | ------------------------------------------------------------------------------ |
| [install.md](install.md)                 | Build it, start it, ask it something, and where every file lands               |
| [configuration.md](configuration.md)     | Every setting, with its default and its range, and the two ways to change one  |
| [cli.md](cli.md)                         | Every command and flag, and which ones need the server stopped                 |
| [accounts.md](accounts.md)               | The roles, the setup token, passwords, API tokens and sessions                 |
| [api.md](api.md)                         | Every route: the role, the parameters, the answers, and a call you can run     |
| [blocking.md](blocking.md)               | Name a list, allow a name, and read what the counts mean                       |
| [clients.md](clients.md)                 | Name a client, which entry wins, and what the query log says                   |
| [zones.md](zones.md)                     | Write a zone this server answers itself, and what a refusal means              |
| [dnssec.md](dnssec.md)                   | What AD, CD and a SERVFAIL from a failed signature mean to a client            |
| [encrypted-dns.md](encrypted-dns.md)     | DNS over TLS and HTTPS: the certificate, a reverse proxy, and who gets answers |
| [query-log.md](query-log.md)             | What a row holds, how to read it back, privacy, and retention                  |
| [backup.md](backup.md)                   | What the archive holds, and what a restore replaces                            |
| [benchmarks.md](benchmarks.md)           | Measure how fast your own hardware answers, and write it down                  |
| [troubleshooting.md](troubleshooting.md) | Every refusal you meet, and what to do about it                                |
| [rfcs.md](rfcs.md)                       | Every RFC that the server follows, with its state                              |
| [building.md](building.md)               | Build from source, run the tests and lints, and run the fuzz targets           |
| [crates.md](crates.md)                   | What each crate of the workspace holds                                         |

Start at [install.md](install.md). It ends where [configuration.md](configuration.md)
begins.

## What is generated

Some pages are rendered from the code rather than written beside it. `api.md` is one. It
comes from the schema document the server serves at `/api/openapi.json`, and the handlers
produce that document themselves. If the page here is not what the build renders, a test
fails.

What that buys is narrow, and worth stating. Every route, parameter, field and status the
page lists is one this build declares, because the handlers are where the list comes from.
The words next to them are the doc comments of those handlers, so they are as true as the
comments are. Nothing machine-checks a description against what a handler does, and
nothing proves a handler declared every answer it can give. A script has walked every
route against its handler once, and found 54 answers that were missing.

A generated page says so at the top. Do not edit it by hand, and do not let a formatter
touch it. A plain test run fails on an edit rather than undoing it, and the fix belongs in
the code the page comes from.

Two written pages are held to the code by a test of their own. What the test does and does
not do is worth knowing. `configuration.md` has to name every setting the two configuration
files carry, and the default in each row has to be the default the code uses. `cli.md` has to name every command, and every flag under the command it belongs to.
A setting or a command that arrives without its page entry fails the build.

What no test checks is the prose: a range, a unit, or a sentence about what a setting
changes is as true as somebody made it. The list is the code's, and the words are ours.

## Reading a page

Every page follows the same rules:

- A command you can copy is a command that ran. Every example in `api.md` ran against a
  release build.
- An example stands alone rather than continuing the one above it. Two of them can both
  answer with revision 2.
- A value in an example is real in shape rather than real in fact. An identifier in a path
  has the length and the alphabet of a real one, and it names nothing on your server.
  Such an example answers 404 until you put your own identifier in, and the setup token
  works the same way.
- A default named on a page is the default the code uses. A value outside a named range is
  refused, with a message naming the setting.
- A path in an example is the one the commands in `install.md` set up, under `./data`. With
  no flags your paths are the platform ones, which `install.md` also lists.
