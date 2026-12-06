# Contributing a recipe

Send a setup that you run. A script written for the cookbook, and not for your own machine, is the wrong kind of
recipe. If it did not run your own server for a while, nobody tested it where it matters.

Send the recipe directory, its README and its row in the index in one change.

## Layout

Each recipe is one directory. Its name is the title of the recipe in kebab case: the recipe "Run Tadoru on a Raspberry
Pi" is the directory `run-tadoru-on-a-raspberry-pi`. CI makes sure that the two match. So name the recipe after what it
does, not after its script. The directory holds a `README.md` and the files below, and nothing more. A
recipe that is only steps to type is a README alone. Anything else that it needs is one of these:

- Scripts, with a name that says the language, as the list below says.
- Unit files of systemd, such as a `.service` and a `.timer`, that the reader copies into place.
- A configuration file that the reader copies into place, named for its purpose. It holds each value that is
  different on each machine, with a comment that says what the value does.
- Data files that the scripts read at run time, in a subdirectory.

The Setup section says where each file goes and how it starts.

The name of a script says its language, and the language decides what CI does with it:

- `.sh` is POSIX sh or bash. CI runs `shellcheck` over each one, and it must pass with no hit.
- A script in another language is welcome. Say so in the change, because nothing in CI reads it, and the reader must
  trust its review alone.

Each script starts with a shebang line. Commit a script that the reader runs with the executable bit set. CI makes
sure that each `.sh` file has it. A script that runs on the reader's machine with "permission denied" is a broken
recipe.

## The README template

Six headings, these and no others, in this order. CI makes sure that all six are there:

```markdown
# <Title>

<one-line summary>

Author: [@<login>](https://github.com/<login>)

## What it does

## Requirements

## Setup

## Usage

## How it works

## Limits
```

Requirements names the oldest release of Tadoru that the recipe works with, as "0.1.0-alpha.1 or later". Find that
release from the commands, flags and configuration values that the recipe uses, not from the release that you run. Say in the same
line what came in that release. List each outside tool that the recipe calls, and each kind of machine or system that
it needs.

Setup gives the exact steps: where each file goes, who owns it, its mode, and how it starts. Each value that is
different on each machine is a variable that the reader sets. Setup names each one and says what it does.

Usage says how to run the recipe each day, and what to do after a failure.

How it works explains the mechanism, not each line of the code. The trap that cost you an hour goes here.

Limits states each destructive effect in plain words. If the recipe restarts the server, deletes backups, or moves a
root of Tadoru, say so in a sentence that the reader cannot miss. "An update restarts the DNS server, and clients get
no answers until it starts" is that sentence. "Service can be briefly affected" is not. Known limits that destroy
nothing go here too.

The Author line names who wrote the recipe, by GitHub login, linked to the profile. CI makes sure that it is there. If
you port the work of somebody else, name that person as the author, and link where you found it on the same line.

## The index row

Add a row to [The Tadoru Cookbook](README.md) in the same change:

| Recipe                                                        | What it does                                           | Needs                  | Author                                 |
| ------------------------------------------------------------- | ------------------------------------------------------ | ---------------------- | -------------------------------------- |
| [Run Tadoru on a Raspberry Pi](run-tadoru-on-a-raspberry-pi/) | run Tadoru on a Raspberry Pi, and update it each night | 0.1.0-alpha.1, curl, jq | [@bitcldr](https://github.com/bitcldr) |

The Author column repeats the Author line of the README.

The index has one table for each goal, in alphabetical order in each table. Pick the table by the goal of the reader,
not by the tool:

- Install and update: put Tadoru on a machine, and keep it at a newer release.
- Backup and restore: copies of the server, away from the machine, and the way back.
- Networks and clients: send the queries of a network to Tadoru, and name its clients.
- Watch and alert: read the health, the metrics and the logs of the server from another tool.

Only "Install and update" has a recipe now. Add the heading of another group with its first recipe. If no group fits,
say so in the change. A new group is a fair result.

CI compares the directories with the index in both directions. A directory with no row fails, and a row that links to
a directory that does not exist fails too. The check finds the link by its trailing slash, so keep it.

## Rules for the scripts

Nothing personal goes into a committed file. That means no path under a home directory, no host name, no IP address of
your network, no user name and no token. Replace each one with a variable that the reader sets, with a neutral default,
and name it in Setup. In an example, use an address such as `192.168.1.2`. This holds for comments and example output
too.

A secret never goes on a command line, where the process list shows it. Read it from a file of mode 0600 or 0640, and
pass it to the tool as a file, as `tadoru backup --passphrase-file` does.

A recipe that changes the server makes a backup first. A failed backup stops it. It never deletes or moves the
configuration root or the state root. It runs `tadoru backup` as the account of the server, as
[Backup and restore](../manual/server/backup.md) says.

Keep each recipe on its own. If two recipes share a trap, both explain it, and neither one points at the other.

## The text

The text of a recipe follows the same plain English as [The Tadoru Manual](../manual/README.md). Lead with the answer,
one idea for each sentence, active voice, and `can` and `must` in place of `should` and `may`. Code, commands, paths
and quoted errors stay exact. A recipe links into the manual for what the server does, and does not repeat it. It does
not link into the design tree of the repository.

## What review looks like

Each recipe gets a review before it goes in, for three things:

- Are its commands, flags, configuration values and paths right for the release that it names?
- What does it destroy or restart, and does the Limits section say so?
- Did anything private come along with it?

Nobody runs a recipe during review, because a recipe runs as root against a live server. Expect questions on all three.
A recipe that works but says nothing about a restart comes back for its Limits sentence. That is not a rejection.

## Bugs and changes

Each recipe names its author. Report a bug in a recipe of the maintainer as an issue. For a recipe of another author,
send a fix as a change, or send a new recipe for a different setup. A bug in Tadoru itself that a recipe shows is an
issue like any other. A recipe that stays broken, and that nobody fixes, leaves the cookbook.

## License

Recipes ship under the license of the rest of the repository. Send only work that you are free to license that way,
and say where a ported script came from.
