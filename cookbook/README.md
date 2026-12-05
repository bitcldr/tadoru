# The Tadoru Cookbook

Recipes that run Tadoru in a real place. Each recipe is a directory with a README and, where it needs them, its scripts
and unit files. The README says what the recipe does, what it needs, how to set it up, and where it stops. You copy a
recipe into your own setup and change it there.

The manual says what the server does. A recipe shows one way to put it to work on one kind of machine or network, with
the scripts that do it. Each recipe gets a review before it goes in. But a recipe runs as root on your own machine,
and some recipes restart the server or delete old backups. So read a recipe before you run it.

## Recipes

The recipes are in groups by what you want to do, and in alphabetical order in each group. The needs column names the
oldest release of Tadoru that the recipe works with, and each outside tool that it calls.

### Install and update

| Recipe                                                        | What it does                                                          | Needs                                          | Author                                 |
| ------------------------------------------------------------- | --------------------------------------------------------------------- | ---------------------------------------------- | -------------------------------------- |
| [Run Tadoru on a Raspberry Pi](run-tadoru-on-a-raspberry-pi/) | run Tadoru on a Raspberry Pi, and update it each night after a backup | 0.1.0-alpha.1, 64-bit Raspberry Pi OS, curl, jq | [@bitcldr](https://github.com/bitcldr) |

## Add a recipe

[Contributing a recipe](CONTRIBUTING.md) has the rules. In short, send a setup that you run, in one directory. Its
README has six headings and an Author line, and the same change adds a row to this index.

[The Tadoru Manual](../manual/README.md) has each setting, command and route that a recipe uses.
