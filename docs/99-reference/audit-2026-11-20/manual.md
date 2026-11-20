# Audit of the operator manual, 2026-11-20

Scope: `tadoru/manual/` (22 pages) and `tadoru/console/manual/` (20 pages), against
`docs/00-project/04-doc-style.md`, the code in `crates/` and `tadoru/`, and the console sources.
The audit only read and searched files. It ran no build and no test. I judged the prose of `api.md` lightly.

## Grades

| Area             | Grade | Why |
| ---------------- | ----- | --- |
| Writing quality  | C+    | The voice is the same on every page. The modal verbs follow the style guide, with one `should` in 28k lines. The voice is active. But the prose is dense. On the big pages, 15 to 27 percent of the sentences pass 25 words. Many paragraphs explain the code where the reader needs the task. |
| Clarity          | C     | A homelab operator can find every fact, but not a path. House terms come before their definitions. The troubleshooting page is 5,804 lines long with no index. Some sentences need two reads. |
| Completeness     | B     | The reference covers every setting, command, metric and refusal. The gaps are in tasks from start to end. One crate is missing from `crates.md`. |
| Freshness        | A-    | All 21 sampled refusal messages exist in the code. Every sampled default matches the code. The console strings match the locale file. No link or anchor is broken. A few summary sentences and lists that no test covers are stale. |

## Method

- Links: a script checked every relative link and anchor in both trees. It found no broken target. Its one flag, `api.md#schema-offreason`, is an HTML anchor at `api.md:6302`.
- CLI: I read every `Subcommand` enum. They are in `tadoru/src/main.rs:221-380`, `tadoru/src/cli.rs:37-640`, `tadoru/src/accounts.rs:23` and `tadoru/src/cli/secret.rs:48`. Then I searched `cli.md` for each command and for the third-level flags (`--old-serials`, `--max-expire`, `--at`, `--not-frozen`, `--frozen-at`). The page names every command.
- Settings: I checked the rows of about 25 settings. Some of them are outside the reach of the defaults test: `record_expiry` (`zones.rs:826`), `udp` (`zones.rs:1295`), `format` (`blocking.rs:1928`) and the aging intervals.
- Prose defaults: I checked 15 defaults in the prose of pages that no test reads. Examples are `query-log.md:690-693`, `encrypted-dns.md:861-865`, `blocking.md:901,1061`, `install.md:207-210,460` and `observability.md:124,564,686`. All 15 match.
- Refusals: I searched the code for 21 quoted messages from `troubleshooting.md` lines 451 to 5494. All 21 are in the code. Two are split across a line break (`tadoru/src/cli.rs:2818`, `crates/state/src/telemetry/placing.rs:112`).
- Console: I checked 12 UI strings by hand. A script checked 2,690 quoted strings against `console/i18n/locales/en/` and the sources. Each miss holds a filled-in value, such as `bob` or a number, or it is the name of a section. Each route of `console/app/router.tsx` has a manual page.
- Accounts: the setup token lasts 24 h (`crates/api/src/setup.rs:46`). A password has at least 12 characters (`crates/api/src/routes.rs:3726`). A user name has at most 64 characters (`routes.rs:3353`). The console page `setup.md` says the same.

## Which pages a test holds to the code

`manual/README.md:56-61` says that a test holds two written pages. In fact, tests hold parts of more pages:

| Page | Test | What it holds |
| --- | --- | --- |
| `api.md` | `crates/api/src/reference.rs` | The whole page, byte for byte |
| `configuration.md` | `crates/config/src/raw.rs:1798`, `:1892` | A row for every setting, and the default of each row |
| `cli.md` | `tadoru/src/main.rs:5800` | Every command and flag, to two levels |
| `zones.md` | `tadoru/src/main.rs:5744`, `crates/config/src/zones.rs:3544`, `crates/zone/src/lib.rs:4420` | Its `tadoru zone` lines parse, and its examples read |
| `databases.md` | `crates/state/tests/databases_page.rs` | The tables of each file |
| `observability.md` | `tadoru/tests/manual.rs:205`, `tadoru/src/logging/errors/tests.rs:859` | Every metric name, and some log lines |
| `benchmarks.md` | `tadoru/tests/bench.rs:258` | The flags and fields of `bench/run.sh` |
| `backup.md`, `troubleshooting.md`, `query-log.md` | `record_recovery/tests/pending.rs:897`, `cli/tests/restore_notes.rs:462`, `tests/start_refusals.rs:386`, `notify/tests.rs:236`, `state/src/telemetry.rs:6441` | Single sentences or messages |
| Every page | `tadoru/tests/manual.rs:62-153` | No link into `docs/`, no ADR, no design file name |

No test reads the content of these pages:

- `install.md`, `encrypted-dns.md`, `console.md` and `clients.md`.
- `dns-client.md`, `dnssec.md`, `accounts.md` and `blocking.md`.
- `building.md` and `crates.md`.
- `rfcs.md`. A test holds only its count in the README.
- All 20 pages of the console manual.

Code comments name `accounts.md` and `blocking.md`, but no test reads them. Neither tree has a check of links or anchors.

The guards are weaker than they look:

- The `cli.md` test walks two levels (`main.rs:5825-5850`). It does not check the commands and flags of `zone journal`, `zone witness` and `zone clock`.
- The `cli.md` test also matches a name anywhere in its section. So a short name such as `set` or `list` passes on any mention.
- The defaults test reads the first row of an unscoped key on the whole page (`raw.rs:1940`). It does not check a second table with the same key and another default.
- The doc comment of `the_manual_names_every_command_and_flag` sits above the zones test (`main.rs:5735-5742`). The two comments run into each other.

## Findings

### Major

#### DOC-1 (Major): No page tells the operator to point the network at the server

The walk in `install.md` ends at "Ask it something" (`install.md:510-556`), where `dig` asks `127.0.0.1 -p 5300`.
Neither manual tells the reader to point the network at this server. That means the DNS server that the router hands out, or the DNS server of a device.
This step turns on blocking and local names for a house.
The word "router" occurs once in `install.md` (`:451`), about a firewall rule.

Fix: add a last section to `install.md`, "Make your network use it". It names the listen address on the LAN, port 53,
`forwarders`, and the DNS option of the router. It ends with a check from another machine.

#### DOC-2 (Major): The manual does not say that DHCP is not built, and the help text says it is

`tadoru --help` prints "Tadoru: a DNS and DHCP server." (`tadoru/src/main.rs:189`).
`tadoru/Cargo.toml:7` says "The Tadoru DNS and DHCP server".
No crate holds a DHCP server.
The manual says so only in passing: `databases.md:3`, `databases.md:30` and `configuration.md:1658`.
`manual/README.md` and `install.md` do not say it. The repository `README.md:21,51` does.

Fix: write "This build serves DNS only. DHCP is planned" in `manual/README.md` and at the top of `install.md`.
Change the help text and the crate description too.

#### DOC-3 (Major): `configuration.md` gives the wrong count of the settings that wait for a restart

`configuration.md:8` says "Five wait for the next start".
The code also waits on `telemetry_storage` and `telemetry_memory_mib` (`crates/config/src/node.rs:672`, `:681-703`).
The rows at `configuration.md:65-66` say so, but the summary does not.
The console manual gives the right count, eleven (`console/manual/settings.md:1329-1344`).

The same sentence says "a change of the device ... its removal too".
A reader can take that to mean that the removal of a listen entry waits. It does not.
`node.rs:641-653` checks only the entries that stay, and the console page says that a removal applies at once.

Fix: name the two telemetry settings, and drop or correct the number. Write "the removal of the device from an entry".

#### DOC-4 (Major): The build from source in `install.md` has no console, and the page does not say so

`install.md:109` and `install.md:245` (the systemd path) run `cargo build --release`.
`building.md:108` says that this command builds "the server, with no console in it".
`install.md:100-104` says the build needs "Nothing else", but the console needs Node and pnpm.
A reader on the systemd path who sets `console_listen` gets a refused revision (`console.md:156-157`).
The release table at `install.md:21-24` does not say that the archive holds the console. The release workflow builds it (`.github/workflows/release.yml:266`).

Fix: in "What you need to build", name the two builds, `just build-server` and `just build-all`, and say which one holds the console.
In the release table, say that the binary holds the console.

#### DOC-5 (Major): The manual gives no upgrade steps for the container

`install.md:267-273` gives the upgrade of the systemd unit.
For a container, no page says how to pull a new tag, replace the container, and keep `data/`.
No page collects the steps of an upgrade in one place:

- Take a backup first.
- Wait for the `migrating` and `migrated` lines of the first start (`install.md:406-418`).
- Know what a downgrade does (`troubleshooting.md:3687`).

Fix: add an "Upgrade" section to `install.md`, with the steps for each of the three ways.

#### DOC-6 (Major, structure): The troubleshooting page is too long to use without an index

`troubleshooting.md` has 5,804 lines, 149 `##` sections and 663 table rows. It has no table of contents.
The sections follow the parts of the server that refuse. So the common symptoms of a new install come near the end:

- "A client this server does not resolve for" at `:4718`.
- "Nothing resolves" at `:4879`.
- "SERVFAIL for every name" at `:5003`.

The title "When something is refused" (`:1`) does not fit these symptom sections.
Other pages use "Troubleshooting" as the link text in 20 or more links.

Fix: put an index at the top, grouped by symptom. Example groups are "Nothing resolves", "One name fails", "A change is refused", "A start stops" and "A backup or restore fails".
Another way is two pages: one of symptoms and one of refusals.

#### DOC-7 (Major): "Ask it something" works only for a run from a checkout

`install.md:516-527` writes to `./data/config/zones/...`.
Under the systemd unit, the files you edit are in `/etc/tadoru` (`install.md:254`), and the service account owns that directory.
In a container, uid 65532 owns `data/` (`install.md:144`), so `mkdir -p` without `sudo` fails.
The page says "This part is the same whichever of the three ways you took" (`:379`). But it gives no path for the other two ways.
The `dig -p 5300` lines (`:540-546`) also fail for a reader who moved to port 53 in the container section (`:182`).

Fix: give the directory of each way, as `:401-405` does for the setup token. Use a variable in the commands.

### Minor

#### DOC-8 (Minor): `crates.md` leaves out a crate

`crates.md:3` says "15 crates and one binary". `crates/` holds 16 crates.
`crates/http3-quic` has no row in the table at `crates.md:13-30`. Its description is in `crates/http3-quic/Cargo.toml:7`.
Its fuzz targets, `frame_read` and `head_read`, exist. No test checks this page.

#### DOC-9 (Minor): The summary parts of `cli.md` do not match the commands

- The synopsis at `cli.md:17` leaves out `acme` and `secret` (`main.rs:278`, `main.rs:289`).
- `cli.md:3-5` names the commands that need a running server. It leaves out `blocking` and `secret list`. The `blocking` commands have no offline form (`main.rs:249-254`).
- The table "Which commands need the server stopped" (`cli.md:40-84`) has no row for `blocking disable`, `enable` or `status`.
- `cli.md:86` says "Eleven commands need the server stopped". The table holds eleven. The prose after it explains ten, and leaves out `config recover-pending`.

#### DOC-10 (Minor): `manual/README.md` describes the tests wrongly

`manual/README.md:56-61` says that a test holds two written pages. Tests hold parts of at least seven more, as the table above shows.
The README also does not say which pages no test holds.

Fix: list the tested pages and what each test holds, or write "some pages".

#### DOC-11 (Minor, style rule 5): 124 link texts do not match the title of their target

Rule 5 of `04-doc-style.md` says that a link text is the title of the page or section. Examples:

- `[Troubleshooting](troubleshooting.md)`, 20 or more links. The title is "When something is refused".
- `[Observability](observability.md)` at `accounts.md:60`. The title is "Logs and metrics".
- `[Zones]`, where the title is "Local Zones". `[Install]`, where the title is "Install and run".
- `[Backup]`, where the title is "Backup and restore".
- In the console manual, `[Rules]`, `[History]` and `[Accounts]`. The titles are "The Rules", "The History" and "The Accounts".
- Many links to a section use the page title, such as `[Configuration](configuration.md#the-query-log-in-memory)`.

#### DOC-12 (Minor): The two trees use different names for one thing

- The server manual writes `config root` and `state root`. The console manual writes `configuration folder` and `state folder` (`console/manual/setup.md:11`).
- An entry of `clients.toml` is a "client" in the server manual and a "device" in the console (`console/manual/devices.md:3`).
- `clients.md` itself uses client, machine and device for one thing (`clients.md:3,16,374`).
- "door" means a listener of the API (`configuration.md:146-150`, `console.md:21`).
- "door" also means a DNS listen address (`configuration.md:2636`).

#### DOC-13 (Minor): Terms come before their definitions, and there is no glossary

- "ledger": its first use is at `install.md:411`, with no definition. It is the log of commands in `control.sqlite`. The manual uses the word 123 times.
- "the walk": used at `configuration.md:119`. The explanation comes only at `:1580`.
- "a pass": used at `blocking.md:49`. No page defines it.
- "door": used at `configuration.md:148`. The page gives an example only.
- "gate", "serial witness", "zone clock" and "runtime root" have the same problem.

Fix: add a glossary page, and link it from `manual/README.md`. Give a short definition at the first use on each page.

#### DOC-14 (Minor): Many sentences pass the length limits of the style guide

The style guide sets 20 words for an instruction and 25 for an explanation.
I counted the sentences outside tables and code. These shares pass 25 words:

| Page | Share over 25 words |
| --- | --- |
| `observability.md` | 27% |
| `backup.md` | 21% |
| `cli.md` | 20% |
| `zones.md` | 20% |
| `query-log.md` | 19% |
| `troubleshooting.md` | 18% |

Over both trees, that is about 2,200 sentences. Examples:

- `cli.md:1065`: 77 words, from "Where no serial lies one step ahead of the serial of the freeze".
- `backup.md:323`: 58 words. `backup.md:181`: 57 words.
- `configuration.md:8-13`: a list of five things in one sentence, with two exceptions after it.
- `troubleshooting.md:4095`: one table cell of about 130 words, with nine reason codes inline.
- `api.md`: the 422 answer of the zone settings route is a cell of about 200 words. It comes from `crates/api/src/zone_changes.rs:765`.

#### DOC-15 (Minor): Some text explains the code, not what the operator does

- `install.md:43-60` explains how the release workflow prunes pre-releases, and ends "Delete them by hand". That is work for the maintainer.
- `manual/README.md:52-53` tells project history: `A script has walked every route ... and found 54 answers that were missing`.
- `install.md:409-425` gives the timing of the stamp and the prune of the ledger, with a figure from the test machine.
- `configuration.md:123-136` explains the bind on port 0 and `CAP_NET_RAW`.
- `blocking.md:40-59` explains hard links and copies of a list file in revisions.
- `console.md:231-235` says that the port is free "about 11 and a quarter seconds after the stop".

#### DOC-16 (Minor): Ten console pages carry notes about the design process

`console/manual/accounts.md:3` says "The maintainer has not yet approved the design of the Accounts page".
The same kind of note is in `blocklists.md`, `cache.md`, `history.md`, `zones.md` and `your-account.md`.
It is also in `dns-client.md`, `server-log.md`, `search-lists.md` and `rules.md`.
A user cannot act on the state of a review.

Fix: remove the notes, or keep only "This page can change".

#### DOC-17 (Minor): The second index of the console manual is out of date

`console/README.md:60-76` repeats the page table of the console manual.
It leaves out "The Server Log", "The Rules", "Search Lists" and "The DNS Client". `console/manual/README.md:12-29` lists them.
`manual/README.md:38` links to `../console/README.md`, the README of the code. It does not link to `../console/manual/README.md`.

Fix: link to the index of the console manual. Replace the copied table with one link.

#### DOC-18 (Minor, structure): The index of the server manual hides the web console

`manual/README.md:17` describes `console.md` as "The API over TLS for a script on another host, and a proxy". It does not name the web console.
In `console.md`, "The web console" starts at `:138`, after tokens, `curl` and proxies.
The short path for a homelab is `console_listen` with `tls_self_signed = true`. It is split between `:141-147` and `:159-163`.
`console/manual/README.md:4` says "with its console turned on", with no link to the steps.

Fix: start `console.md` with "Turn on the web console" and the example with a self-signed certificate. Name the console in the index row.

#### DOC-19 (Minor): The container example still answers only the host

`install.md:172-173` says to name the address of the host so that the network can ask.
Then `install.md:182` sets `listen = ["127.0.0.1:53"]`.
A reader who copies the example cannot reach the server from another machine.

Fix: use a LAN address such as `192.168.1.2:53`, and add a check from another machine.

#### DOC-20 (Minor): The help text of the binary names ADR numbers

The doc comment of the `Accounts` variant (`tadoru/src/main.rs:227-233`) holds "(ADR-021)", "(ADR-026)" and "(ADR-176)".
Clap prints the whole doc comment as the long help. So `tadoru accounts --help` shows these numbers to the operator.
The manual rule forbids them (`04-doc-style.md`, `tadoru/tests/manual.rs:139`).
The other variants keep their design references in `//` comments for this reason (`main.rs:243-244`).

#### DOC-21 (Minor): Many cross-references are a quoted section name, not a link

- `encrypted-dns.md:13-20`: "'DNS over HTTPS' below sets up both".
- `clients.md:17`: "'Groups' below".
- `console/manual/blocklists.md:15`: "'Change the lists' below says how".

In the console manual, quotes also mark UI labels. So a reader cannot tell a section from a button.

Fix: use `[Title](#anchor)`.

#### DOC-22 (Minor): The clone command fails while the repository is private

`install.md:107` gives `git clone https://github.com/bitcldr/tadoru.git`.
`install.md:65` says that the repository is private, and that a download needs a login.

Fix: say that the clone needs `gh auth login` or a token, as the release steps do.

#### DOC-23 (Minor): Two pages link to the top of `configuration.md`, not to their section

`blocking.md:21` and `clients.md:14` say that `configuration.md` "has every key this file takes".
They link to the top of a page of 3,215 lines.

Fix: link to `#blockingtoml-the-lists-this-server-blocks-from` and `#clientstoml-who-is-asking`.

### Suggestions

#### DOC-24 (Suggestion): A page for a home network

Add one page with one path from start to end. Each step links to its reference section:

1. Listen on the LAN at port 53.
2. Set `forwarders`, or `resolution = "recurse"`.
3. Add an IPv6 prefix to `allow_recursion` where the provider gives one.
4. Add one blocklist source.
5. Turn on the console with `tls_self_signed`, and use the setup token.
6. Set the DNS option of the router.

Today a reader collects these steps from five pages.

#### DOC-25 (Suggestion): A check of links and anchors

Add a check of links and anchors to `tadoru/tests/manual.rs`, and run it over `console/manual/` too. No test reads the console pages.
No link is broken today, but nothing keeps it so.

#### DOC-26 (Suggestion): Separate the pages for contributors

Some pages are for whoever changes the code: `building.md`, `crates.md`, `benchmarks.md` and `rfcs.md`.
In the console manual, `building.md` and `local-development.md` are the same.
Put them in a separate group in each index, so the operator pages come first.

## Strengths

- **The facts are fresh.** Every sampled refusal message is in the code. Every sampled default matches the code, also on pages that no test reads. Every checked console string matches the locale file. No link is broken.
- **The reference coverage is wide.** Every setting has a row with its default and range. Every command and flag has an entry. Every metric is listed. The troubleshooting tables hold 663 rows that say what to do.
- **Many pages start with the answer and an example.** Examples are `blocking.md:3-19`, `clients.md:3-14`, `dnssec.md:3-7` and `encrypted-dns.md:3-30`. The console pages give numbered steps with the exact labels.
- **The pages give a security reason where it changes the task.** Examples:
  - The open resolver (`install.md:439-441`).
  - The scope of a cookie on a host name (`console.md:165-167`).
  - No `curl | sh` (`install.md:96-98`).
  - `api_trust` behind nginx (`console.md:188-191`).
- **The two trees stay apart.** No page links into `docs/` or names an ADR, and a test holds this.
