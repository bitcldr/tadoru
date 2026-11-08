# The Blocking Settings

## What

The Blocking page in the Settings group is the settings form of the single settings of
`blocking.toml`. It holds the answer to a blocked name, and which names the server tests. It holds
the clients that a rule never blocks. It also holds how often the server reads a list, and the
checks of a new copy of a list. An `operator` or an `admin` changes it. A `viewer` reads it. The
form, its save and its merge are in `04-server/01-forms.md`.

## Why

A user who wants blocked names to answer NXDOMAIN, or who needs a device that is never blocked,
changes one setting of `blocking.toml`. Without this page, the user edits the file on the server by
hand.

## Routes

| Route                      | Role                  | What the page does with the answer                           |
| -------------------------- | --------------------- | ------------------------------------------------------------ |
| `GET /api/blocking`        | Any role              | Shows each setting, and keeps the tag of `ETag` for the save |
| `PATCH /api/blocking`      | `operator` or `admin` | Saves the changed settings                                   |
| `POST /api/blocking/check` | `operator` or `admin` | Checks the changes in the review                             |

- `GET /api/blocking` answers every key. The two addresses and the six gates read `null` where the
  file leaves them out. A server with no `blocking.toml` answers every default.
- `PATCH /api/blocking` takes the changed keys alone. A key sent as `null` goes back to its default.
  A whole read sent back writes every default into the file, so the form never sends it (ADR-023.1).
- The rules of each setting come from `BlockingPatch` and its defaults from `Blocking` (ADR-031).
  The six gates are `max_source_bytes`, `max_invalid_percent`, `min_rules`, `min_share_percent`,
  `max_compiled_bytes` and `max_count_drift_percent`. They have no `default` in the schema, so their
  help gives the default, from the descriptions of the server. The help of `min_rules` also says
  that a source with a `path` takes 1 where it names no number of its own.
- A refusal names its setting. The live check of 2026-10-25 saw `mode` for an address with the mode
  `zero`, and `min_refresh_minutes` for 2,000 minutes against 24 hours.
- "Review and save" sends `POST /api/blocking/check` as it opens (ADR-036). The server builds the
  route as task 8 of its feature 10.05. Until then, it answers 404, and the review shows no line
  about a check (ADR-036.6).
- A refusal of a setting outside the scope of the page, such as a list or a member of an entry,
  shows above the tabs with the words of the server (ADR-040.6). So does a 413 `body-too-large`.
- The page shows no key of the four lists: `source`, `block`, `allow` and `regex`. The Blocklists
  page and the Rules page change them (ADR-040).

## Design

The page is `SettingsForm` with the file `blocking`, scoped to the single settings. Its header says
"Blocking" and "blocking.toml, shared by every node".

| Tab     | Section          | Settings                                                    |
| ------- | ---------------- | ----------------------------------------------------------- |
| Answers | Blocking         | `enabled` (`07-parity/03-blocklists.md`)                    |
| Answers | The answer       | `mode`, `block_v4`, `block_v6`, `answer_ttl_seconds`        |
| Answers | What else blocks | `cname_blocking`, `canary`, `private_relay`, `block_report` |
| Answers | Never blocked    | `bypass`                                                    |
| Lists   | Reading lists    | `refresh_hours`, `min_refresh_minutes`                      |
| Lists   | Checks of a copy | the six gates                                               |

- The field table of ADR-022 holds the 18 settings, with their kinds and units. A test holds the
  names and the kinds to `BlockingPatch` of the fixture. "Other settings" shows a key that the table
  does not know, and leaves out the four lists.
- The two addresses show only while the draft holds the mode `address`. A change of the mode away
  from `address` puts `null` in the draft for each address that holds a value. "Use the default" on
  the mode does the same (ADR-040.7). The review lists a row for each address that it clears, as
  "The default". A change of the mode back to `address` takes those rows out, so the read comes
  back. The rule runs wherever the draft changes: an edit, a read and its merge, and a pick. An
  address in conflict or refused shows whatever the mode, and a refusal of an address goes when
  the rule clears or hides it.
- The line of limits of `min_refresh_minutes` gives the upper limit of the draft, `refresh_hours`
  times 60, where `refresh_hours` of the draft is within its limits. Else it takes the read, or the
  default. The server checks it too.
- A gate shows "Use the default" where the file holds a value (ADR-032).
- An absent file shows each default. The first save makes the file.
- The review lists each change, and each list change of the other two screens uses the words of
  `settings.list` below.

### Words on the screen

| Key                                    | Text                                                                                                                                                            |
| -------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `settings.blocking.title`              | Blocking                                                                                                                                                        |
| `settings.blocking.file`               | blocking.toml, shared by every node                                                                                                                             |
| `settingsTabs.blocking.answers`        | Answers                                                                                                                                                         |
| `settingsTabs.blocking.lists`          | Lists                                                                                                                                                           |
| `settingsSections.blocking.enabled`    | Blocking                                                                                                                                                        |
| `settingsSections.blocking.answer`     | The answer                                                                                                                                                      |
| `settingsSections.blocking.alsoBlocks` | What else blocks                                                                                                                                                |
| `settingsSections.blocking.never`      | Never blocked                                                                                                                                                   |
| `settingsSections.blocking.reading`    | Reading lists                                                                                                                                                   |
| `settingsSections.blocking.checks`     | Checks of a copy                                                                                                                                                |
| `settings.list.add`                    | Add {{entry}}                                                                                                                                                   |
| `settings.list.change`                 | Change {{entry}}: {{members}}                                                                                                                                   |
| `settings.list.move`                   | Move {{entry}} from {{from, number}} to {{to, number}}                                                                                                          |
| `settings.list.remove`                 | Remove {{entry}}                                                                                                                                                |
| `settings.list.comments`               | Comments in blocking.toml stay at their place in the file. After a removal or a move, a comment can sit above another entry. Comments inside an entry are lost. |
| `settings.list.file`                   | File                                                                                                                                                            |
| `settings.list.setting`                | Setting                                                                                                                                                         |

The label, the short text and the help of each setting are keys of
`settingsFields.blocking.<key>.label`, `.short` and `.help`, written from the descriptions of the
server. The short text is one sentence of at most 16 words that says what the setting does, with
no fact that the help does not hold (decision 318). Each help defines each term at its first
use, such as the canary name and Private Relay, and ends with an example that starts with "For
example" where that helps (decision 241). An example names a feature of a browser or a phone,
and never another DNS server (decision 242).

## Tasks

- [x] Add the field table and the tabs of the file `blocking`, with the test that holds them to the
      schema. Build the page: the route, the row of Blocking in the sidebar table of
      `05-page-map.md`, `nav.blocking` in `common.json`, and the counts of
      `tests/lib/navigation.test.ts`. Add the rule of the addresses and the mode, and the upper
      limit of `min_refresh_minutes`. Add the words, and this file to the list of files of
      `tests/features/settings/words.test.ts`, with the count of `blocking` in its `COUNTS`. Fill the
      `SCHEMAS` and `SECTION_KEYS` of `blocking` in `tests/lib/drafts/fields.test.ts`. Write a
      section "The Blocking page" in `manual/settings.md`. Turn the two tests of `fieldOfProblem` in
      `tests/lib/drafts/problems.test.ts` that wait for this file into real checks, with fields of
      `blocking` outside the scope. About 400 lines.
- [x] Check the three screens of `blocking.toml` in headless Chrome against a scratch server with
      `pnpm serve:csp`, and take the screenshots before and after. In the release that uses the
      routes, change the row of C1 and C11 in `server-requests.md` to `clients.toml` alone. Remove
      the row of the dry run of `blocking.toml`. Tick the exit criterion. About 150 lines.
- [x] Give the help of "Answer to a blocked name", "Tell Firefox that this network filters",
      "Apple Private Relay" and "Say why a name is blocked" more context: why `zero` is the
      default, what the canary name and Private Relay are, and the command that asks for the
      report (the maintainer, 2026-11-06, decisions 241 and 242).

## Testing

- `tests/lib/drafts/fields.test.ts`: the entries of `blocking` against `BlockingPatch`, and no
  entry for the four lists.
- `tests/features/settings/blocking.test.ts`: a change of the mode from `address` with one address and
  with two, and a change to `address`. "Use the default" on the mode `address` with both addresses
  puts `null` in both. The upper limit of `min_refresh_minutes`.
- `tests/features/settings/words.test.ts`: holds `common.json` to the table above, with this file in its
  list of files.
- By hand, against a scratch server: each tab, a change of the mode with an address, a refusal of
  `min_refresh_minutes`, a 409 after a save of another page, an absent file, a viewer, the keyboard,
  both themes and 360 px.
