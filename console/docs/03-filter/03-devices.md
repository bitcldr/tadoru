# The Devices

> This design is a draft for the review of the maintainer. The page map does not change until the
> maintainer approves it.

## What

The devices page shows each device that `clients.toml` names on the server, with its group. It
also shows each group and its policy: whether it blocks, which lists it uses, its own rules and its
answer to a blocked name. The page is read-only. It does not poll.

## Why

A user who sees a blocked query on the query log needs to know which group the device is in, and
what that group blocks. Without this page, the user must read `clients.toml` on the server.

## Routes

| Route              | Role     | What the page does with the answer           |
| ------------------ | -------- | -------------------------------------------- |
| `GET /api/clients` | Any role | Shows the devices table and the groups table |

- `GET /api/clients` answers `ClientPolicy`, with an `ETag` of the revision:
  - `clients`: `[{ name, group }]`, `default` first. `default` is every device that no entry of
    `clients.toml` names.
  - `groups`, `default` first. Each group has `name`, `sources` (`all` or `named`),
    `resolved_sources`, `blocking`, `blocks` and `allows`.
  - A group can also have `mode`: `zero`, `nodata`, `nxdomain` or `address`. The other optional
    parts are `block_v4`, `block_v6`, `cname_blocking`, `canary` and `private_relay`. An absent
    part means that `blocking.toml` decides.
- `readDevices(signal?, send?)` in `lib/api/devices.ts` reads it. It exists from phase 01.
  `devicesQuery()` there is its query, under `["settings", "clients"]`, with the tag of the read in
  its data (`07-server-state.md`). The devices page, the dialog of a pattern and the question before
  the removal of a blocklist watch it.
- The server has no read or write of `clients.toml` as a form yet (C11 in
  `docs/99-reference/server-requests.md`). So no control edits a device or a group. The edit
  controls come in the release of the server that writes `clients.toml` (ADR-007).
- The answer holds no address. The addresses that pick each device stay in `clients.toml`. So a
  device cannot link to the query log, which filters by address. The request for the addresses is
  in `docs/99-reference/server-requests.md`.

## Design

```
+----------------------------------------------------------------------------+
| Devices                                                       [Read again] |
| The names and groups of clients.toml. Edit that file on the server.        |
+----------------------------------------------------------------------------+
| Device               Group                                                 |
| kids-tablet          kids                                                  |
| laptop               default                                               |
| Every other device   default                                               |
+----------------------------------------------------------------------------+
| Group     Devices  Blocking  Lists              Own rules         Answer   |
| default   2        On        All lists          None              Default  |
| kids      1        On        hagezi-pro         2 blocked, 1 allowed NXDOMAIN |
|           Also: tests the names inside an answer. Blocks Private Relay.   |
+----------------------------------------------------------------------------+
```

The design stays small, so a change after the review is cheap.

### The devices table

- `deviceRows(policy)` in `features/devices/view.ts` gives the devices in the order of the server.
- The client `default` comes last, as "Every other device", because it is not one device.
- Names use the mono face.

### The groups table

`groupRows(policy)` gives one row for each group, `default` first, as the server sends them. Each
text is a `Phrase`.

- Devices: the count of devices in the group, from `clients`. The `default` client counts as one
  row.
- Blocking: "On", or "Off" in `ochre`. Off means that the group blocks nothing.
- Lists: "All lists" for `sources` `all`, with the ids of `resolved_sources` in small text. For
  `named`, the ids. An empty list says "No lists".
- Own rules: "2 blocked, 1 allowed", from `blocks` and `allows`, or "None".
- Answer: with no `mode`, "Default". Else "Zero address", "No data", "NXDOMAIN", or "Address" with
  `block_v4` and `block_v6` in the mono face. Another mode shows the word of the server.
- A line "Also" names each extra part that the group sets: `cname_blocking`, `canary` and
  `private_relay`. An absent part is left out, because `blocking.toml` decides it.

### The states of the page

- The page reads on open and on "Read again". It does not poll, because ADR-009 names only the
  overview and the query log.
- Loading: gray rows. An error: the words of the server and "Try again".
- If `clients` holds only `default`, `isUnnamed(policy)` is true. The page then shows the empty
  state "No devices are named yet. Name them in clients.toml on the server." above the groups
  table. The groups table still shows.

### Words on the screen

| Key                       | Text                                                                |
| ------------------------- | ------------------------------------------------------------------- |
| `devices.title`           | Devices                                                             |
| `devices.intro`           | The names and groups of clients.toml. Edit that file on the server. |
| `devices.readAgain`       | Read again                                                          |
| `devices.device`          | Device                                                              |
| `devices.group`           | Group                                                               |
| `devices.everyOther`      | Every other device                                                  |
| `devices.unnamed`         | No devices are named yet. Name them in clients.toml on the server.  |
| `devices.groupsTable`     | Groups                                                              |
| `devices.groups.devices`  | Devices                                                             |
| `devices.groups.blocking` | Blocking                                                            |
| `devices.groups.lists`    | Lists                                                               |
| `devices.groups.rules`    | Own rules                                                           |
| `devices.groups.answer`   | Answer                                                              |
| `devices.blockingOn`      | On                                                                  |
| `devices.blockingOff`     | Off                                                                 |
| `devices.allLists`        | All lists                                                           |
| `devices.noLists`         | No lists                                                            |
| `devices.ownRules`        | {{blocks, number}} blocked, {{allows, number}} allowed              |
| `devices.noRules`         | None                                                                |
| `devices.mode.default`    | Default                                                             |
| `devices.mode.zero`       | Zero address                                                        |
| `devices.mode.nodata`     | No data                                                             |
| `devices.mode.nxdomain`   | NXDOMAIN                                                            |
| `devices.mode.address`    | Address                                                             |
| `devices.mode.other`      | {{mode}}                                                            |
| `devices.also`            | Also:                                                               |
| `devices.part.cnameOn`    | Tests the names inside an answer.                                   |
| `devices.part.cnameOff`   | Does not test the names inside an answer.                           |
| `devices.part.canaryOn`   | Tells Firefox that this network filters DNS.                        |
| `devices.part.canaryOff`  | Does not tell Firefox that this network filters DNS.                |
| `devices.part.relayBlock` | Blocks Private Relay.                                               |
| `devices.part.relayAllow` | Allows Private Relay.                                               |
| `devices.part.relayOther` | Private Relay: {{value}}                                            |

## Tasks

- [x] Write `deviceRows`, `groupRows` and `isUnnamed`, with their tests.
- [x] Build the page with "Read again", the two tables, and the loading, empty and error states.
      Write `manual/devices.md`.

## Testing

- `tests/features/devices/view.test.ts`: `deviceRows` keeps the order of the server and puts `default`
  last. `groupRows` gives the count of devices, blocking on and off, all lists and named lists,
  and the own rules. The answer of each `mode`, with the addresses for `address`. The "Also" line
  names only the parts that a group sets. `isUnnamed` with only `default`, and with a named
  device.
- `tests/features/devices/words.test.ts`: holds `common.json` to the table above.
- By hand: the page at 360 px and wide, in both themes, and with the keyboard only. Check the
  loading, empty and error states.
- Task 15 of the plan checked the page in headless Chrome, against a scratch server with two
  named devices and a group `kids`, and `pnpm serve:csp`. All checks passed:
  - The devices table showed `laptop` and `kids-tablet` in the mono face, then "Every other
    device" last.
  - The groups table showed `kids` with "NXDOMAIN", "2 blocked, 1 allowed", the list `ours`, and
    "Also: Tells Firefox that this network filters DNS."
  - The page had only "Read again", and no control that edits. "Read again" read once.
  - The loading state, the empty state of a policy with only `default`, and a 500 with "Try
    again" each showed as designed.
  - The page had no sideways scroll at 360 px, in both themes. A viewer saw the same tables.
  - The browser console showed no policy violation and no error, other than the forced answers.
