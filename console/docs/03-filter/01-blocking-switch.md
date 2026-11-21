# The Blocking Switch

## What

The blocking switch sits at the right end of the top bar on every page. It shows whether the server
blocks names now. An `operator` or an `admin` can turn blocking off for 5 minutes, 30 minutes,
1 hour, or until the user turns it on. While blocking is off, the switch counts down and shows the
time at which blocking turns on again. One click on "Turn on" ends the off.

## Why

A user who finds a page that a blocklist breaks needs blocking off for a short time, and then on
again. Without the switch, the user must call the API by hand, and can forget to turn blocking on
again. A timed off ends by itself.

## Routes

| Route                     | Role                  | What the console does with the answer           |
| ------------------------- | --------------------- | ----------------------------------------------- |
| `GET /api/blocking/state` | Any role              | Shows the state, every 15 seconds on every page |
| `PUT /api/blocking/state` | `operator` or `admin` | Takes the answer as the new state, with a toast |
| `GET /api/health`         | Any role              | The overview shows the problem of blocking      |

- `GET /api/blocking/state` answers `BlockingState`: `{ state, remaining_seconds? }`. `state` is
  `on` or `off`. `remaining_seconds` is absent for `on` and for an off with no end. A timed off
  past its end reads as `on`.
- `PUT /api/blocking/state` takes `x-csrf-token`. The body is `SetBlockingState`:
  `{ disabled, seconds? }`. `seconds` is 1 to 86,400. With no `seconds`, blocking stays off until a
  `disabled: false`.
- The server refuses an unknown field, `seconds` out of range, and `seconds` with
  `disabled: false`. Each gives 422. A `viewer` gets 403. The answer of a change is the new
  `BlockingState`.
- The server keeps the switch in memory. So the switch has no revision and no `ETag`.
- A restart of the server ends every off, also an off with no end. After a restart, blocking is
  on. The manual says so, because a user who turned blocking off until further notice can find it
  on again.
- `GET /api/health` holds the same `BlockingState` in `blocking_disabled`. That field is absent
  while blocking is on.

## Design

```
On:                [shield] Blocking on  v
                            +--------------------------------+
                            | Turn off for 5 minutes         |
                            | Turn off for 30 minutes        |
                            | Turn off for 1 hour            |
                            | Turn off until you turn it on  |
                            +--------------------------------+
Off with an end:   [shield x] Blocking off  4:32 left  Turns on at 21:40  [Turn on]
Off with no end:   [shield x] Blocking off  [Turn on]
```

### The route functions

- `readBlockingState(signal?, send?)` and `setBlockingState(change, send?)` live in
  `lib/api/blocking.ts`.
- `setBlockingState` takes `{ kind: "off"; seconds: number }`, `{ kind: "off-until-on" }` or
  `{ kind: "on" }`. It builds the body that the server accepts: `{ disabled: true, seconds }`,
  `{ disabled: true }` or `{ disabled: false }`. So the console never sends `seconds` with
  `disabled: false`.
- No change sends an `Idempotency-Key`. A second `PUT` of one state leaves what the first left.

### The rules

The rules are pure functions in `lib/blocking/switch.ts`. Each text is a `Phrase`.

- `Switch` is `{ kind: "on" }`, `{ kind: "off"; until: number | null }` or
  `{ kind: "other"; state: string }`. `until` is the end in epoch milliseconds of the browser, or
  `null` for an off with no end. The server sends only `on` or `off` today. `other` keeps a state
  that a newer server can send.
- `switchOf(state, now)` gives the `Switch` of a `BlockingState`. `now` is the time of the read.
  `until` is `now + remaining_seconds * 1000`. The end comes from the time left, not from the clock
  of the server. So a wrong browser clock does not move the end. The server rounds the time left
  down, so an off with 0 seconds left gives `on`.
- `switchAt(current, now)` gives `on` for an off whose `until` is at or before `now`.
- `countdownOf(until, now)` gives the time left as digits: "4:32" below one hour, and "1:00:00"
  from one hour. It rounds the seconds up, so "0:00" never shows while blocking is off.
- `endPhrase(until)` gives "Turns on at 21:40", in the local time of the browser.
- `changedPhrase(change)` gives the words of the toast after a change.
- `canWrite(role)` in `lib/session/store.ts` is true for `operator` and `admin`. The blocklists
  page and the cache page use it too.

The choices are data, in the order of the page map:

| Choice          | Body of the `PUT`                   | Menu item                       |
| --------------- | ----------------------------------- | ------------------------------- |
| 5 minutes       | `{ disabled: true, seconds: 300 }`  | "Turn off for 5 minutes"        |
| 30 minutes      | `{ disabled: true, seconds: 1800 }` | "Turn off for 30 minutes"       |
| 1 hour          | `{ disabled: true, seconds: 3600 }` | "Turn off for 1 hour"           |
| Until turned on | `{ disabled: true }`                | "Turn off until you turn it on" |
| Turn on         | `{ disabled: false }`               | The "Turn on" button            |

### The shared state

- `BlockingProvider` in `contexts/blocking.tsx` sits in the dashboard layout, around the top bar
  and the page. So every page shares one copy of the state.
- It watches the query `["blocking", "state"]` of `switchQuery` in `lib/blocking/state.ts`. The
  query holds the `Switch`, and `usePolling` reads it again every 15 seconds while the tab is
  visible (ADR-020, ADR-046). A failed read keeps the last `Switch` with its problem.
- The poll has no pause and no `PollBar`. The top bar has no room for one. A paused switch also
  shows a stale state of a control that changes what the server blocks.
- `useBlocking()` gives `{ current, problem, answeredAt, readNow, change }`. `answeredAt` is the
  time of the last answer of a read or a change. `change(choice)` is the mutation of
  `switchChange`, which sends `setBlockingState`. It first stops the read in flight. If the change
  works, the query takes `switchOf(answer, Date.now())` as the new state, with no second read. If
  it fails, the state stays and the switch reads again at once. `change` gives the `Result`, so the
  caller shows the toast.
- A read that ran while a change set the state drops its answer, because that answer can be older.
  The query function notes the `dataUpdateCount` of the key when it starts, and `takeRead` keeps the
  state of the change when the count moved. `07-server-state.md` gives the reason.
- When a timed off ends, the switch calls `readNow`. So the state comes from the server, not from
  the clock of the browser alone.
- `useNow(active)` in `hooks/use-now.ts` gives the time of the browser. It renders again each
  second while `active` is true. The switch and the status icon of the overview use it, and only
  while a timed off runs. While no timed off runs, its time stops and can be old. So each of the
  two takes the later of `useNow` and `answeredAt`, and a new timed off never shows from an old time.

### The states of the switch

`components/shell/blocking-switch.tsx` draws one of these states:

- On: a button with a shield icon in `pine` and "Blocking on". A click opens a menu with the four
  choices to turn blocking off. Turning blocking off asks no question.
- Off with an end: a shield icon with a cross (`RiShieldCrossLine`) in `ochre`, "Blocking off",
  "4:32 left", the end time "Turns on at 21:40" in small muted text, and a "Turn on" button.
- Off with no end: the same, with "Blocking off", no countdown and no end time.
- A state that the console does not know: the shield with a cross and the word of the server in
  `ochre`, and the "Turn on" button.
- Before the first read: a gray bar.
- If the first read fails: a muted "Blocking state unknown", with the problem in its tooltip. The
  poll tries again.
- If a later read fails: the last state stays, with a muted warning icon before it. Its tooltip
  says "The last read of the state failed, so it can be old." and gives the problem. The keyboard
  reaches the icon. The next read that works removes it.
- The unknown state, the countdown and the warning icon are each a plain button that only shows its
  tooltip (task 14 of `docs/07-parity/07-audit-fixes.md`). A screen reader hears its words and
  "button": "Blocking state unknown", the end time, or "The last read of the state failed, so it
  can be old.". Enter or Space on it keeps the tooltip open (`closeOnClick={false}`), so the
  problem stays on the screen.
- A `viewer` sees the state and the countdown, with no menu and no button. ADR-007 refuses a
  disabled stand-in.
- While a change runs, the controls wait for it. A change that works shows the `saved` toast of
  `changedPhrase`. A failure shows the `failed` toast with the words of the server.
- After a change works, the focus moves to the control that took the place of the old one: "Turn
  on" after a choice of the menu, and the menu button after "Turn on".

### Screen readers and narrow screens

- The countdown is `aria-hidden`. Screen readers read the end time, "Turns on at 21:40". So a
  reader does not hear each second.
- At 360 px, the words "Blocking on" and "Blocking off" are `sr-only`. The icon, the countdown and
  "Turn on" stay visible. The end time moves into the tooltip of the countdown, and stays in the
  text for screen readers.
- The icon of "on" is a shield, and the icon of every other state is a shield with a cross. At
  first, both were the same shield in two colors. Under 640 px the word is gone, so the state was
  told by its color alone, which "Color" of `03-design-system.md` does not allow: a state has a
  word or an icon. The review of the labels audit found this on 2026-11-04.

### The status icon

- `healthProblems(health, now, current)` in `features/overview/health.ts` takes a `Switch` or null.
  With a `Switch`, the problem of blocking comes from it, and the console does not use
  `blocking_disabled`. With null, nothing changes.
- The overview keeps the health answer in its panel, with the time of its read, and builds the
  problems at each render. If the provider has a `Switch`, the overview passes it. So a change of
  the switch shows in the status icon at once, with no read of `/api/health`.
- `lineProblems(read, clock, current)` in `features/overview/health.ts` gives the problems at a
  render. It takes the later of the clock and the time of the read. With no `Switch`, the end of a
  timed off in `blocking_disabled` counts from the time of the read. The clock of the icon ticks
  only while a timed off runs, which `needsClock(read, current)` tells. While a timed off runs,
  the icon renders again each second, so the problem goes away at its end.
- Both reads poll every 15 seconds. So the console does not compare the times of the two reads.
- "Blocking is off" in the popup of the status icon has no link, because the switch is in the top bar of the
  same page. ADR-020 records this deviation from ADR-014.
- The status icon uses the keys `overview.health.blockingOff`, `overview.health.blockingTill`
  and `overview.health.blockingState` of phase 02.

### Words on the screen

| Key                             | Text                                                 |
| ------------------------------- | ---------------------------------------------------- |
| `blocking.on`                   | Blocking on                                          |
| `blocking.off`                  | Blocking off                                         |
| `blocking.other`                | Blocking {{state}}                                   |
| `blocking.left`                 | {{time}} left                                        |
| `blocking.endsAt`               | Turns on at {{time}}                                 |
| `blocking.unknown`              | Blocking state unknown                               |
| `blocking.stale`                | The last read of the state failed, so it can be old. |
| `blocking.loading`              | Reading the state of blocking                        |
| `blocking.turnOn`               | Turn on                                              |
| `blocking.choice.fiveMinutes`   | Turn off for 5 minutes                               |
| `blocking.choice.thirtyMinutes` | Turn off for 30 minutes                              |
| `blocking.choice.oneHour`       | Turn off for 1 hour                                  |
| `blocking.choice.untilOn`       | Turn off until you turn it on                        |
| `blocking.changed.offMinutes`   | Blocking is off for {{count, number}} minutes        |
| `blocking.changed.offHours`     | Blocking is off for {{count, number}} hours          |
| `blocking.changed.offUntilOn`   | Blocking is off until you turn it on                 |
| `blocking.changed.on`           | Blocking is on                                       |

A text with a count also has a form for one, in the key that ends in `_one`, such as
`blocking.changed.offHours_one`: "Blocking is off for {{count, number}} hour".

## Tasks

- [x] Write `readBlockingState` and `setBlockingState`, with their tests.
- [x] Write the rules of `lib/blocking/switch.ts`, with their tests.
- [x] Give `healthProblems` the optional `Switch`, with its tests.
- [x] Write `BlockingProvider`, `useBlocking` and `useNow`, and put the provider in the dashboard
      layout. Write ADR-020.
- [x] Build the switch in the top bar, with its words test. Write the switch into
      `manual/the-console.md`.
- [x] Make the overview follow the switch. Update `manual/overview.md`.
- [x] Fix the findings of the review of phase 03: the mark of a failed later read, the focus after
      a change, a clock that is not old, an off with 0 seconds left, and one `canWrite`.
- [x] Give the off state a shield with a cross, so that under 640 px the state is not told by its
      color alone. `tests/components/blocking-setting.test.tsx` holds it.

## Testing

- `tests/lib/api/blocking.test.ts`: the read of `on` and of an off with `remaining_seconds`. The
  three bodies of a change with the forgery token, and no `seconds` with `{ kind: "on" }`. The
  problem of a 400, a 403, a 415 and a 422.
- `tests/lib/blocking/switch.test.ts`: `switchOf` of each state, `switchAt` past the end,
  `countdownOf` of "4:32", "0:01" and "1:00:00", `endPhrase` inside
  `withZone("America/New_York", ...)`, the choices and their bodies, `changedPhrase` of each
  change, an off with 0 seconds left, and the countdown across a minute and an hour.
- `tests/lib/blocking/state.test.ts`: `takeRead` of a read that works, of a failed read and of a
  read that a change overtook. On a cache of queries: a change stops the read in flight, a read
  held over the `PUT` changes nothing after it, a failed change keeps the state and reads again
  with no poll, a failed read keeps the last `Switch` with its problem, a failed first read gives
  no `Switch`, and a change that answers after the end of its session changes nothing.
- `tests/features/overview/health.test.ts`: the problem of blocking with a `Switch` of `on`, with an
  off `Switch`, and without a `Switch`. `lineProblems` with the `Switch` of the provider, with
  none, at the end of a timed off, at the end of a timed off in `blocking_disabled`, and with a
  clock older than the read. `needsClock` of each case.
- `tests/lib/blocking/words.test.ts`: holds `common.json` to the table above.
- By hand: the switch at 360 px and wide, in both themes, and with the keyboard only. Check each
  choice, the countdown, the end time, "Turn on", the health line of the overview, and a `viewer`
  with no controls. Check the first read and a failed first read.
- Task 6 of the plan ran these checks in headless Chrome against a scratch server. The checks
  covered each choice, the countdown, the end time, "Turn on" and the end of a timed off. They
  also covered a viewer, an operator, the first read, a failed first read and the keyboard, in
  both themes and at 360 px.
- Task 7 of the plan checked the health line of the overview in the same way. After each choice
  and after "Turn on", the line changed in less than one second, with no new read of
  `/api/health`. An off from the shell showed in the line after the next read of the switch, and
  went away at its end.
- Task 15 of the plan checked the switch again in headless Chrome, against a scratch server with
  `pnpm serve:csp`. All checks passed:
  - Each choice sent one `PUT` with the right body, and showed its toast. The countdown went down
    each second. The end time in the top bar and in the health line was the same.
  - The health line changed in about 120 ms after each choice and after "Turn on", with no new
    read of `/api/health`. "Blocking is off" had no link.
  - At 360 px, the icon, the countdown and "Turn on" stayed on the screen, with no sideways
    scroll. The keyboard reached the countdown, and its tooltip showed the end time.
  - A held first read showed the gray bar. A 503 showed "Blocking state unknown", and the next
    read 15 seconds later showed the state.
  - An operator saw the menu. A viewer saw "Blocking on" with no menu and no button.
  - At 360 px, the user menu in the sidebar opened and changed the theme from light to dark and
    back, by click and by keyboard. An earlier script failed here because of the script, not the
    page. A toast at the foot of the screen covers the user menu button for a few seconds.
  - The browser console showed no policy violation and no error, other than the forced answers.
