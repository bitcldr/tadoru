# Polling

## What

Polling reads the data of a page again every 15 seconds while the tab is visible. The overview
and the query log use it (ADR-009). A poll bar on each of these pages shows the time of the last
read. With it, the user can pause the reads or read at once.

## Why

Without polling, the overview and the query log show old numbers until the user reloads the page.
A poll that runs while the tab is hidden loads the server for no reader. A user who reads a row
needs a way to stop the page from changing.

## Routes

Polling calls no route itself. A page whose reads are queries gives it `{ keys }`, and each poll
reads again, in parallel, the queries of those keys that the page watches. A page that has not
moved yet gives a `read` function that reads every route of the page in parallel. Either way,
each panel has its own read, so a failed route fails only its panel.

## Design

### The scheduler

`lib/polling/scheduler.ts` is a pure function with the time as a parameter. A test reaches each
rule with no timer and no browser.

- `PollState` is `{ visible, paused, reading, lastReadAt }`. `lastReadAt` is a time in
  milliseconds, or `null` before the first read.
- `decide(state, now, intervalMs)` answers `{ kind: "read" }`, `{ kind: "wait", ms }` or
  `{ kind: "idle" }`.
  - A hidden tab, a paused poll or a read in flight gives `idle`.
  - No read yet, or a last read at least `intervalMs` old, gives `read`.
  - A last read in the future gives `read`. The clock moved back, and a wait must never be longer
    than one interval.
  - Any other state gives `wait` for the rest of the interval.
- The interval counts from the end of the last read. So two reads never overlap.

### The hook

`lib/polling/runner.ts` holds `createRunner`. It runs one read at a time, so a second run while a
read is in flight does nothing. A read that throws still ends, so the poll goes on. `stop` aborts
the read in flight, and that read sets no time of a last read.

`hooks/use-polling.ts` holds `usePolling(read)`. The interval is 15 seconds. It gives
`{ lastReadAt, reading, paused, pause, resume, readNow }`.

- The hook feeds `decide` the visibility of the tab, the pause and the end of each read. It sets
  one timer for a `wait` answer.
- When the tab turns visible, the hook asks `decide` again. A read older than 15 seconds then
  runs at once.
- "Resume" and "Read now" read at once. "Resume" in a hidden tab reads only when the tab turns
  visible.
- The pause is in memory only (ADR-003). A new overview range, a new query-log range or device,
  and a reload, mount the panels again. That drops the pause and starts a first read.
- The hook passes an `AbortSignal` to `read`. On unmount, it stops the read.
- A failed poll keeps the last data on the screen, and the poll bar names the failure. Only a
  failed first read shows the error state of the page.

### The panels

`lib/polling/panel.ts` holds the state of one panel: its last data and the problem of its last read.
`nextPanel` keeps the last data when a read fails. `panelOf(query)` gives the panel of a query,
which keeps its data after a failed read in the same way. `pollFailure` gives the poll bar the first
problem of a panel that still shows its data. A panel with no data shows its problem itself.

### The poll bar

`components/polling/poll-bar.tsx` shows the time of the last read, a "Pause" or "Resume" button,
and "Read now". While the poll is paused, the bar says "Paused". Each button has a visible focus.
The time comes from `formatClock` in `lib/format.ts` (see `02-overview.md`).

### Words on the screen

| Key           | Text                              |
| ------------- | --------------------------------- |
| `poll.readAt` | Read at {{time}}                  |
| `poll.pause`  | Pause                             |
| `poll.resume` | Resume                            |
| `poll.paused` | Paused                            |
| `poll.now`    | Read now                          |
| `poll.failed` | The last read failed: {{message}} |

## Tasks

- [x] Write the tests of the scheduler: a first call reads, and a read 15 seconds old reads
      again.
- [x] Write the tests: a read 5 seconds old waits 10 seconds, and a read in flight stays idle.
- [x] Write the tests: a hidden tab and a paused poll stay idle. A tab that turns visible after
      20 seconds reads at once.
- [x] Write `PollState` and `decide`.
- [x] Write `usePolling`. On unmount, it stops the read.
- [x] Write the poll bar, and add its strings.

## Testing

- `tests/lib/polling/scheduler.test.ts`: each rule of `decide`, with a fixed time, and a clock
  that moves back.
- `tests/lib/polling/runner.test.ts`: one read at a time, a read that throws, and a stopped read.
- `tests/lib/polling/panel.test.ts`: `nextPanel` and `pollFailure`.
- By hand: the poll bar at 360 px and wide, in both themes, and with the keyboard only. Hide the
  tab for 20 seconds, then show it. A read must run at once. Pause, and check that no
  read runs.
- Check in Chrome on 2026-10-18 (task 24 of the plan): headless Chrome read a fresh
  Tadoru of its own (DNS on port 5399, metrics off, one block rule, the accounts `admin`,
  `keeper` as `operator` and `watcher` as `viewer`, queries sent with `dig`). `pnpm serve:csp`
  served `out/` with the policy and sent `/api` to the server through `TADORU_API_URL`. The
  screenshots are in `screens24/` of the scratch folder of the run, with names that start with
  `c24-`. The browser console showed no violation of the policy and no error.
  - Pause on the overview and on the query log: the bar says "Paused", and no read runs for
    17 seconds. Resume reads at once, and the next read comes 15 seconds later.
  - A hidden tab: the script set `document.visibilityState` to `hidden` and sent the
    `visibilitychange` event. No read ran for 20 seconds. When the tab was visible again, a read
    ran at once, on both pages.
