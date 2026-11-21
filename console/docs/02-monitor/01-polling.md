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
`{ lastReadAt, nextReadAt, intervalMs, reading, paused, pause, resume, readNow }`.
`nextReadAt` is the time of the next read, or `null` when no read is planned: while a read runs,
while the poll is paused, in a hidden tab, and before the first read. `nextReadOf` in
`lib/polling/countdown.ts` gives it with the rule of `decide`, so the bar never counts to a read
that the scheduler does not plan.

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
`panelOf(query)` gives the panel of a query, which keeps its last data when a read fails. `pollFailure` gives the poll bar the first
problem of a panel that still shows its data. A panel with no data shows its problem itself.

### The poll bar

`components/polling/poll-bar.tsx` shows, in this order: the button "Read now", the countdown, the
time of the last read in gray, the failure when there is one, and a "Pause" or "Resume" button.
The row wraps on a narrow screen. Each button has a visible focus. The time comes from
`formatClock` in `lib/format.ts` (see `02-overview.md`). The maintainer chose this design on
2026-11-21.

- "Read now" is a small button with the refresh icon inside a thin ring. Its name for a screen
  reader is "Read now", and a tooltip with the same words names it on hover and on focus. A click
  reads at once.
- `countdownOf` in `lib/polling/countdown.ts` gives the state of the bar from the time, and
  `countdownPhrase` gives its words:
  - Counting: the ring drains over the time left, and the text says "Next read in 12 s". After a
    failed read, it says "Next try in 12 s", and the failure stays. The seconds round up, so the
    text never says "0 s" while time is left. A read that is due and has not started yet says
    "Reading". So does a clock that moved back, because `decide` then reads at once.
  - Reading: the button is disabled. A read that runs longer than 300 ms (`READ_HOLD_MS`) turns
    the icon and says "Reading". A shorter read, which is most of them, keeps the words of the
    bar as they were (`shownPhrase`), so "Reading" does not flicker at each poll.
  - Paused: the ring is empty, the text says "Paused", and "Resume" takes the place of "Pause".
  - No read planned, as in a hidden tab: the ring is empty and the bar shows no countdown.
- The ring is one CSS animation, `poll-ring` of `app/globals.css`. `ringTiming` gives its
  duration, one interval, and a negative delay, the time that has already gone. The content
  security policy refuses a style attribute, so the bar sets the two through the DOM (ADR-017).
  The arc mounts again for each value of `nextReadAt`. A hidden tab plans no read, so the arc
  mounts again when the tab shows, at the true time left. The page does not render many times a
  second: only the seconds of the text step, once a second.
- The words sit in one cell of an inline grid, with every phrase of the bar stacked unseen in the
  same cell (`widestPhrases`, with the seconds of a full interval). The cell has the width of the
  longest phrase in any language, so "Read at", the failure and "Pause" never move when the words
  change.
- The seconds come from `useFreshNow` of `hooks/use-fresh-now.ts`. It ticks once a second while
  a read is planned, and gives no time until its first tick after each new `nextReadAt`. Until
  then, the bar keeps its words. So a tab that shows again never counts from the time when it
  was hidden.
- The countdown is not a live region, so a screen reader does not speak each second.
- Under reduced motion, the arc does not show and the icon does not turn. The text alone counts
  down.
- The time of the last read rolls its changed digits, as the figures of the overview do (see
  "The rolling figures"). Its text is `Read at <time/>`, and the component of `<time/>` is the
  rolling time.

### The rolling figures

`components/polling/rolling-number.tsx` holds `RollingNumber`. It shows a figure that a poll
reads again: the main numbers of the cards of the overview and the time of the last read. The
maintainer chose this design on 2026-11-21.

- `rollOf(previous, next)` in `lib/polling/roll.ts` compares the two texts place by place. When a
  new read changes the figure, only the digits that changed roll to their new digits, in 240 ms.
  So 12,481 to 12,493 moves the last two digits. A higher value rolls up: the old digit goes up
  and out, and the new one comes from below. A lower value rolls down. The first changed digit
  from the left gives the direction.
- The time of the last read does not order as its text: 23:59:55 comes before 00:00:10. So it
  gives `RollingNumber` the epoch time of the read as its `order`. It then rolls only up, and
  only when its text rose too. At midnight, or when the clock moved back, it swaps.
- A new length or a new character that is not a digit, such as a new separator or a new edge of
  a band, swaps the text at once with no roll. A new unit of a time mounts the figure again, so
  it swaps too.
- The first value does not roll. A new range mounts the panels again (`OverviewPanels` has the
  range as its key), so the figures of a new range show with no motion.
- The figure only shows values that the server gave. It never counts through the values between.
- The tabular figures keep the width of each digit, and the figure does not wrap, so nothing
  beside it moves.
- A screen reader reads the value alone. The layers of the roll are hidden from it, and there is
  no live region. The layers are not selectable, so a copy of the figure gives the value once.
- Under reduced motion, the motion rule of `app/globals.css` ends each roll at once, so the new
  value shows at once.

### Words on the screen

| Key             | Text                              |
| --------------- | --------------------------------- |
| `poll.readAt`   | Read at <time/>                   |
| `poll.pause`    | Pause                             |
| `poll.resume`   | Resume                            |
| `poll.paused`   | Paused                            |
| `poll.now`      | Read now                          |
| `poll.reading`  | Reading                           |
| `poll.nextRead` | Next read in {{seconds}} s        |
| `poll.nextTry`  | Next try in {{seconds}} s         |
| `poll.failed`   | The last read failed: {{message}} |

## Tasks

- [x] Write the tests of the scheduler: a first call reads, and a read 15 seconds old reads
      again.
- [x] Write the tests: a read 5 seconds old waits 10 seconds, and a read in flight stays idle.
- [x] Write the tests: a hidden tab and a paused poll stay idle. A tab that turns visible after
      20 seconds reads at once.
- [x] Write `PollState` and `decide`.
- [x] Write `usePolling`. On unmount, it stops the read.
- [x] Write the poll bar, and add its strings.
- [x] Count down to the next read with a ring around "Read now", and roll the changed digits of
      the figures of the overview and of the time of the last read.

## Testing

- `tests/lib/polling/scheduler.test.ts`: each rule of `decide`, with a fixed time, and a clock
  that moves back.
- `tests/lib/polling/runner.test.ts`: one read at a time, a read that throws, and a stopped read.
- `tests/lib/polling/panel.test.ts`: `panelOf` and `pollFailure`.
- `tests/lib/polling/countdown.test.ts`: `nextReadOf`, and a table that holds it to `decide`.
  Each state of `countdownOf` with its words, a read that is due, the hold of `shownPhrase`,
  `widestPhrases` and `ringTiming`.
- `tests/lib/polling/roll.test.ts`: which digits of `rollOf` roll and in which direction, each
  change of shape that swaps, and a clock that passes midnight or moves back.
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
