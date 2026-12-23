// The panel of a secondary zone on the page of the zone: its primaries, where its copy stands,
// the copy with its serial and its deadline, the timers of the copy, and the tries of the refresh
// task. The component calls `t`, so this file gives keys of common.json and no English, except
// the words of the server, the addresses and the numbers. The server gives times in seconds since
// the Unix epoch.
import type { SecondaryRow } from "../../../lib/api/zones.ts"
import { formatDateTime } from "../../../lib/format.ts"
import { SECOND_MS } from "../../../lib/hours.ts"
import { stateOf, type Timer, timerSpan } from "../stub/stub.ts"
import type { StateWord } from "../view.ts"

// What the panel shows.
// - `primaries`: each primary as the server writes it, such as `10.0.0.53:53` or
//   `tls://ns1.corp.example (10.0.0.53)`.
// - `state`: where the copy stands, or null for a zone that is off, which the task does not
//   follow.
// - `copy`: the copy that the zone holds, or null before the first copy. `from`, `transferred`,
//   `checked` and `expires` are null where the server gives none. A copy that stopped, as one
//   that expired, has no `expires`, and the state and the header say why. A zone that is off
//   has no `expires` either: the refresh task does not follow it, so no check moves the
//   deadline, and the zone does not expire while it is off. The read then gives no `state`.
// - `timers`: refresh, retry and expire of the copy, or null with no copy.
// - `nextCheck`: when the timers start the next try, and whether that time passed, so that the
//   try waits for a free place. Null while a try runs and where the task does not follow the zone.
// - `lastTry`, `running` and `refreshFrom`: as for a learned stub. They show only where the
//   refresh task follows the zone, because the server gives `running` only then.
export type SecondaryPanel = {
  primaries: string[]
  state: StateWord | null
  copy: {
    serial: number
    from: string | null
    transferred: string | null
    checked: string | null
    expires: string | null
  } | null
  timers: Timer[] | null
  nextCheck: { at: string; passed: boolean } | null
  lastTry: { at: string; outcome: StateWord; detail: string } | "notYet" | null
  running: boolean
  refreshFrom: string | null
}

// A copy that serves is green, a copy that waits for a check or a retry is ochre, and an expired
// copy, which answers SERVFAIL, is crimson. `idle` is a choice of the resolver, so it is gray.
const STATES: Readonly<Record<string, StateWord["color"]>> = {
  unloaded: "ochre",
  fresh: "pine",
  due: "ochre",
  retrying: "ochre",
  expired: "crimson",
  pending: "ochre",
  idle: null,
}

// A new copy and a copy that is still current both worked.
const TRY_OUTCOMES: Readonly<Record<string, StateWord["color"]>> = {
  loaded: "pine",
  current: "pine",
  failed: "crimson",
}

// `at` is the time of the read in milliseconds.
export function secondaryPanel(row: SecondaryRow, lang = "en", at = 0): SecondaryPanel {
  const { copy, timers, last_try: last, next_check_at: check, next_refresh_at: next } = row
  const time = (seconds: number | undefined) => (seconds === undefined ? null : formatDateTime(seconds * SECOND_MS))
  const tries = row.running !== undefined
  return {
    primaries: row.primaries,
    state: row.state === undefined ? null : stateOf("zones.secondary.stateOf", STATES, row.state),
    copy:
      copy === undefined
        ? null
        : {
            serial: copy.serial,
            from: copy.from ?? null,
            transferred: time(copy.transferred),
            checked: time(copy.checked),
            expires: row.state === undefined ? null : time(copy.expires),
          },
    timers:
      timers === undefined
        ? null
        : [
            { label: "zones.stub.refresh", span: timerSpan(timers.refresh, lang) },
            { label: "zones.stub.retry", span: timerSpan(timers.retry, lang) },
            { label: "zones.stub.expire", span: timerSpan(timers.expire, lang) },
          ],
    nextCheck: check === undefined ? null : { at: formatDateTime(check * SECOND_MS), passed: check * SECOND_MS <= at },
    lastTry: !tries
      ? null
      : last === undefined
        ? "notYet"
        : {
            at: formatDateTime(last.at * SECOND_MS),
            outcome: stateOf("zones.secondary.tryOf", TRY_OUTCOMES, last.outcome),
            detail: last.detail,
          },
    running: row.running === true,
    refreshFrom: tries && next !== undefined && next * SECOND_MS > at ? formatDateTime(next * SECOND_MS) : null,
  }
}
