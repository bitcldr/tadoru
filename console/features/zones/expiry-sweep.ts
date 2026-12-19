// The state of the removal of the records of a zone at their expiry times, for the header of the
// page of one zone, from `expiry` of the read: the next expiry time, or why a record past its time
// is still in the zone. Also the line after "Resume the zone clock". The component calls `t`, so
// this file gives keys of common.json and no English, except the words of the server. The server
// gives times in seconds since 1970.
import type { Result } from "../../lib/api/client.ts"
import type { Problem } from "../../lib/api/problem.ts"
import type { ZoneClockResumed, ZoneExpiryRow } from "../../lib/api/zones.ts"
import { formatHourOfDate } from "../../lib/format.ts"
import { SECOND_MS } from "../../lib/hours.ts"
import type { Phrase } from "../../lib/phrase.ts"

// The line of the header: its sentences, in their color. `muted` is the plain gray of a state
// that needs nothing, `ochre` a record that waits, and `crimson` a removal that the server refused
// or that failed. `resume` is true where "Resume the zone clock" ends the wait: a hold of the zone
// clock, or the wait of the records whose time came while the server was stopped.
export type SweepLine = { tone: "muted" | "ochre" | "crimson"; phrases: readonly Phrase[]; resume: boolean }

const at = (seconds: number) => formatHourOfDate(seconds * SECOND_MS)

const phrase = (key: string, values: Phrase["values"] = {}): Phrase => ({ key: `zones.sweep.${key}`, values })

// The key of each state that the removals pass over. A zone listed at its files serves its files,
// as a zone at its files does.
const STATE_KEYS: Readonly<Record<string, string>> = {
  frozen: "frozen",
  off: "off",
  stopped: "stopped",
  "at-files": "atFiles",
  listed: "atFiles",
  unsettled: "unsettled",
  received: "received",
}

// The line of `expiry` of a zone read at `nowSeconds`, or null where there is nothing to say: a
// zone without `record_expiry` has no `expiry`, and a zone with no expiry time has no next time.
export function sweepLine(expiry: ZoneExpiryRow | undefined, nowSeconds: number): SweepLine | null {
  if (expiry === undefined) return null
  const { blocked, next_at: next, retry_at: retry, state } = expiry
  if (blocked === undefined) {
    if (next === null) return null
    // A time that has come, with no reason: the removal is due, or the server has not yet looked
    // at the zone as it is now, which it does after each change and at least once a minute.
    if (next <= nowSeconds) return { tone: "muted", phrases: [phrase("due")], resume: false }
    return { tone: "muted", phrases: [phrase("next", { time: at(next) })], resume: false }
  }
  const retryLine = retry === undefined ? [] : [phrase("retry", { time: at(retry) })]
  switch (blocked) {
    case "gate":
      return { tone: "ochre", phrases: [phrase("gate")], resume: false }
    case "clock":
      return { tone: "ochre", phrases: [phrase("clock")], resume: true }
    case "outage":
      return { tone: "ochre", phrases: [phrase("outage")], resume: true }
    case "state": {
      const key = state === undefined ? undefined : STATE_KEYS[state]
      const line = key === undefined ? phrase("state.other", { state: state ?? "" }) : phrase(`state.${key}`)
      return { tone: "ochre", phrases: [line], resume: false }
    }
    case "rule":
      return { tone: "crimson", phrases: [phrase("rule"), ...retryLine], resume: false }
    case "cross-file":
      return { tone: "crimson", phrases: [phrase("crossFile"), ...retryLine], resume: false }
    case "failed":
      return { tone: "crimson", phrases: [phrase("failed"), ...retryLine], resume: false }
    default:
      // A reason of a newer server shows as it came.
      return { tone: "ochre", phrases: [phrase("other", { reason: String(blocked) })], resume: false }
  }
}

// The line after a resume: the time that the clock took, in green, or the words of the server in
// crimson, such as a 409 clock-wrong for a wall clock that reads earlier than the build.
export type ResumeLine = { tone: "pine"; phrase: Phrase } | { tone: "crimson"; problem: Problem }

export function resumeLine(result: Result<ZoneClockResumed>): ResumeLine {
  if (!result.ok) return { tone: "crimson", problem: result.problem }
  return { tone: "pine", phrase: phrase("resumed", { time: at(result.data.resumed_at) }) }
}
