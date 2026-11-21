// What the poll bar says about the next read, and where its ring stands
// (docs/02-monitor/01-polling.md). The time is a parameter, so a test reaches
// each state with no timer.
import { SECOND_MS } from "../hours.ts"
import type { Phrase } from "../phrase.ts"
import type { PollState } from "./scheduler.ts"

// The time of the next read, in epoch milliseconds, or null when no read is
// planned. That is so while a read runs, while the poll is paused, in a
// hidden tab and before the first read. It follows decide of scheduler.ts: the
// next read comes one interval after the end of the last one.
export function nextReadOf(state: PollState, intervalMs: number): number | null {
  if (!state.visible || state.paused || state.reading || state.lastReadAt === null) return null
  return state.lastReadAt + intervalMs
}

// The state of the bar:
// - "reading": a read runs.
// - "paused": the user paused the poll.
// - "counting": the next read comes in `leftMs`. After a failed read, the
//   next read is a new try.
// - "idle": no read is planned, as in a hidden tab.
export type Countdown =
  { kind: "reading" } | { kind: "paused" } | { kind: "counting"; leftMs: number; failed: boolean } | { kind: "idle" }

// The time left is never below 0. A time left above one interval means that
// the clock moved back, and decide then reads at once, so the read is due:
// the time left is 0, as for a read that is late.
export function countdownOf(
  state: { reading: boolean; paused: boolean; nextReadAt: number | null; failed: boolean },
  now: number,
  intervalMs: number,
): Countdown {
  if (state.reading) return { kind: "reading" }
  if (state.paused) return { kind: "paused" }
  if (state.nextReadAt === null) return { kind: "idle" }
  const left = state.nextReadAt - now
  const leftMs = left > intervalMs ? 0 : Math.max(left, 0)
  return { kind: "counting", leftMs, failed: state.failed }
}

const READING: Phrase = { key: "poll.reading", values: {} }
const PAUSED: Phrase = { key: "poll.paused", values: {} }

// The words of the bar for a state, or null for none. The seconds round up,
// so the text says "1 s" until the read is due. A read that is due and has
// not started yet, such as in a tab that shows again, says "Reading", so the
// text never says "0 s".
export function countdownPhrase(countdown: Countdown): Phrase | null {
  switch (countdown.kind) {
    case "reading":
      return READING
    case "paused":
      return PAUSED
    case "counting":
      if (countdown.leftMs <= 0) return READING
      return {
        key: countdown.failed ? "poll.nextTry" : "poll.nextRead",
        values: { seconds: Math.ceil(countdown.leftMs / SECOND_MS) },
      }
    case "idle":
      return null
  }
}

// How long a read runs before the bar says "Reading". Most reads end sooner,
// and a word that shows for a few frames at each poll only flickers.
export const READ_HOLD_MS = 300

// The words that the bar shows. While it holds, the bar keeps the words it
// showed last (`held`). It holds during the first READ_HOLD_MS of a read, and
// until its clock has a fresh time after a read is planned again, such as
// when a hidden tab shows. In every other state, it shows `fresh`.
export function shownPhrase(fresh: Phrase | null, held: Phrase | null, holding: boolean): Phrase | null {
  return holding ? held : fresh
}

// Whether two phrases give the same words.
export function samePhrase(a: Phrase | null, b: Phrase | null): boolean {
  if (a === null || b === null) return a === b
  return a.key === b.key && JSON.stringify(a.values) === JSON.stringify(b.values)
}

// Every phrase of the bar at its widest, with the seconds of a full interval.
// The bar stacks them, unseen, in the cell of the words, so the cell has the
// width of the longest one in any language, and the row never moves when the
// words change.
export function widestPhrases(intervalMs: number): Phrase[] {
  const seconds = Math.ceil(intervalMs / SECOND_MS)
  return [{ key: "poll.nextRead", values: { seconds } }, { key: "poll.nextTry", values: { seconds } }, READING, PAUSED]
}

// The timing of the ring for a CSS animation that drains it over one
// interval. A negative delay starts the animation part way, at the time that
// has already gone, so the ring shows the true time left when it mounts.
export function ringTiming(leftMs: number, intervalMs: number): { durationMs: number; delayMs: number } {
  const left = Math.min(Math.max(leftMs, 0), intervalMs)
  return { durationMs: intervalMs, delayMs: left - intervalMs }
}
