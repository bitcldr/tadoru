// The rules of the blocking switch in the top bar: the state with its end
// time, the choices to turn blocking off, the countdown, the end time and the
// words of the toast. The design is in docs/03-filter/01-blocking-switch.md.
// The component calls `t`, so this file gives keys of common.json and no
// English. Each time is in epoch milliseconds of the browser.
import type { BlockingChange, BlockingState } from "../api/blocking.ts"
import { formatHour } from "../format.ts"
import type { Phrase } from "../phrase.ts"
import type { Role } from "../session/store.ts"

// `until` is the end of a timed off, or null for an off with no end. The
// server sends only `on` or `off` today. `other` keeps a state that a newer
// server can send.
export type Switch = { kind: "on" } | { kind: "off"; until: number | null } | { kind: "other"; state: string }

// One item of the menu that turns blocking off.
export type SwitchChoice = { label: Phrase; change: BlockingChange }

// The choices, in the order of the page map.
export const CHOICES: readonly SwitchChoice[] = [
  { label: { key: "blocking.choice.fiveMinutes", values: {} }, change: { kind: "off", seconds: 300 } },
  { label: { key: "blocking.choice.thirtyMinutes", values: {} }, change: { kind: "off", seconds: 1800 } },
  { label: { key: "blocking.choice.oneHour", values: {} }, change: { kind: "off", seconds: 3600 } },
  { label: { key: "blocking.choice.untilOn", values: {} }, change: { kind: "off-until-on" } },
]

const SECOND_MS = 1000
const MINUTE_SECONDS = 60
const HOUR_SECONDS = 3600

// The Switch of an answer of the server. `now` is the time of the read. The
// end comes from the time left, not from the clock of the server, so a wrong
// browser clock does not move the end.
export function switchOf(state: BlockingState, now: number): Switch {
  if (state.state === "on") return { kind: "on" }
  if (state.state !== "off") return { kind: "other", state: state.state }
  const seconds = state.remaining_seconds
  return { kind: "off", until: typeof seconds === "number" ? now + seconds * SECOND_MS : null }
}

// An off whose end is at or before `now` is on, as the server reads it. Any
// other Switch stays as it is.
export function switchAt(current: Switch, now: number): Switch {
  if (current.kind === "off" && current.until !== null && current.until <= now) return { kind: "on" }
  return current
}

// The time left as digits: "4:32" below one hour, "1:00:00" from one hour.
// The seconds round up, so "0:00" shows only at the end.
export function countdownOf(until: number, now: number): string {
  const left = Math.max(0, Math.ceil((until - now) / SECOND_MS))
  const hours = Math.floor(left / HOUR_SECONDS)
  const minutes = Math.floor((left % HOUR_SECONDS) / MINUTE_SECONDS)
  const seconds = String(left % MINUTE_SECONDS).padStart(2, "0")
  if (hours === 0) return `${minutes}:${seconds}`
  return `${hours}:${String(minutes).padStart(2, "0")}:${seconds}`
}

// "Turns on at 21:40", in the zone of the browser.
export function endPhrase(until: number): Phrase {
  return { key: "blocking.endsAt", values: { time: formatHour(until) } }
}

// The words of the toast after a change works. A time of whole hours gives
// hours. Another time gives minutes, rounded up.
export function changedPhrase(change: BlockingChange): Phrase {
  switch (change.kind) {
    case "off":
      if (change.seconds % HOUR_SECONDS === 0) {
        return { key: "blocking.changed.offHours", values: { count: change.seconds / HOUR_SECONDS } }
      }
      return { key: "blocking.changed.offMinutes", values: { count: Math.ceil(change.seconds / MINUTE_SECONDS) } }
    case "off-until-on":
      return { key: "blocking.changed.offUntilOn", values: {} }
    case "on":
      return { key: "blocking.changed.on", values: {} }
  }
}

// The server refuses a change of the switch for a viewer.
export function canSwitch(role: Role): boolean {
  return role === "operator" || role === "admin"
}
