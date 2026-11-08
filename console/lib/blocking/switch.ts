// The rules of the blocking switch in the top bar: the state with its end
// time, the choices to turn blocking off, the countdown, the end time and the
// words of the toast. The design is in docs/03-filter/01-blocking-switch.md,
// and the setting off of blocking.toml in docs/07-parity/03-blocklists.md.
// The component calls `t`, so this file gives keys of common.json and no
// English. Each time is in epoch milliseconds of the browser.
import type { BlockingChange, BlockingState } from "../api/blocking.ts"
import { formatHour } from "../format.ts"
import { hoursOrMinutes, SECOND_MS } from "../hours.ts"
import type { Phrase } from "../phrase.ts"

// The switch in memory of the server. `until` is the end of a timed off, or
// null for an off with no end. The server sends only `on` or `off` today.
// `other` keeps a state that a newer server can send.
export type InnerSwitch = { kind: "on" } | { kind: "off"; until: number | null } | { kind: "other"; state: string }

// What the top bar shows. `setting-off` is the setting `enabled = false` of
// blocking.toml, which turns blocking off whatever the switch says. `inner`
// is the switch in memory, so the bar can say that it is off too.
export type Switch = InnerSwitch | { kind: "setting-off"; inner: InnerSwitch }

// One item of the menu that turns blocking off.
export type SwitchChoice = { label: Phrase; change: BlockingChange }

// The choices, in the order of the page map.
export const CHOICES: readonly SwitchChoice[] = [
  { label: { key: "blocking.choice.fiveMinutes", values: {} }, change: { kind: "off", seconds: 300 } },
  { label: { key: "blocking.choice.thirtyMinutes", values: {} }, change: { kind: "off", seconds: 1800 } },
  { label: { key: "blocking.choice.oneHour", values: {} }, change: { kind: "off", seconds: 3600 } },
  { label: { key: "blocking.choice.untilOn", values: {} }, change: { kind: "off-until-on" } },
]

const MINUTE_SECONDS = 60
const HOUR_SECONDS = 3600

// The Switch of an answer of the server. `now` is the time of the read. The
// end comes from the time left, not from the clock of the server, so a wrong
// browser clock does not move the end. The server rounds the time left down,
// so an off with 0 seconds left ends within the second, and is on. A server
// before 11.02 task 7 sends no `enabled`, so only `false` is the setting off.
export function switchOf(state: BlockingState, now: number): Switch {
  const inner = innerOf(state, now)
  return state.enabled === false ? { kind: "setting-off", inner } : inner
}

function innerOf(state: BlockingState, now: number): InnerSwitch {
  if (state.state === "on") return { kind: "on" }
  if (state.state !== "off") return { kind: "other", state: state.state }
  const seconds = state.remaining_seconds
  if (seconds === 0) return { kind: "on" }
  return { kind: "off", until: typeof seconds === "number" ? now + seconds * SECOND_MS : null }
}

// An off whose end is at or before `now` is on, as the server reads it. So is
// the switch under the setting, and the setting stays off. Any other Switch
// stays as it is.
export function switchAt(current: Switch, now: number): Switch {
  if (current.kind !== "setting-off") return innerAt(current, now)
  const inner = innerAt(current.inner, now)
  return inner === current.inner ? current : { kind: "setting-off", inner }
}

function innerAt(current: InnerSwitch, now: number): InnerSwitch {
  if (current.kind === "off" && current.until !== null && current.until <= now) return { kind: "on" }
  return current
}

// The end of the timed off that the bar counts down to, also under the
// setting, or null. The clock ticks only while there is one.
export function endOf(current: Switch | null): number | null {
  if (current?.kind === "setting-off") return endOf(current.inner)
  return current?.kind === "off" ? current.until : null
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

// The line of the popover of the setting off about the switch under it: off
// until a time, off until a user turns it on, or null where the switch is on
// or in a state that the console does not know.
export function innerPhrase(inner: InnerSwitch): Phrase | null {
  if (inner.kind !== "off") return null
  if (inner.until === null) return { key: "blocking.setting.innerUntilOn", values: {} }
  return { key: "blocking.setting.innerTill", values: { time: formatHour(inner.until) } }
}

// The toast after a change works: its words and its kind. The words come from
// the answer, not from the change alone, because the state of the bar can be
// 15 seconds old (ADR-020). While the setting of blocking.toml is off, the
// toast says that blocking stays off, as an info toast.
export type Changed = { phrase: Phrase; kind: "saved" | "info" }

export function changedPhrase(change: BlockingChange, answer: BlockingState): Changed {
  if (answer.enabled === false) {
    const key = change.kind === "on" ? "blocking.changed.onSettingOff" : "blocking.changed.offSettingOff"
    return { phrase: { key, values: {} }, kind: "info" }
  }
  return { phrase: switchPhrase(change), kind: "saved" }
}

// The words of a change of the switch alone. A time of whole hours gives
// hours. Another time gives minutes, rounded up.
function switchPhrase(change: BlockingChange): Phrase {
  switch (change.kind) {
    case "off": {
      const { unit, count } = hoursOrMinutes(change.seconds / MINUTE_SECONDS)
      const key = unit === "hours" ? "blocking.changed.offHours" : "blocking.changed.offMinutes"
      return { key, values: { count } }
    }
    case "off-until-on":
      return { key: "blocking.changed.offUntilOn", values: {} }
    case "on":
      return { key: "blocking.changed.on", values: {} }
  }
}
