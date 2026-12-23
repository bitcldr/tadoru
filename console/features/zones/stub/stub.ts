// The panel of a stub zone and the table of ANAME records on the page of one
// zone. The component calls `t`, so this file gives keys of common.json and
// no English, except the words of the server and the numbers. The server
// gives times in seconds since the Unix epoch.
import type { AnameRow, StubRow } from "../../../lib/api/zones.ts"
import { formatDateTime } from "../../../lib/format.ts"
import { DAY_MS, HOUR_MS, MINUTE_MS, SECOND_MS } from "../../../lib/hours.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { relativeOwner } from "../../../lib/record-line.ts"
import type { StateWord } from "../view.ts"

// One timer of the last refresh: the key of its label and its span, such as
// "6 hours".
export type Timer = { label: string; span: string }

// What the panel shows. `primaries` is null for a static stub, which asks
// none. `refreshes` is false for a static stub, which never refreshes, so it
// has no row of the last refresh. `refreshed` is a time, or null for "Not yet". `state` and `timers`
// are null where the server gives none. `dnssec` and `rebind` are the two
// settings of the zone file, not the effects: a plain word for the default
// and for a setting that matches it, ochre for a setting that turns a check
// off, and ochre for a value that this console does not know.
export type StubPanel = {
  source: Phrase
  primaries: string[] | null
  servers: { name: string; addresses: string[] }[]
  refreshes: boolean
  refreshed: string | null
  state: StateWord | null
  timers: Timer[] | null
  dnssec: StateWord
  rebind: StateWord
  // The last try of a learned stub that is on: its time, its outcome and
  // the words of the server, or "notYet" before the first try of this run of
  // the server. Null for a static stub and for a stub that is off, which has
  // no tries.
  lastTry: { at: string; outcome: StateWord; detail: string } | "notYet" | null
  // True while a try runs.
  running: boolean
  // The time from which "Refresh now" can start a try, where it is later
  // than the read. Else null.
  refreshFrom: string | null
}

// The times of the read that the panel needs: whether the zone is on, and
// the time of the read in milliseconds.
export type StubRead = { enabled: boolean; at: number }

// A state that a newer server sends shows as it comes, in ochre.
export function stateOf(prefix: string, known: Readonly<Record<string, StateWord["color"]>>, state: string): StateWord {
  const color = known[state]
  if (color === undefined) return { word: { key: `${prefix}.other`, values: { state } }, color: "ochre" }
  return { word: { key: `${prefix}.${state}`, values: {} }, color }
}

const STUB_STATES: Readonly<Record<string, StateWord["color"]>> = {
  fresh: "pine",
  due: "ochre",
  expired: "crimson",
  unlearned: "crimson",
  pending: "ochre",
}

const ANAME_STATES: Readonly<Record<string, StateWord["color"]>> = {
  fresh: "pine",
  stale: "ochre",
  missing: "crimson",
  pending: "ochre",
}

function dnssecOf(value: string): StateWord {
  if (value === "validate") return { word: { key: "zones.stub.dnssecOf.validate", values: {} }, color: null }
  if (value === "insecure") return { word: { key: "zones.stub.dnssecOf.insecure", values: {} }, color: "ochre" }
  return { word: { key: "zones.stub.dnssecOf.other", values: { value } }, color: "ochre" }
}

function rebindOf(on: boolean): StateWord {
  return on
    ? { word: { key: "zones.stub.rebindOf.on", values: {} }, color: null }
    : { word: { key: "zones.stub.rebindOf.off", values: {} }, color: "ochre" }
}

const TRY_OUTCOMES: Readonly<Record<string, StateWord["color"]>> = { succeeded: "pine", failed: "crimson" }

export function stubPanel(stub: StubRow, lang = "en", read: StubRead = { enabled: true, at: 0 }): StubPanel {
  const { timers, last_try: last, next_refresh_at: next } = stub
  const tries = stub.source === "learned" && read.enabled
  return {
    source: { key: stub.source === "learned" ? "zones.stub.learned" : "zones.stub.static", values: {} },
    primaries: stub.source === "learned" ? (stub.primaries ?? []) : null,
    servers: stub.servers.map((server) => ({ name: server.name, addresses: server.addresses })),
    refreshes: stub.source === "learned",
    refreshed: stub.refreshed === undefined ? null : formatDateTime(stub.refreshed * SECOND_MS),
    state: stub.state === undefined ? null : stateOf("zones.stub.stateOf", STUB_STATES, stub.state),
    timers:
      timers === undefined
        ? null
        : [
            { label: "zones.stub.refresh", span: timerSpan(timers.refresh, lang) },
            { label: "zones.stub.retry", span: timerSpan(timers.retry, lang) },
            { label: "zones.stub.expire", span: timerSpan(timers.expire, lang) },
          ],
    dnssec: dnssecOf(stub.dnssec),
    rebind: rebindOf(stub.rebind_protection),
    lastTry: !tries
      ? null
      : last === undefined
        ? "notYet"
        : {
            at: formatDateTime(last.at * SECOND_MS),
            outcome: stateOf("zones.stub.tryOf", TRY_OUTCOMES, last.outcome),
            detail: last.detail,
          },
    running: tries && stub.running === true,
    refreshFrom: tries && next !== undefined && next * SECOND_MS > read.at ? formatDateTime(next * SECOND_MS) : null,
  }
}

// A span in seconds, in the largest whole unit that fits (days, hours,
// minutes or seconds), rounded down: "2 days", "6 hours", "1 day" for 90,000
// seconds. The retry of a secondary zone can be 10 seconds, so a span under a
// minute shows its seconds. Under a second shows "1 second".
export function timerSpan(seconds: number, lang: string): string {
  const ms = Math.max(0, seconds) * SECOND_MS
  const [unit, size] =
    ms >= DAY_MS
      ? (["day", DAY_MS] as const)
      : ms >= HOUR_MS
        ? (["hour", HOUR_MS] as const)
        : ms >= MINUTE_MS
          ? (["minute", MINUTE_MS] as const)
          : (["second", SECOND_MS] as const)
  const count = Math.max(1, Math.floor(ms / size))
  return new Intl.NumberFormat(lang, { style: "unit", unit, unitDisplay: "long" }).format(count)
}

// One row of the ANAME table. `owner` is relative to the apex. A time that is
// absent is null, and the table shows a dash.
export type AnameLine = { owner: string; state: StateWord; checked: string | null; succeeded: string | null }

export function anameLines(anames: readonly AnameRow[], apex: string): AnameLine[] {
  return anames.map((row) => ({
    owner: relativeOwner(row.owner, apex),
    state: stateOf("zones.aname.stateOf", ANAME_STATES, row.state),
    checked: row.checked === undefined ? null : formatDateTime(row.checked * SECOND_MS),
    succeeded: row.succeeded === undefined ? null : formatDateTime(row.succeeded * SECOND_MS),
  }))
}
