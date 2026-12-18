// The panel of a local root on the page of the zone: where its copy comes from, the serial of
// the copy of the resolver, the withdraw of the copy, and the tries of the refresh task. The
// component calls `t`, so this file gives keys of common.json and no English, except the words
// of the server, the addresses and the numbers. The server gives times in seconds since the Unix
// epoch.
import type { LocalRootRow, ZoneRow } from "../../../lib/api/zones.ts"
import { formatDateTime } from "../../../lib/format.ts"
import { SECOND_MS } from "../../../lib/hours.ts"
import { stateOf } from "../stub/stub.ts"
import type { StateWord } from "../view.ts"

// What the panel shows.
// - `sources`: the built-in list or the addresses of zone.toml. A word that a newer server sends
//   shows as it comes, in ochre.
// - `addresses`: the addresses that the copy comes from, or null where the read gives no
//   `secondary`.
// - `serial`: the serial of the copy that the resolver reads or withdrew, else of the copy that
//   the server holds, or null with no copy. The header gives the serial of the copy that the
//   server holds, so the two can differ.
// - `withdrawn`: when the resolver withdrew the copy, and the words of the server, or null.
// - `lastTry` and `running`: as for a learned stub. They show only where the refresh task follows
//   this local root, because the server gives `running` only then. A local root that is off,
//   idle or pending has no tries.
export type LocalRootPanel = {
  sources: StateWord
  addresses: string[] | null
  serial: number | null
  withdrawn: { at: string; detail: string } | null
  lastTry: { at: string; outcome: StateWord; detail: string } | "notYet" | null
  running: boolean
}

const SOURCES: Readonly<Record<string, string>> = {
  "built-in": "zones.localRoot.sourcesBuiltIn",
  listed: "zones.localRoot.sourcesListed",
}

// A new copy and a copy that is still current both worked.
const TRY_OUTCOMES: Readonly<Record<string, StateWord["color"]>> = {
  loaded: "pine",
  current: "pine",
  failed: "crimson",
}

// The `local_root` of the read of one zone. The list gives a brief object with no `sources`, so a
// row of the list gives null.
export function localRootOf(zone: Pick<ZoneRow, "local_root">): LocalRootRow | null {
  const local = zone.local_root
  return local !== undefined && "sources" in local ? local : null
}

// The panel of a local root, or null where the read gives no `local_root` with its sources.
export function localRootPanel(zone: Pick<ZoneRow, "local_root" | "secondary">): LocalRootPanel | null {
  const local = localRootOf(zone)
  if (local === null) return null
  const secondary = zone.secondary
  const key = SOURCES[local.sources]
  const tries = secondary?.running !== undefined
  const last = secondary?.last_try
  return {
    sources:
      key === undefined
        ? { word: { key: "zones.localRoot.sourcesOther", values: { sources: local.sources } }, color: "ochre" }
        : { word: { key, values: {} }, color: null },
    addresses: secondary === undefined ? null : secondary.primaries,
    serial: local.serial ?? null,
    withdrawn:
      local.withdrawn === undefined
        ? null
        : { at: formatDateTime(local.withdrawn.at * SECOND_MS), detail: local.withdrawn.detail },
    lastTry: !tries
      ? null
      : last === undefined
        ? "notYet"
        : {
            at: formatDateTime(last.at * SECOND_MS),
            outcome: stateOf("zones.localRoot.tryOf", TRY_OUTCOMES, last.outcome),
            detail: last.detail,
          },
    running: secondary?.running === true,
  }
}
