// The addresses that asked this server and that no device has, for the tab "Without a name".
import type { QueryFunctionContext } from "@tanstack/query-core"

import { isAddress } from "../../lib/address-form.ts"
import { unwrap } from "../../lib/api/client.ts"
import { keys } from "../../lib/api/keys.ts"
import { readTop } from "../../lib/api/stats.ts"
import { nameAt, type NamedDevice } from "../../lib/device-names.ts"
import { draftOf, type ListsState } from "../../lib/drafts/lists-draft.ts"
import { logSpan } from "../../lib/polling/log-filters.ts"
import { topRows } from "../../lib/top-rows.ts"

export type SeenAddress = { address: string; queries: number }

// The most addresses that the server lists.
const SEEN_LIMIT = 1000

// The addresses that asked in the last 7 days, busiest first, with the count of their queries.
export function seenQuery(send?: typeof fetch, now: () => number = Date.now) {
  return {
    queryKey: keys.devicesSeen,
    queryFn: async ({ signal }: QueryFunctionContext): Promise<SeenAddress[]> => {
      const read = { list: "devices" as const, ...logSpan("7d", now()), limit: SEEN_LIMIT }
      return topRows(unwrap(await readTop(read, signal, send)).ranks)
        .filter((row) => isAddress(row.key))
        .map((row) => ({ address: row.key, queries: row.queries }))
    },
  }
}

const strings = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((each) => typeof each === "string") : []

// The devices of the draft, with what picks each one. A removed device is not one.
export function draftDevices(state: ListsState): NamedDevice[] {
  return draftOf(state, "client").list.map(({ entry }) => ({
    name: String(entry.name ?? ""),
    addresses: strings(entry.addresses),
    subnets: strings(entry.subnets),
  }))
}

// The addresses that no device of the draft has. An address that a listening address names stays in the
// list, because it can have a name of its own, which wins.
export function unnamedRows(seen: readonly SeenAddress[], state: ListsState): SeenAddress[] {
  const devices = draftDevices(state)
  return seen.filter((row) => nameAt(row.address, devices) === null)
}
