// The reads of the Zones page and of the page of one zone on the cache of queries
// (07-server-state.md, "Query keys"). Each read keeps its time, because the time of a freeze is
// counted from it. Tests give their own fetch and clock.
import type { QueryFunctionContext } from "@tanstack/query-core"

import { unwrap } from "../../lib/api/client.ts"
import { keys } from "../../lib/api/keys.ts"
import { readZone, readZones } from "../../lib/api/zones.ts"
import type { ReadZone } from "./change.ts"

// send and now are the fetch and the clock of a test. They do not change what a read means, so
// they stay out of each key.

export function zonesQuery(send?: typeof fetch, now: () => number = Date.now) {
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.zones,
    queryFn: async ({ signal }: QueryFunctionContext) => ({ data: unwrap(await readZones(signal, send)), at: now() }),
  }
}

// One zone, with the tag of its read, which a change of the zone sends in If-Match.
export function zoneQuery(id: string, send?: typeof fetch, now: () => number = Date.now) {
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.zone(id),
    queryFn: async ({ signal }: QueryFunctionContext): Promise<ReadZone> => {
      const result = await readZone(id, signal, send)
      const data = unwrap(result)
      return { data, at: now(), etag: result.ok ? result.etag : undefined }
    },
  }
}
