// The read step of a poll on the cache of queries (ADR-046.11). It reads again the queries of the
// keys that a page watches, and waits for them. A query that no page watches is not read. A read
// already in flight, such as one of "Read again", is joined and not stopped. So the next poll
// counts from the end of the last read.
import type { QueryClient, QueryKey } from "@tanstack/query-core"

import type { RunnerRead } from "./runner.ts"

export function refetchActive(client: QueryClient, queryKeys: readonly QueryKey[]): RunnerRead {
  return async () => {
    await Promise.all(
      queryKeys.map((queryKey) => client.refetchQueries({ queryKey, type: "active" }, { cancelRefetch: false })),
    )
  }
}
