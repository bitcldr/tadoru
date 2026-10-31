// 07-server-state.md, "Queries" (ADR-046.6). The defaults of the one cache of queries.
import assert from "node:assert/strict"
import { test } from "node:test"

import { makeQueryClient } from "../../../lib/api/query-client.ts"

test("the cache keeps nothing that no page watches, retries nothing, and reads on no focus", () => {
  const { queries, mutations } = makeQueryClient().getDefaultOptions()
  assert.deepEqual(queries, {
    retry: false,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    networkMode: "always",
    staleTime: 0,
    gcTime: 0,
  })
  assert.deepEqual(mutations, { retry: 0, networkMode: "always" })
})
