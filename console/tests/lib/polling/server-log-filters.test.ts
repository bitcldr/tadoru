// The address of the Server log page (docs/07-parity/05-server-log.md, "The address").
import assert from "node:assert/strict"
import { test } from "node:test"

import { parseServerLog, serverLogHref, serverLogSearch } from "../../../lib/polling/server-log-filters.ts"

test("an absent key and a value that the page does not know give Info, Everything and 200 lines", () => {
  const defaults = { level: "info", range: "all", size: 200 }
  assert.deepEqual(parseServerLog(serverLogSearch({})), defaults)
  assert.deepEqual(parseServerLog(serverLogSearch({ level: "loud", range: "7d", size: "250" })), defaults)
  assert.deepEqual(serverLogSearch({ level: "loud", range: 15, size: 200 }), {})
})

test("each known value goes through", () => {
  assert.deepEqual(parseServerLog(serverLogSearch({ level: "trace", range: "15m", size: "500" })), {
    level: "trace",
    range: "15m",
    size: 500,
  })
  assert.deepEqual(parseServerLog(serverLogSearch({ level: "error", range: "24h", size: "100" })), {
    level: "error",
    range: "24h",
    size: 100,
  })
})

test("the link leaves the defaults out, and keeps the other two keys on a change of one", () => {
  assert.deepEqual(serverLogHref({ level: "info", range: "all", size: 200 }), { to: "/logs/", search: {} })
  const filters = { level: "warn", range: "1h", size: 500 } as const
  assert.deepEqual(serverLogHref({ ...filters, range: "24h" }), {
    to: "/logs/",
    search: { level: "warn", range: "24h", size: "500" },
  })
  assert.deepEqual(serverLogHref({ ...filters, level: "info" }), { to: "/logs/", search: { range: "1h", size: "500" } })
})

test("the link of a page reads back as the same filters", () => {
  for (const filters of [
    { level: "debug", range: "15m", size: 100 },
    { level: "info", range: "all", size: 200 },
  ] as const) {
    assert.deepEqual(parseServerLog(serverLogSearch(serverLogHref(filters).search)), filters)
  }
})
