// The address of the Server log page.
import assert from "node:assert/strict"
import { test } from "node:test"

import {
  filterInputs,
  filtersText,
  parseServerLog,
  serverLogHref,
  serverLogSearch,
  textFilters,
} from "../../../lib/polling/server-log-filters.ts"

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

test("a text and a source of the address go through as they are, and an empty one stays out", () => {
  assert.deepEqual(parseServerLog(serverLogSearch({ text: " refused ", source: "tadoru::api" })), {
    level: "info",
    range: "all",
    size: 200,
    text: " refused ",
    source: "tadoru::api",
  })
  assert.deepEqual(serverLogSearch({ text: "", source: "" }), {})
  assert.deepEqual(serverLogSearch({ text: 42, source: ["a"] }), {})
})

test("the link keeps the text and the source, and leaves an empty one out", () => {
  const filters = { level: "warn", range: "1h", size: 200, text: "refused", source: "tadoru" } as const
  assert.deepEqual(serverLogHref(filters), {
    to: "/logs/",
    search: { level: "warn", range: "1h", text: "refused", source: "tadoru" },
  })
  assert.deepEqual(serverLogHref({ ...filters, text: "", source: "" }), {
    to: "/logs/",
    search: { level: "warn", range: "1h" },
  })
  assert.deepEqual(parseServerLog(serverLogSearch(serverLogHref(filters).search)), filters)
})

test("the fields keep the spaces of the text, and drop those around the source", () => {
  assert.deepEqual(filterInputs(" not found ", "  tadoru::api "), { text: " not found ", source: "tadoru::api" })
  assert.deepEqual(filterInputs("", "   "), {})
  assert.equal(filtersText({ level: "info", range: "all", size: 200 }), false)
  assert.equal(filtersText({ level: "info", range: "all", size: 200, source: "tadoru" }), true)
  assert.equal(filtersText({ level: "info", range: "all", size: 200, text: "x" }), true)
  assert.deepEqual(textFilters({ level: "info", range: "all", size: 200, source: "tadoru", text: "" }), {
    text: false,
    source: true,
  })
})
