// The filters of the server log that are on, and the page with none on.
import assert from "node:assert/strict"
import { test } from "node:test"

import { activeFilters, anyFilter, withoutFilters } from "../../../features/server-log/choices.ts"
import type { ServerLogFilters } from "../../../lib/polling/server-log-filters.ts"

const NONE: ServerLogFilters = { level: "info", range: "all", size: 200 }

test("a level other than Info and a source are filters that are on, with their values", () => {
  assert.deepEqual(activeFilters(NONE), [])
  assert.deepEqual(activeFilters({ ...NONE, level: "warn", source: "tasks::notify" }), [
    {
      key: "level",
      label: "serverLog.level.label",
      value: { key: "serverLog.gives.warn", values: {} },
      without: { ...NONE, source: "tasks::notify" },
    },
    { key: "source", label: "serverLog.source", value: "tasks::notify", without: { ...NONE, level: "warn" } },
  ])
})

// The field shows the text itself, and the range has its own buttons.
test("the text and the range are not in the list, and the text still counts as a filter", () => {
  assert.deepEqual(activeFilters({ ...NONE, text: "refused", range: "1h" }), [])
  assert.equal(anyFilter({ ...NONE, text: "refused" }), true)
  assert.equal(anyFilter({ ...NONE, range: "1h", size: 500 }), false)
  assert.equal(anyFilter({ ...NONE, level: "debug" }), true)
})

test("the page with no filter keeps its range and its size", () => {
  assert.deepEqual(withoutFilters({ level: "error", range: "24h", size: 100, text: "a", source: "b" }), {
    level: "info",
    range: "24h",
    size: 100,
  })
})
