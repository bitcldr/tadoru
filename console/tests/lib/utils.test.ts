import assert from "node:assert/strict"
import { test } from "node:test"

import { cn } from "../../lib/utils.ts"

test("a later Tailwind class replaces an earlier one of the same kind", () => {
  assert.equal(cn("px-2", "px-4"), "px-4")
})

test("a false condition adds no class", () => {
  assert.equal(cn("text-sm", false && "font-bold"), "text-sm")
})
