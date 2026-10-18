import assert from "node:assert/strict"
import { test } from "node:test"

import { sidebarOpenFromCookie } from "../../lib/sidebar-state.ts"

test("sidebarOpenFromCookie keeps the sidebar open with no cookie", () => {
  assert.equal(sidebarOpenFromCookie(""), true)
  assert.equal(sidebarOpenFromCookie("theme=dark"), true)
})

test("sidebarOpenFromCookie reads the folded state", () => {
  assert.equal(sidebarOpenFromCookie("sidebar_state=false"), false)
  assert.equal(sidebarOpenFromCookie("theme=dark; sidebar_state=false; x=1"), false)
})

test("sidebarOpenFromCookie reads the open state", () => {
  assert.equal(sidebarOpenFromCookie("sidebar_state=true"), true)
})

test("sidebarOpenFromCookie keeps the sidebar open for an unknown value", () => {
  assert.equal(sidebarOpenFromCookie("sidebar_state=maybe"), true)
  assert.equal(sidebarOpenFromCookie("old_sidebar_state=false"), true)
})
