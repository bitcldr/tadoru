import assert from "node:assert/strict"
import { test } from "node:test"

import { closedGroupsCookie, closedGroupsFromCookie, sidebarOpenFromCookie } from "../../lib/sidebar-state.ts"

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

const LABELS = ["nav.monitor", "nav.filter", "nav.tools"]

test("with no cookie, or an empty one, no group is closed", () => {
  for (const cookie of ["", "sidebar_state=true", "sidebar_closed="]) {
    assert.deepEqual([...closedGroupsFromCookie(cookie, LABELS)], [], cookie)
  }
})

test("the closed groups come back from their own cookie, without a name that is no group", () => {
  const text = closedGroupsCookie(new Set(["nav.tools", "nav.monitor"]))
  const pair = text.split("; ")[0] ?? ""
  assert.equal(pair, "sidebar_closed=tools.monitor")
  assert.equal(text.includes("path=/; max-age=31536000"), true, text)
  const cookie = `sidebar_state=false; ${pair}.gone; other=1`
  assert.deepEqual([...closedGroupsFromCookie(cookie, LABELS)], ["nav.monitor", "nav.tools"])
})
