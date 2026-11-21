// The fold of the sidebar to a rail of icons (decision 319, ADR-068): the pure
// parts. The words of the button of the top bar, the shortcut of the search
// box that Ctrl+B must not match, and the read of the cookie of the primitive.
// The rendered tests of the fold are in tests/components/shell/sidebar.test.tsx.
// The design is the design page "The Shell" of the console.
import assert from "node:assert/strict"
import { test } from "node:test"

import { opensSearch } from "../../lib/places/shortcut.ts"
import { SIDEBAR_COOKIE_NAME, sidebarOpenFromCookie } from "../../lib/sidebar-state.ts"
import { english } from "../helpers.ts"

// Rows of the table "Words on the screen" of the design page "The Shell" of the console: a key of
// common.json and its English text. The tests read no page of the design (decision 918), so the
// rows are copied here. A change of the table changes the design page, this copy and common.json
// together.
const SHELL_WORDS: readonly (readonly [string, string])[] = [["shell.toggleSidebar", "Sidebar"]]

// The name says what the button is for, and aria-expanded says its state.
test("the button of the top bar is named Sidebar, as the table of the shell says", () => {
  const rows = new Map(SHELL_WORDS)
  assert.equal(rows.get("shell.toggleSidebar"), english("shell.toggleSidebar"))
  assert.equal(english("shell.toggleSidebar"), "Sidebar")
})

test("Ctrl+B and Cmd+B do not open the search box", () => {
  const press = {
    key: "b",
    code: "KeyB",
    metaKey: false,
    ctrlKey: true,
    altKey: false,
    shiftKey: false,
    defaultPrevented: false,
    isComposing: false,
    repeat: false,
  }
  assert.equal(opensSearch(press, false), false)
  assert.equal(opensSearch({ ...press, ctrlKey: false, metaKey: true }, true), false)
})

// document.cookie gives the pairs of the cookies, with no path or age.
test("the frame reads the cookie of the primitive: false folds, and anything else keeps it open", () => {
  assert.equal(SIDEBAR_COOKIE_NAME, "sidebar_state")
  assert.equal(sidebarOpenFromCookie(`theme=dark; ${SIDEBAR_COOKIE_NAME}=false`), false)
  assert.equal(sidebarOpenFromCookie(`${SIDEBAR_COOKIE_NAME}=true`), true)
  assert.equal(sidebarOpenFromCookie("theme=dark"), true)
})
