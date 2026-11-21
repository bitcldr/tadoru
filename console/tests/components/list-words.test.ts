// The line of a conflict of the three list pages is ConflictLine of components/forms/list-parts.tsx,
// with one pair of words under lists (UI-2). Each page keeps the words of its own file in
// `conflict` and `pickFirst`, and no page keeps a pair of its own.
import assert from "node:assert/strict"
import { test } from "node:test"

import { english } from "../helpers.ts"

test("the buttons of a conflict have one pair of words, under lists", () => {
  assert.equal(english("lists.keepMine"), "Keep your list")
  assert.equal(english("lists.takeTheirs"), "Take the list of revision {{revision}}")
  for (const page of ["devices", "rules", "blocklists"]) {
    assert.equal(english(`${page}.keepMine`), undefined, page)
    assert.equal(english(`${page}.takeTheirs`), undefined, page)
    assert.equal(typeof english(`${page}.conflict`), "string", page)
    assert.equal(typeof english(`${page}.pickFirst`), "string", page)
  }
})
