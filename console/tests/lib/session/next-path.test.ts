import assert from "node:assert/strict"
import { test } from "node:test"

import { navigation } from "../../../lib/navigation.ts"
import { nextPath } from "../../../lib/session/next-path.ts"

test("nextPath keeps each page of the console", () => {
  const paths = navigation.flatMap((group) => group.items.map((item) => item.path))
  for (const path of [...paths, "/account/"]) assert.equal(nextPath(path), path, path)
})

test("nextPath keeps a page without its last slash", () => {
  assert.equal(nextPath("/queries"), "/queries/")
  assert.equal(nextPath("/settings/dns"), "/settings/dns/")
})

test("nextPath gives / when next is missing or empty", () => {
  assert.equal(nextPath(null), "/")
  assert.equal(nextPath(undefined), "/")
  assert.equal(nextPath(""), "/")
})

test("nextPath refuses another origin", () => {
  for (const value of [
    "https://example.com/",
    "http://example.com/queries/",
    "javascript:alert(1)",
    "example.com/queries/",
  ]) {
    assert.equal(nextPath(value), "/", value)
  }
})

test("nextPath refuses a path that starts with two slashes", () => {
  for (const value of ["//example.com", "//example.com/queries/", "/\\example.com", "\\\\example.com"]) {
    assert.equal(nextPath(value), "/", value)
  }
})

test("nextPath refuses a path outside the page map", () => {
  for (const value of ["/login/", "/setup/", "/nothing/", "/queries/../login/", "/queries/?a=1", "/queries/#top"]) {
    assert.equal(nextPath(value), "/", value)
  }
})
