import assert from "node:assert/strict"
import { test } from "node:test"

import { navigation } from "../../../lib/navigation.ts"
import { nextPath } from "../../../features/session/next-path.ts"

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

test("nextPath refuses a path outside the pages of the console", () => {
  for (const value of ["/login/", "/setup/", "/nothing/", "/queries/../login/", "/login/?next=/queries/"]) {
    assert.equal(nextPath(value), "/", value)
  }
})

test("nextPath keeps the query string of a page", () => {
  assert.equal(nextPath("/queries/?range=24h"), "/queries/?range=24h")
  assert.equal(nextPath("/queries?range=24h&device=10.0.0.5"), "/queries/?range=24h&device=10.0.0.5")
  assert.equal(nextPath("/cache/?name=example.com."), "/cache/?name=example.com.")
  assert.equal(nextPath("/?range=7d"), "/?range=7d")
})

test("nextPath drops the fragment of a page", () => {
  assert.equal(nextPath("/queries/#top"), "/queries/")
  assert.equal(nextPath("/queries/?range=24h#top"), "/queries/?range=24h")
})

test("nextPath refuses another origin or a path with dots, also with a query string", () => {
  for (const value of [
    "//evil.com/?x",
    "//evil.com/queries/?range=24h",
    "/\\evil.com/?x",
    "https://evil.com/queries/?x",
    "/queries/../x",
    "/queries/../cache/",
    "/queries/./?range=24h",
    "/queries/%2e%2e/login/",
  ]) {
    assert.equal(nextPath(value), "/", value)
  }
})

test("nextPath keeps the page of one zone with its id", () => {
  assert.equal(nextPath("/zones/home-arpa/"), "/zones/home-arpa/")
  assert.equal(nextPath("/zones/home-arpa"), "/zones/home-arpa/")
  // The old address of a zone: the route of a zone opens /zones/<id>/ in its place.
  assert.equal(nextPath("/zones/zone/?id=home-arpa"), "/zones/zone/?id=home-arpa")
  assert.equal(nextPath("/zones/a/b/"), "/")
})
