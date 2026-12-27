// The route table of app/router.tsx, run: each page of navigation has its route in the frame of
// the dashboard, and the route of a zone sends an old address to the path of its zone.
// The pure rules are in tests/lib/navigation.test.ts, which holds that zoneRedirect replaces the
// old entry of the history. Each assert compares a text or a boolean.
import assert from "node:assert/strict"

import { createMemoryHistory } from "@tanstack/react-router"
import { test } from "vitest"

import { makeRouter } from "@/app/router"
import { makeQueryClient } from "@/lib/api/query-client"
import { navigation, type NavigationGroup, type NavigationItem } from "@/lib/navigation"

// The paths of the routes in the frame of the dashboard, such as "/settings/dns/" and
// "/zones/$id/", as navigation names them.
function dashboardPaths(): Set<string> {
  const router = makeRouter(makeQueryClient())
  const paths = Object.values(router.routesById)
    .filter((route) => route.parentRoute?.id === "/dashboard")
    .map((route) => (route.fullPath === "/" ? "/" : `${route.fullPath.replace(/\/$/, "")}/`))
  return new Set(paths)
}

const flatten = (): NavigationItem[] => (navigation as readonly NavigationGroup[]).flatMap((group) => [...group.items])

test("every path of navigation, every child path and Your account have a route in the dashboard", () => {
  const paths = dashboardPaths()
  const wanted = [
    ...flatten().map((item) => item.path),
    ...flatten().flatMap((item) => item.children ?? []),
    "/account/",
  ]
  assert.deepEqual(
    wanted.filter((path) => !paths.has(path)),
    [],
  )
  assert.equal(paths.has("/zones/$id/"), true)
})

test("the route of a zone sends an old address to the path of its zone", async () => {
  const history = createMemoryHistory({ initialEntries: ["/queries/", "/zones/zone/?id=home-arpa"] })
  const router = makeRouter(makeQueryClient())
  router.update({ ...router.options, history })
  await router.load()
  assert.equal(`${router.state.location.pathname}${router.state.location.searchStr}`, "/zones/home-arpa/")
})

test("the route of a zone opens another address as it is, also a zone whose id is zone", async () => {
  for (const at of ["/zones/home-arpa/", "/zones/zone/"]) {
    const history = createMemoryHistory({ initialEntries: [at] })
    const router = makeRouter(makeQueryClient())
    router.update({ ...router.options, history })
    await router.load()
    assert.equal(router.state.location.pathname, at)
  }
})

test("the route of a zone keeps id, panel, tab, q and type of the search as text, and drops every other key", () => {
  const validate = makeRouter(makeQueryClient()).routesById["/dashboard/zones/$id"].options.validateSearch
  assert.equal(typeof validate, "function")
  const run = validate as (search: Record<string, unknown>) => unknown
  assert.deepEqual(run({ id: "a", panel: "transfers", tab: "x", n: 1 }), { id: "a", panel: "transfers", tab: "x" })
  assert.deepEqual(run({ panel: 2 }), {})
})

test("the old address of the revisions opens their tab on the Audit page, with the marked revision", async () => {
  for (const [at, search] of [
    ["/settings/history/", "?tab=revisions"],
    ["/settings/history/?revision=42", "?tab=revisions&revision=42"],
  ] as const) {
    const history = createMemoryHistory({ initialEntries: ["/queries/", at] })
    const router = makeRouter(makeQueryClient())
    router.update({ ...router.options, history })
    await router.load()
    assert.equal(`${router.state.location.pathname}${router.state.location.searchStr}`, `/settings/audit/${search}`)
    // The old address leaves no entry, so Back goes to the page before it.
    assert.equal(history.length, 2)
  }
})
