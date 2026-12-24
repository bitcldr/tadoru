// The hooks of the save and of the check of a card of a zone, alone: a save belongs to the opening that
// sent it, and an answer of a check to the request that it checked.
import assert from "node:assert/strict"
import type { ReactNode } from "react"

import { QueryClientProvider, useQuery } from "@tanstack/react-query"
import { createMemoryHistory, createRootRoute, createRouter, RouterContextProvider } from "@tanstack/react-router"
import { act, renderHook, waitFor } from "@testing-library/react"
import { test } from "vitest"

import { transfersStep } from "@/features/zones/transfers/transfers"
import { useZoneCheck } from "@/features/zones/use-zone-check"
import { useZoneSettingsSave } from "@/features/zones/use-zone-settings-save"
import { keys } from "@/lib/api/keys"
import { makeQueryClient } from "@/lib/api/query-client"

import { headersOf, json, problem } from "../../helpers.ts"
import { callsTo, serve } from "../../render-page.tsx"

const BODY = { "update.allow": [] }

function wrapper(history = createMemoryHistory()) {
  const client = makeQueryClient()
  const router = createRouter({ routeTree: createRootRoute(), history })
  return function Wrapper({ children }: { children: ReactNode }) {
    return (
      <RouterContextProvider router={router}>
        <QueryClientProvider client={client}>{children}</QueryClientProvider>
      </RouterContextProvider>
    )
  }
}

test("a save that ends unknown after its opening closed gives no step, and the next opening has a new key", async () => {
  const held = Promise.withResolvers<Response>()
  let first = true
  const { calls } = serve((request) => {
    if (request.method !== "PATCH") return undefined
    if (!first) return json({ command: "api:8", revision: 8, warnings: [] })
    first = false
    return held.promise
  })
  const { result, rerender } = renderHook(
    ({ open }) => useZoneSettingsSave({ id: "home", name: "home.arpa", open, step: transfersStep }),
    { wrapper: wrapper(), initialProps: { open: true } },
  )
  let late: ReturnType<typeof result.current.save> | undefined
  act(() => {
    late = result.current.save(BODY, '"7.zone"')
  })
  await waitFor(() => assert.equal(callsTo(calls, "PATCH", "/api/zones/home").length, 1))
  // The back gesture of Android closes the drawer while the save runs.
  rerender({ open: false })
  rerender({ open: true })
  await act(async () => {
    held.resolve(problem(409, { type: "/problems/unfinished", title: "Not settled" }))
    assert.equal(await late, null)
  })
  await act(async () => {
    assert.equal((await result.current.save(BODY, '"7.zone"'))?.kind, "close")
  })
  const keys = callsTo(calls, "PATCH", "/api/zones/home").map((call) => headersOf(call).get("idempotency-key"))
  assert.equal(keys.length, 2)
  assert.notEqual(keys[0], keys[1])
})

test("a zone that is gone after the opening closed keeps the page and its new drawer, and the list reads again", async () => {
  const held = Promise.withResolvers<Response>()
  const { calls } = serve((request) => (request.method === "PATCH" ? held.promise : undefined))
  let reads = 0
  const list = { queryKey: keys.zones, queryFn: () => Promise.resolve((reads += 1)) }
  const history = createMemoryHistory({ initialEntries: ["/zones/home/"] })
  const { result, rerender } = renderHook(
    ({ open }) => {
      useQuery(list)
      return useZoneSettingsSave({ id: "home", name: "home.arpa", open, step: transfersStep })
    },
    { wrapper: wrapper(history), initialProps: { open: true } },
  )
  let late: ReturnType<typeof result.current.save> | undefined
  act(() => {
    late = result.current.save(BODY, '"7.zone"')
  })
  await waitFor(() => assert.equal(callsTo(calls, "PATCH", "/api/zones/home").length, 1))
  rerender({ open: false })
  rerender({ open: true })
  assert.equal(reads, 1)
  await act(async () => {
    held.resolve(problem(404, { type: "/problems/not-found", title: "Not Found" }))
    // No step comes, so nothing closes the drawer that is open now.
    assert.equal(await late, null)
  })
  await waitFor(() => assert.equal(reads, 2))
  assert.equal(history.location.pathname, "/zones/home/")
})

test("no render shows the answer of a check for another request", async () => {
  let checks = 0
  serve((_, path) => {
    if (path !== "/api/zones/home/check") return undefined
    checks += 1
    if (checks > 1) return new Promise<Response>(() => undefined)
    return json({ results_owed: false, revision: 7, unchanged: false, waits_for_restart: [], warnings: [] })
  })
  const renders: string[] = []
  const { rerender } = renderHook(
    ({ tag }) => {
      const { requests } = useZoneSettingsSave({ id: "home", name: "home.arpa", open: true, step: transfersStep })
      const check = useZoneCheck({
        id: "home",
        active: true,
        body: BODY,
        tag,
        requests,
        primaries: [],
        onMoved: () => undefined,
      })
      renders.push(`${tag} ${check?.kind}`)
    },
    { wrapper: wrapper(), initialProps: { tag: "7" } },
  )
  await waitFor(() => assert.equal(renders.at(-1), "7 accepted"))
  rerender({ tag: "8" })
  await waitFor(() => assert.equal(checks, 2))
  assert.deepEqual([...new Set(renders.filter((render) => render.startsWith("8")))], ["8 checking"])
})
