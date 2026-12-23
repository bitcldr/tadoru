// ?panel= of the page of a zone, which a link of Shared keys writes: the page takes the key out of
// the address, then scrolls to the panel "Transfers and NOTIFY", focuses it and marks it. A zone
// with no such panel, a zone that is gone and a first read that failed drop the key and move no
// focus. The pure rule, panelStep, has its tests in view.test.ts. Each assert compares a text, a
// number or a boolean.
import assert from "node:assert/strict"

import { screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"

import { english, json, problem } from "../../helpers.ts"
import { documentAnswer, documentSettled, renderPage, serve } from "../../render-page.tsx"

const words = (key: string) => String(english(key))

// A primary zone with the serials of the panel of the transfers, so the panel shows.
const ZONE = {
  id: "home",
  name: "home.arpa.",
  kind: "primary",
  state: "dynamic",
  enabled: true,
  serial: 7,
  served_serial: 7,
  first_serial: 1,
}

type ZoneAnswer = () => Response
// The server of the page: the OpenAPI document, the zone of the answer of `zone`, and its records.
function playServer(zone: ZoneAnswer) {
  return serve((_, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/home") return zone()
    if (path === "/api/zones/home/records") {
      return json({ records: [], version: "v1", zone: "home" }, 200, { etag: '"v1"' })
    }
    return undefined
  })
}

const open = (zone: ZoneAnswer) => {
  playServer(zone)
  return renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?panel=transfers" })
}

const panel = () => screen.queryByRole("region", { name: words("zones.transfers.title") })

test("?panel=transfers focuses and marks the panel, and leaves the address with no new entry of the history", async () => {
  const { router, queryClient } = open(() => json(ZONE, 200, { etag: '"7.zone"' }))
  await documentSettled(queryClient, "loaded")
  await waitFor(() => assert.equal(document.activeElement === panel(), true))
  assert.equal(panel()?.hasAttribute("data-found"), true)
  assert.equal(router.state.location.pathname, "/zones/home/")
  assert.equal(router.state.location.searchStr, "?tab=settings", "the panel is in the tab Settings")
  assert.equal(router.history.length, 1)
})

test("a secondary zone, which has no transfers panel, drops the key and moves no focus", async () => {
  const { router, queryClient } = open(() => json({ ...ZONE, kind: "secondary" }, 200, { etag: '"7.zone"' }))
  await documentSettled(queryClient, "loaded")
  await screen.findByRole("heading", { level: 1, name: "home.arpa" })
  await waitFor(() => assert.equal(router.state.location.searchStr, ""))
  assert.equal(panel() === null, true)
  assert.equal(document.activeElement === document.body, true)
})

test("a zone that is gone drops the key and moves no focus", async () => {
  const { router } = open(() => problem(404, { type: "/problems/zone-not-found", title: "Not found" }))
  await screen.findByText(String(english("zones.notFound")).replace("{{id}}", "home"))
  await waitFor(() => assert.equal(router.state.location.searchStr, ""))
  assert.equal(document.activeElement === document.body, true)
})

test("a first read that failed drops the key, and a later Try again that reads the zone moves no focus", async () => {
  let down = true
  const { router, queryClient } = open(() =>
    down
      ? problem(503, { type: "/problems/unavailable", title: "Unavailable" })
      : json(ZONE, 200, { etag: '"7.zone"' }),
  )
  await documentSettled(queryClient, "loaded")
  const retry = await screen.findByRole("button", { name: words("feedback.tryAgain") })
  await waitFor(() => assert.equal(router.state.location.searchStr, ""))
  down = false
  const user = userEvent.setup()
  await user.click(retry)
  await user.click(await screen.findByRole("tab", { name: words("zones.tabs.settings") }))
  await waitFor(() => assert.equal(panel() !== null, true))
  // One frame more, where a scroll to the panel would run.
  await new Promise((done) => requestAnimationFrame(() => done(undefined)))
  assert.equal(document.activeElement === panel(), false)
  assert.equal(panel()?.hasAttribute("data-found"), false)
})
