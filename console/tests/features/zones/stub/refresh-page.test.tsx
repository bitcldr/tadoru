// "Refresh now" on the page of a learned stub: the ask, the read of the zone after it, and the
// line of the answer, which stays after that read and goes with "Read again" of the page.
import assert from "node:assert/strict"

import { screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"

import { english, headersOf, json } from "../../../helpers.ts"
import { callsTo, documentAnswer, renderPage, serve } from "../../../render-page.tsx"

const words = (key: string) => String(english(key))

const LEARNED = {
  id: "corp",
  name: "corp.example.",
  kind: "stub",
  state: "static",
  enabled: true,
  stub: { source: "learned", primaries: ["10.0.0.53"], servers: [], dnssec: "validate", rebind_protection: true },
}

test("an ask shows its line, which stays after the read that it starts and goes with Read again", async () => {
  const user = userEvent.setup()
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/corp") return json(LEARNED, 200, { etag: '"7.zone"' })
    if (path === "/api/zones/corp/refresh" && request.method === "POST") {
      return json({ zone: "corp", started: true, running: true, queued: false, next_refresh_at: 1_795_680_060 }, 202)
    }
    return undefined
  })
  renderPage(ZonePage, { route: "zones/$id", at: "/zones/corp/" })
  await user.click(await screen.findByRole("button", { name: words("zones.stub.refreshNow.action") }))
  await screen.findByText(words("zones.stub.refreshNow.started"))
  const [ask] = callsTo(calls, "POST", "/api/zones/corp/refresh")
  assert.equal(headersOf(ask).get("idempotency-key"), null)
  assert.equal(headersOf(ask).get("if-match"), null)
  // The ask reads the zone again, and the line stays.
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/zones/corp").length, 2))
  assert.ok(screen.getByText(words("zones.stub.refreshNow.started")))
  await user.click(screen.getByRole("button", { name: words("zones.readAgain") }))
  await waitFor(() => assert.equal(screen.queryByText(words("zones.stub.refreshNow.started")) === null, true))
})
