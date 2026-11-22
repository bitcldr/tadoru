// ?setting= of a settings page, which the search box writes, rendered (ADR-088): the form runs
// useFind of features/settings/use-find.ts, which opens the tab of the setting, focuses its input
// and marks its row, as settingStep of features/settings/find.ts says. The three settings routes of
// app/router.tsx keep tab and setting in the address. The pure rules are in find.test.ts. Each
// assert compares a text or a boolean, never an element (06-typescript-style.md, "Tests").
import assert from "node:assert/strict"

import { act, screen, waitFor } from "@testing-library/react"
import { test, vi } from "vitest"

import { makeRouter } from "@/app/router"
import { MARK_MILLISECONDS } from "@/features/settings/find"
import { SettingsForm } from "@/features/settings/form"
import { makeQueryClient } from "@/lib/api/query-client"

import { english, json, serverTag } from "../../helpers.ts"
import { documentAnswer, documentSettled, renderPage, serve } from "../../render-page.tsx"

const words = (key: string) => String(english(key))

test("the DNS page at ?setting= opens the tab of the setting, focuses its input and marks its row for a while", async () => {
  // Fake timers that move with the clock, so the test can move to the end of the mark.
  vi.useFakeTimers({ shouldAdvanceTime: true })
  serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/server" && request.method === "GET") {
      return json({ max_retries: 2, "zones.ns_ttl": 3600 }, 200, { etag: serverTag(41) })
    }
    return undefined
  })
  const { queryClient, router } = renderPage(() => <SettingsForm file="server" />, {
    route: "settings/dns",
    at: "/settings/dns/?setting=zones.ns_ttl",
  })
  await documentSettled(queryClient, "loaded")
  const label = words("settingsFields.server.zones.ns_ttl.label")
  const input = await screen.findByRole("textbox", { name: label })
  await waitFor(() => assert.equal(document.activeElement === input, true, "the input has no focus"))
  assert.equal(screen.getByRole("tab", { selected: true }).textContent, words("settingsTabs.server.zones"))
  const marked = () => document.getElementById("setting-server-zones-ns_ttl-row")?.hasAttribute("data-found")
  assert.equal(marked(), true)
  // The mark goes when the timer of MARK_MILLISECONDS ends, as the fade of the style sheet does.
  await act(() => vi.advanceTimersByTimeAsync(MARK_MILLISECONDS + 100))
  assert.equal(marked(), false, "the mark stays after its time")
  // The key leaves the address, and the tab stays.
  await waitFor(() => assert.equal(router.state.location.searchStr, "?tab=zones"))
})

test("each settings route keeps tab and setting of its address, and no other key", () => {
  const router = makeRouter(makeQueryClient())
  for (const path of ["dns", "node", "blocking"]) {
    const route = Object.values(router.routesById).find((one) => one.fullPath === `/settings/${path}`)
    const validate = route?.options.validateSearch as ((search: Record<string, unknown>) => unknown) | undefined
    assert.equal(typeof validate, "function", path)
    assert.deepEqual(validate?.({ tab: "zones", setting: "zones.ns_ttl", other: "x", page: 2 }), {
      tab: "zones",
      setting: "zones.ns_ttl",
    })
  }
})
