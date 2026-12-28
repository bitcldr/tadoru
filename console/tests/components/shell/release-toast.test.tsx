// The toast of a newer release, components/shell/release-toast.tsx, rendered alone with a cache of
// queries and a stub of GET /api/info. The rules of the release are in tests/lib/update.test.ts,
// and the store of the shown releases in tests/lib/release-seen.test.ts. sessionStorage is the one
// of happy-dom, which each test clears. Each test imports a fresh copy of the component and of
// lib/release-seen.ts, so the set in memory starts empty, as after a reload.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { render, waitFor } from "@testing-library/react"
import type { FunctionComponent } from "react"
import { toast } from "sonner"
import { afterEach, beforeEach, test, vi } from "vitest"

import { keys } from "@/lib/api/keys"
import { makeQueryClient } from "@/lib/api/query-client"
import type { Session } from "@/lib/session/store"

import { json, sessionOf } from "../../helpers.ts"
import { serve } from "../../render-page.tsx"

// The session of the test. The read needs the right to view the node.
const seat = vi.hoisted(() => ({ session: null as unknown }))
vi.mock("@/contexts/session", () => ({ useSession: () => seat.session as Session }))

const URL_120 = "https://github.com/bitcldr/tadoru/releases/tag/v1.2.0"
const CHECKED = 1_790_000_000
const NEWER = { state: "ok", checked_at: CHECKED, latest: "1.2.0", newer: true, url: URL_120 }
const BASE = { version: "0.1.0", contract: "3", started_at: 0, uptime_seconds: 60 }

let shown: ReturnType<typeof vi.spyOn>

beforeEach(() => {
  window.sessionStorage.clear()
  vi.resetModules()
  seat.session = sessionOf("viewer")
  shown = vi.spyOn(toast, "info").mockImplementation(() => 1)
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

async function component(): Promise<FunctionComponent> {
  return (await import("@/components/shell/release-toast")).ReleaseToast
}

// Mounts the component with the answer, and waits for the read.
async function mount(update?: object) {
  serve((_request, path) => (path === "/api/info" ? json({ ...BASE, ...(update ? { update } : {}) }) : undefined))
  const Toast = await component()
  const client = makeQueryClient()
  const view = render(
    <QueryClientProvider client={client}>
      <Toast />
    </QueryClientProvider>,
  )
  await waitFor(() => assert.equal(client.getQueryState(keys.info)?.status, "success"))
  return { ...view, client }
}

test("a newer release gives one toast, with the link and 10 seconds, and the tab keeps it", async () => {
  await mount(NEWER)
  await waitFor(() => assert.equal(shown.mock.calls.length, 1))
  const [message, options] = shown.mock.calls[0] as [
    string,
    { description: { props: Record<string, unknown> }; duration: number },
  ]
  assert.equal(message, "Tadoru 1.2.0 is out")
  assert.equal(options.duration, 10_000)
  const { container } = render(<>{options.description}</>)
  const link = container.querySelector("a")
  assert.equal(link?.textContent, "Release notes of 1.2.0 (opens in a new tab)")
  assert.equal(link?.getAttribute("href"), URL_120)
  assert.equal(link?.getAttribute("target"), "_blank")
  assert.equal(link?.getAttribute("rel"), "noopener noreferrer")
  assert.equal(window.sessionStorage.getItem("releaseToast:1.2.0"), "1")
})

test("a pre-release says so in its toast", async () => {
  await mount({ ...NEWER, latest: "1.3.0-rc.1", url: URL_120.replace("1.2.0", "1.3.0-rc.1") })
  await waitFor(() => assert.equal(shown.mock.calls[0]?.[0], "Tadoru 1.3.0-rc.1 is out, as a pre-release"))
})

test("a failed check that keeps a newer release gives one toast too", async () => {
  await mount({ ...NEWER, state: "failed", good_at: CHECKED - 86_400, reason: "timeout" })
  await waitFor(() => assert.equal(shown.mock.calls.length, 1))
})

test("a second render and a later read of the same release give no second toast", async () => {
  const { rerender, client } = await mount(NEWER)
  await waitFor(() => assert.equal(shown.mock.calls.length, 1))
  const Toast = await import("@/components/shell/release-toast").then((module) => module.ReleaseToast)
  rerender(
    <QueryClientProvider client={client}>
      <Toast />
    </QueryClientProvider>,
  )
  await client.refetchQueries({ queryKey: keys.info })
  assert.equal(shown.mock.calls.length, 1)
})

test("after a reload, with the same sessionStorage, the same release gives no toast", async () => {
  const first = await mount(NEWER)
  await waitFor(() => assert.equal(shown.mock.calls.length, 1))
  first.unmount()
  assert.equal(window.sessionStorage.getItem("releaseToast:1.2.0"), "1")
  vi.resetModules()
  await mount(NEWER)
  await new Promise((done) => setTimeout(done, 50))
  assert.equal(shown.mock.calls.length, 1)
})

// The same steps with an empty store prove that the fresh import empties the set in memory, so
// the test of the reload above holds the store and not the memory.
test("a new tab, with an empty sessionStorage, gives the toast again", async () => {
  const first = await mount(NEWER)
  await waitFor(() => assert.equal(shown.mock.calls.length, 1))
  first.unmount()
  window.sessionStorage.clear()
  vi.resetModules()
  await mount(NEWER)
  await waitFor(() => assert.equal(shown.mock.calls.length, 2))
})

test("a second newer release gives a toast of its own", async () => {
  const first = await mount(NEWER)
  await waitFor(() => assert.equal(shown.mock.calls.length, 1))
  first.unmount()
  await mount({ ...NEWER, latest: "1.3.0", url: URL_120.replace("1.2.0", "1.3.0") })
  await waitFor(() => assert.equal(shown.mock.calls.length, 2))
  assert.equal(shown.mock.calls[1]?.[0], "Tadoru 1.3.0 is out")
})

for (const [name, update] of [
  ["waiting", { state: "waiting" }],
  ["no newer release", { state: "ok", checked_at: CHECKED, newer: false }],
  ["a failed check with no newer release", { state: "failed", checked_at: CHECKED, reason: "unavailable" }],
  ["the check off", undefined],
] as const) {
  test(`no toast comes for ${name}`, async () => {
    await mount(update)
    await new Promise((done) => setTimeout(done, 50))
    assert.equal(shown.mock.calls.length, 0)
    assert.equal(window.sessionStorage.length, 0)
  })
}

test("an account with no right to view the node reads nothing and gets no toast", async () => {
  seat.session = sessionOf("limited", { sections: [{ section: "queries", level: "view" }] })
  const { calls } = serve((_request, path) => (path === "/api/info" ? json({ ...BASE, update: NEWER }) : undefined))
  const Toast = await component()
  render(
    <QueryClientProvider client={makeQueryClient()}>
      <Toast />
    </QueryClientProvider>,
  )
  await new Promise((done) => setTimeout(done, 50))
  assert.equal(calls.length, 0)
  assert.equal(shown.mock.calls.length, 0)
})
