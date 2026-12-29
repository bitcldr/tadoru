// The frame of the dashboard, components/shell/dashboard-frame.tsx, and its reads of GET /api/info.
// The route is not open, so the toast of a newer release, the version line and the name of the
// node read nothing while the session is read, or after the read found none. With a session, the
// frame reads the info once and the toast names the release. The frame sits in a router with
// an address in memory, inside the providers of the root route, with no session in the store.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  RouterProvider,
} from "@tanstack/react-router"
import { render, screen, waitFor } from "@testing-library/react"
import { toast } from "sonner"
import { afterEach, test, vi } from "vitest"

import { Providers } from "@/components/providers"
import { DashboardFrame } from "@/components/shell/dashboard-frame"
import { EnrollGate } from "@/features/accounts/must-enroll"
import { makeQueryClient } from "@/lib/api/query-client"
import { parseSearch, stringifySearch } from "@/lib/nav-target"
import * as session from "@/lib/session/store"

import { json, problem } from "../../helpers.ts"
import { callsTo, serve } from "../../render-page.tsx"

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

function renderFrame() {
  const root = createRootRoute({
    component: () => (
      <Providers>
        <Outlet />
      </Providers>
    ),
  })
  const dashboard = createRoute({
    getParentRoute: () => root,
    id: "dashboard",
    component: () => (
      <DashboardFrame gate={EnrollGate}>
        <Outlet />
      </DashboardFrame>
    ),
  })
  const page = createRoute({ getParentRoute: () => dashboard, path: "queries", component: () => <p>The page</p> })
  const login = createRoute({ getParentRoute: () => root, path: "login", component: () => <p>Log in</p> })
  const router = createRouter({
    routeTree: root.addChildren([dashboard.addChildren([page]), login]),
    history: createMemoryHistory({ initialEntries: ["/queries/"] }),
    trailingSlash: "always",
    parseSearch,
    stringifySearch,
  })
  render(
    <QueryClientProvider client={makeQueryClient()}>
      <RouterProvider router={router as never} />
    </QueryClientProvider>,
  )
  return router
}

const INFO = {
  version: "0.1.0",
  contract: "3",
  started_at: 0,
  uptime_seconds: 60,
  update: { state: "ok", latest: "1.2.0", newer: true, url: "https://github.com/bitcldr/tadoru/releases/tag/v1.2.0" },
}

// The first test runs with the store as a load leaves it: the session is still to read.
test("no read of GET /api/info goes out while the session is read", async () => {
  assert.equal(session.state().kind, "reading")
  const net = serve((_request, path) => {
    if (path === "/api/session") return new Promise<Response>(() => undefined)
    return path === "/api/info" ? json(INFO) : undefined
  })
  renderFrame()
  await waitFor(() => assert.equal(callsTo(net.calls, "GET", "/api/session").length, 1))
  await new Promise((done) => setTimeout(done, 100))
  assert.equal(screen.queryByText("The page") === null, true)
  assert.equal(callsTo(net.calls, "GET", "/api/info").length, 0)
})

test("no read of GET /api/info goes out after the read found no session", async () => {
  const net = serve((_request, path) => {
    if (path === "/api/session") return problem(401, { type: "about:blank", title: "Unauthorized" })
    return path === "/api/info" ? json(INFO) : undefined
  })
  const router = renderFrame()
  await waitFor(() => assert.equal(router.state.location.pathname, "/login/"))
  assert.equal(session.state().kind, "none")
  assert.equal(callsTo(net.calls, "GET", "/api/info").length, 0)
})

// The positive control of the two tests above: with a session, the same frame reads the info once,
// and the toast that it mounts names the newer release.
test("with a session, the frame reads GET /api/info once and the toast names the newer release", async () => {
  window.sessionStorage.clear()
  const shown = vi.spyOn(toast, "info").mockImplementation(() => 1)
  const net = serve((_request, path) => {
    if (path === "/api/session") return json({ id: "1", user: "ada", role: "admin", csrf: "token-1" })
    return path === "/api/info" ? json(INFO) : undefined
  })
  // The store holds the session, as after a login, so the frame shows the page at once.
  session.set({ identity: { id: "1", user: "ada", role: "admin" }, csrf: "token-1" })
  renderFrame()
  await screen.findByText("The page")
  await waitFor(() => assert.equal(shown.mock.calls.length, 1))
  assert.equal(shown.mock.calls[0]?.[0], "Tadoru 1.2.0 is out")
  assert.equal(callsTo(net.calls, "GET", "/api/info").length, 1)
})
