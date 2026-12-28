// Renders one page of the console as the dashboard does, for the rendered tests of a page.
// The page sits in a router with an address in memory, inside the providers of the root
// route and the contexts of the dashboard frame: the leave guard, the blocking switch and the crumb.
// The sidebar and the top bar stay out, so a test reads only the page. The server is a stub of
// fetch that answers each Request by its method and its path.
import assert from "node:assert/strict"

import { type QueryClient, QueryClientProvider } from "@tanstack/react-query"
import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  RouterProvider,
} from "@tanstack/react-router"
import { render, waitFor } from "@testing-library/react"
import type { FunctionComponent } from "react"
import { vi } from "vitest"

import { Providers } from "@/components/providers"
import { BlockingProvider } from "@/contexts/blocking"
import { CrumbProvider } from "@/contexts/crumb"
import { UnsavedProvider } from "@/contexts/unsaved"
import { keys } from "@/lib/api/keys"
import { makeQueryClient } from "@/lib/api/query-client"
import { parseSearch, stringifySearch } from "@/lib/nav-target"
import * as session from "@/lib/session/store"

import { type Call, json, problem, readFixture, stubFetch } from "./helpers.ts"

// The answer of the server to one Request, or undefined for a route that the test does not play.
export type Answer = (request: Request, path: string) => Response | Promise<Response | undefined> | undefined

// Puts a stub of fetch in place of the global fetch. Each Request goes to answer with its path,
// and a Request that answer does not take gets a 404 problem. calls keeps each Request in the
// order that fetch got it, as stubFetch does.
export function serve(answer: Answer): { calls: Call[] } {
  const net = stubFetch(() => new Response(null))
  const send = async (input: RequestInfo | URL) => {
    const request = input as Request
    await net.send(request)
    const path = new URL(request.url).pathname
    return (await answer(request, path)) ?? problem(404, { type: "about:blank", title: "Not Found" })
  }
  vi.stubGlobal("fetch", send)
  return { calls: net.calls }
}

// The calls of a method on a path, in order.
export function callsTo(calls: readonly Call[], method: string, path: string): Call[] {
  return calls.filter((call) => call.init.method === method && call.url.split("?")[0] === path)
}

// The three states of the read of the OpenAPI document that a page meets: the document of the
// fixture, a read that never answers, and a read that failed, as on a server whose contract the
// console cannot read.
export type DocumentRead = "loaded" | "loading" | "failed"
export const DOCUMENT_READS: readonly DocumentRead[] = ["loaded", "loading", "failed"]

// The words of a test name for each read.
export const DOCUMENT_WORDS: Record<DocumentRead, string> = {
  loaded: "with the document",
  loading: "while the document loads",
  failed: "after the read of the document failed",
}

// The answer of GET /api/openapi.json for the read. The read that loads holds its answer until the
// test ends. The query of the document passes no signal, so nothing waits for an abort.
export function documentAnswer(read: DocumentRead): Response | Promise<Response> {
  if (read === "loading") return new Promise<Response>(() => undefined)
  return read === "loaded" ? json(readFixture()) : problem(500, { type: "about:blank", title: "Internal Server Error" })
}

// Waits until the read of the document is in the state of the test in the cache: its outcome, or
// a read that runs. So a test reads the page with the document, after its read failed, or while
// it loads, and never in between.
export async function documentSettled(client: QueryClient, read: DocumentRead): Promise<void> {
  await waitFor(() => {
    const state = client.getQueryState(keys.openapi)
    if (read === "loading") assert.equal(`${state?.status} ${state?.fetchStatus}`, "pending fetching")
    else assert.equal(state?.status, read === "loaded" ? "success" : "error")
  })
}

// The session of an admin, so each page shows its controls of a writer.
const ADMIN: session.Session = { identity: { id: "1", user: "ada", role: "admin" }, csrf: "token-1" }

// Renders the page at the address. route is the path of its route in app/router.tsx, such as
// "zones/$id", and at is the address, such as "/zones/home.arpa./". The session is in the store
// before the render, so the provider reads no session. role is an admin where the test gives none.
export function renderPage(
  page: FunctionComponent,
  {
    route,
    at,
    role = "admin",
    rights,
  }: { route: string; at: string; role?: session.Session["identity"]["role"]; rights?: session.Rights },
) {
  session.set({ ...ADMIN, identity: { ...ADMIN.identity, role }, ...(rights === undefined ? {} : { rights }) })
  const queryClient = makeQueryClient()
  const root = createRootRoute({
    component: () => (
      <Providers>
        <Outlet />
      </Providers>
    ),
  })
  // The layout route has the id of the frame of app/router.tsx, so a page that names its route,
  // such as useParams({ from: "/dashboard/zones/$id" }), finds it.
  const dashboard = createRoute({
    getParentRoute: () => root,
    id: "dashboard",
    component: () => (
      <UnsavedProvider>
        <BlockingProvider>
          <CrumbProvider>
            <Outlet />
          </CrumbProvider>
        </BlockingProvider>
      </UnsavedProvider>
    ),
  })
  const shown = createRoute({ getParentRoute: () => dashboard, path: route, component: page })
  const router = createRouter({
    routeTree: root.addChildren([dashboard.addChildren([shown])]),
    history: createMemoryHistory({ initialEntries: [at] }),
    trailingSlash: "always",
    parseSearch,
    stringifySearch,
  })
  // The route table of the test is not the table that app/router.tsx registers for the types.
  const view = render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router as never} />
    </QueryClientProvider>,
  )
  return { ...view, router, queryClient }
}
