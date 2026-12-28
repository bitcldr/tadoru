// Draws the whole console for one account: the route table of app/router.tsx with its frame, against a
// stub of the server that refuses each read as the table of the real server does.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router"
import { render, waitFor } from "@testing-library/react"

import { makeRouter } from "@/app/router"
import { makeQueryClient } from "@/lib/api/query-client"
import * as session from "@/lib/session/store"

import { json, readFixture, serverTag } from "./helpers.ts"
import { type Answer, serve } from "./render-page.tsx"
import { forbidden, serves } from "./server-needs.ts"

// Draws the console at the address for the account. now gives what the server answers as the session of
// the account, and answer takes a request before the table of the server judges it. refused holds the
// path of each request that the server refused.
export function open(at: string, account: session.Session, { now = () => account, answer }: Play = {}) {
  const refused: string[] = []
  const net = serve((request, path) => {
    const own = answer?.(request, path)
    if (own !== undefined) return own
    if (path === "/api/session") return json({ ...now().identity, rights: now().rights, csrf: "t" })
    if (path === "/api/openapi.json" || serves(now(), path)) return undefined
    refused.push(path)
    return forbidden()
  })
  session.set({ ...account, csrf: "t" })
  const queryClient = makeQueryClient()
  const router = makeRouter(queryClient)
  router.update({ ...router.options, history: createMemoryHistory({ initialEntries: [at] }) })
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  )
  const settled = async () => {
    for (let round = 0; round < 2; round += 1) {
      await waitFor(() => assert.equal(queryClient.isFetching(), 0))
      await new Promise((done) => setTimeout(done, 20))
    }
  }
  return { ...net, refused, router, settled }
}
type Play = { now?: () => session.Session; answer?: Answer }

// The example that the API document gives for the answer of a read, or undefined.
const DOCUMENT = readFixture() as unknown as {
  paths: Record<string, { get?: { responses: { 200?: { content?: { "application/json"?: { example?: object } } } } } }>
}
export const exampleOf = (path: string) =>
  DOCUMENT.paths[path]?.get?.responses[200]?.content?.["application/json"]?.example

const TEMPLATES = Object.keys(DOCUMENT.paths)
  .map((path) => ({ path, holds: new RegExp(`^${path.replaceAll(/\{[^}]+\}/g, "[^/]+")}$`) }))
  // A plain path wins over one with a part to fill.
  .sort((a, b) => a.path.split("{").length - b.path.split("{").length)

// Answers each read that the server lets the account do with the example of the document, so a page shows
// its rows and their buttons. own gives the answers of a test that come first.
export function examplesFor(account: session.Session, own: Record<string, object> = {}): Answer {
  return (request, path) => {
    if (request.method !== "GET" || path === "/api/session") return undefined
    if (path === "/api/openapi.json") return json(readFixture())
    if (!serves(account, path)) return undefined
    const template = TEMPLATES.find((each) => each.holds.test(path))?.path ?? ""
    const body = own[path] ?? exampleOf(template)
    return body === undefined ? undefined : json(body, 200, { etag: serverTag(41) })
  }
}
