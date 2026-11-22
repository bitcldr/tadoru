// The line under a row of the Blocklists page of features/blocklists/page.tsx whose last read
// reached no list, rendered: the words of its kind for every role, and the text of the server
// with the address for an admin alone. The server is a stub of fetch.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { render, screen } from "@testing-library/react"
import { afterEach, test, vi } from "vitest"

import { Blocklists } from "@/features/blocklists/page"
import type { SourceReport } from "@/lib/api/blocklists"
import { makeQueryClient } from "@/lib/api/query-client"

import { english, json, problem, serverTag } from "../../helpers.ts"
import { address, serve, session } from "../../page-mocks.tsx"

vi.mock("@tanstack/react-router", async (original) => (await import("../../page-mocks.tsx")).router(await original()))
vi.mock("@/components/nav/link", () => import("../../page-mocks.tsx"))
vi.mock("@/contexts/session", () => import("../../page-mocks.tsx"))
vi.mock("@/contexts/unsaved", () => import("../../page-mocks.tsx"))

const TEXT = "https://192.168.1.10 resolved to 192.168.1.10, an address inside this network"
const REPORT: SourceReport = {
  id: "house",
  action: "block",
  uploaded: false,
  origin: "https://192.168.1.10/list.txt",
  state: "empty",
  last_attempt: { state: "unreachable", at: 1_792_374_012, problem: TEXT, unreached: "inside" },
}

afterEach(() => {
  session.role = "admin"
})

function mount() {
  address.reset()
  serve(({ method, url }) => {
    if (method === "GET" && url === "/api/blocking") {
      const body = { source: [{ id: "house", url: REPORT.origin }], block: [], allow: [], regex: [] }
      return json(body, 200, { etag: serverTag(3) })
    }
    if (method === "GET" && url === "/api/blocking/sources") return json([REPORT])
    return problem(404, { type: "about:blank", title: "Not Found" })
  })
  render(
    <QueryClientProvider client={makeQueryClient()}>
      <Blocklists />
    </QueryClientProvider>,
  )
}

const KIND = String(english("blocklists.unreached.inside"))
const text = () => document.body.textContent ?? ""

for (const role of ["operator", "viewer"] as const) {
  test(`a ${role} reads the words of the kind, and no text of the server`, async () => {
    session.role = role
    mount()
    await screen.findByText(KIND)
    assert.equal(text().includes(TEXT), false)
  })
}

test("an admin reads the words of the kind, then the text of the server with the address", async () => {
  mount()
  const kind = await screen.findByText(KIND)
  const server = screen.getByText(TEXT)
  assert.equal(kind.compareDocumentPosition(server) === Node.DOCUMENT_POSITION_FOLLOWING, true)
})
