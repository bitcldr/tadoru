// The rules page, features/rules/page.tsx, as the route /rules/ draws it.
// No part of the page asks the OpenAPI document whether its route is there. So "Export"
// and "Import from a file" show with the document of the fixture, while the document loads, and after
// its read failed.
import assert from "node:assert/strict"

import { act, cleanup, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test, vi } from "vitest"

import { Rules } from "@/features/rules/page"
import * as session from "@/lib/session/store"

import { english, json, serverTag } from "../../helpers.ts"
import {
  DOCUMENT_READS,
  DOCUMENT_WORDS,
  type DocumentRead,
  documentAnswer,
  documentSettled,
  renderPage,
  serve,
} from "../../render-page.tsx"

// Each assert compares a text or a number, never an element.

const words = (key: string) => String(english(key))

// blocking.toml with one name in each list of rules.
const LISTS = { enabled: true, block: ["ads.example"], allow: ["good.example"], regex: [] }

function playServer(document: DocumentRead) {
  return serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer(document)
    if (path === "/api/blocking" && request.method === "GET") return json(LISTS, 200, { etag: serverTag(5) })
    return undefined
  })
}

for (const document of DOCUMENT_READS) {
  test(`"Export" and "Import from a file" show, ${DOCUMENT_WORDS[document]}`, async () => {
    const user = userEvent.setup()
    playServer(document)
    const { queryClient } = renderPage(Rules, { route: "rules", at: "/rules/" })
    await documentSettled(queryClient, document)
    await screen.findByRole("button", { name: words("rules.import.open") })
    await user.click(screen.getByRole("button", { name: words("rules.export.open") }))
    // The menu of "Export" has an item for each list of names, and none for the patterns.
    const items = (await screen.findAllByRole("menuitem")).map((item) => item.textContent ?? "")
    assert.deepEqual(items, ["Export blocked names", "Export allowed names"])
  })
}

test("a file of the last account is not saved in the browser after another account came", async () => {
  for (const [next, count] of [
    ["2", 0],
    ["1", 1],
  ] as const) {
    const user = userEvent.setup()
    const saves = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:names")
    let release: (answer: Response) => void = () => undefined
    let asks = 0
    serve((request, path) => {
      if (path === "/api/blocking" && request.method === "GET") return json(LISTS, 200, { etag: serverTag(5) })
      if (!path.endsWith("/export")) return undefined
      asks += 1
      return new Promise<Response>((resolve) => (release = resolve))
    })
    renderPage(Rules, { route: "rules", at: "/rules/" })
    await user.click(await screen.findByRole("button", { name: words("rules.export.open") }))
    await user.click(await screen.findByRole("menuitem", { name: "Export blocked names" }))
    await waitFor(() => assert.equal(asks, 1))
    act(() => session.set({ identity: { id: next, user: "next", role: "admin" }, csrf: "token-next" }))
    release(new Response("ads.example\n", { headers: { "content-type": "text/plain" } }))
    await act(async () => new Promise((done) => setTimeout(done, 50)))
    assert.equal(saves.mock.calls.length, count, `account ${next}`)
    saves.mockRestore()
    cleanup()
  }
})
