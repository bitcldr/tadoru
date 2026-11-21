// The rules page, features/rules/page.tsx, as the route /rules/ draws it (docs/03-filter/04-rules.md).
// No part of the page asks the OpenAPI document whether its route is there (ADR-089). So "Export"
// and "Import from a file" show with the document of the fixture, while the document loads, and after
// its read failed.
import assert from "node:assert/strict"

import { screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { Rules } from "@/features/rules/page"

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

// Each assert compares a text or a number, never an element (06-typescript-style.md, "Tests").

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
