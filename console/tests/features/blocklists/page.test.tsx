// The blocklists page, features/blocklists/page.tsx, as the route /blocklists/ draws it
// (docs/03-filter/02-blocklists.md, docs/07-parity/03-blocklists.md). No part of the page asks the
// OpenAPI document whether its route or its field is there (ADR-089). So "Add a known list", the
// column "Next read", the items of an uploaded list file, "What the list does" and "A file from
// this computer" show with the document of the fixture, while the document loads, and after its read
// failed.
import assert from "node:assert/strict"

import { screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { Blocklists } from "@/features/blocklists/page"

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

const words = (key: string, values: Record<string, string> = {}) =>
  Object.entries(values).reduce((text, [name, value]) => text.replace(`{{${name}}}`, value), String(english(key)))

// blocking.toml with two sources: "home", a list file that the console uploaded, and "ads", a list
// at a web address. The state of each source has the time of its next read.
const SOURCES = [
  { id: "home", path: "blocklists/home.txt" },
  { id: "ads", url: "https://lists.example/ads.txt" },
]
const report = (id: string, origin: string, uploaded: boolean) => ({
  id,
  origin,
  uploaded,
  action: "block",
  state: "ok",
  interval_minutes: uploaded ? null : 1440,
  next_at: uploaded ? null : Math.floor(Date.now() / 1000) + 3600,
})
const REPORTS = [report("home", "blocklists/home.txt", true), report("ads", "https://lists.example/ads.txt", false)]

function playServer(document: DocumentRead) {
  return serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer(document)
    if (path === "/api/blocking" && request.method === "GET") {
      return json({ enabled: true, source: SOURCES }, 200, { etag: serverTag(5) })
    }
    if (path === "/api/blocking/sources") return json(REPORTS)
    return undefined
  })
}

for (const document of DOCUMENT_READS) {
  test(`the parts that a probe held show, ${DOCUMENT_WORDS[document]}`, async () => {
    const user = userEvent.setup()
    playServer(document)
    const { queryClient } = renderPage(Blocklists, { route: "blocklists", at: "/blocklists/" })
    await documentSettled(queryClient, document)
    // "Add a known list" beside "Add a list".
    await screen.findByRole("button", { name: words("blocklists.known.open") })
    // The column "Next read".
    const headers = screen.getAllByRole("columnheader").map((header) => header.textContent ?? "")
    assert.equal(
      headers.some((header) => header.startsWith(words("blocklists.nextRead"))),
      true,
      headers.join(" | "),
    )
    // The menu of the uploaded list file holds its items.
    await user.click(screen.getByRole("button", { name: words("blocklists.rowActions", { id: "home" }) }))
    const items = (await screen.findAllByRole("menuitem")).map((item) => item.textContent ?? "")
    for (const key of ["blocklists.download", "blocklists.uploadNew", "blocklists.delete"]) {
      assert.equal(items.includes(words(key)), true, `${words(key)} is not in ${items.join(", ")}`)
    }
    await user.keyboard("{Escape}")
    // "Add a list" offers "What the list does" and "A file from this computer".
    await user.click(screen.getByRole("button", { name: words("blocklists.add") }))
    const drawer = await screen.findByRole("dialog", { name: words("blocklists.dialog.newTitle") })
    assert.equal(within(drawer).queryAllByText(words("blocklists.dialog.action")).length > 0, true)
    assert.equal(within(drawer).queryAllByText(words("blocklists.dialog.upload")).length > 0, true)
  })
}
