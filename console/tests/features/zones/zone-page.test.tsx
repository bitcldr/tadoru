// The page of one zone, features/zones/zone-page.tsx, as the route /zones/<id>/ draws it.
// ZoneBody reads the records itself and gives the tag of the first
// page that it shows to the save of the draft, so a save sends the version of the records that
// the page shows in If-Match. The pure parts, recordsView and withShownRead, have their
// own tests in reads.test.ts and records-save.test.ts. The panels "NS records" and "Transfers and
// NOTIFY" take the limits of their drawers from the OpenAPI document, so they show gray rows while
// it loads, show once it is in, and do not show where its read failed.
import assert from "node:assert/strict"

import { act, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"
import { keys } from "@/lib/api/keys"

import { english, headersOf, json } from "../../helpers.ts"
import {
  callsTo,
  DOCUMENT_READS,
  DOCUMENT_WORDS,
  type DocumentRead,
  documentAnswer,
  documentSettled,
  renderPage,
  serve,
} from "../../render-page.tsx"

// Each assert compares a text, never an element.

const words = (key: string, values: Record<string, string> = {}) =>
  Object.entries(values).reduce((text, [name, value]) => text.replace(`{{${name}}}`, value), String(english(key)))

// A primary zone with the rows of its two panels: the NS records, and the serials of the panel of
// the transfers.
const ZONE = {
  id: "home",
  name: "home.arpa.",
  kind: "primary",
  state: "dynamic",
  enabled: true,
  serial: 7,
  served_serial: 7,
  first_serial: 1,
  ns_ttl: { set: null, in_force: 3600 },
}
const WWW = "www.home.arpa. 300 IN A 192.0.2.1"
const MAIL = "mail.home.arpa. 300 IN A 192.0.2.2"

// The tag of the first page of the records at a version, as the server gives it.
const versionTag = (version: number) => `"v${version}"`

// The zone home.arpa. as the server holds it. GET /api/zones/home gives the zone, and GET
// /api/zones/home/records gives every record in one page, with the tag of the version of the
// records. POST /api/zones/home/records saves the change. The document is the fixture, unless a
// test asks for another read.
function playServer(document: DocumentRead = "loaded") {
  const server = { version: 1, records: [WWW, MAIL] }
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer(document)
    if (path === "/api/zones/home") return json(ZONE, 200, { etag: '"7.zone"' })
    if (path === "/api/zones/home/records" && request.method === "GET") {
      const records = server.records.map((record) => ({ record, off: false }))
      return json({ records, version: `v${server.version}`, zone: "home" }, 200, { etag: versionTag(server.version) })
    }
    if (path === "/api/zones/home/records" && request.method === "POST") {
      server.version += 1
      const outcomes = { add: [], remove: ["applied"], set_ttl: [], turn_off: [], turn_on: [] }
      return json({ command: "c-1", outcomes, result: "applied", serial: 8, version: `v${server.version}` })
    }
    return undefined
  })
  return { server, calls }
}

test("a save right after a new first page of the records sends the tag of that page in If-Match", async () => {
  const user = userEvent.setup()
  const { server, calls } = playServer()
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  // The document is in before the window below, so its answer renders nothing in it.
  await documentSettled(queryClient, "loaded")
  const actions = await screen.findByRole("button", { name: words("zones.edit.actions", { record: "www A" }) })
  // A removal in the draft, then the review of the draft.
  await user.click(actions)
  await user.click(await screen.findByRole("menuitem", { name: words("zones.edit.remove") }))
  await user.click(screen.getByRole("button", { name: words("settings.review") }))
  const save = await screen.findByRole("button", { name: words("settings.save") })
  // While the review is open, another change of the records lands and marks them stale, as
  // afterChange does. The page reads a new first page, with the tag of version 2. From that read to
  // the click on "Save changes", nothing else reads or changes: the document, the zone and the
  // draft are in, and the open review takes no other input. So no render comes between, and a tag
  // that lags one render behind is still the old one at the click.
  server.version = 2
  await act(() => queryClient.invalidateQueries({ queryKey: keys.records("home"), exact: true }))
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/zones/home/records").length, 2))
  await waitFor(() => assert.equal(queryClient.getQueryState(keys.records("home"))?.fetchStatus, "idle"))
  await user.click(save)
  await waitFor(() => assert.equal(callsTo(calls, "POST", "/api/zones/home/records").length, 1))
  const [sent] = callsTo(calls, "POST", "/api/zones/home/records")
  assert.equal(headersOf(sent).get("if-match"), versionTag(2))
  assert.deepEqual(JSON.parse(String(sent?.init.body)), { remove: [WWW] })
})

const PANELS = ["zones.nsTtl.title", "zones.transfers.title"]

// The headings of the two panels, and their gray rows, for each read of the document.
const SHOWN: Record<DocumentRead, { headings: number; grayRows: number }> = {
  loaded: { headings: 1, grayRows: 0 },
  loading: { headings: 0, grayRows: 2 },
  failed: { headings: 0, grayRows: 0 },
}

for (const document of DOCUMENT_READS) {
  const shown = SHOWN[document]
  test(`the panels of the NS records and of the transfers ${shown.headings > 0 ? "show" : "do not show"}, ${DOCUMENT_WORDS[document]}`, async () => {
    playServer(document)
    const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
    await screen.findByRole("button", { name: words("zones.edit.actions", { record: "www A" }) })
    await documentSettled(queryClient, document)
    // Each panel shows one gray row while the document loads, and none once the page has its outcome.
    await waitFor(() => assert.equal(screen.queryAllByText(words("feedback.loading")).length, shown.grayRows))
    for (const title of PANELS) {
      if (shown.headings > 0) await screen.findByRole("heading", { name: words(title) })
      assert.equal(screen.queryAllByRole("heading", { name: words(title) }).length, shown.headings)
    }
  })
}

// A new TTL of www A, then the removal of its one record: no record of the set stays. The page
// gives the review a line for the set: its words, which end with ":", the set in labeled parts,
// and then what to do.
test("a new TTL of a set that loses its last record shows in the review as its words, the set and what to do", async () => {
  const user = userEvent.setup()
  playServer()
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  await documentSettled(queryClient, "loaded")
  const actions = () => screen.findByRole("button", { name: words("zones.edit.actions", { record: "www A" }) })
  await user.click(await actions())
  await user.click(await screen.findByRole("menuitem", { name: words("zones.edit.edit") }))
  const edit = await screen.findByRole("dialog", { name: words("zones.form.editTitle") })
  const ttl = within(edit).getByRole("textbox", { name: words("zones.ttl") })
  await user.clear(ttl)
  await user.type(ttl, "900")
  await user.click(within(edit).getByRole("button", { name: words("zones.form.addToChanges") }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the drawer is open"))
  await user.click(await actions())
  await user.click(await screen.findByRole("menuitem", { name: words("zones.edit.remove") }))
  await user.click(screen.getByRole("button", { name: words("settings.review") }))
  const review = await screen.findByRole("dialog", { name: words("zones.edit.reviewTitle", { name: "home.arpa" }) })
  const lead = within(review).getByText(words("zones.edit.emptySetLead"))
  assert.deepEqual(
    [...(lead.parentElement?.children ?? [])].map((part) => part.textContent),
    [words("zones.edit.emptySetLead"), "Name wwwType A", words("zones.edit.emptySetUndo")],
  )
  assert.equal(
    within(review)
      .getByRole("button", { name: words("settings.save") })
      .hasAttribute("disabled"),
    true,
  )
})
