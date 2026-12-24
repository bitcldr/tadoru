// The cards of a zone over another change of the setting that the user edits: the save goes with the
// tag of the read that the form opened on, so the server refuses it, and only the next save takes the
// newer tag. The check of each review fails, so the save is the first to meet the other change. Each
// assert compares a text or a number, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"
import i18n from "@/i18n"

import { headersOf, json, problem } from "../../helpers.ts"
import { callsTo, documentAnswer, documentSettled, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values: Record<string, unknown> = {}) => i18n.t(key, values)
const tagOf = (revision: number) => `"${revision}.${"0".repeat(32)}"`

const PIN = "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8="
const NEXT_PIN = "Rk3v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8="

const secondary = (pins: string[] | null) => ({
  primaries: ["tls://ns1.corp.example (10.0.0.53)"],
  primary_pins: pins,
  primary_client_certificate: false,
  notify_from: null,
  update_forward: null,
  state: "unloaded",
})
const primary = (ttl: number) => ({
  id: "home",
  name: "home.arpa.",
  kind: "primary",
  state: "static",
  enabled: true,
  default_ttl: { set: ttl, in_force: ttl },
  ns_ttl: { set: null, in_force: 86400 },
  serial_scheme: { set: "date", in_force: "date" },
})
const catalog = (names: string[]) => ({
  id: "home",
  name: "catalog.partner.example.",
  kind: "secondary_catalog",
  enabled: true,
  state: "static",
  secondary: secondary(null),
  replication: { transfer: { allow: [] }, notify: null, notify_key: null, primary_key: null },
  catalog: { member_names: names, max_members: 50, member: {}, group: [], state: "valid", members: [], refused: [] },
})
const copied = (pins: string[]) => ({
  id: "home",
  name: "sec.test.",
  kind: "secondary",
  enabled: true,
  state: "static",
  secondary: secondary(pins),
})

type Card = {
  before: object
  after: object
  // The heading of the panel, the field that the user edits, and its new text.
  panel: RegExp
  field: string
  text: string
  // What "Added" and "Removed" of the second review hold.
  added?: string
  removed?: string
}

const CARDS: Record<string, Card> = {
  "the zone defaults": {
    before: primary(900),
    after: primary(1200),
    panel: new RegExp(`^${words("zones.defaults.title")}$`),
    field: "zones.defaults.defaultTtl",
    text: "600",
  },
  "the member names of a catalog": {
    before: catalog(["partner.example.", "corp.example."]),
    after: catalog(["partner.example."]),
    panel: new RegExp(`^${words("zones.catalog.members")}`),
    field: "zones.newSecondaryCatalog.memberNames",
    text: "corp.example",
    added: "corp.example",
    removed: "partner.example",
  },
  "the pins of the primaries": {
    before: copied([PIN]),
    after: copied([]),
    panel: new RegExp(`^${words("zones.primaryCheck.title")}$`),
    field: "zones.newSecondary.pins",
    text: NEXT_PIN,
    added: NEXT_PIN,
  },
}

for (const [name, { before, after, panel, field, text, added, removed }] of Object.entries(CARDS)) {
  test(`a save of ${name} over a newer read of them keeps the older tag, and the next one is a choice`, async () => {
    let revision = 7
    const { calls } = serve((request, path) => {
      if (path === "/api/openapi.json") return documentAnswer("loaded")
      if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" })
      if (path === "/api/server") return json({ zones: {} }, 200, { etag: '"7.server"' })
      if (path === "/api/zones/home/check") return problem(500, { type: "/problems/internal", title: "Failed" })
      if (path !== "/api/zones/home") return undefined
      if (request.method === "GET") return json(revision === 7 ? before : after, 200, { etag: tagOf(revision) })
      return request.headers.get("if-match") === tagOf(revision)
        ? json({ command: "api:9", revision: revision + 1, warnings: [] })
        : problem(409, { type: "/problems/stale-revision", title: "Stale", current_revision: revision })
    })
    const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
    await documentSettled(queryClient, "loaded")
    const user = userEvent.setup()
    const section = (await screen.findByRole("heading", { name: panel })).closest("section")
    assert.ok(section !== null)
    await user.click(within(section).getByRole("button", { name: words("zones.edit.edit") }))
    const drawer = within(await screen.findByRole("dialog"))
    const box = drawer.getByRole("textbox", { name: words(field) })
    await user.clear(box)
    await user.type(box, text)
    revision = 8
    await queryClient.invalidateQueries()
    const press = async (key: string) => user.click(await drawer.findByRole("button", { name: words(key) }))
    const tags = () => callsTo(calls, "PATCH", "/api/zones/home").map((call) => headersOf(call).get("if-match"))
    await press("zones.transfers.review")
    await press("settings.save")
    await drawer.findByText(words("zones.transfers.moved", { revision: 8 }))
    assert.deepEqual(tags(), [tagOf(7)])

    await press("zones.transfers.review")
    await drawer.findByRole("button", { name: words("settings.save") })
    assert.equal(drawer.getAllByText(words("zones.transfers.moved", { revision: 8 })).length, 1)
    const entries = (key: string) => drawer.queryByText(words(key))?.nextElementSibling?.textContent
    assert.equal(entries("zones.listAdded"), added)
    assert.equal(entries("zones.listRemoved"), removed)
    await press("settings.save")
    await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
    assert.deepEqual(tags(), [tagOf(7), tagOf(8)])
  })
}

test("a return to the catalog over a newer read keeps the tag of its question until a 409", async () => {
  let revision = 7
  const member = { groups: [], label: "abcd", profile: null, set_here: ["primaries"] }
  const zone = () => ({ ...copied(revision === 7 ? [PIN] : [NEXT_PIN]), made_by: "partner", member })
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" })
    if (path !== "/api/zones/home") return undefined
    if (request.method === "GET") return json(zone(), 200, { etag: tagOf(revision) })
    return request.headers.get("if-match") === tagOf(revision)
      ? json({ command: "api:9", revision: revision + 1, warnings: [] })
      : problem(409, { type: "/problems/stale-revision", title: "Stale", current_revision: revision })
  })
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  await documentSettled(queryClient, "loaded")
  const user = userEvent.setup()
  const name = words("zones.primaryCheck.return")
  await user.click(await screen.findByRole("button", { name }))
  const question = within(await screen.findByRole("alertdialog"))
  revision = 8
  await queryClient.invalidateQueries()
  const tags = () => callsTo(calls, "PATCH", "/api/zones/home").map((call) => headersOf(call).get("if-match"))
  await user.click(question.getByRole("button", { name }))
  await waitFor(() => assert.equal(question.queryAllByRole("alert").length, 1))
  assert.deepEqual(tags(), [tagOf(7)])
  await user.click(question.getByRole("button", { name }))
  await waitFor(() => assert.equal(screen.queryAllByRole("alertdialog").length, 0))
  assert.deepEqual(tags(), [tagOf(7), tagOf(8)])
})
