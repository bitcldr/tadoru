// The panel "Members" of the page of a catalog zone, features/zones/catalog/members-panel.tsx,
// on the page of the route /zones/<id>/. The members come with the read of the zone. Each assert
// compares a text or a count, never an element.
import assert from "node:assert/strict"

import { screen, within } from "@testing-library/react"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"

import { english, json } from "../../../helpers.ts"
import { documentAnswer, documentSettled, renderPage, serve } from "../../../render-page.tsx"

const words = (key: string, values: Record<string, string> = {}) =>
  Object.entries(values).reduce((text, [name, value]) => text.replace(`{{${name}}}`, value), String(english(key)))

type Member = {
  zone: string
  name: string
  label: string
  groups: string[]
  coo: string | null
  salt: number
  meets?: string
}

const member = (parts: Partial<Member> = {}): Member => ({
  zone: "example-com",
  name: "example.com.",
  label: "a1",
  groups: [],
  coo: null,
  salt: 0,
  ...parts,
})

// The catalog zone catalog.invalid. with its members, as GET /api/zones/catalog gives it.
function catalogZone(members: Member[], parts: Record<string, unknown> = {}) {
  return {
    id: "catalog",
    name: "catalog.invalid.",
    kind: "catalog",
    state: "static",
    enabled: true,
    serial: 3,
    replication: { transfer: { allow: [] }, notify: null },
    catalog: { members },
    ...parts,
  }
}

// The server of one catalog zone: the document, the zone and its records.
function playCatalog(zone: ReturnType<typeof catalogZone>) {
  return serve((_, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/catalog") return json(zone, 200, { etag: '"3.zone"' })
    if (path === "/api/zones/catalog/records") return json({ records: [], version: "v1", zone: "catalog" })
    return undefined
  })
}

async function openPanel() {
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/catalog/" })
  await documentSettled(queryClient, "loaded")
  const heading = await screen.findByRole("heading", { name: new RegExp(`^${words("zones.catalog.members")} `) })
  const panel = heading.closest("section")
  assert.ok(panel)
  return panel
}

test("the table holds each member in the order of the read, with its groups, its label and its marks", async () => {
  playCatalog(
    catalogZone([
      member({ zone: "lab", name: "lab.example.", label: "b2", groups: ["one", "two"] }),
      member({ zone: "m161296", name: "m161296.example.", label: "c3", salt: 1, meets: "m1335177.example." }),
      member({ label: "d4", coo: "other.invalid." }),
    ]),
  )
  const panel = await openPanel()
  assert.equal(within(panel).getByRole("heading").textContent, `${words("zones.catalog.members")} 3`)
  const rows = within(panel).getAllByRole("row").slice(1)
  assert.deepEqual(
    rows.map((row) =>
      within(row)
        .getAllByRole("link")
        .map((link) => link.textContent),
    ),
    [["lab.example"], ["m161296.example"], ["example.com"]],
  )
  const [lab, salted, moving] = rows
  assert.ok(lab && salted && moving)
  // The id under the name, where the name does not give it: lab.example gives lab-example.
  assert.equal(within(lab).getAllByText("lab").length, 1)
  assert.deepEqual(
    within(lab)
      .getAllByRole("listitem")
      .map((item) => item.textContent),
    ["one", "two"],
  )
  assert.equal(within(salted).getAllByText(words("zones.catalog.salt", { name: "m1335177.example" })).length, 1)
  assert.equal(within(moving).getAllByText(words("zones.catalog.moving", { name: "other.invalid" })).length, 1)
  // No group gives a dash.
  assert.equal(within(moving).getAllByText("–").length, 1)
  assert.equal(within(moving).getAllByText("d4").length, 1)
})

test("a catalog zone with no member says so", async () => {
  playCatalog(catalogZone([]))
  const panel = await openPanel()
  assert.equal(within(panel).queryAllByRole("table").length, 0)
  assert.equal(within(panel).getAllByText(words("zones.catalog.empty")).length, 1)
})

for (const [serving, key] of [
  ["off", "zones.catalog.off"],
  ["stopped", "zones.catalog.stopped"],
] as const) {
  test(`a catalog zone that is ${serving} keeps its members, with the line that no secondary can read it`, async () => {
    playCatalog(catalogZone([member()], { serving, enabled: serving !== "off" }))
    const panel = await openPanel()
    assert.equal(within(panel).getAllByText(words(key)).length, 1)
    assert.equal(within(panel).getAllByRole("link", { name: "example.com" }).length, 1)
  })
}
