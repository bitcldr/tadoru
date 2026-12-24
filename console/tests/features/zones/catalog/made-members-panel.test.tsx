// The panel "Members" of a secondary catalog, features/zones/catalog/made-members-panel.tsx, on the
// page of the route /zones/<id>/: the members that the catalog made, with no menu,
// what holds its sync back, and the zones that it refused. Then the search and the pages of the
// members, which a catalog zone has too. Each assert compares a text, a count or a boolean.
import assert from "node:assert/strict"

import { act, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"
import * as session from "@/lib/session/store"

import { english, json } from "../../../helpers.ts"
import { callsTo, documentAnswer, documentSettled, renderPage, serve } from "../../../render-page.tsx"

const words = (key: string, values: Record<string, string | number> = {}) =>
  Object.entries(values).reduce(
    (text, [name, value]) => text.replaceAll(new RegExp(`{{${name}(, number)?}}`, "g"), String(value)),
    String(english(key)),
  )

const made = (name: string, parts: object = {}) => ({
  zone: name.replaceAll(".", "-"),
  name: `${name}.`,
  label: `label-of-${name.split(".")[0]}`,
  groups: [],
  profile: null,
  leaving_to: null,
  ...parts,
})

// A secondary catalog, as GET /api/zones/cat gives it.
function secondaryCatalog(catalog: object = {}) {
  return {
    id: "cat",
    name: "catalog.partner.example.",
    kind: "secondary_catalog",
    enabled: true,
    state: "static",
    serial: 4,
    records: 6,
    secondary: {
      primaries: ["192.0.2.53:53"],
      primary_pins: null,
      primary_client_certificate: false,
      notify_from: null,
      update_forward: null,
      zonemd: "off",
      state: "fresh",
      copy: { serial: 4, from: "192.0.2.53:53", transferred: 1_798_037_057, checked: 1_798_037_057 },
      running: false,
    },
    replication: { transfer: { allow: [] }, notify: null, notify_key: null, primary_key: null },
    catalog: {
      member_names: ["partner.example."],
      max_members: 50,
      member: {},
      group: [],
      state: "valid",
      members: [],
      refused: [],
      held: null,
      ...catalog,
    },
  }
}

async function openPanel(zone: { id: string }) {
  const { calls } = serve((_, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones") return json([zone])
    if (path === `/api/zones/${zone.id}`) return json(zone, 200, { etag: '"3.zone"' })
    if (path === `/api/zones/${zone.id}/records`) return json({ records: [], version: "v1", zone: zone.id })
    return undefined
  })
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: `/zones/${zone.id}/` })
  await documentSettled(queryClient, "loaded")
  const heading = await screen.findByRole("heading", { name: new RegExp(`^${words("zones.catalog.members")} `) })
  const panel = heading.closest("section")
  assert.ok(panel !== null)
  return { panel, heading, calls }
}

const holds = (panel: HTMLElement, text: string) => panel.textContent?.includes(text) === true
const namesOf = (panel: HTMLElement) =>
  within(panel)
    .queryAllByRole("link")
    .map((link) => link.textContent)

test("an admin sees the members that the catalog made, with no button and no menu, and no read of the list", async () => {
  const { panel, heading, calls } = await openPanel(
    secondaryCatalog({
      members: [
        made("shop.partner.example", { zone: "x1", groups: ["fast"], profile: "fast" }),
        made("lab.partner.example", { leaving_to: "other.invalid." }),
      ],
      last_sync: { at: 1_798_037_057, outcome: "applied", revision: 12, added: 2, removed: 0, changed: 1 },
    }),
  )
  assert.equal(heading.textContent, `${words("zones.catalog.members")} 2`)
  assert.deepEqual(namesOf(panel), ["shop.partner.example", "lab.partner.example"])
  const [shop, lab] = within(panel).getAllByRole("row").slice(1)
  assert.ok(shop !== undefined && lab !== undefined)
  assert.equal(within(shop).queryAllByText("x1").length, 1)
  // The group, and the group that gives the settings.
  assert.equal(within(shop).queryAllByText("fast").length, 2)
  assert.equal(within(shop).queryAllByText("label-of-shop").length, 1)
  assert.equal(within(lab).queryAllByText(words("zones.catalog.moving", { name: "other.invalid" })).length, 1)
  assert.equal(within(panel).queryAllByRole("button", { name: /^More actions/ }).length, 0)
  assert.equal(within(panel).queryAllByRole("button", { name: words("zones.catalog.add") }).length, 0)
  assert.equal(holds(panel, words("zones.made.syncCounts", { added: 2, removed: 0, changed: 1 })), true)
  assert.equal(holds(panel, words("zones.made.refused")), false)
  assert.equal(callsTo(calls, "GET", "/api/zones").length, 0)
})

test("a secondary catalog has its members and its transfers in the first tab, and its records in the second", async () => {
  await openPanel(secondaryCatalog())
  assert.deepEqual(
    screen.getAllByRole("tab").map((tab) => [tab.textContent, tab.getAttribute("aria-selected")]),
    [
      [words("zones.tabs.members"), "true"],
      [words("zones.tabs.records"), "false"],
    ],
  )
  const transfers = await screen.findAllByRole("heading", { name: words("zones.transfers.title") })
  assert.equal(transfers.length, 1)
  assert.equal(transfers[0]?.closest('[role="tabpanel"]') !== null, true)
})

test("a change that waits says why and its counts, and a viewer gets no button", async () => {
  const held = { reason: "removals", serial: 9, digest: "d", adds: 1, removes: 4, changes: 0, members: 5 }
  const { panel } = await openPanel(secondaryCatalog({ state: "held", reason: "removals", held }))
  assert.equal(holds(panel, words("zones.made.stateOf.held")), true)
  assert.equal(holds(panel, words("zones.made.heldWhy.removals")), true)
  assert.equal(
    holds(panel, words("zones.made.heldCounts", { serial: 9, adds: 1, removes: 4, changes: 0, members: 5 })),
    true,
  )
  assert.equal(holds(panel, words("zones.made.heldHelp")), true)
  assert.equal(holds(panel, words("zones.made.empty")), true)
  const release = () => within(panel).queryAllByRole("button", { name: words("zones.made.release") }).length
  const edit = () => within(panel).queryAllByRole("button", { name: words("zones.edit.edit") }).length
  assert.equal(release(), 1)
  assert.equal(edit(), 1)
  act(() => session.set({ identity: { id: "2", user: "vi", role: "viewer" }, csrf: "token-2" }))
  assert.equal(release(), 0)
  assert.equal(edit(), 0)
  assert.equal(holds(panel, words("zones.made.heldWhy.removals")), true)
})

test("a list over the limit shows the words of the server and the limit", async () => {
  const reason = "the plan gives 60 against max_members of 50, so the catalog zone is not processed"
  const { panel } = await openPanel(secondaryCatalog({ state: "over-limit", reason }))
  assert.equal(holds(panel, words("zones.made.stateOf.over-limit")), true)
  assert.equal(holds(panel, reason), true)
  assert.equal(holds(panel, words("zones.made.held")), false)
  assert.equal(holds(panel, words("zones.made.namesHelp")), true)
})

test("a catalog that used up its syncs of the day shows when the next one can run", async () => {
  const { panel } = await openPanel(
    secondaryCatalog({ state: "paced", reason: "waits for its daily bound of syncs", frees_at: 1_798_037_057 }),
  )
  assert.equal(holds(panel, words("zones.made.stateOf.paced")), true)
  assert.equal(holds(panel, `${words("zones.made.freesAt")}2026-12-23 14:44:17`), true)
})

test("each zone that the catalog refused shows with its reason, and a line counts the rest", async () => {
  const { panel } = await openPanel(
    secondaryCatalog({
      member_names: ["."],
      refused: [
        { name: "home.arpa.", label: "a", reason: "clash" },
        { name: "home.arpa.", label: "b", reason: "id-taken" },
      ],
      refused_more: 7,
    }),
  )
  assert.equal(within(panel).queryAllByRole("heading", { name: `${words("zones.made.refused")} 9` }).length, 1)
  const rows = within(within(panel).getByRole("table", { name: words("zones.made.refused") }))
    .getAllByRole("row")
    .slice(1)
  assert.deepEqual(
    rows.map((row) => [
      row.textContent?.startsWith("home.arpa"),
      row.textContent?.includes(words("zones.made.refusedWhy.clash")),
      row.textContent?.includes(words("zones.made.refusedWhy.id-taken")),
    ]),
    [
      [true, true, false],
      [true, false, true],
    ],
  )
  assert.equal(holds(panel, words("zones.made.moreRefused", { count: 7 })), true)
  assert.equal(holds(panel, words("zones.made.everyName")), true)
})

test("a member that the waiting change removes stands in the list and under Refused, and the line says that it goes", async () => {
  const held = { reason: "removals", serial: 9, digest: "d", adds: 0, removes: 3, changes: 0, members: 3 }
  const { panel } = await openPanel(
    secondaryCatalog({
      state: "held",
      reason: "removals",
      held,
      members: ["a", "b", "c"].map((name) => made(`${name}.other.example`)),
      refused: ["a", "b", "c"].map((name) => ({ name: `${name}.other.example.`, label: name, reason: "out-of-scope" })),
    }),
  )
  assert.deepEqual(namesOf(panel), ["a.other.example", "b.other.example", "c.other.example"])
  const refused = within(panel).getByRole("table", { name: words("zones.made.refused") })
  assert.equal(within(refused).queryAllByText("a.other.example").length, 1)
  const section = refused.closest("section")
  assert.equal(
    section?.textContent?.includes("A member that is still in the list above goes when the change applies."),
    true,
  )
  // No line says that a member of the list does not exist.
  assert.equal(holds(panel, "made no member"), false)
})

test("the search finds a member by its name, its id and its group, and the pages hold 25 members", async () => {
  const user = userEvent.setup()
  const many = Array.from({ length: 30 }, (_, at) => made(`m${String(at).padStart(2, "0")}.partner.example`))
  const { panel } = await openPanel(
    secondaryCatalog({ members: [...many, made("last.partner.example", { zone: "x1", groups: ["fast"] })] }),
  )
  assert.equal(namesOf(panel).length, 25)
  await user.click(within(panel).getByRole("button", { name: words("pages.next") }))
  assert.deepEqual(namesOf(panel).slice(-2), ["m29.partner.example", "last.partner.example"])
  assert.equal(namesOf(panel).length, 6)
  const search = within(panel).getByRole("searchbox", { name: words("zones.catalog.find") })
  // A search starts at its first page, also where its rows fill the page that showed.
  await user.type(search, "partner")
  assert.equal(namesOf(panel).length, 25)
  assert.equal(namesOf(panel)[0], "m00.partner.example")
  await user.clear(search)
  await user.type(search, "M0")
  assert.equal(namesOf(panel).length, 10)
  assert.equal(within(panel).getByRole("status").textContent, words("zones.list.found", { count: 10 }))
  for (const text of ["x1", "fast"]) {
    await user.clear(search)
    await user.type(search, text)
    assert.deepEqual(namesOf(panel), ["last.partner.example"], text)
  }
  await user.type(search, "none")
  assert.deepEqual(namesOf(panel), [])
  assert.equal(within(panel).getByRole("status").textContent, words("zones.list.found", { count: 0 }))
})

test("the members of a catalog zone have the same search, and keep their menu", async () => {
  const user = userEvent.setup()
  const member = (name: string) => ({ ...made(name), coo: null, salt: 0 })
  const { panel } = await openPanel({
    ...secondaryCatalog(),
    kind: "catalog",
    secondary: undefined,
    catalog: { members: [member("one.example"), member("two.example")] },
  } as { id: string })
  await waitFor(() => assert.equal(within(panel).queryAllByRole("button", { name: /^More actions/ }).length, 2))
  await user.type(within(panel).getByRole("searchbox", { name: words("zones.catalog.find") }), "two")
  assert.deepEqual(namesOf(panel), ["two.example"])
  assert.equal(within(panel).queryAllByRole("button", { name: /^More actions/ }).length, 1)
  // No column of a secondary catalog.
  assert.equal(holds(panel, words("zones.made.profile")), false)
})
