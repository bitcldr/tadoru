// "Edit" of the panel "Members" of a secondary catalog, features/zones/catalog/scope-edit.tsx, on the
// page of its zone: what the review says of the members of now, the check before the save, and the
// save. Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"
import i18n from "@/i18n"

import { type Call, headersOf, json, problem } from "../../../helpers.ts"
import { callsTo, documentAnswer, documentSettled, renderPage, serve } from "../../../render-page.tsx"

const words = (key: string, values: Record<string, unknown> = {}) => i18n.t(key, values)
const NAME = "catalog.partner.example"
const NAMES = "zones.newSecondaryCatalog.memberNames"
const LIMIT = "zones.newSecondaryCatalog.maxMembers"

const member = (name: string) => ({
  zone: name.replaceAll(".", "-"),
  name: `${name}.`,
  label: "m1",
  groups: [],
  profile: null,
  leaving_to: null,
})

const catalogZone = (limit = 50, primaries = ["192.0.2.53:53"]) => ({
  id: "cat",
  name: `${NAME}.`,
  kind: "secondary_catalog",
  enabled: true,
  state: "static",
  secondary: {
    primaries,
    primary_pins: null,
    primary_client_certificate: false,
    notify_from: null,
    update_forward: null,
    state: "unloaded",
  },
  replication: { transfer: { allow: [] }, notify: null, notify_key: null, primary_key: null },
  catalog: {
    member_names: ["partner.example.", "corp.example."],
    max_members: limit,
    member: {},
    group: [],
    state: "valid",
    members: ["a.partner.example", "b.corp.example", "c.corp.example", "d.corp.example"].map(member),
    refused: [],
    held: null,
  },
})

const accepted = (warnings: object[] = []) =>
  json({ results_owed: false, revision: 7, unchanged: false, waits_for_restart: [], warnings })
const PASSES = (count: number) => words("settings.check.accepted", { count })

type Answers = {
  // The records answer after this, where a test holds them back.
  records?: Promise<unknown>
  zone?: () => object
  check?: (count: number) => Response
  save?: () => Response
  tag?: () => number
}

async function openDrawer({
  records = Promise.resolve(),
  zone = catalogZone,
  check = () => accepted(),
  save,
  tag = () => 7,
}: Answers = {}) {
  let checks = 0
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/cat/check") return check((checks += 1))
    if (path === "/api/zones/cat/records") {
      return records.then(() => json({ records: [], version: "v1", zone: "cat" }))
    }
    if (path !== "/api/zones/cat") return undefined
    if (request.method === "GET") return json(zone(), 200, { etag: `"${tag()}.zone"` })
    return save?.() ?? json({ command: "api:8", revision: 8, warnings: [] })
  })
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/cat/" })
  await documentSettled(queryClient, "loaded")
  const user = userEvent.setup()
  const heading = await screen.findByRole("heading", { name: new RegExp(`^${words("zones.catalog.members")} `) })
  const panel = heading.closest("section")
  assert.ok(panel !== null)
  await user.click(within(panel).getByRole("button", { name: words("zones.edit.edit") }))
  const drawer = await screen.findByRole("dialog", { name: words("zones.made.scope.titleOf", { name: NAME }) })
  const press = (key: string) => user.click(within(drawer).getByRole("button", { name: words(key) }))
  const type = async (key: string, text: string) => {
    const box = within(drawer).getByRole("textbox", { name: words(key) })
    await user.clear(box)
    if (text !== "") await user.type(box, text)
  }
  const sent = (method: string, path: string) => callsTo(calls, method, path).map(sentOf)
  return {
    user,
    client: queryClient,
    drawer,
    press,
    type,
    shows: (text: string) => drawer.textContent?.includes(text) ?? false,
    checks: () => sent("POST", "/api/zones/cat/check"),
    saves: () => sent("PATCH", "/api/zones/cat"),
  }
}

const sentOf = (call: Call) => ({
  body: JSON.parse(String(call.init.body)) as unknown,
  tag: headersOf(call).get("if-match"),
  key: headersOf(call).get("idempotency-key"),
})

const boxOf = (drawer: HTMLElement, key: string) =>
  (within(drawer).getByRole("textbox", { name: words(key) }) as HTMLInputElement).value

test("the drawer starts from the names and the limit of the catalog, and one save sends what changed", async () => {
  const { drawer, press, type, shows, checks, saves } = await openDrawer()
  assert.equal(boxOf(drawer, NAMES), "partner.example\ncorp.example")
  assert.equal(boxOf(drawer, LIMIT), "50")
  await type(NAMES, "partner.example")
  await type(LIMIT, "20")
  await press("zones.transfers.review")
  await within(drawer).findByText(PASSES(2))
  // Three of the four members are outside the new names.
  assert.equal(shows(words("zones.made.scope.deletes", { count: 3 })), true)
  assert.equal(shows(words("zones.made.scope.waits")), true)
  await press("settings.save")
  await screen.findByText(words("zones.made.scope.saved", { name: NAME, revision: 8 }))
  const [save] = saves()
  assert.deepEqual(save?.body, { member_names: ["partner.example"], max_members: 20 })
  assert.equal(save?.tag, '"7.zone"')
  assert.deepEqual(checks(), [save])
})

test("a dot counts a member in a zone that the server answers itself, and the review says why", async () => {
  const zone = () => {
    const { catalog, ...rest } = catalogZone()
    const members = [...catalog.members, member("5.10.in-addr.arpa")]
    return { ...rest, catalog: { ...catalog, members, built_in_zones: ["localhost.", "10.in-addr.arpa."] } }
  }
  const { drawer, press, type, shows } = await openDrawer({ zone })
  await type(NAMES, ".")
  await press("zones.transfers.review")
  await within(drawer).findByText(PASSES(1))
  assert.equal(shows(words("zones.made.scope.deletesNotKept", { count: 1 })), true)
  assert.equal(shows(words("zones.made.scope.builtIn", { zone: "10.in-addr.arpa" })), true)
})

test("an empty line that the user just typed stays while the rest of the page loads", async () => {
  const held = Promise.withResolvers<void>()
  const { user, drawer, client } = await openDrawer({ records: held.promise })
  await user.type(within(drawer).getByRole("textbox", { name: words(NAMES) }), "{Enter}")
  assert.equal(client.isFetching(), 1)
  held.resolve()
  await waitFor(() => assert.equal(client.isFetching(), 0))
  await user.keyboard("new.example")
  assert.equal(boxOf(drawer, NAMES), "partner.example\ncorp.example\nnew.example")
})

test("a limit below the count of the members says that none of them goes", async () => {
  const { drawer, press, type, shows, checks } = await openDrawer()
  await type(LIMIT, "3")
  await press("zones.transfers.review")
  await within(drawer).findByText(PASSES(1))
  assert.equal(shows(words("zones.made.scope.overLimit", { count: 4 })), true)
  assert.deepEqual(
    checks().map(({ body }) => body),
    [{ max_members: 3 }],
  )
})

test("a limit that is no whole number stays in the form with the words of Add zone", async () => {
  const { drawer, press, type, shows, checks } = await openDrawer()
  await type(LIMIT, "ten")
  assert.equal(shows(words("zones.newSecondaryCatalog.maxMembersNumber")), false)
  await press("zones.transfers.review")
  assert.equal(shows(words("zones.newSecondaryCatalog.maxMembersNumber")), true)
  assert.equal(document.activeElement?.id, "member-scope-limit")
  assert.equal(boxOf(drawer, LIMIT), "ten")
  assert.equal(checks().length, 0)
})

for (const [setting, key, typed, id] of [
  ["max_members", LIMIT, "201", "member-scope-limit"],
  ["member_names[0]", NAMES, "bad..name", "member-scope-names"],
] as const) {
  test(`a refusal of ${setting} by the check shows under its row, and Back moves it under its field`, async () => {
    const detail = "is not one that the server takes"
    const check = () => problem(422, { type: "/problems/invalid-configuration", title: "Invalid", detail, setting })
    const { drawer, press, type } = await openDrawer({ check })
    await type(key, typed)
    await press("zones.transfers.review")
    await within(drawer).findByText(words("settings.check.refused", { count: 1 }))
    const row = within(drawer)
      .getByRole("heading", { name: words(key) })
      .closest("li")
    assert.equal(row?.textContent?.includes(detail), true)
    assert.equal(within(drawer).queryAllByRole("alert").length, 0)
    await press("feedback.back")
    assert.equal(document.activeElement?.id, id)
    assert.equal(document.activeElement?.closest("[data-slot=field]")?.textContent?.includes(detail), true)
  })
}

test("after another change, the form keeps the names of the user and takes the new limit", async () => {
  let revision = 7
  const check = () => {
    revision = 9
    return problem(409, { type: "/problems/stale-revision", title: "Stale", current_revision: 9 })
  }
  const zone = () => catalogZone(revision === 9 ? 30 : 50)
  const { drawer, press, type } = await openDrawer({ zone, check, tag: () => revision })
  await type(NAMES, "partner.example")
  await press("zones.transfers.review")
  await within(drawer).findByText(words("zones.transfers.moved", { revision: 9 }))
  await waitFor(() => assert.equal(boxOf(drawer, LIMIT), "30"))
  assert.equal(boxOf(drawer, NAMES), "partner.example")
})

test("after a save with an unknown outcome, the same body goes again under the same key", async () => {
  let saves = 0
  const save = () =>
    (saves += 1) === 1
      ? problem(409, { type: "/problems/unfinished", title: "Not settled" })
      : json({ command: "api:8", revision: 8, warnings: [] })
  const page = await openDrawer({ save })
  await page.type(LIMIT, "20")
  await page.press("zones.transfers.review")
  await within(page.drawer).findByText(PASSES(1))
  await page.press("settings.save")
  await within(page.drawer).findByText(words("zones.edit.unknown"))
  await page.press("settings.save")
  await waitFor(() => assert.equal(page.saves().length, 2))
  assert.deepEqual(page.saves()[0], page.saves()[1])
})

for (const [primary, warns] of [
  ["192.0.2.53:53", true],
  ["tls://ns1.partner.example (192.0.2.53)", false],
] as const) {
  test(`the review ${warns ? "has" : "leaves out"} the warning of no shared key with the primary ${primary}`, async () => {
    const unsigned = { file: "zones/cat/zone.toml", code: "catalog_unsigned", detail: "x" }
    const { drawer, press, type, shows } = await openDrawer({
      zone: () => catalogZone(50, [primary]),
      check: () => accepted([unsigned]),
    })
    await type(LIMIT, "20")
    await press("zones.transfers.review")
    await within(drawer).findByText(PASSES(1))
    assert.equal(shows(words("zones.addWarnings.catalogUnsigned")), warns)
  })
}
