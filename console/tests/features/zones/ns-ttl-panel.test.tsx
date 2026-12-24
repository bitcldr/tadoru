// The panel "Zone defaults" of a primary zone and its drawer, rendered: the three values, one save of
// two of them, and a refusal under the field of its setting. Each assert compares a text, never an
// element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"

import { english, headersOf, json, problem } from "../../helpers.ts"
import { callsTo, documentAnswer, documentSettled, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values: Record<string, string> = {}) =>
  Object.entries(values).reduce((text, [name, value]) => text.replaceAll(`{{${name}}}`, value), String(english(key)))

const ZONE = {
  id: "home",
  name: "home.arpa.",
  kind: "primary",
  state: "static",
  enabled: true,
  serial: 7,
  default_ttl: { set: 900, in_force: 900 },
  ns_ttl: { set: null, in_force: 86400 },
  serial_scheme: { set: "date", in_force: "date" },
}

const SAVED = () => json({ revision: 8, command: "c-1", warnings: [] })

// The panel of home.arpa., where `saved` answers the PATCH. The DNS settings have the scheme date.
async function open(saved: () => Response = SAVED) {
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/home" && request.method === "PATCH") return saved()
    if (path === "/api/zones/home") return json(ZONE, 200, { etag: '"7.zone"' })
    if (path === "/api/server") {
      return json({ zones: { serial: "date" } }, 200, { etag: '"7.server"' })
    }
    if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" }, 200)
    return undefined
  })
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
  await documentSettled(queryClient, "loaded")
  const panel = (await screen.findByRole("heading", { name: words("zones.defaults.title") })).closest("section")
  assert.ok(panel !== null)
  return { calls, panel }
}

async function openDrawer(panel: HTMLElement) {
  const user = userEvent.setup()
  await user.click(within(panel).getByRole("button", { name: words("zones.edit.edit") }))
  const drawer = await screen.findByRole("dialog", { name: words("zones.defaults.titleOf", { name: "home.arpa" }) })
  return { user, drawer: within(drawer) }
}

test("the panel shows the value of each default and where the one in force comes from", async () => {
  const { panel } = await open()
  assert.deepEqual(
    [...panel.querySelectorAll("dt")].map((label) => [
      label.textContent,
      ...[...(label.nextElementSibling?.children ?? [])].map((line) => line.textContent),
    ]),
    [
      ["Default time to live", "900 seconds", "In force: 900 seconds, from this zone"],
      [
        "Lifetime of the NS records",
        "Not set",
        "In force: 86400 seconds, from the DNS settings or the default time to live of the zone",
      ],
      ["Serial number scheme", "date", "In force: date, from this zone"],
    ],
  )
})

test("one save sends the changed defaults alone, with the tag of the read", async () => {
  const { calls, panel } = await open()
  const { user, drawer } = await openDrawer(panel)
  const field = drawer.getByRole("textbox", { name: words("zones.defaults.defaultTtl") })
  await user.clear(field)
  await user.click(drawer.getByRole("radio", { name: words("zones.schemeWord.unixtime") }))
  await user.click(drawer.getByRole("button", { name: words("zones.transfers.review") }))
  const save = await drawer.findByRole("button", { name: words("settings.save") })
  assert.deepEqual(
    drawer.getAllByRole("heading", { level: 3 }).map((heading) => heading.textContent),
    [words("zones.defaults.defaultTtl"), words("zones.serialScheme")],
  )
  await user.click(save)
  await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
  const [sent] = callsTo(calls, "PATCH", "/api/zones/home")
  assert.deepEqual(JSON.parse(String(sent?.init.body)), { default_ttl: null, serial: "unixtime" })
  assert.equal(headersOf(sent).get("if-match"), '"7.zone"')
})

test("a text that is not a number stops at its field, and a refusal of the scheme shows under the choices", async () => {
  const detail = "the scheme does not fit the serial of the zone"
  const { calls, panel } = await open(() =>
    problem(422, { type: "/problems/invalid-configuration", title: "Refused", detail, setting: "serial" }),
  )
  const { user, drawer } = await openDrawer(panel)
  const review = () => user.click(drawer.getByRole("button", { name: words("zones.transfers.review") }))
  const field = () => drawer.getByRole("textbox", { name: words("zones.nsTtl.label") })
  await user.type(field(), "1h")
  await review()
  assert.equal(field().getAttribute("aria-invalid"), "true")
  assert.equal(document.activeElement?.id, field().id)
  await user.clear(field())
  await user.click(drawer.getByRole("radio", { name: words("zones.schemeWord.increment") }))
  await review()
  await user.click(await drawer.findByRole("button", { name: words("settings.save") }))
  const group = await drawer.findByRole("radiogroup", { name: words("zones.serialScheme") })
  await waitFor(() => assert.equal(group.getAttribute("aria-invalid"), "true"))
  assert.equal(document.activeElement?.textContent, detail)
  assert.equal(drawer.getAllByRole("alert").length, 1)
  assert.equal(callsTo(calls, "PATCH", "/api/zones/home").length, 1)
})

test("the review warns of a jump of the serial where the scheme in force changes, and only there", async () => {
  const { panel } = await open()
  const { user, drawer } = await openDrawer(panel)
  const warned = () => drawer.queryAllByText(words("zones.defaults.schemeMoves")).length
  const pick = async (scheme: string) => {
    await user.click(drawer.getByRole("radio", { name: words(`zones.schemeWord.${scheme}`) }))
    await user.click(drawer.getByRole("button", { name: words("zones.transfers.review") }))
    await drawer.findByRole("button", { name: words("settings.save") })
  }
  await pick("increment")
  assert.equal(warned(), 1)
  await user.click(drawer.getByRole("button", { name: words("feedback.back") }))
  // The DNS settings have the scheme that is in force, so the zone goes on as before.
  await pick("default")
  await waitFor(() => assert.equal(warned(), 0))
  assert.equal(drawer.getAllByRole("heading", { level: 3 }).length, 1)
})
