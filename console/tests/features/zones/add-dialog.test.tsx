// "Add zone" for a local root, through the Zones page: AddZoneDialog of features/zones/add-dialog.tsx.
// A local root takes the name of the root zone, so its form has no Name. Its id starts as root,
// and it sends its sources only where the user writes some. A refusal of the id shows under Id,
// and every other refusal above the fields, because the form has no Name to show it under.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { Zones } from "@/features/zones/page"

import { english, json, problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

// Each assert compares a text or a count, never an element.

const words = (key: string) => String(english(key))

// The Zones page with one primary zone, and the answer of the server to POST /api/zones.
function playServer(added: () => Response) {
  const { calls } = serve((request, path) => {
    if (path === "/api/zones" && request.method === "GET") {
      return json([{ id: "home", name: "home.arpa.", kind: "primary", state: "dynamic", enabled: true, serial: 7 }])
    }
    if (path === "/api/zones" && request.method === "POST") return added()
    return undefined
  })
  return calls
}

// Opens "Add zone" and chooses "Local root". Gives the drawer.
async function openLocalRoot() {
  const user = userEvent.setup()
  renderPage(Zones, { route: "zones", at: "/zones/" })
  await user.click(await screen.findByRole("button", { name: words("zones.add") }))
  const drawer = await screen.findByRole("dialog")
  await user.click(within(drawer).getByText(words("zones.kindWord.localRoot")))
  return { user, drawer }
}

async function bodyOf(calls: ReturnType<typeof playServer>) {
  await waitFor(() => assert.equal(callsTo(calls, "POST", "/api/zones").length, 1))
  const [call] = callsTo(calls, "POST", "/api/zones")
  assert.ok(call)
  return JSON.parse(String(call.init.body)) as unknown
}

test("a local root has no Name, starts with the id root, and sends no sources for the built-in list", async () => {
  const calls = playServer(() => json({ command: "api:9", revision: 9, warnings: [] }))
  const { user, drawer } = await openLocalRoot()
  assert.equal(within(drawer).queryAllByRole("textbox", { name: words("zones.name") }).length, 0)
  assert.equal(
    within(drawer)
      .getByRole("textbox", { name: words("zones.id") })
      .getAttribute("value"),
    "root",
  )
  assert.equal(within(drawer).getByRole("textbox", { name: words("zones.localRoot.sources") }).textContent, "")
  await user.click(within(drawer).getByRole("button", { name: words("zones.add") }))
  assert.deepEqual(await bodyOf(calls), { name: ".", id: "root", kind: "local_root" })
  await screen.findByText(words("zones.localRoot.added"))
  await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
})

test("a local root sends the sources that the user wrote", async () => {
  const calls = playServer(() => json({ command: "api:9", revision: 9, warnings: [] }))
  const { user, drawer } = await openLocalRoot()
  const sources = within(drawer).getByRole("textbox", { name: words("zones.localRoot.sources") })
  // A "[" opens a key name in user-event, so "[[" types one.
  await user.type(sources, "192.0.32.132{Enter}[[2620:0:2d0:202::132]:53")
  await user.click(within(drawer).getByRole("button", { name: words("zones.add") }))
  assert.deepEqual(await bodyOf(calls), {
    name: ".",
    id: "root",
    kind: "local_root",
    primaries: ["192.0.32.132", "[2620:0:2d0:202::132]:53"],
  })
})

test("a zone at the id root shows the words of the server under Id", async () => {
  const detail = "a zone with the id root exists"
  playServer(() => problem(409, { type: "/problems/zone-exists", title: "Zone exists", detail, setting: "id" }))
  const { user, drawer } = await openLocalRoot()
  await user.click(within(drawer).getByRole("button", { name: words("zones.add") }))
  await within(drawer).findByText(`Zone exists: ${detail}`)
  const id = within(drawer).getByRole("textbox", { name: words("zones.id") })
  assert.equal(id.getAttribute("aria-invalid"), "true")
  await waitFor(() => assert.equal(document.activeElement?.getAttribute("aria-invalid"), "true"))
})

test("a second local root, refused for its kind, shows the words of the server above the fields", async () => {
  const detail = "zones/copy holds the local root already, and a configuration holds one"
  playServer(() =>
    problem(422, { type: "/problems/invalid-configuration", title: "Invalid configuration", detail, setting: "kind" }),
  )
  const { user, drawer } = await openLocalRoot()
  await user.click(within(drawer).getByRole("button", { name: words("zones.add") }))
  await within(drawer).findByText(detail)
  await waitFor(() => assert.equal(document.activeElement?.id, "add-zone-problem"))
  assert.equal(
    within(drawer)
      .getByRole("textbox", { name: words("zones.id") })
      .getAttribute("aria-invalid"),
    null,
  )
})

test("a refusal of the name, which a local root has no field for, shows above the fields", async () => {
  const detail = "the name of a local root is ."
  playServer(() => problem(422, { type: "/problems/invalid-zone", title: "Invalid zone", detail, setting: "name" }))
  const { user, drawer } = await openLocalRoot()
  await user.click(within(drawer).getByRole("button", { name: words("zones.add") }))
  await within(drawer).findByText(detail)
  await waitFor(() => assert.equal(document.activeElement?.id, "add-zone-problem"))
})
