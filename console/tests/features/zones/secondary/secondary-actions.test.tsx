// The actions of a secondary zone on its page, features/zones/zone-page.tsx, and in the list,
// features/zones/page.tsx: "Turn off", "Turn on" and "Remove zone", with the words of each question
// and the request. A member that a secondary catalog made has the turn, and a line in place of the
// removal, which the server refuses. Each assert compares a text, a count or a boolean.
import assert from "node:assert/strict"

import { cleanup, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { toast } from "sonner"
import { test } from "vitest"

import { Zones } from "@/features/zones/page"
import { ZonePage } from "@/features/zones/zone-page"
import i18n from "@/i18n"

import { headersOf, json } from "../../../helpers.ts"
import { callsTo, documentAnswer, documentSettled, renderPage, serve } from "../../../render-page.tsx"

const NAME = "corp.example"
const TAG = '"3.zone"'
const words = (key: string, values: Record<string, unknown> = {}) => i18n.t(key, values)
const says = (element: HTMLElement, text: string) => element.textContent?.includes(text) === true
const landed = () => json({ command: "a", revision: 9, warnings: [] })

const zone = (parts: object = {}) => ({
  id: "corp",
  name: `${NAME}.`,
  kind: "secondary",
  enabled: true,
  state: "static",
  serial: 4,
  records: 6,
  replication: { transfer: null, notify: null, notify_key: null, primary_key: null },
  ...parts,
})
const OFF = { enabled: false, serving: "off", reason: "zone.toml turns the zone off" }
const MEMBER = { made_by: "cat", member: { label: "m1", groups: [], profile: null, set_here: [] } }

// `turns` are the zones that the reads give after each change, the last one for every later change.
function answers(first: object, ...turns: object[]) {
  let now = first
  const next = [...turns]
  return serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones") return json([now])
    if (path === "/api/zones/corp") {
      if (request.method === "GET") return json(now, 200, { etag: TAG })
      now = next.shift() ?? now
      return landed()
    }
    if (path === "/api/zones/corp/refresh") {
      return json({ zone: "corp", started: true, running: true, queued: false }, 202)
    }
    if (path === "/api/zones/corp/records") return json({ records: [], version: "v1", zone: "corp" })
    return undefined
  }).calls
}

async function openMenu(place: "page" | "list") {
  const user = userEvent.setup()
  if (place === "page") {
    const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/corp/" })
    await documentSettled(queryClient, "loaded")
  } else {
    renderPage(Zones, { route: "zones", at: "/zones/" })
  }
  await user.click(await screen.findByRole("button", { name: words("zones.rowActions", { name: NAME }) }))
  await screen.findByRole("menu")
  const items = screen
    .getAllByRole("menuitem")
    .map((item) => `${item.textContent}${item.getAttribute("aria-disabled") === "true" ? " (off)" : ""}`)
  const choose = async (key: string) => user.click(screen.getByRole("menuitem", { name: words(key) }))
  return { user, items, choose }
}

const COPY = {
  primaries: ["192.0.2.53:53"],
  primary_pins: null,
  primary_client_certificate: false,
  notify_from: null,
  update_forward: null,
  zonemd: null,
}
const CATALOG = { member_names: ["."], max_members: 50, member: {}, group: [], state: "valid", members: [] }

for (const [kind, parts] of [
  ["secondary", {}],
  ["secondary_catalog", { catalog: { ...CATALOG, refused: [], held: null } }],
] as const) {
  const on = zone({ kind, ...parts, secondary: { ...COPY, state: "fresh", running: false } })
  const off = zone({ kind, ...parts, ...OFF, secondary: COPY })

  test(`the line of Refresh now of a ${kind} does not come back after a turn off and a turn on`, async () => {
    answers(on, off, on)
    const { user, choose } = await openMenu("page")
    const started = words("zones.secondary.refreshNow.started")
    const shown = () => screen.queryAllByText(started).length
    await user.keyboard("{Escape}")
    await user.click(await screen.findByRole("button", { name: words("zones.stub.refreshNow.action") }))
    await screen.findByText(started)
    await user.click(screen.getByRole("button", { name: words("zones.rowActions", { name: NAME }) }))
    await choose("zones.turnOff")
    await user.click(
      within(await screen.findByRole("alertdialog")).getByRole("button", { name: words("zones.turnOff") }),
    )
    await screen.findByText(words("zones.turnedOff", { name: NAME }))
    await waitFor(() => assert.equal(shown(), 0))
    await user.click(await screen.findByRole("button", { name: words("zones.rowActions", { name: NAME }) }))
    await choose("zones.turnOn")
    await screen.findByRole("button", { name: words("zones.stub.refreshNow.action") })
    assert.equal(shown(), 0)
  })
}

for (const [kind, more] of [
  ["secondary", 1],
  ["primary", 0],
] as const) {
  test(`a turn off of a ${kind} reads its records ${more} more times`, async () => {
    const calls = answers(zone({ kind }), zone({ kind, ...OFF, serial: 5 }))
    const { user, choose } = await openMenu("page")
    const reads = () => callsTo(calls, "GET", "/api/zones/corp/records").length
    await waitFor(() => assert.equal(reads(), 1))
    await choose("zones.turnOff")
    await user.click(
      within(await screen.findByRole("alertdialog")).getByRole("button", { name: words("zones.turnOff") }),
    )
    await screen.findByText(words("zones.turnedOff", { name: NAME }))
    await screen.findAllByText(/Serial 5/)
    await waitFor(() => assert.equal(reads(), 1 + more))
  })
}

test("Turn off of a secondary says that the server keeps the copy, and sends the turn with the tag", async () => {
  const calls = answers(zone(), zone(OFF))
  const { user, items, choose } = await openMenu("page")
  assert.deepEqual(items, [words("zones.turnOff"), words("zones.convert.menu"), words("zones.remove")])
  await choose("zones.turnOff")
  const asked = await screen.findByRole("alertdialog")
  assert.equal(says(asked, words("zones.secondary.turnOffDescription", { name: NAME })), true)
  assert.equal(callsTo(calls, "PATCH", "/api/zones/corp").length, 0)
  await user.click(within(asked).getByRole("button", { name: words("zones.turnOff") }))
  await screen.findByText(words("zones.turnedOff", { name: NAME }))
  const [sent] = callsTo(calls, "PATCH", "/api/zones/corp")
  assert.deepEqual(JSON.parse(String(sent?.init.body)), { enabled: false })
  assert.equal(headersOf(sent).get("if-match"), TAG)
})

for (const [who, parts] of [
  ["a secondary", {}],
  ["a member of a secondary catalog", MEMBER],
] as const) {
  test(`${who} that is off turns on with one click`, async () => {
    const calls = answers(zone({ ...OFF, ...parts }), zone(parts))
    const { choose } = await openMenu("page")
    await choose("zones.turnOn")
    await screen.findByText(words("zones.turnedOn", { name: NAME }))
    const [sent] = callsTo(calls, "PATCH", "/api/zones/corp")
    assert.deepEqual(JSON.parse(String(sent?.init.body)), { enabled: true })
    assert.equal(screen.queryAllByRole("alertdialog").length, 0)
  })
}

for (const place of ["page", "list"] as const) {
  for (const [kind, key] of [
    ["primary", "zones.removeDescriptionListed"],
    ["secondary", "zones.secondary.removeDescriptionListed"],
  ] as const) {
    test(`Remove zone of a ${kind} in a catalog zone, from the ${place}, says that its secondaries delete it`, async () => {
      answers(zone({ kind, member_of: "catalog" }))
      const { choose } = await openMenu(place)
      await choose("zones.remove")
      const asked = await screen.findByRole("alertdialog")
      assert.equal(says(asked, words(key, { name: NAME })), true)
    })
  }

  test(`Remove zone of a secondary from the ${place} says that the copy goes, and sends the removal with the tag`, async () => {
    const calls = answers(zone())
    const { user, choose } = await openMenu(place)
    await choose("zones.remove")
    const asked = await screen.findByRole("alertdialog")
    assert.equal(says(asked, words("zones.secondary.removeDescription", { name: NAME })), true)
    await user.click(within(asked).getByRole("button", { name: words("zones.remove") }))
    await waitFor(() => assert.equal(callsTo(calls, "DELETE", "/api/zones/corp").length, 1))
    assert.equal(headersOf(callsTo(calls, "DELETE", "/api/zones/corp")[0]).get("if-match"), TAG)
  })

  test(`the removal of a stopped zone from the ${place} names the freeze that went with it, and no other one does`, async () => {
    for (const dropped of [{ dropped_freeze: 2026102103 }, {}]) {
      const stopped = zone({ kind: "primary", serving: "stopped", reason: "the journal does not read" })
      serve((request, path) => {
        if (path === "/api/openapi.json") return documentAnswer("loaded")
        if (path === "/api/zones") return json([stopped])
        if (path === "/api/zones/corp/records") return json({ records: [], version: "v1", zone: "corp" })
        if (request.method !== "DELETE") return json(stopped, 200, { etag: TAG })
        return json({ command: "a", revision: 9, warnings: [], ...dropped })
      })
      const { user, choose } = await openMenu(place)
      await choose("zones.remove")
      const asked = await screen.findByRole("alertdialog")
      await user.click(within(asked).getByRole("button", { name: words("zones.remove") }))
      await screen.findByText(words("zones.removed", { name: NAME }))
      const line = words("zones.removedFreeze", { serial: 2026102103 })
      assert.equal(screen.queryAllByText(line).length, "dropped_freeze" in dropped ? 1 : 0)
      toast.dismiss()
      cleanup()
    }
  })

  test(`a member of a secondary catalog has a line in place of the removal in the menu of the ${place}`, async () => {
    answers(zone(MEMBER))
    const { items } = await openMenu(place)
    const line = `${words("zones.removeAtPrimary")} (off)`
    assert.deepEqual(items, place === "page" ? [words("zones.turnOff"), line] : [line])
  })
}
