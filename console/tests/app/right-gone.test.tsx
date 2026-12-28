// An admin lowers the rights of a person who has a form open. The server refuses the save, and the console
// reads the rights again and takes the buttons away. The form stays, with the words of the refusal.
import assert from "node:assert/strict"

import { cleanup, screen, waitFor, within } from "@testing-library/react"
import userEvent, { type UserEvent } from "@testing-library/user-event"
import { afterEach, test, vi } from "vitest"

import * as session from "@/lib/session/store"

import { english, json, problem, sessionOf } from "../helpers.ts"
import { examplesFor, open } from "../open-console.tsx"

const words = (key: string) => String(english(key))
const REFUSAL = "The account cannot change this zone any more."

afterEach(() => {
  cleanup()
  session.clear()
  vi.unstubAllGlobals()
})

const HOME = {
  id: "home",
  name: "home.arpa.",
  kind: "primary",
  state: "static",
  enabled: true,
  serial: 7,
  record_expiry: false,
  ns_ttl: { set: null, in_force: 3600 },
  default_ttl: { set: null, in_force: 3600 },
  serial_scheme: { set: null, in_force: "date" },
  update: { allow: null, aging: null },
  replication: { transfer: null, notify: null, notify_key: null, primary_key: null },
}
const LAB = { ...HOME, id: "lab", name: "lab.arpa." }
const CATALOG = { id: "list", name: "list.arpa.", kind: "catalog", state: "static", enabled: true }
const MADE = {
  id: "cat",
  name: "catalog.partner.example.",
  kind: "secondary_catalog",
  enabled: true,
  state: "static",
  catalog: {
    member_names: ["partner.example."],
    max_members: 50,
    member: {},
    group: [],
    state: "held",
    members: [],
    refused: [],
    held: { reason: "removals", serial: 9, digest: "d", adds: 1, removes: 4, changes: 0, members: 5 },
  },
}
const LISTED = { zone: "lab", name: "lab.arpa.", label: "l", salt: 0, groups: [], coo: null }
const records = (zone: string) => ({ zone, version: "1", next: null, records: [] })
const OWN = {
  "/api/zones": [HOME, LAB, CATALOG, MADE],
  "/api/zones/home": HOME,
  "/api/zones/frost": { ...HOME, id: "frost", state: "frozen" },
  "/api/zones/list": { ...CATALOG, catalog: { members: [LISTED] } },
  "/api/zones/cat": MADE,
  "/api/zones/home/records": records("home"),
  "/api/zones/frost/records": records("frost"),
  "/api/zones/list/records": records("list"),
  "/api/zones/cat/records": records("cat"),
}

const zones = (level: string) => sessionOf("limited", { sections: [{ section: "zones", level }] })
const before = zones("modify")
const after = zones("view")

type Case = {
  at: string
  // The words of the heading of the panel that holds the button, where a page has more than one of its name.
  panel?: string
  // The button that opens the form, and which the lower right takes away.
  button: string
  // What the person does in the form before the last click.
  fill?: (user: UserEvent, form: HTMLElement) => Promise<void>
  send: string
}

const press = async (user: UserEvent, form: HTMLElement, name: string) =>
  user.click(await within(form).findByRole("button", { name: words(name) }))

const CASES: Record<string, Case> = {
  "Add zone": {
    at: "/zones/",
    button: "zones.add",
    fill: (user, form) => user.click(within(form).getByText(words("zones.kindWord.localRoot"))),
    send: "zones.add",
  },
  "Zone defaults": {
    at: "/zones/home/?tab=settings",
    panel: "zones.defaults.title",
    button: "zones.edit.edit",
    fill: async (user, form) => {
      await user.type(within(form).getByRole("textbox", { name: words("zones.defaults.defaultTtl") }), "900")
      await press(user, form, "zones.transfers.review")
    },
    send: "settings.save",
  },
  "Expiry times": {
    at: "/zones/home/?tab=settings",
    panel: "zones.recordExpiry.title",
    button: "zones.edit.edit",
    fill: async (user, form) => {
      await user.click(within(form).getByRole("switch"))
      await press(user, form, "zones.transfers.review")
    },
    send: "settings.save",
  },
  "Members of a secondary catalog": {
    at: "/zones/cat/",
    panel: "zones.catalog.members",
    button: "zones.edit.edit",
    fill: async (user, form) => {
      await user.type(within(form).getByRole("textbox", { name: words("zones.newSecondaryCatalog.maxMembers") }), "0")
      await press(user, form, "zones.transfers.review")
    },
    send: "settings.save",
  },
  "Release change": { at: "/zones/cat/", button: "zones.made.release", send: "zones.made.release" },
}

const refusal = () => problem(403, { type: "/problems/forbidden", title: "That is not allowed", detail: REFUSAL })

// Opens the page for a person whose right goes away with the first write but a check.
function play(at: string) {
  let lowered = false
  const now = () => (lowered ? after : before)
  const page = open(at, before, {
    now,
    answer: (request, path) => {
      if (request.method === "GET") return examplesFor(now(), OWN)(request, path)
      if (path.endsWith("/check")) {
        return json({ results_owed: false, revision: 7, unchanged: false, waits_for_restart: [], warnings: [] })
      }
      lowered = true
      return refusal()
    },
  })
  return { ...page, lowered: () => lowered }
}

for (const [name, { at, panel, button, fill, send }] of Object.entries(CASES)) {
  test(`${name}: the form stays with the refusal where the right goes away during the save`, async () => {
    const user = userEvent.setup()
    const page = play(at)
    await screen.findByRole("heading", { level: 1 })
    await page.settled()
    const heading =
      panel === undefined ? null : await screen.findByRole("heading", { name: new RegExp(`^${words(panel)}`) })
    const place = () => within(heading?.closest("section") ?? document.body)
    await user.click(place().getByRole("button", { name: words(button) }))
    const form = await screen.findByRole(name === "Release change" ? "alertdialog" : "dialog")
    await fill?.(user, form)
    await press(user, form, send)
    await waitFor(() => assert.equal(page.lowered(), true))
    await waitFor(() => assert.equal(session.get()?.rights?.sections[0]?.level, "view"))
    await page.settled()
    assert.equal(within(form).queryAllByText(REFUSAL).length, 1)
    assert.equal(form.isConnected, true)
    // The page under the form has no button for it any more.
    const left = [...document.querySelectorAll("section button, header button")].map((each) => each.textContent)
    assert.equal(left.includes(words(button)), false)
    assert.deepEqual(page.refused, [])
  })
}

test("Thaw: a toast holds the refusal where the right goes away during the thaw", async () => {
  const user = userEvent.setup()
  const page = play("/zones/frost/")
  await screen.findByRole("heading", { level: 1 })
  await page.settled()
  await user.click(screen.getByRole("button", { name: "More actions for home.arpa" }))
  await user.click(await screen.findByRole("menuitem", { name: words("zones.thaw") }))
  const form = await screen.findByRole("dialog")
  await press(user, form, "zones.thaw")
  await waitFor(() => assert.equal(session.get()?.rights?.sections[0]?.level, "view"))
  await page.settled()
  // A thaw has nothing to type, so its question closes at a refusal that a second try cannot change.
  assert.equal(screen.queryAllByText(REFUSAL).length, 1)
  assert.equal(form.isConnected, false)
})
