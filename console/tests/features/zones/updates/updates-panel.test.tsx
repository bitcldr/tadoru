// The panel "Dynamic updates" on the page of a primary zone, rendered: each condition of each rule
// has its label, and the page never says that a zone takes no updates where the server did not read
// its rules. Each assert compares a text, never an element.
import assert from "node:assert/strict"

import { screen, within } from "@testing-library/react"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"
import * as session from "@/lib/session/store"

import { english, json } from "../../../helpers.ts"
import { documentAnswer, renderPage, serve } from "../../../render-page.tsx"

const words = (key: string) => String(english(`zones.updates.${key}`))

const ZONE = { id: "home", name: "home.arpa.", kind: "primary", state: "dynamic", enabled: true, serial: 7 }

// The panel of the zone home.arpa. with these rules, as a viewer sees it.
async function panel(update?: Record<string, unknown>) {
  serve((_, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/home") return json(update ? { ...ZONE, update } : ZONE, 200, { etag: '"7.zone"' })
    if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" }, 200)
    return undefined
  })
  renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
  session.set({ identity: { id: "2", user: "vic", role: "viewer" }, csrf: "token-2" })
  const section = (await screen.findByRole("heading", { name: words("title") })).closest("section")
  assert.ok(section !== null)
  return section
}

// The label and the value of each row of a list, in order.
const rowsOf = (list: HTMLElement) =>
  [...list.querySelectorAll("dt")].map((label) => [label.textContent, label.nextElementSibling?.textContent])

// The blocks of the rules. The names of a rule are a list inside its block.
const blocksOf = (section: HTMLElement) =>
  within(section)
    .getAllByRole<HTMLElement>("listitem")
    .filter((item) => item.querySelector("h3") !== null)

test("each rule shows who, the names, the types and UDP, and the aging stands under the rules", async () => {
  const shown = await panel({
    allow: [
      { from: ["192.168.1.2/32"], names: ["*.dhcp.home.arpa"], types: ["A", "TXT"], udp: true },
      { key: ["admin.home.arpa"], names: ["home.arpa"], types: ["*"] },
    ],
    aging: { no_refresh_interval: "36h", refresh_interval: null },
  })
  const rules = blocksOf(shown)
  assert.equal(rules.length, 2)
  assert.deepEqual(rowsOf(rules[0]!), [
    [words("who"), "From 192.168.1.2/32"],
    [words("names"), "*.dhcp.home.arpa"],
    [words("types"), "A, TXT"],
    [words("udp"), words("udpForged")],
  ])
  assert.deepEqual(rowsOf(rules[1]!), [
    [words("who"), "Signed with the key admin.home.arpa, from any address"],
    [words("names"), "home.arpa"],
    [words("types"), words("everyType") + words("apex")],
    [words("udp"), words("udpSigned")],
  ])
  assert.deepEqual(rowsOf(shown).slice(-3), [
    [words("aging"), words("agingOn")],
    [words("noRefresh"), "36h"],
    [words("refresh"), words("agingDefault")],
  ])
  assert.equal(within(shown).queryAllByText(words("noRule")).length, 0)
})

test("a zone with no rule takes no updates", async () => {
  const shown = await panel({ allow: null, aging: null })
  assert.equal(within(shown).getAllByText(words("noRule")).length, 1)
  assert.equal(within(shown).getAllByText(words("agingOff")).length, 1)
})

test("rules that the server did not read show an alert, and never no updates", async () => {
  const shown = await panel()
  assert.equal(within(shown).getByRole("alert").textContent, words("unread"))
  assert.equal(within(shown).queryAllByText(words("noRule")).length, 0)
})

test("a rule with a part that the console does not show says so in its block", async () => {
  const rule = { names: ["home.arpa"], types: ["A"] }
  const shown = await panel({
    allow: [
      { ...rule, from: ["10.0.0.0/8"] },
      { ...rule, later: ["x"] },
    ],
    aging: null,
  })
  const [known, unknown] = blocksOf(shown)
  assert.equal(within(known!).queryAllByText(words("more")).length, 0)
  assert.equal(within(unknown!).getAllByText(words("more")).length, 1)
  assert.equal(within(unknown!).getAllByText(words("whoUnknown")).length, 1)
})

test("updates with a part that the console does not show say so, and never that the zone takes none", async () => {
  const shown = await panel({ allow: null, aging: null, later: {} })
  assert.equal(within(shown).getAllByText(words("moreParts")).length, 1)
  assert.equal(within(shown).queryAllByText(words("noRule")).length, 0)
})

test("a zone whose read has no aging says that the console cannot tell, and never off", async () => {
  const shown = await panel({ allow: null })
  assert.equal(within(shown).getAllByText(words("agingUnknown")).length, 1)
  assert.equal(within(shown).queryAllByText(words("agingOff")).length, 0)
  assert.equal(within(shown).getAllByText(words("moreParts")).length, 1)
})
