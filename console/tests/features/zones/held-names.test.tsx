// The block "Held names" of the Zones page, features/zones/held-names.tsx, on the page: the names that
// give no answer because of their signing. The rules are in lib/held-names.ts, with their own tests.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { Zones } from "@/features/zones/page"
import i18n from "@/i18n"
import type { Rights } from "@/lib/session/store"

import { json, problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

const words = (key: string) => i18n.t(key)
const HEALTH = { live: true, revision: 7, listen: ["0.0.0.0:53"], upstreams: 2, query_log: "ready" }
const zone = (id: string, name: string, enabled = true) => ({
  id,
  name,
  kind: "primary",
  state: "static",
  enabled,
  ...(enabled ? {} : { serving: "off" }),
  records: 3,
  serial: 1,
})
const NAMES = [
  { name: "gone.example.", reason: "signed_before" },
  { name: "off.example.", reason: "signed_before" },
]
const LIST = [zone("off", "off.example.", false), zone("home", "home.arpa.")]
const failed = () => problem(500, { type: "about:blank", title: "Internal Server Error" })

type Play = { names?: unknown; list?: () => Response; health?: () => Response; rights?: Rights }
function mount({ names = NAMES, list = () => json(LIST), health, rights }: Play = {}) {
  const net = serve((_, path) => {
    if (path === "/api/zones") return list()
    if (path === "/api/health") return health ? health() : json({ ...HEALTH, withheld_names: names })
    return undefined
  })
  renderPage(Zones, { route: "zones", at: "/zones/", ...(rights ? { role: "limited", rights } : {}) })
  return net
}
const block = () => screen.findByRole("region", { name: words("zones.held.title") })
const noBlock = () => screen.queryByRole("region", { name: words("zones.held.title") }) === null
const items = async () =>
  within(await block())
    .getAllByRole("listitem")
    .map((item) => item.textContent)
const textOf = (reason: string, step: string) => words(`zones.held.why.${reason}`) + words(`zones.held.step.${step}`)

test("a name with no zone has the command, and a zone that is turned off has its link and no command", async () => {
  mount()
  assert.deepEqual(await items(), [
    `gone.example${textOf("signed_before", "decide")}${words("zones.held.giveUp")}tadoru zone signing override gone.example --leave`,
    `off.example${textOf("signed_before", "off")}`,
  ])
  const links = within(await block()).getAllByRole("link")
  assert.deepEqual(
    links.map((link) => [link.textContent, link.getAttribute("href")]),
    [["off.example", "/zones/off/"]],
  )
  assert.equal(within(await block()).queryByRole("button") === null, true)
})

test("the block shows over an empty list, after the last zone is gone", async () => {
  mount({ names: NAMES.slice(0, 1), list: () => json([]) })
  assert.equal((await items()).length, 1)
  await screen.findByText(words("zones.empty"))
})

test("a list that does not read gives the names and their reason alone", async () => {
  mount({ list: failed })
  assert.deepEqual(await items(), [
    `gone.example${words("zones.held.why.signed_before")}`,
    `off.example${words("zones.held.why.signed_before")}`,
  ])
})

test("no held name gives no block", async () => {
  mount({ names: undefined, health: () => json(HEALTH) })
  await screen.findByRole("table", { name: words("zones.title") })
  assert.equal(noBlock(), true)
})

test("a health that does not read says so, and the list stays", async () => {
  mount({ health: failed })
  await screen.findByText(words("zones.held.unread"))
  await screen.findByRole("table", { name: words("zones.title") })
  assert.equal(noBlock(), true)
})

test("a health that fails after a good read gives no name and no command from the old answer", async () => {
  let works = true
  mount({ health: () => (works ? json({ ...HEALTH, withheld_names: NAMES }) : failed()) })
  assert.equal((await items()).length, 2)
  works = false
  await userEvent.setup().click(screen.getByRole("button", { name: words("zones.readAgain") }))
  await screen.findByText(words("zones.held.unread"))
  assert.equal(noBlock(), true)
  assert.equal(screen.queryByText(/--leave/) === null, true)
})

test("a stub with the name gives its own words, with no command and no link", async () => {
  mount({ names: NAMES.slice(0, 1), list: () => json([{ ...zone("st", "gone.example."), kind: "stub" }]) })
  assert.deepEqual(await items(), [`gone.example${textOf("signed_before", "stub")}`])
  assert.equal(within(await block()).queryByRole("link") === null, true)
})

test("an account with a right on one zone does not ask for the health", async () => {
  const rights = { admin: false, sections: [], zones: [{ zone: "home.arpa.", level: "view" }] }
  const { calls } = mount({ rights })
  await screen.findByRole("table", { name: words("zones.title") })
  assert.equal(callsTo(calls, "GET", "/api/health").length, 0)
  assert.equal(noBlock(), true)
})

test("Read again reads the health too", async () => {
  let names: unknown = undefined
  const { calls } = mount({ health: () => json({ ...HEALTH, withheld_names: names }) })
  await screen.findByRole("table", { name: words("zones.title") })
  names = NAMES
  await userEvent.setup().click(screen.getByRole("button", { name: words("zones.readAgain") }))
  assert.equal((await items()).length, 2)
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/health").length, 2))
})
