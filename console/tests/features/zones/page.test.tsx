// The Zones page, Zones of features/zones/page.tsx, rendered as its route draws it: the search, the
// kinds, the zones that need attention, the sort of the heads and the pages. The rules are pure
// functions of features/zones/list-find.ts, with their own tests. Each assert compares a text.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { Zones } from "@/features/zones/page"
import i18n from "@/i18n"

import { json } from "../../helpers.ts"
import { renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})
const zone = (id: string, name: string, more: Record<string, unknown> = {}) => ({
  id,
  name,
  kind: "primary",
  state: "static",
  enabled: true,
  records: 3,
  serial: 1,
  ...more,
})
const LIST = [
  zone("home", "home.arpa.", { records: 68 }),
  zone("lab", "lab.example.", { records: 2403, serving: "stopped" }),
  zone("copy", "backup.example.", { kind: "secondary" }),
]

function mount(at = "/zones/", list = LIST) {
  serve((_, path) => (path === "/api/zones" ? json(list) : undefined))
  return renderPage(Zones, { route: "zones", at })
}
const table = () => screen.findByRole("table", { name: words("zones.title") })
const names = async () =>
  within(await table())
    .getAllByRole("link")
    .map((link) => link.textContent)
const field = () => screen.findByRole("searchbox", { name: words("zones.list.find") })
const button = (name: RegExp) => screen.getByRole("button", { name })

test("the list has a search, a button for each kind and the words of a secondary zone", async () => {
  const user = userEvent.setup()
  const { router } = mount()
  assert.deepEqual(await names(), ["backup.example", "home.arpa", "lab.example"])
  const kinds = within(screen.getByRole("group", { name: words("zones.list.only") }))
  assert.deepEqual(
    kinds.getAllByRole("button").map((each) => each.textContent),
    ["Primary2", "Secondary1", `${words("zones.list.troubled")}1`],
  )
  await within(await table()).findByText(words("zones.stateWord.copy"))
  await user.click(button(/^Primary/))
  assert.deepEqual(await names(), ["home.arpa", "lab.example"])
  await user.type(await field(), "lab")
  assert.deepEqual(await names(), ["lab.example"])
  await waitFor(() => assert.equal(router.state.location.searchStr, "?q=lab&kind=primary"))
  assert.equal(router.history.length, 1, "Back leaves the page")
  await user.click(button(new RegExp(`^${words("zones.list.showAll")}`)))
  await waitFor(async () => assert.equal((await names()).length, 3))
  assert.equal(document.activeElement === (await field()), true)
})

test("the zones that need attention show with one click", async () => {
  const user = userEvent.setup()
  mount()
  await table()
  await user.click(button(new RegExp(`^${words("zones.list.troubled")}`)))
  assert.deepEqual(await names(), ["lab.example"])
})

test("a list with one kind and no trouble has no buttons of filters", async () => {
  mount("/zones/", LIST.slice(0, 1))
  await table()
  assert.equal(screen.queryByRole("group", { name: words("zones.list.only") }) === null, true)
})

test("a click on a head sorts, and a second click turns the order round", async () => {
  const user = userEvent.setup()
  mount()
  const head = async (name: string) => within(await table()).getByRole("columnheader", { name })
  await user.click(within(await head(words("zones.records"))).getByRole("button"))
  assert.deepEqual(await names(), ["lab.example", "home.arpa", "backup.example"])
  assert.equal((await head(words("zones.records"))).getAttribute("aria-sort"), "descending")
  await user.click(within(await head(words("zones.records"))).getByRole("button"))
  assert.deepEqual(await names(), ["backup.example", "home.arpa", "lab.example"])
  assert.equal((await head(words("zones.name"))).getAttribute("aria-sort"), null)
})

test("a search that finds nothing says so", async () => {
  const user = userEvent.setup()
  mount()
  await user.type(await field(), "nothing-here")
  await screen.findByText(words("zones.list.none"))
  assert.equal(screen.queryByRole("table") === null, true)
})

test("more than 25 zones have pages, and a search goes back to the first one", async () => {
  const user = userEvent.setup()
  const many = Array.from({ length: 30 }, (_, at) => zone(`z${at}`, `zone${String(at).padStart(2, "0")}.example.`))
  mount("/zones/", many)
  assert.equal((await names()).length, 25)
  await user.click(button(new RegExp(words("pages.next"))))
  assert.deepEqual(await names(), [
    "zone25.example",
    "zone26.example",
    "zone27.example",
    "zone28.example",
    "zone29.example",
  ])
  await user.type(await field(), "zone0")
  assert.equal((await names()).length, 10)
})
