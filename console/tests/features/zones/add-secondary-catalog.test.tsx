// "Add zone" for a secondary catalog, through the Zones page: AddZoneDialog and CatalogScopeFields
// of features/zones/. The form has the fields of a secondary and its own two. A refusal of the
// server shows under the field that its setting names, with the focus there.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { Zones } from "@/features/zones/page"

import { english, json, problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

// Each assert compares a text or a count, never an element.

const words = (key: string) => String(english(key))
const NAMES = "zones.newSecondaryCatalog.memberNames"
const MOST = "zones.newSecondaryCatalog.maxMembers"
const TITLE = "The configuration would not be valid"

async function openForm(added: () => Response) {
  const { calls } = serve((request, path) => {
    if (path !== "/api/zones") return undefined
    return request.method === "POST" ? added() : json([])
  })
  const user = userEvent.setup()
  renderPage(Zones, { route: "zones", at: "/zones/" })
  const [add] = await screen.findAllByRole("button", { name: words("zones.add") })
  assert.ok(add !== undefined)
  await user.click(add)
  const drawer = await screen.findByRole("dialog")
  await user.click(within(drawer).getByText(words("zones.kindWord.secondaryCatalog")))
  const field = (key: string) => within(drawer).getByRole("textbox", { name: words(key) })
  await user.type(field("zones.name"), "catalog.partner.example")
  const send = () => user.click(within(drawer).getByRole("button", { name: words("zones.add") }))
  const posts = () => callsTo(calls, "POST", "/api/zones")
  return { user, drawer, field, send, posts }
}

test("a secondary catalog sends its member names, its most members and the fields of a secondary", async () => {
  const { user, drawer, field, send, posts } = await openForm(() => json({ command: "a", revision: 9, warnings: [] }))
  assert.equal(within(drawer).queryAllByText(words("zones.newSecondaryCatalog.addLine")).length, 1)
  assert.equal(within(drawer).queryAllByText(words("zones.newSecondaryCatalog.nameHelp")).length, 1)
  await user.type(field(NAMES), "partner.example{Enter}lab.example")
  await user.type(field(MOST), "20")
  await user.type(field("zones.stub.primaries"), "192.0.2.53")
  await user.type(field("zones.newSecondary.primaryKey"), "xfr.example")
  await user.click(within(drawer).getByRole("radio", { name: "verify" }))
  await send()
  await waitFor(() => assert.equal(posts().length, 1))
  assert.deepEqual(JSON.parse(String(posts()[0]?.init.body)), {
    name: "catalog.partner.example",
    id: "catalog-partner-example",
    kind: "secondary_catalog",
    primaries: ["192.0.2.53"],
    member_names: ["partner.example", "lab.example"],
    max_members: 20,
    primary_key: "xfr.example",
    zonemd: "verify",
  })
  await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
})

test("the toast of the add shows what the server warns of in the new zone, and nothing of another file", async () => {
  const file = (id: string) => `zones/${id}/zone.toml`
  const warnings = [
    { file: file("catalog-partner-example"), code: "catalog_unsigned", detail: "words of the server" },
    { file: file("other"), code: "notify_wide", detail: "about another zone" },
  ]
  const { user, field, send } = await openForm(() => json({ command: "a", revision: 9, warnings }))
  await user.type(field("zones.stub.primaries"), "192.0.2.53")
  await send()
  const added = await screen.findByText(words("zones.added").replace("{{name}}", "catalog.partner.example"))
  const toast = added.closest("li")
  assert.equal(toast?.getAttribute("data-type"), "warning")
  assert.equal(toast?.textContent?.includes(words("zones.addWarnings.catalogUnsigned")), true)
  assert.equal(toast?.textContent?.includes("about another zone"), false)
  assert.equal(toast?.textContent?.includes(words("settings.showInHistory")), true)
})

test("the toast of a catalog over TLS does not say that a forged copy can change its members", async () => {
  // Another name than the test above, whose toast can still be there.
  const file = "zones/catalog-partner-example-org/zone.toml"
  const warnings = [{ file, code: "catalog_unsigned", detail: "words of the server" }]
  const { user, field, send } = await openForm(() => json({ command: "a", revision: 9, warnings }))
  await user.type(field("zones.name"), ".org")
  await user.type(field("zones.stub.primaries"), "tls://ns1.partner.example")
  await send()
  const added = await screen.findByText(words("zones.added").replace("{{name}}", "catalog.partner.example.org"))
  const toast = added.closest("li")
  assert.equal(toast?.getAttribute("data-type"), "success")
  assert.equal(toast?.textContent?.includes(words("zones.addWarnings.catalogUnsigned")), false)
})

for (const [setting, key, lead] of [
  ["member_names", NAMES, `${TITLE}: `],
  ["member_names[1]", NAMES, `${TITLE}. Entry 2: `],
  ["max_members", MOST, `${TITLE}: `],
  ["primaries", "zones.stub.primaries", `${TITLE}: `],
] as const) {
  test(`a refusal of ${setting} of a secondary catalog shows under its field, with the focus there`, async () => {
    const detail = `the words about ${setting}`
    const { drawer, field, send } = await openForm(() =>
      problem(422, { type: "/problems/invalid-configuration", title: TITLE, detail, setting }),
    )
    await send()
    const text = await within(drawer).findByText(lead + detail)
    assert.equal(field(key).getAttribute("aria-invalid"), "true")
    assert.equal(field(key).getAttribute("aria-describedby")?.split(" ").includes(text.id), true)
    await waitFor(() => assert.equal(document.activeElement?.id, field(key).id))
    assert.equal(document.getElementById("add-zone-problem") === null, true)
  })
}

test("a number of members that is no whole number sends nothing, says so under its field and takes the focus", async () => {
  const { user, drawer, field, send, posts } = await openForm(() => json({ command: "a", revision: 9, warnings: [] }))
  await user.type(field(MOST), "ten")
  await send()
  await within(drawer).findByText(words("zones.newSecondaryCatalog.maxMembersNumber"))
  await waitFor(() => assert.equal(document.activeElement?.id, field(MOST).id))
  assert.equal(posts().length, 0)
  // Another kind does not read the field.
  await user.click(within(drawer).getByText(words("zones.kindWord.catalog")))
  await send()
  await waitFor(() => assert.equal(posts().length, 1))
})
