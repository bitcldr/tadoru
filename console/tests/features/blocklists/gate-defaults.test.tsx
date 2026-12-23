// The defaults of the empty checks in the form of a source, on the blocklists page
// (features/blocklists/page.tsx and source-dialog.tsx). They come from the read of blocking.toml:
// the number of the file, then the number of gate_defaults for the kind of the source. Each assert
// compares a text or a number, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { Blocklists } from "@/features/blocklists/page"
import { GATES } from "@/features/blocklists/sources"

import { english, json, serverTag } from "../../helpers.ts"
import { callsTo, documentAnswer, renderPage, serve } from "../../render-page.tsx"

const words = (key: string) => String(english(key))
const URL_GATES = {
  max_source_bytes: 67108864,
  max_invalid_percent: 21,
  min_rules: 101,
  min_share_percent: 51,
  max_compiled_bytes: 268435456,
  max_count_drift_percent: 6,
}
const gate_defaults = { url: URL_GATES, path: { ...URL_GATES, min_rules: 1 } }
const defaultLine = (value: number) => words("settings.limits.fallback").replace("{{value}}", String(value))
const fileLine = (value: number) => words("blocklists.dialog.gateFromFile").replace("{{value}}", String(value))

const KNOWN = {
  id: "fixes",
  title: "Fixes",
  publisher: "Example",
  url: "https://example.org/fixes.txt",
  homepage: "https://example.org/",
  license: "MIT",
  topic: "fixes",
  action: "allow",
  format: "abp",
  subtree: false,
  names: 10,
  as_of: "2026-09-15",
}

// The page over this read of blocking.toml.
function page(read: Record<string, unknown>) {
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/blocking" && request.method === "GET") {
      return json({ enabled: true, source: [], ...read }, 200, { etag: serverTag(5) })
    }
    if (path === "/api/blocking" && request.method === "PATCH") return json({ revision: 6 })
    if (path === "/api/blocking/check") {
      return json({ results_owed: false, revision: 5, unchanged: false, waits_for_restart: [] })
    }
    if (path === "/api/blocking/sources") return json([])
    if (path === "/api/blocking/catalog") return json([KNOWN])
    return undefined
  })
  renderPage(Blocklists, { route: "blocklists", at: "/blocklists/" })
  return calls
}

// The form of "Add a list" over this read of blocking.toml, with its checks open.
async function form(user: ReturnType<typeof userEvent.setup>, read: Record<string, unknown>) {
  const calls = page(read)
  await user.click(await screen.findByRole("button", { name: words("blocklists.add") }))
  const drawer = await screen.findByRole("dialog", { name: words("blocklists.dialog.newTitle") })
  await user.click(within(drawer).getByText(words("blocklists.dialog.checks")))
  return { drawer, calls }
}

// The input of a check, and its last line of description.
const input = (drawer: HTMLElement, gate: string) =>
  within(drawer).getByRole("textbox", { name: words(`blocklists.dialog.gate.${gate}`) }) as HTMLInputElement
const line = (drawer: HTMLElement, gate: string) => {
  const ids = (input(drawer, gate).getAttribute("aria-describedby") ?? "").split(" ")
  return document.getElementById(ids.at(-1) ?? "")?.textContent
}

test("each empty check shows the default of a list at a web address, and of a file after the place changes", async () => {
  const user = userEvent.setup()
  const { drawer } = await form(user, { gate_defaults })
  for (const gate of GATES) {
    assert.equal(input(drawer, gate).value, "", gate)
    assert.equal(line(drawer, gate), defaultLine(gate_defaults.url[gate]), gate)
  }
  await user.click(within(drawer).getByRole("combobox", { name: words("blocklists.dialog.where") }))
  await user.click(await screen.findByRole("option", { name: words("blocklists.dialog.path") }))
  await waitFor(() => assert.equal(line(drawer, "min_rules"), defaultLine(1)))
  assert.equal(line(drawer, "max_invalid_percent"), defaultLine(21))
})

test("a number of blocking.toml is the default of an empty check, for a file too", async () => {
  const user = userEvent.setup()
  const { drawer } = await form(user, { gate_defaults, min_rules: 40 })
  assert.equal(line(drawer, "min_rules"), fileLine(40))
  assert.equal(line(drawer, "min_share_percent"), defaultLine(51))
  await user.click(within(drawer).getByRole("combobox", { name: words("blocklists.dialog.where") }))
  await user.click(await screen.findByRole("option", { name: words("blocklists.dialog.path") }))
  await screen.findByRole("textbox", { name: words("blocklists.dialog.pathLabel") })
  assert.equal(line(drawer, "min_rules"), fileLine(40))
})

test("a server that reports no defaults shows the help alone", async () => {
  const user = userEvent.setup()
  const { drawer } = await form(user, {})
  assert.equal(line(drawer, "min_rules"), words("blocklists.dialog.help.min_rules"))
})

test("a save of a new list sends neither an empty check nor the defaults of the server", async () => {
  const user = userEvent.setup()
  const { drawer, calls } = await form(user, { gate_defaults })
  await user.type(within(drawer).getByRole("textbox", { name: words("blocklists.dialog.id") }), "ads")
  await user.type(
    within(drawer).getByRole("textbox", { name: words("blocklists.dialog.urlLabel") }),
    "https://lists.example/ads.txt",
  )
  await user.click(within(drawer).getByRole("button", { name: words("settings.table.done") }))
  await user.click(await screen.findByRole("button", { name: words("settings.review") }))
  await user.click(await screen.findByRole("button", { name: words("settings.save") }))
  await waitFor(() => assert.equal(callsTo(calls, "PATCH", "/api/blocking").length, 1))
  assert.deepEqual(JSON.parse(String(callsTo(calls, "PATCH", "/api/blocking")[0]?.init.body)), {
    source: [{ id: "ads", url: "https://lists.example/ads.txt" }],
  })
})

test("the form of a known list shows the defaults of a list at a web address", async () => {
  const user = userEvent.setup()
  // With a list on the page, "Add a known list" stands in the header alone.
  page({ gate_defaults, source: [{ id: "ads", url: "https://lists.example/ads.txt" }] })
  await user.click(await screen.findByRole("button", { name: words("blocklists.known.open") }))
  await user.click(await screen.findByRole("radio", { name: /Fixes/ }))
  await user.click(screen.getByRole("button", { name: words("blocklists.known.use") }))
  const drawer = await screen.findByRole("dialog", { name: words("blocklists.dialog.newTitle") })
  await user.click(within(drawer).getByText(words("blocklists.dialog.checks")))
  assert.equal(line(drawer, "min_rules"), defaultLine(101))
})
