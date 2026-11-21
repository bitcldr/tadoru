// The settings form of features/settings/form.tsx, on the DNS page (docs/04-server/01-forms.md).
// The focus: a refusal of a field opens the tab of the field and gives it the focus, a merge gives
// the focus to the first choice of its first conflict, and a later click on another tab stays there.
// The rule of the target is focusTarget of features/settings/focus.ts, with its own tests. These
// tests hold the one effect of the form that runs it: the tab, the focus, and the ask that took the
// focus last. Then the picker of the public forwarders, which no probe of the OpenAPI document holds
// back (ADR-089).
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { SettingsForm } from "@/features/settings/form"

import { english, json, problem, serverTag } from "../../helpers.ts"
import {
  callsTo,
  DOCUMENT_READS,
  DOCUMENT_WORDS,
  type DocumentRead,
  documentAnswer,
  documentSettled,
  renderPage,
  serve,
} from "../../render-page.tsx"

// Each assert compares a text, never an element (06-typescript-style.md, "Tests").

const words = (key: string) => String(english(key))
const label = (key: string) => words(`settingsFields.server.${key}.label`)
const tabName = (id: string) => words(`settingsTabs.server.${id}`)

// server.toml as the server holds it. GET /api/server gives the settings with the tag of the
// revision. PATCH /api/server gives `refusal` where a test sets one. POST /api/server/check finds
// nothing wrong. The document is the fixture, unless a test asks for a read that failed.
function playServer(start: Record<string, unknown>, document: DocumentRead = "loaded") {
  const server = { settings: start, revision: 41, refusal: null as Response | null }
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer(document)
    if (path === "/api/server" && request.method === "GET") {
      return json(server.settings, 200, { etag: serverTag(server.revision) })
    }
    if (path === "/api/server" && request.method === "PATCH" && server.refusal !== null) return server.refusal
    if (path === "/api/server/check") {
      return json({ results_owed: false, revision: server.revision, unchanged: false, waits_for_restart: [] })
    }
    return undefined
  })
  return { server, calls }
}

// The DNS settings page, as the route /settings/dns/ draws it, after its first read and the read of
// the document.
async function opened(start: Record<string, unknown>, document: DocumentRead = "loaded") {
  const played = playServer(start, document)
  const { queryClient, router } = renderPage(() => <SettingsForm file="server" />, {
    route: "settings/dns",
    at: "/settings/dns/",
  })
  await documentSettled(queryClient, document)
  await screen.findByRole("textbox", { name: label("max_retries") })
  return { ...played, router }
}

// The input of a setting. Its name is the label, and a mark such as ", Changed" after it.
const input = (key: string) =>
  screen.getByRole("textbox", { name: (name) => name === label(key) || name.startsWith(`${label(key)} ,`) })
const activeTab = () => screen.getByRole("tab", { selected: true }).textContent

// An edit of the shortest time of the cache, on the tab "Cache and DNSSEC". Then the user goes back
// to the first tab.
async function editOnCacheTab(user: ReturnType<typeof userEvent.setup>) {
  await user.click(screen.getByRole("tab", { name: tabName("cacheAndDnssec") }))
  await screen.findByRole("textbox", { name: label("minimum_ttl") })
  await user.clear(input("minimum_ttl"))
  await user.type(input("minimum_ttl"), "60")
  await user.click(screen.getByRole("tab", { name: tabName("resolving") }))
  assert.equal(activeTab(), tabName("resolving"))
}

// A save that the server refuses for the shortest time of the cache, sent from the first tab.
async function refusedSave(user: ReturnType<typeof userEvent.setup>, played: ReturnType<typeof playServer>) {
  played.server.refusal = problem(422, {
    type: "urn:tadoru:problem:invalid-setting",
    title: "Invalid setting",
    detail: "minimum_ttl must not be more than maximum_ttl",
    setting: "minimum_ttl",
  })
  await user.click(screen.getByRole("button", { name: words("settings.review") }))
  await user.click(await screen.findByRole("button", { name: words("settings.save") }))
  await waitFor(() => assert.equal(callsTo(played.calls, "PATCH", "/api/server").length, 1))
}

test("a refusal of a field on another tab opens that tab and gives the field the focus", async () => {
  const user = userEvent.setup()
  const played = await opened({ max_retries: 2, minimum_ttl: 0 })
  await editOnCacheTab(user)
  await refusedSave(user, played)
  await waitFor(() => assert.equal(activeTab(), tabName("cacheAndDnssec")))
  await waitFor(() => assert.equal(document.activeElement === input("minimum_ttl"), true, "the field has no focus"))
})

test("a merge opens the tab of its first conflict and gives the focus to its first choice", async () => {
  const user = userEvent.setup()
  const played = await opened({ max_retries: 2, minimum_ttl: 0, retention_days: 7 })
  await editOnCacheTab(user)
  await user.click(screen.getByRole("tab", { name: tabName("privacy") }))
  await user.clear(await screen.findByRole("textbox", { name: label("retention_days") }))
  await user.type(input("retention_days"), "30")
  await user.click(screen.getByRole("tab", { name: tabName("resolving") }))
  // A newer revision changed both settings to other values.
  played.server.settings = { max_retries: 2, minimum_ttl: 30, retention_days: 14 }
  played.server.revision = 42
  await user.click(screen.getByRole("button", { name: words("settings.readAgain") }))
  await waitFor(() => assert.equal(callsTo(played.calls, "GET", "/api/server").length, 2))
  await waitFor(() => assert.equal(activeTab(), tabName("cacheAndDnssec")))
  const choices = within(screen.getByRole("radiogroup", { name: label("minimum_ttl") })).getAllByRole("radio")
  assert.equal(choices.length, 2)
  await waitFor(() => assert.equal(document.activeElement === choices[0], true, "the first choice has no focus"))
  assert.equal(document.activeElement?.closest("label")?.textContent?.startsWith(words("settings.yourValue")), true)
})

test("after the focus, a click on another tab stays on that tab", async () => {
  const user = userEvent.setup()
  const played = await opened({ max_retries: 2, minimum_ttl: 0 })
  await editOnCacheTab(user)
  await refusedSave(user, played)
  await waitFor(() => assert.equal(document.activeElement === input("minimum_ttl"), true, "the field has no focus"))
  await user.click(screen.getByRole("tab", { name: tabName("resolving") }))
  await waitFor(() => assert.equal(activeTab(), tabName("resolving")))
  // An edit on the tab renders the form again.
  await user.clear(input("max_retries"))
  await user.type(input("max_retries"), "5")
  assert.equal((input("max_retries") as HTMLInputElement).value, "5")
  // The address and the tab still name "Resolving" once the router has no move left to run.
  const { router } = played
  await waitFor(() => assert.equal(router.state.status, "idle"))
  assert.equal(router.state.location.searchStr, "?tab=resolving")
  assert.equal(activeTab(), tabName("resolving"))
})

// The row of a setting, named by its label and the marks after it.
const row = (key: string) =>
  screen.getByRole("group", { name: (name) => name === label(key) || name.startsWith(`${label(key)} ,`) })

for (const document of DOCUMENT_READS) {
  test(`"Add a public forwarder" shows under Forwarders, ${DOCUMENT_WORDS[document]}`, async () => {
    await opened({ resolution: "forward", forwarders: ["192.0.2.53"] }, document)
    // A document that failed gives the form no rules, and the line says so once the form has the
    // outcome of the read.
    await waitFor(() => assert.equal(screen.queryByText(words("settings.noRules")) !== null, document === "failed"))
    assert.equal(activeTab(), tabName("resolving"))
    const picker = within(row("forwarders")).queryAllByRole("button", { name: words("settings.catalog.open") })
    assert.equal(picker.length, 1)
  })
}
