// "Edit" of the panel "Dynamic updates" on the page of a primary zone, rendered: the save, the dry run
// of its review, and who gets no "Edit". Each assert compares a text, a number or a boolean, never an
// element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test, vi } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"
import * as session from "@/lib/session/store"

import { type Call, english, headersOf, json, problem } from "../../../helpers.ts"
import { callsTo, documentAnswer, documentSettled, renderPage, serve } from "../../../render-page.tsx"

const words = (key: string, values: Record<string, string> = {}) =>
  Object.entries(values).reduce((text, [name, value]) => text.replaceAll(`{{${name}}}`, value), String(english(key)))
const update = (key: string, values?: Record<string, string>) => words(`zones.updates.${key}`, values)

const LAPTOPS = { from: ["10.0.0.0/8"], names: ["*.dhcp.home.arpa"], types: ["A"] }
const SIGNED = { key: ["admin"], names: ["www.home.arpa"], types: ["A", "TXT"] }
const ZONE = { id: "home", name: "home.arpa.", kind: "primary", state: "dynamic", enabled: true, serial: 7 }
const ADDED = "c.home.arpa"
const PASSES = words("settings.check.accepted_one")

const ACCEPTED = { results_owed: false, revision: 7, unchanged: false, waits_for_restart: [], warnings: [] }
const accepted = (extra: object = {}) => json({ ...ACCEPTED, ...extra })
const refusal = (setting: string, detail: string) =>
  problem(422, { type: "/problems/invalid-configuration", title: "Invalid", detail, setting })
const stale = () =>
  problem(409, { type: "/problems/stale-revision", title: "Stale revision", detail: "moved", current_revision: 9 })

type Server = {
  revision: number
  update: unknown
  check: (count: number) => Response | Promise<Response>
  save: (count: number) => Response
}

const sentOf = (call: Call) => ({
  body: JSON.parse(String(call.init.body)) as unknown,
  tag: headersOf(call).get("if-match"),
  key: headersOf(call).get("idempotency-key"),
})

// The page of the zone, where a test can change what the server holds between two reads.
async function page(parts: Partial<Server> = {}, more: object = {}) {
  const server: Server = {
    revision: 7,
    update: { allow: [LAPTOPS, SIGNED], aging: null },
    check: () => accepted(),
    save: () => json({ command: "api:8", revision: 8, warnings: [] }),
    ...parts,
  }
  let checks = 0
  let saves = 0
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" })
    if (path === "/api/zones/home/check") return server.check((checks += 1))
    if (path !== "/api/zones/home") return undefined
    if (request.method === "PATCH") return server.save((saves += 1))
    return json({ ...ZONE, ...more, update: server.update }, 200, { etag: `"${server.revision}.zone"` })
  })
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
  await documentSettled(queryClient, "loaded")
  const section = (await screen.findByRole("heading", { name: update("title") })).closest("section")
  assert.ok(section !== null)
  const sent = (method: string, path: string) => callsTo(calls, method, path).map(sentOf)
  return {
    server,
    section,
    user: userEvent.setup(),
    refresh: () => queryClient.invalidateQueries(),
    reads: () => callsTo(calls, "GET", "/api/zones/home").length,
    checks: () => sent("POST", "/api/zones/home/check"),
    saves: () => sent("PATCH", "/api/zones/home"),
  }
}

// The drawer of "Edit". `review` adds one name to rule 1, then opens the review.
async function drawerOf(shown: Awaited<ReturnType<typeof page>>) {
  const { user, section } = shown
  await user.click(within(section).getByRole("button", { name: words("zones.edit.edit") }))
  const drawer = await screen.findByRole("dialog", { name: update("editTitle", { name: "home.arpa" }) })
  const press = (key: string) => user.click(within(drawer).getByRole("button", { name: words(key) }))
  const names = () =>
    within(within(drawer).getByRole("group", { name: update("rule", { number: "1" }) })).getByRole("textbox", {
      name: update("names"),
    })
  return {
    drawer,
    press,
    review: async (name = ADDED) => {
      await user.type(names(), `{Enter}${name}`)
      await press("zones.transfers.review")
    },
    shows: (text: string) => drawer.textContent?.includes(text) ?? false,
    saveIsOff: () =>
      within(drawer)
        .getByRole("button", { name: words("settings.save") })
        .hasAttribute("disabled"),
  }
}

const BODY = { "update.allow": [{ ...LAPTOPS, names: ["*.dhcp.home.arpa", ADDED] }, SIGNED] }

test("the check of the review sends the body, the tag and the key that the save then sends", async () => {
  const shown = await page()
  const { drawer, review, press } = await drawerOf(shown)
  await review()
  await within(drawer).findByText(PASSES)
  assert.equal(shown.saves().length, 0)
  await press("settings.save")
  await waitFor(() => assert.equal(shown.saves().length, 1))
  const [save] = shown.saves()
  assert.deepEqual(save?.body, BODY)
  assert.equal(save?.tag, '"7.zone"')
  assert.ok(save?.key)
  assert.deepEqual(shown.checks(), [save])
  await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
  assert.equal(screen.getAllByText(update("saved", { name: "home.arpa", revision: "8" })).length >= 1, true)
})

test("a refusal of the check goes to its field at once, and no save can go before the next review", async () => {
  const detail = "is no name of this zone"
  const shown = await page({ check: () => refusal("update.allow[0].names[1]", detail) })
  const { drawer, review } = await drawerOf(shown)
  await review()
  await within(drawer).findByText(detail)
  assert.equal(document.activeElement?.closest("[data-slot=field]")?.textContent?.includes(detail), true)
  assert.equal(within(drawer).queryAllByRole("button", { name: words("settings.save") }).length, 0)
  assert.equal(shown.saves().length, 0)
})

test("a refusal of a time of the aging goes to its field, and one with no place shows above the list", async () => {
  const detail = "is no time"
  const setting = (count: number) => (count === 1 ? "update.aging.refresh_interval" : "update")
  const shown = await page({ check: (count) => refusal(setting(count), detail) })
  const { drawer, press, saveIsOff } = await drawerOf(shown)
  await shown.user.click(within(drawer).getByRole("switch", { name: update("agingField") }))
  await press("zones.transfers.review")
  await within(drawer).findByText(detail)
  assert.equal(document.activeElement === within(drawer).getByRole("textbox", { name: update("refresh") }), true)
  await press("zones.transfers.review")
  const alert = await within(drawer).findByRole("alert")
  assert.equal(alert.textContent?.includes(detail), true)
  assert.equal(saveIsOff(), false)
})

test("Save changes waits for the answer of the check", async () => {
  const held = Promise.withResolvers<Response>()
  const shown = await page({ check: () => held.promise })
  const { drawer, review, press, saveIsOff } = await drawerOf(shown)
  await review()
  await within(drawer).findByText(words("settings.check.checking_one"))
  assert.equal(saveIsOff(), true)
  await press("settings.save")
  assert.equal(shown.saves().length, 0)
  held.resolve(accepted())
  await within(drawer).findByText(PASSES)
  assert.equal(saveIsOff(), false)
})

// A page whose zone freezes at the call of `freeze`. A freeze makes no revision, so the tag stays.
async function pageThatFreezes() {
  const more = { state: "dynamic" }
  const shown = await page({}, more)
  const freeze = () => {
    more.state = "frozen"
    return problem(409, { type: "/problems/zone-frozen", title: "Zone frozen", detail: "thaw it first" })
  }
  return { shown, freeze }
}

const namesOf = (drawer: HTMLElement) =>
  within(drawer)
    .getAllByRole<HTMLTextAreaElement>("textbox", { name: update("names") })
    .map((box) => box.value)

test("a check that meets a frozen zone reads it again, and the drawer keeps the text and takes no save", async () => {
  const { shown, freeze } = await pageThatFreezes()
  shown.server.check = freeze
  const { drawer, review, press, saveIsOff } = await drawerOf(shown)
  await review()
  await within(drawer).findByText(words("zones.thawFirst"))
  assert.equal(saveIsOff(), true)
  await press("settings.save")
  assert.equal(shown.saves().length, 0)
  await press("feedback.back")
  assert.equal(namesOf(drawer)[0], `*.dhcp.home.arpa\n${ADDED}`)
})

test("a save that meets a frozen zone keeps the drawer with the text, and the line says to thaw it", async () => {
  const { shown, freeze } = await pageThatFreezes()
  shown.server.save = freeze
  const { drawer, review, press, shows } = await drawerOf(shown)
  await review()
  await within(drawer).findByText(PASSES)
  await press("settings.save")
  await within(drawer).findByText(words("zones.thawFirst"))
  await waitFor(() => assert.equal(namesOf(drawer)[0], `*.dhcp.home.arpa\n${ADDED}`))
  assert.equal(screen.queryAllByRole("dialog").length, 1)
  assert.equal(document.activeElement?.textContent, words("zones.thawFirst"))
  // The line alone says it, so nothing is left to say so after a thaw.
  assert.equal(shows("thaw it first"), false)
  const button = within(drawer).getByRole("button", { name: words("zones.transfers.review") })
  assert.equal(button.hasAttribute("disabled"), true)
  assert.equal(shown.saves().length, 1)
})

test("a check that failed shows its words and never that the change passes, and the save stays on", async () => {
  const detail = "This credential sent too many changes"
  const shown = await page({ check: () => problem(429, { type: "/problems/rate-limited", title: "Limited", detail }) })
  const { drawer, review, shows, saveIsOff } = await drawerOf(shown)
  await review()
  const alert = await within(drawer).findByRole("alert")
  assert.equal(alert.textContent?.includes(detail), true)
  assert.equal(shows(PASSES), false)
  assert.equal(saveIsOff(), false)
})

test("a late answer for an older body never shows", async () => {
  const late = Promise.withResolvers<Response>()
  const shown = await page({ check: (count) => (count === 1 ? late.promise : accepted()) })
  const { drawer, review, press, shows } = await drawerOf(shown)
  await review()
  await within(drawer).findByText(words("settings.check.checking_one"))
  await press("feedback.back")
  await review("d.home.arpa")
  await within(drawer).findByText(PASSES)
  late.resolve(refusal("update.allow[0].names[1]", "the late words"))
  await new Promise((resolve) => setTimeout(resolve, 20))
  assert.equal(shows("the late words"), false)
  assert.equal(shows(PASSES), true)
})

test("a late 409 for the older tag leaves the review and its newer check alone", async () => {
  // The end of the effect stops no request here, so only the request itself says that the answer is old.
  const abort = vi.spyOn(AbortController.prototype, "abort").mockImplementation(() => undefined)
  try {
    const [older, newer] = [Promise.withResolvers<Response>(), Promise.withResolvers<Response>()]
    const shown = await page({ check: (count) => (count === 1 ? older : newer).promise })
    const { drawer, review, saveIsOff } = await drawerOf(shown)
    await review()
    await waitFor(() => assert.equal(shown.checks().length, 1))
    // A change of something else moves the tag, and the rules stay as they are.
    shown.server.revision = 8
    await shown.refresh()
    await waitFor(() => assert.equal(shown.checks().length, 2))
    const reads = shown.reads()
    older.resolve(stale())
    await new Promise((resolve) => setTimeout(resolve, 30))
    assert.equal(saveIsOff(), true)
    assert.equal(within(drawer).getAllByText(words("settings.check.checking_one")).length, 1)
    assert.equal(shown.reads(), reads)
    newer.resolve(accepted())
    await within(drawer).findByText(PASSES)
    assert.equal(saveIsOff(), false)
  } finally {
    abort.mockRestore()
  }
})

test("a key that the server does not hold gives a warning below the rules", async () => {
  const detail = "zone home names the key laptop, and this server holds no such key"
  const warnings = [{ file: "zones/home/zone.toml", code: "update_key_missing", detail }]
  const shown = await page({ check: () => accepted({ warnings }) })
  const { drawer, review } = await drawerOf(shown)
  await review()
  await within(drawer).findByText(words("settings.check.warns_one", { "count, number": "1" }))
  const list = within(drawer).getByRole("heading", { name: words("settings.check.warnings") }).parentElement
  assert.equal(list?.textContent?.includes(detail), true)
})

test("a check that meets other rules takes the review away, and no save can go", async () => {
  const shown = await page()
  shown.server.check = () => {
    Object.assign(shown.server, { revision: 9, update: { allow: [SIGNED], aging: null } })
    return stale()
  }
  const { drawer, review } = await drawerOf(shown)
  await review()
  await within(drawer).findByText(update("moved"))
  assert.equal(within(drawer).queryAllByRole("button", { name: words("settings.save") }).length, 0)
  assert.equal(within(drawer).getAllByRole("button", { name: update("startAgain") }).length, 1)
  assert.equal(shown.saves().length, 0)
})

test("a check after a change of another setting brings the form back with a line, and the next one has the new tag", async () => {
  const shown = await page()
  shown.server.check = (count) => {
    if (count > 1) return accepted()
    shown.server.revision = 9
    return stale()
  }
  const { drawer, review, press } = await drawerOf(shown)
  await review()
  await within(drawer).findByText(words("zones.transfers.moved", { revision: "9" }))
  await press("zones.transfers.review")
  await within(drawer).findByText(PASSES)
  assert.deepEqual(
    shown.checks().map(({ body, tag }) => [body, tag]),
    [
      [BODY, '"7.zone"'],
      [BODY, '"9.zone"'],
    ],
  )
})

test("after an unknown outcome, the check sends the request of the save again, and its 409 stops the save", async () => {
  const shown = await page()
  shown.server.save = () => {
    Object.assign(shown.server, { revision: 9, update: { allow: [SIGNED], aging: null } })
    shown.server.check = stale
    return problem(409, { type: "/problems/unfinished", title: "Not settled" })
  }
  const { drawer, review, press } = await drawerOf(shown)
  await review()
  await within(drawer).findByText(PASSES)
  await press("settings.save")
  await within(drawer).findByText(update("moved"))
  const [save] = shown.saves()
  assert.equal(save?.tag, '"7.zone"')
  assert.deepEqual(shown.checks(), [save, save])
  assert.equal(within(drawer).queryAllByRole("button", { name: words("settings.save") }).length, 0)
})

test("the same change in a drawer that opens again over a later read is a new save", async () => {
  const shown = await page()
  shown.server.save = (count) => {
    if (count > 1) return json({ command: "api:10", revision: 10, warnings: [] })
    shown.server.revision = 9
    return problem(409, { type: "/problems/unfinished", title: "Not settled" })
  }
  const { drawer, review, press } = await drawerOf(shown)
  await review()
  await within(drawer).findByText(PASSES)
  await press("settings.save")
  await within(drawer).findByText(words("zones.edit.unknown"))
  await waitFor(() => assert.equal(shown.reads() >= 2, true))
  await shown.user.keyboard("{Escape}{Escape}")
  await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
  const again = await drawerOf(shown)
  await again.review()
  await within(again.drawer).findByText(PASSES)
  await again.press("settings.save")
  await waitFor(() => assert.equal(shown.saves().length, 2))
  const [first, second] = shown.saves()
  assert.deepEqual(second?.body, first?.body)
  assert.equal(second?.tag, '"9.zone"')
  assert.notEqual(second?.key, first?.key)
})

const edits = (section: HTMLElement) =>
  within(section).queryAllByRole("button", { name: words("zones.edit.edit") }).length

test("a writer gets no Edit over rules that the console cannot read whole, and a line says why", async () => {
  for (const strange of [
    undefined,
    { allow: "all", aging: null },
    { allow: [LAPTOPS] },
    { allow: [LAPTOPS], aging: null, later: {} },
  ]) {
    const { section } = await page({ update: strange })
    assert.equal(edits(section), 0)
    assert.equal(within(section).getAllByText(update("noEdit")).length, 1)
    assert.equal(within(section).queryAllByText(update("noRule")).length, 0)
    document.body.replaceChildren()
  }
})

test("a frozen zone says Thaw the zone first in place of Edit, and a viewer gets neither", async () => {
  const frozen = await page({}, { state: "frozen" })
  assert.equal(edits(frozen.section), 0)
  assert.equal(within(frozen.section).getAllByText(words("zones.thawFirst")).length, 1)
  document.body.replaceChildren()
  const { section } = await page({ update: { allow: null, aging: null, later: {} } })
  session.set({ identity: { id: "2", user: "vic", role: "viewer" }, csrf: "token-2" })
  await waitFor(() => assert.equal(within(section).queryAllByText(update("noEdit")).length, 0))
  assert.equal(edits(section), 0)
})
