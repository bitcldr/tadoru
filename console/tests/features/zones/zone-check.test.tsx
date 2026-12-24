// The dry run in the reviews of the two drawers of zone.toml that have one, "Transfers and NOTIFY" and
// "Connection to the primaries", as the page of a zone draws them. Each assert compares a text, a
// number or a boolean, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"

import { type Call, english, headersOf, json, problem } from "../../helpers.ts"
import { callsTo, documentAnswer, documentSettled, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values: Record<string, string> = {}) =>
  Object.entries(values).reduce((text, [name, value]) => text.replaceAll(`{{${name}}}`, value), String(english(key)))

const HOME = {
  id: "home",
  name: "home.arpa.",
  kind: "primary",
  state: "dynamic",
  enabled: true,
  replication: { transfer: { allow: [{ from: ["192.0.2.53"], encrypted: false }] }, notify: ["192.0.2.53"] },
}
const COPY = {
  id: "home",
  name: "home.arpa.",
  kind: "secondary",
  enabled: true,
  state: "static",
  secondary: {
    primaries: ["tls://ns1.corp.example (10.0.0.53)"],
    primary_pins: null,
    primary_client_certificate: false,
    notify_from: null,
    update_forward: null,
    state: "unloaded",
  },
}

const ACCEPTED = { results_owed: false, revision: 7, unchanged: false, waits_for_restart: [], warnings: [] }
const accepted = (extra: object = {}) => json({ ...ACCEPTED, ...extra })
const refusal = (setting: string, detail: string) =>
  problem(422, { type: "/problems/invalid-configuration", title: "Invalid", detail, setting })

type Answers = {
  check: (count: number) => Response | Promise<Response>
  save?: (count: number) => Response
  // The number in the tag of each read of the zone.
  tag?: () => number
}

// The drawer of the panel with "Edit", over the page of the zone.
async function openDrawer(zone: object, { check, save, tag = () => 7 }: Answers) {
  let checks = 0
  let saves = 0
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/home/check") return check((checks += 1))
    if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" })
    if (path === "/api/server") return json({ zones: {} }, 200, { etag: '"7.server"' })
    if (path !== "/api/zones/home") return undefined
    if (request.method === "GET") return json(zone, 200, { etag: `"${tag()}.zone"` })
    return save?.((saves += 1)) ?? json({ command: "api:8", revision: 8, warnings: [] })
  })
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
  await documentSettled(queryClient, "loaded")
  const user = userEvent.setup()
  const [edit] = await screen.findAllByRole("button", { name: words("zones.edit.edit") })
  assert.ok(edit !== undefined)
  await user.click(edit)
  const drawer = await screen.findByRole("dialog")
  const press = (key: string) => user.click(within(drawer).getByRole("button", { name: words(key) }))
  const box = (key: string) => within(drawer).getByRole("textbox", { name: words(key) })
  // Types one more line in a field, then opens the review.
  const review = async (key: string, line: string) => {
    await user.type(box(key), `{Enter}${line}`)
    await press("zones.transfers.review")
  }
  const shows = (text: string) => drawer.textContent?.includes(text) ?? false
  const sent = (method: string, path: string) => callsTo(calls, method, path).map(sentOf)
  return {
    user,
    drawer,
    press,
    reads: () => callsTo(calls, "GET", "/api/zones/home").length,
    settled: () => waitFor(() => assert.equal(queryClient.isFetching(), 0)),
    review,
    shows,
    checks: () => sent("POST", "/api/zones/home/check"),
    saves: () => sent("PATCH", "/api/zones/home"),
  }
}

const saveIsOff = (drawer: HTMLElement) =>
  within(drawer)
    .getByRole("button", { name: words("settings.save") })
    .hasAttribute("disabled")

const sentOf = (call: Call) => ({
  body: JSON.parse(String(call.init.body)) as unknown,
  tag: headersOf(call).get("if-match"),
  key: headersOf(call).get("idempotency-key"),
})

const NETWORKS = "zones.transfers.networks"
const SERVERS = "zones.transfers.servers"
const PRIMARIES = "zones.stub.primaries"
const PINS = "zones.newSecondary.pins"
const PASSES = words("settings.check.accepted_one")

test("the check of the transfers sends the body, the tag and the key that the save then sends", async () => {
  const { drawer, review, press, checks, saves } = await openDrawer(HOME, { check: () => accepted() })
  await review(NETWORKS, "192.0.2.54")
  await within(drawer).findByText(PASSES)
  assert.equal(saves().length, 0)
  await press("settings.save")
  await waitFor(() => assert.equal(saves().length, 1))
  const [save] = saves()
  assert.deepEqual(save?.body, { "transfer.allow": [{ from: ["192.0.2.53", "192.0.2.54"] }] })
  assert.equal(save?.tag, '"7.zone"')
  assert.deepEqual(checks(), [save])
  // Neither the save nor the drawer that slides out asks again.
  await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
  assert.equal(checks().length, 1)
})

test("the check of the primaries sends the three settings that the save then sends", async () => {
  const { drawer, review, press, checks, saves } = await openDrawer(COPY, { check: () => accepted() })
  await review(PRIMARIES, "tls://ns2.corp.example (10.0.0.54)")
  await within(drawer).findByText(PASSES)
  await press("settings.save")
  await waitFor(() => assert.equal(saves().length, 1))
  const [save] = saves()
  assert.deepEqual(save?.body, {
    primaries: ["tls://ns1.corp.example (10.0.0.53)", "tls://ns2.corp.example (10.0.0.54)"],
    primary_pins: null,
    primary_client_certificate: false,
  })
  assert.deepEqual(checks(), [save])
})

test("a refusal of the check shows under its row of the review, and Back moves it under its field", async () => {
  const detail = "names a port that is not a number"
  const { drawer, review, press, saves } = await openDrawer(HOME, { check: () => refusal("notify[1]", detail) })
  await review(SERVERS, "192.0.2.54:x")
  await within(drawer).findByText(words("settings.check.refused_one"))
  const row = within(drawer)
    .getByRole("heading", { name: words("zones.transfers.notify") })
    .closest("li")
  assert.equal(row?.textContent?.includes(detail), true, "the words are not under the row")
  assert.equal(within(drawer).queryAllByRole("alert").length, 0, "the words show above the list too")
  // A refusal of the check never locks the save.
  assert.equal(saveIsOff(drawer), false)
  await press("feedback.back")
  assert.equal(document.activeElement?.id, "transfers-servers")
  assert.equal(document.activeElement?.closest("[data-slot=field]")?.textContent?.includes(detail), true)
  assert.equal(saves().length, 0)
})

test("a refusal of a pin by the check goes under the pins", async () => {
  const detail = "is not a pin"
  const { drawer, review, press } = await openDrawer(COPY, { check: () => refusal("primary_pins[0]", detail) })
  await review(PINS, "short")
  await within(drawer).findByText(words("settings.check.refused_one"))
  assert.equal(within(drawer).queryAllByRole("alert").length, 0)
  await press("feedback.back")
  assert.equal(document.activeElement?.id, "primary-check-pins")
  assert.equal(document.activeElement?.closest("[data-slot=field]")?.textContent?.includes(detail), true)
})

test("a refusal that names no value of the form shows above the list, and above the fields after Back", async () => {
  const detail = "The zone is frozen"
  const frozen = () => problem(409, { type: "/problems/zone-frozen", title: "Frozen", detail })
  const { drawer, review, press } = await openDrawer(HOME, { check: frozen })
  await review(SERVERS, "192.0.2.54")
  const above = await within(drawer).findByRole("alert")
  assert.equal(above.textContent?.includes(detail), true)
  await press("feedback.back")
  assert.equal(document.activeElement?.id, "transfers-problem")
})

test("a change of the draft cancels the check that runs, and its late answer never shows", async () => {
  const late = Promise.withResolvers<Response>()
  const signals: AbortSignal[] = []
  const send = { check: (count: number) => (count === 1 ? late.promise : accepted()) }
  const { drawer, review, press, shows, checks } = await openDrawer(HOME, send)
  const real = window.fetch
  window.fetch = (input, init) => {
    const request = input as Request
    if (request.url.endsWith("/check")) signals.push(request.signal)
    return real(input, init)
  }
  await review(SERVERS, "192.0.2.54")
  await within(drawer).findByText(words("settings.check.checking_one"))
  await press("feedback.back")
  await waitFor(() => assert.equal(signals[0]?.aborted, true))
  await review(SERVERS, "192.0.2.55")
  await within(drawer).findByText(PASSES)
  late.resolve(refusal("notify[1]", "the late words"))
  await new Promise((resolve) => setTimeout(resolve, 20))
  assert.equal(shows("the late words"), false)
  assert.equal(shows(PASSES), true)
  assert.deepEqual(
    checks().map(({ body }) => body),
    [{ notify: ["192.0.2.53", "192.0.2.54"] }, { notify: ["192.0.2.53", "192.0.2.54", "192.0.2.55"] }],
  )
  assert.notEqual(checks()[0]?.key, checks()[1]?.key)
})

for (const [who, zone, field, line] of [
  ["the transfers", HOME, SERVERS, "192.0.2.54"],
  ["the primaries", COPY, PRIMARIES, "tls://ns2.corp.example (10.0.0.54)"],
] as const) {
  test(`a check of ${who} after another change does what its save does, and the next one has the new tag`, async () => {
    let revision = 7
    const stale = { type: "/problems/stale-revision", title: "Stale revision", detail: "moved", current_revision: 9 }
    const check = (count: number) => {
      if (count > 1) return accepted()
      revision = 9
      return problem(409, stale)
    }
    const { drawer, review, press, shows, checks } = await openDrawer(zone, { check, tag: () => revision })
    await review(field, line)
    await within(drawer).findByText(words("zones.transfers.moved", { revision: "9" }))
    assert.equal(shows(words("settings.check.refused_one")), false)
    assert.equal(
      within(drawer)
        .getByRole("textbox", { name: words(field) })
        .textContent?.includes(line),
      true,
    )
    await press("zones.transfers.review")
    await within(drawer).findByText(PASSES)
    assert.deepEqual(
      checks().map(({ tag }) => tag),
      ['"7.zone"', '"9.zone"'],
    )
  })
}

test("the review counts the warnings of the zone and lists them below the changes, and still saves", async () => {
  const warnings = [
    { file: "zones/home/zone.toml", code: "transfer_whole_family", detail: "the rules hold every address" },
    { file: "node.toml", code: "exposure_private_range", detail: "of the node" },
    { file: "server.toml", code: "more", detail: "Fix the ones above first" },
  ]
  const { drawer, review, press, shows, saves } = await openDrawer(HOME, { check: () => accepted({ warnings }) })
  await review(NETWORKS, "0.0.0.0/0")
  await within(drawer).findByText(words("settings.check.warns_one", { "count, number": "1" }))
  assert.equal(within(drawer).getByRole("status").textContent?.includes("every address"), false)
  const list = within(drawer).getByRole("heading", { name: words("settings.check.warnings") }).parentElement
  assert.equal(list?.textContent?.includes("the rules hold every address."), true)
  assert.equal(list?.textContent?.endsWith(words("settings.check.warningsCut")), true)
  assert.equal(shows("of the node"), false)
  await press("settings.save")
  await waitFor(() => assert.equal(saves().length, 1))
})

test("the review of the primaries of a catalog says that no key signs a copy that goes plain", async () => {
  const warnings = [{ file: "zones/home/zone.toml", code: "catalog_unsigned", detail: "names no primary_key" }]
  const catalog = { ...COPY, kind: "secondary_catalog" }
  const { user, drawer, press, shows } = await openDrawer(catalog, { check: () => accepted({ warnings }) })
  const box = within(drawer).getByRole("textbox", { name: words(PRIMARIES) })
  await user.clear(box)
  await user.type(box, "10.0.0.54")
  await press("zones.transfers.review")
  await within(drawer).findByText(words("settings.check.warns_one", { "count, number": "1" }))
  const list = within(drawer).getByRole("heading", { name: words("settings.check.warnings") }).parentElement
  assert.equal(list?.textContent?.includes(words("zones.addWarnings.catalogUnsigned")), true)
  assert.equal(shows("names no primary_key"), false)
})

test("a check that the server did not finish says so with the cause, and the save stays on", async () => {
  const detail = "Too many changes wait. Send it again in a moment"
  const busy = () => problem(503, { type: "/problems/too-many-changes", title: "Too many changes wait", detail })
  const { drawer, review } = await openDrawer(HOME, { check: busy })
  await review(SERVERS, "192.0.2.54")
  await within(drawer).findByText(words("settings.check.unsettled"))
  const status = within(drawer).getByRole("status").textContent
  assert.equal(status?.includes(words("settings.check.unsettled")), true)
  assert.equal(status?.includes(detail), true, "the cause is not in the status region")
  assert.equal(within(drawer).queryAllByRole("alert").length, 0)
  assert.equal(saveIsOff(drawer), false)
})

test("a check that failed shows the words of the server and no answer, and the save stays on", async () => {
  const detail = "This credential sent too many changes"
  const limited = () => problem(429, { type: "/problems/rate-limited", title: "Too many requests", detail })
  const { drawer, review, shows } = await openDrawer(HOME, { check: limited })
  await review(SERVERS, "192.0.2.54")
  const alert = await within(drawer).findByRole("alert")
  assert.equal(alert.textContent?.includes(detail), true)
  assert.equal(shows(PASSES), false)
  assert.equal(within(drawer).queryAllByRole("status").length, 0)
  assert.equal(saveIsOff(drawer), false)
})

test("after a save with an unknown outcome, the check asks under the key of that save", async () => {
  const save = () => problem(409, { type: "/problems/unfinished", title: "Not settled" })
  const landed = { unchanged: true, command: "api:8", revision: 8 }
  const check = (count: number) => (count === 1 ? accepted() : accepted(landed))
  const { drawer, review, press, checks, saves } = await openDrawer(HOME, { check, save })
  await review(SERVERS, "192.0.2.54")
  await within(drawer).findByText(PASSES)
  await press("settings.save")
  await within(drawer).findByText(words("zones.edit.unknown"))
  await within(drawer).findByText(words("settings.check.already", { revision: "8" }))
  assert.deepEqual(
    checks().map(({ key }) => key),
    [saves()[0]?.key, saves()[0]?.key],
  )
})

test("over a later read, the check and the save of a form that opens again have a key of their own", async () => {
  let revision = 7
  const save = (count: number) => {
    if (count > 1) return json({ command: "api:10", revision: 10, warnings: [] })
    revision = 9
    return problem(409, { type: "/problems/unfinished", title: "Not settled" })
  }
  const page = await openDrawer(HOME, { check: () => accepted(), save, tag: () => revision })
  await page.review(SERVERS, "192.0.2.54")
  await within(page.drawer).findByText(PASSES)
  await page.press("settings.save")
  await within(page.drawer).findByText(words("zones.edit.unknown"))
  await waitFor(() => assert.ok(page.reads() >= 2))
  await page.user.keyboard("{Escape}{Escape}")
  await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
  const [edit] = screen.getAllByRole("button", { name: words("zones.edit.edit") })
  assert.ok(edit !== undefined)
  await page.settled()
  await page.user.click(edit)
  const again = within(await screen.findByRole("dialog"))
  await page.user.type(again.getByRole("textbox", { name: words(SERVERS) }), "{Enter}192.0.2.54")
  await page.user.click(again.getByRole("button", { name: words("zones.transfers.review") }))
  await again.findByText(PASSES)
  await page.user.click(again.getByRole("button", { name: words("settings.save") }))
  await waitFor(() => assert.equal(page.saves().length, 2))
  const [first, second] = page.saves()
  assert.equal(second?.tag, '"9.zone"')
  assert.notEqual(second?.key, first?.key)
  assert.deepEqual(page.checks().at(-1), second)
})

test("a server with no check gives a review with no line about one", async () => {
  const { drawer, review, press, checks, saves } = await openDrawer(HOME, { check: () => problem(404, {}) })
  await review(SERVERS, "192.0.2.54")
  await waitFor(() => assert.equal(checks().length, 1))
  await waitFor(() => assert.equal(within(drawer).queryAllByRole("status").length, 0))
  await press("settings.save")
  await waitFor(() => assert.equal(saves().length, 1))
})
