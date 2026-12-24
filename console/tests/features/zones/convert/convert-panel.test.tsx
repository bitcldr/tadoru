// "Change kind" of the page of one zone: the menu item, the form of each target, the review
// with the check of the server, the save with its key, and a move to a new id, as the page
// draws them. The pure rules have their own tests in convert.test.ts.
import assert from "node:assert/strict"

import { act, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ConvertPanel } from "@/features/zones/convert/convert-panel"
import type { Convert } from "@/features/zones/convert/use-convert"
import { ZonePage } from "@/features/zones/zone-page"
import type { ZoneRow } from "@/lib/api/zones"
import { keys } from "@/lib/api/keys"

import { english, headersOf, json, problem } from "../../../helpers.ts"
import { callsTo, documentAnswer, renderPage, serve } from "../../../render-page.tsx"

const words = (key: string, values: Record<string, string | number> = {}) =>
  Object.entries(values).reduce(
    (text, [name, value]) => text.replaceAll(`{{${name}}}`, String(value)),
    String(english(key)),
  )

const PRIMARY = {
  id: "home",
  name: "home.arpa.",
  kind: "primary",
  state: "dynamic",
  enabled: true,
  serial: 7,
  records: 2,
  journal: false,
  ns_ttl: { set: null, in_force: 3600 },
}
const LEARNED = {
  id: "corp",
  name: "corp.example.",
  kind: "stub",
  state: "static",
  enabled: true,
  journal: false,
  stub: {
    source: "learned",
    primaries: ["10.0.0.53"],
    servers: [{ name: "dc1.corp.example.", addresses: ["10.0.0.53"] }],
    dnssec: "validate",
    rebind_protection: true,
  },
}
const SECONDARY = {
  id: "corp",
  name: "corp.example.",
  kind: "secondary",
  state: "static",
  enabled: true,
  serial: 7,
  records: 2,
  secondary: {
    primaries: ["10.0.0.53:53"],
    primary_client_certificate: false,
    primary_pins: null,
    notify_from: null,
    update_forward: null,
  },
}
const CHECKED = { revision: 7, unchanged: false, carried: ["enabled"], results_owed: false }

type Answer = (request: Request, body: unknown) => Response | Promise<Response>

// A server with one zone. Each route answers with its own function, so a test changes one answer.
function playServer(
  zone: Record<string, unknown>,
  answers: { convert?: Answer; check?: Answer; zone?: () => Response } = {},
) {
  const id = String(zone.id)
  const { calls } = serve(async (request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones") return json([zone, { ...zone, id: `${id}-2` }])
    if (path === `/api/zones/${id}` && request.method === "GET") {
      return answers.zone ? answers.zone() : json(zone, 200, { etag: '"7.zone"' })
    }
    if (path === `/api/zones/${id}/records`) {
      return json({ records: [], version: "v1", zone: id }, 200, { etag: '"v1"' })
    }
    const body = request.method === "POST" ? await request.clone().json() : null
    if (path === `/api/zones/${id}/convert/check`) {
      if (answers.check) return answers.check(request, body)
      return json({ ...CHECKED, zone: (body as { id?: string }).id ?? id, dropped: ["update"] })
    }
    if (path === `/api/zones/${id}/convert`) {
      if (answers.convert) return answers.convert(request, body)
      const to = (body as { id?: string }).id ?? id
      return json({ revision: 8, command: "api:1", zone: to, carried: ["enabled"], dropped: ["update"] })
    }
    return problem(404, { type: "about:blank", title: "Not Found" })
  })
  return { calls }
}

async function openPanel(name: string) {
  const user = userEvent.setup()
  await user.click(await screen.findByRole("button", { name: words("zones.rowActions", { name }) }))
  await user.click(await screen.findByRole("menuitem", { name: words("zones.convert.menu") }))
  const panel = await screen.findByRole("dialog")
  return { user, panel }
}

const bodyOf = async (call: { init: RequestInit } | undefined) => JSON.parse(String(call?.init.body)) as unknown

test("a learned stub offers Change kind, the three other kinds, and starts the servers with those it learned", async () => {
  playServer(LEARNED)
  renderPage(ZonePage, { route: "zones/$id", at: "/zones/corp/" })
  const { user, panel } = await openPanel("corp.example")
  const radios = within(within(panel).getByRole("radiogroup", { name: words("zones.convert.newKind") })).getAllByRole(
    "radio",
  )
  assert.deepEqual(
    radios.map((radio) => radio.closest("label")?.textContent),
    ["primary", "listed", "secondary"].map((target) => words(`zones.convert.target.${target}`)),
  )
  assert.equal(
    within(panel).getByText(words("zones.convert.now.learned")).textContent,
    words("zones.convert.now.learned"),
  )
  await user.click(within(panel).getByRole("radio", { name: words("zones.convert.target.listed") }))
  const name = within(panel).getByRole("textbox", { name: words("zones.stub.server", { number: 1 }) })
  assert.equal((name as HTMLInputElement).value, "dc1.corp.example")
})

test("a primary whose id holds a journal starts with a free id from the list, with the line that says why", async () => {
  playServer({ ...PRIMARY, journal: true })
  renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  const { panel } = await openPanel("home.arpa")
  const id = within(panel).getByRole("textbox", { name: words("zones.id") }) as HTMLInputElement
  // The list holds home and home-2, so the free id is home-3, once the list is read.
  await waitFor(() => assert.equal(id.value, "home-3"))
  assert.ok(within(panel).getByText(words("zones.convert.journal", { id: "home" })) !== null)
})

test("Review sends the check with the tag and the key, and Change kind sends the same key and opens the new id", async () => {
  const { calls } = playServer(PRIMARY)
  const { router } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  const { user, panel } = await openPanel("home.arpa")
  await user.type(within(panel).getByRole("textbox", { name: words("zones.stub.primaries") }), "10.0.0.53")
  const id = within(panel).getByRole("textbox", { name: words("zones.id") })
  await user.clear(id)
  await user.type(id, "home-9")
  await user.click(within(panel).getByRole("button", { name: words("settings.review") }))
  await screen.findByText(words("zones.convert.check.accepted"))
  const [checkCall] = callsTo(calls, "POST", "/api/zones/home/convert/check")
  assert.deepEqual(await bodyOf(checkCall), { kind: "stub", primaries: ["10.0.0.53"], id: "home-9" })
  assert.equal(headersOf(checkCall).get("if-match"), '"7.zone"')
  const key = headersOf(checkCall).get("idempotency-key")
  assert.ok(key)
  assert.ok(screen.getByText(words("zones.convert.setting.update")) !== null)
  await user.click(screen.getByRole("button", { name: words("zones.convert.action") }))
  await waitFor(() => assert.equal(router.state.location.pathname, "/zones/home-9/"))
  const [convertCall] = callsTo(calls, "POST", "/api/zones/home/convert")
  assert.equal(headersOf(convertCall).get("idempotency-key"), key)
  // The page never reads the old id after the move.
  const reads = callsTo(calls, "GET", "/api/zones/home").length
  await waitFor(() => assert.ok(callsTo(calls, "GET", "/api/zones/home-9").length > 0))
  assert.equal(callsTo(calls, "GET", "/api/zones/home").length, reads)
})

test("a refusal of the primaries goes back to the form, under Primaries, with the focus there", async () => {
  playServer(PRIMARY, {
    convert: () =>
      problem(422, {
        type: "/problems/invalid-zone",
        title: "No zone",
        detail: "the list is empty",
        setting: "primaries",
      }),
  })
  renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  const { user, panel } = await openPanel("home.arpa")
  await user.click(within(panel).getByRole("button", { name: words("settings.review") }))
  await screen.findByText(words("zones.convert.check.accepted"))
  await user.click(screen.getByRole("button", { name: words("zones.convert.action") }))
  const primaries = await within(panel).findByRole("textbox", { name: words("zones.stub.primaries") })
  await waitFor(() => assert.ok(document.activeElement === primaries))
  assert.ok(within(panel).getByText(/the list is empty/) !== null)
})

// The words of the server for an address that does not read.
const unreadable = (setting: string) =>
  problem(422, {
    type: "/problems/unreadable-body",
    title: "The body is not one this route can use",
    detail:
      "a member of the body is not a value that it takes. This error repeats no part of the value. At line 1, column 97",
    setting,
  })
const NO_ADDRESS = "Entry 2 is not an IP address."
const SERVER_WORDS = /\bbody\b|line 1/
// The text that describes a field to a screen reader.
const described = (field: HTMLElement) =>
  (field.getAttribute("aria-describedby") ?? "")
    .split(" ")
    .map((id) => document.getElementById(id)?.textContent)
    .join(" ")

test("an address of a server that does not read goes under the addresses of its row after Back, with its number", async () => {
  playServer(LEARNED, { check: () => unreadable("servers[0].addresses[1]") })
  renderPage(ZonePage, { route: "zones/$id", at: "/zones/corp/" })
  const { user, panel } = await openPanel("corp.example")
  await user.click(within(panel).getByRole("radio", { name: words("zones.convert.target.listed") }))
  const addresses = () => within(panel).getByRole("textbox", { name: words("zones.stub.serverAddresses") })
  await user.type(addresses(), "{Enter}10.0.0.300")
  await user.click(within(panel).getByRole("button", { name: words("settings.review") }))
  await screen.findByText(words("zones.convert.check.refused"))
  assert.equal(within(panel).getAllByText(NO_ADDRESS).length, 1)
  assert.doesNotMatch(panel.textContent ?? "", SERVER_WORDS)
  await user.click(screen.getByRole("button", { name: words("feedback.back") }))
  await waitFor(() => assert.equal(document.activeElement?.id, addresses().id))
  assert.equal(addresses().getAttribute("aria-invalid"), "true")
  assert.equal(described(addresses()).endsWith(NO_ADDRESS), true)
  assert.doesNotMatch(panel.textContent ?? "", SERVER_WORDS)
  await user.type(addresses(), "{Backspace}")
  assert.equal(addresses().getAttribute("aria-invalid"), null)
  assert.equal(within(panel).queryAllByText(NO_ADDRESS).length, 0)
})

test("an address of a new primary that does not read shows under its field with its number", async () => {
  playServer(LEARNED, { check: () => unreadable("addresses[1]") })
  renderPage(ZonePage, { route: "zones/$id", at: "/zones/corp/" })
  const { user, panel } = await openPanel("corp.example")
  await user.click(within(panel).getByRole("radio", { name: words("zones.convert.target.primary") }))
  const addresses = () => within(panel).getByRole("textbox", { name: words("zones.addresses") })
  await user.type(addresses(), "10.0.0.1{Enter}10.0.0.300")
  await user.click(within(panel).getByRole("button", { name: words("settings.review") }))
  await screen.findByText(words("zones.convert.check.refused"))
  assert.equal(within(panel).getAllByText(NO_ADDRESS).length, 1)
  assert.doesNotMatch(panel.textContent ?? "", SERVER_WORDS)
  await user.click(screen.getByRole("button", { name: words("feedback.back") }))
  await waitFor(() => assert.equal(document.activeElement?.id, addresses().id))
  assert.equal(described(addresses()).endsWith(NO_ADDRESS), true)
  assert.doesNotMatch(panel.textContent ?? "", SERVER_WORDS)
  await user.type(addresses(), "{Backspace}")
  assert.equal(described(addresses()), words("zones.addressesHelp"))
})

test("a refusal of the id holds its words under Id", async () => {
  const detail = "home holds a journal. Name a new id"
  playServer(PRIMARY, {
    check: () => problem(422, { type: "/problems/zone-journal", title: "A journal", detail, setting: "id" }),
    convert: () => problem(422, { type: "/problems/zone-journal", title: "A journal", detail, setting: "id" }),
  })
  renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  const { user, panel } = await openPanel("home.arpa")
  await user.click(within(panel).getByRole("button", { name: words("settings.review") }))
  await screen.findByText(words("zones.convert.check.refused"))
  await user.click(screen.getByRole("button", { name: words("feedback.back") }))
  const id = await within(panel).findByRole("textbox", { name: words("zones.id") })
  await waitFor(() => assert.ok(document.activeElement === id))
  assert.ok(within(panel).getByText(new RegExp(detail)) !== null)
})

test("a move with an outcome that is not known ends on the page of the new id after Read again", async () => {
  const { calls } = playServer(PRIMARY, {
    // A 409 unfinished says that the outcome is not settled, with no resend.
    convert: () => problem(409, { type: "/problems/unfinished", title: "Not settled" }),
    check: (request, body) => {
      const key = request.headers.get("idempotency-key")
      const landed = callsTo(calls, "POST", "/api/zones/home/convert").some(
        (call) => headersOf(call).get("idempotency-key") === key,
      )
      const zone = (body as { id?: string }).id ?? "home"
      return landed
        ? json({ ...CHECKED, unchanged: true, command: "api:1", revision: 8, zone, dropped: [] })
        : json({ ...CHECKED, zone, dropped: [] })
    },
  })
  const { router } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  const { user, panel } = await openPanel("home.arpa")
  await user.type(within(panel).getByRole("textbox", { name: words("zones.stub.primaries") }), "10.0.0.53")
  const id = within(panel).getByRole("textbox", { name: words("zones.id") })
  await user.clear(id)
  await user.type(id, "home-9")
  await user.click(within(panel).getByRole("button", { name: words("settings.review") }))
  await screen.findByText(words("zones.convert.check.accepted"))
  await user.click(screen.getByRole("button", { name: words("zones.convert.action") }))
  await screen.findByText(words("zones.convert.unknown"))
  await user.click(screen.getByRole("button", { name: words("settings.readAgain") }))
  await waitFor(() => assert.equal(router.state.location.pathname, "/zones/home-9/"))
})

test("a move with a 500 ends on the page of the new id when the old id is gone", async () => {
  let moved = false
  const { calls } = playServer(PRIMARY, {
    convert: () => {
      moved = true
      return problem(500, { type: "/problems/internal", title: "The lists did not read" })
    },
    zone: () =>
      moved
        ? problem(404, { type: "/problems/not-found", title: "No zone" })
        : json(PRIMARY, 200, { etag: '"7.zone"' }),
    check: (_request, body) => {
      const zone = (body as { id?: string }).id ?? "home"
      return moved
        ? json({ ...CHECKED, unchanged: true, command: "api:1", revision: 8, zone, dropped: [] })
        : json({ ...CHECKED, zone, dropped: [] })
    },
  })
  const { router, queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  const { user, panel } = await openPanel("home.arpa")
  await user.type(within(panel).getByRole("textbox", { name: words("zones.stub.primaries") }), "10.0.0.53")
  const id = within(panel).getByRole("textbox", { name: words("zones.id") })
  await user.clear(id)
  await user.type(id, "home-9")
  await user.click(within(panel).getByRole("button", { name: words("settings.review") }))
  await screen.findByText(words("zones.convert.check.accepted"))
  await user.click(screen.getByRole("button", { name: words("zones.convert.action") }))
  await screen.findByText(words("zones.convert.unknown"))
  // The page did not read the old id after the 500. A read of it now gets the 404.
  const checks = callsTo(calls, "POST", "/api/zones/home/convert/check").length
  await queryClient.invalidateQueries({ queryKey: keys.zone("home") })
  await waitFor(() => assert.equal(router.state.location.pathname, "/zones/home-9/"))
  assert.ok(callsTo(calls, "POST", "/api/zones/home/convert/check").length > checks)
})

test("a read that changes the kind under the open panel takes it back to the form with the new kinds", async () => {
  let zone: Record<string, unknown> = PRIMARY
  playServer(PRIMARY, { zone: () => json(zone, 200, { etag: '"8.zone"' }) })
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  const { panel } = await openPanel("home.arpa")
  zone = { ...LEARNED, id: "home", name: "home.arpa." }
  await queryClient.invalidateQueries({ queryKey: keys.zone("home") })
  await within(panel).findByText(
    words("zones.convert.changedUnder", { name: "home.arpa", kind: words("zones.convert.now.learned") }),
  )
  assert.deepEqual(
    within(within(panel).getByRole("radiogroup", { name: words("zones.convert.newKind") }))
      .getAllByRole("radio")
      .map((radio) => radio.closest("label")?.textContent),
    ["primary", "listed", "secondary"].map((target) => words(`zones.convert.target.${target}`)),
  )
})

test("the review waits while the page holds changes to the records, with its line, and sends nothing", async () => {
  const user = userEvent.setup()
  const saves: unknown[] = []
  const convert: Convert = {
    open: true,
    setOpen: () => undefined,
    sending: false,
    moveTo: null,
    check: async () => ({
      kind: "accepted",
      zone: "home",
      carried: [],
      dropped: [],
      already: null,
      command: null,
      provisional: false,
      sent: '"7.zone"',
    }),
    resolve: async () => null,
    save: async (body) => {
      saves.push(body)
      return null
    },
  }
  render(
    <ConvertPanel
      convert={convert}
      zone={PRIMARY as unknown as ZoneRow}
      tag='"7.zone"'
      ids={null}
      blocked={{ key: "zones.convert.waitsRecords", values: {} }}
      download={null}
    />,
  )
  await user.click(screen.getByRole("button", { name: words("settings.review") }))
  await screen.findByText(words("zones.convert.check.accepted"))
  assert.ok(screen.getByText(words("zones.convert.waitsRecords")) !== null)
  const send = screen.getByRole("button", { name: words("zones.convert.action") }) as HTMLButtonElement
  assert.equal(send.disabled, true)
  await user.click(send)
  assert.equal(saves.length, 0)
})

// Opens the review of a learned stub of home.arpa. The check of the server answers as `check` says.
async function review(user: ReturnType<typeof userEvent.setup>, panel: HTMLElement) {
  await user.type(within(panel).getByRole("textbox", { name: words("zones.stub.primaries") }), "10.0.0.53")
  await user.click(within(panel).getByRole("button", { name: words("settings.review") }))
}

test("a check that meets a stale revision reads the zone again, and checks again with the tag of the new read", async () => {
  let version = 7
  let checks = 0
  const { calls } = playServer(PRIMARY, {
    zone: () => json(PRIMARY, 200, { etag: `"${version}.zone"` }),
    check: () => {
      checks += 1
      if (checks > 1) return json({ ...CHECKED, zone: "home", dropped: [] })
      version = 8
      return problem(409, { type: "/problems/stale-revision", title: "Another change came first" })
    },
  })
  renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  const { user, panel } = await openPanel("home.arpa")
  await review(user, panel)
  await screen.findByText(words("zones.convert.check.accepted"))
  const sent = callsTo(calls, "POST", "/api/zones/home/convert/check")
  assert.equal(sent.length, 2)
  assert.equal(headersOf(sent[0]).get("if-match"), '"7.zone"')
  assert.equal(headersOf(sent[1]).get("if-match"), '"8.zone"')
  assert.equal(headersOf(sent[1]).get("idempotency-key"), headersOf(sent[0]).get("idempotency-key"))
})

test("a save during a slow check leaves no busy line after its answer", async () => {
  playServer(PRIMARY, {
    check: () => new Promise<Response>(() => undefined),
    convert: () => problem(503, { type: "/problems/configuration-moving", title: "Other changes landed" }),
  })
  renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  const { user, panel } = await openPanel("home.arpa")
  await review(user, panel)
  await screen.findByText(words("zones.convert.check.checking"))
  await user.click(screen.getByRole("button", { name: words("zones.convert.action") }))
  await screen.findByText(/Other changes landed/)
  assert.ok(screen.queryByText(words("zones.convert.check.checking")) === null)
})

test("a read that changes the kind while the review shows sends no second check", async () => {
  let zone: Record<string, unknown> = PRIMARY
  let version = 7
  const { calls } = playServer(PRIMARY, { zone: () => json(zone, 200, { etag: `"${version}.zone"` }) })
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  const { user, panel } = await openPanel("home.arpa")
  await review(user, panel)
  await screen.findByText(words("zones.convert.check.accepted"))
  zone = { ...LEARNED, id: "home", name: "home.arpa." }
  version = 8
  await queryClient.invalidateQueries({ queryKey: keys.zone("home") })
  await within(panel).findByText(
    words("zones.convert.changedUnder", { name: "home.arpa", kind: words("zones.convert.now.learned") }),
  )
  assert.equal(callsTo(calls, "POST", "/api/zones/home/convert/check").length, 1)
})

test("Read again of an outcome that is not known is off while it runs, and a convert that did not land drops the line", async () => {
  let checks = 0
  let release: () => void = () => undefined
  playServer(PRIMARY, {
    convert: () => problem(409, { type: "/problems/unfinished", title: "Not settled" }),
    check: async () => {
      checks += 1
      // The check of "Read again" waits for the test, so the button is off meanwhile.
      if (checks > 1) await new Promise<void>((done) => (release = done))
      return json({ ...CHECKED, zone: "home", dropped: [] })
    },
  })
  renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  const { user, panel } = await openPanel("home.arpa")
  await review(user, panel)
  await screen.findByText(words("zones.convert.check.accepted"))
  await user.click(screen.getByRole("button", { name: words("zones.convert.action") }))
  await screen.findByText(words("zones.convert.unknown"))
  const again = screen.getByRole("button", { name: words("settings.readAgain") }) as HTMLButtonElement
  await user.click(again)
  assert.equal(again.getAttribute("aria-disabled"), "true")
  assert.ok(document.activeElement === again)
  assert.ok(screen.getByText(words("zones.convert.check.checking")) !== null)
  // A second click while the check is held sends nothing.
  await user.click(again)
  assert.equal(checks, 2)
  await act(async () => {
    release()
    await new Promise((done) => setTimeout(done, 100))
  })
  assert.ok(screen.queryByText(words("zones.convert.unknown")) === null)
  assert.ok(screen.getByText(words("zones.convert.check.accepted")) !== null)
})

test("a check after an unknown save that meets a stale revision for its first tag checks again with the new tag", async () => {
  let version = 7
  const { calls } = playServer(PRIMARY, {
    zone: () => json(PRIMARY, 200, { etag: `"${version}.zone"` }),
    convert: () => {
      // The convert did not land, and another change moved the zone.
      version = 8
      return problem(409, { type: "/problems/unfinished", title: "Not settled" })
    },
    check: (request) =>
      request.headers.get("if-match") === '"8.zone"' || version === 7
        ? json({ ...CHECKED, zone: "home", dropped: [] })
        : problem(409, { type: "/problems/stale-revision", title: "Another change came first" }),
  })
  renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  const { user, panel } = await openPanel("home.arpa")
  await review(user, panel)
  await screen.findByText(words("zones.convert.check.accepted"))
  await user.click(screen.getByRole("button", { name: words("zones.convert.action") }))
  await screen.findByText(words("zones.convert.unknown"))
  // The read after the unknown save has the new tag, so the review checks again: first with the
  // tag of the first try, which is stale, then with the new tag.
  await waitFor(() => {
    const sent = callsTo(calls, "POST", "/api/zones/home/convert/check").map((call) => headersOf(call).get("if-match"))
    assert.deepEqual(sent, ['"7.zone"', '"7.zone"', '"8.zone"'])
  })
  await screen.findByText(words("zones.convert.check.accepted"))
  assert.ok(screen.queryByText(words("zones.convert.check.stale")) === null)
})

test("a save that starts while Read again runs wins over the answer of the read", async () => {
  let checks = 0
  let converts = 0
  let release: () => void = () => undefined
  playServer(PRIMARY, {
    convert: () => {
      converts += 1
      return converts === 1
        ? problem(409, { type: "/problems/unfinished", title: "Not settled" })
        : problem(503, { type: "/problems/configuration-moving", title: "Other changes landed" })
    },
    check: async () => {
      checks += 1
      if (checks > 1) await new Promise<void>((done) => (release = done))
      return json({ ...CHECKED, zone: "home", dropped: [] })
    },
  })
  renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  const { user, panel } = await openPanel("home.arpa")
  await review(user, panel)
  await screen.findByText(words("zones.convert.check.accepted"))
  await user.click(screen.getByRole("button", { name: words("zones.convert.action") }))
  await screen.findByText(words("zones.convert.unknown"))
  await user.click(screen.getByRole("button", { name: words("settings.readAgain") }))
  await user.click(screen.getByRole("button", { name: words("zones.convert.action") }))
  await screen.findByText(/Other changes landed/)
  await act(async () => {
    release()
    await new Promise((done) => setTimeout(done, 100))
  })
  // The answer of the read came after the save, so the words of the save stay.
  assert.ok(screen.getByText(/Other changes landed/) !== null)
  assert.equal(converts, 2)
})

test("a primary becomes a secondary with its primaries, after a review that says when it answers", async () => {
  const { calls } = playServer(PRIMARY)
  renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  const { user, panel } = await openPanel("home.arpa")
  await user.click(within(panel).getByRole("radio", { name: words("zones.convert.target.secondary") }))
  // The defaults of a new stub do not hold for a secondary.
  assert.equal(within(panel).queryAllByText(words("zones.stub.defaults")).length, 0)
  await user.type(within(panel).getByRole("textbox", { name: words("zones.stub.primaries") }), "tls://10.0.0.53")
  await user.click(within(panel).getByRole("button", { name: words("settings.review") }))
  await screen.findByText(words("zones.convert.check.accepted"))
  assert.equal(screen.getAllByText(words("zones.convert.firstCopy")).length, 1)
  await user.click(screen.getByRole("button", { name: words("zones.convert.action") }))
  await waitFor(() => assert.equal(callsTo(calls, "POST", "/api/zones/home/convert").length, 1))
  assert.deepEqual(await bodyOf(callsTo(calls, "POST", "/api/zones/home/convert")[0]), {
    kind: "secondary",
    primaries: ["tls://10.0.0.53"],
  })
  await screen.findByText(words("zones.convert.saved.secondary", { name: "home.arpa", revision: 8 }))
})

test("a secondary becomes a primary with no name server field, and a refusal for want of a copy shows on the review", async () => {
  const detail = "the zone holds no copy yet"
  const { calls } = playServer(SECONDARY, {
    check: () => problem(409, { type: "/problems/zone-unloaded", title: "No copy", detail }),
  })
  renderPage(ZonePage, { route: "zones/$id", at: "/zones/corp/" })
  const { user, panel } = await openPanel("corp.example")
  assert.equal(within(panel).getAllByText(words("zones.convert.now.secondary")).length, 1)
  assert.equal(within(panel).queryAllByRole("textbox", { name: words("zones.nameServer") }).length, 0)
  assert.equal(within(panel).queryAllByRole("textbox", { name: words("zones.addresses") }).length, 0)
  assert.equal(within(panel).getAllByText(words("zones.convert.primaryRecordsCopy")).length, 1)
  await user.click(within(panel).getByRole("button", { name: words("settings.review") }))
  await screen.findByText(words("zones.convert.check.refused"))
  assert.ok(screen.getByText(new RegExp(detail)) !== null)
  assert.deepEqual(await bodyOf(callsTo(calls, "POST", "/api/zones/corp/convert/check")[0]), { kind: "primary" })
})

test("a secondary becomes a stub with its primaries in the field, and the defaults of a new stub", async () => {
  playServer(SECONDARY)
  renderPage(ZonePage, { route: "zones/$id", at: "/zones/corp/" })
  const { user, panel } = await openPanel("corp.example")
  await user.click(within(panel).getByRole("radio", { name: words("zones.convert.target.learned") }))
  const primaries = within(panel).getByRole("textbox", { name: words("zones.stub.primaries") })
  assert.equal((primaries as HTMLTextAreaElement).value, "10.0.0.53:53")
  assert.equal(within(panel).getAllByText(words("zones.stub.defaults")).length, 1)
})
