// The panel "Connection to the primaries" and its drawer, PrimaryCheckPanel of
// features/zones/secondary-check/, as the route /zones/<id>/ draws them.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"
import * as session from "@/lib/session/store"

import { english, headersOf, json, problem } from "../../../helpers.ts"
import { callsTo, documentAnswer, documentSettled, renderPage, serve } from "../../../render-page.tsx"

// Each assert compares a text, a count or a boolean, never an element: a failed assert on an element
// makes Node print the whole tree of the page.

const words = (key: string, values: Record<string, string> = {}) =>
  Object.entries(values).reduce((text, [name, value]) => text.replaceAll(`{{${name}}}`, value), String(english(key)))

const PIN = "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8="
const PRIMARY = "tls://ns1.corp.example (10.0.0.53)"
const TITLE = "zones.primaryCheck.title"
const PRIMARIES = "zones.stub.primaries"
const PINS = "zones.newSecondary.pins"
const CERTIFICATE = "zones.newSecondary.clientCertificate"

const SECONDARY = {
  primaries: [PRIMARY],
  primary_pins: [PIN] as string[] | null,
  primary_client_certificate: false,
  notify_from: null,
  update_forward: null,
  state: "unloaded",
}
const PLAIN = { ...SECONDARY, primaries: ["10.0.0.53:53"], primary_pins: null }
const ZONE = {
  id: "sec",
  name: "sec.test.",
  kind: "secondary",
  enabled: true,
  state: "static",
  secondary: SECONDARY,
}
const MEMBER = { ...ZONE, made_by: "partner", member: { groups: [], label: "abcd", profile: null, set_here: [] } }

// The words of the server for a body that names a setting of transfers over TLS, where its own words
// of the refusal could repeat a part of the body. Such an answer has no `setting` for the primaries.
const FIXED =
  "the body is refused, as the type of this answer says. The body names a setting of transfers over TLS, so this answer repeats no part of it. Check each member against the reference of this route"
const NOT_A_PIN =
  "is not a pin. A pin is the SHA-256 of the SubjectPublicKeyInfo of a certificate, in padded standard base64: 44 characters"

// `zone` can be a function, for a zone that a save changes.
async function showPage(
  zone: object | (() => object),
  { viewer = false, saved }: { viewer?: boolean; saved?: () => Response } = {},
) {
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/sec") {
      if (request.method !== "PATCH")
        return json(typeof zone === "function" ? (zone as () => object)() : zone, 200, { etag: '"7.zone"' })
      return saved?.() ?? json({ command: "api:8", revision: 8, warnings: [] })
    }
    if (path === "/api/zones/sec/records") return json({ records: [], version: "v1", zone: "sec" })
    return undefined
  })
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/sec/" })
  if (viewer) session.set({ identity: { id: "2", user: "vic", role: "viewer" }, csrf: "token-2" })
  await documentSettled(queryClient, "loaded")
  await screen.findByRole("heading", { level: 1, name: "sec.test" })
  await screen.findByText(words("zones.secondary.primaries"))
  return calls
}

// The text of the dd that follows the dt with this label, in the panel.
const row = (label: string) => screen.getByText(words(label)).closest("dt")?.nextElementSibling?.textContent

const edit = () => screen.queryByRole("button", { name: words("zones.edit.edit") })

async function openDrawer() {
  const user = userEvent.setup()
  const button = edit()
  if (button === null) throw new Error("the panel has no Edit")
  await user.click(button)
  const drawer = await screen.findByRole("dialog")
  const press = (key: string) => user.click(within(drawer).getByRole("button", { name: words(key) }))
  const pins = () => within(drawer).getByRole("textbox", { name: words(PINS) })
  const certificate = () => within(drawer).getByRole("switch", { name: words(CERTIFICATE) })
  const primaries = () => within(drawer).getByRole("textbox", { name: words(PRIMARIES) })
  return { user, drawer, press, primaries, pins, certificate }
}

async function sentOf(calls: Awaited<ReturnType<typeof showPage>>) {
  await waitFor(() => assert.equal(callsTo(calls, "PATCH", "/api/zones/sec").length, 1))
  const [call] = callsTo(calls, "PATCH", "/api/zones/sec")
  assert.ok(call)
  return { body: JSON.parse(String(call.init.body)) as unknown, tag: headersOf(call).get("If-Match") }
}

test("the panel shows the pins and the switch, and a viewer gets no Edit", async () => {
  await showPage(ZONE, { viewer: true })
  assert.equal(row(PINS), PIN)
  assert.equal(row(CERTIFICATE), words("settings.off"))
  assert.equal(edit() === null, true)
  assert.equal(screen.queryByText(words("zones.primaryCheck.fromCatalog")) === null, true)
})

test("a zone with no pin says how the server checks its primaries", async () => {
  await showPage({ ...ZONE, secondary: { ...SECONDARY, primary_pins: null, primary_client_certificate: true } })
  assert.equal(row(PINS), words("zones.primaryCheck.noPins"))
  assert.equal(row(CERTIFICATE), words("settings.on"))
})

test("a zone with plain primaries says that the server checks no certificate", async () => {
  await showPage({ ...ZONE, secondary: PLAIN })
  assert.equal(screen.getByText(words(TITLE)).isConnected, true)
  assert.equal(row(PINS), words("zones.primaryCheck.plainNoPins"))
  assert.equal(row(CERTIFICATE), words("settings.off"))
})

test("a save sends the three settings with the tag of the read, after the review", async () => {
  const calls = await showPage(ZONE)
  const { user, drawer, press, certificate } = await openDrawer()
  assert.equal(within(drawer).queryByText(words("zones.primaryCheck.leavesCatalog")) === null, true)
  await user.click(certificate())
  await press("zones.transfers.review")
  assert.equal(within(drawer).queryByText(words(PINS)) === null, true)
  assert.equal(within(drawer).getByText(words(CERTIFICATE)).isConnected, true)
  await press("settings.save")
  assert.deepEqual(await sentOf(calls), {
    body: { primaries: [PRIMARY], primary_pins: [PIN], primary_client_certificate: true },
    tag: '"7.zone"',
  })
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true))
})

test("a member says where its settings come from, and its save sends the three", async () => {
  const calls = await showPage(MEMBER)
  assert.equal(screen.getByText(words("zones.primaryCheck.fromCatalog")).isConnected, true)
  const { user, drawer, press, certificate } = await openDrawer()
  assert.equal(within(drawer).getByText(words("zones.primaryCheck.leavesCatalog")).isConnected, true)
  await user.click(certificate())
  await press("zones.transfers.review")
  assert.equal(within(drawer).getByText(words("zones.primaryCheck.leavesCatalog")).isConnected, true)
  await press("settings.save")
  const { body } = await sentOf(calls)
  assert.deepEqual(body, { primaries: [PRIMARY], primary_pins: [PIN], primary_client_certificate: true })
})

const refuse = (setting: string | undefined, detail: string) => () =>
  problem(422, { type: "/problems/invalid-configuration", title: "Invalid configuration", detail, setting })

test("a refusal of a pin shows under the pins with its line, takes the focus, and goes with the next edit", async () => {
  await showPage(ZONE, { saved: refuse("primary_pins[1]", NOT_A_PIN) })
  const { user, drawer, press, pins } = await openDrawer()
  await user.type(pins(), "{Enter}short")
  await press("zones.transfers.review")
  await press("settings.save")
  const said = words("zones.refusedEntry", { title: "Invalid configuration", entry: "2", detail: NOT_A_PIN })
  const error = await within(drawer).findByText(said)
  assert.ok(pins().getAttribute("aria-describedby")?.split(" ").includes(error.id))
  await waitFor(() => assert.equal(document.activeElement?.id, pins().id))
  await user.type(pins(), "x")
  assert.equal(within(drawer).queryByText(said) === null, true)
})

test("a refusal of the certificate shows under the switch", async () => {
  await showPage(ZONE, { saved: refuse("primary_client_certificate", FIXED) })
  const { user, drawer, press, certificate } = await openDrawer()
  await user.click(certificate())
  await press("zones.transfers.review")
  await press("settings.save")
  const said = words("zones.refusedField", { title: "Invalid configuration", detail: FIXED })
  const error = await within(drawer).findByText(said)
  assert.ok(certificate().getAttribute("aria-describedby")?.split(" ").includes(error.id))
  await waitFor(() => assert.equal(document.activeElement?.id, certificate().id))
})

test("a refusal of the primaries shows above the fields", async () => {
  await showPage(ZONE, { saved: refuse(undefined, FIXED) })
  const { user, drawer, press, pins, certificate } = await openDrawer()
  await user.click(certificate())
  await press("zones.transfers.review")
  await press("settings.save")
  await within(drawer).findByText(FIXED)
  assert.equal(pins().getAttribute("aria-invalid"), null)
  assert.equal(certificate().getAttribute("aria-invalid"), null)
  await waitFor(() => assert.equal(document.activeElement?.id, "primary-check-problem"))
})

test("a change that came first keeps the inputs and says so", async () => {
  const moved = { type: "/problems/stale-revision", title: "Stale revision", detail: "moved", current_revision: 9 }
  await showPage(ZONE, { saved: () => problem(409, moved) })
  const { user, drawer, press, certificate } = await openDrawer()
  await user.click(certificate())
  await press("zones.transfers.review")
  await press("settings.save")
  await within(drawer).findByText(words("zones.transfers.moved").replace("{{revision}}", "9"))
  assert.equal(certificate().getAttribute("aria-checked"), "true")
})

const LINES = [
  "fromCatalog",
  "fromCatalogPlain",
  "ownSettings",
  "ownPlain",
  "leavesCatalog",
  "leavesCatalogPlain",
  "reachesMembers",
  "membersWait",
  "losesEncryption",
  "stopsForwards",
  "oneTransport",
]
const linesOf = () => LINES.filter((line) => screen.queryByText(words(`zones.primaryCheck.${line}`)) !== null)

// The lines of the page, then those of the form over it, then those of the review over it.
async function linesOfSteps(zone: object) {
  await showPage(zone)
  const steps = [linesOf()]
  const { user, press, certificate } = await openDrawer()
  steps.push(linesOf())
  await user.click(certificate())
  await press("zones.transfers.review")
  steps.push(linesOf())
  return steps
}

test("a secondary catalog says in the form and in the review that a save reaches its members", async () => {
  const steps = await linesOfSteps({ ...ZONE, kind: "secondary_catalog" })
  assert.deepEqual(steps, [[], ["reachesMembers", "membersWait"], ["reachesMembers", "membersWait"]])
})

// The lines of the form, then those of the review, after these primaries take the place of the old ones.
async function linesAfter(zone: object, typed: string) {
  await showPage(zone)
  const { user, press, primaries } = await openDrawer()
  await user.clear(primaries())
  await user.type(primaries(), typed)
  const form = linesOf()
  await press("zones.transfers.review")
  return [form, linesOf()]
}

test("a plain catalog that stays plain makes no member wait", async () => {
  const lines = await linesAfter({ ...ZONE, kind: "secondary_catalog", secondary: PLAIN }, "10.0.0.54")
  assert.deepEqual(lines, [["reachesMembers"], ["reachesMembers"]])
})

test("a plain catalog that moves to TLS says that its members wait, and what can hold it back", async () => {
  const lines = await linesAfter({ ...ZONE, kind: "secondary_catalog", secondary: PLAIN }, PRIMARY)
  assert.deepEqual(lines, [
    ["reachesMembers", "membersWait"],
    ["reachesMembers", "membersWait", "oneTransport"],
  ])
})

test("a plain member of a catalog reads of its primaries alone", async () => {
  const lines = await linesAfter({ ...MEMBER, secondary: PLAIN }, "10.0.0.54")
  assert.deepEqual(lines, [
    ["fromCatalogPlain", "leavesCatalogPlain"],
    ["fromCatalogPlain", "leavesCatalogPlain"],
  ])
})

test("a move to TLS of a zone that forwards updates says that they stop", async () => {
  const forward = { ...PLAIN, update_forward: [{ key: ["ddns.example"] }] }
  assert.deepEqual(await linesAfter({ ...ZONE, secondary: forward }, PRIMARY), [[], ["stopsForwards"]])
})

test("a zone of no catalog has no line about a catalog", async () => {
  assert.deepEqual(await linesOfSteps(ZONE), [[], [], []])
})

test("a member with its own primaries says that its catalog does not reach it, and how to go back", async () => {
  const steps = await linesOfSteps({ ...MEMBER, member: { ...MEMBER.member, set_here: ["primaries"] } })
  assert.deepEqual(steps, [["ownSettings"], ["ownSettings"], ["ownSettings"]])
})

test("a member that takes out the pins of its catalog stops before the review", async () => {
  const calls = await showPage(MEMBER)
  const { user, drawer, press, pins } = await openDrawer()
  await user.clear(pins())
  await press("zones.transfers.review")
  const error = within(drawer).getByText(words("zones.primaryCheck.memberNeedsPin"))
  assert.equal(pins().getAttribute("aria-describedby")?.split(" ").includes(error.id), true)
  await waitFor(() => assert.equal(document.activeElement?.id, pins().id))
  assert.equal(callsTo(calls, "PATCH", "/api/zones/sec").length, 0)
  await user.type(pins(), PIN)
  assert.equal(within(drawer).queryByText(words("zones.primaryCheck.memberNeedsPin")) === null, true)
})

test("a save again after an unknown outcome sends the same body under the same key", async () => {
  let landed = false
  const changed = {
    ...MEMBER,
    member: { ...MEMBER.member, set_here: ["primaries"] },
    secondary: { ...SECONDARY, primary_client_certificate: true },
  }
  const calls = await showPage(() => (landed ? changed : MEMBER), {
    saved: () => {
      if (landed) return json({ command: "api:8", revision: 8, warnings: [] })
      // The change lands, and the server cannot say so.
      landed = true
      return problem(409, { type: "/problems/unfinished", title: "Not settled" })
    },
  })
  const { user, drawer, press, certificate } = await openDrawer()
  await user.click(certificate())
  await press("zones.transfers.review")
  await press("settings.save")
  await within(drawer).findByText(words("zones.edit.unknown"))
  // The page read the zone again, and it holds the change already.
  await waitFor(() => assert.equal(linesOf().includes("ownSettings"), true))
  await press("settings.save")
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true))
  const sent = callsTo(calls, "PATCH", "/api/zones/sec")
  assert.equal(sent.length, 2)
  const [first, second] = sent.map((call) => ({
    key: headersOf(call).get("Idempotency-Key"),
    body: JSON.parse(String(call.init.body)) as unknown,
  }))
  assert.equal(typeof first?.key, "string")
  assert.deepEqual(first?.body, { primaries: [PRIMARY], primary_pins: [PIN], primary_client_certificate: true })
  assert.deepEqual(second, first)
})

const APART = { ...MEMBER, member: { ...MEMBER.member, set_here: ["primaries"] } }
const GIVE_BACK = words("zones.primaryCheck.return")
const giveBack = () => screen.queryByRole("button", { name: GIVE_BACK })

async function openQuestion() {
  const user = userEvent.setup()
  const button = giveBack()
  if (button === null) throw new Error("the page has no Give back to catalog")
  await user.click(button)
  const question = await screen.findByRole("alertdialog")
  const send = () => user.click(within(question).getByRole("button", { name: GIVE_BACK }))
  return { user, question, send }
}

for (const [who, zone, viewer, shown] of [
  ["a member with its own primaries has", APART, false, true],
  ["a viewer of such a member does not have", APART, true, false],
  ["a member that takes its primaries from its catalog does not have", MEMBER, false, false],
  ["a zone of no catalog does not have", ZONE, false, false],
] as const)
  test(`${who} Give back to catalog`, async () => {
    await showPage(zone, { viewer })
    assert.equal(giveBack() !== null, shown)
  })

test("a member with plain primaries of its own has the line and the button", async () => {
  await showPage({ ...APART, secondary: PLAIN })
  assert.deepEqual(linesOf(), ["ownPlain"])
  assert.equal(giveBack() !== null, true)
})

test("a member with plain primaries of its catalog has the line and no button", async () => {
  await showPage({ ...MEMBER, secondary: PLAIN })
  assert.deepEqual(linesOf(), ["fromCatalogPlain"])
  assert.equal(giveBack() === null, true)
})

test("the return asks first, then sends the three nulls, and the focus goes to the new line", async () => {
  let landed = false
  const calls = await showPage(() => (landed ? MEMBER : APART), {
    saved: () => {
      landed = true
      return json({ command: "api:8", revision: 8, warnings: [] })
    },
  })
  const { question, send } = await openQuestion()
  assert.equal(callsTo(calls, "PATCH", "/api/zones/sec").length, 0)
  const title = words("zones.primaryCheck.returnTitle", { name: "sec.test", catalog: "partner" })
  assert.equal(within(question).getByRole("heading").textContent, title)
  const text = `${words("zones.primaryCheck.returnDescription", { catalog: "partner" })} ${words("zones.primaryCheck.returnWeaker")}`
  assert.equal(within(question).getByText(text).isConnected, true)
  await send()
  assert.deepEqual(await sentOf(calls), {
    body: { primaries: null, primary_pins: null, primary_client_certificate: null },
    tag: '"7.zone"',
  })
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true))
  await screen.findByText(words("zones.primaryCheck.returned", { name: "sec.test", catalog: "partner", revision: "8" }))
  await waitFor(() => assert.deepEqual(linesOf(), ["fromCatalog"]))
  assert.equal(giveBack() === null, true)
  await waitFor(() => assert.equal(document.activeElement?.textContent, words("zones.primaryCheck.fromCatalog")))
  // A browser gives the focus to a line with a tabindex alone.
  assert.equal(document.activeElement?.getAttribute("tabindex"), "-1")
})

test("Cancel sends nothing and gives the focus back to the button", async () => {
  const calls = await showPage(APART)
  const { user, question } = await openQuestion()
  await user.click(within(question).getByRole("button", { name: words("feedback.cancel") }))
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true))
  await waitFor(() => assert.equal(document.activeElement?.textContent, GIVE_BACK))
  assert.equal(callsTo(calls, "PATCH", "/api/zones/sec").length, 0)
})

test("a return that the server refuses keeps the question open with its words", async () => {
  await showPage(APART, { saved: refuse(undefined, FIXED) })
  const { question, send } = await openQuestion()
  await send()
  await within(question).findByText(FIXED)
  assert.equal(question.isConnected, true)
})

test("a return with an unknown outcome stays open over the new read, and the next send has the same key", async () => {
  let landed = false
  const calls = await showPage(() => (landed ? MEMBER : APART), {
    saved: () => {
      if (landed) return json({ command: "api:8", revision: 8, warnings: [] })
      landed = true
      return problem(409, { type: "/problems/unfinished", title: "Not settled" })
    },
  })
  const { question, send } = await openQuestion()
  await send()
  await within(question).findByText(words("zones.primaryCheck.returnUnknown"))
  // The page read the zone again, and the change landed already.
  await waitFor(() => assert.equal(linesOf().includes("fromCatalog"), true))
  await send()
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true))
  const sent = callsTo(calls, "PATCH", "/api/zones/sec").map((call) => headersOf(call).get("Idempotency-Key"))
  assert.equal(sent.length, 2)
  assert.equal(typeof sent[0], "string")
  assert.equal(sent[1], sent[0])
})

test("the question names a shared key of the member, which stays", async () => {
  const replication = { transfer: null, notify: null, notify_key: null, primary_key: "own.key" }
  await showPage({ ...APART, replication, member: { ...MEMBER.member, set_here: ["primaries", "primary_key"] } })
  const { question } = await openQuestion()
  const text = [
    words("zones.primaryCheck.returnDescription", { catalog: "partner" }),
    words("zones.primaryCheck.returnWeaker"),
    words("zones.primaryCheck.returnKey", { key: "own.key" }),
  ].join(" ")
  assert.equal(within(question).getByText(text).isConnected, true)
})

test("after the return of a member with plain primaries, the focus is on the new line", async () => {
  let landed = false
  await showPage(() => ({ ...(landed ? MEMBER : APART), secondary: PLAIN }), {
    saved: () => {
      landed = true
      return json({ command: "api:8", revision: 8, warnings: [] })
    },
  })
  const { send } = await openQuestion()
  await send()
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true))
  await waitFor(() => assert.deepEqual(linesOf(), ["fromCatalogPlain"]))
  await waitFor(() => assert.equal(document.activeElement?.textContent, words("zones.primaryCheck.fromCatalogPlain")))
})

test("a return after an earlier one with an unknown outcome that landed has a new key", async () => {
  let own = true
  let unfinished = true
  const calls = await showPage(() => (own ? APART : MEMBER), {
    saved: () => {
      const sent = callsTo(calls, "PATCH", "/api/zones/sec").at(-1)
      const body = JSON.parse(String(sent?.init.body)) as { primaries: unknown }
      own = body.primaries !== null
      if (own || !unfinished) return json({ command: "api:8", revision: 8, warnings: [] })
      unfinished = false
      return problem(409, { type: "/problems/unfinished", title: "Not settled" })
    },
  })
  const { user, question, send } = await openQuestion()
  await send()
  await within(question).findByText(words("zones.primaryCheck.returnUnknown"))
  await waitFor(() => assert.equal(linesOf().includes("fromCatalog"), true))
  await user.click(within(question).getByRole("button", { name: words("feedback.cancel") }))
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true))
  // The button went with the change, so the focus goes to the line.
  await waitFor(() => assert.equal(document.activeElement?.textContent, words("zones.primaryCheck.fromCatalog")))

  // "Edit" gives the member primaries of its own again.
  const drawer = await openDrawer()
  await user.click(drawer.certificate())
  await drawer.press("zones.transfers.review")
  await drawer.press("settings.save")
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true))
  await waitFor(() => assert.equal(giveBack() !== null, true))

  const again = await openQuestion()
  await again.send()
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true))
  const sent = callsTo(calls, "PATCH", "/api/zones/sec").map((call) => headersOf(call).get("Idempotency-Key"))
  assert.equal(sent.length, 3)
  assert.equal(new Set(sent).size, 3)
})

test("a move of the primaries to TLS sends them with the pins, after a review of both", async () => {
  const calls = await showPage({ ...ZONE, secondary: PLAIN })
  const { user, drawer, press, primaries, pins } = await openDrawer()
  await user.clear(primaries())
  await user.type(primaries(), PRIMARY)
  await user.type(pins(), PIN)
  await press("zones.transfers.review")
  const changed = within(drawer).getAllByRole("heading", { level: 3 })
  assert.deepEqual(
    changed.map((heading) => heading.textContent),
    [words(PRIMARIES), words(PINS)],
  )
  assert.equal(within(drawer).queryByText(words("zones.primaryCheck.losesEncryption")) === null, true)
  await press("settings.save")
  const { body } = await sentOf(calls)
  assert.deepEqual(body, { primaries: [PRIMARY], primary_pins: [PIN], primary_client_certificate: false })
})

test("a move to plain DNS stops at the pins, then the review says what is lost", async () => {
  const calls = await showPage(ZONE)
  const { user, drawer, press, primaries, pins } = await openDrawer()
  await user.clear(primaries())
  await user.type(primaries(), "10.0.0.53")
  await press("zones.transfers.review")
  assert.equal(within(drawer).getByText(words("zones.newSecondary.plainPins")).isConnected, true)
  await waitFor(() => assert.equal(document.activeElement?.id, pins().id))
  await user.clear(pins())
  await press("zones.transfers.review")
  assert.equal(within(drawer).getByText(words("zones.primaryCheck.losesEncryption")).isConnected, true)
  await press("settings.save")
  const { body } = await sentOf(calls)
  assert.deepEqual(body, { primaries: ["10.0.0.53"], primary_pins: null, primary_client_certificate: null })
})

test("no primary stops before the review, with the words and the focus at the primaries", async () => {
  const calls = await showPage(ZONE)
  const { user, drawer, press, primaries } = await openDrawer()
  await user.clear(primaries())
  await press("zones.transfers.review")
  const error = within(drawer).getByText(words("zones.primaryCheck.noPrimaries"))
  assert.equal(primaries().getAttribute("aria-describedby")?.split(" ").includes(error.id), true)
  await waitFor(() => assert.equal(document.activeElement?.id, primaries().id))
  assert.equal(callsTo(calls, "PATCH", "/api/zones/sec").length, 0)
})

test("a refusal of one plain primary shows under the primaries with its line", async () => {
  const detail = '"nonsense" is not an address.'
  const calls = await showPage({ ...ZONE, secondary: PLAIN }, { saved: refuse("primaries[1]", detail) })
  const { user, drawer, press, primaries } = await openDrawer()
  await user.type(primaries(), "{Enter}nonsense")
  await press("zones.transfers.review")
  await press("settings.save")
  assert.deepEqual((await sentOf(calls)).body, { primaries: ["10.0.0.53:53", "nonsense"] })
  const said = words("zones.refusedEntry", { title: "Invalid configuration", entry: "2", detail })
  const error = await within(drawer).findByText(said)
  assert.equal(primaries().getAttribute("aria-describedby")?.split(" ").includes(error.id), true)
  await waitFor(() => assert.equal(document.activeElement?.id, primaries().id))
})
