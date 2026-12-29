// The block "The key changes" on the tab "Signing": where it stands, which step is the present one, and what a
// person can copy. A DS record that comes or goes too early makes the zone fail for each resolver that checks
// signatures. Each assert compares a text, a count or a boolean, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"
import type { Rights, Role } from "@/lib/session/store"

import { english, json } from "../../../helpers.ts"
import { callsTo, documentAnswer, renderPage, serve } from "../../../render-page.tsx"

const words = (key: string, values: Record<string, string> = {}) =>
  Object.entries(values).reduce((text, [name, value]) => text.replace(`{{${name}}}`, value), String(english(key)))
const steps = (key: string, values?: Record<string, string>) => words(`zones.signing.steps.${key}`, values)

const PATH = "/api/zones/home/signing"
const NAME = "home.example."
const ZONE = { id: "home", name: NAME, kind: "primary", state: "static", enabled: true, serial: 7, can_sign: true }
const OLD = "4711 13 2 AA"
const NEW = "60485 13 2 BB"
const OTHER = "9 13 4 CC"
const key = (tag: number, state: string, role = "csk") => ({
  tag,
  algorithm: "ecdsap256sha256",
  role,
  state,
  dnskey: `257 3 13 key${tag}`,
})
const EDITS = {
  parent_seen: true,
  steps: [
    { action: "add", records: [NEW] },
    { action: "withdraw", records: [OLD], only_after: NEW },
  ],
  look_at_set: false,
}
const ROLLOVER = {
  seen: "0".repeat(32),
  role: "csk",
  stage: "doubled",
  goal: "finish",
  goal_since: 1_766_900_000,
  next: "parent",
  can: ["finish", "cancel", "confirm_parent"],
  look: "now",
  failing: false,
  looked_at: 1_766_900_000,
  parent_edits: EDITS,
}
type Parts = Record<string, unknown>
const waits = (tag: number, record: string, reason = "key_change") => ({ tag, record, state: "wait", wait: { reason } })
const changing = (parts: Parts = {}, more: Parts = {}) => ({
  zone: "home",
  name: NAME,
  state: "signed",
  parent_kind: "public",
  keys: [key(4711, "active"), key(60485, "incoming")],
  ds: [waits(4711, OLD), waits(60485, NEW)],
  warnings: [],
  serial: 9,
  source_serial: 7,
  signatures_end: 4_000_000_000,
  renewal: { due_at: 3_990_000_000 },
  rollover: { ...ROLLOVER, ...parts },
  ...more,
})

type Account = { role?: Role; rights?: Rights }
// Each read of the signing takes the next answer, and the last one stays.
function open(answers: readonly unknown[], account: Account = {}, zone: Parts = {}) {
  let reads = 0
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/home") return json({ ...ZONE, ...zone }, 200, { etag: '"7.zone"' })
    if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" })
    if (path === PATH && request.method === "GET") return json(answers[Math.min(reads++, answers.length - 1)])
    return undefined
  })
  const page = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=signing", ...account })
  return { ...page, reads: () => callsTo(calls, "GET", PATH).length }
}
async function block() {
  const section = (await screen.findByRole("heading", { name: steps("title") })).closest("section")
  assert.ok(section)
  return section
}
const textsOf = (elements: readonly HTMLElement[]) => elements.map((element) => element.textContent)
const listed = (section: HTMLElement) =>
  within(within(section).getByRole("list", { name: steps("stepsTitle") })).getAllByRole("listitem")
const present = (section: HTMLElement) =>
  textsOf(listed(section).filter((item) => item.getAttribute("aria-current") === "step"))
const copies = () => screen.queryAllByRole("button", { name: words("yourAccount.copy") }).length
const READ = { name: steps("read") }

test("the block names both keys and marks the step of now in words and for a screen reader", async () => {
  open([changing()])
  const section = await block()
  assert.equal(within(section).getAllByText("The key 60485 comes, and the key 4711 goes.").length, 1)
  assert.deepEqual(present(section), [`${steps("now")} ${steps("step.parentFinish")}`])
  assert.deepEqual(textsOf(listed(section)), [
    `${steps("done")} ${steps("step.shown")}`,
    `${steps("now")} ${steps("step.parentFinish")}`,
    steps("step.dsFinishCsk"),
    steps("step.dropOld"),
  ])
})

test("no text of the tab asks a person to wait with a DS record that a step asks for", async () => {
  open([changing()])
  await block()
  assert.equal(screen.queryAllByRole("heading", { name: words("zones.signing.ds.titleWait") }).length, 0)
  assert.equal(screen.queryAllByText(words("zones.signing.ds.reason.key_change")).length, 0)
})

test("a DS record that is not in the change keeps its section, and says which key it names", async () => {
  const zsk = { role: "zsk", stage: "published", next: "waits", parent_edits: undefined }
  const keys = [key(4711, "active", "zsk"), key(60485, "incoming", "zsk"), key(7, "active", "ksk")]
  const page = open([changing(zsk, { keys, ds: [{ tag: 7, record: "7 13 2 DD", state: "add_now" }] })])
  const section = await block()
  assert.equal((await screen.findAllByRole("heading", { name: words("zones.signing.ds.titleAdd") })).length, 1)
  assert.doesNotMatch(section.textContent ?? "", /parent zone|DS record/)
  assert.equal(within(section).queryAllByRole("button", { name: steps("read") }).length, 0)
  page.unmount()
  open([changing({}, { ds: [waits(60485, NEW), waits(7, "7 13 2 DD", "servers")] })])
  await block()
  assert.equal(screen.getAllByText(words("zones.signing.ds.ofKey", { tag: "7" })).length, 1)
})

test("while a ZSK changes, a DS record that waits for it keeps its section, and the panel says to wait", async () => {
  const user = userEvent.setup()
  const zsk = { role: "zsk", stage: "published", next: "waits", parent_edits: undefined }
  const keys = [key(4711, "active", "zsk"), key(60485, "incoming", "zsk"), key(7, "active", "ksk")]
  open([changing(zsk, { keys, ds: [waits(7, "7 13 2 DD")] })])
  await block()
  assert.equal(screen.getAllByRole("heading", { name: words("zones.signing.ds.titleWait") }).length, 1)
  assert.equal(screen.getAllByText(words("zones.signing.ds.zskChange")).length, 1)
  assert.equal(screen.getAllByText(words("zones.signing.ds.leave")).length, 1)
  await user.click(screen.getByRole("button", { name: words("zones.signing.openKey", { tag: "7" }) }))
  const drawer = within(await screen.findByRole("dialog"))
  assert.equal(drawer.getAllByText(words("zones.signing.keyWait")).length, 1)
  assert.equal(drawer.queryAllByText(words("zones.signing.keyInSteps")).length, 0)
})

test("the edits stand in the order of the server, and only the record to add has Copy", async () => {
  const user = userEvent.setup()
  open([changing()])
  const section = await block()
  const text = section.textContent ?? ""
  const order = [
    words("zones.signing.ds.followStop"),
    steps("readAgain"),
    steps("read"),
    steps("add"),
    steps("onlyAfter"),
    steps("delete_one"),
    `IN DS ${OLD}`,
  ]
  const places = order.map((part) => text.indexOf(part))
  assert.equal(places.includes(-1), false)
  assert.deepEqual(
    places,
    places.toSorted((a, b) => a - b),
  )
  assert.deepEqual(textsOf(within(section).getAllByRole("definition")), ["60485", "13", "2", "BB"])
  assert.equal(copies(), 1)
  await user.click(within(section).getByRole("button", { name: words("yourAccount.copy") }))
  assert.equal(await navigator.clipboard.readText(), `${NAME} IN DS ${NEW}`)
})

test("a look that did not judge each record gives the work by hand and no edit that deletes", async () => {
  open([changing({ parent_edits: { ...EDITS, look_at_set: true, look_at_types: NEW } })])
  const section = await block()
  assert.equal(within(section).queryAllByText(steps("delete_one")).length, 0)
  assert.equal(within(section).getAllByText(steps("setFirst")).length, 1)
  assert.equal(within(section).getAllByText(steps("setLast", { tag: "4711" })).length, 1)
  const text = section.textContent ?? ""
  assert.equal(text.indexOf(steps("known")) < text.indexOf(`IN DS ${OLD}`), true)
  assert.equal(text.indexOf(steps("known")) > -1, true)
  assert.equal(copies(), 1)
})

test("nothing of the list shows after an edit that the console does not know", async () => {
  const strange = [{ action: "swap", records: [OTHER] }, EDITS.steps[1]]
  open([changing({ parent_edits: { ...EDITS, steps: strange } })])
  const section = await block()
  assert.equal(within(section).getAllByText(steps("editUnknown")).length, 1)
  assert.doesNotMatch(section.textContent ?? "", new RegExp(`${OTHER}|${OLD}|${NEW}`))
  assert.equal(copies(), 0)
})

test("with no look that counts, no step is the one of now and nothing can be copied", async () => {
  for (const [look, looked_at, key] of [
    ["none", undefined, "lookNone"],
    ["stopped", 1_766_900_000, "lookStopped"],
  ] as const) {
    const page = open([changing({ look, looked_at, next: undefined, parent_edits: undefined })])
    const section = await block()
    assert.deepEqual(present(section), [], look)
    assert.equal(within(section).getAllByText(steps(key)).length, 1, look)
    assert.equal(within(section).queryAllByRole("button", { name: steps("read") }).length, 0, look)
    assert.equal(copies(), 0, look)
    page.unmount()
  }
})

test("a step that waits shows its waits as a list and who does not confirm it as a table", async () => {
  const wait = { kind: "dnskey", proved_seconds: 172_800, needed_seconds: 604_800, running: false, over: false }
  const missing = [
    { of: "zone", reason: "silent", server: "192.0.2.53:53", origin: "delegation" },
    { of: "parent", reason: "names_neither" },
    { of: "zone", reason: "server_list" },
  ]
  open([changing({ stage: "published", next: "waits", waits: [wait], missing, hidden: 2, parent_edits: undefined })])
  const section = await block()
  const list = within(section).getByRole("list", { name: steps("waitsTitle") })
  assert.deepEqual(textsOf(within(list).getAllByRole("listitem")), [
    `The wait for the old key set is at 2 of 7 days.${steps("waitStands")}${steps("waitFirst")}`,
  ])
  const table = within(section).getByRole("table", { name: steps("missingTitle") })
  assert.deepEqual(textsOf(within(table).getAllByRole("columnheader")), ["Address", "Named by", "Answer"])
  const rows = textsOf(within(table).getAllByRole("row").slice(1))
  assert.match(rows[0] ?? "", /^192\.0\.2\.53:53.*The parent zone.*No answer/)
  assert.equal(within(section).getAllByText(steps("reason.zone.server_list")).length, 1)
  assert.equal(within(section).getAllByText(/^2 servers are not in this list/).length, 1)
})

test("Read the steps again reads the zone, and the block follows the new answer", async () => {
  const user = userEvent.setup()
  const { reads } = open([
    changing(),
    changing({ next: "last_step", parent_edits: undefined }),
    changing({}, { rollover: undefined, ds: [] }),
  ])
  await user.click(within(await block()).getByRole("button", READ))
  await waitFor(async () => assert.deepEqual(present(await block()), [`${steps("now")} ${steps("step.dropOld")}`]))
  assert.equal(reads(), 2)
  assert.equal(copies(), 0)
  await user.click(screen.getByRole("button", { name: words("zones.readAgain") }))
  await waitFor(() => assert.equal(screen.queryAllByRole("heading", { name: steps("title") }).length, 0))
})

test("a frozen zone keeps its edits and says that no step comes before the thaw", async () => {
  open([changing({ next: undefined })], {}, { state: "frozen" })
  const section = await block()
  assert.deepEqual(present(section), [])
  assert.equal(within(section).getAllByText(steps("frozen")).length, 1)
  assert.equal(within(section).getAllByText(steps("add")).length, 1)
})

test("an account that can only view the zone sees the block, and nothing in it changes the zone", async () => {
  const rights: Rights = { admin: false, sections: [], zones: [{ zone: NAME, level: "view" }] }
  open([changing()], { role: "limited", rights })
  const section = await block()
  assert.deepEqual(
    textsOf(within(section).getAllByRole("button")).filter((name) => name !== words("yourAccount.copy")),
    [steps("read")],
  )
})

test("the panel of a key that changes sends to the steps and has no Copy", async () => {
  const user = userEvent.setup()
  open([changing()])
  await user.click(await screen.findByRole("button", { name: words("zones.signing.openKey", { tag: "60485" }) }))
  const drawer = within(await screen.findByRole("dialog"))
  assert.equal(drawer.getAllByText(words("zones.signing.keyInSteps")).length, 1)
  // A name of local use has the same panel, and no parent zone.
  assert.doesNotMatch(words("zones.signing.keyInSteps"), /parent/)
  assert.equal(drawer.queryAllByText(words("zones.signing.keyWait")).length, 0)
  assert.equal(drawer.queryAllByRole("button", { name: words("yourAccount.copy") }).length, 0)
})
