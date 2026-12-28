// The tab "Signing" on the page of a zone: when it is there, when it reads, what each account sees, and
// its answers. Each assert compares a text, a count or a boolean, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"
import type { Rights, Role } from "@/lib/session/store"

import { english, json, problem } from "../../../helpers.ts"
import { callsTo, documentAnswer, renderPage, serve } from "../../../render-page.tsx"

const words = (key: string, values: Record<string, string> = {}) =>
  Object.entries(values).reduce((text, [name, value]) => text.replace(`{{${name}}}`, value), String(english(key)))

const PATH = "/api/zones/home/signing"
const ZONE = {
  id: "home",
  name: "home.example.",
  kind: "primary",
  state: "static",
  enabled: true,
  serial: 7,
  can_sign: true,
  ns_ttl: { set: null, in_force: 3600 },
}
const KEY = { tag: 60485, algorithm: "ecdsap256sha256", role: "csk", state: "active", dnskey: "257 3 13 oJMR" }
const SIGNED = {
  zone: "home",
  name: "home.example.",
  state: "signed",
  keys: [KEY],
  ds: [{ tag: 60485, record: "60485 13 2 D4B7", state: "add_now" }],
  warnings: [{ code: "backup_needs_passphrase" }],
  serial: 9,
  source_serial: 7,
  signatures_end: 4_000_000_000,
  renewal: { due_at: 3_990_000_000 },
}
const HELD = { ...SIGNED, state: "held", serial: undefined, source_serial: undefined, signatures_end: undefined }

// Each read of the signing takes the next answer, and the last one stays.
function open(
  answers: readonly (() => Response)[],
  { zone = ZONE, at = "/zones/home/?tab=signing", role, rights }: Opened = {},
) {
  let reads = 0
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/home") return json(zone, 200, { etag: '"7.zone"' })
    if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" })
    if (path === PATH && request.method === "GET") return answers[Math.min(reads++, answers.length - 1)]?.()
    return undefined
  })
  const page = renderPage(ZonePage, { route: "zones/$id", at, role, rights })
  return { ...page, reads: () => callsTo(calls, "GET", PATH).length }
}
type Opened = { zone?: Record<string, unknown>; at?: string; role?: Role; rights?: Rights }

const answer = (body: unknown) => () => json(body)
const busy =
  (seconds = "0") =>
  () => {
    const { body } = problem(503, { type: "/problems/signing-busy", title: "Busy", detail: "A change holds the zones" })
    return new Response(body, {
      status: 503,
      headers: { "content-type": "application/problem+json", "retry-after": seconds },
    })
  }
const tabNames = () => screen.getAllByRole("tab").map((tab) => tab.textContent)
const panel = () => screen.findByRole("tabpanel", { name: words("zones.tabs.signing") })
const shows = async (key: string) => (await screen.findAllByText(words(key))).length

test("a zone with no can_sign has no tab and sends no read, and the address of the tab opens the records", async () => {
  for (const can_sign of [undefined, false]) {
    const page = open([answer(SIGNED)], { zone: { ...ZONE, can_sign } })
    await screen.findByRole("tab", { name: words("zones.tabs.records") })
    assert.deepEqual(tabNames(), [words("zones.tabs.records"), words("zones.tabs.settings")])
    assert.equal(screen.getByRole("tab", { name: words("zones.tabs.records") }).getAttribute("aria-selected"), "true")
    assert.equal(page.reads(), 0)
    page.unmount()
  }
})

test("the tab reads the signing when it opens, on each open and on Read again, and not before", async () => {
  const user = userEvent.setup()
  const { reads, router } = open([answer(SIGNED)], { at: "/zones/home/" })
  await screen.findByRole("tab", { name: words("zones.tabs.signing") })
  assert.equal(reads(), 0)
  await user.click(screen.getByRole("tab", { name: words("zones.tabs.signing") }))
  await screen.findByRole("heading", { name: words("zones.signing.state.signed") })
  assert.equal(router.state.location.searchStr, "?tab=signing")
  assert.equal(reads(), 1)
  await user.click(screen.getByRole("button", { name: words("zones.readAgain") }))
  await waitFor(() => assert.equal(reads(), 2))
  await user.click(screen.getByRole("tab", { name: words("zones.tabs.records") }))
  await user.click(screen.getByRole("button", { name: words("zones.readAgain") }))
  await new Promise((done) => setTimeout(done, 50))
  assert.equal(reads(), 2)
  await user.click(screen.getByRole("tab", { name: words("zones.tabs.signing") }))
  await waitFor(() => assert.equal(reads(), 3))
})

const RIGHTS: readonly [string, Opened][] = [
  [
    "view on zones",
    { role: "limited", rights: { admin: false, sections: [{ section: "zones", level: "view" }], zones: [] } },
  ],
  [
    "view on this zone",
    { role: "limited", rights: { admin: false, sections: [], zones: [{ zone: "home.example.", level: "view" }] } },
  ],
  [
    "modify on this zone",
    { role: "limited", rights: { admin: false, sections: [], zones: [{ zone: "home.example.", level: "modify" }] } },
  ],
  [
    "modify on zones",
    { role: "limited", rights: { admin: false, sections: [{ section: "zones", level: "modify" }], zones: [] } },
  ],
  ["administrator", { role: "admin" }],
]
for (const [name, account] of RIGHTS) {
  const stops = name === "modify on zones" || name === "administrator"
  test(`an account with ${name} sees the whole tab of a signed zone, ${stops ? "with" : "without"} Stop signing`, async () => {
    const page = open([answer(SIGNED)], account)
    const tab = within(await panel())
    await tab.findByRole("heading", { name: words("zones.signing.state.signed") })
    assert.equal(tab.getAllByText(words("zones.signing.serials", { serial: "9", source: "7" })).length, 1)
    assert.equal(tab.getAllByText(words("zones.signing.warning.backup_needs_passphrase")).length, 1)
    assert.equal(tab.getAllByRole("row").length, 2)
    assert.deepEqual(
      tab.getAllByRole("button").map((button) => button.getAttribute("aria-label") ?? button.textContent),
      [
        words("zones.signing.serialsAbout"),
        ...(stops ? ["Stop signing"] : []),
        words("yourAccount.copy"),
        words("zones.signing.openKey", { tag: "60485" }),
      ],
    )
    page.unmount()
    open([answer(HELD)], account)
    const decides = name === "administrator"
    assert.equal(await shows(decides ? "zones.signing.heldYou" : "zones.signing.heldAdmin"), 1)
    assert.equal(screen.queryAllByText(words(decides ? "zones.signing.heldAdmin" : "zones.signing.heldYou")).length, 0)
  })
}

test("a zone that is not signed says so, with Sign zone and no state line", async () => {
  open([answer({ ...HELD, state: "not_signed", keys: [], ds: [], warnings: [] })])
  assert.equal(await shows("zones.signing.emptyTitle"), 1)
  assert.deepEqual(
    within(await panel())
      .queryAllByRole("button")
      .map((button) => button.textContent),
    ["Sign zone"],
  )
})

test("a zone that is turned off says that, and not that it waits for signatures", async () => {
  const waits = { ...HELD, state: "waits", stop: "waits_for_signature", ds: [], warnings: [] }
  open([answer(waits)], { zone: { ...ZONE, enabled: false } })
  const tab = await panel()
  const heading = await within(tab).findByRole("heading", { name: words("zones.signing.stateOff") })
  assert.equal(heading.textContent, "Turned off")
  assert.equal(within(tab).queryAllByText(words("zones.signing.off")).length, 1)
  assert.equal(within(tab).queryAllByText(words("zones.signing.state.waits")).length, 0)
})

const DS = SIGNED.ds[0]
const waiting = (wait: Record<string, unknown>, parts: Record<string, unknown> = {}) =>
  answer({ ...SIGNED, ds: [{ ...DS, state: "wait", wait }], ...parts })
const LINE = "home.example. IN DS 60485 13 2 D4B7"
// The section of the DS record, which has the heading `title`.
async function dsSection(title: string) {
  const heading = await within(await panel()).findByRole("heading", { name: words(`zones.signing.ds.${title}`) })
  const section = heading.closest("section")
  assert.ok(section)
  return within(section)
}
type Section = Awaited<ReturnType<typeof dsSection>>
const copies = (section: Section) => section.queryAllByRole("button", { name: words("yourAccount.copy") }).length
const boxes = (section: Section) => section.queryAllByRole("checkbox").length
const compare = { name: words("zones.signing.ds.compare") }

test("a DS record that can go to the parent zone has its four parts, and Copy takes the whole line", async () => {
  const user = userEvent.setup()
  open([answer(SIGNED)])
  const section = await dsSection("titleAdd")
  assert.deepEqual(
    section.getAllByRole("definition").map((part) => part.textContent),
    ["60485", "13", "2", "D4B7"],
  )
  assert.equal(section.queryAllByRole("button", compare).length, 0)
  await user.click(section.getByRole("button", { name: words("yourAccount.copy") }))
  assert.equal(await navigator.clipboard.readText(), LINE)
})

test("a DS record that must wait stands in a folded part, and Copy comes with the box alone", async () => {
  const user = userEvent.setup()
  open([
    waiting({ reason: "parent_routed", proved_seconds: 172_800, needed_seconds: 604_800 }),
    waiting({ reason: "servers" }),
  ])
  const section = await dsSection("titleWait")
  assert.equal(section.getAllByText("The wait is at 2 of 7 days.").length, 1)
  assert.equal(section.getByText(LINE).closest("[hidden]") === null, false)
  assert.equal(section.getByRole("button", compare).getAttribute("aria-expanded"), "false")
  await user.click(section.getByRole("button", compare))
  assert.equal(section.getByText(LINE).closest("[hidden]") === null, true)
  assert.equal(copies(section), 0)
  await user.click(section.getByRole("checkbox", { name: words("zones.signing.ds.private", { span: "7 days" }) }))
  assert.equal(copies(section), 1)
  // A new read of the same record keeps the box and the open part.
  await user.click(screen.getByRole("button", { name: words("zones.readAgain") }))
  await screen.findByText(words("zones.signing.ds.noLook"))
  const again = await dsSection("titleWait")
  assert.equal(again.getByRole("checkbox").getAttribute("aria-checked"), "true")
  assert.equal(copies(again), 1)
})

test("the box is off for the record of another zone", async () => {
  const user = userEvent.setup()
  open([waiting({ reason: "parent_routed" }), waiting({ reason: "servers" }, { zone: "lab" })])
  const section = await dsSection("titleWait")
  await user.click(section.getByRole("button", compare))
  await user.click(section.getByRole("checkbox"))
  await user.click(screen.getByRole("button", { name: words("zones.readAgain") }))
  await screen.findByText(words("zones.signing.ds.noLook"))
  const again = await dsSection("titleWait")
  assert.equal(copies(again), 0)
  assert.equal(again.getByRole("button", compare).getAttribute("aria-expanded"), "false")
})

test("no wait of the server gives Copy before the box", async () => {
  const user = userEvent.setup()
  for (const reason of ["caches", "servers", "server_list", "parent_routed", "key_change", "facts_unknown", "moon"]) {
    const page = open([waiting({ reason })])
    const section = await dsSection("titleWait")
    await user.click(section.getByRole("button", compare))
    assert.equal(copies(section), 0, reason)
    assert.equal(boxes(section), reason === "servers" || reason === "parent_routed" ? 1 : 0, reason)
    page.unmount()
  }
})

test("a record of a key that does not sign the zone has no box and no Copy, also after the box was on", async () => {
  const user = userEvent.setup()
  open([waiting({ reason: "parent_routed" }), waiting({ reason: "other_key_file" })])
  const section = await dsSection("titleWait")
  await user.click(section.getByRole("button", compare))
  await user.click(section.getByRole("checkbox"))
  await user.click(screen.getByRole("button", { name: words("zones.readAgain") }))
  const mark = await screen.findByText(words("zones.signing.ds.never"))
  assert.equal(mark.classList.contains("text-crimson"), true)
  const again = await dsSection("titleWait")
  assert.equal(copies(again), 0)
  assert.equal(boxes(again), 0)
})

test("the servers of the last look stand in a table, with what the table leaves out under it", async () => {
  const unconfirmed = [
    { server: "192.0.2.53:53", reason: "silent", origin: "delegation" },
    { server: "[2001:db8::53]:53", reason: "behind", origin: "notify" },
  ]
  open([
    waiting({
      reason: "servers",
      last_look: { at: 1_766_900_000, whole: false, more: true, withheld: 2, unconfirmed },
    }),
  ])
  const section = await dsSection("titleWait")
  const table = within(section.getByRole("table", { name: words("zones.signing.ds.lookTitle") }))
  assert.deepEqual(
    table.getAllByRole("columnheader").map((head) => head.textContent),
    ["Address", "Named by", "Answer"],
  )
  const rows = table.getAllByRole("row").slice(1)
  assert.match(rows[0]?.textContent ?? "", /^192\.0\.2\.53:53.*The parent zone.*No answer/)
  assert.match(rows[1]?.textContent ?? "", /^\[2001:db8::53\]:53.*A notify list.*An older version/)
  assert.equal(section.getAllByText("2 more servers that this account cannot see").length, 1)
  assert.equal(section.getAllByText(words("zones.signing.ds.more")).length, 1)
  assert.equal(section.getAllByText(words("zones.signing.ds.notWhole")).length, 1)
})

test("two DS records say which key each one names, and one record does not", async () => {
  const page = open([answer(SIGNED)])
  await dsSection("titleAdd")
  assert.equal(screen.queryAllByText(/^This is the record of the key/).length, 0)
  page.unmount()
  const second = { tag: 7, record: "7 13 2 AB", state: "wait", wait: { reason: "other_key" } }
  open([answer({ ...SIGNED, ds: [DS, second] })])
  await dsSection("titleWait")
  assert.deepEqual(
    screen.getAllByText(/^This is the record of the key/).map((line) => line.textContent),
    ["This is the record of the key 60485.", "This is the record of the key 7."],
  )
})

test("a key has Copy in its panel only while its DS record can go to the parent zone", async () => {
  // user-event gives the page a clipboard.
  const user = userEvent.setup()
  const openKey = async () =>
    user.click(await screen.findByRole("button", { name: words("zones.signing.openKey", { tag: "60485" }) }))
  const page = open([answer(SIGNED)])
  await openKey()
  const drawer = within(
    await screen.findByRole("dialog", { name: words("zones.signing.panelTitle", { tag: "60485" }) }),
  )
  assert.equal(drawer.getAllByRole("button", { name: words("yourAccount.copy") }).length, 1)
  assert.equal(
    (drawer.getByLabelText(words("zones.signing.dnskey")) as HTMLTextAreaElement).value,
    "home.example. IN DNSKEY 257 3 13 oJMR",
  )
  page.unmount()
  open([answer({ ...SIGNED, ds: [{ ...SIGNED.ds[0], state: "wait" }] })])
  await openKey()
  const waits = within(await screen.findByRole("dialog"))
  assert.equal(waits.queryAllByRole("button", { name: words("yourAccount.copy") }).length, 0)
  assert.equal(waits.getAllByText(words("zones.signing.keyWait")).length, 1)
  assert.equal(waits.getAllByText(words("zones.signing.ds.followStop")).length, 1)
  assert.equal(waits.getAllByText("home.example. IN DNSKEY 257 3 13 oJMR").length, 1)
})

test("the first signing-busy gets one more read, and the second one shows with Try again", async () => {
  const user = userEvent.setup()
  const { reads } = open([busy(), busy(), answer(SIGNED)])
  await user.click(await screen.findByRole("button", { name: words("feedback.tryAgain") }))
  await screen.findByRole("heading", { name: words("zones.signing.state.signed") })
  assert.equal(reads(), 3)
})

test("a signing-busy that ends before the second read shows no problem", async () => {
  const { reads } = open([busy(), answer(SIGNED)])
  await screen.findByRole("heading", { name: words("zones.signing.state.signed") })
  assert.equal(reads(), 2)
  assert.equal(screen.queryAllByRole("alert").length, 0)
})

test("another failure shows the words of the server at once", async () => {
  const unread = () => problem(500, { type: "/problems/signing-unread", title: "Not read", detail: "The read broke" })
  const { reads } = open([unread])
  assert.equal((await screen.findAllByText("The read broke")).length, 1)
  assert.equal(reads(), 1)
})

test("a read that fails after a good one keeps the values, with its problem", async () => {
  const user = userEvent.setup()
  open([answer(SIGNED), () => problem(500, { type: "/problems/signing-unread", title: "Not read" })])
  await screen.findByRole("heading", { name: words("zones.signing.state.signed") })
  await user.click(screen.getByRole("button", { name: words("zones.readAgain") }))
  assert.equal((await screen.findByRole("alert")).textContent, "Not read")
  assert.equal(screen.getAllByRole("heading", { name: words("zones.signing.state.signed") }).length, 1)
})

test("a zone that is gone at the read of the signing shows the page of a zone that is gone", async () => {
  open([() => problem(404, { type: "/problems/no-such-zone", title: "No such zone" })])
  assert.equal((await screen.findAllByText(words("zones.notFound", { id: "home" }))).length, 1)
  assert.equal(screen.queryAllByRole("tab").length, 0)
})
