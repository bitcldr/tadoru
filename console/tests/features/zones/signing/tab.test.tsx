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
  test(`an account with ${name} sees the whole tab, with no button that changes the zone`, async () => {
    const page = open([answer(SIGNED)], account)
    const tab = within(await panel())
    await tab.findByRole("heading", { name: words("zones.signing.state.signed") })
    assert.equal(tab.getAllByText(words("zones.signing.serials", { serial: "9", source: "7" })).length, 1)
    assert.equal(tab.getAllByText(words("zones.signing.warning.backup_needs_passphrase")).length, 1)
    assert.equal(tab.getAllByRole("row").length, 2)
    assert.deepEqual(
      tab.getAllByRole("button").map((button) => button.getAttribute("aria-label")),
      [words("zones.signing.serialsAbout"), words("zones.signing.openKey", { tag: "60485" })],
    )
    page.unmount()
    open([answer(HELD)], account)
    const decides = name === "administrator"
    assert.equal(await shows(decides ? "zones.signing.heldYou" : "zones.signing.heldAdmin"), 1)
    assert.equal(screen.queryAllByText(words(decides ? "zones.signing.heldAdmin" : "zones.signing.heldYou")).length, 0)
  })
}

test("a zone that is not signed says so, with no button and no state line", async () => {
  open([answer({ ...HELD, state: "not_signed", keys: [], ds: [], warnings: [] })])
  assert.equal(await shows("zones.signing.emptyTitle"), 1)
  assert.equal(within(await panel()).queryAllByRole("button").length, 0)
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

test("the tab says nothing about a DS record, whatever its state is", async () => {
  for (const state of ["add_now", "wait"]) {
    const page = open([answer({ ...SIGNED, ds: [{ ...SIGNED.ds[0], state }] })])
    const tab = await panel()
    await within(tab).findByRole("heading", { name: words("zones.signing.state.signed") })
    assert.doesNotMatch(tab.textContent ?? "", /\bDS\b|60485 13 2/)
    page.unmount()
  }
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
