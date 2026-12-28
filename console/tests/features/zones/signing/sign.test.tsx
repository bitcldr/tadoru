// "Sign zone" on the page of a zone: who gets it, what it sends, and what each answer of the server does. Each
// assert compares a text, a count or a boolean, never an element.
import assert from "node:assert/strict"

import { fireEvent, screen, waitFor, within } from "@testing-library/react"
import userEvent, { type UserEvent } from "@testing-library/user-event"
import { afterEach, beforeEach, test, vi } from "vitest"

import { toast } from "sonner"

import { ZonePage } from "@/features/zones/zone-page"
import type { Rights, Role } from "@/lib/session/store"

import { json, problem } from "../../../helpers.ts"
import { callsTo, documentAnswer, renderPage, serve } from "../../../render-page.tsx"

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
const KEY = { tag: 60485, algorithm: "ed25519", role: "csk", state: "active", dnskey: "257 3 15 AA" }
const NONE = {
  zone: "home",
  name: "home.example.",
  state: "not_signed",
  keys: [] as object[],
  ds: [],
  warnings: [],
  algorithm: "ecdsap256sha256",
  denial: "nsec",
  signature_days: 30,
}
const SIGNED = { ...NONE, state: "signed", keys: [KEY], serial: 9, source_serial: 7, signatures_end: 4_000_000_000 }
const MARK = "0123456789abcdef0123456789abcdef"
const OTHER_MARK = "f".repeat(32)
const ENDS = {
  ends: [
    { action: "leave", at: 1_766_900_000, command: "c1" },
    { action: "delete", at: 1_766_800_000, command: "c2" },
  ],
  more: 3,
}
const MADE = { key: { outcome: "made", tag: 60485, algorithm: "ecdsap256sha256" }, revision: 8 }

const sections = (level: "view" | "modify"): Rights => ({
  admin: false,
  sections: [{ section: "zones", level }],
  zones: [],
})
type Account = { role?: Role; rights?: Rights }
const ADMIN: Account = { role: "admin" }
const MODIFIES: Account = { role: "limited", rights: sections("modify") }

// Each send takes the next answer, and the last one stays. `reads` gives the signing of each read.
function open(
  answers: readonly (() => Response)[],
  { zone = {}, reads = [NONE], account = ADMIN }: { zone?: object; reads?: readonly object[]; account?: Account } = {},
) {
  let sent = 0
  let read = 0
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/home") return json({ ...ZONE, ...zone }, 200, { etag: '"7.zone"' })
    if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" })
    if (path === PATH && request.method === "GET") return json(reads[Math.min(read++, reads.length - 1)])
    if (path === PATH && request.method === "PUT") return answers[Math.min(sent++, answers.length - 1)]?.()
    return undefined
  })
  const page = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=signing", ...account })
  const puts = () => callsTo(calls, "PUT", PATH)
  return {
    ...page,
    puts,
    bodies: () => puts().map(({ init }) => JSON.parse(String(init?.body)) as Record<string, unknown>),
    keys: () => puts().map(({ init }) => new Headers(init?.headers).get("idempotency-key")),
    ifMatches: () => puts().filter(({ init }) => new Headers(init?.headers).has("if-match")).length,
    gets: () => callsTo(calls, "GET", PATH).length,
  }
}
const refuses =
  (status: number, type: string, rest: object = {}) =>
  () =>
    problem(status, { type: `/problems/${type}`, title: "The title", detail: "The words of the server.", ...rest })
const answers = (body: unknown) => () => json(body)

const panel = async () => within(await screen.findByRole("tabpanel", { name: "Signing" }))
const drawer = () => within(screen.getByRole("dialog", { name: "Sign zone" }))
const drawers = () => screen.queryAllByRole("dialog", { name: "Sign zone" }).length
const send = () => drawer().getByRole("button", { name: "Sign zone" }) as HTMLButtonElement
async function openForm(user: UserEvent) {
  await user.click(await (await panel()).findByRole("button", { name: "Sign zone" }))
  await screen.findByRole("dialog", { name: "Sign zone" })
}
// Waits until the button is on again: the send and the read after it ended.
const settled = () => waitFor(() => assert.equal(send().disabled, false))
const says = async (text: string) => (await drawer().findAllByText(text)).length

const toasts: string[] = []
beforeEach(() => {
  toasts.length = 0
  for (const kind of ["success", "info", "warning", "error"] as const) {
    vi.spyOn(toast, kind).mockImplementation((message) => {
      toasts.push(`${kind}: ${String(message)}`)
      return 0
    })
  }
})
afterEach(() => vi.restoreAllMocks())

const zoneOnly = (level: "view" | "modify"): Rights => ({
  admin: false,
  sections: [],
  zones: [{ zone: "home.example.", level }],
})
const RIGHTS: readonly [string, Account, boolean][] = [
  ["view on zones", { role: "limited", rights: sections("view") }, false],
  ["view on this zone", { role: "limited", rights: zoneOnly("view") }, false],
  ["modify on this zone", { role: "limited", rights: zoneOnly("modify") }, false],
  ["modify on zones", MODIFIES, true],
  ["operator", { role: "operator" }, true],
  ["administrator", ADMIN, true],
]
for (const [name, account, can] of RIGHTS) {
  test(`an account with ${name} ${can ? "gets" : "does not get"} Sign zone`, async () => {
    open([], { account })
    const tab = await panel()
    await tab.findByText("This zone is not signed")
    assert.equal(tab.queryAllByRole("button", { name: "Sign zone" }).length, can ? 1 : 0)
  })
}

test("a zone that is frozen or turned off says what comes first, in place of the button", async () => {
  for (const [zone, text] of [
    [{ state: "frozen" }, "Thaw the zone first."],
    [{ enabled: false }, "Turn on the zone first."],
  ] as const) {
    const page = open([], { zone })
    const tab = await panel()
    assert.equal((await tab.findAllByText(text)).length, 1)
    assert.equal(tab.queryAllByRole("button", { name: "Sign zone" }).length, 0)
    page.unmount()
  }
})

test("a signed zone, a held name and a stopped zone have no Sign zone, and a zone that waits has it", async () => {
  for (const [state, count] of [
    ["signed", 0],
    ["held", 0],
    ["stopped", 0],
    ["waits", 1],
    ["key_ready", 1],
  ] as const) {
    const page = open([], { reads: [{ ...SIGNED, state }] })
    const tab = await panel()
    await tab.findByRole("table", { name: "Keys" })
    assert.equal(tab.queryAllByRole("button", { name: "Sign zone" }).length, count, state)
    page.unmount()
  }
})

test("Sign zone sends the values that it shows, says what it signed, closes and reads the tab again", async () => {
  const user = userEvent.setup()
  const page = open([answers(MADE)], { reads: [NONE, SIGNED] })
  await openForm(user)
  // The line about a DS record that is there already shows each time.
  assert.equal(drawer().getAllByText(/^If the parent zone has a DS record for this name already/).length, 1)
  assert.equal(drawer().getByRole("button", { name: "Advanced" }).getAttribute("aria-expanded"), "false")
  await user.click(send())
  await waitFor(() => assert.equal(drawers(), 0))
  await (await panel()).findByRole("heading", { name: "Signed" })
  assert.deepEqual(page.bodies(), [{ enabled: true, algorithm: "ecdsap256sha256", denial: "nsec", signature_days: 30 }])
  assert.match(page.keys()[0] ?? "", /^[0-9a-f]{32}$/)
  assert.equal(page.ifMatches(), 0)
  assert.equal(page.gets(), 2)
  assert.deepEqual(toasts, ["success: Signed home.example"])
})

test("the form starts with the values of zone.toml, with Advanced open, and sends them", async () => {
  const user = userEvent.setup()
  const page = open([answers(MADE)], {
    reads: [{ ...NONE, algorithm: "ed25519", denial: "nsec3", signature_days: 40 }, SIGNED],
  })
  await openForm(user)
  assert.equal(drawer().getByRole("button", { name: "Advanced" }).getAttribute("aria-expanded"), "true")
  assert.equal((drawer().getByLabelText("Days that a signature lasts") as HTMLInputElement).value, "40")
  await user.click(send())
  await waitFor(() => assert.equal(drawers(), 0))
  assert.deepEqual(page.bodies(), [{ enabled: true, algorithm: "ed25519", denial: "nsec3", signature_days: 40 }])
})

test("a key that is in place gives the form its algorithm and a line with its tag", async () => {
  const user = userEvent.setup()
  const page = open([answers({ key: { outcome: "in_place_before" }, revision: 8 })], {
    reads: [{ ...NONE, state: "key_ready", keys: [KEY] }, SIGNED],
  })
  await openForm(user)
  assert.equal(await says("The zone uses the key 60485, which is in place."), 1)
  await user.click(send())
  await waitFor(() => assert.equal(drawers(), 0))
  assert.equal(page.bodies()[0]?.algorithm, "ed25519")
  assert.deepEqual(toasts, ["success: Signed home.example"])
})

test("a key and settings that were there before give no Signed, because the server signed nothing now", async () => {
  const user = userEvent.setup()
  open([answers({ key: { outcome: "in_place_before" } })], { reads: [{ ...NONE, state: "waits", keys: [KEY] }] })
  await openForm(user)
  await user.click(send())
  await waitFor(() => assert.equal(drawers(), 0))
  assert.deepEqual(toasts, [
    "info: home.example had these settings and a key already. The tab says how far the signing is.",
  ])
})

test("a number of days that the server does not take sends nothing", async () => {
  const user = userEvent.setup()
  const page = open([answers(MADE)])
  await openForm(user)
  await user.click(drawer().getByRole("button", { name: "Advanced" }))
  for (const text of ["13", "91", "30.5"]) {
    const days = drawer().getByLabelText("Days that a signature lasts")
    await user.clear(days)
    await user.type(days, text)
    await user.click(send())
    assert.equal(await says("Type a whole number from 14 to 90."), 1, text)
    assert.equal(document.activeElement?.id === days.id, true)
  }
  assert.equal(page.puts().length, 0)
  await user.clear(drawer().getByLabelText("Days that a signature lasts"))
  await user.type(drawer().getByLabelText("Days that a signature lasts"), "90")
  await user.click(send())
  await waitFor(() => assert.equal(page.bodies()[0]?.signature_days, 90))
})

// The answers that keep the drawer: the answer, the text that shows, and whether the next send has the key of
// the first one.
const KEEPS: readonly [string, () => Response, string, boolean][] = [
  ["made with a problem", answers({ ...MADE, problem: "No signature came." }), "No signature came.", false],
  [
    "in_place_before with a problem",
    answers({ key: { outcome: "in_place_before" }, problem: "No signature came." }),
    "No signature came.",
    false,
  ],
  [
    "not_in_place",
    answers({ key: { outcome: "not_in_place" }, problem: "The disk is full." }),
    "The disk is full.",
    false,
  ],
  ["not_known", answers({ key: { outcome: "not_known" }, problem: "The log ends." }), "The log ends.", false],
  ["an outcome that nobody knows", answers({ key: { outcome: "moon" } }), "The server gives this result: moon.", false],
  ["signing-refused", refuses(409, "signing-refused"), "The words of the server.", true],
  ["signing-busy", refuses(409, "signing-busy"), "The server signs other zones now. Try again.", true],
  ["not-settled", refuses(409, "not-settled"), "It is not known yet if the change came.", true],
  ["a 500", refuses(500, "storage"), "It is not known yet if the change came.", true],
  ["a 200 with no key", answers({}), "It is not known yet if the change came.", true],
  ["already-refused", refuses(409, "already-refused"), "The words of the server.", false],
  ["outcome-unknown", refuses(409, "outcome-unknown"), "The words of the server.", false],
  ["a 403", refuses(403, "forbidden"), "The words of the server.", false],
  [
    "a 422 for the days",
    refuses(422, "invalid-configuration", { setting: "signing.signature_days" }),
    "The words of the server.",
    false,
  ],
]
for (const [name, answer, text, isSame] of KEEPS) {
  test(`${name} keeps the drawer with no toast, and the next send has ${isSame ? "the same" : "a new"} key`, async () => {
    const user = userEvent.setup()
    const page = open([answer])
    await openForm(user)
    await user.click(send())
    assert.equal(await says(text), 1)
    assert.deepEqual(toasts, [])
    await settled()
    await user.click(send())
    await waitFor(() => assert.equal(page.puts().length, 2))
    await settled()
    const [first, second] = page.keys()
    assert.equal(first === second, isSame)
    assert.deepEqual(page.bodies()[0], page.bodies()[1])
    assert.deepEqual(toasts, [])
  })
}

test("the tab reads again after an answer that can have changed the zone", async () => {
  const user = userEvent.setup()
  for (const [answer, reads] of [
    [refuses(409, "already-refused"), 2],
    [refuses(500, "storage"), 2],
    [answers({ ...MADE, problem: "No signature came." }), 2],
    [refuses(409, "signing-busy"), 1],
  ] as const) {
    const page = open([answer])
    await openForm(user)
    await user.click(send())
    await drawer().findByRole("alert")
    await settled()
    assert.equal(page.gets(), reads)
    page.unmount()
  }
})

test("a changed value after a refusal gets a new key", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "signing-refused"), answers(MADE)])
  await openForm(user)
  await user.click(drawer().getByRole("button", { name: "Advanced" }))
  await user.click(send())
  await says("The words of the server.")
  await settled()
  await user.clear(drawer().getByLabelText("Days that a signature lasts"))
  await user.type(drawer().getByLabelText("Days that a signature lasts"), "31")
  await user.click(send())
  await waitFor(() => assert.equal(page.puts().length, 2))
  assert.equal(page.keys()[0] === page.keys()[1], false)
  assert.deepEqual(
    page.bodies().map((body) => body.signature_days),
    [30, 31],
  )
})

test("an unknown outcome locks the fields, stays after a close, and sends the same request again", async () => {
  const user = userEvent.setup()
  const page = open([refuses(500, "storage"), answers(MADE)], { reads: [NONE, NONE, SIGNED] })
  await openForm(user)
  await user.click(drawer().getByRole("button", { name: "Advanced" }))
  await user.clear(drawer().getByLabelText("Days that a signature lasts"))
  await user.type(drawer().getByLabelText("Days that a signature lasts"), "31")
  await user.click(send())
  await says("It is not known yet if the change came.")
  await settled()
  for (const label of ["Algorithm", "Proof that a name does not exist", "Days that a signature lasts"]) {
    assert.equal(drawer().getByLabelText(label).hasAttribute("disabled"), true, label)
  }
  await user.click(drawer().getByRole("button", { name: "Cancel" }))
  await waitFor(() => assert.equal(drawers(), 0))
  await openForm(user)
  assert.equal(await says("It is not known yet if the change came."), 1)
  assert.equal((drawer().getByLabelText("Days that a signature lasts") as HTMLInputElement).value, "31")
  await user.click(send())
  await waitFor(() => assert.equal(drawers(), 0))
  assert.equal(page.keys()[0] === page.keys()[1], true)
  assert.deepEqual(page.bodies()[0], page.bodies()[1])
  assert.deepEqual(toasts, ["success: Signed home.example"])
})

test("a send whose end the tab shows is forgotten, so a later Sign zone is a new change", async () => {
  const user = userEvent.setup()
  const page = open([refuses(500, "storage"), answers(MADE)], { reads: [NONE, SIGNED, NONE] })
  await openForm(user)
  await user.click(send())
  await says("It is not known yet if the change came.")
  await settled()
  await user.click(drawer().getByRole("button", { name: "Cancel" }))
  await waitFor(() => assert.equal(drawers(), 0))
  await (await panel()).findByRole("heading", { name: "Signed" })
  await user.click(screen.getByRole("button", { name: "Read again" }))
  await openForm(user)
  assert.equal(drawer().queryAllByText("It is not known yet if the change came.").length, 0)
  await user.click(send())
  await waitFor(() => assert.equal(page.puts().length, 2))
  assert.equal(page.keys()[0] === page.keys()[1], false)
})

const asks = (mark: string) => refuses(409, "signing-refused", { old_ds_ends: { ...ENDS, mark } })
const BOX = { name: "Each old DS record left the parent zone and each cache" }
const box = () => drawer().getByRole("checkbox", BOX)

test("an administrator answers for the old DS records with the box, and only then the mark goes", async () => {
  const user = userEvent.setup()
  const page = open([asks(MARK), asks(OTHER_MARK), answers(MADE)], { reads: [NONE, NONE, NONE, SIGNED] })
  await openForm(user)
  await user.click(send())
  await drawer().findByRole("checkbox", BOX)
  assert.deepEqual(
    drawer()
      .getAllByRole("listitem")
      .map((item) => item.textContent.replace(/^[\d-]+ \d\d:\d\d/, "TIME")),
    ["TIME: the signing ended, and the zone stayed.", "TIME: the signing ended, and the zone was deleted."],
  )
  assert.equal(await says("The server knows 3 more ends. The answer counts for them too."), 1)
  assert.equal(drawer().getAllByText(/7 days went by.*If the TTL of that record and 3 days are longer/).length, 1)
  // The mark is a detail of the request, so the page does not show it.
  assert.equal(document.body.textContent.includes(MARK), false)
  assert.equal(box().getAttribute("aria-checked"), "false")
  assert.equal(send().disabled, true)
  await waitFor(() => assert.equal(page.gets(), 2))
  assert.equal(send().disabled, true)
  await user.click(box())
  await settled()
  await user.click(send())
  // Another end came in between, so the answer of the person no longer counts.
  await waitFor(() => assert.equal(page.gets(), 3))
  assert.equal(box().getAttribute("aria-checked"), "false")
  assert.equal(send().disabled, true)
  await user.click(box())
  await settled()
  await user.click(send())
  await waitFor(() => assert.equal(drawers(), 0))
  assert.deepEqual(
    page.bodies().map((body) => body.old_ds_is_gone),
    [undefined, MARK, OTHER_MARK],
  )
  assert.equal(new Set(page.keys()).size, 3)
  assert.deepEqual(toasts, ["success: Signed home.example"])
})

test("the box off again takes the mark back, so nothing goes", async () => {
  const user = userEvent.setup()
  const page = open([asks(MARK)])
  await openForm(user)
  await user.click(send())
  await user.click(await drawer().findByRole("checkbox", BOX))
  await settled()
  await user.click(box())
  assert.equal(send().disabled, true)
  // Enter in a field submits a form also where its button is off.
  await user.click(drawer().getByRole("button", { name: "Advanced" }))
  await user.type(drawer().getByLabelText("Days that a signature lasts"), "{Enter}")
  assert.equal(page.puts().length, 1)
})

test("a busy server keeps the answer of the administrator, and a refusal with no ends drops it", async () => {
  const user = userEvent.setup()
  const page = open([asks(MARK), refuses(409, "signing-busy"), refuses(409, "signing-refused"), answers(MADE)])
  await openForm(user)
  await user.click(send())
  await user.click(await drawer().findByRole("checkbox", BOX))
  await settled()
  await user.click(send())
  await says("The server signs other zones now. Try again.")
  assert.equal(box().getAttribute("aria-checked"), "true")
  await settled()
  await user.click(send())
  await says("The words of the server.")
  assert.equal(drawer().queryAllByRole("checkbox", BOX).length, 0)
  await settled()
  await user.click(send())
  await waitFor(() => assert.equal(drawers(), 0))
  assert.deepEqual(
    page.bodies().map((body) => body.old_ds_is_gone),
    [undefined, MARK, MARK, undefined],
  )
  const [, second, third, fourth] = page.keys()
  assert.deepEqual([second === third, third === fourth], [true, false])
})

test("a new open of the form starts with no answer about the old DS records", async () => {
  const user = userEvent.setup()
  const page = open([asks(MARK), answers(MADE)])
  await openForm(user)
  await user.click(send())
  await user.click(await drawer().findByRole("checkbox", BOX))
  await user.click(drawer().getByRole("button", { name: "Cancel" }))
  await user.click(drawer().getByRole("button", { name: "Discard changes" }))
  await waitFor(() => assert.equal(drawers(), 0))
  await openForm(user)
  assert.equal(drawer().queryAllByRole("checkbox").length, 0)
  await user.click(send())
  await waitFor(() => assert.equal(page.puts().length, 2))
  assert.equal(page.bodies()[1]?.old_ds_is_gone, undefined)
})

test("another account reads that an administrator has to answer, with the ends and no box", async () => {
  const user = userEvent.setup()
  const page = open([refuses(403, "forbidden", { old_ds_ends: ENDS })], { account: MODIFIES })
  await openForm(user)
  await user.click(send())
  assert.equal((await drawer().findAllByText(/^An administrator has to answer/)).length, 1)
  assert.equal(drawer().getAllByRole("listitem").length, 2)
  assert.equal(drawer().queryAllByRole("checkbox").length, 0)
  await waitFor(() => assert.equal(page.gets(), 2))
  assert.equal(send().disabled, true)
  assert.equal(page.puts().length, 1)
})

test("words of the server show as text", async () => {
  const user = userEvent.setup()
  open([answers({ ...MADE, problem: "<b id=evil>bold</b>" })])
  await openForm(user)
  await user.click(send())
  assert.equal(await says("<b id=evil>bold</b>"), 1)
  assert.equal(document.querySelectorAll("#evil").length, 0)
})

const DAMAGED = { ...NONE, key_fault: "damaged" }
const READY = { ...NONE, state: "key_ready", keys: [KEY] }
const RETIRED = { key: { ...MADE.key, retired: "keys.retired-1.toml" }, revision: 8 }
const NEW_KEY = { name: "Make a new key" }
const switches = () => drawer().queryAllByRole("switch", NEW_KEY).length

test("Make a new key is there for an administrator with a key in place or a damaged file alone", async () => {
  const user = userEvent.setup()
  for (const [read, account, count] of [
    [NONE, ADMIN, 0],
    [{ ...READY, state: "waits" }, ADMIN, 0],
    [READY, ADMIN, 1],
    [DAMAGED, ADMIN, 1],
    [{ ...DAMAGED, state: "waits", stop: "waits_for_signature" }, ADMIN, 1],
    [READY, MODIFIES, 0],
    [READY, { role: "operator" }, 0],
  ] as const) {
    const page = open([], { reads: [read], account })
    await openForm(user)
    assert.equal(switches(), count, JSON.stringify([read.state, account]))
    page.unmount()
  }
})

test("with a damaged key file and the switch off, Sign zone is off and the form promises no key", async () => {
  const user = userEvent.setup()
  const page = open([refuses(500, "storage"), answers(RETIRED)], { reads: [DAMAGED, DAMAGED, SIGNED] })
  const makes = () => drawer().queryAllByText("The server makes a key and signs each record of the zone.").length
  await openForm(user)
  assert.deepEqual([send().disabled, makes()], [true, 0])
  fireEvent.submit(send().form as HTMLFormElement)
  assert.equal(page.puts().length, 0)
  await user.click(drawer().getByRole("switch", NEW_KEY))
  assert.deepEqual([send().disabled, makes()], [false, 1])
  await user.click(send())
  await says("It is not known yet if the change came.")
  // The repeat of a send with an unknown outcome stays on.
  await settled()
  await user.click(send())
  await drawer().findAllByText(/^The old key file has the name/)
  assert.deepEqual(page.bodies()[0], page.bodies()[1])
})

test("a repeat of a send with an unknown outcome is on, also where the key file is damaged by then", async () => {
  const user = userEvent.setup()
  const page = open([refuses(500, "storage"), answers(MADE)], { reads: [NONE, DAMAGED, SIGNED] })
  await openForm(user)
  await user.click(send())
  await says("It is not known yet if the change came.")
  await drawer().findByRole("switch", NEW_KEY)
  await settled()
  await user.click(send())
  await waitFor(() => assert.equal(page.puts().length, 2))
  assert.equal(page.keys()[0] === page.keys()[1], true)
})

test("a stopped zone between two opens keeps the send with the unknown outcome", async () => {
  const user = userEvent.setup()
  const stopped = { ...NONE, state: "stopped", stop: "other" }
  const page = open([refuses(500, "storage"), answers(MADE)], { reads: [NONE, stopped, READY] })
  await openForm(user)
  await user.click(send())
  await says("It is not known yet if the change came.")
  await settled()
  await user.click(drawer().getByRole("button", { name: "Cancel" }))
  await waitFor(() => assert.equal(drawers(), 0))
  await (await panel()).findByRole("heading", { name: "Stopped" })
  await user.click(screen.getByRole("button", { name: "Read again" }))
  await openForm(user)
  assert.equal(await says("It is not known yet if the change came."), 1)
  await user.click(send())
  await waitFor(() => assert.equal(page.puts().length, 2))
  assert.equal(page.keys()[0] === page.keys()[1], true)
})

test("a move away asks first while nobody knows what became of the send", async () => {
  const user = userEvent.setup()
  const page = open([refuses(500, "storage")], { reads: [NONE] })
  await openForm(user)
  await user.click(send())
  await says("It is not known yet if the change came.")
  await settled()
  await user.click(drawer().getByRole("button", { name: "Cancel" }))
  await waitFor(() => assert.equal(drawers(), 0))
  void page.router.navigate({ to: "/zones/" as never })
  const ask = within(await screen.findByRole("alertdialog"))
  assert.equal(ask.getAllByText(/^It is not known yet if the last change of the signing came\./).length, 1)
  assert.equal(page.router.state.location.pathname, "/zones/home/")
})

test("a damaged key file of a zone that was possibly signed before asks to put it back, with no button", async () => {
  for (const [state, stop] of [
    ["signed"],
    ["held"],
    ["stopped", "signed_before"],
    ["waits", "signing_lost"],
  ] as const) {
    const page = open([], { reads: [{ ...SIGNED, state, stop, keys: [], key_fault: "damaged" }] })
    const tab = await panel()
    assert.equal((await tab.findAllByText("Put the key file back from a backup.")).length, 1, state)
    assert.equal(tab.queryAllByRole("button", { name: "Sign zone" }).length, 0, state)
    assert.equal(tab.queryAllByText(/--new-key/).length, state === "held" ? 1 : 0)
    page.unmount()
  }
})

test("another account reads that an administrator can correct a damaged key file, and gets no button", async () => {
  open([], { reads: [DAMAGED], account: MODIFIES })
  const tab = await panel()
  assert.equal((await tab.findAllByText("An administrator can put it back or make a new key.")).length, 1)
  assert.equal(tab.queryAllByRole("button", { name: "Sign zone" }).length, 0)
})

test("a new key keeps the drawer once, with the new name of the old key file", async () => {
  const user = userEvent.setup()
  const page = open([answers(RETIRED)], { reads: [READY, SIGNED] })
  await openForm(user)
  assert.equal(await says("The zone uses the key 60485, which is in place."), 1)
  await user.click(drawer().getByRole("switch", NEW_KEY))
  assert.equal(drawer().queryAllByText("The zone uses the key 60485, which is in place.").length, 0)
  await user.click(send())
  assert.equal((await drawer().findAllByText(/^The old key file has the name keys\.retired-1\.toml now\./)).length, 1)
  assert.equal(page.bodies()[0]?.new_key, true)
  assert.equal(await says("Signed home.example with the new key 60485."), 1)
  // A toast covers the name of the file on a phone.
  assert.deepEqual(toasts, [])
  assert.equal(drawer().queryAllByRole("button", { name: "Sign zone" }).length, 0)
  await user.click(drawer().getAllByRole("button", { name: "Close" }).at(-1) as HTMLElement)
  await waitFor(() => assert.equal(drawers(), 0))
  await (await panel()).findByRole("heading", { name: "Signed" })
})

test("after a change that can have made a key, the switch is off, so the next send makes no other one", async () => {
  const user = userEvent.setup()
  for (const answer of [
    answers({ ...RETIRED, problem: "No signature came." }),
    refuses(409, "already-refused"),
    refuses(409, "outcome-unknown"),
  ]) {
    const page = open([answer], { reads: [READY] })
    await openForm(user)
    await user.click(drawer().getByRole("switch", NEW_KEY))
    await user.click(send())
    await drawer().findByRole("alert")
    await settled()
    assert.equal(drawer().getByRole("switch", NEW_KEY).getAttribute("aria-checked"), "false")
    await user.click(send())
    await waitFor(() => assert.equal(page.puts().length, 2))
    assert.deepEqual(
      page.bodies().map((body) => body.new_key),
      [true, undefined],
    )
    assert.equal(page.keys()[0] === page.keys()[1], false)
    page.unmount()
  }
})

test("a repeat after no answer asks for the same key again, and makes no other one", async () => {
  const user = userEvent.setup()
  const page = open([refuses(500, "storage"), answers(RETIRED)], { reads: [READY, READY, SIGNED] })
  await openForm(user)
  await user.click(drawer().getByRole("switch", NEW_KEY))
  await user.click(send())
  await says("It is not known yet if the change came.")
  await settled()
  await user.click(send())
  await drawer().findAllByText(/^The old key file has the name/)
  assert.deepEqual(page.bodies()[0], page.bodies()[1])
  assert.equal(page.keys()[0] === page.keys()[1], true)
})

test("a refusal of the new key stands under the switch", async () => {
  const user = userEvent.setup()
  open([refuses(403, "forbidden")], { reads: [READY] })
  await openForm(user)
  await user.click(drawer().getByRole("switch", NEW_KEY))
  await user.click(send())
  const alert = await drawer().findByRole("alert")
  assert.equal(alert.textContent, "The words of the server.")
  assert.equal(
    drawer().getByRole("switch", NEW_KEY).getAttribute("aria-describedby")?.split(" ").includes(alert.id),
    true,
  )
})

test("a key that left its place with no signature names the old key file too", async () => {
  const user = userEvent.setup()
  open([answers({ ...RETIRED, problem: "No signature came." })], { reads: [READY] })
  await openForm(user)
  await user.click(drawer().getByRole("switch", NEW_KEY))
  await user.click(send())
  assert.equal(await says("The old key file has the name keys.retired-1.toml now."), 1)
  assert.deepEqual(toasts, [])
})

test("a switch that a later read takes away no longer counts", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "signing-refused")], { reads: [READY, NONE] })
  await openForm(user)
  await user.click(drawer().getByRole("switch", NEW_KEY))
  await user.click(send())
  await waitFor(() => assert.equal(switches(), 0))
  await settled()
  await user.click(send())
  await waitFor(() => assert.equal(page.puts().length, 2))
  assert.deepEqual(
    page.bodies().map((body) => body.new_key),
    [true, undefined],
  )
})
