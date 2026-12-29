// "Change the key" on the page of a zone: who gets it, what it sends, and what each answer of the server does. Each
// assert compares a text, a count or a boolean, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent, { type UserEvent } from "@testing-library/user-event"
import { toast } from "sonner"
import { afterEach, beforeEach, test, vi } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"
import type { Rights, Role } from "@/lib/session/store"

import { english, json, problem } from "../../../helpers.ts"
import { callsTo, documentAnswer, renderPage, serve } from "../../../render-page.tsx"

const PATH = "/api/zones/home/signing"
const START = `${PATH}/rollover`
const NAME = "home.example."
const ZONE = { id: "home", name: NAME, kind: "primary", state: "static", enabled: true, serial: 7, can_sign: true }
const FILE = "a".repeat(32)
const OTHER_FILE = "b".repeat(32)
const key = (tag: number, role = "csk", state = "active") => ({
  tag,
  algorithm: "ecdsap256sha256",
  role,
  state,
  dnskey: `257 3 13 key${tag}`,
})
const SIGNED = {
  zone: "home",
  name: NAME,
  state: "signed",
  parent_kind: "public",
  keys: [key(4711)],
  ds: [{ tag: 4711, record: "4711 13 2 AA", state: "add_now" }],
  warnings: [],
  serial: 9,
  source_serial: 7,
  signatures_end: 4_000_000_000,
  key_file: FILE,
}
const TWO = { ...SIGNED, keys: [key(4711, "ksk"), key(12, "zsk")] }
const RUNS = {
  ...SIGNED,
  key_file: undefined,
  keys: [key(4711), key(60485, "csk", "incoming")],
  ds: [],
  rollover: {
    seen: "0".repeat(32),
    role: "csk",
    stage: "doubled",
    goal: "finish",
    can: ["cancel"],
    look: "none",
    failing: false,
  },
}
// The server reads the keys, their DS records and the mark from one file, so a file that does not read takes them all.
const UNREADABLE = { ...SIGNED, key_file: undefined, keys: [], ds: [], key_fault: "damaged" }
const STARTED = { tag: 60485, algorithm: "ecdsap256sha256", serial: 10, words: "Next." }

const words = (name: string, values: Record<string, string> = {}) =>
  Object.entries(values).reduce((all, [part, value]) => all.replace(`{{${part}}}`, value), String(english(name)))
const own = (name: string, values?: Record<string, string>) => words(`zones.signing.changeKey.${name}`, values)

type Account = { role?: Role; rights?: Rights }
const ADMIN: Account = { role: "admin" }
type Setup = { zone?: object; reads?: readonly (object | (() => Response))[]; account?: Account }
// Each send takes the next answer, and each read of the signing the next one. The last one stays.
function open(answers: readonly (() => Response | Promise<Response>)[], setup: Setup = {}) {
  const { zone = {}, reads = [SIGNED], account = ADMIN } = setup
  let sent = 0
  let read = 0
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/home") return json({ ...ZONE, ...zone }, 200, { etag: '"7.zone"' })
    if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" })
    if (path === PATH && request.method === "GET") {
      const answer = reads[Math.min(read++, reads.length - 1)]
      return answer instanceof Function ? (answer as () => Response)() : json(answer)
    }
    if (path === START && request.method === "POST") return answers[Math.min(sent++, answers.length - 1)]?.()
    return undefined
  })
  const page = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=signing", ...account })
  const posts = () => callsTo(calls, "POST", START)
  return {
    ...page,
    bodies: () => posts().map(({ init }) => JSON.parse(String(init?.body)) as Record<string, unknown>),
    keys: () => posts().map(({ init }) => new Headers(init?.headers).get("idempotency-key")),
    ifMatches: () => posts().filter(({ init }) => new Headers(init?.headers).has("if-match")).length,
    gets: () => callsTo(calls, "GET", PATH).length,
  }
}
const refuses = (status: number, type: string) => () =>
  problem(status, { type: `/problems/${type}`, title: "The title", detail: "The words of the server." })

const CSK = own("open.csk")
const panel = async () => within(await screen.findByRole("tabpanel", { name: "Signing" }))
const table = async () => (await panel()).findByRole("table", { name: words("zones.signing.keys") })
const offered = (name: string) => screen.queryAllByRole("button", { name }).length
const drawers = () => screen.queryAllByRole("dialog").length
const drawer = () => within(screen.getByRole("dialog"))
const send = () => drawer().getByRole("button", { name: own("send") }) as HTMLButtonElement
async function openForm(user: UserEvent, name = CSK) {
  await user.click(await screen.findByRole("button", { name }))
  await screen.findByRole("dialog", { name })
}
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

const rightsOf = (sections: Rights["sections"], zones: Rights["zones"]): Account => ({
  role: "limited",
  rights: { admin: false, sections, zones },
})
const KSK = own("open.ksk")
const ZSK = own("open.zsk")
const ACCOUNTS: readonly [string, Account, readonly string[], number][] = [
  ["view on the zones", rightsOf([{ section: "zones", level: "view" }], []), [], 0],
  ["view on this zone", rightsOf([], [{ zone: NAME, level: "view" }]), [], 0],
  ["modify on this zone", rightsOf([], [{ zone: NAME, level: "modify" }]), [ZSK], 1],
  ["modify on the zones", rightsOf([{ section: "zones", level: "modify" }], []), [ZSK], 1],
  ["operator", { role: "operator" }, [ZSK], 1],
  ["administrator", ADMIN, [KSK, ZSK], 0],
]
for (const [name, account, buttons, reasons] of ACCOUNTS) {
  test(`an account with ${name} gets the buttons of the keys that it can change`, async () => {
    open([], { account, reads: [TWO] })
    await table()
    assert.deepEqual(
      [KSK, ZSK].filter((one) => offered(one) === 1),
      buttons,
    )
    assert.equal(screen.queryAllByText(own("admin.ksk")).length, reasons)
  })
}

test("a reason stands once for both keys, and no button with it", async () => {
  open([], { reads: [TWO], zone: { state: "frozen" } })
  await table()
  assert.equal((await panel()).getAllByText(words("zones.signing.sign.thaw")).length, 1)
  assert.deepEqual([offered(KSK), offered(ZSK)], [0, 0])
})

test("while a key changes, the steps take the place of the button", async () => {
  open([], { reads: [RUNS] })
  await table()
  assert.equal(offered(CSK), 0)
  assert.equal(screen.getAllByRole("heading", { name: words("zones.signing.steps.title") }).length, 1)
})

test("a start sends the mark of the read, closes the form and shows the steps", async () => {
  const user = userEvent.setup()
  const page = open([() => json(STARTED)], { reads: [SIGNED, RUNS] })
  await openForm(user)
  assert.equal(await says(own("notYet")), 1)
  assert.equal(drawer().getByText(own("notYet")).classList.contains("text-ochre"), true)
  await user.click(send())
  await waitFor(() => assert.equal(drawers(), 0))
  assert.deepEqual(page.bodies(), [{ role: "csk", key_file: FILE }])
  assert.equal(page.ifMatches(), 0)
  assert.notEqual(page.keys()[0], null)
  assert.deepEqual(toasts, [`success: ${own("started", { name: "home.example" })}`])
  await screen.findByRole("heading", { name: words("zones.signing.steps.title") })
  assert.equal(offered(CSK), 0)
})

test("each of two keys sends its own role, under its own title", async () => {
  const user = userEvent.setup()
  const page = open([() => json(STARTED)], { reads: [TWO] })
  for (const name of [KSK, ZSK]) {
    await openForm(user, name)
    assert.equal(drawer().queryAllByText(own("notYet")).length, name === KSK ? 1 : 0)
    await user.click(send())
    await waitFor(() => assert.equal(drawers(), 0))
  }
  assert.deepEqual(
    page.bodies().map(({ role }) => role),
    ["ksk", "zsk"],
  )
  assert.notEqual(page.keys()[0], page.keys()[1])
})

test("a start with no first version keeps the form with the words of the server, and no toast", async () => {
  const user = userEvent.setup()
  open([() => json({ ...STARTED, serial: undefined, problem: "The disk is full." })], { reads: [SIGNED, RUNS] })
  await openForm(user)
  await user.click(send())
  assert.equal(await says("The disk is full."), 1)
  assert.equal(await says(own("partly")), 1)
  // The read after it shows the change, and the words stay.
  await screen.findAllByText(words("zones.signing.steps.title"))
  assert.equal(await says("The disk is full."), 1)
  assert.equal(drawer().queryAllByRole("button", { name: own("send") }).length, 0)
  assert.deepEqual(toasts, [])
})

test("a change that runs already is no fault: the form closes and the tab reads again", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "rollover-runs")], { reads: [SIGNED, RUNS] })
  await openForm(user)
  await user.click(send())
  await waitFor(() => assert.equal(drawers(), 0))
  assert.deepEqual(toasts, [`info: ${own("runs")}`])
  await waitFor(() => assert.equal(page.gets(), 2))
})

test("after another key file, the form says so, and the next send has the new mark and a new key", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "signing-changed"), () => json(STARTED)], {
    reads: [SIGNED, { ...SIGNED, key_file: OTHER_FILE }],
  })
  await openForm(user)
  await user.click(send())
  assert.equal(await says(own("changed")), 1)
  await waitFor(() => assert.equal(page.gets(), 2))
  await settled()
  await user.click(send())
  await waitFor(() => assert.equal(drawers(), 0))
  assert.deepEqual(page.bodies(), [
    { role: "csk", key_file: FILE },
    { role: "csk", key_file: OTHER_FILE },
  ])
  assert.notEqual(page.keys()[0], page.keys()[1])
})

test("after an unknown end, the same button sends the same request with the same key", async () => {
  const user = userEvent.setup()
  const page = open([refuses(500, "outcome-unread"), refuses(409, "signing-changed")], {
    reads: [SIGNED, { ...SIGNED, key_file: OTHER_FILE }],
  })
  await openForm(user)
  await user.click(send())
  assert.equal(await says(own("unread")), 1)
  assert.equal(await says(own("again")), 1)
  await waitFor(() => assert.equal(page.gets(), 2))
  await settled()
  await user.click(send())
  // The first try can have made the other key file, so nobody says that nothing was done.
  assert.equal(await says(own("earlier")), 1)
  assert.equal(drawer().queryAllByText(own("changed")).length, 0)
  assert.deepEqual(page.bodies()[1], page.bodies()[0])
  assert.equal(page.keys()[1], page.keys()[0])
})

test("a refusal shows the words of the server, and the focus goes to them", async () => {
  const user = userEvent.setup()
  open([refuses(409, "signing-refused")])
  await openForm(user)
  await user.click(send())
  assert.equal(await says("The words of the server."), 1)
  await waitFor(() => assert.match(document.activeElement?.textContent ?? "", /The words of the server\./))
  assert.deepEqual(toasts, [])
})

test("with no key file in the read after a lost end, no second start goes out", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "signing-unknown")], { reads: [SIGNED, UNREADABLE] })
  await openForm(user)
  await user.click(send())
  assert.equal(await says(own("lost")), 1)
  await waitFor(() => assert.equal(page.gets(), 2))
  assert.equal(await says(own("notNow")), 1)
  assert.equal(await says(own("lost")), 1)
  assert.equal(send().disabled, true)
  await user.click(send())
  assert.equal(page.bodies().length, 1)
})

test("a read that shows a change while the form is open leaves nothing to send", async () => {
  const user = userEvent.setup()
  const page = open([refuses(500, "storage")], { reads: [SIGNED, RUNS] })
  await openForm(user)
  await user.click(send())
  assert.equal(await says(own("runsNow")), 1)
  assert.equal(drawer().queryAllByRole("button", { name: own("send") }).length, 0)
  assert.equal(page.bodies().length, 1)
})

const CLOSE = words("feedback.cancel")
const unsureLine = own("unsureClosed", { name: "home.example" })
async function shut(user: UserEvent) {
  await user.click(drawer().getByRole("button", { name: CLOSE }))
  await waitFor(() => assert.equal(drawers(), 0))
}

test("a start with an unknown end outlives the form, and an open sends the same request again", async () => {
  const user = userEvent.setup()
  // The other key file is of a change that this start began and that ended since.
  const page = open([refuses(500, "outcome-unread"), () => json(STARTED)], {
    reads: [SIGNED, { ...SIGNED, key_file: OTHER_FILE }],
  })
  await openForm(user)
  await user.click(send())
  assert.equal(await says(own("unread")), 1)
  await waitFor(() => assert.equal(page.gets(), 2))
  await settled()
  await shut(user)
  assert.equal(screen.getAllByText(unsureLine).length, 1)
  // The server can still be at work, so the close reads again.
  await waitFor(() => assert.equal(page.gets(), 3))
  await openForm(user)
  assert.equal(await says(own("unread")), 1)
  await settled()
  await user.click(send())
  await waitFor(() => assert.equal(drawers(), 0))
  assert.deepEqual(page.bodies()[1], page.bodies()[0])
  assert.equal(page.keys()[1], page.keys()[0])
  assert.equal(screen.queryAllByText(unsureLine).length, 0)
})

test("a start with an unknown end goes when a read shows the change", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "not-settled")], { reads: [SIGNED, SIGNED, RUNS] })
  await openForm(user)
  await user.click(send())
  assert.equal(await says(own("unknown")), 1)
  await waitFor(() => assert.equal(page.gets(), 2))
  await settled()
  await shut(user)
  await screen.findByRole("heading", { name: words("zones.signing.steps.title") })
  assert.equal(screen.queryAllByText(unsureLine).length, 0)
  assert.equal(offered(CSK), 0)
})

test("with an unknown end, only the key of that start has a button, whatever the zone says", async () => {
  const user = userEvent.setup()
  const page = open([refuses(500, "storage"), () => json(STARTED)], {
    reads: [TWO, { ...UNREADABLE, state: "held" }],
  })
  await openForm(user, KSK)
  await user.click(send())
  assert.equal(await says(own("unknown")), 1)
  await waitFor(() => assert.equal(page.gets(), 2))
  await settled()
  await shut(user)
  assert.deepEqual([offered(KSK), offered(ZSK)], [1, 0])
  await openForm(user, KSK)
  await settled()
  await user.click(send())
  await waitFor(() => assert.equal(page.bodies().length, 2))
  assert.equal(page.keys()[1], page.keys()[0])
})

test("a held start that the server lost keeps its form and the words, also with no key in the read", async () => {
  const user = userEvent.setup()
  const page = open([refuses(500, "storage"), refuses(409, "signing-unknown")], { reads: [SIGNED, UNREADABLE] })
  await openForm(user)
  await user.click(send())
  assert.equal(await says(own("unknown")), 1)
  await waitFor(() => assert.equal(page.gets(), 2))
  await settled()
  await user.click(send())
  assert.equal(await says(own("lost")), 1)
  await waitFor(() => assert.equal(page.gets(), 3))
  assert.equal(await says(own("notNow")), 1)
  assert.equal(await says(own("lost")), 1)
  assert.equal(send().disabled, true)
  assert.equal(page.bodies().length, 2)
  // The tab has no key and no table, and the form closes as each other one.
  await shut(user)
  assert.equal(screen.queryAllByRole("heading", { name: words("zones.signing.keys") }).length, 0)
  assert.equal(offered(CSK), 0)
})

test("a zone that is not signed any more turns the button of the open form off and says so", async () => {
  const user = userEvent.setup()
  for (const state of ["held", "stopped", "waits"]) {
    const page = open([refuses(409, "signing-refused")], { reads: [SIGNED, { ...SIGNED, state }] })
    await openForm(user)
    await user.click(send())
    assert.equal(await says(own("notNow")), 1, state)
    assert.equal(send().disabled, true, state)
    page.unmount()
  }
})

test("after a lost end, a read that fails turns the button off until a read works", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "signing-unknown"), () => json(STARTED)], {
    reads: [SIGNED, refuses(500, "signing-unread"), { ...SIGNED, key_file: OTHER_FILE }],
  })
  await openForm(user)
  await user.click(send())
  assert.equal(await says(own("lost")), 1)
  await user.click(await drawer().findByRole("button", { name: words("zones.readAgain") }))
  await settled()
  assert.equal(drawer().queryAllByRole("button", { name: words("zones.readAgain") }).length, 0)
  assert.equal(page.bodies().length, 1)
})

test("after a lost end and a failed read, a click sends nothing", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "signing-unknown")], { reads: [SIGNED, refuses(500, "signing-unread")] })
  await openForm(user)
  await user.click(send())
  assert.equal(await says(own("lost")), 1)
  await waitFor(() => assert.equal(page.gets(), 2))
  await drawer().findByRole("button", { name: words("zones.readAgain") })
  assert.equal(send().disabled, true)
  await user.click(send())
  assert.equal(page.bodies().length, 1)
})

test("a move away asks first while nobody knows what became of a start", async () => {
  const user = userEvent.setup()
  const page = open([refuses(500, "storage")])
  await openForm(user)
  await user.click(send())
  assert.equal(await says(own("unknown")), 1)
  await settled()
  await shut(user)
  const from = page.router.state.location.pathname
  void page.router.navigate({ to: "/audit/" as never })
  const question = await screen.findByRole("alertdialog")
  assert.equal(within(question).getAllByText(own("leaveText")).length, 1)
  assert.equal(page.router.state.location.pathname, from)
})
