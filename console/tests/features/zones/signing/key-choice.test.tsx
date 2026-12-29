// The choice in a key change on the page of a zone: who gets it, what it sends, and what each answer of the server
// does. Each assert compares a text, a count or a boolean, never an element.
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
const ROUTE = `${PATH}/rollover`
const NAME = "home.example."
const ZONE = { id: "home", name: NAME, kind: "primary", state: "static", enabled: true, serial: 7, can_sign: true }
const SEEN = "a".repeat(32)
const OTHER = "b".repeat(32)
const key = (tag: number, role: string, state: string) => ({
  tag,
  algorithm: "ecdsap256sha256",
  role,
  state,
  dnskey: `257 3 13 key${tag}`,
})
const PLAIN = {
  zone: "home",
  name: NAME,
  state: "signed",
  parent_kind: "public",
  warnings: [],
  serial: 9,
  source_serial: 7,
  signatures_end: 4_000_000_000,
}
const zone = (rollover: object = {}, { role = "csk", incoming = 60485 } = {}) => ({
  ...PLAIN,
  keys: [key(4711, role, "active"), key(incoming, role, "incoming")],
  ds: [],
  rollover: {
    seen: SEEN,
    role,
    stage: role === "zsk" ? "published" : "doubled",
    goal: "finish",
    next: "waits",
    can: ["finish", "cancel"],
    look: "now",
    failing: false,
    ...rollover,
  },
})
const NOW = zone()
const BACK = zone({ goal: "cancel", seen: OTHER, look: "none" })
// The same goal at a later step, with another new key.
const MOVED = zone({ seen: OTHER }, { incoming: 12 })
const HELD = { ...zone({ can: [] }), state: "held" }
const OVER = {
  ...PLAIN,
  keys: [key(60485, "csk", "active")],
  ds: [{ tag: 60485, record: "60485 13 2 AA", state: "add_now" }],
  key_file: "c".repeat(32),
}
// The server reads the keys, the mark and the change from one file, so a file that does not read takes them all.
const UNREADABLE = { ...PLAIN, keys: [], ds: [], key_fault: "damaged" }
// The key file is away, and the server gives no fault for that.
const AWAY = { ...PLAIN, keys: [], ds: [], warnings: [{ code: "other_key_file" }] }
const SAID = "the goal was set to cancel and keep the old key."

const words = (name: string, values: Record<string, string> = {}) =>
  Object.entries(values).reduce((all, [part, value]) => all.replace(`{{${part}}}`, value), String(english(name)))
const own = (name: string, values?: Record<string, string>) => words(`zones.signing.keyChoice.${name}`, values)
const shared = (name: string) => words(`zones.signing.changeKey.${name}`)
const FINISH = own("open.finish")
const CANCEL = own("open.cancel")
const AGAIN = own("open.again")
const MENU = own("menu")
const CLOSE = words("feedback.cancel")

type Account = { role?: Role; rights?: Rights }
const ADMIN: Account = { role: "admin" }
type Setup = { reads?: readonly (object | (() => Response))[]; account?: Account }
// Each send takes the next answer, and each read of the signing the next one. The last one stays.
function open(answers: readonly (() => Response | Promise<Response>)[], setup: Setup = {}) {
  const { reads = [NOW], account = ADMIN } = setup
  const sends: { goal: string; body: unknown; key: string | null }[] = []
  let read = 0
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/home") return json(ZONE, 200, { etag: '"7.zone"' })
    if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" })
    if (path === PATH && request.method === "GET") {
      const answer = reads[Math.min(read++, reads.length - 1)]
      return answer instanceof Function ? (answer as () => Response)() : json(answer)
    }
    if (path.startsWith(`${ROUTE}/`) && request.method === "POST") {
      const goal = path.slice(ROUTE.length + 1)
      const { init } = callsTo(calls, "POST", path).at(-1) ?? {}
      const body: unknown = JSON.parse(String(init?.body))
      sends.push({ goal, body, key: new Headers(init?.headers).get("idempotency-key") })
      return answers[Math.min(sends.length, answers.length) - 1]?.()
    }
    return undefined
  })
  const page = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=signing", ...account })
  return { ...page, sends, gets: () => callsTo(calls, "GET", PATH).length }
}
const refuses = (status: number, type: string) => () =>
  problem(status, { type: `/problems/${type}`, title: "The title", detail: "The words of the server." })
const done = () => json({ said: SAID })

const ready = () => screen.findByRole("heading", { name: words("zones.signing.steps.title") })
const offered = (name: string) => screen.queryAllByRole("button", { name }).length
const drawers = () => screen.queryAllByRole("dialog").length
const drawer = () => within(screen.getByRole("dialog"))
const send = (name = CANCEL) => drawer().getByRole("button", { name }) as HTMLButtonElement
const says = async (text: string) => (await drawer().findAllByText(text)).length
const settled = (name = CANCEL) => waitFor(() => assert.equal(send(name).disabled, false))
const hasRead = (page: ReturnType<typeof open>, count: number) => waitFor(() => assert.equal(page.gets(), count))
async function openForm(user: UserEvent, name = CANCEL) {
  await user.click(await screen.findByRole("button", { name }))
  await screen.findByRole("dialog", { name })
}
async function shut(user: UserEvent) {
  await user.click(drawer().getByRole("button", { name: CLOSE }))
  await waitFor(() => assert.equal(drawers(), 0))
}
const questions = () => screen.queryAllByRole("alertdialog").length
const question = () => within(screen.getByRole("alertdialog"))
const restart = () => question().getByRole("button", { name: AGAIN }) as HTMLButtonElement
async function openAgain(user: UserEvent) {
  await user.click(await screen.findByRole("button", { name: MENU }))
  await user.click(await screen.findByRole("menuitem", { name: AGAIN }))
  await screen.findByRole("alertdialog")
}

const asks = (goal: string) => `${own(goal, { old: "4711", new: "60485" })} ${own("restart")}`

const toasts: string[] = []
beforeEach(() => {
  toasts.length = 0
  for (const kind of ["success", "info", "warning", "error"] as const) {
    vi.spyOn(toast, kind).mockImplementation((message, options) => {
      const more = options?.description
      toasts.push(`${kind}: ${String(message)}${typeof more === "string" ? ` / ${more}` : ""}`)
      return 0
    })
  }
})
afterEach(() => vi.restoreAllMocks())

const rightsOf = (sections: Rights["sections"], zones: Rights["zones"]): Account => ({
  role: "limited",
  rights: { admin: false, sections, zones },
})
const ACCOUNTS: readonly [string, Account, string, number, number][] = [
  ["view on this zone", rightsOf([], [{ zone: NAME, level: "view" }]), "zsk", 0, 0],
  ["modify on this zone", rightsOf([], [{ zone: NAME, level: "modify" }]), "zsk", 1, 0],
  ["modify on this zone", rightsOf([], [{ zone: NAME, level: "modify" }]), "csk", 0, 1],
  ["operator", { role: "operator" }, "csk", 0, 1],
  ["administrator", ADMIN, "csk", 1, 0],
]
for (const [name, account, role, buttons, reasons] of ACCOUNTS) {
  test(`an account with ${name} can choose about a ${role} only where it can change that key`, async () => {
    open([], { account, reads: [zone({}, { role })] })
    await ready()
    assert.deepEqual([offered(CANCEL), offered(MENU), offered(FINISH)], [buttons, buttons, 0])
    assert.equal(screen.queryAllByText(shared("admin.csk")).length, reasons)
  })
}

test("with no goal, both keys have a button and no wait can start again", async () => {
  open([], { reads: [zone({ goal: undefined, next: "goal" })] })
  await ready()
  assert.deepEqual([offered(FINISH), offered(CANCEL), offered(MENU)], [1, 1, 0])
})

test("a choice sends the mark of the step, closes the form and shows the words of the server", async () => {
  const user = userEvent.setup()
  const page = open([done], { reads: [NOW, BACK] })
  await openForm(user)
  assert.equal(await says(own("cancel", { old: "4711", new: "60485" })), 1)
  assert.equal(drawer().getByText(own("leaveNew")).classList.contains("text-ochre"), true)
  await user.click(send())
  await waitFor(() => assert.equal(drawers(), 0))
  assert.deepEqual(
    page.sends.map(({ goal, body }) => [goal, body]),
    [["cancel", { seen: SEEN }]],
  )
  assert.deepEqual(toasts, [`success: ${own("done.cancel", { name: "home.example" })} / ${SAID}`])
  await screen.findByRole("button", { name: FINISH })
  assert.equal(offered(CANCEL), 0)
})

test("the way on goes to its own route", async () => {
  const user = userEvent.setup()
  const page = open([done], { reads: [BACK, NOW] })
  await openForm(user, FINISH)
  await user.click(send(FINISH))
  await waitFor(() => assert.equal(drawers(), 0))
  assert.deepEqual([page.sends[0]?.goal, page.sends[0]?.body], ["finish", { seen: OTHER }])
})

test("a start of the waits asks first, and keeps the goal of now", async () => {
  const user = userEvent.setup()
  for (const [read, goal, seen] of [
    [NOW, "finish", SEEN],
    [BACK, "cancel", OTHER],
  ] as const) {
    const page = open([done], { reads: [read] })
    await openAgain(user)
    assert.equal(question().getAllByText(asks(goal)).length, 1)
    assert.equal(page.sends.length, 0)
    await user.click(restart())
    await waitFor(() => assert.equal(questions(), 0))
    assert.deepEqual([page.sends[0]?.goal, page.sends[0]?.body], [goal, { seen, again: true }])
    page.unmount()
  }
  assert.equal(toasts.length, 2)
})

test("where no key changes any more, the form closes and it is no fault", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "no-rollover")], { reads: [NOW, OVER] })
  await openForm(user)
  await user.click(send())
  await waitFor(() => assert.equal(drawers(), 0))
  assert.deepEqual(toasts, [`info: ${own("ended")}`])
  await hasRead(page, 2)
})

test("after another step, the form takes the new one with its words, its mark and a new key", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "signing-changed"), done], { reads: [NOW, MOVED] })
  await openForm(user)
  await user.click(send())
  assert.equal(await says(shared("changed")), 1)
  assert.equal(await says(own("cancel", { old: "4711", new: "12" })), 1)
  await settled()
  await user.click(send())
  await waitFor(() => assert.equal(drawers(), 0))
  assert.deepEqual(
    page.sends.map(({ body }) => body),
    [{ seen: SEEN }, { seen: OTHER }],
  )
  assert.notEqual(page.sends[0]?.key, page.sends[1]?.key)
})

test("a later step never goes under the words that the person read", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "signing-refused"), done], { reads: [NOW, MOVED] })
  await openForm(user)
  await user.click(send())
  assert.equal(await says(own("moved")), 1)
  assert.equal(await says(own("cancel", { old: "4711", new: "60485" })), 1)
  assert.equal(send().disabled, true)
  await user.click(send())
  assert.equal(page.sends.length, 1)
  await user.click(drawer().getByRole("button", { name: own("follow") }))
  assert.equal(await says(own("cancel", { old: "4711", new: "12" })), 1)
  assert.equal(drawer().queryAllByText("The words of the server.").length, 0)
  await user.click(send())
  await waitFor(() => assert.equal(page.sends.length, 2))
  assert.deepEqual(page.sends[1]?.body, { seen: OTHER })
})

test("a choice that is not possible any more turns the button of the open form off and says so", async () => {
  const user = userEvent.setup()
  for (const read of [HELD, UNREADABLE, AWAY]) {
    const page = open([refuses(409, "signing-refused")], { reads: [NOW, read] })
    await openForm(user)
    await user.click(send())
    assert.equal(await says("The words of the server."), 1)
    assert.equal(await says(own("closed")), 1)
    assert.equal(await says("The words of the server."), 1)
    assert.equal(send().disabled, true)
    page.unmount()
  }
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

const unsureLine = own("unsureClosed", { name: "home.example" })

test("a read that shows what became of an unknown end leaves nothing to send", async () => {
  const user = userEvent.setup()
  for (const [read, line] of [
    [BACK, "made"],
    [OVER, "ended"],
  ] as const) {
    const page = open([refuses(409, "not-settled")], { reads: [NOW, read] })
    await openForm(user)
    await user.click(send())
    assert.equal(await says(own(line)), 1)
    assert.equal(drawer().queryAllByRole("button", { name: CANCEL }).length, 0)
    assert.equal(page.sends.length, 1)
    assert.equal(screen.queryAllByText(unsureLine).length, 0)
    page.unmount()
  }
})

test("a choice with an unknown end outlives the form, and an open sends the same request again", async () => {
  const user = userEvent.setup()
  // With a key file that does not read, the steps go, and the way back stays.
  for (const [read, blocks] of [
    [zone({ seen: OTHER }), 1],
    [UNREADABLE, 0],
    [AWAY, 0],
  ] as const) {
    const page = open([refuses(500, "outcome-unread"), done], { reads: [NOW, read] })
    await openForm(user)
    await user.click(send())
    assert.equal(await says(shared("unread")), 1)
    assert.equal(await says(own("againText")), 1)
    await hasRead(page, 2)
    await settled()
    await shut(user)
    assert.equal(screen.getAllByText(unsureLine).length, 1)
    assert.equal(screen.queryAllByRole("heading", { name: words("zones.signing.steps.title") }).length, blocks)
    assert.deepEqual([offered(CANCEL), offered(FINISH), offered(MENU)], [1, 0, 0])
    // The server can still be at work, so the close reads again.
    await hasRead(page, 3)
    await openForm(user)
    assert.equal(await says(shared("unread")), 1)
    await settled()
    await user.click(send())
    await waitFor(() => assert.equal(drawers(), 0))
    assert.deepEqual(page.sends[1], page.sends[0])
    assert.equal(screen.queryAllByText(unsureLine).length, 0)
    page.unmount()
  }
})

test("a start of the waits with an unknown end sends the same request again too", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "not-settled"), refuses(409, "signing-changed")], {
    reads: [NOW, zone({ seen: OTHER })],
  })
  await openAgain(user)
  await user.click(restart())
  assert.equal((await question().findAllByText(shared("unknown"))).length, 1)
  await waitFor(() => assert.equal(restart().disabled, false))
  await user.click(question().getByRole("button", { name: CLOSE }))
  await waitFor(() => assert.equal(questions(), 0))
  assert.deepEqual([offered(AGAIN), offered(CANCEL), offered(MENU)], [1, 0, 0])
  await hasRead(page, 3)
  await user.click(screen.getByRole("button", { name: AGAIN }))
  await screen.findByRole("alertdialog")
  await waitFor(() => assert.equal(restart().disabled, false))
  await user.click(restart())
  // The first try can have started the waits, so nobody says that nothing was done.
  assert.equal((await question().findAllByText(shared("earlier"))).length, 1)
  assert.deepEqual(page.sends[1], page.sends[0])
})

test("the question about the waits names the other key after another person chose it", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "signing-changed"), done], { reads: [NOW, BACK] })
  await openAgain(user)
  await user.click(restart())
  assert.equal((await question().findAllByText(asks("cancel"))).length, 1)
  assert.equal(question().queryAllByText(asks("finish")).length, 0)
  assert.equal(page.sends.length, 1)
})

test("a repeat that worked does not say that its choice stands, because another person can have chosen since", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "not-settled"), done], { reads: [NOW, zone({ seen: OTHER })] })
  await openForm(user)
  await user.click(send())
  assert.equal(await says(shared("unknown")), 1)
  await settled()
  await user.click(send())
  await waitFor(() => assert.equal(drawers(), 0))
  assert.equal(page.sends.length, 2)
  assert.deepEqual(toasts, [`info: ${own("late")} / ${SAID}`])
})

test("after a read that fails, the button is off until a read works", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "signing-refused"), done], { reads: [NOW, refuses(500, "signing-unread"), NOW] })
  await openForm(user)
  await user.click(send())
  const again = await drawer().findByRole("button", { name: words("zones.readAgain") })
  assert.equal(send().disabled, true)
  await user.click(send())
  assert.equal(page.sends.length, 1)
  await user.click(again)
  await settled()
  assert.equal(drawer().queryAllByRole("button", { name: words("zones.readAgain") }).length, 0)
})

test("a move away asks first while nobody knows what became of a choice", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "not-settled")])
  await openForm(user)
  await user.click(send())
  assert.equal(await says(shared("unknown")), 1)
  await settled()
  await shut(user)
  const from = page.router.state.location.pathname
  void page.router.navigate({ to: "/audit/" as never })
  await screen.findByRole("alertdialog")
  assert.equal(question().getAllByText(own("leaveText")).length, 1)
  assert.equal(page.router.state.location.pathname, from)
})
