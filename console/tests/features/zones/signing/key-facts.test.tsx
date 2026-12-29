// The two facts that a person states about a key change, on the page of a zone: what the person reads first, what goes
// out, and what each answer of the server does. Each assert compares a text, a count or a boolean, never an element.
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
const ROUTE = `${PATH}/rollover/confirm`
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
const SERVER = "192.0.2.53:53"
const OTHER_SERVER = "192.0.2.54:53"
const AT = 1_798_459_200
const OF_SERVER = {
  fact: "server_is_current",
  server: SERVER,
  words: "Ask the server 192.0.2.53:53 for its records first.",
}
const OF_PARENT = { fact: "parent_names_staying_key", names_servers: false, words: "Look at the DS records first." }
// The next step asks for more, in other words.
const WITH_SERVERS = { ...OF_PARENT, names_servers: true, words: "Look at the NS records of the parent too." }
const silent = (server: string, of = "zone") => ({
  of,
  reason: "silent",
  server,
  ...(of === "zone" ? { origin: "ns" } : {}),
})
type Fact = { fact: string; stated_at?: number }
// `can` has the word of a fact exactly where a row of it is there, and the facts are of a look of now.
const zone = (facts: readonly Fact[], rollover: object = {}, parts: object = {}) => {
  const has = (fact: string) => facts.some((row) => row.fact === fact)
  const can = ["finish", "cancel"]
  if (has("server_is_current")) can.push("confirm_server")
  if (has("parent_names_staying_key")) can.push("confirm_parent")
  return {
    ...PLAIN,
    keys: [key(4711, "csk", "active"), key(60485, "csk", "incoming")],
    ds: [],
    rollover: {
      seen: SEEN,
      role: "csk",
      stage: "doubled",
      goal: "finish",
      next: "waits",
      can,
      look: "now",
      looked_at: AT,
      failing: false,
      facts,
      // A server of the parent can have the address of one of the zone.
      missing: [silent(SERVER), silent(OTHER_SERVER), silent(SERVER, "parent")],
      ...rollover,
    },
    ...parts,
  }
}
const NOW = zone([OF_SERVER, OF_PARENT])
const PARENT_ALONE = zone([OF_PARENT], { missing: [] })
const NEXT = zone([WITH_SERVERS], { seen: OTHER, missing: [] })
const STATED = zone([{ ...OF_PARENT, stated_at: AT }], { missing: [] })
// The look is of an earlier hour, so no fact is there.
const NO_LOOK = zone([], { look: "none" })
const OVER = {
  ...PLAIN,
  keys: [key(60485, "csk", "active")],
  ds: [{ tag: 60485, record: "60485 13 2 AA", state: "add_now" }],
  key_file: "c".repeat(32),
}
const UNREADABLE = { ...PLAIN, keys: [], ds: [], key_fault: "damaged" }
const SAID = "the parent zone names the staying key alone, at the step aaaa."

const words = (name: string, values: Record<string, string> = {}) =>
  Object.entries(values).reduce((all, [part, value]) => all.replace(`{{${part}}}`, value), String(english(name)))
const own = (name: string, values?: Record<string, string>) => words(`zones.signing.keyFacts.${name}`, values)
const shared = (name: string) => words(`zones.signing.changeKey.${name}`)
const PARENT = own("openParent")
const SERVER_BUTTON = own("openServerLabel", { server: SERVER })
const CLOSE = words("feedback.cancel")
const SEND = own("send")

type Account = { role?: Role; rights?: Rights }
type Setup = { reads?: readonly (object | (() => Response))[]; account?: Account }
// Each send takes the next answer, and each read of the signing the next one. The last one stays.
function open(answers: readonly (() => Response | Promise<Response>)[], setup: Setup = {}) {
  const { reads = [PARENT_ALONE], account = { role: "admin" } } = setup
  const sends: { body: unknown; key: string | null }[] = []
  let read = 0
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/home") return json(ZONE, 200, { etag: '"7.zone"' })
    if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" })
    if (path === PATH && request.method === "GET") {
      const answer = reads[Math.min(read++, reads.length - 1)]
      return answer instanceof Function ? (answer as () => Response)() : json(answer)
    }
    if (path === ROUTE && request.method === "POST") {
      const { init } = callsTo(calls, "POST", path).at(-1) ?? {}
      const body: unknown = JSON.parse(String(init?.body))
      sends.push({ body, key: new Headers(init?.headers).get("idempotency-key") })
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
const button = () => drawer().getByRole("button", { name: SEND }) as HTMLButtonElement
const field = () => drawer().getByRole("textbox") as HTMLInputElement
const says = async (text: string) => (await drawer().findAllByText(text)).length
const shown = (text: string) => drawer().queryAllByText(text).length
const settled = () => waitFor(() => assert.equal(button().disabled, false))
const hasRead = (page: ReturnType<typeof open>, count: number) => waitFor(() => assert.equal(page.gets(), count))
const closed = () => waitFor(() => assert.equal(drawers(), 0))
async function openForm(user: UserEvent, name = PARENT) {
  await user.click(await screen.findByRole("button", { name }))
  await screen.findByRole("dialog")
}
async function state(user: UserEvent, typed = "home.example") {
  await user.type(field(), typed)
  await settled()
  await user.click(button())
}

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

test("the button of a server stands in its own row of the zone, and the one of the parent zone once", async () => {
  open([], { reads: [NOW] })
  await ready()
  assert.deepEqual([offered(SERVER_BUTTON), offered(PARENT)], [1, 1])
  assert.equal(offered(own("openServerLabel", { server: OTHER_SERVER })), 0)
  const row = screen.getByRole("button", { name: SERVER_BUTTON }).closest("tr")
  assert.match(row?.textContent ?? "", /192\.0\.2\.53:53/)
})

test("the form of a row gives the focus back to the button of its row", async () => {
  const user = userEvent.setup()
  open([], { reads: [NOW] })
  const before = await screen.findByRole("button", { name: SERVER_BUTTON })
  await openForm(user, SERVER_BUTTON)
  assert.equal(before.isConnected, true)
  await user.click(drawer().getByRole("button", { name: CLOSE }))
  await closed()
  await waitFor(() => assert.equal(document.activeElement?.getAttribute("aria-label"), SERVER_BUTTON))
  assert.equal(document.activeElement === before, true)
})

test("an account that is no administrator reads the step, and has no button", async () => {
  open([], { reads: [NOW], account: { role: "operator" } })
  await ready()
  assert.deepEqual([offered(SERVER_BUTTON), offered(PARENT)], [0, 0])
})

test("a stated fact has the line about the next look and no button", async () => {
  open([], { reads: [STATED] })
  await ready()
  assert.equal(offered(PARENT), 0)
  assert.equal(screen.getAllByText(/^Stated on .*2026/).length, 1)
})

test("the person reads the words of the server and types the name before exactly that fact goes out", async () => {
  const user = userEvent.setup()
  for (const [name, fact, asked] of [
    [SERVER_BUTTON, OF_SERVER, { fact: "server_is_current", server: SERVER }],
    [PARENT, OF_PARENT, { fact: "parent_names_staying_key", names_servers: false }],
  ] as const) {
    toasts.length = 0
    const page = open([done], { reads: [NOW] })
    await openForm(user, name)
    assert.equal(await says(fact.words), 1)
    assert.deepEqual([field().value, button().disabled], ["", true])
    await user.type(field(), "home.exampl")
    assert.equal(button().disabled, true)
    await user.type(field(), "{Enter}")
    assert.equal(page.sends.length, 0)
    await user.type(field(), "e")
    await user.click(button())
    await closed()
    assert.deepEqual(
      page.sends.map(({ body }) => body),
      [{ seen: SEEN, ...asked, confirm: "home.example" }],
    )
    assert.deepEqual(toasts, [`success: ${own("done", { name: "home.example" })} / ${SAID}`])
    await hasRead(page, 2)
    page.unmount()
  }
})

test("after another step, the form shows the new words with an empty name", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "signing-changed"), done], { reads: [PARENT_ALONE, NEXT] })
  await openForm(user)
  await state(user)
  assert.equal(await says(shared("changed")), 1)
  assert.equal(await says(WITH_SERVERS.words), 1)
  assert.equal(drawer().queryAllByText(OF_PARENT.words).length, 0)
  await waitFor(() => assert.equal(field().disabled, false))
  assert.deepEqual([field().value, button().disabled], ["", true])
  await state(user)
  await closed()
  assert.deepEqual(page.sends[1]?.body, {
    seen: OTHER,
    fact: "parent_names_staying_key",
    names_servers: true,
    confirm: "home.example",
  })
  assert.notEqual(page.sends[0]?.key, page.sends[1]?.key)
})

test("words that changed under an open form turn its button off until the person reads them", async () => {
  const user = userEvent.setup()
  // The mark is the same, and the server asks for more.
  const page = open([refuses(409, "signing-refused")], { reads: [PARENT_ALONE, zone([WITH_SERVERS], { missing: [] })] })
  await openForm(user)
  await state(user)
  assert.equal(await says("The words of the server."), 1)
  assert.equal(await says(words("zones.signing.keyChoice.moved")), 1)
  assert.equal(await says(OF_PARENT.words), 1)
  assert.equal(button().disabled, true)
  await user.click(drawer().getByRole("button", { name: words("zones.signing.keyChoice.follow") }))
  assert.equal(await says(WITH_SERVERS.words), 1)
  assert.deepEqual([field().value, button().disabled], ["", true])
  assert.equal(page.sends.length, 1)
})

test("a name that the server does not take has the words of the server at the field", async () => {
  const user = userEvent.setup()
  open([refuses(400, "bad-request")])
  await openForm(user)
  await state(user)
  assert.equal(await says("The words of the server."), 1)
  assert.equal(field().getAttribute("aria-invalid"), "true")
  await user.type(field(), "{Backspace}")
  assert.equal(drawer().queryAllByText("The words of the server.").length, 0)
})

const unsureLine = own("unsureClosed", { name: "home.example" })

test("a statement with an unknown end outlives the form, and an open sends the same request again", async () => {
  const user = userEvent.setup()
  for (const [read, blocks] of [
    [PARENT_ALONE, 1],
    [NO_LOOK, 1],
    [UNREADABLE, 0],
  ] as const) {
    toasts.length = 0
    const page = open([refuses(500, "outcome-unread"), done], { reads: [PARENT_ALONE, read] })
    await openForm(user)
    await state(user)
    assert.equal(await says(shared("unread")), 1)
    await hasRead(page, 2)
    await settled()
    assert.equal(field().disabled, true)
    await user.click(drawer().getByRole("button", { name: CLOSE }))
    await closed()
    assert.equal(screen.getAllByText(unsureLine).length, 1)
    assert.equal(screen.queryAllByRole("heading", { name: words("zones.signing.steps.title") }).length, blocks)
    // One way back, and no second statement beside it.
    assert.equal(offered(PARENT), 1)
    // The server can still be at work, so the close reads again.
    await hasRead(page, 3)
    await openForm(user)
    assert.equal(await says(OF_PARENT.words), 1)
    assert.equal(field().value, "home.example")
    await settled()
    await user.click(button())
    await closed()
    assert.equal(page.sends.length, 2)
    assert.deepEqual(page.sends[1], page.sends[0])
    assert.deepEqual(toasts, [`info: ${own("late")} / ${SAID}`])
    assert.equal(screen.queryAllByText(unsureLine).length, 0)
    page.unmount()
  }
})

test("a read that shows what became of an unknown end leaves nothing to send", async () => {
  const user = userEvent.setup()
  for (const [read, line] of [
    [STATED, own("made")],
    [OVER, words("zones.signing.keyChoice.ended")],
  ] as const) {
    const page = open([refuses(409, "not-settled")], { reads: [PARENT_ALONE, read] })
    await openForm(user)
    await state(user)
    assert.equal(await says(line), 1)
    assert.equal(drawer().queryAllByRole("button", { name: SEND }).length, 0)
    assert.equal(screen.queryAllByText(unsureLine).length, 0)
    assert.equal(page.sends.length, 1)
    page.unmount()
  }
})

test("after an unknown end at a step that is over, the form takes the new step with an empty name", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "not-settled"), done], { reads: [PARENT_ALONE, NEXT] })
  await openForm(user)
  await state(user)
  const follow = await drawer().findByRole("button", { name: words("zones.signing.keyChoice.follow") })
  assert.deepEqual([shown(shared("unknown")), shown(words("zones.signing.keyChoice.againText"))], [0, 0])
  // The notice had the focus as it went away.
  await waitFor(() => assert.equal(document.activeElement?.contains(follow), true))
  assert.equal(document.activeElement === document.body, false)
  await user.click(follow)
  assert.equal(await says(WITH_SERVERS.words), 1)
  assert.deepEqual([field().value, field().disabled], ["", false])
  await state(user)
  await closed()
  assert.notEqual(page.sends[0]?.key, page.sends[1]?.key)
  assert.deepEqual(toasts, [`success: ${own("done", { name: "home.example" })} / ${SAID}`])
})

test("after an unknown end, a step with no such fact does not say that the same request goes again", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "not-settled")], { reads: [PARENT_ALONE, zone([], { seen: OTHER })] })
  await openForm(user)
  await state(user)
  assert.equal(await says(own("closed")), 1)
  assert.deepEqual([shown(shared("unknown")), shown(words("zones.signing.keyChoice.againText"))], [0, 0])
  assert.equal(button().disabled, true)
  assert.equal(page.sends.length, 1)
})

test("where no key changes any more, the form closes and it is no fault", async () => {
  const user = userEvent.setup()
  open([refuses(409, "no-rollover")], { reads: [PARENT_ALONE, OVER] })
  await openForm(user)
  await state(user)
  await closed()
  assert.deepEqual(toasts, [`info: ${words("zones.signing.keyChoice.ended")}`])
})

test("after a read that fails, the button is off until a read works", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "signing-refused")], {
    reads: [PARENT_ALONE, refuses(500, "signing-unread"), PARENT_ALONE],
  })
  await openForm(user)
  await state(user)
  const again = await drawer().findByRole("button", { name: words("zones.readAgain") })
  assert.equal(button().disabled, true)
  await user.click(again)
  await settled()
  assert.equal(page.sends.length, 1)
})

test("a move away asks first while nobody knows what became of a statement", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, "not-settled")])
  await openForm(user)
  await state(user)
  assert.equal(await says(shared("unknown")), 1)
  await settled()
  await user.click(drawer().getByRole("button", { name: CLOSE }))
  await closed()
  const from = page.router.state.location.pathname
  void page.router.navigate({ to: "/audit/" as never })
  await screen.findByRole("alertdialog")
  assert.equal(within(screen.getByRole("alertdialog")).getAllByText(own("leaveText")).length, 1)
  assert.equal(page.router.state.location.pathname, from)
})
