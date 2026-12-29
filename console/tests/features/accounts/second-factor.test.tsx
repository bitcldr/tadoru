// "Second factor" of Your account: its states, the three steps that turn it on, and each refusal. Each assert
// compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { act, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, beforeEach, test, vi } from "vitest"

import { YourAccount } from "@/features/accounts/your-account"
import i18n from "@/i18n"
import * as session from "@/lib/session/store"

import { json, problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})
const toasts: string[] = []
vi.mock("@/lib/feedback/toast", async (original) => ({
  ...(await original<typeof import("@/lib/feedback/toast")>()),
  info: (message: string) => void toasts.push(message),
  warned: (message: string) => void toasts.push(message),
  failed: (found: { title: string }) => void toasts.push(found.title),
}))
const files: [string, string][] = []
vi.mock("@/lib/download", () => ({ downloadText: (text: string, name: string) => void files.push([text, name]) }))
beforeEach(() => {
  toasts.length = 0
  files.length = 0
})
afterEach(() => {
  vi.useRealTimers()
  session.clear()
})

const PASSWORD = "the password of ada for a proof"
const SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
const LINK = `otpauth://totp/Tadoru:ada?secret=${SECRET}&issuer=Tadoru`
const CODES = Array.from({ length: 10 }, (_, n) => `k7qd-2m7x-aaaa-bbb${n}`)
const SEED = { enrollment: "e1", expires_at: 1, link: LINK, secret: SECRET }
const ON = { csrf: "token-2", recovery_codes: CODES, sessions_ended: 2 }
const TOTP = "/api/accounts/1/totp"
const ADA = { id: "1", user: "ada", role: "admin", csrf: "token-1" }
const ADA_ON = {
  ...ADA,
  csrf: "token-2",
  second_factor_since: Date.UTC(2026, 11, 28, 12) / 1000,
  recovery_codes_left: 10,
}

type Give = () => Response | Promise<Response>
const refuse = (status: number, type: string, more: Record<string, unknown> = {}) =>
  problem(status, { type: type === "" ? "about:blank" : `/problems/${type}`, title: "The title", ...more })
const lost: Give = () => Promise.reject(new TypeError("the connection broke"))

// The server gives the answers to POST and PUT in their order, and `who` to each read of the session.
function play(
  { post = [() => json(SEED)], put = [] }: { post?: Give[]; put?: Give[] },
  who: { answer: Give } = { answer: () => json(ADA) },
) {
  return serve((request, path) => {
    if (path === "/api/session") return who.answer()
    if (path === "/api/sessions") return json({ sessions: [] })
    if (path === "/api/tokens") return json([])
    if (path !== TOTP) return undefined
    return (request.method === "POST" ? post : put).shift()?.()
  })
}

type User = ReturnType<typeof userEvent.setup>
const openPage = () => renderPage(YourAccount, { route: "account", at: "/account/" })
const drawer = () => screen.findByRole("dialog", { name: words("factor.turnOnTitle") })
const gone = () =>
  waitFor(() => assert.equal(screen.queryAllByRole("dialog", { name: words("factor.turnOnTitle") }).length, 0))
const button = (box: HTMLElement, key: string) => within(box).getByRole("button", { name: words(key) })
const field = (box: HTMLElement, key: string) => within(box).getByLabelText<HTMLInputElement>(words(key))
const heading = (box: HTMLElement, key: string) =>
  waitFor(() => {
    assert.equal(within(box).queryAllByRole("heading", { name: words(key) }).length, 1)
    assert.equal(document.activeElement?.textContent, words(key))
  })
const says = (box: HTMLElement, text: string) => waitFor(() => assert.equal(within(box).queryAllByText(text).length, 1))

async function toPassword(user: User) {
  await user.click(await screen.findByRole("button", { name: words("factor.turnOn") }))
  return drawer()
}
async function toScan(user: User) {
  const box = await toPassword(user)
  await user.type(field(box, "accounts.ownPassword"), PASSWORD)
  await user.click(button(box, "factor.next"))
  await heading(box, "factor.scanStep")
  return box
}
async function sendCode(user: User, box: HTMLElement, code = "123 456") {
  await user.type(field(box, "factor.code"), code)
  await user.click(button(box, "factor.turnOn"))
}

// Everything that outlives the drawer: the caches, the storage, the address and the session.
function kept(page: ReturnType<typeof renderPage>): string {
  const queries = page.queryClient.getQueryCache().getAll()
  const mutations = page.queryClient.getMutationCache().getAll()
  return JSON.stringify([
    queries.map((query) => [query.queryKey, query.state]),
    mutations.map((mutation) => mutation.state),
    { ...localStorage },
    { ...sessionStorage },
    page.router.state.location.href,
    session.get(),
  ])
}
function assertKeptNowhere(page: ReturnType<typeof renderPage>) {
  const held = kept(page)
  for (const secret of [PASSWORD, SECRET, "otpauth", "123456", ...CODES]) assert.equal(held.includes(secret), false)
}

test("the three steps: the password, the secret with its code, and the recovery codes, which stay nowhere else", async () => {
  const user = userEvent.setup()
  const who = { answer: () => json(ADA) as Response }
  const { calls } = play(
    {
      put: [
        () => {
          who.answer = () => json(ADA_ON)
          return json(ON)
        },
      ],
    },
    who,
  )
  const page = openPage()
  const box = await toScan(user)
  assert.equal(within(box).queryAllByLabelText(words("accounts.ownPassword")).length, 0)
  assert.equal(within(box).getAllByRole("img", { name: words("factor.qrLabel") }).length, 1)
  assert.equal(field(box, "factor.secret").value, SECRET)
  assertKeptNowhere(page)
  await sendCode(user, box)
  await heading(box, "factor.codesStep")
  // The secret went with its step.
  assert.equal(document.body.innerHTML.includes(SECRET), false)
  assert.equal(field(box, "factor.recoveryCodes").value, CODES.join("\n"))
  await says(box, words("factor.ended", { count: 2 }))
  assert.equal(session.get()?.csrf, "token-2")
  assertKeptNowhere(page)
  await user.click(button(box, "factor.download"))
  assert.deepEqual(files, [
    [`${words("factor.fileTitle", { name: "ada" })}\n\n${CODES.join("\n")}\n`, words("factor.fileName")],
  ])
  await user.click(button(box, "factor.kept"))
  await gone()
  assert.equal(document.body.innerHTML.includes(CODES[0] ?? ""), false)
  await waitFor(() => assert.equal(document.activeElement?.textContent, words("factor.title")))
  assert.equal(screen.queryAllByRole("button", { name: words("factor.turnOn") }).length, 0)
  assert.equal(screen.queryAllByText(words("factor.on")).length, 1)
  assert.equal(screen.queryAllByText(words("factor.codesLeft", { count: 10 })).length, 1)
  const bodies = (method: string) =>
    callsTo(calls, method, TOTP).map((call) => JSON.parse(String(call.init.body)) as unknown)
  assert.deepEqual(bodies("POST"), [{ proof: { password: PASSWORD } }])
  assert.deepEqual(bodies("PUT"), [{ enrollment: "e1", code: "123456" }])
  // The other sessions ended, so their list reads again.
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/sessions").length, 2))
  assertKeptNowhere(page)
})

test("a close of the recovery codes asks first, also after Escape", async () => {
  const user = userEvent.setup()
  play({ put: [() => json(ON)] })
  openPage()
  const box = await toScan(user)
  await sendCode(user, box)
  await heading(box, "factor.codesStep")
  await user.keyboard("{Escape}")
  await says(box, words("factor.closeUnkeptAgain"))
  assert.equal(field(box, "factor.recoveryCodes").value, CODES.join("\n"))
  await user.click(button(box, "factor.closeUnkept"))
  await gone()
})

test("a close at the secret asks first, and leaves the factor off", async () => {
  const user = userEvent.setup()
  play({})
  openPage()
  const box = await toScan(user)
  await user.click(button(box, "feedback.cancel"))
  await says(box, words("factor.closeOffAgain"))
  await user.click(button(box, "factor.closeOff"))
  await gone()
  assert.equal(document.body.innerHTML.includes(SECRET), false)
  assert.equal(document.activeElement?.textContent, words("factor.turnOn"))
})

const CODE_REFUSALS: [string, Give, string, string][] = [
  ["a wrong code", () => refuse(401, "code-wrong", { setting: "code" }), words("factor.refused.wrong"), ""],
  [
    "a text that is no code",
    () => refuse(422, "invalid-code", { setting: "code" }),
    words("factor.refused.invalid"),
    "12345",
  ],
  ["too many wrong codes", () => refuse(429, "too-many-codes"), words("factor.refused.tooMany"), ""],
  ["a wrong clock", () => refuse(503, "clock-wrong"), words("factor.refused.clock"), ""],
]
for (const [what, answer, text, stays] of CODE_REFUSALS) {
  test(`${what} shows under the code, and the secret stays for the next one`, async () => {
    const user = userEvent.setup()
    const { calls } = play({ put: [answer, () => json(ON)] })
    openPage()
    const box = await toScan(user)
    const reads = callsTo(calls, "GET", "/api/session").length
    await sendCode(user, box, "12345")
    await says(box, text)
    await waitFor(() => assert.equal(document.activeElement?.id, field(box, "factor.code").id))
    assert.equal(field(box, "factor.code").value, stays)
    assert.equal(field(box, "factor.secret").value, SECRET)
    assert.equal(callsTo(calls, "GET", "/api/session").length, reads)
    await sendCode(user, box, "6")
    await heading(box, "factor.codesStep")
  })
}

test("a secret that another tab replaced gives Start again, with the password first", async () => {
  const user = userEvent.setup()
  const { calls } = play({
    post: [() => json(SEED), () => json({ ...SEED, enrollment: "e2" })],
    put: [() => refuse(409, "enrollment-replaced"), () => json(ON)],
  })
  openPage()
  const box = await toScan(user)
  await sendCode(user, box)
  await heading(box, "factor.expired")
  assert.equal(document.body.innerHTML.includes(SECRET), false)
  await user.click(button(box, "factor.startAgain"))
  await heading(box, "factor.passwordStep")
  assert.equal(field(box, "accounts.ownPassword").value, "")
  await user.type(field(box, "accounts.ownPassword"), PASSWORD)
  await user.click(button(box, "factor.next"))
  await heading(box, "factor.scanStep")
  await sendCode(user, box)
  await heading(box, "factor.codesStep")
  assert.deepEqual(JSON.parse(String(callsTo(calls, "PUT", TOTP)[1]?.init.body)), { enrollment: "e2", code: "123456" })
})

test("a server with no key for the secret says so, and the same secret and code work once it has one", async () => {
  const user = userEvent.setup()
  const { calls } = play({ put: [() => refuse(503, "no-seal-key"), () => json(ON)] })
  openPage()
  const box = await toScan(user)
  const reads = callsTo(calls, "GET", "/api/session").length
  await sendCode(user, box)
  await says(box, "The title")
  assert.equal(field(box, "factor.secret").value, SECRET)
  // Nothing changed, so no read has to say how it ended.
  assert.equal(callsTo(calls, "GET", "/api/session").length, reads)
  await sendCode(user, box)
  await heading(box, "factor.codesStep")
})

test("the secret goes after ten minutes, and not while its code is on the way", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  const user = userEvent.setup({ advanceTimers: (ms) => vi.advanceTimersByTime(ms) })
  let give: (answer: Response) => void = () => undefined
  play({ put: [() => new Promise<Response>((done) => (give = done))] })
  openPage()
  const box = await toScan(user)
  await act(() => vi.advanceTimersByTimeAsync(9 * 60_000))
  assert.equal(field(box, "factor.secret").value, SECRET)
  await sendCode(user, box)
  await act(() => vi.advanceTimersByTimeAsync(2 * 60_000))
  assert.equal(field(box, "factor.secret").value, SECRET)
  await act(async () => give(refuse(401, "code-wrong", { setting: "code" })))
  await heading(box, "factor.expired")
  assert.equal(document.body.innerHTML.includes(SECRET), false)
})

test("a page that hides drops the secret in the same turn, and keeps the recovery codes", async () => {
  const user = userEvent.setup()
  play({ post: [() => json(SEED), () => json(SEED)], put: [() => json(ON)] })
  openPage()
  const box = await toScan(user)
  window.dispatchEvent(new Event("pagehide"))
  assert.equal(document.body.innerHTML.includes(SECRET), false)
  await user.click(button(box, "factor.startAgain"))
  await user.type(field(box, "accounts.ownPassword"), PASSWORD)
  await user.click(button(box, "factor.next"))
  await heading(box, "factor.scanStep")
  await sendCode(user, box)
  await heading(box, "factor.codesStep")
  window.dispatchEvent(new Event("pagehide"))
  assert.equal(field(box, "factor.recoveryCodes").value, CODES.join("\n"))
})

test("a secret that comes after the page hid does not show, and the password starts again", async () => {
  const user = userEvent.setup()
  let give: (answer: Response) => void = () => undefined
  play({ post: [() => new Promise<Response>((done) => (give = done)), () => json(SEED)] })
  openPage()
  const box = await toPassword(user)
  await user.type(field(box, "accounts.ownPassword"), PASSWORD)
  await user.click(button(box, "factor.next"))
  window.dispatchEvent(new Event("pagehide"))
  await act(async () => give(json(SEED)))
  await waitFor(() => assert.equal(button(box, "factor.next").getAttribute("aria-busy"), "false"))
  assert.equal(document.body.innerHTML.includes(SECRET), false)
  assert.equal(field(box, "accounts.ownPassword").value, "")
  await user.type(field(box, "accounts.ownPassword"), PASSWORD)
  await user.click(button(box, "factor.next"))
  await heading(box, "factor.scanStep")
})

test("a wrong password stays at the first step, and another refusal shows at its top", async () => {
  const user = userEvent.setup()
  play({ post: [() => refuse(401, "unauthenticated", { setting: "proof" }), () => refuse(503, "no-seal-key")] })
  openPage()
  const box = await toPassword(user)
  for (const id of ["password", "top"]) {
    await user.type(field(box, "accounts.ownPassword"), PASSWORD)
    await user.click(button(box, "factor.next"))
    await waitFor(() => assert.equal(field(box, "accounts.ownPassword").value, "", id))
    await says(box, "The title")
    assert.equal(document.activeElement?.id === field(box, "accounts.ownPassword").id, id === "password")
  }
})

test("a factor that is on already closes the drawer, and the page shows it", async () => {
  const user = userEvent.setup()
  const who = { answer: () => json(ADA) as Response }
  play({ post: [() => refuse(409, "factor-on")] }, who)
  openPage()
  const box = await toPassword(user)
  who.answer = () => json(ADA_ON)
  await user.type(field(box, "accounts.ownPassword"), PASSWORD)
  await user.click(button(box, "factor.next"))
  await gone()
  assert.deepEqual(toasts, [words("factor.alreadyOn")])
  assert.equal(screen.queryAllByText(words("factor.on")).length, 1)
})

const LOSSES: [string, Give][] = [
  ["a lost answer", lost],
  ["an answer that the write can still land", () => refuse(503, "still-writing")],
  ["a second try after a lost answer", () => refuse(409, "factor-on")],
  ["a good answer without its parts", () => json({})],
]
for (const [what, answer] of LOSSES) {
  test(`${what} reads the session, which says that the factor is on without its codes`, async () => {
    const user = userEvent.setup()
    const who = { answer: () => json(ADA) as Response }
    play({ put: [answer] }, who)
    openPage()
    const box = await toScan(user)
    who.answer = () => json(ADA_ON)
    await sendCode(user, box)
    await heading(box, "factor.lostTitle")
    assert.equal(document.body.innerHTML.includes(SECRET), false)
    assert.equal(session.get()?.csrf, "token-2")
    await user.keyboard("{Escape}")
    await gone()
    assert.equal(screen.queryAllByText(words("factor.on")).length, 1)
  })
}

test("a lost answer of a code that did not arrive keeps the secret for another try", async () => {
  const user = userEvent.setup()
  play({ put: [lost, () => json(ON)] })
  openPage()
  const box = await toScan(user)
  await sendCode(user, box)
  await waitFor(() => assert.equal(within(box).queryAllByRole("alert").length, 1))
  assert.equal(field(box, "factor.secret").value, SECRET)
  await sendCode(user, box)
  await heading(box, "factor.codesStep")
})

test("with no answer at all, the drawer does not know, and asks the server again", async () => {
  const user = userEvent.setup()
  const who: { answer: Give } = { answer: () => json(ADA) }
  play({ put: [lost, lost] }, who)
  openPage()
  const box = await toScan(user)
  who.answer = lost
  await sendCode(user, box)
  await heading(box, "factor.unknownTitle")
  assert.equal(document.body.innerHTML.includes(SECRET), false)
  // While the console asks, the button is off and keeps the focus. A second click asks nothing.
  const read = waiting()
  who.answer = read.answer
  const ask = button(box, "factor.ask")
  await user.click(ask)
  await user.click(ask)
  assert.deepEqual([ask.getAttribute("aria-disabled"), ask.hasAttribute("disabled")], ["true", false])
  await read.lose()
  await says(box, words("factor.stillUnknown"))
  assert.equal(document.activeElement === ask, true)
  assert.equal(ask.getAttribute("aria-disabled"), null)
  // The code never arrived, so the secret still waits.
  who.answer = () => json(ADA)
  await user.click(button(box, "factor.ask"))
  await heading(box, "factor.scanStep")
  assert.equal(field(box, "factor.secret").value, SECRET)
  who.answer = lost
  await sendCode(user, box)
  await heading(box, "factor.unknownTitle")
  // A page that hides drops the secret here too.
  window.dispatchEvent(new Event("pagehide"))
  who.answer = () => json(ADA)
  await user.click(button(box, "factor.ask"))
  await heading(box, "factor.expired")
})

test("a lost answer after which the old cookie opens nothing ends the session, and a toast says what to do", async () => {
  const user = userEvent.setup()
  const who: { answer: Give } = { answer: () => json(ADA) }
  play({ put: [lost] }, who)
  openPage()
  const box = await toScan(user)
  who.answer = () => refuse(401, "unauthenticated")
  await sendCode(user, box)
  await waitFor(() => assert.deepEqual(toasts, [words("factor.endedUnknown")]))
  assert.equal(session.get() === null, true)
})

test("a drawer that went before the answer says that the codes did not show", async () => {
  const user = userEvent.setup()
  let give: (answer: Response) => void = () => undefined
  play({ put: [() => new Promise<Response>((done) => (give = done))] })
  const page = openPage()
  const box = await toScan(user)
  await sendCode(user, box)
  page.unmount()
  await act(async () => give(json(ON)))
  await waitFor(() => assert.deepEqual(toasts, [words("factor.onUnseen")]))
})

test("the page reads the session as it opens, so it shows a factor that another browser turned on", async () => {
  play({}, { answer: () => json({ ...ADA_ON, recovery_codes_left: 1 }) })
  openPage()
  await waitFor(() => assert.equal(screen.queryAllByText(words("factor.on")).length, 1))
  assert.equal(screen.queryAllByText(words("factor.fewCodes", { count: 1 })).length, 1)
  assert.equal(screen.queryAllByRole("button", { name: words("factor.turnOn") }).length, 0)
})

// No text tells the user to delete the entry of the app, or says that the factor stays off.
const FINAL = ["factor.closeOff", "factor.closeOffAgain", "factor.expiredHelp"]
const saysNothingFinal = (box: HTMLElement) => {
  for (const key of FINAL) assert.equal(within(box).queryAllByText(words(key)).length, 0, key)
}
const NO_SESSION = () => refuse(401, "unauthenticated")
// An answer that waits for the test.
function waiting() {
  let give: (answer: Response) => void = () => undefined
  let lose: () => void = () => undefined
  const answer = new Promise<Response>((done, fail) => {
    give = done
    lose = () => fail(new TypeError("the connection broke"))
  })
  return {
    answer: () => answer,
    give: (one: Response) => act(async () => give(one)),
    lose: () => act(async () => lose()),
  }
}

test("a read with no factor after an open answer is not final: the close and the end of the secret keep the entry", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  const user = userEvent.setup({ advanceTimers: (ms) => vi.advanceTimersByTime(ms) })
  play({ put: [() => refuse(503, "still-writing")] })
  openPage()
  const box = await toScan(user)
  await sendCode(user, box)
  await says(box, "The title")
  await user.click(button(box, "feedback.cancel"))
  await says(box, words("factor.closeUnsureAgain"))
  saysNothingFinal(box)
  await act(() => vi.advanceTimersByTimeAsync(11 * 60_000))
  await heading(box, "factor.expired")
  await says(box, words("factor.expiredUnsure"))
  saysNothingFinal(box)
})

test("a page that hides while the first code is on its way does not know, and shows no secret", async () => {
  for (const [end, text] of [
    ["lost", "factor.expiredUnsure"],
    ["wrong", "factor.expiredHelp"],
  ] as const) {
    const user = userEvent.setup()
    const first = waiting()
    play({ put: [first.answer] })
    const page = openPage()
    const box = await toScan(user)
    await sendCode(user, box)
    window.dispatchEvent(new Event("pagehide"))
    await heading(box, "factor.unknownTitle")
    assert.equal(document.body.innerHTML.includes(SECRET), false)
    saysNothingFinal(box)
    await (end === "lost" ? first.lose() : first.give(refuse(401, "code-wrong", { setting: "code" })))
    await heading(box, "factor.expired")
    await says(box, words(text))
    page.unmount()
  }
})

test("a session that ends after an open answer says that the factor can be on", async () => {
  for (const how of ["the next code", "another request", "the first code"]) {
    toasts.length = 0
    const user = userEvent.setup()
    play({ put: how === "the first code" ? [NO_SESSION] : [lost, NO_SESSION] })
    const page = openPage()
    const box = await toScan(user)
    await sendCode(user, box)
    if (how !== "the first code") {
      await waitFor(() => assert.equal(within(box).queryAllByRole("alert").length, 1))
      if (how === "the next code") await sendCode(user, box)
      else act(() => session.clear())
    }
    await waitFor(() => assert.deepEqual(toasts, [words("factor.endedUnknown")], how))
    page.unmount()
    assert.equal(toasts.length, 1)
  }
})

test("a change in another tab after an open answer says to keep the entry in the app", async () => {
  const user = userEvent.setup()
  play({ put: [lost] })
  const page = openPage()
  await sendCode(user, await toScan(user))
  await waitFor(() => assert.equal(screen.queryAllByRole("alert").length > 0, true))
  const held = session.get()!
  act(() => session.restart())
  // Nobody knows yet who logged in.
  assert.deepEqual(toasts, [])
  act(() => session.set(held))
  await waitFor(() => assert.deepEqual(toasts, [words("factor.unsureUnseen")]))
  page.unmount()
  assert.equal(toasts.length, 1)
})

test("a first code that gets no answer ends after 40 seconds, and the drawer does not know", async () => {
  const user = userEvent.setup()
  const end = new AbortController()
  const real = AbortSignal.timeout.bind(AbortSignal)
  let limits = 0
  const spy = vi.spyOn(AbortSignal, "timeout").mockImplementation((ms) => {
    if (ms !== 40_000) return real(ms)
    limits += 1
    return end.signal
  })
  const who: { answer: Give } = { answer: () => json(ADA) }
  const stalled = new Promise<Response>((_, fail) =>
    end.signal.addEventListener("abort", () => fail(new DOMException("too late", "TimeoutError"))),
  )
  play({ put: [() => stalled] }, who)
  openPage()
  const box = await toScan(user)
  who.answer = lost
  await sendCode(user, box)
  await act(async () => end.abort())
  await heading(box, "factor.unknownTitle")
  assert.equal(limits, 2)
  spy.mockRestore()
})

test("a secret without its parts is no secret", async () => {
  const user = userEvent.setup()
  play({ post: [() => json({})] })
  openPage()
  const box = await toPassword(user)
  await user.type(field(box, "accounts.ownPassword"), PASSWORD)
  await user.click(button(box, "factor.next"))
  await says(box, words("problem.badBody"))
})

test("a drawer that went before a lost answer says to keep the entry", async () => {
  const user = userEvent.setup()
  const first = waiting()
  play({ put: [first.answer] })
  const page = openPage()
  await sendCode(user, await toScan(user))
  page.unmount()
  await first.lose()
  await waitFor(() => assert.deepEqual(toasts, [words("factor.unsureUnseen")]))
})

test("an answer to Ask the server after a logout in another tab says nothing on the login page", async () => {
  const user = userEvent.setup()
  const who = { answer: (() => json(ADA)) as Give }
  play({ put: [lost] }, who)
  const page = openPage()
  const box = await toScan(user)
  who.answer = lost
  await sendCode(user, box)
  await heading(box, "factor.unknownTitle")
  const read = waiting()
  who.answer = read.answer
  await user.click(button(box, "factor.ask"))
  act(() => session.clear(undefined, "logout"))
  page.unmount()
  await read.lose()
  await act(async () => new Promise((done) => setTimeout(done, 20)))
  assert.deepEqual(toasts, [])
})
