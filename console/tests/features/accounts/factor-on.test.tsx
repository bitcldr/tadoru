// The state "On" of the second factor of Your account: the count of the recovery codes and its warning, the older
// tokens, "New recovery codes" and "Turn off". Each assert compares a text, a number or a boolean, never an
// element.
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
// How long each warning stays.
const durations: (number | undefined)[] = []
vi.mock("@/lib/feedback/toast", async (original) => ({
  ...(await original<typeof import("@/lib/feedback/toast")>()),
  saved: (message: string, _action?: unknown, description = "") =>
    void toasts.push([message, description].filter(Boolean).join(" | ")),
  info: (message: string) => void toasts.push(message),
  warned: (message: string, help = "", _action?: unknown, duration?: number) => {
    toasts.push([message, help].filter(Boolean).join(" | "))
    durations.push(duration)
  },
  failed: (found: { title: string }) => void toasts.push(found.title),
}))
beforeEach(() => {
  toasts.length = 0
  durations.length = 0
})
afterEach(() => session.clear())

const PASSWORD = "the password of ada for a proof"
const RECOVERY = "k7qd2m7xaaaabbbb"
const CODES = Array.from({ length: 10 }, (_, n) => `k7qd-2m7x-aaaa-bbb${n}`)
const SINCE = Date.UTC(2026, 11, 28, 12) / 1000
const ADA = { id: "1", user: "ada", role: "admin", csrf: "token-1" }
const on = (left: number) => ({ ...ADA, second_factor_since: SINCE, recovery_codes_left: left })
const RENEW = "/api/accounts/1/recovery-codes"
const TOTP = "/api/accounts/1/totp"

type Give = () => Response | Promise<Response>
const refuse = (status: number, type: string, more: Record<string, unknown> = {}) =>
  problem(status, { type: `/problems/${type}`, title: "The title", ...more })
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
    give: (response: Response) => act(async () => give(response)),
    lose: () => act(async () => lose()),
  }
}
const lost: Give = () => Promise.reject(new TypeError("the connection broke"))

// The server of an account whose factor is on. `who` answers each read of the session.
function play(answers: Give[] = [], { left = 7, tokens = [] as object[] } = {}) {
  const who: { answer: Give } = { answer: () => json(on(left)) }
  const { calls } = serve((request, path) => {
    if (path === "/api/session") return who.answer()
    if (path === "/api/sessions") return json({ sessions: [] })
    if (path === "/api/tokens") return json(tokens)
    if (request.method === "GET") return undefined
    return answers.shift()?.()
  })
  return { calls, who }
}

type User = ReturnType<typeof userEvent.setup>
const openPage = () => renderPage(YourAccount, { route: "account", at: "/account/" })
const button = (box: HTMLElement, key: string) => within(box).getByRole("button", { name: words(key) })
const field = (box: HTMLElement, key: string) => within(box).getByLabelText<HTMLInputElement>(words(key))
const shows = (text: string) => waitFor(() => assert.equal(screen.queryAllByText(text).length, 1, text))
const gone = () => waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
const focusSays = (text: string) => waitFor(() => assert.equal(document.activeElement?.textContent, text))
const heading = (box: HTMLElement, key: string) =>
  waitFor(() => {
    assert.equal(within(box).queryAllByRole("heading", { name: words(key) }).length, 1)
    assert.equal(document.activeElement?.textContent, words(key))
  })

async function open(user: User, key: "factor.renew" | "factor.turnOff") {
  await user.click(await screen.findByRole("button", { name: words(key) }))
  return screen.findByRole("dialog", { name: words(key === "factor.renew" ? key : "factor.turnOffTitle") })
}
async function send(user: User, box: HTMLElement, key: string, code = "123 456") {
  await user.type(field(box, "accounts.ownPassword"), PASSWORD)
  await user.type(field(box, "code.label"), code)
  await user.click(button(box, key))
}
const reads = (calls: ReturnType<typeof play>["calls"]) => callsTo(calls, "GET", "/api/session").length

// Everything that outlives the drawer: the caches, the storage, the address and the session.
function assertKeptNowhere(page: ReturnType<typeof renderPage>) {
  const held = JSON.stringify([
    page.queryClient
      .getQueryCache()
      .getAll()
      .map((query) => [query.queryKey, query.state]),
    page.queryClient
      .getMutationCache()
      .getAll()
      .map((mutation) => mutation.state),
    { ...localStorage },
    { ...sessionStorage },
    page.router.state.location.href,
    session.get(),
  ])
  for (const secret of [PASSWORD, "123456", RECOVERY, ...CODES]) assert.equal(held.includes(secret), false)
}

for (const [left, text] of [
  [4, () => words("factor.codesLeft", { count: 4 })],
  [3, () => words("factor.fewCodes", { count: 3 })],
  [1, () => words("factor.fewCodes", { count: 1 })],
  [0, () => words("factor.noCodes")],
] as const) {
  test(`with ${left} recovery codes left, the page says so, and warns at three or fewer`, async () => {
    play([], { left })
    openPage()
    await shows(text())
    assert.equal(screen.getByText(text()).className.includes("text-ochre"), left <= 3)
  })
}

test("the page counts the own tokens that are older than the factor and still work, and links to their tab", async () => {
  const token = (id: string, more: object = {}) => ({ id, account: "1", created_at: SINCE - 60, ...more })
  play([], {
    tokens: [
      token("a"),
      token("b", { expires_at: Date.now() / 1000 + 3600 }),
      token("ended", { expires_at: SINCE - 1 }),
      token("newer", { created_at: SINCE }),
      token("of-grace", { account: "2" }),
    ],
  })
  const page = openPage()
  await waitFor(() =>
    assert.equal(document.body.textContent?.includes(words("factor.olderTokens", { count: 2 })), true),
  )
  await userEvent.setup().click(screen.getByRole("link", { name: words("factor.toTokens") }))
  await waitFor(() => assert.equal(page.router.state.location.href, "/account/?tab=tokens"))
})

test("with no older token, the page says nothing of tokens", async () => {
  const { calls } = play([], { tokens: [{ id: "n", account: "1", created_at: SINCE + 1 }] })
  openPage()
  await shows(words("factor.codesLeft", { count: 7 }))
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/tokens").length, 1))
  assert.equal(screen.queryAllByRole("link", { name: words("factor.toTokens") }).length, 0)
})

test("new recovery codes: the proof, then the ten codes once, which stay nowhere else", async () => {
  const user = userEvent.setup()
  const { calls, who } = play(
    [
      () => {
        who.answer = () => json(on(10))
        return json({ recovery_codes: CODES })
      },
    ],
    { left: 2 },
  )
  const page = openPage()
  const box = await open(user, "factor.renew")
  // The help names no recovery code, because the server takes none here.
  assert.equal(within(box).queryAllByText(words("factor.codeHelp")).length, 1)
  await send(user, box, "factor.renewSend")
  await heading(box, "factor.renewedStep")
  assert.equal(field(box, "factor.recoveryCodes").value, CODES.join("\n"))
  assertKeptNowhere(page)
  // A page that hides keeps the codes, because nobody can read them again.
  act(() => void window.dispatchEvent(new Event("pagehide")))
  assert.equal(field(box, "factor.recoveryCodes").value, CODES.join("\n"))
  await user.keyboard("{Escape}")
  await shows(words("factor.closeUnkeptAgain"))
  await user.click(button(box, "factor.kept"))
  await gone()
  await focusSays(words("factor.renew"))
  assert.equal(document.body.innerHTML.includes(CODES[0] ?? ""), false)
  await shows(words("factor.codesLeft", { count: 10 }))
  assert.deepEqual(
    callsTo(calls, "POST", RENEW).map((call) => JSON.parse(String(call.init.body)) as unknown),
    [{ proof: { password: PASSWORD, code: "123456" } }],
  )
  assertKeptNowhere(page)
})

const PHONE_REFUSALS: [string, Give, () => string][] = [
  [
    "a recovery code",
    () => refuse(422, "recovery-code-not-taken", { setting: "proof" }),
    () => words("factor.refused.phoneOnly"),
  ],
  ["too many wrong codes", () => refuse(429, "too-many-codes"), () => words("factor.refused.tooMany")],
  ["a wrong clock", () => refuse(503, "clock-wrong"), () => words("factor.refused.clock")],
]
for (const [what, answer, text] of PHONE_REFUSALS) {
  test(`new recovery codes: the refusal of ${what} sends nobody to a recovery code, and the password stays`, async () => {
    const user = userEvent.setup()
    const { calls } = play([answer])
    openPage()
    const box = await open(user, "factor.renew")
    const before = reads(calls)
    await send(user, box, "factor.renewSend", RECOVERY)
    await shows(text())
    await waitFor(() => assert.equal(document.activeElement?.id, field(box, "code.label").id))
    assert.equal(field(box, "code.label").value, "")
    assert.equal(field(box, "accounts.ownPassword").value, PASSWORD)
    assert.equal(reads(calls), before)
  })
}

const LOST: [string, Give][] = [
  ["a lost answer", lost],
  ["a write that goes on", () => refuse(503, "still-writing")],
  ["an answer with no codes", () => json({})],
]
for (const [what, answer] of LOST) {
  test(`new recovery codes: ${what} says that the old codes can be gone, and starts again`, async () => {
    const user = userEvent.setup()
    const { calls } = play([answer, () => json({ recovery_codes: CODES })])
    openPage()
    const box = await open(user, "factor.renew")
    const before = reads(calls)
    await send(user, box, "factor.renewSend")
    await heading(box, "factor.renewLostTitle")
    await waitFor(() => assert.equal(reads(calls), before + 1))
    await user.click(button(box, "factor.renewAgain"))
    await heading(box, "factor.renewStep")
    assert.equal(field(box, "accounts.ownPassword").value, "")
    await send(user, box, "factor.renewSend", "654321")
    await heading(box, "factor.renewedStep")
  })
}

test("new recovery codes: a server with no key says so at the top, and the drawer stays", async () => {
  const user = userEvent.setup()
  play([() => refuse(503, "no-seal-key")])
  openPage()
  const box = await open(user, "factor.renew")
  await send(user, box, "factor.renewSend")
  await waitFor(() => assert.equal(within(box).queryAllByText("The title").length, 1))
  assert.equal(field(box, "accounts.ownPassword").value, "")
})

test("new recovery codes: a drawer that went shows no codes, and says so", async () => {
  const user = userEvent.setup()
  let give: (answer: Response) => void = () => undefined
  const answer = new Promise<Response>((done) => (give = done))
  play([() => answer])
  const page = openPage()
  const box = await open(user, "factor.renew")
  await send(user, box, "factor.renewSend")
  page.unmount()
  await act(async () => give(json({ recovery_codes: CODES })))
  await waitFor(() => assert.deepEqual(toasts, [words("factor.renewUnseen")]))
  assert.deepEqual(durations, [15_000])
})

test("new recovery codes: a session that ended before a lost answer says that the old codes can be gone", async () => {
  const user = userEvent.setup()
  const late = waiting()
  play([late.answer])
  openPage()
  const box = await open(user, "factor.renew")
  await send(user, box, "factor.renewSend")
  act(() => session.clear())
  await late.lose()
  await waitFor(() => assert.deepEqual(toasts, [words("factor.renewUnseen")]))
  assert.deepEqual(durations, [15_000])
})

// Another person logs in on the same page before the answer comes.
const BOB: session.Session = { identity: { id: "2", user: "bob", role: "viewer" }, csrf: "bob" }
for (const key of ["factor.renew", "factor.turnOff"] as const) {
  for (const how of ["a good answer", "a lost answer", "a refusal"] as const) {
    test(`${key}: ${how} that comes after another account logged in changes nothing and says nothing`, async () => {
      const user = userEvent.setup()
      const late = waiting()
      const { calls } = play([late.answer])
      const page = openPage()
      const box = await open(user, key)
      await send(user, box, key === "factor.renew" ? "factor.renewSend" : "factor.turnOff", RECOVERY)
      page.unmount()
      act(() => {
        session.clear()
        session.set(BOB)
      })
      const before = calls.length
      if (how === "a lost answer") await late.lose()
      else if (how === "a refusal") await late.give(refuse(409, "factor-off"))
      else await late.give(json({ recovery_codes: CODES, sessions_ended: 1 }))
      await act(() => new Promise((done) => setTimeout(done, 20)))
      assert.deepEqual(toasts, [])
      assert.equal(calls.length, before)
      assert.deepEqual(session.get(), BOB)
      const old = page.queryClient.getQueryCache().getAll()
      assert.equal(old.filter((query) => query.state.isInvalidated).length, 0)
    })
  }
}

for (const [key, sent] of [
  ["factor.renew", "factor.renewSend"],
  ["factor.turnOff", "factor.turnOff"],
] as const) {
  test(`${key}: a server that refuses for sure shows its own words, and no uncertain end`, async () => {
    for (const [status, type] of [
      [503, "too-busy"],
      [500, "store-failed"],
    ] as const) {
      const user = userEvent.setup()
      const { calls } = play([() => refuse(status, type)])
      const page = openPage()
      const box = await open(user, key)
      const before = reads(calls)
      await send(user, box, sent)
      await waitFor(() => assert.equal(within(box).queryAllByText("The title").length, 1))
      assert.equal(box.textContent?.includes(words("factor.offUnknown")), false)
      assert.equal(reads(calls), before)
      page.unmount()
    }
  })

  test(`${key}: an uncertain end reads the lists of the account again`, async () => {
    const user = userEvent.setup()
    const { calls } = play([lost])
    openPage()
    const box = await open(user, key)
    await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/sessions").length, 1))
    await send(user, box, sent)
    await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/sessions").length, 2))
  })
}

for (const key of ["factor.renew", "factor.turnOff"] as const) {
  test(`${key}: a factor that is off already closes the drawer, and the page offers "Turn on"`, async () => {
    const user = userEvent.setup()
    const { who } = play([
      () => {
        // The read after it fails, and the refusal says enough.
        who.answer = lost
        return refuse(409, "factor-off")
      },
    ])
    openPage()
    const box = await open(user, key)
    await send(user, box, key === "factor.renew" ? "factor.renewSend" : "factor.turnOff")
    await gone()
    assert.deepEqual(toasts, [words("factor.alreadyOff")])
    await waitFor(() => assert.equal(screen.queryAllByRole("button", { name: words("factor.turnOn") }).length, 1))
  })
}

test("Turn off: a recovery code works too, the session forgets the factor, and no form asks for a code", async () => {
  const user = userEvent.setup()
  const { calls, who } = play([
    () => {
      who.answer = () => json(ADA)
      return json({ sessions_ended: 2 })
    },
  ])
  const page = openPage()
  await shows(words("factor.codesLeft", { count: 7 }))
  // The form of the own password and this one.
  assert.equal(screen.queryAllByLabelText(words("code.label")).length, 1)
  const box = await open(user, "factor.turnOff")
  assert.equal(within(box).queryAllByText(words("code.help")).length, 1)
  await send(user, box, "factor.turnOff", RECOVERY)
  await gone()
  assert.deepEqual(toasts, [`${words("factor.turnedOff")} | ${words("factor.ended", { count: 2 })}`])
  await focusSays(words("factor.turnOn"))
  assert.equal(screen.queryAllByLabelText(words("code.label")).length, 0)
  assert.deepEqual(
    [session.get()?.secondFactorSince, session.get()?.recoveryCodesLeft, session.get()?.csrf],
    [undefined, undefined, "token-1"],
  )
  assert.deepEqual(
    callsTo(calls, "DELETE", TOTP).map((call) => JSON.parse(String(call.init.body)) as unknown),
    [{ proof: { password: PASSWORD, code: RECOVERY } }],
  )
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/sessions").length, 2))
  assertKeptNowhere(page)
})

test("Turn off: a lost answer that turned the factor off counts as done", async () => {
  const user = userEvent.setup()
  const { calls, who } = play([
    () => {
      who.answer = () => json(ADA)
      return lost()
    },
  ])
  openPage()
  const box = await open(user, "factor.turnOff")
  await send(user, box, "factor.turnOff")
  await gone()
  assert.deepEqual(toasts, [words("factor.turnedOff")])
  await focusSays(words("factor.turnOn"))
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/sessions").length, 2))
})

for (const [what, answer] of [
  ["the factor is still on", () => json(on(7))],
  ["the server does not say", lost],
] as [string, Give][]) {
  test(`Turn off: where ${what} after a lost answer, the drawer stays and says that the end is not known`, async () => {
    const user = userEvent.setup()
    const { who } = play([lost])
    openPage()
    const box = await open(user, "factor.turnOff")
    who.answer = answer
    await send(user, box, "factor.turnOff")
    await waitFor(() => assert.equal(within(box).queryAllByText(words("problem.network")).length, 1))
    assert.equal(box.textContent?.includes(`${words("factor.offUnknown")}. ${words("factor.offUnknownHelp")}`), true)
    assert.equal(field(box, "accounts.ownPassword").value, "")
    assert.deepEqual(toasts, [])
    assert.equal(session.get()?.secondFactorSince, SINCE)
  })
}

for (const [what, help] of [
  ["a session that ended", "factor.offUnknownLogin"],
  ["a drawer that went", "factor.offUnknownHelp"],
] as const) {
  test(`Turn off: ${what} before the answer says in a message that the end is not known`, async () => {
    const user = userEvent.setup()
    let lose: () => void = () => undefined
    const answer = new Promise<Response>((_, fail) => (lose = () => fail(new TypeError("the connection broke"))))
    const { who } = play([() => answer])
    const page = openPage()
    const box = await open(user, "factor.turnOff")
    await send(user, box, "factor.turnOff")
    if (help === "factor.offUnknownLogin") who.answer = () => refuse(401, "unauthenticated")
    else page.unmount()
    await act(async () => lose())
    await waitFor(() => assert.deepEqual(toasts, [`${words("factor.offUnknown")} | ${words(help)}`]))
  })
}

test("a recovery code that a refused change used up shows in the count", async () => {
  const user = userEvent.setup()
  const { who } = play([
    () => {
      who.answer = () => json(on(6))
      return refuse(429, "too-many-attempts")
    },
  ])
  openPage()
  await shows(words("factor.codesLeft", { count: 7 }))
  const box = await open(user, "factor.turnOff")
  await send(user, box, "factor.turnOff", RECOVERY)
  await waitFor(() => assert.equal(session.get()?.recoveryCodesLeft, 6))
})

test("a form that the server asked for a code stops to ask once the factor is off", async () => {
  const user = userEvent.setup()
  const { who } = play([
    () => refuse(401, "code-needed", { setting: "code" }),
    () => {
      who.answer = () => json(ADA)
      return json({ sessions_ended: 0 })
    },
  ])
  // The login left out the factor, so only the server knows it.
  who.answer = () => json(ADA)
  openPage()
  const panel = await screen.findByRole("tabpanel", { name: words("yourAccount.passwordTab") })
  await user.type(field(panel, "yourAccount.current"), PASSWORD)
  await user.type(field(panel, "yourAccount.new"), "a long password of the test")
  await user.type(field(panel, "yourAccount.again"), "a long password of the test")
  await user.click(button(panel, "yourAccount.change"))
  await waitFor(() => assert.equal(within(panel).queryAllByLabelText(words("code.label")).length, 1))
  act(() => session.set({ ...(session.get() as session.Session), secondFactorSince: SINCE, recoveryCodesLeft: 5 }))
  const box = await open(user, "factor.turnOff")
  await send(user, box, "factor.turnOff")
  await gone()
  assert.equal(screen.queryAllByLabelText(words("code.label")).length, 0)
})
