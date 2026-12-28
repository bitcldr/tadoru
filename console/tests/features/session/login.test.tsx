// The login page with a second factor: the password alone, then the code, in the whole console on a stub of the
// server.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router"
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, test, vi } from "vitest"

import { makeRouter } from "@/app/router"
import { makeQueryClient } from "@/lib/api/query-client"
import { LOGIN_DEADLINE_MS } from "@/lib/api/session"
import * as session from "@/lib/session/store"

import { json, problem } from "../../helpers.ts"
import { callsTo, serve } from "../../render-page.tsx"

const PASSWORD = "a long enough passphrase"
const ALICE = { id: "1", user: "alice", role: "limited", csrf: "token-1", recovery_codes_left: 9 }

const refusal = (type: string, status: number, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify({ type: `/problems/${type}`, title: "The title", status, detail: "The detail" }), {
    status,
    headers: { "content-type": "application/problem+json", ...headers },
  })
const needsCode = () => refusal("code-needed", 401)

afterEach(() => {
  cleanup()
  session.clear()
  sessionStorage.clear()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

// Opens the login page. answers holds the answer to each login, in order.
async function openLogin(...answers: ((request: Request) => Response | Promise<Response>)[]) {
  // Who is logged in, for a read of the session. Only a login counts the wrong codes.
  let known: Record<string, unknown> | null = null
  const net = serve(async (request, path) => {
    if (path !== "/api/session") return path === "/api/setup" ? json({ needed: false }) : undefined
    if (request.method !== "POST") {
      return known === null ? problem(401, { type: "about:blank", title: "No session" }) : json(known)
    }
    const answer = await answers.shift()?.(request)
    if (answer?.ok) known = { ...((await answer.clone().json()) as object), wrong_codes_before: undefined }
    return answer
  })
  session.clear(undefined, "start")
  const queryClient = makeQueryClient()
  const router = makeRouter(queryClient)
  router.update({ ...router.options, history: createMemoryHistory({ initialEntries: ["/login/?next=/account/"] }) })
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  )
  await screen.findByLabelText("Password")
  const logins = () => callsTo(net.calls, "POST", "/api/session").map((call) => JSON.parse(String(call.init.body)))
  return { user: userEvent.setup(), router, queryClient, logins }
}

type User = ReturnType<typeof userEvent.setup>
const value = (label: string) => screen.getByLabelText<HTMLInputElement>(label).value
const heading = () => screen.getByRole("heading", { level: 1 }).textContent
const focusedName = () => document.activeElement?.getAttribute("name")

async function sendPassword(user: User) {
  await user.type(screen.getByLabelText("User name"), "alice")
  await user.type(screen.getByLabelText("Password"), PASSWORD)
  await user.click(screen.getByRole("button", { name: "Log in" }))
}

async function sendCode(user: User, code: string) {
  await user.type(await screen.findByLabelText("Code"), code)
  await user.click(screen.getByRole("button", { name: "Log in" }))
}

test("a login with a code sends the password alone, and then the name, the password and the code", async () => {
  const { user, router, queryClient, logins } = await openLogin(needsCode, () => json(ALICE))
  await sendPassword(user)
  const field = await screen.findByLabelText<HTMLInputElement>("Code")
  assert.equal(heading(), "Enter your code")
  assert.equal(screen.queryAllByRole("alert").length, 0)
  assert.equal(focusedName(), "code")
  assert.equal(field.autocomplete, "one-time-code")
  assert.equal(field.inputMode, "text")
  await sendCode(user, "123 456")
  await waitFor(() => assert.equal(router.state.location.pathname, "/account/"))
  assert.deepEqual(logins(), [
    { user: "alice", password: PASSWORD },
    { user: "alice", password: PASSWORD, code: "123456" },
  ])
  // Nothing outside of the requests holds the password or the code.
  const kept = JSON.stringify([
    queryClient
      .getMutationCache()
      .getAll()
      .map((mutation) => mutation.state),
    queryClient
      .getQueryCache()
      .getAll()
      .map((query) => [query.queryKey, query.state]),
    { ...localStorage },
    { ...sessionStorage },
    router.state.location.href,
    session.state(),
    document.body.innerHTML,
  ])
  assert.equal(kept.includes(PASSWORD), false)
  assert.equal(kept.includes("123456"), false)
})

test("Back keeps the name alone, and the next login starts with the password", async () => {
  const { user, logins } = await openLogin(needsCode, needsCode)
  await sendPassword(user)
  await user.type(await screen.findByLabelText("Code"), "123456")
  await user.click(screen.getByRole("button", { name: "Back" }))
  assert.equal(heading(), "Log in to Tadoru")
  assert.equal(value("User name"), "alice")
  assert.equal(value("Password"), "")
  assert.equal(focusedName(), "password")
  await user.type(screen.getByLabelText("Password"), "another password")
  await user.click(screen.getByRole("button", { name: "Log in" }))
  assert.equal((await screen.findByLabelText<HTMLInputElement>("Code")).value, "")
  assert.deepEqual(logins()[1], { user: "alice", password: "another password" })
})

const REFUSALS = [
  {
    answer: () => refusal("code-wrong", 401),
    text: "That code is wrong, or it was used before. Enter another one.",
  },
  {
    answer: () => refusal("invalid-code", 422),
    text: "A code has 6 digits. A recovery code has 16 characters.",
    stays: "12345",
  },
  {
    answer: () => refusal("too-many-codes", 429, { "retry-after": "18000" }),
    text: "Too many wrong codes. A recovery code still works. A code of your phone works again in 5 hours.",
  },
  {
    answer: () => refusal("clock-wrong", 503),
    text: "The clock of the server is wrong, so it cannot read a code. A recovery code works.",
  },
]

for (const { answer, text, stays = "" } of REFUSALS) {
  test(`a refusal of the code shows under it, and the password stays: ${text}`, async () => {
    const { user, router, logins } = await openLogin(needsCode, answer, () => json(ALICE))
    await sendPassword(user)
    await sendCode(user, "12345")
    assert.equal((await screen.findByRole("alert")).textContent, text)
    assert.equal(value("Code"), stays)
    assert.equal(focusedName(), "code")
    // A person sends the next one, and never the page.
    assert.equal(logins().length, 2)
    await user.clear(screen.getByLabelText("Code"))
    await sendCode(user, "k7qd-2m9x-aaaa-bbbb")
    await waitFor(() => assert.equal(router.state.location.pathname, "/account/"))
    assert.deepEqual(logins()[2], { user: "alice", password: PASSWORD, code: "k7qd-2m9x-aaaa-bbbb" })
  })
}

test("a refusal of the password after the code goes back to the password with the words of the server", async () => {
  const { user } = await openLogin(needsCode, () => refusal("unauthenticated", 401))
  await sendPassword(user)
  await sendCode(user, "123456")
  await waitFor(() => assert.equal(heading(), "Log in to Tadoru"))
  assert.equal(screen.getByRole("alert").textContent, "The titleThe detail")
  assert.equal(value("User name"), "alice")
  assert.equal(value("Password"), "")
})

test("a wrong password with no code keeps the page as it is", async () => {
  const { user, logins } = await openLogin(() => refusal("unauthenticated", 401))
  await sendPassword(user)
  assert.equal((await screen.findByRole("alert")).textContent, "The titleThe detail")
  assert.equal(heading(), "Log in to Tadoru")
  assert.equal(value("User name"), "alice")
  assert.equal(value("Password"), "")
  assert.equal(logins().length, 1)
})

test("a lost answer empties the code, keeps the password and sends nothing again", async () => {
  const { user, logins } = await openLogin(
    needsCode,
    () => Promise.reject(new TypeError("Failed to fetch")),
    () => refusal("code-wrong", 401),
  )
  await sendPassword(user)
  await sendCode(user, "123456")
  assert.equal((await screen.findByRole("alert")).textContent, "The console cannot reach the server.Failed to fetch")
  assert.equal(heading(), "Enter your code")
  assert.equal(value("Code"), "")
  assert.equal(focusedName(), "code")
  assert.equal(logins().length, 2)
})

// An answer that waits, and ends as fetch does when its request stops.
function waiting() {
  let give: (answer: Response) => void = () => undefined
  let request: Request | undefined
  const answer = (sent: Request) =>
    new Promise<Response>((done, stop) => {
      request = sent
      give = done
      sent.signal.addEventListener("abort", () => stop(sent.signal.reason as Error))
    })
  return { answer, give: (response: Response) => give(response), stopped: () => request?.signal.aborted }
}
const settle = () => act(() => new Promise<void>((done) => setTimeout(done, 50)))
const submit = (label: string) => {
  const { form } = screen.getByLabelText<HTMLInputElement>(label)
  assert.equal(form === null, false)
  if (form) fireEvent.submit(form)
}
// Whether a button is off, by itself or by the group of fields that it is in.
const off = (name: string) => {
  const button = screen.getByRole<HTMLButtonElement>("button", { name })
  return button.disabled || button.closest("fieldset")?.disabled === true
}

test("a second submit while the server works sends nothing, and Back is off until the answer", async () => {
  const late = waiting()
  const { user, router, logins } = await openLogin(needsCode, late.answer)
  await sendPassword(user)
  await user.type(await screen.findByLabelText("Code"), "123456")
  assert.equal(off("Back"), false)
  // Both in one task, before the button can go off.
  act(() => {
    submit("Code")
    submit("Code")
  })
  await waitFor(() => assert.equal(logins().length, 2))
  assert.equal(off("Back"), true)
  late.give(json(ALICE))
  await waitFor(() => assert.equal(router.state.location.pathname, "/account/"))
  assert.equal(logins().length, 2)
})

test("after a login, the code goes at once, and the form stays closed until the next page is there", async () => {
  const { user, router, logins } = await openLogin(needsCode, () => json(ALICE))
  await sendPassword(user)
  let arrive: () => void = () => undefined
  const navigate = vi.spyOn(router, "navigate").mockReturnValue(new Promise<void>((done) => (arrive = done)))
  await sendCode(user, "123456")
  await waitFor(() => assert.equal(navigate.mock.calls.length, 1))
  await settle()
  assert.equal(value("Code"), "")
  assert.equal(off("Log in"), true)
  assert.equal(off("Back"), true)
  act(() => submit("Code"))
  await settle()
  assert.equal(logins().length, 2)
  assert.equal(session.get()?.csrf, "token-1")
  // A move that ends on this page asks for the password again, because the page has it no more. The code
  // alone would send an empty password, and end the session that just started.
  arrive()
  await screen.findByLabelText("Password")
  assert.equal(heading(), "Log in to Tadoru")
  assert.equal(value("Password"), "")
  assert.equal(value("User name"), "alice")
  assert.equal(off("Log in"), false)
  assert.equal(logins().length, 2)
  assert.equal(session.get()?.csrf, "token-1")
})

test("after a login with no code, the password goes at once too", async () => {
  const { user, router, logins } = await openLogin(() => json(ALICE))
  const navigate = vi.spyOn(router, "navigate").mockReturnValue(new Promise<void>(() => undefined))
  await sendPassword(user)
  await waitFor(() => assert.equal(navigate.mock.calls.length, 1))
  assert.equal(value("Password"), "")
  assert.equal(value("User name"), "alice")
  act(() => submit("Password"))
  await settle()
  assert.equal(logins().length, 1)
})

// The browser can stop the page right after the event, so each of these reads the page in the same turn.
const leavePage = () => void window.dispatchEvent(new Event("pagehide"))

test("a page that hides at the code drops the password and the code in the same turn", async () => {
  const { user } = await openLogin(needsCode)
  await sendPassword(user)
  const code = await screen.findByLabelText<HTMLInputElement>("Code")
  await user.type(code, "123456")
  leavePage()
  assert.equal(code.value, "")
  assert.equal(heading(), "Log in to Tadoru")
  assert.equal(value("Password"), "")
  assert.equal(value("User name"), "alice")
})

test("a page that hides right after the question for the code keeps no password", async () => {
  const late = waiting()
  const { user, queryClient, logins } = await openLogin(late.answer)
  // The change leaves the cache in the turn of the answer. The event comes some promises later, and before
  // the next task, in which React draws a change that waits.
  const hidden = new Promise<void>((done) => {
    const stop = queryClient.getMutationCache().subscribe(({ type }) => {
      if (type !== "removed") return
      stop()
      void (async () => {
        for (let turn = 0; turn < 100; turn++) await Promise.resolve()
        leavePage()
        done()
      })()
    })
  })
  await sendPassword(user)
  await waitFor(() => assert.equal(logins().length, 1))
  late.give(needsCode())
  await hidden
  await settle()
  assert.equal(heading(), "Log in to Tadoru")
  assert.equal(value("Password"), "")
  assert.equal(off("Log in"), false)
})

test("a page that hides while the code is on its way stops the request, and a late answer logs nobody in", async () => {
  const late = waiting()
  const { user, router } = await openLogin(needsCode, late.answer)
  await sendPassword(user)
  await sendCode(user, "123456")
  await waitFor(() => assert.equal(off("Back"), true))
  leavePage()
  assert.equal(late.stopped(), true)
  assert.equal(heading(), "Log in to Tadoru")
  late.give(json(ALICE))
  await settle()
  assert.equal(router.state.location.pathname, "/login/")
  assert.equal(session.get() === null, true)
  assert.equal(off("Log in"), false)
})

test("a page that hides while the password is on its way empties it, and a late question for the code opens nothing", async () => {
  // This server answers although the request stopped, so only the page can drop the answer.
  let late: (answer: Response) => void = () => undefined
  const { user, logins } = await openLogin(() => new Promise((done) => (late = done)))
  await sendPassword(user)
  await waitFor(() => assert.equal(logins().length, 1))
  leavePage()
  assert.equal(value("Password"), "")
  late(needsCode())
  await settle()
  assert.equal(heading(), "Log in to Tadoru")
  assert.equal(value("Password"), "")
  assert.equal(off("Log in"), false)
})

test("a login past its deadline ends like a lost answer, and the page stays at the code", async () => {
  const deadlines = new Map<number, AbortController>()
  vi.spyOn(AbortSignal, "timeout").mockImplementation((ms) => {
    deadlines.set(ms, new AbortController())
    return (deadlines.get(ms) as AbortController).signal
  })
  const { user, logins } = await openLogin(needsCode, waiting().answer)
  await sendPassword(user)
  await sendCode(user, "123456")
  await waitFor(() => assert.equal(logins().length, 2))
  act(() => deadlines.get(LOGIN_DEADLINE_MS)?.abort(new DOMException("signal timed out", "TimeoutError")))
  const alert = await screen.findByRole("alert")
  assert.equal(alert.textContent, "The console cannot reach the server.signal timed out")
  assert.equal(heading(), "Enter your code")
  assert.equal(value("Code"), "")
  assert.equal(off("Back"), false)
  assert.equal(logins().length, 2)
})

const NOTICE =
  "Before this login, somebody entered 4 wrong codes with your password. If that was not you, change your password."
// The text itself is the alert, so a screen reader reads it as it comes, without the button.
const notices = () => screen.queryAllByRole("alert").filter((alert) => alert.textContent === NOTICE).length
const CLOSE = { name: "Close the notice of wrong codes" }
async function logInWithNotice() {
  const opened = await openLogin(needsCode, () => json({ ...ALICE, wrong_codes_before: 4 }))
  await sendPassword(opened.user)
  await sendCode(opened.user, "123456")
  await waitFor(() => assert.equal(notices(), 1))
  return opened
}
// Loads the page again: the memory goes, sessionStorage stays, and the server gives the session of the
// cookie, with no count.
async function reload(account: object = ALICE) {
  cleanup()
  session.clear(undefined, "start")
  session.beginRead()
  serve((request, path) => (path === "/api/session" && request.method === "GET" ? json(account) : undefined))
  const queryClient = makeQueryClient()
  const router = makeRouter(queryClient)
  router.update({ ...router.options, history: createMemoryHistory({ initialEntries: ["/account/"] }) })
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  )
  await screen.findByRole("heading", { level: 1, name: "Your account" })
}

test("the notice of wrong codes stays on each page and over a reload, until the user closes it", async () => {
  const { user, router } = await logInWithNotice()
  assert.equal(
    screen.getByRole("link", { name: "change your password" }).getAttribute("href"),
    "/account/?tab=password",
  )
  await act(() => router.navigate({ to: "/settings/audit/" }))
  assert.equal(notices(), 1)
  await reload()
  assert.equal(notices(), 1)
  assert.deepEqual({ ...sessionStorage }, { wrongCodes: '{"id":"1","count":4}' })
  await user.click(screen.getByRole("button", CLOSE))
  assert.equal(notices(), 0)
  assert.equal(document.activeElement === document.body, false)
  assert.equal(session.get()?.wrongCodesBefore, undefined)
  await reload()
  assert.equal(notices(), 0)
})

test("another account in the same tab does not get the notice, also not after a reload", async () => {
  await logInWithNotice()
  await reload({ ...ALICE, id: "2", user: "bob" })
  assert.equal(notices(), 0)
  assert.equal(sessionStorage.length, 0)
})

test("the end of the session removes the kept count, and a login that starts does not", async () => {
  await logInWithNotice()
  session.clear(undefined, "start")
  assert.equal(sessionStorage.length, 1)
  await reload()
  assert.equal(notices(), 1)
  act(() => session.clear())
  assert.equal(sessionStorage.length, 0)
})

test("a login with no wrong code before it has no notice, and removes the kept count", async () => {
  const { user, router } = await openLogin(needsCode, () => json({ ...ALICE, wrong_codes_before: 0 }))
  // The page read first that nobody is logged in, which removes a count too.
  await settle()
  sessionStorage.setItem("wrongCodes", '{"id":"1","count":4}')
  await sendPassword(user)
  assert.equal(sessionStorage.length, 1)
  await sendCode(user, "123456")
  await waitFor(() => assert.equal(router.state.location.pathname, "/account/"))
  assert.equal(screen.queryAllByRole("button", CLOSE).length, 0)
  assert.equal(sessionStorage.length, 0)
})
