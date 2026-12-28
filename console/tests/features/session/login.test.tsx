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
  vi.unstubAllGlobals()
})

// Opens the login page. answers holds the answer to each login, in order.
async function openLogin(...answers: (() => Response | Promise<Response>)[]) {
  const net = serve((request, path) => {
    if (path !== "/api/session") return path === "/api/setup" ? json({ needed: false }) : undefined
    return request.method === "POST" ? answers.shift()?.() : problem(401, { type: "about:blank", title: "No session" })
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
    text: "That code is wrong, or it was used before. Wait for the next one.",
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

test("a second submit while the server works sends nothing, and Back drops the late answer", async () => {
  let late: (answer: Response) => void = () => undefined
  const { user, router, logins } = await openLogin(
    needsCode,
    () =>
      new Promise((done) => {
        late = done
      }),
  )
  await sendPassword(user)
  await user.type(await screen.findByLabelText("Code"), "123456")
  const form = screen.getByLabelText<HTMLInputElement>("Code").form
  assert.ok(form)
  // Both in one task, before the button can go off.
  act(() => {
    fireEvent.submit(form)
    fireEvent.submit(form)
  })
  await waitFor(() => assert.equal(logins().length, 2))
  await user.click(screen.getByRole("button", { name: "Back" }))
  await act(async () => {
    late(json(ALICE))
    await new Promise((done) => setTimeout(done, 50))
  })
  assert.equal(logins().length, 2)
  assert.equal(router.state.location.pathname, "/login/")
  assert.equal(session.get() === null, true)
  assert.equal(value("Password"), "")
})

test("a page that hides drops the password", async () => {
  const { user } = await openLogin(needsCode)
  await sendPassword(user)
  await screen.findByLabelText("Code")
  act(() => void window.dispatchEvent(new Event("pagehide")))
  assert.equal(heading(), "Log in to Tadoru")
  assert.equal(value("Password"), "")
})

test("the notice of wrong codes stays on each page until the user closes it", async () => {
  const { user, router } = await openLogin(needsCode, () => json({ ...ALICE, wrong_codes_before: 4 }))
  await sendPassword(user)
  await sendCode(user, "123456")
  const text =
    "Before this login, somebody entered 4 wrong codes with your password. If that was not you, change your password."
  const shown = () => screen.queryAllByRole("status").filter((status) => status.textContent === text).length
  await waitFor(() => assert.equal(shown(), 1))
  assert.equal(
    screen.getByRole("link", { name: "change your password" }).getAttribute("href"),
    "/account/?tab=password",
  )
  await act(() => router.navigate({ to: "/settings/audit/" }))
  assert.equal(shown(), 1)
  await user.click(screen.getByRole("button", { name: "Close the notice of wrong codes" }))
  assert.equal(shown(), 0)
  assert.equal(document.activeElement === document.body, false)
  assert.equal(session.get()?.wrongCodesBefore, undefined)
})

test("a login with no wrong code before it has no notice", async () => {
  const { user, router } = await openLogin(needsCode, () => json({ ...ALICE, wrong_codes_before: 0 }))
  await sendPassword(user)
  await sendCode(user, "123456")
  await waitFor(() => assert.equal(router.state.location.pathname, "/account/"))
  assert.equal(screen.queryAllByRole("button", { name: "Close the notice of wrong codes" }).length, 0)
})
