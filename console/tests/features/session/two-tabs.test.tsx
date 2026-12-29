// Two tabs of one browser. The tab of the test is the whole console. The other tab has its own copy of the
// modules, so its own store and its own channel, and calls the functions that its pages call. Both share the
// cookie: the server of the test answers each request by the session that the cookie opens now.
// Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router"
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, test, vi } from "vitest"

import { makeRouter } from "@/app/router"
import { importChange } from "@/features/rules/import"
import { tsigKeyAdd, tsigKeyRemove } from "@/features/shared-keys/reads"
import { turnFactorOn } from "@/lib/api/second-factor"
import { logOut, logOutChange } from "@/lib/api/session"
import { saved } from "@/lib/feedback/toast"
import { makeQueryClient } from "@/lib/api/query-client"
import * as session from "@/lib/session/store"

import { json, problem } from "../../helpers.ts"
import { callsTo, serve } from "../../render-page.tsx"
import { tabBus } from "../../tab-bus.ts"

const CODES = Array.from({ length: 10 }, (_, n) => `k7qd-2m7x-aaaa-bbb${n}`)
const TOKEN = "tadoru_the-secret-of-a-new-token"
const PASSWORD = "the typed password of ada"
const ADA = { id: "1", user: "ada", role: "admin", csrf: "csrf-1", expires_at: 5000 }
const ON = { second_factor_since: 100, recovery_codes_left: 3 }
const BOB = { id: "2", user: "bob", role: "admin", csrf: "csrf-2", expires_at: 6000 }
type Who = typeof ADA & Partial<typeof ON>

const ended = () => problem(401, { type: "about:blank", title: "No session" })
const hides: (() => void)[] = []

afterEach(() => {
  cleanup()
  for (const stop of hides.splice(0)) stop()
  session.clear()
  sessionStorage.clear()
  document.documentElement.removeAttribute("style")
})

// `net.who` is the session of the cookie, and `net.next` the one that a login gives.
async function browser(first: Who | null, at = "/account/", hasChannel = true) {
  const bus = tabBus()
  if (hasChannel) vi.stubGlobal("BroadcastChannel", class { constructor() { return bus.open() } }) // prettier-ignore
  const net = {
    who: first,
    next: BOB as Who,
    isDown: false,
    login: null as (() => Response | Promise<Response>) | null,
    hold: null as Promise<unknown> | null,
    // Answers a change before the routes below do.
    change: null as ((request: Request, path: string) => Response | Promise<Response> | undefined) | null,
  }
  const { calls } = serve(async (request, path) => {
    const special = request.method === "GET" ? undefined : net.change?.(request, path)
    if (special !== undefined) return special
    const who = net.who
    if (path === "/api/session" && request.method === "GET") {
      await net.hold
      if (net.isDown) return problem(503, { type: "about:blank", title: "Down" })
      return net.who === null ? ended() : json(net.who)
    }
    if (path === "/api/session" && request.method === "POST") return net.login?.() ?? json((net.who = net.next))
    if (path === "/api/setup") return json({ needed: false })
    if (who === null) return ended()
    if (path === "/api/session" && request.method === "DELETE") {
      net.who = null
      return new Response(null, { status: 204 })
    }
    if (path.endsWith("/recovery-codes")) {
      net.who = { ...who, ...ON, recovery_codes_left: 10 }
      return json({ recovery_codes: CODES })
    }
    if (path.endsWith("/totp") && request.method === "PUT") {
      net.who = { ...who, csrf: "csrf-9", ...ON, recovery_codes_left: 10 }
      return json({ recovery_codes: CODES, sessions_ended: 0, csrf: "csrf-9" })
    }
    if (path.endsWith("/totp") && request.method === "DELETE") {
      net.who = { ...who, second_factor_since: undefined, recovery_codes_left: undefined }
      return json({ sessions_ended: 0 })
    }
    if (path === "/api/tokens" || path.endsWith("/tokens")) {
      return request.method === "GET" ? json([]) : json({ id: "t1", token: TOKEN, expires_at: 9000 })
    }
    return undefined
  })
  session.restart()
  const client = makeQueryClient()
  const router = makeRouter(client)
  router.update({ ...router.options, history: createMemoryHistory({ initialEntries: [at] }) })
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  )
  return { bus, net, calls, client, router, user: userEvent.setup() }
}

// The other tab, logged in with the cookie that the browser has now.
async function otherTab() {
  vi.resetModules()
  const [store, api, factor, other, cache] = await Promise.all([
    import("@/lib/session/store"),
    import("@/lib/api/session"),
    import("@/lib/api/second-factor"),
    import("@/lib/api/other-tabs"),
    import("@/lib/api/query-client"),
  ])
  assert.equal(store.state === session.state, false)
  const client = cache.makeQueryClient()
  hides.push(other.followTabs(client))
  await api.readSession(client)
  return { store, ...api, ...factor }
}

const path = (view: Awaited<ReturnType<typeof browser>>) => view.router.state.location.pathname
const pageHolds = (text: string) => document.documentElement.outerHTML.includes(text)
const typed = () =>
  [...document.querySelectorAll<HTMLInputElement>("input")].filter((input) => input.value === PASSWORD).length
// Everything that the tab could keep: the cache of the answers and of the changes, the storages, and the store.
const memory = (view: Awaited<ReturnType<typeof browser>>) =>
  JSON.stringify([
    view.client.getQueryCache().getAll().map((query) => [query.queryKey, query.state]), // prettier-ignore
    view.client.getMutationCache().getAll().map((change) => change.state), // prettier-ignore
    { ...localStorage },
    { ...sessionStorage },
    session.state(),
  ])

// Opens "New recovery codes" of Your account, and shows ten of them.
async function showCodes(view: Awaited<ReturnType<typeof browser>>) {
  await view.user.click(await screen.findByRole("button", { name: "New recovery codes" }))
  const dialog = await screen.findByRole("dialog")
  await view.user.type(dialog.querySelector<HTMLInputElement>("[type=password]")!, PASSWORD)
  await view.user.type(within(dialog).getByLabelText("Code"), "123456{Enter}")
  await waitFor(() => assert.equal(pageHolds(CODES[0]!), true))
}

async function typeOwnPassword(view: Awaited<ReturnType<typeof browser>>) {
  await view.user.type(await screen.findByLabelText("Current password"), PASSWORD)
  assert.equal(typed(), 1)
}

test("a logout in the other tab takes the recovery codes away at once and opens the login with no next", async () => {
  const view = await browser({ ...ADA, ...ON })
  const other = await otherTab()
  await showCodes(view)
  const reads = callsTo(view.calls, "GET", "/api/session").length
  await act(() => other.logOut())
  assert.equal(pageHolds(CODES[0]!), false)
  await waitFor(() => assert.equal(path(view), "/login/"))
  assert.equal(view.router.state.location.searchStr, "")
  assert.deepEqual(session.state(), { kind: "none", reason: "logout" })
  assert.equal(memory(view).includes("ada"), false)
  assert.equal(memory(view).includes(CODES[0]!), false)
  // Neither tab asks the server, and neither sends the message on.
  assert.equal(callsTo(view.calls, "GET", "/api/session").length, reads)
  assert.deepEqual(view.bus.sent.at(-1), { kind: "logout", ends: 5000 })
  assert.equal(view.bus.sent.filter((message) => (message as { kind: string }).kind === "logout").length, 1)
})

test("a logout in the other tab takes a new token and a typed password away", async () => {
  const view = await browser(ADA, "/account/?tab=tokens")
  const other = await otherTab()
  await view.user.click(await screen.findByRole("button", { name: "New token" }))
  const dialog = await screen.findByRole("dialog")
  await view.user.type(dialog.querySelector<HTMLInputElement>("[type=password]")!, PASSWORD)
  assert.equal(typed(), 1)
  await view.user.keyboard("{Enter}")
  await waitFor(() => assert.equal(document.body.innerHTML.includes(TOKEN) || inputs().includes(TOKEN), true))
  await act(() => other.logOut())
  assert.equal(pageHolds(TOKEN) || inputs().includes(TOKEN), false)
  assert.equal(typed(), 0)
  assert.equal(memory(view).includes(TOKEN), false)
})
const inputs = () => [...document.querySelectorAll("input")].map((input) => input.value)

test("a login as another account shows nothing of the first one, before the server answers and after", async () => {
  const view = await browser(ADA)
  const other = await otherTab()
  await typeOwnPassword(view)
  // A change that the last account sent stays in the cache for some minutes.
  const changes = view.client.getMutationCache()
  await changes.build(view.client, { mutationFn: async () => "ada", gcTime: 60_000 }).execute(undefined)
  assert.equal(memory(view).includes("ada"), true)
  let go = () => undefined as void
  view.net.hold = new Promise<void>((done) => (go = done))
  await act(() => other.logIn({ user: "bob", password: "x" }))
  assert.equal(typed(), 0)
  assert.equal(document.body.textContent?.includes("ada"), false)
  assert.equal(session.state().kind, "reading")
  go()
  await screen.findByLabelText("Current password")
  assert.equal(session.get()?.identity.user, "bob")
  assert.equal(session.get()?.csrf, "csrf-2")
  assert.equal(path(view), "/account/")
  assert.equal(typed(), 0)
  assert.equal(memory(view).includes("ada"), false)
  assert.deepEqual(view.bus.sent, [{ kind: "login", ends: 6000 }])
  assert.equal(changes.getAll().length, 0)
})

test("new codes, a factor that goes on and one that goes off each start the other tab again", async () => {
  const view = await browser({ ...ADA, ...ON })
  const other = await otherTab()
  const proof = { proof: { password: "x", code: "1" } }
  const changes = [
    () => other.renewCodes("1", proof),
    () => other.takeOwnFactor("1", proof),
    () => other.turnFactorOn("1", { enrollment: "e", code: "123456" }),
  ]
  const left = [10, undefined, 10]
  for (const [n, change] of changes.entries()) {
    await typeOwnPassword(view)
    await act(async () => void (await change()))
    assert.equal(typed(), 0)
    await waitFor(() => assert.equal(session.get()?.recoveryCodesLeft, left[n]))
    assert.deepEqual(
      view.bus.sent,
      Array.from({ length: n + 1 }, () => ({ kind: "factor", ends: 5000 })),
    )
  }
  // The new forgery token came with the last one, so the next change of this tab works.
  assert.equal(session.get()?.csrf, "csrf-9")
  assert.equal(path(view), "/account/")
  // The tab that made the change goes on: it can show the new codes.
  assert.equal(other.store.get()?.csrf, "csrf-9")
})

test("a message about an older session takes nothing away: the tab asks the server", async () => {
  const view = await browser(ADA)
  const other = await otherTab()
  await typeOwnPassword(view)
  const channel = view.bus.open()
  for (const message of [
    { kind: "logout", ends: 4000 },
    { kind: "factor", ends: 4000 },
    { kind: "login", ends: 5000 },
    { kind: "ended", ends: 5000 },
  ]) {
    const reads = callsTo(view.calls, "GET", "/api/session").length
    await act(async () => channel.postMessage(message))
    await waitFor(() => assert.ok(callsTo(view.calls, "GET", "/api/session").length > reads))
    await act(async () => new Promise((done) => setTimeout(done, 20)))
    assert.equal(typed(), 1, JSON.stringify(message))
  }
  assert.equal(other.store.get()?.identity.user, "ada")
})

test("a session that the server ended goes in both tabs", async () => {
  const view = await browser(ADA)
  const other = await otherTab()
  await typeOwnPassword(view)
  other.endRefused(other.store.generation() - 1)
  assert.deepEqual(view.bus.sent, [])
  view.net.who = null
  await act(async () => other.endRefused(other.store.generation()))
  await waitFor(() => assert.equal(path(view), "/login/"))
  assert.equal(typed(), 0)
})

test("the login page loses a typed password at a login or a logout in the other tab, not at an end", async () => {
  const view = await browser(ADA, "/login/")
  const channel = view.bus.open()
  const field = await screen.findByLabelText<HTMLInputElement>("Password")
  for (const [kind, left] of [
    ["ended", PASSWORD],
    ["logout", ""],
    ["login", ""],
    ["factor", ""],
  ] as const) {
    // prettier-ignore
    await view.user.clear(field)
    await view.user.type(field, PASSWORD)
    await act(async () => channel.postMessage({ kind }))
    assert.equal(field.value, left, kind)
  }
  assert.equal(path(view), "/login/")
})

test("the step of the code loses the password too, but a login on its way goes on", async () => {
  const view = await browser(null, "/login/")
  const channel = view.bus.open()
  const needsCode = () => problem(401, { type: "/problems/code-needed", title: "A code" })
  await view.user.type(await screen.findByLabelText("User name"), "bob")
  view.net.login = needsCode
  await view.user.type(screen.getByLabelText("Password"), `${PASSWORD}{Enter}`)
  await screen.findByLabelText("Code")
  await act(async () => channel.postMessage({ kind: "logout" }))
  assert.equal((await screen.findByLabelText<HTMLInputElement>("Password")).value, "")
  await view.user.type(screen.getByLabelText("Password"), `${PASSWORD}{Enter}`)
  const code = await screen.findByLabelText("Code")
  let give: (answer: Response) => void = () => undefined
  view.net.login = () => new Promise<Response>((done) => (give = done))
  await view.user.type(code, "123456{Enter}")
  await waitFor(() => assert.equal(callsTo(view.calls, "POST", "/api/session").length, 3))
  await act(async () => channel.postMessage({ kind: "login", ends: 5500 }))
  await act(async () => give(json((view.net.who = BOB))))
  await waitFor(() => assert.equal(path(view), "/"))
  assert.equal(session.get()?.identity.user, "bob")
  assert.deepEqual(view.bus.sent.at(-1), { kind: "login", ends: 6000 })
})

test("a logout that finds no session of its own says that the session ended, not that the user logged out", async () => {
  const view = await browser(ADA)
  const other = await otherTab()
  await typeOwnPassword(view)
  view.net.who = null
  await act(async () => void (await other.logOut()))
  // This tab asks the server, learns the same, and says so once.
  await waitFor(() => assert.equal(view.bus.sent.length, 2))
  assert.deepEqual(view.bus.sent, [{ kind: "ended", ends: 5000 }, { kind: "ended", ends: 5000 }]) // prettier-ignore
  await waitFor(() => assert.equal(path(view), "/login/"))
})

const move = (kind: "pagehide" | "pageshow", isKept = true) => {
  const event = new Event(kind)
  Object.defineProperty(event, "persisted", { value: isKept })
  window.dispatchEvent(event)
}
const visibility = () => document.documentElement.style.visibility
const wake = () => act(async () => void document.dispatchEvent(new Event("visibilitychange")))

test("a tab that comes back from the back-forward cache shows nothing until the server answers", async () => {
  const view = await browser({ ...ADA, ...ON })
  await showCodes(view)
  const open = view.bus.count()
  await act(async () => void move("pagehide"))
  assert.equal(view.bus.count(), open - 1)
  assert.equal(visibility(), "hidden")
  // The same session: the codes are still there.
  await act(async () => move("pageshow"))
  await waitFor(() => assert.equal(visibility(), ""))
  assert.equal(pageHolds(CODES[0]!), true)
  assert.equal(view.bus.count(), open)
  // The session ended while the page slept.
  await act(async () => void move("pagehide"))
  view.net.who = null
  await act(async () => move("pageshow"))
  await waitFor(() => assert.equal(path(view), "/login/"))
  await waitFor(() => assert.equal(visibility(), ""))
  assert.equal(pageHolds(CODES[0]!), false)
})

test("a tab from the back-forward cache drops all where the server does not answer or the factor changed", async () => {
  for (const change of ["down", "factor"]) {
    const view = await browser({ ...ADA, ...ON })
    await showCodes(view)
    await act(async () => void move("pagehide"))
    if (change === "down") view.net.isDown = true
    else view.net.who = { ...ADA }
    await act(async () => move("pageshow"))
    await waitFor(() => assert.equal(visibility(), ""))
    assert.equal(pageHolds(CODES[0]!), false, change)
    await waitFor(() => assert.equal(session.state().kind, change === "down" ? "unreachable" : "active"))
    cleanup()
    session.clear()
  }
})

test("with no channel, a tab that comes into view looks again, and keeps its page where nothing changed", async () => {
  const view = await browser({ ...ADA, ...ON }, "/account/", false)
  assert.equal(view.bus.count(), 0)
  await typeOwnPassword(view)
  await wake()
  view.net.isDown = true
  await wake()
  await act(async () => new Promise((done) => setTimeout(done, 20)))
  assert.equal(typed(), 1)
  view.net.isDown = false
  view.net.who = BOB
  await wake()
  await waitFor(() => assert.equal(session.get()?.identity.user, "bob"))
  assert.equal(typed(), 0)
})

// A promise that the test ends.
function gate<T = void>() {
  let open: (value: T) => void = () => undefined
  let fail: (error: Error) => void = () => undefined
  const promise = new Promise<T>((done, no) => {
    open = done
    fail = no
  })
  return { promise, open, fail }
}
const turns = () => act(async () => new Promise((done) => setTimeout(done, 20)))
const logInBob = (other: Awaited<ReturnType<typeof otherTab>>) => act(() => other.logIn({ user: "bob", password: "x" }))

test("a change that sends again on its own sends nothing more once another account has the tab", async () => {
  const context = { earlier: false, lost: false }
  const body = { name: "k", algorithm: "hmac-sha256" as const }
  const changes = [
    { status: 503, type: "/problems/still-writing", run: (wait: () => Promise<void>) => [importChange(), { request: { into: "allow", text: "a.example" }, key: "k", etag: '"1"', wait }] }, // prettier-ignore
    { status: 429, type: "/problems/busy", run: (wait: () => Promise<void>) => [tsigKeyAdd(undefined, wait), { body, context }] }, // prettier-ignore
    { status: 429, type: "/problems/busy", run: (wait: () => Promise<void>) => [tsigKeyRemove(undefined, wait), "k"] },
  ]
  for (const { status, type, run } of changes) {
    // The wait ends while the tab reads the session of the other account, and after it.
    for (const isReading of [true, false]) {
      const view = await browser(ADA)
      const other = await otherTab()
      await waitFor(() => assert.equal(session.get()?.identity.user, "ada"))
      const sent: (string | null)[] = []
      view.net.change = (request, at) => {
        if (at === "/api/session") return undefined
        sent.push(request.headers.get("x-csrf-token"))
        return problem(status, { type, title: "Busy" })
      }
      const wait = gate()
      const [options, variables] = run(() => wait.promise)
      let said = false
      const change = view.client.getMutationCache().build(view.client, options as object)
      void change.execute(variables as never).then(() => (said = true))
      await waitFor(() => assert.equal(sent.length, 1))
      const read = gate()
      if (isReading) view.net.hold = read.promise
      await logInBob(other)
      assert.equal(session.state().kind, isReading ? "reading" : "active")
      wait.open()
      await turns()
      read.open()
      await waitFor(() => assert.equal(session.get()?.identity.user, "bob"))
      await turns()
      assert.deepEqual(sent, ["csrf-1"], type)
      assert.equal(said, false)
      cleanup()
      session.clear()
    }
  }
})

test("an answer about the factor of the last account says nothing to the next one, in no tab", async () => {
  for (const step of ["codes", "first code"] as const) {
    for (const isLost of [false, true]) {
      const view = await browser(step === "codes" ? { ...ADA, ...ON } : ADA)
      const other = await otherTab()
      const answer = gate<Response>()
      const proof = { proof: { password: "x", code: "1" } }
      await waitFor(() => assert.equal(session.get()?.identity.user, "ada"))
      // The tab of the test shows the page of the next account. The other tab sent the change.
      view.net.change = (_request, at) =>
        at.includes("recovery-codes") || at.endsWith("/totp") ? answer.promise : undefined
      const running =
        step === "codes" ? other.renewCodes("1", proof) : other.turnFactorOn("1", { enrollment: "e", code: "123456" })
      const third = await otherTab()
      view.net.next = { ...BOB, ...ON }
      await logInBob(third)
      await waitFor(() => assert.equal(other.store.get()?.identity.user, "bob"))
      await typeOwnPassword(view)
      const reads = callsTo(view.calls, "GET", "/api/session").length
      if (isLost) answer.fail(new TypeError("no answer"))
      else answer.open(json({ recovery_codes: CODES, sessions_ended: 0, csrf: "csrf-9" }))
      const found = await running
      if (isLost && step === "first code") assert.equal("found" in found && found.found, "failed")
      await waitFor(() => assert.ok(callsTo(view.calls, "GET", "/api/session").length > reads))
      await turns()
      assert.deepEqual(view.bus.sent.at(-1), { kind: "ended", ends: 5000 })
      assert.equal(typed(), 1, `${step} ${isLost}`)
      assert.equal(other.store.get()?.recoveryCodesLeft, 3)
      cleanup()
      session.clear()
    }
  }
})

test("a late answer to a change of the last account gives the next one no toast", async () => {
  for (const next of [BOB, { ...ADA, expires_at: 6000, csrf: "csrf-3" }]) {
    const view = await browser({ ...ADA, ...ON })
    const other = await otherTab()
    const answer = gate<Response>()
    view.net.change = (_request, at) => (at.endsWith("/recovery-codes") ? answer.promise : undefined)
    await view.user.click(await screen.findByRole("button", { name: "New recovery codes" }))
    const dialog = await screen.findByRole("dialog")
    await view.user.type(dialog.querySelector<HTMLInputElement>("[type=password]")!, PASSWORD)
    await view.user.type(within(dialog).getByLabelText("Code"), "123456{Enter}")
    await waitFor(() => assert.equal(callsTo(view.calls, "POST", "/api/accounts/1/recovery-codes").length, 1))
    view.net.next = next
    const read = gate()
    view.net.hold = read.promise
    await logInBob(other)
    answer.fail(new TypeError("no answer"))
    await turns()
    // Nobody knows yet whose session it is.
    assert.equal(pageHolds("recovery codes did not show"), false)
    read.open()
    await waitFor(() => assert.equal(session.get()?.identity.user, next.user))
    await turns()
    assert.equal(pageHolds("recovery codes did not show"), next.user === "ada")
    cleanup()
    session.clear()
  }
})

test("a first code whose answer brings the cookie back makes the tab look whose session it is", async () => {
  const view = await browser(ADA)
  const other = await otherTab()
  await waitFor(() => assert.equal(session.get()?.identity.user, "ada"))
  const answer = gate<Response>()
  view.net.change = (_request, at) => (at.endsWith("/totp") ? answer.promise : undefined)
  const running = turnFactorOn("1", { enrollment: "e", code: "123456" })
  await logInBob(other)
  await waitFor(() => assert.equal(session.get()?.identity.user, "bob"))
  view.net.who = { ...ADA, csrf: "csrf-9", ...ON }
  await act(async () => {
    answer.open(json({ recovery_codes: CODES, sessions_ended: 0, csrf: "csrf-9" }))
    await running
  })
  await waitFor(() => assert.equal(session.get()?.csrf, "csrf-9"))
  assert.equal(session.get()?.identity.user, "ada")
  await waitFor(() => assert.equal(other.store.get()?.csrf, "csrf-9"))
})

test("a logout that waits for a new cookie does not end the session of another account", async () => {
  const view = await browser(ADA)
  const other = await otherTab()
  await waitFor(() => assert.equal(session.get()?.identity.user, "ada"))
  const answer = gate<Response>()
  view.net.change = (_request, at) => (at.endsWith("/totp") ? answer.promise : undefined)
  const running = turnFactorOn("1", { enrollment: "e", code: "123456" })
  const leaving = logOut()
  await logInBob(other)
  await waitFor(() => assert.equal(session.get()?.identity.user, "bob"))
  await act(async () => {
    answer.open(problem(422, { type: "/problems/invalid-code", title: "No code" }))
    await Promise.all([running, leaving])
  })
  await turns()
  assert.equal(callsTo(view.calls, "DELETE", "/api/session").length, 0)
  assert.equal(session.get()?.identity.user, "bob")
})

test("a look that gets no answer keeps the page, but for a page that comes back from the cache", async () => {
  const view = await browser({ ...ADA, ...ON })
  await showCodes(view)
  view.net.isDown = true
  const channel = view.bus.open()
  for (const message of [{ kind: "ended" }, { kind: "factor", ends: 4000 }]) {
    const reads = callsTo(view.calls, "GET", "/api/session").length
    await act(async () => channel.postMessage(message))
    await waitFor(() => assert.ok(callsTo(view.calls, "GET", "/api/session").length > reads))
    await turns()
    assert.equal(pageHolds(CODES[0]!), true, message.kind)
  }
  // Two looks at once: the newer one keeps the page, and the one of the cache does not.
  await act(async () => void move("pagehide"))
  const read = gate()
  view.net.hold = read.promise
  const reads = callsTo(view.calls, "GET", "/api/session").length
  await act(async () => move("pageshow"))
  await wake()
  await waitFor(() => assert.equal(callsTo(view.calls, "GET", "/api/session").length, reads + 2))
  assert.equal(visibility(), "hidden")
  read.open()
  await waitFor(() => assert.equal(visibility(), ""))
  assert.equal(pageHolds(CODES[0]!), false)
})

test("the toasts of the last account go with its pages", async () => {
  for (const kind of ["login", "logout"] as const) {
    const view = await browser(ADA)
    const other = await otherTab()
    await waitFor(() => assert.equal(session.get()?.identity.user, "ada"))
    act(() => saved("The zone secret.example is removed."))
    await waitFor(() => assert.equal(pageHolds("secret.example"), true))
    const read = gate()
    view.net.hold = read.promise
    if (kind === "login") await logInBob(other)
    else await act(() => other.logOut())
    assert.equal(pageHolds("secret.example"), false, kind)
    read.open()
    await turns()
    // The next toast still shows.
    act(() => saved("Changes saved"))
    await waitFor(() => assert.equal(pageHolds("Changes saved"), true))
    cleanup()
    session.clear()
  }
})

test("a change that ends the session of the user still says its words on the login page", async () => {
  const view = await browser(ADA)
  view.net.change = (_request, at) =>
    at.endsWith("/password") ? json({ tokens_ended: 0, sessions_ended: 1 }) : undefined
  await typeOwnPassword(view)
  await view.user.type(screen.getByLabelText("New password"), "a new long password")
  await view.user.type(screen.getByLabelText("New password again"), "a new long password{Enter}")
  await waitFor(() => assert.equal(path(view), "/login/"))
  await waitFor(() => assert.equal(pageHolds("Password changed"), true))
  cleanup()
  session.clear()
  // A logout that cannot learn whose session the cookie opens says so, also after the end.
  const next = await browser(ADA)
  await waitFor(() => assert.equal(session.get()?.identity.user, "ada"))
  const answer = gate<Response>()
  next.net.change = (_request, at) => (at.endsWith("/totp") ? answer.promise : undefined)
  const running = turnFactorOn("1", { enrollment: "e", code: "123456" })
  let found = ""
  const change = next.client.getMutationCache().build(next.client, logOutChange())
  void change.execute(undefined as never).then((end) => (found = end.ok ? "ok" : end.problem.type))
  await turns()
  next.net.isDown = true
  act(() => session.clear())
  await act(async () => {
    answer.open(problem(422, { type: "/problems/invalid-code", title: "No code" }))
    await running
  })
  await waitFor(() => assert.equal(found, "console/cookie-unknown"))
})
