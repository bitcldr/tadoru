// The session of an account that the server asks for a second factor: the route table of app/router.tsx, drawn
// whole. The server is a stub that refuses each request but the ones that the real one takes from such a
// session. Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { act, cleanup, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { toast } from "sonner"
import { afterEach, test, vi } from "vitest"

import { navigation } from "@/lib/navigation"
import * as session from "@/lib/session/store"

import { english, json, problem, sessionOf } from "../helpers.ts"
import { examplesFor, open } from "../open-console.tsx"
import { callsTo } from "../render-page.tsx"

const words = (key: string) => String(english(key))
const PASSWORD = "the password of ada for a proof"
const SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
const CODES = Array.from({ length: 10 }, (_, n) => `k7qd-2m7x-aaaa-bbb${n}`)
const SEED = { enrollment: "e1", expires_at: 1, link: `otpauth://totp/Tadoru:ada?secret=${SECRET}`, secret: SECRET }
const TOTP = "/api/accounts/1/totp"
const WHOLE = sessionOf("admin", { admin: true })
const SHUT: session.Session = { ...sessionOf("admin", {}), mustEnroll: true }
const NEEDED = () => problem(403, { type: "/problems/enrollment-needed", title: "This account needs a second factor" })
const lost = () => Promise.reject(new TypeError("the connection broke"))
const PAGES = navigation.flatMap((group) => group.items.map((item) => item.path as string))

afterEach(() => {
  cleanup()
  session.clear()
  toast.dismiss()
  localStorage.clear()
  sessionStorage.clear()
  vi.unstubAllGlobals()
})

type Give = () => Response | Promise<Response>

// Plays the server. `shut` says whether it asks the account for a second factor, and `on` whether one is on.
function play(at: string, account = SHUT, { post, put }: { post?: Give; put?: Give } = {}) {
  const server = { shut: account.mustEnroll === true, on: false, reads: "well", csrf: "t" }
  const turnOn: Give = () => {
    Object.assign(server, { shut: false, on: true, csrf: "t2" })
    return json({ csrf: "t2", recovery_codes: CODES, sessions_ended: 1 })
  }
  const page = open(at, account, {
    answer: async (request, path) => {
      if (path === "/api/session" && request.method === "DELETE") return new Response(null, { status: 204 })
      if (path === "/api/session") {
        if (server.reads === "badly") return lost()
        return json({
          ...account.identity,
          csrf: server.csrf,
          rights: (server.shut ? SHUT : WHOLE).rights,
          must_enroll: server.shut,
          ...(server.on ? { second_factor_since: 1_800_000_000, recovery_codes_left: 10 } : {}),
        })
      }
      if (path === TOTP) return request.method === "POST" ? (post ?? (() => json(SEED)))() : (put ?? turnOn)()
      if (path === "/api/openapi.json" || path === "/api/setup") return undefined
      if (server.shut) return NEEDED()
      return examplesFor(WHOLE)(request, path)
    },
  })
  return { ...page, server, turnOn }
}

const title = () => document.querySelector("h1")?.textContent
const enrolls = () => waitFor(() => assert.equal(title(), words("factor.turnOnTitle")))
const step = (key: string) =>
  waitFor(() => assert.equal(screen.queryAllByRole("heading", { level: 2, name: words(key) }).length, 1))
const button = (key: string) => screen.getByRole("button", { name: words(key) })
const field = (key: string) => screen.getByLabelText<HTMLInputElement>(words(key))
const paths = (calls: ReturnType<typeof play>["calls"]) =>
  calls.map((call) => `${call.init.method} ${call.url.split("?")[0]}`)
type User = ReturnType<typeof userEvent.setup>

async function toScan(user: User) {
  await user.type(field("accounts.ownPassword"), PASSWORD)
  await user.click(button("factor.next"))
  await step("factor.scanStep")
}
async function toCodes(user: User) {
  await toScan(user)
  await user.type(field("factor.code"), "123 456")
  await user.click(button("factor.turnOn"))
}

// Break: draw the frame around the page, or ask for the right of the page first.
test("each address of the console opens the enrollment, with no other page and no other request", async () => {
  for (const at of [...PAGES, "/account/", "/zones/home/", "/settings/history/"]) {
    const { calls, settled } = play(at)
    await enrolls()
    await settled()
    assert.deepEqual([...new Set(paths(calls))], ["GET /api/openapi.json"], at)
    assert.equal(document.querySelectorAll('[data-slot="sidebar-content"]').length, 0, at)
    assert.equal(screen.queryAllByRole("link").length, 0, at)
    assert.equal(document.activeElement?.textContent, words("factor.turnOnTitle"), at)
    cleanup()
    session.clear()
  }
})

// Break: hide the page as soon as the store has the full rights. The read after the first code brings them.
test("the enrollment keeps the recovery codes on the page, and then opens the address with the full rights", async () => {
  const user = userEvent.setup()
  const { calls, router, settled } = play("/settings/accounts/")
  await enrolls()
  await toCodes(user)
  await step("factor.codesStep")
  await waitFor(() => assert.equal(session.get()?.rights?.admin, true))
  await settled()
  assert.equal(session.get()?.mustEnroll, undefined)
  assert.equal(field("factor.recoveryCodes").value, CODES.join("\n"))
  assert.equal(calls.filter((call) => !/openapi|session|totp/.test(call.url)).length, 0)
  await user.click(button("factor.kept"))
  await screen.findByRole("heading", { level: 1, name: words("nav.accounts") })
  await settled()
  assert.equal(router.state.location.pathname, "/settings/accounts/")
  assert.equal(callsTo(calls, "GET", "/api/accounts").length, 1)
  assert.equal(document.body.innerHTML.includes(CODES[0] ?? ""), false)
})

// Breaks: read the session for a missing right alone. Give the queries a gcTime.
test("a refusal of any request opens the enrollment in place of an open page, and drops its answers", async () => {
  const user = userEvent.setup()
  const { calls, router, server, settled } = play("/settings/accounts/", WHOLE)
  await screen.findByRole("heading", { level: 1, name: words("nav.accounts") })
  await settled()
  // The parts of the console whose answers the cache holds, but for the API document and the session.
  const held = () =>
    router.options.context.queryClient
      .getQueryCache()
      .getAll()
      .map((query) => String(query.queryKey[0]))
      .filter((key) => key !== "openapi" && key !== "session")
  assert.equal(held().length > 0, true)
  server.shut = true
  await user.click(button("accounts.new"))
  await act(() => fetchAgain())
  await enrolls()
  await settled()
  assert.equal(screen.queryAllByRole("dialog").length, 0)
  assert.deepEqual(held(), [])
  const before = calls.length
  await new Promise((done) => setTimeout(done, 100))
  assert.equal(calls.length, before)

  const reads = callsTo(calls, "GET", "/api/accounts").length
  await toCodes(user)
  await step("factor.codesStep")
  await user.click(button("factor.kept"))
  await screen.findByRole("heading", { level: 1, name: words("nav.accounts") })
  await settled()
  assert.equal(callsTo(calls, "GET", "/api/accounts").length, reads + 1)
})

// A request of a page that the server refuses, as a poll of the open page.
async function fetchAgain() {
  const { readAccounts } = await import("@/lib/api/accounts")
  await readAccounts()
}

test("a setting that goes off again opens the console at the next read, and one that comes back shuts it", async () => {
  const { server, settled } = play("/settings/accounts/", WHOLE)
  await screen.findByRole("heading", { level: 1, name: words("nav.accounts") })
  await settled()
  const { readOwnRights } = await import("@/lib/api/session")
  for (const shut of [true, false, true]) {
    server.shut = shut
    await act(async () => void (await readOwnRights()))
    if (shut) await enrolls()
    else await screen.findByRole("heading", { level: 1, name: words("nav.accounts") })
    await settled()
  }
})

test("a server that cannot keep a factor, or whose clock is wrong, says so, and nothing else opens", async () => {
  const user = userEvent.setup()
  const noKey = { type: "/problems/no-seal-key", title: "The server cannot keep a second factor now", detail: "no key" }
  const given = [() => problem(503, noKey), () => json(SEED)]
  const { calls } = play("/", SHUT, {
    post: () => given.shift()?.() ?? json(SEED),
    put: () => problem(503, { type: "/problems/clock-wrong", title: "The clock of the server is wrong" }),
  })
  await enrolls()
  await user.type(field("accounts.ownPassword"), PASSWORD)
  await user.click(button("factor.next"))
  await waitFor(() => assert.equal(document.body.textContent?.includes(noKey.title), true))
  assert.equal(document.body.textContent?.includes(noKey.detail), true)
  assert.equal(field("accounts.ownPassword").value, "")
  await toCodes(user)
  await waitFor(() => assert.equal(document.body.textContent?.includes(words("factor.refused.clock")), true))
  assert.equal(title(), words("factor.turnOnTitle"))
  assert.equal(session.get()?.mustEnroll, true)
  assert.equal(calls.filter((call) => !/openapi|session|totp/.test(call.url)).length, 0)
})

test("a lost answer that turned the factor on says that the codes are gone, and the console opens after it", async () => {
  const user = userEvent.setup()
  const page = play("/settings/accounts/", SHUT, {
    put: async () => {
      await page.turnOn()
      return lost()
    },
  })
  await enrolls()
  await toCodes(user)
  await step("factor.lostTitle")
  assert.equal(session.get()?.mustEnroll, undefined)
  await user.click(button("mustEnroll.open"))
  await screen.findByRole("heading", { level: 1, name: words("nav.accounts") })
})

// Break: open the console with the rights of before, which are empty.
test("the console stays shut while the server does not say the new rights", async () => {
  const user = userEvent.setup()
  const { server } = play("/settings/accounts/")
  await enrolls()
  server.reads = "badly"
  await toCodes(user)
  await step("factor.codesStep")
  await user.click(button("factor.kept"))
  await screen.findByText(words("mustEnroll.notOpen"))
  assert.equal(field("factor.recoveryCodes").value, CODES.join("\n"))
  server.reads = "well"
  await user.click(button("factor.kept"))
  await screen.findByRole("heading", { level: 1, name: words("nav.accounts") })
})

test("Log out ends the session at once, and asks first while the recovery codes show", async () => {
  const user = userEvent.setup()
  const { calls, router } = play("/settings/accounts/")
  await enrolls()
  await toCodes(user)
  await step("factor.codesStep")
  await user.click(button("userMenu.logOut"))
  await screen.findByRole("alertdialog", { name: words("mustEnroll.leaveTitle") })
  assert.equal(callsTo(calls, "DELETE", "/api/session").length, 0)
  await user.click(button("unsaved.leave"))
  await waitFor(() => assert.equal(router.state.location.pathname, "/login/"))
  assert.equal(callsTo(calls, "DELETE", "/api/session").length, 1)
  assert.equal(document.body.innerHTML.includes(CODES[0] ?? ""), false)
  cleanup()

  const plain = play("/settings/accounts/")
  await enrolls()
  await toScan(user)
  await user.click(button("userMenu.logOut"))
  await waitFor(() => assert.equal(plain.router.state.location.pathname, "/login/"))
  assert.equal(session.get(), null)
  assert.equal(document.body.innerHTML.includes(SECRET), false)
})

// Break: ask only at the recovery codes.
test("Log out asks while the first code is on its way, and the codes then show in place of a logout", async () => {
  const user = userEvent.setup()
  let answer = () => undefined as void
  const page = play("/settings/accounts/", SHUT, {
    put: () => new Promise((done) => void (answer = () => done(page.turnOn()))),
  })
  await enrolls()
  await toCodes(user)
  await waitFor(() => assert.equal(callsTo(page.calls, "PUT", TOTP).length, 1))
  await user.click(button("userMenu.logOut"))
  await screen.findByRole("alertdialog", { name: words("mustEnroll.unsureTitle") })
  assert.equal(screen.queryAllByText(words("mustEnroll.unsureText")).length, 1)
  answer()
  // The same question then speaks of the codes.
  await screen.findByRole("alertdialog", { name: words("mustEnroll.leaveTitle") })
  await user.click(button("feedback.cancel"))
  await step("factor.codesStep")
  assert.equal(field("factor.recoveryCodes").value, CODES.join("\n"))
  assert.equal(callsTo(page.calls, "DELETE", "/api/session").length, 0)
})

test("a refusal that comes while the question is open keeps its words", async () => {
  const user = userEvent.setup()
  let answer = () => undefined as void
  const wrong = () => problem(401, { type: "/problems/code-wrong", title: "That code is not right", setting: "code" })
  play("/", SHUT, { put: () => new Promise((done) => void (answer = () => done(wrong()))) })
  await enrolls()
  await toCodes(user)
  await user.click(button("userMenu.logOut"))
  await screen.findByRole("alertdialog", { name: words("mustEnroll.unsureTitle") })
  answer()
  await waitFor(() => assert.equal(document.body.textContent?.includes(words("factor.refused.wrong")), true))
  assert.equal(screen.queryAllByRole("alertdialog", { name: words("mustEnroll.unsureTitle") }).length, 1)
})

// Break: leave out what an earlier code can have done.
test("Log out asks after a first code with an uncertain end, also at a new start", async () => {
  const user = userEvent.setup()
  const { calls } = play("/settings/accounts/", SHUT, { put: lost })
  await enrolls()
  await toCodes(user)
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/session").length, 1))
  await waitFor(() => assert.equal(button("factor.turnOn").hasAttribute("disabled"), false))
  await step("factor.scanStep")
  assert.equal(session.get()?.mustEnroll, true)
  await user.click(button("userMenu.logOut"))
  await screen.findByRole("alertdialog", { name: words("mustEnroll.unsureTitle") })
  assert.equal(callsTo(calls, "DELETE", "/api/session").length, 0)
})

test("a factor that another tab turned on opens the console, once this tab reads the session anew", async () => {
  const { server, settled } = play("/settings/accounts/")
  await enrolls()
  Object.assign(server, { shut: false, on: true, csrf: "t2" })
  // The other tab renewed the cookie, so this read brings another forgery token.
  const { readOwnRights } = await import("@/lib/api/session")
  await act(async () => void (await readOwnRights()))
  await screen.findByRole("heading", { level: 1, name: words("nav.accounts") })
  await settled()
  assert.equal(session.get()?.csrf, "t2")
})
