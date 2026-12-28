// The sessions of every account on the Accounts page, rendered at its route: the tab with its account
// column, its search, the filter of one account, and the ends of one and of all sessions of an account.
// Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeEach, test, vi } from "vitest"

import { AccountsPage } from "@/features/accounts/admin-page"
import i18n from "@/i18n"
import type { SessionRow } from "@/lib/api/sessions"

import { json, problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})

const toasts: [string, string][] = []
vi.mock("@/lib/feedback/toast", async (original) => ({
  ...(await original<typeof import("@/lib/feedback/toast")>()),
  saved: (message: string) => toasts.push(["saved", message]),
  failed: (refusal: { title: string }) => toasts.push(["failed", refusal.title]),
}))
beforeEach(() => {
  toasts.length = 0
})

const AT = Date.UTC(2026, 11, 28, 12) / 1000
const account = (id: string, name: string) => ({
  id,
  name,
  role: "operator",
  can_log_in: true,
  created_at: AT,
  updated_at: AT,
})
const ACCOUNTS = [{ ...account("1", "ada"), role: "admin" }, account("2", "grace"), account("3", "linus")]
const login = (id: string, of: string, client: string): SessionRow => ({
  id,
  account: of,
  client,
  agent: "curl/8.5.0",
  created_at: AT,
  expires_at: AT + 28_800,
  current: id === "here",
})
const SESSIONS = [
  login("here", "1", "192.168.1.10"),
  login("g1", "2", "192.168.1.21"),
  login("g2", "2", "192.168.1.22"),
]

function playServer(start: SessionRow[] = SESSIONS, refuse?: () => Response) {
  let sessions = start
  return serve((request, path) => {
    if (path === "/api/accounts") return json(ACCOUNTS)
    if (path === "/api/sessions") return json({ sessions })
    if (["/api/tokens", "/api/accounts/history", "/api/account-groups"].includes(path)) return json([])
    if (request.method !== "DELETE") return undefined
    if (refuse) return refuse()
    sessions = sessions.filter((each) => path !== `/api/accounts/${each.account}/sessions` && !path.endsWith(each.id))
    return new Response(null, { status: 204 })
  })
}

const open = (tab = "?tab=sessions") =>
  renderPage(AccountsPage, { route: "settings/accounts", at: `/settings/accounts/${tab}` })
const table = () => screen.findByRole("table", { name: words("sessions.title") })
// The address and the account of each row that shows.
const rowsShown = async () =>
  within(await table())
    .getAllByRole("row")
    .slice(1)
    .map((row) => {
      const cells = within(row).getAllByRole("cell")
      return [/192\.168\.1\.\d+/.exec(cells[0]?.textContent ?? "")?.[0], cells[1]?.textContent]
    })
const ALL = [
  ["192.168.1.10", "ada"],
  ["192.168.1.21", "grace"],
  ["192.168.1.22", "grace"],
]
const OF_GRACE = ALL.slice(1)

type User = ReturnType<typeof userEvent.setup>
async function pick(user: User, name: string, item: string) {
  await user.click(await screen.findByRole("button", { name: words("accounts.actions", { name }) }))
  await user.click(await screen.findByRole("menuitem", { name: words(item) }))
}

test("the tab reads the sessions of every account and names the account of each", async () => {
  const { calls } = playServer()
  open()
  await waitFor(async () => assert.deepEqual(await rowsShown(), ALL))
  assert.deepEqual(
    callsTo(calls, "GET", "/api/sessions").map((call) => new URL(call.url, "http://tadoru").search),
    ["?account=all"],
  )
})

test("the search finds an address, an account and a browser, and says how many match", async () => {
  const user = userEvent.setup()
  playServer()
  open()
  await waitFor(async () => assert.deepEqual(await rowsShown(), ALL))
  const field = screen.getByRole("searchbox", { name: words("sessions.find") })
  await user.type(field, "GRACE")
  assert.deepEqual(await rowsShown(), OF_GRACE)
  assert.equal(screen.getByText(words("sessions.found", { count: 2 })).getAttribute("role"), "status")
  await user.clear(field)
  await user.type(field, "1.10")
  assert.deepEqual(await rowsShown(), ALL.slice(0, 1))
  await user.clear(field)
  await user.type(field, "nothing")
  assert.equal(screen.getByText(words("sessions.found", { count: 0 })).getAttribute("role"), "status")
  assert.equal(screen.queryByRole("table", { name: words("sessions.title") }) === null, true)
})

test("more than 25 sessions come in pages", async () => {
  const user = userEvent.setup()
  playServer(Array.from({ length: 30 }, (_, index) => login(`s${index}`, "2", `192.168.1.${100 + index}`)))
  open()
  await waitFor(async () => assert.equal((await rowsShown()).length, 25))
  const pages = within(screen.getByRole("navigation", { name: words("sessions.pages") }))
  await user.click(pages.getByRole("button", { name: words("pages.next") }))
  assert.equal((await rowsShown()).length, 5)
})

test("Show sessions of an account opens the tab with its filter, and one click shows every account again", async () => {
  const user = userEvent.setup()
  playServer()
  const page = open("")
  await pick(user, "grace", "accounts.showSessions")
  await waitFor(async () => assert.deepEqual(await rowsShown(), OF_GRACE))
  assert.equal((page.router.state.location.search as { tab?: string }).tab, "sessions")
  await waitFor(() => assert.equal(document.activeElement?.textContent, words("sessions.title")))
  const chip = screen.getByRole("button", { name: new RegExp(words("sessions.only", { name: "grace" })) })
  await user.click(chip)
  assert.deepEqual(await rowsShown(), ALL)
  assert.equal(
    document.activeElement?.getAttribute("aria-label"),
    words("sessions.find"),
    "the focus went away with the filter",
  )
})

test("Show sessions starts with no search and at the first page", async () => {
  const user = userEvent.setup()
  playServer([
    ...SESSIONS,
    ...Array.from({ length: 30 }, (_, index) => login(`s${index}`, "3", `192.168.1.${100 + index}`)),
  ])
  open()
  await waitFor(async () => assert.equal((await rowsShown()).length, 25))
  await user.click(screen.getByRole("button", { name: words("pages.next") }))
  await user.click(screen.getByRole("tab", { name: words("accounts.title") }))
  await pick(user, "linus", "accounts.showSessions")
  await waitFor(async () => assert.equal((await rowsShown()).length, 25))
  await user.type(screen.getByRole("searchbox", { name: words("sessions.find") }), "ada")
  await user.click(screen.getByRole("tab", { name: words("accounts.title") }))
  await pick(user, "grace", "accounts.showSessions")
  await waitFor(async () => assert.deepEqual(await rowsShown(), OF_GRACE))
})

test("an account with no session says that no session matches", async () => {
  const user = userEvent.setup()
  playServer()
  open("")
  await pick(user, "linus", "accounts.showSessions")
  assert.equal((await screen.findByText(words("sessions.found", { count: 0 }))).getAttribute("role"), "status")
})

test("End session of another account names the account in its question", async () => {
  const user = userEvent.setup()
  const { calls } = playServer()
  open()
  await waitFor(async () => assert.deepEqual(await rowsShown(), ALL))
  const menu = within(await table())
    .getAllByRole("button")
    .find((each) => each.getAttribute("aria-label")?.startsWith("Actions for the session: grace, 192.168.1.21"))
  assert.ok(menu)
  await user.click(menu)
  await user.click(await screen.findByRole("menuitem", { name: words("sessions.end") }))
  const question = await screen.findByRole("alertdialog", { name: words("sessions.endTitle") })
  assert.deepEqual(
    [...question.querySelectorAll("dt")]
      .map((term) => [term.textContent, term.nextElementSibling?.textContent])
      .slice(0, 3),
    [
      [words("sessions.account"), "grace"],
      [words("sessions.address"), "192.168.1.21"],
      [words("sessions.browser"), "curl/8.5.0"],
    ],
  )
  await user.click(within(question).getByRole("button", { name: words("sessions.end") }))
  await waitFor(async () => assert.deepEqual(await rowsShown(), [ALL[0], ALL[2]]))
  assert.equal(document.activeElement?.textContent, words("sessions.title"), "the focus went away with the row")
  assert.equal(callsTo(calls, "DELETE", "/api/sessions/g1").length, 1)
})

test("End all sessions of an account asks with their count, sends one DELETE and says so", async () => {
  const user = userEvent.setup()
  const { calls } = playServer()
  open("")
  // The count needs the sessions, which the page reads on open.
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/sessions").length, 1))
  await pick(user, "grace", "accounts.endSessions")
  const question = await screen.findByRole("alertdialog", {
    name: words("accounts.endSessionsTitle", { name: "grace" }),
  })
  assert.ok(question.textContent?.includes(words("accounts.endSessionsDescription", { count: 2 })))
  await waitFor(() => assert.equal(document.activeElement?.textContent, words("feedback.cancel")))
  await user.click(within(question).getByRole("button", { name: words("accounts.endSessionsAction") }))
  await waitFor(() => assert.deepEqual(toasts, [["saved", words("accounts.endedSessions", { name: "grace" })]]))
  assert.deepEqual(
    callsTo(calls, "DELETE", "/api/accounts/2/sessions").map((call) => new URL(call.url, "http://tadoru").search),
    [""],
  )
  await waitFor(() => assert.equal(document.activeElement?.textContent, words("accounts.title")))
  await user.click(screen.getByRole("tab", { name: words("sessions.title") }))
  await waitFor(async () => assert.deepEqual(await rowsShown(), ALL.slice(0, 1)))
})

test("End all sessions of an account with none says so, and a refusal gives the focus back to the menu", async () => {
  const user = userEvent.setup()
  const { calls } = playServer(SESSIONS, () => problem(503, { type: "/problems/busy", title: "Busy" }))
  open("")
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/sessions").length, 1))
  await pick(user, "linus", "accounts.endSessions")
  const question = await screen.findByRole("alertdialog", {
    name: words("accounts.endSessionsTitle", { name: "linus" }),
  })
  assert.ok(question.textContent?.includes(words("accounts.endSessionsNone")))
  await user.click(within(question).getByRole("button", { name: words("accounts.endSessionsAction") }))
  await waitFor(() => assert.deepEqual(toasts, [["failed", "Busy"]]))
  await waitFor(() =>
    assert.equal(document.activeElement?.getAttribute("aria-label"), words("accounts.actions", { name: "linus" })),
  )
})

test("End all sessions before the list came gives no count", async () => {
  const user = userEvent.setup()
  serve((_request, path) => {
    if (path === "/api/accounts") return json(ACCOUNTS)
    if (path === "/api/sessions") return problem(503, { type: "/problems/accounts-busy", title: "Busy" })
    return json([])
  })
  open("")
  await pick(user, "linus", "accounts.endSessions")
  const question = await screen.findByRole("alertdialog", {
    name: words("accounts.endSessionsTitle", { name: "linus" }),
  })
  assert.ok(question.textContent?.includes(words("accounts.endSessionsNoCount")))
})
