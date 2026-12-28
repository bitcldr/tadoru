// The second factor of another account on the Accounts page, rendered at its route: the line in "Edit", the item
// of the menu, the form with the proof of the user, each answer, and the place of the focus. The walk of the
// code is in code.test.tsx. Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeEach, test, vi } from "vitest"

import { Accounts } from "@/features/accounts/page"
import i18n from "@/i18n"
import type { AccountRow } from "@/lib/api/accounts"
import * as session from "@/lib/session/store"

import { json, problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})

const toasts: [string, string][] = []
vi.mock("@/lib/feedback/toast", async (original) => ({
  ...(await original<typeof import("@/lib/feedback/toast")>()),
  saved: (message: string) => toasts.push(["saved", message]),
  info: (message: string) => toasts.push(["info", message]),
  failed: (refusal: { title: string }) => toasts.push(["failed", refusal.title]),
}))
beforeEach(() => {
  toasts.length = 0
})

const AT = Date.UTC(2026, 11, 28, 12) / 1000
const PASSWORD = "the password of ada for a proof"
const CODE = "482913"
const PATH = "/api/accounts/2/totp"

// The session of render-page.tsx is ada, with the id 1.
const ADA: AccountRow = {
  id: "1",
  name: "ada",
  role: "admin",
  can_log_in: true,
  created_at: AT,
  updated_at: AT,
  second_factor_since: AT,
}
const GRACE: AccountRow = { ...ADA, id: "2", name: "grace", role: "operator" }
const LINUS: AccountRow = { ...GRACE, id: "3", name: "linus", second_factor_since: undefined }

type Answer = () => Response | Promise<Response>

// A server that takes the factor of grace away, and gives each answer of `first` before it does so.
function playServer(...first: Answer[]) {
  let grace = GRACE
  return serve((request, path) => {
    if (path === PATH && request.method === "DELETE") {
      const early = first.shift()
      if (early) return early()
      grace = { ...grace, second_factor_since: undefined }
      return json({ sessions_ended: 2 })
    }
    if (path === "/api/accounts") return json([ADA, grace, LINUS])
    if (path === "/api/account-groups") return json([])
    if (path === "/api/sessions") return json({ sessions: [] })
    if (path === "/api/tokens" || path === "/api/accounts/history") return json([])
    return undefined
  })
}

const open = () => renderPage(Accounts, { route: "settings/accounts", at: "/settings/accounts/" })
type User = ReturnType<typeof userEvent.setup>
type Calls = Parameters<typeof callsTo>[0]

async function openMenu(user: User, name: string) {
  const menu = await screen.findByRole<HTMLButtonElement>("button", { name: words("accounts.actions", { name }) })
  await waitFor(() => assert.equal(menu.disabled, false))
  await user.click(menu)
  await screen.findByRole("menuitem", { name: words("accounts.edit") })
}
async function openForm(user: User) {
  await openMenu(user, "grace")
  await user.click(screen.getByRole("menuitem", { name: words("accounts.removeFactor") }))
  return screen.findByRole("dialog", { name: words("accounts.removeFactorOf", { name: "grace" }) })
}
const own = (form: HTMLElement) => within(form).getByLabelText<HTMLInputElement>(words("accounts.ownPassword"))
const bodies = (calls: Calls) =>
  callsTo(calls, "DELETE", PATH).map((call) => JSON.parse(String(call.init.body)) as unknown)
const lists = (calls: Calls) => callsTo(calls, "GET", "/api/accounts").length
const closed = () => waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true))
const focusOnTab = () => waitFor(() => assert.equal(document.activeElement?.textContent, words("accounts.title")))
const focusOnMenu = () =>
  waitFor(() =>
    assert.equal(document.activeElement?.getAttribute("aria-label"), words("accounts.actions", { name: "grace" })),
  )

// The caches, web storage and the address hold no password and no code.
function assertKeptNowhere(page: ReturnType<typeof open>) {
  const queries = page.queryClient.getQueryCache().getAll()
  const held = JSON.stringify([
    queries.map((query) => [query.queryKey, query.state]),
    { ...localStorage },
    { ...sessionStorage },
    page.router.state.location.href,
  ])
  assert.equal(held.includes(PASSWORD) || held.includes(CODE), false)
  assert.equal(page.queryClient.getMutationCache().getAll().length, 0)
}

test("Edit says whether the second factor of the account is on, and since when", async () => {
  const user = userEvent.setup()
  playServer()
  open()
  for (const [name, text] of [
    ["grace", "On since 2026-12-28 12:00:00"],
    ["linus", "Off"],
  ] as const) {
    await openMenu(user, name)
    await user.click(screen.getByRole("menuitem", { name: words("accounts.edit") }))
    const form = await screen.findByRole("dialog", { name: words("accounts.edit") })
    const label = within(form).getByText(words("accounts.secondFactor"))
    assert.equal(label.nextElementSibling?.textContent, text)
    await user.keyboard("{Escape}")
    await closed()
  }
})

test("only an account with a second factor has the item in its menu", async () => {
  const user = userEvent.setup()
  playServer()
  open()
  for (const [name, count] of [
    ["grace", 1],
    ["linus", 0],
  ] as const) {
    await openMenu(user, name)
    assert.equal(screen.queryAllByRole("menuitem", { name: words("accounts.removeFactor") }).length, count, name)
    await user.keyboard("{Escape}")
    await waitFor(() => assert.equal(screen.queryAllByRole("menuitem").length, 0))
  }
})

test("the form says what the removal does before the button, sends the proof once, and the item goes", async () => {
  const user = userEvent.setup()
  const { calls } = playServer()
  const page = open()
  const form = await openForm(user)
  const text = form.textContent ?? ""
  const says = words("accounts.removeFactorDescription", { name: "grace" })
  assert.equal(text.includes(says) && text.indexOf(says) < text.indexOf(words("accounts.ownPassword")), true)
  // Nothing goes without the password.
  await user.click(within(form).getByRole("button", { name: words("accounts.removeFactor") }))
  assert.deepEqual(bodies(calls), [])
  const reads = lists(calls)
  await user.type(own(form), `${PASSWORD}{Enter}`)
  await closed()
  assert.deepEqual(bodies(calls), [{ proof: { password: PASSWORD } }])
  assert.deepEqual(toasts, [["saved", words("accounts.removedFactorSessions", { name: "grace", count: 2 })]])
  await waitFor(() => assert.equal(lists(calls), reads + 1))
  await focusOnTab()
  assertKeptNowhere(page)
  await openMenu(user, "grace")
  assert.equal(screen.queryAllByRole("menuitem", { name: words("accounts.removeFactor") }).length, 0)
})

test("an administrator with a second factor sends the own code, which stays nowhere", async () => {
  const user = userEvent.setup()
  const { calls } = playServer()
  const page = open()
  session.set({ ...(session.get() as session.Session), recoveryCodesLeft: 9 })
  const form = await openForm(user)
  await user.type(own(form), PASSWORD)
  await user.type(within(form).getByLabelText(words("code.label")), `${CODE}{Enter}`)
  await closed()
  assert.deepEqual(bodies(calls), [{ proof: { password: PASSWORD, code: CODE } }])
  assertKeptNowhere(page)
})

const offline = (): Response => {
  throw new TypeError("Failed to fetch")
}
const ENDS: [string, Answer, "info" | "failed", string | null][] = [
  [
    "an account that is gone",
    () => problem(404, { type: "/problems/not-found", title: "No account" }),
    "info",
    words("accounts.gone"),
  ],
  [
    "a second factor that is off already",
    () => problem(409, { type: "/problems/factor-off", title: "It is off" }),
    "info",
    words("accounts.factorGone", { name: "grace" }),
  ],
  ["a lost answer", offline, "failed", null],
]
for (const [name, answer, kind, text] of ENDS) {
  test(`${name} closes the form with a toast, and the lists read again`, async () => {
    const user = userEvent.setup()
    const { calls } = playServer(answer)
    const page = open()
    const form = await openForm(user)
    const reads = lists(calls)
    await user.type(own(form), `${PASSWORD}{Enter}`)
    await closed()
    assert.equal(toasts.length, 1)
    assert.equal(toasts[0]?.[0], kind)
    if (text !== null) assert.equal(toasts[0]?.[1], text)
    await waitFor(() => assert.equal(lists(calls), reads + 1))
    // The console sends nothing again by itself.
    assert.equal(bodies(calls).length, 1)
    await focusOnTab()
    assertKeptNowhere(page)
  })
}

for (const [name, status, type, reads] of [
  ["no right", 403, "/problems/forbidden", 0],
  ["too many attempts", 429, "/problems/too-many-attempts", 0],
  ["a request that took too long", 503, "/problems/still-writing", 1],
] as const) {
  test(`${name} (${status}) shows at the top of the form, which keeps no password`, async () => {
    const user = userEvent.setup()
    const { calls } = playServer(() => problem(status, { type, title: "The words of the server" }))
    const page = open()
    const form = await openForm(user)
    const before = lists(calls)
    await user.type(own(form), `${PASSWORD}{Enter}`)
    const alert = await within(form).findByRole("alert")
    assert.equal(alert.textContent, "The words of the server")
    await waitFor(() => assert.equal(document.activeElement === alert, true))
    assert.equal(own(form).value, "")
    assert.deepEqual(toasts, [])
    // Where the outcome is not known, the lists say what happened.
    await waitFor(() => assert.equal(lists(calls), before + reads))
    assertKeptNowhere(page)
  })
}

test("a wrong password shows under the field, and the session stays", async () => {
  const user = userEvent.setup()
  playServer(() =>
    problem(401, { type: "/problems/unauthenticated", title: "That is not the password", setting: "proof" }),
  )
  open()
  const form = await openForm(user)
  await user.type(own(form), `${PASSWORD}{Enter}`)
  const line = await within(form).findByText("That is not the password")
  assert.equal(own(form).getAttribute("aria-describedby")?.split(" ").includes(line.id), true)
  assert.equal(own(form).value, "")
  assert.equal(session.get()?.identity.user, "ada")
})

test("a close asks once, drops the password, and gives the focus back to the menu", async () => {
  const user = userEvent.setup()
  const { calls } = playServer()
  open()
  await user.type(own(await openForm(user)), PASSWORD)
  await user.keyboard("{Escape}")
  await waitFor(() => assert.equal(document.activeElement?.textContent, words("feedback.discardChanges")))
  await user.keyboard("{Escape}")
  await closed()
  await focusOnMenu()
  assert.equal(own(await openForm(user)).value, "")
  assert.deepEqual(bodies(calls), [])
})

test("a refusal gets a toast where the page went before it came", async () => {
  const user = userEvent.setup()
  let answer = () => {}
  const held = new Promise<Response>(
    (resolve) => (answer = () => resolve(problem(429, { type: "/problems/too-many-attempts", title: "Wait" }))),
  )
  const { calls } = playServer(() => held)
  const page = open()
  await user.type(own(await openForm(user)), `${PASSWORD}{Enter}`)
  await waitFor(() => assert.equal(bodies(calls).length, 1))
  page.unmount()
  answer()
  await waitFor(() => assert.deepEqual(toasts, [["failed", "Wait"]]))
})
