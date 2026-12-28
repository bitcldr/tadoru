// "New token" of another account on the Accounts page, rendered at its route: the words of the form, the
// request, the token that shows once, each refusal at its place, and the place of the focus. Each assert
// compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeEach, test, vi } from "vitest"

import { AccountsPage } from "@/features/accounts/admin-page"
import i18n from "@/i18n"
import type { AccountRow } from "@/lib/api/accounts"
import type { Problem } from "@/lib/api/problem"
import { problemMessage, type Translate } from "@/lib/feedback/problem-message"
import * as session from "@/lib/session/store"

import { json, problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})

const toasts: unknown[][] = []
vi.mock("@/lib/feedback/toast", async (original) => ({
  ...(await original<typeof import("@/lib/feedback/toast")>()),
  // Every word that a toast shows, so the tests also see a second line.
  info: (...said: unknown[]) => toasts.push(["info", ...said.filter((part) => typeof part === "string")]),
  failed: (refusal: Problem, t: Translate) => {
    const { title, detail } = problemMessage(refusal, t)
    toasts.push(["failed", title, detail])
  },
}))
beforeEach(() => {
  toasts.length = 0
})

const AT = Date.UTC(2026, 11, 28, 12) / 1000
const SECRET = "tk_new.the_secret_of_the_test"
const OWN_PASSWORD = "the password of ada for a proof"
const PATH = "/api/accounts/2/tokens"
const NAME = "backup-script"

// The session of render-page.tsx is ada, with the id 1.
const ADA: AccountRow = { id: "1", name: "ada", role: "admin", can_log_in: true, created_at: AT, updated_at: AT }
const SCRIPT: AccountRow = { ...ADA, id: "2", name: NAME, role: "operator", can_log_in: false }

type Answer = () => Response | Promise<Response>
const made: Answer = () => json({ id: "tk_new", token: SECRET, expires_at: AT })
function playServer(...answers: Answer[]) {
  return serve((request, path) => {
    if (path === PATH && request.method === "POST") return (answers.shift() ?? made)()
    if (path === "/api/accounts") return json([ADA, SCRIPT])
    if (path === "/api/sessions") return json({ sessions: [] })
    if (["/api/tokens", "/api/accounts/history", "/api/account-groups"].includes(path)) return json([])
    return undefined
  })
}

const open = () => renderPage(AccountsPage, { route: "settings/accounts", at: "/settings/accounts/" })
type User = ReturnType<typeof userEvent.setup>

const MENU = words("accounts.actions", { name: NAME })
async function openForm(user: User) {
  const menu = await screen.findByRole<HTMLButtonElement>("button", { name: MENU })
  await waitFor(() => assert.equal(menu.disabled, false))
  await user.click(menu)
  await user.click(await screen.findByRole("menuitem", { name: words("accounts.newToken") }))
  return screen.findByRole("dialog", { name: words("accounts.newTokenFor", { name: NAME }) })
}
const own = (form: HTMLElement) => within(form).getByLabelText<HTMLInputElement>(words("accounts.ownPassword"))
const sent = (calls: Parameters<typeof callsTo>[0], method: string, path: string) => callsTo(calls, method, path)
const closed = () => waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true))

// The caches, web storage and the address hold neither the password nor the token.
function assertKeptNowhere(page: ReturnType<typeof open>) {
  const held = JSON.stringify([
    page.queryClient
      .getQueryCache()
      .getAll()
      .map((query) => query.state),
    { ...localStorage },
    { ...sessionStorage },
    page.router.state.location.href,
  ])
  assert.equal(held.includes(OWN_PASSWORD) || held.includes(SECRET), false)
  assert.equal(page.queryClient.getMutationCache().getAll().length, 0)
}

test("New token of another account says whose rights it has, and shows the token once", async () => {
  const user = userEvent.setup()
  const { calls } = playServer()
  const page = open()
  const form = await openForm(user)
  assert.equal(within(form).getAllByText(`Anybody with this token can do what ${NAME} can do.`).length, 1)
  await user.type(within(form).getByLabelText(words("yourAccount.tokenLabel")), "nightly")
  await user.type(own(form), `${OWN_PASSWORD}{Enter}`)
  await within(form).findByDisplayValue(SECRET)
  assert.deepEqual(
    sent(calls, "POST", PATH).map((call) => JSON.parse(String(call.init.body)) as unknown),
    [{ label: "nightly", expires_in_days: 90, proof: { password: OWN_PASSWORD } }],
  )
  assert.equal(sent(calls, "POST", "/api/tokens").length, 0)
  await waitFor(() => assert.equal(sent(calls, "GET", "/api/tokens").length, 2))
  assertKeptNowhere(page)
  // The first close asks, because nothing copied the token.
  await user.keyboard("{Escape}")
  assert.equal(within(form).getAllByRole("button", { name: words("yourAccount.closeUncopied") }).length, 1)
  await user.keyboard("{Escape}")
  await closed()
  await waitFor(() => assert.equal(document.activeElement?.getAttribute("aria-label"), MENU))
  const again = await openForm(user)
  assert.equal(within(again).queryByDisplayValue(SECRET) === null, true)
  assertKeptNowhere(page)
})

test("the own account has no New token here", async () => {
  playServer()
  open()
  await screen.findByRole("button", { name: MENU })
  assert.equal(screen.queryAllByRole("button", { name: words("accounts.actions", { name: "ada" }) }).length, 0)
})

test("an account that is off shows at the top of the form, with what to do first", async () => {
  const user = userEvent.setup()
  const off = { type: "/problems/account-off", title: "That account is off", detail: "turn it on" }
  playServer(() => problem(409, off))
  const page = open()
  const form = await openForm(user)
  await user.type(own(form), `${OWN_PASSWORD}{Enter}`)
  const alert = await within(form).findByRole("alert")
  assert.equal(alert.textContent, "That account is offTurn the account on first")
  await waitFor(() => assert.equal(document.activeElement === alert, true))
  assert.equal(own(form).value, "")
  assert.deepEqual(toasts, [])
  assertKeptNowhere(page)
})

const WRONG = { type: "/problems/unauthenticated", title: "That is not the password", setting: "proof" }
const NEEDED = { type: "/problems/proof-needed", title: "This needs your password again", setting: "proof" }
for (const [status, refusal] of [
  [401, WRONG],
  [403, NEEDED],
] as const) {
  test(`a refusal of the password (${status}) shows under the field, and the session stays`, async () => {
    const user = userEvent.setup()
    playServer(() => problem(status, refusal))
    const page = open()
    const form = await openForm(user)
    await user.type(own(form), "not the right one{Enter}")
    const line = await within(form).findByText(refusal.title)
    assert.equal(own(form).getAttribute("aria-describedby")?.split(" ").includes(line.id), true)
    await waitFor(() => assert.equal(document.activeElement === own(form), true))
    assert.equal(session.get()?.identity.user, "ada")
    assertKeptNowhere(page)
  })
}

test("an account that is gone closes the form with a toast, and the lists read again", async () => {
  const user = userEvent.setup()
  const { calls } = playServer(() => problem(404, { type: "/problems/not-found", title: "No account" }))
  open()
  const form = await openForm(user)
  const reads = sent(calls, "GET", "/api/accounts").length
  await user.type(own(form), `${OWN_PASSWORD}{Enter}`)
  await closed()
  assert.deepEqual(toasts, [["info", words("accounts.gone")]])
  await waitFor(() => assert.equal(sent(calls, "GET", "/api/accounts").length, reads + 1))
  assert.equal([words("accounts.title"), ""].includes(document.activeElement?.textContent ?? "-"), true)
  assert.equal(document.activeElement === document.body, false)
})

const offline = (): Response => {
  throw new TypeError("Failed to fetch")
}
const LOOK =
  "The server can have made the token.Look in the list of tokens. If a new one is there, revoke it, because nobody can see its secret again. Then make a new one."
const BUSY = { type: "/problems/busy", title: "Busy", detail: "Try again in 1 second" }
for (const [name, answer, said] of [
  ["no answer", offline, LOOK],
  ["a late 503 with no words", () => new Response(null, { status: 503 }), LOOK],
  ["an answer that does not read", () => new Response("{", { headers: { "content-type": "application/json" } }), LOOK],
  ["a 503 with the words of the server", () => problem(503, BUSY), "BusyTry again in 1 second"],
] as const) {
  test(`${name} says what to do at the top of the form, and the lists read again`, async () => {
    const user = userEvent.setup()
    const { calls } = playServer(answer)
    const page = open()
    const form = await openForm(user)
    const reads = sent(calls, "GET", "/api/tokens").length
    await user.type(own(form), `${OWN_PASSWORD}{Enter}`)
    const alert = await within(form).findByRole("alert")
    assert.equal(alert.textContent, said)
    await waitFor(() => assert.equal(document.activeElement === alert, true))
    await waitFor(() => assert.equal(sent(calls, "GET", "/api/tokens").length, reads + 1))
    assert.deepEqual(toasts, [])
    assertKeptNowhere(page)
  })
}

const UNSEEN = "The server made the token tk_new, but its secret did not show. Revoke it, and make a new one."
for (const [name, late, said] of [
  ["a refusal", () => problem(503, BUSY), ["failed", "Busy", "Try again in 1 second"]],
  [
    "a late 503",
    () => new Response(null, { status: 503 }),
    ["failed", words("problem.tokenUnknown"), words("tokens.lookFirst")],
  ],
  ["a new token", made, ["info", UNSEEN]],
] as const) {
  test(`${name} that comes after the page is gone gets a toast, without the secret`, async () => {
    const user = userEvent.setup()
    let answer = () => {}
    const held = new Promise<Response>((resolve) => (answer = () => void Promise.resolve(late()).then(resolve)))
    const { calls } = playServer(() => held)
    const page = open()
    await user.type(own(await openForm(user)), `${OWN_PASSWORD}{Enter}`)
    await waitFor(() => assert.equal(sent(calls, "POST", PATH).length, 1))
    page.unmount()
    assert.deepEqual(toasts, [])
    answer()
    await waitFor(() => assert.deepEqual(toasts, [said]))
    assert.equal(JSON.stringify(toasts).includes(SECRET), false)
    assertKeptNowhere(page)
  })
}
