// The pages Accounts and Your account, rendered at their routes: AccountsPage of
// features/accounts/admin-page.tsx and YourAccount of your-account.tsx. They hold the words of
// each part that a user opens: the tables, the drawers of a new account, an edit and a password,
// the question of a removal and of a revoke, the history with its older pages, the tabs of Your
// account, the form of a new password, and a new token, and the words of the toast after each
// write and of an empty history. The token that the server shows once has a label on the screen,
// as each field has. The pure rules have their tests in view.test.ts and
// words.test.ts. Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeEach, test, vi } from "vitest"

import { AccountsPage } from "@/features/accounts/admin-page"
import { YourAccount } from "@/features/accounts/your-account"
import i18n from "@/i18n"
import type { AccountChangeRow, AccountRow } from "@/lib/api/accounts"
import type { TokenRow } from "@/lib/api/tokens"

import { json, problem } from "../../helpers.ts"
import { renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})

// The toasts that the page gives after a write, as their kind and their words.
const toasts: [string, string][] = []
vi.mock("@/lib/feedback/toast", async (original) => ({
  ...(await original<typeof import("@/lib/feedback/toast")>()),
  saved: (message: string) => toasts.push(["saved", message]),
  stopped: (message: string) => toasts.push(["stopped", message]),
}))
beforeEach(() => {
  toasts.length = 0
})

const AT = Date.UTC(2026, 10, 20, 12) / 1000

// The session of render-page.tsx is ada, with the id 1.
const ACCOUNTS: AccountRow[] = [
  { id: "1", name: "ada", role: "admin", can_log_in: true, created_at: AT, updated_at: AT },
  { id: "2", name: "grace", role: "operator", can_log_in: true, created_at: AT, updated_at: AT },
]
const TOKENS: TokenRow[] = [{ id: "tk_7f3a9c", account: "2", created_at: AT, label: "Backups" }]
const CHANGES: AccountChangeRow[] = [
  { seq: 5, at: AT, actor: "1", actor_name: "ada", action: "create", account: "2", name: "grace", detail: "operator" },
]

// The server of both pages. The history gives one page, then an empty page below it. A new token
// is the secret of the test. `writes` answers a write by its method and its path, such as
// "DELETE /api/accounts/2".
const SECRET = "tdr_secret_of_the_test"
type Writes = Record<string, () => Response>
function playServer({
  tokens = TOKENS,
  changes = CHANGES,
  writes = {},
}: { tokens?: TokenRow[]; changes?: AccountChangeRow[]; writes?: Writes } = {}) {
  return serve((request, path) => {
    const write = writes[`${request.method} ${path}`]
    if (write) return write()
    if (path === "/api/accounts" && request.method === "GET") return json(ACCOUNTS)
    if (path === "/api/tokens" && request.method === "GET") return json(tokens)
    if (path === "/api/tokens" && request.method === "POST") return json({ id: "tk_new", token: SECRET }, 201)
    if (path === "/api/accounts/history") {
      return json(new URL(request.url).searchParams.has("before") ? [] : changes)
    }
    return undefined
  })
}

// The texts that an element names in aria-describedby.
const descriptionOf = (element: HTMLElement) =>
  (element.getAttribute("aria-describedby") ?? "")
    .split(" ")
    .filter(Boolean)
    .map((id) => document.getElementById(id)?.textContent)

const headsOf = (table: HTMLElement) =>
  within(table)
    .getAllByRole("columnheader")
    .map((head) => head.textContent)

const openAccounts = () => renderPage(AccountsPage, { route: "settings/accounts", at: "/settings/accounts/" })

test("Accounts shows its title, its buttons, and the accounts, the tokens and the history with their columns", async () => {
  playServer()
  openAccounts()
  await screen.findByRole("heading", { level: 1, name: words("accounts.title") })
  for (const key of ["accounts.new", "accounts.readAgain"]) {
    assert.equal(screen.getByRole("button", { name: words(key) }).textContent, words(key))
  }
  const accounts = await screen.findByRole("table", { name: words("accounts.title") })
  assert.deepEqual(
    headsOf(accounts).slice(0, 5),
    ["accounts.name", "accounts.display", "accounts.role", "accounts.password", "accounts.changed"].map((key) =>
      words(key),
    ),
  )
  assert.equal(
    within(accounts).getByRole("link", { name: words("accounts.yourAccount") }).textContent,
    words("accounts.yourAccount"),
  )
  assert.equal(
    screen.getByRole("heading", { level: 2, name: words("tokens.title") }).textContent,
    words("tokens.title"),
  )
  const tokens = await screen.findByRole("table", { name: words("tokens.title") })
  assert.deepEqual(
    headsOf(tokens).slice(0, 4),
    ["tokens.token", "tokens.label", "tokens.account", "tokens.made"].map((key) => words(key)),
  )
  assert.equal(within(tokens).getByRole("button", { name: words("tokens.revoke") }).textContent, words("tokens.revoke"))
  assert.equal(
    screen.getByRole("heading", { level: 2, name: words("accounts.history") }).textContent,
    words("accounts.history"),
  )
  const history = await screen.findByRole("table", { name: words("accounts.history") })
  assert.deepEqual(
    headsOf(history),
    ["accounts.historyWhen", "accounts.historyWho", "accounts.historyWhat"].map((key) => words(key)),
  )
})

test("Accounts says that it has no token, and loads older changes until the end of the history", async () => {
  const user = userEvent.setup()
  playServer({ tokens: [] })
  openAccounts()
  assert.equal((await screen.findByText(words("tokens.empty"))).textContent, words("tokens.empty"))
  await user.click(await screen.findByRole("button", { name: words("accounts.historyOlder") }))
  assert.equal((await screen.findByText(words("accounts.historyOldest"))).tagName, "P")
})

test("New account opens a drawer with the fields of an account and Make account", async () => {
  const user = userEvent.setup()
  playServer()
  openAccounts()
  await screen.findByRole("table", { name: words("accounts.title") })
  await user.click(screen.getByRole("button", { name: words("accounts.new") }))
  const drawer = await screen.findByRole("dialog", { name: words("accounts.new") })
  assert.deepEqual(descriptionOf(within(drawer).getByLabelText(words("accounts.name"))), [words("accounts.nameHelp")])
  assert.deepEqual(descriptionOf(within(drawer).getByLabelText(words("accounts.display"))), [
    words("accounts.displayHelp"),
  ])
  for (const key of ["accounts.role", "accounts.newPassword", "accounts.passwordAgain"]) {
    assert.equal(within(drawer).getAllByLabelText(words(key)).length > 0, true, key)
  }
  assert.equal(
    within(drawer)
      .getByRole("button", { name: words("accounts.create") })
      .getAttribute("type"),
    "submit",
  )
})

// Opens the menu of the row of grace and picks an item.
async function pickOnGrace(user: ReturnType<typeof userEvent.setup>, item: string) {
  await user.click(await screen.findByRole("button", { name: words("accounts.actions", { name: "grace" }) }))
  await user.click(await screen.findByRole("menuitem", { name: words(item) }))
}

test("the menu of a row opens Edit, Set password and Remove with their words", async () => {
  const user = userEvent.setup()
  playServer()
  openAccounts()
  await pickOnGrace(user, "accounts.edit")
  const edit = await screen.findByRole("dialog", { name: words("accounts.edit") })
  assert.equal(
    within(edit).getByRole("button", { name: words("accounts.saveEdit") }).textContent,
    words("accounts.saveEdit"),
  )
  await user.keyboard("{Escape}")
  await pickOnGrace(user, "accounts.setPassword")
  const password = await screen.findByRole("dialog", { name: words("accounts.setPasswordOf", { name: "grace" }) })
  assert.deepEqual(descriptionOf(password), [words("accounts.sessionsEnd")])
  assert.equal(
    within(password)
      .getByRole("button", { name: words("accounts.setPassword") })
      .getAttribute("type"),
    "submit",
  )
  await user.keyboard("{Escape}")
  await pickOnGrace(user, "accounts.remove")
  const ask = await screen.findByRole("alertdialog", { name: words("accounts.removeTitle", { name: "grace" }) })
  assert.equal(
    within(ask).getByText(words("accounts.removeDescription")).textContent,
    words("accounts.removeDescription"),
  )
  assert.equal(within(ask).getAllByRole("button", { name: words("accounts.removeAction") }).length, 1)
})

test("Revoke asks about the token by its id", async () => {
  const user = userEvent.setup()
  playServer()
  openAccounts()
  await user.click(await screen.findByRole("button", { name: words("tokens.revoke") }))
  const ask = await screen.findByRole("alertdialog", { name: words("tokens.revokeTitle", { id: "tk_7f3a9c" }) })
  assert.equal(within(ask).getAllByRole("button", { name: words("tokens.revokeAction") }).length, 1)
})

const openYourAccount = () => renderPage(YourAccount, { route: "account", at: "/account/" })

test("Your account names the user and the role, and its tab Password holds the form of a new password", async () => {
  playServer()
  openYourAccount()
  await screen.findByRole("heading", { level: 1, name: words("yourAccount.title") })
  assert.equal(screen.getByText(words("yourAccount.who", { name: "ada", role: words("role.admin") })).tagName, "P")
  const tabs = screen.getByRole("tablist", { name: words("yourAccount.tabs") })
  assert.deepEqual(
    within(tabs)
      .getAllByRole("tab")
      .map((tab) => tab.textContent),
    [words("yourAccount.password"), words("yourAccount.tokensTab")],
  )
  const panel = screen.getByRole("tabpanel", { name: words("yourAccount.password") })
  for (const key of ["yourAccount.current", "yourAccount.again"]) {
    assert.equal(within(panel).getByLabelText(words(key)).getAttribute("type"), "password", key)
  }
  assert.deepEqual(descriptionOf(within(panel).getByLabelText(words("yourAccount.new"))), [
    words("yourAccount.newHelp"),
  ])
  assert.equal(
    within(panel)
      .getByRole("button", { name: words("yourAccount.change") })
      .getAttribute("type"),
    "submit",
  )
  assert.equal(within(panel).getByText(words("yourAccount.endsSessions")).tagName, "P")
})

test("a new token shows once in a field with the label Token on the screen, and Copy says Copied", async () => {
  const user = userEvent.setup()
  const writeText = vi.fn(async () => undefined)
  vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } })
  playServer({ tokens: [] })
  openYourAccount()
  await user.click(await screen.findByRole("tab", { name: words("yourAccount.tokensTab") }))
  assert.equal((await screen.findByText(words("yourAccount.noTokens"))).textContent, words("yourAccount.noTokens"))
  await user.click(screen.getByRole("button", { name: words("yourAccount.newToken") }))
  const drawer = await screen.findByRole("dialog", { name: words("yourAccount.newToken") })
  assert.deepEqual(descriptionOf(within(drawer).getByLabelText(words("yourAccount.tokenLabel"))), [
    words("yourAccount.tokenLabelHelp"),
  ])
  await user.click(within(drawer).getByRole("button", { name: words("yourAccount.makeToken") }))
  const token = await within(drawer).findByDisplayValue(SECRET)
  // The label is text on the screen that names the field, not a name for a screen reader alone.
  const labels = [...((token as HTMLInputElement).labels ?? [])]
  assert.deepEqual(
    labels.map((label) => label.textContent),
    [words("tokens.token")],
  )
  assert.equal(labels[0]?.classList.contains("sr-only"), false)
  assert.equal(token.hasAttribute("aria-label"), false)
  assert.deepEqual(descriptionOf(token), [words("yourAccount.tokenOnce")])
  await user.click(within(drawer).getByRole("button", { name: words("yourAccount.copy") }))
  assert.deepEqual(writeText.mock.calls, [[SECRET]])
  assert.equal(
    within(drawer).getByRole("button", { name: words("yourAccount.copied") }).textContent,
    words("yourAccount.copied"),
  )
})

// The answer of a write with no body.
const done = () => new Response(null, { status: 204 })
const LINUS: AccountRow = { id: "3", name: "linus", role: "viewer", can_log_in: true, created_at: AT, updated_at: AT }
const PASSWORD = "a long password of the test"

test("an empty history says that it has no change yet", async () => {
  playServer({ changes: [] })
  openAccounts()
  assert.equal((await screen.findByText(words("accounts.historyEmpty"))).textContent, words("accounts.historyEmpty"))
  assert.equal(screen.queryByRole("table", { name: words("accounts.history") }) === null, true)
})

// New account with a name and a password, then Make account.
async function makeLinus(writes: Writes) {
  const user = userEvent.setup()
  playServer({ writes })
  openAccounts()
  await screen.findByRole("table", { name: words("accounts.title") })
  await user.click(screen.getByRole("button", { name: words("accounts.new") }))
  const drawer = await screen.findByRole("dialog", { name: words("accounts.new") })
  await user.type(within(drawer).getByLabelText(words("accounts.name")), "linus")
  await user.type(within(drawer).getByLabelText(words("accounts.newPassword")), PASSWORD)
  await user.type(within(drawer).getByLabelText(words("accounts.passwordAgain")), PASSWORD)
  await user.click(within(drawer).getByRole("button", { name: words("accounts.create") }))
  await waitFor(() => assert.equal(toasts.length, 1))
}

test("Make account makes the account, sets its password, and says that it made the account", async () => {
  await makeLinus({ "POST /api/accounts": () => json(LINUS, 201), "PUT /api/accounts/3/password": done })
  assert.deepEqual(toasts, [["saved", words("accounts.created", { name: "linus" })]])
})

test("an account whose password the server refuses says that it exists with no password yet", async () => {
  const refused = () => problem(422, { type: "/problems/invalid", title: "The password is not valid", status: 422 })
  await makeLinus({ "POST /api/accounts": () => json(LINUS, 201), "PUT /api/accounts/3/password": refused })
  assert.deepEqual(toasts, [["stopped", words("accounts.noPassword", { name: "linus" })]])
})

test("Save of Edit changes the account and says so", async () => {
  const user = userEvent.setup()
  playServer({ writes: { "PATCH /api/accounts/2": () => json({ ...ACCOUNTS[1], display: "Grace Hopper" }) } })
  openAccounts()
  await pickOnGrace(user, "accounts.edit")
  const edit = await screen.findByRole("dialog", { name: words("accounts.edit") })
  await user.type(within(edit).getByLabelText(words("accounts.display")), "Grace Hopper")
  await user.click(within(edit).getByRole("button", { name: words("accounts.saveEdit") }))
  await waitFor(() => assert.deepEqual(toasts, [["saved", words("accounts.edited", { name: "grace" })]]))
})

test("Set password sets the password of the account and says so", async () => {
  const user = userEvent.setup()
  playServer({ writes: { "PUT /api/accounts/2/password": done } })
  openAccounts()
  await pickOnGrace(user, "accounts.setPassword")
  const drawer = await screen.findByRole("dialog", { name: words("accounts.setPasswordOf", { name: "grace" }) })
  await user.type(within(drawer).getByLabelText(words("accounts.newPassword")), PASSWORD)
  await user.type(within(drawer).getByLabelText(words("accounts.passwordAgain")), PASSWORD)
  await user.click(within(drawer).getByRole("button", { name: words("accounts.setPassword") }))
  await waitFor(() => assert.deepEqual(toasts, [["saved", words("accounts.passwordDone", { name: "grace" })]]))
})

test("Remove account removes the account and says so", async () => {
  const user = userEvent.setup()
  playServer({ writes: { "DELETE /api/accounts/2": done } })
  openAccounts()
  await pickOnGrace(user, "accounts.remove")
  const ask = await screen.findByRole("alertdialog", { name: words("accounts.removeTitle", { name: "grace" }) })
  await user.click(within(ask).getByRole("button", { name: words("accounts.removeAction") }))
  await waitFor(() => assert.deepEqual(toasts, [["saved", words("accounts.removed", { name: "grace" })]]))
})

test("Revoke token revokes the token and says so by its id", async () => {
  const user = userEvent.setup()
  playServer({ writes: { "DELETE /api/tokens/tk_7f3a9c": done } })
  openAccounts()
  await user.click(await screen.findByRole("button", { name: words("tokens.revoke") }))
  const ask = await screen.findByRole("alertdialog", { name: words("tokens.revokeTitle", { id: "tk_7f3a9c" }) })
  await user.click(within(ask).getByRole("button", { name: words("tokens.revokeAction") }))
  await waitFor(() => assert.deepEqual(toasts, [["saved", words("tokens.revoked", { id: "tk_7f3a9c" })]]))
})

test("Change password of Your account changes the password and says to log in with it", async () => {
  const user = userEvent.setup()
  playServer({ writes: { "PUT /api/accounts/1/password": done } })
  openYourAccount()
  const panel = await screen.findByRole("tabpanel", { name: words("yourAccount.password") })
  await user.type(within(panel).getByLabelText(words("yourAccount.current")), "the old password of ada")
  await user.type(within(panel).getByLabelText(words("yourAccount.new")), PASSWORD)
  await user.type(within(panel).getByLabelText(words("yourAccount.again")), PASSWORD)
  await user.click(within(panel).getByRole("button", { name: words("yourAccount.change") }))
  await waitFor(() => assert.deepEqual(toasts, [["saved", words("yourAccount.changed")]]))
})
