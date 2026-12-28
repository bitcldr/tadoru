// The pages Accounts and Your account, rendered at their routes: AccountsPage of
// features/accounts/admin-page.tsx and YourAccount of your-account.tsx. They hold the words of
// each part that a user opens: the tables, the drawers of a new account, an edit and a password,
// the question of a removal and of a revoke, the history with its older pages, the tabs of Your
// account, the form of a new password, and a new token, and the words of the toast after each
// write and of an empty history. The token that the server shows once has a label on the screen,
// as each field has. The pure rules have their tests in view.test.ts and
// words.test.ts. Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { MutationObserver } from "@tanstack/query-core"
import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeEach, onTestFinished, test, vi } from "vitest"

import { AccountsPage } from "@/features/accounts/admin-page"
import { YourAccount } from "@/features/accounts/your-account"
import i18n from "@/i18n"
import type { AccountChangeRow, AccountRow } from "@/lib/api/accounts"
import type { TokenRow } from "@/lib/api/tokens"

import * as session from "@/lib/session/store"

import { json, problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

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
// The password of ada that a change needs again.
const OWN_PASSWORD = "the password of ada for a proof"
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
    if (path === "/api/sessions") return json({ sessions: [] })
    if (path === "/api/account-groups") return json([])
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

const openAccounts = (tab = "") =>
  renderPage(AccountsPage, { route: "settings/accounts", at: `/settings/accounts/${tab && `?tab=${tab}`}` })

test("Accounts shows its title, its buttons, and a tab for the accounts, the groups, the tokens, the sessions and the history", async () => {
  const user = userEvent.setup()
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
  const tabs = within(screen.getByRole("tablist", { name: words("accounts.tabs") }))
  assert.deepEqual(
    tabs.getAllByRole("tab").map((tab) => tab.textContent),
    ["accounts.title", "groups.title", "tokens.title", "sessions.title", "accounts.history"].map((key) => words(key)),
  )
  await user.click(tabs.getByRole("tab", { name: words("tokens.title") }))
  const tokens = await screen.findByRole("table", { name: words("tokens.title") })
  assert.deepEqual(
    headsOf(tokens).slice(0, 4),
    ["tokens.token", "tokens.label", "tokens.account", "tokens.made"].map((key) => words(key)),
  )
  assert.equal(within(tokens).getByRole("button", { name: words("tokens.revoke") }).textContent, words("tokens.revoke"))
  await user.click(tabs.getByRole("tab", { name: words("accounts.history") }))
  const history = await screen.findByRole("table", { name: words("accounts.history") })
  assert.deepEqual(
    headsOf(history),
    ["accounts.historyWhen", "accounts.historyWho", "accounts.historyWhat"].map((key) => words(key)),
  )
})

test("Accounts says that it has no token, and loads older changes until the end of the history", async () => {
  const user = userEvent.setup()
  playServer({ tokens: [] })
  openAccounts("tokens")
  assert.equal((await screen.findByText(words("tokens.empty"))).textContent, words("tokens.empty"))
  await user.click(screen.getByRole("tab", { name: words("accounts.history") }))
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
  const own = within(drawer).getByLabelText(words("accounts.ownPassword"))
  assert.equal(own.getAttribute("type"), "password")
  assert.equal(own.getAttribute("autocomplete"), "current-password")
  assert.deepEqual(descriptionOf(own), [words("accounts.ownPasswordNewHelp")])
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

type User = ReturnType<typeof userEvent.setup>

// Opens the menu of the row of grace and picks an item.
async function pickOnGrace(user: User, item: string) {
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
  openAccounts("tokens")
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
    [words("yourAccount.password"), words("yourAccount.tokensTab"), words("sessions.title")],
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
  const password = within(drawer).getByLabelText(words("accounts.ownPassword"))
  assert.equal(password.getAttribute("type"), "password")
  assert.equal(password.getAttribute("autocomplete"), "current-password")
  assert.deepEqual(descriptionOf(password), [words("yourAccount.tokenPasswordHelp")])
  await user.type(password, OWN_PASSWORD)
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
// The answer of a new password, with the count of the API tokens that it ended.
const passwordSet = (tokensEnded: number) => () => json({ tokens_ended: tokensEnded })
const LINUS: AccountRow = { id: "3", name: "linus", role: "viewer", can_log_in: true, created_at: AT, updated_at: AT }
const PASSWORD = "a long password of the test"

test("an empty history says that it has no change yet", async () => {
  playServer({ changes: [] })
  openAccounts("history")
  assert.equal((await screen.findByText(words("accounts.historyEmpty"))).textContent, words("accounts.historyEmpty"))
  assert.equal(screen.queryByRole("table", { name: words("accounts.history") }) === null, true)
})

type Drawer = { drawer: HTMLElement; own: () => HTMLInputElement; send: () => Promise<void> }

// The field "Your password" of a drawer, and a click on its button.
const partsOf = (user: User, drawer: HTMLElement, button: string): Drawer => ({
  drawer,
  own: () => within(drawer).getByLabelText(words("accounts.ownPassword")) as HTMLInputElement,
  send: () => user.click(within(drawer).getByRole("button", { name: words(button) })),
})

async function fillPasswords(user: User, drawer: HTMLElement) {
  await user.type(within(drawer).getByLabelText(words("accounts.newPassword")), PASSWORD)
  await user.type(within(drawer).getByLabelText(words("accounts.passwordAgain")), PASSWORD)
}

// New account for linus with a password, and with no password of the user yet.
async function openNew(user: User) {
  await user.click(await screen.findByRole("button", { name: words("accounts.new") }))
  const drawer = await screen.findByRole("dialog", { name: words("accounts.new") })
  await user.type(within(drawer).getByLabelText(words("accounts.name")), "linus")
  await fillPasswords(user, drawer)
  return partsOf(user, drawer, "accounts.create")
}

// Set password of grace, with no password of the user yet.
async function openPassword(user: User) {
  await pickOnGrace(user, "accounts.setPassword")
  const drawer = await screen.findByRole("dialog", { name: words("accounts.setPasswordOf", { name: "grace" }) })
  await fillPasswords(user, drawer)
  return partsOf(user, drawer, "accounts.setPassword")
}

async function pickRole(user: User, drawer: HTMLElement, role: string) {
  await user.click(within(drawer).getByRole("combobox", { name: words("accounts.role") }))
  await user.click(await screen.findByRole("option", { name: words(`role.${role}`) }))
}

async function openEdit(user: User) {
  await pickOnGrace(user, "accounts.edit")
  return partsOf(user, await screen.findByRole("dialog", { name: words("accounts.edit") }), "accounts.saveEdit")
}

// Edit of grace with the role Administrator.
async function openPromote(user: User) {
  const parts = await openEdit(user)
  await pickRole(user, parts.drawer, "admin")
  return parts
}

const NEW = "POST /api/accounts"
const EDIT = "PATCH /api/accounts/2"
const SET = "PUT /api/accounts/2/password"
const PROOF = { password: OWN_PASSWORD }

const bodiesOf = (calls: Parameters<typeof callsTo>[0], write: string) => {
  const [method = "", path = ""] = write.split(" ")
  return callsTo(calls, method, path).map((call) => JSON.parse(String(call.init.body)) as unknown)
}

// Each form with the password of the user: how it opens, its write, the body with the proof, and the
// answer and the words of a success.
const FORMS: [string, (user: User) => Promise<Drawer>, string, object, () => Response, [string, object]][] = [
  [
    "New account",
    openNew,
    NEW,
    { name: "linus", role: "viewer", password: PASSWORD, proof: PROOF },
    () => json(LINUS, 201),
    ["accounts.created", { name: "linus" }],
  ],
  [
    "Set password",
    openPassword,
    SET,
    { password: PASSWORD, proof: PROOF },
    passwordSet(2),
    ["accounts.passwordDoneTokens", { name: "grace", count: 2 }],
  ],
  [
    "Edit to Administrator",
    openPromote,
    EDIT,
    { role: "admin", proof: PROOF },
    () => json({ ...ACCOUNTS[1], role: "admin" }),
    ["accounts.edited", { name: "grace" }],
  ],
]

// The answers that refuse the password of the user: their words show under the field.
const UNDER_FIELD: [string, number, { type: string; title: string; setting: string }][] = [
  [
    "a wrong password",
    401,
    { type: "/problems/unauthenticated", title: "That is not the password of your account", setting: "proof" },
  ],
  [
    "a missing proof",
    403,
    { type: "/problems/proof-needed", title: "This needs your password again", setting: "proof" },
  ],
]

// A 401 that names no setting: the account, its role or the session changed during the request. It ends
// the session, and the frame of the console then opens the login page.
const CHANGED = { type: "/problems/unauthenticated", title: "Your account changed" }
const ended = () => assert.deepEqual(session.state(), { kind: "none", reason: "expired" })

// Every other answer shows at the top of the form.
const AT_TOP: [string, number, { type: string; title: string; setting?: string }][] = [
  ["a proof that the caller cannot give", 403, { type: "/problems/proof-needed", title: "Not with a token" }],
  ["too many attempts", 429, { type: "/problems/too-many-attempts", title: "Too many attempts" }],
  ["a busy server", 503, { type: "/problems/busy", title: "The server is busy" }],
  ["a weak password", 422, { type: "/problems/weak-password", title: "That password is too short" }],
]

for (const [form, open, write, body, success, [key, values]] of FORMS) {
  test(`${form} sends one request with the proof, and keeps no password after it`, async () => {
    const user = userEvent.setup()
    const { calls } = playServer({ writes: { [write]: success } })
    const page = openAccounts()
    const { drawer, own, send } = await open(user)
    await user.type(own(), OWN_PASSWORD)
    await send()
    await waitFor(() => assert.deepEqual(toasts, [["saved", words(key, { ...values })]]))
    assert.deepEqual(bodiesOf(calls, write), [body])
    assert.equal(calls.filter((call) => call.init.method !== "GET").length, 1)
    await waitFor(() => assert.equal(drawer.isConnected, false))
    assertNoPassword(page)
  })

  test(`${form} sends nothing while Your password is empty`, async () => {
    const user = userEvent.setup()
    const { calls } = playServer({ writes: { [write]: success } })
    openAccounts()
    const { own, send } = await open(user)
    await send()
    assert.equal(own().validity.valueMissing, true)
    assert.deepEqual(bodiesOf(calls, write), [])
  })

  for (const [what, status, refusal] of UNDER_FIELD) {
    test(`${form} shows ${what} under Your password, keeps the session, and sends again`, async () => {
      const user = userEvent.setup()
      const answers = [() => problem(status, refusal), success]
      const { calls } = playServer({ writes: { [write]: () => (answers.shift() ?? success)() } })
      const page = openAccounts()
      const { drawer, own, send } = await open(user)
      // From here, because the list of the roles scrolls to its own choice.
      const scrolls = vi.spyOn(Element.prototype, "scrollIntoView")
      onTestFinished(() => scrolls.mockRestore())
      await user.type(own(), "not the right one")
      await send()
      await within(drawer).findByText(refusal.title)
      assert.equal(descriptionOf(own())[1], refusal.title)
      assert.equal(own().getAttribute("aria-invalid"), "true")
      assert.equal(own().value, "")
      await waitFor(() => assert.equal(document.activeElement === own(), true))
      // The field scrolls with its words, which are a new line under the input.
      const [scrolled] = scrolls.mock.contexts as Element[]
      assert.equal(scrolled?.contains(own()) && scrolled.textContent?.includes(refusal.title), true)
      assert.deepEqual(scrolls.mock.calls, [[{ block: "nearest" }]])
      assert.equal(within(drawer).getAllByRole("alert").length, 1)
      assert.equal(session.get()?.identity.user, "ada")
      assertNoPassword(page)
      await user.type(own(), OWN_PASSWORD)
      await send()
      await waitFor(() => assert.equal(toasts.length, 1))
      assert.deepEqual(bodiesOf(calls, write)[1], body)
    })
  }

  test(`${form} ends the session after a 401 that names no setting`, async () => {
    const user = userEvent.setup()
    playServer({ writes: { [write]: () => problem(401, CHANGED) } })
    const page = openAccounts()
    const { own, send } = await open(user)
    await user.type(own(), OWN_PASSWORD)
    await send()
    await waitFor(ended)
    assert.deepEqual(toasts, [])
    assertNoPassword(page)
  })

  for (const [what, status, refusal] of AT_TOP) {
    test(`${form} shows ${what} (${status}) at the top of the form`, async () => {
      const user = userEvent.setup()
      playServer({ writes: { [write]: () => problem(status, refusal) } })
      const page = openAccounts()
      const { drawer, own, send } = await open(user)
      await user.type(own(), OWN_PASSWORD)
      await send()
      await within(drawer).findByText(refusal.title)
      assert.equal(descriptionOf(own()).length, 1)
      assert.equal(own().getAttribute("aria-invalid"), null)
      assert.equal(own().value, "")
      assert.deepEqual(toasts, [])
      assertNoPassword(page)
    })
  }
}

test("Edit shows Your password only while the role becomes Administrator, and drops what it held", async () => {
  const user = userEvent.setup()
  const { calls } = playServer({ writes: { [EDIT]: () => json({ ...ACCOUNTS[1], role: "viewer" }) } })
  openAccounts()
  const { drawer, own, send } = await openEdit(user)
  const shown = () => within(drawer).queryAllByLabelText(words("accounts.ownPassword")).length
  assert.equal(shown(), 0)
  await pickRole(user, drawer, "admin")
  assert.deepEqual(descriptionOf(own()), [words("accounts.ownPasswordHelp")])
  await user.type(own(), OWN_PASSWORD)
  await pickRole(user, drawer, "viewer")
  assert.equal(shown(), 0)
  await send()
  await waitFor(() => assert.equal(toasts.length, 1))
  assert.deepEqual(bodiesOf(calls, EDIT), [{ role: "viewer" }])
})

test("Edit shows Your password where a later server asks for it and the form did not", async () => {
  const user = userEvent.setup()
  const needed = { type: "/problems/proof-needed", title: "This needs your password again", setting: "proof" }
  const answers = [() => problem(403, needed), () => json({ ...ACCOUNTS[1], display: "Grace" })]
  const { calls } = playServer({ writes: { [EDIT]: () => (answers.shift() ?? done)() } })
  openAccounts()
  const { drawer, own, send } = await openEdit(user)
  await user.type(within(drawer).getByLabelText(words("accounts.display")), "Grace")
  await send()
  await within(drawer).findByText(needed.title)
  await waitFor(() => assert.equal(document.activeElement === own(), true))
  await user.type(own(), OWN_PASSWORD)
  await send()
  await waitFor(() => assert.equal(toasts.length, 1))
  assert.deepEqual(bodiesOf(calls, EDIT), [{ display: "Grace" }, { display: "Grace", proof: PROOF }])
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

test("Remove account removes the account and says so", async () => {
  const user = userEvent.setup()
  playServer({ writes: { "DELETE /api/accounts/2": done } })
  openAccounts()
  await pickOnGrace(user, "accounts.remove")
  const ask = await screen.findByRole("alertdialog", { name: words("accounts.removeTitle", { name: "grace" }) })
  await user.click(within(ask).getByRole("button", { name: words("accounts.removeAction") }))
  await waitFor(() => assert.deepEqual(toasts, [["saved", words("accounts.removed", { name: "grace" })]]))
  await waitFor(() =>
    assert.equal(document.activeElement?.textContent, words("accounts.title"), "the focus has no place"),
  )
})

test("Revoke token revokes the token and says so by its id", async () => {
  const user = userEvent.setup()
  playServer({ writes: { "DELETE /api/tokens/tk_7f3a9c": done } })
  openAccounts("tokens")
  await user.click(await screen.findByRole("button", { name: words("tokens.revoke") }))
  const ask = await screen.findByRole("alertdialog", { name: words("tokens.revokeTitle", { id: "tk_7f3a9c" }) })
  await user.click(within(ask).getByRole("button", { name: words("tokens.revokeAction") }))
  await waitFor(() => assert.deepEqual(toasts, [["saved", words("tokens.revoked", { id: "tk_7f3a9c" })]]))
  await waitFor(() =>
    assert.equal(document.activeElement?.textContent, words("tokens.title"), "the focus has no place"),
  )
})

test("a refused removal and a refused revoke give the focus back to their button", async () => {
  const user = userEvent.setup()
  const refused = () => problem(409, { type: "/problems/last-admin", title: "No" })
  playServer({ writes: { "DELETE /api/accounts/2": refused, "DELETE /api/tokens/tk_7f3a9c": refused } })
  openAccounts()
  await pickOnGrace(user, "accounts.remove")
  await user.click(await screen.findByRole("button", { name: words("accounts.removeAction") }))
  await waitFor(() =>
    assert.equal(document.activeElement?.getAttribute("aria-label"), words("accounts.actions", { name: "grace" })),
  )
  await user.click(screen.getByRole("tab", { name: words("tokens.title") }))
  await user.click(await screen.findByRole("button", { name: words("tokens.revoke") }))
  await user.click(await screen.findByRole("button", { name: words("tokens.revokeAction") }))
  await waitFor(() => assert.equal(document.activeElement?.textContent, words("tokens.revoke")))
})

test("Change password of Your account changes the password, says how many tokens ended, and says to log in with it", async () => {
  const user = userEvent.setup()
  playServer({ writes: { "PUT /api/accounts/1/password": passwordSet(1) } })
  openYourAccount()
  const panel = await screen.findByRole("tabpanel", { name: words("yourAccount.password") })
  await user.type(within(panel).getByLabelText(words("yourAccount.current")), "the old password of ada")
  await user.type(within(panel).getByLabelText(words("yourAccount.new")), PASSWORD)
  await user.type(within(panel).getByLabelText(words("yourAccount.again")), PASSWORD)
  await user.click(within(panel).getByRole("button", { name: words("yourAccount.change") }))
  await waitFor(() => assert.deepEqual(toasts, [["saved", words("yourAccount.changedTokens", { count: 1 })]]))
  assert.equal(toasts[0]?.[1], "Password changed, and your token ended. Log in with your new password.")
})

test("Change password of Your account with no token to end says to log in with the new password", async () => {
  const user = userEvent.setup()
  playServer({ writes: { "PUT /api/accounts/1/password": passwordSet(0) } })
  openYourAccount()
  const panel = await screen.findByRole("tabpanel", { name: words("yourAccount.password") })
  await user.type(within(panel).getByLabelText(words("yourAccount.current")), "the old password of ada")
  await user.type(within(panel).getByLabelText(words("yourAccount.new")), PASSWORD)
  await user.type(within(panel).getByLabelText(words("yourAccount.again")), PASSWORD)
  await user.click(within(panel).getByRole("button", { name: words("yourAccount.change") }))
  await waitFor(() => assert.deepEqual(toasts, [["saved", words("yourAccount.changed")]]))
})

// "New token" on the tab Tokens of Your account, with the password of the user typed in.
async function makeToken(answer: () => Response) {
  const user = userEvent.setup()
  const { calls } = playServer({ tokens: [], writes: { "POST /api/tokens": answer } })
  const page = openYourAccount()
  await user.click(await screen.findByRole("tab", { name: words("yourAccount.tokensTab") }))
  await user.click(await screen.findByRole("button", { name: words("yourAccount.newToken") }))
  const drawer = await screen.findByRole("dialog", { name: words("yourAccount.newToken") })
  const password = within(drawer).getByLabelText(words("accounts.ownPassword")) as HTMLInputElement
  await user.type(within(drawer).getByLabelText(words("yourAccount.tokenLabel")), "a dashboard")
  await user.type(password, OWN_PASSWORD)
  await user.click(within(drawer).getByRole("button", { name: words("yourAccount.makeToken") }))
  return { calls, drawer, password, page }
}

// Whatever holds the state of the page after a send: the cache of queries, the cache of
// changes, web storage and the address. None of them keeps the password.
function assertNoPassword(page: ReturnType<typeof openYourAccount>) {
  const client = page.queryClient
  const held = [
    JSON.stringify(
      client
        .getQueryCache()
        .getAll()
        .map((query) => query.state),
    ),
    JSON.stringify(
      client
        .getMutationCache()
        .getAll()
        .map((mutation) => mutation.state),
    ),
    JSON.stringify({ ...localStorage }),
    JSON.stringify({ ...sessionStorage }),
    page.router.state.location.href,
  ]
  for (const text of held)
    for (const secret of [OWN_PASSWORD, PASSWORD]) assert.equal(text.includes(secret), false, text)
  assert.equal(client.getMutationCache().getAll().length, 0)
}

const WRONG = {
  type: "/problems/unauthenticated",
  title: "That is not the password of your account",
  detail: "a new token needs the current password of the account that it acts as",
  setting: "proof",
}

test("a new token sends the label and the password, and keeps the password nowhere after the answer", async () => {
  const { calls, password, page } = await makeToken(() => json({ id: "tk_new", token: SECRET }, 201))
  await screen.findByDisplayValue(SECRET)
  const sent = callsTo(calls, "POST", "/api/tokens")
  assert.equal(sent.length, 1)
  assert.deepEqual(JSON.parse(String(sent[0]?.init.body)), { label: "a dashboard", proof: PROOF })
  assert.equal(password.isConnected, false)
  assertNoPassword(page)
})

test("a wrong password for a new token shows under Your password, keeps the session, and clears the field", async () => {
  const { drawer, password, page } = await makeToken(() => problem(401, WRONG))
  const error = await within(drawer).findByText(WRONG.title)
  assert.deepEqual(descriptionOf(password), [words("yourAccount.tokenPasswordHelp"), WRONG.title])
  assert.equal(error.id, password.getAttribute("aria-describedby")?.split(" ")[1])
  assert.equal(password.getAttribute("aria-invalid"), "true")
  await waitFor(() => assert.equal(document.activeElement === password, true))
  assert.equal(password.value, "")
  // The session of the console stays, and the drawer stays open on the form, with no lines of a
  // refusal at its top: the one alert is the words under the field.
  assert.equal(session.get()?.identity.user, "ada")
  assert.deepEqual(
    within(drawer)
      .getAllByRole("alert")
      .map((alert) => alert.textContent),
    [WRONG.title],
  )
  assertNoPassword(page)
})

test("a refused new token leaves no password in the variables of its change", async () => {
  // The change of the form, as the page made it: its observer is the one whose mutate ran.
  const mutate = vi.spyOn(MutationObserver.prototype, "mutate")
  const { drawer } = await makeToken(() => problem(401, WRONG))
  await within(drawer).findByText(WRONG.title)
  const observer = mutate.mock.contexts[0] as MutationObserver<unknown, unknown, unknown>
  assert.equal(mutate.mock.calls.length, 1)
  assert.equal(observer.getCurrentResult().variables, undefined)
  assert.equal(observer.getCurrentResult().status, "idle")
  mutate.mockRestore()
})

test("a new token with no password that the server refuses shows its words under Your password", async () => {
  const needed = {
    type: "/problems/proof-needed",
    title: "This needs your password again",
    setting: "proof",
  }
  const { drawer, password } = await makeToken(() => problem(403, needed))
  await within(drawer).findByText(needed.title)
  assert.deepEqual(descriptionOf(password), [words("yourAccount.tokenPasswordHelp"), needed.title])
  assert.equal(password.value, "")
  assert.equal(session.get()?.identity.user, "ada")
})

test("a new token ends the session after a 401 that names no setting", async () => {
  const { page } = await makeToken(() => problem(401, CHANGED))
  await waitFor(ended)
  assertNoPassword(page)
})

const LONG = { type: "/problems/invalid-label", title: "That label is too long", detail: "at most 200" }
for (const [what, status, refusal] of [["a long label", 422, LONG] as const, ...AT_TOP]) {
  test(`a new token shows ${what} (${status}) at the top of the form`, async () => {
    const { drawer, password, page } = await makeToken(() => problem(status, refusal))
    await within(drawer).findByText(refusal.title)
    assert.deepEqual(descriptionOf(password), [words("yourAccount.tokenPasswordHelp")])
    assert.equal(password.getAttribute("aria-invalid"), null)
    assert.equal(password.value, "")
    assertNoPassword(page)
  })
}
