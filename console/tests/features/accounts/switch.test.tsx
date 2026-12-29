// "Turn off" and "Turn on" on the Accounts page, rendered at its route: the badge, the two questions, the
// form with the password of the user, each refusal at its place, and the place of the focus. Each assert
// compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeEach, test, vi } from "vitest"

import { Accounts } from "@/features/accounts/page"
import i18n from "@/i18n"
import type { AccountGroup } from "@/lib/api/account-groups"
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
const OWN_PASSWORD = "the password of ada for a proof"
const PATH = "/api/accounts/2"

// The session of render-page.tsx is ada, with the id 1.
const ADA: AccountRow = { id: "1", name: "ada", role: "admin", can_log_in: true, created_at: AT, updated_at: AT }
const GRACE: AccountRow = { ...ADA, id: "2", name: "grace", role: "operator" }
const OFF: AccountRow = { ...GRACE, disabled_at: AT }
const ADMINS: AccountGroup = {
  id: "g1",
  name: "admins",
  role: "admin",
  members: [{ id: "2", name: "grace" }],
  rights: { sections: [], zones: [] },
  tag: '"t1"',
  created_at: AT,
  updated_at: AT,
}

type Refusal = { type: string; title: string; detail?: string; setting?: string }

// A server that turns grace off and on, and gives each answer of `first` before it does so.
function playServer(
  grace: AccountRow,
  {
    groups = [] as AccountGroup[],
    first = [] as (() => Response | Promise<Response>)[],
    on = { tokens_again: 1 } as { tokens_again: number; tokens_resting?: number },
  } = {},
) {
  let row = grace
  return serve((request, path) => {
    if (path === PATH && request.method === "PATCH") {
      const early = first.shift()
      if (early) return early()
      row = row.disabled_at === undefined ? { ...row, disabled_at: AT } : { ...row, disabled_at: undefined }
      return json({ ...row, ...(row.disabled_at === undefined ? on : { sessions_ended: 2 }) })
    }
    if (path === "/api/accounts") return json([ADA, row])
    if (path === "/api/account-groups") return json(groups)
    if (path === "/api/sessions") return json({ sessions: [] })
    if (path === "/api/tokens" || path === "/api/accounts/history") return json([])
    return undefined
  })
}

const open = () => renderPage(Accounts, { route: "settings/accounts", at: "/settings/accounts/" })
type User = ReturnType<typeof userEvent.setup>

async function pick(user: User, item: string) {
  const menu = await screen.findByRole<HTMLButtonElement>("button", {
    name: words("accounts.actions", { name: "grace" }),
  })
  await waitFor(() => assert.equal(menu.disabled, false))
  await user.click(menu)
  await user.click(await screen.findByRole("menuitem", { name: words(item) }))
}
const title = (key: string) => ({ name: words(`accounts.${key}Title`, { name: "grace" }) })
const FORM = { name: words("accounts.turnOnForm", { name: "grace" }) }
const press = (user: User, box: HTMLElement, key: string) =>
  user.click(within(box).getByRole("button", { name: words(key) }))
const own = (form: HTMLElement) => within(form).getByLabelText<HTMLInputElement>(words("accounts.ownPassword"))
const bodies = (calls: Parameters<typeof callsTo>[0]) =>
  callsTo(calls, "PATCH", PATH).map((call) => JSON.parse(String(call.init.body)) as unknown)
const lists = (calls: Parameters<typeof callsTo>[0]) => callsTo(calls, "GET", "/api/accounts").length
const badges = () => screen.queryAllByText(words("accounts.off")).length
const closed = (role: string) => waitFor(() => assert.equal(screen.queryByRole(role) === null, true))
const focusOnTab = () => waitFor(() => assert.equal(document.activeElement?.textContent, words("accounts.title")))
const focusOnMenu = () =>
  waitFor(() =>
    assert.equal(document.activeElement?.getAttribute("aria-label"), words("accounts.actions", { name: "grace" })),
  )

// The caches, web storage and the address hold no password.
function assertNoPassword(page: ReturnType<typeof open>) {
  const queries = page.queryClient.getQueryCache().getAll()
  const held = JSON.stringify([
    queries.map((query) => query.state),
    { ...localStorage },
    { ...sessionStorage },
    page.router.state.location.href,
  ])
  assert.equal(held.includes(OWN_PASSWORD), false)
  assert.equal(page.queryClient.getMutationCache().getAll().length, 0)
}

test("Turn off asks first, counts the ended sessions, and the row gets the badge Off", async () => {
  const user = userEvent.setup()
  const { calls } = playServer(GRACE)
  open()
  await pick(user, "accounts.turnOff")
  assert.equal(badges(), 0)
  const question = await screen.findByRole("alertdialog", title("turnOff"))
  assert.equal(question.textContent?.includes(words("accounts.turnOffDescription")), true)
  assert.deepEqual(bodies(calls), [])
  await press(user, question, "accounts.turnOff")
  await waitFor(() => assert.equal(badges(), 1))
  assert.deepEqual(bodies(calls), [{ disabled: true }])
  assert.deepEqual(toasts, [["saved", words("accounts.turnedOffSessions", { name: "grace", count: 2 })]])
  await focusOnTab()
})

test("Cancel of either question sends nothing and gives the focus back to the menu", async () => {
  for (const [row, key] of [
    [GRACE, "turnOff"],
    [OFF, "turnOn"],
  ] as const) {
    const user = userEvent.setup()
    const { calls } = playServer(row)
    const page = open()
    await pick(user, `accounts.${key}`)
    await press(user, await screen.findByRole("alertdialog", title(key)), "feedback.cancel")
    await focusOnMenu()
    assert.deepEqual(bodies(calls), [])
    page.unmount()
  }
})

test("the own account has no menu, so nobody turns it off here", async () => {
  playServer(GRACE)
  open()
  await screen.findByRole("button", { name: words("accounts.actions", { name: "grace" }) })
  assert.equal(screen.queryAllByRole("button", { name: words("accounts.actions", { name: "ada" }) }).length, 0)
})

const LAST: Refusal = {
  type: "/problems/last-administrator",
  title: "That is the last administrator who can log in",
  detail: "Give somebody else that role and a password first",
}
const BUSY: Refusal = { type: "/problems/accounts-busy", title: "The accounts are busy" }
const NEEDED: Refusal = { type: "/problems/proof-needed", title: "This needs your password again", setting: "proof" }
const WRONG: Refusal = { type: "/problems/unauthenticated", title: "That is not the password", setting: "proof" }
const TOKEN: Refusal = { type: "/problems/proof-needed", title: "This needs a person who is logged in" }
const IN_QUESTION: [string, AccountRow, "turnOff" | "turnOn", number, Refusal][] = [
  ["the last administrator", { ...GRACE, role: "admin" }, "turnOff", 409, LAST],
  ["a busy server", GRACE, "turnOff", 503, BUSY],
  ["too many attempts", OFF, "turnOn", 429, { type: "/problems/too-many-attempts", title: "Wait" }],
  ["a proof that the caller cannot give", OFF, "turnOn", 403, TOKEN],
]
for (const [name, row, key, status, refusal] of IN_QUESTION) {
  test(`${key}: ${name} (${status}) shows in the question, which stays open with the focus on Cancel`, async () => {
    const user = userEvent.setup()
    const { calls } = playServer(row, { first: [() => problem(status, refusal)] })
    open()
    await pick(user, `accounts.${key}`)
    const question = await screen.findByRole("alertdialog", title(key))
    const reads = lists(calls)
    await press(user, question, `accounts.${key}`)
    const alert = await within(question).findByRole("alert")
    assert.equal(alert.textContent, `${refusal.title}${refusal.detail ?? ""}`)
    await waitFor(() => assert.equal(document.activeElement?.textContent, words("feedback.cancel")))
    assert.equal(question.isConnected, true)
    assert.deepEqual(toasts, [])
    assert.equal(lists(calls), reads)
    await press(user, question, "feedback.cancel")
    await focusOnMenu()
    // The next question starts without the old refusal.
    await pick(user, `accounts.${key}`)
    assert.equal(within(await screen.findByRole("alertdialog", title(key))).queryAllByRole("alert").length, 0)
  })
}

const gone = () => problem(404, { type: "/problems/not-found", title: "No account" })

test("an account that is gone gives a toast and a new read, for both questions", async () => {
  for (const [row, key] of [
    [GRACE, "turnOff"],
    [OFF, "turnOn"],
  ] as const) {
    toasts.length = 0
    const user = userEvent.setup()
    const { calls } = playServer(row, { first: [gone] })
    const page = open()
    await pick(user, `accounts.${key}`)
    const reads = lists(calls)
    await press(user, await screen.findByRole("alertdialog", title(key)), `accounts.${key}`)
    await closed("alertdialog")
    assert.deepEqual(toasts, [["info", words("accounts.gone")]])
    await waitFor(() => assert.equal(lists(calls), reads + 1))
    await focusOnTab()
    page.unmount()
  }
})

const offline = (): Response => {
  throw new TypeError("Failed to fetch")
}

test("a switch with no answer says so, closes the question and reads the lists again", async () => {
  const user = userEvent.setup()
  const { calls } = playServer(GRACE, { first: [offline] })
  open()
  await pick(user, "accounts.turnOff")
  const reads = lists(calls)
  await press(user, await screen.findByRole("alertdialog", title("turnOff")), "accounts.turnOff")
  await closed("alertdialog")
  assert.deepEqual(
    toasts.map(([kind]) => kind),
    ["failed"],
  )
  await waitFor(() => assert.equal(lists(calls), reads + 1))
  await focusOnTab()
})

test("the form with no answer says so, closes, and gives the focus to the tab", async () => {
  const user = userEvent.setup()
  const { calls } = playServer({ ...OFF, role: "admin" }, { first: [offline] })
  const page = open()
  await pick(user, "accounts.turnOn")
  const reads = lists(calls)
  await user.type(own(await screen.findByRole("dialog", FORM)), `${OWN_PASSWORD}{Enter}`)
  await closed("dialog")
  assert.deepEqual(
    toasts.map(([kind]) => kind),
    ["failed"],
  )
  await waitFor(() => assert.equal(lists(calls), reads + 1))
  await focusOnTab()
  assertNoPassword(page)
})

const LATE: [string, AccountRow, "turnOff" | "turnOn", number, Refusal][] = [
  ["the question", GRACE, "turnOff", 503, BUSY],
  ["the question that needs a password", OFF, "turnOn", 403, NEEDED],
  ["the form", { ...OFF, role: "admin" }, "turnOn", 503, BUSY],
  ["the form with a wrong password", { ...OFF, role: "admin" }, "turnOn", 401, WRONG],
]
for (const [name, row, key, status, refusal] of LATE) {
  test(`a refusal (${status}) of ${name} gets a toast where the page went before it came`, async () => {
    const user = userEvent.setup()
    let answer = () => {}
    const held = new Promise<Response>((resolve) => (answer = () => resolve(problem(status, refusal))))
    const { calls } = playServer(row, { first: [() => held] })
    const page = open()
    await pick(user, `accounts.${key}`)
    if (row.role === "admin") await user.type(own(await screen.findByRole("dialog", FORM)), `${OWN_PASSWORD}{Enter}`)
    else await press(user, await screen.findByRole("alertdialog", title(key)), `accounts.${key}`)
    await waitFor(() => assert.equal(bodies(calls).length, 1))
    page.unmount()
    assert.deepEqual(toasts, [])
    answer()
    await waitFor(() => assert.deepEqual(toasts, [["failed", refusal.title]]))
  })
}

test("Turn on of an operator asks, sends no proof, and says that its token works again", async () => {
  const user = userEvent.setup()
  const { calls } = playServer(OFF)
  open()
  await waitFor(() => assert.equal(badges(), 1))
  await pick(user, "accounts.turnOn")
  const question = await screen.findByRole("alertdialog", title("turnOn"))
  assert.equal(question.textContent?.includes(words("accounts.turnOnDescription")), true)
  await press(user, question, "accounts.turnOn")
  await waitFor(() => assert.equal(badges(), 0))
  assert.deepEqual(bodies(calls), [{ disabled: false }])
  assert.deepEqual(toasts, [["saved", words("accounts.turnedOnTokens", { name: "grace", count: 1 })]])
  await focusOnTab()
})

// Breaks: either place leaves out the count of the tokens that wait, the text before the click promises that each token
// works.
for (const role of ["operator", "admin"] as const) {
  test(`Turn on of an ${role} says that its tokens wait for a login at the provider`, async () => {
    const user = userEvent.setup()
    playServer({ ...OFF, role }, { on: { tokens_again: 2, tokens_resting: 2 } })
    open()
    await pick(user, "accounts.turnOn")
    const form = role === "admin"
    const box = await (form ? screen.findByRole("dialog", FORM) : screen.findByRole("alertdialog", title("turnOn")))
    assert.match(box.textContent ?? "", /but a token can wait for a login of the person at the login provider\./)
    if (form) await user.type(own(box), OWN_PASSWORD)
    await press(user, box, "accounts.turnOn")
    await waitFor(() =>
      assert.deepEqual(toasts, [["saved", words("accounts.turnedOnResting", { name: "grace", count: 2 })]]),
    )
  })
}

const RIGHTS: [string, AccountRow, AccountGroup[]][] = [
  ["its own role", { ...OFF, role: "admin" }, []],
  ["a group", OFF, [ADMINS]],
]
for (const [name, row, groups] of RIGHTS) {
  test(`Turn on of an administrator by ${name} asks for the password, and keeps it nowhere`, async () => {
    const user = userEvent.setup()
    const { calls } = playServer(row, { groups })
    const page = open()
    await pick(user, "accounts.turnOn")
    const form = await screen.findByRole("dialog", FORM)
    await waitFor(() => assert.equal(document.activeElement === own(form), true))
    await press(user, form, "accounts.turnOn")
    assert.equal(own(form).validity.valueMissing, true)
    assert.deepEqual(bodies(calls), [])
    await user.type(own(form), `${OWN_PASSWORD}{Enter}`)
    await waitFor(() => assert.equal(toasts.length, 1))
    assert.deepEqual(bodies(calls), [{ disabled: false, proof: { password: OWN_PASSWORD } }])
    await closed("dialog")
    await focusOnTab()
    assertNoPassword(page)
  })
}

test("where the server asks for the password after the question, the form takes its place", async () => {
  const user = userEvent.setup()
  const { calls } = playServer(OFF, { first: [() => problem(403, NEEDED)] })
  const page = open()
  await pick(user, "accounts.turnOn")
  await press(user, await screen.findByRole("alertdialog", title("turnOn")), "accounts.turnOn")
  const form = await screen.findByRole("dialog", FORM)
  await closed("alertdialog")
  assert.equal(within(form).getByRole("alert").textContent, NEEDED.title)
  assert.equal(own(form).getAttribute("aria-invalid"), "true")
  await waitFor(() => assert.equal(document.activeElement === own(form), true))
  await user.keyboard("{Escape}")
  await closed("dialog")
  await focusOnMenu()
  await pick(user, "accounts.turnOn")
  await press(user, await screen.findByRole("alertdialog", title("turnOn")), "accounts.turnOn")
  await waitFor(() => assert.equal(toasts.length, 1))
  assert.deepEqual(bodies(calls), [{ disabled: false }, { disabled: false }])
  assertNoPassword(page)
})

for (const [name, status, refusal] of [
  ["a wrong password", 401, WRONG],
  ["a missing password", 403, NEEDED],
] as const) {
  test(`${name} shows under the field, takes the focus, and the session stays`, async () => {
    const user = userEvent.setup()
    const { calls } = playServer({ ...OFF, role: "admin" }, { first: [() => problem(status, refusal)] })
    const page = open()
    await pick(user, "accounts.turnOn")
    const form = await screen.findByRole("dialog", FORM)
    await user.type(own(form), "not the right one{Enter}")
    const line = await within(form).findByText(refusal.title)
    assert.equal(own(form).getAttribute("aria-describedby")?.split(" ").includes(line.id), true)
    await waitFor(() => assert.equal(document.activeElement === own(form), true))
    assert.equal(own(form).value, "")
    assert.equal(session.get()?.identity.user, "ada")
    assertNoPassword(page)
    await user.type(own(form), `${OWN_PASSWORD}{Enter}`)
    await waitFor(() => assert.equal(toasts.length, 1))
    assert.deepEqual(bodies(calls)[1], { disabled: false, proof: { password: OWN_PASSWORD } })
  })
}

for (const [name, status, refusal] of [
  ["too many attempts", 429, { type: "/problems/too-many-attempts", title: "Wait" }],
  ["a busy server", 503, BUSY],
] as const) {
  test(`${name} (${status}) shows at the top of the form, which keeps no password`, async () => {
    const user = userEvent.setup()
    playServer({ ...OFF, role: "admin" }, { first: [() => problem(status, refusal)] })
    const page = open()
    await pick(user, "accounts.turnOn")
    const form = await screen.findByRole("dialog", FORM)
    await user.type(own(form), `${OWN_PASSWORD}{Enter}`)
    const alert = await within(form).findByRole("alert")
    assert.equal(alert.textContent, refusal.title)
    await waitFor(() => assert.equal(document.activeElement === alert, true))
    assert.equal(own(form).value, "")
    assertNoPassword(page)
  })
}

test("the form of an account that is gone closes with a toast, and the lists read again", async () => {
  const user = userEvent.setup()
  const { calls } = playServer({ ...OFF, role: "admin" }, { first: [gone] })
  open()
  await pick(user, "accounts.turnOn")
  const reads = lists(calls)
  await user.type(own(await screen.findByRole("dialog", FORM)), `${OWN_PASSWORD}{Enter}`)
  await closed("dialog")
  assert.deepEqual(toasts, [["info", words("accounts.gone")]])
  await waitFor(() => assert.equal(lists(calls), reads + 1))
  await focusOnTab()
})

test("a close of the form asks once, drops the password, and gives the focus back to the menu", async () => {
  const user = userEvent.setup()
  const { calls } = playServer({ ...OFF, role: "admin" })
  open()
  await pick(user, "accounts.turnOn")
  await user.type(own(await screen.findByRole("dialog", FORM)), OWN_PASSWORD)
  await user.keyboard("{Escape}")
  await waitFor(() => assert.equal(document.activeElement?.textContent, words("feedback.discardChanges")))
  await user.keyboard("{Escape}")
  await closed("dialog")
  await focusOnMenu()
  await pick(user, "accounts.turnOn")
  assert.equal(own(await screen.findByRole("dialog", FORM)).value, "")
  assert.deepEqual(bodies(calls), [])
})

test("a 401 that names no setting ends the session", async () => {
  const user = userEvent.setup()
  playServer({ ...OFF, role: "admin" }, { first: [() => problem(401, { type: "about:blank", title: "Changed" })] })
  const page = open()
  await pick(user, "accounts.turnOn")
  await user.type(own(await screen.findByRole("dialog", FORM)), `${OWN_PASSWORD}{Enter}`)
  await waitFor(() => assert.deepEqual(session.state(), { kind: "none", reason: "expired" }))
  assertNoPassword(page)
})
