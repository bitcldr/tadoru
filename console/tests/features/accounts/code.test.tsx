// The code of the second factor in each form that asks the user for the password again. The walk takes its
// list from proof-forms.ts, so a form that is there needs its steps here. Each assert compares a text, a
// number or a boolean, never an element.
import assert from "node:assert/strict"

import { act, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, test, vi } from "vitest"

import { Accounts } from "@/features/accounts/page"
import { YourAccount } from "@/features/accounts/your-account"
import i18n from "@/i18n"
import type { AccountGroup } from "@/lib/api/account-groups"
import type { AccountRow } from "@/lib/api/accounts"
import * as session from "@/lib/session/store"

import { json } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"
import { PROOF_FORMS, type ProofForm } from "./proof-forms.ts"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})

vi.mock("@/lib/feedback/toast", async (original) => ({
  ...(await original<typeof import("@/lib/feedback/toast")>()),
  saved: () => undefined,
  info: () => undefined,
  failed: () => undefined,
}))
afterEach(() => session.clear())

const AT = Date.UTC(2026, 11, 28, 12) / 1000
const PASSWORD = "the password of ada for a proof"
const NEW_PASSWORD = "a long password of the test"

// The session of render-page.tsx is ada, with the id 1.
const ADA: AccountRow = { id: "1", name: "ada", role: "admin", can_log_in: true, created_at: AT, updated_at: AT }
const GRACE: AccountRow = { ...ADA, id: "2", name: "grace", role: "operator", second_factor_since: AT }
const EVE: AccountRow = { ...ADA, id: "3", name: "eve", disabled_at: AT }
const TEAM: AccountGroup = {
  id: "g1",
  name: "team",
  role: "viewer",
  members: [],
  rights: { sections: [], zones: [] },
  tag: '"t1"',
  created_at: AT,
  updated_at: AT,
}
const ROOTS: AccountGroup = { ...TEAM, id: "g2", name: "roots", role: "admin" }

const refusal = (type: string, status: number, setting = "proof", wait?: string) =>
  new Response(JSON.stringify({ type: `/problems/${type}`, title: "The title", status, setting }), {
    status,
    headers: { "content-type": "application/problem+json", ...(wait === undefined ? {} : { "retry-after": wait }) },
  })
const NEEDED = "code-needed"

// A server that gives the answers to the writes in their order.
function playServer(...answers: (() => Response | Promise<Response>)[]) {
  return serve((request, path) => {
    if (request.method !== "GET") return answers.shift()?.()
    if (path === "/api/accounts") return json([ADA, GRACE, EVE])
    if (path === "/api/account-groups") return json([TEAM, ROOTS])
    if (path === "/api/sessions") return json({ sessions: [] })
    if (path === "/api/tokens" || path === "/api/accounts/history") return json([])
    return undefined
  })
}

type User = ReturnType<typeof userEvent.setup>
type Opened = { form: HTMLElement; button: string }

const openAccounts = (tab = "") => renderPage(Accounts, { route: "settings/accounts", at: `/settings/accounts/${tab}` })
const openOwn = (tab = "") => renderPage(YourAccount, { route: "account", at: `/account/${tab}` })

const press = async (user: User, box: HTMLElement, name: string) =>
  user.click(await within(box).findByRole("button", { name }))
const dialog = (key: string, values?: Record<string, unknown>) =>
  screen.findByRole("dialog", { name: words(key, values) })
const input = (form: HTMLElement, key: string) => within(form).getByLabelText<HTMLInputElement>(words(key))

async function pick(user: User, menu: string, item: string) {
  const button = await screen.findByRole<HTMLButtonElement>("button", { name: menu })
  await waitFor(() => assert.equal(button.disabled, false))
  await user.click(button)
  await user.click(await screen.findByRole("menuitem", { name: words(item) }))
}
const pickAccount = (user: User, name: string, item: string) => pick(user, words("accounts.actions", { name }), item)

async function choose(user: User, form: HTMLElement, box: string, option: string) {
  await user.click(await within(form).findByRole("combobox", { name: words(box) }))
  await user.click(await screen.findByRole("option", { name: option }))
}
async function typeNewPassword(user: User, form: HTMLElement) {
  await user.type(input(form, "accounts.newPassword"), NEW_PASSWORD)
  await user.type(input(form, "accounts.passwordAgain"), NEW_PASSWORD)
}

// How each form opens, ready for the password of the user, and the answer of a success.
const STEPS: Record<
  ProofForm,
  {
    render: () => ReturnType<typeof renderPage>
    open: (user: User) => Promise<Opened>
    done: () => Response
    // True for a form that only an account with a second factor has, so it shows the code at once.
    on?: true
  }
> = {
  "a new token": {
    render: () => openOwn("?tab=tokens"),
    open: async (user) => {
      await user.click(await screen.findByRole("button", { name: words("yourAccount.newToken") }))
      return { form: await dialog("yourAccount.newToken"), button: "yourAccount.makeToken" }
    },
    done: () => json({ id: "t2", token: "secret" }, 201),
  },
  "a token of another account": {
    render: () => openAccounts(),
    open: async (user) => {
      await pickAccount(user, "grace", "accounts.newToken")
      return { form: await dialog("accounts.newTokenFor", { name: "grace" }), button: "yourAccount.makeToken" }
    },
    done: () => json({ id: "t2", token: "secret" }, 201),
  },
  "a new account": {
    render: () => openAccounts(),
    open: async (user) => {
      await user.click(await screen.findByRole("button", { name: words("accounts.new") }))
      const form = await dialog("accounts.new")
      await user.type(input(form, "accounts.name"), "linus")
      await typeNewPassword(user, form)
      return { form, button: "accounts.create" }
    },
    done: () => json({ ...GRACE, id: "4", name: "linus" }, 201),
  },
  "an account that becomes an administrator": {
    render: () => openAccounts(),
    open: async (user) => {
      await pickAccount(user, "grace", "accounts.edit")
      const form = await dialog("accounts.edit")
      await choose(user, form, "accounts.role", words("role.admin"))
      return { form, button: "accounts.saveEdit" }
    },
    done: () => json({ ...GRACE, role: "admin" }),
  },
  "an administrator that is turned on": {
    render: () => openAccounts(),
    open: async (user) => {
      await pickAccount(user, "eve", "accounts.turnOn")
      return { form: await dialog("accounts.turnOnForm", { name: "eve" }), button: "accounts.turnOn" }
    },
    done: () => json({ ...EVE, disabled_at: undefined, tokens_again: 0 }),
  },
  "the password of another account": {
    render: () => openAccounts(),
    open: async (user) => {
      await pickAccount(user, "grace", "accounts.setPassword")
      const form = await dialog("accounts.setPasswordOf", { name: "grace" })
      await typeNewPassword(user, form)
      return { form, button: "accounts.setPassword" }
    },
    done: () => json({ tokens_ended: 0 }),
  },
  "the second factor of another account": {
    render: () => openAccounts(),
    open: async (user) => {
      await pickAccount(user, "grace", "accounts.removeFactor")
      return { form: await dialog("accounts.removeFactorOf", { name: "grace" }), button: "accounts.removeFactor" }
    },
    done: () => json({ sessions_ended: 1 }),
  },
  "a new group of administrators": {
    render: () => openAccounts("?tab=groups"),
    open: async (user) => {
      await user.click(await screen.findByRole("button", { name: words("groups.add") }))
      const form = await dialog("groups.add")
      await user.type(input(form, "groups.name"), "night")
      await choose(user, form, "groups.role", words("role.admin"))
      return { form, button: "groups.add" }
    },
    done: () => json({ ...ROOTS, id: "g3", name: "night" }, 201),
  },
  "a group that becomes one of administrators": {
    render: () => openAccounts("?tab=groups"),
    open: async (user) => {
      await pick(user, words("groups.actions", { name: "team" }), "groups.edit")
      const form = await dialog("groups.editTitle")
      await choose(user, form, "groups.role", words("role.admin"))
      return { form, button: "groups.save" }
    },
    done: () => json({ ...TEAM, role: "admin" }),
  },
  "a new member of a group of administrators": {
    render: () => openAccounts("?tab=groups"),
    open: async (user) => {
      await user.click(await screen.findByRole("button", { name: words("groups.open", { name: "roots" }) }))
      await press(user, await screen.findByRole("dialog", { name: "roots" }), words("groups.addMember"))
      const form = await dialog("groups.addMemberTo", { name: "roots" })
      await choose(user, form, "groups.account", "grace")
      return { form, button: "groups.addMember" }
    },
    done: () => new Response(null, { status: 204 }),
  },
  "a second factor that is turned on": {
    render: () => openOwn(),
    open: async (user) => {
      await user.click(await screen.findByRole("button", { name: words("factor.turnOn") }))
      return { form: await dialog("factor.turnOnTitle"), button: "factor.next" }
    },
    done: () => json({ enrollment: "e1", expires_at: AT, link: "otpauth://totp/x", secret: "GEZDGNBV" }),
  },
  "new recovery codes": {
    render: () => openOwn(),
    open: async (user) => {
      await user.click(await screen.findByRole("button", { name: words("factor.renew") }))
      return { form: await dialog("factor.renew"), button: "factor.renewSend" }
    },
    done: () => json({ recovery_codes: ["k7qd-2m7x-aaaa-bbbb"] }),
    on: true,
  },
  "the own second factor that is turned off": {
    render: () => openOwn(),
    open: async (user) => {
      await user.click(await screen.findByRole("button", { name: words("factor.turnOff") }))
      return { form: await dialog("factor.turnOffTitle"), button: "factor.turnOff" }
    },
    done: () => json({ sessions_ended: 1 }),
    on: true,
  },
}

const password = (form: HTMLElement) => input(form, "accounts.ownPassword")
const code = (form: HTMLElement) => input(form, "code.label")
const hasCode = (form: HTMLElement) => within(form).queryAllByLabelText(words("code.label")).length === 1
const isFocused = (field: HTMLElement) => waitFor(() => assert.equal(document.activeElement === field, true))
const says = (form: HTMLElement, text: string) =>
  waitFor(() =>
    assert.deepEqual(
      within(form)
        .queryAllByRole("alert")
        .map((alert) => alert.textContent),
      [text],
    ),
  )

// The proof of each write, in order.
const proofs = (calls: ReturnType<typeof playServer>["calls"], route: string) => {
  const [method = "", path = ""] = route.split(" ")
  const pattern = new RegExp(`^${path.replaceAll(/\{\w+\}/g, "[^/]+")}$`)
  return calls
    .filter((call) => call.init.method === method && pattern.test(call.url.split("?")[0] ?? ""))
    .map((call) => (JSON.parse(String(call.init.body)) as { proof?: unknown }).proof)
}

function assertKeptNowhere(page: ReturnType<typeof renderPage>) {
  const held = JSON.stringify([
    page.queryClient
      .getQueryCache()
      .getAll()
      .map((query) => [query.queryKey, query.state]),
    { ...localStorage },
    { ...sessionStorage },
    page.router.state.location.href,
  ])
  for (const secret of [PASSWORD, "123456", "654321"]) assert.equal(held.includes(secret), false)
  assert.equal(page.queryClient.getMutationCache().getAll().length, 0)
}

for (const { name, route } of PROOF_FORMS) {
  test(`${name}: the server asks for the code, the password stays, and the next request has both`, async () => {
    const user = userEvent.setup()
    const { render, open, done, on } = STEPS[name]
    const { calls } = playServer(...(on ? [] : [() => refusal(NEEDED, 401)]), () => refusal("code-wrong", 401), done)
    const page = render()
    if (on) {
      act(() => session.set({ ...(session.get() as session.Session), secondFactorSince: AT, recoveryCodesLeft: 10 }))
    }
    const { form, button } = await open(user)
    const send = () => press(user, form, words(button))
    assert.equal(hasCode(form), on === true)
    await user.type(password(form), PASSWORD)
    if (!on) {
      await send()
      await waitFor(() => assert.equal(hasCode(form), true))
      await isFocused(code(form))
      // The first question for the code is no error.
      assert.equal(within(form).queryAllByRole("alert").length, 0)
      assert.equal(password(form).value, PASSWORD)
    }
    await user.type(code(form), "123 456")
    await send()
    await says(form, words("code.refused.wrong"))
    await isFocused(code(form))
    assert.equal(code(form).value, "")
    assert.equal(password(form).value, PASSWORD)
    await user.type(code(form), "654321")
    await send()
    await waitFor(() => assert.equal(within(form).queryAllByLabelText(words("accounts.ownPassword")).length, 0))
    assert.deepEqual(proofs(calls, route), [
      ...(on ? [] : [{ password: PASSWORD }]),
      { password: PASSWORD, code: "123456" },
      { password: PASSWORD, code: "654321" },
    ])
    assertKeptNowhere(page)
    assert.equal(session.get() === null, false)
  })
}

const REFUSALS: [string, () => Response, string, string][] = [
  ["a text that is no code", () => refusal("invalid-code", 422), words("code.refused.invalid"), "12345"],
  [
    "too many wrong codes",
    () => refusal("too-many-codes", 429, "proof", "600"),
    words("code.refused.tooManyMinutes", { count: 10 }),
    "",
  ],
  ["a wrong clock", () => refusal("clock-wrong", 503), words("code.refused.clock"), ""],
]
for (const [what, answer, text, stays] of REFUSALS) {
  test(`${what} shows under the code, and the password stays`, async () => {
    const user = userEvent.setup()
    playServer(answer)
    const { render, open } = STEPS["a new token"]
    render()
    session.set({ ...(session.get() as session.Session), recoveryCodesLeft: 10 })
    const { form, button } = await open(user)
    await user.type(password(form), PASSWORD)
    await user.type(code(form), "12345")
    await press(user, form, words(button))
    await says(form, text)
    assert.equal(code(form).value, stays)
    assert.equal(password(form).value, PASSWORD)
    await isFocused(code(form))
  })
}

test("a session with a second factor shows the code at once, and a wrong password empties both", async () => {
  const user = userEvent.setup()
  const { calls } = playServer(() => refusal("unauthenticated", 401))
  const { render, open } = STEPS["a new token"]
  render()
  session.set({ ...(session.get() as session.Session), recoveryCodesLeft: 0 })
  const { form, button } = await open(user)
  assert.equal(hasCode(form), true)
  await user.type(password(form), PASSWORD)
  // The form needs both fields.
  await press(user, form, words(button))
  assert.equal(callsTo(calls, "POST", "/api/tokens").length, 0)
  await user.type(code(form), "123456")
  await press(user, form, words(button))
  await says(form, "The title")
  await isFocused(password(form))
  assert.equal(password(form).value, "")
  assert.equal(code(form).value, "")
  assert.deepEqual(proofs(calls, "POST /api/tokens"), [{ password: PASSWORD, code: "123456" }])
})

const OWN = "/api/accounts/1/password"
async function changeOwn(user: User) {
  const panel = await screen.findByRole("tabpanel", { name: words("yourAccount.passwordTab") })
  await user.type(input(panel, "yourAccount.current"), PASSWORD)
  await user.type(input(panel, "yourAccount.new"), NEW_PASSWORD)
  await user.type(input(panel, "yourAccount.again"), NEW_PASSWORD)
  return { panel, send: () => press(user, panel, words("yourAccount.change")) }
}
const ownBodies = (calls: ReturnType<typeof playServer>["calls"]) =>
  callsTo(calls, "PUT", OWN).map((call) => JSON.parse(String(call.init.body)) as unknown)

test("the own password sends the code beside the current password, and keeps the passwords for the next code", async () => {
  const user = userEvent.setup()
  const { calls } = playServer(
    () => refusal(NEEDED, 401, "code"),
    () => refusal("code-wrong", 401, "code"),
    () => json({ tokens_ended: 0 }),
  )
  openOwn()
  const { panel, send } = await changeOwn(user)
  await send()
  await waitFor(() => assert.equal(hasCode(panel), true))
  await isFocused(code(panel))
  assert.equal(within(panel).queryAllByRole("alert").length, 0)
  await user.type(code(panel), "123456")
  await send()
  await says(panel, words("code.refused.wrong"))
  for (const [key, value] of [
    ["yourAccount.current", PASSWORD],
    ["yourAccount.new", NEW_PASSWORD],
    ["yourAccount.again", NEW_PASSWORD],
    ["code.label", ""],
  ] as const) {
    assert.equal(input(panel, key).value, value, key)
  }
  // A refusal of the code says nothing of the session, so nothing reads it again.
  assert.equal(callsTo(calls, "GET", "/api/tokens").length, 1)
  await user.type(code(panel), "654321")
  await send()
  await waitFor(() => assert.equal(session.get() === null, true))
  const body = { password: NEW_PASSWORD, current: PASSWORD }
  assert.deepEqual(ownBodies(calls), [body, { ...body, code: "123456" }, { ...body, code: "654321" }])
})

test("a wrong current password empties every field of the own password, the code too", async () => {
  const user = userEvent.setup()
  playServer(() => refusal("unauthenticated", 401, "current"))
  openOwn()
  session.set({ ...(session.get() as session.Session), recoveryCodesLeft: 10 })
  const { panel, send } = await changeOwn(user)
  await user.type(code(panel), "123456")
  await send()
  await says(panel, "The title")
  for (const key of ["yourAccount.current", "yourAccount.new", "yourAccount.again", "code.label"]) {
    assert.equal(input(panel, key).value, "", key)
  }
})

// An answer that waits for the test.
function waiting() {
  let give: (answer: Response) => void = () => undefined
  const answer = new Promise<Response>((done) => (give = done))
  return { answer: () => answer, give: (response: Response) => act(async () => give(response)) }
}
const alerts = (form: HTMLElement) => within(form).queryAllByRole("alert").length

test("the words of a refused code go as the next one is sent", async () => {
  const user = userEvent.setup()
  const late = waiting()
  const { calls } = playServer(() => refusal("code-wrong", 401), late.answer)
  const { render, open } = STEPS["a new token"]
  render()
  session.set({ ...(session.get() as session.Session), recoveryCodesLeft: 10 })
  const { form, button } = await open(user)
  await user.type(password(form), PASSWORD)
  await user.type(code(form), "123456")
  await press(user, form, words(button))
  await says(form, words("code.refused.wrong"))
  await user.type(code(form), "654321")
  await press(user, form, words(button))
  await waitFor(() => assert.equal(callsTo(calls, "POST", "/api/tokens").length, 2))
  assert.equal(alerts(form), 0)
  await late.give(refusal("code-wrong", 401))
  await says(form, words("code.refused.wrong"))
})

test("the words of a refused code go as the next one is sent with the own password", async () => {
  const user = userEvent.setup()
  const late = waiting()
  const { calls } = playServer(() => refusal("code-wrong", 401, "code"), late.answer)
  openOwn()
  session.set({ ...(session.get() as session.Session), recoveryCodesLeft: 10 })
  const { panel, send } = await changeOwn(user)
  await user.type(code(panel), "123456")
  await send()
  await says(panel, words("code.refused.wrong"))
  await user.type(code(panel), "654321")
  await send()
  await waitFor(() => assert.equal(ownBodies(calls).length, 2))
  assert.equal(alerts(panel), 0)
  await late.give(refusal("code-wrong", 401, "code"))
  await says(panel, words("code.refused.wrong"))
})

test("a page that hides empties the proof of a form and the own password in the same turn", async () => {
  const user = userEvent.setup()
  playServer()
  const { render, open } = STEPS["a new token"]
  const page = render()
  session.set({ ...(session.get() as session.Session), recoveryCodesLeft: 10 })
  const { form } = await open(user)
  await user.type(password(form), PASSWORD)
  await user.type(code(form), "123456")
  // The browser can stop the page right after the event, so nothing waits here.
  window.dispatchEvent(new Event("pagehide"))
  assert.equal(password(form).value, "")
  assert.equal(code(form).value, "")
  page.unmount()

  openOwn()
  session.set({ ...(session.get() as session.Session), recoveryCodesLeft: 10 })
  const { panel } = await changeOwn(user)
  await user.type(code(panel), "123456")
  window.dispatchEvent(new Event("pagehide"))
  for (const key of ["yourAccount.current", "yourAccount.new", "yourAccount.again", "code.label"]) {
    assert.equal(input(panel, key).value, "", key)
  }
})

for (const name of ["a new account", "the password of another account"] as const) {
  test(`${name}: a page that hides empties the new password in the same turn`, async () => {
    const user = userEvent.setup()
    playServer()
    const { render, open } = STEPS[name]
    render()
    const { form } = await open(user)
    await user.type(password(form), PASSWORD)
    assert.equal(input(form, "accounts.newPassword").value, NEW_PASSWORD)
    window.dispatchEvent(new Event("pagehide"))
    for (const key of ["accounts.newPassword", "accounts.passwordAgain", "accounts.ownPassword"]) {
      assert.equal(input(form, key).value, "", key)
    }
  })
}
