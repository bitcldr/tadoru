// The tokens of Your account, rendered at its route: the badges and the panel of a token, and the form
// "New token" with its end, each refusal at its place, and the token that shows once. Each assert compares a
// text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeEach, test, vi } from "vitest"

import { YourAccount } from "@/features/accounts/your-account"
import i18n from "@/i18n"
import type { TokenRow } from "@/lib/api/tokens"
import { formatDateTime, formatHourOfDate } from "@/lib/format"

import { json, problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})

const toasts: unknown[][] = []
vi.mock("@/lib/feedback/toast", async (original) => ({
  ...(await original<typeof import("@/lib/feedback/toast")>()),
  // Every word that a toast shows, so the test also sees a second line.
  info: (...said: unknown[]) => toasts.push(["info", ...said.filter((part) => typeof part === "string")]),
}))
beforeEach(() => {
  toasts.length = 0
})
const UNSEEN = "The server made the token tk_new, but its secret did not show. Revoke it, and make a new one."

const DAY = 24 * 60 * 60
const NOW = Math.floor(Date.now() / 1000)
const SECRET = "tk_new.the_secret_of_the_test"
const OWN_PASSWORD = "the password of ada for a proof"
const PROOF = { password: OWN_PASSWORD }

// The session of render-page.tsx is ada, with the id 1.
const TOKEN: TokenRow = { id: "tk_none", account: "1", created_at: NOW - DAY, label: "a dashboard" }
const SOON: TokenRow = { ...TOKEN, id: "tk_soon", expires_at: NOW + 3 * DAY, last_used_at: NOW - 60 }
const ENDED: TokenRow = { ...TOKEN, id: "tk_ended", label: undefined, expires_at: NOW - DAY }
const LATER: TokenRow = {
  ...TOKEN,
  id: "tk_later",
  expires_at: NOW + 60 * DAY,
  made_by: { id: "9" },
}

const ADD = "/api/tokens"
function playServer({ tokens = [] as TokenRow[], answers = [] as (() => Response | Promise<Response>)[] } = {}) {
  return serve((request, path) => {
    if (path === ADD && request.method === "POST")
      return answers.shift()?.() ?? json({ id: "tk_new", token: SECRET, expires_at: NOW + 90 * DAY })
    if (path === "/api/tokens") return json(tokens)
    if (path === "/api/sessions") return json({ sessions: [] })
    return undefined
  })
}

const open = () => renderPage(YourAccount, { route: "account", at: "/account/?tab=tokens" })
type User = ReturnType<typeof userEvent.setup>

async function openForm(user: User) {
  await user.click(await screen.findByRole("button", { name: words("yourAccount.newToken") }))
  return screen.findByRole("dialog", { name: words("yourAccount.newToken") })
}
const field = (form: HTMLElement, key: string) => within(form).getByLabelText<HTMLInputElement>(words(key))
const own = (form: HTMLElement) => field(form, "accounts.ownPassword")
const send = (user: User, form: HTMLElement) =>
  user.click(within(form).getByRole("button", { name: words("yourAccount.makeToken") }))
async function pickEnds(user: User, form: HTMLElement, choice: string) {
  await user.click(within(form).getByRole("combobox", { name: words("tokens.ends") }))
  await user.click(await screen.findByRole("option", { name: words(`tokens.endsIn.${choice}`) }))
}
const bodies = (calls: Parameters<typeof callsTo>[0]) =>
  callsTo(calls, "POST", ADD).map((call) => JSON.parse(String(call.init.body)) as unknown)
const rowOf = async (id: string) =>
  (await screen.findByRole("button", { name: words("tokens.open", { id }) })).closest("tr") as HTMLElement
// The words of the server or of the console under a field.
const errorOf = (input: HTMLElement) =>
  document.getElementById(input.getAttribute("aria-describedby")?.split(" ").at(-1) ?? "")?.textContent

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

test("the list shows the end and the last use of each token, with a badge for one that ended or ends soon", async () => {
  playServer({ tokens: [TOKEN, SOON, ENDED, LATER] })
  open()
  const cells = async (id: string) =>
    [...(await rowOf(id)).querySelectorAll("td")].slice(3, 5).map((cell) => cell.textContent)
  const at = (seconds: number | null | undefined) => formatHourOfDate((seconds ?? 0) * 1000)
  const notUsed = words("tokens.notUsed")
  assert.deepEqual(await cells("tk_none"), [words("tokens.noEnd"), notUsed])
  assert.deepEqual(await cells("tk_soon"), [`${at(SOON.expires_at)}${words("tokens.endsSoon")}`, at(SOON.last_used_at)])
  assert.deepEqual(await cells("tk_ended"), [words("tokens.ended"), notUsed])
  assert.deepEqual(await cells("tk_later"), [at(LATER.expires_at), notUsed])
})

test("a click on a token opens it in full, with the time of its end and its maker", async () => {
  const user = userEvent.setup()
  playServer({ tokens: [ENDED, LATER] })
  open()
  const values = async (id: string) => {
    await user.click(await screen.findByRole("button", { name: words("tokens.open", { id }) }))
    const panel = await screen.findByRole("dialog", { name: words("tokens.panel.title") })
    const terms = [...panel.querySelectorAll("dt")].map((term) => [
      term.textContent,
      term.nextElementSibling?.textContent,
    ])
    await user.keyboard("{Escape}")
    await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true))
    return Object.fromEntries(terms) as Record<string, string>
  }
  const at = (seconds: number | null | undefined) => formatDateTime((seconds ?? 0) * 1000)
  assert.deepEqual(await values("tk_ended"), {
    [words("tokens.token")]: "tk_ended",
    [words("tokens.madeBy")]: words("tokens.madeByItself"),
    [words("tokens.made")]: at(ENDED.created_at),
    [words("tokens.ends")]: `${at(ENDED.expires_at)}${words("tokens.ended")}`,
    [words("tokens.lastUsed")]: words("tokens.notUsed"),
  })
  const later = await values("tk_later")
  assert.equal(later[words("tokens.label")], "a dashboard")
  assert.equal(later[words("tokens.madeBy")], words("tokens.madeByGone"))
  assert.equal(later[words("tokens.ends")], at(LATER.expires_at))
})

test("Revoke in the panel asks, and Cancel gives the focus to the menu of the row", async () => {
  const user = userEvent.setup()
  const { calls } = playServer({ tokens: [TOKEN] })
  open()
  await user.click(await screen.findByRole("button", { name: words("tokens.open", { id: "tk_none" }) }))
  await user.click(await screen.findByRole("button", { name: words("tokens.panel.actions") }))
  await user.click(await screen.findByRole("menuitem", { name: words("tokens.revoke") }))
  const question = await screen.findByRole("alertdialog", { name: words("tokens.revokeTitle", { id: "tk_none" }) })
  await user.click(within(question).getByRole("button", { name: words("feedback.cancel") }))
  await waitFor(() =>
    assert.equal(document.activeElement?.getAttribute("aria-label"), words("tokens.actions", { id: "tk_none" })),
  )
  assert.equal(calls.filter((call) => call.init.method === "DELETE").length, 0)
})

const CHOICES: [string, string, object][] = [
  ["30", "", { expires_in_days: 30 }],
  ["365", "", { expires_in_days: 365 }],
  ["other", "3650", { expires_in_days: 3650 }],
  ["none", "", {}],
]
for (const [choice, typed, body] of CHOICES) {
  test(`the choice ${choice} of Ends sends its number of days`, async () => {
    const user = userEvent.setup()
    const { calls } = playServer()
    open()
    const form = await openForm(user)
    await pickEnds(user, form, choice)
    if (typed !== "") await user.type(field(form, "tokens.days"), typed)
    await user.type(own(form), OWN_PASSWORD)
    await send(user, form)
    await within(form).findByDisplayValue(SECRET)
    assert.deepEqual(bodies(calls), [{ ...body, proof: PROOF }])
  })
}

test("a number of days that is not whole or not from 1 to 3650 sends nothing, and takes the focus", async () => {
  const user = userEvent.setup()
  const { calls } = playServer()
  open()
  const form = await openForm(user)
  await pickEnds(user, form, "other")
  await user.type(own(form), OWN_PASSWORD)
  const days = field(form, "tokens.days")
  for (const typed of ["", "0", "3651", "1.5"]) {
    await user.clear(days)
    if (typed !== "") await user.type(days, typed)
    await send(user, form)
    assert.equal(days.getAttribute("aria-invalid"), "true", typed)
    assert.equal(errorOf(days), words("tokens.badDays"), typed)
    await waitFor(() => assert.equal(document.activeElement === days, true))
  }
  assert.deepEqual(bodies(calls), [])
  assert.equal(own(form).value, OWN_PASSWORD)
})

test("the token shows once with the day of its end, and nothing keeps it", async () => {
  const user = userEvent.setup()
  const { calls } = playServer()
  const page = open()
  const form = await openForm(user)
  await user.type(own(form), OWN_PASSWORD)
  await send(user, form)
  const shown = await within(form).findByDisplayValue(SECRET)
  await waitFor(() => assert.equal(document.activeElement === shown, true))
  const end = words("tokens.newEnds", { time: formatHourOfDate((NOW + 90 * DAY) * 1000) })
  assert.equal(within(form).getAllByText(end).length, 1)
  assert.deepEqual(bodies(calls), [{ expires_in_days: 90, proof: PROOF }])
  assertKeptNowhere(page)
  await user.keyboard("{Escape}")
  await user.keyboard("{Escape}")
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true))
  assertKeptNowhere(page)
  const again = await openForm(user)
  assert.equal(within(again).queryByDisplayValue(SECRET) === null, true)
  assert.equal(within(again).getByRole("combobox").textContent?.startsWith(words("tokens.endsIn.90")), true)
})

const LABEL = { type: "/problems/invalid-label", title: "That label is too long" }
const EXPIRY = {
  type: "/problems/invalid-expiry",
  title: "That is not a time a token can last",
  setting: "expires_in_days",
}
for (const [name, key, refusal] of [
  ["a long label", "yourAccount.tokenLabel", LABEL],
  ["a number of days that the server refuses", "tokens.days", EXPIRY],
] as const) {
  test(`${name} (422) shows under its field, and the form keeps all but the password`, async () => {
    const user = userEvent.setup()
    const { calls } = playServer({ answers: [() => problem(422, refusal)] })
    const page = open()
    const form = await openForm(user)
    await user.type(field(form, "yourAccount.tokenLabel"), "a script")
    await pickEnds(user, form, "other")
    await user.type(field(form, "tokens.days"), "45")
    await user.type(own(form), OWN_PASSWORD)
    await send(user, form)
    await within(form).findByText(refusal.title)
    const input = field(form, key)
    assert.equal(errorOf(input), refusal.title)
    await waitFor(() => assert.equal(document.activeElement === input, true))
    assert.equal(field(form, "yourAccount.tokenLabel").value, "a script")
    assert.equal(field(form, "tokens.days").value, "45")
    assert.equal(own(form).value, "")
    assertKeptNowhere(page)
    // The next send starts without the old words.
    await user.type(own(form), OWN_PASSWORD)
    await send(user, form)
    await within(form).findByDisplayValue(SECRET)
    assert.equal(bodies(calls).length, 2)
  })
}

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
  test(`a new token with ${name} says what to do, and the list reads again`, async () => {
    const user = userEvent.setup()
    const { calls } = playServer({ answers: [answer] })
    const page = open()
    const form = await openForm(user)
    const reads = callsTo(calls, "GET", "/api/tokens").length
    await user.type(own(form), OWN_PASSWORD)
    await send(user, form)
    const alert = await within(form).findByRole("alert")
    assert.equal(alert.textContent, said)
    await waitFor(() => assert.equal(document.activeElement === alert, true))
    await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/tokens").length, reads + 1))
    assert.equal(own(form).value, "")
    assertKeptNowhere(page)
  })
}

test("a token that is made after the page is gone gives a toast with its id and not its secret", async () => {
  const user = userEvent.setup()
  let answer = () => {}
  const held = new Promise<Response>(
    (resolve) => (answer = () => resolve(json({ id: "tk_new", token: SECRET, expires_at: NOW + 90 * DAY }))),
  )
  const { calls } = playServer({ answers: [() => held] })
  const page = open()
  const form = await openForm(user)
  await user.type(own(form), OWN_PASSWORD)
  await send(user, form)
  await waitFor(() => assert.equal(bodies(calls).length, 1))
  page.unmount()
  assert.deepEqual(toasts, [])
  answer()
  await waitFor(() => assert.deepEqual(toasts, [["info", UNSEEN]]))
  assert.equal(JSON.stringify(toasts).includes(SECRET), false)
  assertKeptNowhere(page)
})
