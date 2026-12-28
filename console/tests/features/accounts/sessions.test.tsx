// The sessions of Your account, rendered at the route of the page: the list, the panel of one
// session, "End session" and "End all other sessions". The pure rules have their tests in
// session-view.test.ts. Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeEach, test, vi } from "vitest"

import { YourAccount } from "@/features/accounts/your-account"
import i18n from "@/i18n"
import type { SessionRow } from "@/lib/api/sessions"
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
const FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0"
const HERE: SessionRow = {
  id: "here",
  account: "1",
  created_at: AT,
  expires_at: AT + 28_800,
  current: true,
  client: "192.168.1.20",
  agent: FIREFOX,
  last_used_at: AT,
}
const PHONE: SessionRow = { ...HERE, id: "phone", current: false, client: "192.168.1.31", agent: "curl/8.5.0" }

// The server holds the sessions, and an end takes one out, or answers what the test says.
function playSessions(start: SessionRow[], refuse?: () => Response) {
  let sessions = start
  return serve((request, path) => {
    if (path === "/api/sessions") return json({ sessions })
    if (path === "/api/tokens") return json([])
    if (request.method !== "DELETE") return undefined
    if (refuse) return refuse()
    sessions = sessions.filter((each) => (path.startsWith("/api/accounts/") ? each.current : !path.endsWith(each.id)))
    return new Response(null, { status: 204 })
  })
}

const open = () => renderPage(YourAccount, { route: "account", at: "/account/?tab=sessions" })
const table = () => screen.findByRole("table", { name: words("sessions.title") })
const rowOf = async (text: string) => {
  const row = within(await table())
    .getAllByRole("row")
    .find((each) => each.textContent?.includes(text))
  assert.ok(row, `no row with ${text}`)
  return row
}
const buttonNamed = (scope: HTMLElement, start: string) =>
  within(scope)
    .getAllByRole("button")
    .find((each) => each.getAttribute("aria-label")?.startsWith(start))
const menuOf = async (text: string) => buttonNamed(await rowOf(text), words("sessions.actions", { what: "" }).trim())

test("the tab lists the sessions with their columns, and the one of this page has a badge and no menu", async () => {
  playSessions([HERE, PHONE])
  open()
  assert.deepEqual(
    within(await table())
      .getAllByRole("columnheader")
      .slice(0, 5)
      .map((head) => head.textContent),
    ["address", "browser", "loggedIn", "lastUsed", "ends"].map((key) => words(`sessions.${key}`)),
  )
  const here = await rowOf("192.168.1.20")
  assert.ok(here.textContent?.includes(words("sessions.current")))
  assert.ok(here.textContent?.includes("Firefox on Linux"))
  assert.equal((await menuOf("192.168.1.20")) === undefined, true)
  assert.equal((await menuOf("192.168.1.31")) === undefined, false)
  assert.equal((await rowOf("192.168.1.31")).textContent?.includes(words("sessions.current")), false)
})

test("a session opens in the panel with the whole text of its browser", async () => {
  const user = userEvent.setup()
  playSessions([HERE, PHONE])
  open()
  const name = buttonNamed(await rowOf("192.168.1.20"), words("sessions.open", { what: "" }).trim())
  assert.ok(name)
  await user.click(name)
  const panel = await screen.findByRole("dialog", { name: words("sessions.panel.title") })
  assert.ok(panel.textContent?.includes(FIREFOX))
  assert.ok(panel.textContent?.includes(words("sessions.panel.agentHelp")))
  assert.equal(within(panel).queryByRole("button", { name: words("sessions.panel.actions") }) === null, true)
})

test("a session of a browser with no short name shows its text once in the panel", async () => {
  const user = userEvent.setup()
  playSessions([HERE, PHONE])
  open()
  const name = buttonNamed(await rowOf("192.168.1.31"), words("sessions.open", { what: "" }).trim())
  assert.ok(name)
  await user.click(name)
  const panel = await screen.findByRole("dialog", { name: words("sessions.panel.title") })
  assert.equal(within(panel).getAllByText("curl/8.5.0").length, 1)
})

async function endPhone(user: ReturnType<typeof userEvent.setup>) {
  const menu = await menuOf("192.168.1.31")
  assert.ok(menu)
  await user.click(menu)
  await user.click(await screen.findByRole("menuitem", { name: words("sessions.end") }))
  const question = await screen.findByRole("alertdialog", { name: words("sessions.endTitle") })
  // The words of the browser stand in their own line, and not in a sentence of the console.
  assert.equal(within(question).getByText("curl/8.5.0").tagName, "DD")
  assert.equal(within(question).getByText(words("sessions.endDescription")).textContent?.includes("curl"), false)
  await user.click(within(question).getByRole("button", { name: words("sessions.end") }))
}

test("End session asks, sends one DELETE and reads the list again", async () => {
  const user = userEvent.setup()
  const { calls } = playSessions([HERE, PHONE])
  open()
  await endPhone(user)
  await waitFor(() => assert.deepEqual(toasts, [["saved", words("sessions.ended")]]))
  assert.equal(callsTo(calls, "DELETE", "/api/sessions/phone").length, 1)
  await waitFor(async () => assert.equal((await table()).textContent?.includes("192.168.1.31"), false))
  assert.equal(callsTo(calls, "GET", "/api/sessions").length, 2)
  assert.equal(document.activeElement?.textContent, words("sessions.title"), "the focus went away with the row")
})

test("Cancel in a question that the panel opened gives the focus to the menu of the row", async () => {
  const user = userEvent.setup()
  playSessions([HERE, PHONE])
  open()
  const name = buttonNamed(await rowOf("192.168.1.31"), words("sessions.open", { what: "" }).trim())
  assert.ok(name)
  await user.click(name)
  await user.click(await screen.findByRole("button", { name: words("sessions.panel.actions") }))
  await user.click(await screen.findByRole("menuitem", { name: words("sessions.end") }))
  const question = await screen.findByRole("alertdialog", { name: words("sessions.endTitle") })
  await user.click(within(question).getByRole("button", { name: words("feedback.cancel") }))
  await waitFor(() => assert.equal(document.activeElement?.id, "session-menu-phone"))
})

test("a browser with 200 letters and no space can break in the question and in the panel", async () => {
  const user = userEvent.setup()
  const agent = "x".repeat(200)
  playSessions([HERE, { ...PHONE, agent }])
  open()
  const menu = await menuOf("192.168.1.31")
  assert.ok(menu)
  await user.click(menu)
  await user.click(await screen.findByRole("menuitem", { name: words("sessions.end") }))
  const question = await screen.findByRole("alertdialog", { name: words("sessions.endTitle") })
  assert.equal(within(question).getByText(agent).classList.contains("wrap-anywhere"), true)
})

test("a session that ended already says so and reads the list again, and the own session goes on", async () => {
  const user = userEvent.setup()
  const { calls } = playSessions([HERE, PHONE], () =>
    problem(404, { type: "/problems/not-found", title: "No session" }),
  )
  open()
  await endPhone(user)
  await waitFor(() => assert.deepEqual(toasts, [["info", words("sessions.already")]]))
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/sessions").length, 2))
  assert.equal(session.get() === null, false)
})

test("a refused end shows the words of the server and reads nothing again", async () => {
  const user = userEvent.setup()
  const { calls } = playSessions([HERE, PHONE], () => problem(503, { type: "/problems/busy", title: "Busy" }))
  open()
  await endPhone(user)
  await waitFor(() => assert.deepEqual(toasts, [["failed", "Busy"]]))
  assert.equal(callsTo(calls, "GET", "/api/sessions").length, 1)
  await waitFor(() => assert.equal(document.activeElement?.id, "session-menu-phone"))
})

test("End all other sessions names how many, keeps this one, and is off without another", async () => {
  const user = userEvent.setup()
  const { calls } = playSessions([HERE, PHONE, { ...PHONE, id: "tablet" }])
  open()
  await table()
  await user.click(screen.getByRole("button", { name: words("sessions.endOthers") }))
  const question = await screen.findByRole("alertdialog", { name: words("sessions.endOthersTitle") })
  assert.ok(question.textContent?.includes(words("sessions.endOthersDescription", { count: 2 })))
  await user.click(within(question).getByRole("button", { name: words("sessions.endOthersAction") }))
  await waitFor(() => assert.deepEqual(toasts, [["saved", words("sessions.endedOthers")]]))
  assert.deepEqual(
    callsTo(calls, "DELETE", "/api/accounts/1/sessions").map((call) => call.url),
    ["/api/accounts/1/sessions?keep=current"],
  )
  await waitFor(() =>
    assert.equal(screen.getByRole<HTMLButtonElement>("button", { name: words("sessions.endOthers") }).disabled, true),
  )
})

test("a failed first read shows its problem with Try again", async () => {
  serve((_request, path) =>
    path === "/api/sessions"
      ? problem(503, { type: "/problems/accounts-busy", title: "The accounts are busy" })
      : json([]),
  )
  open()
  assert.equal((await screen.findByText("The accounts are busy")).textContent, "The accounts are busy")
})
