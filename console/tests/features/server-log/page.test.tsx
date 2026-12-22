// The Server log page, rendered at its route: its filters and the drawer of one line. The server
// filters the lines, so the test reads what each read of GET /api/logs sends, and what the page
// shows when no line matches. Each assert compares a text, a number or a boolean.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test, vi } from "vitest"

import { ServerLogPage } from "@/features/server-log/page"

import { english, json } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

const words = (key: string) => String(english(key))

const AT = Date.UTC(2026, 10, 20, 12, 4, 31)

// A page of the ring. `lines` is empty for a page where no line matches.
function logPage(lines: { seq: number; line: string }[]) {
  return {
    lines: lines.map(({ seq, line }) => ({ seq, at_ms: AT - seq, level: "warn", target: "tadoru::api", line })),
    newer: "e-9",
    more_newer: false,
    reset: false,
    gap: 0,
    lost: 0,
    stopped: false,
    oldest_at_ms: AT - 60_000,
  }
}

// The reads of the log, each as its query string.
function logReads(calls: Parameters<typeof callsTo>[0]): URLSearchParams[] {
  return callsTo(calls, "GET", "/api/logs").map((call) => new URL(call.url, "http://localhost").searchParams)
}

type Router = ReturnType<typeof renderPage>["router"]
const searchOf = (router: Router) => router.state.location.search as Record<string, string | undefined>
const field = () => screen.findByRole<HTMLInputElement>("searchbox", { name: words("serverLog.find.label") })
const chips = () => screen.queryByRole("group", { name: words("serverLog.on.label") })
const chip = (text: string) => {
  const group = chips()
  assert.ok(group, "no filter is on")
  return within(group).getByRole("button", { name: `${text} ${words("serverLog.on.remove")}` })
}

test("the search starts after a pause with no button, and keeps the spaces of the text", async () => {
  const { calls } = serve((_request, path) =>
    path === "/api/logs" ? json(logPage([{ seq: 2, line: "a login was refused" }])) : undefined,
  )
  const { router } = renderPage(ServerLogPage, { route: "logs", at: "/logs/?level=warn" })
  const user = userEvent.setup()
  await screen.findByText("a login was refused")
  assert.equal(logReads(calls)[0]?.has("text"), false)
  const text = await field()
  await user.type(text, "was refused ")
  await waitFor(() => assert.equal(logReads(calls).at(-1)?.get("text"), "was refused "))
  assert.equal(logReads(calls).at(-1)?.get("level"), "warn")
  assert.equal(searchOf(router).text, "was refused ")
  // One read for the text, and not one for each letter.
  assert.equal(new Set(logReads(calls).map((read) => read.get("text"))).size, 2)
  assert.equal(document.activeElement === text, true, "the field keeps the focus")
  await user.click(screen.getByRole("button", { name: words("serverLog.find.clear") }))
  await waitFor(() => assert.equal(searchOf(router).text, undefined))
  assert.equal(searchOf(router).level, "warn")
})

test("Enter searches at once, and a move of the address fills the field again", async () => {
  serve((_request, path) => (path === "/api/logs" ? json(logPage([])) : undefined))
  const { router } = renderPage(ServerLogPage, { route: "logs", at: "/logs/?text=first" })
  const user = userEvent.setup()
  const text = await field()
  assert.equal(text.value, "first")
  await user.clear(text)
  await user.type(text, "second{Enter}")
  assert.equal(searchOf(router).text, "second")
  await router.navigate({ to: "/logs/", search: { text: "third" } } as never)
  await waitFor(() => assert.equal(text.value, "third"))
})

test("the button beside the title says what the search matches, and links to the log level", async () => {
  serve((_request, path) => (path === "/api/logs" ? json(logPage([])) : undefined))
  renderPage(ServerLogPage, { route: "logs", at: "/logs/" })
  await field()
  assert.equal(screen.queryByText(words("serverLog.findHelp")) === null, true)
  await userEvent.setup().click(screen.getByRole("button", { name: words("serverLog.about") }))
  assert.ok(await screen.findByText(words("serverLog.findHelp")))
  const link = screen.getByRole("link", { name: words("serverLog.keptLink") })
  assert.equal(link.getAttribute("href"), "/settings/node/?setting=log_level")
})

test("each filter that is on shows its value, and a click takes that one off", async () => {
  const { calls } = serve((_request, path) => (path === "/api/logs" ? json(logPage([])) : undefined))
  const { router } = renderPage(ServerLogPage, { route: "logs", at: "/logs/?level=error&source=tadoru::api&range=1h" })
  const user = userEvent.setup()
  await field()
  await waitFor(() => assert.equal(logReads(calls)[0]?.get("source"), "tadoru::api"))
  chip("Source: tadoru::api")
  await user.click(chip(`Level: ${words("serverLog.gives.error")}`))
  await waitFor(() => assert.equal(searchOf(router).level, undefined))
  assert.equal(searchOf(router).source, "tadoru::api")
  // The button goes with its filter, so the filter bar takes the focus.
  assert.equal(document.activeElement === document.body, false, "the focus is lost")
  await user.click(chip("Source: tadoru::api"))
  await waitFor(() => assert.equal(chips() === null, true))
  assert.equal(searchOf(router).range, "1h")
})

test("Clear filters takes every filter and the text off, and the range stays", async () => {
  serve((_request, path) => (path === "/api/logs" ? json(logPage([])) : undefined))
  const { router } = renderPage(ServerLogPage, { route: "logs", at: "/logs/?level=error&source=a&text=b&range=1h" })
  const user = userEvent.setup()
  const text = await field()
  const group = chips()
  assert.ok(group)
  await user.click(within(group).getByRole("button", { name: words("serverLog.on.clear") }))
  await waitFor(() => assert.deepEqual(searchOf(router), { range: "1h" }))
  await waitFor(() => assert.equal(text.value, ""))
  // With no filter on, a page with no line offers nothing to clear.
  await screen.findByText(words("serverLog.empty"))
  assert.equal(screen.queryByRole("button", { name: words("serverLog.on.clear") }) === null, true)
})

const RAW = "2026-11-20T12:04:31.000000Z  WARN tadoru::api: a login was refused"

// Opens the page with one line, and then the drawer of that line.
async function openLine(at: string, clipboard?: { writeText: (text: string) => Promise<void> } | null) {
  const { calls } = serve((_request, path) =>
    path === "/api/logs" ? json(logPage([{ seq: 2, line: RAW }])) : undefined,
  )
  const user = userEvent.setup()
  if (clipboard !== undefined) vi.stubGlobal("navigator", { ...navigator, clipboard: clipboard ?? undefined })
  const { router } = renderPage(ServerLogPage, { route: "logs", at })
  await user.click(await screen.findByText("a login was refused"))
  const drawer = await screen.findByRole("dialog", { name: words("serverLog.panel.title") })
  return { calls, user, router, drawer }
}
const action = async (user: ReturnType<typeof userEvent.setup>, drawer: HTMLElement, key: string) => {
  await user.click(within(drawer).getByRole("button", { name: words("serverLog.panel.actions") }))
  await user.click(await screen.findByRole("menuitem", { name: words(key) }))
}

test("a click on a line opens it in the drawer, with its message and the line as the log wrote it", async () => {
  const { user, drawer } = await openLine("/logs/")
  const inside = within(drawer)
  assert.ok(inside.getByText(words("serverLog.level.warn")))
  assert.ok(inside.getByText(words("serverLog.levelInfo.warn")))
  assert.ok(inside.getByText("tadoru::api"))
  assert.ok(inside.getByText("a login was refused"))
  assert.ok(inside.getByText((_text, element) => element?.tagName === "P" && element.textContent === RAW))
  await user.keyboard("{Escape}")
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true))
  await waitFor(() =>
    assert.equal(document.activeElement?.getAttribute("aria-label")?.startsWith("Open the line of "), true),
  )
})

test("Show only this source filters the page by the source, and closes the drawer", async () => {
  const { calls, user, router, drawer } = await openLine("/logs/?level=warn&text=login")
  await action(user, drawer, "serverLog.panel.bySource")
  await waitFor(() => assert.equal(logReads(calls).at(-1)?.get("source"), "tadoru::api"))
  assert.deepEqual(searchOf(router), { level: "warn", text: "login", source: "tadoru::api" })
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true))
  chip("Source: tadoru::api")
})

test("Copy this line puts the line as the log wrote it on the clipboard", async () => {
  const copied: string[] = []
  const { user, drawer } = await openLine("/logs/", {
    writeText: (text) => {
      copied.push(text)
      return Promise.resolve()
    },
  })
  await action(user, drawer, "serverLog.panel.copy")
  await waitFor(() => assert.deepEqual(copied, [RAW]))
})

// A page over plain HTTP has no clipboard, and the page already shows this source alone.
test("the drawer has no menu where nothing is left to do", async () => {
  const { drawer } = await openLine("/logs/?source=tadoru::api", null)
  assert.equal(within(drawer).queryByRole("button", { name: words("serverLog.panel.actions") }) === null, true)
})

for (const [at, key] of [
  ["/logs/?text=nothing", "serverLog.emptyByText"],
  ["/logs/?source=nothing", "serverLog.emptyBySource"],
  ["/logs/?text=nothing&source=tadoru", "serverLog.emptyByBoth"],
] as const) {
  test(`a page where no line matches ${at} names its filter, and offers another one`, async () => {
    serve((_request, path) => (path === "/api/logs" ? json(logPage([])) : undefined))
    renderPage(ServerLogPage, { route: "logs", at })
    assert.ok(await screen.findByText(words(key)))
    assert.ok(screen.getByText(words("serverLog.emptyOtherQuieter")))
    assert.equal(screen.queryByText(words("serverLog.empty")) === null, true)
    assert.ok(screen.getAllByRole("button", { name: words("serverLog.on.clear") }).length > 0)
  })
}
