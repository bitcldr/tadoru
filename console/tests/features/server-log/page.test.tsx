// The Server log page, rendered at its route: the text and the source of the filters. The server
// filters the lines, so the test reads what each read of GET /api/logs sends, and what the page
// shows when no line matches. Each assert compares a text, a number or a boolean.
import assert from "node:assert/strict"

import { screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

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

test("Apply sends the text as typed and the source with no spaces around it, and Clear takes both out", async () => {
  const { calls } = serve((_request, path) =>
    path === "/api/logs" ? json(logPage([{ seq: 2, line: "a login was refused" }])) : undefined,
  )
  const { router } = renderPage(ServerLogPage, { route: "logs", at: "/logs/?level=warn" })
  const user = userEvent.setup()
  await screen.findByText("a login was refused")
  const first = logReads(calls)[0]
  assert.equal(first?.has("text"), false)
  assert.equal(first?.has("source"), false)

  await user.type(screen.getByRole("searchbox", { name: words("serverLog.find.text") }), "was refused")
  await user.type(screen.getByRole("textbox", { name: words("serverLog.find.source") }), "  tadoru::api ")
  const apply = screen.getByRole("button", { name: words("serverLog.find.apply") })
  await user.click(apply)
  await waitFor(() => assert.equal(logReads(calls).at(-1)?.get("text"), "was refused"))
  // The form stays in the page, so "Apply" keeps the focus.
  assert.equal(document.activeElement === apply, true, "Apply keeps the focus")
  const filtered = logReads(calls).at(-1)
  assert.equal(filtered?.get("source"), "tadoru::api")
  assert.equal(filtered?.get("level"), "warn")
  const search = () => router.state.location.search as Record<string, string | undefined>
  assert.equal(search().text, "was refused")
  assert.equal(search().source, "tadoru::api")
  assert.equal(search().level, "warn")

  await user.click(screen.getByRole("button", { name: words("serverLog.find.clear") }))
  await waitFor(() => assert.equal(logReads(calls).at(-1)?.has("text"), false))
  assert.equal(logReads(calls).at(-1)?.has("source"), false)
  assert.equal(search().level, "warn")
  assert.equal(search().text, undefined)
  const textField = screen.getByRole<HTMLInputElement>("searchbox", { name: words("serverLog.find.text") })
  assert.equal(textField.value, "")
  assert.equal(screen.queryByRole("button", { name: words("serverLog.find.clear") }), null)
  // "Clear text and source" goes with the filters, so the focus goes to "Text".
  assert.equal(document.activeElement === textField, true, "Text has the focus after Clear")
})

test("Back gives the fields the text and the source of the address again", async () => {
  serve((_request, path) => (path === "/api/logs" ? json(logPage([])) : undefined))
  const { router } = renderPage(ServerLogPage, { route: "logs", at: "/logs/?text=first" })
  const user = userEvent.setup()
  const text = await screen.findByRole<HTMLInputElement>("searchbox", { name: words("serverLog.find.text") })
  assert.equal(text.value, "first")
  await user.clear(text)
  await user.type(text, "second{Enter}")
  await waitFor(() => assert.equal((router.state.location.search as Record<string, string>).text, "second"))
  router.history.back()
  await waitFor(() => assert.equal((router.state.location.search as Record<string, string>).text, "first"))
  await waitFor(() => assert.equal(text.value, "first"))
  assert.equal(screen.getByRole<HTMLInputElement>("textbox", { name: words("serverLog.find.source") }).value, "")
})

test("Enter in a field applies the filters too, and the address fills the fields", async () => {
  const { calls } = serve((_request, path) => (path === "/api/logs" ? json(logPage([])) : undefined))
  renderPage(ServerLogPage, { route: "logs", at: "/logs/?source=tadoru" })
  const user = userEvent.setup()
  const text = await screen.findByRole<HTMLInputElement>("searchbox", { name: words("serverLog.find.text") })
  const source = screen.getByRole<HTMLInputElement>("textbox", { name: words("serverLog.find.source") })
  assert.equal(source.value, "tadoru")
  await waitFor(() => assert.equal(logReads(calls)[0]?.get("source"), "tadoru"))
  await user.type(text, "zone{Enter}")
  await waitFor(() => assert.equal(logReads(calls).at(-1)?.get("text"), "zone"))
  assert.equal(logReads(calls).at(-1)?.get("source"), "tadoru")
  assert.equal(document.activeElement === text, true, "Text keeps the focus after Enter")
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
    assert.equal(screen.queryByText(words("serverLog.empty")), null)
  })
}
