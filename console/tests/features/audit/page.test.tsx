// The Audit page, rendered at its address: the rows of the tab "Everything", its filters, its pages, a row
// in full, and what an account that is no administrator sees. The tab "Revisions" has its tests in
// revisions.test.tsx, and the pure rules theirs. Each assert compares a text, a number or a boolean.
import assert from "node:assert/strict"

import { cleanup, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { AuditPage } from "@/features/audit/page"
import i18n from "@/i18n"
import type { AuditRow } from "@/lib/api/audit"
import type { Rights, Role } from "@/lib/session/store"

import { json, problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"
import { auditRow } from "./audit-row.ts"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})

const ROWS: AuditRow[] = [
  auditRow({ row: "3", outcome: "started", object: "all" }),
  auditRow({
    row: "r43",
    ledger: "configuration",
    action: "change",
    revision: 43,
    detail: "set max_retries",
    how: "token",
  }),
  auditRow({
    row: "9",
    ledger: "sessions",
    action: "login-guessed",
    object: "a2",
    how: "server",
    actor: undefined,
    actor_name: undefined,
  }),
]

type Played = {
  // The answer of the list, by its query.
  list?: (search: URLSearchParams) => Response | Promise<Response>
  entry?: (path: string) => Response
}

function playServer({ list = () => json({ rows: ROWS }), entry }: Played = {}) {
  return serve((request, path) => {
    if (path === "/api/audit") return list(new URL(request.url).searchParams)
    if (path.startsWith("/api/audit/")) return entry?.(path)
    if (path === "/api/accounts") return json([{ id: "a2", name: "kim", role: "viewer", tokens: [] }])
    return undefined
  })
}

const open = (search = "", role?: Role, rights?: Rights) =>
  renderPage(AuditPage, { route: "settings/audit", at: `/settings/audit/${search}`, role, rights })

const asked = (calls: Parameters<typeof callsTo>[0]) =>
  callsTo(calls, "GET", "/api/audit").map(({ url }) => new URL(url, "http://x").searchParams)

const findTable = () => screen.findByRole("table", { name: words("audit.title") })

test("the page opens on everything, with who, what, on what and the result of each row", async () => {
  playServer()
  open()
  const table = await findTable()
  await screen.findByRole("tab", { name: words("audit.tab.everything"), selected: true })
  await within(table).findByText("kim")
  const rows = within(table).getAllByRole("row").slice(1)
  assert.equal(rows.length, 3)
  for (const [index, texts] of [
    ["ada", "Session", "Flushed the cache", "All names", "Began, and the end is not known"],
    ["ada", "API token", "Changed the settings", "Revision 43", "Done"],
    ["The server", "Many failed logins", "kim"],
  ].entries()) {
    for (const text of texts) assert.ok(rows[index]?.textContent?.includes(text), `row ${index} has no ${text}`)
  }
})

test("a filter goes to the address and to the server, and its chip takes it off", async () => {
  const user = userEvent.setup()
  const { calls } = playServer()
  const { router } = open("?action=cache-flush")
  await findTable()
  assert.equal(asked(calls).at(-1)?.get("action"), "cache-flush")
  await user.click(screen.getByRole("button", { name: words("audit.filter.machines") }))
  await waitFor(() => assert.equal(asked(calls).at(-1)?.get("machines"), "true"))
  assert.equal(router.state.location.searchStr, "?action=cache-flush&machines=true")
  await user.click(screen.getByRole("button", { name: /Action: Flushed the cache/ }))
  await waitFor(() => assert.equal(asked(calls).at(-1)?.has("action"), false))
  assert.equal(router.state.location.searchStr, "?machines=true")
})

test("the name goes to the server as a whole, and no match says that it must be whole", async () => {
  const user = userEvent.setup()
  const { calls } = playServer({ list: (search) => json({ rows: search.has("actor") ? [] : ROWS }) })
  open()
  await findTable()
  await user.type(screen.getByRole("searchbox", { name: words("audit.who.label") }), "dan{Enter}")
  await screen.findByText(words("audit.noMatch"))
  assert.equal(asked(calls).at(-1)?.get("actor"), "dan")
  assert.equal(screen.getByText(words("audit.noMatchWho")).textContent, words("audit.noMatchWho"))
})

test("an audit with no row says so, and offers no page", async () => {
  playServer({ list: () => json({ rows: [] }) })
  open()
  await screen.findByText(words("audit.empty"))
  assert.equal(screen.queryByRole("navigation", { name: words("audit.pages.label") }) === null, true)
})

test("a page with no row and a cursor never says that nothing is there, and goes on", async () => {
  const user = userEvent.setup()
  const { calls } = playServer({
    list: (search) => (search.get("before") === "c5" ? json({ rows: ROWS }) : json({ rows: [], next: `c${step++}` })),
  })
  let step = 1
  open("?who=dana")
  const more = await screen.findByRole("button", { name: words("audit.goOn") })
  assert.equal(screen.queryByText(words("audit.noMatch")) === null, true)
  await user.click(more)
  await findTable()
  assert.equal(asked(calls).at(-1)?.get("before"), "c5")
})

test("Older reads each page once with its cursor, and Newer shows the page before with no read", async () => {
  const user = userEvent.setup()
  const pages: Record<string, object> = {
    c1: { rows: [auditRow({ row: "2", action: "blocking-on" })], next: "c2" },
    c2: { rows: [auditRow({ row: "1", action: "clock-resume" })] },
  }
  const { calls } = playServer({
    list: (search) => json(pages[search.get("before") ?? ""] ?? { rows: ROWS, next: "c1" }),
  })
  open()
  await findTable()
  await user.click(screen.getByRole("button", { name: words("pages.older") }))
  await screen.findByRole("button", { name: /Turned blocking on/ })
  await user.click(screen.getByRole("button", { name: words("pages.older") }))
  await screen.findByRole("button", { name: /Resumed the zone clock/ })
  await user.click(screen.getByRole("button", { name: words("pages.newer") }))
  await screen.findByRole("button", { name: /Turned blocking on/ })
  await user.click(screen.getByRole("button", { name: words("pages.newer") }))
  await within(await findTable()).findByText("kim")
  assert.deepEqual(
    asked(calls).map((search) => search.get("before")),
    [null, "c1", "c2"],
  )
})

test("a cursor that the server no longer takes reads the newest page again, and says so", async () => {
  const user = userEvent.setup()
  let firsts = 0
  const { calls } = playServer({
    list: (search) => {
      if (search.has("before")) return problem(400, { type: "/problems/cursor-old", title: "The cursor is old" })
      firsts += 1
      return json({ rows: firsts === 1 ? ROWS : [auditRow({ row: "12", action: "clock-resume" })], next: "c1" })
    },
  })
  open()
  await findTable()
  await user.click(screen.getByRole("button", { name: words("pages.older") }))
  assert.equal((await screen.findByText(words("audit.restarted"))).getAttribute("role"), "status")
  await screen.findByRole("button", { name: /Resumed the zone clock/ })
  assert.deepEqual(
    asked(calls).map((search) => search.get("before")),
    [null, "c1", null],
  )
})

// An answer that the test gives when it wants.
function held() {
  let give: (answer: Response) => void = () => undefined
  const answer = new Promise<Response>((resolve) => (give = resolve))
  return { answer, give }
}

const isOff = (name: string) => screen.getByRole("button", { name }).getAttribute("aria-disabled") === "true"

test("Older waits while the newest page reads again, so no page joins one of another read", async () => {
  const user = userEvent.setup()
  const again = held()
  let firsts = 0
  playServer({ list: () => (++firsts === 1 ? json({ rows: ROWS, next: "c1" }) : again.answer) })
  open()
  await findTable()
  assert.equal(isOff(words("pages.older")), false)
  await user.click(screen.getByRole("button", { name: words("audit.readAgain") }))
  await waitFor(() => assert.equal(isOff(words("pages.older")), true))
  again.give(json({ rows: ROWS, next: "c9" }))
  await waitFor(() => assert.equal(isOff(words("pages.older")), false))
})

test("Keep looking waits while the newest page reads again", async () => {
  const user = userEvent.setup()
  const again = held()
  let asks = 0
  playServer({ list: () => (++asks <= 5 ? json({ rows: [], next: "c1" }) : again.answer) })
  open()
  const more = await screen.findByRole("button", { name: words("audit.goOn") })
  await user.click(screen.getByRole("button", { name: words("audit.readAgain") }))
  await waitFor(() => assert.equal(more.hasAttribute("disabled"), true))
  again.give(json({ rows: ROWS }))
  await findTable()
})

test("a search that ends with no match says so, also after more than one page", async () => {
  const user = userEvent.setup()
  let asks = 0
  playServer({ list: () => json(++asks <= 5 ? { rows: [], next: `c${asks}` } : { rows: [] }) })
  open("?who=nobody")
  await user.click(await screen.findByRole("button", { name: words("audit.goOn") }))
  await screen.findByText(words("audit.noMatch"))
  assert.equal(screen.queryByText(words("audit.end")) === null, true)
})

test("an empty last page after rows says that there is nothing older", async () => {
  const user = userEvent.setup()
  playServer({ list: (search) => json(search.has("before") ? { rows: [] } : { rows: ROWS, next: "c1" }) })
  open("?who=ada")
  await findTable()
  await user.click(screen.getByRole("button", { name: words("pages.older") }))
  await screen.findByText(words("audit.end"))
})

const FORBIDDEN = { type: "/problems/forbidden", title: "This account cannot read the audit" }

test("a refusal takes the rows and the open row away, and a later failure does not bring them back", async () => {
  const user = userEvent.setup()
  const again = held()
  let answer: () => Response | Promise<Response> = () => json({ rows: ROWS, next: "c1" })
  playServer({ list: () => answer(), entry: () => json(ROWS[0]) })
  open("", "viewer")
  await findTable()
  answer = () => again.answer
  await user.click(screen.getByRole("button", { name: words("audit.readAgain") }))
  await user.click(screen.getByRole("button", { name: /Flushed the cache/ }))
  await screen.findByRole("dialog")
  again.give(problem(403, FORBIDDEN))
  await screen.findByText(FORBIDDEN.title)
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true))
  assert.equal(screen.queryByRole("table") === null, true)
  answer = () => problem(500, { type: "/problems/storage", title: "The audit did not read" })
  await user.click(screen.getByRole("button", { name: "Try again" }))
  await screen.findByText("The audit did not read")
  assert.equal(screen.queryByRole("table") === null, true)
  answer = () => json({ rows: ROWS })
  await user.click(screen.getByRole("button", { name: "Try again" }))
  await findTable()
})

test("a refusal of an older page ends the walk and reads the newest page again", async () => {
  const user = userEvent.setup()
  let gone = false
  const { calls } = playServer({
    list: (search) => {
      gone ||= search.has("before")
      return gone ? problem(403, FORBIDDEN) : json({ rows: ROWS, next: "c1" })
    },
  })
  open("", "viewer")
  await findTable()
  await user.click(screen.getByRole("button", { name: words("pages.older") }))
  await screen.findByText(FORBIDDEN.title)
  assert.equal(screen.queryByRole("table") === null, true)
  assert.deepEqual(
    asked(calls).map((search) => search.get("before")),
    [null, "c1", null],
  )
})

test("a refusal of one row hides its facts, and the list reads again", async () => {
  const user = userEvent.setup()
  const { calls } = playServer({ entry: () => problem(403, FORBIDDEN) })
  open("", "viewer")
  await user.click(within(await findTable()).getByRole("button", { name: /Changed the settings/ }))
  const panel = await screen.findByRole("dialog")
  await within(panel).findByText(FORBIDDEN.title)
  assert.equal(within(panel).queryByText("Revision 43") === null, true)
  await waitFor(() => assert.equal(asked(calls).length, 2))
})

test("a limited account that a group makes an administrator sees each kind, and no line about administrators", async () => {
  const user = userEvent.setup()
  const { calls } = playServer({ entry: () => json(ROWS[0]) })
  open("?ledger=sessions", "limited", { admin: true, sections: [], zones: [] })
  const table = await findTable()
  assert.equal(asked(calls)[0]?.get("ledger"), "sessions")
  await within(table).findByText("kim")
  await user.click(within(table).getByRole("button", { name: /Flushed the cache/ }))
  await screen.findByRole("dialog")
  assert.equal(screen.queryByText(words("audit.panel.ofAdmins")) === null, true)
})

test("a filter that goes leaves the focus on the field of the name", async () => {
  const user = userEvent.setup()
  playServer()
  open("?ledger=acts&action=cache-flush")
  await findTable()
  const field = screen.getByRole("searchbox", { name: words("audit.who.label") })
  screen.getByRole("button", { name: /Action: Flushed the cache/ }).focus()
  await user.keyboard("{Enter}")
  assert.equal(document.activeElement === field, true)
  screen.getByRole("button", { name: words("audit.filter.clear") }).focus()
  await user.keyboard("{Enter}")
  assert.equal(document.activeElement === field, true)
})

test("the menu of a row filters by the recorded name, and by the thing with its kind and action", async () => {
  const user = userEvent.setup()
  playServer({ entry: () => json(ROWS[0]) })
  const { router } = open()
  await user.click(within(await findTable()).getByRole("button", { name: /Flushed the cache/ }))
  await user.click(await screen.findByRole("button", { name: words("audit.panel.actions") }))
  assert.equal(
    (await screen.findAllByRole("menuitem", { name: "Show only rows with the recorded name ada" })).length,
    1,
  )
  await user.click(screen.getByRole("menuitem", { name: words("audit.panel.byObject", { on: "All names" }) }))
  await waitFor(() => assert.equal(router.state.location.searchStr, "?ledger=acts&action=cache-flush&object=all"))
})

test("a row with no way in does not say that it is old", async () => {
  const user = userEvent.setup()
  const row = auditRow({
    row: "r9",
    ledger: "configuration",
    action: "change",
    revision: 9,
    hidden: true,
    how: undefined,
  })
  playServer({ list: () => json({ rows: [row] }), entry: () => json(row) })
  open("", "viewer")
  await user.click(within(await findTable()).getByRole("button", { name: /Changed the settings/ }))
  const panel = await screen.findByRole("dialog")
  await within(panel).findByText("The server does not say.")
  assert.equal(within(panel).queryByText(/older version/) === null, true)
})

test("a long name breaks in the cell of what was done, on a phone and on a tablet", async () => {
  playServer({
    list: () =>
      json({ rows: [auditRow({ ledger: "accounts", action: "rename", object: "a2", detail: "x".repeat(200) })] }),
  })
  open()
  const cell = (await within(await findTable()).findByText(/x{200}/)).closest("td")
  assert.equal(cell?.classList.contains("max-lg:wrap-anywhere"), true)
})

test("a row opens with the keyboard and shows its values, and the focus goes back to it", async () => {
  const user = userEvent.setup()
  const row = ROWS[1] as AuditRow
  const { calls } = playServer({
    entry: () =>
      json({
        ...row,
        client: "192.0.2.7",
        credential: "t-1",
        changed: { files: [{ file: "server.toml", change: "replaced", settings: ["max_retries"] }] },
        values: {
          files: [
            { file: "server.toml", values: { settings: [{ setting: "max_retries", value: { before: 3, after: 4 } }] } },
          ],
        },
      }),
  })
  open()
  const button = within(await findTable()).getByRole("button", { name: /Changed the settings/ })
  button.focus()
  await user.keyboard("{Enter}")
  const panel = await screen.findByRole("dialog", { name: words("audit.action.change") })
  await within(panel).findByRole("heading", { name: /max_retries/ })
  for (const text of ["192.0.2.7", "t-1", "3", "4"]) assert.equal(within(panel).getAllByText(text).length, 1, text)
  assert.equal(
    within(panel).getByRole("link", { name: "Revision 43" }).getAttribute("href"),
    "/settings/audit/?tab=revisions&revision=43",
  )
  assert.equal(callsTo(calls, "GET", "/api/audit/configuration/r43").length, 1)
  await user.keyboard("{Escape}")
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true))
  assert.equal(document.activeElement === button, true)
})

// The forms of the server: one fact in each line, and the risk of the way in one line.
const SAW = [
  "example.org is held since 2026-12-27T08:10:00Z: the key file came from a backup or was here then.",
  "The zone example-org asks for a signature.",
  "",
  `example.org IN DS 34505 13 2 ${"9F".repeat(32)}`,
].join("\n")
const RISK = "Validating clients refuse the zone while the parent or a cache has a DS record of it."

// Opens the panel of an override whose entry has these fields.
async function openOverride(
  fields: { shown?: string; said?: string },
  parts: Partial<AuditRow> = {},
  opener: string | RegExp = /Stopped the signing/,
) {
  const row = auditRow({ row: "c-1", ledger: "overrides", action: "leave", object: "example.org", ...parts })
  playServer({ list: () => json({ rows: [row] }), entry: () => json({ ...row, ...fields }) })
  open()
  await userEvent.setup().click(within(await findTable()).getByRole("button", { name: opener }))
  const panel = await screen.findByRole("dialog", { name: words(`audit.action.${row.action}`) })
  await waitFor(() => assert.equal(panel.querySelectorAll('[data-slot="skeleton"]').length, 0))
  return panel
}

const headingsOf = (panel: HTMLElement) =>
  within(panel)
    .queryAllByRole("heading", { level: 3 })
    .map((heading) => heading.textContent)

const textUnder = (panel: HTMLElement, title: string) =>
  within(panel).getByRole("heading", { level: 3, name: title }).nextElementSibling

test("an override shows what the person saw and what the server said, each with its lines", async () => {
  const panel = await openOverride({ shown: SAW, said: RISK })
  assert.deepEqual(headingsOf(panel), ["What the person saw", "What the server said"])
  assert.equal(textUnder(panel, "What the person saw")?.textContent, SAW)
  assert.equal(textUnder(panel, "What the server said")?.textContent, RISK)
  for (const title of headingsOf(panel)) {
    const classes = textUnder(panel, title)?.className.split(" ") ?? []
    assert.equal(classes.includes("whitespace-pre-wrap") && classes.includes("wrap-anywhere"), true, title)
  }
})

test("an override with one of the two texts, an empty one or none shows no heading for the rest", async () => {
  for (const [fields, titles] of [
    [{ shown: SAW }, ["What the person saw"]],
    [{ said: RISK }, ["What the server said"]],
    [{ shown: "", said: RISK }, ["What the server said"]],
    [{}, []],
  ] as const) {
    const panel = await openOverride(fields)
    assert.deepEqual(headingsOf(panel), titles)
    cleanup()
  }
})

test("the row of a key change says what the person stated, and no other row does", async () => {
  for (const [action, heading] of [
    ["finish", "What the person stated"],
    ["cancel-rollover", "What the person stated"],
    ["state-server", "What the person stated"],
    ["state-parent", "What the person stated"],
    ["serve", "What the server said"],
    ["resume", "What the server said"],
  ] as const) {
    const panel = await openOverride({ said: RISK }, { action }, new RegExp(words(`audit.action.${action}`)))
    assert.deepEqual(headingsOf(panel), [heading], action)
    cleanup()
  }
})

test("a text of the server that looks like HTML stays text", async () => {
  const html = '<img src=x onerror="alert(1)">\n<b>bold</b> &amp; {{name}}'
  const panel = await openOverride({ shown: html, said: html })
  assert.deepEqual(headingsOf(panel), ["What the person saw", "What the server said"])
  for (const title of headingsOf(panel)) {
    const text = textUnder(panel, title)
    assert.equal(text?.textContent, html)
    assert.equal(text?.childElementCount, 0)
  }
  assert.equal(panel.querySelectorAll("img, b").length, 0)
})

test("an override that a restore ended says that nobody knows if it was done, with both texts", async () => {
  const panel = await openOverride({ shown: SAW, said: RISK }, { outcome: "unknown" })
  assert.equal(within(panel).getAllByText("Not known if it was done").length, 1)
  assert.deepEqual(headingsOf(panel), ["What the person saw", "What the server said"])
})

test("the panel of an override waits for its texts, and that of an action does not", async () => {
  for (const [ledger, action, waits] of [
    ["overrides", "leave", true],
    ["acts", "cache-flush", false],
  ] as const) {
    const row = auditRow({ row: "c-1", ledger, action })
    serve((_, path) => {
      if (path === "/api/audit") return json({ rows: [row] })
      if (path.startsWith("/api/audit/")) return new Promise<Response>(() => undefined)
      return path === "/api/accounts" ? json([]) : undefined
    })
    open()
    await userEvent
      .setup()
      .click(within(await findTable()).getByRole("button", { name: new RegExp(words(`audit.action.${action}`)) }))
    const panel = await screen.findByRole("dialog")
    assert.equal(panel.querySelectorAll('[data-slot="skeleton"]').length > 0, waits, ledger)
    cleanup()
  }
})

test("a row that is gone says so, and one that the server cannot read offers a retry", async () => {
  const user = userEvent.setup()
  playServer({
    entry: (path) =>
      path.endsWith("/3")
        ? problem(404, { type: "about:blank", title: "Not Found" })
        : problem(500, { type: "/problems/storage", title: "The audit did not read" }),
  })
  open()
  const table = await findTable()
  await user.click(within(table).getByRole("button", { name: /Flushed the cache/ }))
  await screen.findByText(words("audit.panel.gone"))
  await user.keyboard("{Escape}")
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true))
  await user.click(within(table).getByRole("button", { name: /Changed the settings/ }))
  const panel = await screen.findByRole("dialog", { name: words("audit.action.change") })
  await within(panel).findByText("The audit did not read")
  assert.equal(within(panel).getAllByRole("button", { name: "Try again" }).length, 1)
})

test("a viewer reads no accounts, picks no logins, and learns what is not shown", async () => {
  const user = userEvent.setup()
  const row = auditRow({
    row: "r9",
    ledger: "configuration",
    action: "change",
    revision: 9,
    hidden: true,
    actor: undefined,
  })
  const { calls } = playServer({ list: () => json({ rows: [row] }), entry: () => json(row) })
  open("", "viewer")
  const table = await findTable()
  await user.click(screen.getByRole("combobox", { name: words("audit.filter.ledger") }))
  const choices = (await screen.findAllByRole("option")).map((option) => option.textContent)
  assert.deepEqual(choices, ["Every kind", "Settings and zones", "Actions", "Overrides of signing"])
  await user.keyboard("{Escape}")
  await user.click(within(table).getByRole("button", { name: /Changed the settings/ }))
  await screen.findByText(words("audit.panel.hidden"))
  assert.equal(screen.getByText(words("audit.panel.ofAdmins")).tagName, "P")
  assert.equal(callsTo(calls, "GET", "/api/accounts").length, 0)
})

test("a viewer at the address of the logins reads nothing, and Clear filters shows the list", async () => {
  const user = userEvent.setup()
  const { calls } = playServer()
  open("?ledger=sessions", "viewer")
  await screen.findByText(words("audit.closed"))
  const kind = screen.getByRole("combobox", { name: words("audit.filter.ledger") })
  assert.equal(kind.textContent?.includes("Logins"), true)
  assert.equal(asked(calls).length, 0)
  await user.click(screen.getAllByRole("button", { name: words("audit.filter.clear") }).at(-1) as HTMLElement)
  await findTable()
})

test("an account with no right to the audit sees the refusal of the server", async () => {
  playServer({ list: () => problem(403, { type: "/problems/forbidden", title: "This account cannot read the audit" }) })
  open("", "limited")
  await screen.findByText("This account cannot read the audit")
})

test("a read again that fails keeps the rows and says so", async () => {
  const user = userEvent.setup()
  let fails = false
  playServer({
    list: () =>
      fails ? problem(500, { type: "/problems/storage", title: "The audit did not read" }) : json({ rows: ROWS }),
  })
  open()
  await findTable()
  fails = true
  await user.click(screen.getByRole("button", { name: words("audit.readAgain") }))
  await screen.findByText(/The audit did not read/)
  assert.equal(within(await findTable()).getAllByRole("row").length, 4)
})
