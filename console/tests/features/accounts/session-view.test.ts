// The rows of the sessions: the short name of a browser, the address, and the times.
import assert from "node:assert/strict"
import { test } from "node:test"

import { browserName, sessionRows } from "../../../features/accounts/session-view.ts"
import type { AccountRow } from "../../../lib/api/accounts.ts"
import type { SessionRow } from "../../../lib/api/sessions.ts"
import { withZone } from "../../helpers.ts"

const on = (browser: string, system: string) => ({ key: "sessions.browserOn", values: { browser, system } })
const CHROME =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Safari/537.36"

test("the common browsers get a short name with their system", () => {
  const cases: [string, ReturnType<typeof on>][] = [
    ["Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0", on("Firefox", "Linux")],
    [CHROME, on("Chrome", "Windows")],
    [`${CHROME} Edg/143.0`, on("Edge", "Windows")],
    [`${CHROME} OPR/120.0`, on("Opera", "Windows")],
    [
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15",
      on("Safari", "macOS"),
    ],
    [
      "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/143.0 Mobile/15E148 Safari/604.1",
      on("Chrome", "iPhone"),
    ],
    [
      "Mozilla/5.0 (Linux; Android 16; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Mobile Safari/537.36",
      on("Chrome", "Android"),
    ],
  ]
  for (const [agent, name] of cases) assert.deepEqual(browserName(agent), name, agent)
})

test("a text with no known browser or no known system shows as it is, and no text says so", () => {
  for (const agent of ["curl/8.5.0", "<b>Firefox/1</b>", "x".repeat(200), "Mozilla/5.0"]) {
    assert.equal(browserName(agent), agent)
  }
  for (const agent of [undefined, null, "", "  "]) {
    assert.deepEqual(browserName(agent), { key: "sessions.unknown", values: {} })
  }
})

test("the rows keep the order of the server, with the name of the account and the times of the browser", () => {
  const at = Date.UTC(2026, 11, 28, 12) / 1000
  const row: SessionRow = { id: "b", account: "2", created_at: at, expires_at: at + 28_800, current: false }
  const sessions = [
    { ...row, client: "192.168.1.20", agent: "curl/8.5.0", last_used_at: at + 60, current: true },
    { ...row, id: "a", account: "9", client: "uid:1000" },
    { ...row, id: "c", client: null },
  ]
  const accounts = [{ id: "2", name: "grace" }] as AccountRow[]
  const rows = withZone("UTC", () => sessionRows(sessions, accounts))
  assert.deepEqual(rows[0], {
    id: "b",
    accountId: "2",
    account: "grace",
    address: "192.168.1.20",
    browser: "curl/8.5.0",
    agent: "curl/8.5.0",
    loggedIn: "12-28 12:00:00",
    lastUsed: "12-28 12:01:00",
    ends: "12-28 20:00:00",
    current: true,
  })
  assert.deepEqual(
    rows.map((each) => [each.id, each.account, each.address, each.lastUsed]),
    [
      ["b", "grace", "192.168.1.20", "12-28 12:01:00"],
      ["a", "9", { key: "sessions.machine", values: {} }, { key: "sessions.notUsed", values: {} }],
      ["c", "grace", { key: "sessions.unknown", values: {} }, { key: "sessions.notUsed", values: {} }],
    ],
  )
})
