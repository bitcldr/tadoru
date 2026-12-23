// The Shared keys page, rendered at its route: the states of the read, the table, the box of a key
// file that does not read, and what each role gets. The pure rules have their tests in
// view.test.ts and words.test.ts. Each assert compares a text, a number or a boolean.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { faultGroup } from "@/features/shared-keys/view"
import { SharedKeysPage } from "@/features/shared-keys/page"
import i18n from "@/i18n"
import type { TsigFault, TsigKey, TsigKeys } from "@/lib/api/tsig-keys"
import * as session from "@/lib/session/store"

import { json, problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})

const AT = Date.UTC(2026, 11, 3, 8, 51, 6) / 1000
const MADE: TsigKey = {
  name: "xfr.example.com",
  algorithm: "hmac-sha256",
  secret_octets: 32,
  made: true,
  created_at: AT,
  used_by: [],
}
const GIVEN: TsigKey = {
  name: "old.example.net",
  algorithm: "hmac-sha1",
  secret_octets: 20,
  made: false,
  created_at: AT,
  used_by: [{ zone: "home-arpa", setting: "transfer.allow[0].key" }, { setting: "zones.transfer.allow[0].key" }],
}
const LIST: TsigKeys = { keys: [MADE, GIVEN], fault: null }

const FAULTS: readonly TsigFault[] = [
  "link",
  "not_a_file",
  "wrong_owner",
  "wrong_mode",
  "too_large",
  "unread",
  "not_toml",
  "version",
  "bad_entry",
  "duplicate",
  "too_many",
  "directory_link",
  "directory_not_a_directory",
  "directory_wrong_owner",
  "directory_wrong_mode",
  "directory_unread",
  "unsettled",
]

// The server of the page: each read of the list gives the next answer, and the last one stays.
function playServer(...answers: (() => Response | Promise<Response>)[]) {
  let reads = 0
  return serve((request, path) => {
    if (path !== "/api/tsig-keys" || request.method !== "GET") return undefined
    const answer = answers[Math.min(reads, answers.length - 1)]
    reads += 1
    return answer?.()
  })
}

const openPage = () => renderPage(SharedKeysPage, { route: "settings/keys", at: "/settings/keys/" })
const UNAVAILABLE = { type: "/problems/unavailable", title: "Nothing answers", detail: "nothing answers the routes" }

test("while the list loads, the title and the intro show over the loading rows", async () => {
  playServer(() => new Promise<Response>(() => undefined))
  openPage()
  await screen.findByRole("heading", { level: 1, name: words("sharedKeys.title") })
  assert.ok(screen.getByText(words("sharedKeys.intro")))
  assert.ok(screen.getByText(words("feedback.loading")))
  assert.equal(screen.queryByRole("table") === null, true)
})

test("the table gives each key its name, algorithm, secret, time and uses, and no secret", async () => {
  playServer(() => json(LIST))
  openPage()
  const table = await screen.findByRole("table", { name: words("sharedKeys.title") })
  const heads = within(table)
    .getAllByRole("columnheader")
    .map((head) => head.textContent)
  assert.deepEqual(heads, [
    words("sharedKeys.name"),
    words("sharedKeys.algorithm"),
    words("sharedKeys.secret"),
    words("sharedKeys.added"),
    words("sharedKeys.usedBy"),
    // The menu of the row of an admin has no header.
    "",
  ])
  const rows = within(table).getAllByRole("row").slice(1)
  assert.equal(rows.length, 2)
  const [made, given] = rows
  assert.ok(made && given)
  assert.ok(within(made).getAllByText("xfr.example.com").length > 0)
  assert.ok(within(made).getAllByText(words("sharedKeys.made", { count: 32 })).length > 0)
  assert.ok(within(made).getAllByText("2026-12-03 08:51:06").length > 0)
  assert.ok(within(made).getAllByText(words("sharedKeys.usedByNone")).length > 0)
  assert.ok(within(given).getAllByText(words("sharedKeys.given", { count: 20 })).length > 0)
  // A known algorithm opens its plain words.
  const [algorithm] = within(given).getAllByRole("button", { name: "hmac-sha1" })
  assert.ok(algorithm)
  await userEvent.click(algorithm)
  assert.ok(await screen.findByText(words("sharedKeys.algorithms.hmac-sha1")))
})

test("the count of the uses opens a plain line for each setting", async () => {
  playServer(() => json(LIST))
  openPage()
  const table = await screen.findByRole("table", { name: words("sharedKeys.title") })
  const [count] = within(table).getAllByRole("button", { name: "2" })
  assert.ok(count)
  await userEvent.click(count)
  const tip = await screen.findByRole("dialog", { name: words("sharedKeys.usesOf", { name: "old.example.net" }) })
  const lines = within(tip)
    .getAllByRole("listitem")
    .map((line) => line.textContent)
  assert.deepEqual(lines, ["Zone home-arpa: transfer.allow[0].key", "DNS settings: zones.transfer.allow[0].key"])
  // Only the box "Not removed" links a line to its setting.
  assert.equal(within(tip).queryAllByRole("link").length, 0)
})

test("an algorithm that the console does not know shows as it is, with no tip", async () => {
  playServer(() => json({ keys: [{ ...MADE, algorithm: "hmac-sha3-256" }], fault: null }))
  openPage()
  const table = await screen.findByRole("table", { name: words("sharedKeys.title") })
  assert.ok(within(table).getAllByText("hmac-sha3-256").length > 0)
  assert.equal(within(table).queryAllByRole("button", { name: "hmac-sha3-256" }).length, 0)
})

test("a failed read shows the words of the server and Try again, which reads again", async () => {
  const { calls } = playServer(
    () => problem(503, UNAVAILABLE),
    () => json(LIST),
  )
  openPage()
  await screen.findByText(UNAVAILABLE.detail)
  await userEvent.click(screen.getByRole("button", { name: words("feedback.tryAgain") }))
  await screen.findByRole("table", { name: words("sharedKeys.title") })
  assert.equal(callsTo(calls, "GET", "/api/tsig-keys").length, 2)
})

test("a failed read after a table keeps the table with the problem above it", async () => {
  playServer(
    () => json(LIST),
    () => problem(503, UNAVAILABLE),
  )
  openPage()
  await screen.findByRole("table", { name: words("sharedKeys.title") })
  await userEvent.click(screen.getByRole("button", { name: words("sharedKeys.readAgain") }))
  await screen.findByText(UNAVAILABLE.title)
  assert.ok(screen.getByRole("table", { name: words("sharedKeys.title") }))
})

test("an empty list says what goes there, to an admin and to an operator", async () => {
  for (const role of ["admin", "operator"] as const) {
    playServer(() => json({ keys: [], fault: null }))
    const view = openPage()
    if (role === "operator") session.set({ identity: { id: "2", user: "opal", role }, csrf: "token-2" })
    await screen.findByText(words("sharedKeys.emptyTitle"))
    assert.ok(screen.getByText(words("sharedKeys.emptyText")))
    assert.equal(screen.queryAllByText(words("sharedKeys.adminOnly")).length, role === "operator" ? 1 : 0, role)
    view.unmount()
  }
})

test("each of the 17 faults, and a word that the console does not know, gives its box with the fix of its group", async () => {
  for (const word of [...FAULTS, "melted"]) {
    playServer(() => json({ keys: [], fault: word }))
    const view = openPage()
    const box = await screen.findByRole("region", { name: words("sharedKeys.cannotRead") })
    const what =
      word === "melted" ? words("sharedKeys.fault.other", { reason: word }) : words(`sharedKeys.fault.${word}`)
    assert.ok(within(box).getByText(what), word)
    assert.ok(within(box).getByText(words(`sharedKeys.faultFix.${faultGroup(word)}`)), word)
    assert.ok(within(box).getByText(words("sharedKeys.faultNoKey")), word)
    assert.equal(screen.queryByRole("table") === null, true, word)
    view.unmount()
  }
})

test("a viewer sees the closed page, and the page sends no read", async () => {
  const { calls } = playServer(() => json(LIST))
  const { queryClient } = openPage()
  // renderPage sets the session of an admin, and the viewer takes its place before the page renders.
  session.set({ identity: { id: "3", user: "vic", role: "viewer" }, csrf: "token-3" })
  await screen.findByText(words("sharedKeys.closed"))
  for (let round = 0; round < 2; round += 1) {
    await waitFor(() => assert.equal(queryClient.isFetching(), 0))
    await new Promise((done) => setTimeout(done, 20))
  }
  assert.equal(callsTo(calls, "GET", "/api/tsig-keys").length, 0)
  assert.equal(screen.queryByRole("table") === null, true)
})

test("an operator gets the table and Read again, with no New key and no menu", async () => {
  playServer(() => json(LIST))
  openPage()
  session.set({ identity: { id: "2", user: "opal", role: "operator" }, csrf: "token-2" })
  await screen.findByRole("table", { name: words("sharedKeys.title") })
  assert.ok(screen.getByText(words("sharedKeys.adminOnly")))
  assert.ok(screen.getByRole("button", { name: words("sharedKeys.readAgain") }))
  assert.equal(screen.queryAllByRole("button", { name: words("sharedKeys.new") }).length, 0)
  assert.equal(
    screen.queryAllByRole("button", { name: words("sharedKeys.actions", { name: "xfr.example.com" }) }).length,
    0,
  )
})
