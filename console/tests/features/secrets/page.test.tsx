// The page Secrets, rendered at its route: the table, the states of the read, and what the page never shows.
// Who can open it has its tests in tests/app/. Each assert compares a text, a number or a boolean.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, test, vi } from "vitest"

import { SecretsPage } from "@/features/secrets/page"
import i18n from "@/i18n"

import { LIST_AT, SECRET_LIST } from "../../fixtures/secret-list.ts"
import { json, problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

const words = (key: string) => i18n.t(key)
const UNAVAILABLE = { type: "/problems/unavailable", title: "Nothing answers", detail: "nothing answers the routes" }

afterEach(() => {
  vi.useRealTimers()
})

// The server of the page: each read of the list gives the next answer, and the last one stays.
function playServer(...answers: (() => Response | Promise<Response>)[]) {
  let reads = 0
  return serve((request, path) => {
    if (path !== "/api/secrets" || request.method !== "GET") return undefined
    const answer = answers[Math.min(reads, answers.length - 1)]
    reads += 1
    return answer?.()
  })
}

function openPage() {
  vi.useFakeTimers({ toFake: ["Date"], now: LIST_AT })
  return renderPage(SecretsPage, { route: "settings/secrets", at: "/settings/secrets/" })
}
const list = () => json({ secrets: SECRET_LIST })
const findTable = () => screen.findByRole("table", { name: words("secrets.title") })
const rowsOf = (table: HTMLElement) => within(table).getAllByRole("row").slice(1)
const cellsOf = (row: HTMLElement) =>
  within(row)
    .getAllByRole("cell")
    .slice(1)
    .map((cell) => cell.textContent)
const readAgain = () => userEvent.click(screen.getByRole("button", { name: words("secrets.readAgain") }))

test("the table has one row for each secret, in the order of the server, with its state, age and scope", async () => {
  const { calls } = playServer(list)
  openPage()
  const table = await findTable()
  assert.deepEqual(
    within(table)
      .getAllByRole("columnheader")
      .map((head) => head.textContent),
    ["Secret", "State", "Changed", "Used by"],
  )
  assert.deepEqual(rowsOf(table).map(cellsOf), [
    ["Set", "12 days ago", "This node"],
    ["Not set", "", "This node"],
    ["Not readable", "", "Every node"],
    ["Set", "8 months ago", "Every node"],
    ["Set", "3 years ago", "This node"],
    ["Not readable", "", "This node"],
    ["Set", "Time not known", "This node"],
    ["Set", "1 day ago", "This node"],
    ["Not known", "", "Every node"],
    ["Not set", "", "This node"],
  ])
  assert.equal(screen.queryAllByText(words("secrets.unfinished")).length, 1)
  assert.equal(screen.getByRole("link", { name: words("nav.accounts") }).getAttribute("href"), "/settings/accounts/")
  assert.equal(callsTo(calls, "GET", "/api/secrets").length, 1)
})

test("with no row in Not known, the page has no line about it", async () => {
  playServer(() => json({ secrets: SECRET_LIST.filter(({ reason }) => reason !== "unfinished") }))
  openPage()
  await findTable()
  assert.equal(screen.queryAllByText(words("secrets.unfinished")).length, 0)
})

test("an old secret looks the same as a new one", async () => {
  playServer(list)
  openPage()
  const rows = rowsOf(await findTable())
  const looks = [4, 7].map((index) =>
    [rows[index]!, ...rows[index]!.querySelectorAll("*")].map((part) => part.getAttribute("class")).join("|"),
  )
  assert.equal(looks[0], looks[1])
})

test("a field that the page does not know is nowhere on the page", async () => {
  playServer(() => json({ secrets: SECRET_LIST.map((entry) => ({ ...entry, value: "MARKED", length: "MARKED" })) }))
  openPage()
  await findTable()
  assert.equal(document.body.innerHTML.includes("MARKED"), false)
})

test("a failed first read shows the words of the server with Try again, and no table", async () => {
  playServer(() => problem(503, UNAVAILABLE), list)
  openPage()
  const retry = await screen.findByRole("button", { name: words("feedback.tryAgain") })
  assert.equal(screen.queryAllByRole("table").length, 0)
  await userEvent.click(retry)
  assert.equal(rowsOf(await findTable()).length, 10)
})

test("an entry that does not read takes the whole table away", async () => {
  playServer(() => json({ secrets: [SECRET_LIST[0], { ...SECRET_LIST[1], set: undefined }] }))
  openPage()
  await screen.findByRole("button", { name: words("feedback.tryAgain") })
  assert.equal(screen.queryAllByRole("table").length, 0)
})

test("a failed read after a good one keeps the rows, with the problem over them", async () => {
  const { calls } = playServer(list, () => problem(503, UNAVAILABLE))
  openPage()
  await findTable()
  await readAgain()
  await screen.findByRole("alert")
  assert.equal(callsTo(calls, "GET", "/api/secrets").length, 2)
  assert.equal(rowsOf(await findTable()).length, 10)
})

test("a 403 after a good read takes the rows away and says who can see the page", async () => {
  playServer(list, () => problem(403, { type: "about:blank", title: "Forbidden" }))
  openPage()
  await findTable()
  await readAgain()
  await screen.findByText(words("accounts.adminOnly"))
  await waitFor(() => assert.equal(screen.queryAllByRole("table").length, 0))
})
