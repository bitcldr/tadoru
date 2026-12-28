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

const openSecret = (name: string) =>
  userEvent.click(
    screen.getByRole("button", { name: i18n.t("secrets.open", { secret: words(`secrets.name.${name}`) }) }),
  )

test("a click on a secret opens its detail with its age, its day, its page and its command", async () => {
  playServer(list)
  openPage()
  await findTable()
  await openSecret("tls_pkcs12_password")
  const panel = await screen.findByRole("dialog", { name: words("secrets.name.tls_pkcs12_password") })
  // The panel hides its description, so what the secret is for stands in the text.
  const [about] = within(panel).queryAllByText(words("secrets.is.tls_pkcs12_password"))
  assert.equal(about?.className.includes("sr-only"), false)
  assert.equal(within(panel).queryAllByText("12 days ago").length, 1)
  assert.equal(within(panel).queryAllByText("2026-12-16 12:00:00").length, 1)
  assert.equal(within(panel).queryAllByText("This node").length, 1)
  assert.equal(
    within(panel).getByRole("link", { name: "Open This node" }).getAttribute("href"),
    "/settings/node/?setting=tls_pkcs12_password",
  )
  const command = within(panel).getByRole("textbox", { name: words("secrets.command") }) as HTMLTextAreaElement
  assert.equal(command.value, "tadoru secret set tls_pkcs12_password")
  assert.equal(command.readOnly, true)
})

test("the detail of a file with a wrong mode says what is wrong and what to correct", async () => {
  playServer(list)
  openPage()
  await findTable()
  await openSecret("oidc_client_secret")
  const panel = await screen.findByRole("dialog", { name: words("secrets.name.oidc_client_secret") })
  assert.equal(within(panel).queryAllByText(words("secrets.wrong.wrong_mode")).length, 1)
  assert.equal(within(panel).queryAllByText(words("secrets.fix.mode")).length, 1)
  assert.equal(within(panel).queryAllByRole("link").length, 0)
})

test("the open detail follows a new read of the list", async () => {
  playServer(list, () => json({ secrets: SECRET_LIST.map((entry) => ({ ...entry, reason: "unfinished" })) }))
  const { queryClient } = openPage()
  await findTable()
  await openSecret("tsig_keys")
  const panel = await screen.findByRole("dialog", { name: words("secrets.name.tsig_keys") })
  assert.equal(within(panel).queryAllByText("Set").length, 1)
  await queryClient.invalidateQueries()
  await within(panel).findByText("Not known")
  assert.equal(within(panel).queryAllByText("Set").length, 0)
})

test("a 403 takes the older list out of the cache, so a later failure does not bring it back", async () => {
  const { calls } = playServer(
    list,
    () => problem(403, { type: "about:blank", title: "Forbidden" }),
    () => problem(503, UNAVAILABLE),
  )
  openPage()
  await findTable()
  await readAgain()
  await screen.findByText(words("accounts.adminOnly"))
  await readAgain()
  await screen.findByRole("button", { name: words("feedback.tryAgain") })
  assert.equal(callsTo(calls, "GET", "/api/secrets").length, 3)
  assert.equal(screen.queryAllByRole("table").length, 0)
})

test("the detail of an ACME account key that is not set has no command and no title of a change", async () => {
  playServer(() => json({ secrets: [{ ...SECRET_LIST[4], set: false, changed_at: undefined }] }))
  openPage()
  await findTable()
  await openSecret("acme_account_key")
  const panel = await screen.findByRole("dialog", { name: words("secrets.name.acme_account_key") })
  assert.equal(within(panel).queryAllByText(words("secrets.fix.firstOrder")).length, 1)
  assert.equal(within(panel).queryAllByText(words("secrets.howTitle")).length, 0)
  assert.equal(within(panel).queryAllByRole("textbox").length, 0)
})
