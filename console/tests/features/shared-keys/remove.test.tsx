// "Remove key" of the menu of a row, rendered on the Shared keys page: the question with the uses
// and with none, the toast or the box of each answer, the read after it, the second DELETE after a
// 429, "Remove again" with no question, and where the focus goes. The pure rules have their tests in
// view.test.ts. Each assert compares a text, a number or a boolean.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeEach, test, vi } from "vitest"

import { SharedKeysPage } from "@/features/shared-keys/page"
import i18n from "@/i18n"
import type { TsigKey } from "@/lib/api/tsig-keys"

import { json, problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})

// The toasts of the page, as their kind and their words, with the action of a toast that has one.
type Toast = { kind: string; message: string; description?: string; action?: { label: string; onClick: () => void } }
const toasts: Toast[] = []
vi.mock("sonner", async (original) => {
  const kind = (name: string) => (message: string, options?: { description?: unknown; action?: Toast["action"] }) =>
    void toasts.push({
      kind: name,
      message,
      ...(typeof options?.description === "string" ? { description: options.description } : {}),
      ...(options?.action ? { action: options.action } : {}),
    })
  return {
    ...(await original<typeof import("sonner")>()),
    toast: { success: kind("success"), info: kind("info"), warning: kind("warning"), error: kind("error") },
  }
})
beforeEach(() => {
  toasts.length = 0
})

const NAME = "xfr.example.com"
const AT = Date.UTC(2026, 11, 3, 8, 51, 6) / 1000
const KEY: TsigKey = {
  name: NAME,
  algorithm: "hmac-sha256",
  secret_octets: 32,
  made: true,
  created_at: AT,
  used_by: [],
}
const USES = [{ zone: "home-arpa", setting: "transfer.allow[0].key" }, { setting: "zones.transfer.allow[0].key" }]
const PATH = `/api/tsig-keys/${NAME}`

type Answer = () => Response | Promise<Response>
// The server of the page: GET gives the list with the key, and each DELETE the next answer of its
// queue, the last one again.
function playServer(deletes: Answer[], key: TsigKey = KEY) {
  let count = 0
  return serve((request, path) => {
    if (path === "/api/tsig-keys" && request.method === "GET") return json({ keys: [key], fault: null })
    if (path === PATH && request.method === "DELETE") return deletes[Math.min(count++, deletes.length - 1)]?.()
    return undefined
  })
}

// Opens the page as an admin, and opens the question of the row.
async function ask(deletes: Answer[], key: TsigKey = KEY) {
  const user = userEvent.setup()
  const { calls } = playServer(deletes, key)
  const page = renderPage(SharedKeysPage, { route: "settings/keys", at: "/settings/keys/" })
  const menu = await screen.findByRole("button", { name: words("sharedKeys.actions", { name: NAME }) })
  await user.click(menu)
  await user.click(await screen.findByRole("menuitem", { name: words("sharedKeys.remove") }))
  const question = await screen.findByRole("alertdialog", { name: words("sharedKeys.removeQuestion", { name: NAME }) })
  const reads = () => callsTo(calls, "GET", "/api/tsig-keys").length
  const deleted = () => callsTo(calls, "DELETE", PATH).length
  return { user, page, menu, question, reads, deleted }
}

type Asked = Awaited<ReturnType<typeof ask>>
async function confirm(asked: Asked) {
  const before = asked.reads()
  await asked.user.click(within(asked.question).getByRole("button", { name: words("sharedKeys.remove") }))
  return before
}

test("the question names the key, and lists the settings that use it", async () => {
  const none = await ask([() => json({ name: NAME })])
  assert.ok(within(none.question).getByText(words("sharedKeys.removeText")))
  assert.equal(within(none.question).queryAllByText(words("sharedKeys.removeUses")).length, 0)
  none.page.unmount()

  const used = await ask([() => json({ name: NAME })], { ...KEY, used_by: USES })
  assert.ok(within(used.question).getByText(words("sharedKeys.removeUses")))
  assert.deepEqual(
    within(used.question)
      .getAllByRole("listitem")
      .map((line) => line.textContent),
    ["Zone home-arpa: transfer.allow[0].key", "DNS settings: zones.transfer.allow[0].key"],
  )
})

test("a 200 and a 404 give their toast, read the list again, and move the focus to the title", async () => {
  const cases = [
    [() => json({ name: NAME }), "success", "sharedKeys.removed"],
    [() => problem(404, { type: "/problems/tsig-key-unknown", title: "No such key" }), "info", "sharedKeys.gone"],
  ] as const
  for (const [answer, kind, key] of cases) {
    const asked = await ask([answer])
    const before = await confirm(asked)
    await waitFor(() => assert.equal(toasts.length, 1, key))
    assert.deepEqual(toasts, [{ kind, message: words(key, { name: NAME }) }], key)
    await waitFor(() => assert.equal(asked.reads() > before, true, key))
    const title = screen.getByRole("heading", { level: 1, name: words("sharedKeys.title") })
    await waitFor(() => assert.equal(document.activeElement === title, true, key))
    toasts.length = 0
    asked.page.unmount()
  }
})

test("each refusal gives its error toast, and the focus goes back to the menu of the row", async () => {
  const unavailable = { type: "/problems/unavailable", title: "Nothing answers" }
  const cases = [
    [
      () => problem(503, { type: "/problems/tsig-keys-unwritten", title: "Not written" }),
      words("sharedKeys.removeUnwritten", { name: NAME }),
      true,
    ],
    [() => problem(503, unavailable), unavailable.title, true],
    [() => problem(403, { type: "/problems/forbidden", title: "Not yours" }), "Not yours", false],
    [() => problem(400, { type: "/problems/bad-request", title: "Bad request" }), "Bad request", false],
  ] as const
  for (const [answer, message, reads] of cases) {
    const asked = await ask([answer])
    const before = await confirm(asked)
    await waitFor(() => assert.equal(toasts.length, 1, message))
    assert.deepEqual(
      toasts.map((toast) => `${toast.kind} ${toast.message}`),
      [`error ${message}`],
    )
    await waitFor(() => assert.equal(document.activeElement === asked.menu, true, message))
    // A 400 and a 403 change nothing, so the list does not read again.
    await new Promise((done) => setTimeout(done, 50))
    assert.equal(asked.reads() > before, reads, message)
    toasts.length = 0
    asked.page.unmount()
  }
})

test("one 429 busy gives one more DELETE, and a second gives an error toast", async () => {
  const busy = () => problem(429, { type: "/problems/busy", title: "A change of a key runs" })
  const once = await ask([busy, () => json({ name: NAME })])
  await confirm(once)
  await waitFor(() => assert.equal(toasts.length, 1), { timeout: 3000 })
  assert.equal(once.deleted(), 2)
  assert.equal(toasts[0]?.message, words("sharedKeys.removed", { name: NAME }))
  toasts.length = 0
  once.page.unmount()

  const twice = await ask([busy])
  await confirm(twice)
  await waitFor(() => assert.equal(toasts.length, 1), { timeout: 3000 })
  assert.equal(twice.deleted(), 2)
  assert.equal(`${toasts[0]?.kind} ${toasts[0]?.message}`, "error A change of a key runs")
})

test("an answer that is not sure warns with Remove again, which sends one DELETE with no question", async () => {
  const uncertain = () => problem(503, { type: "/problems/tsig-keys-uncertain", title: "Not sure" })
  const proxy = () => new Response("Bad gateway", { status: 502, headers: { "content-type": "text/html" } })
  for (const answer of [uncertain, proxy]) {
    const asked = await ask([answer, () => json({ name: NAME })])
    await confirm(asked)
    await waitFor(() => assert.equal(toasts.length, 1))
    const [warning] = toasts
    assert.equal(
      `${warning?.kind} ${warning?.message}`,
      `warning ${words("sharedKeys.removeUncertain", { name: NAME })}`,
    )
    assert.equal(warning?.action?.label, words("sharedKeys.removeAgain"))
    warning?.action?.onClick()
    await waitFor(() => assert.equal(toasts.length, 2))
    assert.equal(asked.deleted(), 2)
    assert.equal(screen.queryAllByRole("alertdialog").length, 0)
    assert.equal(toasts[1]?.message, words("sharedKeys.removed", { name: NAME }))
    toasts.length = 0
    asked.page.unmount()
  }
})

test("a key that settings use gets the box Not removed with its lines, which takes the focus and goes on Read again or its close", async () => {
  const inUse = () => problem(409, { type: "/problems/tsig-key-in-use", title: "In use", used_by: USES })
  const asked = await ask([inUse])
  await confirm(asked)
  const box = await screen.findByRole("region", { name: words("sharedKeys.notRemoved") })
  assert.ok(within(box).getByText(words("sharedKeys.inUse", { name: NAME })))
  assert.deepEqual(
    within(box)
      .getAllByRole("listitem")
      .map((line) => line.textContent),
    ["Zone home-arpa: transfer.allow[0].key", "DNS settings: zones.transfer.allow[0].key"],
  )
  // Each line is a link to its setting, named by the whole line.
  assert.deepEqual(
    within(box)
      .getAllByRole("link")
      .map((link) => [link.textContent, link.getAttribute("href")]),
    [
      ["Zone home-arpa: transfer.allow[0].key", "/zones/home-arpa/?panel=transfers"],
      ["DNS settings: zones.transfer.allow[0].key", "/settings/dns/?tab=zones&setting=zones.transfer.allow"],
    ],
  )
  await waitFor(() => assert.equal(document.activeElement === box, true))
  assert.equal(toasts.length, 0)
  await asked.user.click(screen.getByRole("button", { name: words("sharedKeys.readAgain") }))
  await waitFor(() => assert.equal(screen.queryAllByRole("region", { name: words("sharedKeys.notRemoved") }).length, 0))

  // Its own close button takes it away too.
  await asked.user.click(screen.getByRole("button", { name: words("sharedKeys.actions", { name: NAME }) }))
  await asked.user.click(await screen.findByRole("menuitem", { name: words("sharedKeys.remove") }))
  const again = await screen.findByRole("alertdialog")
  await asked.user.click(within(again).getByRole("button", { name: words("sharedKeys.remove") }))
  const shown = await screen.findByRole("region", { name: words("sharedKeys.notRemoved") })
  await asked.user.click(within(shown).getByRole("button", { name: words("feedback.close") }))
  assert.equal(screen.queryAllByRole("region", { name: words("sharedKeys.notRemoved") }).length, 0)
})

test("a setting of server.toml with no field stays plain text in the box, and the question holds no link", async () => {
  const uses = [{ setting: "zones.nosuch[0].key" }, { zone: "a b", setting: "transfer.allow[1].key" }]
  const inUse = () => problem(409, { type: "/problems/tsig-key-in-use", title: "In use", used_by: uses })
  const asked = await ask([inUse], { ...KEY, used_by: uses })
  // The question lists the uses as plain text.
  assert.equal(within(asked.question).getAllByRole("listitem").length, 2)
  assert.equal(within(asked.question).queryAllByRole("link").length, 0)
  await confirm(asked)
  const box = await screen.findByRole("region", { name: words("sharedKeys.notRemoved") })
  assert.equal(within(box).getAllByRole("listitem").length, 2)
  // The id of the zone is percent-encoded, as one part of the path.
  assert.deepEqual(
    within(box)
      .getAllByRole("link")
      .map((link) => link.getAttribute("href")),
    ["/zones/a%20b/?panel=transfers"],
  )
})

test("the question stays open with its buttons off while the DELETE runs", async () => {
  let answer: (response: Response) => void = () => undefined
  const asked = await ask([() => new Promise<Response>((done) => (answer = done))])
  await confirm(asked)
  const question = screen.getByRole("alertdialog", { name: words("sharedKeys.removeQuestion", { name: NAME }) })
  await waitFor(() =>
    assert.equal(
      within(question)
        .getAllByRole("button")
        .every((button) => button.hasAttribute("disabled")),
      true,
    ),
  )
  await asked.user.keyboard("{Escape}")
  assert.equal(screen.queryAllByRole("alertdialog").length, 1)
  answer(json({ name: NAME }))
  await waitFor(() => assert.equal(screen.queryAllByRole("alertdialog").length, 0))
})
