// "New key" of the Shared keys page, rendered at its route: the form and the body of each choice of
// the secret, the refusals under their fields, the second send after a 429, the secret once with
// "Copy" and the armed close, the leave guard, the place of the secret after the answer, and the
// view of a lost answer with its "Try again" and its "Remove key". The pure rules have their tests
// in view.test.ts. Each assert compares a text, a number or a boolean.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeEach, test, vi } from "vitest"

import { SharedKeysPage } from "@/features/shared-keys/page"
import i18n from "@/i18n"
import type { AddedTsigKey, TsigKey, TsigKeys } from "@/lib/api/tsig-keys"

import { type Call, json, problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})

// The toasts of the page, as their kind, their words and their second line.
const toasts: [string, string, string | undefined][] = []
vi.mock("sonner", async (original) => {
  const kind = (name: string) => (message: string, options?: { description?: unknown }) =>
    void toasts.push([name, message, typeof options?.description === "string" ? options.description : undefined])
  return {
    ...(await original<typeof import("sonner")>()),
    toast: { success: kind("success"), info: kind("info"), warning: kind("warning"), error: kind("error") },
  }
})
beforeEach(() => {
  toasts.length = 0
  vi.unstubAllGlobals()
})

const SECRET = "q3Rk1yE0V2hMc2VjcmV0IG9mIHRoZSB0ZXN0IGtleSE="
const NAME = "xfr.example.com"
const AT = Date.UTC(2026, 11, 3, 8, 51, 6) / 1000
const entry = (patch: Partial<TsigKey> = {}): TsigKey => ({
  name: NAME,
  algorithm: "hmac-sha256",
  secret_octets: 32,
  made: true,
  created_at: AT,
  used_by: [],
  ...patch,
})
const OTHER = entry({ name: "old.example.net", made: false, secret_octets: 20 })
const added = (patch: Partial<AddedTsigKey> = {}): AddedTsigKey => ({
  name: NAME,
  algorithm: "hmac-sha256",
  secret_octets: 32,
  made: true,
  created_at: AT,
  durable: true,
  secret_base64: SECRET,
  ...patch,
})
const listOf = (...keys: TsigKey[]): TsigKeys => ({ keys, fault: null })

type Answer = () => Response | Promise<Response>
// The server of the page. GET gives `list`, which a test changes, such as a write that lands. Each
// POST and each DELETE gives the next answer of its queue, and the last one stays.
type Play = { list: Answer; posts?: Answer[]; deletes?: Answer[] }
// The clipboard of the browser, put in place after userEvent.setup, which brings its own. null is a
// browser with none, such as a page over plain HTTP.
type Clipboard = { writeText: (text: string) => Promise<void> } | null
function playServer(play: Play) {
  let posts = 0
  let deletes = 0
  const next = (queue: Answer[] | undefined, count: number) => queue?.[Math.min(count, queue.length - 1)]?.()
  const { calls } = serve((request, path) => {
    if (path === "/api/tsig-keys" && request.method === "GET") return play.list()
    if (path === "/api/tsig-keys" && request.method === "POST") return next(play.posts, posts++)
    if (path.startsWith("/api/tsig-keys/") && request.method === "DELETE") return next(play.deletes, deletes++)
    return undefined
  })
  return { calls, play }
}

const bodiesOf = (calls: readonly Call[]) =>
  callsTo(calls, "POST", "/api/tsig-keys").map((call) => JSON.parse(String(call.init.body)) as unknown)

// The texts that an element names in aria-describedby.
const descriptionOf = (element: HTMLElement) =>
  (element.getAttribute("aria-describedby") ?? "")
    .split(" ")
    .filter(Boolean)
    .map((id) => document.getElementById(id)?.textContent)

// Opens the page as an admin, waits for its read, and opens "New key".
async function openDrawer(play: Play, clipboard?: Clipboard) {
  const user = userEvent.setup()
  if (clipboard !== undefined) vi.stubGlobal("navigator", { ...navigator, clipboard: clipboard ?? undefined })
  const server = playServer(play)
  const page = renderPage(SharedKeysPage, { route: "settings/keys", at: "/settings/keys/" })
  await screen.findByRole("heading", { level: 1, name: words("sharedKeys.title") })
  await waitFor(() => assert.equal(page.queryClient.isFetching(), 0))
  const [button] = screen.getAllByRole("button", { name: words("sharedKeys.new") })
  assert.ok(button)
  await user.click(button)
  const drawer = await screen.findByRole("dialog", { name: words("sharedKeys.newTitle") })
  const name = within(drawer).getByRole("textbox", { name: words("sharedKeys.name") })
  return { user, drawer, name, page, ...server }
}

type Opened = Awaited<ReturnType<typeof openDrawer>>
const add = (opened: Opened) =>
  opened.user.click(within(opened.drawer).getByRole("button", { name: words("sharedKeys.add") }))

async function typeKey(opened: Opened, name = NAME) {
  await opened.user.type(opened.name, name)
}

const secretArea = (opened: Opened, kind: "secretBase64" | "secretText") =>
  within(opened.drawer).getByRole<HTMLTextAreaElement>("textbox", { name: words(`sharedKeys.${kind}`) })

test("the form gives each field its help, with hmac-sha256 and a made secret picked", async () => {
  const opened = await openDrawer({ list: () => json(listOf()) })
  const { drawer, name } = opened
  assert.deepEqual(descriptionOf(name), [words("sharedKeys.nameHelp")])
  assert.equal(name.getAttribute("autocomplete"), "off")
  const algorithm = within(drawer).getByRole("combobox", { name: words("sharedKeys.algorithm") })
  // The button stacks the words of every choice unseen, so it is as wide as the longest one.
  assert.equal(algorithm.querySelector("span > span:not([aria-hidden])")?.textContent, "hmac-sha256")
  assert.deepEqual(descriptionOf(algorithm), [
    words("sharedKeys.algorithms.hmac-sha256"),
    words("sharedKeys.algorithmHelp"),
  ])
  const made = within(drawer).getByRole("radio", { name: words("sharedKeys.secretMade") })
  assert.equal(made.getAttribute("aria-checked"), "true")
  assert.deepEqual(descriptionOf(made), [words("sharedKeys.secretMadeHelp")])
  // A made secret has no text area.
  assert.equal(within(drawer).queryAllByRole("textbox").length, 1)
  assert.equal(
    within(drawer)
      .getByRole("button", { name: words("sharedKeys.add") })
      .getAttribute("type"),
    "submit",
  )
})

test("a made secret sends the name and the algorithm alone, with no value of a hidden choice", async () => {
  const opened = await openDrawer({ list: () => json(listOf()), posts: [() => json(added(), 201)] })
  await typeKey(opened)
  await opened.user.click(within(opened.drawer).getByRole("radio", { name: words("sharedKeys.secretBase64") }))
  await opened.user.type(secretArea(opened, "secretBase64"), "aGlkZGVu")
  await opened.user.click(within(opened.drawer).getByRole("radio", { name: words("sharedKeys.secretMade") }))
  await add(opened)
  await within(opened.drawer).findByText(words("sharedKeys.secretOnce"))
  assert.deepEqual(bodiesOf(opened.calls), [{ name: NAME, algorithm: "hmac-sha256" }])
})

test("each given choice sends its own value alone, and a durable add closes with its toast", async () => {
  const cases = [
    ["secretBase64", "secretText", { secret_base64: "c2VjcmV0" }],
    ["secretText", "secretBase64", { secret_text: "secret" }],
  ] as const
  for (const [kind, hidden, secret] of cases) {
    const value = Object.values(secret)[0] ?? ""
    const answer = added({ made: false, secret_octets: 6, secret_base64: undefined })
    const opened = await openDrawer({ list: () => json(listOf()), posts: [() => json(answer, 201)] })
    await typeKey(opened)
    await opened.user.click(within(opened.drawer).getByRole("radio", { name: words(`sharedKeys.${hidden}`) }))
    await opened.user.type(secretArea(opened, hidden), "the hidden value")
    await opened.user.click(within(opened.drawer).getByRole("radio", { name: words(`sharedKeys.${kind}`) }))
    const area = secretArea(opened, kind)
    for (const attribute of ["autocomplete", "spellcheck", "autocapitalize", "autocorrect"]) {
      assert.equal(area.getAttribute(attribute), attribute === "spellcheck" ? "false" : "off", kind)
    }
    await opened.user.type(area, value)
    await add(opened)
    await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
    assert.deepEqual(bodiesOf(opened.calls), [{ name: NAME, algorithm: "hmac-sha256", ...secret }], kind)
    assert.deepEqual(toasts, [["success", words("sharedKeys.addedToast", { name: NAME }), undefined]], kind)
    toasts.length = 0
    opened.page.unmount()
  }
})

test("an add that is not durable closes with a warning and the line of a key that can be lost", async () => {
  const answer = added({ durable: false, made: false, secret_base64: undefined })
  const opened = await openDrawer({ list: () => json(listOf()), posts: [() => json(answer, 201)] })
  await typeKey(opened)
  await opened.user.click(within(opened.drawer).getByRole("radio", { name: words("sharedKeys.secretText") }))
  await opened.user.type(secretArea(opened, "secretText"), "secret")
  await add(opened)
  await waitFor(() => assert.equal(toasts.length, 1))
  assert.deepEqual(toasts, [
    ["warning", words("sharedKeys.addedNotDurable", { name: NAME }), words("sharedKeys.notDurable")],
  ])
})

test("an empty name or an empty given secret gets the line of the console, and sends nothing", async () => {
  const opened = await openDrawer({ list: () => json(listOf()) })
  await add(opened)
  assert.deepEqual(descriptionOf(opened.name), [words("sharedKeys.nameHelp"), words("sharedKeys.typeName")])
  assert.equal(document.activeElement === opened.name, true)
  await typeKey(opened)
  await opened.user.click(within(opened.drawer).getByRole("radio", { name: words("sharedKeys.secretBase64") }))
  await add(opened)
  const area = secretArea(opened, "secretBase64")
  assert.deepEqual(descriptionOf(area), [words("sharedKeys.secretBase64Help"), words("sharedKeys.typeSecret")])
  await waitFor(() => assert.equal(document.activeElement === area, true))
  assert.equal(bodiesOf(opened.calls).length, 0)
})

test("each refusal of a field shows its words under the field, with the focus there", async () => {
  const cases = [
    [409, "/problems/tsig-key-exists", "name", "made"],
    [422, "/problems/tsig-key-name", "name", "made"],
    [422, "/problems/tsig-algorithm", "algorithm", "made"],
    [422, "/problems/tsig-secret", "secret_base64", "secretBase64"],
    [422, "/problems/tsig-secret", "secret_text", "secretText"],
  ] as const
  for (const [status, type, setting, kind] of cases) {
    const refusal = { type, title: `Refused: ${setting}`, setting }
    const opened = await openDrawer({ list: () => json(listOf()), posts: [() => problem(status, refusal)] })
    await typeKey(opened)
    if (kind !== "made") {
      await opened.user.click(within(opened.drawer).getByRole("radio", { name: words(`sharedKeys.${kind}`) }))
      await opened.user.type(secretArea(opened, kind), "c2VjcmV0")
    }
    await add(opened)
    const field =
      kind !== "made"
        ? secretArea(opened, kind)
        : setting === "algorithm"
          ? within(opened.drawer).getByRole("combobox", { name: words("sharedKeys.algorithm") })
          : opened.name
    await waitFor(() => assert.equal(descriptionOf(field).at(-1), refusal.title, setting))
    await waitFor(() => assert.equal(document.activeElement === field, true, setting))
    // The text area keeps the secret, so the admin can fix it.
    if (kind !== "made") assert.equal((field as HTMLTextAreaElement).value, "c2VjcmV0")
    opened.page.unmount()
  }
})

const BUSY = { type: "/problems/busy", title: "A change of a key runs" }

test("one 429 busy gives one more send, and a second 429 shows at the top", async () => {
  const once = await openDrawer({
    list: () => json(listOf()),
    posts: [() => problem(429, BUSY), () => json(added(), 201)],
  })
  await typeKey(once)
  await add(once)
  await within(once.drawer).findByText(words("sharedKeys.secretOnce"), undefined, { timeout: 3000 })
  assert.equal(bodiesOf(once.calls).length, 2)
  once.page.unmount()

  const twice = await openDrawer({ list: () => json(listOf()), posts: [() => problem(429, BUSY)] })
  await typeKey(twice)
  await add(twice)
  await within(twice.drawer).findByText(BUSY.title, undefined, { timeout: 3000 })
  assert.equal(bodiesOf(twice.calls).length, 2)
})

test("a 503 unwritten shows the words of the console with Try again, which sends once more", async () => {
  const unwritten = { type: "/problems/tsig-keys-unwritten", title: "Not written" }
  const opened = await openDrawer({
    list: () => json(listOf()),
    posts: [() => problem(503, unwritten), () => json(added(), 201)],
  })
  await typeKey(opened)
  await add(opened)
  const line = await within(opened.drawer).findByText(words("sharedKeys.unwritten"))
  await waitFor(() => assert.equal(document.activeElement === line, true))
  await opened.user.click(within(opened.drawer).getByRole("button", { name: words("sharedKeys.tryAgain") }))
  await within(opened.drawer).findByText(words("sharedKeys.secretOnce"))
  assert.equal(bodiesOf(opened.calls).length, 2)
})

// Adds a key whose secret the server makes, and waits for the view of the secret.
async function showSecret(answer: AddedTsigKey = added(), clipboard?: Clipboard) {
  const opened = await openDrawer({ list: () => json(listOf()), posts: [() => json(answer, 201)] }, clipboard)
  await typeKey(opened)
  await add(opened)
  await within(opened.drawer).findByText(words("sharedKeys.secretOnce"))
  return opened
}

const CLAUSE = `key "${NAME}" {\n    algorithm hmac-sha256;\n    secret "${SECRET}";\n};`

test("the secret shows once with the focus on it, and Copy turns into Copied, so Close closes at once", async () => {
  const writeText = vi.fn<(text: string) => Promise<void>>(async () => undefined)
  const opened = await showSecret(added(), { writeText })
  const { drawer, user } = opened
  const secret = within(drawer).getByRole("textbox", { name: words("sharedKeys.secretBase64Label") })
  assert.equal((secret as HTMLTextAreaElement).value, SECRET)
  assert.equal(secret.getAttribute("readonly"), "")
  assert.deepEqual(descriptionOf(secret), [words("sharedKeys.secretOnce")])
  await waitFor(() => assert.equal(document.activeElement === secret, true))
  const clause = within(drawer).getByRole("textbox", { name: words("sharedKeys.keyClause") })
  assert.equal((clause as HTMLTextAreaElement).value, CLAUSE)
  assert.equal(within(drawer).queryAllByText(words("sharedKeys.canBeLost")).length, 0)
  const [copySecret] = within(drawer).getAllByRole("button", { name: words("yourAccount.copy") })
  assert.ok(copySecret)
  await user.click(copySecret)
  assert.deepEqual(writeText.mock.calls, [[SECRET]])
  assert.equal(within(drawer).getAllByRole("button", { name: words("yourAccount.copied") }).length, 1)
  // The footer and the corner of the drawer each have a Close, and each closes at once now.
  const [close] = within(drawer).getAllByRole("button", { name: words("feedback.close") })
  assert.ok(close)
  await user.click(close)
  await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
})

test("a key that is not durable gets the line Can be lost in the view of the secret", async () => {
  const opened = await showSecret(added({ durable: false }))
  assert.equal(
    within(opened.drawer).getByText(words("sharedKeys.canBeLost")).textContent,
    words("sharedKeys.canBeLost"),
  )
  assert.ok(within(opened.drawer).getByText(words("sharedKeys.notDurable"), { exact: false }))
})

test("a copy that fails selects the text, and with no clipboard there is no Copy", async () => {
  const writeText = vi.fn<(text: string) => Promise<void>>(async () => {
    throw new Error("no permission")
  })
  const failing = await showSecret(added(), { writeText })
  const [copy] = within(failing.drawer).getAllByRole("button", { name: words("yourAccount.copy") })
  assert.ok(copy)
  await failing.user.click(copy)
  const secret = within(failing.drawer).getByRole("textbox", { name: words("sharedKeys.secretBase64Label") })
  const area = secret as HTMLTextAreaElement
  assert.equal(`${area.selectionStart}-${area.selectionEnd}`, `0-${SECRET.length}`)
  assert.equal(within(failing.drawer).queryAllByRole("button", { name: words("yourAccount.copied") }).length, 0)
  failing.page.unmount()

  const none = await showSecret(added(), null)
  assert.equal(within(none.drawer).queryAllByRole("button", { name: words("yourAccount.copy") }).length, 0)
})

test("Escape arms the close of the secret with its words, and a second Escape closes", async () => {
  const opened = await showSecret()
  await opened.user.keyboard("{Escape}")
  const armed = await within(opened.drawer).findByRole("button", { name: words("sharedKeys.closeUncopied") })
  assert.equal(armed.textContent, words("sharedKeys.closeUncopied"))
  assert.ok(within(opened.drawer).getByText(words("sharedKeys.closeAgain")))
  await opened.user.keyboard("{Escape}")
  await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
})

test("the leave guard asks with the words of a secret while it shows, and not after Copied", async () => {
  const opened = await showSecret(added(), { writeText: async () => undefined })
  void opened.page.router.navigate({ to: "/zones/" as never })
  const ask = await screen.findByRole("alertdialog")
  assert.equal(within(ask).getByRole("heading").textContent, words("sharedKeys.leaveTitle"))
  assert.ok(within(ask).getByText(words("sharedKeys.leaveText")))
  await opened.user.click(within(ask).getByRole("button", { name: words("feedback.cancel") }))
  await waitFor(() => assert.equal(screen.queryAllByRole("alertdialog").length, 0))
  const [copy] = within(opened.drawer).getAllByRole("button", { name: words("yourAccount.copy") })
  assert.ok(copy)
  await opened.user.click(copy)
  await opened.page.router.navigate({ to: "/zones/" as never })
  assert.equal(opened.page.router.state.location.pathname, "/zones/")
})

test("the leave guard asks with the words of a secret while a made secret is sent, and with the usual words for a typed name", async () => {
  const opened = await openDrawer({ list: () => json(listOf()), posts: [() => new Promise<Response>(() => undefined)] })
  await typeKey(opened)
  void opened.page.router.navigate({ to: "/zones/" as never })
  const typed = await screen.findByRole("alertdialog")
  assert.equal(within(typed).getByRole("heading").textContent, words("unsaved.title"))
  await opened.user.click(within(typed).getByRole("button", { name: words("feedback.cancel") }))
  await waitFor(() => assert.equal(screen.queryAllByRole("alertdialog").length, 0))
  await add(opened)
  await within(opened.drawer).findByRole("button", { name: words("sharedKeys.adding") })
  void opened.page.router.navigate({ to: "/zones/" as never })
  const sending = await screen.findByRole("alertdialog")
  assert.equal(within(sending).getByRole("heading").textContent, words("sharedKeys.leaveTitle"))
})

test("after the answer and after the close, the secret is in no query, no mutation, no storage, no address, no toast and no DOM", async () => {
  const opened = await showSecret()
  const { queryClient, router } = opened.page
  const queries = JSON.stringify(
    queryClient
      .getQueryCache()
      .getAll()
      .map((query) => query.state.data),
  )
  assert.equal(queries.includes(SECRET), false)
  assert.equal(queryClient.getMutationCache().getAll().length, 0)
  const stored = [localStorage, sessionStorage].flatMap((store) =>
    Array.from({ length: store.length }, (_, at) => store.getItem(store.key(at) ?? "") ?? ""),
  )
  assert.equal(stored.join(" ").includes(SECRET), false)
  assert.equal(router.state.location.href.includes(SECRET), false)
  assert.equal(window.location.href.includes(SECRET), false)
  assert.equal(JSON.stringify(toasts).includes(SECRET), false)
  // After the close of the view, no part of the page holds it.
  await opened.user.keyboard("{Escape}")
  await opened.user.keyboard("{Escape}")
  await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
  assert.equal(document.documentElement.outerHTML.includes(SECRET), false)
  assert.equal(queryClient.getMutationCache().getAll().length, 0)
})

// A proxy answers the POST with its own page: the console cannot tell whether the key landed.
const PROXY = () => new Response("Bad gateway", { status: 502, headers: { "content-type": "text/html" } })

// Sends the form and gets a lost answer. `after` is the list that the server holds after the POST.
async function loseAnswer({
  before = listOf(OTHER),
  after,
  secret = "made",
  posts = [PROXY],
  deletes,
  failFirstRead = false,
  closes = false,
}: {
  before?: TsigKeys
  after: () => Response
  secret?: "made" | "secretText"
  posts?: Answer[]
  deletes?: Answer[]
  failFirstRead?: boolean
  // The read closes the drawer, so the view does not stay.
  closes?: boolean
}) {
  const play: Play = {
    list: failFirstRead ? () => problem(503, { type: "/problems/unavailable", title: "No read" }) : () => json(before),
    // The first POST lands or not as `after` says. A test sets the list of a later POST itself.
    posts: posts.map((answer, at) => () => {
      if (at === 0) play.list = after
      return answer()
    }),
    ...(deletes ? { deletes } : {}),
  }
  const opened = await openDrawer(play)
  await typeKey(opened)
  if (secret === "secretText") {
    await opened.user.click(within(opened.drawer).getByRole("radio", { name: words("sharedKeys.secretText") }))
    await opened.user.type(secretArea(opened, "secretText"), "the secret of the peer")
  }
  await add(opened)
  if (closes) return { ...opened, play }
  const title = await within(opened.drawer).findByRole("heading", { level: 2, name: words("sharedKeys.lostTitle") })
  await waitFor(() => assert.equal(document.activeElement === title, true))
  return { ...opened, play }
}

const status = (opened: Opened) => within(opened.drawer).getByRole("status")
const buttonsOf = (opened: Opened) =>
  within(opened.drawer)
    .getAllByRole("button")
    .filter((button) => button.closest("dl") === null)
    .map((button) => button.textContent)
    .filter((text) => text !== words("feedback.close") && text !== "")

test("each read after a lost answer gives its line, in the live region, with its buttons", async () => {
  const peer = entry({ made: false, secret_octets: 21 })
  const cases = [
    [
      "a failed read",
      { after: () => problem(503, { type: "/problems/unavailable", title: "No" }) },
      "lostUnknown",
      ["tryAgain", "readAgain"],
    ],
    ["a fault", { after: () => json({ keys: [], fault: "wrong_mode" }) }, "lostUnknown", ["tryAgain", "readAgain"]],
    ["unsettled", { after: () => json({ keys: [], fault: "unsettled" }) }, "lostUnsettled", ["tryAgain"]],
    ["no such name", { after: () => json(listOf(OTHER)) }, "lostNot", ["tryAgain", "readAgain"]],
    ["a name of before", { before: listOf(entry()), after: () => json(listOf(entry())) }, "lostBefore", ["backToForm"]],
    ["no list before", { failFirstRead: true, after: () => json(listOf(entry())) }, "lostUnsure", ["backToForm"]],
    ["another entry", { after: () => json(listOf(entry({ algorithm: "hmac-sha512" }))) }, "lostOther", ["backToForm"]],
    ["the made key", { after: () => json(listOf(entry())) }, "lostMade", ["remove"]],
    [
      "a given key of another length",
      { secret: "secretText", after: () => json(listOf(peer)) },
      "lostOther",
      ["backToForm"],
    ],
  ] as const
  for (const [label, options, line, buttons] of cases) {
    const opened = await loseAnswer(options)
    await within(status(opened)).findByText(words(`sharedKeys.${line}`, { name: NAME }), undefined, { timeout: 2000 })
    assert.deepEqual(
      buttonsOf(opened),
      buttons.map((key) => words(`sharedKeys.${key}`)),
      label,
    )
    // A key that can be older than the send never gets "Remove key".
    if (line !== "lostMade") {
      assert.equal(
        within(opened.drawer).queryAllByRole("button", { name: words("sharedKeys.remove") }).length,
        0,
        label,
      )
    }
    opened.page.unmount()
  }
})

test("a given key that the read holds closes the drawer with its toast", async () => {
  const peer = entry({ made: false, secret_octets: "the secret of the peer".length })
  const opened = await loseAnswer({ secret: "secretText", after: () => json(listOf(peer)), closes: true })
  await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
  assert.deepEqual(toasts, [["success", words("sharedKeys.lostGiven", { name: NAME }), undefined]])
  opened.page.unmount()
})

test("Back to the form shows the form with its values, and the focus on Name", async () => {
  const opened = await loseAnswer({ before: listOf(entry()), after: () => json(listOf(entry())) })
  await opened.user.click(await within(opened.drawer).findByRole("button", { name: words("sharedKeys.backToForm") }))
  const name = await within(opened.drawer).findByRole("textbox", { name: words("sharedKeys.name") })
  assert.equal((name as HTMLInputElement).value, NAME)
  await waitFor(() => assert.equal(document.activeElement === name, true))
})

test("after unsettled, Try again gets a 409 that reads again, or a 201 with the secret", async () => {
  const exists = { type: "/problems/tsig-key-exists", title: "A key of this name exists", setting: "name" }
  const conflict = await loseAnswer({
    after: () => json({ keys: [], fault: "unsettled" }),
    posts: [PROXY, () => problem(409, exists)],
  })
  await within(status(conflict)).findByText(words("sharedKeys.lostUnsettled"))
  conflict.play.list = () => json(listOf(entry()))
  await conflict.user.click(within(conflict.drawer).getByRole("button", { name: words("sharedKeys.tryAgain") }))
  await within(status(conflict)).findByText(words("sharedKeys.lostMade"))
  conflict.page.unmount()

  const landed = await loseAnswer({
    after: () => json({ keys: [], fault: "unsettled" }),
    posts: [PROXY, () => json(added(), 201)],
  })
  await within(status(landed)).findByText(words("sharedKeys.lostUnsettled"))
  await landed.user.click(within(landed.drawer).getByRole("button", { name: words("sharedKeys.tryAgain") }))
  await within(landed.drawer).findByText(words("sharedKeys.secretOnce"))
})

test("a later send of the name keeps the list of the first unsure send, so a 409 after a 503 can still give Remove key", async () => {
  const exists = { type: "/problems/tsig-key-exists", title: "A key of this name exists", setting: "name" }
  const unavailable = { type: "/problems/unavailable", title: "Not now" }
  const opened = await loseAnswer({
    after: () => json({ keys: [], fault: "unsettled" }),
    posts: [PROXY, () => problem(503, unavailable), () => problem(409, exists)],
  })
  const { drawer, user } = opened
  await within(status(opened)).findByText(words("sharedKeys.lostUnsettled"))
  // The first send made the key. The list of the page holds no sure list now.
  opened.play.list = () => json(listOf(OTHER, entry()))
  await user.click(within(drawer).getByRole("button", { name: words("sharedKeys.tryAgain") }))
  // The 503 goes back to the form, with its own Try again.
  await within(drawer).findByRole("textbox", { name: words("sharedKeys.name") })
  await user.click(within(drawer).getByRole("button", { name: words("sharedKeys.tryAgain") }))
  // The 409 is the answer to a retry: the list before the first send did not hold the name.
  await within(status(opened)).findByText(words("sharedKeys.lostMade"))
  assert.equal(within(drawer).getAllByRole("button", { name: words("sharedKeys.remove") }).length, 1)
  assert.equal(callsTo(opened.calls, "POST", "/api/tsig-keys").length, 3)
})

const IN_USE = {
  type: "/problems/tsig-key-in-use",
  title: "The key is in use",
  used_by: [{ zone: "home-arpa", setting: "transfer.allow[0].key" }],
}

// Gets the crimson line of a made key, asks to remove it, and says yes.
async function removeLost(deletes: Answer[]) {
  const opened = await loseAnswer({ after: () => json(listOf(entry())), deletes })
  await within(status(opened)).findByText(words("sharedKeys.lostMade"))
  await opened.user.click(within(opened.drawer).getByRole("button", { name: words("sharedKeys.remove") }))
  const ask = await screen.findByRole("alertdialog", { name: words("sharedKeys.removeQuestion", { name: NAME }) })
  assert.ok(within(ask).getByText(words("sharedKeys.removeText")))
  await opened.user.click(within(ask).getByRole("button", { name: words("sharedKeys.remove") }))
  return opened
}

test("Remove key of the view goes back to the form after a 200 and a 404, with the focus on Add key", async () => {
  for (const [answer, line] of [
    [() => json({ name: NAME }), "removedAddAgain"],
    [() => problem(404, { type: "/problems/tsig-key-unknown", title: "No such key" }), "goneAddAgain"],
  ] as const) {
    const opened = await removeLost([answer])
    const shown = await within(opened.drawer).findByText(words(`sharedKeys.${line}`))
    assert.equal(shown.getAttribute("role"), "status")
    const name = within(opened.drawer).getByRole("textbox", { name: words("sharedKeys.name") })
    assert.equal((name as HTMLInputElement).value, NAME)
    const button = within(opened.drawer).getByRole("button", { name: words("sharedKeys.add") })
    await waitFor(() => assert.equal(document.activeElement === button, true))
    assert.equal(callsTo(opened.calls, "DELETE", `/api/tsig-keys/${NAME}`).length, 1)
    opened.page.unmount()
  }
})

test("Remove key of the view gives the line of each other answer", async () => {
  const cases = [
    ["409 in use", [() => problem(409, IN_USE)], words("sharedKeys.inUse", { name: NAME }), [], 1],
    ["429 twice", [() => problem(429, BUSY)], words("sharedKeys.lostRuns"), ["remove"], 2],
    [
      "503 uncertain",
      [() => problem(503, { type: "/problems/tsig-keys-uncertain", title: "Uncertain" })],
      words("sharedKeys.removeUncertain", { name: NAME }),
      ["removeAgain"],
      1,
    ],
    ["502 of a proxy", [PROXY], words("sharedKeys.removeUncertain", { name: NAME }), ["removeAgain"], 1],
  ] as const
  for (const [label, deletes, line, buttons, sends] of cases) {
    const opened = await removeLost([...deletes])
    await within(status(opened)).findByText(line, undefined, { timeout: 3000 })
    assert.deepEqual(
      buttonsOf(opened),
      buttons.map((key) => words(`sharedKeys.${key}`)),
      label,
    )
    assert.equal(callsTo(opened.calls, "DELETE", `/api/tsig-keys/${NAME}`).length, sends, label)
    if (label === "409 in use") {
      const uses = within(status(opened))
        .getAllByRole("listitem")
        .map((use) => use.textContent)
      assert.deepEqual(uses, ["Zone home-arpa: transfer.allow[0].key"])
    }
    opened.page.unmount()
  }
})

test("while Remove key of the view runs, the leave guard does not ask with the words of a secret", async () => {
  const opened = await removeLost([() => new Promise<Response>(() => undefined)])
  await waitFor(() => assert.equal(callsTo(opened.calls, "DELETE", `/api/tsig-keys/${NAME}`).length, 1))
  void opened.page.router.navigate({ to: "/zones/" as never })
  await waitFor(() => assert.equal(opened.page.router.state.location.pathname, "/zones/"))
  assert.equal(screen.queryAllByText(words("sharedKeys.leaveTitle")).length, 0)
  assert.equal(screen.queryAllByText(words("sharedKeys.leaveText")).length, 0)
})

const TYPED = "the secret of the peer"
const NOT_THERE = { after: () => json(listOf(OTHER)), secret: "secretText" as const, posts: [PROXY] }

test("a page that hides empties a typed secret in the same turn, of both choices, and keeps the name", async () => {
  const opened = await openDrawer({ list: () => json(listOf()) })
  const { user, drawer, name } = opened
  await typeKey(opened)
  for (const kind of ["secretText", "secretBase64"] as const) {
    await user.click(within(drawer).getByRole("radio", { name: words(`sharedKeys.${kind}`) }))
    await user.type(secretArea(opened, kind), TYPED)
  }
  window.dispatchEvent(new Event("pagehide"))
  assert.equal(secretArea(opened, "secretBase64").value, "")
  await user.click(within(drawer).getByRole("radio", { name: words("sharedKeys.secretText") }))
  assert.equal(secretArea(opened, "secretText").value, "")
  assert.equal((name as HTMLInputElement).value, NAME)
})

test("Try again after a lost answer sends the same typed secret once more", async () => {
  const opened = await loseAnswer(NOT_THERE)
  await opened.user.click(await within(opened.drawer).findByRole("button", { name: words("sharedKeys.tryAgain") }))
  await waitFor(() => assert.equal(bodiesOf(opened.calls).length, 2))
  const body = { name: NAME, algorithm: "hmac-sha256", secret_text: TYPED }
  assert.deepEqual(bodiesOf(opened.calls), [body, body])
})

test("Try again after the page was hidden sends nothing, and the form asks for the secret again", async () => {
  const opened = await loseAnswer(NOT_THERE)
  const again = await within(opened.drawer).findByRole("button", { name: words("sharedKeys.tryAgain") })
  window.dispatchEvent(new Event("pagehide"))
  await opened.user.click(again)
  await within(opened.drawer).findByText(words("sharedKeys.typeSecret"))
  const area = secretArea(opened, "secretText")
  await waitFor(() => assert.equal(document.activeElement === area, true))
  assert.equal(area.value, "")
  assert.equal(bodiesOf(opened.calls).length, 1)
  // The form works on with a secret that the user types again.
  await opened.user.type(area, "another secret")
  await add(opened)
  await waitFor(() => assert.equal(bodiesOf(opened.calls).length, 2))
  assert.deepEqual(bodiesOf(opened.calls)[1], {
    name: NAME,
    algorithm: "hmac-sha256",
    secret_text: "another secret",
  })
})

test("a made secret that shows stays when the page hides, because the server shows it only once", async () => {
  const opened = await showSecret()
  window.dispatchEvent(new Event("pagehide"))
  const area = within(opened.drawer).getByRole<HTMLTextAreaElement>("textbox", {
    name: words("sharedKeys.secretBase64Label"),
  })
  assert.equal(area.value, SECRET)
})
