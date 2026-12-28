// The row "Transfer identity" of This node, IdentityRow of features/settings/identity-row.tsx,
// rendered. Its rules are in features/settings/transfer-identity.ts, with their own tests. These
// tests hold what the component adds: the read, the pin with no key and no certificate, the make,
// the replace whose question reads first and names the pin that goes, the doubt after an answer that
// leaves the server open, one change for a double click, the focus, the read that a viewer never
// sends, the reason of an identity that does not read, and the two columns of a field. Each assert
// compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { act, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test, vi } from "vitest"

import { CONTROL, LABEL, ROW, TEXT } from "@/features/settings/field"
import { IdentityRow } from "@/features/settings/identity-row"
import { makeQueryClient } from "@/lib/api/query-client"
import type { Role } from "@/lib/session/store"

import { english, json, problem, sessionOf } from "../../helpers.ts"
import { callsTo, serve } from "../../render-page.tsx"

const words = (key: string) => String(english(`settings.transferIdentity.${key}`))
const PATH = "/api/node/transfer-identity"
const BUTTON_ID = "setting-node-transfer_identity"
const OLD = {
  certificate: "-----BEGIN CERTIFICATE-----\nMIIBold\n-----END CERTIFICATE-----\n",
  certificate_sha256: "3F:9A:C1",
  not_after: 2_111_360_000,
  not_before: 1_796_000_000,
  public_key_sha256: "b2xkUGluOHcxYjRrNVEwRzdkWEo5YTJ5UWU2THdUM3I=",
}
const NEW = {
  ...OLD,
  certificate_sha256: "AA:BB:CC",
  public_key_sha256: "bmV3UGluOHcxYjRrNVEwRzdkWEo5YTJ5UWU2THdUM3I=",
}
// The words of the server for an identity that does not read, as a full view gets them: the reason,
// then the advice of the API, which the page does not show.
const REASON = "pki/transfer-client/0000000000000000000000000000dead is missing, and current names it"
const UNREADABLE_DETAIL = `the client identity of transfers does not read: ${REASON}. \`POST /api/node/transfer-identity\` with \`{"replace": true, "pin": null}\` makes a new one, with a new pin, and each primary that pins the old one then refuses this node until it gets the new pin`

type Answer = (request: Request) => Response | Promise<Response>

const made =
  (identity: typeof OLD): Answer =>
  () =>
    json(identity)
const busy: Answer = () => problem(503, { type: "/problems/transfer-identity-busy", title: "Busy" })
const absent: Answer = () => problem(404, { type: "/problems/transfer-identity-absent", title: "None" })
const unreadable: Answer = () =>
  problem(503, { type: "/problems/transfer-identity-unreadable", title: "Does not read", detail: UNREADABLE_DETAIL })
// A read that answers only when the page gives it up.
const held: Answer = (request) =>
  new Promise((resolve) => request.signal.addEventListener("abort", () => resolve(busy(request))))
const took =
  (replaced: boolean): Answer =>
  () =>
    json({ ...NEW, replaced }, 201)
const uncertain: Answer = () => problem(503, { type: "/problems/transfer-identity-uncertain", title: "Not known" })
const makeBusy: Answer = () => problem(429, { type: "/problems/busy", title: "Busy" })
const lost: Answer = () => Promise.reject(new TypeError("Failed to fetch"))
const unwritten: Answer = () => problem(503, { type: "/problems/transfer-identity-unwritten", title: "Not written" })
const moved: Answer = () =>
  problem(409, {
    type: "/problems/transfer-identity-moved",
    title: "Another identity is in force",
    detail: `the identity in force has the pin ${NEW.public_key_sha256}. Read GET, and ask again`,
  })

// An answer that waits until the test opens it, or until the page gives it up.
function gate(answer: Answer): { answer: Answer; open: () => void } {
  let opened: () => void = () => {}
  const until = new Promise<void>((resolve) => (opened = resolve))
  return {
    answer: (request) =>
      new Promise((resolve) => {
        request.signal.addEventListener("abort", () => resolve(busy(request)))
        void until.then(() => resolve(answer(request)))
      }),
    open: () => opened(),
  }
}

// The row for the role, against a server that gives the reads of `reads` in order, and then the last
// one again, and the answers of `makes` to the POSTs in order. The health names an identity that does
// not read, with its reason.
function shown(role: Role, reads: Answer[], makes: Answer[] = [took(true)]) {
  let read = 0
  let make = 0
  const { calls } = serve((request, path) => {
    if (path === "/api/health") {
      return json({
        live: true,
        revision: 1,
        listen: [],
        upstreams: 1,
        query_log: "ready",
        transfer_identity: { state: "unreadable", reason: REASON },
      })
    }
    if (path !== PATH) return undefined
    if (request.method === "POST") return (makes[make++] ?? makes.at(-1) ?? took(true))(request)
    return (reads[read++] ?? reads.at(-1) ?? absent)(request)
  })
  const client = makeQueryClient()
  render(
    <QueryClientProvider client={client}>
      <IdentityRow session={sessionOf(role)} />
    </QueryClientProvider>,
  )
  return { calls, client }
}

// The row by its id, because an open question hides the page from the queries by role.
const rowText = () => document.getElementById("setting-node-transfer_identity-row")?.textContent ?? ""

// After an outcome that is not known, the question stays to send the same pin again. Cancel closes it,
// and the row keeps its doubt.
async function leaveResend(user: ReturnType<typeof userEvent.setup>, pin: string | null = OLD.public_key_sha256) {
  const question = await screen.findByRole("alertdialog")
  const resend = pin === null ? words("replaceResendUnreadable") : words("replaceResend").replace("{{pin}}", pin)
  await within(question).findByText(resend)
  await user.click(within(question).getByRole("button", { name: String(english("feedback.cancel")) }))
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true))
}

async function confirmReplace(user: ReturnType<typeof userEvent.setup>) {
  await user.click(await screen.findByRole("button", { name: words("replace") }))
  const question = await screen.findByRole("alertdialog")
  const action = within(question).getByRole("button", { name: words("replace") })
  await waitFor(() => assert.equal((action as HTMLButtonElement).disabled, false))
  return { question, action }
}

test("the identity in force shows its pin and fingerprint, and no key and no certificate", async () => {
  shown("admin", [made(OLD)])
  await screen.findByText(OLD.public_key_sha256)
  assert.equal(rowText().includes(OLD.certificate_sha256), true)
  assert.equal(rowText().includes("BEGIN"), false)
  assert.equal(rowText().includes("PRIVATE"), false)
  assert.equal(screen.queryByRole("button", { name: words("make") }) === null, true)
})

test("a replace reads first, names the pin that goes, and sends nothing until it is confirmed", async () => {
  const user = userEvent.setup()
  const { calls } = shown("admin", [made(OLD), made(OLD), made(OLD), made(NEW)])
  await user.click(await screen.findByRole("button", { name: words("replace") }))
  const question = await screen.findByRole("alertdialog")
  await within(question).findByText(
    String(english(`settings.transferIdentity.replaceDescription`)).replace("{{pin}}", OLD.public_key_sha256),
  )
  await user.click(within(question).getByRole("button", { name: String(english("feedback.cancel")) }))
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true))
  assert.equal(callsTo(calls, "POST", PATH).length, 0)
  assert.equal(callsTo(calls, "GET", PATH).length, 2)

  const { action } = await confirmReplace(user)
  await user.click(action)
  await screen.findByText(NEW.public_key_sha256)
  const [sent] = callsTo(calls, "POST", PATH)
  assert.equal(sent?.init.body, JSON.stringify({ replace: true, pin: OLD.public_key_sha256 }))
  assert.equal(screen.queryByText(OLD.public_key_sha256) === null, true)
})

test("the action of the question waits while its read runs", async () => {
  const user = userEvent.setup()
  const { calls } = shown("admin", [made(OLD), held])
  await user.click(await screen.findByRole("button", { name: words("replace") }))
  const question = await screen.findByRole("alertdialog")
  await within(question).findByText(words("replaceReading"))
  const action = within(question).getByRole("button", { name: words("replace") }) as HTMLButtonElement
  assert.equal(action.disabled, true)
  await user.click(action)
  assert.equal(callsTo(calls, "POST", PATH).length, 0)
})

test("a pin that changed before the question says so and names the new pin", async () => {
  const user = userEvent.setup()
  const { calls } = shown("admin", [made(OLD), made(NEW)])
  const { question, action } = await confirmReplace(user)
  const text = question.textContent ?? ""
  assert.equal(text.includes(words("replaceChanged")), true)
  assert.equal(text.includes(NEW.public_key_sha256), true)
  assert.equal(text.includes(OLD.public_key_sha256), false)
  await user.click(action)
  await waitFor(() => assert.equal(callsTo(calls, "POST", PATH).length, 1))
})

test("a double click on the action of the question sends one replace", async () => {
  const user = userEvent.setup()
  const { calls } = shown("admin", [made(OLD), made(OLD), made(NEW)])
  const { action } = await confirmReplace(user)
  await user.dblClick(action)
  await screen.findByText(NEW.public_key_sha256)
  assert.equal(callsTo(calls, "POST", PATH).length, 1)
})

test("a replace that took shows the new pin while its read again runs, and the copy button starts again", async () => {
  const user = userEvent.setup()
  shown("admin", [made(OLD), made(OLD), held])
  await user.click(await screen.findByRole("button", { name: words("copy") }))
  await screen.findByRole("button", { name: words("copied") })
  const { action } = await confirmReplace(user)
  await user.click(action)
  await screen.findByText(NEW.public_key_sha256)
  assert.equal(screen.getByRole("button", { name: words("copy") }).textContent, words("copy"))
  assert.equal(screen.queryByRole("button", { name: words("copied") }) === null, true)
})

test("the focus stays on the button after a make and after a replace", async () => {
  const user = userEvent.setup()
  shown("admin", [absent, made(NEW), made(NEW)], [took(false), took(true)])
  await user.click(await screen.findByRole("button", { name: words("make") }))
  await screen.findByText(NEW.public_key_sha256)
  assert.equal(document.activeElement?.id, BUTTON_ID)
  const { action } = await confirmReplace(user)
  await user.click(action)
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true))
  await waitFor(() => assert.equal(document.activeElement?.id, BUTTON_ID))
  await waitFor(() => assert.equal(document.getElementById(BUTTON_ID)?.getAttribute("aria-disabled"), null))
})

test("a make that sends {} needs no question, and shows the pin", async () => {
  const user = userEvent.setup()
  const { calls } = shown("admin", [absent, made(NEW)], [took(false)])
  await screen.findByText(words("absent"))
  await user.click(screen.getByRole("button", { name: words("make") }))
  await screen.findByText(NEW.public_key_sha256)
  assert.equal(screen.queryByRole("alertdialog") === null, true)
  assert.equal(callsTo(calls, "POST", PATH)[0]?.init.body, "{}")
})

test("a replace with no answer keeps the pin of before, and a later read says that it changed", async () => {
  const user = userEvent.setup()
  shown("admin", [made(OLD), made(OLD), made(OLD), made(NEW)], [lost])
  const { action } = await confirmReplace(user)
  await user.click(action)
  await leaveResend(user)
  // The read again after the answer still gives the old pin: the change can still take.
  await screen.findByText(words("doubt.unchanged"))
  assert.equal(rowText().includes(words("doubt.before")), true)
  await user.click(screen.getByRole("button", { name: String(english("settings.readAgain")) }))
  await screen.findByText(words("doubt.changed"))
  assert.equal(rowText().includes(NEW.public_key_sha256), true)
  // The pin of before still shows, beside the pin in force, under its own label.
  assert.equal(rowText().split(OLD.public_key_sha256).length, 2)
})

test("an uncertain replace whose read is busy knows nothing, and the next read says that it changed", async () => {
  const user = userEvent.setup()
  shown("admin", [made(OLD), made(OLD), busy, made(NEW)], [uncertain])
  const { action } = await confirmReplace(user)
  await user.click(action)
  await leaveResend(user)
  await screen.findByText(words("busy"))
  assert.equal(rowText().includes(words("doubt.unknown")), true)
  assert.equal(rowText().includes(OLD.public_key_sha256), true)
  // The busy row has its own "Try again", so the line of the doubt shows no second button.
  assert.equal(screen.queryByRole("button", { name: String(english("settings.readAgain")) }) === null, true)
  await user.click(screen.getByRole("button", { name: String(english("feedback.tryAgain")) }))
  await screen.findByText(words("doubt.changed"))
  assert.equal(rowText().includes(NEW.public_key_sha256), true)
})

test("after an uncertain replace, the buttons wait until a read ends", async () => {
  const user = userEvent.setup()
  shown("admin", [made(OLD), made(OLD), held], [uncertain])
  const { action } = await confirmReplace(user)
  await user.click(action)
  await leaveResend(user)
  await screen.findByText(words("doubt.unknown"))
  const replace = screen.getByRole("button", { name: words("replace") })
  assert.equal(replace.getAttribute("aria-disabled"), "true")
  await user.click(replace)
  assert.equal(screen.queryByRole("alertdialog") === null, true)
})

test("another make that runs (429) reads again, and the row shows the pin of the other make", async () => {
  const user = userEvent.setup()
  shown("admin", [made(OLD), made(OLD), made(NEW)], [makeBusy])
  const { action } = await confirmReplace(user)
  await user.click(action)
  await screen.findByText(words("doubt.changed"))
  assert.equal(rowText().includes(NEW.public_key_sha256), true)
})

test("a viewer sends no read, and sees who can see the identity", async () => {
  const { calls } = shown("viewer", [made(OLD)])
  await screen.findByText(words("viewer"))
  assert.equal(callsTo(calls, "GET", PATH).length, 0)
})

test("an operator sees the pin with no button, and the row takes the two columns of a field", async () => {
  shown("operator", [made(OLD)])
  await screen.findByText(words("adminOnly"))
  assert.equal(rowText().includes(OLD.public_key_sha256), true)
  assert.equal(screen.queryByRole("button", { name: words("replace") }) === null, true)
  const row = screen.getByRole("group", { name: words("label") })
  assert.equal(row.getAttribute("class")?.includes(ROW), true)
  assert.deepEqual(
    [...row.children].slice(0, 3).map((part) => part.getAttribute("class")),
    [LABEL, CONTROL, TEXT],
  )
})

test("a busy store names no pin, and Try again reads the identity again", async () => {
  const user = userEvent.setup()
  const { calls } = shown("operator", [busy, made(OLD)])
  await screen.findByText(words("busy"))
  assert.equal(screen.queryByText(OLD.public_key_sha256) === null, true)
  await user.click(screen.getByRole("button", { name: String(english("feedback.tryAgain")) }))
  await screen.findByText(OLD.public_key_sha256)
  assert.equal(callsTo(calls, "GET", PATH).length, 2)
})

test("an identity that does not read shows the reason of the health and no call of the API", async () => {
  shown("admin", [unreadable])
  await screen.findByText(words("unreadable"))
  await screen.findByText(REASON)
  assert.equal(rowText().includes("POST /api"), false)
  assert.equal(rowText().includes("replace"), false)
  assert.equal(screen.getByRole("button", { name: words("replace") }).textContent, words("replace"))
})

test("an operator reads that an admin sees why the identity does not read", async () => {
  shown("operator", [unreadable])
  await screen.findByText(words("reasonAdminOnly"))
  assert.equal(rowText().includes(REASON), false)
})

test("a read that started before the answer does not end the doubt", async () => {
  const user = userEvent.setup()
  const before = gate(unreadable)
  const answer = gate(uncertain)
  const { calls, client } = shown("admin", [unreadable, unreadable, before.answer, made(NEW)], [answer.answer])
  const { action } = await confirmReplace(user)
  await user.click(action)
  await waitFor(() => assert.equal(callsTo(calls, "POST", PATH).length, 1))
  // A read starts while the replace runs, and ends after its answer.
  void client.refetchQueries({ queryKey: ["transfer-identity"] })
  await waitFor(() => assert.equal(callsTo(calls, "GET", PATH).length, 3))
  answer.open()
  before.open()
  await leaveResend(user, null)
  await screen.findByText(words("doubt.changed"))
  assert.equal(rowText().includes(NEW.public_key_sha256), true)
  assert.equal(callsTo(calls, "GET", PATH).length, 4)
})

test("a change to no identity that reads says so, with no pin above", async () => {
  const user = userEvent.setup()
  shown("admin", [made(OLD), made(OLD), unreadable], [uncertain])
  const { action } = await confirmReplace(user)
  await user.click(action)
  await leaveResend(user)
  await screen.findByText(words("doubt.changedNone"))
  assert.equal(rowText().includes(words("doubt.changed")), false)
})

test("after no answer, the question sends the same body again, and a change that did not take clears the doubt", async () => {
  const user = userEvent.setup()
  const { calls } = shown("admin", [made(OLD), made(OLD), made(OLD), made(NEW)], [lost, unwritten])
  const { question, action } = await confirmReplace(user)
  await user.click(action)
  await within(question).findByText(words("replaceResend").replace("{{pin}}", OLD.public_key_sha256))
  await screen.findByText(words("doubt.unchanged"))
  // A read of the page behind the open question changes nothing that the question sends.
  await waitFor(() => assert.equal((action as HTMLButtonElement).disabled, false))
  const mark = calls.length
  await user.click(action)
  await waitFor(() => assert.equal(callsTo(calls, "POST", PATH).length, 2))
  const [first, second] = callsTo(calls, "POST", PATH)
  assert.equal(second?.init.body, first?.init.body)
  assert.equal(second?.init.body, JSON.stringify({ replace: true, pin: OLD.public_key_sha256 }))
  // The question sent it again with no read of its own first: the first call of the route after the
  // click is the POST.
  const after = calls.slice(mark).filter((call) => call.url.split("?")[0] === PATH)
  assert.equal(after[0]?.init.method, "POST")
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true))
  await waitFor(() => assert.equal(rowText().includes(words("doubt.before")), false))
  assert.equal(rowText().includes(words("doubt.unchanged")), false)
})

test("a read that starts 35 seconds after the answer and gives the pin of before settles the doubt", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
  shown("admin", [made(OLD)], [lost])
  const { action } = await confirmReplace(user)
  await user.click(action)
  await leaveResend(user)
  await screen.findByText(words("doubt.unchanged"))
  // Before the bound, a read of the same pin keeps the doubt.
  await user.click(screen.getByRole("button", { name: String(english("settings.readAgain")) }))
  await waitFor(() =>
    assert.equal(
      screen.getByRole("button", { name: String(english("settings.readAgain")) }).hasAttribute("disabled"),
      false,
    ),
  )
  assert.equal(rowText().includes(words("doubt.unchanged")), true)
  await act(() => vi.advanceTimersByTimeAsync(35_000))
  await user.click(screen.getByRole("button", { name: String(english("settings.readAgain")) }))
  await waitFor(() => assert.equal(rowText().includes(words("doubt.before")), false))
  assert.equal(screen.getByRole("button", { name: words("replace") }).getAttribute("aria-disabled") === null, true)
})

test("a replace of an identity that does not read sends the pin null", async () => {
  const user = userEvent.setup()
  const { calls } = shown("admin", [unreadable, unreadable], [took(true)])
  const { action } = await confirmReplace(user)
  await user.click(action)
  await waitFor(() => assert.equal(callsTo(calls, "POST", PATH).length, 1))
  assert.equal(callsTo(calls, "POST", PATH)[0]?.init.body, '{"replace":true,"pin":null}')
})

test("a read behind the open question does not change the pin that goes", async () => {
  const user = userEvent.setup()
  const { calls, client } = shown("admin", [made(OLD), made(OLD), made(NEW)], [took(true)])
  const { question, action } = await confirmReplace(user)
  await client.refetchQueries({ queryKey: ["transfer-identity"] })
  await waitFor(() => assert.equal(rowText().includes(NEW.public_key_sha256), true))
  assert.equal((question.textContent ?? "").includes(OLD.public_key_sha256), true)
  await user.click(action)
  await waitFor(() => assert.equal(callsTo(calls, "POST", PATH).length, 1))
  assert.equal(
    callsTo(calls, "POST", PATH)[0]?.init.body,
    JSON.stringify({ replace: true, pin: OLD.public_key_sha256 }),
  )
})

test("another identity in force keeps the question, reads again, and only the next click sends its pin", async () => {
  const user = userEvent.setup()
  const { calls } = shown("admin", [made(OLD), made(OLD), made(NEW), made(NEW)], [moved, took(true)])
  const { question, action } = await confirmReplace(user)
  await user.click(action)
  await within(question).findByText(
    `${words("replaceMoved")} ${words("replaceDescription").replace("{{pin}}", NEW.public_key_sha256)}`,
  )
  assert.equal(screen.queryByRole("alertdialog") === null, false)
  assert.equal(callsTo(calls, "POST", PATH).length, 1)
  await waitFor(() => assert.equal((action as HTMLButtonElement).disabled, false))
  await user.click(action)
  await waitFor(() => assert.equal(callsTo(calls, "POST", PATH).length, 2))
  const [first, second] = callsTo(calls, "POST", PATH)
  assert.equal(first?.init.body, JSON.stringify({ replace: true, pin: OLD.public_key_sha256 }))
  assert.equal(second?.init.body, JSON.stringify({ replace: true, pin: NEW.public_key_sha256 }))
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true))
})

test("another identity in force whose read fails says so, and sends no pin of before", async () => {
  const user = userEvent.setup()
  const { calls } = shown("admin", [made(OLD), made(OLD), busy], [moved])
  const { question, action } = await confirmReplace(user)
  await user.click(action)
  await within(question).findByText(words("replaceMovedBlocked"))
  assert.equal((action as HTMLButtonElement).disabled, true)
  await user.click(action)
  assert.equal(callsTo(calls, "POST", PATH).length, 1)
})

// The words in the status part of the open question, and whether Cancel holds the focus.
function questionState(question: HTMLElement) {
  return {
    status: within(question).getByRole("status").textContent ?? "",
    cancel: document.activeElement?.textContent === String(english("feedback.cancel")),
  }
}

test("a replace that took with its answer lost, then the same pin again: the question says to keep it", async () => {
  const user = userEvent.setup()
  const { calls } = shown("admin", [made(OLD), made(OLD), made(OLD), made(NEW)], [lost, moved])
  const { question, action } = await confirmReplace(user)
  await user.click(action)
  await within(question).findByText(words("replaceResend").replace("{{pin}}", OLD.public_key_sha256))
  await waitFor(() => assert.equal(questionState(question).cancel, true))
  await user.click(action)
  const own = `${words("replaceMovedOwn")} ${words("replaceDescription").replace("{{pin}}", NEW.public_key_sha256)}`
  await within(question).findByText(own)
  assert.equal(questionState(question).status, own)
  await waitFor(() => assert.equal(questionState(question).cancel, true))
  const [first, second] = callsTo(calls, "POST", PATH)
  assert.equal(second?.init.body, first?.init.body)
  await user.click(within(question).getByRole("button", { name: String(english("feedback.cancel")) }))
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true))
  assert.equal(callsTo(calls, "POST", PATH).length, 2)
  assert.equal(rowText().includes(NEW.public_key_sha256), true)
})

test("a refusal, then an identity that does not read: the question names none and sends null", async () => {
  const user = userEvent.setup()
  const { calls } = shown("admin", [made(OLD), made(OLD), unreadable], [moved, took(true)])
  const { question, action } = await confirmReplace(user)
  await user.click(action)
  await within(question).findByText(`${words("replaceMovedNone")} ${words("replaceDescriptionUnreadable")}`)
  await waitFor(() => assert.equal((action as HTMLButtonElement).disabled, false))
  await user.click(action)
  await waitFor(() => assert.equal(callsTo(calls, "POST", PATH).length, 2))
  assert.equal(callsTo(calls, "POST", PATH)[1]?.init.body, '{"replace":true,"pin":null}')
})

test("a refusal, then no identity at all: the question says so, and sends nothing", async () => {
  const user = userEvent.setup()
  const { calls } = shown("admin", [made(OLD), made(OLD), absent], [moved])
  const { question, action } = await confirmReplace(user)
  await user.click(action)
  await within(question).findByText(words("replaceMovedAbsent"))
  assert.equal(questionState(question).status, words("replaceMovedAbsent"))
  assert.equal((action as HTMLButtonElement).disabled, true)
  await user.click(action)
  assert.equal(callsTo(calls, "POST", PATH).length, 1)
})

test("after a refusal the focus is on Cancel, and where the row then shows no button it goes to the row", async () => {
  const user = userEvent.setup()
  shown("admin", [made(OLD), made(OLD), busy], [moved])
  const { question, action } = await confirmReplace(user)
  await user.click(action)
  await within(question).findByText(words("replaceMovedBlocked"))
  await waitFor(() => assert.equal(questionState(question).cancel, true))
  await user.click(within(question).getByRole("button", { name: String(english("feedback.cancel")) }))
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true))
  await screen.findByText(words("busy"))
  // The focus is in the row: on the row, or on the first control in it.
  await waitFor(() =>
    assert.equal(
      document.getElementById("setting-node-transfer_identity-row")?.contains(document.activeElement) ?? false,
      true,
    ),
  )
})
