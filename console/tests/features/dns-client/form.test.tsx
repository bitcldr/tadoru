// The form of the DNS client, AskForm of features/dns-client/form.tsx, rendered. Every field has
// its label and its info button on one line, its short help under it, and its whole help in the
// popup of the info button alone. The fields keep the order Name, Server, Transport, Type, Ask,
// then the three groups of Options, and from 56rem of the form both parts fill two columns row by
// row, so no class moves a field out of that order. The button "Options" gives the count of the
// changed options. A scheme at the start of Server sets Transport, and EDNS off locks the DO bit
// and the payload size. The rules are pure functions of features/dns-client/ask.ts, with their
// tests in ask.test.ts. Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import {
  type AskErrors,
  type AskField,
  FORM_ORDER,
  PAYLOAD_SIZE_DEFAULT,
  TIMEOUT_DEFAULT_MS,
} from "@/features/dns-client/ask"
import { AskForm } from "@/features/dns-client/form"
import { DnsClientPage } from "@/features/dns-client/page"
import { transportWord } from "@/features/dns-client/reply"
import i18n from "@/i18n"
import type { DnsClientQuery } from "@/lib/api/dns-client"
import { makeQueryClient } from "@/lib/api/query-client"
import { columnClasses } from "@/lib/columns"
import { textOf } from "@/lib/phrase"
import { cn } from "@/lib/utils"

import { problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})

// The fields under Options, whose label is a key of dnsClient.options.
const OPTIONS: ReadonlySet<AskField> = new Set([
  "class",
  "recursion",
  "dnssec",
  "checkingDisabled",
  "edns",
  "payloadSize",
  "tcpAfterTruncation",
  "timeout",
])
const labelOf = (field: AskField) => words(OPTIONS.has(field) ? `dnsClient.options.${field}` : `dnsClient.${field}`)

// The switches of Options.
const TOGGLES: readonly AskField[] = ["recursion", "checkingDisabled", "edns", "dnssec", "tcpAfterTruncation"]

// From 56rem of the form, a class that moves a field out of the order of the source.
const MOVES_A_FIELD = /grid-flow-(col|dense|row-dense)|columns-\d|["\s:]order-|(col|row)-(start|end|span)-|-reverse\b/

// The form alone, with the prefix "ask" of its ids. The server answers no read, so the list of
// Server has the public groups alone. rerender gives the form a new refusal.
function mountForm(refusal: AskErrors = {}) {
  serve(() => undefined)
  const client = makeQueryClient()
  const asks: DnsClientQuery[] = []
  const onAsk = (query: DnsClientQuery) => asks.push(query)
  const onLockChange = () => undefined
  const form = (errors: AskErrors) => (
    <QueryClientProvider client={client}>
      <AskForm id="ask" refusal={errors} busy={false} onAsk={onAsk} onLockChange={onLockChange} />
    </QueryClientProvider>
  )
  const view = render(form(refusal))
  return { ...view, asks, refuse: (errors: AskErrors) => view.rerender(form(errors)) }
}

// The control of a field. A switch of Base UI gives the id to its hidden input, and draws the
// switch that a user and a screen reader meet beside it.
function control(field: AskField): HTMLElement {
  const found = document.getElementById(`ask-${field}`)
  assert.ok(found, `the form has no control of ${field}`)
  if (found.getAttribute("aria-hidden") !== "true") return found
  const shown = found.parentElement?.querySelector<HTMLElement>('[role="switch"]')
  assert.ok(shown, `the hidden input of ${field} has no switch`)
  return shown
}

const fieldOf = (field: AskField) => control(field).closest<HTMLElement>('[data-slot="field"]')
const optionsButton = () => screen.getByRole("button", { name: /^Options/ })
const askButton = () => screen.getByRole("button", { name: words("dnsClient.submit") })

function optionsPanel(): HTMLElement {
  const panel = document.getElementById(optionsButton().getAttribute("aria-controls") ?? "")
  assert.ok(panel, "the button Options controls no panel")
  return panel
}

// The text of the elements that describe a control, in the order of aria-describedby.
const described = (element: HTMLElement) =>
  (element.getAttribute("aria-describedby") ?? "")
    .split(" ")
    .filter((id) => id !== "")
    .map((id) => document.getElementById(id)?.textContent ?? `(no ${id})`)

// Types the text in Server, then closes its list of known servers, which covers the page.
async function typeServer(user: ReturnType<typeof userEvent.setup>, text: string) {
  await user.type(serverInput(), text)
  await user.keyboard("{Escape}")
}

// The fields of a part of the page, each once, in the order of the page.
const fieldsIn = (part: HTMLElement) => FORM_ORDER.filter((field) => part.contains(control(field)))

// The words of a transport, as Transport shows them.
const transportText = (choice: string) =>
  choice === "auto" ? words("dnsClient.transports.auto") : textOf(transportWord(choice), words)

// The choice that Transport shows. The button also holds the words of every choice, unseen, so
// it is as wide as the longest.
const shownTransport = () =>
  control("transport").querySelector('span.grid > span:not([aria-hidden="true"])')?.textContent ?? ""
const transportLocked = () => control("transport").hasAttribute("disabled")

const serverInput = () => control("server") as HTMLInputElement

test("each field has its head, its short help under it, and its whole help in the popup of its info button alone", async () => {
  const user = userEvent.setup()
  mountForm()
  await user.click(optionsButton())
  for (const field of FORM_ORDER) {
    const help = words(`dnsClient.${field}Help`)
    // The whole help never shows under a field.
    assert.ok(!document.body.textContent?.includes(help), `the whole help of ${field} shows before a click`)
    // The short help describes the control.
    assert.equal(described(control(field))[0], words(`dnsClient.${field}Short`), field)
    // The head is the label and the info button, on one line as high as the empty line above Ask.
    const label = document.querySelector<HTMLElement>(`label[for="ask-${field}"]`)
    assert.ok(label, `${field} has no label`)
    assert.equal(label.textContent, labelOf(field))
    assert.ok(label.classList.contains("inline") && label.classList.contains("align-middle"), field)
    const head = label.parentElement
    assert.equal(head?.className, "min-h-6 leading-6", field)
    const about = within(head as HTMLElement).getByRole("button", {
      name: words("dnsClient.about", { label: labelOf(field) }),
    })
    // The button sits at the top of the line: in the middle, it makes the line a pixel higher.
    assert.equal(about.parentElement?.className, "inline-flex align-top", field)
    await user.click(about)
    const popup = await screen.findByRole("dialog")
    assert.ok(popup.textContent?.includes(help), `the popup of ${field} has not its whole help`)
    await user.keyboard("{Escape}")
    await waitFor(() => assert.ok(screen.queryByRole("dialog") === null, "the popup is still open"))
  }
  // The short help takes the whole width of its field, with no cut.
  assert.equal(document.querySelectorAll('form [class*="max-w-prose"]').length, 0)
})

test("the form keeps the order Name, Server, Transport, Type, Ask, Options, then the fields of Options", () => {
  mountForm()
  const order = [
    ...FORM_ORDER.slice(0, 4).map(control),
    askButton(),
    optionsButton(),
    ...FORM_ORDER.slice(4).map(control),
  ]
  for (const [at, element] of order.entries()) {
    const next = order[at + 1]
    if (next === undefined) continue
    assert.ok(
      element.compareDocumentPosition(next) & Node.DOCUMENT_POSITION_FOLLOWING,
      `${element.id || element.textContent} does not come before ${next.id || next.textContent}`,
    )
  }
})

test("from 56rem of the form, the main fields fill two rows of two columns, with Ask at the end", () => {
  mountForm()
  const form = control("name").closest("form")
  assert.ok(form)
  assert.equal(form.className, "@container flex flex-col gap-5")
  const grid = fieldOf("name")?.parentElement
  assert.ok(grid)
  assert.equal(grid.className, cn(columnClasses(2), "max-w-2xl @4xl:gap-x-12"))
  // Four cells, so two rows. Type and Ask share the last cell, and Options opens under the grid,
  // so its opening never moves Ask.
  const cells = [...grid.children] as HTMLElement[]
  assert.deepEqual(cells.map(fieldsIn), [["name"], ["server"], ["transport"], ["type"]])
  const last = cells[3]
  assert.ok(last?.contains(askButton()), "Ask is not in the cell of Type")
  assert.equal(grid.contains(optionsButton()), false, "Options is inside the grid of the main fields")
  assert.equal(fieldOf("type")?.className.includes("min-w-0 @4xl:flex-1"), true)
  // Ask sits on the line of the input of Type, under an empty line as high as a label.
  const spacer = askButton().previousElementSibling
  assert.equal(spacer?.getAttribute("aria-hidden"), "true")
  assert.equal(spacer?.className, "hidden min-h-6 @4xl:block")
  // The two layouts of two columns are the main fields and Options, with one cap of the one
  // column and one gap, so their columns line up.
  const layouts = [...form.querySelectorAll<HTMLElement>("*")].filter((each) =>
    each.className.startsWith(columnClasses(2)),
  )
  assert.equal(layouts.length, 2)
  for (const layout of layouts) {
    assert.ok(layout.classList.contains("max-w-2xl"), layout.className)
    assert.ok(layout.classList.contains("@4xl:gap-x-12"), layout.className)
    assert.doesNotMatch(layout.className, /@4xl:max-w-(?!none)/, "a cap from 56rem")
  }
})

test("no class of the form moves a field out of the order of the source", async () => {
  const user = userEvent.setup()
  mountForm()
  await user.click(optionsButton())
  const form = control("name").closest("form")
  assert.ok(form)
  // Each element from the form down to the control of a field, the control too: the layouts,
  // their cells, the groups, the blocks and the fields.
  for (const field of FORM_ORDER) {
    for (let element: HTMLElement | null = control(field); element !== form; element = element.parentElement) {
      assert.ok(element, `${field} is outside the form`)
      assert.doesNotMatch(element.className, MOVES_A_FIELD, `${field}: ${element.className}`)
    }
  }
})

test("Options stands in three groups, the question, EDNS and the attempts, each a cell of two columns", async () => {
  const user = userEvent.setup()
  mountForm()
  const panel = optionsPanel()
  assert.equal(panel.hidden, true, "Options is open before a click")
  await user.click(optionsButton())
  assert.equal(optionsButton().getAttribute("aria-expanded"), "true")
  assert.equal(panel.hidden, false)
  assert.equal(panel.className, cn(columnClasses(2), "max-w-2xl gap-y-8 @4xl:gap-x-12"))
  assert.equal(panel.parentElement?.className, "flex flex-col gap-4")
  // Each cell of the grid is one whole group: a fieldset whose legend names it for a screen reader.
  const groups = [...panel.children] as HTMLElement[]
  assert.deepEqual(
    groups.map((group) => group.tagName),
    ["FIELDSET", "FIELDSET", "FIELDSET"],
  )
  assert.deepEqual(
    groups.map((group) => group.firstElementChild?.textContent),
    ["question", "edns", "attempts"].map((group) => words(`dnsClient.options.groups.${group}`)),
  )
  for (const group of groups) {
    assert.ok(group.classList.contains("min-w-0") && group.classList.contains("gap-5"), group.className)
    assert.equal(group.firstElementChild?.tagName, "LEGEND")
    assert.ok(group.firstElementChild?.classList.contains("mb-3"))
  }
  // In each group the switches come first, and the field with an input last.
  assert.deepEqual(groups.map(fieldsIn), [
    ["recursion", "checkingDisabled", "class"],
    ["edns", "dnssec", "payloadSize"],
    ["tcpAfterTruncation", "timeout"],
  ])
})

test("the DO bit and the payload size stand under Send EDNS, and are disabled without it", async () => {
  const user = userEvent.setup()
  mountForm()
  await user.click(optionsButton())
  // The two sit in one block after the field of EDNS, on its edge with no indent.
  const block = fieldOf("dnssec")?.parentElement
  assert.ok(block)
  assert.equal(block.className, "flex flex-col gap-5")
  assert.deepEqual(fieldsIn(block), ["dnssec", "payloadSize"])
  assert.ok(fieldOf("edns")?.nextElementSibling === block, "the block does not follow the field of EDNS")
  const locked = ["dnssec", "payloadSize"] as const
  for (const field of locked) {
    assert.equal(fieldOf(field)?.hasAttribute("data-disabled"), false, field)
    assert.deepEqual(described(control(field)), [words(`dnsClient.${field}Short`)], field)
  }
  await user.click(control("edns"))
  // Off, the two stay in place, disabled, and name the short help of EDNS too, so a screen reader
  // says why. The label of a disabled field is dim (data-disabled of shadcn).
  for (const field of locked) {
    assert.equal(fieldOf(field)?.getAttribute("data-disabled"), "true", field)
    assert.deepEqual(described(control(field)), [words(`dnsClient.${field}Short`), words("dnsClient.ednsShort")], field)
  }
  assert.equal(control("dnssec").getAttribute("aria-disabled"), "true")
  assert.equal((control("payloadSize") as HTMLInputElement).disabled, true)
  await user.click(control("edns"))
  assert.equal((control("payloadSize") as HTMLInputElement).disabled, false)
})

test("each switch shares the line of its label, and its short help starts under the label", async () => {
  const user = userEvent.setup()
  mountForm()
  await user.click(optionsButton())
  for (const field of TOGGLES) {
    const switchBox = control(field).parentElement
    assert.equal(switchBox?.className, "flex h-6 shrink-0 items-center", field)
    assert.equal(switchBox?.parentElement?.getAttribute("data-orientation"), "horizontal", field)
    const content = switchBox?.nextElementSibling
    assert.equal(content?.getAttribute("data-slot"), "field-content", field)
    assert.equal(content?.children[0]?.className, "min-h-6 leading-6", field)
    assert.equal(content?.children[0]?.querySelector("label")?.textContent, labelOf(field), field)
    assert.equal(content?.children[1]?.getAttribute("data-slot"), "field-description", field)
  }
})

test("from 56rem of the form, each field fills its column", async () => {
  const user = userEvent.setup()
  mountForm()
  await user.click(optionsButton())
  const has = (field: AskField, classes: string) => {
    for (const each of classes.split(" ")) assert.ok(control(field).classList.contains(each), `${field} has no ${each}`)
  }
  // The class and the two numbers of Options stay short in the one column.
  has("class", "w-full sm:w-80 @4xl:w-full")
  has("payloadSize", "w-full tabular-nums sm:w-40 @4xl:w-full")
  has("timeout", "w-full tabular-nums sm:w-40 @4xl:w-full")
  // The main fields fill their column at every width.
  for (const field of ["name", "type", "transport"] as const) {
    has(field, "w-full")
    assert.doesNotMatch(control(field).className, /(^|\s)(sm|@4xl):w-/, field)
  }
  has("name", "font-mono")
  has("type", "font-mono")
})

test("the placeholders of Payload size and Time of one attempt show the defaults of the server", async () => {
  const user = userEvent.setup()
  mountForm()
  await user.click(optionsButton())
  assert.equal(control("payloadSize").getAttribute("placeholder"), String(PAYLOAD_SIZE_DEFAULT))
  assert.equal(control("timeout").getAttribute("placeholder"), String(TIMEOUT_DEFAULT_MS))
})

test("the button Options gives the count of the changed options", async () => {
  const user = userEvent.setup()
  mountForm()
  assert.equal(optionsButton().textContent, words("dnsClient.options.title"))
  await user.click(optionsButton())
  await user.click(control("recursion"))
  assert.equal(optionsButton().textContent, words("dnsClient.options.changed", { count: 1 }))
  await user.type(control("timeout"), "500")
  assert.equal(optionsButton().textContent, words("dnsClient.options.changed", { count: 2 }))
})

test("a check that fails focuses its first field in the order of the form, and opens Options for it", async () => {
  const user = userEvent.setup()
  const { asks } = mountForm()
  await user.click(askButton())
  await waitFor(() => assert.equal(document.activeElement?.id, "ask-name"))
  await user.type(control("name"), "example.com")
  await typeServer(user, "192.0.2.53")
  // A field of Options, while Options is closed.
  assert.equal(optionsPanel().hidden, true)
  await user.click(optionsButton())
  await user.type(control("payloadSize"), "x")
  await user.click(optionsButton())
  await user.click(askButton())
  await waitFor(() => assert.equal(document.activeElement?.id, "ask-payloadSize"))
  assert.equal(optionsPanel().hidden, false)
  assert.equal(asks.length, 0)
})

test("Transport shows the transport of the scheme of Server, disabled, with its own line", async () => {
  const user = userEvent.setup()
  mountForm()
  assert.equal(shownTransport(), transportText("auto"))
  assert.deepEqual(described(control("transport")), [words("dnsClient.transportShort")])
  await typeServer(user, "tls://dns.example")
  assert.equal(shownTransport(), transportText("tls"))
  assert.equal(transportLocked(), true)
  // The line of the scheme is the help of the box, for a screen reader.
  assert.deepEqual(described(control("transport")), [
    words("dnsClient.transportSet", { scheme: "tls://", transport: transportText("tls") }),
  ])
  await user.clear(serverInput())
  assert.equal(shownTransport(), transportText("auto"))
  assert.equal(transportLocked(), false)
  assert.deepEqual(described(control("transport")), [words("dnsClient.transportShort")])
})

// Opens the list of known servers with its button, and picks the first entry whose text passes.
async function pickServer(user: ReturnType<typeof userEvent.setup>, passes: (text: string) => boolean) {
  await user.click(screen.getByRole("button", { name: words("dnsClient.servers.open") }))
  const options = await screen.findAllByRole("option")
  const entry = options.find((option) => passes(option.firstElementChild?.textContent ?? ""))
  assert.ok(entry, "the list has no such entry")
  const text = entry.firstElementChild?.textContent ?? ""
  await user.click(entry)
  await waitFor(() => assert.equal(serverInput().value, text))
}

test("the form sets the transport in two places alone: a choice in the box, and a pick of a server", async () => {
  const user = userEvent.setup()
  mountForm()
  await user.click(control("transport"))
  await user.click(await screen.findByRole("option", { name: transportText("tcp") }))
  await waitFor(() => assert.equal(shownTransport(), transportText("tcp")))
  // The text of Server writes no transport: the choice stays under a scheme, and shows again when
  // the scheme goes.
  await typeServer(user, "quic://dns.example")
  assert.equal(shownTransport(), transportText("quic"))
  await user.clear(serverInput())
  await typeServer(user, "192.0.2.53")
  assert.equal(shownTransport(), transportText("tcp"))
  // A pick of an entry with a scheme keeps the choice under it.
  await user.clear(serverInput())
  await pickServer(user, (text) => text.startsWith("tls://"))
  assert.equal(shownTransport(), transportText("tls"))
  await user.clear(serverInput())
  assert.equal(shownTransport(), transportText("tcp"))
  // A pick of a plain address sets "From the server", so an older TCP does not change it.
  await pickServer(user, (text) => /^\d+\.\d+\.\d+\.\d+$/.test(text))
  assert.equal(shownTransport(), transportText("auto"))
})

test("a refusal of a locked field from an ask before the lock does not show under it", async () => {
  const user = userEvent.setup()
  const { refuse } = mountForm()
  refuse({ payloadSize: "the payload size is too large" })
  // A refusal of a field of Options opens Options as it lands.
  await waitFor(() => assert.equal(optionsPanel().hidden, false))
  const field = () => fieldOf("payloadSize")?.textContent ?? ""
  assert.ok(field().includes("the payload size is too large"))
  // The error describes the input after its short help, for a screen reader.
  assert.deepEqual(described(control("payloadSize")), [
    words("dnsClient.payloadSizeShort"),
    "the payload size is too large",
  ])
  await user.click(control("edns"))
  assert.ok(!field().includes("the payload size is too large"), "the error of a locked field shows")
  await user.click(control("edns"))
  assert.ok(field().includes("the payload size is too large"), "the error does not come back with the lock gone")
})

// The page, DnsClientPage of features/dns-client/page.tsx, keeps the lock that held as the last
// problem landed. A refusal of a field that was locked then shows under the form, and a later
// change of the lock does not move it. placeOf of states.ts, whose test holds the places, reads
// that lock.
test("the page places a refusal by the lock that held as it landed", async () => {
  const user = userEvent.setup()
  let asked = false
  let land: (response: Response) => void = () => undefined
  serve((request, path) => {
    if (request.method !== "POST" || path !== "/api/dns-client") return undefined
    asked = true
    return new Promise<Response>((done) => (land = done))
  })
  renderPage(DnsClientPage, { route: "tools/dns-client", at: "/tools/dns-client/" })
  const name = await screen.findByLabelText(words("dnsClient.name"))
  await user.type(name, "example.com")
  await user.type(screen.getByRole("combobox", { name: words("dnsClient.server") }), "192.0.2.53")
  await user.keyboard("{Escape}")
  await user.click(screen.getByRole("button", { name: /^Options/ }))
  await user.type(screen.getByLabelText(words("dnsClient.options.payloadSize")), "4096")
  await user.click(screen.getByRole("button", { name: words("dnsClient.submit") }))
  await waitFor(() => assert.equal(asked, true, "the page sent no ask"))
  // While the ask runs, the user turns EDNS off, so the payload size is locked as the refusal lands.
  const edns = screen.getByRole("switch", { name: words("dnsClient.options.edns") })
  await user.click(edns)
  land(
    problem(422, {
      type: "/problems/unusable-query",
      title: "Unusable query",
      detail: "too large",
      setting: "payload_size",
    }),
  )
  const alert = await screen.findByRole("alert")
  assert.ok(alert.textContent?.includes("too large"))
  const payload = screen.getByLabelText(words("dnsClient.options.payloadSize"))
  assert.equal(payload.closest('[data-slot="field"]')?.contains(alert), false, "the refusal shows under the field")
  await waitFor(() => assert.ok(document.activeElement === alert.parentElement || document.activeElement === alert))
  // EDNS on again: the refusal stays under the form, and the field shows no error of its own.
  await user.click(edns)
  assert.ok(screen.getByRole("alert").textContent?.includes("too large"))
  assert.ok(!(payload.closest('[data-slot="field"]')?.textContent ?? "").includes("too large"))
})

// With the field open as the refusal lands, it shows under the field, which takes the focus.
test("the page shows a refusal of an open field under it, and gives it the focus", async () => {
  const user = userEvent.setup()
  const net = serve((request, path) => {
    if (request.method === "POST" && path === "/api/dns-client") {
      return problem(422, {
        type: "/problems/unusable-query",
        title: "Unusable query",
        detail: "too large",
        setting: "payload_size",
      })
    }
    return undefined
  })
  renderPage(DnsClientPage, { route: "tools/dns-client", at: "/tools/dns-client/" })
  await user.type(await screen.findByLabelText(words("dnsClient.name")), "example.com")
  await user.type(screen.getByRole("combobox", { name: words("dnsClient.server") }), "192.0.2.53")
  await user.keyboard("{Escape}")
  await user.click(screen.getByRole("button", { name: words("dnsClient.submit") }))
  const payload = screen.getByLabelText(words("dnsClient.options.payloadSize"))
  await waitFor(() => assert.ok(document.activeElement === payload, "the focus is not on the payload size"))
  assert.ok((payload.closest('[data-slot="field"]')?.textContent ?? "").includes("too large"))
  const field = payload.closest('[data-slot="field"]')
  assert.ok(
    screen.getAllByRole("alert").every((alert) => field?.contains(alert)),
    "the refusal shows under the form too",
  )
  assert.equal(callsTo(net.calls, "POST", "/api/dns-client").length, 1)
})
