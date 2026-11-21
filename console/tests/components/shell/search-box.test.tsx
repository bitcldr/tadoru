// The search box of components/shell/search-box.tsx, rendered (decision 323, the design in
// docs/01-foundation/09-search.md, "The box"): the frame, the field of the input, the results with
// the icon of their kind, the line of no result, the note of the zones and the footer. The box sits
// in the router of tests/render-page.tsx, and GET /api/zones is a stub. Each assert compares a
// text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { PAGE_ICONS } from "@/components/nav/page-icons"
import { SearchBox } from "@/components/shell/search-box"
import { RiArrowRightLine, RiSettings3Line } from "@remixicon/react"

import { json, problem } from "../../helpers.ts"
import { renderPage, serve } from "../../render-page.tsx"

const ZONES = [{ id: "home.arpa.", name: "home.arpa." }]

// The answer of GET /api/zones: the list, a failed read, or a read that never answers.
function zonesServe(read: "loaded" | "failed" | "loading") {
  serve((_request, path) => {
    if (path !== "/api/zones") return undefined
    if (read === "loading") return new Promise<Response>(() => undefined)
    return read === "loaded" ? json(ZONES) : problem(500, { type: "about:blank", title: "Internal Server Error" })
  })
}

async function openBox(read: "loaded" | "failed" | "loading" = "loaded") {
  zonesServe(read)
  const user = userEvent.setup()
  const view = renderPage(SearchBox, { route: "overview", at: "/overview/" })
  await user.click(await screen.findByRole("button", { name: /^Search/ }))
  const input = await screen.findByRole("combobox", { name: "Search the console" })
  return { user, input, view }
}

const has = (element: Element | null | undefined, names: string[]) =>
  names.filter((name) => !(element?.classList.contains(name) ?? false))
// The panel inside the frame of the dialog, and the footer, the part that holds "to close".
const panel = () => screen.getByRole("dialog", { name: "Search the console" }).querySelector('[role="presentation"]')
const footer = () => screen.queryByText("to close")?.parentElement ?? null
// The note of the zones: the status line of the box. The other status lines are of Base UI.
const status = () => document.querySelector('[role="dialog"] p[role="status"]') as HTMLElement

test("the button says Search, and its keys stay out of the name", async () => {
  zonesServe("loaded")
  renderPage(SearchBox, { route: "overview", at: "/overview/" })
  const button = await screen.findByRole("button", { name: /^Search/ })
  assert.equal(button.getAttribute("aria-keyshortcuts"), "Control+K")
  assert.equal(button.querySelector("kbd")?.getAttribute("aria-hidden"), "true")
})

test("the panel sits in a thick gray frame with a large soft shadow, and nothing blurs", async () => {
  await openBox()
  const frame = screen.getByRole("dialog", { name: "Search the console" })
  assert.deepEqual(
    has(frame, [
      "bg-[color-mix(in_oklch,var(--border),var(--foreground)_8%)]",
      "dark:bg-muted",
      "p-1.5",
      "rounded-2xl",
      "shadow-2xl",
    ]),
    [],
  )
  assert.equal(screen.getByText("Search the console", { selector: "h2" }).classList.contains("sr-only"), true)
  assert.deepEqual(has(panel(), ["bg-popover", "overflow-hidden", "rounded-xl", "ring-1"]), [])
  assert.deepEqual(
    [frame, panel()].map((element) => element?.className.includes("backdrop-blur") ?? true),
    [false, false],
  )
})

test("the input has a field of its own, with no ring, and its placeholder", async () => {
  const { input } = await openBox()
  assert.equal(input.getAttribute("placeholder"), "Search pages, settings and zones")
  const field = input.closest('[data-slot="input-group"]')
  assert.deepEqual(
    has(field, [
      "bg-muted/60",
      "h-10",
      "rounded-lg",
      "m-2",
      "has-[[data-slot=input-group-control]:focus-visible]:ring-0",
      "has-[[data-slot=input-group-control]:focus-visible]:border-input",
    ]),
    [],
  )
})

// The frame and the panel keep the focus only for a press on themselves, so the input and the
// close button inside them act as they do. fireEvent gives false where the press was prevented.
test("a press on the frame, the panel, the list, the footer or the note keeps the focus in the input", async () => {
  const { user, input } = await openBox("loading")
  await user.type(input, "zo")
  await screen.findByRole("listbox")
  const presses = {
    frame: fireEvent.mouseDown(screen.getByRole("dialog", { name: "Search the console" })),
    panel: fireEvent.mouseDown(panel() as Element),
    list: fireEvent.mouseDown(screen.getByRole("listbox")),
    footer: fireEvent.mouseDown(footer() as Element),
    note: fireEvent.mouseDown(status()),
    input: fireEvent.mouseDown(input),
    close: fireEvent.mouseDown(screen.getByRole("button", { name: "Close the search" })),
  }
  assert.deepEqual(presses, {
    frame: false,
    panel: false,
    list: false,
    footer: false,
    note: false,
    input: true,
    close: true,
  })
})

test("a press on the line of no result keeps the focus in the input", async () => {
  const { user, input } = await openBox()
  await user.type(input, "qqqqq")
  const none = await screen.findByText('No page, setting or zone matches "qqqqq".')
  assert.equal(fireEvent.mouseDown(none), false)
})

test("the results come in their groups, each starts with the icon of its kind, and the highlight has a thin border", async () => {
  const { user, input } = await openBox()
  await user.type(input, "zone")
  await screen.findByRole("option", { name: /home\.arpa/ })
  const groups = [...document.querySelectorAll('[role="group"]')].map((group) => group.firstElementChild?.textContent)
  assert.deepEqual(groups.includes("Pages") && groups.includes("Zones"), true, groups.join(", "))
  // The path of an icon as text: the icon of each kind is the icon of its row in KIND_ICONS.
  const pathOf = (Icon: typeof RiArrowRightLine) => {
    const view = render(<Icon />)
    const d = view.container.querySelector("path")?.getAttribute("d")
    view.unmount()
    return d
  }
  const iconOf = (option: Element) => option.querySelector("svg path")?.getAttribute("d")
  const page = screen.getAllByRole("option", { name: /^Zones/ })[0] as Element
  const zone = screen.getByRole("option", { name: /home\.arpa/ })
  assert.equal(iconOf(page), pathOf(RiArrowRightLine), "the icon of a page")
  assert.equal(iconOf(zone), pathOf(PAGE_ICONS["/zones/"]), "the icon of a zone")
  assert.deepEqual(
    has(zone, [
      "rounded-lg",
      "border",
      "border-transparent",
      "data-highlighted:border-border",
      "data-highlighted:bg-accent",
      "px-3",
      "py-2.5",
    ]),
    [],
  )
  await user.clear(input)
  await user.type(input, "log level")
  const setting = (await screen.findAllByRole("option")).find(
    (option) => option.closest('[role="group"]')?.firstElementChild?.textContent === "Settings",
  )
  assert.equal(iconOf(setting as Element), pathOf(RiSettings3Line), "the icon of a setting")
  await user.clear(input)
  await user.type(input, "cache and dnssec")
  const tab = await screen.findByRole("option", { name: /^Cache and DNSSEC/ })
  assert.equal(iconOf(tab), pathOf(RiArrowRightLine), "the icon of a tab")
})

test("the trail of a result names its parts with a comma for a screen reader", async () => {
  const { user, input } = await openBox()
  await user.type(input, "home.arpa")
  const zone = await screen.findByRole("option", { name: /home\.arpa/ })
  const trail = within(zone).getByText("Serve").parentElement
  assert.equal(trail?.textContent, ", Serve, Zones")
  assert.deepEqual(
    [...(trail?.querySelectorAll(".sr-only") ?? [])].map((part) => part.textContent),
    [", ", ", "],
  )
})

test("the footer says what Enter does for the result with the highlight, and that Escape closes", async () => {
  const { user, input } = await openBox()
  await user.type(input, "home.arpa")
  await screen.findByRole("option", { name: /home\.arpa/ })
  await waitFor(() => assert.equal(footer()?.textContent, "Open the zoneEscto close"))
  assert.deepEqual(has(footer(), ["bg-muted/50", "border-t", "h-9", "text-xs"]), [])
  assert.equal(screen.getAllByText("Close the search").length, 1, "the footer names the close button")
  await user.clear(input)
  await user.type(input, "qqqqq")
  await screen.findByText('No page, setting or zone matches "qqqqq".')
  assert.equal(footer() === null, true, "the footer stays without results")
})

test("while the zones read, a note says so, and after a failed read the line of no result names no zone", async () => {
  const reading = await openBox("loading")
  await reading.user.type(reading.input, "qqqqq")
  await waitFor(() => assert.equal(status()?.textContent, "Reading the zones"))
  assert.equal(screen.queryByText(/matches "qqqqq"/) === null, true, "the line of no result shows while the zones read")
  reading.view.unmount()
  const failed = await openBox("failed")
  await failed.user.type(failed.input, "qqqqq")
  await waitFor(() =>
    assert.equal(status()?.textContent, "The console could not read the zones. Open the search again to try again."),
  )
  assert.equal(status()?.classList.contains("text-crimson"), true)
  await screen.findByText('No page or setting matches "qqqqq".')
})
