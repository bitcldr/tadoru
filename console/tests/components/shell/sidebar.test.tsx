// The fold of the sidebar to a rail of icons, rendered: the frame of the
// dashboard of components/shell/dashboard-frame.tsx with its sidebar and its top bar, on a
// wide screen. The pure parts, such as sidebarOpenFromCookie and the shortcut of the
// search, are in sidebar.test.ts. Each assert compares a text, a number or a boolean, never
// an element.
import assert from "node:assert/strict"

import { fireEvent, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, test } from "vitest"

import { DashboardFrame } from "@/components/shell/dashboard-frame"
import { EnrollGate } from "@/features/accounts/must-enroll"
import { keys } from "@/lib/api/keys"
import { HELP_URL } from "@/lib/help"

import { json } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

let net: ReturnType<typeof serve> = { calls: [] }

// The cookie of the primitive, cleared after each test.
const clearCookie = () => {
  document.cookie = "sidebar_state=; path=/; max-age=0"
}
afterEach(clearCookie)

function Frame() {
  return (
    <DashboardFrame gate={EnrollGate}>
      <p>The page</p>
    </DashboardFrame>
  )
}

// The answer of GET /api/info, which the version line and the name of the node read.
const INFO = { version: "0.1.0", contract: "3", started_at: 0, uptime_seconds: 60, node: "dns1" }

async function renderFrame(place = { route: "queries", at: "/queries/" }, info = true, answer: object = INFO) {
  net = serve((_request, path) => (path === "/api/info" && info ? json(answer) : undefined))
  const view = renderPage(Frame, place)
  await screen.findByText("The page")
  return view
}

const sidebar = () => document.querySelector('[data-slot="sidebar"]')
const stateOf = () => `${sidebar()?.getAttribute("data-state")} ${sidebar()?.getAttribute("data-collapsible")}`
const toggle = () => screen.getByRole("button", { name: "Sidebar" })
const link = (name: string) => within(sidebar() as HTMLElement).getByRole("link", { name })

test("on a wide screen the button of the top bar folds the sidebar to icons, and says its state", async () => {
  const user = userEvent.setup()
  await renderFrame()
  assert.equal(sidebar()?.getAttribute("data-variant"), "inset")
  assert.equal(`${stateOf()} ${toggle().getAttribute("aria-expanded")}`, "expanded  true")
  await user.click(toggle())
  assert.equal(`${stateOf()} ${toggle().getAttribute("aria-expanded")}`, "collapsed icon false")
  await user.click(toggle())
  assert.equal(stateOf(), "expanded ")
})

test("the folded rail keeps its links in reach: none is inert, and a tall rail scrolls", async () => {
  const user = userEvent.setup()
  await renderFrame()
  await user.click(toggle())
  assert.equal(document.querySelector("[inert]") === null, true, "an element is inert")
  assert.equal(link("Query log").closest("[inert]") === null, true)
  const content = document.querySelector('[data-slot="sidebar-content"]')
  assert.equal(content?.classList.contains("group-data-[collapsible=icon]:overflow-y-auto"), true)
})

// The primitive slides the label of a group up over the icon above it, and fades it out. The
// label takes no pointer there, so a click on that icon reaches its link. A screen reader still
// reads the name of the group.
test("on the rail, a faded group label lets a click through, and stays for a screen reader", async () => {
  await renderFrame()
  const labels = [...document.querySelectorAll('[data-slot="sidebar-group-label"]')]
  assert.equal(labels.length > 3, true, `${labels.length} labels`)
  for (const label of labels) {
    const names = label.classList
    const wanted = [
      "group-data-[collapsible=icon]:-mt-8",
      "group-data-[collapsible=icon]:opacity-0",
      "group-data-[collapsible=icon]:pointer-events-none",
    ]
    assert.deepEqual(
      wanted.filter((name) => !names.contains(name)),
      [],
      label.textContent ?? "",
    )
    assert.deepEqual(
      ["invisible", "hidden", "sr-only"].filter((name) => names.contains(name)),
      [],
      label.textContent ?? "",
    )
  }
})

// The primitive gives the panel a left margin when the sidebar is collapsed. The frame takes it
// away for the rail, with one more variant, so its rule wins.
test("on the rail, the icons have the same room on each side", async () => {
  await renderFrame()
  const inset = document.querySelector('[data-slot="sidebar-inset"]')
  assert.deepEqual(
    [
      "md:peer-data-[variant=inset]:peer-data-[state=collapsed]:ml-2",
      "md:peer-data-[variant=inset]:peer-data-[state=collapsed]:peer-data-[collapsible=icon]:ml-0",
    ].filter((name) => !inset?.classList.contains(name)),
    [],
  )
})

test("the current page carries its mark for a screen reader, and the page of a child page another", async () => {
  const view = await renderFrame()
  assert.equal(link("Query log").getAttribute("aria-current"), "page")
  assert.equal(String(link("Overview").getAttribute("aria-current")), "null")
  view.unmount()
  await renderFrame({ route: "zones/$id", at: "/zones/home.arpa./" })
  assert.equal(link("Zones").getAttribute("aria-current"), "true")
})

test("on the rail, a page and the help link give their name as a tooltip, and the help hears its new tab", async () => {
  const user = userEvent.setup()
  await renderFrame()
  await user.click(toggle())
  await user.hover(link("Query log"))
  await waitFor(() => assert.equal(document.querySelector('[data-slot="tooltip-content"]')?.textContent, "Query log"))
  await user.unhover(link("Query log"))
  const help = link("Help (opens in a new tab)")
  assert.equal(
    `${help.getAttribute("href")} ${help.getAttribute("target")} ${help.getAttribute("rel")}`,
    `${HELP_URL} _blank noopener noreferrer`,
  )
  await user.hover(help)
  await waitFor(() => {
    const tip = document.querySelector('[data-slot="tooltip-content"]')
    assert.equal(tip?.textContent, "Help")
    assert.equal(tip?.querySelector("svg")?.getAttribute("aria-hidden"), "true")
  })
})

// The tooltip of a page mounts after its delay, also on an open sidebar, and the primitive keeps it
// hidden there. So the test waits for the mounted tooltip, and reads its hidden.
test("the sidebar that is open mounts the tooltip of a page hidden", async () => {
  const user = userEvent.setup()
  await renderFrame()
  await user.hover(link("Query log"))
  await waitFor(() => {
    const tip = document.querySelector('[data-slot="tooltip-content"]')
    assert.equal(tip?.textContent, "Query log")
    assert.equal(tip?.hasAttribute("hidden"), true, "the tooltip shows")
  })
})

// The version is fine print: small gray type at the weight of body text, with tabular figures,
// smaller than the text-sm of the items of the sidebar. The folded rail hides it.
test("the version ends the footer, under the user menu, in fine print that the rail hides", async () => {
  await renderFrame()
  const footer = document.querySelector('[data-slot="sidebar-footer"]')
  await waitFor(() => assert.equal(footer?.lastElementChild?.textContent, "Version 0.1.0"))
  const line = footer?.lastElementChild
  assert.equal(
    Boolean(line?.previousElementSibling?.querySelector('[aria-haspopup="menu"]')),
    true,
    "no user menu right above the version line",
  )
  assert.deepEqual(
    ["text-muted-foreground", "text-xs", "font-normal", "tabular-nums", "group-data-[collapsible=icon]:hidden"].filter(
      (name) => !line?.classList.contains(name),
    ),
    [],
  )
  assert.deepEqual(
    ["text-sm", "text-base", "font-medium", "font-semibold", "font-bold"].filter((name) =>
      line?.classList.contains(name),
    ),
    [],
  )
  // The version itself is smaller still and stays on one line, so a pre-release with its build
  // fits the width of the sidebar; its title holds the whole text if it ends in an ellipsis.
  const version = line?.querySelector('[data-slot="version"]')
  assert.deepEqual(
    ["text-[10px]", "truncate"].filter((name) => !version?.classList.contains(name)),
    [],
  )
  assert.equal(version?.getAttribute("title"), "Version 0.1.0")
  // The help link stands apart, alone in its group.
  const helpGroup = link("Help (opens in a new tab)").closest('[data-slot="sidebar-group-content"]')
  assert.equal(helpGroup?.querySelectorAll("a").length, 1)
})

test("the version line shows nothing after a failed read of GET /api/info", async () => {
  const { queryClient } = await renderFrame(undefined, false)
  await waitFor(() => assert.equal(queryClient.getQueryState(keys.info)?.status, "error"))
  const footer = document.querySelector('[data-slot="sidebar-footer"]')
  assert.equal(footer?.lastElementChild?.textContent, "")
})

// The name of the node of the top bar and the version share one query, so a page sends one read.
test("the name of the node and the version share one read of GET /api/info", async () => {
  await renderFrame()
  await screen.findByRole("button", { name: "Node dns1" })
  await waitFor(() =>
    assert.equal(
      document.querySelector('[data-slot="sidebar-footer"]')?.lastElementChild?.textContent,
      "Version 0.1.0",
    ),
  )
  assert.equal(callsTo(net.calls, "GET", "/api/info").length, 1)
})

test("Ctrl+B toggles the sidebar, and it does not open the search box", async () => {
  await renderFrame()
  fireEvent.keyDown(window, { key: "b", code: "KeyB", ctrlKey: true })
  await waitFor(() => assert.equal(stateOf(), "collapsed icon"))
  assert.equal(screen.queryByRole("dialog") === null, true, "the search box opened")
  fireEvent.keyDown(window, { key: "b", code: "KeyB", metaKey: true })
  await waitFor(() => assert.equal(stateOf(), "expanded "))
})

test("the fold goes to the cookie of the primitive, and a new frame reads it back", async () => {
  const user = userEvent.setup()
  const first = await renderFrame()
  await user.click(toggle())
  assert.equal(document.cookie.includes("sidebar_state=false"), true, document.cookie)
  first.unmount()
  await renderFrame()
  assert.equal(stateOf(), "collapsed icon")
})

// While the update check names a newer release, a badge at the end of the version line links to its
// release notes. The line has the height of the badge with and without it, so the user menu never
// moves, and no empty line takes room.
const URL_120 = "https://github.com/bitcldr/tadoru/releases/tag/v1.2.0"
const CHECKED = 1_790_000_000
const NEWER = { state: "ok", checked_at: CHECKED, latest: "1.2.0", newer: true, url: URL_120 }
const versionLine = () => document.querySelector('[data-slot="sidebar-footer"]')?.lastElementChild
const badge = () => versionLine()?.querySelector("a")

for (const [name, update] of [
  ["a good check", NEWER],
  ["a failed check that keeps it", { ...NEWER, state: "failed", good_at: CHECKED - 86_400, reason: "timeout" }],
] as const) {
  test(`the badge beside the version names a newer release of ${name}, with its link in a new tab`, async () => {
    const user = userEvent.setup()
    await renderFrame(undefined, true, { ...INFO, update })
    const link = await waitFor(() => {
      const found = badge()
      assert.ok(found, "no badge beside the version")
      return found
    })
    assert.equal(link.textContent, "New: Version 1.2.0 is out (opens in a new tab)")
    assert.equal(link.previousElementSibling?.getAttribute("data-slot"), "version")
    assert.equal(link.getAttribute("href"), URL_120)
    assert.equal(link.getAttribute("target"), "_blank")
    assert.equal(link.getAttribute("rel"), "noopener noreferrer")
    assert.deepEqual([link.classList.contains("h-4"), versionLine()?.classList.contains("min-h-4")], [true, true])
    await user.hover(link)
    await waitFor(() =>
      assert.equal(document.querySelector('[data-slot="tooltip-content"]')?.textContent, "Version 1.2.0 is out"),
    )
  })
}

for (const [name, update] of [
  ["waiting", { state: "waiting" }],
  ["no newer release", { state: "ok", checked_at: CHECKED, newer: false }],
  ["a newer release with no latest", { ...NEWER, latest: undefined }],
  ["the check off", undefined],
] as const) {
  test(`the version stands alone on its line, with no badge, for ${name}`, async () => {
    await renderFrame(undefined, true, { ...INFO, ...(update ? { update } : {}) })
    await waitFor(() =>
      assert.equal(
        document.querySelector('[data-slot="sidebar-footer"]')?.textContent?.includes("Version 0.1.0"),
        true,
      ),
    )
    assert.equal((badge() ?? null) === null, true)
    assert.equal(versionLine()?.childElementCount, 1)
    assert.equal(versionLine()?.classList.contains("min-h-4"), true)
  })
}
