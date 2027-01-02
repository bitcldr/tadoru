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
import { FEEDBACK_URL, HELP_URL } from "@/lib/help"

import { json } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

let net: ReturnType<typeof serve> = { calls: [] }

// The cookie of the primitive and that of the closed groups, cleared after each test.
const clearCookie = () => {
  document.cookie = "sidebar_state=; path=/; max-age=0"
  document.cookie = "sidebar_closed=; path=/; max-age=0"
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
const group = (name: string) => within(sidebar() as HTMLElement).getByRole("button", { name })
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
  assert.equal(group("Monitor").closest("[inert]") === null, true)
  const content = document.querySelector('[data-slot="sidebar-content"]')
  assert.equal(content?.classList.contains("group-data-[collapsible=icon]:overflow-y-auto"), true)
})

const GROUPS = ["Monitor", "Filter", "Serve", "Tools", "Settings"]
const openGroups = () => GROUPS.filter((name) => group(name).getAttribute("aria-expanded") === "true")

test("each group starts open, and each of its pages has an icon", async () => {
  await renderFrame()
  assert.deepEqual(openGroups(), GROUPS)
  const pages = [...document.querySelectorAll('[data-slot="sidebar-menu-sub-button"]')]
  assert.equal(pages.length, 18)
  assert.deepEqual(
    pages.filter((page) => page.querySelector('svg[aria-hidden="true"]') === null).map((page) => page.textContent),
    [],
  )
})

test("a closed group hides its pages, and stays closed in a new frame", async () => {
  const user = userEvent.setup()
  const first = await renderFrame()
  await user.click(group("Filter"))
  await waitFor(() =>
    assert.equal(within(sidebar() as HTMLElement).queryByRole("link", { name: "Rules" }) === null, true),
  )
  first.unmount()
  await renderFrame()
  assert.deepEqual(openGroups(), ["Monitor", "Serve", "Tools", "Settings"])
  await user.click(group("Filter"))
  assert.deepEqual(openGroups(), GROUPS)
  assert.equal(document.cookie.includes("filter"), false, document.cookie)
})

test("the group of the current page stays closed after a reload, and a move into a closed group opens it", async () => {
  const user = userEvent.setup()
  document.cookie = "sidebar_closed=monitor.serve; path=/"
  // One route for both pages, so the frame stays over the move.
  const { router } = await renderFrame({ route: "$page", at: "/queries/" })
  assert.deepEqual(openGroups(), ["Filter", "Tools", "Settings"])
  await user.click(group("Monitor"))
  await router.navigate({ href: "/zones/" })
  await waitFor(() => assert.deepEqual(openGroups(), GROUPS))
  assert.equal(/monitor|serve/.test(document.cookie), false, document.cookie)
})

test("on the rail, a group is one icon with its name in a tooltip, and its menu opens a page", async () => {
  const user = userEvent.setup()
  await renderFrame()
  await user.click(toggle())
  assert.equal(within(sidebar() as HTMLElement).queryByRole("link", { name: "Rules" }) === null, true)
  await user.hover(group("Filter"))
  await waitFor(() => assert.equal(document.querySelector('[data-slot="tooltip-content"]')?.textContent, "Filter"))
  await user.click(group("Filter"))
  const items = await screen.findAllByRole("menuitem")
  assert.deepEqual(
    items.map((item) => `${item.textContent} ${item.getAttribute("href")}`),
    ["Blocklists /blocklists/", "Rules /rules/", "Devices /devices/"],
  )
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

test("on the rail, the help and the feedback give their name as a tooltip, and name their new tab", async () => {
  const user = userEvent.setup()
  await renderFrame()
  await user.click(toggle())
  const feedback = link("Feedback (opens in a new tab)")
  assert.equal(
    `${feedback.getAttribute("href")} ${feedback.getAttribute("target")} ${feedback.getAttribute("rel")}`,
    `${FEEDBACK_URL} _blank noopener noreferrer`,
  )
  await user.hover(feedback)
  await waitFor(() => assert.equal(document.querySelector('[data-slot="tooltip-content"]')?.textContent, "Feedback"))
  await user.unhover(feedback)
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

// The tooltip of a link mounts after its delay, also on an open sidebar, and the primitive keeps it
// hidden there. So the test waits for the mounted tooltip, and reads its hidden.
test("the sidebar that is open mounts the tooltip of a link hidden", async () => {
  const user = userEvent.setup()
  await renderFrame()
  await user.hover(link("Help (opens in a new tab)"))
  await waitFor(() => {
    const tip = document.querySelector('[data-slot="tooltip-content"]')
    assert.equal(tip?.textContent, "Help")
    assert.equal(tip?.hasAttribute("hidden"), true, "the tooltip shows")
  })
})

const header = () => document.querySelector('[data-slot="sidebar-header"]')
const version = () => header()?.querySelector('[data-slot="version"]')

// The version is fine print: small gray type at the weight of body text, with tabular figures,
// smaller than the name beside it. It stays on one line, and its title holds the whole text.
test("the version stands beside the name at the top, in fine print, with its build in the title", async () => {
  await renderFrame(undefined, true, { ...INFO, build: "c1847881d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7" })
  await waitFor(() => assert.equal(version()?.textContent, "0.1.0"))
  assert.equal(version()?.previousElementSibling?.textContent, "Tadoru")
  assert.equal(version()?.getAttribute("title"), "Version 0.1.0 (build c1847881)")
  assert.deepEqual(
    ["text-muted-foreground", "text-[10px]", "font-normal", "tabular-nums", "truncate"].filter(
      (name) => !version()?.classList.contains(name),
    ),
    [],
  )
})

// The footer does not scroll, so the two links stay above the user menu on a short window too.
test("the footer holds the help, the feedback and then the user menu", async () => {
  await renderFrame()
  const footer = document.querySelector('[data-slot="sidebar-footer"]')
  assert.deepEqual(
    [...(footer?.firstElementChild?.querySelectorAll("a") ?? [])].map((item) => item.textContent),
    ["Help (opens in a new tab)", "Feedback (opens in a new tab)"],
  )
  assert.equal(footer?.childElementCount, 2)
  assert.equal(Boolean(footer?.lastElementChild?.querySelector('[aria-haspopup="menu"]')), true)
})

test("the sidebar shows no version after a failed read of GET /api/info", async () => {
  const { queryClient } = await renderFrame(undefined, false)
  await waitFor(() => assert.equal(queryClient.getQueryState(keys.info)?.status, "error"))
  assert.equal((version() ?? null) === null, true)
})

// The name of the node of the top bar and the version share one query, so a page sends one read.
test("the name of the node and the version share one read of GET /api/info", async () => {
  await renderFrame()
  await screen.findByRole("button", { name: "Node dns1" })
  await waitFor(() => assert.equal(version()?.textContent, "0.1.0"))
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

// While the update check names a newer release, a badge at the end of the line of the name links to
// its release notes. The name is a link too, so the badge stands beside it and not in it.
const URL_120 = "https://github.com/bitcldr/tadoru/releases/tag/v1.2.0"
const CHECKED = 1_790_000_000
const NEWER = { state: "ok", checked_at: CHECKED, latest: "1.2.0", newer: true, url: URL_120 }
const badge = () => header()?.querySelector(`a[href="${URL_120}"]`)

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
    assert.equal(link.parentElement?.closest("a") === null, true, "the badge is inside a link")
    assert.equal(version()?.parentElement?.classList.contains("pr-9"), true, "no room for the badge")
    assert.equal(link.getAttribute("href"), URL_120)
    assert.equal(link.getAttribute("target"), "_blank")
    assert.equal(link.getAttribute("rel"), "noopener noreferrer")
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
  test(`the version stands with no badge, for ${name}`, async () => {
    await renderFrame(undefined, true, { ...INFO, ...(update ? { update } : {}) })
    await waitFor(() => assert.equal(version()?.textContent, "0.1.0"))
    assert.equal(header()?.querySelectorAll("a").length, 1)
    assert.equal(version()?.parentElement?.classList.contains("pr-9"), false)
  })
}
