// The pages and the reads of an account by its rights: the route table of app/router.tsx, drawn whole
// with its frame. The server is a stub that refuses each read as the table of the real server does.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router"
import { cleanup, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, test, vi } from "vitest"

import { makeRouter } from "@/app/router"
import { makeQueryClient } from "@/lib/api/query-client"
import { canOpen, navigation } from "@/lib/navigation"
import { LEVELS, type Section } from "@/lib/session/rights"
import * as session from "@/lib/session/store"

import { english, json, readFixture, serverTag, sessionOf } from "../helpers.ts"
import { type Answer, callsTo, documentAnswer, serve } from "../render-page.tsx"
import { forbidden, READS, serves } from "../server-needs.ts"

const words = (key: string) => String(english(key))
const PAGES = navigation.flatMap((group) =>
  group.items.map((item) => ({ path: item.path as string, label: item.label })),
)
const NO_RIGHT = sessionOf("limited", {})
const ONE_ZONE = sessionOf("limited", { zones: [{ zone: "home.lan.", level: "modify" }] })

afterEach(() => {
  cleanup()
  session.clear()
  vi.unstubAllGlobals()
})

// Draws the console at the address for the account. now gives what the server answers as the session of
// the account, and answer takes a request before the table of the server judges it. refused holds the
// path of each request that the server refused.
function open(at: string, account: session.Session, { now = () => account, answer }: Play = {}) {
  const refused: string[] = []
  const net = serve((request, path) => {
    const own = answer?.(request, path)
    if (own !== undefined) return own
    if (path === "/api/session") return json({ ...now().identity, rights: now().rights, csrf: "t" })
    if (path === "/api/openapi.json" || serves(now(), path)) return undefined
    refused.push(path)
    return forbidden()
  })
  session.set({ ...account, csrf: "t" })
  const queryClient = makeQueryClient()
  const router = makeRouter(queryClient)
  router.update({ ...router.options, history: createMemoryHistory({ initialEntries: [at] }) })
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  )
  const settled = async () => {
    for (let round = 0; round < 2; round += 1) {
      await waitFor(() => assert.equal(queryClient.isFetching(), 0))
      await new Promise((done) => setTimeout(done, 20))
    }
  }
  return { ...net, refused, router, settled }
}
type Play = { now?: () => session.Session; answer?: Answer }

const sidebar = () => document.querySelector('[data-slot="sidebar-content"]') as HTMLElement
const title = () => screen.getByRole("heading", { level: 1 }).textContent
const closed = () =>
  screen.queryByText(words("shell.closed")) !== null || screen.queryByText(words("accounts.adminOnly")) !== null

test("the table of the server has the reads of the overview and of the frame", () => {
  for (const path of ["/api/info", "/api/blocking/state", "/api/stats/hourly", "/api/clients", "/api/zones/x"]) {
    assert.equal(READS.filter((read) => read.path.test(path)).length, 1, path)
  }
  assert.equal(serves(ONE_ZONE, "/api/zones"), true)
  assert.equal(serves(ONE_ZONE, "/api/info"), false)
  assert.equal(serves(sessionOf("viewer"), "/api/tsig-keys"), false)
  assert.equal(serves(sessionOf("operator"), "/api/tsig-keys"), true)
})

// An address typed by hand. The page of a closed address does not mount, so the server gets no
// request that it refuses.
for (const [who, account] of [
  ["a viewer", sessionOf("viewer")],
  ["an operator", sessionOf("operator")],
  ["a person with one zone", ONE_ZONE],
  ["a person with no right", NO_RIGHT],
] as const) {
  test(`${who} gets the closed page at each address that the account cannot open, with no refused read`, async () => {
    for (const { path, label } of PAGES.filter((page) => page.path !== "/" && !canOpen(account, page.path))) {
      const { refused, settled } = open(path, account)
      await screen.findByRole("heading", { level: 1, name: words(label) })
      await settled()
      assert.equal(closed(), true, path)
      assert.equal(
        screen.queryByText(words("shell.askForRights")) !== null,
        path !== "/settings/accounts/",
        `${path}: who can give the right`,
      )
      assert.deepEqual(refused, [], path)
      cleanup()
    }
  })
}

test("the usual roles open every other page, with no refused read", async () => {
  for (const role of ["viewer", "operator", "admin"] as const) {
    for (const { path } of PAGES.filter((page) => canOpen(sessionOf(role), page.path))) {
      const { refused, settled } = open(path, sessionOf(role))
      await screen.findByRole("heading", { level: 1 })
      await settled()
      assert.equal(closed(), false, `${role} ${path}`)
      assert.deepEqual(refused, [], `${role} ${path}`)
      cleanup()
    }
  }
}, 60_000)

test("the overview reads only what each single right gives, and shows no card of another part", async () => {
  const cards = {
    queries: "overview.cards.activity",
    blocking: "overview.cards.blocklists",
  }
  for (const section of ["queries", "blocking", "node"] satisfies Section[]) {
    const account = sessionOf("limited", { sections: [{ section, level: "view" }] })
    const { calls, refused, settled } = open("/", account)
    await screen.findByRole("heading", { level: 1, name: words("nav.overview") })
    await settled()
    assert.deepEqual(refused, [], section)
    // The health is open, and says nothing to an account that cannot view the node.
    assert.equal(callsTo(calls, "GET", "/api/health").length > 0, section === "node", section)
    for (const [part, key] of Object.entries(cards)) {
      const card = screen.queryByRole("heading", { name: words(key) })
      assert.equal(card !== null, part === section, `${section}: ${key}`)
    }
    assert.equal(screen.queryByRole("heading", { name: words("overview.qtypes") }) !== null, section === "queries")
    cleanup()
  }
})

test("a person with one zone starts on Zones, and sees no other page and no switch", async () => {
  const { router, refused, settled, calls } = open("/", ONE_ZONE)
  await screen.findByRole("heading", { level: 1, name: words("nav.zones") })
  await settled()
  assert.equal(router.state.location.pathname, "/zones/")
  assert.equal(router.history.length, 1, "Back returns to the address that sent the person on")
  const pages = [...sidebar().querySelectorAll("a[href^='/']")].map((link) => link.getAttribute("href"))
  assert.deepEqual(pages, ["/zones/"])
  assert.deepEqual(refused, [])
  assert.equal(callsTo(calls, "GET", "/api/blocking/state").length, 0)
  assert.equal(screen.queryByText(words("blocking.unknown")) === null, true)
})

test("a person with no right starts on Your account, with the line that says who can give a right", async () => {
  const { router, refused, settled } = open("/", NO_RIGHT)
  await screen.findByRole("heading", { level: 1, name: words("yourAccount.title") })
  await settled()
  assert.equal(router.state.location.pathname, "/account/")
  assert.equal(screen.queryByText(words("shell.askForRights")) !== null, true)
  assert.equal(sidebar().querySelectorAll("a[href^='/']").length, 0)
  assert.deepEqual(refused, [])
})

test("Your account has no such line for a person with a right", async () => {
  open("/account/", ONE_ZONE)
  await screen.findByRole("heading", { level: 1, name: words("yourAccount.title") })
  assert.equal(screen.queryByText(words("shell.askForRights")) === null, true)
})

test("every page of the frame is in the sidebar, but Your account and an address that moves on", () => {
  const paths = Object.values(makeRouter(makeQueryClient()).routesById)
    .filter((route) => route.parentRoute?.id === "/dashboard")
    .map((route) => (route.fullPath === "/" ? "/" : `${route.fullPath.replace(/\/$/, "")}/`))
  assert.deepEqual(
    paths.filter((path) => canOpen(NO_RIGHT, path)),
    ["/settings/history/", "/account/"],
  )
})

// The example that the API document gives for the answer of a read, or undefined.
const DOCUMENT = readFixture() as unknown as {
  paths: Record<string, { get?: { responses: { 200?: { content?: { "application/json"?: { example?: object } } } } } }>
}
const exampleOf = (path: string) => DOCUMENT.paths[path]?.get?.responses[200]?.content?.["application/json"]?.example

const readNow = () => screen.getByRole<HTMLButtonElement>("button", { name: words("poll.now") })

test("a poll that the server refuses each time reads the session once", async () => {
  const user = userEvent.setup()
  const account = sessionOf("viewer", {
    sections: (Object.keys(LEVELS) as Section[]).map((section) => ({ section, level: "view" })),
  })
  let polls = 0
  const { calls, settled } = open("/", account, {
    answer: (_request, path) => {
      if (path !== "/api/stats/hourly") return undefined
      polls += 1
      return forbidden()
    },
  })
  await screen.findByRole("heading", { level: 1, name: words("nav.overview") })
  await settled()
  for (let round = 0; round < 4; round += 1) {
    await waitFor(() => assert.equal(readNow().disabled, false))
    await user.click(readNow())
    await settled()
  }
  assert.ok(polls >= 5, `${polls} polls`)
  assert.equal(callsTo(calls, "GET", "/api/session").length, 1)
})

test("a right that goes away takes its page, its cards and its link away at the next read", async () => {
  const user = userEvent.setup()
  const both = [
    { section: "queries", level: "view" },
    { section: "blocking", level: "view" },
  ]
  let account = sessionOf("limited", { sections: both })
  // The reads have an answer first, so a later failure keeps old data, which the bar of the page would name.
  const { settled } = open("/", account, {
    now: () => account,
    answer: (_request, path) => {
      const example = path.startsWith("/api/stats/") || path === "/api/blocking/sources" ? exampleOf(path) : undefined
      return example !== undefined && serves(account, path) ? json(example) : undefined
    },
  })
  await screen.findByRole("heading", { name: words("overview.cards.activity") })
  await settled()
  account = sessionOf("limited", { sections: both.slice(1) })
  await waitFor(() => assert.equal(readNow().disabled, false))
  await user.click(readNow())
  await waitFor(() =>
    assert.equal(screen.queryByRole("heading", { name: words("overview.cards.activity") }) === null, true),
  )
  assert.equal(title(), words("nav.overview"))
  // The reads that went away failed once more before they stopped, and the bar of the page names no failure.
  await settled()
  assert.deepEqual(
    screen.queryAllByRole("alert").map((alert) => alert.textContent),
    [],
  )
  assert.equal(within(sidebar()).queryByRole("link", { name: words("nav.queries") }) === null, true)
  assert.equal(within(sidebar()).queryByRole("link", { name: words("nav.blocklists") }) !== null, true)
})

const button = (key: string) => screen.queryByRole("button", { name: words(key) })
const BLOCKING = exampleOf("/api/blocking")

// The page stays, because a viewer reads it, and its changes can no longer be saved. The person drops them
// with "Discard", and leaves with no question.
for (const [page, path, change] of [
  [
    "Settings",
    "/settings/blocking/",
    async (user: ReturnType<typeof userEvent.setup>) => {
      await user.click(await screen.findByRole("switch", { name: words("settingsFields.blocking.enabled.label") }))
    },
  ],
  [
    "Rules",
    "/rules/",
    async (user: ReturnType<typeof userEvent.setup>) => {
      await user.click(await screen.findByRole("button", { name: words("rules.addBlock") }))
      const form = await screen.findByRole("dialog")
      await user.type(within(form).getByRole("textbox", { name: words("rules.dialog.name") }), "tracker.example")
      await user.click(within(form).getByRole("button", { name: words("settings.table.done") }))
    },
  ],
] as const) {
  test(`${page}: a save that is refused because the role went away leaves "Discard", and no question after it`, async () => {
    const user = userEvent.setup()
    let account = sessionOf("operator")
    const { router } = open(path, account, {
      now: () => account,
      answer: (request, at) => {
        if (at === "/api/openapi.json") return documentAnswer("loaded")
        if (at === "/api/blocking/check") {
          return json({ results_owed: false, revision: 41, unchanged: false, waits_for_restart: [] })
        }
        if (at !== "/api/blocking") return undefined
        if (request.method === "GET") return json(BLOCKING, 200, { etag: serverTag(41) })
        account = sessionOf("viewer")
        return forbidden()
      },
    })
    await change(user)
    await user.click(await screen.findByRole("button", { name: words("settings.review") }))
    await user.click(within(await screen.findByRole("dialog")).getByRole("button", { name: words("settings.save") }))
    await waitFor(() => assert.equal(button("settings.review") === null, true, "the review is still there"))
    await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the drawer is still there"))
    await user.click(await screen.findByRole("button", { name: words("settings.discard") }))
    const question = await screen.findByRole("alertdialog")
    await user.click(within(question).getByRole("button", { name: words("settings.discard") }))
    await waitFor(() => assert.equal(button("settings.discard") === null, true, "the bar is still there"))
    await user.click(within(sidebar()).getByRole("link", { name: words("nav.zones") }))
    await screen.findByRole("heading", { level: 1, name: words("nav.zones") })
    assert.equal(router.state.location.pathname, "/zones/")
    assert.equal(screen.queryByText(words("unsaved.title")) === null, true)
  })
}
