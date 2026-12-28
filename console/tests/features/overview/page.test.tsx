// The overview, features/overview/page.tsx, as the route / draws it.
// No panel asks the OpenAPI document whether its route is there. So each panel that a
// probe held draws its data with the document of the fixture, while the document loads, and after
// its read failed, as on a server that the console cannot read the contract of. The other tests
// hold what the page gives its parts: the place of the status icon, the link of the failed
// queries, and the notes of the reads.
import assert from "node:assert/strict"

import { act, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { Overview } from "@/features/overview/page"
import i18n from "@/i18n"
import { formatHour } from "@/lib/format"
import * as session from "@/lib/session/store"

import { english, json, problem } from "../../helpers.ts"
import {
  DOCUMENT_READS,
  DOCUMENT_WORDS,
  type DocumentRead,
  documentAnswer,
  documentSettled,
  renderPage,
  serve,
} from "../../render-page.tsx"

// Each assert compares a text or a number, never an element.

const words = (key: string) => String(english(key))
const HOUR_MS = 3_600_000

// The hour that the range ends in, which each read of the hours holds.
const hourOf = () => ({
  hour: Math.floor(Date.now() / HOUR_MS) * HOUR_MS,
  queries: 12,
  blocked: 2,
  cached: 3,
  failed: 0,
  counting: true,
  behind: false,
  p50_us: 800,
  p95_us: 14_200,
  p99_us: 30_000,
  devices: 3,
  authoritative: 0,
  forwarded: 6,
  recursed: 0,
  local: 1,
  synthesized: 0,
  stale: 0,
  failures: 0,
  qtypes: { A: 9, AAAA: 3 },
  rcodes: { NOERROR: 10, NXDOMAIN: 2 },
  transports: { udp: 10, tcp: 2, tls: 0, https: 0, quic: 0, h3: 0 },
})

const LATENCY = {
  answers: 12,
  queries: 12,
  counting: true,
  behind: false,
  since: 0,
  p50: { from_us: 500, to_us: 1000 },
  p95: { from_us: 10_000, to_us: 20_000 },
  p99: { from_us: 20_000, to_us: 50_000 },
}

const BLOCKED = { exact: true, names_missing: false, names_since: 0, names: [{ key: "ads.example.", blocked: 2 }] }

// The server of the overview, with the document of the read. The routes of the seven panels
// answer. The other reads of the page get a 404, which fails only their own panels.
function playServer(document: DocumentRead) {
  return serve((_request, path) => {
    if (path === "/api/openapi.json") return documentAnswer(document)
    if (path === "/api/stats/hourly") return json([hourOf()])
    if (path === "/api/stats/latency") return json(LATENCY)
    if (path === "/api/stats/top-blocked") return json(BLOCKED)
    return undefined
  })
}

// The section of a panel, found by its title.
const panel = (title: string) => {
  const section = screen.getByRole("heading", { name: title }).closest("section")
  if (section === null) throw new Error(`the panel ${title} is no section`)
  return section
}

// The panel has its data: no gray bars, and the text of its data.
async function drawn(title: string, check: (section: HTMLElement) => void) {
  await screen.findByRole("heading", { name: title })
  await waitFor(() => {
    const section = panel(title)
    assert.equal(within(section).queryByText(words("feedback.loading")) === null, true, `${title} still loads`)
    check(section)
  })
}

// A donut lists its parts beside the ring, in a list named by its title.
const partsOf = (title: string) => within(panel(title)).getByRole("list", { name: title }).children.length

for (const document of DOCUMENT_READS) {
  test(`each panel that a probe held draws its data, ${DOCUMENT_WORDS[document]}`, async () => {
    playServer(document)
    const { queryClient } = renderPage(Overview, { route: "/", at: "/" })
    await documentSettled(queryClient, document)
    await drawn(words("overview.cards.responseTime"), (section) => {
      assert.equal(within(section).queryByText(words("overview.cards.p50")) !== null, true)
    })
    await drawn(words("overview.top.blocked"), (section) => {
      assert.equal(within(section).queryByText(/ads\.example/) !== null, true)
    })
    // The summary of the chart names the busiest hour, with its 3 devices.
    const busiest = `${words("overview.devicesSummary").split("{{")[0]}3,`
    await drawn(words("overview.devices"), (section) => {
      assert.equal(within(section).queryByText((text) => text.startsWith(busiest)) !== null, true)
    })
    for (const title of ["overview.donut.answered", "overview.qtypes", "overview.rcodes", "overview.transports"]) {
      await drawn(words(title), () => assert.ok(partsOf(words(title)) > 0, `${words(title)} has no part`))
    }
  })
}

// The status icon sits beside the title of the page. Here the read of the health fails, so the
// icon is the red question mark.
test("the status icon of the health sits beside the title of the page", async () => {
  playServer("loaded")
  renderPage(Overview, { route: "/", at: "/" })
  const title = await screen.findByRole("heading", { level: 1, name: words("nav.overview") })
  const unknown = words("overview.health.label").replace("{{summary}}", words("overview.health.unknown"))
  const icon = await screen.findByRole("button", { name: unknown })
  assert.equal(title.nextElementSibling?.contains(icon), true, "the icon is not beside the title")
})

// The account loses the right to read the health while the page is open. The report of before must
// not stay as the state of the server.
test("the status icon drops the last report when the account cannot read the health any more", async () => {
  const user = userEvent.setup()
  let limited = false
  serve((_request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path !== "/api/health") return undefined
    return json(limited ? { live: true } : { live: true, revision: 7, listen: ["0.0.0.0:53"], upstreams: 2 })
  })
  renderPage(Overview, { route: "/", at: "/" })
  const unknown = words("overview.health.label").replace("{{summary}}", words("overview.health.unknown"))
  const poll = () => screen.getByRole<HTMLButtonElement>("button", { name: words("poll.now") })
  await waitFor(() => assert.equal(poll().disabled, false))
  await screen.findByRole("heading", { level: 1, name: words("nav.overview") })
  await waitFor(() => assert.equal(screen.queryByRole("button", { name: unknown }) === null, true))
  limited = true
  await user.click(poll())
  await screen.findByRole("button", { name: unknown })
})

// A server that no device asks yet, with the lists that it has.
function silentServer(lists: unknown[]) {
  return serve((_request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/stats/hourly") return json([])
    if (path === "/api/blocking/sources") return json(lists)
    return undefined
  })
}

test("a range with no query shows what to do next, and a range with queries does not", async () => {
  silentServer([])
  const { unmount } = renderPage(Overview, { route: "/", at: "/" })
  const box = await screen.findByRole("region", { name: words("overview.nextSteps.title") })
  const links = within(box).getAllByRole("link")
  assert.deepEqual(
    links.map((link) => link.textContent),
    [words("overview.nextSteps.addList"), words("overview.nextSteps.ask")],
  )
  unmount()
  playServer("loaded")
  renderPage(Overview, { route: "/", at: "/" })
  await drawn(words("overview.donut.answered"), () => undefined)
  assert.equal(screen.queryByRole("region", { name: words("overview.nextSteps.title") }) === null, true)
})

// The reads that say more of their counts: a failure in each hour, top lists that lost the names
// of some hours, and response times that can be behind.
function notedServer() {
  const failing = { ...hourOf(), failed: 2, failures: 3 }
  const since = failing.hour
  return serve((_request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/stats/hourly") return json([failing])
    if (path === "/api/stats/latency") return json({ ...LATENCY, behind: true })
    if (path === "/api/stats/top")
      return json({ ranks: [{ key: "a.example.", queries: 4, blocked: 0 }], names_since: since, names_missing: true })
    if (path === "/api/stats/top-blocked") return json({ ...BLOCKED, exact: false, names_since: since })
    return undefined
  })
}

// The link under "How answered" opens the query log over the range of the page, with its Result
// filter on Failed. The log can hold fewer rows than the line counts.
test("the link of the failed queries keeps the range and picks the result Failed", async () => {
  notedServer()
  renderPage(Overview, { route: "/", at: "/?range=7d" })
  await drawn(words("overview.donut.answered"), (section) => {
    const link = within(section).getByRole("link", { name: words("overview.parts.showFailed") })
    assert.equal(link.getAttribute("href"), "/queries/?range=7d&result=failed")
  })
})

test("each top list shows the notes of its read, and the chart and the card the note of times behind", async () => {
  notedServer()
  renderPage(Overview, { route: "/", at: "/" })
  const time = formatHour(Math.floor(Date.now() / HOUR_MS) * HOUR_MS)
  const missing = i18n.t("overview.top.reachMissing", { time })
  for (const title of ["overview.top.names", "overview.top.devices"]) {
    await drawn(words(title), (section) => assert.equal(within(section).queryByText(missing) !== null, true, title))
  }
  await drawn(words("overview.top.blocked"), (section) => {
    assert.equal(within(section).queryByText(words("overview.top.blockedInexact")) !== null, true)
  })
  // The hours are not behind, but the times are, so the chart names the newest hours.
  await drawn(words("overview.chart.title"), (section) => {
    assert.equal(within(section).queryByText(words("overview.chart.behindNewest")) !== null, true)
  })
  await drawn(words("overview.cards.responseTime"), (section) => {
    assert.equal(within(section).queryByText(words("overview.cards.latencyBehind")) !== null, true)
  })
})

// A server that keeps one query in 10: each list says that its rows are an estimate, the blocked
// names give no note of exact beside it, and the chart of devices says so too.
test("each top list and the chart of devices say that they rest on one query in 10", async () => {
  const sampled = { ...hourOf(), kept: "one_in", one_in: 10 }
  const since = sampled.hour
  serve((_request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/stats/hourly") return json([sampled])
    if (path === "/api/stats/latency") return json(LATENCY)
    if (path === "/api/stats/top")
      return json({
        ranks: [{ key: "a.example.", queries: 40, blocked: 0 }],
        names_since: since,
        names_missing: false,
        kept: "one_in",
        one_in: 10,
      })
    if (path === "/api/stats/top-blocked")
      return json({ ...BLOCKED, exact: false, names_since: since, kept: "one_in", one_in: 10 })
    return undefined
  })
  renderPage(Overview, { route: "/", at: "/" })
  const one = i18n.t("overview.sample.one", { n: 10 })
  for (const title of ["overview.top.names", "overview.top.blocked", "overview.top.devices"]) {
    await drawn(words(title), (section) => assert.equal(within(section).queryByText(one) !== null, true, title))
  }
  await drawn(words("overview.top.blocked"), (section) => {
    assert.equal(within(section).queryByText(words("overview.top.blockedInexact")) === null, true)
  })
  await drawn(words("overview.devices"), (section) => {
    assert.equal(within(section).queryByText(words("overview.sample.devices")) !== null, true)
  })
})

// The upstreams count in memory, so their panel draws where the query log is off and every other
// statistic fails. A later read that fails keeps the figures, and the poll bar names the problem.
test("the upstream servers show with the query log off, and stay after a later read that fails", async () => {
  const user = userEvent.setup()
  let down = false
  const upstream = { route: "ordinary", upstream: "192.0.2.1:53", protocol: "udp", state: "in-use" }
  const counts = { since: Date.now() - 62 * 60_000, asked: 9, answered: 8, failed: 1, dropped: 0 }
  const refused = () => problem(503, { type: "/problems/503", title: "No query log" })
  serve((_request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/stats/upstreams")
      return down
        ? problem(503, { type: "/problems/503", title: "The upstreams do not answer" })
        : json({ window_seconds: 3600, upstreams: [{ ...upstream, ...counts }] })
    return path.startsWith("/api/stats/") ? refused() : undefined
  })
  renderPage(Overview, { route: "/", at: "/?range=30d" })
  const title = words("overview.upstreams.title")
  const shown = (section: HTMLElement) => {
    assert.equal(within(section).queryByText("192.0.2.1:53") !== null, true)
    assert.equal(within(section).queryByText(words("overview.upstreams.lastHour")) !== null, true)
  }
  await drawn(title, shown)
  await waitFor(() =>
    assert.equal(screen.getByRole<HTMLButtonElement>("button", { name: words("poll.now") }).disabled, false),
  )
  down = true
  await user.click(screen.getByRole("button", { name: words("poll.now") }))
  await screen.findByText(/The upstreams do not answer/)
  await drawn(title, shown)
})

// The report of the health with one name that gives no answer, or none.
const report = (withheld_names?: unknown) =>
  json({ live: true, revision: 7, listen: ["0.0.0.0:53"], upstreams: 2, query_log: "ready", withheld_names })

test("a name that gives no answer reads the list of the zones, and links to its zone that is turned off", async () => {
  serve((_, path) => {
    if (path === "/api/health") return report([{ name: "off.example.", reason: "signed_before" }])
    if (path === "/api/zones") return json([{ id: "off", name: "off.example.", kind: "primary", enabled: false }])
    return undefined
  })
  renderPage(Overview, { route: "/", at: "/" })
  const line = i18n.t("overview.health.held", { name: "off.example" })
  await waitFor(() => assert.equal(screen.getByRole("link", { name: line }).getAttribute("href"), "/zones/off/"))
})

test("a report with no such name does not read the list of the zones", async () => {
  const { calls } = serve((_, path) => (path === "/api/health" ? report() : undefined))
  renderPage(Overview, { route: "/", at: "/" })
  const summary = words("overview.health.normal")
  await screen.findByRole("button", { name: i18n.t("overview.health.label", { summary }) })
  assert.equal(calls.filter((call) => call.url.split("?")[0] === "/api/zones").length, 0)
})

test("few recovery codes of the user show on the overview, with a link to the account", async () => {
  playServer("loaded")
  renderPage(Overview, { route: "/", at: "/" })
  const title = () => screen.queryAllByRole("heading", { name: words("factor.fewCodesTitle") }).length
  const left = (count: number | undefined) =>
    act(() => {
      const held = session.get()
      if (held !== null) session.set({ ...held, recoveryCodesLeft: count })
    })
  await screen.findByRole("heading", { name: words("nav.overview") })
  for (const [count, shows] of [
    [undefined, 0],
    [4, 0],
    [3, 1],
    [0, 1],
  ] as const) {
    left(count)
    assert.equal(title(), shows, String(count))
  }
  assert.equal(screen.queryAllByText(words("factor.noCodes")).length, 1)
  assert.equal(
    screen.getByRole("link", { name: words("factor.toAccount") }).getAttribute("href"),
    "/account/?tab=password#second-factor",
  )
})
