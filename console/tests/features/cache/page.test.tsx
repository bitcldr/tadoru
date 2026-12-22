// The cache page, CacheBrowser of features/cache/page.tsx, rendered: the title with the size of the
// cache, the list of the names with its search and its filters, and the open name with its flushes,
// its answers, the names below it and the servers of its zone. The rules are pure functions of
// features/cache/list.ts and features/cache/view.ts, with their own tests. Each assert compares a
// text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { CacheBrowser } from "@/features/cache/page"
import { VALIDATION_STATES } from "@/features/cache/view"
import i18n from "@/i18n"
import type { BelowEntry, CachedNames, CacheView, NameState } from "@/lib/api/cache"
import { problemMessage } from "@/lib/feedback/problem-message"

import { english, json, problem } from "../../helpers.ts"
import { type Answer, callsTo, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})
const english_ = (key: string) => String(english(key))

const TOTALS: CacheView["totals"] = {
  answers: { names: 4120, bytes: 3_200_000, older: 0, failed: 24, stale: 39 },
  tailored: { answers: 3, bytes: 900 },
  delegations: { cuts: 2, bytes: 400 },
  spans: { zones: 1, bytes: 100, older: 0 },
}

const below = (label: string, names = 1, ...types: [string, NameState][]): BelowEntry => ({
  label,
  names,
  types: types.map(([type, state]) => ({ type, state })),
})

const view = (name: string, labels: BelowEntry[], more: Partial<CacheView> = {}): CacheView => ({
  name,
  entries: [],
  below: labels,
  below_total: labels.length,
  tailored: [],
  names_hidden: false,
  totals: TOTALS,
  ...more,
})

const ROOT = view(".", [below("com", 7), below("org", 2), below("printer", 1, ["A", "live"])])
const COM = view("com.", [below("example", 6, ["A", "live"], ["AAAA", "stale"]), below("other", 1, ["A", "failed"])])

// A name with records, one of them stale, an answer for a client network and names below it.
const NAME = view("example.com.", [below("www", 1, ["A", "live"]), below("cdn", 3), below("old", 1, ["A", "stale"])], {
  entries: [
    {
      type: "A",
      kind: "records",
      records: ["example.com. 86200 IN A 192.0.2.1", "example.com. 86200 IN A 192.0.2.2"],
      stale: false,
      ttl: 86_200,
      validation: "secure",
    },
    {
      type: "AAAA",
      kind: "records",
      records: ["example.com. 30 IN AAAA 2001:db8::1"],
      stale: true,
      ttl: 30,
      validation: "insecure",
    },
    { type: "HTTPS", kind: "failed", stale: false, ttl: 12, validation: "unchecked" },
  ],
  tailored: [{ network: "192.0.2.0/24", records: ['example.com. 212 IN TXT "near"'], ttl: 212, type: "TXT" }],
})

const WWW = view("www.example.com.", [], { entries: NAME.entries.slice(0, 1) })

// A name that does not exist, with the SOA of its denial, and no part but the answers.
const GONE = view("gone.example.", [], {
  does_not_exist: {
    soa: "example. 3600 IN SOA ns.example. admin.example. 1 7200 900 1209600 3600",
    stale: false,
    ttl: 3600,
    validation: "secure",
  },
})

const FOUND: CachedNames = {
  names: [
    { name: "example.com.", types: [{ type: "A", state: "live" }] },
    { name: "www.example.com.", types: [{ type: "AAAA", state: "failed" }] },
  ],
  more: null,
  total: 2,
  failed: 1,
  stale: 0,
  names_hidden: false,
}

type Play = { views?: readonly CacheView[]; missing?: Answer; found?: (params: URLSearchParams) => CachedNames }

// The server holds the views by name. A name that it does not hold gets the answer of missing, or
// an empty view.
async function opened(at: string, { views = [ROOT, COM, NAME, WWW], missing, found = () => FOUND }: Play = {}) {
  const played = serve((request, path) => {
    const params = new URL(request.url).searchParams
    if (path === "/api/cache/names") return json(found(params))
    if (path === "/api/cache/flush") {
      return json({ flushed: { answers: 6, tailored: 0, delegations: 0, links: 0, spans: 0 } })
    }
    if (path !== "/api/cache") return undefined
    const name = params.get("name") ?? "."
    const held = views.find((each) => each.name === name)
    if (held) return json(held)
    return missing ? missing(request, path) : json(view(name, []))
  })
  renderPage(CacheBrowser, { route: "cache", at })
  await screen.findByRole("region", { name: english_("cache.names") })
  return played
}

const field = () => screen.getByRole("searchbox", { name: english_("cache.find") }) as HTMLInputElement
const names = () => screen.getByRole("region", { name: english_("cache.names") })
const detail = () => screen.getByRole("region", { name: english_("cache.openName") })
const button = (key: string, part: HTMLElement = document.body) =>
  within(part).getByRole("button", { name: english_(key) })
const buttonsOf = (part: HTMLElement) =>
  within(part)
    .getAllByRole("button")
    .map((each) => each.textContent)
const rowOf = (name: RegExp) => within(names()).getByRole("link", { name })
const cellsOf = (row: HTMLElement | undefined) => [...(row?.children ?? [])].map((cell) => cell.textContent)
const classesOf = (element: Element | null | undefined) => element?.getAttribute("class")?.split(" ") ?? []
const searches = (calls: Parameters<typeof callsTo>[0]) =>
  callsTo(calls, "GET", "/api/cache/names").map((call) => call.url)

test("the page opens on the list, with the size of the cache and its numbers", async () => {
  await opened("/cache/")
  await screen.findByText(words("cache.size", { count: 4120, size: "3.2 MB" }))
  const folders = await within(names()).findAllByRole("button", { name: /^(com|org)/ })
  assert.deepEqual(
    folders.map((folder) => folder.getAttribute("aria-expanded")),
    ["false", "false"],
  )
  // A name of one label with nothing below it is no folder, so it opens at once.
  assert.equal(
    rowOf(/^printer/)
      .getAttribute("href")
      ?.includes("name=printer."),
    true,
  )
  await within(detail()).findByRole("heading", { level: 2, name: english_("cache.whole") })
  const facts = [...detail().querySelectorAll("dd")].map((fact) => fact.textContent)
  assert.deepEqual(facts, ["24", "39", "3", "2", "1"])
})

test("a folder opens its domains, each with its states and its count, and a domain opens on the other side", async () => {
  const user = userEvent.setup()
  await opened("/cache/")
  await user.click(await within(names()).findByRole("button", { name: /^com/ }))
  await within(names()).findByRole("link", { name: /^example/ })
  const row = rowOf(/^example/)
  // Its stale type shows only in the list of the stale names, because most of a cache is stale.
  assert.equal(row.textContent?.includes(words("cache.typesStale", { types: "AAAA" })), false)
  assert.equal(rowOf(/^other/).textContent?.includes(words("cache.typesFailed", { types: "A" })), true)
  await user.click(row)
  await within(detail()).findByRole("heading", { level: 2, name: "example.com." })
  assert.equal(rowOf(/^example/).getAttribute("aria-current"), "true")
  assert.equal(within(detail()).getByText(words("cache.noteBoth", { total: 6, below: 5 })) !== null, true)
})

// The domain of the open name stays marked in the list, also while a name below it is open.
test("a name of the address opens its folder and marks its domain", async () => {
  await opened("/cache/?name=www.example.com.")
  await within(names()).findByRole("link", { name: /^example/ })
  assert.equal(within(names()).getByRole("button", { name: /^com/ }).getAttribute("aria-expanded"), "true")
  assert.equal(rowOf(/^example/).getAttribute("aria-current"), "true")
  const up = within(detail()).getByRole("navigation", { name: english_("cache.crumbs") })
  assert.deepEqual(
    within(up)
      .getAllByRole("link")
      .map((link) => link.textContent),
    [english_("cache.whole"), "com", "example"],
  )
})

// One search for the text that the user typed, and none for each letter.
test("the search waits for the end of the typing, and lists the whole names that it finds", async () => {
  const user = userEvent.setup()
  const { calls } = await opened("/cache/")
  await screen.findByText(words("cache.size", { count: 4120, size: "3.2 MB" }))
  await user.type(field(), "Example")
  await within(names()).findByText(words("cache.found", { count: 2 }))
  assert.deepEqual(searches(calls), ["/api/cache/names?text=example"])
  assert.equal(rowOf(/^www\.example\.com/).textContent?.includes(words("cache.typesFailed", { types: "AAAA" })), true)
  // The counts of the filters are those of the names that the text finds.
  assert.equal(within(names()).getByRole("button", { name: /^Failed/ }).textContent, "Failed1")
  await user.click(button("cache.showAll"))
  await within(names()).findByRole("button", { name: /^com/ })
  assert.equal(field().value, "")
  assert.equal(document.activeElement === field(), true, "the button went, so the field takes the focus")
})

test("a filter keeps the names in its state, and a second click shows every name again", async () => {
  const user = userEvent.setup()
  const { calls } = await opened("/cache/")
  const filter = await within(names()).findByRole("button", { name: /^Failed/ })
  await waitFor(() => assert.equal(filter.textContent, "Failed24"))
  await user.click(filter)
  await within(names()).findByText(words("cache.foundState.failed", { count: 2 }))
  assert.equal(
    within(names())
      .getByRole("button", { name: /^Failed/ })
      .getAttribute("aria-pressed"),
    "true",
  )
  assert.deepEqual(searches(calls), ["/api/cache/names?state=failed"])
  await user.click(within(names()).getByRole("button", { name: /^Failed/ }))
  await within(names()).findByRole("button", { name: /^com/ })
})

// A pasted name must open, also where a filter hides it from the list and where the cache holds
// nothing for it.
test("Enter opens a whole name, also with a filter on, and says that the cache holds nothing for it", async () => {
  const user = userEvent.setup()
  await opened("/cache/?state=stale", { found: () => ({ ...FOUND, names: [], total: 0 }) })
  await within(names()).findByText(english_("cache.foundNone"))
  await user.type(field(), "shop.example.com{Enter}")
  await within(detail()).findByRole("heading", { level: 2, name: "shop.example.com." })
  await within(detail()).findByText(english_("cache.empty"))
  assert.equal(within(detail()).queryByRole("button", { name: english_("cache.flushName") }) === null, true)
  assert.equal(
    within(names())
      .getByRole("button", { name: /^Stale/ })
      .getAttribute("aria-pressed"),
    "true",
  )
})

test("a text that no name holds says so and searches for nothing", async () => {
  const user = userEvent.setup()
  const { calls } = await opened("/cache/")
  await user.type(field(), "two words")
  await within(names()).findByText(english_("cache.findInvalid"))
  assert.equal(field().getAttribute("aria-invalid"), "true")
  assert.deepEqual(searches(calls), [])
})

test("Show more adds the next page of a search", async () => {
  const user = userEvent.setup()
  const next: CachedNames = { ...FOUND, names: [{ name: "last.example.", types: [] }], total: 3 }
  const { calls } = await opened("/cache/?find=example", {
    found: (params) => (params.has("after") ? next : { ...FOUND, more: "www.example.com.", total: 3 }),
  })
  await user.click(await within(names()).findByRole("button", { name: english_("cache.more") }))
  await within(names()).findByRole("link", { name: /^last\.example/ })
  assert.equal(rowOf(/^example\.com/) !== null, true, "the first page stays")
  assert.equal(searches(calls).at(-1), "/api/cache/names?text=example&after=www.example.com.")
})

test("the names below a domain show with their types and states, and a click opens one", async () => {
  const user = userEvent.setup()
  await opened("/cache/?name=example.com.")
  const table = await within(detail()).findByRole("table", { name: english_("cache.namesBelow") })
  assert.deepEqual(
    within(table)
      .getAllByRole("row")
      .slice(1)
      .map((row) => cellsOf(row)),
    [
      ["www", "A", english_("cache.live")],
      [`cdn${words("cache.belowCount", { count: 3 })}`, "", ""],
      ["old", "A", words("cache.typesStale", { types: "A" })],
    ],
  )
  await user.click(within(table).getByRole("link", { name: "www" }))
  await within(detail()).findByRole("heading", { level: 2, name: "www.example.com." })
})

// The domains of "com" are in the list, so a wide page does not show them twice.
test("a name of one label points at the list for its domains, and gives the table while a search shows", async () => {
  await opened("/cache/?name=com.")
  const line = await within(detail()).findByText(english_("cache.domainsInList"))
  assert.equal(within(detail()).getByText(words("cache.noteTop", { count: 7, domains: 2 })) !== null, true)
  // A narrow page hides the list, so there the table shows and the line does not.
  assert.equal(classesOf(line).includes("hidden"), true)
  const part = within(detail()).getByRole("table").closest("section")?.parentElement
  assert.equal(classesOf(part).includes("@4xl:hidden"), true)
})

test("with a search on, a name of one label shows its domains in the table", async () => {
  await opened("/cache/?name=com.&find=example")
  await within(detail()).findByRole("table", { name: english_("cache.namesBelow") })
})

test("each answer gives its data, its time left and its state", async () => {
  await opened("/cache/?name=example.com.")
  const table = await within(detail()).findByRole("table", { name: "example.com." })
  const time = english_("cache.timeLeft")
  const dnssec = english_("cache.dnssec")
  assert.deepEqual(
    within(table)
      .getAllByRole("row")
      .slice(1)
      .map((row) => cellsOf(row)),
    [
      ["A", "192.0.2.1192.0.2.2", `${time} 23 h 56 min`, english_("cache.live"), `${dnssec}Secure`],
      ["AAAA", "2001:db8::1", `${time} ${words("cache.over", { span: "30 s" })}`, "Stale", `${dnssec}Insecure`],
      ["HTTPS", english_("cache.lookupFailed"), `${time} 12 s`, "Failed", `${dnssec}Unchecked`],
    ],
  )
  const network = screen.getByText("192.0.2.0/24").closest("li")
  assert.equal(network?.textContent?.includes("3 min 32 s"), true)
})

test("an answer with no records opens the SOA that came with it", async () => {
  const user = userEvent.setup()
  const soa = "example.com. 300 IN SOA ns.example.com. admin.example.com. 1 7200 900 1209600 300"
  const empty = { type: "MX", kind: "no-records", soa, stale: false, ttl: 300, validation: "secure" } as const
  await opened("/cache/?name=example.com.", { views: [ROOT, COM, { ...NAME, entries: [empty] }] })
  await user.click(await within(detail()).findByRole("button", { name: english_("cache.noRecords") }))
  const popup = await screen.findByRole("dialog", { name: english_("cache.noRecords") })
  const text = document.getElementById(popup.getAttribute("aria-describedby") ?? "")?.textContent
  assert.equal(text, i18n.t("cache.soaInfo", { soa }))
})

test("the flushes of a name, and only Flush this name where nothing is below it", async () => {
  const user = userEvent.setup()
  const { calls } = await opened("/cache/?name=example.com.")
  await user.click(await within(detail()).findByRole("button", { name: english_("cache.flushBelow") }))
  const question = await screen.findByRole("alertdialog")
  assert.equal(question.textContent?.includes(words("cache.askBelow", { name: "example.com." })), true)
  await user.click(within(question).getByRole("button", { name: english_("cache.flushBelow") }))
  await waitFor(() => assert.equal(callsTo(calls, "POST", "/api/cache/flush").length, 1))
  assert.deepEqual(JSON.parse(String(callsTo(calls, "POST", "/api/cache/flush")[0]?.init.body)), {
    name: "example.com.",
    below: true,
  })
  await waitFor(() => assert.equal(document.activeElement === detail(), true, "the focus stays with the name"))
})

// The setting of the privacy changed after the list was read.
test("a search that finds the names hidden says so in place of the names", async () => {
  await opened("/cache/?find=example", { found: () => ({ ...FOUND, names: [], total: 0, names_hidden: true }) })
  await within(names()).findByText(english_("cache.hiddenHelp"))
  assert.equal(within(names()).queryByText(english_("cache.foundNone")) === null, true)
})

// "Back" before the search starts must not write the text of the other place into this one.
test("a text that waits for its search goes when another name opens", async () => {
  const user = userEvent.setup()
  const { calls } = await opened("/cache/?name=example.com.")
  const up = within(detail()).getByRole("navigation", { name: english_("cache.crumbs") })
  await user.type(field(), "wai")
  await user.click(within(up).getByRole("link", { name: "com" }))
  await within(detail()).findByRole("heading", { level: 2, name: "com." })
  await new Promise((resolve) => setTimeout(resolve, 400))
  assert.equal(field().value, "")
  assert.deepEqual(searches(calls), [])
})

test("a name with nothing below it has no flush of the names below", async () => {
  await opened("/cache/?name=www.example.com.")
  await within(detail()).findByRole("button", { name: english_("cache.flushName") })
  assert.equal(buttonsOf(detail()).includes(english_("cache.flushBelow")), false)
})

// The privacy settings hide every name of the list. The field then opens a whole name alone.
test("with the names hidden, the list says so and the field still opens a name", async () => {
  const user = userEvent.setup()
  const hidden = { names_hidden: true, below: [], below_total: 0 }
  const { calls } = await opened("/cache/", {
    views: [
      { ...ROOT, ...hidden },
      { ...WWW, ...hidden },
    ],
  })
  await within(names()).findByText(english_("cache.hiddenHelp"))
  assert.equal(within(names()).queryByRole("button", { name: /^Failed/ }) === null, true)
  await user.type(field(), "www.example.com{Enter}")
  await within(detail()).findByRole("table", { name: "www.example.com." })
  assert.equal(within(detail()).getByText(english_("cache.hidden")) !== null, true)
  assert.deepEqual(searches(calls), [])
})

test("a name that is not valid gives its error in place of the name, and the list stays", async () => {
  const { calls } = await opened("/cache/?name=a.b.123")
  await within(detail()).findByText(english_("cache.nameInvalid"))
  await within(names()).findByRole("button", { name: /^com/ })
  assert.equal(callsTo(calls, "GET", "/api/cache").length, 1, "only the list reads")
})

test("a failed read of the list gives its problem, and Try again reads it", async () => {
  const user = userEvent.setup()
  let failing = true
  await opened("/cache/", {
    views: [],
    missing: () => (failing ? problem(500, { type: "about:blank", title: "Internal Server Error" }) : json(ROOT)),
  })
  const shown = problemMessage({ type: "about:blank", title: "Internal Server Error", status: 500 }, words)
  await within(names()).findByText(shown.title)
  failing = false
  await user.click(button("feedback.tryAgain", names()))
  await within(names()).findByRole("button", { name: /^com/ })
})

test("the servers of a zone are folded, and open with the time left and the addresses", async () => {
  const user = userEvent.setup()
  const cut = view("com.", [], {
    delegation: { ttl: 86_400, failing: false, servers: [{ name: "a.gtld.example.", addresses: ["192.0.2.53"] }] },
  })
  await opened("/cache/?name=com.", { views: [ROOT, cut] })
  const fold = await within(detail()).findByRole("button", { name: /^Servers of this zone/ })
  assert.equal(fold.getAttribute("aria-expanded"), "false")
  await user.click(fold)
  assert.equal(fold.getAttribute("aria-expanded"), "true")
  const left = screen.getByText(english_("cache.timeLeft"))
  assert.equal(left.parentElement?.textContent, `${english_("cache.timeLeft")}1 d`)
  const server = screen.getByText("a.gtld.example.").closest("li")
  assert.equal(server?.textContent, `a.gtld.example.${english_("cache.addresses")}192.0.2.53`)
})

const wholeRow = () => within(names()).getByRole("button", { name: new RegExp(`^${english_("cache.whole")}`) })
const wholeShows = () => within(detail()).findByRole("heading", { level: 2, name: english_("cache.whole") })

test("the row Whole cache is marked while no name is open, and closes a name of the tree", async () => {
  const user = userEvent.setup()
  await opened("/cache/")
  await wholeShows()
  assert.equal(wholeRow().getAttribute("aria-current"), "true")
  await user.click(await within(names()).findByRole("button", { name: /^com/ }))
  await user.click(await within(names()).findByRole("link", { name: /^example/ }))
  await within(detail()).findByRole("heading", { level: 2, name: "example.com." })
  assert.equal(wholeRow().getAttribute("aria-current"), null)
  await user.click(wholeRow())
  await wholeShows()
  assert.equal(wholeRow().getAttribute("aria-current"), "true")
})

test("the row Whole cache clears the search and the filter with the open name", async () => {
  const user = userEvent.setup()
  await opened("/cache/?name=www.example.com.&find=example&state=failed")
  await within(names()).findByText(words("cache.foundState.failed", { count: 2 }))
  await user.click(wholeRow())
  await wholeShows()
  await within(names()).findByRole("button", { name: /^com/ })
  assert.equal(field().value, "")
  assert.equal(
    within(names())
      .getByRole("button", { name: /^Failed/ })
      .getAttribute("aria-pressed"),
    "false",
  )
})

// The text did not reach the address yet, so the address alone cannot clear it.
test("the row Whole cache drops a text that waits for its search", async () => {
  const user = userEvent.setup()
  const { calls } = await opened("/cache/")
  await wholeShows()
  await user.type(field(), "wai")
  await user.click(wholeRow())
  await new Promise((resolve) => setTimeout(resolve, 400))
  assert.equal(field().value, "")
  assert.deepEqual(searches(calls), [])
})

test("the first link above the open name shows the whole cache, with no search", async () => {
  const user = userEvent.setup()
  await opened("/cache/?name=example.com.&find=example")
  const up = await within(detail()).findByRole("navigation", { name: english_("cache.crumbs") })
  await user.click(within(up).getByRole("link", { name: english_("cache.whole") }))
  await wholeShows()
  assert.equal(field().value, "")
})

test("the cross of the open name closes it and keeps the search", async () => {
  const user = userEvent.setup()
  await opened("/cache/?name=www.example.com.&find=example")
  await user.click(await within(detail()).findByRole("link", { name: english_("cache.close") }))
  await wholeShows()
  assert.equal(field().value, "example")
  await within(names()).findByText(words("cache.found", { count: 2 }))
})

// jsdom has no layout, so the test says that both parts show, as in a wide page.
test("in a wide page, the focus goes to the open part when its cross goes", async (context) => {
  const layout = Object.getOwnPropertyDescriptor(HTMLElement.prototype, "offsetParent")
  Object.defineProperty(HTMLElement.prototype, "offsetParent", { configurable: true, get: () => document.body })
  context.onTestFinished(() => {
    if (layout) Object.defineProperty(HTMLElement.prototype, "offsetParent", layout)
    else Reflect.deleteProperty(HTMLElement.prototype, "offsetParent")
  })
  const user = userEvent.setup()
  await opened("/cache/?name=www.example.com.")
  await user.click(await within(detail()).findByRole("link", { name: english_("cache.close") }))
  await wholeShows()
  await waitFor(() => assert.equal(document.activeElement === detail(), true))
})

// In a narrow page one part shows at a time: the class of the other one hides it.
test("a narrow page shows the open name in place of the list, with the way back", async () => {
  const user = userEvent.setup()
  await opened("/cache/?name=www.example.com.&find=example")
  await within(detail()).findByRole("heading", { level: 2, name: "www.example.com." })
  assert.equal(classesOf(names()).includes("hidden"), true)
  assert.equal(classesOf(detail()).includes("hidden"), false)
  await user.click(within(detail()).getByRole("link", { name: english_("cache.back") }))
  await waitFor(() => assert.equal(classesOf(names()).includes("hidden"), false))
  assert.equal(classesOf(detail()).includes("hidden"), true)
  assert.equal(field().value, "example", "the search stays")
})

// A description of a TTL is only the info of its tip, never a line of the page.
function noTtlWords() {
  for (const key of ["cache.ttlInfo", "cache.staleTtlInfo"]) {
    assert.equal(document.body.textContent?.includes(english_(key)), false, `${key} shows outside its tip`)
  }
}

// The words of the tip of the TTL of the SOA of a denial. The tip closes after the read.
async function soaTip(denial: HTMLElement) {
  const user = userEvent.setup()
  const soa = within(denial).getByText(english_("cache.soa")).parentElement as HTMLElement
  await user.click(within(soa).getByRole("button", { name: english_("cache.ttl") }))
  const popup = await screen.findByRole("dialog", { name: english_("cache.ttl") })
  const text = document.getElementById(popup.getAttribute("aria-describedby") ?? "")?.textContent
  await user.keyboard("{Escape}")
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the tip stays open"))
  return text
}

test("a denial gives its time left, its DNSSEC, and the SOA of its denial only where it has one", async () => {
  await opened("/cache/?name=gone.example.", {
    views: [
      ROOT,
      GONE,
      {
        ...GONE,
        name: "nosoa.example.",
        does_not_exist: { ...GONE.does_not_exist, soa: undefined } as CacheView["does_not_exist"],
      },
    ],
  })
  await screen.findByText(english_("cache.doesNotExist"))
  const denial = screen.getByText(english_("cache.doesNotExist")).parentElement as HTMLElement
  assert.equal(denial.textContent?.includes("1 h"), true)
  assert.equal(within(denial).getAllByText(english_("cache.soa")).length, 1)
  noTtlWords()
  // The TTL of the SOA of a fresh denial has the tip of the time that is left.
  assert.equal(await soaTip(denial), english_("cache.ttlInfo"))
  assert.equal(within(denial).getAllByRole("button", { name: english_("cache.dnssec") }).length, 1)
  assert.equal(document.body.textContent?.split(english_("cache.soa")).length, 2, "the label SOA shows elsewhere")
  await userEvent.setup().type(field(), "nosoa.example{Enter}")
  await screen.findByRole("heading", { level: 2, name: "nosoa.example." })
  await screen.findByText(english_("cache.doesNotExist"))
  assert.equal(screen.queryByText(english_("cache.soa")) === null, true, "the label SOA shows with no SOA")
})

// A stale denial goes out with the TTL of a stale answer, so it says so, and no label calls it the
// time left. The TTL of its SOA has the tip of a stale answer.
test("a stale denial says it goes out stale, and its SOA has the tip of a stale answer", async () => {
  const user = userEvent.setup()
  const stale = { ...GONE, does_not_exist: { ...GONE.does_not_exist, stale: true, ttl: 30 } } as CacheView
  await opened("/cache/?name=gone.example.", { views: [ROOT, stale] })
  const denial = (await screen.findByText(english_("cache.doesNotExist"))).parentElement as HTMLElement
  assert.equal(denial.textContent?.includes(words("cache.staleSent", { span: "30 s" })), true)
  noTtlWords()
  const soa = within(denial).getByText(english_("cache.soa")).parentElement as HTMLElement
  assert.equal(within(denial).getAllByRole("button", { name: english_("cache.ttl") }).length, 1)
  await user.click(within(soa).getByRole("button", { name: english_("cache.ttl") }))
  const popup = await screen.findByRole("dialog", { name: english_("cache.ttl") })
  const text = document.getElementById(popup.getAttribute("aria-describedby") ?? "")?.textContent
  assert.equal(text, english_("cache.staleTtlInfo"))
})

// The popup of the word DNSSEC: a popup of help text, with a line
// for each state.
test("the word DNSSEC opens on a click its title and a line for each state, in a popup of help", async () => {
  const user = userEvent.setup()
  await opened("/cache/?name=example.com.")
  await screen.findByRole("table", { name: "example.com." })
  await user.click(screen.getAllByRole("button", { name: english_("cache.dnssec") })[0] as HTMLElement)
  const popup = await screen.findByRole("dialog", { name: english_("cache.dnssecTip") })
  const terms = [...popup.querySelectorAll("dt")].map((term) => term.textContent)
  const meanings = [...popup.querySelectorAll("dd")].map((meaning) => meaning.textContent)
  assert.deepEqual(
    terms,
    VALIDATION_STATES.map((state) => english_(`cache.validation.${state}`)),
  )
  assert.deepEqual(
    meanings,
    VALIDATION_STATES.map((state) => english_(`cache.validationInfo.${state}`)),
  )
  for (const name of ["w-96", "max-w-(--available-width)", "max-h-(--available-height)", "overflow-y-auto"]) {
    assert.equal(classesOf(popup).includes(name), true, `the popup has no ${name}`)
  }
})

test("the type of an entry opens the description of its record type", async () => {
  const user = userEvent.setup()
  await opened("/cache/?name=example.com.")
  const table = await screen.findByRole("table", { name: "example.com." })
  const [fresh] = within(table).getAllByRole("row").slice(1)
  await user.click(within(fresh?.children[0] as HTMLElement).getByRole("button", { name: "A" }))
  const popup = await screen.findByRole("dialog", { name: "A" })
  const text = document.getElementById(popup.getAttribute("aria-describedby") ?? "")?.textContent
  assert.equal(text, english_("queries.path.typeInfo.A"))
})
