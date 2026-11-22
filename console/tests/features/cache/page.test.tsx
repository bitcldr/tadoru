// The cache page, CacheBrowser of features/cache/page.tsx, rendered (ADR-088). The layout that the
// maintainer chose (decision 502): the title with the buttons of the page, the strip of the whole
// cache, then "Browse" with the field, the breadcrumb, the name with its flushes and its parts
// (decisions 504 and 505). Each time is a time left in its two largest units (spanText), the word
// DNSSEC opens what each state means, and each record is a line with its labels. The rules are pure
// functions of features/cache/view.ts, with their tests in view.test.ts. Each assert compares a
// text, a number or a boolean, never an element (06-typescript-style.md, "Tests").
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { CacheBrowser } from "@/features/cache/page"
import { VALIDATION_STATES } from "@/features/cache/view"
import i18n from "@/i18n"
import type { CacheView } from "@/lib/api/cache"
import { problemMessage } from "@/lib/feedback/problem-message"

import { english, json, problem } from "../../helpers.ts"
import { type Answer, callsTo, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})
const english_ = (key: string) => String(english(key))

const TOTALS = {
  answers: { names: 4120, bytes: 3_200_000, older: 0 },
  tailored: { answers: 3, bytes: 900 },
  delegations: { cuts: 2, bytes: 400 },
  spans: { zones: 1, bytes: 100, older: 0 },
} as CacheView["totals"]

// A name with records, one of them stale, an answer for a client network and a name below it.
const NAME: CacheView = {
  name: "example.com.",
  entries: [
    {
      type: "A",
      kind: "records",
      records: ["example.com. 86200 IN A 192.0.2.1"],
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
  ],
  below: [{ label: "www", names: 1 }],
  tailored: [{ network: "192.0.2.0/24", records: ['example.com. 212 IN TXT "near"'], ttl: 212, type: "TXT" }],
  names_hidden: false,
  totals: TOTALS,
}

// A name that does not exist, with the SOA of its denial, and no part but the answers.
const GONE: CacheView = {
  name: "gone.example.",
  entries: [],
  below: [],
  tailored: [{ network: "192.0.2.0/24", records: ["gone.example. 60 IN A 192.0.2.9"], ttl: 60, type: "A" }],
  names_hidden: false,
  does_not_exist: {
    soa: "example. 3600 IN SOA ns.example. admin.example. 1 7200 900 1209600 3600",
    stale: false,
    ttl: 3600,
    validation: "secure",
  },
  totals: TOTALS,
}

// The server holds the views by name. A name that it does not hold gets the answer of missing.
function playCache(views: readonly CacheView[], missing: Answer = () => undefined) {
  return serve((request, path) => {
    if (path !== "/api/cache") return undefined
    const name = new URL(request.url).searchParams.get("name") ?? "."
    const found = views.find((view) => view.name === name)
    return found ? json(found) : missing(request, path)
  })
}

async function opened(at: string, views: readonly CacheView[], missing?: Answer) {
  const played = playCache(views, missing)
  renderPage(CacheBrowser, { route: "cache", at })
  return played
}

const follows = (before: Element | null | undefined, after: Element | null | undefined) =>
  Boolean(before && after && before.compareDocumentPosition(after) & Node.DOCUMENT_POSITION_FOLLOWING)
const classesOf = (element: Element | null | undefined) => element?.getAttribute("class")?.split(" ") ?? []
const field = () => screen.getByRole("textbox", { name: english_("cache.lookUp") }) as HTMLInputElement

test("the page shows the title and its buttons, the whole cache, then Browse with the field, the way up and the name", async () => {
  await opened("/cache/?name=example.com.&tab=answers", [NAME])
  const name = await screen.findByRole("heading", { level: 3, name: "example.com." })
  await screen.findByRole("button", { name: english_("cache.flushAll") })
  const order = [
    screen.getByRole("heading", { level: 1, name: english_("cache.title") }),
    screen.getByRole("button", { name: english_("cache.readAgain") }),
    screen.getByRole("button", { name: english_("cache.flushAll") }),
    screen.getByText(english_("cache.whole")),
    screen.getByRole("heading", { level: 2, name: english_("cache.browse") }),
    field(),
    screen.getByRole("navigation", { name: english_("cache.crumbs") }),
    name,
    screen.getByRole("tablist", { name: english_("cache.tabs") }),
  ]
  for (const [index, part] of order.slice(1).entries()) {
    assert.equal(follows(order[index], part), true, `part ${index + 1} comes before part ${index}`)
  }
  // The field holds the name of the address, so a name can be changed in place (decision 505).
  assert.equal(field().value, "example.com.")
  // No heading is drawn larger than the heading of the level above it (03-design-system.md, "Type").
  const browse = screen.getByRole("heading", { level: 2, name: english_("cache.browse") })
  assert.equal(classesOf(browse).includes("font-semibold"), true)
  assert.deepEqual(
    classesOf(name).filter((size) => /^text-(lg|xl|2xl)$/.test(size)),
    [],
  )
})

test("a name that is not valid keeps the title and Browse with the field, and its error", async () => {
  const { calls } = await opened("/cache/?name=a.b.123", [NAME])
  await screen.findByRole("heading", { level: 1, name: english_("cache.title") })
  const browse = screen.getByRole("heading", { level: 2, name: english_("cache.browse") })
  assert.equal(follows(browse, field()), true)
  assert.equal(field().getAttribute("aria-invalid"), "true")
  assert.equal(screen.queryByText(english_("cache.nameInvalid")) !== null, true)
  assert.equal(
    screen.queryByText(english_("cache.whole")) === null,
    true,
    "the strip shows for a name that is not valid",
  )
  assert.equal(callsTo(calls, "GET", "/api/cache").length, 0)
})

test("the strip counts the whole cache, and says its size", async () => {
  await opened("/cache/?name=example.com.", [NAME])
  await screen.findByText(words("cache.totals", { count: 4120 }))
  const strip = screen.getByText(english_("cache.whole")).closest("section") ?? undefined
  assert.equal(strip?.textContent?.includes(words("cache.storeTailored", { count: 3 })), true)
  assert.equal(strip?.textContent?.includes(words("cache.totalSize", { size: "3.2 MB" })), true)
})

const strip = () => screen.getByText(english_("cache.whole")).closest("section") as HTMLElement

test("the strip has a loading state of its own", async () => {
  await opened("/cache/?name=example.com.", [], () => new Promise<Response>(() => undefined))
  await waitFor(() => assert.equal(strip().querySelectorAll('[data-slot="skeleton"]').length > 0, true))
  assert.equal(strip().textContent?.includes(words("cache.totals", { count: 4120 })), false)
})

test("after a failed first read, the strip names the problem with Try again, and Browse holds only the field", async () => {
  const user = userEvent.setup()
  let failing = true
  await opened("/cache/?name=example.com.", [], () =>
    failing ? problem(500, { type: "about:blank", title: "Internal Server Error" }) : json(NAME),
  )
  await screen.findByText(english_("cache.whole"))
  const retry = await within(strip()).findByRole("button", { name: english_("feedback.tryAgain") })
  const shown = problemMessage({ type: "about:blank", title: "Internal Server Error", status: 500 }, words)
  assert.equal(strip().textContent?.includes(shown.title), true, strip().textContent ?? "")
  assert.equal(follows(screen.getByRole("heading", { level: 2, name: english_("cache.browse") }), field()), true)
  assert.equal(screen.queryByRole("navigation", { name: english_("cache.crumbs") }) === null, true, "the way up shows")
  assert.equal(screen.queryByRole("heading", { level: 3 }) === null, true, "the name heading shows")
  failing = false
  await user.click(retry)
  await within(strip()).findByText(words("cache.totals", { count: 4120 }))
})

test("the flushes of the name show beside the name, and the root has no flush with below", async () => {
  await opened("/cache/?name=example.com.", [NAME, { ...NAME, name: ".", entries: [], tailored: [] }])
  const heading = await screen.findByRole("heading", { level: 3, name: "example.com." })
  await screen.findByRole("button", { name: english_("cache.flushName") })
  const row = heading.parentElement as HTMLElement
  const flushes = within(row)
    .getAllByRole("button")
    .map((button) => button.textContent)
  assert.deepEqual(flushes, [english_("cache.flushName"), english_("cache.flushBelow")])
  const title = screen.getByRole("heading", { level: 1 }).parentElement as HTMLElement
  assert.deepEqual(
    within(title)
      .getAllByRole("button")
      .map((button) => button.textContent),
    [english_("cache.readAgain"), english_("cache.flushAll")],
  )
  await userEvent
    .setup()
    .click(within(screen.getByRole("navigation")).getByRole("link", { name: english_("cache.root") }))
  const root = await screen.findByRole("heading", { level: 3, name: english_("cache.root") })
  // The field mounts again with the name of the new address, which the root leaves out.
  assert.equal(field().value, "")
  assert.deepEqual(
    classesOf(root).filter((size) => /^text-(lg|xl|2xl)$/.test(size)),
    [],
  )
  await within(root.parentElement as HTMLElement).findByRole("button", { name: english_("cache.flushName") })
  assert.deepEqual(
    within(root.parentElement as HTMLElement)
      .getAllByRole("button")
      .map((button) => button.textContent),
    [english_("cache.flushName")],
  )
})

// "Answers for client networks" is one level below what is above it: level 4 under the tabs, and
// level 5 under the label of the one part.
test("the heading of the answers for client networks takes its level from the layout", async () => {
  await opened("/cache/?name=example.com.&tab=answers", [NAME, GONE])
  await screen.findByRole("tablist")
  assert.equal(screen.getByRole("heading", { name: english_("cache.tailored") }).tagName, "H4")
  await userEvent.setup().clear(field())
  await userEvent.setup().type(field(), "gone.example.{Enter}")
  await screen.findByRole("heading", { level: 3, name: "gone.example." })
  await waitFor(() => assert.equal(screen.getByRole("heading", { name: english_("cache.tailored") }).tagName, "H5"))
  assert.equal(screen.getByRole("heading", { level: 4 }).textContent?.startsWith(english_("cache.answers")), true)
})

// Each time on the page is a time left in its two largest units, never a count of seconds. A record
// line keeps its TTL as a count, as a line of a zone file does.
test("each time of the entries and of a client network is a time left in words", async () => {
  await opened("/cache/?name=example.com.&tab=answers", [NAME])
  const table = await screen.findByRole("table")
  const rows = within(table).getAllByRole("row").slice(1)
  const ttlColumn = 2
  assert.deepEqual(
    rows.map((row) => row.children[ttlColumn]?.textContent),
    ["23 h 56 min", `30 s${english_("cache.stale")}`],
  )
  const network = screen.getByText("192.0.2.0/24").closest("li")
  assert.equal(network?.textContent?.includes("3 min 32 s"), true)
  assert.equal(document.body.textContent?.includes("86200 s"), false)
  // The record line keeps its TTL as the zone file has it.
  assert.equal(rows[0]?.children[4]?.textContent?.includes("86200"), true)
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
  await opened("/cache/?name=gone.example.", [
    GONE,
    {
      ...GONE,
      name: "nosoa.example.",
      does_not_exist: { ...GONE.does_not_exist, soa: undefined } as CacheView["does_not_exist"],
    },
  ])
  await screen.findByText(english_("cache.doesNotExist"))
  const denial = screen.getByText(english_("cache.doesNotExist")).parentElement as HTMLElement
  assert.equal(denial.textContent?.includes("1 h"), true)
  assert.equal(within(denial).getAllByText(english_("cache.soa")).length, 1)
  noTtlWords()
  // The TTL of the SOA of a fresh denial has the tip of the time that is left.
  assert.equal(await soaTip(denial), english_("cache.ttlInfo"))
  assert.equal(within(denial).getAllByRole("button", { name: english_("cache.dnssec") }).length, 1)
  assert.equal(document.body.textContent?.split(english_("cache.soa")).length, 2, "the label SOA shows elsewhere")
  await userEvent.setup().clear(field())
  await userEvent.setup().type(field(), "nosoa.example.{Enter}")
  await screen.findByRole("heading", { level: 3, name: "nosoa.example." })
  await screen.findByText(english_("cache.doesNotExist"))
  assert.equal(screen.queryByText(english_("cache.soa")) === null, true, "the label SOA shows with no SOA")
})

// The popup of the word DNSSEC: a popup of help text (03-design-system.md, "Words"), with a line
// for each state.
test("the word DNSSEC opens on a click its title and a line for each state, in a popup of help", async () => {
  const user = userEvent.setup()
  await opened("/cache/?name=example.com.&tab=answers", [NAME])
  await screen.findByRole("table")
  await user.click(screen.getByRole("button", { name: english_("cache.dnssec") }))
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

// Each record of the cache is a line with its labels: the records of an entry, of an answer for a
// client network, and the SOA of a denial. The cache names no zone, so the name stays whole. A stale
// value goes out with the TTL of a stale answer, so its lines take the tip of that TTL.
test("the records of the cache label each part, and the TTL of a stale line has the tip of a stale answer", async () => {
  const user = userEvent.setup()
  await opened("/cache/?name=example.com.&tab=answers", [NAME])
  const table = await screen.findByRole("table")
  const [fresh, stale] = within(table).getAllByRole("row").slice(1)
  // A description of a TTL is only the info of its tip, never a line of the page.
  for (const key of ["cache.ttlInfo", "cache.staleTtlInfo"]) {
    assert.equal(document.body.textContent?.includes(english_(key)), false, `${key} shows outside its tip`)
  }
  const tipOf = async (row: HTMLElement | undefined) => {
    const line = row?.children[4] as HTMLElement
    await user.click(within(line).getByRole("button", { name: english_("cache.ttl") }))
    const popup = await screen.findByRole("dialog", { name: english_("cache.ttl") })
    const text = document.getElementById(popup.getAttribute("aria-describedby") ?? "")?.textContent
    await user.keyboard("{Escape}")
    await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the tip stays open"))
    return text
  }
  assert.equal(await tipOf(fresh), english_("cache.ttlInfo"))
  assert.equal(await tipOf(stale), english_("cache.staleTtlInfo"))
  // The name of a line stays whole, and its type opens its tip.
  const records = fresh?.children[4] as HTMLElement
  assert.equal(within(records).queryAllByText("example.com.").length, 1)
  const network = screen.getByText("192.0.2.0/24").closest("li") as HTMLElement
  assert.equal(within(network).queryAllByRole("button", { name: english_("cache.ttl") }).length, 2)
  assert.equal(within(network).queryAllByText("example.com.").length, 1)
})

test("the type of an entry opens the description of its record type", async () => {
  const user = userEvent.setup()
  await opened("/cache/?name=example.com.&tab=answers", [NAME])
  const table = await screen.findByRole("table")
  const [fresh] = within(table).getAllByRole("row").slice(1)
  await user.click(within(fresh?.children[0] as HTMLElement).getByRole("button", { name: "A" }))
  const popup = await screen.findByRole("dialog", { name: "A" })
  const text = document.getElementById(popup.getAttribute("aria-describedby") ?? "")?.textContent
  assert.equal(text, english_("queries.path.typeInfo.A"))
})

test("a cut gives its time left in words, and each server with its addresses", async () => {
  const cut: CacheView = {
    ...GONE,
    name: "com.",
    tailored: [],
    does_not_exist: null,
    delegation: { ttl: 86_400, failing: false, servers: [{ name: "a.gtld.example.", addresses: ["192.0.2.53"] }] },
  }
  await opened("/cache/?name=com.", [cut])
  const left = await screen.findByText(english_("cache.timeLeft"))
  assert.equal(left.parentElement?.textContent, `${english_("cache.timeLeft")}1 d`)
  const server = screen.getByText("a.gtld.example.").closest("li")
  assert.equal(server?.textContent, `a.gtld.example.${english_("cache.addresses")}192.0.2.53`)
})

// A stale denial goes out with the TTL of a stale answer, so it says so, and no label calls it the
// time left. The TTL of its SOA has the tip of a stale answer.
test("a stale denial says it goes out stale, and its SOA has the tip of a stale answer", async () => {
  const user = userEvent.setup()
  const stale = { ...GONE, does_not_exist: { ...GONE.does_not_exist, stale: true, ttl: 30 } } as CacheView
  await opened("/cache/?name=gone.example.", [stale])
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

// An entry with no records gives the SOA of its answer, in the muted color, as a line with its
// labels. An entry with records keeps the color of the text.
test("an entry with no records shows the SOA of its answer muted", async () => {
  const soa = "example.com. 300 IN SOA ns.example.com. admin.example.com. 1 7200 900 1209600 300"
  const empty = { type: "MX", kind: "no-records", soa, stale: false, ttl: 300, validation: "secure" } as const
  await opened("/cache/?name=example.com.&tab=answers", [{ ...NAME, entries: [NAME.entries[0], empty] } as CacheView])
  const table = await screen.findByRole("table")
  const [records, none] = within(table).getAllByRole("row").slice(1)
  const lines = (row: HTMLElement | undefined) => row?.children[4]?.firstElementChild
  assert.equal(classesOf(lines(none)).includes("text-muted-foreground"), true, "the SOA is not muted")
  assert.equal(lines(none)?.textContent?.includes("ns.example.com."), true)
  assert.equal(classesOf(lines(records)).includes("text-muted-foreground"), false, "the records are muted")
})

// The field mounts again with the name of each new address, also where the name of the view stays
// the same, such as a look-up that only writes the name in lower case (decision 505).
test("the field takes the name of the new address after a look-up", async () => {
  const user = userEvent.setup()
  await opened("/cache/?name=EXAMPLE.com.", [NAME])
  await screen.findByRole("heading", { level: 3, name: "example.com." })
  assert.equal(field().value, "EXAMPLE.com.")
  await user.click(screen.getByRole("button", { name: english_("cache.lookUpButton") }))
  await waitFor(() => assert.equal(field().value, "example.com."))
})
