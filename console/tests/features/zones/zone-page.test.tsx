// The page of one zone, features/zones/zone-page.tsx, as the route /zones/<id>/ draws it.
// ZoneBody reads the records itself and gives the tag of the first
// page that it shows to the save of the draft, so a save sends the version of the records that
// the page shows in If-Match. The pure parts, recordsView and withShownRead, have their
// own tests in reads.test.ts and records-save.test.ts. The panels "Zone defaults" and "Transfers and
// NOTIFY" take the limits of their drawers from the OpenAPI document, so they show gray rows while
// it loads, show once it is in, and do not show where its read failed.
import assert from "node:assert/strict"

import { act, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"
import i18n from "@/i18n"
import { keys } from "@/lib/api/keys"

import { english, headersOf, json, problem } from "../../helpers.ts"
import {
  callsTo,
  DOCUMENT_READS,
  DOCUMENT_WORDS,
  type DocumentRead,
  documentAnswer,
  documentSettled,
  renderPage,
  serve,
} from "../../render-page.tsx"

// Each assert compares a text, never an element.

const words = (key: string, values: Record<string, string> = {}) =>
  Object.entries(values).reduce((text, [name, value]) => text.replace(`{{${name}}}`, value), String(english(key)))

// A primary zone with the rows of its two panels: the zone defaults, and the serials of the panel of
// the transfers.
const ZONE = {
  id: "home",
  name: "home.arpa.",
  kind: "primary",
  state: "dynamic",
  enabled: true,
  serial: 7,
  served_serial: 7,
  first_serial: 1,
  ns_ttl: { set: null, in_force: 3600 },
}
const WWW = "www.home.arpa. 300 IN A 192.0.2.1"
const MAIL = "mail.home.arpa. 300 IN A 192.0.2.2"

// The tag of the first page of the records at a version, as the server gives it.
const versionTag = (version: number) => `"v${version}"`

// The zone home.arpa. as the server holds it. GET /api/zones/home gives the zone, and GET
// /api/zones/home/records gives every record in one page, with the tag of the version of the
// records. POST /api/zones/home/records saves the change. The document is the fixture, unless a
// test asks for another read.
function playServer(document: DocumentRead = "loaded", held: string[] = [WWW, MAIL]) {
  const server = { version: 1, records: held }
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer(document)
    if (path === "/api/zones/home") return json(ZONE, 200, { etag: '"7.zone"' })
    if (path === "/api/zones/home/records" && request.method === "GET") {
      const records = server.records.map((record) => ({ record, off: false }))
      return json({ records, version: `v${server.version}`, zone: "home" }, 200, { etag: versionTag(server.version) })
    }
    if (path === "/api/zones/home/records" && request.method === "POST") {
      server.version += 1
      const outcomes = { add: [], remove: ["applied"], set_ttl: [], turn_off: [], turn_on: [] }
      return json({ command: "c-1", outcomes, result: "applied", serial: 8, version: `v${server.version}` })
    }
    return undefined
  })
  return { server, calls }
}

test("a save right after a new first page of the records sends the tag of that page in If-Match", async () => {
  const user = userEvent.setup()
  const { server, calls } = playServer()
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  // The document is in before the window below, so its answer renders nothing in it.
  await documentSettled(queryClient, "loaded")
  const actions = await screen.findByRole("button", { name: words("zones.edit.actions", { record: "www A" }) })
  // A removal in the draft, then the review of the draft.
  await user.click(actions)
  await user.click(await screen.findByRole("menuitem", { name: words("zones.edit.remove") }))
  await user.click(screen.getByRole("button", { name: words("settings.review") }))
  const save = await screen.findByRole("button", { name: words("settings.save") })
  // While the review is open, another change of the records lands and marks them stale, as
  // afterChange does. The page reads a new first page, with the tag of version 2. From that read to
  // the click on "Save changes", nothing else reads or changes: the document, the zone and the
  // draft are in, and the open review takes no other input. So no render comes between, and a tag
  // that lags one render behind is still the old one at the click.
  server.version = 2
  await act(() => queryClient.invalidateQueries({ queryKey: keys.records("home"), exact: true }))
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/zones/home/records").length, 2))
  await waitFor(() => assert.equal(queryClient.getQueryState(keys.records("home"))?.fetchStatus, "idle"))
  await user.click(save)
  await waitFor(() => assert.equal(callsTo(calls, "POST", "/api/zones/home/records").length, 1))
  const [sent] = callsTo(calls, "POST", "/api/zones/home/records")
  assert.equal(headersOf(sent).get("if-match"), versionTag(2))
  assert.deepEqual(JSON.parse(String(sent?.init.body)), { remove: [WWW] })
})

const tab = (name: string) => screen.getByRole("tab", { name: words(`zones.tabs.${name}`) })
const openHome = (at = "/zones/home/") => renderPage(ZonePage, { route: "zones/$id", at })
const owners = () =>
  within(screen.getByRole("table", { name: words("zones.records") }))
    .getAllByRole("row")
    .slice(1)
    .map((row) => row.children[0]?.textContent)
const search = () => screen.findByRole("searchbox", { name: words("zones.find.label") })

test("a primary zone opens on its records, and its settings are in a second tab", async () => {
  const user = userEvent.setup()
  playServer()
  const { router, queryClient } = openHome()
  await documentSettled(queryClient, "loaded")
  await search()
  assert.deepEqual(
    screen.getAllByRole("tab").map((each) => each.textContent),
    [words("zones.tabs.records"), words("zones.tabs.settings")],
  )
  assert.equal(tab("records").getAttribute("aria-selected"), "true")
  assert.equal(screen.queryByRole("heading", { name: words("zones.defaults.title") }) === null, true)
  await user.click(tab("settings"))
  await screen.findByRole("heading", { name: words("zones.defaults.title") })
  assert.equal(screen.queryByRole("searchbox") === null, true)
  assert.equal(router.state.location.searchStr, "?tab=settings")
  assert.equal(router.history.length, 1)
})

test("the search and a type narrow the records, and Show all records brings each one back", async () => {
  const user = userEvent.setup()
  playServer("loaded", [WWW, MAIL, "www.home.arpa. 300 IN AAAA 2001:db8::1"])
  const { router } = openHome()
  await user.type(await search(), "www")
  assert.deepEqual(owners(), ["www", "www"])
  assert.equal(screen.getByRole("status").textContent, i18n.t("zones.find.found", { count: 2 }))
  const types = within(screen.getByRole("group", { name: words("zones.find.types") }))
  assert.deepEqual(
    types.getAllByRole("button").map((each) => each.textContent),
    ["A1", "AAAA1"],
  )
  await user.click(types.getByRole("button", { name: /^AAAA/ }))
  assert.deepEqual(owners(), ["www"])
  await waitFor(() => assert.equal(router.state.location.searchStr, "?q=www&type=AAAA"))
  // A second click takes the type off.
  await user.click(types.getByRole("button", { name: /^AAAA/ }))
  await waitFor(() => assert.deepEqual(owners(), ["www", "www"]))
  await user.click(screen.getByRole("button", { name: words("zones.find.showAll") }))
  await waitFor(() => assert.deepEqual(owners(), ["www", "mail", "www"]))
  assert.equal(((await search()) as HTMLInputElement).value, "")
  assert.equal(document.activeElement === (await search()), true, "the button went, so the field takes the focus")
})

test("a search that finds nothing says so", async () => {
  const user = userEvent.setup()
  playServer()
  openHome()
  await user.type(await search(), "nothing-here")
  await screen.findByText(words("zones.find.none"))
  assert.equal(screen.queryByRole("table") === null, true)
})

test("a search says how many changed records it hides", async () => {
  const user = userEvent.setup()
  playServer()
  openHome()
  await user.click(await screen.findByRole("button", { name: words("zones.edit.actions", { record: "www A" }) }))
  await user.click(await screen.findByRole("menuitem", { name: words("zones.edit.remove") }))
  await user.type(await search(), "mail")
  assert.deepEqual(owners(), ["mail"])
  screen.getByText(i18n.t("zones.find.hidden", { count: 1 }))
})

// A search over the loaded records alone looks complete and is not, so the page reads the rest.
test("a search in a zone that the page holds in part reads the rest of the zone first", async () => {
  const user = userEvent.setup()
  const names = ["one", "two", "three"]
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/home") return json(ZONE, 200, { etag: '"7.zone"' })
    if (path !== "/api/zones/home/records") return undefined
    const from = Number(new URL(request.url).searchParams.get("from") ?? 0)
    const record = `${names[from]}.home.arpa. 300 IN A 192.0.2.${from + 1}`
    const next = from + 1 < names.length ? { next: from + 1 } : {}
    return json({ records: [{ record, off: false }], version: "v1", zone: "home", ...next }, 200, { etag: '"v1"' })
  })
  openHome()
  const field = await search()
  assert.equal(callsTo(calls, "GET", "/api/zones/home/records").length, 1)
  await user.type(field, "three")
  await waitFor(() => assert.deepEqual(owners(), ["three"]))
  assert.equal(callsTo(calls, "GET", "/api/zones/home/records").length, 3)
})

const PANELS = ["zones.defaults.title", "zones.transfers.title"]

// The headings of the two panels, and their gray rows, for each read of the document.
const SHOWN: Record<DocumentRead, { headings: number; grayRows: number }> = {
  loaded: { headings: 1, grayRows: 0 },
  loading: { headings: 0, grayRows: 2 },
  failed: { headings: 0, grayRows: 0 },
}

for (const document of DOCUMENT_READS) {
  const shown = SHOWN[document]
  test(`the panels of the zone defaults and of the transfers ${shown.headings > 0 ? "show" : "do not show"}, ${DOCUMENT_WORDS[document]}`, async () => {
    playServer(document)
    const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
    await screen.findByRole("tabpanel", { name: words("zones.tabs.settings") })
    await documentSettled(queryClient, document)
    // Each panel shows one gray row while the document loads, and none once the page has its outcome.
    await waitFor(() => assert.equal(screen.queryAllByText(words("feedback.loading")).length, shown.grayRows))
    for (const title of PANELS) {
      if (shown.headings > 0) await screen.findByRole("heading", { name: words(title) })
      assert.equal(screen.queryAllByRole("heading", { name: words(title) }).length, shown.headings)
    }
  })
}

// A new TTL of www A, then the removal of its one record: no record of the set stays. The page
// gives the review a line for the set: its words, which end with ":", the set in labeled parts,
// and then what to do.
test("a new TTL of a set that loses its last record shows in the review as its words, the set and what to do", async () => {
  const user = userEvent.setup()
  playServer()
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  await documentSettled(queryClient, "loaded")
  const actions = () => screen.findByRole("button", { name: words("zones.edit.actions", { record: "www A" }) })
  await user.click(await actions())
  await user.click(await screen.findByRole("menuitem", { name: words("zones.edit.edit") }))
  const edit = await screen.findByRole("dialog", { name: words("zones.form.editTitle") })
  const ttl = within(edit).getByRole("textbox", { name: words("zones.ttl") })
  await user.clear(ttl)
  await user.type(ttl, "900")
  await user.click(within(edit).getByRole("button", { name: words("zones.form.addToChanges") }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the drawer is open"))
  await user.click(await actions())
  await user.click(await screen.findByRole("menuitem", { name: words("zones.edit.remove") }))
  await user.click(screen.getByRole("button", { name: words("settings.review") }))
  const review = await screen.findByRole("dialog", { name: words("zones.edit.reviewTitle", { name: "home.arpa" }) })
  const lead = within(review).getByText(words("zones.edit.emptySetLead"))
  assert.deepEqual(
    [...(lead.parentElement?.children ?? [])].map((part) => part.textContent),
    [words("zones.edit.emptySetLead"), "Name wwwType A", words("zones.edit.emptySetUndo")],
  )
  assert.equal(
    within(review)
      .getByRole("button", { name: words("settings.save") })
      .hasAttribute("disabled"),
    true,
  )
})

// A catalog zone with two members and no transfer rule. The server builds its records, so the
// page has no control of a record. It has the panel "Members" and the panel "Transfers and
// NOTIFY", with the ochre line of a catalog that no secondary can read.
const CATALOG = {
  id: "catalog",
  name: "catalog.invalid.",
  kind: "catalog",
  state: "static",
  enabled: true,
  serial: 3,
  served_serial: 3,
  first_serial: 1,
  replication: { transfer: { allow: [] }, notify: null },
  catalog: {
    members: [
      { zone: "example-com", name: "example.com.", label: "a1", groups: ["operator-x"], coo: null, salt: 0 },
      { zone: "lab", name: "lab.example.", label: "b2", groups: [], coo: "other.invalid.", salt: 0 },
    ],
  },
}
const VERSION = 'catalog.invalid. 0 IN TXT "2"'

test("the page of a catalog zone lists its members and its transfers, and has no control of a record", async () => {
  serve((_, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/catalog") return json(CATALOG, 200, { etag: '"3.zone"' })
    if (path === "/api/zones/catalog/records") {
      return json({ records: [{ record: VERSION, off: false }], version: "v1", zone: "catalog" }, 200, { etag: '"v1"' })
    }
    return undefined
  })
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/catalog/" })
  await documentSettled(queryClient, "loaded")
  await screen.findByRole("heading", { name: `${words("zones.catalog.members")} 2` })
  await screen.findByRole("heading", { name: words("zones.transfers.title") })
  assert.equal(screen.getByRole("link", { name: "example.com" }).getAttribute("href"), "/zones/example-com/")
  // The second member names its id, which its name does not give, and the catalog that it moves to.
  assert.equal(screen.getAllByText("lab").length, 1)
  assert.equal(screen.getAllByText(words("zones.catalog.moving", { name: "other.invalid" })).length, 1)
  assert.equal(screen.getAllByText(words("zones.catalog.noRule")).length, 1)
  assert.equal(screen.getAllByText(words("zones.catalog.queryFrom")).length, 1)
  assert.equal(screen.getAllByText(words("zones.catalog.recordsLine")).length, 1)
  await screen.findByText("TXT")
  assert.equal(screen.queryByRole("button", { name: words("zones.edit.add") }) === null, true)
  // The one menu is the menu of the page: a record has none.
  assert.deepEqual(
    screen.queryAllByRole("button", { name: /^More actions for / }).map((button) => button.getAttribute("aria-label")),
    [words("zones.rowActions", { name: "catalog.invalid" })],
  )
  // The menu of the page has "Turn off" and "Remove zone", and nothing that changes records.
  await userEvent
    .setup()
    .click(screen.getByRole("button", { name: words("zones.rowActions", { name: "catalog.invalid" }) }))
  assert.deepEqual(
    (await screen.findAllByRole("menuitem")).map((item) => item.textContent),
    [words("zones.turnOff"), words("zones.remove")],
  )
})

test("the line under Transfers and NOTIFY names the query_from of the read of a catalog zone", async () => {
  serve((_, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/catalog") {
      return json({ ...CATALOG, query_from: ["192.0.2.0/24", "2001:db8::/48"] }, 200, { etag: '"3.zone"' })
    }
    if (path === "/api/zones/catalog/records") return json({ records: [], version: "v1", zone: "catalog" })
    return undefined
  })
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/catalog/" })
  await documentSettled(queryClient, "loaded")
  // The networks are in the mono face, inside the line of the words.
  const networks = await screen.findByText("192.0.2.0/24, 2001:db8::/48")
  assert.ok(networks.classList.contains("font-mono"))
  assert.equal(
    networks.parentElement?.textContent,
    words("zones.catalog.queryFromSet", { networks: "192.0.2.0/24, 2001:db8::/48" }).replaceAll(/<\/?networks>/g, ""),
  )
  assert.equal(screen.queryAllByText(words("zones.catalog.queryFrom")).length, 0)
})

// The local root, a copy of the root zone that the resolver reads in place of the root servers. No
// route reads its records, and none exports them, so the page reads neither, offers no download,
// and has no menu for an admin. Its header names the root zone as a dot and says whether the copy
// is in use. A gray line says what the zone is.
test("the page of a local root reads no records and offers no download and no menu", async () => {
  const ROOT = {
    id: "root",
    name: ".",
    kind: "local_root",
    state: "static",
    enabled: true,
    serial: 2026121801,
    records: 22541,
    records_off: 0,
    served_serial: 2026121801,
    first_serial: 2026121701,
    local_root: { in_use: true, sources: "built-in", serial: 2026121801 },
    // The server gives the local root the object of a secondary: its sources as primaries, no
    // notify_from and no update_forward, zonemd require, and the copy with its timers.
    secondary: {
      primaries: ["170.247.170.2:53", "[2801:1b8:10::b]:53", "192.33.4.12:53"],
      notify_from: null,
      update_forward: null,
      bounds: { min_refresh: 60, max_refresh: 86400, min_retry: 10, max_retry: 3600 },
      zonemd: "require",
      state: "fresh",
      copy: {
        serial: 2026121801,
        from: "170.247.170.2:53",
        transferred: 1797590000,
        checked: 1797590000,
        expires: 1798194800,
      },
      timers: { refresh: 1800, retry: 900, expire: 604800 },
    },
  }
  const { calls } = serve((_, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/root") return json(ROOT, 200, { etag: '"9.zone"' })
    // The server refuses the records and the export of the local root with 409 zone-kind.
    if (path.startsWith("/api/zones/root/")) {
      return problem(409, { type: "/problems/zone-kind", title: "Zone kind", setting: "kind" })
    }
    return undefined
  })
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/root/" })
  await documentSettled(queryClient, "loaded")
  await screen.findByRole("heading", { level: 1, name: "." })
  await screen.findByText(words("zones.localRoot.line"))
  assert.equal(
    screen.getByText(words("zones.zoneIntro")).nextElementSibling?.textContent,
    "Local root. In use. Serial 2026121801. 22541 records.",
  )
  const buttons = screen.getAllByRole("button").map((button) => button.textContent || button.getAttribute("aria-label"))
  assert.deepEqual(buttons, [words("zones.readAgain")])
  assert.equal(callsTo(calls, "GET", "/api/zones/root/records").length, 0)
  assert.equal(
    calls.some((call) => String(call.url).includes("/records") || String(call.url).includes("/export")),
    false,
  )
})
