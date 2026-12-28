import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"

import { enterKey, fold, noneKey, type PlaceGroup, searchPlaces, zonesNote } from "../../../lib/places/match.ts"
import { type Place, placesFor, zonePlaces } from "../../../lib/places/table.ts"
import { ROOT, sessionOf } from "../../helpers.ts"

// common.json, read once, because text() reads the file at each call.
const MESSAGES: unknown = JSON.parse(readFileSync(join(ROOT, "i18n/locales/en/common.json"), "utf8"))
const text = (key: string) =>
  key.split(".").reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], MESSAGES)

const t = (key: string) => {
  const found = text(key)
  return typeof found === "string" ? found : key
}
const PLACES = placesFor(sessionOf("admin"), t)

const ids = (groups: PlaceGroup[]) => groups.flatMap((group) => group.items.map((place) => place.id))
const first = (query: string, from: readonly Place[] = PLACES) => ids(searchPlaces(from, query))[0]

// A place of a test, with only the parts that the test names.
function place(id: string, parts: Partial<Place>): Place {
  return { id, kind: "setting", label: "", trail: [], help: "", key: "", page: "/", href: "/", ...parts }
}

test("a word of the label ranks before a word of the help", () => {
  const places = [
    place("help", { label: "Resolution mode", help: "It sends the question to the forwarders." }),
    place("label", { label: "Servers of the forwarders", help: "The servers to ask." }),
  ]
  assert.deepEqual(ids(searchPlaces(places, "forwarders")), ["label", "help"])
  assert.equal(first("forwarders"), "setting:server:forwarders")
})

test("a key typed whole puts its setting first", () => {
  assert.equal(first("zones.ns_ttl"), "setting:server:zones.ns_ttl")
  assert.deepEqual(ids(searchPlaces(PLACES, "zones.ns_ttl")), ["setting:server:zones.ns_ttl"])
  assert.equal(first("ns_ttl"), "setting:server:zones.ns_ttl")
  assert.equal(first("max_source_bytes"), "setting:blocking:max_source_bytes")
})

// A key typed whole adds the bonus of a whole label, so it beats a label that
// starts with the same word, such as "Name minimization" for "name".
test("a key typed whole ranks before a label that starts with it", () => {
  const firstSetting = (query: string) =>
    searchPlaces(PLACES, query).find((group) => group.value === "settings")?.items[0]?.id
  assert.equal(firstSetting("name"), "setting:node:name")
  assert.equal(firstSetting("mode"), "setting:blocking:mode")
  const places = [place("label", { label: "Mode of the answer" }), place("key", { label: "Answer", key: "mode" })]
  assert.deepEqual(ids(searchPlaces(places, "mode")), ["key", "label"])
})

test("a word shorter than three letters does not look in the help", () => {
  const places = [place("a", { label: "Mode", help: "The ns records of a zone." })]
  assert.deepEqual(ids(searchPlaces(places, "ns")), [])
  assert.deepEqual(ids(searchPlaces(places, "rec")), ["a"])
})

test("a part of a key matches at its start", () => {
  const places = [place("other", { label: "Other" }), place("quic", { label: "Backlog", key: "quic_backlog" })]
  assert.deepEqual(ids(searchPlaces(places, "back")), ["quic"])
  assert.deepEqual(ids(searchPlaces(places, "quic")), ["quic"])
})

test("the words of a query match in any order", () => {
  assert.equal(first("lifetime ns records"), "setting:server:zones.ns_ttl")
  assert.equal(first("records ns lifetime"), "setting:server:zones.ns_ttl")
  assert.equal(first("ns lifetime"), "setting:server:zones.ns_ttl")
})

test("each word of the query must match", () => {
  const places = [place("a", { label: "Upstream timeout" }), place("b", { label: "Upstream retries" })]
  assert.deepEqual(ids(searchPlaces(places, "upstream timeout")), ["a"])
})

test("case and accents do not count", () => {
  assert.equal(fold("Résumé ZONES"), "resume zones")
  const places = [place("a", { label: "Délai" })]
  assert.deepEqual(ids(searchPlaces(places, "DELAI")), ["a"])
})

test("a query with no match gives no group", () => {
  assert.deepEqual(searchPlaces(PLACES, "qqqzzz"), [])
  assert.deepEqual(searchPlaces(PLACES, "zones qqqzzz"), [])
})

test("no query gives the pages alone, in the order of the table", () => {
  for (const query of ["", "   "]) {
    const groups = searchPlaces(PLACES, query)
    assert.deepEqual(
      groups.map((group) => group.value),
      ["pages"],
    )
    assert.deepEqual(
      ids(groups),
      PLACES.filter((each) => each.kind === "page").map((each) => each.id),
    )
  }
})

test("a page and a tab with the label Zones show apart by their trails", () => {
  const groups = searchPlaces(PLACES, "zones")
  assert.deepEqual(
    groups.map((group) => group.value),
    ["pages", "settings"],
  )
  const pages = groups[0]?.items ?? []
  const zones = pages.filter((each) => each.label === "Zones")
  assert.deepEqual(
    zones.map((each) => each.id),
    ["page:/zones/", "tab:/settings/dns/:zones"],
  )
  assert.deepEqual(
    zones.map((each) => each.trail.join(" > ")),
    ["Serve", "Settings > DNS"],
  )
})

test("the pages and the tabs come before the settings, each group by its score", () => {
  const places = [
    place("help", { label: "Mode", help: "Cache size." }),
    place("tab", { kind: "tab", label: "Cache and DNSSEC" }),
    place("label", { label: "Cache size" }),
    place("page", { kind: "page", label: "Cache" }),
  ]
  const groups = searchPlaces(places, "cache")
  assert.deepEqual(
    groups.map((group) => [group.value, group.items.map((each) => each.id)]),
    [
      ["pages", ["page", "tab"]],
      ["settings", ["label", "help"]],
    ],
  )
})

test("a label that is the whole query ranks before a label that only holds it", () => {
  const places = [place("long", { label: "Retry after a lame server" }), place("exact", { label: "Retry" })]
  assert.deepEqual(ids(searchPlaces(places, "retry")), ["exact", "long"])
})

test("the help counts only at the start of its words", () => {
  const places = [place("a", { label: "Mode", help: "The answers of the server." })]
  assert.deepEqual(ids(searchPlaces(places, "answ")), ["a"])
  assert.deepEqual(ids(searchPlaces(places, "swers")), [])
})

// The fuzzy match of fuzzysort: the letters of a word in their
// order, such as "sl" for "Server log", where no rule of the words matches.
test("sl finds Server log, after the label that starts with sl", () => {
  const groups = searchPlaces(PLACES, "sl")
  assert.deepEqual(groups[0]?.value, "pages")
  assert.deepEqual(groups[0]?.items[0]?.id, "page:/logs/")
  assert.ok(ids(groups).includes("page:/tools/search-lists/"))
  // "Ask a second server when slow" has a word that starts with sl, so the
  // rules match it, and it ranks first among the settings.
  assert.equal(groups.find((each) => each.value === "settings")?.items[0]?.id, "setting:server:hedge")
  assert.equal(first("qlog"), "page:/queries/")
})

test("a match of the rules ranks before a fuzzy match", () => {
  const places = [
    place("fuzzy", { label: "Server log" }),
    place("inside", { label: "Islands" }),
    place("start", { label: "Slow answers" }),
  ]
  assert.deepEqual(ids(searchPlaces(places, "sl")), ["start", "inside", "fuzzy"])
  // The exact name ranks before a fuzzy match, which comes first in the table.
  const exact = [place("fuzzy", { label: "S L" }), place("exact", { label: "Sl" })]
  assert.deepEqual(ids(searchPlaces(exact, "sl")), ["exact", "fuzzy"])
})

test("a fuzzy score under the threshold gives the line of no result", () => {
  // The letters of these words are inside the words of the label, not at
  // their starts, so fuzzysort scores them about 0.3.
  const places = [place("a", { label: "Resolving" }), place("b", { label: "Forwarders" })]
  assert.deepEqual(searchPlaces(places, "rsl"), [])
  assert.deepEqual(searchPlaces(places, "fwdr"), [])
  assert.deepEqual(searchPlaces(PLACES, "srvlg"), [])
})

test("each word of the query must match, by the rules or fuzzily", () => {
  const places = [place("log", { label: "Server log" }), place("ttl", { label: "Short time to live" })]
  assert.deepEqual(ids(searchPlaces(places, "sl server")), ["log"])
  assert.deepEqual(ids(searchPlaces(places, "sl qqq")), [])
})

test("a group keeps its ten best fuzzy matches, best first, a tie in the order of the table", () => {
  const many = Array.from({ length: 12 }, (_, index) => place(`s${index}`, { label: `Sa la ${index}` }))
  // "S L" scores higher than "Sa la 0" to "Sa la 9", which tie, and "Sa la 10"
  // and "Sa la 11" score less, because their labels are longer.
  const places = [...many, place("best", { label: "S L" }), place("rule", { label: "Slow" })]
  const found = ids(searchPlaces(places, "sl"))
  assert.deepEqual(found, ["rule", "best", ...many.slice(0, 9).map((each) => each.id)])
  // The limit does not cut the matches of the rules.
  const ruled = Array.from({ length: 12 }, (_, index) => place(`r${index}`, { label: `Slow ${index}` }))
  assert.equal(ids(searchPlaces(ruled, "sl")).length, 12)
  // Each group has its own limit, so a zone never moves a page out.
  const pages = many.map((each) => ({ ...each, kind: "page" as const }))
  const zones = many.map((each) => ({ ...each, id: `z${each.id}`, kind: "zone" as const }))
  const groups = searchPlaces([...pages, ...zones], "sl")
  assert.deepEqual(
    groups.map((each) => [each.value, each.items.length]),
    [
      ["pages", 10],
      ["zones", 10],
    ],
  )
})

test("a place with no key matches fuzzily by its label alone", () => {
  const places = [
    place("label", { label: "Server log", key: "" }),
    place("none", { label: "Other", key: "" }),
    place("key", { label: "Other", key: "server_log" }),
  ]
  assert.deepEqual(ids(searchPlaces(places, "sl")), ["label", "key"])
})

const WITH_ZONES = [
  ...PLACES,
  ...zonePlaces(
    [
      { id: "home-lan", name: "home.lan." },
      { id: "lab-test", name: "lab.test." },
      { id: "lan", name: "lan." },
      { id: "root", name: "." },
    ],
    sessionOf("admin"),
    t,
  ),
]
const group = (query: string, value: PlaceGroup["value"]) =>
  searchPlaces(WITH_ZONES, query)
    .find((each) => each.value === value)
    ?.items.map((each) => each.id)

test("a zone typed whole matches in the group Zones", () => {
  assert.deepEqual(group("home.lan", "zones"), ["zone:home-lan"])
  assert.deepEqual(group("home", "zones"), ["zone:home-lan"])
  assert.deepEqual(group("lab", "zones"), ["zone:lab-test"])
})

// A name with its final dot finds the zone, and the groups keep their order.
test("a query with a final dot finds the zone", () => {
  assert.deepEqual(group("home.lan.", "zones"), ["zone:home-lan"])
  assert.deepEqual(group("HOME.LAN.", "zones"), ["zone:home-lan"])
  assert.deepEqual(ids(searchPlaces(WITH_ZONES, "home.lan.")), ids(searchPlaces(WITH_ZONES, "home.lan")))
  const values = searchPlaces(WITH_ZONES, "zones.").map((each) => each.value)
  assert.deepEqual(values, ["pages", "settings", "zones"])
})

test("the query . finds the root zone first", () => {
  assert.equal(group(".", "zones")?.[0], "zone:root")
})

test("a zone that is the whole query ranks before a zone that only holds it", () => {
  assert.deepEqual(group("lan", "zones"), ["zone:lan", "zone:home-lan"])
})

test("the group Zones comes after the pages and the settings", () => {
  const values = searchPlaces(WITH_ZONES, "zones").map((each) => each.value)
  assert.deepEqual(values, ["pages", "settings", "zones"])
  // The word of the trail finds each zone, in the order of the names.
  assert.deepEqual(group("zones", "zones"), ["zone:root", "zone:home-lan", "zone:lab-test", "zone:lan"])
})

test("a zone, which has no key, matches fuzzily by its name", () => {
  assert.deepEqual(group("hl", "zones"), ["zone:home-lan"])
})

test("no query gives no zone", () => {
  assert.deepEqual(
    searchPlaces(WITH_ZONES, "").map((each) => each.value),
    ["pages"],
  )
})

test("a zone does not move a page or a setting that the query finds", () => {
  for (const query of ["zones", "ns lifetime", "lab"]) {
    const without = searchPlaces(PLACES, query)
    const found = searchPlaces(WITH_ZONES, query).filter((each) => each.value !== "zones")
    assert.deepEqual(found, without, query)
  }
})

test("the note of the zones: reading, failed, or none", () => {
  assert.equal(zonesNote({ loading: true, failed: false }, "home"), "reading")
  assert.equal(zonesNote({ loading: false, failed: true }, "home"), "failed")
  assert.equal(zonesNote({ loading: false, failed: false }, "home"), null)
  // With no query, the box lists the pages only, so it says nothing of the zones.
  assert.equal(zonesNote({ loading: true, failed: false }, "  "), null)
  assert.equal(zonesNote({ loading: false, failed: true }, ""), null)
})

test("the line of no result names the zones only where the box searched them", () => {
  assert.equal(noneKey(null), "searchBox.none")
  assert.equal(noneKey("failed"), "searchBox.noneWithoutZones")
  // While the zones read, the note takes the place of the line.
  assert.equal(noneKey("reading"), null)
})

test("the footer of the box says what Enter opens, by the kind of the result", () => {
  const words = {
    page: "Open the page",
    tab: "Open the tab",
    setting: "Open the setting",
    zone: "Open the zone",
  } satisfies Record<Place["kind"], string>
  for (const kind of Object.keys(words) as Place["kind"][]) {
    assert.equal(t(enterKey(kind)), words[kind], kind)
  }
})
