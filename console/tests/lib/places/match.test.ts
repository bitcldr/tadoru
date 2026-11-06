import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"

import { fold, type PlaceGroup, searchPlaces } from "../../../lib/places/match.ts"
import { type Place, placesFor } from "../../../lib/places/table.ts"
import { ROOT } from "../../helpers.ts"

// common.json, read once, because text() reads the file at each call.
const MESSAGES: unknown = JSON.parse(readFileSync(join(ROOT, "i18n/locales/en/common.json"), "utf8"))
const text = (key: string) =>
  key.split(".").reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], MESSAGES)

const t = (key: string) => {
  const found = text(key)
  return typeof found === "string" ? found : key
}
const PLACES = placesFor("admin", t)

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
