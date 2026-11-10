// The rules of "Add a known list" (docs/07-parity/03-blocklists.md, "Add a known list", ADR-070).
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { KnownList } from "../../../lib/api/blocklists.ts"
import {
  addressKey,
  BACK_WORDS,
  catalogRows,
  keptPick,
  knownEntry,
  knownFacts,
  knownView,
  offersCatalog,
  safeLink,
  shownPick,
  topicWord,
} from "../../../features/blocklists/catalog.ts"
import { placesOf, sourceInputs, sourceOf } from "../../../features/blocklists/sources.ts"
import { english, readFixture, ROOT } from "../../helpers.ts"

const ADS: KnownList = {
  id: "hagezi-pro",
  title: "HaGeZi's Multi PRO",
  publisher: "HaGeZi",
  url: "https://cdn.example.net/pro.txt",
  homepage: "https://github.com/hagezi/dns-blocklists",
  license: "GPL-3.0-only",
  topic: "ads",
  action: "block",
  format: "auto",
  subtree: true,
  names: 224572,
  as_of: "2026-09-15",
}
const FIXES: KnownList = {
  ...ADS,
  id: "fixes",
  title: "Café fixes",
  publisher: "Example",
  url: "https://example.org/allow.txt",
  topic: "fixes",
  action: "allow",
  format: "abp",
  subtree: false,
  names: 1,
}
const SECURITY: KnownList = {
  ...ADS,
  id: "phish",
  title: "Phishing",
  publisher: "Guard",
  url: "https://g/p",
  topic: "security",
}

// A stub of t that gives the English text, as the page does.
const t = (key: string, values?: Record<string, unknown>) =>
  String(english(key) ?? key).replace(/\{\{(\w+)[^}]*\}\}/g, (_, name: string) => String(values?.[name] ?? ""))

test("the page offers the picker only where the server has the route", () => {
  const spec = readFixture()
  assert.equal(offersCatalog(spec), true)
  const paths = { ...spec.paths }
  delete paths["/api/blocking/catalog"]
  assert.equal(offersCatalog({ ...spec, paths }), false)
})

test("each topic of the schema has its word, and an unknown topic shows as the server writes it", () => {
  for (const topic of ["ads", "privacy", "security", "adult", "gambling", "social", "fixes"]) {
    const word = topicWord(topic)
    assert.deepEqual(word, { key: `blocklists.known.topicOf.${topic}`, values: {} })
    assert.equal(typeof english(word.key), "string", topic)
  }
  assert.deepEqual(topicWord("crypto"), { key: "blocklists.known.topicOf.other", values: { topic: "crypto" } })
  assert.equal(t("blocklists.known.topicOf.other", { topic: "crypto" }), "crypto")
})

test("a row whose source runs is in use, and a row whose address the draft holds is in the changes", () => {
  const rows = catalogRows(
    [{ ...ADS, source: "pro" }, FIXES, SECURITY],
    [
      { id: "mine", url: "  https://example.org/allow.txt " },
      { id: "file", path: "lists/a.txt" },
    ],
    "",
    t,
  )
  assert.deepEqual(
    rows.map((row) => row.state),
    [{ kind: "inUse", id: "pro" }, { kind: "inDraft", id: "mine" }, { kind: "free" }],
  )
  // The scheme and the host count with no case, and the rest byte for byte, as the server compares.
  const cased = catalogRows([FIXES], [{ id: "mine", url: "HTTPS://Example.ORG/allow.txt" }], "", t)
  assert.deepEqual(cased[0]?.state, { kind: "inDraft", id: "mine" })
  const path = catalogRows([FIXES], [{ id: "mine", url: "https://example.org/Allow.txt" }], "", t)
  assert.deepEqual(path[0]?.state, { kind: "free" })
  // The running source wins over the draft.
  const both = catalogRows([{ ...ADS, source: "pro" }], [{ id: "other", url: ADS.url }], "", t)
  assert.deepEqual(both[0]?.state, { kind: "inUse", id: "pro" })
})

test("the search finds the title, the publisher and the word of the topic, with no case and no accent", () => {
  const find = (search: string) => catalogRows([ADS, FIXES, SECURITY], [], search, t).map((row) => row.list.id)
  assert.deepEqual(find(""), ["hagezi-pro", "fixes", "phish"])
  assert.deepEqual(find("   "), ["hagezi-pro", "fixes", "phish"])
  assert.deepEqual(find("hagezi"), ["hagezi-pro"])
  assert.deepEqual(find("GUARD"), ["phish"])
  assert.deepEqual(find("cafe"), ["fixes"])
  assert.deepEqual(find("malware"), ["phish"], "the word of security")
  assert.deepEqual(find("tracking"), ["hagezi-pro"], "the word of ads")
  assert.deepEqual(find("nothing"), [])
  // Each word must be in the title, the publisher or the word of the topic.
  assert.deepEqual(find("hagezi pro"), ["hagezi-pro"])
  assert.deepEqual(find("pro hagezi"), ["hagezi-pro"])
  assert.deepEqual(find("hagezi malware"), [])
  assert.deepEqual(find("multi, ads"), ["hagezi-pro"], "a word of the title and a word of the topic")
})

test("a search that hides the pick clears it, and a row that cannot be picked is no pick", () => {
  const rows = catalogRows([ADS, FIXES], [], "", t)
  assert.equal(shownPick(rows, "fixes"), "fixes")
  assert.equal(shownPick(catalogRows([ADS, FIXES], [], "hagezi", t), "fixes"), null)
  assert.equal(shownPick(rows, null), null)
  assert.equal(shownPick(catalogRows([ADS, FIXES], [{ id: "f", url: FIXES.url }], "", t), "fixes"), null)
})

test("the entry of a pick holds the address, the id, the action, the format and the subtree", () => {
  assert.deepEqual(knownEntry(FIXES), {
    id: "fixes",
    url: "https://example.org/allow.txt",
    action: "allow",
    format: "abp",
    subtree: false,
  })
  // The form of a new source sends only what differs from the defaults.
  const built = sourceOf(sourceInputs(knownEntry(ADS)), [])
  assert.deepEqual(built, { ok: true, entry: { id: "hagezi-pro", url: ADS.url } })
  const allow = sourceOf(sourceInputs(knownEntry(FIXES)), [])
  assert.deepEqual(allow, {
    ok: true,
    entry: { id: "fixes", url: FIXES.url, action: "allow", subtree: false, format: "abp" },
  })
  // An id that the draft or the read holds is refused, so the user types another.
  const taken = sourceOf(sourceInputs(knownEntry(ADS)), ["hagezi-pro"])
  assert.deepEqual(taken, { ok: false, errors: { id: { key: "blocklists.dialog.idTaken", values: {} } } })
})

test("the form of a known list offers only a web address", () => {
  assert.deepEqual(placesOf(true), ["url"])
  assert.deepEqual(placesOf(false), ["url", "path"])
  assert.equal(sourceInputs(knownEntry(ADS)).where, "url")
})

test("the facts of a row: the action, the size in tabular words, and the home page", () => {
  assert.deepEqual(knownFacts(ADS), {
    action: { key: "blocklists.known.blocks", values: {} },
    size: { key: "blocklists.known.size", values: { count: 224572, date: "2026-09-15" } },
    homepage: "https://github.com/hagezi/dns-blocklists",
  })
  assert.deepEqual(knownFacts(FIXES).action, { key: "blocklists.known.allows", values: {} })
  assert.equal(t("blocklists.known.size_one", { count: 1, date: "2026-09-15" }), "About 1 name on 2026-09-15")
  // A newer action shows as the server writes it.
  assert.equal(knownFacts({ ...ADS, action: "redirect" as KnownList["action"] }).action, "redirect")
  assert.equal(knownFacts({ ...ADS, homepage: "http://example.org/" }).homepage, null)
})

test("addressKey puts the scheme and the host in lower case and keeps the rest", () => {
  assert.equal(addressKey("  HTTPS://Example.ORG:8443/A?B#C "), "https://example.org:8443/A?B#C")
  assert.equal(addressKey("https://Example.org"), "https://example.org")
  assert.equal(addressKey("https://example.org:443/a"), "https://example.org:443/a", "the port stays as written")
  assert.equal(addressKey(" Not An Address "), "Not An Address")
  assert.equal(addressKey("https:Example.org/a"), "https:Example.org/a", "no // keeps the text")
})

test("safeLink keeps only an https address", () => {
  assert.equal(safeLink("https://example.org/a?b=c"), "https://example.org/a?b=c")
  assert.equal(safeLink("http://example.org/"), null)
  assert.equal(safeLink("javascript:alert(1)"), null)
  assert.equal(safeLink("not an address"), null)
  assert.equal(safeLink(""), null)
})

test("knownView: each event gives its view", () => {
  assert.equal(knownView("use"), "form")
  assert.equal(knownView("done"), "picker")
  assert.equal(knownView("back"), "picker")
})

test("Done clears the pick, and a back or a use keeps it", () => {
  assert.equal(keptPick("done", "fixes"), null)
  assert.equal(keptPick("back", "fixes"), "fixes")
  assert.equal(keptPick("use", "fixes"), "fixes")
})

test("the armed back has its own words", () => {
  assert.deepEqual(BACK_WORDS, { word: "blocklists.known.backArmed", line: "blocklists.known.backAgain" })
  assert.equal(english(BACK_WORDS.word), "Discard and go back")
  assert.equal(english(BACK_WORDS.line), "Click again to go back without your changes.")
})

// The tests run no browser, so they read the source of the drawer: the form of a known list goes
// back to the picker, and loses its inputs on the back, so it gives backLoses with BACK_WORDS.
test("the form of a known list gives onBack and backLoses with BACK_WORDS", () => {
  const drawer = readFileSync(`${ROOT}/features/blocklists/catalog-drawer.tsx`, "utf8")
  const form = readFileSync(`${ROOT}/features/blocklists/source-dialog.tsx`, "utf8")
  assert.match(drawer, /back=\{\{ onBack: \(\) => (go|move)\("back"\) \}\}/)
  assert.match(form, /<FormDrawerFooter[^>]*onBack=\{back\.onBack\} backLoses armed=\{BACK_WORDS\}/s)
  assert.match(form, /<FormDrawerCancel word="back" \/>/)
  assert.match(drawer, /places=\{placesOf\(true\)\}/)
  // The picker has no <form> element, so Enter in the search sends nothing.
  const picker = drawer.slice(drawer.indexOf("function Picker("))
  assert.doesNotMatch(picker, /<form/)
})

// The page shows "Add a known list" and its drawer only to a writer of a server with the route.
test("the button and the drawer of the known lists sit under writer and offersCatalog", () => {
  const page = readFileSync(`${ROOT}/features/blocklists/page.tsx`, "utf8")
  assert.ok(page.includes('const known = writer && api.kind === "ready" && offersCatalog(api.spec)'), "the gate")
  assert.match(
    page,
    /\{known && state\.loaded \? \(\s*<Button[^>]*onClick=\{\(\) => setKnownOpen\(true\)\}>\s*\{t\("blocklists\.known\.open"\)\}/,
  )
  assert.match(page, /\{known \? \(\s*<CatalogDrawer\s+open=\{knownOpen\}/)
  assert.equal(page.match(/<CatalogDrawer/g)?.length, 1)
  assert.equal(page.match(/setKnownOpen\(true\)/g)?.length, 1)
})
