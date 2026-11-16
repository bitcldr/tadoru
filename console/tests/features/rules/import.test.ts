// The pure rules of the import of the Rules page (docs/07-parity/03-blocklists.md,
// "The Rules page: import and export" and "The review of a write", ADR-069).
import assert from "node:assert/strict"
import { test } from "node:test"

import { readFileSync } from "node:fs"

import {
  EXPORTS,
  IMPORT_LIMIT,
  importFileError,
  importHelp,
  importPhrase,
  importProblem,
  importReview,
  importWaits,
  linesToRead,
  offersExport,
  offersImport,
  STALE_LINE,
  UNKNOWN_LINE,
} from "../../../features/rules/import.ts"
import { RULE_LISTS } from "../../../features/rules/view.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import type { ImportInto, ListImported } from "../../../lib/api/rules.ts"
import { type Entry, keyMaker } from "../../../lib/drafts/list-changes.ts"
import { initialLists, type ListsState, withListsRead } from "../../../lib/drafts/lists-draft.ts"
import { fileText, type FileText } from "../../../lib/file-text.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { english, readFixture, ROOT } from "../../helpers.ts"

// A stub of t that gives the English text, as the page does. A key with no
// text fails the test, so each key that a helper gives has its words.
function t(key: string, values?: Record<string, unknown>): string {
  const text = english(key)
  assert.equal(typeof text, "string", key)
  const count = values?.count
  const form = count === 1 && typeof english(`${key}_one`) === "string" ? english(`${key}_one`) : text
  return String(form).replace(/\{\{(\w+)[^}]*\}\}/g, (_, name: string) => String(values?.[name] ?? ""))
}

const say = (phrase: Phrase | string) => (typeof phrase === "string" ? phrase : t(phrase.key, phrase.values))

function problem(type: string, status: number, more: Partial<Problem> = {}): Problem {
  return { type: `https://tadoru.dev/problems/${type}`, title: "The import was refused", status, ...more }
}

test("each list has its help: names for the two lists of names, patterns for the patterns", () => {
  assert.equal(
    say(importHelp("block")),
    "One name on each line, such as ads.example.com. A line such as 0.0.0.0 ads.example.com and a line such as " +
      "*.example.com work too. A line that starts with # is skipped.",
  )
  assert.deepEqual(importHelp("allow"), importHelp("block"))
  assert.equal(
    say(importHelp("regex")),
    "One pattern on each line, with ;querytype=, ;reply= and ;invert where the rule needs them.",
  )
})

// The bound is the one that the OpenAPI document of the server gives for the
// body of the route.
test("the file field takes a file of 4 MiB, the bound of the server, and refuses one byte more", async () => {
  assert.equal(IMPORT_LIMIT, 4 * 1024 * 1024)
  const spec = readFixture() as { paths: Record<string, { post?: { requestBody?: { description?: string } } }> }
  assert.match(spec.paths["/api/blocking/import"]?.post?.requestBody?.description ?? "", /^The file, up to 4 MiB,/)
  const file = (size: number) => ({ size, arrayBuffer: async () => new Uint8Array(size).fill(0x61).buffer })
  assert.deepEqual(await fileText(file(IMPORT_LIMIT + 1), IMPORT_LIMIT), { ok: false, error: "tooLarge" })
  const whole = await fileText(file(IMPORT_LIMIT), IMPORT_LIMIT)
  assert.equal(whole.ok, true)
  assert.equal(importFileError(whole), null)
})

test("each refusal of the file field has its words, and the bound of 4 MiB has its own", () => {
  const words = (file: FileText) => {
    const error = importFileError(file)
    return error === null ? null : say(error)
  }
  assert.equal(
    words({ ok: false, error: "tooLarge" }),
    "This file is larger than 4 MiB, the most that the server takes.",
  )
  assert.equal(words({ ok: false, error: "needed" }), "Choose a file.")
  assert.equal(words({ ok: false, error: "notText" }), "This file is not text in UTF-8.")
  assert.equal(words({ ok: false, error: "unread" }), "The browser cannot read this file. Choose it again.")
  assert.equal(words({ ok: true, text: "" }), "This file is empty.")
  assert.equal(words({ ok: true, text: "ads.example.com\n" }), null)
})

test("the import waits for a change in the draft first, then for a save, then for a read, and names the cause", () => {
  const draft = "An import saves at once. Save or discard your changes first."
  assert.equal(say(importWaits(true, false, true) ?? ""), draft)
  assert.deepEqual(importWaits(true, true, true), importWaits(true, false, true))
  assert.equal(say(importWaits(true, false, false) ?? ""), draft)
  assert.equal(say(importWaits(false, true, true) ?? ""), "This waits until the save ends.")
  assert.equal(say(importWaits(false, true, false) ?? ""), "This waits until the save ends.")
  // After a save, the page has no tag for If-Match until it reads
  // blocking.toml again.
  assert.equal(say(importWaits(false, false, false) ?? ""), "This waits until the page reads blocking.toml again.")
  assert.equal(importWaits(false, false, true), null)
})

const READ: Record<string, Entry[]> = {
  block: [{ name: "ads.example.com" }, { name: "tracker.example.net" }],
  allow: [{ name: "cdn.example.org" }],
  regex: [{ pattern: "^ad[sx]?\\." }, { pattern: "^track\\." }, { pattern: "^pixel\\." }],
}

function read(lists: Record<string, Entry[]>): ListsState {
  return withListsRead(initialLists(RULE_LISTS, "blocking"), lists, '"7.0123"', keyMaker("k")).state
}

function shown(review: ReturnType<typeof importReview>) {
  return {
    line: say(review.line),
    facts: review.facts.map((fact) => [say(fact.label), say(fact.value), fact.mono === true]),
    notes: review.notes.map(say),
  }
}

const NOTE = "The server reads each line. Its answer says how many entries it added."

test("the review of each list names the file and the list, with the size and the two counts", () => {
  const names = "ads.example.com\n# a note\n0.0.0.0 tracker.example.net\n\n*.example.com\n"
  const file = { name: "blocked-names.txt", size: 1260 }
  assert.deepEqual(shown(importReview("block", file, names, read(READ), "en", t)), {
    line: "Import blocked-names.txt into Blocked names",
    facts: [
      ["File", "blocked-names.txt, 1.2 KiB", false],
      ["Lines to read", "3", false],
      ["Now in the list", "2", false],
    ],
    notes: [NOTE],
  })
  const allowed = { name: "allowed-names.txt", size: 300 }
  assert.deepEqual(shown(importReview("allow", allowed, "cdn.example.org\n", read(READ), "en", t)), {
    line: "Import allowed-names.txt into Allowed names",
    facts: [
      ["File", "allowed-names.txt, 300 B", false],
      ["Lines to read", "1", false],
      ["Now in the list", "1", false],
    ],
    notes: [NOTE],
  })
  const patterns = "^ads\\.;querytype=A\n! a pattern, for the reader of patterns\n"
  const regex = { name: "regex.list", size: 6 * 1024 * 1024 }
  assert.deepEqual(shown(importReview("regex", regex, patterns, read(READ), "en", t)), {
    line: "Import regex.list into Patterns",
    facts: [
      ["File", "regex.list, 6 MiB", false],
      ["Lines to read", "2", false],
      ["Now in the list", "3", false],
    ],
    notes: [NOTE],
  })
})

test("the counts of the review take the form of the language and the newest read", () => {
  const many = Array.from({ length: 1234 }, (_, at) => `n${at}.example.com`).join("\n")
  const empty = read({ block: [], allow: [], regex: [] })
  const review = shown(importReview("block", { name: "a.txt", size: 10 }, many, empty, "en", t))
  assert.deepEqual(review.facts.slice(1), [
    ["Lines to read", "1,234", false],
    ["Now in the list", "0", false],
  ])
  // After a 409 stale-revision, the page reads the file again, and the count
  // follows the new read.
  const newer = withListsRead(read(READ), { ...READ, block: [{ name: "one.example" }] }, '"8.0"', keyMaker("x")).state
  assert.equal(shown(importReview("block", { name: "a.txt", size: 10 }, "x\n", newer, "en", t)).facts[2]?.[1], "1")
})

// The lines that the server reads, by the rules of its import: a blank line
// and a line that starts with # are skipped, and a file of names skips a line
// that starts with ! or [ too, as the reader of names does.
test("linesToRead skips blank lines and notes, and the lines of names skip ! and [ too", () => {
  const text = [
    "ads.example.com",
    "",
    "  # an indented note",
    "\t# a note after a tab",
    "   \t ",
    "0.0.0.0 tracker.example.net",
    "! a note of a list",
    "[Adblock Plus 2.0]",
    "  *.example.org  ",
    "last.example.com",
  ].join("\r\n")
  assert.equal(linesToRead(text, "block"), 4)
  assert.equal(linesToRead(text, "allow"), 4)
  assert.equal(linesToRead(text, "regex"), 6)
})

test("linesToRead counts a last line with no newline once, and a final newline adds no line", () => {
  assert.equal(linesToRead("one.example\ntwo.example", "block"), 2)
  assert.equal(linesToRead("one.example\ntwo.example\n", "block"), 2)
  assert.equal(linesToRead("one.example\r\ntwo.example\r\n", "regex"), 2)
  assert.equal(linesToRead("one.example\r\n\r\n", "block"), 1)
  assert.equal(linesToRead("", "block"), 0)
  assert.equal(linesToRead("\n\n", "regex"), 0)
  // A # inside a line keeps it: the reader of the server reads the line.
  assert.equal(linesToRead("ads.example.com # a note", "block"), 1)
  // A file of patterns reads a line that starts with ! or [ as a pattern.
  assert.equal(linesToRead("![a]\n[ab]x", "regex"), 2)
})

// The reader of names trims the ASCII white space, and the reader of patterns
// the white space of Unicode, so a line of a no-break space, a next line, a
// line separator or a vertical tab is a line of names to read, and a blank
// line of patterns.
test("linesToRead trims as each reader of the server trims", () => {
  for (const space of ["\u00a0", "\u3000", "\u0085", "\u2028", "\v"]) {
    assert.equal(linesToRead(`${space}\nads.example.com`, "block"), 2, JSON.stringify(space))
    assert.equal(linesToRead(`${space}\n^ads\\.`, "regex"), 1, JSON.stringify(space))
  }
  // The ASCII white space is blank for both readers.
  for (const space of ["\f", "\t", " \f\t"]) {
    assert.equal(linesToRead(`${space}\nads.example.com`, "block"), 1, JSON.stringify(space))
    assert.equal(linesToRead(`${space}\n^ads\\.`, "regex"), 1, JSON.stringify(space))
  }
  assert.equal(linesToRead("\u00a0# a note", "regex"), 0)
  assert.equal(linesToRead("\u00a0# a note", "block"), 1)
})

test("a refusal of one line shows under File, with the label Line and its number", () => {
  const line = problem("invalid-import", 422, { line: 3, detail: "line 3 is not a name, so nothing was imported" })
  assert.deepEqual(importProblem(line), {
    field: "file",
    place: { label: "rules.import.lineLabel", value: "3" },
  })
  assert.equal(t("rules.import.lineLabel"), "Line")
  // A ;reply=IP rule where blocking.toml names no address names its line and
  // the file blocking.toml. The review shows the file from the problem, as
  // each refusal does.
  const address = problem("invalid-import", 422, { line: 7, file: "blocking.toml" })
  assert.deepEqual(importProblem(address), { field: "file", place: { label: "rules.import.lineLabel", value: "7" } })
})

test("a refusal of the file with no line shows under File, with the words of the server alone", () => {
  for (const refused of [
    problem("invalid-import", 422, { detail: "the file holds no names, so nothing was imported" }),
    problem("too-many-entries", 422, { detail: "the list would hold 10,001 names, and holds at least 10,000" }),
    problem("invalid-configuration", 422, { file: "blocking.toml", setting: "regex" }),
    problem("body-too-large", 413),
  ]) {
    assert.deepEqual(importProblem(refused), { field: "file", place: null }, refused.type)
  }
  // A line that is not a whole number names no line.
  assert.deepEqual(importProblem(problem("invalid-import", 422, { line: 0 })), { field: "file", place: null })
})

test("any other refusal shows under the review, with the words of the server", () => {
  for (const other of [
    problem("already-refused", 409),
    problem("stale-revision", 409),
    problem("forbidden", 403),
    problem("bad-request", 400),
    problem("still-writing", 503),
    problem("internal", 500),
  ]) {
    assert.deepEqual(importProblem(other), { field: null, place: null }, other.type)
  }
})

test("the lines under the review of a stale read and of an unknown outcome", () => {
  assert.equal(say(STALE_LINE), "Another change of blocking.toml came first. Import again to add the file over it.")
  assert.equal(
    say(UNKNOWN_LINE),
    "The server did not say whether the import landed. Read the lists again before you import again.",
  )
})

function toast(answer: ListImported, into: ImportInto) {
  const words = importPhrase(answer, into)
  return { toast: words.toast, text: say(words), description: words.description ? say(words.description) : null }
}

test("the toast of an import counts what it added and what the list held", () => {
  const answer = { revision: 9, command: "api:0be1", added: 12, already: 3 }
  assert.deepEqual(toast(answer, "block"), {
    toast: "saved",
    text: "12 names added. Already in the list: 3.",
    description: null,
  })
  assert.equal(toast(answer, "allow").text, "12 names added. Already in the list: 3.")
  assert.equal(toast({ ...answer, added: 1 }, "allow").text, "1 name added. Already in the list: 3.")
  assert.deepEqual(toast({ ...answer, added: 2, already: 1 }, "regex"), {
    toast: "saved",
    text: "2 patterns added. Already in the list: 1.",
    description: null,
  })
  assert.equal(toast({ ...answer, added: 1, already: 0 }, "regex").text, "1 pattern added. Already in the list: 0.")
})

test("the toast of patterns that answer an address names the address", () => {
  const answer = { revision: 9, command: "api:0be1", added: 2, already: 1, address: "192.0.2.1" }
  assert.deepEqual(toast(answer, "regex"), {
    toast: "saved",
    text: "2 patterns added. Already in the list: 1.",
    description: "The patterns that answer an address answer 192.0.2.1.",
  })
})

test("a replay has no counts, and its toast names the revision of the first answer", () => {
  assert.deepEqual(toast({ revision: 12, command: "api:0be1", repeat: true }, "block"), {
    toast: "saved",
    text: "The file is imported, as revision 12.",
    description: null,
  })
})

test("an import that adds nothing gives the info toast, with a key and with none", () => {
  const unchanged = {
    toast: "info",
    text: "The list holds every entry of this file already. Nothing changed.",
    description: null,
  }
  // With a key, the server makes a revision all the same.
  assert.deepEqual(toast({ revision: 10, command: "api:0be1", added: 0, already: 4 }, "block"), unchanged)
  assert.deepEqual(toast({ revision: 9, added: 0, already: 4, unchanged: true }, "regex"), unchanged)
})

test("the import and the export show only where the server has their routes", () => {
  const spec = readFixture()
  assert.equal(offersImport(spec), true)
  assert.equal(offersExport(spec), true)
  const older = { ...spec, paths: {} }
  assert.equal(offersImport(older), false)
  assert.equal(offersExport(older), false)
  // The export is a read, and the import a write.
  assert.equal(offersImport({ ...spec, paths: { "/api/blocking/import": { get: {} } } }), false)
  assert.equal(offersExport({ ...spec, paths: { "/api/blocking/export": { post: {} } } }), false)
})

test("the menu Export saves each list of names under its file, and has no item for patterns", () => {
  assert.deepEqual(
    EXPORTS.map((item) => [item.list, t(item.label), item.file]),
    [
      ["block", "Export blocked names", "blocked-names.txt"],
      ["allow", "Export allowed names", "allowed-names.txt"],
    ],
  )
  assert.equal(t("rules.export.saved"), "The file holds the saved lists, not your changes.")
  assert.equal(t("rules.export.failed"), "The list did not download.")
})

// The tests run no browser, so they read the source of the page and of the
// drawer for the rules that wire them.
test("the page shows the import to a writer alone and the export to every role", () => {
  const page = readFileSync(`${ROOT}/features/rules/page.tsx`, "utf8")
  assert.ok(page.includes('const importing = writer && api.kind === "ready" && offersImport(api.spec)'), "import")
  assert.ok(page.includes('const exporting = api.kind === "ready" && offersExport(api.spec)'), "export")
  assert.ok(page.includes("waits: importWaits(edit.count > 0, edit.saving, state.etag !== undefined)"), "waits")
  assert.ok(page.includes("const imports = useImport(state.etag)"), "the tag of the read")
  assert.ok(page.includes("<ExportMenu edited={edit.count > 0} />"), "the line of the saved lists")
  assert.ok(page.includes("onImported={openTab}"), "the tab of the list")
})

// The decoder drops a byte order mark, and the server would read it as a
// part of the first line, so the drawer sends the decoded text.
test("the drawer sends the decoded text of the file, never the file", () => {
  const drawer = readFileSync(`${ROOT}/features/rules/import-drawer.tsx`, "utf8")
  assert.ok(drawer.includes("const text = await fileText(file, IMPORT_LIMIT)"))
  assert.ok(drawer.includes("request: { into, text: text.text }"))
  assert.ok(!/link\.send\([^)]*file/.test(drawer))
})

// The review shows the line of a refusal as a label and a value, before the
// file and the setting that the problem names.
test("the review shows the line of a refusal with the file and the setting", () => {
  const drawer = readFileSync(`${ROOT}/features/rules/import-drawer.tsx`, "utf8")
  assert.ok(drawer.includes("{ ...refusal, places: [place] }"))
  const review = readFileSync(`${ROOT}/components/forms/write-review.tsx`, "utf8")
  assert.ok(review.includes("const places = [...(refusal.places ?? []), ...placeOfProblem(problem)]"))
})

test("the decoded text of a file has no byte order mark", async () => {
  const bytes = new Uint8Array([0xef, 0xbb, 0xbf, ...new TextEncoder().encode("ads.example.com\n")])
  const blob = { size: bytes.length, arrayBuffer: async () => bytes.buffer }
  assert.deepEqual(await fileText(blob, IMPORT_LIMIT), { ok: true, text: "ads.example.com\n" })
})
