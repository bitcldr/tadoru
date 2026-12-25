// Code never points at the design docs: they live in another repository, and they point at the
// code, not the other way. So no source file of the console holds a docs path, the name of a
// feature file, a decision record, a decision, a phase, a task, a plan label, the ID of a
// review, an audit or a lane, or a vague stand-in for a page of the design, in a comment, a test
// name, a message or a column of data. A comment names the rule in words. This file holds the
// patterns and their samples, so the scan leaves it out. The server writes
// tests/fixtures/openapi.json, so the scan of lines leaves it out, and a test of its own reads
// each description and summary of it.
import assert from "node:assert/strict"
import { readdirSync, readFileSync } from "node:fs"
import { join, relative, sep } from "node:path"
import { test } from "node:test"

import { ROOT } from "../helpers.ts"

// The three letters of a decision record, written in two parts: the maintainer wants no file of
// the code to hold them, this one included.
const RECORD = "A" + "DR"

// The folders of the design of the server and of the console.
const DESIGN_FOLDERS = [
  "00-project",
  "01-wire-format-and-transports",
  "02-forwarder-and-cache",
  "03-config-store-and-api",
  "04-blocking-and-first-deploy",
  "05-recursive-resolver",
  "06-advanced-cache",
  "07-dnssec-validation",
  "08-encrypted-transports",
  "09-authoritative-zones",
  "10-web-console",
  "11-console-parity",
  "12-zone-replication",
  "13-dnssec-signing",
  "14-clustering",
  "15-dhcp",
  "16-authn-authz",
  "17-plugins",
  "18-ops-polish",
  "01-foundation",
  "02-monitor",
  "03-filter",
  "04-server",
  "05-cluster",
  "06-serve",
  "07-parity",
  "99-reference",
]

// The patterns that count anywhere in a line.
const POINTER = new RegExp(
  [
    // A docs path, the name of a feature file or of a folder of the design, the steering file.
    String.raw`tadoru-docs`,
    String.raw`\bdocs/\d{2}-`,
    String.raw`\b\d{2}-[a-z0-9]+(?:-[a-z0-9]+)*\.md\b`,
    String.raw`\b(?:server-requests|admin-portal-gaps)\.md\b`,
    String.raw`\b(?:${DESIGN_FOLDERS.join("|")})\b`,
    String.raw`\bAGENTS\.md\b`,
    // A decision record, a point of one, a decision of the maintainer, a phase, a feature of a
    // phase, a task.
    String.raw`\b${RECORD}s?[- ]\d+`,
    String.raw`\(points? \d+`,
    String.raw`\b[Dd]ecisions? \d+`,
    String.raw`\b[Pp]hases? \d{2}\b`,
    String.raw`\b(?:[Ss]erver|[Cc]onsole|[Ff]eature|before|after|since|from|until) \d{2}\.\d{2}\b(?!\.\d)`,
    String.raw`\b[Tt]asks? \d+[a-z]?\b`,
    // A step, a question or a gap of a plan, an open item, a review folder, a lane.
    String.raw`\bL\d[a-z][a-z0-9]{0,3}\b`,
    String.raw`\bQ\d+ of the plan\b`,
    String.raw`\bq\d+ of v\d+\b`,
    String.raw`\bgaps? [A-Z]\d+\b`,
    String.raw`\bopen items? [A-Z]\d+\b`,
    String.raw`\br-b\d+\b`,
    String.raw`(?<![\w:#.])[FC]\d{3}\b(?![:.]\w)`,
    // The ID of a review or of an audit.
    String.raw`\b[A-Z][A-Z0-9]{1,4}-[A-Z][A-Z0-9]?-\d{3}[A-Z]?\b`,
    String.raw`\bA-[A-Z][A-Z0-9]*-\d{3}\b`,
    String.raw`\b(?:SEC|ARCH|PERF|UI|DOC)-\d+\b`,
    String.raw`\b[A-Z]{2}-\d{3}\b`,
    // A vague stand-in for a page of the design, or for a part of one.
    String.raw`\b[Dd]esign (?:pages?|system|docs?|file|text)\b`,
    String.raw`\b(?:[Tt]he|[Ii]ts|[Ff]irst) design\b(?! tokens?\b)`,
    String.raw`\b[Ff]eature files?\b`,
    String.raw`\b[Ee]xit criteri(?:on|a)\b`,
    String.raw`\b[Tt]ask list\b`,
    String.raw`\b[Tt]his feature\b`,
    String.raw`\b[Ss]torage layout\b`,
    String.raw`\b[Ww]ords on the screen\b`,
    String.raw`\bdocs of "[A-Z]`,
    String.raw`\b[Pp]age [Mm]ap\b`,
    String.raw`\b(?:TypeScript|doc) style\b`,
    String.raw`\bstyle guide\b`,
  ].join("|"),
)

// The label of a rule or of a step of a plan, such as G2, W4, R18 or R5c, alone or in a list.
// H2 and H3 name versions of HTTP, not labels.
const LABEL = String.raw`(?!H[23](?![a-z]))[A-Z]\d+[a-z]{0,2}`
const LABELS = String.raw`${LABEL}(?:(?:, | and )${LABEL})*`

// The patterns that count only in a comment, or at the start of a string: in code, Some(V6) and
// const T0 name values. A label in brackets, a label before a colon, a label as the first word of
// a comment, and a quoted heading in brackets.
const IN_BRACKETS = new RegExp(String.raw`\(${LABELS}\)`, "g")
const BEFORE_COLON = new RegExp(String.raw`\b${LABEL}:(?= |$)`, "g")
const FIRST_WORD = new RegExp(String.raw`^(\s*(?:\/\/[/!]?|#|\*|\/\*|\{\/\*|<!--)\s*)(${LABELS}\.)(?= |$)`)
const HEADING = /\("([A-Z][^"]*)"\)/g

// The words that the console shows, from common.json. A quoted text in brackets that is one of
// them is a label of the screen, not a heading of the design.
function screenWords(value: unknown): string[] {
  if (typeof value === "string") return [value]
  if (value !== null && typeof value === "object") return Object.values(value).flatMap(screenWords)
  return []
}
const SCREEN_WORDS = new Set(
  screenWords(JSON.parse(readFileSync(join(ROOT, "i18n", "locales", "en", "common.json"), "utf8"))),
)

// Whether the text before a place in a line opens a comment of TypeScript, CSS, HTML, YAML or the
// shell, or ends in the quote of a string.
function inComment(before: string): boolean {
  const lead = before.trimStart()
  return (
    before.includes("//") ||
    before.includes("/*") ||
    before.includes("<!--") ||
    ["#", "*"].some((marker) => lead.startsWith(marker))
  )
}
function inString(before: string): boolean {
  return /["'`]$/.test(before)
}

// The first pointer in the line, if it holds one.
function pointer(line: string): string | undefined {
  const found = POINTER.exec(line)
  if (found) return found[0]
  const first = FIRST_WORD.exec(line)
  if (first) return first[2]
  for (const pattern of [IN_BRACKETS, BEFORE_COLON]) {
    for (const match of line.matchAll(pattern)) {
      const before = line.slice(0, match.index)
      if (inComment(before) || inString(before)) return match[0]
    }
  }
  for (const match of line.matchAll(HEADING)) {
    if (inComment(line.slice(0, match.index)) && !SCREEN_WORDS.has(match[1] ?? "")) return match[0]
  }
  return undefined
}

// The folders that hold no code of the console, the generated client, and the files of data that
// the server writes.
const SKIPPED = new Set(["node_modules", ".git", "out", "dist", ".next"])
const GENERATED = join("lib", "api", "gen")
const DATA = new Set([join("tests", "fixtures", "openapi.json")])
const SELF = relative(ROOT, import.meta.filename)

// The kinds of source file: code, style sheets, YAML, JSON, pages and scripts of the shell.
const SOURCE = /\.(?:ts|tsx|mts|js|mjs|css|yaml|yml|json|html|sh)$/

// Every source file of the console under the folder, the tests included.
function codeFiles(folder: string = ROOT): string[] {
  return readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const path = join(folder, entry.name)
    if (entry.isDirectory()) {
      return SKIPPED.has(entry.name) || relative(ROOT, path) === GENERATED ? [] : codeFiles(path)
    }
    const file = relative(ROOT, path)
    return SOURCE.test(entry.name) && !DATA.has(file) ? [file] : []
  })
}

// Text that stays in a file although it reads as a pointer, each with why.
const ALLOWED: readonly (readonly [string, string, string])[] = [
  [join("scripts", "same-build.ts"), '"AGENTS.md",', "a file of a checkout that the copy leaves out"],
  [join("tests", "scripts", "same-build.test.ts"), '"AGENTS.md",', "a file of a checkout that the copy leaves out"],
]

// Each line that holds a pointer, as "<file>:<line>: <pointer>".
function pointers(path: string, source: string): string[] {
  const allowed = ALLOWED.filter(([file]) => file === path)
  return source.split("\n").flatMap((line, index) => {
    const found = pointer(allowed.reduce((rest, [, text]) => rest.replace(text, ""), line))
    return found === undefined ? [] : [`${path}:${index + 1}: ${found}`]
  })
}

test("no source file of the console points at the design docs", () => {
  const files = codeFiles().filter((path) => path !== SELF)
  for (const path of [
    join("app", "router.tsx"),
    join("tests", "helpers.ts"),
    "eslint.config.mjs",
    join("public", "theme.js"),
    join("app", "globals.css"),
    "pnpm-workspace.yaml",
    "package.json",
    join("i18n", "locales", "en", "common.json"),
    "index.html",
  ]) {
    assert.ok(files.includes(path), `the scan does not read ${path}`)
  }
  const found = files.flatMap((path) => pointers(path, readFileSync(join(ROOT, path), "utf8")))
  assert.deepEqual(
    found,
    [],
    "name the rule in words, with no docs path, decision record, decision, phase, task or review ID",
  )
})

test("the scan leaves out node_modules, out, the generated client and the data of the server", () => {
  const files = codeFiles()
  assert.ok(files.includes(SELF), "the scan found no file of tests/components")
  for (const path of files) {
    assert.ok(!path.startsWith(`node_modules${sep}`), path)
    assert.ok(!path.startsWith(`out${sep}`), path)
    assert.ok(!path.startsWith(`${GENERATED}${sep}`), path)
    assert.ok(!DATA.has(path), path)
  }
})

test("each allowed text is still in its file, and passes in no other file", () => {
  for (const [path, text] of ALLOWED) {
    assert.ok(readFileSync(join(ROOT, path), "utf8").includes(text), `${path} no longer holds ${text}`)
  }
  const [path, text] = ALLOWED[0] ?? ["", "", ""]
  assert.deepEqual(pointers(path, `  ${text}\n`), [])
  assert.deepEqual(pointers(join("lib", "x.ts"), `  ${text}\n`), [`${join("lib", "x.ts")}:1: AGENTS.md`])
  assert.deepEqual(pointers(path, `  ${text} // See AGENTS.md.\n`), [`${path}:1: AGENTS.md`])
})

// Each description and summary of the OpenAPI document, as "<place in the document>: <text>".
function documentTexts(value: unknown, at = "$"): string[] {
  if (Array.isArray(value)) return value.flatMap((item, index) => documentTexts(item, `${at}[${index}]`))
  if (value === null || typeof value !== "object") return []
  return Object.entries(value).flatMap(([key, item]) =>
    (key === "description" || key === "summary") && typeof item === "string"
      ? [`${at}.${key}: ${item}`]
      : documentTexts(item, `${at}.${key}`),
  )
}

// Each pointer in the texts of the document, as "<place in the document>: <pointer>". A text is
// prose, so it reads as a comment, and the rules of a label and of a heading count in it too.
function documentPointers(document: unknown): string[] {
  return documentTexts(document).flatMap((entry) => {
    const [at, text] = [entry.slice(0, entry.indexOf(": ")), entry.slice(entry.indexOf(": ") + 2)]
    return text.split("\n").flatMap((line) => {
      const found = pointer(`// ${line}`)
      return found === undefined ? [] : [`${at}: ${found}`]
    })
  })
}

test("no description or summary of the OpenAPI document points at the design docs", () => {
  const [path] = DATA
  const document: unknown = JSON.parse(readFileSync(join(ROOT, path ?? ""), "utf8"))
  assert.ok(documentTexts(document).length > 100, "the scan found few texts in the document")
  assert.deepEqual(documentPointers(document), [], "the server names the rule in words")
})

test("the scan of the document reads each description and summary, and nothing else", () => {
  const document = {
    paths: {
      "/api/x": {
        get: { summary: `Read x (${RECORD}-7).`, description: "The rows.\nA null is no value (C6)." },
        post: { operationId: "task 5" },
      },
    },
    components: { schemas: { X: { title: "decision 9", description: "As the design says." } } },
  }
  assert.deepEqual(documentPointers(document), [
    `$.paths./api/x.get.summary: ${RECORD}-7`,
    "$.paths./api/x.get.description: (C6)",
    "$.components.schemas.X.description: the design",
  ])
})

test("the scan finds each kind of pointer", () => {
  for (const [line, found] of [
    [`// Pages stay read-only without their write route (${RECORD}-007).`, `${RECORD}-007`],
    [`// The drawer runs ${RECORD}-049.4 itself.`, `${RECORD}-049`],
    [`// As console ${RECORD} 90 says.`, `${RECORD} 90`],
    ["// The limit of point 6 (point 6).", "(point 6"],
    ["// The maintainer chose it (decision 241).", "decision 241"],
    ["// 07.01 task 15: the help of the update check.", "task 15"],
    ["// The words of phase 05 come later.", "phase 05"],
    ["// A server before 11.02 sends no key.", "before 11.02"],
    [`/* The ring drains over one interval (${RECORD}-046). */`, `${RECORD}-046`],
    ["# So the script does not run (08-feature-folders.md).", "08-feature-folders.md"],
    ['test("the third place of Add a list (task 5b)", () => {})', "task 5b"],
    ["// The design is in docs/07-parity/03-blocklists.md.", "The design"],
    ["// See tadoru-docs/console/README.md.", "tadoru-docs"],
    ["// See docs/21-a-new-folder/.", "docs/21-"],
    ["// A new row of server-requests.md.", "server-requests.md"],
    ["// The tables of 07-parity hold the words.", "07-parity"],
    ["# The tables of 11-console-parity hold the words.", "11-console-parity"],
    ["// The section of AGENTS.md says so.", "AGENTS.md"],
    ["// DC-A-001: the review found it.", "DC-A-001"],
    ["// UL-A-001R and CA-A2-002.", "UL-A-001R"],
    ["// A-QL-001 and A-QL2-001.", "A-QL-001"],
    ["// The audit of the console, UI-9, SEC-1 and PERF-6.", "UI-9"],
    ["// The card has no note of it (review RC-002).", "RC-002"],
    ["// F188 moves the callers.", "F188"],
    ["// The lane C107 wrote the scan.", "C107"],
    ["// The steps L1a and L2d of the prune.", "L1a"],
    ["// It names the store (Q7 of the plan of the binding).", "Q7 of the plan"],
    ["// It holds (q9 of v1).", "q9 of v1"],
    ["// A restore refuses it, as found in r-b14.", "r-b14"],
    ["// The rows of the page (gap D5).", "gap D5"],
    ["// It waits for open item O3.", "open item O3"],
    ["// A null is no value (C6).", "(C6)"],
    ["// The rules of the publication (G2, G4).", "(G2, G4)"],
    ['    description: "W4: on attempt 1, fail on purpose"', "W4:"],
    ["    // Break B4: a writer that keeps the stamp.", "B4:"],
    ["/// R18. A store that another process replaces.", "R18."],
    ["// R1 and R12. Each store keeps its rows.", "R1 and R12."],
    ["  {/* R5c. The copy stays. */}", "R5c."],
    ["// The sidebar, as a design page draws it.", "design page"],
    ["// A color of a design system, or none.", "design system"],
    ["// The focus lands where the design of the page says.", "the design"],
    ['test("each word is a row of the words of the design", () => {})', "the design"],
    ["// Only a switch that is off gets the button, as the design names.", "the design"],
    ["// The table of words of its design.", "its design"],
    ["// The light ochre of the first design failed the floor.", "first design"],
    ["// The feature file cannot write the sign.", "feature file"],
    ["// The exit criterion of the phase.", "exit criterion"],
    ["// The task list holds it.", "task list"],
    ["// This feature has no route yet.", "This feature"],
    ["// The mode of the folder, as the storage layout says.", "storage layout"],
    ['// A copy of the table "Words on the screen".', "Words on the screen"],
    ['// The boxes of a set (docs of "The New Settings").', 'docs of "T'],
    ["// The choices, in the order of the page map.", "page map"],
    ['// The rule "Code that Node runs" of the TypeScript style.', "TypeScript style"],
    ["// As the style guide says.", "style guide"],
    ['// The draft lands under the file ("A page opened again, and drafts").', '("A page opened again, and drafts")'],
    ['// The sweep stops ("What blocks a sweep").', '("What blocks a sweep")'],
  ] as const) {
    assert.equal(pointer(line), found, line)
  }
})

test("the scan passes the facts of DNS, of the code and the labels of the screen", () => {
  for (const line of [
    "// The parameters of an SVCB or HTTPS record (RFC 9460).",
    "// A checksum is SHA-256 of the text in UTF-8.",
    '  license: "GPL-3.0-only",',
    '      "DNS-01",',
    "// The server docs/server/api.md gives the route, and README.md the commands.",
    "// docs/README.md links docs/console/zones.md, in the folder docs/.",
    "// The decision of a query, and the stop of the decision.",
    "// navigate() moves it after the click, in a task of its own.",
    '{ key: "ipv6hint", value: "::FFFF:C000:201" }',
    "// 2026-10-19 01:40 UTC is 21:40 in New York (UTC-4 in October).",
    '  assert.equal(name("192.168.20.10"), "guest-network")',
    "// The server 192.168.1.1 answers, and a phase of the moon does not matter.",
    "// A device from 10.20.30.3 asks, after 10.20.31.3.",
    '  ["blocklists.label.allows", "Allows names", "action"],',
    "// The table holds A1 and B2 of the sheet, at 10:30.",
    "// K2, stays Revoked and is no anchor.",
    "// each control character (C0, DEL and C1) of a text.",
    "  const T0 = 1_790_000_000",
    "  const build = [builtIn(k1, Some(T0)), aaaa(V6)]",
    "// An A record, an AAAA record, and a query over H2 (H2).",
    "// The figures of Q1 of 2026, and the color #C100.",
    "// The theme sets its design tokens in globals.css.",
    '// The group default of the file ("Use the built-in policy").',
    '// The button ("Read again") reads the file.',
    "// The pattern Popup of the shadcn docs, and the docs of Vite.",
    "  // The fold of 0xF188 is a mask.",
    '  "build": "tsc --noEmit && vite build",',
    "  --chart-1: oklch(0.65 0.12 200);",
    "// The address is a store that moves in a later task, as a navigation does.",
  ]) {
    assert.equal(pointer(line), undefined, line)
  }
})

test("a pointer names its file and its line", () => {
  assert.deepEqual(pointers("lib/x.ts", `const a = 1\n// Read-only (${RECORD}-007).\n`), [`lib/x.ts:2: ${RECORD}-007`])
  assert.deepEqual(pointers("lib/x.ts", "const a = some(C6)\n// A null (C6).\n"), ["lib/x.ts:2: (C6)"])
})
