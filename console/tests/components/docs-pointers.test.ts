// Code never points at the design docs: they live in another repository, and they point at the
// code, not the other way. So no source file of the console holds a docs path, the name of a
// feature file, an ADR, a decision, a phase, a task or the ID of a review or an audit, in a
// comment, a test name, a message or a column of data. A comment names the rule in words. This
// file holds the pattern and its samples, so the scan leaves it out. The server writes
// tests/fixtures/openapi.json, so the scan reads no JSON.
import assert from "node:assert/strict"
import { readdirSync, readFileSync } from "node:fs"
import { join, relative, sep } from "node:path"
import { test } from "node:test"

import { ROOT } from "../helpers.ts"

const POINTER = new RegExp(
  [
    // A docs path, the name of a feature file or of a folder of the design.
    String.raw`tadoru-docs`,
    String.raw`\bdocs/\d{2}-`,
    String.raw`\b\d{2}-[a-z0-9]+(?:-[a-z0-9]+)*\.md\b`,
    String.raw`\b(?:server-requests|admin-portal-gaps)\.md\b`,
    String.raw`\b(?:00-project|01-foundation|02-monitor|03-filter|04-server|05-cluster|06-serve|07-parity|99-reference)\b`,
    // An ADR, a decision of the maintainer, a phase, a feature of a phase, a task.
    String.raw`\bADRs?[- ]\d+`,
    String.raw`\b[Dd]ecisions? \d+`,
    String.raw`\b[Pp]hases? \d{2}\b`,
    String.raw`\b(?:[Ss]erver|[Cc]onsole|[Ff]eature|before|after|since|from|until) \d{2}\.\d{2}\b(?!\.\d)`,
    String.raw`\b[Tt]asks? \d+[a-z]?\b`,
    // The ID of a review or of an audit.
    String.raw`\b[A-Z][A-Z0-9]{1,4}-[A-Z][A-Z0-9]?-\d{3}[A-Z]?\b`,
    String.raw`\bA-[A-Z][A-Z0-9]*-\d{3}\b`,
    String.raw`\b(?:SEC|ARCH|PERF|UI|DOC)-\d+\b`,
    String.raw`\b[A-Z]{2}-\d{3}\b`,
  ].join("|"),
)

// The folders that hold no code of the console, and the generated client.
const SKIPPED = new Set(["node_modules", ".git", "out", "dist", ".next"])
const GENERATED = join("lib", "api", "gen")
const SELF = relative(ROOT, import.meta.filename)

// The kinds of source file: code, style sheets and YAML.
const SOURCE = /\.(?:ts|tsx|mts|js|mjs|css|yaml)$/

// Every source file of the console under the folder, the tests included.
function codeFiles(folder: string = ROOT): string[] {
  return readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const path = join(folder, entry.name)
    if (entry.isDirectory()) {
      return SKIPPED.has(entry.name) || relative(ROOT, path) === GENERATED ? [] : codeFiles(path)
    }
    return SOURCE.test(entry.name) ? [relative(ROOT, path)] : []
  })
}

// Each line that holds a pointer, as "<file>:<line>: <pointer>".
function pointers(path: string, source: string): string[] {
  return source.split("\n").flatMap((line, index) => {
    const found = POINTER.exec(line)
    return found ? [`${path}:${index + 1}: ${found[0]}`] : []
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
  ]) {
    assert.ok(files.includes(path), `the scan does not read ${path}`)
  }
  const found = files.flatMap((path) => pointers(path, readFileSync(join(ROOT, path), "utf8")))
  assert.deepEqual(found, [], "name the rule in words, with no docs path, ADR, decision, phase, task or review ID")
})

test("the scan leaves out node_modules, out and the generated client", () => {
  const files = codeFiles()
  assert.ok(files.includes(SELF), "the scan found no file of tests/components")
  for (const path of files) {
    assert.ok(!path.startsWith(`node_modules${sep}`), path)
    assert.ok(!path.startsWith(`out${sep}`), path)
    assert.ok(!path.startsWith(`${GENERATED}${sep}`), path)
  }
})

test("the scan finds each kind of pointer, and no fact of DNS or of the code", () => {
  for (const line of [
    "// Pages stay read-only without their write route (ADR-007).",
    "// The drawer runs ADR-049.4 itself.",
    "// As console ADR 90 says.",
    "// The maintainer chose it (decision 241).",
    "// 07.01 task 15: the help of the update check.",
    "// The design page of the Blocklists of Phase 07.",
    "// The words of phase 05 come later.",
    "// A server before 11.02 sends no key.",
    "/* The ring drains over one interval (ADR-046). */",
    "# So the script does not run (08-feature-folders.md).",
    'test("the third place of Add a list (task 5b)", () => {})',
    "// The design is in docs/07-parity/03-blocklists.md.",
    "// See tadoru-docs/console/README.md.",
    '// The words of 03-design-system.md, "Color".',
    "// A new row of server-requests.md.",
    "// The tables of 07-parity hold the words.",
    "// DC-A-001: the review found it.",
    "// UL-A-001R and CA-A2-002.",
    "// A-QL-001 and A-QL2-001.",
    "// The audit of the console, UI-9, SEC-1 and PERF-6.",
    "// The card has no note of it (review RC-002).",
  ]) {
    assert.ok(POINTER.test(line), line)
  }
  for (const line of [
    "// The parameters of an SVCB or HTTPS record (RFC 9460).",
    "// A checksum is SHA-256 of the text in UTF-8.",
    '  license: "GPL-3.0-only",',
    '      "DNS-01",',
    "// The server manual/api.md gives the route, and README.md the commands.",
    "// The decision of a query, and the stop of the decision.",
    "// navigate() moves it after the click, in a task of its own.",
    '{ key: "ipv6hint", value: "::FFFF:C000:201" }',
    "// 2026-10-19 01:40 UTC is 21:40 in New York (UTC-4 in October).",
    '  assert.equal(name("192.168.20.10"), "guest-network")',
    "// The server 192.168.1.1 answers, and a phase of the moon does not matter.",
    "// A device from 10.20.30.3 asks, after 10.20.31.3.",
    '  ["blocklists.label.allows", "Allows names", "action"],',
  ]) {
    assert.ok(!POINTER.test(line), line)
  }
})

test("a pointer names its file and its line", () => {
  assert.deepEqual(pointers("lib/x.ts", "const a = 1\n// Read-only (ADR-007).\n"), ["lib/x.ts:2: ADR-007"])
})
