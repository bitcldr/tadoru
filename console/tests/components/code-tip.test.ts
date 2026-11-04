// A code such as "TTL" or "AAAA" opens its plain description in a small popup
// (03-design-system.md, "Words"). These tests read the source, because the
// tests run no browser: they fail when CodeTip loses its button or its
// description, or when a page drops the tip of a code.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { relative } from "node:path"
import { test } from "node:test"

import { ROOT, sourceFiles } from "../helpers.ts"

const sourceOf = (file: string) => readFileSync(`${ROOT}/${file}`, "utf8")
const IMPORT = 'import { CodeTip } from "@/components/feedback/code-tip"'

test("CodeTip opens from a button on a tap, a key and a pointer that rests", () => {
  const source = sourceOf("components/feedback/code-tip.tsx")
  assert.match(source, /<PopoverTrigger\s+openOnHover\b/)
  assert.match(source, /render=\{\s*<button\s+type="button"/)
})

test("CodeTip shows a code without a description as plain text", () => {
  assert.match(sourceOf("components/feedback/code-tip.tsx"), /if \(info === null\) return <span\b/)
})

test("the popup of CodeTip is named by the code and described by its text", () => {
  const source = sourceOf("components/feedback/code-tip.tsx")
  assert.match(source, /<PopoverContent aria-label=\{children\}/)
  assert.match(source, /<PopoverDescription[^>]*>\{info\}<\/PopoverDescription>/)
})

test("PhoneLabel gives its info to CodeTip", () => {
  const source = sourceOf("components/tables/phone-label.tsx")
  assert.match(source, /<CodeTip info=\{info\}>\{text\}<\/CodeTip>/)
})

// The type cells of the cache and of the records of a zone describe the type.
// The records of a zone, and each record shown as a line, take RecordType of
// components/records/labeled-record.tsx.
for (const [file, lookup] of [
  ["features/cache/entries.tsx", "recordTypeInfoKey"],
  ["components/records/labeled-record.tsx", "lineTypeInfoKey"],
] as const) {
  test(`${file} gives a type its description in CodeTip`, () => {
    const source = sourceOf(file)
    assert.ok(source.includes(IMPORT), file)
    assert.match(source, new RegExp(`const key = ${lookup}\\(type\\)`), file)
    assert.match(source, /<CodeTip info=\{key === null \? null : t\(key\)\}/, file)
  })
}

test("the records of a zone draw the type with RecordType", () => {
  const source = sourceOf("features/zones/records-table.tsx")
  assert.ok(source.includes('import { RecordType } from "@/components/records/labeled-record"'))
  assert.equal(source.split("<RecordType type={line.type} />").length - 1, 2)
})

// On a phone the records of a zone have no header row, so the TTL label of
// each row carries the tip that the header has on a wide screen.
test("the phone rows of the records of a zone describe TTL", () => {
  const source = sourceOf("features/zones/records-table.tsx")
  assert.match(source, /<CodeTip info=\{t\("zones\.ttlInfo"\)\}>\{t\("zones\.ttl"\)\}<\/CodeTip>/)
  assert.match(source, /<PhoneLabel text=\{t\("zones\.ttl"\)\} info=\{t\("zones\.ttlInfo"\)\} \/>/)
})

// A description is only ever the info of a tip, never text of its own. Each
// file uses each of its descriptions as often as it has tips for it. The
// `ttlInfo` of LabeledRecord is the info of its TTL tip, also where a
// condition picks one of two descriptions.
const INFO_USES: Readonly<Record<string, Readonly<Record<string, number>>>> = {
  "features/cache/entries.tsx": { "cache.ttlInfo": 5, "cache.staleTtlInfo": 2, "cache.dnssecInfo": 2 },
  "features/zones/records-table.tsx": { "zones.ttlInfo": 2 },
  "features/zones/new-records.tsx": { "zones.ttlInfo": 2 },
  "features/zones/records-review.tsx": { "zones.ttlInfo": 2 },
  "features/zones/record-dialog.tsx": { "zones.ttlInfo": 1 },
}

test("the descriptions of TTL and DNSSEC are only the info of a tip", () => {
  const keys = new Set(Object.values(INFO_USES).flatMap((uses) => Object.keys(uses)))
  for (const path of sourceFiles().filter((file) => file.endsWith(".tsx"))) {
    const file = relative(ROOT, path)
    const source = readFileSync(path, "utf8")
    for (const key of keys) {
      const all = source.split(`t("${key}")`).length - 1
      const picked = [...source.matchAll(/ttlInfo=\{([^{}]*)\}/g)].map((match) => match[1] ?? "").join("\n")
      const tips = source.split(`info={t("${key}")}`).length - 1 + picked.split(`t("${key}")`).length - 1
      assert.equal(tips, all, `${file}: ${key} outside the info of a tip`)
      assert.equal(all, INFO_USES[file]?.[key] ?? 0, `${file}: ${key}`)
    }
  }
})
