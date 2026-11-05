// The version of the server, as the last line of the footer of the sidebar:
// its words, its place, its size, and its read of GET /api/info. The tests
// run no browser, so the place and the read come from the source.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { Info } from "../../lib/api/info.ts"
import { versionPhrase } from "../../lib/version.ts"
import { english, ROOT, wordsTable } from "../helpers.ts"

const SHELL = "docs/01-foundation/01-shell.md"
const INFO: Info = { version: "0.1.0", contract: "3", started_at: 0, uptime_seconds: 60 }
const sourceOf = (file: string) => readFileSync(`${ROOT}/${file}`, "utf8")

test("versionPhrase gives the version, with no build", () => {
  assert.deepEqual(versionPhrase(INFO), { key: "shell.version", values: { version: "0.1.0" } })
})

test("versionPhrase gives the first 8 characters of the build", () => {
  const info = { ...INFO, build: "c1847881d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7" }
  assert.deepEqual(versionPhrase(info), {
    key: "shell.versionBuild",
    values: { version: "0.1.0", build: "c1847881" },
  })
})

test("the words of the version are the lines of the words table of the shell", () => {
  const rows = new Map(wordsTable(SHELL))
  for (const key of ["shell.version", "shell.versionBuild"]) {
    const text = english(key)
    assert.equal(typeof text, "string", key)
    assert.equal(rows.get(key), text, key)
  }
  assert.equal(english("shell.versionBuild"), "Version {{version}} (build {{build}})")
})

test("the version is the last line of the footer of the sidebar, under the user menu", () => {
  const source = sourceOf("components/shell/sidebar.tsx")
  assert.match(source, /<SidebarFooter>\s*<UserMenu session=\{session\} \/>\s*<VersionLine \/>\s*<\/SidebarFooter>/)
  // It is apart from "Help": the group of the help link holds the link alone.
  assert.match(source, /<SidebarGroupContent>\s*<HelpLink \/>\s*<\/SidebarGroupContent>/)
  assert.equal(source.match(/<VersionLine \/>/g)?.length, 1)
})

test("the version line reads the info query, and shows nothing without an answer", () => {
  const source = sourceOf("components/shell/version-line.tsx")
  assert.match(source, /useQuery\(infoQuery\(\)\)/)
  assert.match(source, /info\.data \? versionPhrase\(info\.data\) : null/)
  // Small gray type at the weight of body text, with tabular figures, as a
  // line of fine print. text-xs (12 px) is smaller than the text-sm (14 px)
  // of the items of the sidebar.
  const classes = source.match(/<p className="([^"]*)"/)?.[1]?.split(" ") ?? []
  for (const name of ["text-muted-foreground", "text-xs", "font-normal", "tabular-nums"]) {
    assert.ok(classes.includes(name), name)
  }
  assert.ok(!classes.some((name) => /^text-(sm|base)$|^font-(medium|semibold|bold)$/.test(name)), classes.join(" "))
})

// The top bar reads the info query again at each move, so the version is
// never older than the last move, and the page sends one read, not two.
test("the node name and the version share the info query, which reads again at each move", () => {
  const source = sourceOf("hooks/use-node-name.ts")
  assert.match(source, /useQuery\(infoQuery\(\)\)/)
  assert.match(source, /client\.invalidateQueries\(\{ queryKey: keys\.info, exact: true \}\)/)
  assert.match(source, /\[client, pathname, saves\]/)
  assert.match(source, /return info\.data\?\.node \?\? null/)
  assert.doesNotMatch(source, /readInfo/)
})

test("the overview no longer says which version runs", () => {
  assert.equal(english("overview.runningBuild"), undefined)
  assert.doesNotMatch(String(english("overview.running")), /version/)
})
