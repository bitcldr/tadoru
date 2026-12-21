// The version of the server, at the bottom of the footer of the sidebar, and
// the line of a newer release under it: their words. Their place, their size
// and their read of GET /api/info are rendered tests in
// tests/components/shell/sidebar.test.tsx.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { Info } from "../../lib/api/info.ts"
import { versionPhrase } from "../../lib/version.ts"
import { english } from "../helpers.ts"

// The words of the shell that this test uses. Each row is a key of common.json and its English
// text. A change of a word changes this table and common.json together.
const SHELL_WORDS: readonly (readonly [string, string])[] = [
  ["shell.version", "Version {{version}}"],
  ["shell.versionBuild", "Version {{version}} (build {{build}})"],
  ["shell.newerVersion", "Version {{latest}} is out"],
  ["shell.newBadge", "New"],
]
const INFO: Info = { version: "0.1.0", contract: "3", started_at: 0, uptime_seconds: 60 }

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
  const rows = new Map(SHELL_WORDS)
  for (const key of ["shell.version", "shell.versionBuild", "shell.newerVersion", "shell.newBadge"]) {
    const text = english(key)
    assert.equal(typeof text, "string", key)
    assert.equal(rows.get(key), text, key)
  }
  assert.equal(english("shell.versionBuild"), "Version {{version}} (build {{build}})")
})

test("the overview no longer says which version runs", () => {
  assert.equal(english("overview.runningBuild"), undefined)
  assert.doesNotMatch(String(english("overview.running")), /version/)
})
