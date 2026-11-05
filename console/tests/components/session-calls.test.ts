// A login, a setup and a log out run as mutations of TanStack Query (ADR-046), through
// logInChange, setUpChange and logOutChange of lib/api/session.ts. This test reads the source, so
// no page can call logIn, setUp or logOut itself.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { relative } from "node:path"
import { test } from "node:test"

import { ROOT, sourceFiles } from "../helpers.ts"

const CALLS = new Set(["logIn", "setUp", "logOut"])
const SESSION_IMPORT =
  /import\s*(type\s*)?\{([^}]*)\}\s*from\s*"(?:@\/lib\/api\/session|(?:\.\.?\/)+(?:lib\/)?api\/session\.ts|\.\/session\.ts)"/g

// The names of logIn, setUp and logOut that the source imports as values.
function sessionCalls(source: string): string[] {
  return [...source.matchAll(SESSION_IMPORT)].flatMap((match) => {
    if (match[1]) return []
    return (match[2] ?? "")
      .split(",")
      .map((name) => name.trim())
      .filter((name) => !name.startsWith("type "))
      .map((name) => name.split(/\s+as\s+/)[0] ?? "")
      .filter((name) => CALLS.has(name))
  })
}

test("no file outside lib/api/ imports logIn, setUp or logOut", () => {
  const files = sourceFiles()
    .map((path) => relative(ROOT, path))
    .filter((file) => !file.startsWith("lib/api/"))
  assert.ok(files.includes("features/session/login-page.tsx"), "the scan found no login page")
  for (const file of files) {
    assert.deepEqual(sessionCalls(readFileSync(`${ROOT}/${file}`, "utf8")), [], file)
  }
})

test("the check finds each way to import a session call", () => {
  assert.deepEqual(sessionCalls('import { logIn } from "@/lib/api/session"'), ["logIn"])
  assert.deepEqual(sessionCalls('import { logInChange, setUp as make } from "@/lib/api/session"'), ["setUp"])
  assert.deepEqual(sessionCalls('import {\n  logOut,\n} from "../../lib/api/session.ts"'), ["logOut"])
  assert.deepEqual(sessionCalls('import type { logIn } from "@/lib/api/session"'), [])
  assert.deepEqual(sessionCalls('import { logOutChange, stopSessionCalls } from "@/lib/api/session"'), [])
})
