// The setup of the tests of Vitest, tests/dom-setup.ts, run on a test file that leaves timers.
import assert from "node:assert/strict"
import { mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"

import { startVitest } from "vitest/node"

import { ROOT } from "./helpers.ts"

// The page of a test file goes when the file ends, and the functions of the browser with it. A
// timer that a library left, such as the one of a chart, then calls a function that is not there,
// which fails the whole run now and then. Break: clear no timer at the end of a file.
test("no timer of a test file runs once its page is gone", async () => {
  const folder = mkdtempSync(join(tmpdir(), "timers-"))
  const log = join(folder, "log")
  try {
    const vitest = await startVitest([], {
      root: ROOT,
      watch: false,
      include: ["tests/fixtures/timers/leaves.tsx"],
      reporters: [{}],
      env: { TIMERS_LOG: log },
    })
    await vitest.close()
    assert.deepEqual(readFileSync(log, "utf8").split("\n"), ["started", ""])
  } finally {
    rmSync(folder, { recursive: true, force: true })
  }
})
