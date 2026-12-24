// A test file that ends while its timers run on. tests/dom-setup.test.ts runs it under Vitest.
// Each timer that runs once the page is gone writes a line to the file that TIMERS_LOG names.
import { appendFileSync } from "node:fs"

import { test } from "vitest"

test("leaves timers behind", () => {
  const log = process.env.TIMERS_LOG ?? ""
  appendFileSync(log, "started\n")
  const again = () => {
    if (typeof cancelAnimationFrame === "undefined") appendFileSync(log, "a timer ran without a page\n")
    setTimeout(again, 0)
  }
  for (let n = 0; n < 2000; n += 1) setTimeout(again, n / 100)
  setInterval(again, 1)
})
