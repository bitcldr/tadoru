// The setup of each test that Vitest runs. The tests find the English words of
// common.json, and each test starts with an empty page and the real timers. waitFor and the find
// queries wait up to 30 seconds, not 1, so a test does not fail on a busy machine. The limit of
// each test stays 60 seconds. Each test starts in the zone UTC, whatever the zone of the
// machine, so a time that a page shows in the zone of the browser reads the same everywhere.
import { cleanup, configure } from "@testing-library/react"
import { afterEach, beforeEach, vi } from "vitest"

import "@/i18n"

configure({ asyncUtilTimeout: 30_000 })

beforeEach(() => {
  process.env.TZ = "UTC"
})

afterEach(() => {
  cleanup()
  vi.useRealTimers()
})
