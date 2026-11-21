// The setup of each test that Vitest runs (ADR-088). The tests find the English words of
// common.json, and each test starts with an empty page and the real timers. waitFor and the find
// queries wait up to 30 seconds, not 1, so a test does not fail on a busy machine. The limit of
// each test stays 60 seconds.
import { cleanup, configure } from "@testing-library/react"
import { afterEach, vi } from "vitest"

import "@/i18n"

configure({ asyncUtilTimeout: 30_000 })

afterEach(() => {
  cleanup()
  vi.useRealTimers()
})
