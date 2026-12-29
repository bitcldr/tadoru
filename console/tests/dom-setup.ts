// The setup of each test that Vitest runs. The tests find the English words of
// common.json, and each test starts with an empty page and the real timers. waitFor and the find
// queries wait up to 30 seconds, not 1, so a test does not fail on a busy machine. The limit of
// each test stays 60 seconds. Each test starts in the zone UTC, whatever the zone of the
// machine, so a time that a page shows in the zone of the browser reads the same everywhere.
// No test talks to another one, so there is no BroadcastChannel but the one that a test brings.
// No timer of a test file runs once the file ends and its page is gone.
import { cleanup, configure } from "@testing-library/react"
import { afterAll, afterEach, beforeEach, vi } from "vitest"

import "@/i18n"

configure({ asyncUtilTimeout: 30_000 })

// A library can leave a timer when its component goes, as the store of a chart does for 100 ms. The
// timer is one of Node, so it outlives the page, and then calls a function of the browser that is
// not there. So the setup keeps each timer that a file starts, and clears them all at its end. The
// runner itself keeps the timers of Node from before, so none of its own is cleared.
const timers = new Set<NodeJS.Timeout>()

function keeping<T extends typeof setTimeout | typeof setInterval>(start: T): T {
  return new Proxy(start, {
    apply(target, self, args) {
      const timer = Reflect.apply(target, self, args) as NodeJS.Timeout
      timers.add(timer)
      return timer
    },
  })
}

Reflect.deleteProperty(globalThis, "BroadcastChannel")

globalThis.setTimeout = keeping(globalThis.setTimeout)
globalThis.setInterval = keeping(globalThis.setInterval)

afterAll(() => {
  for (const timer of timers) clearTimeout(timer)
})

beforeEach(() => {
  process.env.TZ = "UTC"
})

afterEach(() => {
  cleanup()
  vi.useRealTimers()
})
