// usePolling of hooks/use-polling.ts, under fake timers. The rules of each step are in
// lib/polling/scheduler.ts and lib/polling/runner.ts, with their own tests. These tests hold what
// the hook adds: the timer, the visibility of the tab, the pause and the stop on unmount.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { act, renderHook } from "@testing-library/react"
import type { ReactNode } from "react"
import { afterEach, test, vi } from "vitest"

import { usePolling } from "@/hooks/use-polling"
import { makeQueryClient } from "@/lib/api/query-client"

const INTERVAL_MS = 15_000

// A read that a test ends by hand, and the signal of each of its runs.
function heldRead() {
  const signals: AbortSignal[] = []
  const ends: (() => void)[] = []
  const read = (signal: AbortSignal) => {
    signals.push(signal)
    return new Promise<void>((resolve) => ends.push(resolve))
  }
  // Ends the last read, and lets the hook see its end.
  const end = () => act(async () => ends.at(-1)?.())
  return { read, signals, end }
}

function mount(read: (signal: AbortSignal) => Promise<void>) {
  const client = makeQueryClient()
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  )
  return renderHook(() => usePolling(read), { wrapper })
}

const wait = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms))

// The tab as the browser shows it. happy-dom keeps it visible.
function showTab(state: "visible" | "hidden") {
  Object.defineProperty(document, "visibilityState", { configurable: true, get: () => state })
  document.dispatchEvent(new Event("visibilitychange"))
}

afterEach(() => {
  Reflect.deleteProperty(document, "visibilityState")
})

test("the hook reads at once, then one interval after the end of each read", async () => {
  vi.useFakeTimers()
  const { read, signals, end } = heldRead()
  const { result } = mount(read)
  await wait(0)
  assert.equal(signals.length, 1)
  assert.equal(result.current.reading, true)
  await wait(INTERVAL_MS)
  assert.equal(signals.length, 1, "a second read started while the first was in flight")
  await end()
  assert.equal(result.current.reading, false)
  assert.equal(result.current.lastReadAt, Date.now())
  await wait(INTERVAL_MS - 1)
  assert.equal(signals.length, 1, "the next read started before the interval")
  await wait(1)
  assert.equal(signals.length, 2)
})

test("Read now when no read runs reads at once, before the interval ends", async () => {
  vi.useFakeTimers()
  const { read, signals, end } = heldRead()
  const { result } = mount(read)
  await wait(0)
  await end()
  await wait(1_000)
  act(() => result.current.readNow())
  assert.equal(signals.length, 2)
  assert.equal(result.current.reading, true)
})

test("Read now during a read starts no second read", async () => {
  vi.useFakeTimers()
  const { read, signals } = heldRead()
  const { result } = mount(read)
  await wait(0)
  act(() => result.current.readNow())
  assert.equal(signals.length, 1)
})

test("a pause stops the poll, and a resume reads at once", async () => {
  vi.useFakeTimers()
  const { read, signals, end } = heldRead()
  const { result } = mount(read)
  await wait(0)
  await end()
  act(() => result.current.pause())
  assert.equal(result.current.paused, true)
  await wait(4 * INTERVAL_MS)
  assert.equal(signals.length, 1)
  act(() => result.current.resume())
  assert.equal(result.current.paused, false)
  assert.equal(signals.length, 2)
})

test("a hidden tab reads nothing, and reads as soon as it shows", async () => {
  vi.useFakeTimers()
  showTab("hidden")
  const { read, signals } = heldRead()
  mount(read)
  await wait(4 * INTERVAL_MS)
  assert.equal(signals.length, 0)
  await act(async () => showTab("visible"))
  await wait(0)
  assert.equal(signals.length, 1)
})

test("a resume in a hidden tab waits until the tab shows", async () => {
  vi.useFakeTimers()
  const { read, signals, end } = heldRead()
  const { result } = mount(read)
  await wait(0)
  await end()
  act(() => result.current.pause())
  await act(async () => showTab("hidden"))
  act(() => result.current.resume())
  await wait(4 * INTERVAL_MS)
  assert.equal(signals.length, 1)
  await act(async () => showTab("visible"))
  await wait(0)
  assert.equal(signals.length, 2)
})

test("an unmount stops the read in flight, and no read starts after it", async () => {
  vi.useFakeTimers()
  const { read, signals } = heldRead()
  const { unmount } = mount(read)
  await wait(0)
  assert.equal(signals[0]?.aborted, false)
  unmount()
  assert.equal(signals[0]?.aborted, true)
  await wait(4 * INTERVAL_MS)
  assert.equal(signals.length, 1)
})
