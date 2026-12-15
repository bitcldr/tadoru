// useFoundMark of hooks/use-found-mark.ts: the mark of a setting that the search box opens, or of a
// panel that a link opens. A second mark starts the time again, also on the same element, and
// takes the old mark away. Each assert compares a boolean.
import assert from "node:assert/strict"

import { act, renderHook } from "@testing-library/react"
import { afterEach, beforeEach, test, vi } from "vitest"

import { useFoundMark } from "@/hooks/use-found-mark"
import { MARK_MILLISECONDS } from "@/lib/found-mark"

beforeEach(() => {
  vi.useFakeTimers()
})
afterEach(() => {
  vi.useRealTimers()
})

const marked = (element: HTMLElement) => element.hasAttribute("data-found")

test("a mark of the same element 1 s after the first lasts until 1.6 s after the second", () => {
  const { result } = renderHook(() => useFoundMark())
  const element = document.createElement("section")
  act(() => result.current(element))
  act(() => vi.advanceTimersByTime(1000))
  act(() => result.current(element))
  // 1.7 s after the first mark: the timer of the first mark is gone.
  act(() => vi.advanceTimersByTime(700))
  assert.equal(marked(element), true)
  // 2.7 s after the first mark, 1.7 s after the second.
  act(() => vi.advanceTimersByTime(1000))
  assert.equal(marked(element), false)
})

test("a mark of another element takes the old mark away, and lasts its own time", () => {
  const { result } = renderHook(() => useFoundMark())
  const first = document.createElement("section")
  const second = document.createElement("section")
  act(() => result.current(first))
  act(() => vi.advanceTimersByTime(1000))
  act(() => result.current(second))
  assert.equal(marked(first), false)
  assert.equal(marked(second), true)
  act(() => vi.advanceTimersByTime(MARK_MILLISECONDS - 1))
  assert.equal(marked(second), true)
  act(() => vi.advanceTimersByTime(1))
  assert.equal(marked(second), false)
})

test("an unmount takes the mark away", () => {
  const { result, unmount } = renderHook(() => useFoundMark())
  const element = document.createElement("section")
  act(() => result.current(element))
  unmount()
  assert.equal(marked(element), false)
})
