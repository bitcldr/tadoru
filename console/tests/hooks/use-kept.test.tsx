// useKept and useShown of hooks/use-kept.ts: the last value of a drawer or a dialog while it
// slides out, and the count of the opens that keys its form.
import assert from "node:assert/strict"

import { renderHook } from "@testing-library/react"
import { test } from "vitest"

import { useKept, useShown } from "@/hooks/use-kept"

// The hook with a count of the renders, so a test sees a render that a set during render adds.
function kept<T>(value: T | null, same?: (kept: T, value: T) => boolean) {
  const renders = { count: 0 }
  const hook = renderHook(
    ({ value }) => {
      renders.count += 1
      return useKept(value, same)
    },
    { initialProps: { value } },
  )
  return { ...hook, renders }
}

test("useKept gives null until a value comes, then keeps the last value through a null", () => {
  const { result, rerender } = kept<string>(null)
  assert.equal(result.current, null)
  rerender({ value: "bob" })
  assert.equal(result.current, "bob")
  rerender({ value: null })
  assert.equal(result.current, "bob", "the closed drawer keeps the last value")
  rerender({ value: "eve" })
  assert.equal(result.current, "eve", "a new value takes the place of the kept one")
})

test("useKept gives a value of the first render at once", () => {
  const { result } = kept("bob")
  assert.equal(result.current, "bob")
})

test("useKept keeps the value that it has where `same` finds the new one the same", () => {
  type Pair = { id: string; action: string }
  const samePair = (a: Pair, b: Pair) => a.id === b.id && a.action === b.action
  const first = { id: "ads", action: "block" }
  const { result, rerender, renders } = kept<Pair>(first, samePair)
  const before = renders.count
  rerender({ value: { id: "ads", action: "block" } })
  assert.equal(result.current === first, true, "the hook took the new object of the same pair")
  assert.equal(renders.count - before, 1, "the same pair rendered again")
  rerender({ value: { id: "ads", action: "allow" } })
  assert.equal(result.current?.action, "allow")
})

test("useKept renders again once where a new value comes, and not where the value stays", () => {
  const { rerender, renders } = kept<string>("bob")
  const before = renders.count
  rerender({ value: "bob" })
  assert.equal(renders.count - before, 1)
  rerender({ value: "eve" })
  assert.equal(renders.count - before, 3, "a new value renders twice: the dropped render and the kept one")
})

test("useShown counts each open, and keeps the item through a null", () => {
  const add = { kind: "add" }
  const { result, rerender } = renderHook(({ item }) => useShown(item), {
    initialProps: { item: null as { kind: string } | null },
  })
  // A function, so the assert of null does not narrow the type for the asserts after it.
  const shown = () => result.current
  assert.equal(shown(), null)
  rerender({ item: add })
  assert.equal(shown()?.item === add, true)
  assert.equal(shown()?.opens, 1)
  rerender({ item: add })
  assert.equal(shown()?.opens, 1, "the same item is no new open")
  rerender({ item: null })
  assert.equal(shown()?.item === add, true, "the closed drawer keeps its item")
  assert.equal(shown()?.opens, 1)
  rerender({ item: { kind: "edit" } })
  assert.equal(shown()?.item.kind, "edit")
  assert.equal(shown()?.opens, 2, "an open during the slide starts a new form")
})

test("useShown gives an item of the first render at once", () => {
  const { result } = renderHook(() => useShown({ kind: "edit" }))
  assert.equal(result.current?.item.kind, "edit")
  assert.equal(result.current?.opens, 1)
})
