// useKept and useShown of hooks/use-kept.ts: the last value of a drawer or a dialog while it
// slides out, and the count of the opens that keys its form. The last test renders a real drawer
// of the console, PasswordDialog of features/accounts/password-form.tsx, with an animation that
// the test ends itself, and holds that the drawer keeps its title and its form until then.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { act, render, renderHook, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test, vi } from "vitest"

import { PasswordDialog } from "@/features/accounts/password-form"
import { useKept, useShown } from "@/hooks/use-kept"
import type { AccountRow } from "@/lib/api/accounts"
import { makeQueryClient } from "@/lib/api/query-client"

import { english } from "../helpers.ts"

const words = (key: string, name = "") => String(english(key)).replace("{{name}}", name)

// The hook with a count of the renders, so a test sees a render that a set during render adds,
// and what the hook gave in each render, so a test sees a value that only one render showed.
function kept<T>(value: T | null, same?: (kept: T, value: T) => boolean) {
  const renders = { count: 0, gave: [] as (T | null)[] }
  const hook = renderHook(
    ({ value }) => {
      renders.count += 1
      const given = useKept(value, same)
      renders.gave.push(given)
      return given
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

test("useKept gives a value of the first render in that render, and in each render after it", () => {
  const { rerender, renders } = kept<string>("bob")
  rerender({ value: null })
  assert.deepEqual(renders.gave, ["bob", "bob"], "a render showed no name")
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

test("useShown gives an item of the first render in that render", () => {
  const gave: string[] = []
  const { result } = renderHook(() => {
    const shown = useShown({ kind: "edit" })
    gave.push(shown === null ? "none" : `${shown.item.kind} ${String(shown.opens)}`)
    return shown
  })
  assert.equal(result.current?.opens, 1)
  assert.equal(gave[0], "edit 1", "the first render showed no form")
})

const BOB: AccountRow = {
  id: "a-2",
  name: "bob",
  role: "operator",
  can_log_in: true,
  created_at: 1_700_000_000,
  updated_at: 1_700_000_000,
}

// Each element of the page has one animation that runs until the test calls the function that
// this gives back, as a drawer that slides out in the browser.
function holdAnimations(): () => void {
  let end = () => undefined as void
  const finished = new Promise<void>((resolve) => {
    end = resolve
  })
  const animation = {
    finished,
    pending: false,
    playState: "running",
    effect: { getTiming: () => ({ duration: 200, iterations: 1 }) },
  }
  vi.spyOn(Element.prototype, "getAnimations").mockImplementation(() => [animation as unknown as Animation])
  return () => end()
}

// Waits for `count` frames of the page.
async function frames(count: number) {
  for (let left = count; left > 0; left -= 1) {
    await new Promise((resolve) => requestAnimationFrame(resolve))
  }
}

test("a drawer that closes keeps its title and its form until its animation ends", async () => {
  const user = userEvent.setup()
  const client = makeQueryClient()
  const dialog = (account: AccountRow | null) => (
    <QueryClientProvider client={client}>
      <PasswordDialog account={account} onClose={() => undefined} />
    </QueryClientProvider>
  )
  const { rerender } = render(dialog(BOB))
  const drawer = await screen.findByRole("dialog")
  await user.type(within(drawer).getByLabelText(words("accounts.newPassword")), "a long pass phrase")

  const end = holdAnimations()
  rerender(dialog(null))
  // Frames go by, as they do while the drawer slides out. With no animation that runs, the
  // drawer goes in them.
  await act(() => frames(5))
  const closing = screen.getByRole("dialog", { hidden: true })
  assert.equal(
    within(closing).getByRole("heading", { hidden: true }).textContent,
    words("accounts.setPasswordOf", "bob"),
    "the title lost the name while the drawer slides out",
  )
  const field = within(closing).getByLabelText(words("accounts.newPassword"))
  assert.equal(field instanceof HTMLInputElement ? field.value : null, "a long pass phrase", "the form went")

  act(() => end())
  await waitFor(() => assert.equal(screen.queryByRole("dialog", { hidden: true }) === null, true, "the drawer stays"))
})
