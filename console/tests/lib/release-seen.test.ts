// The releases that a tab named in a toast: lib/release-seen.ts, and the one use of web storage
// that the storage scan allows it. Each test passes its own window, whose sessionStorage is a Map
// behind getItem and setItem, and imports a fresh copy of the module, so its set in memory starts
// empty.
import assert from "node:assert/strict"
import { join } from "node:path"
import { test } from "node:test"

import type { ReleaseWindow } from "../../lib/release-seen.ts"
import { usesWebStorage } from "../helpers.ts"

let copy = 0
async function fresh(): Promise<typeof import("../../lib/release-seen.ts")> {
  copy += 1
  return (await import(`../../lib/release-seen.ts?copy=${copy}`)) as typeof import("../../lib/release-seen.ts")
}

function mapWindow(): ReleaseWindow & { held: Map<string, string> } {
  const held = new Map<string, string>()
  return {
    held,
    sessionStorage: {
      getItem: (key) => held.get(key) ?? null,
      setItem: (key, value) => void held.set(key, value),
    },
  }
}

const refuse = (): never => {
  throw new Error("the browser refuses web storage")
}

test("a release that the tab named is shown, in the store under its own key, and another is not", async () => {
  const { markShown, wasShown } = await fresh()
  const win = mapWindow()
  assert.equal(wasShown("1.2.0", win), false)
  markShown("1.2.0", win)
  assert.equal(wasShown("1.2.0", win), true)
  assert.equal(wasShown("1.3.0", win), false)
  assert.deepEqual([...win.held], [["releaseToast:1.2.0", "1"]])
})

test("a store that already holds the release, as after a reload, shows it with an empty memory", async () => {
  const { wasShown } = await fresh()
  const win = mapWindow()
  win.sessionStorage.setItem("releaseToast:1.2.0", "1")
  assert.equal(wasShown("1.2.0", win), true)
})

test("a store that refuses every call falls back to memory for this load", async () => {
  const { markShown, wasShown } = await fresh()
  const win: ReleaseWindow = { sessionStorage: { getItem: refuse, setItem: refuse } }
  assert.equal(wasShown("1.2.0", win), false)
  markShown("1.2.0", win)
  assert.equal(wasShown("1.2.0", win), true)
})

test("a store whose reads work and whose writes throw still holds the release in memory", async () => {
  const { markShown, wasShown } = await fresh()
  const win = mapWindow()
  const refusing: ReleaseWindow = { sessionStorage: { getItem: win.sessionStorage.getItem, setItem: refuse } }
  assert.doesNotThrow(() => markShown("1.2.0", refusing))
  assert.equal(wasShown("1.2.0", refusing), true)
  assert.equal(win.held.size, 0)
})

test("with no window, as in Node, the set in memory holds", async () => {
  const { markShown, wasShown } = await fresh()
  markShown("1.2.0")
  assert.equal(wasShown("1.2.0"), true)
  assert.equal(wasShown("1.3.0"), false)
})

test("the storage scan allows only the keys of the releases, and only in lib/release-seen.ts", () => {
  const file = join("lib", "release-seen.ts")
  const type = 'sessionStorage: Pick<Storage, "getItem" | "setItem">'
  const read = 'return win.sessionStorage.getItem(`releaseToast:${latest}`) === "1"'
  const write = 'win.sessionStorage.setItem(`releaseToast:${latest}`, "1")'
  assert.equal(usesWebStorage(file, `${type}\n${read}\n${write}`), false)
  assert.equal(usesWebStorage(file, `${type}\n${type}`), true)
  assert.equal(usesWebStorage(file, "return window.sessionStorage\n"), true)
  assert.equal(usesWebStorage(file, 'win.sessionStorage.setItem("token", secret)'), true)
  assert.equal(usesWebStorage(file, "win.sessionStorage.setItem(`releaseToast:${latest}`, token)"), true)
  assert.equal(usesWebStorage(file, "win.sessionStorage.getItem(`session:${latest}`)"), true)
  assert.equal(usesWebStorage(file, "const store = win.sessionStorage"), true)
  assert.equal(usesWebStorage(file, "win.localStorage.getItem(`releaseToast:${latest}`)"), true)
  assert.equal(usesWebStorage(join("lib", "update.ts"), write), true)
  assert.equal(usesWebStorage(join("lib", "release-seen.tsx"), read), true)
  assert.equal(usesWebStorage(file, "// sessionStorage holds the releases"), false)
})
