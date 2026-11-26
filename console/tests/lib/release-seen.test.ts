// The releases that a tab named in a toast: lib/release-seen.ts, and the one use of web storage
// that the storage scan allows it. Each test passes its own store, a Map behind getItem and
// setItem, and imports a fresh copy of the module, so its set in memory starts empty.
import assert from "node:assert/strict"
import { join } from "node:path"
import { test } from "node:test"

import type { ReleaseStore } from "../../lib/release-seen.ts"
import { usesWebStorage } from "../helpers.ts"

let copy = 0
async function fresh(): Promise<typeof import("../../lib/release-seen.ts")> {
  copy += 1
  return (await import(`../../lib/release-seen.ts?copy=${copy}`)) as typeof import("../../lib/release-seen.ts")
}

function mapStore(): ReleaseStore & { held: Map<string, string> } {
  const held = new Map<string, string>()
  return {
    held,
    getItem: (key) => held.get(key) ?? null,
    setItem: (key, value) => void held.set(key, value),
  }
}

const refuse = (): never => {
  throw new Error("the browser refuses web storage")
}

test("a release that the tab named is shown, in the store under its own key, and another is not", async () => {
  const { markShown, wasShown } = await fresh()
  const store = mapStore()
  assert.equal(wasShown("1.2.0", store), false)
  markShown("1.2.0", store)
  assert.equal(wasShown("1.2.0", store), true)
  assert.equal(wasShown("1.3.0", store), false)
  assert.deepEqual([...store.held], [["releaseToast:1.2.0", "1"]])
})

test("a store that already holds the release, as after a reload, shows it with an empty memory", async () => {
  const { wasShown } = await fresh()
  const store = mapStore()
  store.setItem("releaseToast:1.2.0", "1")
  assert.equal(wasShown("1.2.0", store), true)
})

test("a store that refuses every call falls back to memory for this load", async () => {
  const { markShown, wasShown } = await fresh()
  const store: ReleaseStore = { getItem: refuse, setItem: refuse }
  assert.equal(wasShown("1.2.0", store), false)
  markShown("1.2.0", store)
  assert.equal(wasShown("1.2.0", store), true)
})

test("a store whose reads work and whose writes throw still holds the release in memory", async () => {
  const { markShown, wasShown } = await fresh()
  const store = mapStore()
  const refusing: ReleaseStore = { getItem: store.getItem, setItem: refuse }
  assert.doesNotThrow(() => markShown("1.2.0", refusing))
  assert.equal(wasShown("1.2.0", refusing), true)
  assert.equal(store.held.size, 0)
})

test("with no store, as in Node with no window, the set in memory holds", async () => {
  const { markShown, wasShown } = await fresh()
  markShown("1.2.0")
  assert.equal(wasShown("1.2.0"), true)
  assert.equal(wasShown("1.3.0"), false)
})

test("the storage scan allows only the one store of the releases, and only in lib/release-seen.ts", () => {
  const file = join("lib", "release-seen.ts")
  const use = "    return window.sessionStorage\n"
  assert.equal(usesWebStorage(file, `function tabStore() {\n${use}}`), false)
  assert.equal(usesWebStorage(file, `${use}${use}`), true)
  assert.equal(usesWebStorage(file, 'sessionStorage.getItem("token")'), true)
  assert.equal(usesWebStorage(file, 'sessionStorage.setItem("releaseToast:1.2.0", "1")'), true)
  assert.equal(usesWebStorage(file, "const store = sessionStorage"), true)
  assert.equal(usesWebStorage(file, "return window.localStorage\n"), true)
  assert.equal(usesWebStorage(file, "return window.sessionStorage.getItem('x')\n"), true)
  assert.equal(usesWebStorage(join("lib", "update.ts"), use), true)
  assert.equal(usesWebStorage(join("lib", "release-seen.tsx"), use), true)
  assert.equal(usesWebStorage(file, "// sessionStorage holds the releases"), false)
})
