import assert from "node:assert/strict"
import { join } from "node:path"
import { test } from "node:test"

import {
  forgetWrongCodes,
  keepWrongCodes,
  keptWrongCodes,
  type WrongCodesWindow,
} from "../../../lib/session/wrong-codes.ts"
import { usesWebStorage } from "../../helpers.ts"

function mapWindow(first?: string): WrongCodesWindow & { held: Map<string, string> } {
  const held = new Map<string, string>(first === undefined ? [] : [["wrongCodes", first]])
  return {
    held,
    sessionStorage: {
      getItem: (key) => held.get(key) ?? null,
      setItem: (key, value) => void held.set(key, value),
      removeItem: (key) => void held.delete(key),
    },
  }
}

test("the count waits for its account until it goes", () => {
  const win = mapWindow()
  keepWrongCodes("1", 4, win)
  assert.deepEqual([...win.held], [["wrongCodes", '{"id":"1","count":4}']])
  assert.equal(keptWrongCodes("1", win), 4)
  assert.equal(keptWrongCodes("1", win), 4)
  forgetWrongCodes(win)
  assert.equal(keptWrongCodes("1", win), undefined)
})

test("the count of another account goes", () => {
  const win = mapWindow('{"id":"1","count":4}')
  assert.equal(keptWrongCodes("2", win), undefined)
  assert.equal(win.held.size, 0)
})

test("a value of another shape gives no count and goes", () => {
  for (const text of ["", "null", "4", "[]", "{", '{"id":"1"}', '{"id":"1","count":"4"}', '{"id":"1","count":0}']) {
    const win = mapWindow(text)
    assert.equal(keptWrongCodes("1", win), undefined, text)
    assert.equal(win.held.size, 0, text)
  }
})

test("a store that refuses each call, or no window, gives no count and throws nothing", () => {
  const refuse = () => {
    throw new Error("The store refuses")
  }
  const refusing: WrongCodesWindow = { sessionStorage: { getItem: refuse, setItem: refuse, removeItem: refuse } }
  for (const win of [refusing, null]) {
    assert.doesNotThrow(() => keepWrongCodes("1", 4, win))
    assert.equal(keptWrongCodes("1", win), undefined)
    assert.doesNotThrow(() => forgetWrongCodes(win))
  }
})

test("the storage scan allows only the key wrongCodes with an ID and a count, and only in its file", () => {
  const file = join("lib", "session", "wrong-codes.ts")
  const write = 'win?.sessionStorage.setItem("wrongCodes", JSON.stringify({ id, count }))'
  const read = 'win?.sessionStorage.getItem("wrongCodes")'
  assert.equal(usesWebStorage(file, `${write}\n${read}\nwin?.sessionStorage.removeItem("wrongCodes")`), false)
  assert.equal(usesWebStorage(file, write.replace("count })", "password })")), true)
  assert.equal(usesWebStorage(file, read.replace("wrongCodes", "token")), true)
  assert.equal(usesWebStorage(file, "const store = win.sessionStorage"), true)
  assert.equal(usesWebStorage(join("lib", "session", "store.ts"), write), true)
})
