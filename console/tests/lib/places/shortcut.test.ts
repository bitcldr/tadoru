import assert from "node:assert/strict"
import { test } from "node:test"

import { isApple, type KeyPress, opensSearch, shortcutOf } from "../../../lib/places/shortcut.ts"

const press = (parts: Partial<KeyPress>): KeyPress => ({
  key: "k",
  code: "KeyK",
  metaKey: false,
  ctrlKey: false,
  altKey: false,
  shiftKey: false,
  defaultPrevented: false,
  isComposing: false,
  repeat: false,
  ...parts,
})

test("Cmd+K opens the box on a Mac, and Ctrl+K elsewhere", () => {
  assert.ok(opensSearch(press({ metaKey: true }), true))
  assert.ok(opensSearch(press({ ctrlKey: true }), false))
  // Caps Lock gives an upper-case K.
  assert.ok(opensSearch(press({ key: "K", metaKey: true }), true))
})

test("Ctrl+K stays with the text field on a Mac, and Cmd+K does nothing elsewhere", () => {
  assert.ok(!opensSearch(press({ ctrlKey: true }), true))
  assert.ok(!opensSearch(press({ metaKey: true }), false))
  assert.ok(!opensSearch(press({ metaKey: true, ctrlKey: true }), true))
  assert.ok(!opensSearch(press({ metaKey: true, ctrlKey: true }), false))
})

test("a press with Shift or Alt, a handled press and a composition do not count", () => {
  for (const apple of [true, false]) {
    const mod = apple ? { metaKey: true } : { ctrlKey: true }
    assert.ok(!opensSearch(press({ ...mod, shiftKey: true }), apple))
    assert.ok(!opensSearch(press({ ...mod, altKey: true }), apple))
    assert.ok(!opensSearch(press({ ...mod, defaultPrevented: true }), apple))
    assert.ok(!opensSearch(press({ ...mod, isComposing: true }), apple))
    assert.ok(!opensSearch(press({ ...mod, repeat: true }), apple))
    assert.ok(!opensSearch(press({ ...mod, key: "b" }), apple))
    assert.ok(!opensSearch(press({}), apple))
  }
})

test("a Mac, an iPhone and an iPad are Apple computers", () => {
  for (const platform of ["MacIntel", "iPhone", "iPad", "Macintosh"]) assert.ok(isApple(platform), platform)
  for (const platform of ["Win32", "Linux x86_64", "Linux armv8l", ""]) assert.ok(!isApple(platform), platform)
})

test("the button names the keys of the shortcut of the computer", () => {
  assert.deepEqual(shortcutOf(true), { words: "searchBox.keysMac", aria: "Meta+K" })
  assert.deepEqual(shortcutOf(false), { words: "searchBox.keys", aria: "Control+K" })
})

test("the key K counts on a layout with no Latin letters", () => {
  // A Russian layout gives "л" on the key K.
  assert.ok(opensSearch(press({ key: "л", ctrlKey: true }), false))
  assert.ok(opensSearch(press({ key: "л", metaKey: true }), true))
  assert.ok(!opensSearch(press({ key: "д", code: "KeyL", ctrlKey: true }), false))
  // A Latin layout that puts another letter on the key K, such as Dvorak, keeps its letter.
  assert.ok(!opensSearch(press({ key: "t", code: "KeyK", ctrlKey: true }), false))
  assert.ok(opensSearch(press({ key: "k", code: "KeyV", ctrlKey: true }), false))
})

test("the shortcut does nothing while another modal part is open", () => {
  assert.ok(!opensSearch(press({ ctrlKey: true }), false, true))
  assert.ok(!opensSearch(press({ metaKey: true }), true, true))
  assert.ok(opensSearch(press({ ctrlKey: true }), false, false))
})
