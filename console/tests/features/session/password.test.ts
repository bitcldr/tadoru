import assert from "node:assert/strict"
import { test } from "node:test"

import {
  capsLockOn,
  clearPasswords,
  clearSecrets,
  passwordNames,
  passwordView,
  shownAfter,
} from "../../../features/session/password.ts"
import { english } from "../../helpers.ts"

// A key event whose modifier state holds the keys that are on.
function keyEvent(on: string[]) {
  return { getModifierState: (key: string) => on.includes(key) }
}

test("capsLockOn is true only while Caps Lock is on", () => {
  assert.equal(capsLockOn(keyEvent(["CapsLock"])), true)
  assert.equal(capsLockOn(keyEvent(["CapsLock", "Shift"])), true)
  assert.equal(capsLockOn(keyEvent([])), false)
})

test("capsLockOn does not take Shift or another lock for Caps Lock", () => {
  assert.equal(capsLockOn(keyEvent(["Shift"])), false)
  assert.equal(capsLockOn(keyEvent(["NumLock", "ScrollLock"])), false)
})

test("capsLockOn gives false for an event without a modifier state", () => {
  // Chrome sends such a keydown when it fills in a saved password.
  assert.equal(capsLockOn({}), false)
})

test("the toggle offers to show a hidden password", () => {
  assert.deepEqual(passwordView(false), { type: "password", label: "login.showPassword" })
})

test("the toggle offers to hide a password that shows", () => {
  assert.deepEqual(passwordView(true), { type: "text", label: "login.hidePassword" })
})

test("the names of the toggle say show and hide", () => {
  assert.equal(english(passwordView(false).label), "Show password")
  assert.equal(english(passwordView(true).label), "Hide password")
})

const FIELDS = [{ name: "user", type: "text" }, { name: "password", type: "password" }, { name: "token" }] as const

// The inputs of a form by name, with the type and the value of each input.
function inputsOf(values: Record<string, { type: string; value: string }>) {
  return { namedItem: (name: string) => values[name] ?? null }
}

test("passwordNames gives the password fields of the spec", () => {
  assert.deepEqual(passwordNames(FIELDS), ["password"])
  assert.deepEqual(passwordNames([{ name: "user" }]), [])
})

test("clearPasswords clears each password field and keeps the rest", () => {
  const values = {
    user: { type: "text", value: "alice" },
    password: { type: "password", value: "a long passphrase" },
    token: { type: "text", value: "abc" },
  }
  clearPasswords(FIELDS, inputsOf(values))
  assert.deepEqual(values, {
    user: { type: "text", value: "alice" },
    password: { type: "password", value: "" },
    token: { type: "text", value: "abc" },
  })
})

test("clearSecrets also clears a text that is a secret, which a refusal keeps", () => {
  const values = () => ({
    token: { type: "text", value: "abc" },
    user: { type: "text", value: "alice" },
    code: { type: "text", value: "123456" },
  })
  const fields = [{ name: "token", secret: true }, { name: "user" }, { name: "code", type: "code" }] as const
  const hidden = values()
  clearSecrets(fields, inputsOf(hidden))
  assert.deepEqual([hidden.token.value, hidden.user.value, hidden.code.value], ["", "alice", ""])
  const refused = values()
  clearPasswords(fields, inputsOf(refused))
  assert.equal(refused.token.value, "abc")
})

test("clearPasswords clears a password that shows as text", () => {
  const values = { user: { type: "text", value: "alice" }, password: { type: "text", value: "shown" } }
  clearPasswords(FIELDS, inputsOf(values))
  assert.equal(values.password.value, "")
  assert.equal(values.user.value, "alice")
})

test("clearPasswords skips a password field that the form does not hold", () => {
  assert.doesNotThrow(() => clearPasswords(FIELDS, inputsOf({})))
})

test("a click on a toggle shows its password, and a second click hides it", () => {
  const shown = shownAfter<"password" | "repeat">(null, { kind: "toggle", name: "password" })
  assert.equal(shown, "password")
  assert.equal(shownAfter(shown, { kind: "toggle", name: "password" }), null)
})

test("a click on another toggle shows that password alone", () => {
  assert.equal(shownAfter<"password" | "repeat">("password", { kind: "toggle", name: "repeat" }), "repeat")
})

test("a send hides the password that shows", () => {
  assert.equal(shownAfter<"password">("password", { kind: "send" }), null)
  assert.equal(shownAfter<"password">(null, { kind: "send" }), null)
})
