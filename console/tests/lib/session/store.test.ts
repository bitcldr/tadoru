import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { relative } from "node:path"
import { afterEach, test } from "node:test"

import {
  beginLogout,
  beginRead,
  canRollBackSettings,
  canWrite,
  cancelLogout,
  clear,
  generation,
  get,
  isAdmin,
  type Session,
  set,
  state,
  subscribe,
  unreachable,
} from "../../../lib/session/store.ts"
import { ROOT, sourceFiles, usesWebStorage } from "../../helpers.ts"

const SESSION: Session = {
  identity: { id: "u-1", user: "alice", role: "admin" },
  csrf: "token-1",
}

// Each test puts its subscribers here, so a failed assertion does not leave
// one subscribed for the next test.
const leaves: (() => void)[] = []

function listen(listener: () => void): () => void {
  const leave = subscribe(listener)
  leaves.push(leave)
  return leave
}

afterEach(() => {
  for (const leave of leaves.splice(0)) leave()
  clear()
})

// This test runs first, so the store has not changed yet.
test("the store reads the session first, and a clear then ends it with the reason start", () => {
  assert.equal(get(), null)
  assert.deepEqual(state(), { kind: "reading" })
  const before = generation()
  clear()
  assert.deepEqual(state(), { kind: "none", reason: "start" })
  assert.notEqual(generation(), before)
})

test("beginRead and unreachable change no session that the store holds", () => {
  set(SESSION)
  const now = generation()
  beginRead()
  unreachable(now, { type: "console/network", title: "Network failure", status: 0, detail: "down" })
  assert.deepEqual(get(), SESSION)
})

test("unreachable acts only on the generation of its read", () => {
  clear()
  beginRead()
  const before = generation()
  set(SESSION)
  clear()
  unreachable(before, { type: "console/network", title: "Network failure", status: 0, detail: "down" })
  assert.equal(state().kind, "none")
})

test("the store keeps the end of a session", () => {
  set({ ...SESSION, expiresAt: 1789166216 })
  assert.equal(get()?.expiresAt, 1789166216)
})

test("the store keeps the identity and the token after a sign-in", () => {
  set(SESSION)
  assert.deepEqual(get(), SESSION)
  assert.equal(get()?.identity.user, "alice")
  assert.equal(get()?.csrf, "token-1")
})

test("the store keeps a session without a token", () => {
  set({ identity: SESSION.identity })
  assert.deepEqual(get(), { identity: SESSION.identity })
  assert.equal(get()?.csrf, undefined)
})

test("clear removes both the identity and the token", () => {
  set(SESSION)
  clear()
  assert.equal(get(), null)
})

test("get answers the same object until the next change", () => {
  set(SESSION)
  assert.equal(get(), get())
})

test("a subscriber hears each change", () => {
  let calls = 0
  listen(() => calls++)
  set(SESSION)
  clear()
  assert.equal(calls, 2)
})

test("a subscriber stops hearing after it leaves", () => {
  let calls = 0
  const leave = listen(() => calls++)
  set(SESSION)
  leave()
  clear()
  set(SESSION)
  assert.equal(calls, 1)
})

test("one subscriber that leaves does not stop the others", () => {
  let first = 0
  let second = 0
  const leaveFirst = listen(() => first++)
  listen(() => second++)
  leaveFirst()
  set(SESSION)
  assert.equal(first, 0)
  assert.equal(second, 1)
})

test("a subscriber that leaves during a change does not stop the others", () => {
  let second = 0
  const leaveFirst = listen(() => leaveFirst())
  listen(() => second++)
  set(SESSION)
  set(SESSION)
  assert.equal(second, 2)
})

test("clear without a logout ends the session with the reason expired", () => {
  set(SESSION)
  clear()
  assert.deepEqual(state(), { kind: "none", reason: "expired" })
})

test("clear with a reason ends the session with that reason", () => {
  set(SESSION)
  beginLogout()
  clear(undefined, "start")
  assert.deepEqual(state(), { kind: "none", reason: "start" })
})

test("clear after beginLogout ends the session with the reason logout", () => {
  set(SESSION)
  beginLogout()
  assert.deepEqual(state(), { kind: "leaving", session: SESSION })
  assert.equal(get(), SESSION, "the session stays until the server answers")
  clear()
  assert.deepEqual(state(), { kind: "none", reason: "logout" })
})

test("cancelLogout keeps the session, and a later clear is an expiry", () => {
  set(SESSION)
  beginLogout()
  cancelLogout()
  assert.deepEqual(state(), { kind: "active", session: SESSION })
  clear()
  assert.deepEqual(state(), { kind: "none", reason: "expired" })
})

test("beginLogout without a session, and a second clear, change nothing", () => {
  set(SESSION)
  clear()
  let calls = 0
  listen(() => calls++)
  beginLogout()
  cancelLogout()
  clear()
  assert.equal(calls, 0)
  assert.deepEqual(state(), { kind: "none", reason: "expired" })
})

test("a new session after a logout is active", () => {
  set(SESSION)
  beginLogout()
  clear()
  set(SESSION)
  assert.deepEqual(state(), { kind: "active", session: SESSION })
})

test("set and clear change the generation, and the logout mark does not", () => {
  const start = generation()
  set(SESSION)
  const first = generation()
  assert.notEqual(first, start)
  beginLogout()
  cancelLogout()
  assert.equal(generation(), first)
  clear()
  assert.notEqual(generation(), first)
})

test("clear with an older generation keeps the newer session", () => {
  set(SESSION)
  const older = generation()
  set({ identity: { id: "u-2", user: "bob", role: "viewer" } })
  clear(older)
  assert.equal(get()?.identity.user, "bob")
  clear(generation())
  assert.equal(get(), null)
})

// The session lives in memory only. The scan covers the same tree as
// the scan for fetch, because the session also reaches contexts/ and
// components/. The one exception is the key "theme" in lib/theme.ts.
test("no code of the console uses localStorage, sessionStorage or indexedDB", () => {
  const files = sourceFiles().filter((path) => !path.endsWith(".d.ts"))
  assert.ok(files.length > 0, "the scan found no source files")
  const users = files.filter((path) => usesWebStorage(relative(ROOT, path), readFileSync(path, "utf8")))
  assert.deepEqual(
    users.map((path) => relative(ROOT, path)),
    [],
  )
})

test("canWrite is true for an operator and an admin, and false for a viewer", () => {
  assert.equal(canWrite("admin"), true)
  assert.equal(canWrite("operator"), true)
  assert.equal(canWrite("viewer"), false)
  assert.equal(canWrite("limited"), false)
})

test("the rights of the session say who is an admin, and the role says it where there are none", () => {
  const of = (role: Session["identity"]["role"], rights?: Session["rights"]): Session => ({
    identity: { id: "1", user: "ada", role },
    ...(rights === undefined ? {} : { rights }),
  })
  assert.equal(isAdmin(of("limited", { admin: true, sections: [] })), true)
  assert.equal(isAdmin(of("operator", { admin: false, sections: [] })), false)
  assert.equal(isAdmin(of("admin")), true)
  assert.equal(isAdmin(of("operator")), false)
  assert.equal(isAdmin(null), false)
  const history = (level: string) => ({ admin: false, sections: [{ section: "history", level }] })
  assert.equal(canRollBackSettings(of("limited", history("modify"))), true)
  assert.equal(canRollBackSettings(of("limited", history("view"))), false)
  assert.equal(
    canRollBackSettings(of("limited", { admin: false, sections: [{ section: "zones", level: "modify" }] })),
    false,
  )
  assert.equal(canRollBackSettings(of("limited", { admin: true, sections: [] })), true)
  assert.equal(canRollBackSettings(of("operator")), true)
  assert.equal(canRollBackSettings(of("viewer")), false)
  assert.equal(canRollBackSettings(null), false)
})
