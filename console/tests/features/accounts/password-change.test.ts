import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import type { NewPassword } from "../../../lib/api/accounts.ts"
import type { Result } from "../../../lib/api/client.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import { changeOwnPassword } from "../../../features/accounts/password-change.ts"
import { clear, get, set, state } from "../../../lib/session/store.ts"

const SESSION = { identity: { id: "u-1", user: "dana", role: "admin" as const }, csrf: "token-1" }
const BODY: NewPassword = { password: "a long new password", current: "the old password" }
const DONE: Result<undefined> = { ok: true, data: undefined, etag: undefined }

function refused(status: number): Result<undefined> {
  const problem: Problem = { type: "/problems/x", title: "x", status }
  return { ok: false, problem }
}

afterEach(() => clear())

test("a change that worked ends the session with the reason logout", async () => {
  set(SESSION)
  let sent: { id: string; password: NewPassword } | null = null
  const outcome = await changeOwnPassword(
    "u-1",
    BODY,
    async (id, password) => {
      sent = { id, password }
      return DONE
    },
    async () => assert.fail("no read after a change that worked"),
  )
  assert.deepEqual(outcome, { kind: "changed" })
  assert.deepEqual(sent, { id: "u-1", password: BODY })
  assert.equal(get(), null)
  assert.deepEqual(state(), { kind: "none", reason: "logout" })
})

test("a change that worked does not end a newer session", async () => {
  set(SESSION)
  const outcome = await changeOwnPassword(
    "u-1",
    BODY,
    async () => {
      set({ ...SESSION, csrf: "token-2" })
      return DONE
    },
    async () => undefined,
  )
  assert.deepEqual(outcome, { kind: "changed" })
  assert.equal(get()?.csrf, "token-2")
})

test("a 401 shows under the current password and reads once to check the session", async () => {
  set(SESSION)
  let checks = 0
  const outcome = await changeOwnPassword(
    "u-1",
    BODY,
    async () => refused(401),
    async () => {
      checks += 1
    },
  )
  assert.equal(outcome.kind === "refused" && outcome.place, "current")
  assert.equal(checks, 1)
  assert.deepEqual(get(), SESSION)
})

test("a 422 shows under the new password, and a 429 in the toast, with no read", async () => {
  set(SESSION)
  let checks = 0
  const check = async () => {
    checks += 1
  }
  const weak = await changeOwnPassword("u-1", BODY, async () => refused(422), check)
  const busy = await changeOwnPassword("u-1", BODY, async () => refused(429), check)
  assert.equal(weak.kind === "refused" && weak.place, "new")
  assert.equal(busy.kind === "refused" && busy.place, "toast")
  assert.equal(checks, 0)
  assert.deepEqual(get(), SESSION)
})
