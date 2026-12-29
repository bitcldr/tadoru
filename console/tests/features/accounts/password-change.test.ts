import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import type { NewPassword, PasswordSet } from "../../../lib/api/accounts.ts"
import type { Result } from "../../../lib/api/client.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import { changeOwnPassword, ownPasswordStep } from "../../../features/accounts/password-change.ts"
import { NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import { clear, get, set, state } from "../../../lib/session/store.ts"
import { closeTabs, openTabs } from "../../../lib/session/tabs.ts"
import { tabBus } from "../../tab-bus.ts"

const SESSION = { identity: { id: "u-1", user: "dana", role: "admin" as const }, csrf: "token-1" }
const BODY: NewPassword = { password: "a long new password", current: "the old password" }
const DONE: Result<PasswordSet> = { ok: true, data: { tokens_ended: 2 }, etag: undefined }

function refused(status: number): Result<PasswordSet> {
  const problem: Problem = { type: "/problems/x", title: "x", status }
  return { ok: false, problem }
}

afterEach(() => {
  clear()
  closeTabs()
})

test("a change that worked tells the other tabs of the logout, and a refusal tells nothing", async () => {
  const bus = tabBus()
  openTabs(bus.open)
  set({ ...SESSION, expiresAt: 5000 })
  const change = (answer: Result<PasswordSet>) =>
    changeOwnPassword(
      "u-1",
      BODY,
      async () => answer,
      async () => undefined,
    )
  await change(refused(422))
  assert.deepEqual(bus.sent, [])
  await change(DONE)
  assert.deepEqual(bus.sent, [{ kind: "logout", ends: 5000 }])
})

test("a change that worked ends the session with the reason logout, and counts the tokens that ended", async () => {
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
  assert.deepEqual(outcome, { kind: "changed", tokensEnded: 2 })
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
  assert.deepEqual(outcome, { kind: "changed", tokensEnded: 2 })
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

function refusal(status: number, type = "/problems/x"): Problem {
  return { type, title: "x", status }
}

test("each answer of the server clears the three fields, and the check of the console does not", () => {
  for (const [tokensEnded, changed] of [
    [0, { key: "yourAccount.changed", values: {} }],
    [1, { key: "yourAccount.changedTokens", values: { count: 1 } }],
    [3, { key: "yourAccount.changedTokens", values: { count: 3 } }],
  ] as const) {
    assert.deepEqual(ownPasswordStep({ kind: "changed", tokensEnded }), {
      clear: true,
      current: null,
      fresh: null,
      toast: { changed },
    })
  }
  const wrong = refusal(401)
  assert.deepEqual(ownPasswordStep({ kind: "refused", problem: wrong, place: "current" }), {
    clear: true,
    current: wrong,
    fresh: null,
    toast: null,
  })
  const weak = refusal(422)
  assert.deepEqual(ownPasswordStep({ kind: "refused", problem: weak, place: "new" }), {
    clear: true,
    current: null,
    fresh: weak,
    toast: null,
  })
  for (const problem of [refusal(429), refusal(503), refusal(0, NETWORK_PROBLEM_TYPE)]) {
    assert.deepEqual(ownPasswordStep({ kind: "refused", problem, place: "toast" }), {
      clear: true,
      current: null,
      fresh: null,
      toast: problem,
    })
  }
  assert.deepEqual(ownPasswordStep(null), { clear: true, current: null, fresh: null, toast: null })
  assert.deepEqual(ownPasswordStep({ kind: "checked" }), { clear: false, current: null, fresh: null, toast: null })
})
