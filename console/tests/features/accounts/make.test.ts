import assert from "node:assert/strict"
import { test } from "node:test"

import type { AccountRow, NewAccount, NewPassword } from "../../../lib/api/accounts.ts"
import type { Result } from "../../../lib/api/client.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import { makeAccount } from "../../../features/accounts/make.ts"

const ROW: AccountRow = {
  id: "7de6046c6554b95c",
  name: "bob",
  role: "operator",
  can_log_in: false,
  created_at: 1,
  updated_at: 1,
}

const TAKEN: Problem = { type: "/problems/refused", title: "Refused", status: 409, detail: "the name bob is taken" }
const WEAK: Problem = { type: "/problems/weak-password", title: "Weak password", status: 422 }

function made(): Result<AccountRow> {
  return { ok: true, data: ROW, etag: undefined }
}

test("makeAccount makes the account, then sets its password with no current password", async () => {
  const sent: { account?: NewAccount; id?: string; password?: NewPassword } = {}
  const outcome = await makeAccount(
    { name: "bob", role: "operator" },
    "a long password",
    async (account) => {
      sent.account = account
      return made()
    },
    async (id, password) => {
      sent.id = id
      sent.password = password
      return { ok: true, data: undefined, etag: undefined }
    },
  )
  assert.deepEqual(outcome, { kind: "made", account: ROW })
  assert.deepEqual(sent, {
    account: { name: "bob", role: "operator" },
    id: ROW.id,
    password: { password: "a long password" },
  })
})

test("makeAccount sets no password when the server refuses the account", async () => {
  let setCalls = 0
  const outcome = await makeAccount(
    { name: "bob", role: "operator" },
    "a long password",
    async () => ({ ok: false, problem: TAKEN }),
    async () => {
      setCalls += 1
      return { ok: true, data: undefined, etag: undefined }
    },
  )
  assert.deepEqual(outcome, { kind: "refused", problem: TAKEN })
  assert.equal(setCalls, 0)
})

test("makeAccount says that the account exists with no password when the password fails", async () => {
  const outcome = await makeAccount(
    { name: "bob", role: "operator" },
    "a long password",
    async () => made(),
    async () => ({ ok: false, problem: WEAK }),
  )
  assert.deepEqual(outcome, { kind: "noPassword", account: ROW, problem: WEAK })
})
