// A change whose variables hold a secret leaves the cache as it settles, and the observer of the
// page forgets its variables after the answer.
import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { MutationObserver } from "@tanstack/query-core"

import { makeQueryClient } from "../../../lib/api/query-client.ts"
import { runSecret, secretChange } from "../../../lib/api/secret-change.ts"
import { logInChange } from "../../../lib/api/session.ts"
import * as session from "../../../lib/session/store.ts"
import { problem, stubFetch } from "../../helpers.ts"

afterEach(() => {
  session.clear()
})

const LOGIN = { user: "alice", password: "a long enough passphrase" }

// A refused login keeps the page open, so its observer would hold the password until the next
// submit. runSecret resets it after the answer.
test("the observer of a refused login holds no password after the answer", async () => {
  const client = makeQueryClient()
  const { send } = stubFetch(() => problem(401, { type: "/problems/unauthorized", title: "Wrong password" }))
  const login = new MutationObserver(client, logInChange(send))
  const answer = await runSecret(
    (variables: typeof LOGIN) => login.mutate(variables),
    () => login.reset(),
    LOGIN,
  )
  assert.equal(answer.ok, false)
  assert.equal(login.getCurrentResult().variables, undefined)
  assert.equal(client.getMutationCache().getAll().length, 0)
})

test("without the reset, the observer still holds the password", async () => {
  const client = makeQueryClient()
  const { send } = stubFetch(() => problem(401, { type: "/problems/unauthorized", title: "Wrong password" }))
  const login = new MutationObserver(client, logInChange(send))
  await login.mutate(LOGIN)
  assert.deepEqual(login.getCurrentResult().variables, LOGIN)
})

test("a secret change takes variables that are an object of their own", () => {
  // @ts-expect-error: a string can be the same value in two changes, so it cannot be told apart.
  secretChange({ mutationFn: (name: string) => Promise.resolve(name) })
  assert.equal(secretChange({ mutationFn: (input: { name: string }) => Promise.resolve(input) }).gcTime, 0)
})
