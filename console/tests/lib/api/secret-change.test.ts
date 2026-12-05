// A change whose variables hold a secret leaves the cache as it settles, and the observer of the
// page forgets its variables after the answer.
import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { MutationObserver } from "@tanstack/query-core"

import { type AddVariables, tsigKeyAdd } from "../../../features/shared-keys/reads.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import { runSecret, secretChange } from "../../../lib/api/secret-change.ts"
import { logInChange } from "../../../lib/api/session.ts"
import * as session from "../../../lib/session/store.ts"
import { json, problem, stubFetch } from "../../helpers.ts"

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

// The add of a shared key: its variables can hold the secret of a peer. It does not stay in the
// cache or in the observer after runSecret. reads.test.ts holds a secret that the server made.
test("the add of a shared key leaves no secret of a peer in the cache or in its observer", async () => {
  const answer = {
    name: "xfr.example.com",
    algorithm: "hmac-sha256",
    secret_octets: 20,
    made: false,
    created_at: 1_796_032_800,
    durable: true,
  }
  const { send } = stubFetch(() => json(answer, 201))
  const client = makeQueryClient()
  const add = new MutationObserver(client, tsigKeyAdd(send))
  const body = { name: "xfr.example.com", algorithm: "hmac-sha256" as const, secret_text: "the secret of a peer" }
  const step = await runSecret(
    (variables: AddVariables) => add.mutate(variables),
    () => add.reset(),
    {
      body,
      context: { earlier: false, lost: false },
    },
  )
  assert.equal(step.kind, "close")
  assert.equal(client.getMutationCache().getAll().length, 0)
  assert.equal(add.getCurrentResult().variables, undefined)
  assert.equal(add.getCurrentResult().data, undefined)
})
