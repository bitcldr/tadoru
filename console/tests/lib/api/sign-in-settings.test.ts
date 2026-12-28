// The read of the settings of the login at a provider: the request, the shape of the answer, and what a refusal
// does to the answer before it.
import assert from "node:assert/strict"
import { test } from "node:test"

import { QueryClient } from "@tanstack/query-core"

import { keys } from "../../../lib/api/keys.ts"
import { readSignInSettings, signInSettingsQuery } from "../../../lib/api/sign-in-settings.ts"
import { SIGN_IN } from "../../fixtures/sign-in.ts"
import { json, problem, stubFetch } from "../../helpers.ts"

test("the read is one GET of the settings of the sign-in", async () => {
  const net = stubFetch(() => json(SIGN_IN))
  assert.deepEqual(await readSignInSettings(undefined, net.send).then((result) => result.ok && result.data), SIGN_IN)
  assert.deepEqual(
    net.calls.map((call) => [call.init.method, new URL(call.url, "http://x").pathname]),
    [["GET", "/api/sign-in-settings"]],
  )
})

test("an answer with a part that is missing or of another type is a bad body, and its problem repeats nothing", async () => {
  const noCallback = { ...SIGN_IN, callback: undefined }
  const noSecret = { ...SIGN_IN, client_secret: undefined }
  for (const answer of [
    {},
    [],
    null,
    noCallback,
    noSecret,
    { ...SIGN_IN, settings: {} },
    { ...SIGN_IN, callback: 1 },
  ]) {
    const result = await readSignInSettings(undefined, stubFetch(() => json(answer)).send)
    assert.equal(result.ok, false, JSON.stringify(answer))
    if (result.ok) continue
    assert.equal(result.problem.type, "console/bad-body")
    assert.equal(JSON.stringify(result.problem).includes("id.example.net"), false)
  }
  const none = await readSignInSettings(undefined, stubFetch(() => json({ ...SIGN_IN, callback: null })).send)
  assert.equal(none.ok, true, "a server with no address of the console gives null")
})

test("a 403 takes the older settings out of the cache, and another failure keeps them", async () => {
  for (const [status, kept] of [
    [403, false],
    [503, true],
  ] as const) {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    client.setQueryData(keys.signInSettings, SIGN_IN)
    const net = stubFetch(() => problem(status, { type: "about:blank", title: "No" }))
    await client.fetchQuery({ ...signInSettingsQuery(net.send), staleTime: 0 }).catch(() => undefined)
    assert.equal(client.getQueryData(keys.signInSettings) !== undefined, kept, String(status))
    client.clear()
  }
})
