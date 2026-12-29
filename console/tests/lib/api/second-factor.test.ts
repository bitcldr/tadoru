import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { setUnauthorizedHandler } from "../../../lib/api/client.ts"
import { readHealth } from "../../../lib/api/health.ts"
import { askFactor, beginFactor, renewCodes, takeOwnFactor, turnFactorOn } from "../../../lib/api/second-factor.ts"
import { logOut, readOwnRights } from "../../../lib/api/session.ts"
import * as session from "../../../lib/session/store.ts"
import { type Call, headersOf, heldFetch, json, problem, stalledFetch, stubFetch } from "../../helpers.ts"

const CODES = Array.from({ length: 10 }, (_, n) => `k7qd-2m7x-aaaa-bbb${n}`)
const ON = { csrf: "token-2", recovery_codes: CODES, sessions_ended: 1 }
const FIRST = { enrollment: "e1", code: "123456" }

function start(): number {
  session.set({
    identity: { id: "1", user: "ada", role: "admin" },
    csrf: "token-1",
    expiresAt: 99,
    wrongCodesBefore: 4,
  })
  setUnauthorizedHandler(session.clear)
  return session.generation()
}
afterEach(() => {
  setUnauthorizedHandler(null)
  session.clear()
})

test("a new secret takes the proof, and an empty password goes to the server, which refuses it", async () => {
  start()
  const { calls, send } = stubFetch(() => json({ enrollment: "e1", expires_at: 1, link: "l", secret: "s" }))
  await beginFactor("1", { proof: { password: "a password" } }, send)
  await beginFactor("1", {}, send)
  assert.deepEqual(
    calls.map((call) => [
      call.init.method,
      call.url,
      headersOf(call).get("x-csrf-token"),
      JSON.parse(String(call.init.body)),
    ]),
    [
      ["POST", "/api/accounts/1/totp", "token-1", { proof: { password: "a password" } }],
      ["POST", "/api/accounts/1/totp", "token-1", { proof: { password: "" } }],
    ],
  )
})

test("a wrong password and a wrong first code keep the session, and any other 401 ends it", async () => {
  start()
  const refuse = (setting?: string) => stubFetch(() => problem(401, { type: "/problems/x", title: "No", setting })).send
  await beginFactor("1", {}, refuse("proof"))
  await turnFactorOn("1", FIRST, refuse("code"))
  assert.equal(session.state().kind, "active")
  await turnFactorOn("1", FIRST, refuse())
  assert.deepEqual(session.state(), { kind: "none", reason: "expired" })
})

test("the first code renews the forgery token and says that the factor is on, and the rest of the session stays", async () => {
  const before = start()
  const { calls, send } = stubFetch(() => json(ON))
  const answer = await turnFactorOn("1", FIRST, send)
  assert.equal(answer.ok, true)
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), FIRST)
  const held = session.get()
  assert.deepEqual(
    [held?.csrf, held?.recoveryCodesLeft, typeof held?.secondFactorSince, held?.expiresAt, held?.wrongCodesBefore],
    ["token-2", 10, "number", 99, 4],
  )
  assert.notEqual(session.generation(), before)
  assert.equal(JSON.stringify(held).includes(CODES[0] ?? ""), false)
  // The next change carries the new token.
  await beginFactor("1", {}, send)
  assert.equal(headersOf(calls[1]).get("x-csrf-token"), "token-2")
})

const LATE = [
  ["a read with the old cookie", 401, "/problems/unauthenticated"],
  ["a change with the old forgery token", 403, "/problems/forgery-token"],
] as const
for (const [what, status, type] of LATE) {
  test(`${what} that is refused before or after the answer does not end the renewed session`, async () => {
    start()
    const turning = heldFetch()
    const later = heldFetch()
    const on = turnFactorOn("1", FIRST, turning.send)
    const slow = readHealth(undefined, later.send)
    await turning.nextCall()
    await readHealth(undefined, stubFetch(() => problem(status, { type, title: "No" })).send)
    assert.equal(session.state().kind, "active", "before the answer")
    turning.answer(json(ON))
    await on
    later.answer(problem(status, { type, title: "No" }))
    await slow
    assert.equal(session.get()?.csrf, "token-2")
  })
}

test("a refusal of the session during the first code ends it once the code did not renew it", async () => {
  start()
  const turning = heldFetch()
  const on = turnFactorOn("1", FIRST, turning.send)
  await turning.nextCall()
  await readHealth(undefined, stubFetch(() => problem(401, { type: "/problems/unauthenticated", title: "No" })).send)
  assert.equal(session.state().kind, "active")
  turning.answer(problem(403, { type: "/problems/not-yours", title: "No" }))
  await on
  await new Promise(setImmediate)
  assert.deepEqual(session.state(), { kind: "none", reason: "expired" })
})

test("an answer to the first code of an older session does not touch a newer one", async () => {
  start()
  const turning = heldFetch()
  const on = turnFactorOn("1", FIRST, turning.send)
  await turning.nextCall()
  session.set({ identity: { id: "2", user: "bob", role: "viewer" }, csrf: "bob" })
  turning.answer(json(ON))
  await on
  assert.deepEqual(session.get(), { identity: { id: "2", user: "bob", role: "viewer" }, csrf: "bob" })
})

const ADA = { id: "1", user: "ada", role: "admin" }
const ADA_ON = { ...ADA, csrf: "token-2", second_factor_since: 1789137416, recovery_codes_left: 10 }
const NO_SESSION = () => problem(401, { type: "/problems/unauthenticated", title: "No" })
const FORGERY = () => problem(403, { type: "/problems/forgery-token", title: "No" })
const settled = () => new Promise(setImmediate)

// A server that answers by the method and the path, and keeps the calls.
function server(routes: Record<string, (call: Call) => Response | Promise<Response>>) {
  const calls: { route: string; csrf: string | null }[] = []
  const send = (async (input: Request) => {
    const route = `${input.method} ${new URL(input.url).pathname.replace(/.*(session|totp|recovery-codes)$/, "$1")}`
    calls.push({ route, csrf: input.headers.get("x-csrf-token") })
    const answer = routes[route]
    if (answer === undefined) throw new Error(`no answer to ${route}`)
    return answer({ url: input.url, init: { signal: input.signal } })
  }) as unknown as typeof fetch
  return { calls, send }
}
// An answer that waits for the test, or breaks as a lost connection does.
function waiting() {
  let give: (answer: Response) => void = () => undefined
  let lose: () => void = () => undefined
  const answer = new Promise<Response>((done, fail) => {
    give = done
    lose = () => fail(new TypeError("the connection broke"))
  })
  return { answer: () => answer, give: (response: Response) => give(response), lose: () => lose() }
}

for (const when of ["before", "after"]) {
  test(`a lost answer that turned the factor on keeps the session, with an old refusal ${when} the read of it`, async () => {
    const before = start()
    const first = waiting()
    const read = waiting()
    const late = heldFetch()
    const { send } = server({ "PUT totp": first.answer, "GET session": read.answer })
    const on = turnFactorOn("1", FIRST, send)
    const old = readHealth(undefined, late.send)
    await late.nextCall()
    const refuse = async () => {
      late.answer(NO_SESSION())
      await old
      await settled()
    }
    if (when === "before") await refuse()
    first.lose()
    await settled()
    assert.equal(session.state().kind, "active")
    read.give(json(ADA_ON))
    const answer = await on
    if (when === "after") await refuse()
    assert.equal("found" in answer && answer.found, "on")
    assert.equal(session.get()?.csrf, "token-2")
    assert.notEqual(session.generation(), before)
  })
}

test("a first code with no answer ends after its deadline, reads the session, and then lets a held refusal run", async () => {
  start()
  const stalled = stalledFetch()
  const send = ((input: Request) =>
    input.method === "PUT"
      ? stalled.send(input)
      : Promise.reject(new TypeError("no connection"))) as unknown as typeof fetch
  const on = turnFactorOn("1", FIRST, send, 20)
  await stalled.nextCall()
  await readHealth(undefined, stubFetch(NO_SESSION).send)
  assert.equal(session.state().kind, "active")
  const answer = await on
  assert.equal("found" in answer && answer.found, "failed")
  await settled()
  assert.deepEqual(session.state(), { kind: "none", reason: "expired" })
})

test("a request for a secret with no answer ends after its deadline", async () => {
  start()
  const answer = await beginFactor("1", {}, stalledFetch().send, 20)
  assert.equal(!answer.ok && answer.problem.type, "console/network")
})

const WHOLE = { enrollment: "e1", expires_at: 1, link: "l", secret: "s" }
const without = (body: object, key: string) => Object.fromEntries(Object.entries(body).filter(([name]) => name !== key))
test("a good answer with a missing part is a lost answer, and its problem holds no part of the body", async () => {
  for (const body of [{}, null, [], without(WHOLE, "enrollment"), without(WHOLE, "link"), without(WHOLE, "secret")]) {
    start()
    const answer = await beginFactor("1", {}, stubFetch(() => json(body)).send)
    assert.equal(!answer.ok && answer.problem.type, "console/bad-body", JSON.stringify(body))
  }
  const broken = () =>
    new Response(`{"recovery_codes":["${CODES[0]}",`, { headers: { "content-type": "application/json" } })
  const bodies = [{}, null, without(ON, "csrf"), without(ON, "recovery_codes"), { ...ON, recovery_codes: [1] }]
  for (const give of [...bodies.map((body) => () => json(body)), broken]) {
    start()
    const answer = await turnFactorOn("1", FIRST, server({ "PUT totp": give, "GET session": () => json(ADA_ON) }).send)
    assert.equal(!answer.ok && answer.problem.type, "console/bad-body")
    assert.equal("found" in answer && answer.found, "on")
    assert.equal(JSON.stringify(answer).includes("k7qd"), false)
    assert.equal(session.get()?.csrf, "token-2")
  }
})

test("a refusal that says what happened reads no session", async () => {
  for (const [status, type, setting] of [
    [401, "code-wrong", "code"],
    [503, "clock-wrong"],
    [503, "no-seal-key"],
    [409, "enrollment-replaced"],
  ] as const) {
    start()
    const { calls, send } = server({
      "PUT totp": () => problem(status, { type: `/problems/${type}`, title: "No", setting }),
    })
    assert.equal("found" in (await turnFactorOn("1", FIRST, send)), false)
    assert.deepEqual(
      calls.map((call) => call.route),
      ["PUT totp"],
    )
  }
})

test("a question to the server about the factor holds a refusal of the old cookie too", async () => {
  start()
  const read = waiting()
  const asking = askFactor(server({ "GET session": read.answer }).send)
  await readHealth(undefined, stubFetch(NO_SESSION).send)
  assert.equal(session.state().kind, "active")
  read.give(json(ADA_ON))
  assert.equal(await asking, "on")
  await settled()
  assert.equal(session.get()?.csrf, "token-2")
})

test("a logout waits for the first code, and then ends the session of the new cookie", async () => {
  start()
  const first = waiting()
  const { calls, send } = server({
    "PUT totp": first.answer,
    "DELETE session": () => new Response(null, { status: 204 }),
  })
  const on = turnFactorOn("1", FIRST, send)
  const out = logOut(send)
  await settled()
  assert.deepEqual(calls, [{ route: "PUT totp", csrf: "token-1" }])
  first.give(json(ON))
  await on
  assert.equal((await out).ok, true)
  assert.deepEqual(calls.slice(1), [{ route: "DELETE session", csrf: "token-2" }])
  assert.deepEqual(session.state(), { kind: "none", reason: "logout" })
})

test("a logout after a renewal that nobody knows of reads the token of the cookie, and ends that session", async () => {
  start()
  const { calls, send } = server({
    "GET session": () => json(ADA_ON),
    "DELETE session": () => (calls.at(-1)?.csrf === "token-2" ? new Response(null, { status: 204 }) : FORGERY()),
  })
  assert.equal((await logOut(send)).ok, true)
  assert.deepEqual(calls, [
    { route: "DELETE session", csrf: "token-1" },
    { route: "GET session", csrf: null },
    { route: "DELETE session", csrf: "token-2" },
  ])
  assert.deepEqual(session.state(), { kind: "none", reason: "logout" })
})

test("a session that ends while its logout waits still logs the browser out of a newer cookie", async () => {
  start()
  const first = waiting()
  let reads = 0
  const { calls, send } = server({
    "PUT totp": first.answer,
    "GET session": () => {
      reads += 1
      return reads === 1 ? problem(503, { type: "about:blank", title: "Busy" }) : json(ADA_ON)
    },
    "DELETE session": () => new Response(null, { status: 204 }),
  })
  const on = turnFactorOn("1", FIRST, send)
  await readHealth(undefined, stubFetch(NO_SESSION).send)
  const out = logOut(send)
  first.lose()
  await on
  assert.equal((await out).ok, true)
  assert.deepEqual(calls.at(-1), { route: "DELETE session", csrf: "token-2" })
  assert.deepEqual(session.state(), { kind: "none", reason: "logout" })
})

test("a logout that cannot learn whose cookie the browser has did not work, and says so", async () => {
  for (const read of [() => problem(503, { type: "about:blank", title: "Busy" }), () => json(ADA_ON)]) {
    start()
    const answer = await logOut(server({ "DELETE session": FORGERY, "GET session": read }).send)
    assert.equal(!answer.ok && answer.problem.type, "console/logout-unknown")
    assert.equal(session.state().kind, "active")
  }
})

test("a logout ends the session that another read renewed while it ran, and a refused one gives it back", async () => {
  for (const [last, ends] of [
    [() => new Response(null, { status: 204 }), true],
    [() => problem(503, { type: "about:blank", title: "Busy" }), false],
  ] as const) {
    start()
    const mine = waiting()
    const { calls, send } = server({
      "DELETE session": () => (calls.at(-1)?.csrf === "token-2" ? last() : FORGERY()),
      "GET session": mine.answer,
    })
    const out = logOut(send)
    await settled()
    assert.equal(calls.at(-1)?.route, "GET session")
    assert.equal(await readOwnRights(server({ "GET session": () => json(ADA_ON) }).send), "read")
    assert.deepEqual([session.state().kind, session.get()?.csrf], ["leaving", "token-2"])
    mine.give(json(ADA_ON))
    assert.equal((await out).ok, ends)
    if (ends) assert.deepEqual(session.state(), { kind: "none", reason: "logout" })
    else assert.equal(session.state().kind, "active")
  }
})

test("a logout whose session ended first, and that learns nothing, does not ask for another logout", async () => {
  start()
  const first = waiting()
  const busy = () => problem(503, { type: "about:blank", title: "Busy" })
  const { calls, send } = server({ "PUT totp": first.answer, "GET session": busy })
  const on = turnFactorOn("1", FIRST, send)
  await readHealth(undefined, stubFetch(NO_SESSION).send)
  const out = logOut(send)
  first.lose()
  await on
  const answer = await out
  assert.equal(session.get(), null)
  assert.equal(!answer.ok && answer.problem.type, "console/cookie-unknown")
  assert.deepEqual(
    calls.map((call) => call.route),
    ["PUT totp", "GET session", "GET session"],
  )
})

test("a logout leaves the cookie of another account that logged in with another tab", async () => {
  start()
  const { calls, send } = server({
    "DELETE session": FORGERY,
    "GET session": () => json({ id: "2", user: "bob", role: "viewer", csrf: "bob" }),
  })
  assert.equal((await logOut(send)).ok, true)
  assert.equal(calls.length, 2)
  assert.deepEqual(session.state(), { kind: "none", reason: "logout" })
})

const PROOF = { proof: { password: "a password", code: "123456" } }
// The session of an account whose factor is on.
function startOn(): number {
  const generation = start()
  const held = session.get()
  assert.ok(held)
  session.refresh(generation, { ...held, secondFactorSince: 1789137416, recoveryCodesLeft: 2 })
  return generation
}
const factorOf = () => [session.get()?.secondFactorSince, session.get()?.recoveryCodesLeft]

test("new recovery codes change the count alone, and the session goes on under its generation", async () => {
  const before = startOn()
  const { calls, send } = server({ "POST recovery-codes": () => json({ recovery_codes: CODES }) })
  const answer = await renewCodes("1", PROOF, send)
  assert.deepEqual(answer.ok && answer.data.recovery_codes, CODES)
  assert.deepEqual(calls, [{ route: "POST recovery-codes", csrf: "token-1" }])
  assert.deepEqual(factorOf(), [1789137416, 10])
  assert.deepEqual([session.generation(), session.get()?.csrf, session.get()?.expiresAt], [before, "token-1", 99])
  assert.equal(JSON.stringify(session.get()).includes(CODES[0] ?? ""), false)
})

test("new recovery codes with no answer end after the deadline, and a bad body holds no part of itself", async () => {
  startOn()
  const late = await renewCodes("1", PROOF, stalledFetch().send, 20)
  assert.equal(!late.ok && late.problem.type, "console/network")
  for (const body of [{}, null, { recovery_codes: [] }, { recovery_codes: [1, CODES[0]] }]) {
    const answer = await renewCodes("1", PROOF, stubFetch(() => json(body)).send)
    assert.equal(!answer.ok && answer.problem.type, "console/bad-body")
    assert.equal(JSON.stringify(answer).includes("k7qd"), false)
  }
  assert.deepEqual(factorOf(), [1789137416, 2])
})

test("Turn off takes both facts of the factor out of the session, and nothing else", async () => {
  const before = startOn()
  const { calls, send } = server({ "DELETE totp": () => json({ sessions_ended: 1 }) })
  assert.equal((await takeOwnFactor("1", PROOF, send)).ok, true)
  assert.deepEqual(calls, [{ route: "DELETE totp", csrf: "token-1" }])
  assert.deepEqual(factorOf(), [undefined, undefined])
  assert.deepEqual([session.generation(), session.get()?.csrf, session.get()?.wrongCodesBefore], [before, "token-1", 4])
})

test("Turn off reads the session only where the answer leaves the end open", async () => {
  for (const [status, type, found] of [
    [503, "still-writing", "off"],
    [500, "store-failed", null],
    [503, "too-busy", null],
    [502, "about:blank", "off"],
    [401, "code-wrong", null],
    [503, "clock-wrong", null],
    [503, "no-seal-key", null],
    [409, "factor-off", null],
  ] as const) {
    startOn()
    const { calls, send } = server({
      "DELETE totp": () =>
        problem(status, { type: type === "about:blank" ? type : `/problems/${type}`, title: "No", setting: "proof" }),
      "GET session": () => json({ ...ADA, csrf: "token-1" }),
    })
    const answer = await takeOwnFactor("1", PROOF, send)
    assert.equal("found" in answer ? answer.found : null, found, type)
    assert.equal(calls.length, found === null ? 1 : 2, type)
    assert.equal(session.state().kind, "active")
    const isOff = found === "off" || type === "factor-off"
    assert.equal(session.get()?.secondFactorSince, isOff ? undefined : 1789137416, type)
  }
})

test("a refusal that says that no factor is on takes both facts out of the session", async () => {
  for (const run of [renewCodes, takeOwnFactor]) {
    const before = startOn()
    const refused = () => problem(409, { type: "/problems/factor-off", title: "No" })
    await run("1", PROOF, stubFetch(refused).send)
    assert.deepEqual(factorOf(), [undefined, undefined])
    assert.deepEqual([session.generation(), session.get()?.csrf], [before, "token-1"])
  }
})

test("a lost answer to Turn off does not read the session of the next account", async () => {
  startOn()
  const late = waiting()
  const { calls, send } = server({ "DELETE totp": late.answer })
  const running = takeOwnFactor("1", PROOF, send)
  await settled()
  session.set({ identity: { id: "2", user: "bob", role: "viewer" }, csrf: "bob" })
  late.lose()
  const answer = await running
  assert.equal("found" in answer && answer.found, "failed")
  assert.equal(calls.length, 1)
})

test("a late answer to new codes or to Turn off of an older session does not touch a newer one", async () => {
  for (const [route, body, run] of [
    ["POST recovery-codes", { recovery_codes: CODES }, renewCodes],
    ["DELETE totp", { sessions_ended: 0 }, takeOwnFactor],
  ] as const) {
    startOn()
    const late = waiting()
    const running = run("1", PROOF, server({ [route]: late.answer }).send)
    await settled()
    const bob: session.Session = {
      identity: { id: "2", user: "bob", role: "viewer" },
      csrf: "bob",
      secondFactorSince: 5,
      recoveryCodesLeft: 1,
    }
    session.set(bob)
    late.give(json(body))
    await running
    assert.deepEqual(session.get(), bob)
  }
})
