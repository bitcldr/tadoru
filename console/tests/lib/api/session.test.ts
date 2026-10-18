import assert from "node:assert/strict"
import { readdirSync, readFileSync } from "node:fs"
import { join, relative } from "node:path"
import { afterEach, test } from "node:test"

import { logIn, logOut, setUp } from "../../../lib/api/session.ts"
import * as session from "../../../lib/session/store.ts"

type Call = { url: string; init: RequestInit }

// A stub of fetch that keeps each call and gives back one answer.
function stubFetch(answer: () => Response) {
  const calls: Call[] = []
  const send = async (input: RequestInfo | URL, init: RequestInit = {}) => {
    calls.push({ url: String(input), init })
    return answer()
  }
  return { calls, send: send as typeof fetch }
}

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } })
}

function problem(status: number, title: string, detail: string) {
  return new Response(JSON.stringify({ type: "about:blank", title, status, detail }), {
    status,
    headers: { "content-type": "application/problem+json" },
  })
}

function bodyOf(call: Call | undefined): unknown {
  assert.ok(call, "fetch was not called")
  return JSON.parse(String(call.init.body))
}

const ADMIN = { id: "b470dfe3a6d01b92", user: "alice", role: "admin" as const }

afterEach(() => {
  session.clear()
})

test("logIn sends POST /api/session with the user and the password", async () => {
  const { calls, send } = stubFetch(() => json({ ...ADMIN, csrf: "token-1" }))
  await logIn({ user: "alice", password: "a long enough passphrase" }, send)
  assert.equal(calls[0]?.url, "/api/session")
  assert.equal(calls[0]?.init.method, "POST")
  assert.deepEqual(bodyOf(calls[0]), { user: "alice", password: "a long enough passphrase" })
})

test("logIn fills the store with the identity and the token of the answer", async () => {
  const { send } = stubFetch(() => json({ ...ADMIN, csrf: "token-1" }))
  const result = await logIn({ user: "alice", password: "a long enough passphrase" }, send)
  assert.deepEqual(result, { ok: true, data: ADMIN, etag: undefined })
  assert.deepEqual(session.get(), { identity: ADMIN, csrf: "token-1" })
})

test("logIn answers the problem of the server and leaves the store empty", async () => {
  const { send } = stubFetch(() => problem(401, "Not a login", "those are not credentials this server knows"))
  const result = await logIn({ user: "alice", password: "wrong password!" }, send)
  assert.equal(result.ok, false)
  if (!result.ok) {
    assert.equal(result.problem.status, 401)
    assert.equal(result.problem.title, "Not a login")
  }
  assert.equal(session.get(), null)
})

test("logIn refuses a role that the console does not know", async () => {
  const { send } = stubFetch(() => json({ ...ADMIN, role: "owner", csrf: "token-1" }))
  const result = await logIn({ user: "alice", password: "a long enough passphrase" }, send)
  assert.equal(result.ok, false)
  if (!result.ok) assert.match(result.problem.detail ?? "", /owner/)
  assert.equal(session.get(), null)
})

test("setUp sends POST /api/setup with the token, the user and the password", async () => {
  const { calls, send } = stubFetch(() => json(ADMIN))
  await setUp({ token: "aa11.bb22", user: "alice", password: "a long enough passphrase" }, send)
  assert.equal(calls[0]?.url, "/api/setup")
  assert.equal(calls[0]?.init.method, "POST")
  assert.deepEqual(bodyOf(calls[0]), { token: "aa11.bb22", user: "alice", password: "a long enough passphrase" })
})

// The server answers setup with the identity only: no cookie and no forgery
// token. So the store stays empty, and the setup page opens the login page.
test("setUp answers the identity and leaves the store empty", async () => {
  const { send } = stubFetch(() => json(ADMIN))
  const result = await setUp({ token: "aa11.bb22", user: "alice", password: "a long enough passphrase" }, send)
  assert.deepEqual(result, { ok: true, data: ADMIN, etag: undefined })
  assert.equal(session.get(), null)
})

test("setUp answers the problem of the server", async () => {
  const { send } = stubFetch(() => problem(409, "That name is taken", "an account with that name already exists"))
  const result = await setUp({ token: "aa11.bb22", user: "alice", password: "a long enough passphrase" }, send)
  assert.equal(result.ok, false)
  if (!result.ok) {
    assert.equal(result.problem.status, 409)
    assert.equal(result.problem.detail, "an account with that name already exists")
  }
})

test("logOut sends DELETE /api/session with the token, and clears the store", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { calls, send } = stubFetch(() => new Response(null, { status: 204 }))
  const result = await logOut(send)
  assert.equal(result.ok, true)
  assert.equal(calls[0]?.url, "/api/session")
  assert.equal(calls[0]?.init.method, "DELETE")
  assert.equal(new Headers(calls[0]?.init.headers).get("x-csrf-token"), "token-1")
  assert.equal(session.get(), null)
})

test("logOut answers the problem of the server on a refusal, and keeps the store", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { send } = stubFetch(() => problem(403, "Forgery token", "the session's forgery token is missing or wrong"))
  const result = await logOut(send)
  assert.equal(result.ok, false)
  if (!result.ok) {
    assert.equal(result.problem.status, 403)
    assert.equal(result.problem.title, "Forgery token")
  }
  assert.deepEqual(session.get(), { identity: ADMIN, csrf: "token-1" })
})

const LIB = join(import.meta.dirname, "..", "..", "..", "lib")

function sourceFiles(folder: string): string[] {
  return readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const path = join(folder, entry.name)
    if (entry.isDirectory()) return sourceFiles(path)
    return /\.(ts|tsx|mts|js|mjs)$/.test(entry.name) ? [path] : []
  })
}

// ADR-003: the session lives in memory only. The words may stand in a
// comment, so the check looks for code that reads them as names.
test("no code in lib/ uses localStorage, sessionStorage or indexedDB", () => {
  const files = sourceFiles(LIB).filter((path) => !path.endsWith(".d.ts"))
  assert.ok(files.length > 0, "the scan found no source files")
  const users = files.filter((path) => {
    const code = readFileSync(path, "utf8")
      .split("\n")
      .filter((line) => !line.trim().startsWith("//"))
      .join("\n")
    return /\b(localStorage|sessionStorage|indexedDB)\b/.test(code)
  })
  assert.deepEqual(
    users.map((path) => relative(LIB, path)),
    [],
  )
})
