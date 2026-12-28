import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import {
  addMember,
  changeGroup,
  createGroup,
  deleteGroup,
  readAccountGroups,
  removeMember,
  setGroupRights,
} from "../../../lib/api/account-groups.ts"
import { setUnauthorizedHandler } from "../../../lib/api/client.ts"
import * as session from "../../../lib/session/store.ts"
import { followsSignal, headersOf, heldFetch, json, problem, stubFetch } from "../../helpers.ts"

afterEach(() => {
  setUnauthorizedHandler(null)
  session.clear()
})

const GROUP = {
  id: "g1",
  name: "dns-team",
  role: "limited" as const,
  members: [],
  rights: { sections: [], zones: [] },
  tag: '"t1"',
  created_at: 1,
  updated_at: 1,
}
const PROOF = { password: "the password of ada" }

test("readAccountGroups sends GET /api/account-groups with its signal, and gives the problem of the server", async () => {
  const { calls, send } = stubFetch(() => json([GROUP]))
  assert.deepEqual(await readAccountGroups(undefined, send), { ok: true, data: [GROUP], etag: undefined })
  assert.deepEqual(
    calls.map((call) => `${call.init.method} ${call.url}`),
    ["GET /api/account-groups"],
  )
  const held = heldFetch()
  const controller = new AbortController()
  void readAccountGroups(controller.signal, held.send)
  assert.ok(followsSignal(await held.nextCall(), controller))
  const refused = await readAccountGroups(
    undefined,
    stubFetch(() => problem(500, { type: "about:blank", title: "The group g1 does not read" })).send,
  )
  assert.equal(!refused.ok && refused.problem.title, "The group g1 does not read")
})

test("the changes of a group send their method, their path with the id encoded, their body and the forgery token", async () => {
  session.set({ identity: { id: "1", user: "ada", role: "admin" }, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(GROUP))
  const removed = stubFetch(() => new Response(null, { status: 204 }))
  assert.ok((await createGroup({ name: "dns-team", role: "admin", proof: PROOF }, send)).ok)
  assert.ok((await changeGroup("a/b", { name: "names" }, send)).ok)
  assert.ok((await deleteGroup("a/b", removed.send)).ok)
  assert.ok((await addMember("a/b", "c/d", { proof: PROOF }, removed.send)).ok)
  assert.ok((await removeMember("a/b", "c/d", removed.send)).ok)
  assert.deepEqual(JSON.parse(String(removed.calls[1]?.init.body)), { proof: PROOF })
  const all = [...calls, ...removed.calls]
  assert.deepEqual(
    all.map((call) => `${call.init.method} ${call.url}`),
    [
      "POST /api/account-groups",
      "PATCH /api/account-groups/a%2Fb",
      "DELETE /api/account-groups/a%2Fb",
      "PUT /api/account-groups/a%2Fb/members/c%2Fd",
      "DELETE /api/account-groups/a%2Fb/members/c%2Fd",
    ],
  )
  assert.deepEqual(
    calls.map((call) => JSON.parse(String(call.init.body))),
    [{ name: "dns-team", role: "admin", proof: PROOF }, { name: "names" }],
  )
  for (const call of all) assert.equal(headersOf(call).get("x-csrf-token"), "token-1")
})

test("a 401 that names the proof keeps the session, and another 401 ends it", async () => {
  let ended = 0
  setUnauthorizedHandler(() => (ended += 1))
  const wrong = stubFetch(() => problem(401, { type: "/problems/unauthenticated", title: "Wrong", setting: "proof" }))
  await createGroup({ name: "a", role: "admin", proof: PROOF }, wrong.send)
  await changeGroup("g1", { role: "admin", proof: PROOF }, wrong.send)
  await addMember("g1", "2", { proof: PROOF }, wrong.send)
  assert.equal(ended, 0)
  const over = stubFetch(() => problem(401, { type: "/problems/unauthenticated", title: "No session" }))
  await createGroup({ name: "a", role: "viewer" }, over.send)
  await deleteGroup("g1", over.send)
  assert.equal(ended, 2)
})

test("setGroupRights sends the whole set, with the tag of the read exactly as it came", async () => {
  const rights = {
    sections: [{ section: "blocking" as const, level: "modify" as const }],
    zones: [{ zone: "home.lan.", level: "view" as const }],
  }
  const { calls, send } = stubFetch(() => json({ rights, tag: '"t2"' }))
  const answer = await setGroupRights("a/b", rights, 'W/"t 1"', send)
  assert.equal(answer.ok && answer.data.tag, '"t2"')
  const [call] = calls
  assert.equal(`${call?.init.method} ${call?.url}`, "PUT /api/account-groups/a%2Fb/rights")
  assert.equal(call && headersOf(call).get("if-match"), 'W/"t 1"')
  assert.deepEqual(JSON.parse(String(call?.init.body)), rights)
  const stale = () => problem(409, { type: "/problems/stale-rights", title: "The rights changed" })
  const refused = await setGroupRights("g1", rights, '"t1"', stubFetch(stale).send)
  assert.equal(!refused.ok && refused.problem.type, "/problems/stale-rights")
})
