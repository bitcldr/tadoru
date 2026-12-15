// The rules of the Shared keys page: each row of the tables of answers of an add, of a lost answer
// and of a remove, and the words of the table.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { Result } from "../../../lib/api/client.ts"
import { BAD_BODY_PROBLEM_TYPE, consoleProblem, NETWORK_PROBLEM_TYPE, type Problem } from "../../../lib/api/problem.ts"
import type { AddedTsigKey, TsigFault, TsigKey, TsigKeys } from "../../../lib/api/tsig-keys.ts"
import {
  type AddContext,
  addedAt,
  addStep,
  beforeOf,
  faultGroup,
  faultLines,
  keyBody,
  keyClause,
  type KeyForm,
  lostStep,
  missingOf,
  removeNotice,
  removeStep,
  sameKeyName,
  secretLine,
  secretOctets,
  type SentKey,
  sentOf,
  lineHref,
  useLines,
} from "../../../features/shared-keys/view.ts"
import { withZone } from "../../helpers.ts"

const ADDED: AddedTsigKey = {
  name: "xfr.example.com",
  algorithm: "hmac-sha256",
  secret_octets: 32,
  made: true,
  created_at: 1_796_032_800,
  durable: true,
  secret_base64: "c2VjcmV0IG9mIHRoZSBzZXJ2ZXIsIDMyIGJ5dGVzIGxvbmc=",
}
const KEY: TsigKey = {
  name: "xfr.example.com",
  algorithm: "hmac-sha256",
  secret_octets: 32,
  made: true,
  created_at: 1_796_032_800,
  used_by: [],
}
const MADE: SentKey = { name: "Xfr.Example.com.", algorithm: "hmac-sha256", secret: "made", octets: null }
const GIVEN: SentKey = { name: "xfr.example.com", algorithm: "hmac-sha1", secret: "base64", octets: 20 }
const GIVEN_KEY: TsigKey = { ...KEY, algorithm: "hmac-sha1", made: false, secret_octets: 20 }
const FIRST: AddContext = { earlier: false, tries: 0, lost: false }

const ok = <T>(data: T): Result<T> => ({ ok: true, data, etag: undefined })
const refused = (status: number, word: string, more: Partial<Problem> = {}): Result<never> => ({
  ok: false,
  problem: { type: `/problems/${word}`, title: word, status, ...more },
})
const blank = (status: number): Result<never> => ({ ok: false, problem: { type: "about:blank", title: "", status } })
const list = (keys: TsigKey[], fault: TsigFault | null = null): Result<TsigKeys> => ok({ keys, fault })

test("a 201 with a made secret gives the view of the secret, and the list reads again", () => {
  assert.deepEqual(addStep(ok(ADDED), FIRST), { kind: "secret", added: ADDED, reads: true })
})

test("a 201 with no secret closes with a toast, and a warning where it is not durable", () => {
  const given = { ...ADDED, secret_base64: undefined, made: false }
  assert.deepEqual(addStep(ok(given), FIRST), {
    kind: "close",
    notice: { kind: "done", phrase: { key: "sharedKeys.addedToast", values: { name: "xfr.example.com" } } },
    reads: true,
  })
  assert.deepEqual(addStep(ok({ ...given, durable: false }), FIRST), {
    kind: "close",
    notice: {
      kind: "warning",
      phrase: { key: "sharedKeys.addedNotDurable", values: { name: "xfr.example.com" } },
      description: { key: "sharedKeys.notDurable", values: {} },
    },
    reads: true,
  })
})

test("a 409 tsig-key-exists shows under the name on the first send, and is lost after an earlier one", () => {
  const exists = refused(409, "tsig-key-exists", { setting: "name" })
  const first = addStep(exists, FIRST)
  assert.equal(first.kind, "field")
  assert.equal(first.kind === "field" && first.field, "name")
  assert.equal(first.reads, false)
  assert.deepEqual(addStep(exists, { ...FIRST, earlier: true }), { kind: "lost", reads: true })
  assert.deepEqual(addStep(exists, { ...FIRST, lost: true }), { kind: "lost", reads: true })
})

test("a 422 with a setting shows under its field, and the two secret members under the secret", () => {
  const cases: [string, string, string][] = [
    ["tsig-key-name", "name", "name"],
    ["tsig-algorithm", "algorithm", "algorithm"],
    ["tsig-secret", "secret_base64", "secret"],
    ["tsig-secret", "secret_text", "secret"],
  ]
  for (const [word, setting, field] of cases) {
    const step = addStep(refused(422, word, { setting }), FIRST)
    assert.equal(step.kind, "field", setting)
    assert.equal(step.kind === "field" && step.field, field, setting)
    assert.equal(step.reads, false)
  }
})

test("the first 429 busy waits and sends once more, and a second shows at the top", () => {
  const busy = refused(429, "busy")
  assert.deepEqual(addStep(busy, FIRST), { kind: "wait", reads: false })
  assert.deepEqual(addStep(busy, { ...FIRST, tries: 1 }), {
    kind: "top",
    problem: busy.ok ? null : busy.problem,
    phrase: null,
    retry: false,
    reads: false,
  })
  assert.deepEqual(addStep(busy, { ...FIRST, lost: true }), { kind: "wait", reads: false })
  assert.deepEqual(addStep(busy, { earlier: true, tries: 1, lost: true }), { kind: "runs", reads: false })
})

test("a 429 of the guard shows at the top with no second send", () => {
  const step = addStep(refused(429, "too-many-attempts"), FIRST)
  assert.equal(step.kind, "top")
})

test("the 503 answers of the server that are sure show at the top", () => {
  assert.deepEqual(addStep(refused(503, "tsig-keys-unwritten"), FIRST), {
    kind: "top",
    problem: null,
    phrase: { key: "sharedKeys.unwritten", values: {} },
    retry: true,
    reads: false,
  })
  const unreadable = addStep(refused(503, "tsig-keys-unreadable"), FIRST)
  assert.equal(
    unreadable.kind === "top" && !unreadable.retry && unreadable.problem?.type,
    "/problems/tsig-keys-unreadable",
  )
  assert.equal(unreadable.reads, true)
  for (const word of ["unavailable", "busy"]) {
    const step = addStep(refused(503, word), FIRST)
    assert.equal(step.kind === "top" && step.retry && step.problem?.type, `/problems/${word}`, word)
    assert.equal(step.reads, false)
  }
})

test("any other 4xx of the server shows its words at the top", () => {
  const cases: [number, string, Partial<Problem>][] = [
    [400, "unreadable-body", {}],
    [403, "forbidden", {}],
    [408, "body-too-slow", {}],
    [413, "body-too-large", {}],
    [415, "wrong-content-type", {}],
    [422, "tsig-keys-full", {}],
    // A secret that the server makes is too short for its algorithm: no member caused it.
    [422, "tsig-secret", {}],
  ]
  for (const [status, word, more] of cases) {
    const step = addStep(refused(status, word, more), FIRST)
    assert.equal(step.kind === "top" && !step.retry && step.problem?.type, `/problems/${word}`, word)
    assert.equal(step.reads, false, word)
  }
})

test("every answer that is not sure gives the view of a lost answer, and the list reads again", () => {
  const cases: Result<AddedTsigKey>[] = [
    refused(503, "tsig-keys-uncertain"),
    refused(503, "accounts-busy"),
    refused(500, "internal"),
    blank(502),
    blank(504),
    // A 503 whose body is not a problem, such as a page of a proxy.
    blank(503),
    blank(409),
    blank(422),
    { ok: false, problem: consoleProblem(NETWORK_PROBLEM_TYPE, "no answer") },
    { ok: false, problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, "the answer of an add needs a name") },
  ]
  for (const result of cases) {
    assert.deepEqual(addStep(result, FIRST), { kind: "lost", reads: true }, JSON.stringify(result))
  }
})

test("a read that fails, or gives a fault but unsettled, cannot tell", () => {
  assert.deepEqual(lostStep(MADE, [], { ok: false, problem: consoleProblem(NETWORK_PROBLEM_TYPE, "x") }), {
    kind: "unknown",
  })
  assert.deepEqual(lostStep(MADE, [], list([], "wrong_mode")), { kind: "unknown" })
  assert.deepEqual(lostStep(MADE, [], list([], "unsettled")), { kind: "unsettled" })
})

test("a read that does not hold the name says so", () => {
  assert.deepEqual(lostStep(MADE, [], list([{ ...KEY, name: "other.example" }])), { kind: "not" })
})

test("a name with a backslash matches no name, so the read cannot tell", () => {
  const sent = { ...MADE, name: "a\\032b.example" }
  assert.deepEqual(lostStep(sent, [], list([{ ...KEY, name: "a\\032b.example" }])), { kind: "unknown" })
})

test("a key that was there before, or that can have been, gets no Remove key", () => {
  assert.deepEqual(lostStep(MADE, ["xfr.example.com"], list([KEY])), { kind: "before", key: KEY })
  assert.deepEqual(lostStep(MADE, null, list([KEY])), { kind: "unsure", key: KEY })
})

test("a new key that differs from the one sent is another change", () => {
  for (const key of [
    { ...KEY, algorithm: "hmac-sha512" as const },
    { ...KEY, made: false },
    { ...GIVEN_KEY, secret_octets: 32 },
  ]) {
    const sent = key.made === false && key.secret_octets === 32 ? GIVEN : MADE
    assert.deepEqual(lostStep(sent, [], list([key])), { kind: "other", key }, JSON.stringify(key))
  }
})

test("a new key that matches gives Remove key for a made secret, and closes for a given one", () => {
  assert.deepEqual(lostStep(MADE, [], list([KEY])), { kind: "made", key: KEY })
  assert.deepEqual(lostStep(GIVEN, ["other.example"], list([GIVEN_KEY])), {
    kind: "given",
    key: GIVEN_KEY,
    notice: { kind: "done", phrase: { key: "sharedKeys.lostGiven", values: { name: "xfr.example.com" } } },
  })
  // The console did not count the length of the given secret, so any length matches.
  assert.equal(lostStep({ ...GIVEN, octets: null }, [], list([{ ...GIVEN_KEY, secret_octets: 64 }])).kind, "given")
})

test("after unsettled, Try again gets a 409 or a 201, and each goes through the steps", () => {
  assert.equal(lostStep(MADE, [], list([], "unsettled")).kind, "unsettled")
  const again: AddContext = { earlier: true, tries: 0, lost: true }
  assert.deepEqual(addStep(refused(409, "tsig-key-exists", { setting: "name" }), again), { kind: "lost", reads: true })
  assert.deepEqual(addStep(ok(ADDED), again), { kind: "secret", added: ADDED, reads: true })
  // A sure refusal goes back to the form.
  assert.equal(addStep(refused(422, "tsig-key-name", { setting: "name" }), again).kind, "field")
})

test("each answer of a remove gives its step, and the list reads again but after a 400 and a 403", () => {
  assert.deepEqual(removeStep(ok({ name: "x", removed: true }), 0), { kind: "removed", reads: true })
  assert.deepEqual(removeStep(refused(404, "tsig-key-unknown"), 0), { kind: "gone", reads: true })
  const uses = [{ zone: "home-arpa", setting: "transfer.allow[0].key" }]
  assert.deepEqual(removeStep(refused(409, "tsig-key-in-use", { used_by: uses }), 0), {
    kind: "inUse",
    uses,
    reads: true,
  })
  assert.deepEqual(removeStep(refused(429, "busy"), 0), { kind: "wait", reads: false })
  assert.equal(removeStep(refused(429, "busy"), 1).kind, "busy")
  assert.deepEqual(removeStep(refused(503, "tsig-keys-unwritten"), 0), { kind: "unwritten", reads: true })
  for (const word of ["unavailable", "busy", "tsig-keys-unreadable"]) {
    assert.equal(removeStep(refused(503, word), 0).kind, "refused", word)
  }
  for (const [status, word] of [
    [400, "unreadable-body"],
    [403, "forbidden"],
    [413, "body-too-large"],
  ] as const) {
    const step = removeStep(refused(status, word), 0)
    assert.equal(step.kind, "refused", word)
    assert.equal(step.reads, status !== 400 && status !== 403, word)
  }
  for (const result of [refused(503, "tsig-keys-uncertain"), refused(500, "internal"), blank(502), blank(404)]) {
    assert.deepEqual(removeStep(result, 0), { kind: "uncertain", reads: true }, JSON.stringify(result))
  }
  assert.deepEqual(removeStep({ ok: false, problem: consoleProblem(NETWORK_PROBLEM_TYPE, "x") }, 0), {
    kind: "uncertain",
    reads: true,
  })
})

test("each step of a remove from a row gives its toast, and the box and the wait give none", () => {
  const name = "xfr.example.com"
  const values = { name }
  assert.deepEqual(removeNotice({ kind: "removed", reads: true }, name), {
    kind: "done",
    phrase: { key: "sharedKeys.removed", values },
  })
  assert.deepEqual(removeNotice({ kind: "gone", reads: true }, name), {
    kind: "info",
    phrase: { key: "sharedKeys.gone", values },
  })
  assert.deepEqual(removeNotice({ kind: "unwritten", reads: true }, name), {
    kind: "failedPhrase",
    phrase: { key: "sharedKeys.removeUnwritten", values },
  })
  assert.deepEqual(removeNotice({ kind: "uncertain", reads: true }, name), {
    kind: "warning",
    phrase: { key: "sharedKeys.removeUncertain", values },
  })
  const problem = { type: "/problems/busy", title: "busy", status: 429 }
  assert.deepEqual(removeNotice({ kind: "busy", problem, reads: true }, name), { kind: "failed", problem })
  assert.deepEqual(removeNotice({ kind: "refused", problem, reads: true }, name), { kind: "failed", problem })
  assert.equal(removeNotice({ kind: "inUse", uses: [], reads: true }, name), null)
  assert.equal(removeNotice({ kind: "wait", reads: false }, name), null)
})

test("two names are the same in any case, with or without one last dot, and never with a backslash", () => {
  assert.equal(sameKeyName("XFR.Example.COM", "xfr.example.com"), true)
  assert.equal(sameKeyName("xfr.example.com.", "xfr.example.com"), true)
  assert.equal(sameKeyName("xfr.example.com..", "xfr.example.com"), false)
  assert.equal(sameKeyName("xfr.example.org", "xfr.example.com"), false)
  assert.equal(sameKeyName("a\\.b", "a\\.b"), false)
})

test("the key clause holds the name, the algorithm and the secret, and no clause for a quote or a backslash", () => {
  assert.equal(
    keyClause(ADDED),
    ['key "xfr.example.com" {', "    algorithm hmac-sha256;", `    secret "${ADDED.secret_base64}";`, "};"].join("\n"),
  )
  assert.equal(keyClause({ ...ADDED, name: 'a"b.example' }), null)
  assert.equal(keyClause({ ...ADDED, name: "a\\032b.example" }), null)
  assert.equal(keyClause({ ...ADDED, secret_base64: undefined }), null)
})

test("Added turns Unix seconds into the text of formatDateTime", () => {
  withZone("UTC", () => assert.equal(addedAt({ created_at: 1_796_032_800 }), "2026-11-30 10:00:00"))
  withZone("Asia/Tokyo", () => assert.equal(addedAt({ created_at: 1_796_032_800 }), "2026-11-30 19:00:00"))
})

test("the column Secret gives the length and who made it", () => {
  assert.deepEqual(secretLine({ made: true, secret_octets: 32 }), { key: "sharedKeys.made", values: { count: 32 } })
  assert.deepEqual(secretLine({ made: false, secret_octets: 20 }), { key: "sharedKeys.given", values: { count: 20 } })
})

test("each use is a line of a zone or of the DNS settings", () => {
  assert.deepEqual(useLines([{ zone: "home-arpa", setting: "transfer.allow[0].key" }, { setting: "zones.x" }]), [
    { key: "sharedKeys.useZone", values: { id: "home-arpa", setting: "transfer.allow[0].key" } },
    { key: "sharedKeys.useServer", values: { setting: "zones.x" } },
  ])
})

test("a line of a use opens the panel of a zone rule, the page of another zone setting, or the field of the DNS page", () => {
  // A rule of a zone opens the panel "Transfers and NOTIFY" of the page of the zone.
  assert.equal(lineHref({ zone: "home-arpa", setting: "transfer.allow[0].key" }), "/zones/home-arpa/?panel=transfers")
  // The id is percent-encoded, as one part of the path.
  assert.equal(lineHref({ zone: "a b", setting: "transfer.allow[2].key" }), "/zones/a%20b/?panel=transfers")
  // Another setting of a zone, such as one of a later task, opens the page of the zone alone.
  assert.equal(lineHref({ zone: "home-arpa", setting: "notify_key" }), "/zones/home-arpa/")
  // A rule of server.toml opens its field: the setting up to its first "[".
  assert.equal(
    lineHref({ setting: "zones.transfer.allow[0].key" }),
    "/settings/dns/?tab=zones&setting=zones.transfer.allow",
  )
  assert.equal(
    lineHref({ setting: "zones.transfer.allow[0].key[1]" }),
    "/settings/dns/?tab=zones&setting=zones.transfer.allow",
  )
  // A setting of server.toml with no field is no link.
  assert.equal(lineHref({ setting: "zones.nosuch[0].key" }), null)
  assert.equal(lineHref({ setting: "nosuch" }), null)
})

test("each of the 17 words has its group, and a word that the console does not know is other", () => {
  const groups: Record<TsigFault, string> = {
    wrong_owner: "owner",
    wrong_mode: "owner",
    directory_wrong_owner: "owner",
    directory_wrong_mode: "owner",
    link: "kind",
    not_a_file: "kind",
    directory_link: "kind",
    directory_not_a_directory: "kind",
    too_large: "damaged",
    not_toml: "damaged",
    version: "damaged",
    bad_entry: "damaged",
    duplicate: "damaged",
    too_many: "damaged",
    unread: "unread",
    directory_unread: "unread",
    unsettled: "unsettled",
  }
  assert.equal(Object.keys(groups).length, 17)
  for (const [word, group] of Object.entries(groups)) assert.equal(faultGroup(word), group, word)
  assert.equal(faultGroup("melted"), "other")
  assert.equal(faultGroup("toString"), "other")
  assert.deepEqual(faultLines("melted"), {
    what: { key: "sharedKeys.fault.other", values: { reason: "melted" } },
    fix: { key: "sharedKeys.faultFix.other", values: {} },
    noKey: { key: "sharedKeys.faultNoKey", values: {} },
  })
  assert.equal(faultLines("wrong_mode").what.key, "sharedKeys.fault.wrong_mode")
  assert.equal(faultLines("wrong_mode").fix.key, "sharedKeys.faultFix.owner")
})

test("the console counts the octets of a text and of a padded base64, and of nothing else", () => {
  assert.equal(secretOctets("text", "a secret of the peer"), 20)
  assert.equal(secretOctets("text", "été"), 5)
  assert.equal(secretOctets("base64", "c2VjcmV0IG9mIHRoZSBwZWVy"), 18)
  assert.equal(secretOctets("base64", "YWI="), 2)
  assert.equal(secretOctets("base64", "YQ=="), 1)
  assert.equal(secretOctets("base64", "YQ"), null)
  assert.equal(secretOctets("base64", "Y Q=="), null)
  assert.equal(secretOctets("base64", ""), null)
  assert.equal(secretOctets("made", ""), null)
})

const FORM: KeyForm = {
  name: "xfr.example.com",
  algorithm: "hmac-sha1",
  secret: "made",
  base64: "c2VjcmV0",
  text: "secret",
}

test("the body holds the value of the picked choice of the secret alone", () => {
  assert.deepEqual(keyBody(FORM), { name: "xfr.example.com", algorithm: "hmac-sha1" })
  assert.deepEqual(keyBody({ ...FORM, secret: "base64" }), {
    name: "xfr.example.com",
    algorithm: "hmac-sha1",
    secret_base64: "c2VjcmV0",
  })
  assert.deepEqual(keyBody({ ...FORM, secret: "text" }), {
    name: "xfr.example.com",
    algorithm: "hmac-sha1",
    secret_text: "secret",
  })
})

test("what the form sent keeps the name as typed and the length of a given secret where it counts", () => {
  assert.deepEqual(sentOf(FORM), { name: "xfr.example.com", algorithm: "hmac-sha1", secret: "made", octets: null })
  assert.equal(sentOf({ ...FORM, secret: "base64" }).octets, 6)
  assert.equal(sentOf({ ...FORM, secret: "text", text: "sécret" }).octets, 7)
  assert.equal(sentOf({ ...FORM, secret: "base64", base64: "not base64" }).octets, null)
})

test("the list of before is the names of a sure read alone", () => {
  const read: TsigKeys = { keys: [KEY], fault: null }
  assert.deepEqual(beforeOf("success", read), [KEY.name])
  assert.equal(beforeOf("success", { keys: [], fault: "wrong_mode" }), null)
  assert.equal(beforeOf("error", read), null)
  assert.equal(beforeOf("pending", undefined), null)
  assert.equal(beforeOf(undefined, undefined), null)
})

test("an empty name or an empty given secret is missing, and a made secret never is", () => {
  assert.deepEqual(missingOf({ ...FORM, name: "" }), { name: true, secret: false })
  assert.deepEqual(missingOf({ ...FORM, secret: "base64", base64: "" }), { name: false, secret: true })
  assert.deepEqual(missingOf({ ...FORM, secret: "text", text: "" }), { name: false, secret: true })
  assert.deepEqual(missingOf({ ...FORM, base64: "", text: "" }), { name: false, secret: false })
})
