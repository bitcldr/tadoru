import assert from "node:assert/strict"
import { test } from "node:test"

import {
  codePhrase,
  codeRefusal,
  firstCodePhrase,
  isRecoveryCode,
  phoneCodePhrase,
  plainCode,
} from "../../../lib/api/code.ts"
import { type Problem, problemOf } from "../../../lib/api/problem.ts"
import { english } from "../../helpers.ts"

const refusal = (type: string, status: number, wait?: string): Problem =>
  problemOf(
    { type, title: "No", status },
    new Response(null, {
      status,
      headers: { "content-type": "application/problem+json", ...(wait === undefined ? {} : { "retry-after": wait }) },
    }),
  )

test("the type of the problem tells the refusals of a code apart", () => {
  assert.equal(codeRefusal(refusal("/problems/code-needed", 401)), "needed")
  assert.equal(codeRefusal(refusal("/problems/code-wrong", 401)), "wrong")
  assert.equal(codeRefusal(refusal("/problems/invalid-code", 422)), "invalid")
  assert.equal(codeRefusal(refusal("/problems/too-many-codes", 429)), "tooMany")
  assert.equal(codeRefusal(refusal("/problems/clock-wrong", 503)), "clock")
  assert.equal(codeRefusal(refusal("/problems/unauthenticated", 401)), null)
  assert.equal(codeRefusal(refusal("/problems/too-many-attempts", 429)), null)
  assert.equal(codeRefusal(refusal("toString", 401)), null)
})

test("the words of too many codes say how long the wait is, rounded up", () => {
  const words = (wait?: string) => codePhrase("tooMany", refusal("/problems/too-many-codes", 429, wait))
  assert.deepEqual(words("1"), { key: "code.refused.tooManyMinutes", values: { count: 1 } })
  assert.deepEqual(words("61"), { key: "code.refused.tooManyMinutes", values: { count: 2 } })
  assert.deepEqual(words("3540"), { key: "code.refused.tooManyMinutes", values: { count: 59 } })
  assert.deepEqual(words("3541"), { key: "code.refused.tooManyHours", values: { count: 1 } })
  assert.deepEqual(words("86400"), { key: "code.refused.tooManyHours", values: { count: 24 } })
  for (const none of [undefined, "", "soon", "-5", "Mon, 28 Dec 2026 05:00:00 GMT"]) {
    assert.deepEqual(words(none), { key: "code.refused.tooMany", values: {} })
  }
})

test("each phrase of a refusal has its text", () => {
  for (const kind of ["needed", "wrong", "invalid", "tooMany", "clock", "phoneOnly"]) {
    assert.equal(typeof english(`code.refused.${kind}`), "string", kind)
    assert.equal(typeof english(`factor.refused.${kind}`), "string", kind)
  }
  for (const kind of ["tooManyMinutes", "tooManyHours"]) {
    for (const count of ["", "_one"]) assert.equal(typeof english(`code.refused.${kind}${count}`), "string", kind)
  }
})

test("a code loses its spaces and nothing else", () => {
  assert.equal(plainCode(" 123 456\t"), "123456")
  assert.equal(plainCode("k7qd-2m9x-aaaa-bbbb"), "k7qd-2m9x-aaaa-bbbb")
})

test("a change that takes a code of the phone alone names no recovery code as a way out", () => {
  const taken = refusal("/problems/recovery-code-not-taken", 422)
  assert.equal(codeRefusal(taken), "phoneOnly")
  assert.equal(phoneCodePhrase("phoneOnly", taken).key, "factor.refused.phoneOnly")
  assert.equal(phoneCodePhrase("wrong", taken).key, "code.refused.wrong")
  for (const kind of ["needed", "invalid", "tooMany", "clock"] as const) {
    assert.deepEqual(phoneCodePhrase(kind, taken), firstCodePhrase(kind, taken))
    assert.equal(/recovery/i.test(String(english(phoneCodePhrase(kind, taken).key))), false, kind)
  }
})

test("only a text with more than digits is a recovery code", () => {
  assert.deepEqual(["123456", "", "k7qd2m9xaaaabbbb", "1234-5678"].map(isRecoveryCode), [false, false, true, true])
})
