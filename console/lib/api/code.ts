// The code of the second factor, beside a password: six digits of the app on the phone, or a
// recovery code. It works once, so nothing sends it again on its own. Keep it out of every log, every
// storage and every address, as the password.
import type { Phrase } from "../phrase.ts"
import type { Problem } from "./problem.ts"

// What the server says of a code. The type alone tells it, because the status and the setting are the
// ones of a wrong password too.
// - needed: the password is right, and the account needs a code.
// - wrong: the code is wrong, or it was used before.
// - invalid: the text is no code.
// - tooMany: too many wrong codes, so the server judges no code of a phone for some time.
// - clock: the server judges no code of a phone, because its clock is wrong.
// - phoneOnly: the text is a recovery code, and this change takes a code of the phone alone. The code is not
//   used up.
export type CodeRefusal = "needed" | "wrong" | "invalid" | "tooMany" | "clock" | "phoneOnly"

const REFUSALS = new Map<string, CodeRefusal>([
  ["/problems/code-needed", "needed"],
  ["/problems/code-wrong", "wrong"],
  ["/problems/invalid-code", "invalid"],
  ["/problems/too-many-codes", "tooMany"],
  ["/problems/clock-wrong", "clock"],
  ["/problems/recovery-code-not-taken", "phoneOnly"],
])

// The refusal of a code, or null for every other problem, such as a wrong password.
export function codeRefusal(problem: Problem): CodeRefusal | null {
  return REFUSALS.get(problem.type) ?? null
}

// The words of a refusal of a code, under its field. With too many wrong codes, they say how long the
// server judges no code of a phone, where the answer has the wait.
export function codePhrase(refusal: CodeRefusal, problem: Problem): Phrase {
  return refusedPhrase("code.refused", refusal, problem)
}

// The same for the first code of a new second factor. No recovery code exists yet, so the words name none.
export function firstCodePhrase(refusal: CodeRefusal, problem: Problem): Phrase {
  return refusedPhrase("factor.refused", refusal, problem)
}

// The same where the server takes a code of the phone alone, so the words send nobody to a recovery code.
export function phoneCodePhrase(refusal: CodeRefusal, problem: Problem): Phrase {
  return refusal === "wrong" ? codePhrase(refusal, problem) : firstCodePhrase(refusal, problem)
}

function refusedPhrase(words: string, refusal: CodeRefusal, problem: Problem): Phrase {
  const wait = problem.retry_after
  if (refusal !== "tooMany" || wait === undefined) return { key: `${words}.${refusal}`, values: {} }
  const minutes = Math.ceil(wait / 60)
  return minutes < 60
    ? { key: `${words}.tooManyMinutes`, values: { count: minutes } }
    : { key: `${words}.tooManyHours`, values: { count: Math.ceil(minutes / 60) } }
}

// The code as the request has it. An app shows its digits in two groups, so the spaces go.
export function plainCode(typed: string): string {
  return typed.replace(/\s/g, "")
}

// True for a code that is not one of a phone, which has digits alone.
export function isRecoveryCode(plain: string): boolean {
  return /\D/.test(plain)
}
