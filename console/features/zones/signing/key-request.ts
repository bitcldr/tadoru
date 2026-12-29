// What the forms about a key change have in common: a send that goes again as it was while nobody knows its end, and
// what each refusal of the server means. A mark in the body names what the person saw, so a second request never
// acts twice. No React here.
import { BAD_BODY_PROBLEM_TYPE, consoleProblem, isUnknown, lacksRight, type Problem } from "../../../lib/api/problem.ts"
import type { RolloverSaidRow } from "../../../lib/api/zone-signing.ts"
import { newKey } from "../../../lib/drafts/key.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import { sameValue } from "../../../lib/drafts/values.ts"
import type { Phrase } from "../../../lib/phrase.ts"

// One send. `unsure` says that a try of it can have reached the server and nobody knows what became of it.
export type KeySent<Body> = { body: Body; key: string; unsure: boolean }

// The next send, or null where nothing can go. While nobody knows what became of the last send, the same request
// goes again.
export function nextSent<Body>(
  last: KeySent<Body> | null,
  body: Body | null,
  makeKey: () => string = newKey,
): KeySent<Body> | null {
  if (last?.unsure === true) return last
  if (body === null) return null
  return last !== null && sameValue(last.body, body) ? last : { body, key: makeKey(), unsure: false }
}

// What a form shows after a send that did not do its work.
export type KeyNotice =
  // `changed` says that the server knows another step or another key file than the person saw.
  | { kind: "line"; phrase: Phrase; changed?: true }
  // The words of the server, after a line of the console where one is needed.
  | { kind: "problem"; problem: Problem; first: Phrase | null }
  // Nobody knows if it was done.
  | { kind: "unknown"; problem: Problem; phrase: Phrase }

// The form stays. `last` is the send that a next try repeats, and null asks for a new one.
export type KeyStays<Body> = { kind: "stays"; notice: KeyNotice; last: KeySent<Body> | null }

const CHANGED = "/problems/signing-changed"
const REFUSED = "/problems/signing-refused"
const ALREADY_REFUSED = "/problems/already-refused"
const LOST = "/problems/signing-unknown"
// A restore took what became of the request.
const LOST_IN_RESTORE = "/problems/outcome-unknown"
const NOT_SETTLED = "/problems/not-settled"
const UNREAD = "/problems/outcome-unread"
const BUSY = "/problems/signing-busy"

const phrase = (key: string): Phrase => ({ key: `zones.signing.changeKey.${key}`, values: {} })
const line = (own: Phrase): KeyStays<never> => ({ kind: "stays", notice: { kind: "line", phrase: own }, last: null })
const tells = (problem: Problem, first: Phrase | null = null): KeyStays<never> => ({
  kind: "stays",
  notice: { kind: "problem", problem, first },
  last: null,
})

type Refusal = Exclude<SentOutcome<never>, { kind: "saved" } | { kind: "aborted" }>

// Whether an earlier try of the same request can have worked.
export const isAfterUnsure = (
  outcome: Exclude<SentOutcome<unknown>, { kind: "aborted" }>,
  { unsure }: KeySent<unknown>,
) => unsure || ("afterNoAnswer" in outcome && outcome.afterNoAnswer === true)

// What a refusal means. `gone` says that the zone is not there any more.
export function keyRefusal<Body>(outcome: Refusal, sent: KeySent<Body>): { kind: "gone" } | KeyStays<Body> {
  const { problem } = outcome
  const wasUnsure = isAfterUnsure(outcome, sent)
  if (problem.status === 404) return { kind: "gone" }
  switch (problem.type) {
    // An earlier try with no answer can have made this very change. So nobody says that nothing was done.
    case CHANGED: {
      const own = phrase(wasUnsure ? "earlier" : "changed")
      return { kind: "stays", notice: { kind: "line", phrase: own, changed: true }, last: null }
    }
    case REFUSED:
      return tells(problem, wasUnsure ? phrase("earlier") : null)
    case ALREADY_REFUSED:
      return tells(problem, phrase("failed"))
    case LOST:
    case LOST_IN_RESTORE:
      return line(phrase("lost"))
  }
  const isOpen = outcome.kind === "unknown" || problem.type === NOT_SETTLED
  if (problem.type === BUSY && !wasUnsure) return line({ key: "zones.signing.sign.busy", values: {} })
  if (isOpen || isUnknown(problem) || wasUnsure) return keyUnsure(problem, sent)
  return lacksRight(problem) ? line(phrase("forbidden")) : tells(problem)
}

export const keyUnsure = <Body>(problem: Problem, sent: KeySent<Body>): KeyStays<Body> => ({
  kind: "stays",
  notice: { kind: "unknown", problem, phrase: phrase(problem.type === UNREAD ? "unread" : "unknown") },
  last: { ...sent, unsure: true },
})

export type SaidStep<Body> =
  // `said` is of the server. `late` says that it is the answer of an earlier try, and another person can have chosen since.
  { kind: "done"; said: string; late: boolean } | { kind: "ended" } | ReturnType<typeof keyRefusal<Body>>

const NO_ROLLOVER = "/problems/no-rollover"
// The store failed before the server kept anything.
const STORAGE = "/problems/storage"

// What the answer to a choice or to a statement means, or null for a page that closed.
export function saidStep<Body>(outcome: SentOutcome<RolloverSaidRow>, sent: KeySent<Body>): SaidStep<Body> | null {
  if (outcome.kind === "aborted") return null
  if (outcome.kind !== "saved") {
    const { type } = outcome.problem
    if (type === NO_ROLLOVER) return { kind: "ended" }
    if (type === STORAGE && !isAfterUnsure(outcome, sent))
      return line({ key: "zones.signing.keyChoice.storage", values: {} })
    return keyRefusal(outcome, sent)
  }
  const said: unknown = (outcome.answer as Partial<RolloverSaidRow> | null)?.said
  if (typeof said === "string" && said !== "") return { kind: "done", said, late: isAfterUnsure(outcome, sent) }
  return keyUnsure(consoleProblem(BAD_BODY_PROBLEM_TYPE, "The answer does not say what was kept."), sent)
}
