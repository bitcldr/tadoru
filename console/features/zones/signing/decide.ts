// The rules of the decision about a held or signed name: the ways that the server offers, when a way can go,
// and what each answer means. A wrong decision makes the name fail for each resolver that checks signatures. So
// the facts and the risks are the words of the server, and only its answer says that something was done. No
// React here.
import { BAD_BODY_PROBLEM_TYPE, consoleProblem, isUnknown, type Problem } from "../../../lib/api/problem.ts"
import type { Result } from "../../../lib/api/client.ts"
import type {
  OverrideAction,
  OverrideAsked,
  OverrideDone,
  OverrideShown,
  OverrideWayShown,
  ZoneSigning,
} from "../../../lib/api/zone-signing.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { plainZone } from "../../../lib/session/rights.ts"

const phrase = (key: string, values: Phrase["values"] = {}): Phrase => ({ key: `zones.signing.decide.${key}`, values })

// Whether the tab offers the decision. A zone that is turned off needs no decision: it goes on again first.
export const canDecide = (
  { state }: ZoneSigning,
  { decides, enabled }: { decides: boolean; enabled: boolean },
): boolean => decides && enabled && (state === "held" || state === "stopped")

// The two ways that end the signing. A resolver that still has the DS record or a trust anchor then refuses
// the name.
const ENDS = { serve: false, leave: true, delete: true } satisfies Record<OverrideAction, boolean>

const isAction = (word: string): word is OverrideAction => Object.hasOwn(ENDS, word)

// One way as the form shows it. An open way has `take`. A closed one has the reason of the server in `text`,
// and so has a way that this console does not know, because nobody can say here what it does.
export type Way = {
  id: string
  label: Phrase
  text: string | null
  take: { action: OverrideAction; ask: string; endsSigning: boolean } | null
}

export function waysOf({ ways }: OverrideShown): Way[] {
  return ways.map(({ action, ask, words, reason }: OverrideWayShown) => {
    const word: string = action
    if (!isAction(word)) {
      return { id: word, label: phrase("otherWay", { word }), text: reason ?? words ?? null, take: null }
    }
    const label = phrase(`way.${word}`)
    if (!ask || !words || reason !== undefined) return { id: word, label, text: reason ?? null, take: null }
    return { id: word, label, text: words, take: { action: word, ask, endsSigning: ENDS[word] } }
  })
}

// A line of the server that holds a DS record, which a person compares with the one at the parent zone.
export const isDsLine = (text: string) => / IN DS \d/.test(text)

// Whether the text is the name. Upper case, the last dot and spaces around the name do not matter.
export const isTyped = (text: string, apex: string) => text.trim() !== "" && plainZone(text.trim()) === plainZone(apex)

export function bodyOf(apex: string, { action, ask }: NonNullable<Way["take"]>, typed: string): OverrideAsked {
  return { apex, action, ask, confirm: typed.trim() }
}

const CHANGED = "/problems/signing-changed"
const LOST = "/problems/signing-unknown"
const REFUSED = "/problems/signing-refused"
const NOTHING_HELD = "/problems/nothing-held"
const NOT_SETTLED = "/problems/not-settled"

// What the form has of the preview.
export type Preview =
  | { kind: "reading" }
  | { kind: "shown"; shown: OverrideShown }
  // The server has nothing to decide at the name now.
  | { kind: "gone" }
  // A change of the name runs, so nothing can be judged now.
  | { kind: "open"; problem: Problem }
  // The account is no administrator now.
  | { kind: "forbidden" }
  | { kind: "failed"; problem: Problem }

export function previewOf(result: Result<OverrideShown>, apex: string): Preview {
  if (result.ok) {
    const shown: Partial<OverrideShown> | null = result.data
    const reads = Array.isArray(shown?.lines) && Array.isArray(shown.ways)
    // The person types this name, so it has to be the one that the form is about.
    if (reads && typeof shown.apex === "string" && plainZone(shown.apex) === plainZone(apex)) {
      return { kind: "shown", shown: result.data }
    }
    return { kind: "failed", problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, "The answer does not say what stands.") }
  }
  const { problem } = result
  if (problem.status === 404 && problem.type === NOTHING_HELD) return { kind: "gone" }
  if (problem.status === 409 && problem.type === NOT_SETTLED) return { kind: "open", problem }
  return isForbidden(problem) ? { kind: "forbidden" } : { kind: "failed", problem }
}

const isForbidden = ({ status, type }: Problem) => status === 403 && type === "/problems/forbidden"

// What the form says over a new preview.
export type DecideNotice =
  | { kind: "line"; phrase: Phrase }
  // The words of the server, after a line of the console where an earlier try can have worked.
  | { kind: "problem"; problem: Problem; first?: Phrase }

// The question before a move away while nobody knows what became of a decision.
export const DECIDE_WORDS = { title: "unsaved.title", text: "zones.signing.decide.leaveText" }

// A decision whose outcome nobody knows. The same request goes again, and no other one.
export type HeldDecision = { shown: OverrideShown; way: string; typed: string; body: OverrideAsked; problem: Problem }

export type DecideStep =
  | { kind: "done"; action: OverrideAction; answer: string }
  | { kind: "gone" }
  | { kind: "unsure"; problem: Problem }
  | { kind: "forbidden" }
  // The server did not take the decision. An `ask` is good for one request, so the form needs a new preview.
  | { kind: "again"; notice: DecideNotice }

// What an answer means, or null for a page that closed. `unsure` says that an earlier try of this very request
// can have reached the server.
export function decideStep(
  outcome: SentOutcome<OverrideDone>,
  { action }: OverrideAsked,
  unsure: boolean,
): DecideStep | null {
  if (outcome.kind === "aborted") return null
  if (outcome.kind === "saved") {
    const done: Partial<OverrideDone> | null = outcome.answer
    if (done?.action === action && typeof done.answer === "string") return { kind: "done", action, answer: done.answer }
    const words = "The answer does not say what was done."
    return { kind: "unsure", problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, words) }
  }
  const { problem } = outcome
  const wasUnsure = unsure || (outcome.kind === "failed" && outcome.afterNoAnswer === true)
  if (problem.status === 404 && problem.type === NOTHING_HELD) return { kind: "gone" }
  if (problem.status === 409) {
    // The server keeps the outcome of each request that acted, so this one is no such request.
    if (problem.type === CHANGED) return again(wasUnsure ? "notTaken" : "changed")
    if (problem.type === LOST) return again("lost")
    // This request did nothing. Where the server cannot read what became of a decision, it answers with a 500.
    if (problem.type === REFUSED) {
      const notice: DecideNotice = { kind: "problem", problem }
      return { kind: "again", notice: wasUnsure ? { ...notice, first: phrase("earlier") } : notice }
    }
  }
  const isOpen = outcome.kind === "unknown" || isUnknown(problem) || problem.type === NOT_SETTLED
  if (isOpen || wasUnsure) return { kind: "unsure", problem }
  return isForbidden(problem) ? { kind: "forbidden" } : { kind: "again", notice: { kind: "problem", problem } }
}

const again = (key: string): DecideStep => ({ kind: "again", notice: { kind: "line", phrase: phrase(key) } })
