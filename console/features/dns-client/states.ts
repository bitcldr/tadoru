// Where the page of the DNS client shows a problem, where the focus goes when an ask ends, and the
// words of a problem in the result. The design is in docs/07-parity/04-tools.md, under "The
// states of the DNS client".
import type { Problem } from "../../lib/api/problem.ts"
import type { Translate } from "../../lib/feedback/problem-message.ts"
import { type AskErrors, type AskField, fieldOf } from "./ask.ts"
import { isClientBusy, withNote } from "./asking.ts"

const RATE = "/problems/dns-client-rate"
const UNAVAILABLE = "/problems/dns-client-unavailable"

// The place of the end of an ask: under the field that a refusal names, under the form for a
// refusal of the body that names no field, or in the result for an answer and every other problem.
export type Place = { at: "field"; field: AskField } | { at: "form" } | { at: "result" }

// No field locked, the default of placeOf and refusalOf.
const NO_FIELDS: ReadonlySet<AskField> = new Set()

// The place of the problem of an ask, or of its answer where the problem is null. The page shows
// the problem there, and the focus goes there when the ask ends.
//
// `locked` holds the fields that are locked as the problem lands (lockedFields of ask.ts). A
// refusal of such a field cannot show under it, because the field is disabled and shows no error,
// so it shows under the form (ADR-086).
export function placeOf(problem: Problem | null, locked: ReadonlySet<AskField> = NO_FIELDS): Place {
  if (problem === null) return { at: "result" }
  const field = fieldOf(problem)
  if (field !== null && !locked.has(field)) return { at: "field", field }
  if (problem.status === 422) return { at: "form" }
  return { at: "result" }
}

// The error that a refusal gives the field that it names: the words of the server. Every other end
// of an ask gives the form no error.
export function refusalOf(problem: Problem | null, locked: ReadonlySet<AskField> = NO_FIELDS): AskErrors {
  const place = placeOf(problem, locked)
  if (problem === null || place.at !== "field") return {}
  return { [place.field]: problem.detail ?? problem.title }
}

// The problem as the result shows it. Another query gets the words of the page. A server that
// cannot ask gets the words of the page, with the words of the server under them. The limit of the
// minute keeps the words of the server, which name the seconds to wait, and says whom it counts.
// Every other problem shows as it came.
export function shownProblem(problem: Problem, t: Translate): Problem {
  if (isClientBusy(problem)) return { ...problem, title: t("dnsClient.busy"), detail: undefined }
  if (problem.status === 503 && problem.type === UNAVAILABLE) {
    return { ...problem, title: t("dnsClient.unavailable"), detail: problem.detail ?? problem.title }
  }
  if (problem.status === 429 && problem.type === RATE) {
    return { ...problem, detail: withNote(problem.detail, t("dnsClient.rateNote")) }
  }
  return problem
}
