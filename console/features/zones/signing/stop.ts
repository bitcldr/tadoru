// The rules of the form "Stop signing": who gets it, its steps in their order, when it can send, and what each
// answer of the server means. A stop that comes while a resolver can still have the DS record makes the zone
// fail there. The server judges each stop, and the last step opens only where the whole wait went by. No React
// here.
import { isUnknown, type Problem } from "../../../lib/api/problem.ts"
import type { Applied } from "../../../lib/api/settings.ts"
import type { StopWaitCode, ZoneSigning } from "../../../lib/api/zone-signing.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import type { Notice } from "../../../lib/feedback/toast.ts"
import { formatHourOfDate } from "../../../lib/format.ts"
import { SECOND_MS } from "../../../lib/hours.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { progress } from "./ds.ts"
import { line, type SigningLine } from "./view.ts"

// The body of the change. The type has no `true`, because the route of the signing alone turns it on.
export type StopBody = { "signing.enabled": false }
export const STOP_BODY: StopBody = { "signing.enabled": false }

// Whether the signing of the zone can end here. A held name and a zone that the server stopped need a decision
// of an administrator, and each other state has no signature that a client sees.
export const isStoppable = ({ state }: ZoneSigning) => state === "signed"

// One step of the list. `reads` puts "Read again" under it.
export type StopPart = { id: "record" | "wait" | "decide"; lines: SigningLine[]; reads: boolean }

// `parts` are the steps to read. `canAsk` adds the last step, which has the box and the red button. `now` is how an
// administrator ends the signing with no wait of the server: a link beside the steps, or the last step itself.
// `intro` is what they have to know first.
export type StopPlan = { parts: StopPart[]; canAsk: boolean; now: "link" | "button"; intro: SigningLine[] }

const phrase = (key: string, values: Phrase["values"] = {}): Phrase => ({
  key: `zones.signing.stopSigning.${key}`,
  values,
})

// What the step of the wait says for each word of the server. `null` has the numbers alone.
const REASONS = {
  over: "over",
  not_seen: "notSeen",
  running: null,
  standing: "standing",
  seen_again: "seenAgain",
  not_last: "onceMore",
  old_look: "onceMore",
  clock: "clock",
  facts_unknown: "unknown",
  frozen: "frozen",
  // These two have a form of their own (parentOf).
  parent_routed: null,
  local_use: null,
} satisfies Record<StopWaitCode, string | null>

// The words of a whole wait. After it, the server looks once a day alone, and a stop that it refuses is what asks
// for a look now. So a last look that is too old or not clear opens the last step too.
const WHOLE: readonly string[] = ["over", "old_look", "not_last"]

const isKnown = (word: string): word is StopWaitCode => Object.hasOwn(REASONS, word)

// Which parent the zone has. The server says it in two places, and the one that asks for more wins. A kind that
// this console does not know has the form of a public parent.
function parentOf({ parent_kind: kind, stop_wait: wait }: ZoneSigning): "public" | "local_use" | "routed" {
  if (kind === "routed" || wait?.reason === "parent_routed") return "routed"
  return kind === "local_use" || wait?.reason === "local_use" ? "local_use" : "public"
}

export function stopPlan(signing: ZoneSigning, lang: string): StopPlan {
  const parent = parentOf(signing)
  const remove = [line(phrase("remove")), line(phrase("tellOthers"))]
  if (parent === "public") {
    return {
      parts: [
        { id: "record", lines: [...remove, line(parentLine(signing))], reads: false },
        { id: "wait", lines: waitLines(signing, lang), reads: true },
      ],
      canAsk: signing.stop_wait !== undefined && WHOLE.includes(signing.stop_wait.reason),
      now: "link",
      intro: [line(phrase("nowPublic"), "ochre")],
    }
  }
  // The server judges no wait here, so only a decision of an administrator ends the signing.
  const thaw = signing.stop_wait?.reason === "frozen" ? [line(phrase("frozen"), "ochre")] : []
  const last = phrase(parent === "routed" ? "decideRouted" : "decideLocal")
  const decide: StopPart = { id: "decide", lines: [...thaw, line(last)], reads: false }
  const before: StopPart[] =
    parent === "routed"
      ? [
          { id: "record", lines: remove, reads: false },
          { id: "wait", lines: [line(phrase("waitYourself"))], reads: false },
        ]
      : [{ id: "record", lines: [line(phrase("removeLocal"))], reads: false }]
  const intro =
    parent === "routed" ? [...remove.slice(0, 1), line(phrase("waitYourself"))] : [line(phrase("removeLocal"))]
  return { parts: [...before, decide], canAsk: false, now: "button", intro }
}

// What the parent showed at the last look. The look can be a day old, so the line has its time.
function parentLine({ parent }: ZoneSigning): Phrase {
  if (parent === undefined) return phrase("parentUnknown")
  const at = formatHourOfDate(parent.at * SECOND_MS)
  if (parent.seen === "none") return phrase("parentNone", { at })
  return parent.seen === "this_key" || parent.seen === "other" ? phrase("parentHad", { at }) : phrase("parentUnknown")
}

// How far the wait is, and why it does not go on. With no numbers, the text has the shortest wait.
function waitLines({ stop_wait: wait }: ZoneSigning, lang: string): SigningLine[] {
  const spent = progress(wait, lang)
  const lines = [line(phrase("wait")), line(spent === null ? phrase("least") : phrase("waitAt", spent))]
  if (wait === undefined) return [...lines, line(phrase("absent"))]
  const word: string = wait.reason
  if (!isKnown(word)) return [...lines, line(phrase("other", { word }), "ochre")]
  const key = REASONS[word]
  if (key === null) return lines
  return [...lines, line(phrase(key), word === "over" || word === "not_seen" ? null : "ochre")]
}

// What the form shows under its steps after a send that did not stop the signing.
export type StopNotice =
  // The words of the server.
  | { kind: "problem"; problem: Problem }
  // Another change came first, and nothing stopped.
  | { kind: "moved" }
  // Nobody knows if the change came.
  | { kind: "unknown"; problem: Problem }

export type StopStep =
  | { kind: "close"; notice: Notice; leave: boolean }
  | { kind: "stays"; notice: StopNotice }
  // The page went away, so nothing shows.
  | { kind: "aborted" }

const NOT_SETTLED = "/problems/not-settled"

// What an answer means. Only a success of the server closes the form with its message.
export function stopStep(outcome: SentOutcome<Applied>, name: string): StopStep {
  switch (outcome.kind) {
    case "saved": {
      const { revision } = outcome.answer
      return { kind: "close", notice: { kind: "saved", phrase: phrase("stopped", { name }), revision }, leave: false }
    }
    case "conflict":
      return { kind: "stays", notice: { kind: "moved" } }
    case "refused":
      return { kind: "stays", notice: { kind: "problem", problem: outcome.problem } }
    case "unknown":
      return { kind: "stays", notice: { kind: "unknown", problem: outcome.problem } }
    case "failed": {
      const { problem } = outcome
      if (problem.status === 404) {
        return { kind: "close", notice: { kind: "info", phrase: { key: "zones.gone", values: { name } } }, leave: true }
      }
      const isOpen = isUnknown(problem) || problem.type === NOT_SETTLED
      return { kind: "stays", notice: { kind: isOpen ? "unknown" : "problem", problem } }
    }
    case "aborted":
      return { kind: "aborted" }
  }
}
