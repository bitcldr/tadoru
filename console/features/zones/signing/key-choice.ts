// The choice in a key change: the new key stays, the old key stays, or each wait of the step starts again. Which
// choice the page offers, what its form says, and what each answer of the server means. Each request has the mark
// of the step that the person read, so one that comes late or twice changes nothing. No React here.
import { BAD_BODY_PROBLEM_TYPE, consoleProblem } from "../../../lib/api/problem.ts"
import type { RolloverChoiceAsked, RolloverSaidRow, ZoneSigning } from "../../../lib/api/zone-signing.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { isAfterUnsure, keyRefusal, type KeyNotice, type KeySent, keyUnsure, nextSent } from "./key-request.ts"
import { isKnownChange, otherTagsOf } from "./steps.ts"

// `again` keeps the goal of now.
export type KeyChoice = "finish" | "cancel" | "again"
export type KeyGoal = Exclude<KeyChoice, "again">

const phrase = (key: string, values: Phrase["values"] = {}): Phrase => ({
  key: `zones.signing.keyChoice.${key}`,
  values,
})

// `changes` is the right to change this zone. `decides` is an administrator, who alone changes a key that the
// parent zone names.
export type ChoiceContext = { changes: boolean; decides: boolean }

// The choices of now. `why` stands in the place of the buttons, where no other line of the block says it.
export type ChoiceOffer = { goals: KeyGoal[]; again: boolean; why: Phrase | null }

const GOALS = ["finish", "cancel"] as const satisfies readonly KeyGoal[]
const none = (why: Phrase | null = null): ChoiceOffer => ({ goals: [], again: false, why })

export function choiceOffer({ state, rollover }: ZoneSigning, { changes, decides }: ChoiceContext): ChoiceOffer {
  if (rollover === undefined || !changes || !isKnownChange(rollover)) return none()
  const { role, stage, goal, next, seen, can } = rollover
  if (role !== "zsk" && !decides) return none({ key: "zones.signing.changeKey.admin.csk", values: {} })
  // The lines of the block say what these two need.
  if (state !== "signed" || seen === undefined) return none()
  if (next === "version") return none(phrase("afterVersion"))
  if (stage === "replaced") return none(phrase("tooLate"))
  return {
    goals: GOALS.filter((one) => can.includes(one) && goal !== one),
    again: goal !== undefined && can.includes(goal),
    why: null,
  }
}

const isOffered = (signing: ZoneSigning, choice: KeyChoice, context: ChoiceContext): boolean => {
  const { goals, again } = choiceOffer(signing, context)
  return choice === "again" ? again : goals.includes(choice)
}

// What the form says before the person clicks. `after` is what must not come too early.
export function choiceWords(signing: ZoneSigning, goal: KeyGoal): { lines: Phrase[]; after: Phrase[] } {
  const tags = otherTagsOf(signing)
  const stays = tags === null ? phrase(`${goal}NoTags`) : phrase(goal, tags)
  if (signing.rollover?.role === "zsk") {
    const alone: Phrase = { key: "zones.signing.changeKey.alone", values: {} }
    return { lines: [stays, phrase("restart"), alone, phrase("untilSigns")], after: [] }
  }
  const early = goal === "finish" ? "notBefore" : "leaveNew"
  return {
    lines: [stays, phrase("restart"), phrase("untilLast")],
    after: [phrase(signing.parent_kind === "local_use" ? `${early}Private` : early)],
  }
}

// What the question about the waits says: the choice that stays, and what starts again. Another person can choose while
// it is open, so it names the keys.
export function againWords(signing: ZoneSigning): Phrase[] {
  const goal = GOALS.find((one) => one === signing.rollover?.goal)
  return goal === undefined ? [phrase("restart")] : choiceWords(signing, goal).lines.slice(0, 2)
}

// What a form can do. `read` is what the person reads in it, and `now` is the last read of the zone.
export type ChoiceState =
  | "open"
  // No key of the zone changes any more.
  | "ended"
  // The goal of the form is the goal of the zone, maybe through this very form.
  | "made"
  // The zone does not take this choice now, or the account cannot make it.
  | "closed"
  // The change is at another step than the one that the person read.
  | "moved"

export function choiceState(
  choice: KeyChoice,
  { read, now, unsure }: { read: ZoneSigning; now: ZoneSigning; unsure: boolean },
  context: ChoiceContext,
): ChoiceState {
  if (isOver(now)) return "ended"
  if (now.rollover?.goal === choice) return "made"
  // The same request goes again, whatever step the zone is at.
  if (unsure) return "open"
  if (!isOffered(now, choice, context)) return "closed"
  return now.rollover?.seen === read.rollover?.seen ? "open" : "moved"
}

// What one request says. `goal` is in its path, and a start of the waits names the goal of now there.
export type ChoiceAsked = { goal: KeyGoal; asked: RolloverChoiceAsked }
export type ChoiceSent = KeySent<ChoiceAsked>

// A choice with an unknown end. The tab keeps it while the form is closed, so an open sends the same request again,
// under the words of the step that the person read.
export type HeldChoice = { choice: KeyChoice; last: ChoiceSent; notice: KeyNotice; read: ZoneSigning }

// Whether no key of the zone changes any more. Only a key file that reads proves it, because one that is away or does
// not read hides a change that still runs. A zone whose signing ended for good has no key file again.
const isOver = ({ state, rollover, key_file: file, key_fault: fault }: ZoneSigning): boolean =>
  rollover === undefined && (file !== undefined || (state === "not_signed" && fault === undefined))

// Whether the zone says what became of a held choice. A start of the waits leaves no trace that a read can tell.
export const isChoiceClear = ({ choice }: HeldChoice, signing: ZoneSigning): boolean =>
  isOver(signing) || signing.rollover?.goal === choice

// The words of the question before a move away while nobody knows what became of a choice.
export const CHOICE_WORDS = { title: "unsaved.title", text: "zones.signing.keyChoice.leaveText" }

// The next send, with the mark of the step that the person read.
export function nextChoice(
  last: ChoiceSent | null,
  { rollover }: ZoneSigning,
  choice: KeyChoice,
  makeKey?: () => string,
): ChoiceSent | null {
  const seen = rollover?.seen
  const goal = choice === "again" ? GOALS.find((one) => one === rollover?.goal) : choice
  const isWhole = seen !== undefined && goal !== undefined
  const asked = choice === "again" ? { again: true } : {}
  return nextSent<ChoiceAsked>(last, isWhole ? { goal, asked: { seen, ...asked } } : null, makeKey)
}

export type ChoiceStep =
  // `said` is of the server. `late` says that it is the answer of an earlier try, and another person can have chosen since.
  { kind: "done"; said: string; late: boolean } | { kind: "ended" } | ReturnType<typeof keyRefusal<ChoiceAsked>>

const NO_ROLLOVER = "/problems/no-rollover"
// The store failed before the server kept the choice.
const STORAGE = "/problems/storage"

// What an answer means, or null for a page that closed.
export function choiceStep(outcome: SentOutcome<RolloverSaidRow>, sent: ChoiceSent): ChoiceStep | null {
  if (outcome.kind === "aborted") return null
  if (outcome.kind !== "saved") {
    const { type } = outcome.problem
    if (type === NO_ROLLOVER) return { kind: "ended" }
    if (type === STORAGE && !isAfterUnsure(outcome, sent)) {
      return { kind: "stays", notice: { kind: "line", phrase: phrase("storage") }, last: null }
    }
    return keyRefusal(outcome, sent)
  }
  const said: unknown = (outcome.answer as Partial<RolloverSaidRow> | null)?.said
  if (typeof said === "string" && said !== "") return { kind: "done", said, late: isAfterUnsure(outcome, sent) }
  return keyUnsure(consoleProblem(BAD_BODY_PROBLEM_TYPE, "The answer does not say what was kept."), sent)
}
