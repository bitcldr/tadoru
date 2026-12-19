// The rules of the panel "Expiry times" on the page of one primary zone: whether the records of the
// zone take an expiry time, as `record_expiry` of its zone.toml. Also the rules of its drawer: the
// body of the save, the review, and the step after each answer. The save and the key rule are
// those of the transfers (transfersStep and transfersPendingAfter of transfers.ts). The component
// calls `t`, so this file gives keys of common.json and no English.
import type { Problem } from "../../lib/api/problem.ts"
import type { Applied } from "../../lib/api/settings.ts"
import type { ZoneRow } from "../../lib/api/zones.ts"
import type { SentOutcome } from "../../lib/drafts/save.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { type TransfersStep, transfersStep } from "./transfers/transfers.ts"

// The switch of a primary zone read by its id, or null where the read has none, such as a stub, a
// catalog zone and a secondary zone. They get no panel.
export function recordExpiryOf(zone: Pick<ZoneRow, "kind" | "record_expiry">): boolean | null {
  return zone.kind === "primary" && zone.record_expiry !== undefined ? zone.record_expiry : null
}

// The word of the switch.
export function switchWord(on: boolean): Phrase {
  return { key: on ? "settings.on" : "settings.off", values: {} }
}

// The line under the word, which says what the switch does to the records.
export function switchLine(on: boolean): Phrase {
  return { key: on ? "zones.recordExpiry.onLine" : "zones.recordExpiry.offLine", values: {} }
}

// The body of PATCH /api/zones/{id}: the new value, or no key where the switch stays as the read.
// After an unknown outcome, `sent` goes again as it was, so its key gets the first answer.
export type RecordExpiryBody = { record_expiry?: boolean }

export function recordExpiryBody(read: boolean, on: boolean, sent: RecordExpiryBody | null): RecordExpiryBody {
  if (sent !== null) return sent
  return on === read ? {} : { record_expiry: on }
}

// The line of the review: the old value of the read and the new value of the body. After an
// unknown outcome, the body that went can hold the value of the new read, and the review then
// gives no line. The save still sends the body again.
export type RecordExpiryChange = { old: boolean; new: boolean }

export function recordExpiryReview(read: boolean, body: RecordExpiryBody): RecordExpiryChange | null {
  if (body.record_expiry === undefined || body.record_expiry === read) return null
  return { old: read, new: body.record_expiry }
}

const EXPIRY_PAST_ON = "/problems/expiry-past-on"
const EXPIRY_HELD = "/problems/expiry-held"

// The words of a refusal of the switch, where the console has its own: a turn on over an expiry
// time that has passed, and a turn off over a zone that still holds one. Both name the records in
// the detail of the server, which shows under these words. Any other refusal of the switch, such
// as a turn on while the clock of the machine is not trusted, has the words of the server alone.
export function refusalWords(problem: Problem): Phrase | null {
  if (problem.type === EXPIRY_PAST_ON) return { key: "zones.recordExpiry.pastOn", values: {} }
  if (problem.type === EXPIRY_HELD) return { key: "zones.recordExpiry.held", values: {} }
  return null
}

// What the drawer does with an answer: the steps of the transfers, with its own toast, and a
// refusal of `record_expiry` under the switch. A replay holds the first refusal in its detail, so
// it shows above the switch.
export type RecordExpiryStep =
  Exclude<TransfersStep, { kind: "form" }> | { kind: "form"; problem: Problem; onField: boolean }

export function recordExpiryStep(outcome: SentOutcome<Applied>, name: string): RecordExpiryStep {
  if (outcome.kind === "saved") {
    const { revision } = outcome.answer
    const phrase = { key: "zones.recordExpiry.saved", values: { name, revision } }
    return { kind: "close", notice: { kind: "saved", phrase, revision }, leave: false }
  }
  if (outcome.kind === "refused") {
    const { problem, replay } = outcome
    return { kind: "form", problem, onField: !replay && problem.setting === "record_expiry" }
  }
  const step = transfersStep(outcome, name)
  return step.kind === "form" ? { kind: "form", problem: step.problem, onField: false } : step
}
