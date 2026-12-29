// The rules of the form "Change the key": which key can change now, what stands in the place of the button, and
// what each answer of the server means. The server takes the mark of the key file that the page read, so a second
// request never makes a second key. No React here.
import { BAD_BODY_PROBLEM_TYPE, consoleProblem } from "../../../lib/api/problem.ts"
import type { RolloverStartAsked, RolloverStartedRow, ZoneSigning } from "../../../lib/api/zone-signing.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { keyRefusal, type KeyNotice, type KeySent, keyUnsure, nextSent } from "./key-request.ts"

const phrase = (key: string, values: Phrase["values"] = {}): Phrase => ({
  key: `zones.signing.changeKey.${key}`,
  values,
})

type AskedRole = RolloverStartAsked["role"]

// The keys that a change can take, in the order of their buttons. The parent zone names a KSK and a CSK.
const ROLES = ["csk", "ksk", "zsk"] as const satisfies readonly AskedRole[]
// The server makes no such key.
const RSA = "rsasha256"

// One key that can change. `why` stands in the place of the button, and null gives the button.
export type StartOffer = { role: AskedRole; why: Phrase | null }

// `changes` is the right to change this zone. `decides` is an administrator, who alone changes a key that the
// parent zone names.
export type StartContext = { changes: boolean; decides: boolean; frozen: boolean; enabled: boolean }

export function startOffers(signing: ZoneSigning, context: StartContext): StartOffer[] {
  if (!context.changes || signing.state !== "signed" || signing.rollover !== undefined) return []
  return ROLES.filter((role) => signing.keys.some((key) => key.role === role)).map((role) => ({
    role,
    why: whyNot(signing, role, context),
  }))
}

// The first reason that fits. Each other one is of the server, which answers a start with its words.
function whyNot(signing: ZoneSigning, role: AskedRole, { decides, frozen, enabled }: StartContext): Phrase | null {
  if (role !== "zsk" && !decides) return phrase(`admin.${role}`)
  if (!enabled) return { key: "zones.signing.sign.turnOn", values: {} }
  if (frozen) return { key: "zones.signing.sign.thaw", values: {} }
  // The DS record of the KSK counts for a ZSK too. It is not ready for more reasons than its first wait, such as
  // another key file, so the text sends to its section.
  if (signing.ds.some(({ state }) => state !== "add_now")) return phrase("dsNotReady")
  if (signing.keys.some(({ algorithm }) => algorithm === RSA)) return phrase("rsa")
  return signing.key_file === undefined ? phrase("noFile") : null
}

// What the form says before the person clicks. `after` is what must not come too early.
export function startWords({ parent_kind: kind }: ZoneSigning, role: AskedRole): { lines: Phrase[]; after: Phrase[] } {
  if (role === "zsk") return { lines: [phrase("makes"), phrase("days"), phrase("alone")], after: [] }
  if (kind === "local_use") {
    return { lines: [phrase("makes"), phrase("days"), phrase("laterPrivate")], after: [phrase("notYetPrivate")] }
  }
  return {
    lines: [phrase("makes"), phrase("days"), phrase("later"), phrase("anchor")],
    after: [phrase("notYet")],
  }
}

export type StartSent = KeySent<RolloverStartAsked>

// The next send, or null where the read has no mark of a key file.
export const nextStart = (
  last: StartSent | null,
  { key_file: file }: ZoneSigning,
  role: AskedRole,
  makeKey?: () => string,
): StartSent | null => nextSent(last, file === undefined ? null : { role, key_file: file }, makeKey)

// The words of the question before a move away while nobody knows what became of a start.
export const START_WORDS = { title: "unsaved.title", text: "zones.signing.changeKey.leaveText" }

// A start with an unknown end. The tab keeps it while the form is closed, so an open sends the same request again.
// With a new key, the server could make one more change after the first one came to its end.
export type HeldStart = { role: AskedRole; last: StartSent; notice: KeyNotice }

export type StartStep =
  | { kind: "started" }
  // The change started, and the first version did not come with it. `text` is of the server.
  | { kind: "partly"; text: string }
  // A key of the zone changes already. It can be the change of this very form.
  | { kind: "runs" }
  | ReturnType<typeof keyRefusal<RolloverStartAsked>>

const RUNS = "/problems/rollover-runs"

// What an answer means, or null for a page that closed.
export function startStep(outcome: SentOutcome<RolloverStartedRow>, sent: StartSent): StartStep | null {
  if (outcome.kind === "aborted") return null
  if (outcome.kind !== "saved") return outcome.problem.type === RUNS ? { kind: "runs" } : keyRefusal(outcome, sent)
  const started: Partial<RolloverStartedRow> | null = outcome.answer
  if (typeof started?.tag !== "number") {
    return keyUnsure(consoleProblem(BAD_BODY_PROBLEM_TYPE, "The answer does not name the new key."), sent)
  }
  const { problem } = started
  return typeof problem === "string" && problem !== "" ? { kind: "partly", text: problem } : { kind: "started" }
}
