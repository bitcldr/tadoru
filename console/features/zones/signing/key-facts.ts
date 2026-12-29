// What a person can state about the step of a key change: that a silent server has the zone, and what the parent zone
// has. A wrong statement can end a wait too early, and then the zone fails for each resolver that checks signatures.
// So the person reads the words of the server and types the name of the zone, and the send has the fact and the mark
// of that read. No React here.
import type { RolloverConfirmAsked, ZoneSigning } from "../../../lib/api/zone-signing.ts"
import { formatHourOfDate } from "../../../lib/format.ts"
import { SECOND_MS } from "../../../lib/hours.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { isTyped } from "./decide.ts"
import { type ChoiceContext, isOver } from "./key-choice.ts"
import { type KeyNotice, type KeySent, nextSent } from "./key-request.ts"
import { isKnownChange } from "./steps.ts"

type Rollover = NonNullable<ZoneSigning["rollover"]>
type FactRow = NonNullable<Rollover["facts"]>[number]

const phrase = (key: string, values: Phrase["values"] = {}): Phrase => ({
  key: `zones.signing.keyFacts.${key}`,
  values,
})

// One fact. `asked` goes back to the server as it came, and `words` are of the server. `server` is null for the fact
// about the parent zone.
export type KeyFact = {
  server: string | null
  asked: Pick<RolloverConfirmAsked, "fact" | "server" | "names_servers">
  words: string
  statedAt: number | null
}

// A fact that the console knows, or null for one to leave out.
function factOf({ fact, server, names_servers: names, words, stated_at: at }: FactRow): KeyFact | null {
  if (words.trim() === "") return null
  const rest = { words, statedAt: at ?? null }
  if (fact === "server_is_current" && server !== undefined) return { server, asked: { fact, server }, ...rest }
  if (fact === "parent_names_staying_key" && names !== undefined) {
    return { server: null, asked: { fact, names_servers: names }, ...rest }
  }
  return null
}

const factsOf = ({ rollover }: ZoneSigning): KeyFact[] =>
  (rollover?.facts ?? []).flatMap((row) => {
    const fact = factOf(row)
    return fact === null ? [] : [fact]
  })

// Whether the account can state the fact now. A statement about the parent zone needs an administrator, and so does
// each one about a key that the parent zone names.
function isOpen({ state, rollover }: ZoneSigning, fact: KeyFact, { changes, decides }: ChoiceContext): boolean {
  if (rollover === undefined || state !== "signed" || rollover.seen === undefined || !isKnownChange(rollover))
    return false
  const isOfParent = fact.server === null
  if (!rollover.can.includes(isOfParent ? "confirm_parent" : "confirm_server")) return false
  return changes && (decides || (rollover.role === "zsk" && !isOfParent))
}

// What stands at a server, or at the parent zone: a button, or when somebody stated the fact.
export type FactCell = { fact: KeyFact; stated: Phrase | null }

export function factCells(signing: ZoneSigning, context: ChoiceContext): FactCell[] {
  return factsOf(signing).flatMap((fact): FactCell[] => {
    if (fact.statedAt !== null)
      return [{ fact, stated: phrase("stated", { at: formatHourOfDate(fact.statedAt * SECOND_MS) }) }]
    return isOpen(signing, fact, context) ? [{ fact, stated: null }] : []
  })
}

// The name of the button and of its form. A name of local use has no parent zone, and a person looks at the resolvers.
export const factTitle = ({ server }: KeyFact, { parent_kind: kind }: ZoneSigning): Phrase =>
  server === null ? phrase(kind === "local_use" ? "openParentPrivate" : "openParent") : phrase("title", { server })

// What a form can do. `read` is what the person reads in it, and `now` is the last read of the zone.
export type FactState =
  | "open"
  // No key of the zone changes any more.
  | "ended"
  // Somebody stated this fact for the step, maybe through this very form.
  | "made"
  // Nobody can state this fact now, or the account cannot.
  | "closed"
  // The step moved on, or the server asks for more than before.
  | "moved"

export function factState(
  fact: KeyFact,
  { read, now, unsure }: { read: ZoneSigning; now: ZoneSigning; unsure: boolean },
  context: ChoiceContext,
): FactState {
  if (isOver(now)) return "ended"
  const row = factNow(fact, now)
  if (row !== null && row.statedAt !== null) return "made"
  // A statement holds for its step alone, so after the step the same request has nothing more to say.
  const isPast = isPastStep(read, now)
  if (unsure && !isPast) return "open"
  if (row === null || !isOpen(now, row, context)) return "closed"
  const isRead = row.words === fact.words && row.asked.names_servers === fact.asked.names_servers
  return !isPast && isRead ? "open" : "moved"
}

// The same fact in a later read, with its words of now.
export const factNow = ({ server }: KeyFact, now: ZoneSigning): KeyFact | null =>
  factsOf(now).find((one) => one.server === server) ?? null

const isPastStep = (read: ZoneSigning, now: ZoneSigning): boolean => {
  const seen = now.rollover?.seen
  return seen !== undefined && seen !== read.rollover?.seen
}

export type FactSent = KeySent<RolloverConfirmAsked>

// A statement with an unknown end. The tab keeps it while the form is closed, so an open sends the same request
// again, under the words that the person read.
export type HeldFact = { fact: KeyFact; last: FactSent; notice: KeyNotice; read: ZoneSigning; typed: string }

// Whether nothing is left to ask about a held statement: it stands, or its step is over.
export const isFactClear = ({ fact, read }: HeldFact, signing: ZoneSigning): boolean =>
  isOver(signing) || isPastStep(read, signing) || (factNow(fact, signing)?.statedAt ?? null) !== null

// The words of the question before a move away while nobody knows what became of a statement.
export const FACT_WORDS = { title: "unsaved.title", text: "zones.signing.keyFacts.leaveText" }

// The next send, or null until the person typed the name.
export function nextFact(
  last: FactSent | null,
  { name, rollover }: ZoneSigning,
  { asked }: KeyFact,
  typed: string,
  makeKey?: () => string,
): FactSent | null {
  const seen = rollover?.seen
  const body = seen !== undefined && isTyped(typed, name) ? { seen, ...asked, confirm: typed.trim() } : null
  return nextSent(last, body, makeKey)
}
