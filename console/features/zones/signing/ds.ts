// The DS records of a signed zone as the tab "Signing" shows them: whether a record can go to the parent
// zone, what is missing before that, and what the parent showed. A record that goes to the parent too
// early makes the zone fail for each resolver that checks signatures. So only the word `add_now` of the
// server gives a record away, and every other word counts as `wait`. No React here.
import type {
  DsRow,
  DsWaitCode,
  LastLookRow,
  ServerDoubtCode,
  ServerOriginCode,
  ZoneSigning,
} from "../../../lib/api/zone-signing.ts"
import { formatHourOfDate } from "../../../lib/format.ts"
import { DAY_MS, HOUR_MS, MINUTE_MS, SECOND_MS } from "../../../lib/hours.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { canGo, isEnded, isInPlace, line, type SigningLine, warns, wordOf } from "./view.ts"

// How a person gets the text of a record: `copy` at once, and `private` after the person says that the name
// has no public parent and that the wait is over. That is only where the server can never end the wait of
// such a name. `wait` gives no copy, because the wait ends by itself or a person has to act first, and
// `other` is a record of a key that does not sign the zone.
export type DsGive = "copy" | "private" | "wait" | "other"

// One DS record. `text` is the whole line for the parent, and `parts` are what a registrar asks for one
// by one, only where the record can go there. `before` stands over the list of the servers, and `after`
// under it.
export type DsView = {
  id: string
  tag: number
  title: Phrase
  before: SigningLine[]
  look: DsLook | null
  after: SigningLine[]
  parts: DsParts | null
  text: string
  give: DsGive
  // How long a person waits by hand for a private name, such as "7 days".
  span: string
}

export type DsParts = { tag: string; algorithm: string; digestType: string; digest: string }

// The last look at the servers of the zone. `notes` are the lines under the list.
export type DsLook = { head: Phrase; servers: DsServer[]; notes: Phrase[] }
export type DsServer = { id: string; server: string; origin: Phrase; answer: Phrase }

const REASONS = {
  facts_unknown: true,
  not_served: true,
  other_key_file: true,
  key_change: true,
  parent_routed: true,
  servers: true,
  server_list: true,
  other_key: true,
  caches: true,
} satisfies Record<DsWaitCode, true>

const DOUBTS = {
  silent: true,
  changing: true,
  behind: true,
  other_signer: true,
  other_keys: true,
} satisfies Record<ServerDoubtCode, true>

const ORIGINS = {
  delegation: true,
  ns: true,
  notify: true,
  history: true,
} satisfies Record<ServerOriginCode, true>

const phrase = (key: string, values: Phrase["values"] = {}): Phrase => ({ key: `zones.signing.ds.${key}`, values })

// Each DS record of the zone, in the order of the server.
export function signingDs(signing: ZoneSigning, now: number, lang: string): DsView[] {
  const isOther = warns(signing, "other_key_file")
  return signing.ds.map((ds) =>
    canGo(signing, ds, now) && !isOther ? addView(signing, ds, lang) : waitView(signing, ds, now, isOther, lang),
  )
}

// A read with the same record keeps the id, so the open part of the page and its box stay as they are.
const common = ({ zone, name }: ZoneSigning, { tag, record }: DsRow) => ({
  id: `${zone} ${record}`,
  tag,
  text: `${name} IN DS ${record}`,
})

function addView(signing: ZoneSigning, ds: DsRow, lang: string): DsView {
  const own = { ...common(signing, ds), look: null, parts: partsOf(ds.record), give: "copy" as const, span: "" }
  if (signing.parent_kind === "local_use") {
    return {
      ...own,
      title: phrase("titleLocal"),
      before: [line(phrase("local")), line(phrase("followStop")), line(phrase("oldTtl"))],
      after: [],
    }
  }
  const { seen } = signing.parent ?? {}
  if (isInPlace(signing, ds.tag)) {
    return {
      ...own,
      title: phrase("titleInPlace"),
      before: [],
      after: [...parentLines(signing, ds.tag), line(phrase("nobody"))],
    }
  }
  const after = parentLines(signing, ds.tag)
  if (after.length === 0) after.push(line(phrase("parentUnknown")))
  if (seen === "other") after.push(line(phrase("parentOtherFix"), "crimson"))
  // The state stays while a person stops the signing, and a record that comes then starts the wait again.
  after.push(line(phrase("stopping")))
  const spent = seen === "none" ? progress(signing.stop_wait, lang) : null
  if (spent !== null) after.push(line(phrase("stopWait", spent)))
  return {
    ...own,
    title: phrase(seen === "other" ? "titleCorrect" : "titleAdd"),
    before: [line(phrase("ifThere")), line(phrase("oldTtl"))],
    after,
  }
}

function waitView(signing: ZoneSigning, ds: DsRow, now: number, isOther: boolean, lang: string): DsView {
  const { wait } = ds
  const { parent_kind: kind } = signing
  // The two waits of a record that can go to the parent: its key does not sign the zone, or the signatures
  // of the zone ended.
  const reason = ds.state !== "add_now" ? (wait?.reason ?? ds.state) : isOther ? "other_key_file" : "ended"
  const look = wait?.last_look
  const isServers = reason === "servers"
  const hasEnded = ds.state === "add_now" && !isOther && isEnded(signing, now)
  const before = [line(hasEnded ? phrase("ended") : reasonOf(reason, signing, look))]
  const spent = progress(wait, lang)
  // The time stands still only while a server does not show the signatures.
  const stands = isServers && !(look !== undefined && isClean(look))
  if (spent !== null) before.push(line(phrase(stands ? "waitStands" : "waitAt", spent)))
  const hasList = look !== undefined && look.unconfirmed.length > 0
  const after = [line(phrase(isServers && hasList ? "leaveAndCorrect" : "leave"))]
  // The server cannot tell a private name from a public one, so the text has the condition.
  const span = spent?.span ?? spanOf(PRIVATE_WAIT_SECONDS, lang).span
  if (isServers && kind !== "local_use" && kind !== "routed") after.push(line(phrase("maybePrivate", { span })))
  // "Stop signing" asks to delete the record, and nothing says that a stop goes on while its form is closed.
  after.push(line(phrase("followStop")))
  const endless = reason === "parent_routed" || (isServers && kind !== "local_use")
  if (kind !== "local_use") after.push(...parentLines(signing, ds.tag))
  return {
    ...common(signing, ds),
    title: phrase("titleWait"),
    before,
    look: look === undefined ? null : lookOf(look),
    after,
    parts: null,
    give: isOther || reason === "other_key_file" ? "other" : endless ? "private" : "wait",
    span,
  }
}

// How long an old answer can stay in a cache, where the answer gives no time of its own.
const PRIVATE_WAIT_SECONDS = (7 * DAY_MS) / SECOND_MS

// Why a record waits. With the reason `servers`, the last look can be absent, or it can have found nothing
// wrong. A zone with a key and no signature needs a signature, and no correction.
function reasonOf(reason: string, { state, rollover }: ZoneSigning, look: LastLookRow | undefined): Phrase {
  // The steps of a ZSK say nothing about a DS record, so the text does not send to them.
  if (reason === "key_change" && rollover?.role === "zsk") return phrase("zskChange")
  if (reason === "servers" && look === undefined) return phrase("noLook")
  if (reason === "servers" && look !== undefined && isClean(look)) return phrase("nextLook")
  if (reason === "not_served" && state === "key_ready") return phrase("signFirst")
  return wordOf("ds.reason", REASONS, reason)
}

// What the parent showed at the last look, with its time, and no word on what to do. With no look, nothing
// is known, so no line says anything.
function parentLines({ parent }: ZoneSigning, tag: number): SigningLine[] {
  if (parent === undefined) return []
  const at = formatHourOfDate(parent.at * SECOND_MS)
  if (parent.seen === "none") return [line(phrase("parentNone", { at }))]
  if (parent.seen === "other") return [line(phrase("parentOther", { at }), "crimson")]
  if (parent.seen !== "this_key") return [line(phrase("parentUnknown"))]
  const tags = parent.tags ?? []
  if (tags.includes(tag)) return [line(phrase("parentThis", { at, tag }))]
  if (tags.length === 0) return [line(phrase("parentSomeKey", { at }))]
  return [line(phrase("parentOtherTag", { at, count: tags.length, tags: tags.join(", ") }))]
}

const isClean = ({ whole, more, withheld, unconfirmed }: LastLookRow) =>
  whole && !more && !withheld && unconfirmed.length === 0

function lookOf(look: LastLookRow): DsLook {
  const notes: Phrase[] = []
  const hasList = look.unconfirmed.length > 0
  if (look.more) notes.push(phrase("more"))
  if (look.withheld) notes.push(phrase(hasList ? "withheldMore" : "withheld", { count: look.withheld }))
  if (!look.whole) notes.push(phrase(hasList ? "notWhole" : "notWholeEmpty"))
  return {
    head: phrase("lookAt", { at: formatHourOfDate(look.at * SECOND_MS) }),
    servers: look.unconfirmed.map(({ server, origin, reason }, index) => ({
      id: `${index} ${server}`,
      server,
      origin: wordOf("ds.origin", ORIGINS, origin),
      answer: wordOf("ds.doubt", DOUBTS, reason),
    })),
    notes,
  }
}

// "2" and "7 days" of a wait, in the largest unit that fits the whole wait. The part that is over rounds
// down and the whole rounds up, so the two are the same only where the whole wait is over. Null where the
// answer has no numbers.
export function progress(
  wait: { proved_seconds?: number; needed_seconds?: number } | undefined,
  lang: string,
): { done: string; span: string } | null {
  const { proved_seconds: proved, needed_seconds: needed } = wait ?? {}
  if (proved === undefined || needed === undefined || needed <= 0) return null
  const { size, count, span } = spanOf(needed, lang)
  const done = proved >= needed ? count : Math.floor((Math.max(0, proved) * SECOND_MS) / size)
  return { done: new Intl.NumberFormat(lang).format(done), span }
}

function spanOf(seconds: number, lang: string): { size: number; count: number; span: string } {
  const ms = seconds * SECOND_MS
  const [unit, size] =
    ms >= DAY_MS
      ? (["day", DAY_MS] as const)
      : ms >= HOUR_MS
        ? (["hour", HOUR_MS] as const)
        : ms >= MINUTE_MS
          ? (["minute", MINUTE_MS] as const)
          : (["second", SECOND_MS] as const)
  const count = Math.ceil(ms / size)
  return { size, count, span: new Intl.NumberFormat(lang, { style: "unit", unit, unitDisplay: "long" }).format(count) }
}

// "60485 13 2 D4B7..." in its four parts, or null where the text has another form. A digest can stand in
// more than one piece.
export function partsOf(record: string): DsParts | null {
  const [tag, algorithm, digestType, ...digest] = record.trim().split(/\s+/)
  if (tag === undefined || algorithm === undefined || digestType === undefined || digest.length === 0) return null
  return { tag, algorithm, digestType, digest: digest.join("") }
}
