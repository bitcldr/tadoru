// The change of a key of a signed zone as the tab "Signing" shows it: the steps, what the present one waits
// for, who does not confirm it, and what a person changes at the parent zone. A wrong order at the parent makes
// the zone fail for each resolver that checks signatures. So the edits stand in the order of the server, and
// from the first one that the console does not know, none shows. No React here.
import type { ServerOriginCode, ZoneSigning } from "../../../lib/api/zone-signing.ts"
import { formatHourOfDate } from "../../../lib/format.ts"
import { SECOND_MS } from "../../../lib/hours.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { type DsParts, partsOf, progress } from "./ds.ts"
import { line, type SigningLine, wordOf } from "./view.ts"

type Rollover = NonNullable<ZoneSigning["rollover"]>
type Wait = NonNullable<Rollover["waits"]>[number]
type Missing = NonNullable<Rollover["missing"]>[number]
type Edits = NonNullable<Rollover["parent_edits"]>
type Goal = NonNullable<Rollover["goal"]>

// The change of a key. `head` names the keys. `lines` say what stands and what comes. `steps` is empty where
// nothing says which way the change goes.
export type KeyChangeView = {
  head: Phrase
  chosen: Phrase | null
  steps: KeyStep[]
  lines: SigningLine[]
  waits: KeyWait[]
  missing: MissingView | null
  edits: EditsView | null
}

// A step has "Now", "Done" or no word. Before the present one, a step with something open says nothing.
export type KeyStep = { text: Phrase; mark: "now" | "done" | null }
export type KeyWait = { id: string; lines: Phrase[] }

// Who does not confirm the step. `causes` are about no single server and stand over the list. `notes` count
// what the list leaves out.
export type MissingView = { causes: Phrase[]; servers: MissingServer[]; notes: Phrase[] }
// `ofZone` is false for a server of the parent zone, which can have the address of one of the zone.
export type MissingServer = { id: string; server: string | null; ofZone: boolean; origin: Phrase; answer: Phrase }

// What a person does at the parent zone, one item after the other. Only a record to add can be copied. `isWhole` is
// false where the list ends at an edit that the console does not know.
export type EditsView = {
  title: Phrase
  before: SigningLine[]
  items: EditItem[]
  after: SigningLine[]
  isWhole: boolean
}

// A DS record: its data, the four values that a registrar asks for, and the whole line.
export type EditRecord = { data: string; parts: DsParts | null; text: string }

export type EditItem =
  | { kind: "add"; title: Phrase; record: EditRecord }
  | { kind: "delete"; title: Phrase; first: Phrase; present: EditRecord; records: EditRecord[]; notes: Phrase[] }
  // A person looks at the records at the parent and works by hand. `known` are the records that the server saw
  // and that have to go.
  | { kind: "look"; first: Phrase; present: EditRecord; notes: Phrase[]; known: EditRecord[] }

export type KeyChangeContext = {
  // Whether the zone is frozen, so no step comes.
  frozen: boolean
  lang: string
}

const phrase = (key: string, values: Phrase["values"] = {}): Phrase => ({ key: `zones.signing.steps.${key}`, values })

// What the steps of each way are, by the job of the key and the goal. `parent` is the step of the person.
const PARENT_STEP = 2
const STEPS = {
  ksk: {
    finish: ["shown", "parentFinish", "dsFinish", "dropOld"],
    cancel: ["oldKey", "parentCancel", "dsCancel", "dropNew"],
  },
  csk: {
    finish: ["shown", "parentFinish", "dsFinishCsk", "dropOld"],
    cancel: ["oldKey", "parentCancel", "dsCancel", "dropNew"],
  },
  zsk: { finish: ["shown", "signs", "dropOld"], cancel: ["unsigned", "dropNew"] },
} satisfies Record<string, Record<Goal, readonly string[]>>
const STAGES = { published: true, replaced: true, doubled: true } satisfies Record<Rollover["stage"], true>

const isRole = (role: string): role is keyof typeof STEPS => Object.hasOwn(STEPS, role)

// Whether the console knows each word that says what a choice does.
export const isKnownChange = ({ role, stage, goal }: Rollover): boolean =>
  isRole(role) && Object.hasOwn(STAGES, stage) && (goal === undefined || goal === "finish" || goal === "cancel")

// The texts about the parent zone have a second form for a name with no public parent, where a person changes the
// trust anchors of the resolvers.
type Said = (key: string, values?: Phrase["values"]) => Phrase

// Whether a look asks the parent zone. It asks nobody for a name of local use, and no parent that a route covers. A
// person then has to state what stands there.
const asksParent = ({ parent_kind: kind }: ZoneSigning) => kind !== "local_use" && kind !== "routed"

// Whether no server of the parent answered and an administrator can state what stands there. The next look can
// find the same silence.
const isUnseen = ({ parent_edits: edits, can }: Rollover) =>
  edits?.parent_seen === false && can.includes("confirm_parent")

const saidOf =
  ({ parent_kind: kind }: ZoneSigning): Said =>
  (key, values) =>
    phrase(kind === "local_use" ? `${key}Private` : key, values)

export function keyChange(signing: ZoneSigning, { frozen, lang }: KeyChangeContext): KeyChangeView | null {
  const { rollover } = signing
  if (rollover === undefined) return null
  const said = saidOf(signing)
  const isParent = rollover.role !== "zsk"
  const edits = isParent && rollover.parent_edits ? editsOf(signing, rollover, rollover.parent_edits, said) : null
  return {
    head: headOf(signing, rollover),
    chosen: rollover.goal_since === undefined ? null : phrase("chosen", { at: timeOf(rollover.goal_since) }),
    steps: stepsOf(rollover, said, edits === null || edits.isWhole),
    lines: linesOf(signing, rollover, frozen, isParent ? said : null),
    waits: (rollover.waits ?? []).map((wait, index) =>
      waitOf(wait, index, rollover, { frozen, lang, said, asked: asksParent(signing) }),
    ),
    missing: missingOf(rollover, said),
    edits,
  }
}

const timeOf = (seconds: number) => formatHourOfDate(seconds * SECOND_MS)

// The tags of the two keys, or null where the server does not show both. The old key is in use while the new one
// comes, and the new one is in use while the old one goes.
function tagsOf({ keys }: ZoneSigning, { role }: Rollover): { old: number; new: number } | null {
  const own = keys.filter((key) => key.role === role)
  const active = own.find((key) => key.state === "active")
  const incoming = own.find((key) => key.state === "incoming")
  const outgoing = own.find((key) => key.state === "outgoing")
  if (active === undefined) return null
  if (incoming !== undefined) return { old: active.tag, new: incoming.tag }
  return outgoing === undefined ? null : { old: outgoing.tag, new: active.tag }
}

// The tags of the two keys, where a text can tell the keys apart by them.
export function otherTagsOf(signing: ZoneSigning): { old: number; new: number } | null {
  const tags = signing.rollover === undefined ? null : tagsOf(signing, signing.rollover)
  return tags === null || tags.old === tags.new ? null : tags
}

function headOf(signing: ZoneSigning, rollover: Rollover): Phrase {
  const tags = otherTagsOf(signing)
  if (tags === null) return phrase("headNoTags")
  const { goal, seen } = rollover
  if (goal === "finish") return phrase("headFinish", tags)
  if (goal === "cancel") return phrase("headCancel", tags)
  return phrase(goal === undefined && seen !== undefined ? "headNoGoal" : "headBoth", tags)
}

const goalOf = ({ goal }: Rollover): Goal | null => (goal === "finish" || goal === "cancel" ? goal : null)

// The number of the present step, from 1, or null where nothing says it.
function presentOf(rollover: Rollover): number | null {
  const { role, stage, next } = rollover
  const goal = goalOf(rollover)
  if (goal === null || !isRole(role)) return null
  const isOpen = (...kinds: string[]) => (rollover.waits ?? []).some(({ kind, over }) => !over && kinds.includes(kind))
  if (role === "zsk") {
    // The new key signs from the end of the first step on.
    if (next === "last_step") return stage === "published" && goal === "finish" ? 2 : STEPS.zsk[goal].length
    if (next !== "waits") return null
    if (goal === "cancel") return isOpen("signature") ? 1 : null
    if (stage === "published" && isOpen("dnskey")) return 1
    return stage === "replaced" && isOpen("signature") ? 2 : null
  }
  if (next === "parent") return PARENT_STEP
  if (next === "last_step") return STEPS[role][goal].length
  if (next !== "waits") return null
  if (isOpen("dnskey", "old_key")) return 1
  return isOpen("ds", "signature") ? 3 : null
}

// `isClear` is false where a line says to do nothing more at the parent zone, so no step is the one of now.
function stepsOf(rollover: Rollover, said: Said, isClear: boolean): KeyStep[] {
  const { role, stage } = rollover
  const goal = goalOf(rollover)
  if (goal === null || !isRole(role) || !Object.hasOwn(STAGES, stage)) return []
  const present = presentOf(rollover)
  // The server can do the last step while the old key still waits, or while the parent still needs a record. It also
  // gives no edit where a server of the parent does not answer. So the step of the parent is done only where the wait
  // for the DS record that goes counts or is over.
  const { waits = [], parent_edits: needed } = rollover
  const isWaiting = waits.some(({ kind, over }) => kind === "old_key" && !over)
  const isRight = waits.some(({ kind, over, running }) => kind === "ds" && (over || running))
  const isOpen = (step: number) =>
    role !== "zsk" && (isWaiting ? step <= PARENT_STEP : step === PARENT_STEP && (needed !== undefined || !isRight))
  return STEPS[role][goal].map((key, index) => {
    const step = index + 1
    const isDone = present !== null && step < present && !isOpen(step)
    const isOfParent = key.startsWith("parent") || key.startsWith("ds")
    return {
      text: isOfParent ? said(`step.${key}`) : phrase(`step.${key}`),
      mark: step === present && isClear ? "now" : isDone ? "done" : null,
    }
  })
}

// What stands, and then what comes. `said` is null for a key that no DS record names. For each other key, one line
// keeps a person from the parent zone wherever the server gives no edit to trust: "before that" is about the line
// over it.
function linesOf({ state }: ZoneSigning, rollover: Rollover, frozen: boolean, said: Said | null): SigningLine[] {
  const { role, stage, goal, next, seen, look, looked_at: lookedAt, failing } = rollover
  const lines: SigningLine[] = []
  if (failing) lines.push(line(phrase("failing"), "crimson"))
  const leave = (tone: SigningLine["tone"]) => {
    if (said !== null) lines.push(line(said("leaveParent"), tone))
  }
  if (state !== "signed") {
    lines.push(line(phrase("notSigned"), "crimson"))
    leave("crimson")
    return lines
  }
  if (seen === undefined) lines.push(line(phrase("unread"), "crimson"))
  const later = [
    [role, isRole(role)],
    [stage, Object.hasOwn(STAGES, stage)],
    [goal, goal === undefined || goalOf(rollover) !== null],
  ] as const
  const unknown = later.find(([, isKnown]) => !isKnown)
  if (unknown !== undefined) lines.push(line(phrase("unknown", { word: String(unknown[0]) }), "ochre"))
  if (frozen) lines.push(line(phrase("frozen"), "ochre"))
  if (next === "version") lines.push(line(phrase("version")))
  if (next === "goal") lines.push(line(phrase("goal"), "ochre"))
  if (look === "now" && (next === "goal" || next === "version")) leave("ochre")
  if (look === "stopped") {
    lines.push(line(phrase("lookStopped"), "crimson"))
    leave("crimson")
  } else if (look === "now") {
    if (lookedAt !== undefined) lines.push(line(phrase("lookNow", { at: timeOf(lookedAt) })))
  } else {
    if (lookedAt !== undefined) lines.push(line(phrase("lookOld", { at: timeOf(lookedAt) })))
    // The next look does not help where the server cannot read the change.
    else if (seen !== undefined) lines.push(line(phrase("lookNone")))
    leave("ochre")
  }
  return lines
}

const WAITS = { dnskey: true, signature: true, ds: true, old_key: true } satisfies Record<Wait["kind"], true>

type WaitContext = KeyChangeContext & { said: Said; asked: boolean }

function waitOf(wait: Wait, index: number, rollover: Rollover, { frozen, lang, said, asked }: WaitContext): KeyWait {
  const { look, role } = rollover
  const { kind, over, running, proved_seconds: proved, needed_seconds: needed } = wait
  const spent = progress(wait, lang)
  const name = Object.hasOwn(WAITS, kind) ? kind : "other"
  const values = { word: kind, ...(over ? {} : (spent ?? {})) }
  const lines = [phrase(over ? `waitOver.${name}` : spent === null ? `waitOpen.${name}` : `waitAt.${name}`, values)]
  if (!over) {
    // Of an older look, nobody can say that the time counts or that it stands still.
    if (proved < needed && look === "now" && !running && !frozen) {
      if (kind === "ds" && !asked) lines.push(said("waitStated"))
      else lines.push(phrase(kind === "ds" && isUnseen(rollover) ? "waitStandsUnseen" : "waitStands"))
    }
    if (proved >= needed && look !== "stopped" && !frozen) lines.push(phrase("waitDue"))
    if ((kind === "dnskey" && role !== "zsk") || kind === "old_key") lines.push(said("waitFirst"))
  }
  return { id: `${index} ${kind}`, lines }
}

// Whose servers each reason is about. A new word of the API document stops the build here until it has its texts.
const REASONS = {
  server_list: ["zone", "parent"],
  not_ended: ["zone", "parent"],
  silent: ["zone", "parent"],
  unjudged: ["zone", "parent"],
  changing: ["zone"],
  behind: ["zone"],
  other_signer: ["zone"],
  other_keys: ["zone"],
  names_neither: ["parent"],
  unread_digest: ["parent"],
  too_many: ["parent"],
  names_leaving: ["parent"],
} satisfies Record<Missing["reason"], readonly Missing["of"][]>
const sidesOf = new Map<string, readonly string[]>(Object.entries(REASONS))
const CAUSES = new Set<string>(["server_list", "not_ended"] satisfies Missing["reason"][])
const ORIGINS = { delegation: true, ns: true, notify: true, history: true } satisfies Record<ServerOriginCode, true>

const reasonOf = ({ of, reason }: Missing): Phrase =>
  sidesOf.get(reason)?.includes(of) ? phrase(`reason.${of}.${reason}`) : phrase("reason.other", { word: reason })

// A name of local use has this one too, and no parent zone. So it has a second text.
const isListOfParent = ({ of, reason }: Missing) => of === "parent" && reason === "server_list"

// A server that says nothing for the parent zone can be one of the zone above it, which says who serves the parent.
function originOf({ of, origin, reason }: Missing): Phrase {
  if (origin !== undefined) return wordOf("ds.origin", ORIGINS, origin)
  if (of === "zone") return phrase("ofZone")
  if (of !== "parent") return phrase("reason.other", { word: of })
  return phrase(reason === "silent" ? "ofParentOrAbove" : "ofParent")
}

function missingOf({ missing = [], more = 0, hidden = 0 }: Rollover, said: Said): MissingView | null {
  if (missing.length === 0 && more === 0 && hidden === 0) return null
  const isCause = ({ server, reason }: Missing) => server === undefined && CAUSES.has(reason)
  const notes: Phrase[] = []
  if (more > 0) notes.push(phrase("more", { count: more }))
  if (hidden > 0) notes.push(phrase("hidden", { count: hidden }))
  return {
    causes: missing
      .filter(isCause)
      .map((row) => (isListOfParent(row) ? said("reason.parent.server_list") : reasonOf(row))),
    servers: missing
      .filter((row) => !isCause(row))
      .map((row, index) => ({
        id: `${index} ${row.server ?? row.reason}`,
        server: row.server ?? null,
        ofZone: row.of === "zone",
        origin: originOf(row),
        answer: reasonOf(row),
      })),
    notes,
  }
}

function editsOf(signing: ZoneSigning, rollover: Rollover, edits: Edits, said: Said): EditsView | null {
  const recordOf = (data: string): EditRecord => ({
    data,
    parts: partsOf(data),
    text: `${signing.name} IN DS ${data}`,
  })
  const { steps, look_at_set: byHand, look_at_types: typesAfter } = edits
  const title = said("editsTitle")
  const items: EditItem[] = []
  const after: SigningLine[] = []
  // Nothing is safe after a step that the console cannot show, so the first one ends the list.
  const broken = steps.findIndex(
    ({ action, records, only_after: present }) =>
      records.length === 0 || (action === "add" ? records.length > 1 : action !== "withdraw" || present === undefined),
  )
  const known = broken === -1 ? steps : steps.slice(0, broken)
  const adds = known.filter(({ action }) => action === "add")
  const takes = known.filter(({ action }) => action === "withdraw")
  // Each edit that adds comes before the ones that take away. In another order, the console trusts nothing.
  const isOrdered = known.every(({ action }, index) => (action === "add") === index < adds.length)
  const isWhole = isOrdered && broken === -1
  if (!isOrdered) return { title, before: [], items: [], after: [line(said("editUnknown"), "crimson")], isWhole }
  for (const { records } of adds) {
    for (const data of records) items.push({ kind: "add", title: said("add"), record: recordOf(data) })
  }
  if (broken !== -1) {
    after.push(line(said("editUnknown"), "crimson"))
  } else {
    const [first] = takes
    if (byHand && first?.only_after !== undefined) {
      const goes = goingTag(signing, rollover)
      items.push({
        kind: "look",
        first: said("setFirst"),
        present: recordOf(first.only_after),
        notes:
          goes === null
            ? [phrase("setTypesNoTag"), phrase("setLastNoTag")]
            : [phrase("setTypes", goes), phrase("setLast", goes)],
        known: takes.flatMap(({ records }) => records.map(recordOf)),
      })
    } else {
      if (typesAfter !== undefined) {
        items.push({
          kind: "look",
          first: said("typesFirst"),
          present: recordOf(typesAfter),
          notes: [phrase("types")],
          known: [],
        })
      }
      for (const { records, only_after: present } of takes) {
        if (present === undefined) continue
        items.push({
          kind: "delete",
          title: said("delete", { count: records.length }),
          first: said("onlyAfter"),
          present: recordOf(present),
          records: records.map(recordOf),
          notes: records.length > 1 ? [phrase("together")] : [],
        })
      }
    }
    if (items.length === 0) return null
    // A look asks no resolver of a private name, and no parent zone that a route covers.
    after.push(line(phrase(asksParent(signing) ? "nextLook" : "cannotSee")))
    if (asksParent(signing) && isUnseen(rollover)) after.push(line(phrase("nextLookUnseen")))
  }
  if (items.length === 0) return { title, before: [], items, after, isWhole }
  // The steps of "Stop signing" delete the record that these steps add, and nothing here says that a stop goes on.
  const before = [line({ key: "zones.signing.ds.followStop", values: {} }), line(said("readAgain"))]
  if (signing.parent_kind === "routed") before.unshift(line(phrase("routed"), "ochre"))
  else if (signing.parent_kind === "local_use") before.unshift(line(phrase("local")))
  else if (!edits.parent_seen) before.unshift(line(phrase("unseen"), "ochre"))
  return { title, before, items, after, isWhole }
}

// The tag of the key that goes, for a person who looks for its records by hand. Where the key that stays has the
// same tag, the tag also names the record to keep, so no text gives it.
function goingTag(signing: ZoneSigning, rollover: Rollover): { tag: number } | null {
  const tags = otherTagsOf(signing)
  const goal = goalOf(rollover)
  return tags === null || goal === null ? null : { tag: goal === "finish" ? tags.old : tags.new }
}
