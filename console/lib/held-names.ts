// The names that the server gives no answer for because of their signing, and where no zone that is on
// stands: `withheld_names` of GET /api/health. The overview and the Zones page say the same of a name,
// so the rules are here. This file gives keys of common.json and no words.
import type { Health } from "./api/health.ts"
import type { ZoneRow } from "./api/zones.ts"
import type { Phrase } from "./phrase.ts"
import { zoneName } from "./record-line.ts"
import { plainZone } from "./session/rights.ts"

export type WithheldName = NonNullable<Health["withheld_names"]>[number]
type Reason = WithheldName["reason"]

// What a person does about a name. `off`: a zone of the name is turned off, so the way out is to turn
// it on, and no decision about its signing. `on`: the two reads do not fit, because the server lists no
// name with a zone that is on. `stub` and `localRoot`: such a zone has the name, and it is not the zone
// that was signed, so its page says nothing of the hold. `decide`: no zone has the name, so an
// administrator brings the zone back or gives the name up. `retries` and `log` have no decision to take. `unread`: nobody knows if a zone has the
// name, so the page sends nobody to a decision.
export type HeldStep = "off" | "on" | "stub" | "localRoot" | "decide" | "retries" | "log" | "unread"

export type HeldName = {
  // As the pages show it, with no final dot.
  name: string
  why: Phrase
  step: HeldStep
  // The id of the zone with this name, which the page links to.
  zone?: string
}

// What to do for each reason of a name with no zone. The server gives only the first three today, and the
// others for a zone that is there. A new reason of the server fails the type check
// until it has its step and its words.
const STEPS = {
  signing_held: "decide",
  signed_before: "decide",
  signing_owed: "retries",
  signing_lost: "log",
  signing_files: "log",
  waits_for_signature: "log",
  not_served: "log",
  other: "log",
} satisfies Record<Reason, HeldStep>

// The kinds of zone that the server does not sign and that do not end a hold of their name.
const APART: Partial<Record<string, HeldStep>> = { stub: "stub", local_root: "localRoot" }

// The names with what to do. `zones` is the list of the zones, or null where it did not read or where
// the account cannot see each zone.
export function heldNames(names: readonly WithheldName[], zones: readonly ZoneRow[] | null): HeldName[] {
  return names.map(({ name, reason }) => {
    const known = Object.hasOwn(STEPS, reason)
    const why: Phrase = known
      ? { key: `zones.held.why.${reason}`, values: {} }
      : { key: "zones.held.why.newer", values: { reason } }
    const held = { name: zoneName(name), why }
    if (zones === null) return { ...held, step: "unread" }
    const named = zones.filter((each) => plainZone(each.name) === plainZone(name))
    const zone = named.find((each) => APART[each.kind] === undefined)
    if (zone) return { ...held, step: zone.enabled ? "on" : "off", zone: zone.id }
    const step = known ? STEPS[reason] : "log"
    return { ...held, step: (step === "decide" && named[0] && APART[named[0].kind]) || step }
  })
}

// The command that ends the signing of a name with no zone. A name can hold a character that a shell
// reads, such as "$", so such a name goes in quotes.
export function leaveCommand(name: string): string {
  const word = /^[\w.-]+$/.test(name) ? name : `'${name.replaceAll("'", `'\\''`)}'`
  return `tadoru zone signing override ${word} --leave`
}
