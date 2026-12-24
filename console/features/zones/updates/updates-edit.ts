// The rules of the drawer "Dynamic updates" of one primary zone: what the form holds, its checks, the
// body of the save, where a refusal shows, and what a new read of the zone does to the form. A save
// sends the whole list of rules, so no part of a rule can go missing on the way, and no save can put
// back a rule that another change took out. The component calls `t`, so this file gives keys of
// common.json and no English.
import type { Problem } from "../../../lib/api/problem.ts"
import type { Applied } from "../../../lib/api/settings.ts"
import type { UpdateAgingRow, UpdateAllowRow, UpdateRow } from "../../../lib/api/zones.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import { sameValue } from "../../../lib/drafts/values.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { linesOf, transfersStep, type TransfersStep } from "../transfers/transfers.ts"

// Who sends the updates of a rule. A rule asks for exactly what its choice names, so a cleared field
// is an error and never a wider rule.
export type SenderChoice = "networks" | "keys" | "both"
export const SENDER_CHOICES: readonly SenderChoice[] = ["networks", "keys", "both"]

export type TypesChoice = "these" | "every"
export const TYPES_CHOICES: readonly TypesChoice[] = ["these", "every"]

const EVERY_TYPE = "*"

// The texts of a rule, one entry on each line. The text under a choice that does not show stays, and
// goes in no body. A choice that is null is one that the user did not make yet.
export type RuleFields = {
  sender: SenderChoice | null
  networks: string
  keys: string
  names: string
  types: TypesChoice | null
  typeList: string
  // The value in force, also where the file has no `udp`.
  udp: boolean
}

// One rule of the form. `id` stays the same while other rules come and go, so an error and a refusal
// find their rule. `read` is the rule as it came, and null for a new one. `at` is its place in the
// read. `fields` is null for a rule that the form cannot show whole: the user keeps it or removes it.
export type RuleForm = {
  id: string
  at: number | null
  read: UpdateAllowRow | null
  fields: RuleFields | null
}

export type AgingFields = { on: boolean; noRefresh: string; refresh: string }

export type UpdatesInputs = { rules: readonly RuleForm[]; aging: AgingFields }

// The time that the server takes for one that the file leaves out, as the fields write it.
const DEFAULT_INTERVAL = "7d"

// Whether the console can change the rules of a read with no loss. It cannot where the server did not
// read them, and where the read holds a part outside the rules, or a kind of value, that the console
// does not know. A save of the whole list can then drop what the console did not see.
export function canEditUpdates(update: UpdateRow | undefined): update is UpdateRow {
  if (update === undefined) return false
  const { allow, aging, ...others } = update
  if (Object.keys(others).length > 0) return false
  if (allow !== null && !(Array.isArray(allow) && allow.every(isRule))) return false
  return aging === null || isAging(aging)
}

function isRule(rule: unknown): boolean {
  if (!isObject(rule)) return false
  const lists = [rule.from, rule.key, rule.names, rule.types]
  if (!lists.every((list) => list === undefined || isTexts(list))) return false
  return rule.udp === undefined || typeof rule.udp === "boolean"
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function isTexts(list: unknown): boolean {
  return Array.isArray(list) && list.every((entry) => typeof entry === "string")
}

function isAging(aging: unknown): boolean {
  if (!isObject(aging)) return false
  const { no_refresh_interval: noRefresh, refresh_interval: refresh, ...others } = aging
  return [noRefresh, refresh].every(isTime) && Object.keys(others).length === 0
}

function isTime(time: unknown): boolean {
  return time === null || typeof time === "string"
}

// The inputs from the read.
export function updatesInputs(update: UpdateRow): UpdatesInputs {
  const rules = (update.allow ?? []).map((read, at) => ({ id: `rule-${at}`, at, read, fields: fieldsOf(read) }))
  const { aging } = update
  return {
    rules,
    aging: {
      on: aging !== null,
      noRefresh: aging === null ? DEFAULT_INTERVAL : (aging.no_refresh_interval ?? ""),
      refresh: aging === null ? DEFAULT_INTERVAL : (aging.refresh_interval ?? ""),
    },
  }
}

// The fields of a rule, or null where they cannot hold it whole: a part that the console does not know,
// which can change what the known parts mean, or an entry that a line of a text field changes.
function fieldsOf(rule: UpdateAllowRow): RuleFields | null {
  const { from = [], key = [], names = [], types = [], udp, ...others } = rule
  if (Object.keys(others).length > 0) return null
  if (![from, key, names, types].every((list) => sameValue(linesOf(list.join("\n")), list))) return null
  const keyed = key.length > 0
  const every = types.includes(EVERY_TYPE)
  return {
    sender: keyed ? (from.length > 0 ? "both" : "keys") : from.length > 0 ? "networks" : null,
    networks: from.join("\n"),
    keys: key.join("\n"),
    names: names.join("\n"),
    types: every ? "every" : "these",
    typeList: types.filter((type) => type !== EVERY_TYPE).join("\n"),
    udp: udp ?? keyed,
  }
}

// The rules with one more, which holds nothing that the user did not write or choose.
export function withNewRule(rules: readonly RuleForm[]): RuleForm[] {
  const taken = new Set(rules.map(({ id }) => id))
  let count = 0
  while (taken.has(`new-${count}`)) count += 1
  const fields = { sender: null, networks: "", keys: "", names: "", types: null, typeList: "", udp: false }
  return [...rules, { id: `new-${count}`, at: null, read: null, fields }]
}

export function withoutRule(rules: readonly RuleForm[], id: string): RuleForm[] {
  return rules.filter((rule) => rule.id !== id)
}

// The rules with a change of the fields of one. A rule that loses its keys takes no UDP, because an
// address over UDP proves nothing. The user can turn it on again.
export function withFields(rules: readonly RuleForm[], id: string, change: Partial<RuleFields>): RuleForm[] {
  return rules.map((rule) => {
    if (rule.id !== id || rule.fields === null) return rule
    const fields = { ...rule.fields, ...change }
    if (isKeyed(rule.fields.sender) && !isKeyed(fields.sender)) fields.udp = false
    return { ...rule, fields }
  })
}

function isKeyed(sender: SenderChoice | null): boolean {
  return sender === "keys" || sender === "both"
}

// True where the change of the sender took UDP from a rule of the read, so the form says it.
export function lostUdp({ read, fields }: RuleForm): boolean {
  if (read === null || fields === null) return false
  const before = fieldsOf(read)
  return before !== null && isKeyed(before.sender) && before.udp && fields.sender === "networks" && !fields.udp
}

// The checks before the review, by the id of a rule and its field, such as "rule-0.networks", and by
// "aging" and "aging.noRefresh". The server checks the form of each network, key, name, type and time.
export type RuleField = "sender" | "networks" | "keys" | "names" | "types" | "typeList" | "udp"
export type UpdatesErrors = Readonly<Record<string, Phrase>>

export function updatesErrors(update: UpdateRow, inputs: UpdatesInputs): UpdatesErrors {
  const errors: Record<string, Phrase> = {}
  for (const { id, fields } of inputs.rules) {
    if (fields === null) continue
    const say = (field: RuleField, key: string) => {
      errors[`${id}.${field}`] = { key: `zones.updates.error.${key}`, values: {} }
    }
    if (fields.sender === null) say("sender", "sender")
    if (asksNetworks(fields) && linesOf(fields.networks).length === 0) say("networks", "networks")
    if (isKeyed(fields.sender) && linesOf(fields.keys).length === 0) say("keys", "keys")
    if (linesOf(fields.names).length === 0) say("names", "names")
    if (fields.types === null) say("types", "types")
    if (fields.types === "these") {
      const types = linesOf(fields.typeList)
      if (types.length === 0) say("typeList", "typeList")
      else if (types.includes(EVERY_TYPE)) say("typeList", "everyInList")
    }
  }
  const { aging, rules } = inputs
  const both = aging.noRefresh.trim() === "" && aging.refresh.trim() === ""
  if (aging.on && rules.length === 0 && Object.keys(agingBody(update.aging, aging)).length > 0) {
    // The aging of the read goes with the last rule. Any other aging needs a rule.
    errors.aging = { key: "zones.updates.error.agingNoRule", values: {} }
  } else if (aging.on && update.aging === null && both) {
    // Two times left out write nothing, so the server leaves the aging off.
    errors["aging.noRefresh"] = { key: "zones.updates.error.agingEmpty", values: {} }
  }
  return errors
}

function asksNetworks({ sender }: RuleFields): boolean {
  return sender === "networks" || sender === "both"
}

// A rule as the body sends it, with each part of a rule that the form does not show.
export type UpdateRuleBody = UpdateAllowRow

// The body of PATCH /api/zones/{id}, with only the keys that change. `update.allow` is the whole list,
// and an empty one closes the zone. A null takes a time or the whole aging out of the file.
export type UpdatesBody = {
  "update.allow"?: UpdateRuleBody[]
  "update.aging"?: null
  "update.aging.no_refresh_interval"?: string | null
  "update.aging.refresh_interval"?: string | null
}

export function updatesBody(update: UpdateRow, inputs: UpdatesInputs): UpdatesBody {
  const rules = inputs.rules.map(ruleBody)
  const allow = sameValue(rules, update.allow ?? []) ? {} : { "update.allow": rules }
  // The server takes no aging with no rule, so the aging goes with the last one.
  const aging = rules.length === 0 ? { ...inputs.aging, on: false } : inputs.aging
  return { ...allow, ...agingBody(update.aging, aging) }
}

function agingBody(read: UpdateAgingRow | null, { on, noRefresh, refresh }: AgingFields): UpdatesBody {
  if (!on) return read === null ? {} : { "update.aging": null }
  const body: UpdatesBody = {}
  const first = timeOf(noRefresh)
  const second = timeOf(refresh)
  if (first !== (read?.no_refresh_interval ?? null)) body["update.aging.no_refresh_interval"] = first
  if (second !== (read?.refresh_interval ?? null)) body["update.aging.refresh_interval"] = second
  return body
}

function timeOf(text: string): string | null {
  const time = text.trim()
  return time === "" ? null : time
}

// One rule for the body. A part that did not change goes as it came. Each list goes only where the
// choice of the sender asks for it.
function ruleBody({ read, fields }: RuleForm): UpdateRuleBody {
  if (fields === null) return read ?? {}
  const { sender, names, types, typeList } = fields
  const rule: UpdateRuleBody = {}
  if (asksNetworks(fields)) rule.from = linesOf(fields.networks)
  if (isKeyed(sender)) rule.key = linesOf(fields.keys)
  if (read?.names !== undefined || names !== "") rule.names = linesOf(names)
  const before = read === null ? null : fieldsOf(read)
  if (before !== null && before.types === types && sameValue(linesOf(before.typeList), linesOf(typeList))) {
    if (read?.types !== undefined) rule.types = read.types
  } else if (types !== null) {
    rule.types = types === "every" ? [EVERY_TYPE] : linesOf(typeList)
  }
  const udp = udpBody(read, before, fields)
  return udp === undefined ? rule : { ...rule, udp }
}

// The `udp` of a rule. With no `udp`, the server takes UDP with a key and not without one, so a new
// key alone turns it on. Where the sender or the switch changed, the body names each value that is
// not this default. Else it goes as it came.
function udpBody(read: UpdateAllowRow | null, before: RuleFields | null, fields: RuleFields): boolean | undefined {
  if (before !== null && before.sender === fields.sender && before.udp === fields.udp) return read?.udp
  return fields.udp === isKeyed(fields.sender) ? undefined : fields.udp
}

// True where the form holds a change. Aging that is on with no time gives an empty body, and it is a
// change too, so the check can name it.
export function updatesEdited(update: UpdateRow, inputs: UpdatesInputs): boolean {
  return Object.keys(updatesBody(update, inputs)).length > 0 || switched(update, inputs)
}

function switched(update: UpdateRow, { aging }: UpdatesInputs): boolean {
  return aging.on !== (update.aging !== null)
}

// What a new read of the zone does to the form. `opened` is the read that the inputs stand on.
// `fresh` gives the inputs over the new read: each part that the user did not change takes its new
// value. `moved` is a change of a part that the user changed too, and `unread` a read that the
// console cannot change. Then no save can go, because it can bring back what the other change took out.
export type NewRead = { kind: "fresh"; inputs: UpdatesInputs } | { kind: "moved" } | { kind: "unread" }

export function overNewRead(opened: UpdateRow, read: UpdateRow | undefined, inputs: UpdatesInputs): NewRead {
  if (!canEditUpdates(read)) return { kind: "unread" }
  const sameRules = sameValue(opened.allow ?? [], read.allow ?? [])
  const sameAging = sameValue(opened.aging, read.aging)
  const { "update.allow": allow, ...aging } = updatesBody(opened, inputs)
  const last = allow !== undefined && allow.length === 0
  const agingTouched = last || switched(opened, inputs) || Object.keys(aging).length > 0
  if ((allow !== undefined && !sameRules) || (agingTouched && !sameAging)) return { kind: "moved" }
  const fresh = updatesInputs(read)
  return {
    kind: "fresh",
    inputs: {
      rules: allow === undefined ? fresh.rules : inputs.rules,
      aging: agingTouched ? inputs.aging : fresh.aging,
    },
  }
}

// Where the words of a refusal show: at a field of a rule, at the top of a rule, at a time of the
// aging, or above the form.
export type UpdatesPlace =
  | { kind: "rule"; id: string; field: RuleField | null }
  | { kind: "aging"; field: "noRefresh" | "refresh" }
  | { kind: "above" }

const ABOVE: UpdatesPlace = { kind: "above" }

// The field of each member of a rule, where the form shows it.
const MEMBER_FIELDS: Readonly<Record<string, (fields: RuleFields) => RuleField | null>> = {
  from: (fields) => (asksNetworks(fields) ? "networks" : null),
  key: (fields) => (isKeyed(fields.sender) ? "keys" : null),
  names: () => "names",
  types: (fields) => (fields.types === "these" ? "typeList" : "types"),
  udp: () => "udp",
}

// The place of a setting that the server names, such as `update.allow[1].key[0]`. The server counts
// from 0 in the list that it got, which holds no removed rule, so `rules` are the rules of the form
// that the save sent, in their order.
export function updatesPlace(setting: string | undefined, { rules, aging }: UpdatesInputs): UpdatesPlace {
  const found = /^update\.allow\[(\d+)\](?:\.(\w+))?/.exec(setting ?? "")
  if (found !== null) {
    const rule = rules[Number(found[1])]
    if (rule === undefined) return ABOVE
    const member = found[2] ?? ""
    const field = rule.fields !== null && Object.hasOwn(MEMBER_FIELDS, member) ? MEMBER_FIELDS[member] : undefined
    return { kind: "rule", id: rule.id, field: rule.fields === null ? null : (field?.(rule.fields) ?? null) }
  }
  if (!aging.on) return ABOVE
  if (setting === "update.aging.no_refresh_interval") return { kind: "aging", field: "noRefresh" }
  if (setting === "update.aging.refresh_interval") return { kind: "aging", field: "refresh" }
  return ABOVE
}

// What the drawer does with the outcome of a save: the steps of the transfers, with its own toast. A
// refusal carries the setting that the server names, and the form finds its place (updatesPlace). A
// replay holds the first refusal in its detail, so it names no setting and shows above the form.
export type UpdatesStep =
  Exclude<TransfersStep, { kind: "form" }> | { kind: "form"; problem: Problem; setting: string | undefined }

export function updatesStep(outcome: SentOutcome<Applied>, name: string): UpdatesStep {
  if (outcome.kind === "saved") {
    const { revision } = outcome.answer
    const phrase = { key: "zones.updates.saved", values: { name, revision } }
    return { kind: "close", notice: { kind: "saved", phrase, revision }, leave: false }
  }
  if (outcome.kind === "refused") {
    const { problem, replay } = outcome
    return { kind: "form", problem, setting: replay ? undefined : problem.setting }
  }
  const step = transfersStep(outcome, name)
  return step.kind === "form" ? { kind: "form", problem: step.problem, setting: undefined } : step
}
