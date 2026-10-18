// The rules of the devices page: the rows of the devices table, the rows of
// the groups table, and whether the server names any device. The design is in
// docs/03-filter/03-devices.md. The component calls `t`, so this file gives
// keys of common.json and no English.
import type { DevicePolicy } from "../api/devices.ts"
import type { Phrase } from "../phrase.ts"
import { DEFAULT_DEVICE, present } from "../queries/rows.ts"

type Group = DevicePolicy["groups"][number]

// A device that clients.toml names, or the row of every other device.
export type DeviceRow =
  { kind: "named"; name: string; group: string } | { kind: "every-other"; label: Phrase; group: string }

// The lists of a group. `label` is "All lists" or "No lists", or null when
// the ids say it all. `ids` shows in small text under "All lists".
export type ListsCell = { label: Phrase | null; ids: string[] }

// The answer to a blocked name, and the addresses of the `address` mode.
export type AnswerCell = { mode: Phrase; addresses: string[] }

export type GroupRow = {
  name: string
  devices: number
  blocking: Phrase & { color: "ochre" | null }
  lists: ListsCell
  rules: Phrase
  answer: AnswerCell
  also: Phrase[]
}

// The devices in the order of the server. The client `default` is every
// device that clients.toml does not name, so it comes last, as "Every other
// device", and not as one device.
export function deviceRows(policy: DevicePolicy): DeviceRow[] {
  const rows: DeviceRow[] = []
  let everyOther: DeviceRow | null = null
  for (const client of policy.clients) {
    if (client.name === DEFAULT_DEVICE) {
      everyOther = { kind: "every-other", label: { key: "devices.everyOther", values: {} }, group: client.group }
    } else {
      rows.push({ kind: "named", name: client.name, group: client.group })
    }
  }
  if (everyOther) rows.push(everyOther)
  return rows
}

// One row for each group, in the order of the server, `default` first. The
// client `default` counts as one device of its group.
export function groupRows(policy: DevicePolicy): GroupRow[] {
  return policy.groups.map((group) => ({
    name: group.name,
    devices: policy.clients.filter((client) => client.group === group.name).length,
    blocking: group.blocking
      ? { key: "devices.blockingOn", values: {}, color: null }
      : { key: "devices.blockingOff", values: {}, color: "ochre" },
    lists: listsOf(group),
    rules: rulesOf(group),
    answer: answerOf(group),
    also: alsoOf(group),
  }))
}

// "All lists" follows a list that the server adds later, so it keeps its
// word, with the ids it holds now. Any other word of the server shows the
// ids, because they say what the group uses.
function listsOf(group: Group): ListsCell {
  if (group.sources === "all") return { label: { key: "devices.allLists", values: {} }, ids: group.resolved_sources }
  if (group.resolved_sources.length === 0) return { label: { key: "devices.noLists", values: {} }, ids: [] }
  return { label: null, ids: group.resolved_sources }
}

function rulesOf(group: Group): Phrase {
  if (group.blocks === 0 && group.allows === 0) return { key: "devices.noRules", values: {} }
  return { key: "devices.ownRules", values: { blocks: group.blocks, allows: group.allows } }
}

const MODES = new Set(["zero", "nodata", "nxdomain", "address"])

// With no mode, blocking.toml decides the answer, so the page says
// "Default". A mode that a newer server sends shows as it comes.
function answerOf(group: Group): AnswerCell {
  const mode = group.mode
  if (!present(mode)) return { mode: { key: "devices.mode.default", values: {} }, addresses: [] }
  if (!MODES.has(mode)) return { mode: { key: "devices.mode.other", values: { mode } }, addresses: [] }
  const addresses = mode === "address" ? [group.block_v4, group.block_v6].filter(present) : []
  return { mode: { key: `devices.mode.${mode}`, values: {} }, addresses }
}

const RELAY_KEYS: Readonly<Record<string, string>> = {
  block: "devices.part.relayBlock",
  allow: "devices.part.relayAllow",
}

// The extra parts that the group sets. An absent part is left out, because
// blocking.toml decides it.
function alsoOf(group: Group): Phrase[] {
  const parts: Phrase[] = []
  if (typeof group.cname_blocking === "boolean") {
    parts.push({ key: group.cname_blocking ? "devices.part.cnameOn" : "devices.part.cnameOff", values: {} })
  }
  if (typeof group.canary === "boolean") {
    parts.push({ key: group.canary ? "devices.part.canaryOn" : "devices.part.canaryOff", values: {} })
  }
  const relay = group.private_relay
  if (present(relay)) {
    const key = RELAY_KEYS[relay]
    parts.push(key ? { key, values: {} } : { key: "devices.part.relayOther", values: { value: relay } })
  }
  return parts
}

// True when clients.toml names no device, so the server sends `default`
// alone. The page then shows its empty state above the groups table.
export function isUnnamed(policy: DevicePolicy): boolean {
  return policy.clients.every((client) => client.name === DEFAULT_DEVICE)
}
