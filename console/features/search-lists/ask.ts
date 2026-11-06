// The address and the form of the search of the lists: which keys of the query string the page
// reads, and the check of the three fields. The design is in docs/07-parity/04-tools.md. The
// component calls `t`, so this file gives keys of common.json and no English.
import { addressForm, isAddress } from "../../lib/address-form.ts"
import type { SearchAsk } from "../../lib/api/search.ts"
import { toAsciiName } from "../../lib/dns-name.ts"
import { textKeys } from "../../lib/nav-target.ts"
import { searchHref, type SearchTarget } from "../../lib/navigation.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { MATCH_TABS, type MatchTab } from "./answer.ts"

// The keys of the address, and the fields of the form. `name` and `type` are as the user typed
// them. `device` is a typed text, and `client` is a device that the user picked by its name, or
// `default`.
export type SearchFields = { name?: string; device?: string; client?: string; type?: string }

// The keys of the address: the fields, and the tab of "Rules that cover the name". The tab is a
// view key, so a new search leaves it out, and the page opens its first tab with a match.
export type SearchView = SearchFields & { tab?: MatchTab }

// The error of each field that the check refuses.
export type FieldErrors = { name?: Phrase; device?: Phrase }

export type AskCheck = { ok: true; ask: SearchAsk } | { ok: false; errors: FieldErrors }

// The name of clients.toml for every other device.
const DEFAULT = "default"

// The keys of the page in the query string (ADR-045.4). With both `device` and `client`, the page
// keeps `device`, so the console never sends both. A tab that the page does not have goes.
export function searchParams(search: Record<string, unknown>): SearchView {
  const fields = textKeys(search, ["name", "device", "client", "type"])
  if (fields.device !== undefined) delete fields.client
  const tab = MATCH_TABS.find((each) => each === search.tab)
  return tab === undefined ? fields : { ...fields, tab }
}

// What "Search" does with the address. Other fields go to their own address, so Back goes to
// the search before. The fields of the address search again in place. That search drops the tab
// of the address, so the new answer opens on the tab of its own rule (decision 214).
export type SearchMove = { kind: "go" } | { kind: "again"; dropTab: boolean }

export function searchMove(view: SearchView, next: SearchTarget): SearchMove {
  const { tab, ...fields } = view
  const same = JSON.stringify(searchHref(next).search) === JSON.stringify(searchHref(fields).search)
  return same ? { kind: "again", dropTab: tab !== undefined } : { kind: "go" }
}

const phrase = (key: string): Phrase => ({ key, values: {} })

// The ask of the three fields, or the error of each field that it refuses. A Unicode name goes as
// its A-label. An address goes as `device`, but not an IPv4 address in the compatible IPv6 form. A picked device goes as `client`, also one that the
// list does not hold, because the server names a device that clients.toml lost. A typed text that
// names a device of the list, or `default`, goes as `client` too. `devices` are the names of
// GET /api/clients, or null while they read or after a failed read. An empty type sends none, and
// the server reads it as A.
export function askOf(fields: SearchFields, devices: readonly string[] | null): AskCheck {
  const errors: FieldErrors = {}
  const typed = fields.name?.trim() ?? ""
  const ascii = toAsciiName(typed)
  if (typed === "") errors.name = phrase("search.nameMissing")
  else if (!ascii.ok) errors.name = phrase("search.nameInvalid")
  const device = deviceOf(fields, devices)
  if (device.kind === "error") errors.device = device.error
  if (!ascii.ok || device.kind === "error") return { ok: false, errors }
  const type = fields.type?.trim() ?? ""
  const kept = type === "" ? {} : { type }
  return {
    ok: true,
    ask:
      device.kind === "device"
        ? { name: ascii.name, device: device.text, ...kept }
        : { name: ascii.name, client: device.text, ...kept },
  }
}

type DevicePick = { kind: "device" | "client"; text: string } | { kind: "error"; error: Phrase }

function deviceOf({ device, client }: SearchFields, devices: readonly string[] | null): DevicePick {
  const picked = client?.trim() ?? ""
  if (device === undefined && picked !== "") return { kind: "client", text: picked }
  const text = device?.trim() ?? ""
  if (text === "") return { kind: "error", error: phrase("search.deviceMissing") }
  if (isAddress(text)) {
    return compatible(text) ? { kind: "error", error: phrase("search.deviceInvalid") } : { kind: "device", text }
  }
  if (text === DEFAULT || (devices ?? []).includes(text)) return { kind: "client", text }
  return { kind: "error", error: phrase("search.deviceInvalid") }
}

// Whether an IPv6 address holds an IPv4 address in the compatible form, such as ::192.0.2.1: six
// groups of zero, then the IPv4 address. The server refuses it, because no rule of clients.toml
// can name it. The unspecified address :: and the loopback ::1 are not such a form. An IPv4
// address written as IPv6 (::ffff:192.0.2.1) passes, and the server reads it as IPv4.
function compatible(text: string): boolean {
  if (!text.includes(":")) return false
  const groups = addressForm(text).split(":")
  const tail = groups.slice(6).join(":")
  return groups.slice(0, 6).every((group) => group === "0") && tail !== "0:0" && tail !== "0:1"
}
