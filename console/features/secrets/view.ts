// What the page Secrets shows of each entry of the list, as pure functions. No value of a secret comes here,
// because the server sends none, and a field that this file does not name never shows.
import type { ListedEntry, ListedSecret, SecretScope } from "../../lib/api/secret-list.ts"
import { formatAge } from "../../lib/format.ts"
import type { Phrase } from "../../lib/phrase.ts"

const phrase = (key: string, values: Phrase["values"] = {}): Phrase => ({ key: `secrets.${key}`, values })

// Each name has its words. A name of a newer server shows as it is.
const NAMES = {
  tls_pkcs12_password: true,
  outbound_proxy_password: true,
  oidc_client_secret: true,
  tsig_keys: true,
  acme_account_key: true,
  acme_certificate_key: true,
  self_signed_key: true,
  transfer_identity_key: true,
  zone_signing_keys: true,
  setup_token: true,
} satisfies Record<ListedSecret, true>

const SCOPES = { node: true, cluster: true } satisfies Record<SecretScope, true>

export type SecretState = "set" | "notSet" | "unreadable" | "unknown"

export type SecretRow = {
  name: string
  label: Phrase | string
  state: SecretState
  // The time of the last change, in epoch milliseconds. Only a secret that is set and reads has one.
  changedAt: number | null
  scope: Phrase | string
}

export const isKnown = (name: string): name is ListedSecret => Object.hasOwn(NAMES, name)

// The reason comes first. An entry that the server did not look at has `set: true` too, and nobody knows if
// such a secret is set.
export function secretState({ set, readable, reason }: ListedEntry): SecretState {
  if (reason === "unfinished") return "unknown"
  if (!readable) return "unreadable"
  return set ? "set" : "notSet"
}

export function secretRow(entry: ListedEntry): SecretRow {
  const { name, scope, changed_at: changedAt } = entry
  const state = secretState(entry)
  return {
    name,
    label: isKnown(name) ? phrase(`name.${name}`) : name,
    state,
    changedAt: state === "set" && typeof changedAt === "number" ? changedAt * 1000 : null,
    scope: Object.hasOwn(SCOPES, scope) ? phrase(`scope.${scope}`) : scope,
  }
}

// The age of a secret, such as "8 months ago", and null where the row has none.
export function ageOf({ state, changedAt }: SecretRow, now: number, lang: string): Phrase | string | null {
  if (state !== "set") return null
  return changedAt === null ? phrase("noTime") : formatAge(changedAt, now, lang)
}
