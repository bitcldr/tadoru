// What the Sign-in page shows of its answer, as pure functions, so a test holds each state.
import type { ClientSecretState } from "../../lib/api/sign-in-settings.ts"
import type { Field } from "../../lib/drafts/fields.ts"
import { sameSetting } from "../../lib/drafts/values.ts"

// The settings that name a provider. With none of them set, there is no provider to show.
const NAMES = ["oidc.name", "oidc.issuer", "oidc.metadata_url", "oidc.client_id"]

// Whether the file names a provider. One of the settings is enough: a file that somebody began by hand still
// shows what it holds.
export function hasProvider(flat: Readonly<Record<string, unknown>>): boolean {
  return NAMES.some((key) => typeof flat[key] === "string" && flat[key] !== "")
}

// Whether a setting has another value than its default. With no default from the server, it is not known, so it
// counts as no change.
export function changesDefault(fields: readonly Field[], flat: Readonly<Record<string, unknown>>): boolean {
  return fields.some(
    (field) => field.initial !== undefined && !sameSetting(field, flat[field.key] ?? field.initial, field.initial),
  )
}

const SECRET_WORDS: Record<ClientSecretState, { key: string; wrong: boolean }> = {
  absent: { key: "signIn.secret.absent", wrong: false },
  ready: { key: "signIn.secret.ready", wrong: false },
  other_provider: { key: "signIn.secret.otherProvider", wrong: true },
  unreadable: { key: "signIn.secret.unreadable", wrong: true },
}

// The words of the state of the client secret, and whether the state stops a login. null for a word that this
// console does not know, which the page shows as it came.
export function secretWords(state: string): { key: string; wrong: boolean } | null {
  return Object.hasOwn(SECRET_WORDS, state) ? SECRET_WORDS[state as ClientSecretState] : null
}
