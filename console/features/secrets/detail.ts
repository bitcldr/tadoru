// What the detail of a secret says: what it is, what is wrong with it, and how to change it. The words go by
// the name of the secret, because the command of the server does not say what to do before and after it.
import type { ListedEntry, ListedReason, ListedSecret } from "../../lib/api/secret-list.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { isKnown, secretState } from "./view.ts"

const phrase = (key: string, values: Phrase["values"] = {}): Phrase => ({ key: `secrets.${key}`, values })

// The page of the console where a secret changes, with the word of the sidebar that names it.
export type SecretPage =
  | { to: "/settings/node/"; setting: string; page: "nav.node" }
  | { to: "/settings/keys/"; page: "nav.sharedKeys" }
  | { to: "/zones/"; page: "nav.zones" }

export type SecretDetail = {
  about: Phrase
  // What is wrong, or what the state means, and what to correct. Both are absent for a secret that reads.
  wrong: Phrase | null
  fix: Phrase | null
  // How to change it: the page first, and then the command of the host. All three are absent where the state
  // leaves nothing to change.
  how: Phrase | null
  page: SecretPage | null
  command: string | null
}

const thisNode = (setting: string): SecretPage => ({ to: "/settings/node/", setting, page: "nav.node" })

const PAGES: Partial<Record<ListedSecret, SecretPage>> = {
  tls_pkcs12_password: thisNode("tls_pkcs12_password"),
  outbound_proxy_password: thisNode("outbound_proxy_password"),
  tsig_keys: { to: "/settings/keys/", page: "nav.sharedKeys" },
  transfer_identity_key: thisNode("transfer_identity"),
  zone_signing_keys: { to: "/zones/", page: "nav.zones" },
}

// The three whose value the server reads. A new value repairs a file with a wrong one.
const VALUES: ReadonlySet<string> = new Set([
  "tls_pkcs12_password",
  "outbound_proxy_password",
  "oidc_client_secret",
] satisfies ListedSecret[])

// What to correct for each reason. `value` has other words for a key, because nobody types one.
type Fix = "kind" | "hardLink" | "owner" | "mode" | "value" | "disk" | "directoryKind" | "directoryMode" | "missing"
const FIXES = {
  link: "kind",
  hard_link: "hardLink",
  not_a_file: "kind",
  wrong_owner: "owner",
  wrong_mode: "mode",
  empty: "value",
  too_large: "value",
  not_utf8: "value",
  bad_character: "value",
  unread: "disk",
  directory_link: "directoryKind",
  directory_not_a_directory: "directoryKind",
  directory_wrong_owner: "owner",
  directory_wrong_mode: "directoryMode",
  directory_unread: "disk",
  unsettled: "value",
  missing: "missing",
  unfinished: null,
} satisfies Record<ListedReason, Fix | null>

// The keys that the server makes again by itself, each with its own way after the file is gone.
const LOST: Readonly<Record<string, string>> = {
  acme_account_key: "accountKeyLost",
  acme_certificate_key: "certificateKeyLost",
} satisfies Partial<Record<ListedSecret, string>>

export function secretDetail(entry: ListedEntry): SecretDetail {
  const { name, command } = entry
  const known = isKnown(name)
  // The change of the ACME account key signs with the old key, so only a key that is there and reads takes it.
  const noRotation = name === "acme_account_key" && secretState(entry) !== "set"
  return {
    about: phrase(known ? `is.${name}` : "is.other"),
    ...problemOf(entry),
    how: known && !noRotation ? phrase(`how.${name}`) : null,
    page: known ? (PAGES[name] ?? null) : null,
    command: noRotation ? null : (command ?? null),
  }
}

function problemOf(entry: ListedEntry): Pick<SecretDetail, "wrong" | "fix"> {
  const { name, reason } = entry
  const state = secretState(entry)
  if (state === "set") return { wrong: null, fix: null }
  if (state === "notSet")
    return {
      wrong: phrase("none"),
      // The server makes this key by itself, at a time that nobody sees here.
      fix: name === "acme_account_key" ? phrase("fix.firstOrder") : null,
    }
  if (!reason || !Object.hasOwn(FIXES, reason)) {
    return { wrong: reason ? phrase("wrong.other", { reason }) : phrase("wrong.noReason"), fix: null }
  }
  const typed = VALUES.has(name)
  // For a key, the word says that nothing names the key in force, so it needs what a lost key needs.
  const unnamed = reason === "unsettled" && !typed
  const wrong = phrase(unnamed ? "wrong.unsettledKey" : `wrong.${reason}`)
  const fix = unnamed ? "missing" : FIXES[reason]
  // An administrator exists, so nobody needs the token now. The lines of `how` remove it.
  if (fix === null || name === "setup_token") return { wrong, fix: null }
  if (fix === "missing") return { wrong, fix: phrase(`fix.${LOST[name] ?? "missing"}`) }
  if (fix === "value" && !typed)
    return { wrong, fix: phrase(`fix.${name === "zone_signing_keys" ? "zoneKey" : "key"}`) }
  return { wrong, fix: phrase(`fix.${fix}`) }
}
