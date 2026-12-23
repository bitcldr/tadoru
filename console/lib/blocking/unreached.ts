// Why a pass over a list reached no body, in the words of the console. The
// last attempt of a list on the blocklists page and each list of the health
// that serves nothing give the same two fields: the kind of what could not be
// reached, and the text of the server. This file gives keys of common.json
// and no English.
import type { Phrase } from "../phrase.ts"
import type { Role } from "../session/store.ts"

// What a pass left: the kind of what it could not reach, absent where it
// reached a body or a gate refused it, and the text of the server.
export type Attempt = { unreached?: string | null; problem?: string | null }

// The kinds of `unreached` that the console has words for. Another kind,
// from a newer server, gets the words of `other` with its own name.
const UNREACHED = new Set([
  "inside",
  "redirected_inside",
  "forbidden",
  "unresolved",
  "unconnected",
  "proxy",
  "status",
  "redirects",
  "answer",
  "file",
  "defect",
])

// Why the last pass reached no list, in plain words, or null where it kept
// a body or a gate refused it.
export function unreachedPhrase(last: Attempt | undefined | null): Phrase | null {
  const kind = last?.unreached
  if (typeof kind !== "string") return null
  return { key: `blocklists.unreached.${UNREACHED.has(kind) ? kind : "other"}`, values: { kind } }
}

// Why the last pass kept nothing: the words of its kind, and for an admin
// the problem of the server under them, which names the address and the
// reason. Every other role reads the words of the server for the kind in the
// problem, so the console gives its own words of the kind alone. A pass with
// no kind, such as a gate that refused the body, gives the problem of the
// server to every role. A role that is not known yet reads as a role that is
// not an admin.
export function failureLines(last: Attempt | undefined | null, role: Role | null): (Phrase | string)[] {
  const kind = unreachedPhrase(last)
  const text = last?.problem || null
  if (kind === null) return text === null ? [] : [text]
  return role === "admin" && text !== null ? [kind, text] : [kind]
}
