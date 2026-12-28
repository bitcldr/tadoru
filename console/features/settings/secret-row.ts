// What the row of a secret shows, by the rights and by the read of the secrets, as pure functions, so a
// test holds each state. The read takes an
// operator or an admin, and the write and the clear an admin alone.

import type { Problem } from "../../lib/api/problem.ts"
import type { NodeSecret, SecretName } from "../../lib/api/secrets.ts"
import { can } from "../../lib/session/rights.ts"
import { isAdmin, type Session } from "../../lib/session/store.ts"

// The read of GET /api/node/secrets, as the query gives it.
export type SecretRead =
  { kind: "loading" } | { kind: "failed"; problem: Problem } | { kind: "ready"; secrets: readonly NodeSecret[] }

// "pair": a new PKCS #12 file with its password, in one request. Only the password of that file has
// it.
export type SecretAction = "set" | "change" | "pair" | "clear"

export type SecretState = "set" | "notSet" | "unreadable"

// Why a set secret does not read, as the row words it. "unsettled": the last change did not end in
// a known state. "directory": secrets/ or secrets/node/ is wrong, so every secret has the same word.
// "file": the file of the secret itself, or a word that this console does not know.
export type UnreadableWhy = "file" | "directory" | "unsettled"

// "hidden": a server without the routes (404), or a list without this secret. "viewer": the row
// shows its label and the line that says who sees the state, with no read. "state": the state, the
// time of the last change in epoch milliseconds, and the buttons of the account. An operator gets no
// button and the line that an admin can change it (`adminOnly`).
export type SecretRow =
  | { kind: "hidden" }
  | { kind: "viewer" }
  | { kind: "loading" }
  | { kind: "failed"; problem: Problem }
  | {
      kind: "state"
      state: SecretState
      changedAt: number | null
      // Only where the state is unreadable.
      why: UnreadableWhy | null
      actions: SecretAction[]
      adminOnly: boolean
    }

// The route takes the right to change the node. Who can only view it sends no read.
export function readsSecrets(session: Session | null): boolean {
  return can(session, "node", "modify")
}

export function secretRow(name: SecretName, session: Session | null, read: SecretRead): SecretRow {
  if (!readsSecrets(session)) return { kind: "viewer" }
  if (read.kind === "loading") return { kind: "loading" }
  if (read.kind === "failed") return read.problem.status === 404 ? { kind: "hidden" } : read
  const secret = read.secrets.find((entry) => entry.name === name)
  if (secret === undefined) return { kind: "hidden" }
  const state: SecretState = !secret.set ? "notSet" : secret.readable ? "set" : "unreadable"
  // The time shows only beside "Set": a secret that does not read has its own line.
  const changedAt = state === "set" && typeof secret.changed_at === "number" ? secret.changed_at * 1000 : null
  const admin = isAdmin(session)
  const actions = admin ? actionsOf(name, secret.set) : []
  const why = state === "unreadable" ? unreadableWhy(secret.reason) : null
  return { kind: "state", state, changedAt, why, actions, adminOnly: !admin }
}

// The action that removes comes last.
function actionsOf(name: SecretName, set: boolean): SecretAction[] {
  const actions: SecretAction[] = [set ? "change" : "set"]
  if (name === "tls_pkcs12_password") actions.push("pair")
  if (set) actions.push("clear")
  return actions
}

function unreadableWhy(reason: string | null | undefined): UnreadableWhy {
  if (reason === "unsettled") return "unsettled"
  if (typeof reason === "string" && reason.startsWith("directory_")) return "directory"
  return "file"
}

// The read as the query gives it: its data, or else its error, or else it loads. A read again that
// fails keeps the data on the screen.
export function secretRead(data: readonly NodeSecret[] | undefined, error: Problem | null): SecretRead {
  if (data !== undefined) return { kind: "ready", secrets: data }
  if (error !== null) return { kind: "failed", problem: error }
  return { kind: "loading" }
}

// The check of the input before a write: an empty input sends nothing. The server checks the
// rest: the length, a NUL and a line break.
export function missingValue(value: string): boolean {
  return value === ""
}
