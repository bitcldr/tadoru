// The session of the user, kept in memory only. Nothing of it goes to
// localStorage, sessionStorage or indexedDB, but for the count of the wrong
// codes before the login (wrong-codes.ts), which is no secret. After a reload,
// the console reads the session of the cookie back from the server.

import type { Problem } from "../api/problem.ts"
import { can, rightsOf } from "./rights.ts"
import { forgetWrongCodes } from "./wrong-codes.ts"

// A limited account has its own account and nothing else, but for the rights that an admin gives it.
export type Role = "admin" | "operator" | "viewer" | "limited"

export type Identity = {
  id: string
  user: string
  role: Role
}

// What the account can do, whole: its role, its own rights, and those of each group that it is in. The
// role alone does not say it, because a group can make a viewer an admin.
export type Rights = {
  admin: boolean
  // The highest level of each section that has one, such as { section: "history", level: "modify" }.
  sections: readonly { section: string; level: string }[]
  // Each zone with a right of its own, such as { zone: "home.lan.", level: "modify" }. A right on the
  // section "zones" holds for each zone beside these.
  zones: readonly { zone: string; level: string }[]
}

// The forgery token is optional, because the server sends none for a bearer
// token. expiresAt is when the server ends the session, in seconds since the
// Unix epoch.
export type Session = {
  identity: Identity
  // An older server sends none, and the role then decides (rights.ts).
  rights?: Rights
  // The server asks this account for a second factor that it does not have. Until one is on, the session can
  // only turn it on and log out, and its rights are empty.
  mustEnroll?: true
  csrf?: string
  expiresAt?: number
  // Since when the second factor is on, in seconds since the Unix epoch. Absent where none is on.
  secondFactorSince?: number
  // How many recovery codes are left. It is there only for an account with a second factor.
  recoveryCodesLeft?: number
  // How many wrong codes came with the right password before this login, where one did. Only the
  // answer of the login says it. It stays until the user closes the notice (closeWrongCodes), also
  // over a reload (wrong-codes.ts).
  wrongCodesBefore?: number
}

// Whether the account is an admin, by its own role or by a group. No set of rights makes one. Without
// rights, the role says it.
export function isAdmin(session: Session | null): boolean {
  return rightsOf(session).admin
}

// At this many recovery codes or fewer, the console asks for new ones.
const FEW_CODES = 3

// How many recovery codes are left where they are few, or null.
export function fewCodes(session: Session | null): number | null {
  const left = session?.recoveryCodesLeft
  return left === undefined || left > FEW_CODES ? null : left
}

// Whether the account can send a rollback. The server also asks for the right on each part that the
// rollback changes, and refuses without it.
export function canRollBackSettings(session: Session | null): boolean {
  return can(session, "history", "modify")
}

// Why the store holds no session. "start": nobody has logged in since the
// page loaded, or a new login or setup started. "logout": the user logged
// out. "expired": the server answered 401, or refused the forgery token.
export type EndReason = "start" | "logout" | "expired"

// "reading": the page loaded, and the console asks the server for the
// session of the cookie. "unreachable": that read did not reach the server,
// or the server failed. The session of the cookie can still be open, so the
// dashboard offers to read again and does not open the login page. "leaving": a session that the user asked to end. It
// stays until the server answers the logout.
export type SessionState =
  | { kind: "reading" }
  | { kind: "unreachable"; problem: Problem }
  | { kind: "active"; session: Session }
  | { kind: "leaving"; session: Session }
  | { kind: "none"; reason: EndReason }

type Listener = () => void

// The first state, also the one of the static HTML. One object, so React
// finds no change between the HTML and the first read of the store.
export const READING: SessionState = { kind: "reading" }

let current: SessionState = READING
let currentGeneration = 0
const listeners = new Set<Listener>()

// Answers the same object until the next change, so React can compare it.
export function state(): SessionState {
  return current
}

// The session, also while the user logs out, or null.
export function get(): Session | null {
  return current.kind === "active" || current.kind === "leaving" ? current.session : null
}

// A number that changes on each set and each clear, but not on the logout
// mark. A request keeps the number of the session that sent it, so a late
// answer can tell that a newer session came after it.
export function generation(): number {
  return currentGeneration
}

// True where another account logged in since. A late answer to a change of `account` then says nothing on the
// page, because the page belongs to another person.
export function isOfAnother(account: string): boolean {
  const held = get()
  return held !== null && held.identity.id !== account
}

export function set(session: Session): void {
  currentGeneration += 1
  change({ kind: "active", session })
}

// Puts a newer answer of the server about the same session in the store, such as rights that an admin
// changed. The session goes on, so its generation stays, and a request in flight keeps its session. Like
// clear, it acts only on the generation of the read.
export function refresh(sentUnder: number, session: Session): void {
  if (sentUnder !== currentGeneration) return
  if (current.kind === "active" || current.kind === "leaving") change({ kind: current.kind, session })
}

// The server gave the session a new cookie and a new forgery token. The user stays logged in, but each
// request that went out with the old ones is one of an older session: its 401 says nothing about this one.
// So the generation changes.
export function renew(sentUnder: number, session: Session): void {
  if (sentUnder !== currentGeneration) return
  if (current.kind !== "active" && current.kind !== "leaving") return
  currentGeneration += 1
  change({ kind: current.kind, session })
}

// The user read the notice of the wrong codes before the login, and closed it.
export function closeWrongCodes(): void {
  forgetWrongCodes()
  if (current.kind !== "active" && current.kind !== "leaving") return
  const session = { ...current.session }
  delete session.wrongCodesBefore
  change({ kind: current.kind, session })
}

// Ends the session. If the user asked to log out, the reason is "logout".
// Otherwise the server ended it, and the reason is "expired". The dashboard
// opens the login page with no next after a logout, so the next user does
// not land on the page of the last one. With a generation, clear ends the
// session only if it is still that generation. So a late answer to an older
// session does not end a newer one. A caller that knows the reason gives it.
// A read that found no session ends with the reason "start". The end of a
// session drops the kept count of the wrong codes. The start of a login does
// not, because a login that fails leaves the cookie of the last session.
export function clear(sentUnder?: number, reason?: EndReason): void {
  if (current.kind === "none") return
  if (sentUnder !== undefined && sentUnder !== currentGeneration) return
  currentGeneration += 1
  const ended = reason ?? defaultReason(current)
  if (ended !== "start") forgetWrongCodes()
  change({ kind: "none", reason: ended })
}

function defaultReason(state: SessionState): EndReason {
  if (state.kind === "reading" || state.kind === "unreachable") return "start"
  return state.kind === "leaving" ? "logout" : "expired"
}

// Marks that the console reads the session of the cookie again, after a
// read that did not reach the server. A session in the store stays.
export function beginRead(): void {
  if (current.kind === "none" || current.kind === "unreachable") change(READING)
}

// Another tab changed the session of the cookie, so nothing that this tab holds is true any more. The console
// reads the session anew. The generation changes, so a late answer to the old session changes nothing.
export function restart(): void {
  currentGeneration += 1
  change(READING)
}

// The read of the session did not reach the server. Like clear, it acts only
// on the generation of the read, and keeps a session in the store.
export function unreachable(sentUnder: number, problem: Problem): void {
  if (sentUnder !== currentGeneration || get() !== null) return
  change({ kind: "unreachable", problem })
}

// Marks that the user asked to log out.
export function beginLogout(): void {
  if (current.kind === "active") change({ kind: "leaving", session: current.session })
}

// The server refused the logout, so the session stays.
export function cancelLogout(): void {
  if (current.kind === "leaving") change({ kind: "active", session: current.session })
}

// Ends once the console knows whether the browser has a session, after a read that runs or that did not reach the
// server.
export function known(): Promise<void> {
  const isKnown = () => current.kind !== "reading" && current.kind !== "unreachable"
  if (isKnown()) return Promise.resolve()
  return new Promise((done) => {
    const stop = subscribe(() => {
      if (!isKnown()) return
      stop()
      done()
    })
  })
}

// Calls the listener after each change. The answer is a function that
// stops the calls.
export function subscribe(listener: Listener): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

function change(next: SessionState): void {
  current = next
  for (const listener of [...listeners]) listener()
}
