// The session of the user, kept in memory only. Nothing here goes to
// localStorage, sessionStorage or indexedDB (ADR-003), so a reload loses it.

export type Role = "admin" | "operator" | "viewer"

// The server lets an operator and an admin change what it serves, such as
// the blocking switch, a refresh of a blocklist or a flush of the cache. It
// refuses a viewer, so a page shows those controls to the first two only.
export function canWrite(role: Role): boolean {
  return role === "operator" || role === "admin"
}

export type Identity = {
  id: string
  user: string
  role: Role
}

// The forgery token is optional, because the server sends none for a bearer
// token.
export type Session = {
  identity: Identity
  csrf?: string
}

// Why the store holds no session. "start": nobody has logged in since the
// page loaded, or a new login or setup started. "logout": the user logged
// out. "expired": the server answered 401, or refused the forgery token.
export type EndReason = "start" | "logout" | "expired"

// "leaving" is a session that the user asked to end. It stays until the
// server answers the logout.
export type SessionState =
  { kind: "active"; session: Session } | { kind: "leaving"; session: Session } | { kind: "none"; reason: EndReason }

type Listener = () => void

let current: SessionState = { kind: "none", reason: "start" }
let currentGeneration = 0
const listeners = new Set<Listener>()

// Answers the same object until the next change, so React can compare it.
export function state(): SessionState {
  return current
}

// The session, also while the user logs out, or null.
export function get(): Session | null {
  return current.kind === "none" ? null : current.session
}

// A number that changes on each set and each clear, but not on the logout
// mark. A request keeps the number of the session that sent it, so a late
// answer can tell that a newer session came after it.
export function generation(): number {
  return currentGeneration
}

export function set(session: Session): void {
  currentGeneration += 1
  change({ kind: "active", session })
}

// Ends the session. If the user asked to log out, the reason is "logout".
// Otherwise the server ended it, and the reason is "expired". The dashboard
// opens the login page with no next after a logout, so the next user does
// not land on the page of the last one. With a generation, clear ends the
// session only if it is still that generation. So a late answer to an older
// session does not end a newer one. A caller that knows the reason gives it.
export function clear(sentUnder?: number, reason?: EndReason): void {
  if (current.kind === "none") return
  if (sentUnder !== undefined && sentUnder !== currentGeneration) return
  currentGeneration += 1
  change({ kind: "none", reason: reason ?? (current.kind === "leaving" ? "logout" : "expired") })
}

// Marks that the user asked to log out.
export function beginLogout(): void {
  if (current.kind === "active") change({ kind: "leaving", session: current.session })
}

// The server refused the logout, so the session stays.
export function cancelLogout(): void {
  if (current.kind === "leaving") change({ kind: "active", session: current.session })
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
