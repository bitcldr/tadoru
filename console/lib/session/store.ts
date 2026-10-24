// The session of the user, kept in memory only. Nothing here goes to
// localStorage, sessionStorage or indexedDB (ADR-003). After a reload, the
// console reads the session of the cookie back from the server (ADR-030).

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
// token. expiresAt is when the server ends the session, in seconds since the
// Unix epoch.
export type Session = {
  identity: Identity
  csrf?: string
  expiresAt?: number
}

// Why the store holds no session. "start": nobody has logged in since the
// page loaded, or a new login or setup started. "logout": the user logged
// out. "expired": the server answered 401, or refused the forgery token.
export type EndReason = "start" | "logout" | "expired"

// "reading": the page loaded, and the console asks the server for the
// session of the cookie. "leaving": a session that the user asked to end. It
// stays until the server answers the logout.
export type SessionState =
  | { kind: "reading" }
  | { kind: "active"; session: Session }
  | { kind: "leaving"; session: Session }
  | { kind: "none"; reason: EndReason }

type Listener = () => void

let current: SessionState = { kind: "reading" }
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
// A read that found no session ends with the reason "start".
export function clear(sentUnder?: number, reason?: EndReason): void {
  if (current.kind === "none") return
  if (sentUnder !== undefined && sentUnder !== currentGeneration) return
  currentGeneration += 1
  change({ kind: "none", reason: reason ?? defaultReason(current) })
}

function defaultReason(state: SessionState): EndReason {
  if (state.kind === "reading") return "start"
  return state.kind === "leaving" ? "logout" : "expired"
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
