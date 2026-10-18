// The session of the user, kept in memory only. Nothing here goes to
// localStorage, sessionStorage or indexedDB (ADR-003), so a reload loses it.

export type Role = "admin" | "operator" | "viewer"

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
// page loaded. "logout": the user logged out. "expired": the server answered
// 401.
export type EndReason = "start" | "logout" | "expired"

// "leaving" is a session that the user asked to end. It stays until the
// server answers the logout.
export type SessionState =
  { kind: "active"; session: Session } | { kind: "leaving"; session: Session } | { kind: "none"; reason: EndReason }

type Listener = () => void

let current: SessionState = { kind: "none", reason: "start" }
const listeners = new Set<Listener>()

// Answers the same object until the next change, so React can compare it.
export function state(): SessionState {
  return current
}

// The session, also while the user logs out, or null.
export function get(): Session | null {
  return current.kind === "none" ? null : current.session
}

export function set(session: Session): void {
  change({ kind: "active", session })
}

// Ends the session. If the user asked to log out, the reason is "logout".
// Otherwise the server ended it, and the reason is "expired". The dashboard
// opens the login page with no next after a logout, so the next user does
// not land on the page of the last one.
export function clear(): void {
  if (current.kind === "none") return
  change({ kind: "none", reason: current.kind === "leaving" ? "logout" : "expired" })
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
