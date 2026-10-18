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

type Listener = () => void

let current: Session | null = null
let loggingOut = false
const listeners = new Set<Listener>()

// Answers the same object until the next change, so React can compare it.
export function get(): Session | null {
  return current
}

export function set(session: Session): void {
  current = session
  loggingOut = false
  notify()
}

export function clear(): void {
  current = null
  notify()
}

// Says that the user asked to log out. When the session then ends, the
// dashboard opens the login page with no next, so the next user does not
// land on the page of the last one. A new session sets it back to false.
export function setLoggingOut(value: boolean): void {
  loggingOut = value
}

export function isLoggingOut(): boolean {
  return loggingOut
}

// Calls the listener after each change. The answer is a function that
// stops the calls.
export function subscribe(listener: Listener): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

function notify(): void {
  for (const listener of [...listeners]) listener()
}
