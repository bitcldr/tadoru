// The word from one tab of the browser to the others, over a BroadcastChannel of the origin: the session or
// the second factor changed. Every tab shares the cookie, and none learns of a change in another one without
// it. A message holds no name, no token and no code: only its kind, and the end of the session that it is
// about, so a tab with a newer session can tell that the message is an old one. Nothing goes to a storage.
// Without a channel, tell does nothing and no message comes.

// - logout: the server ended the session of the cookie.
// - ended: the server refused the session of the sender. The cookie can be a newer one by now.
// - login: the browser has the cookie of a new login.
// - factor: the user changed the own second factor, or can have done so.
export type TabKind = "logout" | "ended" | "login" | "factor"
// `ends` is expiresAt of the session. A login fixes it, so it tells two sessions apart.
export type TabMessage = { kind: TabKind; ends?: number }

const NAME = "tadoru-session"
const KINDS: readonly unknown[] = ["logout", "ended", "login", "factor"] satisfies TabKind[]

// The part of BroadcastChannel that this file uses, so a test can stand in for it.
export type TabChannel = Pick<BroadcastChannel, "postMessage" | "close"> & {
  onmessage: ((event: MessageEvent) => void) | null
}

let channel: TabChannel | null = null
const listeners = new Set<(message: TabMessage) => void>()

function make(): TabChannel | null {
  return typeof BroadcastChannel === "undefined" ? null : new BroadcastChannel(NAME)
}

// Opens the channel of this tab, in place of one that is open. A browser can refuse it, such as in a frame
// with no origin.
export function openTabs(open: () => TabChannel | null = make): void {
  closeTabs()
  try {
    channel = open()
  } catch {
    channel = null
  }
  if (channel === null) return
  channel.onmessage = (event) => {
    const message = messageOf(event.data)
    if (message !== null) hear(message)
  }
}

export function closeTabs(): void {
  const last = channel
  channel = null
  if (last === null) return
  last.onmessage = null
  last.close()
}

// Tells every other open tab. The own tab gets no message.
export function tell(kind: TabKind, ends?: number): void {
  try {
    channel?.postMessage({ kind, ...(ends === undefined ? {} : { ends }) } satisfies TabMessage)
  } catch {
    // The other tabs look for themselves when the user opens them.
  }
}

// Makes this tab ask the server whose session the cookie opens, as after the message of another tab.
export function askSelf(): void {
  hear({ kind: "ended" })
}

function hear(message: TabMessage): void {
  for (const listener of [...listeners]) listener(message)
}

// Calls the listener for each message of another tab. The answer is a function that stops the calls.
export function onTabMessage(listener: (message: TabMessage) => void): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

// The message, or null where the value is none. Another version of the console can send other kinds.
function messageOf(value: unknown): TabMessage | null {
  if (typeof value !== "object" || value === null) return null
  const { kind, ends } = value as { kind?: unknown; ends?: unknown }
  if (!KINDS.includes(kind)) return null
  return { kind: kind as TabKind, ...(typeof ends === "number" && Number.isFinite(ends) ? { ends } : {}) }
}
