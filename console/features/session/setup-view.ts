// What the login and setup pages show about setup, from GET /api/setup.
import type { SetupState } from "../../lib/api/setup.ts"

// "reading": the answer has not come. "unknown": the read failed, or the
// server is older than the route, so the pages show what they showed before
// the route. "needed": no administrator can log in. "new-token": the same,
// and the next start of the server writes a new setup token. "done": an
// administrator can log in.
export type SetupView = "reading" | "unknown" | "needed" | "new-token" | "done"

// `read` is the state of the query of `setupQuery`. While a read runs, the page shows "reading",
// also over an answer in the cache: the setup page that the login page opens meets the answer of
// the login page, and shows its own read.
export type SetupRead = {
  status: "pending" | "error" | "success"
  fetchStatus: "fetching" | "paused" | "idle"
  data?: SetupState
}

export function setupView(read: SetupRead): SetupView {
  if (read.status === "pending" || read.fetchStatus === "fetching") return "reading"
  if (read.status === "error" || read.data === undefined) return "unknown"
  if (!read.data.needed) return "done"
  return read.data.token_usable === false ? "new-token" : "needed"
}

// Whether the login page puts the focus in the user name. Only once the view
// settles to one where the user logs in: "done", or "unknown". While setup is
// needed, the note above the form comes first, so the focus stays where it
// is. Only with a fine pointer, such as a mouse, so a phone does not open its
// keyboard over the page.
export function focusesUser(view: SetupView, finePointer: boolean): boolean {
  return finePointer && (view === "done" || view === "unknown")
}
