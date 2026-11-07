// The rules that the writes of their own routes share: the upload of a list
// file, the delete of an uploaded list and the import of the Rules page
// (ADR-069). Each shows a review in the drawer before it sends, and each
// keeps its key only while the outcome is unknown. The design is in
// docs/07-parity/03-blocklists.md, under "The review of a write".

import { newKey, type Random } from "./key.ts"
import type { SentOutcome } from "./save.ts"
import { sameValue } from "./values.ts"

// What the drawer of a write shows. A review that came from a form goes back
// to it, and the review of a delete, which has no form, closes the drawer.
export type WriteView = { kind: "form" } | { kind: "review"; afterForm: boolean } | { kind: "closed" }

// What the user, the drawer or the server does. The drawer runs ADR-049.4
// itself: it holds and arms an edited form, and it gives a close only once it
// has decided it (components/forms/form-drawer.tsx).
// - "review": "Review and save" of the form, after its checks pass.
// - "back": a close of the review that the drawer holds, such as "Back".
// - "close": a close that the drawer has decided: a form with no change, the
//   second click on "Discard changes", or the back gesture of Android, which
//   the drawer cannot hold.
// - "sent": the outcome of the write.
export type WriteEvent =
  { kind: "review" } | { kind: "back" } | { kind: "close" } | { kind: "sent"; outcome: SentOutcome<unknown> }

// The view after an event. The review loses nothing that the user typed, so
// "back" in it goes back to the form at once, and closes the review of a
// delete, which has no form. A close that the drawer decided closes every
// view. Only a write that landed closes the review. A refusal, an unknown
// outcome and a stale read keep it, so the user reads the answer and can send
// again. An event that a view does not take keeps it.
export function writeView(view: WriteView, event: WriteEvent): WriteView {
  if (event.kind === "close") return { kind: "closed" }
  switch (view.kind) {
    case "form":
      return event.kind === "review" ? { kind: "review", afterForm: true } : view
    case "review":
      if (event.kind === "back") return view.afterForm ? { kind: "form" } : { kind: "closed" }
      if (event.kind === "sent" && event.outcome.kind === "saved") return { kind: "closed" }
      return view
    case "closed":
      return view
  }
}

// A write that waits for its outcome: its key, and what the server names the
// command by (ADR-069.3). For the upload, that is the id of the path, the
// action and `accept` with the text of the file. For the delete, it is the
// id. For the import, it is the list and the text. The page keeps it, not
// the drawer, so a close of the drawer keeps the key.
export type PendingWrite<Request> = { key: string; request: Request }

// The key of the pending write while its request is the same as this one.
// Else a new key. So a change of any part of the request, such as a new name
// after a refusal, never sends a key that the server knows with another
// command (decision 372).
export function writeKey<Request>(pending: PendingWrite<Request> | null, request: Request, random?: Random): string {
  if (pending !== null && sameValue(pending.request, request)) return pending.key
  return newKey(random)
}

// True when the outcome is known, so the next write takes a new key. The key
// stays only while the outcome is unknown: after a 503 still-writing, a
// network problem or the deadline, past the resends, and after a 409
// unfinished. An abort keeps it too, because the write may have landed. Every
// other answer settles it, also a refusal that ADR-023.5 counts as failed,
// such as a 409 list-shared. The server records each keyed refusal of these
// routes under its key, so the same key would replay the refusal after the
// user fixed its cause. This differs from ADR-023.10 on purpose (ADR-069.3).
export function keySettles(answer: SentOutcome<unknown>): boolean {
  switch (answer.kind) {
    case "saved":
    case "refused":
    case "conflict":
    case "failed":
      return true
    case "unknown":
    case "aborted":
      return false
  }
}

// True when a pending key covers the request: where writeKey keeps the key.
// The upload of an unknown outcome landed or not, so the check of a taken
// name skips the id of the same request, and the resend with the kept key
// gets the first answer. A request with another file, action or accept gets
// a new key, so the check runs, and "Add a list" never replaces a list
// (decision 367).
export function pendingFor<Request>(pending: PendingWrite<Request> | null, request: Request): boolean {
  return pending !== null && sameValue(pending.request, request)
}
