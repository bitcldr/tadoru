// The Idempotency-Key of a settings form. The key belongs to the draft, not
// to one click: it stays until the outcome of the save is known or the body
// changes. So a save after no answer sends the same key, and the server
// answers with the first outcome (ADR-016, ADR-023).

import type { Pending } from "./draft.ts"
import type { SaveOutcome, SentOutcome } from "./save.ts"
import { sameValue } from "./values.ts"

// Fills the bytes with random values. crypto.getRandomValues by default.
export type Random = (bytes: Uint8Array<ArrayBuffer>) => Uint8Array

const KEY_BYTES = 16

// 16 random bytes in hexadecimal. crypto.randomUUID needs a secure context,
// and the console can run on plain HTTP, so the key uses getRandomValues.
export function newKey(random: Random = (bytes) => crypto.getRandomValues(bytes)): string {
  const bytes = random(new Uint8Array(KEY_BYTES))
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")
}

// The key of the pending save while its body is the same as this body.
// Else a new key. A settings form and a rollback both use it: the body of a
// rollback is its revision.
export function keyFor<Body>(pending: Pending<Body> | null, body: Body, random?: Random): string {
  if (pending !== null && sameValue(pending.body, body)) return pending.key
  return newKey(random)
}

// The pending save after an outcome. After saved, refused or conflict the
// outcome is known, so the next save takes a new key. After unknown, failed
// or aborted the pending save stays, with its key.
export function pendingAfter<Body>(
  outcome: SaveOutcome | SentOutcome<unknown>,
  pending: Pending<Body> | null,
): Pending<Body> | null {
  switch (outcome.kind) {
    case "saved":
    case "refused":
    case "conflict":
      return null
    case "unknown":
    case "failed":
    case "aborted":
      return pending
  }
}
