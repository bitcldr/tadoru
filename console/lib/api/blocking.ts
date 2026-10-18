// GET and PUT /api/blocking/state: read the blocking switch and change it.
// The switch is in memory on the server, so it has no revision and no ETag.
// A timed off past its end reads as on. Tests give their own fetch as the
// last parameter.
import { type Result, request } from "./client.ts"
import type { components } from "./schema.d.ts"

export type BlockingState = components["schemas"]["BlockingState"]
type SetBlockingState = components["schemas"]["SetBlockingState"]

// A change of the switch: off for a number of seconds (1 to 86,400), off
// until a user turns it on again, or on.
export type BlockingChange = { kind: "off"; seconds: number } | { kind: "off-until-on" } | { kind: "on" }

export function readBlockingState(signal?: AbortSignal, send?: typeof fetch): Promise<Result<BlockingState>> {
  return request<BlockingState>("GET", "/api/blocking/state", { signal }, send)
}

// The server takes no Idempotency-Key here, because a second PUT of one
// state leaves what the first left. request sends the forgery token.
export function setBlockingState(change: BlockingChange, send?: typeof fetch): Promise<Result<BlockingState>> {
  return request<BlockingState>("PUT", "/api/blocking/state", { body: changeBody(change) }, send)
}

// The body that the server accepts. It never sends `seconds` with
// `disabled: false`, because the server refuses that with 422.
function changeBody(change: BlockingChange): SetBlockingState {
  switch (change.kind) {
    case "off":
      return { disabled: true, seconds: change.seconds }
    case "off-until-on":
      return { disabled: true }
    case "on":
      return { disabled: false }
  }
}
