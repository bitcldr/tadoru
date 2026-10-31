// GET and PUT /api/blocking/state: read the blocking switch and change it.
// The switch is in memory on the server, so it has no revision and no ETag.
// A timed off past its end reads as on. Tests give their own fetch as the
// last parameter.
import { call, type Result } from "./client.ts"
import { blockingState, setBlockingState as putBlockingState } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"

export type BlockingState = Gen.BlockingState
type SetBlockingState = Gen.SetBlockingState

// A change of the switch: off for a number of seconds (1 to 86,400), off
// until a user turns it on again, or on.
export type BlockingChange = { kind: "off"; seconds: number } | { kind: "off-until-on" } | { kind: "on" }

export function readBlockingState(signal?: AbortSignal, send?: typeof fetch): Promise<Result<BlockingState>> {
  return call(blockingState({ signal, fetch: send }))
}

// The server takes no Idempotency-Key here, because a second PUT of one
// state leaves what the first left. The client sends the forgery token.
export function setBlockingState(change: BlockingChange, send?: typeof fetch): Promise<Result<BlockingState>> {
  return call(putBlockingState({ body: changeBody(change), fetch: send }))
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
