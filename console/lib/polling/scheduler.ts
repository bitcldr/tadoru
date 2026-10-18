// Decides the next step of a poll. The time is a parameter, so a test reaches
// each rule with no timer. The interval counts from the end of the last read,
// so two reads never overlap.
export type PollState = {
  visible: boolean
  paused: boolean
  reading: boolean
  lastReadAt: number | null
}

export type PollStep = { kind: "read" } | { kind: "wait"; ms: number } | { kind: "idle" }

export function decide(state: PollState, now: number, intervalMs: number): PollStep {
  if (!state.visible || state.paused || state.reading) return { kind: "idle" }
  if (state.lastReadAt === null) return { kind: "read" }
  const age = now - state.lastReadAt
  if (age >= intervalMs) return { kind: "read" }
  return { kind: "wait", ms: intervalMs - age }
}
