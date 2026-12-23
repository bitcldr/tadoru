// The release of a change of a secondary catalog that waits for the operator: the words of its
// question, and what the question does with each answer. The server applies the plan of one digest,
// so the question sends the digest of the counts that it shows. The component calls `t`, so this
// file gives keys of common.json and no English, except the words of the server.
import type { Result } from "../../../lib/api/client.ts"
import { NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import type { HeldRow, Released } from "../../../lib/api/zones.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import type { LeaveStep } from "./catalog.ts"

const MOVED = "/problems/catalog-moved"
const NOT_HELD = "/problems/catalog-not-held"
const UNKNOWN = "/problems/catalog-release-unknown"

// What the release does, with the counts of the plan. A plan that removes a member says what the
// removal does.
export function releaseWords(plan: HeldRow): Phrase {
  const { adds, removes, changes, members } = plan
  const key = removes > 0 ? "zones.made.releaseDescription" : "zones.made.releaseDescriptionKeeps"
  return { key, values: { adds, removes, changes, members } }
}

function closing(phrase: Phrase): LeaveStep {
  return { kind: "close", notice: { kind: "info", phrase }, leave: false }
}

// No plan waits any more, so the question closes: another user or a later copy came first, or a
// release whose outcome was not known applied.
function nothingWaits(name: string): LeaveStep {
  return closing({ key: "zones.made.releaseNotHeld", values: { name } })
}

// `name` is the name of the catalog, with no final dot.
export function releaseStep(result: Result<Released>, name: string): LeaveStep {
  if (result.ok) {
    const { added, removed, changed, revision } = result.data.last_sync
    const phrase = { key: "zones.made.released", values: { name, added, removed, changed } }
    const notice = revision === null ? { kind: "done" as const, phrase } : { kind: "saved" as const, phrase, revision }
    return { kind: "close", notice, leave: false }
  }
  const { problem } = result
  // An answer with no plan that the console can read shows the words of the server.
  if (problem.type === MOVED && problem.held !== undefined) {
    return problem.held === null ? nothingWaits(name) : { kind: "stay", problem: null, line: "moved" }
  }
  if (problem.type === NETWORK_PROBLEM_TYPE || problem.type === UNKNOWN) {
    return { kind: "stay", problem, line: "unknown" }
  }
  if (problem.type === NOT_HELD) return nothingWaits(name)
  if (problem.status === 404) return closing({ key: "zones.gone", values: { name } })
  return { kind: "stay", problem, line: null }
}
