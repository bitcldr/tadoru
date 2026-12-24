// What the list does with the read that comes before "Remove zone". The list
// has no tag, so the removal reads the zone first and sends its tag in
// If-Match.
import { BAD_BODY_PROBLEM_TYPE, consoleProblem, type Problem } from "../../lib/api/problem.ts"
import type { Result } from "../../lib/api/client.ts"
import type { ZoneRow } from "../../lib/api/zones.ts"
import type { Notice } from "../../lib/feedback/toast.ts"
import { consumerOf } from "./catalog/made-members.ts"

export type AfterZoneRead =
  // The question opens for this zone, and the removal sends this tag. `members` is how many members
  // a secondary catalog made at that tag, and 0 for every other kind. `listed` is true where a catalog
  // zone of this server lists the zone at that tag.
  | { kind: "ask"; tag: string; members: number; listed: boolean }
  // A toast, and a read of the list again where `reload` is true.
  | { kind: "toast"; notice: Notice; reload: boolean }

// A 404 means that another change removed the zone. Any other failure shows
// as it is. An answer with no tag cannot guard a removal, so it is a failure.
export function afterZoneRead(result: Result<ZoneRow>, name: string): AfterZoneRead {
  if (result.ok) {
    if (result.etag !== undefined) {
      const members = consumerOf(result.data)?.members.length ?? 0
      return { kind: "ask", tag: result.etag, members, listed: result.data.member_of !== undefined }
    }
    return toastOf(noTagProblem())
  }
  if (result.problem.status === 404) {
    return {
      kind: "toast",
      notice: { kind: "info", phrase: { key: "zones.gone", values: { name } } },
      reload: true,
    }
  }
  return toastOf(result.problem)
}

// The failure of a change that needs the tag of a read, when the answer had none.
export function noTagProblem(): Problem {
  return consoleProblem(BAD_BODY_PROBLEM_TYPE, "The answer has no tag.")
}

function toastOf(problem: Problem): AfterZoneRead {
  return { kind: "toast", notice: { kind: "failed", problem }, reload: false }
}
