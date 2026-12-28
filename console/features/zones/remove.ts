// What the list does with the read that comes before "Remove zone". The list
// has no tag, so the removal reads the zone first and sends its tag in
// If-Match.
import { BAD_BODY_PROBLEM_TYPE, consoleProblem, type Problem } from "../../lib/api/problem.ts"
import type { Result } from "../../lib/api/client.ts"
import type { Applied } from "../../lib/api/settings.ts"
import type { ZoneRow } from "../../lib/api/zones.ts"
import type { Notice } from "../../lib/feedback/toast.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { can, canZone } from "../../lib/session/rights.ts"
import type { Session } from "../../lib/session/store.ts"
import { type ZoneRights, zoneRights } from "../../lib/zone-rights.ts"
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

// The line of the toast for a zone that was stopped while it was frozen: its freeze and the edits that waited
// for a thaw went with it. No read of a stopped zone names its freeze, so the question cannot say it before.
export function freezeLoss({ dropped_freeze: serial }: Pick<Applied, "dropped_freeze">): Phrase[] {
  return typeof serial !== "number" ? [] : [{ key: "zones.removedFreeze", values: { serial } }]
}

// What the account can do with the zone, for its menu. The removal of a secondary catalog deletes each
// zone that it made, so it takes the right on each of them too. A row of the list does not name the
// members, and an account does not see each one, so there the right on "zones" alone gives the removal.
export function menuRights(session: Session | null, zone: Pick<ZoneRow, "kind" | "name" | "catalog">): ZoneRights {
  const rights = zoneRights(session, zone.name)
  if (zone.kind !== "secondary_catalog" || !rights.remove || can(session, "zones", "delete")) return rights
  const members = consumerOf(zone)?.members
  return { ...rights, remove: members?.every((member) => canZone(session, member.name, "delete")) === true }
}

// The failure of a change that needs the tag of a read, when the answer had none.
export function noTagProblem(): Problem {
  return consoleProblem(BAD_BODY_PROBLEM_TYPE, "The answer has no tag.")
}

function toastOf(problem: Problem): AfterZoneRead {
  return { kind: "toast", notice: { kind: "failed", problem }, reload: false }
}
