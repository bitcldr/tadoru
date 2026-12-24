// What the page of one zone does with a change: the words of each
// question, the step after an outcome, and the type of the read that
// keeps the tag. The component calls `t`, so this file gives keys of
// common.json.
import type { Problem } from "../../lib/api/problem.ts"
import type { ZoneRow } from "../../lib/api/zones.ts"
import type { Notice } from "../../lib/feedback/toast.ts"
import type { SentOutcome } from "../../lib/drafts/save.ts"
import { type ZoneAction, zoneOutcome } from "./outcome.ts"

// The zone with the time of its read and the tag of its revision. A change
// of the zone sends the tag in If-Match, and the tag is undefined where the
// answer has none.
export type ReadZone = { data: ZoneRow; at: number; etag: string | undefined }

// The changes that ask first, and the keys of their question.
export type Question = "turnOff" | "freeze" | "remove"

// `members` is how many members a secondary catalog made, which its removal
// deletes too. The caller gives the count to the words. `listed` is true where a catalog zone of this
// server lists the zone, the `member_of` of its read.
export function questionKeys(
  question: Question,
  kind?: ZoneRow["kind"],
  members = 0,
  listed = false,
): { title: string; description: string; action: string } {
  switch (question) {
    case "turnOff": {
      return { title: "zones.turnOffTitle", description: turnOffWords(kind), action: "zones.turnOff" }
    }
    case "freeze":
      return { title: "zones.freezeTitle", description: "zones.freezeDescription", action: "zones.freeze" }
    case "remove": {
      return { title: "zones.removeTitle", description: removeWords(kind, members, listed), action: "zones.remove" }
    }
  }
}

// A secondary stops its copies too. The members of a secondary catalog stay as they are.
function turnOffWords(kind: ZoneRow["kind"] | undefined): string {
  if (kind === "secondary") return "zones.secondary.turnOffDescription"
  return kind === "secondary_catalog" ? "zones.made.turnOffDescription" : "zones.turnOffDescription"
}

// A catalog zone adds what its secondaries do, a secondary says what its primaries keep, and a
// secondary catalog takes its members along. A zone that leaves the list of a catalog zone goes at each
// secondary that reads the catalog. The server refuses to remove a catalog zone that lists a zone, so
// the removal of the catalog zone itself deletes no copy.
function removeWords(kind: ZoneRow["kind"] | undefined, members: number, listed: boolean): string {
  if (kind === "catalog") return "zones.catalog.removeDescription"
  if (kind === "secondary") {
    return listed ? "zones.secondary.removeDescriptionListed" : "zones.secondary.removeDescription"
  }
  if (kind !== "secondary_catalog") return listed ? "zones.removeDescriptionListed" : "zones.removeDescription"
  return members === 0 ? "zones.made.removeDescriptionNone" : "zones.made.removeDescription"
}

export type PageStep =
  // The change landed, or the page closed: the page has nothing more to show.
  | { kind: "none" }
  // The zone and its records read again.
  | { kind: "reload" }
  // A toast. `leave` is true where the zone is gone, and the page goes back to
  // the list. Otherwise the zone reads again where `reload` is true.
  | { kind: "toast"; notice: Notice; reload: boolean; leave: boolean }
  // The words of the server in the Thaw or the Replace dialog, or a line of
  // the console there. With `reload`, the zone reads again while the dialog
  // stays.
  | { kind: "dialog"; problem: Problem | null; line: "unknown" | "stale" | null; reload: boolean }
  // The `failed` toast with the words of the server.
  | { kind: "failed"; problem: Problem }

// What the page of one zone shows for an outcome that did not land.
export function pageStep(
  action: ZoneAction,
  outcome: SentOutcome<unknown>,
  name: string,
  names?: ReadonlyMap<string, string>,
): PageStep {
  const result = zoneOutcome(action, outcome, name, names)
  // A stale tag of a replace keeps the dialog, because it holds the file.
  if (action === "replace" && result.kind === "reload") {
    return { kind: "dialog", problem: null, line: "stale", reload: true }
  }
  switch (result.kind) {
    case "saved":
    case "aborted":
      return { kind: "none" }
    case "reload":
      return { kind: "reload" }
    case "gone":
      return { kind: "toast", notice: result.notice, reload: false, leave: true }
    case "toast": {
      // "Thaw the zone first." means the page is behind the server: the zone
      // froze after the page read it, so the page reads the zone again.
      const frozen = result.notice.kind === "failedPhrase" && result.notice.phrase.key === "zones.thawFirst"
      return { kind: "toast", notice: result.notice, reload: result.reload || frozen, leave: false }
    }
    case "form":
    case "unknown":
      return action === "thaw" || action === "replace"
        ? { kind: "dialog", problem: result.problem, line: result.kind === "unknown" ? "unknown" : null, reload: false }
        : { kind: "failed", problem: result.problem }
    case "field":
      return { kind: "failed", problem: result.problem }
  }
}

// True where a step ends the Replace dialog: the zone is gone (`leave`) or
// froze (`reload`), so there is nothing to replace. Any other failure keeps the
// dialog and its file, so the user can try again.
export function replaceDialogCloses(step: PageStep): boolean {
  return step.kind === "toast" && (step.leave || step.reload)
}
