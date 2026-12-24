// The tag that the save of a draft sends in If-Match: the tag of the read that the draft stands on, and
// not that of the newest read of the page. Each setting that the user did not change takes the value of
// a newer read, so the draft then takes its tag too. Where a newer read holds another value for a
// setting that the user changed, the draft keeps the older tag, and the server answers the save with a
// 409. The user reads of the other change with that answer, and the review shows its value. Only then
// the draft takes the newer tag, so a write over the other change is a choice.
import { revisionOf } from "../../lib/drafts/draft.ts"

// `seen` is the tag of the newest read. `held` says that the draft keeps an older tag. `told` is the
// newest revision that a 409 named. It is Infinity after a 409 that named none, until the next read.
export type DraftTag = { tag: string | undefined; seen: string | undefined; held: boolean; told: number | null }

export function newDraftTag(tag: string | undefined): DraftTag {
  return { tag, seen: tag, held: false, told: null }
}

function isTold(tag: string | undefined, told: number | null): boolean {
  return told !== null && (revisionOf(tag) ?? 0) <= told
}

// After a read. `clash` says that it holds another value for a setting that the user changed. A read up
// to the revision of the last 409 holds what the user read of.
export function afterRead(draft: DraftTag, tag: string | undefined, clash: boolean): DraftTag {
  const held = draft.held || clash
  if (held && !isTold(tag, draft.told)) return { ...draft, seen: tag, held }
  return { ...newDraftTag(tag), told: draft.told === Infinity ? null : draft.told }
}

// After a 409 of the save or of its check. Its read can be here already, or can still come.
export function afterConflict(draft: DraftTag, revision: number | null): DraftTag {
  const told = revision ?? Infinity
  if (draft.held && isTold(draft.seen, told)) return { ...newDraftTag(draft.seen), told: revision }
  return { ...draft, told }
}
