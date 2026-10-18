// The merge of the edits of the user with a newer read of the same file. It
// runs after a 409 stale-revision, and on "Read again" while the draft has
// edits. The design is in docs/04-server/01-forms.md, under "The merge after
// a conflict".

import type { Phrase } from "../phrase.ts"
import { editDraft, newDraft } from "./draft.ts"
import { FIELDS } from "./fields.ts"
import { type Input, sameValue } from "./values.ts"

export type Merged = {
  // The new read, which is the new base of the draft.
  base: Readonly<Record<string, unknown>>
  // The edits that stay on top of the new base.
  edits: Readonly<Record<string, Input>>
  // The settings that both sides changed to different values, in the order
  // of the table. Each keeps its edit until the user picks a value.
  conflicts: string[]
}

// The toast of a merge: the first line, and a second line when some
// settings wait for a pick.
export type MergePhrase = { message: Phrase; description: Phrase | null }

// Puts the edits on top of theirs, by the four rows of the merge table. A
// setting with no edit takes the value of theirs. An edit stays when the
// other revision did not change its setting. An edit that gives the value of
// theirs goes, because it is no change. An edit of a setting that the other
// revision changed to another value stays and is a conflict.
export function mergeAfterConflict(
  base: Readonly<Record<string, unknown>>,
  theirs: Readonly<Record<string, unknown>>,
  edits: Readonly<Record<string, Input>>,
): Merged {
  // editDraft drops an edit that gives the value of theirs, with the same
  // rule as an edit of the user.
  let draft = newDraft(theirs, undefined)
  for (const [key, input] of Object.entries(edits)) draft = editDraft(draft, key, input)
  const conflicts = FIELDS.filter(
    (field) => Object.hasOwn(draft.edits, field.key) && !sameValue(base[field.key] ?? null, theirs[field.key] ?? null),
  ).map((field) => field.key)
  return { base: theirs, edits: draft.edits, conflicts }
}

// The words of the toast after a merge on top of the given revision.
export function mergePhrase(revision: number, conflicts: number): MergePhrase {
  return {
    message: { key: "settings.merged", values: { revision } },
    description: conflicts === 0 ? null : { key: "settings.pickCount", values: { count: conflicts } },
  }
}
