// The merge of the edits of the user with a newer read of the same file. It
// runs after a 409 stale-revision, and on "Read again" while the draft has
// edits. The design is in docs/04-server/01-forms.md, under "The merge after
// a conflict".

import type { Notice } from "../feedback/toast.ts"
import { editDraft, newDraft, withoutLayoutEdits } from "./draft.ts"
import { FIELDS } from "./fields.ts"
import { type Input, sameSetting } from "./values.ts"

// The new read, theirs, is the new base of the draft.
export type Merged = {
  // The edits that stay on top of the new base.
  edits: Readonly<Record<string, Input>>
  // The settings that both sides changed to different values, in the order
  // of the table. Each keeps its edit until the user picks a value.
  conflicts: string[]
}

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
  // Where the other revision changed a setting, an edit of the layout alone
  // changed nothing of base, so it is no edit of the user, and theirs wins.
  // Where it did not, the edit stays, so a new empty row stays on the
  // screen (decision 395). editDraft drops an edit that gives the value of
  // theirs, with the same rule as an edit of the user, and the second pass
  // drops a layout of rows that gives theirs.
  const changed = Object.keys(edits).filter((key) => !sameIn(key, base, theirs))
  const own = withoutLayoutEdits({ ...newDraft(base, undefined), edits }, changed).edits
  let draft = newDraft(theirs, undefined)
  for (const [key, input] of Object.entries(own)) draft = editDraft(draft, key, input)
  draft = withoutLayoutEdits(draft, changed)
  const conflicts = FIELDS.filter(
    (field) => Object.hasOwn(draft.edits, field.key) && !sameIn(field.key, base, theirs),
  ).map((field) => field.key)
  return { edits: draft.edits, conflicts }
}

// True when the setting has the same value in both reads, by the rule of its
// field: two sets with the same words in another order are one value.
function sameIn(key: string, base: Readonly<Record<string, unknown>>, theirs: Readonly<Record<string, unknown>>) {
  const field = KINDS.get(key) ?? { kind: "text" as const }
  return sameSetting(field, base[key] ?? null, theirs[key] ?? null)
}

const KINDS = new Map(FIELDS.map((field) => [field.key, field]))

// The info toast after a merge on top of the given revision, with a second
// line when some settings wait for a pick.
export function mergeNotice(revision: number, conflicts: number): Notice {
  const phrase = { key: "settings.merged", values: { revision } }
  if (conflicts === 0) return { kind: "info", phrase }
  return { kind: "info", phrase, description: { key: "settings.pickCount", values: { count: conflicts } } }
}
