// The form of a settings file after a new answer of its query, under the draft (07-server-state.md,
// "A page opened again, and drafts"). The first read gives the draft. A later read, such as "Read
// again", a rollback or the read after a save, keeps the edits on top of the new answer, by the
// merge after a conflict.

import type { Settings } from "../../lib/api/settings.ts"
import { type Conflict, conflictsAfterRead } from "../../lib/drafts/conflicts.ts"
import type { Draft } from "../../lib/drafts/draft.ts"
import type { Field, SettingsFile } from "../../lib/drafts/fields.ts"
import { afterRead } from "../../lib/drafts/form.ts"
import type { Notice } from "../../lib/feedback/toast.ts"
import type { Answer } from "../../lib/drafts/values.ts"
import { settleRead } from "./blocking.ts"

export type FormRead = {
  // The base and the tag of the draft come from the same answer, so a save never sends the tag of
  // one read with the values of another.
  draft: Draft
  // Each conflict, with the pick of the user where it stays.
  conflicts: Conflict[]
  // The conflicts of this merge. The form opens the tab of the first one.
  merged: string[]
  // The toast of the merge, when the revision moved under the edits.
  notices: Notice[]
}

// A newer read can change the mode of blocking.toml under the edits, and the rule of the addresses
// can then take out a conflict and its notice.
export function takeRead(
  file: SettingsFile,
  form: { draft: Draft | null; conflicts: readonly Conflict[] },
  read: Settings<Answer>,
  fields: readonly Field[],
): FormRead {
  const next = settleRead(file, afterRead(form.draft, read.settings, read.etag), fields)
  const conflicts = conflictsAfterRead(form.conflicts, next.conflicts, next.draft)
  return { draft: next.draft, conflicts, merged: next.conflicts, notices: next.notices }
}
