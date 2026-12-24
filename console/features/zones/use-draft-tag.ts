import { useState } from "react"

import { afterConflict, afterRead, newDraftTag } from "@/features/zones/draft-tag"

type Options<Read> = {
  read: Read
  tag: string | undefined
  // A form that its drawer mounts for each opening leaves it out.
  open?: boolean
  // Whether the new read holds another value for a setting that the user changed over the old one.
  clashes: (opened: Read, read: Read) => boolean
}

// The tag of a draft over the reads of the page (draft-tag.ts), and `onConflict`, which each 409 of its
// save and of its check calls with the revision that the server names. A closed question has no draft,
// so it follows the reads. The form calls the hook before it moves its inputs onto the new read.
export function useDraftTag<Read>({ read, tag, open = true, clashes }: Options<Read>) {
  const [draft, setDraft] = useState(() => newDraftTag(tag))
  const [opened, setOpened] = useState(read)
  if (!open) {
    if (draft.tag !== tag || draft.held || draft.told !== null) setDraft(newDraftTag(tag))
  } else if (draft.seen !== tag || opened !== read) {
    setDraft(afterRead(draft, tag, clashes(opened, read)))
  }
  if (opened !== read) setOpened(read)
  return {
    tag: draft.tag,
    onConflict: (revision: number | null) => setDraft((current) => afterConflict(current, revision)),
  }
}
