import { useQuery } from "@tanstack/react-query"
import { useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import type { MenuItem } from "@/components/forms/list-parts"
import { type WriteNotice, type WriteRefusal, WriteReview } from "@/components/forms/write-review"
import { NavLink } from "@/components/nav/link"
import { useAuditAction } from "@/hooks/use-audit-action"
import { useKept } from "@/hooks/use-kept"
import { devicesQuery } from "@/lib/api/devices"
import type { Problem } from "@/lib/api/problem"
import type { Entry } from "@/lib/drafts/list-changes"
import type { Translate } from "@/lib/feedback/problem-message"
import { info, saved } from "@/lib/feedback/toast"
import type { Phrase } from "@/lib/phrase"
import { startWork } from "@/lib/session/work"
import { aboutDevices } from "@/features/blocklists/edits"
import { type Action, actionWords, shownGroups } from "@/features/blocklists/sources"
import type { Deletes } from "@/features/blocklists/use-delete"
import { deleteAnswer, deletedAnswer, deleteReview, type RowItem } from "@/features/blocklists/view"
import { useCan } from "@/hooks/use-can"

const ITEM_WORDS: Readonly<Record<RowItem, string>> = {
  refresh: "blocklists.refresh",
  accept: "blocklists.accept",
  edit: "blocklists.edit",
  moveUp: "blocklists.moveUp",
  moveDown: "blocklists.moveDown",
  download: "blocklists.download",
  uploadNew: "blocklists.uploadNew",
  remove: "blocklists.remove",
  delete: "blocklists.delete",
}

// The items of rowMenu with their words and what each one does, for the menu of the row and for the one
// of the panel. "Refresh" and "Accept this copy" wait while the server or the page
// reads (`waiting`).
export function menuItems(
  items: readonly RowItem[],
  on: Record<RowItem, () => void>,
  waiting: boolean,
  t: Translate,
): MenuItem[] {
  return items.map((item) => ({
    label: t(ITEM_WORDS[item]),
    onClick: on[item],
    destructive: item === "remove" || item === "delete",
    disabled: (item === "refresh" || item === "accept") && waiting,
    stays: item === "refresh",
  }))
}

type RemoveProps = {
  id: string | null
  // What the list does, because the names of a list that allows can be
  // blocked again after the save.
  action: Action
  onClose: () => void
  onRemove: () => void
  // Where the focus goes when the question closes.
  finalFocus: () => HTMLElement | boolean | null
}

// Two removals show the same words where they name one source and one action.
const sameRemoval = (a: { id: string; action: Action }, b: { id: string; action: Action }) =>
  a.id === b.id && a.action === b.action

// The question before a removal. It reads the groups as it opens, and names
// each group that names the source, because the server then refuses the
// save. A failed read of the groups gives no line about groups.
export function RemoveQuestion({ id, action, onClose, onRemove, finalFocus }: RemoveProps) {
  const { t } = useTranslation()
  // The question keeps its last id and action while it closes, so its words
  // do not change during the animation.
  const shown = useKept(id === null ? null : { id, action }, sameRemoval) ?? { id: "", action }
  // Each open reads the groups again (shownGroups).
  const reads = useCan("clients", "view")
  const devices = useQuery({ ...devicesQuery(), enabled: id !== null && reads })
  const groups = shownGroups(id, devices)
  return (
    <Ask
      open={id !== null}
      onOpenChange={(open) => (open ? undefined : onClose())}
      question={t("blocklists.askRemove", { id: shown.id })}
      description={t(actionWords(shown.action).askRemoveDetail)}
      action={t("blocklists.remove")}
      onConfirm={onRemove}
      finalFocus={finalFocus}
    >
      {groups.length > 0 ? (
        <p className="text-ochre text-sm">
          {t("blocklists.askRemoveGroups", { count: groups.length, groups: groups.join(", ") })}
        </p>
      ) : null}
    </Ask>
  )
}

type DeleteProps = {
  // The uploaded list to delete, or null for a closed review.
  entry: Entry | null
  deletes: Deletes
  // Why the delete waits (writeWaits), or null.
  waits: Phrase | null
  onReadAgain: () => void
  onClose: () => void
  // The delete removed the row, or another change did, so the focus goes to
  // "Add a list".
  onGone: () => void
  finalFocus: () => HTMLElement | boolean | null
}

// What the last send of the review gave.
type DeleteSent = { kind: "notice"; phrase: Phrase; readAgain: boolean } | { kind: "refused"; problem: Problem } | null

// The review of "Delete" of an uploaded list, in a drawer of its own, with
// no form before it. It names the list, what it does, its file, what the
// delete stops and the groups that name the list, which it reads as it
// opens. "Delete list and file" sends the delete at once, as its own
// revision. "Back" and each close close it, because it holds nothing that
// the user typed. A refusal of clients.toml links to the Devices page.
export function DeleteReview({ entry, deletes, waits, onReadAgain, onClose, onGone, finalFocus }: DeleteProps) {
  const { t } = useTranslation()
  const inAudit = useAuditAction()
  // The review keeps its last list while it closes, and each open starts
  // with no answer.
  const open = entry !== null
  const [wasOpen, setWasOpen] = useState(open)
  const [last, setLast] = useState<Entry>(entry ?? {})
  const [sent, setSent] = useState<DeleteSent>(null)
  // "Read again" of an unknown outcome looks for its command in the history.
  const [checking, setChecking] = useState(false)
  if (open !== wasOpen) {
    setWasOpen(open)
    if (entry !== null) {
      setLast(entry)
      setSent(null)
    }
  }
  const shown = entry ?? last
  const id = String(shown.id ?? "")
  // Each open reads the groups again (shownGroups).
  const reads = useCan("clients", "view")
  const devices = useQuery({ ...devicesQuery(), enabled: open && reads })
  const review = deleteReview(shown, shownGroups(open ? id : null, devices))

  async function send() {
    if (deletes.sending || checking) return
    const outcome = await deletes.send(id)
    if (outcome === null) return
    const answer = deleteAnswer(outcome, id)
    if (answer.kind === "deleted") deleted(answer)
    else if (answer.kind === "gone") {
      info(t(answer.phrase.key, answer.phrase.values))
      onReadAgain()
    } else if (answer.kind === "notice") {
      setSent({ kind: "notice", phrase: answer.phrase, readAgain: answer.readAgain })
      return
    } else if (answer.kind === "refused") {
      setSent({ kind: "refused", problem: answer.problem })
      return
    } else return
    onGone()
    onClose()
  }

  function deleted(answer: ReturnType<typeof deletedAnswer>) {
    saved(t(answer.phrase.key, answer.phrase.values), inAudit(answer.revision))
  }

  // "Read again" reads the page again, and looks for the command of the
  // delete in the history. A command that landed gives the toast of a 200 and
  // closes the review. A refused one shows its reason. Else the line stays.
  function readAgain() {
    setChecking(true)
    const work = startWork()
    const found = deletes.check()
    onReadAgain()
    void found.then(async (answer) => {
      await work.here()
      setChecking(false)
      if (answer.kind === "landed") {
        deleted(deletedAnswer(id, answer.revision))
        onGone()
        onClose()
      } else if (answer.kind === "refused") setSent({ kind: "refused", problem: answer.problem })
    })
  }
  const notice: WriteNotice | null =
    sent?.kind !== "notice"
      ? null
      : { phrase: sent.phrase, ...(sent.readAgain ? { onReadAgain: readAgain, busy: checking } : {}) }

  const refusal: WriteRefusal | null =
    sent?.kind !== "refused"
      ? null
      : {
          problem: sent.problem,
          field: false,
          phrase: null,
          action:
            reads && aboutDevices({ problem: sent.problem, key: null }) ? (
              <NavLink to="/devices/" className="text-sm underline underline-offset-4">
                {t("blocklists.toDevices")}
              </NavLink>
            ) : undefined,
        }
  return (
    <WriteReview
      from={{ kind: "alone", open, onClose, finalFocus }}
      line={review.line}
      facts={review.facts}
      notes={review.notes}
      action="blocklists.askDeleteButton"
      destructive
      sending={deletes.sending}
      blocked={waits}
      refusal={refusal}
      notice={notice}
      hold={checking}
      onSend={() => void send()}
    />
  )
}
