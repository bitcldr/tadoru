"use client"

import {
  RiCheckboxCircleFill,
  RiErrorWarningFill,
  RiLoader4Line,
  RiMoreLine,
  RiTimeFill,
  type RemixiconComponentType,
} from "@remixicon/react"
import { useEffect, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { ProblemLines } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { readDevices } from "@/lib/api/devices"
import type { Problem } from "@/lib/api/problem"
import { groupsNaming } from "@/lib/blocklists/sources"
import { problemText } from "@/lib/feedback/problem-message"
import { type Check, checkLines, type CheckTone } from "@/lib/settings/check"
import type { ListChange } from "@/lib/settings/list-changes"

type RowMenuProps = {
  id: string
  // The moves that the place of the row allows.
  up: boolean
  down: boolean
  onEdit: () => void
  onMove: (step: -1 | 1) => void
  onRemove: () => void
}

// The menu of one source: "Edit", "Move up", "Move down" and "Remove". A
// move that the place of the row does not allow is not in the menu.
export function SourceMenu({ id, up, down, onEdit, onMove, onRemove }: RowMenuProps) {
  const { t } = useTranslation()
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        render={
          <Button variant="ghost" size="icon-sm" data-focus="menu" aria-label={t("blocklists.rowActions", { id })} />
        }
      >
        <RiMoreLine aria-hidden />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-auto">
        <DropdownMenuItem onClick={onEdit}>{t("blocklists.edit")}</DropdownMenuItem>
        {up ? <DropdownMenuItem onClick={() => onMove(-1)}>{t("blocklists.moveUp")}</DropdownMenuItem> : null}
        {down ? <DropdownMenuItem onClick={() => onMove(1)}>{t("blocklists.moveDown")}</DropdownMenuItem> : null}
        <DropdownMenuItem variant="destructive" onClick={onRemove}>
          {t("blocklists.remove")}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

type RemoveProps = {
  id: string | null
  onClose: () => void
  onRemove: () => void
  // Where the focus goes when the question closes.
  finalFocus: () => HTMLElement | boolean | null
}

// The question before a removal. It reads the groups as it opens, and names
// each group that names the source, because the server then refuses the
// save. A failed read of the groups gives no line about groups.
export function RemoveQuestion({ id, onClose, onRemove, finalFocus }: RemoveProps) {
  const { t } = useTranslation()
  const [groups, setGroups] = useState<string[]>([])
  // The question keeps its last id while it closes, so its words do not
  // change during the animation.
  const [shown, setShown] = useState(id ?? "")
  if (id !== null && id !== shown) setShown(id)
  useEffect(() => {
    if (id === null) return
    const controller = new AbortController()
    void readDevices(controller.signal).then((result) => {
      if (!controller.signal.aborted) setGroups(result.ok ? groupsNaming(result.data, id) : [])
    })
    return () => {
      controller.abort()
      setGroups([])
    }
  }, [id])
  return (
    <Ask
      open={id !== null}
      onOpenChange={(open) => (open ? undefined : onClose())}
      question={t("blocklists.askRemove", { id: shown })}
      description={t("blocklists.askRemoveDetail")}
      action={t("blocklists.remove")}
      onConfirm={onRemove}
      finalFocus={finalFocus}
    >
      {groups.length > 0 ? (
        <p className="text-ochre text-sm font-medium">
          {t("blocklists.askRemoveGroups", { count: groups.length, groups: groups.join(", ") })}
        </p>
      ) : null}
    </Ask>
  )
}

type ReviewProps = {
  changes: ListChange[]
  // The draft holds the tag of a read.
  ready: boolean
  // A read of another list waits for a pick, so the save waits too.
  conflict: boolean
  // A 409 of the last save: the page read the file again and kept the edits.
  stale: boolean
  saving: boolean
  unknown: boolean
  refusal: { problem: Problem; key: string | null } | null
  // The dry run of the review, with the key of the entry that a refusal
  // names, or null where the server has no dry run (ADR-036.6).
  check: { check: Check; key: string | null } | null
  onOpen: () => void
  onClose: () => void
  // Where the focus goes when the dialog closes: the menu button of a row that
  // a refusal of the check names, or the button that opened it.
  finalFocus: () => HTMLElement | boolean | null
  // Runs the save, and gives true where the dialog can close.
  onSave: () => Promise<boolean>
}

const TONES: Record<CheckTone, { icon: RemixiconComponentType; color: string }> = {
  busy: { icon: RiLoader4Line, color: "text-muted-foreground animate-spin motion-reduce:animate-none" },
  pine: { icon: RiCheckboxCircleFill, color: "text-pine" },
  crimson: { icon: RiErrorWarningFill, color: "text-crimson" },
  ochre: { icon: RiTimeFill, color: "text-ochre" },
}

// "Review and save" and its dialog: one line for each change of the list, by
// entry, and the line about the comments of the file (ADR-040.3). "Save
// changes" sends the list. A refusal at a place shows the words of the
// server under the line of its entry, and any other one above the list. As
// it opens, the dialog sends the dry run and shows its answer above the list,
// and a refusal of the check marks the line of its entry the same way. The
// answer never locks "Save changes" (ADR-036). The dialog closes when the
// save works.
export function SourcesReview(props: ReviewProps) {
  const { changes, ready, conflict, stale, saving, unknown, refusal, check, onOpen, onClose, onSave, finalFocus } =
    props
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const show = (next: boolean) => {
    if (saving) return
    setOpen(next)
    if (next) onOpen()
    else onClose()
  }
  async function save() {
    if (await onSave()) setOpen(false)
  }
  // A new check wins over an older refusal of a save.
  const refused = check?.check.kind === "refused" ? { problem: check.check.problem, key: check.key } : null
  const marked = refused ?? refusal
  const named = marked !== null && changes.some((change) => change.key === marked.key)
  const above = check?.check.kind === "failed" ? check.check.problem : marked !== null && !named ? marked.problem : null
  const lines = checkLines(check?.check ?? null, changes.length)
  return (
    <>
      <Button disabled={changes.length === 0 || conflict} onClick={() => show(true)}>
        {t("settings.review")}
      </Button>
      <Dialog open={open} onOpenChange={show}>
        <DialogContent className="sm:max-w-lg" finalFocus={finalFocus}>
          <DialogHeader>
            <DialogTitle>{t("settings.reviewTitle")}</DialogTitle>
            <DialogDescription>{t("blocklists.reviewAbout")}</DialogDescription>
          </DialogHeader>
          {lines.length > 0 ? (
            <div role="status" className="flex flex-col gap-1">
              {lines.map((item) => {
                const { icon: Icon, color } = TONES[item.tone]
                return (
                  <p key={item.phrase.key} className="flex items-center gap-2 text-sm font-medium">
                    <Icon aria-hidden className={`size-4 shrink-0 ${color}`} />
                    {t(item.phrase.key, item.phrase.values)}
                  </p>
                )
              })}
            </div>
          ) : null}
          {above ? <ProblemLines problem={above} /> : null}
          <ul className="max-h-[50vh] divide-y overflow-auto rounded-lg border text-sm">
            {changes.map((change) => (
              <li key={`${change.kind}-${change.key}`} className="px-3 py-2">
                <span className="break-words">{t(...line(change))}</span>
                {marked !== null && marked.key === change.key ? (
                  <p className="text-crimson mt-1 text-xs font-medium break-words">{problemText(marked.problem, t)}</p>
                ) : null}
              </li>
            ))}
          </ul>
          <p className="text-muted-foreground text-sm">{t("settings.list.comments")}</p>
          {unknown ? <p className="text-ochre text-sm font-medium">{t("settings.unknown")}</p> : null}
          {stale ? <p className="text-ochre text-sm font-medium">{t("settings.check.stale")}</p> : null}
          {conflict ? (
            <p role="alert" className="text-ochre text-sm font-medium">
              {t("blocklists.pickFirst")}
            </p>
          ) : ready ? null : (
            <p role="alert" className="text-crimson text-sm font-medium">
              {t("settings.noRevision")}
            </p>
          )}
          <DialogFooter>
            <DialogClose render={<Button variant="outline" disabled={saving} />}>{t("feedback.cancel")}</DialogClose>
            <Button disabled={saving || !ready || conflict} onClick={() => void save()}>
              {saving ? t("settings.saving") : t("settings.save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}

// The key and the values of the line of one change.
function line(change: ListChange): [string, Record<string, string | number>] {
  switch (change.kind) {
    case "add":
      return ["settings.list.add", { entry: change.name }]
    case "remove":
      return ["settings.list.remove", { entry: change.name }]
    case "move":
      return ["settings.list.move", { entry: change.name, from: change.from, to: change.to }]
    case "change":
      return ["settings.list.change", { entry: change.name, members: change.members.join(", ") }]
  }
}
