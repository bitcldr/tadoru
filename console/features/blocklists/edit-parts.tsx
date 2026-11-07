import { useQuery } from "@tanstack/react-query"
import { useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { EntryMenu, type MenuItem } from "@/components/forms/list-parts"
import { devicesQuery } from "@/lib/api/devices"
import { type Action, actionWords, shownGroups } from "@/features/blocklists/sources"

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
  const items: MenuItem[] = [{ label: t("blocklists.edit"), onClick: onEdit }]
  if (up) items.push({ label: t("blocklists.moveUp"), onClick: () => onMove(-1) })
  if (down) items.push({ label: t("blocklists.moveDown"), onClick: () => onMove(1) })
  items.push({ label: t("blocklists.remove"), onClick: onRemove, destructive: true })
  return <EntryMenu label={t("blocklists.rowActions", { id })} items={items} />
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

// The question before a removal. It reads the groups as it opens, and names
// each group that names the source, because the server then refuses the
// save. A failed read of the groups gives no line about groups.
export function RemoveQuestion({ id, action, onClose, onRemove, finalFocus }: RemoveProps) {
  const { t } = useTranslation()
  // The question keeps its last id and action while it closes, so its words
  // do not change during the animation.
  const [shown, setShown] = useState({ id: id ?? "", action })
  if (id !== null && (id !== shown.id || action !== shown.action)) setShown({ id, action })
  // Each open reads the groups again (shownGroups).
  const devices = useQuery({ ...devicesQuery(), enabled: id !== null })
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
