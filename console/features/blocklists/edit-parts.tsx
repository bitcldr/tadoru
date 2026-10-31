import { useQuery } from "@tanstack/react-query"
import { useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { EntryMenu, type MenuItem } from "@/components/forms/list-parts"
import { devicesQuery } from "@/lib/api/devices"
import { shownGroups } from "@/features/blocklists/sources"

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
  // The question keeps its last id while it closes, so its words do not
  // change during the animation.
  const [shown, setShown] = useState(id ?? "")
  if (id !== null && id !== shown) setShown(id)
  // Each open reads the groups again (shownGroups).
  const devices = useQuery({ ...devicesQuery(), enabled: id !== null })
  const groups = shownGroups(id, devices)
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
