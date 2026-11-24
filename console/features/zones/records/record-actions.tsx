import { RiMoreLine } from "@remixicon/react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import type { RecordLine } from "@/lib/api/zones"
import type { RowMark } from "@/features/zones/records/row-marks"
import type { RecordMenuItem } from "@/features/zones/view"

type RecordActionsProps = {
  line: RecordLine
  // The owner relative to the apex and the type, for the names of the buttons.
  owner: string
  type: string
  menu: RecordMenuItem[]
  // The mark of the row (rowMark), or null for a row with no change.
  mark: RowMark | null
  // The zone takes expiry times: the item of an off row is "Edit comment and
  // expiry time".
  recordExpiry: boolean
  onAction: (line: RecordLine, item: RecordMenuItem) => void
  onUndo: (line: RecordLine) => void
  // "Undo" of a row that leaves: the replace of its set goes.
  onUndoReplace: (line: RecordLine) => void
}

const ITEMS: Record<RecordMenuItem, string> = {
  edit: "zones.edit.edit",
  turnOff: "zones.turnOff",
  turnOn: "zones.turnOn",
  comment: "zones.notes.editComment",
  remove: "zones.edit.remove",
}

// The last cell of a record: the change that the draft holds for it, in gray
// words because the server has not taken it yet, "Undo", and the menu. A
// record that the route cannot change has an empty cell.
export function RecordActions({
  line,
  owner,
  type,
  menu,
  mark,
  recordExpiry,
  onAction,
  onUndo,
  onUndoReplace,
}: RecordActionsProps) {
  const { t } = useTranslation()
  if (menu.length === 0) return null
  const what = `${owner} ${type}`
  return (
    <div className="text-foreground flex items-center justify-end gap-1 font-sans">
      {mark ? (
        <>
          <span className="text-muted-foreground text-sm whitespace-nowrap">{t(mark.word)}</span>
          <Button
            variant="ghost"
            size="xs"
            onClick={() => (mark.undo === "replace" ? onUndoReplace(line) : onUndo(line))}
            aria-label={
              mark.undo === "replace"
                ? t("zones.replaceSet.undoLabel", { set: what })
                : t("zones.edit.undoLabel", { record: what })
            }
          >
            {t("zones.edit.undo")}
          </Button>
        </>
      ) : null}
      <DropdownMenu>
        <DropdownMenuTrigger
          render={
            <Button
              variant="ghost"
              size="icon-sm"
              data-record-menu={line.record}
              aria-label={t("zones.edit.actions", { record: what })}
            />
          }
        >
          <RiMoreLine aria-hidden />
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-auto">
          {menu.map((item) => (
            <DropdownMenuItem
              key={item}
              variant={item === "remove" ? "destructive" : "default"}
              onClick={() => onAction(line, item)}
            >
              {t(item === "comment" && recordExpiry ? "zones.notes.editBoth" : ITEMS[item])}
            </DropdownMenuItem>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
    </div>
  )
}
