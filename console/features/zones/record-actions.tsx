"use client"

import { RiMoreLine } from "@remixicon/react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import type { RecordLine } from "@/lib/api/zones"
import type { RecordEdit } from "@/features/zones/records-draft"
import type { RecordMenuItem } from "@/features/zones/view"

type RecordActionsProps = {
  line: RecordLine
  // The owner relative to the apex and the type, for the names of the buttons.
  owner: string
  type: string
  menu: RecordMenuItem[]
  edit: RecordEdit | undefined
  onAction: (line: RecordLine, item: RecordMenuItem) => void
  onUndo: (line: RecordLine) => void
}

const MARKS: Record<Exclude<RecordEdit["kind"], "add">, string> = {
  remove: "zones.edit.removed",
  edit: "zones.edit.changed",
  turnOff: "zones.edit.turningOff",
  turnOn: "zones.edit.turningOn",
}

const ITEMS: Record<RecordMenuItem, string> = {
  edit: "zones.edit.edit",
  turnOff: "zones.turnOff",
  turnOn: "zones.turnOn",
  remove: "zones.edit.remove",
}

// The last cell of a record: the change that the draft holds for it, in gray
// words because the server has not taken it yet, "Undo", and the menu. A
// record that the route cannot change has an empty cell.
export function RecordActions({ line, owner, type, menu, edit, onAction, onUndo }: RecordActionsProps) {
  const { t } = useTranslation()
  if (menu.length === 0) return null
  const what = `${owner} ${type}`
  return (
    <div className="text-foreground flex items-center justify-end gap-1 font-sans">
      {edit && edit.kind !== "add" ? (
        <>
          <span className="text-muted-foreground text-sm font-medium whitespace-nowrap">{t(MARKS[edit.kind])}</span>
          <Button
            variant="ghost"
            size="xs"
            onClick={() => onUndo(line)}
            aria-label={t("zones.edit.undoLabel", { record: what })}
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
              {t(ITEMS[item])}
            </DropdownMenuItem>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
    </div>
  )
}
