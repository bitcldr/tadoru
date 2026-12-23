import { RiMoreLine } from "@remixicon/react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import type { Question } from "@/features/zones/change"
import type { ZoneMenuItem } from "@/features/zones/view"

type ZoneMenuProps = {
  items: ZoneMenuItem[]
  // True while a change or a read is in flight.
  disabled: boolean
  name: string
  onAsk: (question: Question) => void
  onTurnOn: () => void
  onThaw: () => void
  onReplace: () => void
  onImportRecords: () => void
  onConvert: () => void
}

// The menu of the page of one zone. The items come from zoneMenu. A frozen
// zone shows "Thaw the zone first." as a disabled item in place of the turn
// and the removal. A zone that takes updates shows a disabled line in place of
// the replace, and a member of a secondary catalog one in place of the removal.
export function ZoneMenu({
  items,
  disabled,
  name,
  onAsk,
  onTurnOn,
  onThaw,
  onReplace,
  onImportRecords,
  onConvert,
}: ZoneMenuProps) {
  const { t } = useTranslation()
  if (items.length === 0) return null
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        render={
          <Button variant="outline" size="icon-sm" disabled={disabled} aria-label={t("zones.rowActions", { name })} />
        }
      >
        <RiMoreLine aria-hidden />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-auto">
        {items.map((item) => {
          switch (item) {
            case "turnOff":
              return (
                <DropdownMenuItem key={item} onClick={() => onAsk("turnOff")}>
                  {t("zones.turnOff")}
                </DropdownMenuItem>
              )
            case "turnOn":
              return (
                <DropdownMenuItem key={item} onClick={onTurnOn}>
                  {t("zones.turnOn")}
                </DropdownMenuItem>
              )
            case "freeze":
              return (
                <DropdownMenuItem key={item} onClick={() => onAsk("freeze")}>
                  {t("zones.freeze")}
                </DropdownMenuItem>
              )
            case "thaw":
              return (
                <DropdownMenuItem key={item} onClick={onThaw}>
                  {t("zones.thaw")}
                </DropdownMenuItem>
              )
            case "remove":
              return (
                <DropdownMenuItem key={item} variant="destructive" onClick={() => onAsk("remove")}>
                  {t("zones.remove")}
                </DropdownMenuItem>
              )
            case "importRecords":
              return (
                <DropdownMenuItem key={item} onClick={onImportRecords}>
                  {t("zones.importRecords.menu")}
                </DropdownMenuItem>
              )
            case "replace":
              return (
                <DropdownMenuItem key={item} variant="destructive" onClick={onReplace}>
                  {t("zones.replace")}
                </DropdownMenuItem>
              )
            case "convert":
              return (
                <DropdownMenuItem key={item} onClick={onConvert}>
                  {t("zones.convert.menu")}
                </DropdownMenuItem>
              )
            case "updatesOnServer":
              return (
                <DropdownMenuItem key={item} disabled>
                  {t("zones.updatesOnServer")}
                </DropdownMenuItem>
              )
            case "thawFirst":
              return (
                <DropdownMenuItem key={item} disabled>
                  {t("zones.thawFirst")}
                </DropdownMenuItem>
              )
            case "removeAtPrimary":
              return (
                <DropdownMenuItem key={item} disabled>
                  {t("zones.removeAtPrimary")}
                </DropdownMenuItem>
              )
          }
        })}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
