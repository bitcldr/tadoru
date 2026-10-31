"use client"

import { RiMoreLine } from "@remixicon/react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import type { RowMenu } from "@/features/zones/view"

type RowMenuProps = {
  menu: Exclude<RowMenu, "none">
  name: string
  onRemove: () => void
}

// The menu of one row, with "Remove zone". A frozen zone shows the line
// "Thaw the zone first." in its place.
export function ZoneRowMenu({ menu, name, onRemove }: RowMenuProps) {
  const { t } = useTranslation()
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        render={<Button variant="ghost" size="icon-sm" aria-label={t("zones.rowActions", { name })} />}
      >
        <RiMoreLine aria-hidden />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-auto">
        {menu === "remove" ? (
          <DropdownMenuItem variant="destructive" onClick={onRemove}>
            {t("zones.remove")}
          </DropdownMenuItem>
        ) : (
          <DropdownMenuItem disabled>{t("zones.thawFirst")}</DropdownMenuItem>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
