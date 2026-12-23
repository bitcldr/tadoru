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

// The menu of one row, with "Remove zone". A frozen zone and a member of a
// secondary catalog show a line in its place that says what to do first.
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
          <DropdownMenuItem disabled>
            {t(menu === "thawFirst" ? "zones.thawFirst" : "zones.removeAtPrimary")}
          </DropdownMenuItem>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
