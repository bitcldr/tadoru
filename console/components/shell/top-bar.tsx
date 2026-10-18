"use client"

import { RiMenuLine } from "@remixicon/react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { useSidebar } from "@/components/ui/sidebar"

import { UserMenu } from "./user-menu"

// The bar at the top of each page. On a narrow screen it holds the button
// that opens the sidebar. The blocking switch arrives in phase 03, and the
// node selector in phase 05.
export function TopBar({ user }: { user: string }) {
  const { t } = useTranslation()
  const { toggleSidebar } = useSidebar()

  return (
    <header className="bg-background flex h-14 items-center gap-2 border-b px-4">
      <Button variant="ghost" size="icon" className="md:hidden" onClick={toggleSidebar}>
        <RiMenuLine aria-hidden="true" />
        <span className="sr-only">{t("shell.openMenu")}</span>
      </Button>
      <div className="ml-auto">
        <UserMenu user={user} />
      </div>
    </header>
  )
}
