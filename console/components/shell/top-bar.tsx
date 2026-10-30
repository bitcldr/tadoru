"use client"

import { useLocation } from "@tanstack/react-router"
import { RiSideBarLine } from "@remixicon/react"
import { useTranslation } from "react-i18next"

import { BlockingSwitch } from "@/components/shell/blocking-switch"
import { NodeName } from "@/components/shell/node-name"
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb"
import { Button } from "@/components/ui/button"
import { Separator } from "@/components/ui/separator"
import { useSidebar } from "@/components/ui/sidebar"
import { ACCOUNT_PATH, findPage, isCurrentPage } from "@/lib/navigation"

// The bar at the top of each page. It holds the button that shows or hides
// the sidebar, the group and name of the current page, and at the right end
// the name of the node and the blocking switch. The node selector arrives in
// phase 05, in the place of the name.
export function TopBar() {
  const { t } = useTranslation()
  const { toggleSidebar } = useSidebar()
  const pathname = useLocation({ select: (location) => location.pathname })
  const page = findPage(pathname)

  return (
    <header className="bg-background flex h-14 shrink-0 items-center gap-2 border-b px-4">
      <Button variant="ghost" size="icon-sm" className="-ml-1" onClick={toggleSidebar}>
        <RiSideBarLine aria-hidden="true" />
        <span className="sr-only">{t("shell.toggleSidebar")}</span>
      </Button>
      <Separator orientation="vertical" className="mr-2" />
      <Breadcrumb className="min-w-0">
        <BreadcrumbList>
          {page ? (
            <>
              <BreadcrumbItem className="hidden md:block">{t(page.group.label)}</BreadcrumbItem>
              <BreadcrumbSeparator className="hidden md:block" />
              <BreadcrumbItem className="min-w-0">
                <BreadcrumbPage className="truncate">{t(page.item.label)}</BreadcrumbPage>
              </BreadcrumbItem>
            </>
          ) : isCurrentPage(ACCOUNT_PATH, pathname) ? (
            <BreadcrumbItem>
              <BreadcrumbPage>{t("page.account")}</BreadcrumbPage>
            </BreadcrumbItem>
          ) : null}
        </BreadcrumbList>
      </Breadcrumb>
      {/* The name takes the free space, so the switch stays at the right
          end. Without a name, the ml-auto of the switch does it. */}
      <NodeName />
      <BlockingSwitch />
    </header>
  )
}
