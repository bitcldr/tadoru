"use client"

import {
  RiComputerLine,
  RiDashboardLine,
  RiDatabase2Line,
  RiFileList3Line,
  RiForbidLine,
  RiGlobalLine,
  RiHistoryLine,
  RiListCheck2,
  RiNodeTree,
  RiServerLine,
  RiShieldLine,
  RiTeamLine,
  type RemixiconComponentType,
} from "@remixicon/react"
import { Trans, useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarRail,
  useSidebar,
} from "@/components/ui/sidebar"
import { useLeaveGuard } from "@/contexts/unsaved"
import { useNav } from "@/hooks/use-nav"
import { isCurrentItem, isCurrentPage, type PagePath, visibleNavigation } from "@/lib/navigation"
import type { Session } from "@/lib/session/store"

import { HelpLink } from "./help-link"
import { LogoMark } from "./logo"
import { UserMenu } from "./user-menu"

// The icon of each page, by path. Icons stay out of lib/navigation.ts, so
// the tests of the navigation do not load React. The type needs one icon for
// each page of the navigation.
const ICONS: Record<PagePath, RemixiconComponentType> = {
  "/": RiDashboardLine,
  "/queries/": RiFileList3Line,
  "/cache/": RiDatabase2Line,
  "/blocklists/": RiForbidLine,
  "/rules/": RiListCheck2,
  "/devices/": RiComputerLine,
  "/zones/": RiNodeTree,
  "/settings/dns/": RiGlobalLine,
  "/settings/node/": RiServerLine,
  "/settings/blocking/": RiShieldLine,
  "/settings/accounts/": RiTeamLine,
  "/settings/history/": RiHistoryLine,
}

// The sidebar: the name of the console and its tagline at the top, the
// groups and pages that the role can see, and the user menu at the bottom. On a wide screen it
// folds to a row of icons, and each icon shows its page name on hover. On a
// narrow screen it opens as a sheet, and a click on a page closes the sheet.
// Each link asks first while the page holds changes that are not saved.
export function ShellSidebar({ session }: { session: Session }) {
  const { identity } = session
  const { t } = useTranslation()
  const { pathname } = useNav()
  const { isMobile, setOpenMobile } = useSidebar()
  const { guardLink } = useLeaveGuard()

  // On a phone the sidebar is a sheet. It closes when the move goes ahead,
  // so "Cancel" in the leave question keeps it open.
  function closeOnMobile() {
    if (isMobile) setOpenMobile(false)
  }

  return (
    <Sidebar collapsible="icon">
      <SidebarHeader>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton size="lg" render={<NavLink href="/" onNavigate={guardLink("/", closeOnMobile)} />}>
              <span className="bg-primary text-primary-foreground flex aspect-square size-8 items-center justify-center rounded-lg">
                <LogoMark className="size-6!" />
              </span>
              <span className="grid flex-1 text-left leading-tight">
                <span className="truncate font-semibold">{t("app.name")}</span>
                <span className="text-muted-foreground truncate text-xs">
                  {/* The word in Japanese carries its language, so a screen
                      reader says it right, and the browser picks a Japanese
                      font for it. */}
                  <Trans i18nKey="app.tagline" components={{ ja: <span lang="ja" /> }} />
                </span>
              </span>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>
      <SidebarContent>
        {visibleNavigation(identity.role).map((group) => (
          <SidebarGroup key={group.label}>
            <SidebarGroupLabel>{t(group.label)}</SidebarGroupLabel>
            <SidebarGroupContent>
              <SidebarMenu>
                {group.items.map((item) => {
                  const current = isCurrentItem(item, pathname)
                  const Icon = ICONS[item.path]
                  return (
                    <SidebarMenuItem key={item.path}>
                      <SidebarMenuButton
                        isActive={current}
                        tooltip={t(item.label)}
                        render={
                          <NavLink
                            href={item.path}
                            aria-current={current ? (isCurrentPage(item.path, pathname) ? "page" : "true") : undefined}
                            onNavigate={guardLink(item.path, closeOnMobile)}
                          />
                        }
                      >
                        <Icon aria-hidden="true" />
                        <span>{t(item.label)}</span>
                      </SidebarMenuButton>
                    </SidebarMenuItem>
                  )
                })}
              </SidebarMenu>
            </SidebarGroupContent>
          </SidebarGroup>
        ))}
      </SidebarContent>
      <SidebarFooter>
        <HelpLink />
        <UserMenu session={session} />
      </SidebarFooter>
      <SidebarRail />
    </Sidebar>
  )
}
