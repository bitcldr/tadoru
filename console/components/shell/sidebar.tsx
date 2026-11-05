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
import { useLocation, useRouter } from "@tanstack/react-router"
import { useEffect, useRef } from "react"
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
  useSidebar,
} from "@/components/ui/sidebar"
import { isCurrentItem, isCurrentPage, type PagePath, visibleNavigation } from "@/lib/navigation"
import type { Session } from "@/lib/session/store"

import { HelpLink } from "./help-link"
import { LogoMark } from "./logo"
import { SIDEBAR_TOGGLE_ID } from "./top-bar"
import { UserMenu } from "./user-menu"
import { VersionLine } from "./version-line"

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
// groups and pages that the role can see, the link to the help low in the
// list, and the user menu and the version in the footer, with the version
// last. It is the inset sidebar of shadcn:
// it sits on the gray of the sidebar, and the page sits beside it in a
// rounded panel (SidebarInset in dashboard-frame.tsx). On a wide screen it
// hides fully, and the panel takes the whole width. On a narrow screen it
// opens as a sheet, and a move to a page closes the sheet.
// The leave guard asks before a move while the page holds changes that are
// not saved.
export function ShellSidebar({ session }: { session: Session }) {
  const { identity } = session
  const { t } = useTranslation()
  const pathname = useLocation({ select: (location) => location.pathname })
  const { isMobile, setOpenMobile, state } = useSidebar()
  const router = useRouter()
  const container = useRef<HTMLDivElement>(null)

  // On a wide screen, a hidden sidebar only moves off the screen. inert takes
  // its links out of the Tab order and away from screen readers. When Ctrl+B
  // hides it while the focus is in it, the browser drops the focus, so the
  // button of the top bar takes it, and the next Tab goes on from there.
  const hidden = !isMobile && state === "collapsed"
  const wasHidden = useRef(hidden)
  useEffect(() => {
    if (hidden && !wasHidden.current) {
      const focused = document.activeElement
      if (focused === document.body || (focused !== null && container.current?.contains(focused))) {
        document.getElementById(SIDEBAR_TOGGLE_ID)?.focus()
      }
    }
    wasHidden.current = hidden
  }, [hidden])

  // On a phone the sidebar is a sheet. It closes after each move of the
  // router to another address. A move that the leave guard stops does not
  // change the address, so "Cancel" in the question keeps the sheet open.
  useEffect(() => {
    if (!isMobile) return
    return router.subscribe("onResolved", (event) => {
      if (event.hrefChanged) setOpenMobile(false)
    })
  }, [router, isMobile, setOpenMobile])

  // A tap on the page that shows makes no move, so it closes the sheet itself. Its link keeps the
  // place of the page, as a move of the query string does (resetScroll).
  function closeOnSamePage(path: string) {
    if (isMobile && isCurrentPage(path, pathname)) setOpenMobile(false)
  }

  return (
    <Sidebar variant="inset" collapsible="offcanvas" ref={container} inert={hidden}>
      <SidebarHeader>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton
              size="lg"
              render={
                <NavLink to="/" resetScroll={!isCurrentPage("/", pathname)} onClick={() => closeOnSamePage("/")} />
              }
            >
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
                        render={
                          <NavLink
                            to={item.path}
                            resetScroll={!isCurrentPage(item.path, pathname)}
                            onClick={() => closeOnSamePage(item.path)}
                            aria-current={current ? (isCurrentPage(item.path, pathname) ? "page" : "true") : undefined}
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
        {/* The secondary group: links that are not pages of the console.
            mt-auto keeps it at the bottom of the list, above the footer. */}
        <SidebarGroup className="mt-auto">
          <SidebarGroupContent>
            <HelpLink />
          </SidebarGroupContent>
        </SidebarGroup>
      </SidebarContent>
      {/* The version of the server is the last line of the sidebar, under
          the user menu, apart from "Help". */}
      <SidebarFooter>
        <UserMenu session={session} />
        <VersionLine />
      </SidebarFooter>
    </Sidebar>
  )
}
