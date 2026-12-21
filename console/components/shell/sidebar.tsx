import { useLocation, useRouter } from "@tanstack/react-router"
import { useEffect } from "react"
import { Trans, useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { PAGE_ICONS } from "@/components/nav/page-icons"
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
import { isCurrentItem, isCurrentPage, visibleNavigation } from "@/lib/navigation"
import type { Session } from "@/lib/session/store"

import { HelpLink } from "./help-link"
import { LogoMark } from "./logo"
import { UserMenu } from "./user-menu"
import { VersionLine } from "./version-line"

// The sidebar: the name of the console and its tagline at the top, the
// groups and pages that the role can see, the link to the help low in the
// list, and the user menu and the version in the footer. Under the version,
// the line of a newer release is last. It is the inset sidebar of shadcn:
// it sits on the gray of the sidebar, and the page sits beside it in a
// rounded panel (SidebarInset in dashboard-frame.tsx). On a wide screen it
// folds to a rail of icons (collapsible="icon"): the mark, the icon of each
// page with its name in a tooltip, the icon of the help and the first letter
// of the user. The group labels, the version and the line of a release hide.
// On a narrow screen it opens as a sheet, and a move to a page closes the
// sheet.
// The leave guard asks before a move while the page holds changes that are
// not saved.
export function ShellSidebar({ session }: { session: Session }) {
  const { identity } = session
  const { t } = useTranslation()
  const pathname = useLocation({ select: (location) => location.pathname })
  const { isMobile, setOpenMobile } = useSidebar()
  const router = useRouter()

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
    <Sidebar variant="inset" collapsible="icon">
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
      {/* The folded rail can be taller than a short window. The primitive
          clips it there, so the list scrolls, and each icon stays in reach. */}
      <SidebarContent className="group-data-[collapsible=icon]:overflow-y-auto">
        {visibleNavigation(identity.role).map((group) => (
          <SidebarGroup key={group.label}>
            {/* On the rail, the label fades out and slides up over the icon
                above it. It takes no pointer there, so a click on the lower
                half of that icon reaches its link. A screen reader still
                reads the name of the group. */}
            <SidebarGroupLabel className="group-data-[collapsible=icon]:pointer-events-none">
              {t(group.label)}
            </SidebarGroupLabel>
            <SidebarGroupContent>
              <SidebarMenu>
                {group.items.map((item) => {
                  const current = isCurrentItem(item, pathname)
                  const Icon = PAGE_ICONS[item.path]
                  return (
                    <SidebarMenuItem key={item.path}>
                      <SidebarMenuButton
                        isActive={current}
                        tooltip={t(item.label)}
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
      {/* The version of the server comes under the user menu, apart from
          "Help", as the last line of the sidebar, with the badge of a newer
          release at its end. The folded rail hides the line. */}
      <SidebarFooter>
        <UserMenu session={session} />
        <VersionLine />
      </SidebarFooter>
    </Sidebar>
  )
}
