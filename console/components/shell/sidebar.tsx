import { useLocation, useRouter } from "@tanstack/react-router"
import { useEffect } from "react"
import { Trans, useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar"
import { isCurrentPage } from "@/lib/navigation"
import type { Session } from "@/lib/session/store"
import { cn } from "@/lib/utils"

import { LogoMark } from "./logo"
import { NavGroups } from "./nav-groups"
import { OutsideLinks } from "./outside-links"
import { UserMenu } from "./user-menu"
import { NAME_ROOM, ReleaseBadge, useNewerRelease, Version } from "./version"

// The sidebar: the name of the console with the version of the server and its tagline at the top, the
// groups and pages that the account can see, and in the footer the links to the
// help and the feedback, and the user menu. The footer does not
// scroll, so the two links stay beside the user on a short window too. It is the inset sidebar of shadcn:
// it sits on the gray of the sidebar, and the page sits beside it in a
// rounded panel (SidebarInset in dashboard-frame.tsx). On a wide screen it
// folds to a rail of icons (collapsible="icon"): the mark, the icon of each
// group with a menu of its pages, the icons of the two links and the first
// letter of the user. The version hides.
// On a narrow screen it opens as a sheet, and a move to a page closes the
// sheet.
// The leave guard asks before a move while the page holds changes that are
// not saved.
export function ShellSidebar({ session }: { session: Session }) {
  const { t } = useTranslation()
  const pathname = useLocation({ select: (location) => location.pathname })
  const { isMobile, setOpenMobile } = useSidebar()
  const router = useRouter()
  const release = useNewerRelease()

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
                <span className={cn("flex min-w-0 items-baseline gap-1.5", release && NAME_ROOM)}>
                  <span className="font-semibold">{t("app.name")}</span>
                  <Version />
                </span>
                <span className="text-muted-foreground truncate text-xs">
                  {/* The word in Japanese carries its language, so a screen
                      reader says it right, and the browser picks a Japanese
                      font for it. */}
                  <Trans i18nKey="app.tagline" components={{ ja: <span lang="ja" /> }} />
                </span>
              </span>
            </SidebarMenuButton>
            {release ? <ReleaseBadge latest={release.latest} url={release.url} /> : null}
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>
      {/* The folded rail can be taller than a short window. The primitive
          clips it there, so the list scrolls, and each icon stays in reach. */}
      <SidebarContent className="group-data-[collapsible=icon]:overflow-y-auto">
        <SidebarGroup>
          <SidebarGroupContent>
            <NavGroups session={session} pathname={pathname} onSamePage={closeOnSamePage} />
          </SidebarGroupContent>
        </SidebarGroup>
      </SidebarContent>
      <SidebarFooter>
        <OutsideLinks />
        <UserMenu session={session} />
      </SidebarFooter>
    </Sidebar>
  )
}
