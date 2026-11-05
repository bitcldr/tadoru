import { useMutation } from "@tanstack/react-query"
import { useLocation } from "@tanstack/react-router"
import { RiLogoutBoxRLine, RiMore2Line, RiPaletteLine, RiUserLine } from "@remixicon/react"
import { useState } from "react"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { Avatar, AvatarFallback } from "@/components/ui/avatar"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { SidebarMenu, SidebarMenuButton, SidebarMenuItem, useSidebar } from "@/components/ui/sidebar"
import { useTheme } from "@/contexts/theme"
import { useLeaveGuard } from "@/contexts/unsaved"
import { SUPERSEDED_PROBLEM_TYPE } from "@/lib/api/problem"
import { logOutChange } from "@/lib/api/session"
import { failed } from "@/lib/feedback/toast"
import { ACCOUNT_PATH, isCurrentPage } from "@/lib/navigation"
import { sessionEnd } from "@/lib/session/end"
import type { Session } from "@/lib/session/store"
import { parseTheme } from "@/lib/theme"

const THEMES = [
  { value: "light", label: "userMenu.themeLight" },
  { value: "dark", label: "userMenu.themeDark" },
  { value: "system", label: "userMenu.themeSystem" },
] as const

// The menu of the user, at the bottom of the sidebar: Your account, the
// theme, and Log out. The button shows the first letter of the user name,
// the name and the role, as the menu does at its top. The menu says when the
// server ends the session.
export function UserMenu({ session }: { session: Session }) {
  const { identity, expiresAt } = session
  const { t } = useTranslation()
  const { isMobile, setOpenMobile } = useSidebar()
  const pathname = useLocation({ select: (location) => location.pathname })
  const { theme, setTheme } = useTheme()
  const { leave } = useLeaveGuard()
  // The time when the menu opened, so the end of the session shows with its
  // date when it falls on another day.
  const [openedAt, setOpenedAt] = useState<number | null>(null)
  const { mutateAsync: logOut } = useMutation(logOutChange())

  // On success, the store is empty, and the dashboard layout opens the login
  // page. A refusal keeps the session and shows the problem. A logout that a
  // newer login stopped shows nothing. While the page holds changes that are
  // not saved, it asks first, and the logout runs only after "Leave".
  async function onLogOut() {
    const answer = await logOut()
    if (!answer.ok && answer.problem.type !== SUPERSEDED_PROBLEM_TYPE) failed(answer.problem, t)
  }

  // The first letter of the name, the name and the role, on the button and
  // at the top of the menu.
  const who = (
    <>
      <Avatar className="rounded-lg">
        <AvatarFallback className="rounded-lg">{identity.user.slice(0, 1).toUpperCase()}</AvatarFallback>
      </Avatar>
      <span className="grid flex-1 text-left text-sm leading-tight">
        <span className="truncate">{identity.user}</span>
        <span className="text-muted-foreground truncate text-xs">{t(`role.${identity.role}`)}</span>
      </span>
    </>
  )

  const themeChoice = (
    <DropdownMenuRadioGroup value={theme} onValueChange={(value: string) => setTheme(parseTheme(value))}>
      {THEMES.map((item) => (
        <DropdownMenuRadioItem key={item.value} value={item.value}>
          {t(item.label)}
        </DropdownMenuRadioItem>
      ))}
    </DropdownMenuRadioGroup>
  )

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <DropdownMenu onOpenChange={(open: boolean) => open && setOpenedAt(Date.now())}>
          <DropdownMenuTrigger render={<SidebarMenuButton size="lg" className="aria-expanded:bg-sidebar-accent" />}>
            {who}
            <RiMore2Line aria-hidden="true" className="ml-auto size-4" />
          </DropdownMenuTrigger>
          <DropdownMenuContent side={isMobile ? "bottom" : "right"} align="end" sideOffset={4} className="w-56">
            <DropdownMenuGroup>
              <DropdownMenuLabel className="text-foreground flex items-center gap-2 px-1 py-1.5">
                {who}
              </DropdownMenuLabel>
              {expiresAt === undefined || openedAt === null ? null : (
                // Plain text, because this line labels nothing.
                <p className="text-muted-foreground px-1.5 pb-1 text-xs">
                  {t("userMenu.until", { time: sessionEnd(expiresAt, openedAt) })}
                </p>
              )}
            </DropdownMenuGroup>
            <DropdownMenuSeparator />
            {/* On a phone, the sidebar closes after the move (sidebar.tsx). A
                tap on the page that shows makes no move, so it closes it here. */}
            <DropdownMenuItem
              render={
                <NavLink
                  to={ACCOUNT_PATH}
                  resetScroll={!isCurrentPage(ACCOUNT_PATH, pathname)}
                  onClick={() => isMobile && isCurrentPage(ACCOUNT_PATH, pathname) && setOpenMobile(false)}
                />
              }
            >
              <RiUserLine aria-hidden="true" />
              {t("page.account")}
            </DropdownMenuItem>
            {/* On a phone, the menu fills the width of the sheet, and a submenu
                at its side has no room. So the themes show in the menu itself. */}
            {isMobile ? (
              <>
                <DropdownMenuSeparator />
                <DropdownMenuGroup>
                  <DropdownMenuLabel>{t("userMenu.theme")}</DropdownMenuLabel>
                  {themeChoice}
                </DropdownMenuGroup>
              </>
            ) : (
              <DropdownMenuSub>
                <DropdownMenuSubTrigger>
                  <RiPaletteLine aria-hidden="true" />
                  {t("userMenu.theme")}
                </DropdownMenuSubTrigger>
                <DropdownMenuSubContent>{themeChoice}</DropdownMenuSubContent>
              </DropdownMenuSub>
            )}
            <DropdownMenuSeparator />
            <DropdownMenuItem onClick={() => leave(() => void onLogOut())}>
              <RiLogoutBoxRLine aria-hidden="true" />
              {t("userMenu.logOut")}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </SidebarMenuItem>
    </SidebarMenu>
  )
}
