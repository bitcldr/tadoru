"use client"

import { RiExpandUpDownLine, RiLogoutBoxRLine, RiPaletteLine, RiUserLine } from "@remixicon/react"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useTheme } from "next-themes"
import { useTranslation } from "react-i18next"

import { Avatar, AvatarFallback } from "@/components/ui/avatar"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { SidebarMenu, SidebarMenuButton, SidebarMenuItem, useSidebar } from "@/components/ui/sidebar"
import { logOut } from "@/lib/api/session"
import { failed } from "@/lib/feedback/toast"
import type { Identity } from "@/lib/session/store"

const THEMES = [
  { value: "light", label: "userMenu.themeLight" },
  { value: "dark", label: "userMenu.themeDark" },
  { value: "system", label: "userMenu.themeSystem" },
] as const

// The menu of the user, at the bottom of the sidebar: Your account, the
// theme, and Log out. The button shows the first letter of the user name,
// the name and the role.
export function UserMenu({ identity }: { identity: Identity }) {
  const { t } = useTranslation()
  const { isMobile } = useSidebar()
  const router = useRouter()
  const { theme, setTheme } = useTheme()

  async function onLogOut() {
    const answer = await logOut()
    if (answer.ok) router.replace("/login/")
    else failed(answer.problem, t)
  }

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <DropdownMenu>
          <DropdownMenuTrigger render={<SidebarMenuButton size="lg" />}>
            <Avatar className="rounded-lg">
              <AvatarFallback className="rounded-lg">{identity.user.slice(0, 1).toUpperCase()}</AvatarFallback>
            </Avatar>
            <span className="grid flex-1 text-left leading-tight">
              <span className="truncate font-medium">{identity.user}</span>
              <span className="text-muted-foreground truncate text-xs">{t(`role.${identity.role}`)}</span>
            </span>
            <RiExpandUpDownLine aria-hidden="true" className="ml-auto" />
          </DropdownMenuTrigger>
          <DropdownMenuContent side={isMobile ? "bottom" : "right"} align="end" className="w-56">
            <DropdownMenuItem render={<Link href="/account/" />}>
              <RiUserLine aria-hidden="true" />
              {t("userMenu.account")}
            </DropdownMenuItem>
            <DropdownMenuSub>
              <DropdownMenuSubTrigger>
                <RiPaletteLine aria-hidden="true" />
                {t("userMenu.theme")}
              </DropdownMenuSubTrigger>
              <DropdownMenuSubContent>
                <DropdownMenuRadioGroup value={theme ?? "system"} onValueChange={(value: string) => setTheme(value)}>
                  {THEMES.map((item) => (
                    <DropdownMenuRadioItem key={item.value} value={item.value}>
                      {t(item.label)}
                    </DropdownMenuRadioItem>
                  ))}
                </DropdownMenuRadioGroup>
              </DropdownMenuSubContent>
            </DropdownMenuSub>
            <DropdownMenuSeparator />
            <DropdownMenuItem onClick={onLogOut}>
              <RiLogoutBoxRLine aria-hidden="true" />
              {t("userMenu.logOut")}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </SidebarMenuItem>
    </SidebarMenu>
  )
}
