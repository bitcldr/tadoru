"use client"

import { RiUserLine } from "@remixicon/react"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useTheme } from "next-themes"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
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
import { logOut } from "@/lib/api/session"
import { failed } from "@/lib/feedback/toast"

const THEMES = [
  { value: "light", label: "userMenu.themeLight" },
  { value: "dark", label: "userMenu.themeDark" },
  { value: "system", label: "userMenu.themeSystem" },
] as const

// The menu of the user: Your account, the theme, and Log out. The button
// shows the user name.
export function UserMenu({ user }: { user: string }) {
  const { t } = useTranslation()
  const router = useRouter()
  const { theme, setTheme } = useTheme()

  async function onLogOut() {
    const answer = await logOut()
    if (answer.ok) router.replace("/login/")
    else failed(answer.problem, t)
  }

  return (
    <DropdownMenu>
      <DropdownMenuTrigger render={<Button variant="ghost" />}>
        <RiUserLine aria-hidden="true" />
        <span className="max-w-40 truncate">{user}</span>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-48">
        <DropdownMenuItem render={<Link href="/account/" />}>{t("userMenu.account")}</DropdownMenuItem>
        <DropdownMenuSub>
          <DropdownMenuSubTrigger>{t("userMenu.theme")}</DropdownMenuSubTrigger>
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
        <DropdownMenuItem onClick={onLogOut}>{t("userMenu.logOut")}</DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
