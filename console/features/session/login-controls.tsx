import { RiComputerLine, RiExternalLinkLine, RiMoonLine, RiSunLine } from "@remixicon/react"
import { useTranslation } from "react-i18next"

import { Button, buttonVariants } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { useTheme } from "@/contexts/theme"
import { HELP_URL } from "@/lib/help"
import { parseTheme } from "@/lib/theme"
import { cn } from "@/lib/utils"

const THEMES = [
  { value: "light", label: "userMenu.themeLight", icon: RiSunLine },
  { value: "dark", label: "userMenu.themeDark", icon: RiMoonLine },
  { value: "system", label: "userMenu.themeSystem", icon: RiComputerLine },
] as const

// Preferences and help stay available before login, without a session.
export function LoginControls() {
  const { t } = useTranslation()
  const { theme, setTheme } = useTheme()
  const Icon = THEMES.find((item) => item.value === theme)?.icon ?? RiComputerLine
  return (
    <div className="flex items-center gap-1">
      <DropdownMenu>
        <DropdownMenuTrigger render={<Button variant="ghost" size="icon" aria-label={t("userMenu.theme")} />}>
          <Icon aria-hidden="true" />
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="min-w-36">
          <DropdownMenuRadioGroup value={theme} onValueChange={(value: string) => setTheme(parseTheme(value))}>
            {THEMES.map(({ value, label, icon: ThemeIcon }) => (
              <DropdownMenuRadioItem key={value} value={value}>
                <ThemeIcon aria-hidden="true" />
                {t(label)}
              </DropdownMenuRadioItem>
            ))}
          </DropdownMenuRadioGroup>
        </DropdownMenuContent>
      </DropdownMenu>
      <a
        href={HELP_URL}
        target="_blank"
        rel="noopener noreferrer"
        className={cn(buttonVariants({ variant: "ghost" }), "text-muted-foreground")}
      >
        {t("shell.help")}
        <span className="sr-only">{` ${t("shell.newTab")}`}</span>
        <RiExternalLinkLine aria-hidden="true" />
      </a>
    </div>
  )
}
