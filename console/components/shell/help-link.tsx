import { RiExternalLinkLine, RiQuestionLine } from "@remixicon/react"
import { useTranslation } from "react-i18next"

import { SidebarMenu, SidebarMenuButton, SidebarMenuItem } from "@/components/ui/sidebar"
import { HELP_URL } from "@/lib/help"

// The link to the help site, in the secondary group at the bottom of the
// list of the sidebar, above the user menu. Every role sees it. It opens in a new tab, so the page and its
// unsaved changes stay, and the leave question is not needed. The arrow
// shows that the link leaves the console, and a screen reader hears it too.
export function HelpLink() {
  const { t } = useTranslation()
  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <SidebarMenuButton render={<a href={HELP_URL} target="_blank" rel="noopener noreferrer" />}>
          <RiQuestionLine aria-hidden="true" />
          <span>{t("shell.help")}</span>
          <span className="sr-only">{` ${t("shell.newTab")}`}</span>
          <RiExternalLinkLine aria-hidden="true" className="text-muted-foreground ml-auto" />
        </SidebarMenuButton>
      </SidebarMenuItem>
    </SidebarMenu>
  )
}
