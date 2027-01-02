import { RiExternalLinkLine, RiFeedbackLine, RiQuestionLine, type RemixiconComponentType } from "@remixicon/react"
import { useTranslation } from "react-i18next"

import { SidebarMenu, SidebarMenuButton, SidebarMenuItem } from "@/components/ui/sidebar"
import { FEEDBACK_URL, HELP_URL } from "@/lib/help"

// The links that leave the console, in the footer of the sidebar above the user menu: the help site
// and the discussions of the project. Every role sees them. Each opens in a new tab, so the page and
// its unsaved changes stay, and the leave question is not needed. The arrow shows that the link
// leaves the console, and a screen reader hears it too. On the folded rail, a link shows its icon,
// and its name in a tooltip, with the arrow of a new tab.
const LINKS: readonly { label: string; url: string; icon: RemixiconComponentType }[] = [
  { label: "shell.help", url: HELP_URL, icon: RiQuestionLine },
  { label: "shell.feedback", url: FEEDBACK_URL, icon: RiFeedbackLine },
]

export function OutsideLinks() {
  const { t } = useTranslation()
  return (
    <SidebarMenu>
      {LINKS.map(({ label, url, icon: Icon }) => (
        <SidebarMenuItem key={url}>
          <SidebarMenuButton
            size="sm"
            tooltip={{
              children: (
                <>
                  {t(label)}
                  <RiExternalLinkLine aria-hidden="true" className="size-3" />
                </>
              ),
            }}
            // SidebarMenuButton puts its children, the name of the link, into the <a>.
            // eslint-disable-next-line jsx-a11y/anchor-has-content
            render={<a href={url} target="_blank" rel="noopener noreferrer" />}
          >
            <Icon aria-hidden="true" />
            <span>{t(label)}</span>
            <span className="sr-only">{` ${t("shell.newTab")}`}</span>
            <RiExternalLinkLine aria-hidden="true" className="text-muted-foreground ml-auto" />
          </SidebarMenuButton>
        </SidebarMenuItem>
      ))}
    </SidebarMenu>
  )
}
