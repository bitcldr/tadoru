import { Collapsible } from "@base-ui/react/collapsible"
import { RiArrowRightSLine } from "@remixicon/react"
import { useEffect, useState } from "react"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { GROUP_ICONS, PAGE_ICONS } from "@/components/nav/page-icons"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import {
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarMenuSub,
  SidebarMenuSubButton,
  SidebarMenuSubItem,
  useSidebar,
} from "@/components/ui/sidebar"
import {
  type GroupLabel,
  isCurrentItem,
  isCurrentPage,
  navigation,
  type PagePath,
  visibleNavigation,
} from "@/lib/navigation"
import type { Session } from "@/lib/session/store"
import { closedGroupsCookie, closedGroupsFromCookie } from "@/lib/sidebar-state"

const LABELS = navigation.map((group) => group.label)

// The groups of the sidebar. In the open sidebar, each group shows its pages until the user closes it,
// and a cookie keeps the closed groups (lib/sidebar-state.ts). On the folded rail, a group is one
// icon with its name in a tooltip, and a click on it opens a menu of its pages.
export function NavGroups({
  session,
  pathname,
  onSamePage,
}: {
  session: Session
  pathname: string
  onSamePage: (path: string) => void
}) {
  const { t } = useTranslation()
  const { state, isMobile } = useSidebar()
  const groups = visibleNavigation(session)
  const currentGroup = groups.find((group) => group.items.some((item) => isCurrentItem(item, pathname)))?.label

  const [closed, setClosed] = useState(() => closedGroupsFromCookie(document.cookie, LABELS))

  useEffect(() => {
    document.cookie = closedGroupsCookie(closed)
  }, [closed])

  function change(label: string, open: boolean) {
    const next = new Set(closed)
    if (open) next.delete(label)
    else next.add(label)
    setClosed(next)
  }

  // A move to a page of a closed group, such as from the search, opens the group, so the sidebar
  // marks the page. A group that the user closes on its own page stays closed, also after a reload.
  const [lastGroup, setLastGroup] = useState(currentGroup)
  if (currentGroup !== lastGroup) {
    setLastGroup(currentGroup)
    if (currentGroup && closed.has(currentGroup))
      setClosed(new Set([...closed].filter((label) => label !== currentGroup)))
  }

  function pageLink(path: PagePath, current: boolean) {
    const exact = isCurrentPage(path, pathname)
    return (
      <NavLink
        to={path}
        resetScroll={!exact}
        onClick={() => onSamePage(path)}
        aria-current={current ? (exact ? "page" : "true") : undefined}
      />
    )
  }

  const rail = state === "collapsed" && !isMobile
  return (
    <SidebarMenu>
      {groups.map((group) => {
        const Icon = GROUP_ICONS[group.label as GroupLabel]
        const name = t(group.label)
        if (rail) {
          return (
            <SidebarMenuItem key={group.label}>
              <DropdownMenu>
                <DropdownMenuTrigger
                  render={
                    <SidebarMenuButton
                      tooltip={name}
                      isActive={group.label === currentGroup}
                      className="aria-expanded:bg-sidebar-accent"
                    />
                  }
                >
                  <Icon aria-hidden="true" />
                  <span>{name}</span>
                </DropdownMenuTrigger>
                <DropdownMenuContent side="right" align="start" sideOffset={8} className="w-48">
                  <DropdownMenuGroup>
                    <DropdownMenuLabel>{name}</DropdownMenuLabel>
                    {group.items.map((item) => {
                      const PageIcon = PAGE_ICONS[item.path]
                      const current = isCurrentItem(item, pathname)
                      return (
                        <DropdownMenuItem
                          key={item.path}
                          className={current ? "bg-accent" : undefined}
                          render={pageLink(item.path, current)}
                        >
                          <PageIcon aria-hidden="true" />
                          {t(item.label)}
                        </DropdownMenuItem>
                      )
                    })}
                  </DropdownMenuGroup>
                </DropdownMenuContent>
              </DropdownMenu>
            </SidebarMenuItem>
          )
        }
        return (
          <Collapsible.Root
            key={group.label}
            open={!closed.has(group.label)}
            onOpenChange={(next) => change(group.label, next)}
            render={<SidebarMenuItem />}
          >
            <Collapsible.Trigger render={<SidebarMenuButton className="group/trigger" />}>
              <Icon aria-hidden="true" />
              <span>{name}</span>
              <RiArrowRightSLine
                aria-hidden="true"
                className="text-muted-foreground ml-auto transition-transform group-data-panel-open/trigger:rotate-90 motion-reduce:transition-none"
              />
            </Collapsible.Trigger>
            <Collapsible.Panel className="h-(--collapsible-panel-height) overflow-hidden transition-[height] duration-200 data-ending-style:h-0 data-starting-style:h-0 motion-reduce:transition-none">
              <SidebarMenuSub className="my-1">
                {group.items.map((item) => {
                  const PageIcon = PAGE_ICONS[item.path]
                  const current = isCurrentItem(item, pathname)
                  return (
                    <SidebarMenuSubItem key={item.path}>
                      <SidebarMenuSubButton isActive={current} render={pageLink(item.path, current)}>
                        <PageIcon aria-hidden="true" />
                        <span>{t(item.label)}</span>
                      </SidebarMenuSubButton>
                    </SidebarMenuSubItem>
                  )
                })}
              </SidebarMenuSub>
            </Collapsible.Panel>
          </Collapsible.Root>
        )
      })}
    </SidebarMenu>
  )
}
