import { useLocation } from "@tanstack/react-router"
import { RiSideBarLine } from "@remixicon/react"
import { Fragment } from "react"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { BlockingSwitch } from "@/components/shell/blocking-switch"
import { NodeName } from "@/components/shell/node-name"
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb"
import { Button } from "@/components/ui/button"
import { Separator } from "@/components/ui/separator"
import { useSidebar } from "@/components/ui/sidebar"
import { useCrumbName } from "@/contexts/crumb"
import { type TopCrumb, topCrumbs } from "@/lib/navigation"

// The bar at the top of each page. It holds the button that shows or hides
// the sidebar, the group and name of the current page, and at the right end
// the name of the node and the blocking switch. On the page of one object,
// such as a zone, the name of the page is a link back to its list, and the
// name of the object follows it. The node selector arrives in
// phase 05, in the place of the name.
export function TopBar() {
  const { t } = useTranslation()
  const { toggleSidebar } = useSidebar()
  const pathname = useLocation({ select: (location) => location.pathname })
  const crumbs = topCrumbs(pathname, useCrumbName())

  return (
    <header className="bg-background flex h-14 shrink-0 items-center gap-2 border-b px-4">
      <Button variant="ghost" size="icon-sm" className="-ml-1" onClick={toggleSidebar}>
        <RiSideBarLine aria-hidden="true" />
        <span className="sr-only">{t("shell.toggleSidebar")}</span>
      </Button>
      <Separator orientation="vertical" className="mr-2" />
      <Breadcrumb className="min-w-0">
        <BreadcrumbList className="flex-nowrap">
          {crumbs.map((crumb, index) => (
            <Fragment key={crumb.kind}>
              {index > 0 ? (
                <BreadcrumbSeparator className={crumbs[index - 1]?.kind === "group" ? "hidden md:block" : undefined} />
              ) : null}
              <Crumb crumb={crumb} />
            </Fragment>
          ))}
        </BreadcrumbList>
      </Breadcrumb>
      {/* The name takes the free space, so the switch stays at the right
          end. Without a name, the ml-auto of the switch does it. */}
      <NodeName />
      <BlockingSwitch />
    </header>
  )
}

// A narrow screen hides the group. The current page and the name of an
// object end in "..." when the bar has no room for them. A name is in the
// mono face, as in the title of its page.
function Crumb({ crumb }: { crumb: TopCrumb }) {
  const { t } = useTranslation()
  switch (crumb.kind) {
    case "group":
      return <BreadcrumbItem className="hidden md:block">{t(crumb.label)}</BreadcrumbItem>
    case "parent":
      return (
        <BreadcrumbItem className="shrink-0">
          <BreadcrumbLink render={<NavLink to={crumb.path} />}>{t(crumb.label)}</BreadcrumbLink>
        </BreadcrumbItem>
      )
    case "page":
      return (
        <BreadcrumbItem className="min-w-0">
          <BreadcrumbPage className="truncate">{t(crumb.label)}</BreadcrumbPage>
        </BreadcrumbItem>
      )
    case "name":
      return (
        <BreadcrumbItem className="min-w-0">
          <BreadcrumbPage className="truncate font-mono">{crumb.name}</BreadcrumbPage>
        </BreadcrumbItem>
      )
  }
}
