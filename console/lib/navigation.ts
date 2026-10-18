// The sidebar of the console, as data. It follows the table of the sidebar in
// docs/00-project/05-page-map.md, and a test holds the two together. Labels
// are i18next keys, not English text. Each path ends in "/", because the
// export uses trailingSlash.

import type { Role } from "./session/store.ts"

export type NavigationItem = {
  label: string
  path: string
  // The roles that see the item. An item without roles is for every role.
  roles?: readonly Role[]
}

export type NavigationGroup = {
  label: string
  items: readonly NavigationItem[]
}

export const navigation: readonly NavigationGroup[] = [
  {
    label: "nav.monitor",
    items: [
      { label: "nav.overview", path: "/" },
      { label: "nav.queries", path: "/queries/" },
      { label: "nav.cache", path: "/cache/" },
    ],
  },
  {
    label: "nav.filter",
    items: [
      { label: "nav.blocklists", path: "/blocklists/" },
      { label: "nav.devices", path: "/devices/" },
    ],
  },
  {
    label: "nav.settings",
    items: [
      { label: "nav.dns", path: "/settings/dns/" },
      { label: "nav.node", path: "/settings/node/" },
      { label: "nav.accounts", path: "/settings/accounts/", roles: ["admin"] },
      { label: "nav.history", path: "/settings/history/" },
    ],
  },
]

// Gives the groups and items that the role can see. A group with no item
// left is removed.
export function visibleNavigation(role: Role): NavigationGroup[] {
  return navigation
    .map((group) => ({
      label: group.label,
      items: group.items.filter((item) => !item.roles || item.roles.includes(role)),
    }))
    .filter((group) => group.items.length > 0)
}

// Tells whether the role can open the page at the path. A path that is not
// in navigation, such as Your account, is open to every role.
export function canOpen(role: Role, path: string): boolean {
  const item = navigation.flatMap((group) => group.items).find((entry) => entry.path === path)
  return !item?.roles || item.roles.includes(role)
}

// Tells whether the item is the page at the path. The browser can give the
// path without its last slash, so both forms match.
export function isCurrentPage(itemPath: string, pathname: string): boolean {
  const page = pathname.endsWith("/") ? pathname : `${pathname}/`
  return page === itemPath
}

// Finds the group and item of the page at the path, for the breadcrumb of
// the top bar. It answers null for a path that is not in navigation.
export function findPage(pathname: string): { group: NavigationGroup; item: NavigationItem } | null {
  for (const group of navigation) {
    const item = group.items.find((entry) => isCurrentPage(entry.path, pathname))
    if (item) return { group, item }
  }
  return null
}
