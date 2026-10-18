// The sidebar of the console, as data. It follows the table of the sidebar in
// docs/00-project/05-page-map.md, and a test holds the two together. Labels
// are i18next keys, not English text. Each path ends in "/", because the
// export uses trailingSlash.

import type { Role } from "./session/store.ts"

// The paths of the pages that are not in the sidebar, and of Accounts,
// which the Accounts page checks.
export const LOGIN_PATH = "/login/"
export const SETUP_PATH = "/setup/"
export const ACCOUNT_PATH = "/account/"
export const ACCOUNTS_PATH = "/settings/accounts/"

export type NavigationItem<Path extends string = string> = {
  label: string
  path: Path
  // The roles that see the item. An item without roles is for every role.
  roles?: readonly Role[]
}

export type NavigationGroup<Path extends string = string> = {
  label: string
  items: readonly NavigationItem<Path>[]
}

export const navigation = [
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
      { label: "nav.accounts", path: ACCOUNTS_PATH, roles: ["admin"] },
      { label: "nav.history", path: "/settings/history/" },
    ],
  },
] as const satisfies readonly NavigationGroup[]

// The path of each page of the sidebar. A record keyed by it, such as the
// icons of the sidebar, needs one entry for each page.
export type PagePath = (typeof navigation)[number]["items"][number]["path"]

const groups: readonly NavigationGroup<PagePath>[] = navigation

// An item without roles is for every role.
function allowed(item: NavigationItem, role: Role): boolean {
  return !item.roles || item.roles.includes(role)
}

// Gives the groups and items that the role can see. A group with no item
// left is removed. Tests give their own groups.
export function visibleNavigation(role: Role): NavigationGroup<PagePath>[]
export function visibleNavigation<Path extends string>(
  role: Role,
  from: readonly NavigationGroup<Path>[],
): NavigationGroup<Path>[]
export function visibleNavigation(role: Role, from: readonly NavigationGroup[] = groups): NavigationGroup[] {
  return from
    .map((group) => ({ label: group.label, items: group.items.filter((item) => allowed(item, role)) }))
    .filter((group) => group.items.length > 0)
}

// Tells whether the role can open the page at the path, with or without its
// last slash. A path that is not in navigation, such as Your account, is
// open to every role.
export function canOpen(role: Role, path: string): boolean {
  const item = groups.flatMap((group) => group.items).find((entry) => isCurrentPage(entry.path, path))
  return !item || allowed(item, role)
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
  for (const group of groups) {
    const item = group.items.find((entry) => isCurrentPage(entry.path, pathname))
    if (item) return { group, item }
  }
  return null
}
