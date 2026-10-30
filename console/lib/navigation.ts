// The sidebar of the console, as data. It follows the table of the sidebar in
// docs/00-project/05-page-map.md, and a test holds the two together. Labels
// are i18next keys, not English text. Each path ends in "/", because the
// router uses trailingSlash.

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
  // The patterns of pages that belong to this item and are not in the
  // sidebar, such as /zones/$id/ for the page of one zone. A part that
  // starts with "$" matches any one part of a path. findPage and
  // isCurrentItem treat them as the item.
  children?: readonly string[]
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
      { label: "nav.rules", path: "/rules/" },
      { label: "nav.devices", path: "/devices/" },
    ],
  },
  {
    label: "nav.serve",
    items: [{ label: "nav.zones", path: "/zones/", children: ["/zones/$id/"] }],
  },
  {
    label: "nav.settings",
    items: [
      { label: "nav.dns", path: "/settings/dns/" },
      { label: "nav.node", path: "/settings/node/" },
      { label: "nav.blocking", path: "/settings/blocking/" },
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
// last slash. A child path has the roles of its item. A path that is not in navigation, such as Your account, is
// open to every role.
export function canOpen(role: Role, path: string): boolean
export function canOpen(role: Role, path: string, from: readonly NavigationGroup[]): boolean
export function canOpen(role: Role, path: string, from: readonly NavigationGroup[] = groups): boolean {
  const item = from.flatMap((group) => group.items).find((entry) => isCurrentItem(entry, path))
  return !item || allowed(item, role)
}

// Tells whether the item is the page at the path. The browser can give the
// path without its last slash, so both forms match.
export function isCurrentPage(itemPath: string, pathname: string): boolean {
  const page = pathname.endsWith("/") ? pathname : `${pathname}/`
  return page === itemPath
}

// Tells whether the path matches the pattern of a page, such as
// /zones/$id/. A part of the pattern that starts with "$" matches any part
// that is not empty. The path can come without its last slash.
export function matchesPattern(pattern: string, pathname: string): boolean {
  const parts = (pathname.endsWith("/") ? pathname : `${pathname}/`).split("/")
  const wanted = pattern.split("/")
  return (
    parts.length === wanted.length &&
    wanted.every((part, i) => (part.startsWith("$") ? parts[i] !== "" : part === parts[i]))
  )
}

// Tells whether the path is the page of the item or one of its children.
export function isCurrentItem(item: NavigationItem, pathname: string): boolean {
  return (
    isCurrentPage(item.path, pathname) || (item.children?.some((child) => matchesPattern(child, pathname)) ?? false)
  )
}

// The id of the zone of an old address of a zone, /zones/zone/?id=<id>, or
// null. The page of a zone was there before it took the id from its path
// (ADR-047). The route of a zone then opens /zones/<id>/ in its place. A
// zone whose id is "zone" has no ?id= at /zones/zone/, so it opens there.
export function oldZoneAddress(params: { id: string }, search: { id?: string }): string | null {
  return params.id === "zone" && search.id !== undefined && search.id !== "" ? search.id : null
}

// Finds the group and item of the page at the path, for the breadcrumb of
// the top bar. A child page gives the item of its parent. It answers null
// for a path that is not in navigation.
export function findPage(pathname: string): { group: NavigationGroup; item: NavigationItem } | null {
  for (const group of groups) {
    const item = group.items.find((entry) => isCurrentItem(entry, pathname))
    if (item) return { group, item }
  }
  return null
}
