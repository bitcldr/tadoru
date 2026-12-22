// The sidebar of the console, as data. A test holds its groups, its pages and
// their paths to the table of the sidebar in tests/lib/navigation.test.ts.
// Labels are i18next keys, not English text. Each path ends in "/", because the
// router uses trailingSlash.

import type { Role } from "./session/store.ts"

// The paths of the pages that are not in the sidebar, and of Accounts, the
// Server log, the DNS client and Shared keys, which their pages check.
export const LOGIN_PATH = "/login/"
export const SETUP_PATH = "/setup/"
export const ACCOUNT_PATH = "/account/"
export const ACCOUNTS_PATH = "/settings/accounts/"
export const SERVER_LOG_PATH = "/logs/"
export const DNS_CLIENT_PATH = "/tools/dns-client/"
export const SHARED_KEYS_PATH = "/settings/keys/"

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
      // A line can name an account, the address of a device and the path of a file.
      { label: "nav.serverLog", path: SERVER_LOG_PATH, roles: ["operator", "admin"] },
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
    items: [
      { label: "nav.zones", path: "/zones/", children: ["/zones/$id/"] },
      // The read refuses a viewer, because the name of a key says who can change a zone.
      { label: "nav.sharedKeys", path: SHARED_KEYS_PATH, roles: ["operator", "admin"] },
    ],
  },
  {
    label: "nav.tools",
    items: [
      { label: "nav.searchLists", path: "/tools/search-lists/" },
      // The route takes an operator and an administrator alone.
      { label: "nav.dnsClient", path: DNS_CLIENT_PATH, roles: ["operator", "admin"] },
    ],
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
// null. The page of a zone was there before it took the id from its path.
// The route of a zone then opens /zones/<id>/ in its place. A
// zone whose id is "zone" has no ?id= at /zones/zone/, so it opens there.
export function oldZoneAddress(params: { id: string }, search: { id?: string }): string | null {
  return params.id === "zone" && search.id !== undefined && search.id !== "" ? search.id : null
}

// The redirect of the route of a zone: an old address opens /zones/<id>/ in place of its entry in
// the history, so Back does not return to it. Any other address gives null and opens as it is.
export function zoneRedirect(
  params: { id: string },
  search: { id?: string },
): { to: "/zones/$id/"; params: { id: string }; replace: true } | null {
  const id = oldZoneAddress(params, search)
  return id === null ? null : { to: "/zones/$id/", params: { id }, replace: true }
}

// Finds the group and item of the page at the path, for the breadcrumb of
// the top bar. A child page gives the item of its parent. It answers null
// for a path that is not in navigation.
export function findPage(
  pathname: string,
): { group: NavigationGroup<PagePath>; item: NavigationItem<PagePath> } | null {
  for (const group of groups) {
    const item = group.items.find((entry) => isCurrentItem(entry, pathname))
    if (item) return { group, item }
  }
  return null
}

// One crumb of the top bar. A label is a key of common.json. "group" is the
// group of the sidebar, which a narrow screen hides. "parent" is a link to
// the page of the sidebar above a page of one object. "page" and "name" are
// the current page: "name" is the name of the object as the page shows it,
// such as the name of a zone.
export type TopCrumb =
  | { kind: "group"; label: string }
  | { kind: "parent"; label: string; path: PagePath }
  | { kind: "page"; label: string }
  | { kind: "name"; name: string }

// The name that the page of one object gave, with the path of that page.
export type PageName = { path: string; name: string }

// Tells whether two paths are one page, with or without the last slash.
function samePath(a: string, b: string): boolean {
  return (a.endsWith("/") ? a : `${a}/`) === (b.endsWith("/") ? b : `${b}/`)
}

// The crumbs of the top bar for the path. On a child path of an item, such
// as /zones/$id/, the item is always a link back to its list, and the name
// of the object follows it once the page knows it. A name counts only on the
// path that gave it, so the name of another page, such as the zone before a
// Back, never shows. A page of the sidebar shows its item as the current page.
export function topCrumbs(pathname: string, given: PageName | null): TopCrumb[] {
  const page = findPage(pathname)
  if (page === null) return isCurrentPage(ACCOUNT_PATH, pathname) ? [{ kind: "page", label: "page.account" }] : []
  const group: TopCrumb = { kind: "group", label: page.group.label }
  const { item } = page
  if (isCurrentPage(item.path, pathname)) return [group, { kind: "page", label: item.label }]
  const parent: TopCrumb = { kind: "parent", label: item.label, path: item.path }
  if (given === null || given.name === "" || !samePath(given.path, pathname)) return [group, parent]
  return [group, parent, { kind: "name", name: given.name }]
}

// The keys of the address of Search lists: the name, an address as
// `device` or a device of clients.toml as `client`, and the record type.
export type SearchTarget = { name?: string; device?: string; client?: string; type?: string }

// The link target of Search lists. A key with no text stays out of the address. The query log,
// the Devices page and the page itself link with it, so no feature imports another.
export function searchHref(target: SearchTarget) {
  const search: SearchTarget = {}
  for (const key of ["name", "device", "client", "type"] as const) {
    const value = target[key]
    if (value !== undefined && value !== "") search[key] = value
  }
  return { to: "/tools/search-lists/", search } as const
}

// The link target of the Devices page that opens the form of a new device with the address. The query
// log links with it. The page takes `add` out of the address as the form opens.
export function nameDeviceHref(address: string) {
  return { to: "/devices/", search: { add: address } } as const
}
