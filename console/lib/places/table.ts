// The places that the search box of the shell opens: each page of the
// sidebar, Your account, the tabs of the pages, each setting of the
// settings forms with each secret of This node, and each zone of the
// server. A label is the key of common.json that the page itself shows,
// so the box and the page say the same thing.

import type { Translate } from "../feedback/problem-message.ts"
import { FIELDS, SECRETS, type SettingsFile, TABS } from "../drafts/fields.ts"
import { ACCOUNT_PATH, ACCOUNTS_PATH, canOpen, findPage, navigation, SIGN_IN_PATH } from "../navigation.ts"
import { stringifySearch } from "../nav-target.ts"
import { zoneName } from "../record-line.ts"
import type { Session } from "../session/store.ts"

export type PlaceKind = "page" | "tab" | "setting" | "zone"

// One place, with keys of common.json for its words. trail holds the labels
// of the places above it, such as the page and the tab of a setting. help and
// key are only for a setting: the keys of its short text and of its whole
// help, which the box matches both, and its name in the file, such as
// zones.ns_ttl. page is the path of the page that the place opens, for its
// icon and its role. href is the whole address. A zone has no entry, because
// its words come from the server: zonePlaces gives its place.
export type PlaceEntry = {
  id: string
  kind: PlaceKind
  label: string
  trail: readonly string[]
  help?: readonly string[]
  key?: string
  page: string
  href: string
}

// A place with its words, as the box shows and matches it. help is the short
// text and the whole help of a setting, one after the other. help and key
// are "" for a page, a tab and a zone. The label of a zone is its name.
export type Place = Omit<PlaceEntry, "label" | "trail" | "help" | "key"> & {
  label: string
  trail: readonly string[]
  help: string
  key: string
}

// The page of each settings file.
const SETTINGS_PAGES: Record<SettingsFile, string> = {
  server: "/settings/dns/",
  node: "/settings/node/",
  blocking: "/settings/blocking/",
  signIn: SIGN_IN_PATH,
}

// The tabs of Rules, Your account and Accounts. They are data of their features, which
// the core cannot import. So this is a copy, and
// tests/lib/places/table.test.ts holds it to RULE_TABS, ACCOUNT_TABS and
// ACCOUNTS_TABS.
export const COPIED_TABS: readonly { page: string; tabs: readonly { id: string; label: string }[] }[] = [
  {
    page: "/rules/",
    tabs: [
      { id: "block", label: "rules.tab.block" },
      { id: "allow", label: "rules.tab.allow" },
      { id: "regex", label: "rules.tab.regex" },
    ],
  },
  {
    page: ACCOUNT_PATH,
    tabs: [
      { id: "password", label: "yourAccount.passwordTab" },
      { id: "tokens", label: "yourAccount.tokensTab" },
      { id: "sessions", label: "sessions.title" },
      { id: "rights", label: "rights.title" },
    ],
  },
  {
    page: ACCOUNTS_PATH,
    tabs: [
      { id: "accounts", label: "accounts.title" },
      { id: "groups", label: "groups.title" },
      { id: "tokens", label: "tokens.title" },
      { id: "sessions", label: "sessions.title" },
      { id: "history", label: "accounts.history" },
    ],
  },
]

// Your account is in the user menu, not in the sidebar.
const ACCOUNT_TRAIL = ["searchBox.userMenu"] as const
const ACCOUNT_LABEL = "page.account"

// The address of a page with its query string. A key with no value stays out.
function address(page: string, search: { tab?: string; setting?: string; panel?: string }): string {
  return `${page}${stringifySearch(search)}`
}

// The label and the trail of a page: its group of the sidebar, or the user
// menu for Your account.
function pageWords(page: string): { label: string; trail: readonly string[] } {
  const found = findPage(page)
  if (found === null) return { label: ACCOUNT_LABEL, trail: ACCOUNT_TRAIL }
  return { label: found.item.label, trail: [found.group.label] }
}

// The tabs of a page as places. The first tab is the one that the page
// opens with no ?tab=, so its address leaves the tab out.
function tabPlaces(page: string, tabs: readonly { id: string; label: string }[]): PlaceEntry[] {
  const words = pageWords(page)
  return tabs.map((tab, index): PlaceEntry => ({
    id: `tab:${page}:${tab.id}`,
    kind: "tab",
    label: tab.label,
    trail: [...words.trail, words.label],
    page,
    href: address(page, { tab: index === 0 ? undefined : tab.id }),
  }))
}

// The fields of FIELDS, each with each secret of SECRETS right after the
// field that it follows, as the form shows it. A secret has the words of a
// field.
function shownFields(): { key: string; file: SettingsFile; section: string }[] {
  return FIELDS.flatMap((field) => [
    field,
    ...SECRETS.filter((secret) => secret.file === field.file && secret.after === field.key).map((secret) => ({
      key: secret.name,
      file: secret.file,
      section: secret.section,
    })),
  ])
}

// The tab of a field on its page, and its place among the tabs. null where
// no tab shows its section.
function tabOf(field: { file: SettingsFile; section: string }): { id: string; label: string; first: boolean } | null {
  const tabs = TABS[field.file]
  const index = tabs.findIndex((tab) => tab.sections.includes(field.section))
  const tab = tabs[index]
  return tab === undefined ? null : { id: tab.id, label: tab.label, first: index === 0 }
}

// The address of a field or a secret on its tab: its page, its tab, and
// ?setting=, which the form acts on. The first tab is the one that the page
// opens with no ?tab=, so the address leaves it out.
function fieldAddress(field: { key: string; file: SettingsFile }, tab: { id: string; first: boolean }): string {
  return address(SETTINGS_PAGES[field.file], { tab: tab.first ? undefined : tab.id, setting: field.key })
}

// The address of a field or a secret of a file, as the search box opens it.
// null where no field and no secret of the file has the key.
export function settingAddress(file: SettingsFile, key: string): string | null {
  const field = shownFields().find((entry) => entry.file === file && entry.key === key)
  const tab = field === undefined ? null : tabOf(field)
  return field === undefined || tab === null ? null : fieldAddress(field, tab)
}

// Each setting of FIELDS and each secret of SECRETS as a place of the kind
// setting, on the page and the tab that show it.
function settingPlaces(): PlaceEntry[] {
  return shownFields().flatMap((field): PlaceEntry[] => {
    const page = SETTINGS_PAGES[field.file]
    const tab = tabOf(field)
    if (tab === null) return []
    const names = `settingsFields.${field.file}.${field.key}`
    return [
      {
        id: `setting:${field.file}:${field.key}`,
        kind: "setting",
        label: `${names}.label`,
        // A page with one tab shows no list of tabs, so no trail names the tab.
        trail: TABS[field.file].length > 1 ? [pageWords(page).label, tab.label] : [pageWords(page).label],
        help: [`${names}.short`, `${names}.help`],
        key: field.key,
        page,
        href: fieldAddress(field, tab),
      },
    ]
  })
}

// Every place of the console, in the order of the sidebar and of each page:
// the pages, then the tabs, then the settings.
export function placeEntries(): PlaceEntry[] {
  const pages: PlaceEntry[] = [
    ...navigation.flatMap((group) => group.items.map((item) => item.path)),
    ACCOUNT_PATH,
  ].map((page): PlaceEntry => ({ id: `page:${page}`, kind: "page", ...pageWords(page), page, href: page }))
  const tabs = [
    ...(Object.keys(SETTINGS_PAGES) as SettingsFile[])
      .filter((file) => TABS[file].length > 1)
      .flatMap((file) => tabPlaces(SETTINGS_PAGES[file], TABS[file])),
    ...COPIED_TABS.flatMap((copy) => tabPlaces(copy.page, copy.tabs)),
  ]
  return [...pages, ...tabs, ...settingPlaces()]
}

// The places that the account can open, with their words. canOpen applies the
// needs of the sidebar, so only an admin gets Accounts.
export function placesFor(session: Session | null, t: Translate): Place[] {
  return placeEntries()
    .filter((entry) => canOpen(session, entry.page))
    .map((entry) => ({
      ...entry,
      label: t(entry.label),
      trail: entry.trail.map((key) => t(key)),
      help: (entry.help ?? []).map((key) => t(key)).join(" "),
      key: entry.key ?? "",
    }))
}

// The page of the list of zones, whose group and label are the trail of a
// zone.
const ZONES_PAGE = "/zones/"

// A panel of the page of a zone that a link can open: "transfers" is the
// panel "Transfers and NOTIFY".
export type ZonePanel = "transfers"

// The address of the page of a zone, with the id percent-encoded. With a
// panel, ?panel= asks the page to scroll to that panel, focus it and mark
// it.
export function zoneAddress(id: string, panel?: ZonePanel): string {
  return address(`${ZONES_PAGE}${encodeURIComponent(id)}/`, { panel })
}

// Tells whether the account can open the Zones page, so the box reads the list
// of zones and shows them.
export function seesZones(session: Session | null): boolean {
  return canOpen(session, ZONES_PAGE)
}

// The zones of the list of the server as places, sorted by name as the Zones
// page sorts them. A zone is data, so its label is its name with no final
// dot, or "." for the root zone, not a key of common.json. Its trail is
// "Serve > Zones", and it opens the page of the zone. An account that cannot open the Zones
// page gets none.
export function zonePlaces(
  zones: readonly { id: string; name: string }[],
  session: Session | null,
  t: Translate,
): Place[] {
  if (!seesZones(session)) return []
  const words = pageWords(ZONES_PAGE)
  const trail = [...words.trail, words.label].map((key) => t(key))
  return zones
    .map((zone): Place => ({
      id: `zone:${zone.id}`,
      kind: "zone",
      label: zoneName(zone.name),
      trail,
      help: "",
      key: "",
      page: ZONES_PAGE,
      href: zoneAddress(zone.id),
    }))
    .sort((a, b) => a.label.localeCompare(b.label, "en", { sensitivity: "base" }))
}
