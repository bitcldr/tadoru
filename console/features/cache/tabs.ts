// The tabs of a name on the cache page: "Names below", "Answers" and "Zone
// cut" (decision 482). A tab with nothing in it is not shown. The tab of the
// address (?tab=) opens when it shows, and else the default tab opens. The
// design is in docs/02-monitor/04-cache.md. The component calls `t`, so this
// file gives keys of common.json and no English.
import type { CacheView } from "../../lib/api/cache.ts"
import { ROOT } from "../../lib/dns-name.ts"
import type { Phrase } from "../../lib/phrase.ts"

export type CacheTab = "below" | "answers" | "cut"

// One tab that shows: its id, the key of its label, and its count. The
// count is null where the privacy settings hide the names that it counts.
export type ShownTab = { id: CacheTab; label: string; count: Phrase | null }

export type TabParts = Pick<
  CacheView,
  "name" | "below" | "more" | "names_hidden" | "entries" | "tailored" | "does_not_exist" | "denied_by" | "delegation"
>

const LABELS: Readonly<Record<CacheTab, string>> = {
  below: "cache.namesBelow",
  answers: "cache.answers",
  cut: "cache.delegation",
}

// What the tab "Answers" holds: each entry, each answer for a client
// network, and each denial, of the whole name and of a name above.
export function answerCount(view: Pick<CacheView, "entries" | "tailored" | "does_not_exist" | "denied_by">): number {
  return view.entries.length + view.tailored.length + (view.does_not_exist ? 1 : 0) + (view.denied_by ? 1 : 0)
}

function count(total: number, more = false): Phrase {
  return { key: more ? "cache.countMore" : "cache.count", values: { total } }
}

// The tabs that show, in the order of the page. "Names below" counts the
// labels that the page has read. While the server has more, the page cannot
// know the whole count, so it says "100+". Where the privacy settings hide
// the names, the tab shows only at the root, with no count, because the
// line of the root points at it. Elsewhere the page says so in a line under
// the name (belowHidden). "Zone cut" counts the servers of the cut. The
// server then hides the servers too, so the cut has no count.
export function tabsOf(view: TabParts): ShownTab[] {
  const tabs: ShownTab[] = []
  if (view.names_hidden) {
    if (view.name === ROOT) tabs.push({ id: "below", label: LABELS.below, count: null })
  } else if (view.below.length > 0) {
    tabs.push({ id: "below", label: LABELS.below, count: count(view.below.length, Boolean(view.more)) })
  }
  const answers = answerCount(view)
  if (answers > 0) tabs.push({ id: "answers", label: LABELS.answers, count: count(answers) })
  if (view.delegation) {
    const servers = view.names_hidden ? null : count(view.delegation.servers.length)
    tabs.push({ id: "cut", label: LABELS.cut, count: servers })
  }
  return tabs
}

// True where the page says under the name that the privacy settings hide
// the names below it: at a name other than the root, which has no tab
// "Names below" then.
export function belowHidden(view: Pick<CacheView, "name" | "names_hidden">): boolean {
  return view.names_hidden && view.name !== ROOT
}

// The tab that opens. The tab of the address opens when it shows. An unknown
// value, or a tab that does not show, gives the default: "Answers" on a name
// with answers, and the first tab that shows at the root and on a name with
// no answers. null when no tab shows.
export function activeTab(
  requested: string | null | undefined,
  tabs: readonly ShownTab[],
  name: string,
): CacheTab | null {
  const shown = tabs.find((tab) => tab.id === requested)
  if (shown) return shown.id
  if (name !== ROOT && tabs.some((tab) => tab.id === "answers")) return "answers"
  return tabs[0]?.id ?? null
}

// How the page lays out the tabs of a name. With no tab, the page shows the
// empty state. One tab shows as its content under its label, with no tab
// bar. Two or three tabs show the tab bar and the active tab.
export type PartsLayout =
  { kind: "empty" } | { kind: "one"; tab: ShownTab } | { kind: "tabs"; tabs: ShownTab[]; active: CacheTab }

export function partsOf(view: TabParts, requested: string | null | undefined): PartsLayout {
  const tabs = tabsOf(view)
  const [first] = tabs
  if (!first) return { kind: "empty" }
  if (tabs.length === 1) return { kind: "one", tab: first }
  return { kind: "tabs", tabs, active: activeTab(requested, tabs, view.name) ?? first.id }
}
