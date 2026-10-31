// The lists of the Rules page, its tabs, the totals of its header line and
// the words of an empty tab. The design is in docs/03-filter/04-rules.md.

import type { Phrase } from "../../lib/phrase.ts"
import type { ListSpec, ListsState } from "../../lib/drafts/lists-draft.ts"
import { draftOf } from "../../lib/drafts/lists-draft.ts"
import { entryText, type RuleList } from "./entries.ts"

// The three lists of blocking.toml that the page changes. The console never
// reorders them (ADR-040.4), and their entries have no id.
export const RULE_LISTS: readonly ListSpec[] = (["block", "allow", "regex"] as const).map((name) => ({
  name,
  nameOf: entryText(name),
  moves: false,
}))

export type RuleTab = { id: RuleList; label: string }

export const RULE_TABS: readonly RuleTab[] = [
  { id: "block", label: "rules.tab.block" },
  { id: "allow", label: "rules.tab.allow" },
  { id: "regex", label: "rules.tab.regex" },
]

// The tab of the ?tab= parameter. No parameter, and an id that no tab has,
// give the first tab.
export function ruleTab(value: string | null): RuleList {
  return RULE_TABS.find((tab) => tab.id === value)?.id ?? "block"
}

const TOTALS: Record<RuleList, string> = {
  block: "rules.totalBlock",
  allow: "rules.totalAllow",
  regex: "rules.totalRegex",
}

// "12 blocked names", "3 allowed names", "2 patterns": the entries of the
// draft, in the order of the tabs.
export function totalsOf(state: ListsState): Phrase[] {
  return RULE_TABS.map((tab) => ({ key: TOTALS[tab.id], values: { count: draftOf(state, tab.id).list.length } }))
}

const EMPTY: Record<RuleList, string> = {
  block: "rules.emptyBlock",
  allow: "rules.emptyAllow",
  regex: "rules.emptyRegex",
}

// The words of a tab with no row: what goes there, or, with a filter, the
// text that no row holds.
export function emptyPhrase(list: RuleList, filter: string): Phrase {
  const text = filter.trim()
  if (text !== "") return { key: "rules.noMatch", values: { text } }
  return { key: EMPTY[list], values: {} }
}
