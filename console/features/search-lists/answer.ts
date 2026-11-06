// The answer of a search of the lists, as the page shows it: the facts, the four stops of the
// path, and the rows of the rules that cover the name. The design is in
// docs/07-parity/04-tools.md. The component calls `t`, so this file gives keys of common.json and
// no English. The schema gives `policy`, `effect`, `action` and `origin` as strings, so each has
// a word for a value of a later server. `decision` gets one too, as a guard.
import type { SearchAnswer, SearchAsk, SearchMatch } from "../../lib/api/search.ts"
import { type PathLine, type PathStop, type PathValues, typeInfoKey } from "../../lib/path-line.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { typeName } from "../../lib/query-rows.ts"

// "Name" and "Type" above the path. `typeInfo` is the key of the plain description of the type,
// or null for a type with none.
export type SearchFacts = { name: string; type: string; typeInfo: string | null }

// The facts and the stops. `color` is the state color of the stop of the decision, or null for
// the neutral dot.
export type SearchPath = {
  facts: SearchFacts
  device: PathStop
  group: PathStop
  decision: PathStop
  answer: PathStop
  color: "crimson" | "pine" | null
}

// The page that changes a rule. The links of the router take these as they are.
export type RulePlace =
  { to: "/blocklists/" } | { to: "/rules/"; search: { tab: "block" | "allow" | "regex" } } | { to: "/devices/" }

// The cell "Rule": the rule in the mono face, or the origin in words where the match has no rule.
export type RuleCell = { kind: "rule"; rule: string } | { kind: "origin"; origin: Phrase }

// One rule of "Rules that cover the name". `origin` is the kind of the rule in words, which its
// open card gives. `decides` marks the rule that decided.
export type MatchRow = {
  effect: Phrase
  action: Phrase
  rule: RuleCell
  where: Phrase & { link: RulePlace | null }
  origin: Phrase
  decides: boolean
}

// The name of clients.toml for every other device.
const DEFAULT = "default"

const BYPASS = new Set(["listed", "not-listed", "not-tested"])
const POLICIES = new Set(["applied", "bypassed", "disabled", "group-off"])
const ORIGINS = new Set(["source", "baseline", "group", "regex", "canary", "private-relay"])
const EFFECTS = new Set(["decides", "cancelled", "cancels", "unused"])
const ACTIONS = new Set(["block", "allow"])
const DECISIONS = new Set(["blocked", "allowed", "unlisted"])

function stop(key: string, values: PathValues = {}, details: PathLine[] = []): PathStop {
  return { key, values, details }
}

// A word of the schema: its own key where the console knows it, else the key `other` with the
// word as the server sent it.
function word(prefix: string, known: ReadonlySet<string>, name: string, value: string): Phrase {
  return known.has(value)
    ? { key: `${prefix}.${value}`, values: {} }
    : { key: `${prefix}.other`, values: { [name]: value } }
}

const originOf = (origin: string) => word("search.origin", ORIGINS, "origin", origin)

// The state color of a decision where blocking runs. No rule, and a decision of a later server,
// give the neutral dot.
const DECISION_COLORS: Readonly<Record<string, SearchPath["color"]>> = {
  blocked: "crimson",
  allowed: "pine",
  unlisted: null,
}

// `ask` is the search that gave the answer, so the device stop can say how the device was picked.
export function stopsOf(answer: SearchAnswer, ask: SearchAsk): SearchPath {
  const runs = answer.policy === "applied"
  return {
    facts: { name: answer.name, type: typeName(answer.qtype), typeInfo: typeInfoKey(answer.qtype) },
    device: deviceStop(answer, ask),
    group: POLICIES.has(answer.policy)
      ? stop(`search.policy.${answer.policy}`, { group: answer.group })
      : stop("search.policy.other", { group: answer.group, policy: answer.policy }),
    decision: decisionStop(answer, runs),
    answer: stop(runs && answer.decision === "blocked" ? "search.outcome.blocked" : "search.outcome.answered"),
    color: runs ? (DECISION_COLORS[answer.decision] ?? null) : null,
  }
}

// How the device was picked, and one line on the bypass list.
function deviceStop(answer: SearchAnswer, ask: SearchAsk): PathStop {
  const details = BYPASS.has(answer.bypass) ? [{ key: `search.bypass.${answer.bypass}`, values: {} }] : []
  const other = answer.client === DEFAULT
  if (ask.device !== undefined) {
    return other
      ? stop("search.picked.otherAddress", { address: ask.device }, details)
      : stop("search.picked.address", { client: answer.client, address: ask.device }, details)
  }
  return other
    ? stop("search.picked.other", {}, details)
    : stop("search.picked.name", { client: answer.client }, details)
}

// The decision, then the origin, the rule and the list of the rule that decided. Where blocking
// does not run, the decision waits, and the last line says so.
function decisionStop(answer: SearchAnswer, runs: boolean): PathStop {
  const lines: PathLine[] = []
  const by = answer.by
  if (by) {
    lines.push(originOf(by.origin))
    if (by.rule) lines.push({ key: "search.rule", values: { rule: by.rule } })
    if (by.list) lines.push({ key: "search.list", values: { list: by.list } })
  }
  if (!runs) lines.push({ key: "search.decision.notRun", values: {} })
  const decision = word("search.decision", DECISIONS, "decision", answer.decision)
  return stop(decision.key, decision.values, lines)
}

// The rows of the table, in the order of the answer, which is the order of the test.
export function matchRows(answer: SearchAnswer): MatchRow[] {
  return answer.matches.map((match) => ({
    effect: word("search.effect", EFFECTS, "effect", match.effect),
    action: word("search.action", ACTIONS, "action", match.action),
    rule: match.rule ? { kind: "rule", rule: match.rule } : { kind: "origin", origin: originOf(match.origin) },
    where: whereOf(match, answer.group),
    origin: originOf(match.origin),
    decides: match.effect === "decides",
  }))
}

const BUILT_IN = new Set(["canary", "private-relay"])

// The place of a rule, with a link to the page that changes it. A built-in name has no link: a
// group can turn it on, or take the setting of blocking.toml, and the answer does not say which.
function whereOf(match: SearchMatch, group: string): MatchRow["where"] {
  const at = (key: string, link: RulePlace | null, values: PathValues = {}) => ({ key, values, link })
  if (match.origin === "source" && match.list)
    return at("search.where.list", { to: "/blocklists/" }, { list: match.list })
  if (match.origin === "baseline" && match.action === "block") {
    return at("search.where.baselineBlock", { to: "/rules/", search: { tab: "block" } })
  }
  if (match.origin === "baseline" && match.action === "allow") {
    return at("search.where.baselineAllow", { to: "/rules/", search: { tab: "allow" } })
  }
  if (match.origin === "regex") return at("search.where.regex", { to: "/rules/", search: { tab: "regex" } })
  if (match.origin === "group") return at("search.where.group", { to: "/devices/" }, { group })
  if (BUILT_IN.has(match.origin)) return at("search.where.builtIn", null)
  // A known origin whose place the page cannot name, such as a source with no list.
  if (ORIGINS.has(match.origin)) return { ...originOf(match.origin), link: null }
  return at("search.where.other", null, { origin: match.origin })
}

// The two tabs of "Rules that cover the name". `lists` holds the rules of the blocklists, and
// `rules` every other rule: an entry of blocking.toml, a pattern, an own rule of the group and a
// built-in name. A later origin goes to `rules`, because the page cannot say that it is a list.
export const MATCH_TABS = ["rules", "lists"] as const
export type MatchTab = (typeof MATCH_TABS)[number]
export type MatchTabs = Readonly<Record<MatchTab, MatchRow[]>>

// The rows of each tab, in the order of the test.
export function matchTabs(answer: SearchAnswer): MatchTabs {
  const rows = matchRows(answer)
  const onList = (index: number) => answer.matches[index]?.origin === "source"
  return {
    rules: rows.filter((_row, index) => !onList(index)),
    lists: rows.filter((_row, index) => onList(index)),
  }
}

// The tab that shows: the tab of the address, else the tab of the rule that decides (decision
// 214). Where no rule decides, it is the first tab that has a match, the rules first. With no
// match at all, the page shows no tab.
export function shownTab(asked: MatchTab | undefined, tabs: MatchTabs): MatchTab {
  if (asked !== undefined) return asked
  return (
    MATCH_TABS.find((tab) => tabs[tab].some((row) => row.decides)) ??
    MATCH_TABS.find((tab) => tabs[tab].length > 0) ??
    "rules"
  )
}

// The one line of a closed card. `lead` names the list of a rule of a blocklist, and the rule of
// every other rule. `fact` is the key fact after what the rule does: the rule of a blocklist, and
// the place of every other rule. A rule with no rule gives its origin in words. "List hagezi-pro"
// and "Rule ads.example.com" name themselves. A place, such as "Patterns", does not, so
// `factLabel` gives the key of its label (03-design-system.md, "Words").
export type CardLine = { lead: Phrase; fact: Phrase; factLabel: string | null }

export function cardLine(row: MatchRow, tab: MatchTab): CardLine {
  const rule: Phrase =
    row.rule.kind === "rule" ? { key: "search.rule", values: { rule: row.rule.rule } } : row.rule.origin
  const where: Phrase = { key: row.where.key, values: row.where.values }
  return tab === "lists"
    ? { lead: where, fact: rule, factLabel: null }
    : { lead: rule, fact: where, factLabel: "search.matches.where" }
}

// Whether a card is open. A tab with one rule opens its card, and a tab with several shows each
// card closed. `turned` says that the user turned the card from that start.
export function cardOpen(count: number, turned: boolean): boolean {
  return turned !== (count === 1)
}
