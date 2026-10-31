// The line under a pattern that says what it does, such as "Blocks A and
// AAAA for kids, as NXDOMAIN". The design is in docs/03-filter/04-rules.md,
// under "A pattern".

import type { Translate } from "../../lib/feedback/problem-message.ts"
import type { Entry } from "../../lib/drafts/list-changes.ts"

// `answer` is null for the answer of the group, and for an allow rule, which
// answers nothing.
export type Summary = {
  key: string
  types: string[]
  groups: string[]
  answer: { mode: string; addresses: string[] } | null
}

// The parts of the line. An empty list of types or groups means every type
// or every group.
export function summaryOf(entry: Entry): Summary {
  const action = entry.action === "allow" ? "allow" : "block"
  const mode = action === "block" && typeof entry.mode === "string" ? entry.mode : null
  const answer =
    mode === null ? null : { mode, addresses: mode === "address" ? strings([entry.block_v4, entry.block_v6]) : [] }
  const inverted = entry.invert === true ? "Inverted" : ""
  return {
    key: `rules.summary.${action}${inverted}${answer === null ? "" : "As"}`,
    types: strings(entry.qtype),
    groups: strings(entry.groups),
    answer,
  }
}

// The words of the line. The types, the groups and the addresses join in the
// form of the language.
export function summaryText(entry: Entry, t: Translate, language: string): string {
  const summary = summaryOf(entry)
  const join = (items: readonly string[]) =>
    new Intl.ListFormat(language, { style: "long", type: "conjunction" }).format(items)
  const values: Record<string, string> = {
    types: summary.types.length > 0 ? join(summary.types) : t("rules.summary.everyType"),
    groups: summary.groups.length > 0 ? join(summary.groups) : t("rules.summary.everyGroup"),
  }
  const { answer } = summary
  if (answer !== null) {
    const key = `rules.summary.mode.${answer.mode}`
    values.answer =
      answer.mode !== "address"
        ? t(key)
        : answer.addresses.length > 0
          ? t(key, { addresses: join(answer.addresses) })
          : t(`${key}None`)
  }
  return t(summary.key, values)
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item) => typeof item === "string" && item !== "") : []
}
