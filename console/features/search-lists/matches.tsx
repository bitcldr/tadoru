import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { Line } from "@/components/path/stops"
import { PageTab } from "@/components/shell/page-tab"
import { PhoneLabel } from "@/components/tables/phone-label"
import { Tabs, TabsContent, TabsList } from "@/components/ui/tabs"
import type { SearchAnswer } from "@/lib/api/search"
import { formatCount } from "@/lib/format"
import { textOf } from "@/lib/phrase"
import { MATCH_TABS, type MatchRow, type MatchTab, matchTabs, shownTab } from "@/features/search-lists/answer"

type ColumnId = "effect" | "action" | "rule" | "where"

// The class of the header and of the cells of each column. On a phone, the header goes and each
// row stacks: the rule on the first line, then the effect and the action, then the place.
const COLUMN_CLASS: Readonly<Record<ColumnId, { head: string; cell: string }>> = {
  effect: { head: "", cell: "max-md:order-2" },
  action: { head: "", cell: "whitespace-nowrap max-md:order-3" },
  rule: { head: "", cell: "wrap-anywhere max-md:order-1 max-md:basis-full" },
  where: { head: "", cell: "max-md:order-4 max-md:basis-full" },
}

// The label of each tab, and the line of a tab with no match.
const TAB_LABEL: Readonly<Record<MatchTab, string>> = {
  rules: "search.matches.rulesTab",
  lists: "search.matches.listsTab",
}
const TAB_EMPTY: Readonly<Record<MatchTab, string>> = {
  rules: "search.matches.noRules",
  lists: "search.matches.noLists",
}

type MatchesProps = {
  answer: SearchAnswer
  // The tab of the address, or undefined where the address has none.
  tab: MatchTab | undefined
  onTab: (tab: MatchTab) => void
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, MatchRow>()

// "Rules that cover the name": each rule that covers the name, in the order of the test, with
// what it did and a link to the page that changes it. Two tabs split the rules: the rules of the
// blocklists, and every other rule. Each tab gives its count. The tab of the address shows, else
// the first tab with a match. With no match, the section gives one line and no tab.
export function Matches({ answer, tab, onTab }: MatchesProps) {
  const { t, i18n } = useTranslation()
  const tabs = useMemo(() => matchTabs(answer), [answer])
  const shown = shownTab(tab, tabs)
  return (
    <section className="flex flex-col gap-2">
      <h2 className="text-base font-semibold">{t("search.matches.title")}</h2>
      <p className="text-muted-foreground text-sm">
        <Line line={{ key: "search.matches.intro", values: { group: answer.group } }} />
      </p>
      {answer.matches.length === 0 ? (
        <p className="rounded-lg border border-dashed p-4 text-sm">
          <Line line={{ key: "search.matches.empty", values: { group: answer.group } }} />
        </p>
      ) : (
        <Tabs value={shown} onValueChange={(value: MatchTab) => onTab(value)} className="mt-2 gap-4">
          <TabsList aria-label={t("search.matches.tabs")}>
            {MATCH_TABS.map((each) => (
              <PageTab key={each} value={each}>
                {t(TAB_LABEL[each])}
                <span className="text-muted-foreground tabular-nums">
                  {formatCount(tabs[each].length, i18n.language)}
                </span>
              </PageTab>
            ))}
          </TabsList>
          {MATCH_TABS.map((each) => (
            <TabsContent key={each} value={each}>
              {tabs[each].length === 0 ? (
                <p className="rounded-lg border border-dashed p-4 text-sm">
                  <Line line={{ key: TAB_EMPTY[each], values: { group: answer.group } }} />
                </p>
              ) : (
                <MatchTable rows={tabs[each]} label={t(TAB_LABEL[each])} />
              )}
            </TabsContent>
          ))}
        </Tabs>
      )}
    </section>
  )
}

// The rules of one tab: a row for each rule. The row that decides has a mark at its left edge.
// The table has no state color, because the stop of the decision has it.
function MatchTable({ rows, label }: { rows: MatchRow[]; label: string }) {
  const { t } = useTranslation()
  const columns = useMemo(
    () =>
      helper.columns([
        helper.display({
          id: "effect" satisfies ColumnId,
          header: t("search.matches.effect"),
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("search.matches.effect")} />
              {textOf(row.original.effect, t)}
            </>
          ),
        }),
        helper.display({
          id: "action" satisfies ColumnId,
          header: t("search.matches.action"),
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("search.matches.action")} />
              {textOf(row.original.action, t)}
            </>
          ),
        }),
        helper.display({
          id: "rule" satisfies ColumnId,
          header: t("search.matches.rule"),
          cell: ({ row }) => {
            const rule = row.original.rule
            return (
              <>
                <PhoneLabel text={t("search.matches.rule")} />
                {rule.kind === "rule" ? <span className="font-mono">{rule.rule}</span> : textOf(rule.origin, t)}
              </>
            )
          },
        }),
        helper.display({
          id: "where" satisfies ColumnId,
          header: t("search.matches.where"),
          cell: ({ row }) => {
            const { link, ...words } = row.original.where
            return (
              <>
                <PhoneLabel text={t("search.matches.where")} />
                {link === null ? (
                  <Line line={words} />
                ) : (
                  <NavLink {...link} className="underline underline-offset-4">
                    <Line line={words} />
                  </NavLink>
                )}
              </>
            )
          },
        }),
      ]),
    [t],
  )
  // A rule can cover the name twice, as a block and as an allow, so the place is the id.
  const table = useTable({ features, columns, data: rows, getRowId: (_row, index) => String(index) })
  return (
    <div className="rounded-lg border">
      <table className="w-full text-sm max-md:block" aria-label={label}>
        <thead className="text-muted-foreground text-left max-md:hidden">
          {table.getHeaderGroups().map((group) => (
            <tr key={group.id} className="h-10 border-b">
              {group.headers.map((header) => (
                <th
                  key={header.id}
                  scope="col"
                  className={`px-3 font-normal whitespace-nowrap ${COLUMN_CLASS[header.column.id as ColumnId].head}`}
                >
                  <table.FlexRender header={header} />
                </th>
              ))}
            </tr>
          ))}
        </thead>
        <tbody className="max-md:block">
          {table.getRowModel().rows.map((row) => (
            <tr
              key={row.id}
              className={`border-b align-top last:border-b-0 max-md:flex max-md:flex-wrap max-md:gap-x-4 max-md:gap-y-1 max-md:px-3 max-md:py-2.5 ${
                row.original.decides ? "shadow-[inset_3px_0_0_var(--color-foreground)]" : ""
              }`}
            >
              {row.getAllCells().map((cell, index) => (
                <td
                  key={cell.id}
                  className={`px-3 py-2.5 max-md:block max-md:p-0 ${COLUMN_CLASS[cell.column.id as ColumnId].cell}`}
                >
                  {/* The mark of the row that decides, for a screen reader. */}
                  {index === 0 && row.original.decides ? (
                    <span className="sr-only">{t("search.matches.decides")}: </span>
                  ) : null}
                  <table.FlexRender cell={cell} />
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
