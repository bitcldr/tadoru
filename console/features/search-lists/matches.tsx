import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { Line } from "@/components/path/stops"
import { PhoneLabel } from "@/components/tables/phone-label"
import type { SearchAnswer } from "@/lib/api/search"
import { textOf } from "@/lib/phrase"
import { type MatchRow, matchRows } from "@/features/search-lists/answer"

type ColumnId = "effect" | "action" | "rule" | "where"

// The class of the header and of the cells of each column. On a phone, the header goes and each
// row stacks: the rule on the first line, then the effect and the action, then the place.
const COLUMN_CLASS: Readonly<Record<ColumnId, { head: string; cell: string }>> = {
  effect: { head: "", cell: "max-md:order-2" },
  action: { head: "", cell: "whitespace-nowrap max-md:order-3" },
  rule: { head: "", cell: "wrap-anywhere max-md:order-1 max-md:basis-full" },
  where: { head: "", cell: "max-md:order-4 max-md:basis-full" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, MatchRow>()

// "Rules that cover the name": each rule that covers the name, in the order of the test, with
// what it did and a link to the page that changes it. The row that decides has a mark at its left
// edge. The table has no state color, because the stop of the decision has it.
export function Matches({ answer }: { answer: SearchAnswer }) {
  const { t } = useTranslation()
  const rows = useMemo(() => matchRows(answer), [answer])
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
    <section className="flex max-w-5xl flex-col gap-2">
      <h2 className="text-base font-semibold">{t("search.matches.title")}</h2>
      <p className="text-muted-foreground text-sm">
        <Line line={{ key: "search.matches.intro", values: { group: answer.group } }} />
      </p>
      {rows.length === 0 ? (
        <p className="rounded-lg border border-dashed p-4 text-sm">
          <Line line={{ key: "search.matches.empty", values: { group: answer.group } }} />
        </p>
      ) : (
        <div className="rounded-lg border">
          <table className="w-full text-sm max-md:block" aria-label={t("search.matches.title")}>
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
      )}
    </section>
  )
}
