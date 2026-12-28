import { useQuery } from "@tanstack/react-query"
import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { Fragment, useMemo } from "react"
import { useTranslation } from "react-i18next"

import { PanelState, StaleProblem } from "@/components/feedback/states"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { FoundRows } from "@/components/tables/found-rows"
import { accountRightsQuery } from "@/features/accounts/reads"
import { adminGivers, type Giver, type SumRow, sumRows } from "@/features/accounts/rights-view"
import type { AccountRights } from "@/lib/api/accounts"
import type { Translate } from "@/lib/feedback/problem-message"
import { textOf } from "@/lib/phrase"
import { cn } from "@/lib/utils"

// The words of one giver, such as "Group dns-team: View".
function giverText({ who, role, level }: Giver, t: Translate): string {
  const name = t(who.key, { ...who.values, ...(role === undefined ? {} : { role: textOf(role, t) }) })
  return level === null ? name : t("rights.fromLess", { who: name, level: textOf(level, t) })
}

const giversText = (givers: readonly Giver[], t: Translate) => givers.map((giver) => giverText(giver, t)).join(", ")

// The givers of a row. A narrow column breaks the line between two givers first, so a level stays beside its giver.
function Givers({ givers }: { givers: readonly Giver[] }) {
  const { t } = useTranslation()
  return givers.map((giver, at) => {
    const text = giverText(giver, t)
    const last = at === givers.length - 1
    return (
      <Fragment key={text}>
        <span className="inline-block max-w-full">{last ? text : `${text},`}</span>
        {last ? null : " "}
      </Fragment>
    )
  })
}

// A longer list has a search and pages.
const SHORT_LIST = 25

type RightsSumProps = {
  rights: AccountRights
  // The name of the account, or null for the account of the user.
  name: string | null
}

// Each thing that the account can do, with what gives it.
export function RightsSum({ rights, name }: RightsSumProps) {
  const { t } = useTranslation()
  const rows = useMemo(() => sumRows(rights), [rights])
  if (rights.effective.admin) {
    const from = giversText(adminGivers(rights), t)
    return (
      <div className="flex flex-col gap-1 text-sm">
        <p>{name === null ? t("rights.youEverything") : t("rights.everything", { name })}</p>
        {from === "" ? null : (
          <p className="text-muted-foreground wrap-anywhere">{t("rights.everythingFrom", { from })}</p>
        )}
      </div>
    )
  }
  if (rows.length === 0) {
    return (
      <p className="text-muted-foreground text-sm">
        {name === null ? t("rights.youNothing") : t("rights.canNothing", { name })}
      </p>
    )
  }
  if (rows.length <= SHORT_LIST) return <SumTable rows={rows} />
  return (
    <FoundRows
      rows={rows}
      texts={(row) => [textOf(row.what, t), textOf(row.level, t), giversText(row.from, t)]}
      words={{
        find: t("rights.find"),
        pages: t("rights.pages"),
        found: (count) => t("rights.found", { count }),
      }}
    >
      {(shown) => <SumTable rows={shown} />}
    </FoundRows>
  )
}

type ColumnId = "what" | "level"

// The givers stand under the part or the zone at each width, because the panel at the right has no room for
// a third column.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  what: { cell: "min-w-0 align-top max-md:flex-1" },
  level: { head: "w-36", cell: "align-top" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, SumRow>()

function SumTable({ rows }: { rows: readonly SumRow[] }) {
  const { t } = useTranslation()
  const columns = useMemo(
    () =>
      helper.columns([
        helper.display({
          id: "what" satisfies ColumnId,
          header: t("rights.what"),
          cell: ({ row: { original } }) => (
            <div className="flex min-w-0 flex-col">
              <span className={cn("wrap-anywhere", typeof original.what === "string" && "font-mono")}>
                {textOf(original.what, t)}
              </span>
              <span className="text-muted-foreground text-sm wrap-anywhere">
                {t("rights.from")} <Givers givers={original.from} />
              </span>
            </div>
          ),
        }),
        helper.display({
          id: "level" satisfies ColumnId,
          header: t("rights.level"),
          cell: ({ row }) => textOf(row.original.level, t),
        }),
      ]),
    [t],
  )
  const table = useTable({ features, columns, data: rows, getRowId: (row) => row.id })
  return (
    <DataTable
      table={table}
      label={t("rights.title")}
      phone="stack"
      tableClass="md:table-fixed"
      columns={COLUMN_CLASS}
      rowClass="max-md:items-start max-md:gap-x-3"
    />
  )
}

// The tab "Rights" of Your account: what the user can do and what gives it, with no change.
export function OwnRights({ id }: { id: string }) {
  const { data, error, isFetching, refetch } = useQuery(accountRightsQuery(id))
  return (
    <div className="flex max-w-3xl flex-col gap-3">
      {/* A read that failed after an earlier one worked keeps the list. */}
      <StaleProblem problem={data ? error : null} />
      <PanelState
        panel={{ data: data ?? null, problem: error }}
        retry={{ onRetry: () => void refetch(), busy: isFetching }}
        loadingRows={3}
        loadingClass="h-10"
      >
        {(rights) => <RightsSum rights={rights} name={null} />}
      </PanelState>
    </div>
  )
}
