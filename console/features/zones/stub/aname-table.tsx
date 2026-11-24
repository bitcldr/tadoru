import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { PhoneLabel } from "@/components/tables/phone-label"
import { STATE_CLASS } from "@/features/zones/state-class"
import { textOf } from "@/lib/phrase"
import type { AnameLine } from "@/features/zones/stub/stub"

const DASH = "–"

type ColumnId = "owner" | "state" | "checked" | "succeeded"

// A time is mono, with its label above it on a phone, where the header is gone.
const TIME = "font-mono whitespace-nowrap tabular-nums max-md:flex max-md:flex-col max-md:text-xs"

// The class of the header and of the cells of each column. On a phone the header goes, and each
// row is a grid of two lines: the name and the state, then the two times with their labels, so
// the table never scrolls sideways.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  owner: { cell: "font-mono wrap-anywhere max-md:min-w-0" },
  state: { cell: "whitespace-nowrap max-md:text-right" },
  checked: { cell: TIME },
  succeeded: { cell: TIME },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, AnameLine>()

// The ANAME records of a zone: the owner, the state, and the two times. A time that is absent
// shows a dash.
export function AnameTable({ lines }: { lines: readonly AnameLine[] }) {
  const { t } = useTranslation()
  const columns = useMemo(
    () =>
      helper.columns([
        helper.accessor("owner", { id: "owner" satisfies ColumnId, header: t("zones.aname.owner") }),
        helper.display({
          id: "state" satisfies ColumnId,
          header: t("zones.aname.state"),
          cell: ({ row }) => {
            const { word, color } = row.original.state
            return (
              <span className={color === null ? "text-muted-foreground" : STATE_CLASS[color]}>{textOf(word, t)}</span>
            )
          },
        }),
        helper.display({
          id: "checked" satisfies ColumnId,
          header: t("zones.aname.checked"),
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("zones.aname.checked")} />
              {row.original.checked ?? DASH}
            </>
          ),
        }),
        helper.display({
          id: "succeeded" satisfies ColumnId,
          header: t("zones.aname.succeeded"),
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("zones.aname.succeeded")} />
              {row.original.succeeded ?? DASH}
            </>
          ),
        }),
      ]),
    [t],
  )
  const table = useTable({ features, columns, data: lines })
  return (
    <section className="flex flex-col gap-2">
      <h2 className="text-base font-semibold">{t("zones.aname.title")}</h2>
      <DataTable
        table={table}
        label={t("zones.aname.title")}
        phone="stack"
        size="wrap"
        columns={COLUMN_CLASS}
        rowClass="max-md:grid max-md:grid-cols-2 max-md:gap-x-3 max-md:gap-y-1"
      />
    </section>
  )
}
