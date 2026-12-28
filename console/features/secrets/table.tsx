import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { PhoneLabel } from "@/components/tables/phone-label"
import { ageOf, type SecretRow, type SecretState } from "@/features/secrets/view"
import { textOf } from "@/lib/phrase"

type ColumnId = "secret" | "state" | "changed" | "usedBy"

// On a phone, the header goes, and each row holds the name, with the state and the age under it.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  secret: { cell: "min-w-0 max-md:flex-1" },
  state: { cell: "whitespace-nowrap max-md:hidden" },
  changed: { cell: "whitespace-nowrap tabular-nums max-md:hidden" },
  usedBy: { cell: "whitespace-nowrap max-md:hidden" },
}

const STATE_CLASS = {
  set: undefined,
  notSet: "text-muted-foreground",
  unreadable: "text-crimson",
  unknown: "text-ochre",
} satisfies Record<SecretState, string | undefined>

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, SecretRow>()

// The secrets in the order of the server. `at` is the time of the read, so an age belongs to its answer.
export function SecretTable({ rows, at }: { rows: readonly SecretRow[]; at: number }) {
  const { t } = useTranslation()
  const columns = useMemo(
    () =>
      helper.columns([
        helper.display({
          id: "secret" satisfies ColumnId,
          header: t("secrets.secret"),
          cell: ({ row: { original: secret } }) => (
            <div className="flex min-w-0 flex-col">
              <span className="wrap-anywhere">{textOf(secret.label, t)}</span>
              <span className="text-muted-foreground flex flex-wrap gap-x-3 text-sm md:hidden">
                <span>
                  <PhoneLabel text={t("secrets.state")} />
                  <StateWord state={secret.state} />
                </span>
                {secret.state === "set" ? (
                  <span className="tabular-nums">
                    <PhoneLabel text={t("secrets.changed")} />
                    <Age row={secret} at={at} />
                  </span>
                ) : null}
              </span>
            </div>
          ),
        }),
        helper.display({
          id: "state" satisfies ColumnId,
          header: t("secrets.state"),
          cell: ({ row }) => <StateWord state={row.original.state} />,
        }),
        helper.display({
          id: "changed" satisfies ColumnId,
          header: t("secrets.changed"),
          cell: ({ row }) => <Age row={row.original} at={at} />,
        }),
        helper.display({
          id: "usedBy" satisfies ColumnId,
          header: t("secrets.usedBy"),
          cell: ({ row }) => textOf(row.original.scope, t),
        }),
      ]),
    [t, at],
  )
  // The server gives each name once, so the name names the row.
  const table = useTable({ features, columns, data: rows as SecretRow[], getRowId: (row) => row.name })
  return <DataTable table={table} label={t("secrets.title")} phone="stack" columns={COLUMN_CLASS} />
}

function StateWord({ state }: { state: SecretState }) {
  const { t } = useTranslation()
  return <span className={STATE_CLASS[state]}>{t(`secrets.stateWord.${state}`)}</span>
}

function Age({ row, at }: { row: SecretRow; at: number }) {
  const { t, i18n } = useTranslation()
  const age = ageOf(row, at, i18n.language)
  return age === null ? null : <>{textOf(age, t)}</>
}
