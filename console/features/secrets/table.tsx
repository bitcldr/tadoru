import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { OpenRow } from "@/components/tables/open-row"
import { PhoneLabel } from "@/components/tables/phone-label"
import { SecretDrawer } from "@/features/secrets/drawer"
import { AgeText, StateWord } from "@/features/secrets/state"
import { type SecretRow, secretRow } from "@/features/secrets/view"
import type { ListedEntry } from "@/lib/api/secret-list"
import { textOf } from "@/lib/phrase"

type ColumnId = "secret" | "state" | "changed" | "usedBy"

// On a phone, the header goes, and each row holds the name, with the state and the age under it.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  secret: { cell: "min-w-0 max-md:flex-1" },
  state: { cell: "whitespace-nowrap max-md:hidden" },
  changed: { cell: "whitespace-nowrap tabular-nums max-md:hidden" },
  usedBy: { cell: "whitespace-nowrap max-md:hidden" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, SecretRow>()

// The secrets in the order of the server. `at` is the time of the read, so an age belongs to its answer. A
// click on a row opens the secret in the drawer.
export function SecretTable({ entries, at }: { entries: readonly ListedEntry[]; at: number }) {
  const { t } = useTranslation()
  // The name of the open secret, so a new read of the list moves the open panel too.
  const [openName, setOpenName] = useState<string | null>(null)
  const opener = useRef<HTMLElement | null>(null)
  const open = entries.find(({ name }) => name === openName) ?? null
  const rows = useMemo(() => entries.map(secretRow), [entries])
  const columns = useMemo(
    () =>
      helper.columns([
        helper.display({
          id: "secret" satisfies ColumnId,
          header: t("secrets.secret"),
          cell: ({ row: { original: secret } }) => (
            <div className="flex min-w-0 flex-col">
              <OpenRow
                label={t("secrets.open", { secret: textOf(secret.label, t) })}
                onClick={(event) => {
                  opener.current = event.currentTarget
                  setOpenName(secret.name)
                }}
                className="self-start wrap-anywhere"
              >
                {textOf(secret.label, t)}
              </OpenRow>
              <span className="text-muted-foreground flex flex-wrap gap-x-3 text-sm md:hidden">
                <span>
                  <PhoneLabel text={t("secrets.state")} />
                  <StateWord state={secret.state} />
                </span>
                {secret.state === "set" ? (
                  <span className="tabular-nums">
                    <PhoneLabel text={t("secrets.changed")} />
                    <AgeText row={secret} at={at} />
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
          cell: ({ row }) => <AgeText row={row.original} at={at} />,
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
  const table = useTable({ features, columns, data: rows, getRowId: (row) => row.name })
  return (
    <>
      <DataTable table={table} label={t("secrets.title")} phone="stack" columns={COLUMN_CLASS} opens={() => true} />
      <SecretDrawer open={open} at={at} onClose={() => setOpenName(null)} finalFocus={() => opener.current} />
    </>
  )
}
