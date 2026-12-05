import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { PhoneLabel } from "@/components/tables/phone-label"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { UseLines } from "@/features/shared-keys/uses"
import { addedAt, secretLine } from "@/features/shared-keys/view"
import type { KeyUse } from "@/lib/api/problem"
import { TSIG_ALGORITHMS, type TsigKey } from "@/lib/api/tsig-keys"

type ColumnId = "name" | "algorithm" | "secret" | "added" | "usedBy"

// The class of the cells of each column. On a phone, the header goes, and each row holds the name
// and the algorithm on its first line, and the secret, the time and the uses under them.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  name: { cell: "min-w-0 max-md:flex-1 md:w-full" },
  algorithm: { cell: "whitespace-nowrap max-md:hidden" },
  secret: { cell: "whitespace-nowrap max-md:hidden" },
  added: { cell: "whitespace-nowrap tabular-nums max-md:hidden" },
  usedBy: { cell: "whitespace-nowrap tabular-nums max-md:hidden" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, TsigKey>()

// The keys in the order of the server, by name. No cell holds a secret, because the list has none.
export function KeyTable({ rows }: { rows: readonly TsigKey[] }) {
  const { t } = useTranslation()
  const columns = useMemo(() => {
    return helper.columns([
      helper.display({
        id: "name" satisfies ColumnId,
        header: t("sharedKeys.name"),
        cell: ({ row }) => {
          const key = row.original
          return (
            <div className="flex min-w-0 flex-col">
              <span className="flex flex-wrap gap-x-3">
                <span className="font-mono break-all">{key.name}</span>
                {/* On a phone, the algorithm follows the name, and the other columns come on a
                    second line. */}
                <span className="md:hidden">
                  <PhoneLabel text={t("sharedKeys.algorithm")} />
                  <Algorithm name={key.algorithm} />
                </span>
              </span>
              <span className="text-muted-foreground flex flex-wrap gap-x-3 text-sm md:hidden">
                <span>
                  <PhoneLabel text={t("sharedKeys.secret")} />
                  <SecretCell entry={key} />
                </span>
                <span className="tabular-nums">
                  <PhoneLabel text={t("sharedKeys.added")} />
                  {addedAt(key)}
                </span>
                <span>
                  <PhoneLabel text={t("sharedKeys.usedBy")} />
                  <UsedBy name={key.name} uses={key.used_by} />
                </span>
              </span>
            </div>
          )
        },
      }),
      helper.display({
        id: "algorithm" satisfies ColumnId,
        header: t("sharedKeys.algorithm"),
        cell: ({ row }) => <Algorithm name={row.original.algorithm} />,
      }),
      helper.display({
        id: "secret" satisfies ColumnId,
        header: t("sharedKeys.secret"),
        cell: ({ row }) => <SecretCell entry={row.original} />,
      }),
      helper.display({
        id: "added" satisfies ColumnId,
        header: t("sharedKeys.added"),
        cell: ({ row }) => addedAt(row.original),
      }),
      helper.display({
        id: "usedBy" satisfies ColumnId,
        header: t("sharedKeys.usedBy"),
        cell: ({ row }) => <UsedBy name={row.original.name} uses={row.original.used_by} />,
      }),
    ])
  }, [t])
  // The server gives each name once, so the name names the row.
  const table = useTable({ features, columns, data: rows as TsigKey[], getRowId: (row) => row.name })
  return (
    <DataTable
      table={table}
      label={t("sharedKeys.title")}
      phone="stack"
      columns={COLUMN_CLASS}
      rowClass="align-middle max-md:items-start max-md:gap-x-3"
    />
  )
}

// The name of the algorithm as the server spells it, with its plain words. A name that this
// console does not know shows as it is, with no tip.
export function Algorithm({ name }: { name: string }) {
  const { t } = useTranslation()
  const known = (TSIG_ALGORITHMS as readonly string[]).includes(name)
  return (
    <CodeTip className="font-mono" info={known ? t(`sharedKeys.algorithms.${name}`) : null}>
      {name}
    </CodeTip>
  )
}

export function SecretCell({ entry }: { entry: Pick<TsigKey, "made" | "secret_octets"> }) {
  const { t } = useTranslation()
  const line = secretLine(entry)
  return <>{t(line.key, line.values)}</>
}

// "None", or the count of the settings that use the key, which opens the list of them.
function UsedBy({ name, uses }: { name: string; uses: readonly KeyUse[] }) {
  const { t } = useTranslation()
  if (uses.length === 0) return <>{t("sharedKeys.usedByNone")}</>
  return (
    <Popover>
      <PopoverTrigger
        openOnHover
        delay={300}
        render={
          <button
            type="button"
            className="decoration-muted-foreground cursor-help tabular-nums underline decoration-dotted underline-offset-4"
          />
        }
      >
        {uses.length}
      </PopoverTrigger>
      <PopoverContent aria-label={t("sharedKeys.usesOf", { name })} className="w-96 max-w-(--available-width) text-sm">
        <UseLines uses={uses} className="flex flex-col gap-1" />
      </PopoverContent>
    </Popover>
  )
}
