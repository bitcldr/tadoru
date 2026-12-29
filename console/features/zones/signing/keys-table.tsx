import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { type ReactNode, useId, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { CopyArea } from "@/components/forms/copy-area"
import { DetailDrawer } from "@/components/forms/side-drawer"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { OpenRow } from "@/components/tables/open-row"
import { PhoneLabel } from "@/components/tables/phone-label"
import type { SigningKey } from "@/features/zones/signing/view"
import { useKept } from "@/hooks/use-kept"
import { textOf } from "@/lib/phrase"

type ColumnId = "tag" | "algorithm" | "job" | "state"

// On a phone, the header goes, and each row holds the tag, with the other values under it.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  tag: { cell: "min-w-0 tabular-nums max-md:flex-1" },
  algorithm: { cell: "whitespace-nowrap font-mono max-md:hidden" },
  job: { cell: "whitespace-nowrap max-md:hidden" },
  state: { cell: "whitespace-nowrap max-md:hidden" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, SigningKey>()

// The keys of the zone in the order of the key file. A click on a row opens the key in the drawer.
// `children` stand under the table. They stay where the last key goes, because a form of them can be open.
export function KeysTable({ rows, children }: { rows: readonly SigningKey[]; children?: ReactNode }) {
  const { t } = useTranslation()
  // The id of the open key, so a new read of the zone moves the open panel too, and a key that went
  // closes it.
  const [openId, setOpenId] = useState<string | null>(null)
  const opener = useRef<HTMLElement | null>(null)
  const open = rows.find((row) => row.id === openId) ?? null
  const columns = useMemo(
    () =>
      helper.columns([
        helper.display({
          id: "tag" satisfies ColumnId,
          header: t("zones.signing.tag"),
          cell: ({ row: { original: key } }) => (
            <div className="flex flex-col">
              <OpenRow
                label={t("zones.signing.openKey", { tag: key.tag })}
                onClick={(event) => {
                  opener.current = event.currentTarget
                  setOpenId(key.id)
                }}
                className="self-start font-mono"
              >
                {key.tag}
              </OpenRow>
              <span className="text-muted-foreground flex flex-wrap gap-x-3 md:hidden">
                <span>
                  <PhoneLabel text={t("zones.signing.algorithm")} />
                  <span className="font-mono">{key.algorithm}</span>
                </span>
                <span>
                  <PhoneLabel text={t("zones.signing.jobLabel")} />
                  {textOf(key.job, t)}
                </span>
                <span>
                  <PhoneLabel text={t("zones.signing.keyStateLabel")} />
                  {textOf(key.state, t)}
                </span>
              </span>
            </div>
          ),
        }),
        helper.display({
          id: "algorithm" satisfies ColumnId,
          header: t("zones.signing.algorithm"),
          cell: ({ row }) => row.original.algorithm,
        }),
        helper.display({
          id: "job" satisfies ColumnId,
          header: t("zones.signing.jobLabel"),
          cell: ({ row }) => textOf(row.original.job, t),
        }),
        helper.display({
          id: "state" satisfies ColumnId,
          header: t("zones.signing.keyStateLabel"),
          cell: ({ row }) => textOf(row.original.state, t),
        }),
      ]),
    [t],
  )
  const table = useTable({ features, columns, data: rows as SigningKey[], getRowId: (row) => row.id })
  return (
    <section className="flex flex-col gap-3 empty:hidden">
      {rows.length === 0 ? null : (
        <>
          <h2 className="font-semibold">{t("zones.signing.keys")}</h2>
          <DataTable
            table={table}
            label={t("zones.signing.keys")}
            phone="stack"
            columns={COLUMN_CLASS}
            opens={() => true}
          />
        </>
      )}
      {children}
      <KeyPanel open={open} onClose={() => setOpenId(null)} finalFocus={() => opener.current} />
    </section>
  )
}

type KeyPanelProps = { open: SigningKey | null; onClose: () => void; finalFocus: () => HTMLElement | null }

// One key with its DNSKEY record. Some registrars take the key in place of the DS record, so the record
// has "Copy" only where the DS record of the key can go to the parent zone.
function KeyPanel({ open, onClose, finalFocus }: KeyPanelProps) {
  const { t } = useTranslation()
  const id = useId()
  // The panel keeps its last key while it closes.
  const key = useKept(open)
  return (
    <DetailDrawer
      open={open !== null}
      onClose={onClose}
      title={key === null ? "" : t("zones.signing.panelTitle", { tag: key.tag })}
      description={t("zones.signing.panelAbout")}
      finalFocus={finalFocus}
    >
      {key === null ? null : (
        <>
          <p className="text-muted-foreground text-sm">{t("zones.signing.keysHelp")}</p>
          <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 text-sm">
            <dt className="text-muted-foreground">{t("zones.signing.algorithm")}</dt>
            <dd className="font-mono wrap-anywhere">{key.algorithm}</dd>
            <dt className="text-muted-foreground">{t("zones.signing.jobLabel")}</dt>
            <dd>{textOf(key.job, t)}</dd>
            <dt className="text-muted-foreground">{t("zones.signing.keyStateLabel")}</dt>
            <dd>{textOf(key.state, t)}</dd>
          </dl>
          {key.use === "copy" ? (
            <CopyArea key={key.id} id={`${id}-dnskey`} label={t("zones.signing.dnskey")} text={key.record} prose />
          ) : (
            <section className="flex flex-col gap-2 text-sm">
              <h3 className="font-semibold">{t("zones.signing.dnskey")}</h3>
              {key.use === "wait" ? (
                <>
                  <p className="text-ochre">{t("zones.signing.keyWait")}</p>
                  <p>{t("zones.signing.ds.followStop")}</p>
                </>
              ) : null}
              {key.use === "steps" ? <p>{t("zones.signing.keyInSteps")}</p> : null}
              {key.use === "other" ? <p className="text-crimson">{t("zones.signing.keyNotSigning")}</p> : null}
              <p dir="ltr" className="bg-muted rounded-lg p-3 font-mono wrap-anywhere">
                {key.record}
              </p>
            </section>
          )}
        </>
      )}
    </DetailDrawer>
  )
}
