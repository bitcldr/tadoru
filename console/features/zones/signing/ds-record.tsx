import { RiArrowRightSLine } from "@remixicon/react"
import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useId, useMemo, useState } from "react"
import { useTranslation } from "react-i18next"

import { PanelSection } from "@/components/feedback/states"
import { CopyArea } from "@/components/forms/copy-area"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { PhoneLabel } from "@/components/tables/phone-label"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Field, FieldLabel } from "@/components/ui/field"
import type { DsLook, DsParts, DsServer, DsView } from "@/features/zones/signing/ds"
import { Lines } from "@/features/zones/signing/lines"
import { textOf } from "@/lib/phrase"

// One DS record: whether it can go to the parent zone, with the record to copy, or what is missing before
// that. While it must wait, the record stands in the folded part, so nobody takes it by accident.
export function DsRecord({ record, one }: { record: DsView; one: boolean }) {
  const { t } = useTranslation()
  const id = useId()
  return (
    <PanelSection title={textOf(record.title, t)} className="gap-3 text-sm">
      {one ? null : <p>{t("zones.signing.ds.ofKey", { tag: record.tag })}</p>}
      <Lines lines={record.before} />
      {record.look === null ? null : <Look look={record.look} />}
      {record.give === "copy" ? (
        <>
          {record.parts === null ? null : <Parts parts={record.parts} />}
          <CopyArea id={`${id}-ds`} label={t("zones.signing.ds.line")} text={record.text} prose />
        </>
      ) : null}
      <Lines lines={record.after} />
      {record.give === "copy" ? null : <Compare record={record} />}
    </PanelSection>
  )
}

function Parts({ parts }: { parts: DsParts }) {
  const { t } = useTranslation()
  const term = "text-muted-foreground"
  return (
    <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2">
      <dt className={term}>{t("zones.signing.ds.keyTag")}</dt>
      <dd className="font-mono">{parts.tag}</dd>
      <dt className={term}>{t("zones.signing.ds.algorithm")}</dt>
      <dd className="font-mono">{parts.algorithm}</dd>
      <dt className={term}>{t("zones.signing.ds.digestType")}</dt>
      <dd className="font-mono">{parts.digestType}</dd>
      <dt className={term}>{t("zones.signing.ds.digest")}</dt>
      <dd className="font-mono wrap-anywhere">{parts.digest}</dd>
    </dl>
  )
}

// The record of a zone that must wait, for a person who added it before. Where the server can never end the
// wait of a private name, a box gives "Copy": the person says that no public parent has the name, that each
// server has the signed zone, and that the wait is over. Every other wait has no box and no "Copy".
function Compare({ record }: { record: DsView }) {
  const { t } = useTranslation()
  const id = useId()
  const [opened, setOpened] = useState(false)
  const [isPrivate, setPrivate] = useState(false)
  const gives = record.give === "private"
  return (
    <div className="flex flex-col gap-3">
      <Button
        type="button"
        variant="ghost"
        className="-ml-3 self-start"
        aria-expanded={opened}
        aria-controls={id}
        onClick={() => setOpened((now) => !now)}
      >
        <RiArrowRightSLine
          aria-hidden="true"
          className={`transition-transform motion-reduce:transition-none ${opened ? "rotate-90" : ""}`}
        />
        {t("zones.signing.ds.compare")}
      </Button>
      <div id={id} hidden={!opened} className="flex flex-col gap-3 [&[hidden]]:hidden">
        {record.give === "other" ? (
          <p className="text-crimson max-w-prose">{t("zones.signing.ds.never")}</p>
        ) : (
          <>
            <p className="max-w-prose">{t("zones.signing.ds.compareHelp")}</p>
            {gives ? (
              <Field orientation="horizontal">
                <Checkbox
                  id={`${id}-private`}
                  checked={isPrivate}
                  onCheckedChange={(next) => setPrivate(next === true)}
                />
                <FieldLabel htmlFor={`${id}-private`}>
                  {t("zones.signing.ds.private", { span: record.span })}
                </FieldLabel>
              </Field>
            ) : null}
          </>
        )}
        {isPrivate && gives ? (
          <CopyArea id={`${id}-ds`} label={t("zones.signing.ds.line")} text={record.text} prose />
        ) : (
          <p dir="ltr" className="bg-muted rounded-lg p-3 font-mono wrap-anywhere">
            {record.text}
          </p>
        )}
      </div>
    </div>
  )
}

type ColumnId = "server" | "origin" | "answer"

// On a phone, the header goes, and each row holds the address, with the other values under it.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  server: { cell: "min-w-0 max-md:flex-1" },
  origin: { cell: "max-md:hidden" },
  answer: { cell: "max-md:hidden" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, DsServer>()

// The servers that did not confirm at the last look, the worst first, in the order of the server.
function Look({ look }: { look: DsLook }) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-2">
      <p>{textOf(look.head, t)}</p>
      {look.servers.length === 0 ? null : <Servers rows={look.servers} />}
      {look.notes.map((note) => (
        <p key={note.key} className="text-muted-foreground max-w-prose">
          {textOf(note, t)}
        </p>
      ))}
    </div>
  )
}

function Servers({ rows }: { rows: readonly DsServer[] }) {
  const { t } = useTranslation()
  const columns = useMemo(
    () =>
      helper.columns([
        helper.display({
          id: "server" satisfies ColumnId,
          header: t("zones.signing.ds.address"),
          cell: ({ row: { original: row } }) => (
            <div className="flex flex-col">
              <span className="font-mono wrap-anywhere">{row.server}</span>
              <span className="text-muted-foreground flex flex-col md:hidden">
                <span>
                  <PhoneLabel text={t("zones.signing.ds.namedBy")} />
                  {textOf(row.origin, t)}
                </span>
                <span>
                  <PhoneLabel text={t("zones.signing.ds.answer")} />
                  {textOf(row.answer, t)}
                </span>
              </span>
            </div>
          ),
        }),
        helper.display({
          id: "origin" satisfies ColumnId,
          header: t("zones.signing.ds.namedBy"),
          cell: ({ row }) => textOf(row.original.origin, t),
        }),
        helper.display({
          id: "answer" satisfies ColumnId,
          header: t("zones.signing.ds.answer"),
          cell: ({ row }) => textOf(row.original.answer, t),
        }),
      ]),
    [t],
  )
  const table = useTable({ features, columns, data: rows as DsServer[], getRowId: (row) => row.id })
  return <DataTable table={table} label={t("zones.signing.ds.lookTitle")} phone="stack" columns={COLUMN_CLASS} />
}
