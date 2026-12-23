import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useId, useMemo } from "react"
import { useTranslation } from "react-i18next"

import { PanelSection } from "@/components/feedback/states"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { PhoneLabel } from "@/components/tables/phone-label"
import { FoundRows } from "@/features/zones/catalog/found-rows"
import type { MadeMembers, RefusedMember } from "@/features/zones/catalog/made-members"
import { MembersTable } from "@/features/zones/catalog/members-table"
import { PanelItem, PanelList, PanelWord } from "@/features/zones/panel-parts"
import { textOf } from "@/lib/phrase"

// The panel "Members" of a secondary catalog: where the catalog stands and what holds its sync
// back, then the members that it made, then the zones of its list that it refused. Its primary
// decides the list, so no role changes a member here, and the panel has no button and no menu.
export function MadeMembersPanel({ id, made }: { id: string; made: MadeMembers }) {
  const { t } = useTranslation()
  const refusedId = useId()
  const refusedCount = made.refused.length + made.more
  return (
    <PanelSection
      title={
        <>
          {t("zones.catalog.members")}{" "}
          <span className="text-muted-foreground font-normal tabular-nums">{made.rows.length}</span>
        </>
      }
      className="gap-4 text-sm"
    >
      <p className="text-muted-foreground">{t("zones.made.line")}</p>
      <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-[10rem_1fr]">
        <PanelItem label={t("zones.made.state")}>
          <PanelWord word={made.state} />
          {made.reason === null ? null : <p className="text-muted-foreground mt-1 wrap-anywhere">{made.reason}</p>}
        </PanelItem>
        {made.held === null ? null : (
          <PanelItem label={t("zones.made.held")}>
            <p>{textOf(made.held.why, t)}</p>
            <p className="mt-1 tabular-nums">{textOf(made.held.counts, t)}</p>
            <p className="text-muted-foreground mt-1 wrap-anywhere">{t("zones.made.heldHelp", { id })}</p>
          </PanelItem>
        )}
        {made.freesAt === null ? null : (
          <PanelItem label={t("zones.made.freesAt")}>
            <span className="font-mono tabular-nums">{made.freesAt}</span>
          </PanelItem>
        )}
        <PanelItem
          label={t("zones.made.names")}
          note={t(made.names.includes(".") ? "zones.made.everyName" : "zones.made.namesHelp")}
        >
          <PanelList items={made.names} />
        </PanelItem>
        <PanelItem label={t("zones.made.limit")}>
          <span className="tabular-nums">{made.limit}</span>
        </PanelItem>
        <PanelItem label={t("zones.made.lastSync")}>
          {made.lastSync === null ? (
            <span className="text-muted-foreground">{t("zones.made.noSync")}</span>
          ) : (
            <>
              <span className="font-mono tabular-nums">{made.lastSync.at}</span>{" "}
              <PanelWord word={made.lastSync.outcome} />
              {made.lastSync.counts === null ? null : (
                <p className="text-muted-foreground mt-1 tabular-nums">{textOf(made.lastSync.counts, t)}</p>
              )}
            </>
          )}
        </PanelItem>
      </dl>
      {made.rows.length === 0 ? (
        <p className="text-muted-foreground">{t("zones.made.empty")}</p>
      ) : (
        <MembersTable rows={made.rows} profiles />
      )}
      {refusedCount === 0 ? null : (
        <section aria-labelledby={refusedId} className="flex flex-col gap-3">
          <h3 id={refusedId} className="font-semibold">
            {t("zones.made.refused")}{" "}
            <span className="text-muted-foreground font-normal tabular-nums">{refusedCount}</span>
          </h3>
          <p className="text-muted-foreground">{t("zones.made.refusedLine")}</p>
          <FoundRows
            rows={made.refused}
            texts={(row) => [row.name]}
            words={{ find: t("zones.made.findRefused"), pages: t("zones.made.refusedPages") }}
          >
            {(shown) => <RefusedTable rows={shown} />}
          </FoundRows>
          {made.more === 0 ? null : (
            <p className="text-muted-foreground">{t("zones.made.moreRefused", { count: made.more })}</p>
          )}
        </section>
      )}
    </PanelSection>
  )
}

type ColumnId = "name" | "why"

// On a phone the header goes, and the reason stands under the name with its label.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  name: { cell: "min-w-0 font-mono break-all max-md:basis-full" },
  why: { cell: "max-md:basis-full" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, RefusedMember>()

function RefusedTable({ rows }: { rows: readonly RefusedMember[] }) {
  const { t } = useTranslation()
  const columns = useMemo(
    () =>
      helper.columns([
        helper.display({
          id: "name" satisfies ColumnId,
          header: t("zones.catalog.zone"),
          cell: ({ row }) => row.original.name,
        }),
        helper.display({
          id: "why" satisfies ColumnId,
          header: t("zones.made.why"),
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("zones.made.why")} />
              {textOf(row.original.why, t)}
            </>
          ),
        }),
      ]),
    [t],
  )
  // The list of a catalog can name one zone twice, so the place of the row is its key.
  const table = useTable({ features, columns, data: rows })
  return (
    <DataTable
      table={table}
      label={t("zones.made.refused")}
      phone="stack"
      size="wrap"
      columns={COLUMN_CLASS}
      rowClass="max-md:flex-wrap max-md:gap-x-3 max-md:gap-y-1"
    />
  )
}
