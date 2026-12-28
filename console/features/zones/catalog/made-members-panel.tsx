import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useId, useMemo, useRef } from "react"
import { useTranslation } from "react-i18next"

import { PanelSection } from "@/components/feedback/states"
import { FoundRows } from "@/components/tables/found-rows"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { PhoneLabel } from "@/components/tables/phone-label"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import type { MadeMembers, RefusedMember } from "@/features/zones/catalog/made-members"
import { MembersTable } from "@/features/zones/catalog/members-table"
import { EditScope } from "@/features/zones/catalog/scope-edit"
import { releaseWords } from "@/features/zones/catalog/release"
import { useRelease } from "@/features/zones/catalog/use-release"
import { PanelItem, PanelList, PanelWord } from "@/features/zones/panel-parts"
import { ZoneQuestion } from "@/features/zones/zone-question"
import { textOf } from "@/lib/phrase"
import { canWrite } from "@/lib/session/store"

// The panel "Members" of a secondary catalog: where the catalog stands and what holds its sync
// back, then the members that it made, then the zones of its list that it refused. Its primary
// decides the list, so no role changes a member here. A writing role has "Release change" on a change
// that waits, and "Edit" for the names and the limit. `name` is the name of the catalog, with no final
// dot, `tag` the tag of its read, and `primaries` the servers that it copies its list from.
type MadeMembersPanelProps = {
  id: string
  name: string
  made: MadeMembers
  tag: string | undefined
  primaries: readonly string[]
}

export function MadeMembersPanel({ id, name, made, tag, primaries }: MadeMembersPanelProps) {
  const { t } = useTranslation()
  const role = useSession()?.identity.role ?? null
  const writer = role !== null && canWrite(role)
  const release = useRelease({ id, name })
  const releaseButton = useRef<HTMLButtonElement>(null)
  const headingId = useId()
  // The button goes with the change that waited, so the focus goes to the heading then.
  const releaseFocus = () => releaseButton.current ?? document.getElementById(headingId) ?? true
  const words = release.asked === null ? null : releaseWords(release.asked)
  const { held } = made
  const refusedId = useId()
  const refusedCount = made.refused.length + made.more
  return (
    <PanelSection
      title={
        <span id={headingId} tabIndex={-1} className="outline-none">
          {t("zones.catalog.members")}{" "}
          <span className="text-muted-foreground font-normal tabular-nums">{made.rows.length}</span>
        </span>
      }
      aside={writer ? <EditScope id={id} name={name} made={made} tag={tag} primaries={primaries} /> : null}
      className="gap-4 text-sm"
    >
      <p className="text-muted-foreground">{t("zones.made.line")}</p>
      <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-[10rem_1fr]">
        <PanelItem label={t("zones.made.state")}>
          <PanelWord word={made.state} />
          {made.reason === null ? null : <p className="text-muted-foreground mt-1 wrap-anywhere">{made.reason}</p>}
        </PanelItem>
        {held === null ? null : (
          <PanelItem label={t("zones.made.held")}>
            <p>{textOf(held.why, t)}</p>
            <p className="mt-1 tabular-nums">{textOf(held.counts, t)}</p>
            <p className="text-muted-foreground mt-1 wrap-anywhere">{t("zones.made.heldHelp")}</p>
            {writer ? (
              <Button
                ref={releaseButton}
                size="sm"
                variant="outline"
                className="mt-2"
                onClick={() => release.ask(held.plan)}
              >
                {t("zones.made.release")}
              </Button>
            ) : null}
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
            words={{
              find: t("zones.made.findRefused"),
              pages: t("zones.made.refusedPages"),
              found: (count) => t("zones.list.found", { count }),
            }}
            mono
          >
            {(shown) => <RefusedTable rows={shown} />}
          </FoundRows>
          {made.more === 0 ? null : (
            <p className="text-muted-foreground">{t("zones.made.moreRefused", { count: made.more })}</p>
          )}
        </section>
      )}
      {writer && words !== null ? (
        <ZoneQuestion
          open={release.open}
          title={t("zones.made.releaseTitle", { name })}
          description={textOf(words, t)}
          action={t("zones.made.release")}
          moved={t("zones.made.releaseMoved")}
          unknown={t("zones.made.releaseUnknown")}
          sending={release.sending}
          onClose={release.close}
          onSend={release.send}
          finalFocus={releaseFocus}
        />
      ) : null}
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
