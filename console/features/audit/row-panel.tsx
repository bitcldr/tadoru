import { useQuery, useQueryClient } from "@tanstack/react-query"
import { type ReactNode, useEffect } from "react"
import { useTranslation } from "react-i18next"

import { Loading, PanelFailure } from "@/components/feedback/states"
import { DetailDrawer, DrawerActions } from "@/components/forms/side-drawer"
import { NavLink } from "@/components/nav/link"
import { DropdownMenuItem } from "@/components/ui/dropdown-menu"
import { withObjectOf } from "@/features/audit/choices"
import { whatOf } from "@/features/audit/changes"
import { KeptFiles } from "@/features/audit/kept-values"
import { entryQuery, refused } from "@/features/audit/reads"
import {
  actionWords,
  moreWords,
  type Names,
  onWords,
  problemWords,
  resultOf,
  timeWords,
  wayWords,
  whoWords,
} from "@/features/audit/rows"
import { RESULT_CLASS } from "@/features/audit/table"
import { Lines } from "@/features/audit/what"
import { useKept } from "@/hooks/use-kept"
import type { AuditEntry, AuditRow } from "@/lib/api/audit"
import { keys } from "@/lib/api/keys"
import type { AuditFilters } from "@/lib/audit-filters"
import { revisionHref } from "@/lib/drafts/form"

type RowPanelProps = {
  // The row of the open panel, or null while it is closed.
  row: AuditRow | null
  names: Names
  filters: AuditFilters
  admin: boolean
  // Shows the list with these filters.
  onFilter: (filters: AuditFilters) => void
  onClose: () => void
  finalFocus: () => HTMLElement | null
}

// One row of the audit in full, in the drawer of one item: who, how they came in, from where, on what, how
// it ended, the values of a change of the settings, and what the person of an override read.
export function RowPanel({ row, names, filters, admin, onFilter, onClose, finalFocus }: RowPanelProps) {
  const { t } = useTranslation()
  // The panel keeps its last row while it closes, so its text does not go away during the animation.
  const shown = useKept(row)
  return (
    <DetailDrawer
      open={row !== null}
      onClose={onClose}
      title={shown === null ? "" : actionWords(shown.action, t, shown.ledger)}
      description={t("audit.panel.about")}
      finalFocus={finalFocus}
      actions={shown === null ? null : <Actions row={shown} names={names} filters={filters} onFilter={onFilter} />}
    >
      {shown === null ? null : <RowBody key={`${shown.ledger}-${shown.row}`} row={shown} names={names} admin={admin} />}
    </DetailDrawer>
  )
}

// The list gives each fact of the row at once. The read of the row brings its values, and its end where
// an act ended after the list was read.
function RowBody({ row, names, admin }: { row: AuditRow; names: Names; admin: boolean }) {
  const { t } = useTranslation()
  const read = useQuery(entryQuery(row))
  const client = useQueryClient()
  // The account can no longer read this row, so the facts from the list go, and the list reads again.
  const denied = refused(read.error)
  useEffect(() => {
    if (denied) void client.resetQueries({ queryKey: keys.auditPages })
  }, [client, denied])
  if (read.error !== null && denied)
    return <PanelFailure problem={read.error} onRetry={() => void read.refetch()} busy={read.isFetching} />
  const now = read.data ?? row
  // The words of the server for a change of the settings, of records or of keys.
  const summary = now.ledger === "configuration" ? now.detail : undefined
  // A change of the settings and an override have more than the list gives, so the panel waits for it.
  const hasMore = now.revision != null || now.ledger === "overrides"
  let changes: ReactNode = null
  if (read.data === undefined) {
    if (read.error === null) changes = hasMore ? <Loading rows={3} className="h-8" /> : null
    else if (read.error.status === 404) changes = <p className="text-muted-foreground">{t("audit.panel.gone")}</p>
    else changes = <PanelFailure problem={read.error} onRetry={() => void read.refetch()} busy={read.isFetching} />
  } else if (now.revision != null) changes = <Changes entry={read.data} />
  return (
    <>
      <Facts row={now} names={names} />
      {now.hidden === true ? <p className="text-sm">{t("audit.panel.hidden")}</p> : null}
      {admin ? null : <p className="text-muted-foreground text-sm">{t("audit.panel.ofAdmins")}</p>}
      {changes === null ? null : now.revision == null ? (
        <div className="text-sm">{changes}</div>
      ) : (
        <Part title={t("revisions.panel.changes")}>{changes}</Part>
      )}
      <ServerText title={t("audit.panel.shown")} text={read.data?.shown} />
      <ServerText title={t(`audit.panel.${saidTitle(now)}`)} text={read.data?.said} />
      {summary ? (
        <Part title={t("revisions.panel.serverWords")}>
          <p className="text-muted-foreground wrap-anywhere">{summary}</p>
        </Part>
      ) : null}
    </>
  )
}

// In the change of a key, the text says what the person chose or stated.
const STATED: ReadonlySet<string> = new Set(["finish", "cancel-rollover", "state-server", "state-parent"])
const saidTitle = ({ ledger, action }: AuditRow) => (ledger === "overrides" && STATED.has(action) ? "stated" : "said")

function Part({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-4 text-sm">
      <h3 className="text-base font-semibold">{title}</h3>
      {children}
    </section>
  )
}

// A text of the server as the person of an override read it: plain text that keeps its lines. A DS record
// has no space to break at, so a line breaks anywhere. A row with no such text shows no heading.
function ServerText({ title, text }: { title: string; text: string | undefined }) {
  if (!text) return null
  return (
    <Part title={title}>
      <p className="wrap-anywhere whitespace-pre-wrap">{text}</p>
    </Part>
  )
}

// What a revision changed: its values, or the names alone where the audit holds no value.
function Changes({ entry }: { entry: AuditEntry }) {
  const { t } = useTranslation()
  if (entry.values !== undefined) return <KeptFiles values={entry.values} changed={entry.changed} />
  const what = entry.changed === undefined ? null : whatOf(entry.changed)
  const why = entry.outcome === "failed" ? "audit.panel.refused" : "revisions.panel.namesOnly"
  return (
    <>
      {what === null ? null : <Lines lines={what.all ?? what.short} />}
      <p className="text-muted-foreground">{t(what === null ? "revisions.panel.nothing" : why)}</p>
    </>
  )
}

function Facts({ row, names }: { row: AuditRow; names: Names }) {
  const { t } = useTranslation()
  const { key, color } = resultOf(row)
  const on = onWords(row, names, t)
  const more = row.ledger === "configuration" ? null : moreWords(row, t)
  const problem = problemWords(row, t)
  const way = row.how == null ? t("audit.panel.noWay") : wayWords(row.how, t)
  return (
    <dl className="grid grid-cols-[auto_minmax(0,1fr)] items-baseline gap-x-6 gap-y-2 text-sm">
      <Fact label={t("audit.column.when")}>
        <time dateTime={new Date(row.at * 1000).toISOString()} className="tabular-nums">
          {timeWords(row)}
        </time>
      </Fact>
      <Fact label={t("audit.column.who")}>{whoWords(row, t)}</Fact>
      <Fact label={t("audit.panel.way")}>{way}</Fact>
      {/* The server gives the three below to an administrator alone. */}
      {row.actor != null && row.actor !== row.actor_name ? (
        <Fact label={t("audit.panel.account")} mono>
          {row.actor}
        </Fact>
      ) : null}
      {row.credential == null ? null : (
        <Fact label={t(row.how === "token" ? "audit.panel.token" : "audit.panel.session")} mono>
          {row.credential}
        </Fact>
      )}
      {row.client == null ? null : (
        <Fact label={t("audit.panel.address")} mono>
          {row.client}
        </Fact>
      )}
      {on === null ? null : (
        <Fact label={t("audit.column.on")} mono={on.mono}>
          {row.revision == null ? (
            on.text
          ) : (
            <NavLink {...revisionHref(row.revision)} className="underline underline-offset-4">
              {on.text}
            </NavLink>
          )}
        </Fact>
      )}
      {row.action === "end-session" && row.detail != null ? (
        <Fact label={t("audit.panel.ended")} mono>
          {row.detail}
        </Fact>
      ) : null}
      {more === null ? null : <Fact label={t("audit.panel.more")}>{more}</Fact>}
      <Fact label={t("audit.column.result")}>
        <span className={RESULT_CLASS[color]}>{t(key)}</span>
        {problem === null ? null : <p className="text-muted-foreground mt-1">{problem}</p>}
      </Fact>
    </dl>
  )
}

function Fact({ label, mono = false, children }: { label: string; mono?: boolean; children: ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className={mono ? "font-mono text-[0.9em] wrap-anywhere" : "wrap-anywhere"}>{children}</dd>
    </>
  )
}

// The filters that the row offers: its person, its action and what it was done to. One that is on already
// is not in the menu, and a row with none has no menu.
function Actions({
  row,
  names,
  filters,
  onFilter,
}: { row: AuditRow } & Pick<RowPanelProps, "names" | "filters" | "onFilter">) {
  const { t } = useTranslation()
  const { actor_name: who, action, object } = row
  const ofObject = withObjectOf(filters, row)
  const items: { text: string; next: AuditFilters }[] = []
  if (who != null && who !== filters.who)
    items.push({ text: t("audit.panel.byWho", { who }), next: { ...filters, who } })
  if (action !== filters.action)
    items.push({
      text: t("audit.panel.byAction", { action: actionWords(action, t, filters.ledger) }),
      next: { ...filters, action },
    })
  if (object != null && JSON.stringify(ofObject) !== JSON.stringify(filters))
    items.push({
      text: t("audit.panel.byObject", { on: onWords(row, names, t)?.text ?? object }),
      next: ofObject,
    })
  if (items.length === 0) return null
  return (
    <DrawerActions label={t("audit.panel.actions")}>
      {items.map(({ text, next }) => (
        <DropdownMenuItem key={text} onClick={() => onFilter(next)}>
          {text}
        </DropdownMenuItem>
      ))}
    </DrawerActions>
  )
}
