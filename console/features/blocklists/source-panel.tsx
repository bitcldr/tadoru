import type { ReactNode } from "react"
import { useTranslation } from "react-i18next"

import type { MenuItem } from "@/components/forms/list-parts"
import { DetailDrawer, DrawerActions } from "@/components/forms/side-drawer"
import { DropdownMenuItem } from "@/components/ui/dropdown-menu"
import type { JoinedRow } from "@/features/blocklists/edits"
import { actionOf } from "@/features/blocklists/sources"
import { NextRead, STATE_CLASS, TroubleLines } from "@/features/blocklists/table"
import {
  attemptOf,
  countParts,
  fetchedPhrase,
  intervalPhrase,
  lastReadTime,
  stateInfoKey,
  stateOf,
  troubleLines,
  unreadParts,
} from "@/features/blocklists/view"
import { useKept } from "@/hooks/use-kept"
import type { SourceReport } from "@/lib/api/blocklists"
import { formatBytes, formatCount } from "@/lib/format"
import type { Phrase } from "@/lib/phrase"
import type { Role } from "@/lib/session/store"

type SourcePanelProps = {
  // The list of the open panel, or null while it is closed.
  row: JoinedRow | null
  role: Role
  // The items of the menu of the row.
  itemsOf: (row: JoinedRow) => readonly MenuItem[]
  // Closes the panel for an item that opens a form or a question, or that changes the draft. The focus
  // then goes on to what the item opened. "Refresh" leaves the panel open.
  onLeave: () => void
  onClose: () => void
  // Where the focus goes as the panel closes.
  finalFocus: () => HTMLElement | boolean | null
}

// One list in full, in the drawer of one item: what it does now and why, where it is, when the server
// reads it, and the counts of its copy. The menu of the row is at the bottom.
export function SourcePanel({ row, role, itemsOf, onLeave, onClose, finalFocus }: SourcePanelProps) {
  const { t } = useTranslation()
  // The panel keeps its last list while it closes, so its text does not go away during the animation.
  const shown = useKept(row)
  const items = shown === null ? [] : itemsOf(shown)
  return (
    <DetailDrawer
      open={row !== null}
      onClose={onClose}
      title={<span className="font-mono">{String(shown?.entry.id ?? "")}</span>}
      description={t("blocklists.panel.about")}
      finalFocus={finalFocus}
      actions={
        items.length === 0 ? null : (
          <DrawerActions label={t("blocklists.panel.actions")}>
            {items.map((item) => (
              <DropdownMenuItem
                key={item.label}
                variant={item.destructive ? "destructive" : "default"}
                disabled={item.disabled}
                onClick={() => {
                  if (!item.stays) onLeave()
                  item.onClick()
                }}
              >
                {item.label}
              </DropdownMenuItem>
            ))}
          </DrawerActions>
        )
      }
    >
      {shown === null ? null : (
        <>
          <Facts row={shown} role={role} />
          {shown.report?.serving ? <Copy serving={shown.report.serving} /> : null}
        </>
      )}
    </DetailDrawer>
  )
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 wrap-anywhere tabular-nums">{children}</dd>
    </>
  )
}

function Facts({ row, role }: { row: JoinedRow; role: Role }) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  const { report } = row
  const say = (phrase: Phrase) => t(phrase.key, phrase.values)
  const word = report === null ? null : stateOf(report)
  const info = report === null || word === null ? null : stateInfoKey(word, report.action)
  const interval = intervalPhrase(report?.interval_minutes)
  const last = report?.last_attempt
  const lines = report === null ? [] : troubleLines(report, role)
  return (
    <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 text-sm">
      <Fact label={t("blocklists.state")}>
        {word === null ? (
          <span className="text-muted-foreground">{t("blocklists.notReadYet")}</span>
        ) : (
          <span className={STATE_CLASS[word.color]}>{say(word)}</span>
        )}
        {info === null ? null : <p className="text-muted-foreground mt-1">{t(info)}</p>}
        {lines.length > 0 ? (
          <div className="mt-2">
            <TroubleLines lines={lines} />
          </div>
        ) : null}
      </Fact>
      <Fact label={t("blocklists.dialog.action")}>{t(`blocklists.dialog.actionOf.${actionOf(row.entry.action)}`)}</Fact>
      <Fact label={t("blocklists.review.where")}>
        <span className="font-mono">{row.origin}</span>
      </Fact>
      {report === null ? null : (
        <>
          <Fact label={t("blocklists.rules")}>{formatCount(report.serving?.rules ?? 0, lang)}</Fact>
          <Fact label={t("blocklists.size")}>{formatBytes(report.serving?.bytes ?? 0, lang)}</Fact>
          <Fact label={t("blocklists.lastRead")}>
            <span className="flex flex-wrap gap-x-2">
              {lastReadTime(last)}
              <span className="text-muted-foreground">{say(attemptOf(last))}</span>
            </span>
          </Fact>
          <Fact label={t("blocklists.nextRead")}>
            <span className="flex flex-wrap gap-x-2">
              <NextRead source={report} />
              {interval === null ? null : <span className="text-muted-foreground">{say(interval)}</span>}
            </span>
          </Fact>
          {last?.same_body_as ? (
            <Fact label={t("blocklists.panel.copy")}>{t("blocklists.sameAs", { id: last.same_body_as })}</Fact>
          ) : null}
        </>
      )}
    </dl>
  )
}

// The counts of the copy that the list serves, those above 0, with the shapes of rule that the server
// cannot read, and the time of the copy.
function Copy({ serving }: { serving: NonNullable<SourceReport["serving"]> }) {
  const { t } = useTranslation()
  const say = (phrase: Phrase) => t(phrase.key, phrase.values)
  const counts = countParts(serving.counts)
  const unread = unreadParts(serving.counts.unread)
  const fetched = fetchedPhrase(serving)
  if (counts.length === 0 && fetched === null) return null
  return (
    <section className="flex flex-col gap-2 border-t pt-4 text-sm tabular-nums">
      <h3 className="font-semibold">{fetched === null ? t("blocklists.details") : t(fetched.key, fetched.values)}</h3>
      <ul className="flex flex-col gap-0.5">
        {counts.map((part) => (
          <li key={part.key}>
            {say(part)}
            {/* The kinds of the rules that the server cannot read follow their count. */}
            {part.key === "blocklists.counts.unsupported" && unread.length > 0 ? (
              <ul className="text-muted-foreground flex flex-col gap-0.5 pt-0.5 pl-4">
                {unread.map((kind) => (
                  <li key={kind.key}>{say(kind)}</li>
                ))}
              </ul>
            ) : null}
          </li>
        ))}
      </ul>
    </section>
  )
}
