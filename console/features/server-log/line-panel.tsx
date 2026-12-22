import type { ReactNode } from "react"
import { useTranslation } from "react-i18next"

import { DetailDrawer, DrawerActions } from "@/components/forms/side-drawer"
import { DropdownMenuItem } from "@/components/ui/dropdown-menu"
import { LevelMark } from "@/features/server-log/level-mark"
import { fullTime, messageOf } from "@/features/server-log/lines"
import { useKept } from "@/hooks/use-kept"
import { useNow } from "@/hooks/use-now"
import type { LogLine } from "@/lib/api/logs"
import { failedPhrase, saved } from "@/lib/feedback/toast"
import { formatAgo } from "@/lib/format"

type LinePanelProps = {
  // The line of the open panel, or null while it is closed.
  line: LogLine | null
  // The time of the open, in epoch milliseconds, from the click or the key.
  openedAt: number
  // "Show only this source", or null where the page already does.
  onSource: ((source: string) => void) | null
  onClose: () => void
  finalFocus: () => HTMLElement | null
}

// One line of the server log in full, in the drawer of one item: its level, its time and its source,
// its message, and the line as the log wrote it. The panel keeps its line while a poll moves the rows.
export function LinePanel({ line, openedAt, onSource, onClose, finalFocus }: LinePanelProps) {
  const { t } = useTranslation()
  // The panel keeps its last line while it closes, so its text does not go away during the animation.
  const shown = useKept(line)
  const now = Math.max(useNow(line !== null), openedAt)
  return (
    <DetailDrawer
      open={line !== null}
      onClose={onClose}
      title={t("serverLog.panel.title")}
      description={t("serverLog.panel.about")}
      finalFocus={finalFocus}
      actions={shown === null ? null : <LineActions line={shown} onSource={onSource} />}
    >
      {shown === null ? null : <LineBody line={shown} now={now} />}
    </DetailDrawer>
  )
}

function LineBody({ line, now }: { line: LogLine; now: number }) {
  const { t, i18n } = useTranslation()
  const message = messageOf(line)
  return (
    <>
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 text-sm">
        <dt className="text-muted-foreground">{t("serverLog.column.level")}</dt>
        <dd>
          <LevelMark level={line.level}>{t(`serverLog.level.${line.level}`)}</LevelMark>
        </dd>
        <dd className="text-muted-foreground col-start-2">{t(`serverLog.levelInfo.${line.level}`)}</dd>
        <dt className="text-muted-foreground">{t("serverLog.column.time")}</dt>
        <dd className="flex flex-wrap gap-x-2 tabular-nums">
          <time dateTime={new Date(line.at_ms).toISOString()}>{fullTime(line.at_ms)}</time>
          <span className="text-muted-foreground">{formatAgo(line.at_ms, now, i18n.language)}</span>
        </dd>
        <dt className="text-muted-foreground">{t("serverLog.source")}</dt>
        <dd className="font-mono wrap-anywhere">{line.target}</dd>
      </dl>
      {/* A line that the page cannot take apart, such as one of JSON, is its own message. */}
      {message === line.line ? null : (
        <Part title={t("serverLog.column.message")}>
          <p className="wrap-anywhere whitespace-pre-wrap">{message}</p>
        </Part>
      )}
      <Part title={t("serverLog.panel.whole")}>
        <p dir="ltr" className="bg-muted rounded-lg p-3 font-mono wrap-anywhere whitespace-pre-wrap">
          {line.line}
        </p>
      </Part>
    </>
  )
}

function Part({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-2 text-sm">
      <h3 className="text-base font-semibold">{title}</h3>
      {children}
    </section>
  )
}

// What the user can do with the line. The clipboard needs a secure context, so a page over plain HTTP
// has no "Copy this line", and the user selects the text. A line with nothing to do has no menu.
function LineActions({ line, onSource }: { line: LogLine } & Pick<LinePanelProps, "onSource">) {
  const { t } = useTranslation()
  const canCopy = typeof navigator !== "undefined" && navigator.clipboard !== undefined
  if (onSource === null && !canCopy) return null
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(line.line)
      saved(t("serverLog.panel.copied"))
    } catch {
      failedPhrase(t("serverLog.panel.copyFailed"))
    }
  }
  return (
    <DrawerActions label={t("serverLog.panel.actions")}>
      {onSource === null ? null : (
        <DropdownMenuItem onClick={() => onSource(line.target)}>{t("serverLog.panel.bySource")}</DropdownMenuItem>
      )}
      {canCopy ? <DropdownMenuItem onClick={() => void copy()}>{t("serverLog.panel.copy")}</DropdownMenuItem> : null}
    </DrawerActions>
  )
}
