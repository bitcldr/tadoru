import { Fragment } from "react"
import { useTranslation } from "react-i18next"

import { type ChangeLines, type FileLine, lineParts, MARKS, type What } from "@/features/history/changes"
import { SettingName } from "@/features/history/setting-name"

// The What of one revision in the table: the start of the list of its files, with the settings that
// changed in each. A row without `changed` shows the words of the server. The panel of the revision has
// the rest. A long name with no space breaks anywhere, so it never widens the table.
export function WhatCell({ summary, what }: { summary: string; what: What | null }) {
  if (what === null) return <span className="line-clamp-3 [overflow-wrap:anywhere]">{summary}</span>
  return <Lines lines={what.short} />
}

export function Lines({ lines }: { lines: ChangeLines }) {
  const { t } = useTranslation()
  return (
    <ul role="list" className="flex min-w-0 flex-col gap-0.5 [overflow-wrap:anywhere]">
      {lines.lines.map((line) => (
        <li key={line.text.values.file}>
          <Line line={line} />
          {line.more ? <> {t(line.more.key, line.more.values)}</> : null}
        </li>
      ))}
      {lines.more ? <li className="text-muted-foreground">{t(lines.more.key, lines.more.values)}</li> : null}
    </ul>
  )
}

// The text of the line with the names cut out of it, so that a name is
// never read as markup. A file name takes the mono face,
// one step smaller, so that a line keeps the size of the text around it.
// A setting shows the words of its page.
// The preview of a rollback shows its files with it too.
export function Line({ line }: { line: FileLine }) {
  const { t } = useTranslation()
  const file = String(line.text.values.file ?? "")
  const marked = t(line.text.key, { ...line.text.values, ...MARKS })
  return lineParts(marked, line.text.values).map((part, index) =>
    part.kind === "text" ? (
      <span key={index}>{part.text}</span>
    ) : part.kind === "settings" ? (
      <span key={index}>
        {part.text.split(", ").map((setting, place) => (
          <Fragment key={setting}>
            {place > 0 ? ", " : null}
            <SettingName file={file} setting={setting} />
          </Fragment>
        ))}
      </span>
    ) : (
      <span key={index} className="font-mono text-[0.9em]">
        {part.text}
      </span>
    ),
  )
}
