"use client"

import { useId, useState } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { type ChangeLines, type FileLine, lineParts, MARKS, type What } from "@/features/history/changes"

type WhatCellProps = {
  summary: string
  what: What | null
  // The id of the revision number of the row, which "Show all changes"
  // points to, as "Roll back to this" does.
  describedBy: string
}

// The What of one revision: the summary of the server, then each file that
// the revision changed, with the settings that changed in it. A long list
// shows its start, and "Show all changes" opens the rest in place. A row
// without `changed` shows the summary alone. A long name with no space
// breaks anywhere, so it never widens the table.
export function WhatCell({ summary, what, describedBy }: WhatCellProps) {
  const { t } = useTranslation()
  const listId = useId()
  const [open, setOpen] = useState(false)
  if (what === null) return <span>{summary}</span>
  const lines = open && what.all ? what.all : what.short
  return (
    <div className="flex min-w-0 flex-col gap-1 [overflow-wrap:anywhere]">
      <span>{summary}</span>
      <Lines id={listId} lines={lines} />
      {what.all ? (
        <Button
          variant="link"
          size="sm"
          className="h-auto self-start p-0 text-left whitespace-normal"
          aria-expanded={open}
          aria-controls={listId}
          aria-describedby={describedBy}
          onClick={() => setOpen(!open)}
        >
          {t(open ? "revisions.change.showFewer" : "revisions.change.showAll")}
        </Button>
      ) : null}
    </div>
  )
}

function Lines({ id, lines }: { id: string; lines: ChangeLines }) {
  const { t } = useTranslation()
  return (
    <ul id={id} role="list" className="text-muted-foreground flex flex-col gap-0.5">
      {lines.lines.map((line) => (
        <li key={line.text.values.file}>
          <Line line={line} />
          {line.more ? <> {t(line.more.key, line.more.values)}</> : null}
        </li>
      ))}
      {lines.more ? <li>{t(lines.more.key, lines.more.values)}</li> : null}
    </ul>
  )
}

// The text of the line with the names cut out of it, so that a name is
// never read as markup. A file name and setting names take the mono face,
// one step smaller, so that a line keeps the size of the text around it.
// The preview of a rollback shows its files with it too.
export function Line({ line }: { line: FileLine }) {
  const { t } = useTranslation()
  const marked = t(line.text.key, { ...line.text.values, ...MARKS })
  return lineParts(marked, line.text.values).map((part, index) =>
    part.kind === "text" ? (
      <span key={index}>{part.text}</span>
    ) : (
      <span key={index} className="font-mono text-[0.9em]">
        {part.text}
      </span>
    ),
  )
}
