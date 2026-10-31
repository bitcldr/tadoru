"use client"

import { useId, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Field, FieldLabel } from "@/components/ui/field"
import { useSession } from "@/contexts/session"
import { clearColumn, type ClearColumn } from "@/lib/api/queries"
import { failed, failedPhrase, info, saved } from "@/lib/feedback/toast"
import { clearedPhrases, clearWords, isStillClearing, readsAgain } from "@/features/query-log/clear"
import { canWrite } from "@/lib/session/store"

const COLUMNS: readonly ClearColumn[] = ["name", "client"]

// "Clear": a menu with "Clear the names" and "Clear the devices". Only an
// operator and an admin see it, because the server refuses a viewer. Each
// item asks first, with a box that also clears the top lists of the
// overview. After the clear, a toast counts the rows, and the page reads the
// rows again.
export function ClearLog({ onCleared }: { onCleared: () => void }) {
  const { t } = useTranslation()
  const session = useSession()
  const [asked, setAsked] = useState<ClearColumn | null>(null)
  // The column of the last question, kept while the dialog closes, so its
  // words do not go blank during the close animation.
  const [shown, setShown] = useState<ClearColumn>("name")
  const [purge, setPurge] = useState(false)
  const [running, setRunning] = useState(false)
  const purgeId = useId()

  if (!session || !canWrite(session.identity.role)) return null

  const ask = (column: ClearColumn) => {
    setShown(column)
    setPurge(false)
    setAsked(column)
  }

  // The clear gets no signal, so it runs to its end after the page closed.
  // Its toast still says what changed, because the rows changed.
  const run = async (column: ClearColumn, alsoLists: boolean) => {
    setRunning(true)
    const result = await clearColumn(column, alsoLists)
    setRunning(false)
    if (result.ok) {
      const { message, still } = clearedPhrases(result.data)
      saved(t(message.key, message.values))
      if (still) info(t(still.key, still.values))
    } else if (isStillClearing(result.problem)) {
      failedPhrase(t("queries.clear.stillClearing"))
    } else {
      failed(result.problem, t)
    }
    if (readsAgain(result.ok ? null : result.problem)) onCleared()
  }

  const words = clearWords(shown)

  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger render={<Button variant="outline" size="sm" disabled={running} />}>
          {t("queries.clear.menu")}
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-auto">
          {COLUMNS.map((column) => (
            <DropdownMenuItem key={column} variant="destructive" onClick={() => ask(column)}>
              {t(clearWords(column).item)}
            </DropdownMenuItem>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
      <Ask
        open={asked !== null}
        onOpenChange={(open) => {
          if (!open) setAsked(null)
        }}
        question={t(words.question)}
        description={t(words.description)}
        action={t(words.button)}
        onConfirm={() => void run(shown, purge)}
      >
        <Field orientation="horizontal">
          <Checkbox id={purgeId} checked={purge} onCheckedChange={(next) => setPurge(next === true)} />
          <FieldLabel htmlFor={purgeId} className="font-normal">
            {t(words.purge)}
          </FieldLabel>
        </Field>
      </Ask>
    </>
  )
}
