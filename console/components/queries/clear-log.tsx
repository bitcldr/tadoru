"use client"

import { useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Field, FieldLabel } from "@/components/ui/field"
import { useSession } from "@/contexts/session"
import { clearColumn, type ClearColumn } from "@/lib/api/queries"
import { failed, info, saved } from "@/lib/feedback/toast"
import { clearedPhrases, clearWords, readsAgain } from "@/lib/queries/clear"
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
  const cancelRef = useRef<HTMLButtonElement>(null)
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
      <AlertDialog
        open={asked !== null}
        onOpenChange={(open) => {
          if (!open) setAsked(null)
        }}
      >
        {/* The focus starts on Cancel, so a key press by mistake clears nothing. */}
        <AlertDialogContent initialFocus={cancelRef}>
          <AlertDialogHeader>
            <AlertDialogTitle>{t(words.question)}</AlertDialogTitle>
            <AlertDialogDescription>{t(words.description)}</AlertDialogDescription>
          </AlertDialogHeader>
          <Field orientation="horizontal">
            <Checkbox id={purgeId} checked={purge} onCheckedChange={(next) => setPurge(next === true)} />
            <FieldLabel htmlFor={purgeId} className="font-normal">
              {t(words.purge)}
            </FieldLabel>
          </Field>
          <AlertDialogFooter>
            <AlertDialogCancel ref={cancelRef}>{t("feedback.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                setAsked(null)
                void run(shown, purge)
              }}
            >
              {t(words.button)}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}
