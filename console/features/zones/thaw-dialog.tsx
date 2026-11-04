import { useEffect, useId, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Field, FieldContent, FieldDescription, FieldLabel } from "@/components/ui/field"
import type { Problem } from "@/lib/api/problem"

type ThawProps = {
  open: boolean
  onOpenChange: (open: boolean) => void
  name: string
  busy: boolean
  // The words of the server for a refusal (a 422 names the file and line), and
  // whether the outcome is unknown, which keeps the key.
  problem: Problem | null
  unknown: boolean
  onThaw: (serialBump: boolean) => void
}

// "Thaw": one checkbox, "Move the serial forward". The form lives inside the
// dialog, so closing it drops the choice. A refusal keeps the dialog open.
export function ThawDialog({ open, onOpenChange, busy, ...rest }: ThawProps) {
  return (
    <Dialog open={open} onOpenChange={(next) => (busy ? undefined : onOpenChange(next))}>
      <DialogContent showCloseButton={false} className="sm:max-w-md">
        <ThawForm busy={busy} onClose={() => onOpenChange(false)} {...rest} />
      </DialogContent>
    </Dialog>
  )
}

function ThawForm({
  name,
  busy,
  problem,
  unknown,
  onThaw,
  onClose,
}: Omit<ThawProps, "open" | "onOpenChange"> & { onClose: () => void }) {
  const { t } = useTranslation()
  const [bump, setBump] = useState(false)
  const id = useId()
  const problemId = `${id}-problem`
  // A refusal moves the focus to the words of the server.
  useEffect(() => {
    if (problem !== null) document.getElementById(problemId)?.focus()
  }, [problem, problemId])
  return (
    <>
      <DialogHeader>
        <DialogTitle className="font-semibold">{t("zones.thawTitle", { name })}</DialogTitle>
        <DialogDescription>{t("zones.thawDescription")}</DialogDescription>
      </DialogHeader>
      <ProblemLines problem={problem} id={problemId} />
      {unknown ? (
        <p role="alert" className="text-crimson text-sm font-medium">
          {t("zones.thawUnknown")}
        </p>
      ) : null}
      <Field orientation="horizontal">
        <Checkbox
          id={id}
          checked={bump}
          disabled={busy}
          onCheckedChange={(next) => setBump(next === true)}
          aria-describedby={`${id}-help`}
        />
        <FieldContent>
          <FieldLabel htmlFor={id}>{t("zones.serialBump")}</FieldLabel>
          <FieldDescription id={`${id}-help`}>{t("zones.serialBumpHelp")}</FieldDescription>
        </FieldContent>
      </Field>
      <DialogFooter>
        <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
          {t("feedback.cancel")}
        </Button>
        <Button type="button" disabled={busy} aria-busy={busy} onClick={() => onThaw(bump)}>
          {t("zones.thaw")}
        </Button>
      </DialogFooter>
    </>
  )
}
