import { useMutation } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { type FormEvent, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { type PairError, type PairField, pairOutcome } from "@/features/settings/pair-outcome"
import { pkcs12Change } from "@/features/settings/reads"
import { missingValue } from "@/features/settings/secret-row"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { runSecret } from "@/lib/api/secret-change"
import { historyHref } from "@/lib/drafts/form"
import { problemText } from "@/lib/feedback/problem-message"
import { notify } from "@/lib/feedback/toast"
import { takesDone } from "@/lib/form-close"

type DrawerProps = {
  open: boolean
  // The tag of the read of node.toml, which the change sends in If-Match. While the form has no
  // tag, as after a save until its read again answers, the drawer sends nothing.
  etag: string | undefined
  onClose: () => void
}

// "Change the file and its password" in the form drawer: a new PKCS #12 file and the password that
// opens it, in one request, so both come into force in one revision. The two values live in the
// state of the form alone, and go when the drawer closes.
export function PairDrawer({ open, etag, onClose }: DrawerProps) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  return (
    <FormDrawer
      open={open}
      title={t("settings.pkcs12.title")}
      description={t("settings.pkcs12.description")}
      onClose={onClose}
    >
      <PairForm open={open} etag={etag} busy={busy} setBusy={setBusy} onClose={onClose} />
    </FormDrawer>
  )
}

type FormProps = DrawerProps & { busy: boolean; setBusy: (busy: boolean) => void }

const FILE_ID = "pkcs12-pair-file"
const PASSWORD_ID = "pkcs12-pair-password"

function PairForm({ open, etag, busy, setBusy, onClose }: FormProps) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const { mutateAsync, reset } = useMutation(pkcs12Change())
  const alive = useUnmountSignal()
  const [file, setFile] = useState("")
  const [password, setPassword] = useState("")
  const [missing, setMissing] = useState<PairField[]>([])
  const [error, setError] = useState<PairError | null>(null)

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!takesDone(open) || busy || etag === undefined) return
    const empty: PairField[] = [
      ...(missingValue(file) ? (["file"] as const) : []),
      ...(missingValue(password) ? (["password"] as const) : []),
    ]
    setMissing(empty)
    if (empty.length > 0) return
    setError(null)
    setBusy(true)
    const answer = await runSecret(mutateAsync, reset, { file, password, etag })
    setBusy(false)
    const outcome = pairOutcome(answer)
    notify(outcome.notices, t, (revision) => ({
      label: t("settings.showInHistory"),
      onClick: () => void navigate(historyHref(revision)),
    }))
    if (outcome.close) {
      if (!alive().aborted) onClose()
      return
    }
    setError(outcome.error)
  }

  // The lines under an input: a missing value, then the words of the server or of the console that
  // name it.
  function fieldError(field: PairField): string[] | null {
    if (missing.includes(field)) {
      return [t(field === "file" ? "settings.pkcs12.missingFile" : "settings.secret.missing")]
    }
    if (error?.kind === "server" && error.field === field) {
      const lead = error.lead === null ? [] : [t(error.lead.key, error.lead.values)]
      return [...lead, problemText(error.problem, t)]
    }
    if (error?.kind === "phrase" && error.field === field) return [t(error.phrase.key, error.phrase.values)]
    return null
  }
  const waits = etag === undefined
  const fileError = fieldError("file")
  const passwordError = fieldError("password")

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <Field data-invalid={fileError !== null || undefined}>
          <FieldLabel htmlFor={FILE_ID}>{t("settings.pkcs12.file")}</FieldLabel>
          <Input
            id={FILE_ID}
            className="font-mono"
            autoComplete="off"
            spellCheck={false}
            value={file}
            disabled={busy}
            aria-invalid={fileError !== null || undefined}
            aria-describedby={`${FILE_ID}-help`}
            onChange={(event) => {
              setFile(event.target.value)
              setMissing((fields) => fields.filter((field) => field !== "file"))
            }}
          />
          <FieldDescription id={`${FILE_ID}-help`}>{t("settings.pkcs12.fileHelp")}</FieldDescription>
          {fileError !== null ? (
            <FieldError>
              <Lines lines={fileError} />
            </FieldError>
          ) : null}
        </Field>
        <Field data-invalid={passwordError !== null || undefined}>
          <FieldLabel htmlFor={PASSWORD_ID}>{t("settings.pkcs12.password")}</FieldLabel>
          <Input
            id={PASSWORD_ID}
            type="password"
            autoComplete="new-password"
            value={password}
            disabled={busy}
            aria-invalid={passwordError !== null || undefined}
            aria-describedby={`${PASSWORD_ID}-help`}
            onChange={(event) => {
              setPassword(event.target.value)
              setMissing((fields) => fields.filter((field) => field !== "password"))
            }}
          />
          <FieldDescription id={`${PASSWORD_ID}-help`}>{t("settings.pkcs12.passwordHelp")}</FieldDescription>
          {passwordError !== null ? (
            <FieldError>
              <Lines lines={passwordError} />
            </FieldError>
          ) : null}
        </Field>
        <FormError error={error} busy={busy || waits} />
      </FormDrawerBody>
      <FormDrawerFooter edited={file !== "" || password !== ""} sending={busy}>
        <FormDrawerCancel />
        <Button type="submit" disabled={busy || waits} aria-busy={busy}>
          {busy ? t("settings.saving") : t("settings.pkcs12.save")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}

function Lines({ lines }: { lines: readonly string[] }) {
  return lines.map((line, index) => <p key={index}>{line}</p>)
}

// The words of a change that did not close the drawer and that name no input. "Try again" sends
// the same file and password again.
function FormError({ error, busy }: { error: PairError | null; busy: boolean }) {
  const { t } = useTranslation()
  if (error === null || error.kind === "server" || (error.kind === "phrase" && error.field !== null)) return null
  return (
    <div className="flex flex-col items-start gap-2">
      {error.kind === "failure" ? (
        <ProblemLines problem={error.problem} />
      ) : (
        <p role="alert" className="text-crimson text-sm">
          {t(error.phrase.key, error.phrase.values)}
        </p>
      )}
      {error.retry ? (
        <Button type="submit" variant="outline" size="sm" disabled={busy}>
          {t("feedback.tryAgain")}
        </Button>
      ) : null}
    </div>
  )
}
