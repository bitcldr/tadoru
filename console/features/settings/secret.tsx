import { RiErrorWarningLine } from "@remixicon/react"
import { useMutation, useQuery } from "@tanstack/react-query"
import { type FormEvent, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Loading, ProblemLines } from "@/components/feedback/states"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { HelpTip } from "@/components/forms/help-tip"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { CONTROL, LABEL, ROW, TEXT } from "@/features/settings/field"
import { settingId, settingRowId } from "@/features/settings/find"
import { PairDrawer } from "@/features/settings/pair-drawer"
import { nodeSecretsQuery, secretClearChange, secretWriteChange } from "@/features/settings/reads"
import { type SecretError, secretOutcome } from "@/features/settings/secret-outcome"
import {
  missingValue,
  readsSecrets,
  secretRead,
  secretRow,
  type SecretAction,
  type SecretState,
  type UnreadableWhy,
} from "@/features/settings/secret-row"
import { useKept } from "@/hooks/use-kept"
import { usePageHide } from "@/hooks/use-page-hide"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { Problem } from "@/lib/api/problem"
import { runSecret } from "@/lib/api/secret-change"
import type { Secret } from "@/lib/drafts/fields"
import { problemText } from "@/lib/feedback/problem-message"
import { notify } from "@/lib/feedback/toast"
import { takesDone } from "@/lib/form-close"
import { formatHourOfDate } from "@/lib/format"
import type { Session } from "@/lib/session/store"
import { cn } from "@/lib/utils"

// The row of a secret, after the field that it follows. It takes the two columns of a field: the
// label with its help and the short text on the left, and the state and the buttons on the right.
// It is no field of the draft: its value never goes to the draft, the review, the save bar or the
// leave guard. A viewer sends no read, and a server without the routes (404) shows no row. `etag`
// is the tag of the read of the form, which the change of a PKCS #12 file with its password sends.
export function SecretRow({ secret, session, etag }: { secret: Secret; session: Session | null; etag?: string }) {
  const { t } = useTranslation()
  const reads = readsSecrets(session)
  const query = useQuery({ ...nodeSecretsQuery(), enabled: reads })
  const row = secretRow(secret.name, session, secretRead(query.data, (query.error as Problem | null) ?? null))
  const [form, setForm] = useState<"set" | "change" | null>(null)
  const [pair, setPair] = useState(false)
  const [asking, setAsking] = useState(false)
  const clear = useMutation(secretClearChange())
  if (row.kind === "hidden") return null

  const field = { file: secret.file, key: secret.name }
  const id = settingId(field)
  const names = `settingsFields.${secret.file}.${secret.name}`
  const label = t(`${names}.label`)
  const short = t(`${names}.short`)
  const help = t(`${names}.help`)

  async function onClear() {
    const answer = await clear.mutateAsync({ name: secret.name })
    notify(secretOutcome("clear", answer).notices, t)
  }

  function onAction(action: SecretAction) {
    if (action === "clear") setAsking(true)
    else if (action === "pair") setPair(true)
    else setForm(action)
  }

  return (
    // The row takes the focus where the search box opens the secret (features/settings/use-find.ts).
    <Field id={settingRowId(field)} aria-labelledby={`${id}-label`} className={cn(ROW, "border-l-transparent")}>
      <div className={LABEL}>
        <FieldLabel id={`${id}-label`}>{label}</FieldLabel>
        {help !== short ? <HelpTip label={label} help={help} about={t("settings.about", { label })} /> : null}
      </div>
      <div className={CONTROL}>
        {row.kind === "viewer" ? (
          <p className="text-muted-foreground text-sm">{t("settings.secret.viewer")}</p>
        ) : row.kind === "loading" ? (
          <div className="w-full max-w-sm">
            <Loading rows={1} className="h-6" />
          </div>
        ) : row.kind === "failed" ? (
          <div role="alert" className="flex flex-col items-start gap-2 text-sm">
            <p className="text-crimson">{t("settings.secret.unread")}</p>
            <p className="text-muted-foreground break-words">{problemText(row.problem, t)}</p>
            <Button variant="outline" size="sm" disabled={query.isFetching} onClick={() => void query.refetch()}>
              {t("feedback.tryAgain")}
            </Button>
          </div>
        ) : (
          <>
            <StateLine shown={row} />
            {row.adminOnly ? <p className="text-muted-foreground text-sm">{t("settings.secret.adminOnly")}</p> : null}
            {row.actions.length > 0 ? (
              <div className="flex flex-wrap gap-2">
                {row.actions.map((action, index) => (
                  // Keyed by place, so the first button keeps the focus when a set or a clear
                  // changes the actions under it.
                  <Button
                    key={index}
                    // The first button takes the focus where the search box opens the secret.
                    id={index === 0 ? id : undefined}
                    variant="outline"
                    size="sm"
                    disabled={clear.isPending}
                    onClick={() => onAction(action)}
                  >
                    {t(ACTION_WORDS[action])}
                  </Button>
                ))}
              </div>
            ) : null}
          </>
        )}
      </div>
      <div className={TEXT}>
        <FieldDescription>{short}</FieldDescription>
      </div>
      <SecretDrawer
        secret={secret}
        label={label}
        mode={form}
        shown={row.kind === "state" ? row : null}
        onClose={() => setForm(null)}
      />
      {row.kind === "state" && row.actions.includes("pair") ? (
        <PairDrawer open={pair} etag={etag} onClose={() => setPair(false)} />
      ) : null}
      <Ask
        open={asking}
        onOpenChange={setAsking}
        question={t(`settings.secret.clearAsk.${secret.name}`)}
        description={t(`settings.secret.clearDescription.${secret.name}`)}
        action={t("settings.secret.clear")}
        onConfirm={() => void onClear()}
        // A clear takes "Clear password" away, so the focus goes to the first button of the row,
        // which stays.
        finalFocus={() => document.getElementById(id)}
      />
    </Field>
  )
}

const ACTION_WORDS: Record<SecretAction, string> = {
  set: "settings.secret.setButton",
  change: "settings.secret.change",
  pair: "settings.pkcs12.button",
  clear: "settings.secret.clear",
}

// The state of the secret as the last read gave it.
type Shown = { state: SecretState; changedAt: number | null; why: UnreadableWhy | null }

const UNREADABLE_WORDS: Record<UnreadableWhy, string> = {
  file: "settings.secret.unreadable",
  directory: "settings.secret.unreadableDirectory",
  unsettled: "settings.secret.unreadableUnsettled",
}

// "Set", with the time of the last change in the zone of the browser, "Not set", or a secret that
// the server cannot read, with a warning icon in crimson and the words of why.
function StateLine({ shown }: { shown: Shown }) {
  const { t } = useTranslation()
  const { state, changedAt, why } = shown
  if (state === "unreadable") {
    return (
      <p className="text-crimson flex items-start gap-1.5 text-sm">
        <RiErrorWarningLine aria-hidden className="mt-0.5 size-4 shrink-0" />
        {t(UNREADABLE_WORDS[why ?? "file"])}
      </p>
    )
  }
  if (state === "notSet") return <p className="text-sm">{t("settings.secret.notSet")}</p>
  return (
    <p className="flex flex-wrap gap-x-2 text-sm">
      <span>{t("settings.secret.set")}</span>
      {changedAt !== null ? (
        <span className="text-muted-foreground tabular-nums">
          {t("settings.secret.changedAt", { time: formatHourOfDate(changedAt) })}
        </span>
      ) : null}
    </p>
  )
}

type DrawerProps = {
  secret: Secret
  label: string
  mode: "set" | "change" | null
  // The state of the last read, which the words of an answer with no known outcome ask to look at.
  shown: Shown | null
  onClose: () => void
}

// "Set the password" or "Change the password" in the form drawer. The value lives in the
// state of the form alone, and goes when the drawer closes or the user leaves the page.
function SecretDrawer({ secret, label, mode, shown, onClose }: DrawerProps) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  // The title keeps its words while the drawer slides out.
  const last = useKept(mode)
  const open = mode !== null
  const title = t(last === "set" ? "settings.secret.formTitleNew" : "settings.secret.formTitle")
  return (
    <FormDrawer open={open} title={title} description={label} onClose={onClose}>
      <SecretForm secret={secret} open={open} busy={busy} setBusy={setBusy} shown={shown} onClose={onClose} />
    </FormDrawer>
  )
}

type FormProps = {
  secret: Secret
  open: boolean
  busy: boolean
  setBusy: (busy: boolean) => void
  shown: Shown | null
  onClose: () => void
}

function SecretForm({ secret, open, busy, setBusy, shown, onClose }: FormProps) {
  const { t } = useTranslation()
  const { mutateAsync, reset } = useMutation(secretWriteChange())
  const alive = useUnmountSignal()
  const [value, setValue] = useState("")
  usePageHide(() => setValue(""))
  const [missing, setMissing] = useState(false)
  const [error, setError] = useState<SecretError | null>(null)
  const id = `secret-${secret.name}-value`
  const helpId = `${id}-help`

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!takesDone(open) || busy) return
    if (missingValue(value)) {
      setMissing(true)
      return
    }
    setMissing(false)
    setError(null)
    setBusy(true)
    const answer = await runSecret(mutateAsync, reset, { name: secret.name, value })
    setBusy(false)
    const outcome = secretOutcome("write", answer)
    notify(outcome.notices, t)
    if (outcome.close) {
      if (!alive().aborted) onClose()
      return
    }
    setError(outcome.error)
  }

  const fieldError = missing
    ? t("settings.secret.missing")
    : error?.kind === "server"
      ? problemText(error.problem, t)
      : null
  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <Field data-invalid={fieldError !== null || undefined}>
          <FieldLabel htmlFor={id}>{t("settings.secret.newPassword")}</FieldLabel>
          <Input
            id={id}
            type="password"
            autoComplete="new-password"
            value={value}
            disabled={busy}
            aria-invalid={fieldError !== null || undefined}
            aria-describedby={helpId}
            onChange={(event) => {
              setValue(event.target.value)
              setMissing(false)
            }}
          />
          <FieldDescription id={helpId}>{t(`settings.secret.formHelp.${secret.name}`)}</FieldDescription>
          {fieldError !== null ? <FieldError>{fieldError}</FieldError> : null}
        </Field>
        <DrawerError error={error} busy={busy} shown={shown} />
      </FormDrawerBody>
      <FormDrawerFooter edited={value !== ""} sending={busy}>
        <FormDrawerCancel />
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {busy ? t("settings.saving") : t("settings.secret.save")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}

// The words of a write that did not close the drawer, other than the words of the server under the
// input. "Try again" sends the same value again. Where the outcome is not known, the words ask the
// admin to look at the state, so the state of the read after the answer shows under them.
function DrawerError({ error, busy, shown }: { error: SecretError | null; busy: boolean; shown: Shown | null }) {
  const { t } = useTranslation()
  if (error === null || error.kind === "server") return null
  const retry = error.kind === "failure" || error.retry
  return (
    <div className="flex flex-col items-start gap-2">
      {error.kind === "failure" ? (
        <ProblemLines problem={error.problem} />
      ) : (
        <p role="alert" className="text-crimson text-sm">
          {t(error.phrase.key, error.phrase.values)}
        </p>
      )}
      {error.kind === "phrase" && !error.retry && shown !== null ? (
        <div className="flex flex-col gap-0.5">
          <p className="text-muted-foreground text-sm">{t("settings.secret.stateNow")}</p>
          <StateLine shown={shown} />
        </div>
      ) : null}
      {retry ? (
        <Button type="submit" variant="outline" size="sm" disabled={busy}>
          {t("feedback.tryAgain")}
        </Button>
      ) : null}
    </div>
  )
}
