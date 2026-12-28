import { useMutation } from "@tanstack/react-query"
import { type FormEvent, useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { ChoiceBox } from "@/components/forms/choice-box"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel, FieldLegend, FieldSet } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Textarea } from "@/components/ui/textarea"
import { useUnsaved } from "@/contexts/unsaved"
import { LostView } from "@/features/shared-keys/lost-view"
import { type AddVariables, takeTsigSecret, tsigKeyAdd } from "@/features/shared-keys/reads"
import { SecretView } from "@/features/shared-keys/secret-view"
import {
  type AddStep,
  type Before,
  type KeyField,
  type KeyForm,
  keyBody,
  missingOf,
  sameKeyName,
  type SecretKind,
  type SentKey,
  sentOf,
} from "@/features/shared-keys/view"
import { usePageHide } from "@/hooks/use-page-hide"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { Problem } from "@/lib/api/problem"
import { runSecret } from "@/lib/api/secret-change"
import { type AddedTsigKey, DEFAULT_TSIG_ALGORITHM, TSIG_ALGORITHMS, type TsigAlgorithm } from "@/lib/api/tsig-keys"
import { problemText } from "@/lib/feedback/problem-message"
import { notify } from "@/lib/feedback/toast"
import { takesDone } from "@/lib/form-close"
import type { Phrase } from "@/lib/phrase"

const SECRET_WORDS = { title: "sharedKeys.leaveTitle", text: "sharedKeys.leaveText" }
const KINDS: readonly SecretKind[] = ["made", "base64", "text"]
const KIND_WORDS: Readonly<Record<SecretKind, { label: string; help: string }>> = {
  made: { label: "sharedKeys.secretMade", help: "sharedKeys.secretMadeHelp" },
  base64: { label: "sharedKeys.secretBase64", help: "sharedKeys.secretBase64Help" },
  text: { label: "sharedKeys.secretText", help: "sharedKeys.secretTextHelp" },
}
const EMPTY: KeyForm = { name: "", algorithm: DEFAULT_TSIG_ALGORITHM, secret: "made", base64: "", text: "" }

type NewKeyProps = {
  open: boolean
  onClose: () => void
  // The names of the list that the page holds now, or null where it holds no sure list.
  before: () => Before
}

// "New key" in the form drawer: the form, the secret once, and the view of a lost answer. Each view
// has its own key, so a change of view mounts a new footer, and its armed state ends. While a send
// runs, nothing closes the drawer.
export function NewKeyDrawer({ open, onClose, before }: NewKeyProps) {
  const { t } = useTranslation()
  return (
    <FormDrawer open={open} title={t("sharedKeys.newTitle")} onClose={onClose}>
      <NewKey open={open} onClose={onClose} before={before} />
    </FormDrawer>
  )
}

// The view that shows. The secret of "secret" lives here alone, apart from the answer.
type View =
  | { kind: "form" }
  | { kind: "secret"; added: Omit<AddedTsigKey, "secret_base64">; secret: string }
  | { kind: "lost"; sent: SentKey; before: Before }

// What the form shows after a send that did not close it: the words of the server under a field,
// or at the top, with "Try again" where it helps.
type Refusal =
  | { kind: "field"; field: KeyField; text: string }
  | { kind: "top"; problem: Problem | null; phrase: Phrase | null; retry: boolean }
// The line of the form after a remove of the view of a lost answer.
type FormLine = "removed" | "gone" | null

function NewKey({ open, onClose, before }: NewKeyProps) {
  const { t } = useTranslation()
  const id = useId()
  const [form, setForm] = useState<KeyForm>(EMPTY)
  const [view, setView] = useState<View>({ kind: "form" })
  const [sending, setSending] = useState(false)
  // A POST runs. Only send() sets it: a remove of the view of a lost answer is no send of a secret.
  const [posting, setPosting] = useState(false)
  const [copied, setCopied] = useState(false)
  const [missing, setMissing] = useState({ name: false, secret: false })
  const [refusal, setRefusal] = useState<Refusal | null>(null)
  const [line, setLine] = useState<FormLine>(null)
  // A move of the focus to a field or to the words of a refusal, which the form asks after it shows.
  const [focus, setFocus] = useState<{ to: "name" | "algorithm" | "secret" | "top" | "add"; n: number } | null>(null)
  // The names of the earlier sends of this drawer with no sure answer: such a key can be in place.
  // Each name keeps the list before its first send, because a later list can hold the key that this
  // drawer made.
  const unsure = useRef(new Map<string, Before>())
  const { mutateAsync, reset } = useMutation(tsigKeyAdd())
  const alive = useUnmountSignal()

  // A secret that the user typed goes when the page hides. The one that the server made stays, because
  // the server never shows it again.
  usePageHide(() => setForm((old) => ({ ...old, base64: "", text: "" })))

  // The leave guard asks with the words of a secret while the send of a made secret runs, and while
  // the secret shows until a copy worked. A typed name or secret is a change with the usual words.
  const holdsSecret = (posting && form.secret === "made") || (view.kind === "secret" && !copied)
  const typed = view.kind === "form" && (form.name !== "" || form.base64 !== "" || form.text !== "")
  useUnsaved(open && (holdsSecret || typed) ? 1 : 0, open && holdsSecret ? SECRET_WORDS : undefined)

  useEffect(() => {
    if (focus === null) return
    const target = document.getElementById(`${id}-${focus.to}`)
    target?.focus()
  }, [focus, id])
  const focusOn = (to: "name" | "algorithm" | "secret" | "top" | "add") =>
    setFocus((old) => ({ to, n: (old?.n ?? 0) + 1 }))

  const change = (patch: Partial<KeyForm>) => {
    setForm((old) => ({ ...old, ...patch }))
    setLine(null)
  }

  // The list before the first unsure send of this name, or undefined where no send of it is unsure.
  const firstSend = (name: string): { before: Before } | undefined => {
    for (const [sentName, before] of unsure.current) if (sameKeyName(name, sentName)) return { before }
    return undefined
  }

  // One send of the body of the form, with its context. `beforeSend` is the list before the send.
  async function send(lost: boolean, beforeSend: Before): Promise<AddStep> {
    const earlier = firstSend(form.name) !== undefined
    const variables: AddVariables = { body: keyBody(form), context: { earlier, lost } }
    setPosting(true)
    let step: AddStep
    try {
      step = await runSecret(mutateAsync, reset, variables)
    } finally {
      setPosting(false)
    }
    if (step.kind === "lost" && !earlier) unsure.current.set(form.name, beforeSend)
    return step
  }

  // A step of the form, or of "Try again" of the view of a lost answer, that leaves the view of a
  // lost answer or stays in the form.
  function apply(step: AddStep, sent: SentKey, beforeSend: Before) {
    if (alive().aborted) return
    switch (step.kind) {
      case "secret": {
        const added = { ...step.added }
        delete added.secret_base64
        setView({ kind: "secret", added, secret: takeTsigSecret(step, reset) })
        return
      }
      case "close":
        notify([step.notice], t)
        onClose()
        return
      case "field":
        setView({ kind: "form" })
        setRefusal({ kind: "field", field: step.field, text: problemText(step.problem, t) })
        focusOn(step.field)
        return
      case "top":
        setView({ kind: "form" })
        setRefusal({ kind: "top", problem: step.problem, phrase: step.phrase, retry: step.retry })
        focusOn("top")
        return
      case "lost":
        setView({ kind: "lost", sent, before: beforeSend })
        return
      case "runs":
      case "wait":
        return
    }
  }

  async function onSubmit(event?: FormEvent<HTMLFormElement>) {
    event?.preventDefault()
    if (!takesDone(open) || sending) return
    const missed = missingOf(form)
    setMissing(missed)
    if (missed.name || missed.secret) {
      focusOn(missed.name ? "name" : "secret")
      return
    }
    setRefusal(null)
    setLine(null)
    const sent = sentOf(form)
    // After an unsure send of this name, the list of now can hold the key of that send.
    const first = firstSend(form.name)
    const beforeSend = first === undefined ? before() : first.before
    setSending(true)
    const step = await send(false, beforeSend)
    setSending(false)
    apply(step, sent, beforeSend)
  }

  if (view.kind === "secret") {
    return (
      <SecretView
        key="secret"
        added={view.added}
        secret={view.secret}
        copied={copied}
        onCopied={() => setCopied(true)}
      />
    )
  }
  if (view.kind === "lost") {
    return (
      <LostView
        key="lost"
        sent={view.sent}
        before={view.before}
        tryAgain={async () => {
          // A page that hid emptied the typed secret, so the form asks for it again and sends nothing.
          if (!missingOf(form).secret) return send(true, view.before)
          setView({ kind: "form" })
          setRefusal(null)
          setLine(null)
          setMissing({ name: false, secret: true })
          focusOn("secret")
          return null
        }}
        onStep={(step) => apply(step, view.sent, view.before)}
        onBack={(removed) => {
          setView({ kind: "form" })
          setRefusal(null)
          setLine(removed)
          focusOn(removed === null ? "name" : "add")
        }}
        onClose={onClose}
        sending={sending}
        setSending={setSending}
      />
    )
  }

  const fieldError = (field: KeyField): string | null => {
    if (field === "name" && missing.name) return t("sharedKeys.typeName")
    if (field === "secret" && missing.secret) return t("sharedKeys.typeSecret")
    return refusal?.kind === "field" && refusal.field === field ? refusal.text : null
  }
  const nameError = fieldError("name")
  const algorithmError = fieldError("algorithm")
  const secretError = fieldError("secret")
  const described = (...ids: (string | false)[]) => ids.filter(Boolean).join(" ") || undefined
  const choices = TSIG_ALGORITHMS.map((name) => ({ value: name, label: name, mono: true }))
  return (
    <form key="form" onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        {refusal?.kind === "top" ? (
          <div className="flex flex-col items-start gap-2">
            {refusal.problem ? (
              <ProblemLines problem={refusal.problem} id={`${id}-top`} />
            ) : (
              <p id={`${id}-top`} tabIndex={-1} role="alert" className="text-crimson text-sm outline-none">
                {refusal.phrase ? t(refusal.phrase.key, refusal.phrase.values) : null}
              </p>
            )}
            {refusal.retry ? (
              <Button type="submit" variant="outline" size="sm" disabled={sending}>
                {t("sharedKeys.tryAgain")}
              </Button>
            ) : null}
          </div>
        ) : null}
        {line === null ? null : (
          <p role="status" className="text-sm">
            {t(line === "removed" ? "sharedKeys.removedAddAgain" : "sharedKeys.goneAddAgain")}
          </p>
        )}
        <fieldset disabled={sending} className="flex flex-col gap-4">
          <Field data-invalid={nameError !== null || undefined}>
            <FieldLabel htmlFor={`${id}-name`}>{t("sharedKeys.name")}</FieldLabel>
            <Input
              id={`${id}-name`}
              value={form.name}
              onChange={(event) => {
                change({ name: event.target.value })
                setMissing((old) => ({ ...old, name: false }))
              }}
              autoComplete="off"
              spellCheck={false}
              autoCapitalize="off"
              autoCorrect="off"
              className="font-mono"
              aria-invalid={nameError !== null || undefined}
              aria-describedby={described(`${id}-name-help`, nameError !== null && `${id}-name-error`)}
            />
            <FieldDescription id={`${id}-name-help`}>{t("sharedKeys.nameHelp")}</FieldDescription>
            {nameError === null ? null : <FieldError id={`${id}-name-error`}>{nameError}</FieldError>}
          </Field>
          <Field data-invalid={algorithmError !== null || undefined}>
            <FieldLabel htmlFor={`${id}-algorithm`}>{t("sharedKeys.algorithm")}</FieldLabel>
            <ChoiceBox
              id={`${id}-algorithm`}
              value={form.algorithm}
              choices={choices}
              onValueChange={(value) => change({ algorithm: value as TsigAlgorithm })}
              aria-invalid={algorithmError !== null || undefined}
              aria-describedby={described(
                `${id}-algorithm-words`,
                `${id}-algorithm-help`,
                algorithmError !== null && `${id}-algorithm-error`,
              )}
            />
            <FieldDescription id={`${id}-algorithm-words`}>
              {t(`sharedKeys.algorithms.${form.algorithm}`)}
            </FieldDescription>
            <FieldDescription id={`${id}-algorithm-help`}>{t("sharedKeys.algorithmHelp")}</FieldDescription>
            {algorithmError === null ? null : <FieldError id={`${id}-algorithm-error`}>{algorithmError}</FieldError>}
          </Field>
          <FieldSet>
            <FieldLegend id={`${id}-kind`} variant="label">
              {t("sharedKeys.secret")}
            </FieldLegend>
            <RadioGroup
              aria-labelledby={`${id}-kind`}
              value={form.secret}
              onValueChange={(value) => {
                change({ secret: value as SecretKind })
                setMissing((old) => ({ ...old, secret: false }))
              }}
              className="gap-3"
            >
              {KINDS.map((kind) => (
                <div key={kind} className="flex flex-col gap-1">
                  <Label>
                    <RadioGroupItem value={kind} aria-describedby={`${id}-kind-${kind}-help`} />
                    {t(KIND_WORDS[kind].label)}
                  </Label>
                  <p id={`${id}-kind-${kind}-help`} className="text-muted-foreground pl-6 text-sm">
                    {t(KIND_WORDS[kind].help)}
                  </p>
                </div>
              ))}
            </RadioGroup>
            {form.secret === "made" ? null : (
              <Field data-invalid={secretError !== null || undefined}>
                <FieldLabel htmlFor={`${id}-secret`} className="sr-only">
                  {t(KIND_WORDS[form.secret].label)}
                </FieldLabel>
                {/* A text area, not an input of the type password: a browser offers to save a
                    password from such an input, and that save would keep the secret of a peer. */}
                <Textarea
                  id={`${id}-secret`}
                  rows={3}
                  value={form.secret === "base64" ? form.base64 : form.text}
                  onChange={(event) => {
                    change(form.secret === "base64" ? { base64: event.target.value } : { text: event.target.value })
                    setMissing((old) => ({ ...old, secret: false }))
                  }}
                  autoComplete="off"
                  spellCheck={false}
                  autoCapitalize="off"
                  autoCorrect="off"
                  className="font-mono break-all"
                  aria-invalid={secretError !== null || undefined}
                  aria-describedby={described(
                    `${id}-kind-${form.secret}-help`,
                    secretError !== null && `${id}-secret-error`,
                  )}
                />
                {secretError === null ? null : <FieldError id={`${id}-secret-error`}>{secretError}</FieldError>}
              </Field>
            )}
          </FieldSet>
        </fieldset>
      </FormDrawerBody>
      <FormDrawerFooter edited={typed} sending={sending}>
        <FormDrawerCancel />
        <Button id={`${id}-add`} type="submit" disabled={sending} aria-busy={sending}>
          {sending ? t("sharedKeys.adding") : t("sharedKeys.add")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}
