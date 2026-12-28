import { RiArrowRightSLine } from "@remixicon/react"
import { useMutation } from "@tanstack/react-query"
import { type FormEvent, useEffect, useId, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { ChoiceBox } from "@/components/forms/choice-box"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { SwitchField } from "@/components/forms/switch-field"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { useUnsaved } from "@/contexts/unsaved"
import { signChange } from "@/features/zones/reads"
import { OldDs } from "@/features/zones/signing/old-ds"
import {
  algorithmChoices,
  answerOf,
  canMakeKey,
  daysOf,
  DEFAULT_FORM,
  denialChoices,
  type Gate,
  isDamaged,
  keyInPlace,
  needsImport,
  nextSend,
  type Sent,
  signBody,
  type SignChoice,
  type SignForm,
  type SignNotice,
  startForm,
  stepOf,
} from "@/features/zones/signing/sign"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { ZoneSigning } from "@/lib/api/zone-signing"
import { sameValue } from "@/lib/drafts/values"
import { problemMessage, problemText } from "@/lib/feedback/problem-message"
import { info, saved } from "@/lib/feedback/toast"
import { takesDone } from "@/lib/form-close"
import { textOf } from "@/lib/phrase"

// A send whose outcome nobody knows, with the form as it was sent. The tab keeps it while the drawer is
// closed, so an open again shows it and sends the same request.
export type HeldSend = { form: SignForm; gate: Gate | null; checked: boolean; last: Sent; notice: SignNotice }

type SignDrawerProps = {
  open: boolean
  onClose: () => void
  // The id of the zone, and its name as the page shows it.
  zone: string
  name: string
  signing: ZoneSigning
  // Whether the account is an administrator, who alone makes a new key where a key file is in place.
  decides: boolean
  // The tab reads the signing. A send waits for it, because the read can say that the zone is signed.
  reading: boolean
  held: HeldSend | null
  onHold: (held: HeldSend | null) => void
}

// "Sign zone" in the form drawer: what happens, the settings, what to think of first, and the answers of the
// server. The drawer closes after a success alone, and stays once where an old key file got another name.
export function SignDrawer(props: SignDrawerProps) {
  const { t } = useTranslation()
  return (
    <FormDrawer open={props.open} title={t("zones.signing.sign.title")} onClose={props.onClose}>
      <SignZone {...props} />
    </FormDrawer>
  )
}

type Target = "top" | "days" | "gate" | "new-key" | "moved"

function SignZone({ open, onClose, zone, name, signing, decides, reading, held, onHold }: SignDrawerProps) {
  const { t } = useTranslation()
  const id = useId()
  // The values of the open. A read that comes later changes no field under the hands of the user.
  const [start] = useState(() => held?.form ?? startForm(signing))
  const [form, setForm] = useState(start)
  const [advanced, setAdvanced] = useState(!sameValue(start, DEFAULT_FORM))
  const [last, setLast] = useState<Sent | null>(held?.last ?? null)
  const [notice, setNotice] = useState<SignNotice | null>(held?.notice ?? null)
  const [gate, setGate] = useState<Gate | null>(held?.gate ?? null)
  const [checked, setChecked] = useState(held?.checked ?? false)
  // The new key and the new name of the old key file, after a success that moved it.
  const [moved, setMoved] = useState<{ tag: number | null; retired: string } | null>(null)
  const [daysWrong, setDaysWrong] = useState(false)
  // A move of the focus to what the answer says, which the form asks for after it shows.
  const [focus, setFocus] = useState<{ to: Target; n: number } | null>(null)
  const { mutate, isPending: sending } = useMutation(signChange(zone))
  const signal = useUnmountSignal()

  useEffect(() => {
    if (focus !== null) document.getElementById(`${id}-${focus.to}`)?.focus()
  }, [focus, id])
  const focusOn = (to: Target) => setFocus((old) => ({ to, n: (old?.n ?? 0) + 1 }))

  // While nobody knows what became of the last send, only the same request goes again, so no field changes.
  const unsure = last?.unsure === true
  const edited = !unsure && (!sameValue(form, start) || checked)
  useUnsaved(open && edited ? 1 : 0)
  const locked = sending || unsure
  const waits = gate !== null && (gate.mark === null || !checked)

  // The rights and the state can change while the form is open, and the switch counts only while it shows.
  const offersKey = canMakeKey(signing, decides)
  const makesKey = form.newKey && offersKey
  // The server refuses each start with a damaged key file and no new key.
  const lacksKey = isDamaged(signing) && !makesKey
  const isOff = sending || reading || ((waits || lacksKey) && !unsure)

  const change = (patch: Partial<SignForm>) => setForm((old) => ({ ...old, ...patch }))

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!takesDone(open) || isOff) return
    const days = daysOf(form.days)
    if (days === null) {
      setDaysWrong(true)
      setAdvanced(true)
      focusOn("days")
      return
    }
    const sent = nextSend(last, signBody({ ...form, newKey: makesKey }, days, answerOf(gate, checked)))
    setNotice(null)
    mutate({
      ...sent,
      signal: signal(),
      settle: (outcome) => {
        const step = stepOf(outcome, sent)
        if (step === null) return false
        if (step.kind === "signed") {
          onHold(null)
          if (step.retired !== null) {
            // The view says "Signed" itself, because a toast covers the name of the old file on a phone.
            setMoved({ tag: step.tag, retired: step.retired })
            focusOn("moved")
            return true
          }
          if (step.isNew) saved(t("zones.signing.sign.signed", { name }))
          else info(t("zones.signing.sign.wasThere", { name }))
          onClose()
          return true
        }
        const nextGate = step.gate === "keep" ? gate : step.gate
        // The person answers for each list of its own, so a new answer of the server clears the box.
        const nextChecked = step.gate === "keep" && checked
        setLast(step.last)
        setNotice(step.notice)
        setGate(nextGate)
        setChecked(nextChecked)
        if (step.isOver) change({ newKey: false })
        onHold(
          step.last?.unsure === true && step.notice !== null
            ? { form, gate: nextGate, checked: nextChecked, last: step.last, notice: step.notice }
            : null,
        )
        if (step.notice?.kind === "days") {
          setAdvanced(true)
          focusOn("days")
        } else if (step.notice?.kind === "newKey" && offersKey) {
          focusOn("new-key")
        } else {
          focusOn(step.notice === null ? "gate" : "top")
        }
        return step.reads
      },
    })
  }

  if (moved !== null) return <Moved key="moved" id={`${id}-moved`} zone={zone} name={name} {...moved} />

  const key = makesKey ? null : keyInPlace(signing)
  const daysError = daysWrong
    ? t("zones.signing.sign.daysWrong")
    : notice?.kind === "days"
      ? problemText(notice.problem, t)
      : null
  const items = (choices: readonly SignChoice[]) =>
    choices.map(({ value, label }) => ({ value, label: textOf(label, t) }))
  return (
    <form key="form" onSubmit={onSubmit} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <Notice id={`${id}-top`} notice={notice} offersKey={offersKey} />
        <div className="flex flex-col gap-2 text-sm">
          {lacksKey ? null : <p>{t(key === null ? "zones.signing.sign.makes" : "zones.signing.sign.uses")}</p>}
          {key === null ? null : <p>{t("zones.signing.sign.keyInPlace", { tag: key.tag })}</p>}
          {signing.state === "waits" ? null : <p>{t("zones.signing.sign.asBefore")}</p>}
          <p>{t("zones.signing.sign.dsLater")}</p>
        </div>
        <div className="flex min-w-0 flex-col gap-4">
          {offersKey ? (
            <div className="flex flex-col gap-3">
              {signing.key_fault === "damaged" ? (
                <p className="text-sm">
                  <span className="text-ochre">{t("zones.signing.keyFault.damaged")}</span>{" "}
                  {t("zones.signing.damaged.you")}
                </p>
              ) : null}
              <SwitchField
                id={`${id}-new-key`}
                label={t("zones.signing.sign.newKey")}
                help={t("zones.signing.sign.newKeyHelp")}
                checked={form.newKey}
                onCheckedChange={(newKey) => {
                  change({ newKey })
                  setNotice((old) => (old?.kind === "newKey" ? null : old))
                }}
                disabled={locked}
                errorId={notice?.kind === "newKey" ? `${id}-new-key-error` : undefined}
              />
              {notice?.kind === "newKey" ? (
                <FieldError id={`${id}-new-key-error`}>{problemText(notice.problem, t)}</FieldError>
              ) : null}
            </div>
          ) : null}
          <div className="flex flex-col gap-4">
            <Button
              type="button"
              variant="ghost"
              className="-ml-3 self-start"
              aria-expanded={advanced}
              aria-controls={`${id}-advanced`}
              onClick={() => setAdvanced((now) => !now)}
            >
              <RiArrowRightSLine
                aria-hidden="true"
                className={`transition-transform motion-reduce:transition-none ${advanced ? "rotate-90" : ""}`}
              />
              {t("zones.signing.sign.advanced")}
            </Button>
            <div id={`${id}-advanced`} hidden={!advanced} className="flex flex-col gap-4 [&[hidden]]:hidden">
              <Field data-disabled={locked || undefined}>
                <FieldLabel htmlFor={`${id}-algorithm`}>{t("zones.signing.sign.algorithm")}</FieldLabel>
                <ChoiceBox
                  id={`${id}-algorithm`}
                  value={form.algorithm}
                  choices={items(algorithmChoices(start.algorithm))}
                  disabled={locked}
                  onValueChange={(algorithm) => change({ algorithm })}
                  aria-describedby={`${id}-algorithm-help`}
                />
                <FieldDescription id={`${id}-algorithm-help`}>
                  {t(
                    needsImport(form.algorithm) && key === null
                      ? "zones.signing.sign.importFirst"
                      : "zones.signing.sign.algorithmHelp",
                  )}
                </FieldDescription>
              </Field>
              <Field data-disabled={locked || undefined}>
                <FieldLabel htmlFor={`${id}-denial`}>{t("zones.signing.sign.denial")}</FieldLabel>
                <ChoiceBox
                  id={`${id}-denial`}
                  value={form.denial}
                  choices={items(denialChoices(start.denial))}
                  disabled={locked}
                  onValueChange={(denial) => change({ denial })}
                  aria-describedby={`${id}-denial-help`}
                />
                <FieldDescription id={`${id}-denial-help`}>{t("zones.signing.sign.denialHelp")}</FieldDescription>
              </Field>
              <p className="text-muted-foreground text-sm">{t("zones.signing.sign.fixed")}</p>
              <Field data-disabled={locked || undefined} data-invalid={daysError !== null || undefined}>
                <FieldLabel htmlFor={`${id}-days`}>{t("zones.signing.sign.days")}</FieldLabel>
                <Input
                  id={`${id}-days`}
                  value={form.days}
                  onChange={(event) => {
                    change({ days: event.target.value })
                    setDaysWrong(false)
                    setNotice((old) => (old?.kind === "days" ? null : old))
                  }}
                  disabled={locked}
                  inputMode="numeric"
                  autoComplete="off"
                  className="scroll-mb-24 tabular-nums"
                  aria-invalid={daysError !== null || undefined}
                  aria-describedby={`${id}-days-help${daysError === null ? "" : ` ${id}-days-error`}`}
                />
                <FieldDescription id={`${id}-days-help`}>{t("zones.signing.sign.daysHelp")}</FieldDescription>
                {daysError === null ? null : <FieldError id={`${id}-days-error`}>{daysError}</FieldError>}
              </Field>
            </div>
          </div>
          <div className="flex flex-col gap-2 text-sm">
            <h3 className="font-semibold">{t("zones.signing.sign.before")}</h3>
            <p>{t("zones.signing.sign.passphrase")}</p>
            <p>{t("zones.signing.sign.clock")}</p>
            <p className="text-ochre">{t("zones.signing.sign.dsThere")}</p>
          </div>
          {gate === null ? null : (
            <OldDs id={`${id}-gate`} gate={gate} checked={checked} disabled={locked} onCheckedChange={setChecked} />
          )}
        </div>
      </FormDrawerBody>
      <FormDrawerFooter edited={edited} sending={sending}>
        <FormDrawerCancel />
        <Button type="submit" disabled={isOff} aria-busy={sending}>
          {sending ? t("zones.signing.sign.sending") : t("zones.signing.sign.open")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}

// What became of the last send, at the top of the form.
function Notice({ id, notice, offersKey }: { id: string; notice: SignNotice | null; offersKey: boolean }) {
  const { t } = useTranslation()
  if (notice === null || notice.kind === "days" || (notice.kind === "newKey" && offersKey)) return null
  if (notice.kind === "problem" || notice.kind === "newKey") return <ProblemLines id={id} problem={notice.problem} />
  return (
    <div id={id} tabIndex={-1} role="alert" className="flex flex-col gap-1 text-sm outline-none">
      {notice.kind === "busy" ? <p className="text-crimson">{t("zones.signing.sign.busy")}</p> : null}
      {notice.kind === "unknown" ? (
        <>
          <p className="text-crimson font-semibold">{t("zones.signing.sign.unknown")}</p>
          <p className="wrap-anywhere">{problemMessage(notice.problem, t).title}</p>
          <p>{t("zones.signing.sign.unknownHelp")}</p>
        </>
      ) : null}
      {notice.kind === "partly" ? (
        <>
          <p className="text-crimson font-semibold">{t("zones.signing.sign.partly")}</p>
          <p className="text-crimson wrap-anywhere">
            {notice.text ?? t("zones.signing.sign.partlyOther", { word: notice.outcome })}
          </p>
          {notice.retired === null ? null : (
            <p className="wrap-anywhere">{t("zones.signing.sign.retired", { file: notice.retired })}</p>
          )}
        </>
      ) : null}
    </div>
  )
}

// The one view after a success that gave the old key file another name, because no page of the console has
// that name later.
type MovedProps = { id: string; zone: string; name: string; tag: number | null; retired: string }

function Moved({ id, zone, name, tag, retired }: MovedProps) {
  const { t } = useTranslation()
  return (
    <>
      <FormDrawerBody>
        <div id={id} tabIndex={-1} className="flex flex-col gap-3 text-sm outline-none">
          <p className="font-semibold">
            {tag === null ? t("zones.signing.sign.madeNoTag", { name }) : t("zones.signing.sign.made", { name, tag })}
          </p>
          <p className="wrap-anywhere">{t("zones.signing.sign.retiredIn", { file: retired, zone })}</p>
          <p>{t("zones.signing.sign.retiredCopy")}</p>
        </div>
      </FormDrawerBody>
      <FormDrawerFooter edited={false}>
        <FormDrawerCancel word="close" />
      </FormDrawerFooter>
    </>
  )
}
