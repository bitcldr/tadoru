import { type FormEvent, useEffect, useId, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines, StaleProblem } from "@/components/feedback/states"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Field, FieldLabel } from "@/components/ui/field"
import type { SigningRead } from "@/features/zones/reads"
import { Lines } from "@/features/zones/signing/lines"
import type { SigningLine } from "@/features/zones/signing/view"
import {
  isStoppable,
  STOP_BODY,
  type StopBody,
  type StopNotice,
  type StopPlan,
  stopPlan,
  type StopStep,
  stopStep,
} from "@/features/zones/signing/stop"
import { UnknownLines } from "@/features/zones/unknown-lines"
import { useZoneSettingsSave } from "@/features/zones/use-zone-settings-save"
import type { Problem } from "@/lib/api/problem"
import { takesDone } from "@/lib/form-close"

type StopDrawerProps = {
  open: boolean
  onClose: () => void
  // The id of the zone, its name as the page shows it, and the tag of its read.
  zone: string
  name: string
  tag: string | undefined
  // The last read of the signing, why the one after it failed, and whether one runs now.
  read: SigningRead
  problem: Problem | null
  reading: boolean
  onRead: () => void
  // Whether the account is an administrator, who alone can end the signing with no wait. `onDecide` opens that
  // decision, with what to know first.
  decides: boolean
  onDecide: (intro: readonly SigningLine[]) => void
  // The drawer slid out.
  onClosed: () => void
}

// "Stop signing" in the form drawer: the steps in their order, and the red button as the last one, where the
// whole wait went by. The server judges the stop again, so only its answer closes the drawer.
export function StopDrawer(props: StopDrawerProps) {
  const { t } = useTranslation()
  return (
    <FormDrawer
      open={props.open}
      title={t("zones.signing.stopSigning.open")}
      onClose={props.onClose}
      onClosed={props.onClosed}
    >
      <StopSigning {...props} />
    </FormDrawer>
  )
}

function StopSigning(props: StopDrawerProps) {
  const { open, onClose, zone, name, tag, read, problem, reading, onRead, decides, onDecide } = props
  const { t, i18n } = useTranslation()
  const id = useId()
  // While the drawer slides out, it keeps the read that it had.
  const [shown, setShown] = useState(read)
  if (open && shown !== read) setShown(read)
  // The read for which the person selected the box. Each new read so clears it.
  const [checkedAt, setCheckedAt] = useState<number | null>(null)
  const [notice, setNotice] = useState<StopNotice | null>(null)
  // A move of the focus to what the answer says, which the form asks for after it shows.
  const [focus, setFocus] = useState(0)
  const { saving, save } = useZoneSettingsSave<StopBody, StopStep>({ id: zone, name, open, step: stopStep })

  useEffect(() => {
    if (focus > 0) document.getElementById(`${id}-notice`)?.focus()
  }, [focus, id])

  const plan = isStoppable(shown.data) ? stopPlan(shown.data, i18n.language) : null
  const checked = checkedAt === shown.at
  // After a read that failed, the page does not know what stands now, so only "Read again" works.
  const isOff = saving || reading || problem !== null
  const canSend = plan?.canAsk === true && checked && !isOff

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!takesDone(open) || !canSend) return
    setNotice(null)
    const step = await save(STOP_BODY, tag)
    if (step?.kind === "close") onClose()
    if (step?.kind !== "stays") return
    // The person answers for what stands now, also where the read after the answer fails.
    setCheckedAt(null)
    setNotice(step.notice)
    setFocus((count) => count + 1)
  }

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        {plan === null ? (
          <p className="text-sm">{t("zones.signing.stopSigning.gone")}</p>
        ) : (
          <Steps
            plan={plan}
            boxId={`${id}-box`}
            checked={checked}
            disabled={isOff}
            onCheckedChange={(next) => setCheckedAt(next ? shown.at : null)}
            readAgain={
              <>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="self-start"
                  disabled={saving || reading}
                  onClick={onRead}
                >
                  {t("zones.readAgain")}
                </Button>
                <StaleProblem problem={problem} />
              </>
            }
            stopNow={
              decides && plan.now === "button" ? (
                <Button
                  type="button"
                  variant="outline"
                  className="self-start"
                  disabled={saving}
                  onClick={() => onDecide(plan.intro)}
                >
                  {t("zones.signing.stopSigning.now")}
                </Button>
              ) : null
            }
          />
        )}
        <Notice id={`${id}-notice`} notice={notice} />
        {decides && plan?.now === "link" ? (
          <Button
            type="button"
            variant="link"
            className="self-start px-0"
            disabled={saving}
            onClick={() => onDecide(plan.intro)}
          >
            {t("zones.signing.stopSigning.nowNoWait")}
          </Button>
        ) : null}
      </FormDrawerBody>
      <FormDrawerFooter edited={false} sending={saving} destructive>
        {plan?.canAsk === true ? (
          <>
            <FormDrawerCancel key="cancel" />
            <Button type="submit" variant="destructive" disabled={!canSend} aria-busy={saving}>
              {t(saving ? "zones.signing.stopSigning.sending" : "zones.signing.stopSigning.open")}
            </Button>
          </>
        ) : (
          <FormDrawerCancel key="close" word="close" />
        )}
      </FormDrawerFooter>
    </form>
  )
}

type StepsProps = {
  plan: StopPlan
  boxId: string
  checked: boolean
  disabled: boolean
  onCheckedChange: (checked: boolean) => void
  readAgain: React.ReactNode
  // The button of the last step where only an administrator ends the signing.
  stopNow: React.ReactNode
}

// The numbered steps. Their order matters, so the box and what it does are the last one.
function Steps({ plan, boxId, checked, disabled, onCheckedChange, readAgain, stopNow }: StepsProps) {
  const { t } = useTranslation()
  return (
    <ol className="flex list-decimal flex-col gap-4 pl-5 text-sm">
      {plan.parts.map((part) => (
        <li key={part.id}>
          <div className="flex flex-col gap-2 wrap-anywhere">
            <Lines lines={part.lines} />
            {part.reads ? readAgain : null}
            {part.id === "decide" ? stopNow : null}
          </div>
        </li>
      ))}
      {plan.canAsk ? (
        <li>
          <div className="flex flex-col gap-2">
            <p className="text-ochre">{t("zones.signing.stopSigning.atOnce")}</p>
            <Field orientation="horizontal" data-disabled={disabled || undefined}>
              <Checkbox
                id={boxId}
                checked={checked}
                disabled={disabled}
                onCheckedChange={(next) => onCheckedChange(next === true)}
              />
              <FieldLabel htmlFor={boxId}>{t("zones.signing.stopSigning.box")}</FieldLabel>
            </Field>
          </div>
        </li>
      ) : null}
    </ol>
  )
}

// What became of the last send, under the steps.
function Notice({ id, notice }: { id: string; notice: StopNotice | null }) {
  const { t } = useTranslation()
  switch (notice?.kind) {
    case "problem":
      return <ProblemLines id={id} problem={notice.problem} />
    case "unknown":
      return <UnknownLines id={id} words={t("zones.signing.stopSigning.sent")} problem={notice.problem} />
    case "moved":
      return (
        <p id={id} tabIndex={-1} role="alert" className="text-ochre text-sm outline-none">
          {t("zones.signing.stopSigning.moved")}
        </p>
      )
    case undefined:
      return null
  }
}
