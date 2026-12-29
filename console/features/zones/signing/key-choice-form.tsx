import { RiMoreLine } from "@remixicon/react"
import { type FormEvent, useEffect, useId, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { StaleProblem } from "@/components/feedback/states"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import {
  againWords,
  type ChoiceContext,
  choiceOffer,
  choiceWords,
  type HeldChoice,
  type KeyChoice,
  type KeyGoal,
} from "@/features/zones/signing/key-choice"
import { KeyNoticeLines } from "@/features/zones/signing/key-notice"
import { type ChoiceForm, type ChoiceProps, useKeyChoice } from "@/features/zones/signing/use-key-choice"
import { useShown } from "@/hooks/use-kept"
import type { ZoneSigning } from "@/lib/api/zone-signing"
import { textOf } from "@/lib/phrase"

type OfferProps = {
  signing: ZoneSigning
  context: ChoiceContext
  name: string
  held: HeldChoice | null
  onChoose: (choice: KeyChoice) => void
}

// Under the steps of the change: a button for each key that can stay, or the reason why nobody can choose now.
export function ChoiceButtons({ signing, context, name, held, onChoose }: OfferProps) {
  const { t } = useTranslation()
  const { goals, why } = choiceOffer(signing, context)
  // After an unknown end, the way back to that request is the only one, whatever the zone says.
  const choices = held === null ? goals : [held.choice]
  if (held === null && why !== null) return <p className="max-w-prose">{textOf(why, t)}</p>
  if (choices.length === 0) return null
  return (
    <>
      {held === null ? null : (
        <p className="text-crimson max-w-prose">{t("zones.signing.keyChoice.unsureClosed", { name })}</p>
      )}
      <div className="flex flex-wrap gap-2">
        {choices.map((choice) => (
          <Button key={choice} type="button" variant="outline" onClick={() => onChoose(choice)}>
            {t(`zones.signing.keyChoice.open.${choice}`)}
          </Button>
        ))}
      </div>
    </>
  )
}

// The menu of the block. "Start the waits again" is not beside the two choices, because it is seldom right.
export function ChoiceMenu({ signing, context, held, onChoose }: OfferProps) {
  const { t } = useTranslation()
  if (held !== null || !choiceOffer(signing, context).again) return null
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        render={<Button variant="outline" size="icon-sm" aria-label={t("zones.signing.keyChoice.menu")} />}
      >
        <RiMoreLine aria-hidden />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-auto">
        <DropdownMenuItem onClick={() => onChoose("again")}>{t("zones.signing.keyChoice.open.again")}</DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

// The forms of the three choices. They stand outside the block, because the change can end while one is open.
export function ChoiceForms({
  choice,
  onClose,
  ...props
}: ChoiceProps & { choice: KeyChoice | null; onClose: () => void }) {
  const { t } = useTranslation()
  const goal = useShown(choice === "again" ? null : choice)
  const again = useShown(choice === "again" ? choice : null)
  const { held, onRead } = props
  function close() {
    onClose()
    // The server can still be at work on the choice, so the read after its answer can be too early.
    if (held !== null) onRead()
  }
  return (
    <>
      <FormDrawer
        open={choice !== null && choice !== "again"}
        title={goal === null ? "" : t(`zones.signing.keyChoice.open.${goal.item}`)}
        onClose={close}
      >
        {goal === null ? null : (
          <GoalForm key={goal.opens} {...props} choice={goal.item} open={choice === goal.item} onClose={onClose} />
        )}
      </FormDrawer>
      {again === null ? null : (
        <AgainAsk key={again.opens} {...props} open={choice === "again"} onClose={onClose} onCancel={close} />
      )}
    </>
  )
}

type GoalFormProps = ChoiceProps & { choice: KeyGoal; open: boolean; onClose: () => void }

function GoalForm(props: GoalFormProps) {
  const { choice } = props
  const { t } = useTranslation()
  const id = useId()
  // A move of the focus to what the answer says, which the form asks for after it shows.
  const [focus, setFocus] = useState(0)
  const form = useKeyChoice({ ...props, onAnswer: () => setFocus((count) => count + 1) })
  const { read, state, notice, sending, isOff, submit } = form

  useEffect(() => {
    if (focus > 0) document.getElementById(`${id}-notice`)?.focus()
  }, [focus, id])

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    submit()
  }
  // Nothing is left to send.
  if (state === "ended" || state === "made") {
    return (
      <>
        <FormDrawerBody>
          <p role="status" className="text-sm">
            {t(`zones.signing.keyChoice.${state}`)}
          </p>
        </FormDrawerBody>
        <FormDrawerFooter edited={false}>
          <FormDrawerCancel key="close" word="close" />
        </FormDrawerFooter>
      </>
    )
  }
  const { lines, after } = choiceWords(read, choice)
  return (
    <form onSubmit={onSubmit} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <KeyNoticeLines id={`${id}-notice`} notice={notice} again={t("zones.signing.keyChoice.againText")} />
        <div className="flex flex-col gap-2 text-sm">
          {lines.map((line) => (
            <p key={line.key}>{textOf(line, t)}</p>
          ))}
          {after.map((line) => (
            <p key={line.key} className="text-ochre">
              {textOf(line, t)}
            </p>
          ))}
        </div>
        <Stands form={form} {...props} />
      </FormDrawerBody>
      <FormDrawerFooter edited={false} sending={sending}>
        <FormDrawerCancel key="cancel" />
        <Button type="submit" disabled={isOff} aria-busy={sending}>
          {t(sending ? "zones.signing.keyChoice.sending" : `zones.signing.keyChoice.open.${choice}`)}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}

function AgainAsk({ onCancel, ...props }: ChoiceProps & { open: boolean; onClose: () => void; onCancel: () => void }) {
  const { open, name } = props
  const { t } = useTranslation()
  const id = useId()
  const form = useKeyChoice({ ...props, choice: "again" })
  const { read, notice, sending, isOff, submit } = form
  return (
    <Ask
      open={open}
      onOpenChange={(next) => {
        if (!next) onCancel()
      }}
      question={t("zones.signing.keyChoice.question", { name })}
      description={againWords(read)
        .map((line) => textOf(line, t))
        .join(" ")}
      action={t(sending ? "zones.signing.keyChoice.sending" : "zones.signing.keyChoice.open.again")}
      onConfirm={submit}
      stays
      live
      busy={sending}
      ready={!isOff}
    >
      <KeyNoticeLines id={`${id}-notice`} notice={notice} again={t("zones.signing.keyChoice.againText")} />
      <Stands form={form} {...props} />
    </Ask>
  )
}

// Why the last button is off, with the way on.
function Stands({ form, problem, reading, onRead }: { form: ChoiceForm } & ChoiceProps) {
  const { t } = useTranslation()
  const { state, sending, follow } = form
  return (
    <>
      {state === "open" ? null : (
        <div className="flex flex-col gap-2 text-sm">
          <p role="status" className="text-ochre">
            {t(`zones.signing.keyChoice.${state}`)}
          </p>
          {state === "moved" ? (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="self-start"
              disabled={reading}
              onClick={follow}
            >
              {t("zones.signing.keyChoice.follow")}
            </Button>
          ) : null}
        </div>
      )}
      {problem === null ? null : (
        <div className="flex flex-col gap-2">
          <StaleProblem problem={problem} />
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="self-start"
            disabled={sending || reading}
            onClick={onRead}
          >
            {t("zones.readAgain")}
          </Button>
        </div>
      )}
    </>
  )
}
