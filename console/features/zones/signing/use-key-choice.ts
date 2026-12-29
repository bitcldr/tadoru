import { useMutation } from "@tanstack/react-query"
import { useState } from "react"
import { useTranslation } from "react-i18next"

import { keyChoiceSend } from "@/features/zones/reads"
import {
  type ChoiceContext,
  type ChoiceSent,
  type ChoiceState,
  choiceState,
  choiceStep,
  type HeldChoice,
  type KeyChoice,
  nextChoice,
} from "@/features/zones/signing/key-choice"
import type { KeyNotice } from "@/features/zones/signing/key-request"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { Problem } from "@/lib/api/problem"
import type { ZoneSigning } from "@/lib/api/zone-signing"
import { info, saved } from "@/lib/feedback/toast"
import { takesDone } from "@/lib/form-close"

export type ChoiceProps = {
  signing: ZoneSigning
  context: ChoiceContext
  // The id of the zone, and its name as the page shows it.
  zone: string
  name: string
  // The tab reads the signing, and a send waits for it. After a read that failed, `problem` says why.
  reading: boolean
  problem: Problem | null
  onRead: () => void
  // The last choice while nobody knows what became of it.
  held: HeldChoice | null
  onHold: (held: HeldChoice | null) => void
}

type FormProps = ChoiceProps & { choice: KeyChoice; open: boolean; onClose: () => void; onAnswer?: () => void }

export type ChoiceForm = {
  // What the person reads in the form.
  read: ZoneSigning
  state: ChoiceState
  notice: KeyNotice | null
  sending: boolean
  // Whether the last button is off.
  isOff: boolean
  submit: () => void
  // Shows the step of now in the form.
  follow: () => void
}

// One open form of a choice. It belongs to the step that the person read: a later step turns its last button off,
// and the form shows that step only on a click, or after the server said that the step moved on.
export function useKeyChoice(props: FormProps): ChoiceForm {
  const { choice, open, onClose, onAnswer, signing, context, zone, name, reading, problem, held, onHold } = props
  const { t } = useTranslation()
  const [read, setRead] = useState(held?.read ?? signing)
  const [last, setLast] = useState<ChoiceSent | null>(held?.last ?? null)
  const [notice, setNotice] = useState<KeyNotice | null>(held?.notice ?? null)
  const [follows, setFollows] = useState(false)
  const { mutate, isPending: sending } = useMutation(keyChoiceSend(zone))
  const signal = useUnmountSignal()
  const unsure = last?.unsure === true
  // While the form slides out, it keeps its words. So it does while the answer is on its way.
  const now = open && !sending ? signing : read
  if (follows && open && !reading && signing !== read && signing.rollover !== undefined) {
    setRead(signing)
    setFollows(false)
  }
  const state = choiceState(choice, { read, now, unsure }, context)
  const next = nextChoice(last, read, choice)
  const isOff = sending || reading || next === null || state !== "open" || (problem !== null && !unsure)

  function submit() {
    if (!takesDone(open) || isOff) return
    setNotice(null)
    mutate({
      body: next.body,
      key: next.key,
      signal: signal(),
      settle: (outcome) => {
        const step = choiceStep(outcome, next)
        if (step === null) return false
        const isHeld = step.kind === "stays" && step.last?.unsure === true
        onHold(isHeld ? { choice, last: step.last ?? next, notice: step.notice, read } : null)
        if (step.kind === "stays") {
          setLast(step.last)
          setNotice(step.notice)
          setFollows(step.notice.kind === "line" && step.notice.changed === true)
          onAnswer?.()
          return true
        }
        if (step.kind === "done" && step.late) info(t("zones.signing.keyChoice.late"), step.said)
        else if (step.kind === "done")
          saved(t(`zones.signing.keyChoice.done.${choice}`, { name }), undefined, step.said)
        if (step.kind === "ended") info(t("zones.signing.keyChoice.ended"))
        // Where the zone is gone, its page says it after the read.
        onClose()
        return true
      },
    })
  }

  function follow() {
    setNotice(null)
    setRead(signing)
  }
  return { read, state, notice, sending, isOff, submit, follow }
}
