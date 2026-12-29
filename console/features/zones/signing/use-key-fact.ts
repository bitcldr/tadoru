import { useMutation } from "@tanstack/react-query"
import { useState } from "react"
import { useTranslation } from "react-i18next"

import { keyFactSend } from "@/features/zones/reads"
import type { ChoiceContext } from "@/features/zones/signing/key-choice"
import {
  factNow,
  type FactSent,
  type FactState,
  factState,
  type HeldFact,
  type KeyFact,
  nextFact,
} from "@/features/zones/signing/key-facts"
import { type KeyNotice, saidStep } from "@/features/zones/signing/key-request"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { Problem } from "@/lib/api/problem"
import type { ZoneSigning } from "@/lib/api/zone-signing"
import { info, saved } from "@/lib/feedback/toast"
import { takesDone } from "@/lib/form-close"

export type FactProps = {
  signing: ZoneSigning
  context: ChoiceContext
  // The id of the zone, and its name as the page shows it.
  zone: string
  name: string
  // The tab reads the signing, and a send waits for it. After a read that failed, `problem` says why.
  reading: boolean
  problem: Problem | null
  onRead: () => void
  // The last statement while nobody knows what became of it.
  held: HeldFact | null
  onHold: (held: HeldFact | null) => void
}

type FormProps = FactProps & { fact: KeyFact; open: boolean; onClose: () => void; onAnswer: () => void }

export type FactForm = {
  // The fact with the words that the person reads.
  fact: KeyFact
  state: FactState
  notice: KeyNotice | null
  // Why the server did not take the name that the person typed.
  refused: Problem | null
  typed: string
  // Whether the name cannot change, because only the same request can go again.
  locked: boolean
  sending: boolean
  // Whether the last button is off.
  isOff: boolean
  type: (text: string) => void
  submit: () => void
  // Shows the words of now in the form, with an empty name.
  follow: () => void
}

// The open form of a statement. It belongs to one step and to one text of the server. After each other step or text
// the last button is off, and the person reads the new words and types the name again.
export function useKeyFact(props: FormProps): FactForm {
  const { open, onClose, onAnswer, signing, context, zone, name, reading, problem, held, onHold } = props
  const { t } = useTranslation()
  const [{ read, fact }, setRead] = useState({ read: held?.read ?? signing, fact: held?.fact ?? props.fact })
  const [typed, setTyped] = useState(held?.last.body.confirm ?? "")
  const [last, setLast] = useState<FactSent | null>(held?.last ?? null)
  const [notice, setNotice] = useState<KeyNotice | null>(held?.notice ?? null)
  const [refused, setRefused] = useState<Problem | null>(null)
  const [follows, setFollows] = useState(false)
  const { mutate, isPending: sending } = useMutation(keyFactSend(zone))
  const signal = useUnmountSignal()
  const unsure = last?.unsure === true
  const later = factNow(fact, signing)

  function take() {
    if (later === null) return
    setRead({ read: signing, fact: later })
    setTyped("")
    setLast(null)
    setFollows(false)
  }
  if (follows && open && !reading && signing !== read && later !== null) take()
  // While the form slides out, it keeps its words. So it does while the answer is on its way.
  const now = open && !sending ? signing : read
  const state = factState(fact, { read, now, unsure }, context)
  const next = nextFact(last, read, fact, typed)
  const isOff = sending || reading || next === null || state !== "open" || (problem !== null && !unsure)

  function submit() {
    if (!takesDone(open) || isOff) return
    setNotice(null)
    setRefused(null)
    mutate({
      body: next.body,
      key: next.key,
      signal: signal(),
      settle: (outcome) => {
        const step = saidStep(outcome, next)
        if (step === null) return false
        const isHeld = step.kind === "stays" && step.last?.unsure === true
        onHold(isHeld ? { fact, last: step.last ?? next, notice: step.notice, read } : null)
        if (step.kind === "stays") {
          setLast(step.last)
          // The page judged the name already, so only the server can say what it misses.
          if (step.notice.kind === "problem" && step.notice.problem.status === 400) {
            setRefused(step.notice.problem)
            return true
          }
          setNotice(step.notice)
          setFollows(step.notice.kind === "line" && step.notice.changed === true)
          onAnswer()
          return true
        }
        if (step.kind === "done" && step.late) info(t("zones.signing.keyFacts.late"), step.said)
        else if (step.kind === "done") saved(t("zones.signing.keyFacts.done", { name }), undefined, step.said)
        if (step.kind === "ended") info(t("zones.signing.keyChoice.ended"))
        // Where the zone is gone, its page says it after the read.
        onClose()
        return true
      },
    })
  }

  return {
    fact,
    state,
    notice,
    refused,
    typed,
    locked: sending || unsure,
    sending,
    isOff,
    type: (text) => {
      setTyped(text)
      setRefused(null)
    },
    submit,
    follow: () => {
      setNotice(null)
      setRefused(null)
      onHold(null)
      take()
    },
  }
}
