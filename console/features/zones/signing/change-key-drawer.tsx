import { useMutation } from "@tanstack/react-query"
import { type FormEvent, useEffect, useId, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines, StaleProblem } from "@/components/feedback/states"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { keyChangeStart } from "@/features/zones/reads"
import {
  type HeldStart,
  nextStart,
  type StartNotice,
  type StartOffer,
  startOffers,
  type StartContext,
  type StartSent,
  startStep,
  startWords,
} from "@/features/zones/signing/change-key"
import { UnknownLines } from "@/features/zones/unknown-lines"
import { useKept } from "@/hooks/use-kept"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { Problem } from "@/lib/api/problem"
import type { ZoneSigning } from "@/lib/api/zone-signing"
import { info, saved } from "@/lib/feedback/toast"
import { takesDone } from "@/lib/form-close"
import { textOf } from "@/lib/phrase"

type ChangeKeyProps = {
  signing: ZoneSigning
  context: StartContext
  // The id of the zone, and its name as the page shows it.
  zone: string
  name: string
  // The tab reads the signing. A send waits for it, because the read can say that a key changes already. After a
  // read that failed, `problem` says why, and nobody knows what stands now.
  reading: boolean
  problem: Problem | null
  onRead: () => void
  // The last start while nobody knows what became of it.
  held: HeldStart | null
  onHold: (held: HeldStart | null) => void
}

// "Change the key" under the keys of a signed zone: a button for each key that can change, or the reason why it
// cannot. While a key changes, the steps of the change take its place.
export function ChangeKey(props: ChangeKeyProps) {
  const { signing, context, name, held, onRead } = props
  const { t } = useTranslation()
  const [role, setRole] = useState<StartOffer["role"] | null>(null)
  const kept = useKept(role)
  const offers = startOffers(signing, context)
  // Two keys can wait for the same thing, and one line says it.
  const reasons = offers.flatMap(({ why }) => (why === null ? [] : [why]))
  const lines = reasons.filter(({ key }, index) => reasons.findIndex((one) => one.key === key) === index)
  // After an unknown end, the way back to that request is the only one, whatever the zone says.
  const buttons = held === null ? offers.filter(({ why }) => why === null).map((offer) => offer.role) : [held.role]
  return (
    <>
      {held === null ? null : (
        <p className="text-crimson max-w-prose text-sm">{t("zones.signing.changeKey.unsureClosed", { name })}</p>
      )}
      {buttons.length === 0 ? null : (
        <div className="flex flex-wrap gap-2">
          {buttons.map((one) => (
            <Button key={one} type="button" variant="outline" onClick={() => setRole(one)}>
              {t(`zones.signing.changeKey.open.${one}`)}
            </Button>
          ))}
        </div>
      )}
      {(held === null ? lines : []).map((why) => (
        <p key={why.key} className="max-w-prose text-sm">
          {textOf(why, t)}
        </p>
      ))}
      <FormDrawer
        open={role !== null}
        title={kept === null ? "" : t(`zones.signing.changeKey.open.${kept}`)}
        onClose={() => {
          setRole(null)
          // The server can still be at work on the start, so the read after its answer can be too early.
          if (held !== null) onRead()
        }}
      >
        {kept === null ? null : (
          <StartForm
            open={role !== null}
            onClose={() => setRole(null)}
            role={kept}
            offer={offers.find((offer) => offer.role === kept) ?? null}
            {...props}
          />
        )}
      </FormDrawer>
    </>
  )
}

type StartFormProps = Omit<ChangeKeyProps, "context"> & {
  open: boolean
  onClose: () => void
  role: StartOffer["role"]
  // What the last read says of the key, or null where the zone, the key or the right is another one by now.
  offer: StartOffer | null
}

function StartForm(props: StartFormProps) {
  const { open, onClose, role, offer, signing, zone, name, reading, problem, onRead, held, onHold } = props
  const { t } = useTranslation()
  const id = useId()
  // While the drawer slides out, it keeps the read that it had.
  const [shown, setShown] = useState(signing)
  if (open && shown !== signing) setShown(signing)
  const [last, setLast] = useState<StartSent | null>(held?.last ?? null)
  const [notice, setNotice] = useState<StartNotice | null>(held?.notice ?? null)
  // What the server says where the change started with no first version.
  const [partly, setPartly] = useState<string | null>(null)
  // A move of the focus to what the answer says, which the form asks for after it shows.
  const [focus, setFocus] = useState(0)
  const { mutate, isPending: sending } = useMutation(keyChangeStart(zone))
  const signal = useUnmountSignal()

  useEffect(() => {
    if (focus > 0) document.getElementById(`${id}-notice`)?.focus()
  }, [focus, id])

  const unsure = last?.unsure === true
  const next = nextStart(last, shown, role)
  const why = offer === null ? { key: "zones.signing.changeKey.notNow", values: {} } : offer.why
  const isOff = sending || reading || next === null || ((why !== null || problem !== null) && !unsure)
  // The key can change by now through this very form, after a send that nobody answered, or through another person.
  const runs = shown.rollover !== undefined && !sending

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!takesDone(open) || isOff || runs || partly !== null) return
    setNotice(null)
    mutate({
      body: next.body,
      key: next.key,
      signal: signal(),
      settle: (outcome) => {
        const step = startStep(outcome, next)
        if (step === null) return false
        const isHeld = step.kind === "stays" && step.last?.unsure === true
        onHold(isHeld ? { role, last: step.last ?? next, notice: step.notice } : null)
        switch (step.kind) {
          case "started":
            saved(t("zones.signing.changeKey.started", { name }))
            onClose()
            return true
          case "runs":
            info(t("zones.signing.changeKey.runs"))
            onClose()
            return true
          case "gone":
            // The page of the zone says it after the read.
            onClose()
            return true
          case "partly":
            setPartly(step.text)
            break
          case "stays":
            setLast(step.last)
            setNotice(step.notice)
        }
        setFocus((count) => count + 1)
        return true
      },
    })
  }

  if (partly !== null || runs) {
    return (
      <>
        <FormDrawerBody>
          <div id={`${id}-notice`} tabIndex={-1} role="status" className="flex flex-col gap-2 text-sm outline-none">
            {partly === null ? (
              <p>{t("zones.signing.changeKey.runsNow")}</p>
            ) : (
              <>
                <p className="font-semibold">{t("zones.signing.changeKey.partly")}</p>
                <p className="text-ochre wrap-anywhere">{partly}</p>
              </>
            )}
          </div>
        </FormDrawerBody>
        <FormDrawerFooter edited={false}>
          <FormDrawerCancel key="close" word="close" />
        </FormDrawerFooter>
      </>
    )
  }
  const { lines, after } = startWords(shown, role)
  return (
    <form onSubmit={onSubmit} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <Notice id={`${id}-notice`} notice={notice} />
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
        {why === null || unsure || sending ? null : (
          <p role="status" className="text-ochre text-sm">
            {textOf(why, t)}
          </p>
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
      </FormDrawerBody>
      <FormDrawerFooter edited={false} sending={sending}>
        <FormDrawerCancel key="cancel" />
        <Button type="submit" disabled={isOff} aria-busy={sending}>
          {t(sending ? "zones.signing.changeKey.sending" : "zones.signing.changeKey.send")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}

// What became of the last send, at the top of the form.
function Notice({ id, notice }: { id: string; notice: StartNotice | null }) {
  const { t } = useTranslation()
  if (notice === null) return null
  if (notice.kind === "unknown") {
    return (
      <div className="flex flex-col gap-2 text-sm">
        <UnknownLines id={id} words={textOf(notice.phrase, t)} problem={notice.problem} />
        <p>{t("zones.signing.changeKey.again")}</p>
      </div>
    )
  }
  return (
    <div id={id} tabIndex={-1} role="alert" className="flex flex-col gap-2 text-sm outline-none">
      {notice.kind === "line" ? <p className="text-crimson">{textOf(notice.phrase, t)}</p> : null}
      {notice.kind === "problem" ? (
        <>
          {notice.first === null ? null : <p className="text-crimson">{textOf(notice.first, t)}</p>}
          <ProblemLines problem={notice.problem} live={false} />
        </>
      ) : null}
    </div>
  )
}
