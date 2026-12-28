import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { type FormEvent, useEffect, useEffectEvent, useId, useState } from "react"
import { useTranslation } from "react-i18next"

import { Failure, Loading, ProblemLines } from "@/components/feedback/states"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldLabel, FieldLegend, FieldSet } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { useUnsaved } from "@/contexts/unsaved"
import { decideChange, readOverride } from "@/features/zones/reads"
import {
  bodyOf,
  DECIDE_WORDS,
  type DecideNotice,
  decideStep,
  type HeldDecision,
  isDsLine,
  isTyped,
  type Preview,
  previewOf,
  type Way,
  waysOf,
} from "@/features/zones/signing/decide"
import { Lines } from "@/features/zones/signing/lines"
import type { SigningLine } from "@/features/zones/signing/view"
import { UnknownLines } from "@/features/zones/unknown-lines"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { type Change, startChange } from "@/lib/api/keys"
import { info, saved } from "@/lib/feedback/toast"
import { takesDone } from "@/lib/form-close"
import { textOf } from "@/lib/phrase"

type DecideDrawerProps = {
  open: boolean
  onClose: () => void
  // The name as the page shows it, with no final dot.
  name: string
  // The id of the zone with this name, or undefined where the page knows none.
  zone?: string
  // What a person has to know first, over the preview, such as the wait of a stop.
  intro?: readonly SigningLine[]
  // The decision whose outcome nobody knows. The page keeps it while the drawer is closed.
  held: HeldDecision | null
  onHold: (held: HeldDecision | null) => void
}

// The decision of an administrator about a held or signed name, in the form drawer: what stands, the ways of the
// server with their risks, and the name, which the person types before the red button is on. Only an answer that
// says what was done closes the drawer with its message.
export function DecideDrawer(props: DecideDrawerProps) {
  const { t } = useTranslation()
  return (
    <FormDrawer open={props.open} title={t("zones.signing.decide.title", { name: props.name })} onClose={props.onClose}>
      <Decide key={props.name} {...props} />
    </FormDrawer>
  )
}

function Decide({ open, onClose, name, zone, intro = [], held, onHold }: DecideDrawerProps) {
  const { t } = useTranslation()
  const id = useId()
  const navigate = useNavigate()
  const client = useQueryClient()
  const signal = useUnmountSignal()
  const { mutate, isPending: sending } = useMutation(decideChange())
  const [preview, setPreview] = useState<Preview>(held === null ? { kind: "reading" } : shownOf(held))
  // Each new preview starts with no way and no name.
  const [way, setWay] = useState<string | null>(held?.way ?? null)
  const [typed, setTyped] = useState(held?.typed ?? "")
  const [notice, setNotice] = useState<DecideNotice | null>(null)
  // A move of the focus to what the answer says, which the form asks for after it shows.
  const [focus, setFocus] = useState(0)
  // One read of the preview for each number. A held decision has its preview already.
  const [round, setRound] = useState(held === null ? 1 : 0)

  const changed: Change = zone === undefined ? { kind: "zone-list" } : { kind: "zone", id: zone }

  function readAgain() {
    setPreview({ kind: "reading" })
    setWay(null)
    setTyped("")
    setRound((old) => old + 1)
  }

  function leaveGone() {
    info(t("zones.signing.decide.gone", { name }))
    onClose()
  }

  const take = useEffectEvent((next: Preview) => {
    setPreview(next)
    if (next.kind !== "gone") return
    void startChange(client)(changed)
    leaveGone()
  })

  useEffect(() => {
    if (!open || round === 0) return
    const controller = new AbortController()
    void readOverride(name, controller.signal).then((result) => {
      if (result !== null && !controller.signal.aborted) take(previewOf(result, name))
    })
    return () => controller.abort()
  }, [open, name, round])

  useEffect(() => {
    if (focus > 0) document.getElementById(`${id}-notice`)?.focus()
  }, [focus, id])

  const shown = preview.kind === "shown" ? preview.shown : null
  const ways = shown === null ? [] : waysOf(shown)
  const chosen = ways.find((each) => each.id === way)?.take ?? null
  const unsure = held !== null
  const locked = sending || unsure
  // The decision can reach the server at any moment of a send. The page itself counts one that it keeps.
  useUnsaved(sending && !unsure ? 1 : 0, DECIDE_WORDS)
  const canSend = !sending && (unsure || (shown !== null && chosen !== null && isTyped(typed, shown.apex)))

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!takesDone(open) || !canSend || shown === null || chosen === null || way === null) return
    // While nobody knows what became of a decision, only the same request goes again.
    const body = held?.body ?? bodyOf(shown.apex, chosen, typed)
    setNotice(null)
    mutate({
      body,
      signal: signal(),
      settle: (outcome) => {
        const step = decideStep(outcome, body, unsure)
        if (step === null) return null
        if (step.kind === "unsure") {
          onHold({ shown, way, typed, body, problem: step.problem })
          setFocus((count) => count + 1)
          // A read of a zone that is gone takes its page away, and the only request that can go again with it.
          return body.action === "delete" ? { kind: "zone-list" } : changed
        }
        onHold(null)
        switch (step.kind) {
          case "done":
            saved(t(`zones.signing.decide.done.${step.action}`, { name }), undefined, step.answer)
            onClose()
            if (step.action !== "delete") return changed
            void navigate({ to: "/zones/", ignoreBlocker: true })
            return { kind: "zone-list" }
          case "gone":
            leaveGone()
            return changed
          case "forbidden":
            setPreview({ kind: "forbidden" })
            return null
          case "again":
            setNotice(step.notice)
            readAgain()
            setFocus((count) => count + 1)
            return changed
        }
      },
    })
  }

  return (
    <form onSubmit={onSubmit} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        {held === null ? (
          <Notice id={`${id}-notice`} notice={notice} />
        ) : sending ? null : (
          <Unsure id={`${id}-notice`} held={held} />
        )}
        {intro.length === 0 ? null : (
          <div className="flex flex-col gap-2 text-sm wrap-anywhere">
            <Lines lines={intro} />
          </div>
        )}
        <PreviewParts preview={preview} locked={locked} onRead={readAgain} />
        {ways.length === 0 ? null : (
          <Ways
            id={id}
            ways={ways}
            value={way}
            locked={locked}
            onChange={(next) => {
              setWay(next)
              setTyped("")
            }}
          />
        )}
        {shown === null || chosen === null ? null : (
          <Field data-disabled={locked || undefined}>
            <FieldLabel htmlFor={`${id}-name`} className="wrap-anywhere">
              {t("zones.signing.decide.type", { name })}
            </FieldLabel>
            <Input
              id={`${id}-name`}
              value={typed}
              onChange={(event) => setTyped(event.target.value)}
              disabled={locked}
              autoComplete="off"
              spellCheck={false}
              autoCapitalize="off"
              autoCorrect="off"
              className="scroll-mb-24 font-mono"
              aria-describedby={`${id}-name-help`}
            />
            <FieldDescription id={`${id}-name-help`}>{t("zones.signing.decide.typeHelp")}</FieldDescription>
          </Field>
        )}
      </FormDrawerBody>
      <FormDrawerFooter edited={false} sending={sending} destructive>
        {chosen === null ? (
          <FormDrawerCancel key="close" word="close" />
        ) : (
          <>
            <FormDrawerCancel key="cancel" />
            <Button type="submit" variant="destructive" disabled={!canSend} aria-busy={sending}>
              {t(sending ? "zones.signing.decide.sending" : `zones.signing.decide.button.${chosen.action}`)}
            </Button>
          </>
        )}
      </FormDrawerFooter>
    </form>
  )
}

const shownOf = ({ shown }: HeldDecision): Preview => ({ kind: "shown", shown })

// What the server says about the name, or why it says nothing.
function PreviewParts({ preview, locked, onRead }: { preview: Preview; locked: boolean; onRead: () => void }) {
  const { t } = useTranslation()
  const readAgain = (
    <Button type="button" variant="outline" size="sm" className="self-start" disabled={locked} onClick={onRead}>
      {t("zones.readAgain")}
    </Button>
  )
  switch (preview.kind) {
    case "reading":
      return <Loading rows={4} className="h-10" />
    case "gone":
      return null
    case "forbidden":
      return (
        <p role="alert" className="text-crimson text-sm">
          {t("zones.signing.decide.forbidden")}
        </p>
      )
    case "failed":
      return <Failure problem={preview.problem} onRetry={onRead} />
    case "open":
      return (
        <div className="flex flex-col gap-3">
          <p className="text-ochre text-sm">{t("zones.signing.decide.notSettled")}</p>
          <ProblemLines problem={preview.problem} />
          {readAgain}
        </div>
      )
    case "shown": {
      const { lines } = preview.shown
      return (
        <section className="flex flex-col gap-2 text-sm wrap-anywhere">
          <h3 className="font-semibold">{t("zones.signing.decide.stands")}</h3>
          {lines.some(isDsLine) ? <p>{t("zones.signing.decide.compare")}</p> : null}
          {/* The lines are the words of the server, and two of them can be the same. */}
          {lines.map((text, index) => (
            <p key={index} dir="ltr" className={isDsLine(text) ? "bg-muted rounded-lg p-3 font-mono" : undefined}>
              {text}
            </p>
          ))}
          {readAgain}
        </section>
      )
    }
  }
}

type WaysProps = {
  id: string
  ways: readonly Way[]
  value: string | null
  locked: boolean
  onChange: (value: string) => void
}

// The ways. An open one is a choice, with the rule of the console first and then the risk in the words of the
// server. A closed one has no choice, and the reason of the server in gray.
function Ways({ id, ways, value, locked, onChange }: WaysProps) {
  const { t } = useTranslation()
  return (
    <FieldSet>
      <FieldLegend id={`${id}-ways`} variant="label">
        {t("zones.signing.decide.ways")}
      </FieldLegend>
      <RadioGroup
        aria-labelledby={`${id}-ways`}
        value={value}
        disabled={locked}
        onValueChange={(next) => onChange(String(next))}
        className="gap-5"
      >
        {ways.map((way) => (
          <div key={way.id} className="flex min-w-0 flex-col gap-2 text-sm">
            {way.take === null ? (
              <p className="text-muted-foreground pl-6 font-semibold wrap-anywhere">{textOf(way.label, t)}</p>
            ) : (
              <Label>
                <RadioGroupItem value={way.id} aria-describedby={`${id}-way-${way.take.action}`} />
                {textOf(way.label, t)}
              </Label>
            )}
            {way.take === null ? (
              <p className="text-muted-foreground pl-6 wrap-anywhere">
                {way.text ?? t("zones.signing.decide.closedNoReason")}
              </p>
            ) : (
              <div id={`${id}-way-${way.take.action}`} className="flex flex-col gap-2 pl-6 wrap-anywhere">
                <p>{t(`zones.signing.decide.rule.${way.take.action}`)}</p>
                <p className="text-ochre">{way.text}</p>
                {way.take.endsSigning ? <p className="text-crimson">{t("zones.signing.decide.refuses")}</p> : null}
              </div>
            )}
          </div>
        ))}
      </RadioGroup>
    </FieldSet>
  )
}

// Why the form has a new preview.
function Notice({ id, notice }: { id: string; notice: DecideNotice | null }) {
  const { t } = useTranslation()
  if (notice === null) return null
  if (notice.kind === "problem") {
    return notice.first === undefined ? (
      <ProblemLines id={id} problem={notice.problem} />
    ) : (
      <div id={id} tabIndex={-1} role="alert" className="flex flex-col gap-2 text-sm outline-none">
        <p className="text-crimson">{textOf(notice.first, t)}</p>
        <ProblemLines problem={notice.problem} live={false} />
      </div>
    )
  }
  return (
    <p id={id} tabIndex={-1} role="alert" className="text-ochre text-sm outline-none">
      {textOf(notice.phrase, t)}
    </p>
  )
}

function Unsure({ id, held }: { id: string; held: HeldDecision }) {
  const { t } = useTranslation()
  return <UnknownLines id={id} words={t("zones.signing.decide.unsure")} problem={held.problem} />
}
