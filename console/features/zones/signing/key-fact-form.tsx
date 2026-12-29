import { type FormEvent, useEffect, useId, useState } from "react"
import { useTranslation } from "react-i18next"

import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { type FactCell, factTitle, type HeldFact, type KeyFact } from "@/features/zones/signing/key-facts"
import { KeyNoticeLines, KeyStands } from "@/features/zones/signing/key-notice"
import { TypedName } from "@/features/zones/signing/typed-name"
import { type FactProps, useKeyFact } from "@/features/zones/signing/use-key-fact"
import { useShown } from "@/hooks/use-kept"
import { problemMessage } from "@/lib/feedback/problem-message"
import type { ZoneSigning } from "@/lib/api/zone-signing"
import { textOf } from "@/lib/phrase"

type CellProps = { cell: FactCell; signing: ZoneSigning; onState: (fact: KeyFact) => void }

// The button of one fact, or when somebody stated it.
export function FactButton({ cell: { fact, stated }, signing, onState }: CellProps) {
  const { t } = useTranslation()
  if (stated !== null) return <p className="text-muted-foreground max-w-prose">{textOf(stated, t)}</p>
  const isOfServer = fact.server !== null
  return (
    <Button
      type="button"
      variant="outline"
      size={isOfServer ? "sm" : undefined}
      className="self-start"
      aria-label={isOfServer ? t("zones.signing.keyFacts.openServerLabel", { server: fact.server }) : undefined}
      onClick={() => onState(fact)}
    >
      {isOfServer ? t("zones.signing.keyFacts.openServer") : textOf(factTitle(fact, signing), t)}
    </Button>
  )
}

// The way back to a statement with an unknown end. It is the only one then, whatever the zone says.
export function HeldFactLine({
  held,
  name,
  onState,
}: {
  held: HeldFact
  name: string
  onState: (fact: KeyFact) => void
}) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-2 text-sm">
      <p className="text-crimson max-w-prose">{t("zones.signing.keyFacts.unsureClosed", { name })}</p>
      <Button type="button" variant="outline" className="self-start" onClick={() => onState(held.fact)}>
        {textOf(factTitle(held.fact, held.read), t)}
      </Button>
    </div>
  )
}

// The form of a statement. It stands outside the block, because the change can end while it is open.
export function FactDrawer({ fact, onClose, ...props }: FactProps & { fact: KeyFact | null; onClose: () => void }) {
  const { t } = useTranslation()
  const shown = useShown(fact)
  const { held, onRead, signing } = props
  return (
    <FormDrawer
      open={fact !== null}
      title={shown === null ? "" : textOf(factTitle(shown.item, held?.read ?? signing), t)}
      onClose={() => {
        onClose()
        // The server can still be at work on the statement, so the read after its answer can be too early.
        if (held !== null) onRead()
      }}
    >
      {shown === null ? null : (
        <FactForm key={shown.opens} {...props} fact={shown.item} open={fact !== null} onClose={onClose} />
      )}
    </FormDrawer>
  )
}

function FactForm(props: FactProps & { fact: KeyFact; open: boolean; onClose: () => void }) {
  const { name } = props
  const { t } = useTranslation()
  const id = useId()
  // A move of the focus to what the answer says, which the form asks for after it shows.
  const [focus, setFocus] = useState(0)
  const form = useKeyFact({ ...props, onAnswer: () => setFocus((count) => count + 1) })
  const { fact, state, notice, refused, typed, locked, sending, isOff, type, submit } = form

  // After its step, a statement with an unknown end never goes again, so nothing says that it does.
  const told = notice?.kind === "unknown" && state !== "open" ? null : notice

  useEffect(() => {
    if (focus > 0) document.getElementById(`${id}-notice`)?.focus()
  }, [focus, id])
  // The notice can have the focus as it goes away.
  useEffect(() => {
    if (notice !== null && told === null && document.activeElement === document.body)
      document.getElementById(`${id}-line`)?.focus()
  }, [notice, told, id])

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
            {t(state === "ended" ? "zones.signing.keyChoice.ended" : "zones.signing.keyFacts.made")}
          </p>
        </FormDrawerBody>
        <FormDrawerFooter edited={false}>
          <FormDrawerCancel key="close" word="close" />
        </FormDrawerFooter>
      </>
    )
  }
  const line =
    state === "open" ? null : t(state === "moved" ? "zones.signing.keyChoice.moved" : "zones.signing.keyFacts.closed")
  const words = refused === null ? null : problemMessage(refused, t)
  return (
    <form onSubmit={onSubmit} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <KeyNoticeLines id={`${id}-notice`} notice={told} again={t("zones.signing.keyChoice.againText")} />
        {/* The words of the server, which the person agrees to. */}
        <p dir="ltr" className="text-sm wrap-anywhere">
          {fact.words}
        </p>
        <KeyStands {...props} {...form} lineId={`${id}-line`} line={line} />
        <TypedName
          id={`${id}-name`}
          name={name}
          value={typed}
          locked={locked || state !== "open"}
          onChange={type}
          error={words === null ? null : (words.detail ?? words.title)}
        />
      </FormDrawerBody>
      <FormDrawerFooter edited={false} sending={sending} destructive>
        <FormDrawerCancel key="cancel" />
        <Button type="submit" variant="destructive" disabled={isOff} aria-busy={sending}>
          {t(sending ? "zones.signing.keyChoice.sending" : "zones.signing.keyFacts.send")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}
