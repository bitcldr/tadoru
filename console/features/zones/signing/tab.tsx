import { useState } from "react"
import { useTranslation } from "react-i18next"

import { Empty, Failure, Loading, PanelSection, StaleProblem } from "@/components/feedback/states"
import { HelpTip } from "@/components/forms/help-tip"
import { Button } from "@/components/ui/button"
import { useUnsaved } from "@/contexts/unsaved"
import { PanelWord } from "@/features/zones/panel-parts"
import type { SigningRead } from "@/features/zones/reads"
import { type HeldStart, START_WORDS } from "@/features/zones/signing/change-key"
import { ChangeKey } from "@/features/zones/signing/change-key-drawer"
import { canDecide, DECIDE_WORDS, type HeldDecision } from "@/features/zones/signing/decide"
import { DecideDrawer } from "@/features/zones/signing/decide-drawer"
import { CHOICE_WORDS, type HeldChoice, isChoiceClear, type KeyChoice } from "@/features/zones/signing/key-choice"
import { ChoiceButtons, ChoiceForms, ChoiceMenu } from "@/features/zones/signing/key-choice-form"
import { DsRecord } from "@/features/zones/signing/ds-record"
import { signingDs } from "@/features/zones/signing/ds"
import { FactButton, FactDrawer, HeldFactLine } from "@/features/zones/signing/key-fact-form"
import { FACT_WORDS, factCells, type HeldFact, isFactClear, type KeyFact } from "@/features/zones/signing/key-facts"
import { KeyChange } from "@/features/zones/signing/key-change"
import { KeysTable } from "@/features/zones/signing/keys-table"
import { Lines } from "@/features/zones/signing/lines"
import { signOffer } from "@/features/zones/signing/sign"
import { type HeldSend, SignDrawer } from "@/features/zones/signing/sign-drawer"
import { isStoppable } from "@/features/zones/signing/stop"
import { keyChange } from "@/features/zones/signing/steps"
import { StopDrawer } from "@/features/zones/signing/stop-drawer"
import {
  isInKeyChange,
  type SigningLine,
  signingKeys,
  signingLines,
  signingSerials,
  signingWarnings,
  signingWord,
} from "@/features/zones/signing/view"
import type { Problem } from "@/lib/api/problem"
import { textOf } from "@/lib/phrase"

// The question before a move away while nobody knows what became of the last send.
const UNKNOWN_WORDS = { title: "unsaved.title", text: "zones.signing.sign.leaveText" }

const CLOSED = { open: false, intro: [] }

type SigningTabProps = {
  // The last read that worked, or null before the first one.
  read: SigningRead | null
  problem: Problem | null
  busy: boolean
  onRetry: () => void
  // Whether the account is an administrator, who alone decides about a held name.
  decides: boolean
  // Whether the zone is turned on.
  enabled: boolean
  // Whether the account can change the settings of the zone, and so sign it.
  changes: boolean
  // Whether the account can change this zone, and so its key that signs the records.
  writes: boolean
  // Whether the zone is frozen, so it takes no change.
  frozen: boolean
  // The tag of the read of the zone, which "Stop signing" sends.
  tag: string | undefined
  // The id of the zone, and its name as the page shows it.
  zone: string
  name: string
}

// The tab "Signing" of a primary zone: how far its signing is, what needs a look, its serials, its DS
// records and its keys. Each account that can view the zone sees all of it. "Sign zone" and "Stop signing" are
// there for one that can change the zone, and "Change the key" and the choice in a key change for one that can change that key. The page reads it when the tab opens.
export function SigningTab({
  read,
  problem,
  busy,
  onRetry,
  decides,
  enabled,
  changes,
  writes,
  frozen,
  tag,
  zone,
  name,
}: SigningTabProps) {
  const { t, i18n } = useTranslation()
  const [signs, setSigns] = useState(false)
  const [stops, setStops] = useState(false)
  // The last send of "Sign zone", while nobody knows what became of it.
  const [held, setHeld] = useState<HeldSend | null>(null)
  // The decision of an administrator: what stands over it, the one that waits for "Stop signing" to slide out, and
  // the last send while nobody knows what became of it.
  const [decision, setDecision] = useState<{ open: boolean; intro: readonly SigningLine[] }>(CLOSED)
  const [next, setNext] = useState<readonly SigningLine[] | null>(null)
  const [unsure, setUnsure] = useState<HeldDecision | null>(null)
  // The last start of "Change the key", while nobody knows what became of it.
  const [start, setStart] = useState<HeldStart | null>(null)
  useUnsaved(held === null && unsure === null ? 0 : 1, unsure === null ? UNKNOWN_WORDS : DECIDE_WORDS)
  useUnsaved(start === null ? 0 : 1, START_WORDS)
  // The open form of a choice in a key change, and the last choice while nobody knows what became of it.
  const [choice, setChoice] = useState<KeyChoice | null>(null)
  const [chosen, setChosen] = useState<HeldChoice | null>(null)
  useUnsaved(chosen === null ? 0 : 1, CHOICE_WORDS)
  // The open form of a statement about a key change, and the last statement while nobody knows what became of it.
  const [fact, setFact] = useState<KeyFact | null>(null)
  const [stated, setStated] = useState<HeldFact | null>(null)
  useUnsaved(stated === null ? 0 : 1, FACT_WORDS)
  if (read === null) {
    return problem !== null && !busy ? (
      <Failure problem={problem} onRetry={onRetry} busy={busy} />
    ) : (
      <Loading rows={4} className="h-10" />
    )
  }
  const { data: signing, at } = read
  const lines = signingLines(signing, at, { decides, enabled })
  const warnings = signingWarnings(signing, i18n.language)
  const serials = signingSerials(signing)
  // While a key changes, the steps alone say what to do with its DS records.
  const own = signing.ds.filter((ds) => !isInKeyChange(signing, ds))
  const records = signingDs({ ...signing, ds: own }, at, i18n.language)
  const change = keyChange(signing, { frozen, lang: i18n.language })
  const keys = signingKeys(signing, at)
  const offer = signOffer(signing, { changes, decides, frozen, enabled })
  // The server shows what became of the send. A later "Sign zone" is a new change. In each other state, also
  // where the server stopped the zone, the send can still have made a key.
  if (held !== null && !signs && (signing.state === "signed" || signing.state === "held")) {
    setHeld(null)
  }
  // The steps of the change say what became of the start.
  if (start !== null && signing.rollover !== undefined) setStart(null)
  if (chosen !== null && isChoiceClear(chosen, signing)) setChosen(null)
  if (stated !== null && isFactClear(stated, signing)) setStated(null)
  const context = { changes: writes, decides }
  const cells = stated === null ? factCells(signing, context) : []
  const stating = cells.map((cell) => ({
    server: cell.fact.server,
    node: <FactButton key={cell.fact.server ?? "parent"} cell={cell} signing={signing} onState={setFact} />,
  }))
  const heldFact = stated === null ? null : <HeldFactLine held={stated} name={name} onState={setFact} />
  const choices = { signing, context, name, held: chosen }
  const action =
    changes && isStoppable(signing) ? (
      <Button
        type="button"
        variant="outline"
        className="self-start"
        onClick={() => {
          setNext(null)
          setStops(true)
        }}
      >
        {t("zones.signing.stopSigning.open")}
      </Button>
    ) : offer === "sign" ? (
      <Button type="button" className="self-start" onClick={() => setSigns(true)}>
        {t("zones.signing.sign.open")}
      </Button>
    ) : offer === null ? null : (
      <p className="text-sm">{t(`zones.signing.sign.${offer}`)}</p>
    )
  // An unknown outcome keeps the way back to its request in each state, because the state alone does not say
  // what the server did.
  const decide =
    unsure !== null || canDecide(signing, { decides, enabled }) ? (
      <div className="flex flex-col gap-2 text-sm">
        {unsure === null ? null : <p className="text-crimson">{t("zones.signing.decide.unsureClosed", { name })}</p>}
        <Button
          type="button"
          variant="outline"
          className="self-start"
          onClick={() => setDecision({ open: true, intro: [] })}
        >
          {t("zones.signing.decide.open")}
        </Button>
      </div>
    ) : null
  return (
    <>
      <StaleProblem problem={problem} />
      {signing.state === "not_signed" ? (
        <>
          <Empty title={t("zones.signing.emptyTitle")} description={t("zones.signing.emptyHelp")} action={action} />
          <Lines lines={lines} />
          {decide}
        </>
      ) : (
        <PanelSection title={<PanelWord word={signingWord(signing.state, enabled)} />} className="gap-3 text-sm">
          <Lines lines={lines} />
          {serials === null ? null : (
            <div className="flex items-center gap-1">
              <p className="tabular-nums">{textOf(serials, t)}</p>
              <HelpTip
                label={t("zones.signing.serialsTitle")}
                about={t("zones.signing.serialsAbout")}
                help={t("zones.signing.serialsHelp")}
              />
            </div>
          )}
          {action}
          {decide}
        </PanelSection>
      )}
      {warnings.length === 0 ? null : (
        <ul aria-label={t("zones.signing.warnings")} className="text-ochre flex max-w-prose flex-col gap-2 text-sm">
          {warnings.map((warning) => (
            <li key={warning.key + String(warning.values.word ?? "")} className="wrap-anywhere">
              {textOf(warning, t)}
            </li>
          ))}
        </ul>
      )}
      {change === null ? (
        // With a key file that does not read, the block goes, and an unknown end still has its way back.
        <>
          {heldFact}
          {chosen === null ? null : (
            <div className="flex flex-col gap-2 text-sm">
              <ChoiceButtons {...choices} onChoose={setChoice} />
            </div>
          )}
        </>
      ) : (
        <KeyChange
          change={change}
          busy={busy}
          onRead={onRetry}
          menu={<ChoiceMenu {...choices} onChoose={setChoice} />}
          servers={new Map(stating.flatMap(({ server, node }) => (server === null ? [] : [[server, node]])))}
          parent={stating.find(({ server }) => server === null)?.node}
        >
          {heldFact}
          <ChoiceButtons {...choices} onChoose={setChoice} />
        </KeyChange>
      )}
      {records.map((record) => (
        <DsRecord key={record.id} record={record} one={signing.ds.length === 1} />
      ))}
      <KeysTable rows={keys}>
        <ChangeKey
          signing={signing}
          context={{ changes: writes, decides, frozen, enabled }}
          zone={zone}
          name={name}
          reading={busy}
          problem={problem}
          onRead={onRetry}
          held={start}
          onHold={setStart}
        />
      </KeysTable>
      <ChoiceForms
        {...choices}
        choice={choice}
        onClose={() => setChoice(null)}
        zone={zone}
        reading={busy}
        problem={problem}
        onRead={onRetry}
        onHold={setChosen}
      />
      <FactDrawer
        fact={fact}
        onClose={() => setFact(null)}
        signing={signing}
        context={context}
        zone={zone}
        name={name}
        reading={busy}
        problem={problem}
        onRead={onRetry}
        held={stated}
        onHold={setStated}
      />
      <SignDrawer
        open={signs}
        onClose={() => setSigns(false)}
        zone={zone}
        name={name}
        signing={signing}
        decides={decides}
        reading={busy}
        held={held}
        onHold={setHeld}
      />
      <StopDrawer
        open={stops}
        onClose={() => setStops(false)}
        zone={zone}
        name={name}
        tag={tag}
        read={read}
        problem={problem}
        reading={busy}
        onRead={onRetry}
        decides={decides}
        onDecide={(intro) => {
          setStops(false)
          setNext(intro)
        }}
        onClosed={() => {
          if (next === null) return
          setNext(null)
          setDecision({ open: true, intro: next })
        }}
      />
      <DecideDrawer
        open={decision.open}
        onClose={() => setDecision((old) => ({ ...old, open: false }))}
        name={name}
        zone={zone}
        intro={decision.intro}
        held={unsure}
        onHold={setUnsure}
      />
    </>
  )
}
