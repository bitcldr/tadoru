import { useState } from "react"
import { useTranslation } from "react-i18next"

import { Empty, Failure, Loading, PanelSection, StaleProblem } from "@/components/feedback/states"
import { HelpTip } from "@/components/forms/help-tip"
import { Button } from "@/components/ui/button"
import { useUnsaved } from "@/contexts/unsaved"
import { PanelWord } from "@/features/zones/panel-parts"
import type { SigningRead } from "@/features/zones/reads"
import { DsRecord } from "@/features/zones/signing/ds-record"
import { signingDs } from "@/features/zones/signing/ds"
import { KeysTable } from "@/features/zones/signing/keys-table"
import { Lines } from "@/features/zones/signing/lines"
import { signOffer } from "@/features/zones/signing/sign"
import { type HeldSend, SignDrawer } from "@/features/zones/signing/sign-drawer"
import { isStoppable } from "@/features/zones/signing/stop"
import { StopDrawer } from "@/features/zones/signing/stop-drawer"
import { signingKeys, signingLines, signingSerials, signingWarnings, signingWord } from "@/features/zones/signing/view"
import type { Problem } from "@/lib/api/problem"
import { textOf } from "@/lib/phrase"

// The question before a move away while nobody knows what became of the last send.
const UNKNOWN_WORDS = { title: "unsaved.title", text: "zones.signing.sign.leaveText" }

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
// there for one that can change the zone. The page reads it when the tab opens.
export function SigningTab({
  read,
  problem,
  busy,
  onRetry,
  decides,
  enabled,
  changes,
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
  useUnsaved(held === null ? 0 : 1, UNKNOWN_WORDS)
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
  const records = signingDs(signing, at, i18n.language)
  const keys = signingKeys(signing, at)
  const offer = signOffer(signing, { changes, decides, frozen, enabled })
  // The server shows what became of the send. A later "Sign zone" is a new change. In each other state, also
  // where the server stopped the zone, the send can still have made a key.
  if (held !== null && !signs && (signing.state === "signed" || signing.state === "held")) {
    setHeld(null)
  }
  const action =
    changes && isStoppable(signing) ? (
      <Button type="button" variant="outline" className="self-start" onClick={() => setStops(true)}>
        {t("zones.signing.stopSigning.open")}
      </Button>
    ) : offer === "sign" ? (
      <Button type="button" className="self-start" onClick={() => setSigns(true)}>
        {t("zones.signing.sign.open")}
      </Button>
    ) : offer === null ? null : (
      <p className="text-sm">{t(`zones.signing.sign.${offer}`)}</p>
    )
  return (
    <>
      <StaleProblem problem={problem} />
      {signing.state === "not_signed" ? (
        <>
          <Empty title={t("zones.signing.emptyTitle")} description={t("zones.signing.emptyHelp")} action={action} />
          <Lines lines={lines} />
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
      {records.map((record) => (
        <DsRecord key={record.id} record={record} one={records.length === 1} />
      ))}
      {keys.length === 0 ? null : <KeysTable rows={keys} />}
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
      />
    </>
  )
}
