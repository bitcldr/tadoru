import { useTranslation } from "react-i18next"

import { Empty, Failure, Loading, PanelSection, StaleProblem } from "@/components/feedback/states"
import { HelpTip } from "@/components/forms/help-tip"
import { PanelWord } from "@/features/zones/panel-parts"
import type { SigningRead } from "@/features/zones/reads"
import { DsRecord } from "@/features/zones/signing/ds-record"
import { signingDs } from "@/features/zones/signing/ds"
import { KeysTable } from "@/features/zones/signing/keys-table"
import { Lines } from "@/features/zones/signing/lines"
import { signingKeys, signingLines, signingSerials, signingWarnings, signingWord } from "@/features/zones/signing/view"
import type { Problem } from "@/lib/api/problem"
import { textOf } from "@/lib/phrase"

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
}

// The tab "Signing" of a primary zone: how far its signing is, what needs a look, its serials, its DS
// records and its keys. It is the same for each account that can view the zone. The page reads it when the tab opens.
export function SigningTab({ read, problem, busy, onRetry, decides, enabled }: SigningTabProps) {
  const { t, i18n } = useTranslation()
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
  return (
    <>
      <StaleProblem problem={problem} />
      {signing.state === "not_signed" ? (
        <>
          <Empty title={t("zones.signing.emptyTitle")} description={t("zones.signing.emptyHelp")} />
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
    </>
  )
}
