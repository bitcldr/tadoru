import { useTranslation } from "react-i18next"

import { type Phrase, textOf } from "@/lib/phrase"
import { AgingDetails, RuleDetails } from "@/features/zones/updates/updates-parts"
import type { AddedValue, UpdatesBlock, UpdatesReview } from "@/features/zones/updates/updates-review"

// The review of a change of who can update the zone: what the save does to the file, then every rule
// that the zone has after it, and each one that goes. The first element takes the focus as the review
// opens.
export function UpdatesReviewList({ id, review }: { id: string; review: UpdatesReview }) {
  const { t } = useTranslation()
  const { blocks, aging, notes } = review
  return (
    <div id={id} tabIndex={-1} className="flex flex-col gap-3 text-sm outline-none">
      <Lines lines={notes} />
      {blocks.length > 0 ? (
        <ul className="divide-y rounded-lg border">
          {blocks.map((block) => (
            <Block key={block.id} block={block} />
          ))}
        </ul>
      ) : null}
      {aging === null ? null : (
        <section className="flex flex-col gap-2 rounded-lg border px-3 py-2">
          <h3 className="font-semibold">{t("zones.updates.aging")}</h3>
          <Side word="settings.reviewOld">
            <AgingDetails aging={aging.old} />
          </Side>
          <Side word="settings.reviewNew">
            <AgingDetails aging={aging.new} />
          </Side>
        </section>
      )}
    </div>
  )
}

function Block({ block }: { block: UpdatesBlock }) {
  const { t } = useTranslation()
  const { word, was, number, old, warns, added } = block
  const title =
    number !== null && was !== null && number !== was
      ? t("zones.updates.wasRule", { number, was })
      : t("zones.updates.rule", { number: number ?? was })
  return (
    <li className="flex flex-col gap-2 px-3 py-2">
      <div className="flex flex-wrap items-baseline gap-x-2">
        <h3 className="font-semibold">{title}</h3>
        <span className={word === "same" ? "text-muted-foreground" : undefined}>{t(`zones.updates.word.${word}`)}</span>
      </div>
      {old === null ? null : word === "changed" ? (
        <Side word="settings.reviewOld">
          <RuleDetails rule={old} />
        </Side>
      ) : (
        <RuleDetails rule={old} />
      )}
      {block.new === null ? null : word === "changed" ? (
        <Side word="settings.reviewNew">
          <RuleDetails rule={block.new} />
        </Side>
      ) : (
        <RuleDetails rule={block.new} />
      )}
      <Lines lines={warns} />
      <Added values={added} />
    </li>
  )
}

// What a changed rule has and the old one did not have, one item for each value.
function Added({ values }: { values: readonly AddedValue[] }) {
  const { t } = useTranslation()
  if (values.length === 0) return null
  return (
    <div className="text-ochre flex flex-col gap-1">
      <p>{t("zones.updates.added.title")}</p>
      <ul className="flex flex-col gap-1 pl-4">
        {values.map(({ label, value }, index) => (
          <li key={index}>
            {t(label)}
            {value === null ? null : (
              <>
                {" "}
                <span className="font-mono wrap-anywhere tabular-nums">{value}</span>
              </>
            )}
          </li>
        ))}
      </ul>
    </div>
  )
}

// The old or the new side of a change, under its word.
function Side({ word, children }: { word: string; children: React.ReactNode }) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-1">
      <p className="text-muted-foreground">{t(word)}</p>
      {children}
    </div>
  )
}

function Lines({ lines }: { lines: readonly Phrase[] }) {
  const { t } = useTranslation()
  return lines.map((line) => (
    <p key={line.key} className="text-ochre">
      {textOf(line, t)}
    </p>
  ))
}
