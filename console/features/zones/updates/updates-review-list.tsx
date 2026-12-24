import { useTranslation } from "react-i18next"

import { type Phrase, textOf } from "@/lib/phrase"
import { AgingDetails, RuleDetails } from "@/features/zones/updates/updates-parts"
import type { UpdatesBlock, UpdatesReview } from "@/features/zones/updates/updates-review"

// The review of a change of who can update the zone: what the save does to the file, then every rule
// that the zone has after it, and each one that goes. `refused` gives the words of the server for a
// rule by its id, and for the aging by "aging". The first element takes the focus as the review opens.
export function UpdatesReviewList({
  id,
  review,
  refused,
}: {
  id: string
  review: UpdatesReview
  refused: (part: string) => string | null
}) {
  const { t } = useTranslation()
  const { blocks, aging, notes } = review
  return (
    <div id={id} tabIndex={-1} className="flex flex-col gap-3 text-sm outline-none">
      <Lines lines={notes} />
      {blocks.length > 0 ? (
        <ul className="divide-y rounded-lg border">
          {blocks.map((block) => (
            <Block key={block.id} block={block} refused={refused(block.id)} />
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
          <Refused words={refused("aging")} />
        </section>
      )}
    </div>
  )
}

function Block({ block, refused }: { block: UpdatesBlock; refused: string | null }) {
  const { t } = useTranslation()
  const { word, was, number, old, warns } = block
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
      <Refused words={refused} />
    </li>
  )
}

function Refused({ words }: { words: string | null }) {
  return words === null ? null : <p className="text-crimson break-words">{words}</p>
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
