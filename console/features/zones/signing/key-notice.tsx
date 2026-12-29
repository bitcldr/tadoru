import { useTranslation } from "react-i18next"

import { ProblemLines, StaleProblem } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import type { KeyNotice } from "@/features/zones/signing/key-request"
import { UnknownLines } from "@/features/zones/unknown-lines"
import type { Problem } from "@/lib/api/problem"
import { textOf } from "@/lib/phrase"

// `again` says what the last button does while nobody knows what became of the send.
type KeyNoticeProps = { id: string; notice: KeyNotice | null; again: string }

// What became of the last send of a form about a key change, at the top of the form.
export function KeyNoticeLines({ id, notice, again }: KeyNoticeProps) {
  const { t } = useTranslation()
  if (notice === null) return null
  if (notice.kind === "unknown") {
    return (
      <div className="flex flex-col gap-2 text-sm">
        <UnknownLines id={id} words={textOf(notice.phrase, t)} problem={notice.problem} />
        <p>{again}</p>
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

type KeyStandsProps = {
  // Where the line takes the focus of a notice that went away.
  lineId?: string
  // Why the last button is off, or null.
  line: string | null
  // Where the step moved on, a click shows the step of now.
  state: string
  follow: () => void
  sending: boolean
  problem: Problem | null
  reading: boolean
  onRead: () => void
}

// Why the last button of a form about a step is off, with the way on.
export function KeyStands({ lineId, line, state, follow, sending, problem, reading, onRead }: KeyStandsProps) {
  const { t } = useTranslation()
  return (
    <>
      {line === null ? null : (
        <div id={lineId} tabIndex={-1} className="flex flex-col gap-2 text-sm outline-none">
          <p role="status" className="text-ochre">
            {line}
          </p>
          {state === "moved" ? (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="self-start"
              disabled={reading}
              onClick={follow}
            >
              {t("zones.signing.keyChoice.follow")}
            </Button>
          ) : null}
        </div>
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
    </>
  )
}
