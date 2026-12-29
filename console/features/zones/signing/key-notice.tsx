import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import type { KeyNotice } from "@/features/zones/signing/key-request"
import { UnknownLines } from "@/features/zones/unknown-lines"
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
