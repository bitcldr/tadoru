import { useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Button } from "@/components/ui/button"
import { problemText } from "@/lib/feedback/problem-message"
import { textOf } from "@/lib/phrase"
import type { ResumeLine, SweepLine } from "@/features/zones/expiry-sweep"
import { STATE_CLASS } from "@/features/zones/state-class"
import type { ClockResume } from "@/features/zones/use-clock-resume"

const TONE_CLASS: Readonly<Record<SweepLine["tone"], string>> = {
  muted: "text-muted-foreground",
  ochre: STATE_CLASS.ochre,
  crimson: STATE_CLASS.crimson,
}

const RESUME_LINE_ID = "zone-clock-resume-line"

// The state of the removal of the records at their expiry times, under the header of the page of a
// zone: the line of `sweepLine`, in its color. Where a hold of the zone clock keeps the records, a
// person who can change the settings (`resume`) gets "Resume the zone clock", with a question first. The line of its
// answer stays after the read that follows, also where that read takes the button away. After a
// resume that worked, the server still says `clock` or `outage` until it looks at the zones again,
// so the green answer stands alone in place of that line and of the button.
export function SweepState({ line, resume }: { line: SweepLine | null; resume?: ClockResume }) {
  const { t } = useTranslation()
  const [asking, setAsking] = useState(false)
  const resumed = resume?.line?.tone === "pine"
  const shown = line !== null && line.resume && resumed ? null : line
  const offered = resume !== undefined && shown !== null && shown.resume
  if (shown === null && (resume === undefined || resume.line === null)) return null
  return (
    <div className="flex flex-col items-start gap-2">
      {shown === null ? null : (
        <p className={`text-sm ${TONE_CLASS[shown.tone]}`}>
          {shown.phrases.map((phrase) => textOf(phrase, t)).join(" ")}
        </p>
      )}
      {offered ? (
        <>
          <Button
            size="sm"
            variant="outline"
            disabled={resume.resuming}
            aria-busy={resume.resuming}
            onClick={() => setAsking(true)}
          >
            {t("zones.sweep.resume")}
          </Button>
          {/* The resume turns the button off at once, and its read can take it away, so the focus
              goes to the line of the answer. */}
          <Ask
            open={asking}
            onOpenChange={setAsking}
            question={t("zones.sweep.resumeQuestion")}
            description={t("zones.sweep.resumeDescription")}
            action={t("zones.sweep.resume")}
            onConfirm={() => void resume.resume()}
            finalFocus={() => document.getElementById(RESUME_LINE_ID)}
          />
        </>
      ) : null}
      {/* The live region is there while the button is, so a screen reader reads the answer. */}
      {resume !== undefined && (offered || resume.line !== null) ? <ResumeWords line={resume.line} /> : null}
    </div>
  )
}

// The line of the last answer to a resume, in a live region that is there before the answer, so a
// screen reader reads it.
function ResumeWords({ line }: { line: ResumeLine | null }) {
  const { t } = useTranslation()
  const text = line === null ? null : line.tone === "crimson" ? problemText(line.problem, t) : textOf(line.phrase, t)
  return (
    <p
      id={RESUME_LINE_ID}
      tabIndex={-1}
      role="status"
      className={`text-sm outline-none ${line === null ? "" : STATE_CLASS[line.tone]}`}
    >
      {text}
    </p>
  )
}
