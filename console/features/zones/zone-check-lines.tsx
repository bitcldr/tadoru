import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { WarningCount } from "@/components/forms/check-warnings"
import { CheckLines } from "@/components/forms/list-parts"
import type { Problem } from "@/lib/api/problem"
import { type Check, checkLines } from "@/lib/drafts/check"
import { problemMessage } from "@/lib/feedback/problem-message"

type Props = {
  check: Check | null
  // The count of the changes of the review, for the words of the line.
  count: number
  // A refusal with no row in the list of the review.
  above: Problem | null
}

// The answer of the dry run above the list of a review of zone.toml, as the review of the settings
// shows it: its line, the cause of a check that did not finish, and the count of the warnings of
// the server, which stand below the list (CheckWarnings). A refusal with no row, and a check that
// failed, show the words of the server under them.
export function ZoneCheckLines({ check, count, above }: Props) {
  const { t } = useTranslation()
  const cause = check?.kind === "unsettled" ? problemMessage(check.problem, t) : null
  const problem = check?.kind === "failed" ? check.problem : above
  return (
    <>
      <CheckLines lines={checkLines(check, count)}>
        {cause ? (
          <div className="text-muted-foreground flex flex-col gap-0.5 pl-6 text-sm break-words">
            <p>{cause.title}</p>
            {cause.detail ? <p>{cause.detail}</p> : null}
          </div>
        ) : null}
        {check?.kind === "accepted" ? <WarningCount warnings={check.warnings} /> : null}
      </CheckLines>
      {problem ? <ProblemLines problem={problem} /> : null}
    </>
  )
}
